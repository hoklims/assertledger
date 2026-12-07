//! AST relative-module specifier extraction and symlink-safe local JS/TS path resolution.

use std::path::{Component, Path, PathBuf};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    CallExpression, ExportAllDeclaration, ExportFromDeclaration, Expression, ImportDeclaration,
    ImportExpression, TSImportEqualsDeclaration, TSModuleReference,
};
use oxc_ast_visit::Visit;
use oxc_ast_visit::walk;

use super::parse::{parse_js_ts, span_has_backslash, static_string_literal, unwrap_parens};

pub(crate) fn is_executable_js_ts_file_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".jsx")
        || lower.ends_with(".ts")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
        || lower.ends_with(".tsx")
}

pub(crate) fn is_known_non_executable_asset_file_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.rsplit_once('.').map(|(_, ext)| ext),
        Some(
            "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "webp"
                | "ico"
                | "bmp"
                | "avif"
                | "svg"
                | "woff"
                | "woff2"
                | "ttf"
                | "otf"
                | "eot"
                | "css"
                | "scss"
                | "sass"
                | "less"
                | "styl"
                | "json"
                | "jsonc"
                | "json5"
                | "yaml"
                | "yml"
                | "toml"
                | "txt"
                | "md"
                | "mdx"
                | "html"
                | "htm"
                | "xml"
                | "csv"
                | "graphql"
                | "gql"
                | "sql"
                | "glsl"
                | "vert"
                | "frag"
                | "pdf"
                | "mp3"
                | "mp4"
                | "webm"
                | "wav"
                | "ogg"
                | "zip"
                | "gz"
                | "tar"
                | "wasm"
                | "map"
        )
    )
}

pub(crate) fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(crate) fn path_escapes_or_traverses_symlink(workspace: &Path, target: &Path) -> bool {
    let norm_ws = normalize_lexical_path(workspace);
    let norm_target = normalize_lexical_path(target);
    let Ok(rel) = norm_target.strip_prefix(&norm_ws) else {
        return true;
    };
    let mut cur = norm_ws;
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return true;
        }
    }
    false
}

/// Checks whether walking `clean_spec` from `base_dir` escapes `workspace` at any intermediate
/// step or traverses any existing symlink component (including before `..` segments).
pub(crate) fn raw_spec_escapes_or_traverses_symlink(
    workspace: &Path,
    base_dir: &Path,
    clean_spec: &str,
) -> bool {
    if path_escapes_or_traverses_symlink(workspace, base_dir) {
        return true;
    }
    let norm_ws = normalize_lexical_path(workspace);
    let mut cur = normalize_lexical_path(base_dir);
    for comp in Path::new(clean_spec).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !cur.pop() || !cur.starts_with(&norm_ws) {
                    return true;
                }
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(meta) = std::fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    return true;
                }
            }
            Component::RootDir | Component::Prefix(_) => return true,
        }
    }
    false
}

pub(crate) fn resolve_local_js_module(base_dir: &Path, spec: &str) -> Option<PathBuf> {
    let clean_spec = spec.split(['?', '#']).next().unwrap_or(spec);
    let raw = normalize_lexical_path(&base_dir.join(clean_spec));
    let mut candidates: Vec<PathBuf> = Vec::new();
    candidates.push(raw.clone());

    // TypeScript ESM convention: `import './foo.js'` resolving to `./foo.ts` / `./foo.tsx` / `./foo.mts`
    if let Some(stem) = raw.to_str().and_then(|s| s.strip_suffix(".js")) {
        for ts_ext in &[".ts", ".tsx", ".mts"] {
            candidates.push(PathBuf::from(format!("{stem}{ts_ext}")));
        }
    } else if let Some(stem) = raw.to_str().and_then(|s| s.strip_suffix(".mjs")) {
        candidates.push(PathBuf::from(format!("{stem}.mts")));
    } else if let Some(stem) = raw.to_str().and_then(|s| s.strip_suffix(".cjs")) {
        candidates.push(PathBuf::from(format!("{stem}.cts")));
    }

    const EXTS: &[&str] = &[
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        "/index.ts",
        "/index.tsx",
        "/index.mts",
        "/index.cts",
        "/index.js",
        "/index.jsx",
        "/index.mjs",
        "/index.cjs",
    ];
    for ext in EXTS {
        let candidate = if let Some(rest) = ext.strip_prefix('/') {
            raw.join(rest)
        } else {
            let mut s = raw.as_os_str().to_os_string();
            s.push(ext);
            PathBuf::from(s)
        };
        candidates.push(candidate);
    }

    for candidate in candidates {
        if let Ok(meta) = std::fs::symlink_metadata(&candidate)
            && (meta.is_file() || meta.file_type().is_symlink())
        {
            return Some(normalize_lexical_path(&candidate));
        }
    }
    None
}

/// Extracts all relative module specifiers from static `import`/`export ... from`,
/// dynamic `import(...)`, and CommonJS `require(...)` calls using the Oxc AST.
///
/// Fails closed (`Err(())`) on parse errors, escaped specifiers, or computed/non-literal
/// dynamic `import(expr)` / `require(expr)` calls. Type-only TypeScript imports/exports
/// (`import type ...` / `export type ...`) are skipped since they are erased at runtime.
pub(crate) fn extract_relative_module_specifiers(
    source: &str,
    path: Option<&Path>,
) -> Result<Vec<String>, ()> {
    let allocator = Allocator::default();
    let parsed = parse_js_ts(&allocator, source, path)?;

    let mut collector = SpecifierCollector {
        source,
        specs: Vec::new(),
        failed_closed: false,
    };
    collector.visit_program(&parsed.program);
    if collector.failed_closed {
        Err(())
    } else {
        Ok(collector.specs)
    }
}

fn is_relative_spec(spec: &str) -> bool {
    spec.starts_with("./") || spec.starts_with("../") || spec.starts_with('/')
}

struct SpecifierCollector<'s> {
    source: &'s str,
    specs: Vec<String>,
    failed_closed: bool,
}

impl<'a> Visit<'a> for SpecifierCollector<'_> {
    fn visit_import_declaration(&mut self, decl: &ImportDeclaration<'a>) {
        if self.failed_closed || decl.import_kind.is_type() {
            return;
        }
        if span_has_backslash(self.source, decl.source.span) {
            self.failed_closed = true;
            return;
        }
        let Some(spec) = decl.source.value.as_str() else {
            self.failed_closed = true;
            return;
        };
        if is_relative_spec(spec) {
            self.specs.push(spec.to_string());
        }
    }

    fn visit_ts_import_equals_declaration(&mut self, decl: &TSImportEqualsDeclaration<'a>) {
        if self.failed_closed || decl.import_kind.is_type() {
            return;
        }
        if let TSModuleReference::ExternalModuleReference(ext) = &decl.module_reference {
            if span_has_backslash(self.source, ext.expression.span) {
                self.failed_closed = true;
                return;
            }
            let Some(spec) = ext.expression.value.as_str() else {
                self.failed_closed = true;
                return;
            };
            if is_relative_spec(spec) {
                self.specs.push(spec.to_string());
            }
        }
    }

    fn visit_export_from_declaration(&mut self, decl: &ExportFromDeclaration<'a>) {
        if self.failed_closed || decl.export_kind.is_type() {
            return;
        }
        if span_has_backslash(self.source, decl.source.span) {
            self.failed_closed = true;
            return;
        }
        let Some(spec) = decl.source.value.as_str() else {
            self.failed_closed = true;
            return;
        };
        if is_relative_spec(spec) {
            self.specs.push(spec.to_string());
        }
    }

    fn visit_export_all_declaration(&mut self, decl: &ExportAllDeclaration<'a>) {
        if self.failed_closed || decl.export_kind.is_type() {
            return;
        }
        if span_has_backslash(self.source, decl.source.span) {
            self.failed_closed = true;
            return;
        }
        let Some(spec) = decl.source.value.as_str() else {
            self.failed_closed = true;
            return;
        };
        if is_relative_spec(spec) {
            self.specs.push(spec.to_string());
        }
    }

    fn visit_import_expression(&mut self, expr: &ImportExpression<'a>) {
        if self.failed_closed {
            return;
        }
        match static_string_literal(&expr.source, self.source) {
            Some((spec, false)) => {
                if is_relative_spec(&spec) {
                    self.specs.push(spec);
                }
            }
            // Fail closed on computed or escaped dynamic `import(expr)`
            _ => {
                self.failed_closed = true;
                return;
            }
        }
        walk::walk_import_expression(self, expr);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if self.failed_closed {
            return;
        }
        if let Expression::Identifier(id) = unwrap_parens(&call.callee)
            && id.name.as_str() == "require"
        {
            if call.arguments.len() == 1
                && let Some(arg_expr) = call.arguments[0].as_expression()
                && let Some((spec, false)) = static_string_literal(arg_expr, self.source)
            {
                if is_relative_spec(&spec) {
                    self.specs.push(spec);
                }
            } else {
                // Fail closed on computed or escaped `require(expr)`
                self.failed_closed = true;
                return;
            }
        }
        walk::walk_call_expression(self, call);
    }
}
