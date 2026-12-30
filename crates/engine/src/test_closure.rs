//! Static module specifier scanner, test closure computation, `initJavaScriptModuleSpecifiers`,
//! and `bunTestPreloads`.
//!
//! Port of `src/engine/test-closure.ts` and `src/engine/index.ts:2679-2726`.

use crate::bunfig::designated_bun_config;
use crate::common::{compare_ordinal, normalize_relative_path, portable_path_key};
use crate::js_tokens::{SyntaxKind, scan_javascript_tokens};
use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

const SCANNED_EXTENSIONS: [&str; 8] =
    [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];
const RESOLVED_EXTENSIONS: [&str; 9] = [
    ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".json",
];
const JS_EXTENSIONS: [&str; 4] = [".js", ".jsx", ".mjs", ".cjs"];
const TS_REPLACEMENTS: [&str; 4] = [".ts", ".tsx", ".mts", ".cts"];
const LINK_HOP_LIMIT: usize = 40;

/// Node.js `module.builtinModules` bare names (plus `node:`-prefixed variants handled separately).
const NODE_BUILTIN_MODULES: [&str; 65] = [
    "_http_agent",
    "_http_client",
    "_http_common",
    "_http_incoming",
    "_http_outgoing",
    "_http_server",
    "_tls_common",
    "_tls_wrap",
    "assert",
    "assert/strict",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "diagnostics_channel",
    "dns",
    "dns/promises",
    "domain",
    "events",
    "fs",
    "fs/promises",
    "http",
    "http2",
    "https",
    "inspector",
    "inspector/promises",
    "module",
    "net",
    "os",
    "path",
    "path/posix",
    "path/win32",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "readline/promises",
    "repl",
    "stream",
    "stream/consumers",
    "stream/promises",
    "stream/web",
    "string_decoder",
    "sys",
    "timers",
    "timers/promises",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "util/types",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
    "zlib",
    "node:ffi",
    "node:sea",
    "node:sqlite",
];

fn is_builtin_module(specifier: &str) -> bool {
    specifier == "bun"
        || specifier.starts_with("bun:")
        || specifier.starts_with("node:")
        || NODE_BUILTIN_MODULES.contains(&specifier)
}

/// Literal module specifiers of one JavaScript/TypeScript file, and whether any call was computed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpecifierScan {
    pub specifiers: Vec<String>,
    pub non_literal: bool,
}

fn is_literal_token(kind: SyntaxKind) -> bool {
    matches!(
        kind,
        SyntaxKind::StringLiteral | SyntaxKind::NoSubstitutionTemplateLiteral
    )
}

/// Port of `scanModuleSpecifiers(source, file)` (`src/engine/test-closure.ts:70-128`).
pub fn scan_module_specifiers(source: &str, file: Option<&str>) -> Result<SpecifierScan, String> {
    let tokens = scan_javascript_tokens(source, file.unwrap_or("<source>"))?;
    let mut specifiers = IndexSet::new();
    let mut non_literal = false;

    for (index, token) in tokens.iter().enumerate() {
        let previous = index.checked_sub(1).and_then(|i| tokens.get(i));
        let next = tokens.get(index + 1);
        let call = next.is_some_and(|t| t.kind == SyntaxKind::OpenParenToken);
        let argument = tokens.get(index + 2);
        let closes_call = tokens.get(index + 3).is_some_and(|t| {
            matches!(t.kind, SyntaxKind::CloseParenToken | SyntaxKind::CommaToken)
        });

        // `require(x)`, and Bun's `mock.module(x, factory)`, which resolves x like an import.
        let require_call = matches!(
            token.kind,
            SyntaxKind::Identifier | SyntaxKind::RequireKeyword
        ) && token.text == "require"
            && previous.is_none_or(|t| t.kind != SyntaxKind::DotToken);
        let mock_module_call = matches!(
            token.kind,
            SyntaxKind::Identifier | SyntaxKind::ModuleKeyword
        ) && token.text == "module"
            && previous.is_some_and(|t| t.kind == SyntaxKind::DotToken)
            && index
                .checked_sub(2)
                .and_then(|i| tokens.get(i))
                .is_some_and(|t| t.text == "mock");

        if (require_call || mock_module_call) && call {
            if let Some(arg) = argument.filter(|a| is_literal_token(a.kind)) {
                if closes_call {
                    specifiers.insert(arg.value.clone());
                } else {
                    non_literal = true;
                }
            } else {
                non_literal = true;
            }
            continue;
        }

        if !matches!(
            token.kind,
            SyntaxKind::ImportKeyword | SyntaxKind::ExportKeyword
        ) {
            continue;
        }
        if token.kind == SyntaxKind::ImportKeyword && call {
            if let Some(arg) = argument.filter(|a| is_literal_token(a.kind)) {
                if closes_call {
                    specifiers.insert(arg.value.clone());
                } else {
                    non_literal = true;
                }
            } else {
                non_literal = true;
            }
            continue;
        }
        if let Some(nxt) = next.filter(|n| is_literal_token(n.kind)) {
            specifiers.insert(nxt.value.clone());
            continue;
        }
        for (cursor, candidate) in tokens.iter().enumerate().skip(index + 1) {
            if matches!(
                candidate.kind,
                SyntaxKind::SemicolonToken | SyntaxKind::ImportKeyword | SyntaxKind::ExportKeyword
            ) {
                break;
            }
            if candidate.text == "from"
                && let Some(target) = tokens.get(cursor + 1).filter(|t| is_literal_token(t.kind))
            {
                specifiers.insert(target.value.clone());
                break;
            }
        }
    }

    specifiers.shift_remove("");
    Ok(SpecifierScan {
        specifiers: specifiers.into_iter().collect(),
        non_literal,
    })
}

/// Port of `initJavaScriptModuleSpecifiers(source, file)` (`src/engine/index.ts:2679-2726`).
///
/// Matches `StringLiteral` only (NOT `NoSubstitutionTemplateLiteral`, NOT `mock.module`, and
/// does NOT require a closing paren/comma after `require("...")` / `import("...")`).
pub fn init_javascript_module_specifiers(source: &str, file: &str) -> Result<Vec<String>, String> {
    let tokens = scan_javascript_tokens(source, file)?;
    let mut specifiers = IndexSet::new();

    for (index, token) in tokens.iter().enumerate() {
        let previous = index.checked_sub(1).and_then(|i| tokens.get(i));
        let next = tokens.get(index + 1);
        let arg = tokens.get(index + 2);

        if matches!(
            token.kind,
            SyntaxKind::Identifier | SyntaxKind::RequireKeyword
        ) && token.text == "require"
            && previous.is_none_or(|t| t.kind != SyntaxKind::DotToken)
            && next.is_some_and(|t| t.kind == SyntaxKind::OpenParenToken)
            && let Some(a) = arg.filter(|t| t.kind == SyntaxKind::StringLiteral)
        {
            specifiers.insert(a.value.clone());
            continue;
        }
        if !matches!(
            token.kind,
            SyntaxKind::ImportKeyword | SyntaxKind::ExportKeyword
        ) {
            continue;
        }
        if let Some(n) = next.filter(|t| t.kind == SyntaxKind::StringLiteral) {
            specifiers.insert(n.value.clone());
            continue;
        }
        if token.kind == SyntaxKind::ImportKeyword
            && next.is_some_and(|t| t.kind == SyntaxKind::OpenParenToken)
            && let Some(a) = arg.filter(|t| t.kind == SyntaxKind::StringLiteral)
        {
            specifiers.insert(a.value.clone());
            continue;
        }
        for (cursor, candidate) in tokens.iter().enumerate().skip(index + 1) {
            if matches!(
                candidate.kind,
                SyntaxKind::SemicolonToken | SyntaxKind::ImportKeyword | SyntaxKind::ExportKeyword
            ) {
                break;
            }
            if candidate.text == "from"
                && let Some(target) = tokens
                    .get(cursor + 1)
                    .filter(|t| t.kind == SyntaxKind::StringLiteral)
            {
                specifiers.insert(target.value.clone());
                break;
            }
        }
    }

    specifiers.shift_remove("");
    Ok(specifiers.into_iter().collect())
}

/// Preload modules a root `bunfig.toml` declares for `bun test`; `None` when unreadable.
///
/// Port of `bunTestPreloads(bunfig)` (`src/engine/test-closure.ts:848-862`).
pub fn bun_test_preloads(bunfig: &str) -> Option<Vec<String>> {
    const MARKER: &str = "./__assertledger_closure_preload__.mjs";
    let rewritten = designated_bun_config(Some(bunfig), MARKER).ok()?;
    for line in rewritten.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(rest) = line.strip_prefix("preload = ")
            && rest.starts_with('[')
            && rest.ends_with(']')
            && let Ok(entries) = serde_json::from_str::<Vec<String>>(rest)
            && let Some((first, tail)) = entries.split_first()
            && first == MARKER
        {
            return Some(tail.to_vec());
        }
    }
    None
}

/// One edge that leaves a test closure unbounded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnboundedClosureEdge {
    pub file: String,
    pub reason: String,
}

/// The literal closure, its links, and the edges that leave it unbounded (sorted, unique).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestClosureResult {
    pub files: Vec<String>,
    pub links: Vec<String>,
    pub unbounded: Vec<UnboundedClosureEdge>,
}

/// Input inventory for `compute_test_closure` and `expand_included_paths`.
#[derive(Debug, Clone, Default)]
pub struct TestClosureInput {
    pub files: Vec<String>,
    pub links: Vec<String>,
    pub roots: Vec<String>,
    pub link_targets: Option<BTreeMap<String, String>>,
    pub runner_modules: Option<BTreeSet<String>>,
    pub directories: Option<Vec<String>>,
}

/// Result of `expand_included_paths`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpandedIncludedPaths {
    pub files: Vec<String>,
    pub links: Vec<String>,
    pub directories: Vec<String>,
    pub missing: Vec<String>,
}

/// A path read through the links on it: the real path, or the link the walk could not follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPath {
    pub path: String,
    pub links: Vec<String>,
    pub stopped: Option<String>,
}

/// Indexed repository inventory keyed by `portable_path_key` and sorted in UTF-16 order.
#[derive(Debug, Clone)]
pub struct RepositoryIndex {
    file_by_key: IndexMap<String, String>,
    link_by_key: IndexMap<String, String>,
    link_target_by_key: IndexMap<String, String>,
    sorted_file_keys: Vec<String>,
    sorted_link_keys: Vec<String>,
}

impl RepositoryIndex {
    pub fn new(
        files: &[String],
        links: &[String],
        link_targets: Option<&BTreeMap<String, String>>,
    ) -> Result<Self, String> {
        let mut file_by_key = IndexMap::with_capacity(files.len());
        for file in files {
            file_by_key.insert(portable_path_key(file)?, file.clone());
        }
        let mut link_by_key = IndexMap::with_capacity(links.len());
        for link in links {
            link_by_key.insert(portable_path_key(link)?, link.clone());
        }
        let mut link_target_by_key = IndexMap::new();
        if let Some(targets) = link_targets {
            for (link, target) in targets {
                link_target_by_key.insert(portable_path_key(link)?, target.clone());
            }
        }
        let mut sorted_file_keys: Vec<String> = file_by_key.keys().cloned().collect();
        sorted_file_keys.sort_by(|a, b| compare_ordinal(a, b));
        let mut sorted_link_keys: Vec<String> = link_by_key.keys().cloned().collect();
        sorted_link_keys.sort_by(|a, b| compare_ordinal(a, b));

        Ok(Self {
            file_by_key,
            link_by_key,
            link_target_by_key,
            sorted_file_keys,
            sorted_link_keys,
        })
    }

    pub fn follows_links(&self) -> bool {
        !self.link_target_by_key.is_empty()
    }

    pub fn sorted_file_keys(&self) -> &[String] {
        &self.sorted_file_keys
    }

    pub fn sorted_link_keys(&self) -> &[String] {
        &self.sorted_link_keys
    }

    pub fn file(&self, candidate: &str) -> Result<Option<&str>, String> {
        let key = portable_path_key(candidate)?;
        Ok(self.file_by_key.get(&key).map(String::as_str))
    }

    pub fn link_on_path(&self, candidate: &str) -> Result<Option<&str>, String> {
        let key = portable_path_key(candidate)?;
        let mut prefix = String::with_capacity(key.len());
        for segment in key.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(segment);
            if let Some(link) = self.link_by_key.get(&prefix) {
                return Ok(Some(link.as_str()));
            }
        }
        Ok(None)
    }

    pub fn resolve(&self, candidate: &str) -> Result<ResolvedPath, String> {
        let mut links = Vec::new();
        let mut current = candidate.to_string();
        for hop in 0usize.. {
            let Some(link) = self.link_on_path(&current)?.map(str::to_string) else {
                return Ok(ResolvedPath {
                    path: current,
                    links,
                    stopped: None,
                });
            };
            links.push(link.clone());
            let target = self.link_target_by_key.get(&portable_path_key(&link)?);
            let Some(target) = target else {
                return Ok(ResolvedPath {
                    path: current,
                    links,
                    stopped: Some(link),
                });
            };
            if hop >= LINK_HOP_LIMIT {
                return Ok(ResolvedPath {
                    path: current,
                    links,
                    stopped: Some(link),
                });
            }
            let rest = slice_utf16_from(&current, link.encode_utf16().count());
            let combined = format!("{target}{rest}");
            let normalized = posix_normalize(&combined);
            current = normalized
                .strip_suffix('/')
                .unwrap_or(&normalized)
                .to_string();
        }
        Ok(ResolvedPath {
            path: current,
            links,
            stopped: None,
        })
    }

    fn under(&self, keys: &[String], directory: &str) -> Result<Vec<String>, String> {
        let prefix = format!("{}/", portable_path_key(directory)?);
        let low = keys.partition_point(|key| compare_ordinal(key, &prefix) == Ordering::Less);
        let mut found = Vec::new();
        for key in keys.iter().skip(low) {
            if !key.starts_with(&prefix) {
                break;
            }
            found.push(key.clone());
        }
        Ok(found)
    }

    pub fn files_under(&self, directory: &str) -> Result<Vec<String>, String> {
        let keys = self.under(&self.sorted_file_keys, directory)?;
        Ok(keys
            .into_iter()
            .map(|key| self.file_by_key.get(&key).cloned().unwrap_or(key))
            .collect())
    }

    pub fn links_under(&self, directory: &str) -> Result<Vec<String>, String> {
        let keys = self.under(&self.sorted_link_keys, directory)?;
        Ok(keys
            .into_iter()
            .map(|key| self.link_by_key.get(&key).cloned().unwrap_or(key))
            .collect())
    }
}

fn slice_utf16_from(s: &str, start_utf16: usize) -> String {
    let units: Vec<u16> = s.encode_utf16().skip(start_utf16).collect();
    String::from_utf16_lossy(&units)
}

fn is_js_ws(c: char) -> bool {
    c.is_whitespace() || c == '\u{FEFF}'
}

fn trim_js_start(s: &str) -> &str {
    s.trim_start_matches(is_js_ws)
}

fn posix_normalize(p: &str) -> String {
    if p.is_empty() {
        return ".".to_string();
    }
    let is_absolute = p.starts_with('/');
    let trailing_slash = p.ends_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for part in p.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if let Some(&last) = stack.last()
                && last != ".."
            {
                let _ = stack.pop();
                continue;
            }
            if !is_absolute {
                stack.push("..");
            }
        } else {
            stack.push(part);
        }
    }
    let mut result = stack.join("/");
    if result.is_empty() && !is_absolute {
        result.push('.');
    }
    if !result.is_empty() && trailing_slash && result != "." && !result.ends_with('/') {
        result.push('/');
    }
    if is_absolute {
        format!("/{result}")
    } else {
        result
    }
}

fn posix_join(parts: &[&str]) -> String {
    let mut joined = String::new();
    for part in parts {
        if part.is_empty() {
            continue;
        }
        if !joined.is_empty() {
            joined.push('/');
        }
        joined.push_str(part);
    }
    if joined.is_empty() {
        ".".to_string()
    } else {
        posix_normalize(&joined)
    }
}

fn posix_dirname(p: &str) -> String {
    if p.is_empty() {
        return ".".to_string();
    }
    let has_root = p.starts_with('/');
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        return if has_root {
            "/".to_string()
        } else {
            ".".to_string()
        };
    }
    match trimmed.rsplit_once('/') {
        None => ".".to_string(),
        Some(("", _)) => "/".to_string(),
        Some((head, _)) => {
            let parent = head.trim_end_matches('/');
            if parent.is_empty() && has_root {
                "/".to_string()
            } else {
                parent.to_string()
            }
        }
    }
}

fn posix_basename(p: &str) -> &str {
    let trimmed = p.trim_end_matches('/');
    trimmed.rsplit_once('/').map_or(trimmed, |(_, tail)| tail)
}

fn posix_extname(p: &str) -> &str {
    let base = posix_basename(p);
    base.rsplit_once('.')
        .filter(|(head, _)| !head.is_empty())
        .and_then(|(head, _)| base.get(head.len()..))
        .unwrap_or("")
}

fn within_node_modules(file: &str) -> bool {
    file.split('/')
        .any(|segment| portable_path_key(segment).is_ok_and(|k| k == "node_modules"))
}

fn package_name(specifier: &str) -> (String, String) {
    let segments: Vec<&str> = specifier.split('/').collect();
    let count = if specifier.starts_with('@') { 2 } else { 1 };
    let split = count.min(segments.len());
    let (head, tail) = segments.split_at_checked(split).unwrap_or((&segments, &[]));
    (head.join("/"), tail.join("/"))
}

fn is_url_scheme_specifier(specifier: &str) -> bool {
    let Some((&first, rest)) = specifier.as_bytes().split_first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    for &b in rest {
        if b == b':' {
            return true;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-')) {
            return false;
        }
    }
    false
}

/// Removes comments and trailing commas so that a tsconfig file parses as JSON.
fn parse_json_with_comments(text: &str) -> Result<Value, String> {
    let mut output = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let mut index = 0usize;
    while let Some(&current) = chars.get(index) {
        let next = chars.get(index + 1).copied();
        if current == '"' {
            let start = index;
            index += 1;
            while let Some(&ch) = chars.get(index) {
                if ch == '"' {
                    index += 1;
                    break;
                }
                index += if ch == '\\' { 2 } else { 1 };
            }
            let end = index.min(chars.len());
            if let Some(slice) = chars.get(start..end) {
                output.extend(slice.iter().copied());
            }
        } else if current == '/' && next == Some('/') {
            while chars.get(index).is_some_and(|&ch| ch != '\n') {
                index += 1;
            }
        } else if current == '/' && next == Some('*') {
            index += 2;
            while let (Some(&a), Some(&b)) = (chars.get(index), chars.get(index + 1)) {
                if a == '*' && b == '/' {
                    break;
                }
                index += 1;
            }
            index = if index + 1 < chars.len() {
                index + 2
            } else {
                chars.len()
            };
        } else {
            output.push(current);
            index += 1;
        }
    }

    let out_chars: Vec<char> = output.chars().collect();
    let mut cleaned = String::with_capacity(output.len());
    let mut i = 0usize;
    while let Some(&ch) = out_chars.get(i) {
        if ch == ',' {
            let mut j = i + 1;
            while out_chars.get(j).is_some_and(|&c| is_js_ws(c)) {
                j += 1;
            }
            if out_chars.get(j).is_some_and(|&c| matches!(c, '}' | ']')) {
                i += 1;
                continue;
            }
        }
        cleaned.push(ch);
        i += 1;
    }

    serde_json::from_str(&cleaned).map_err(|e| e.to_string())
}

fn is_project_configuration(file: &str) -> bool {
    let base = posix_basename(file).to_lowercase();
    base == "jsconfig.json" || (base.starts_with("tsconfig") && base.ends_with(".json"))
}

fn tsconfig_extends(text: &str) -> Vec<String> {
    let Ok(document) = parse_json_with_comments(text) else {
        return Vec::new();
    };
    let Some(obj) = document.as_object() else {
        return Vec::new();
    };
    let Some(value) = obj.get("extends") else {
        return Vec::new();
    };
    let raw_entries: Vec<&str> = match value {
        Value::String(s) => vec![s.as_str()],
        Value::Array(arr) => arr.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    raw_entries
        .into_iter()
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            if entry == "." || entry == ".." {
                format!("{entry}/tsconfig.json")
            } else {
                entry.to_string()
            }
        })
        .collect()
}

/// Supported top-level Bun JSX source strings; other tables cannot set this option.
fn bun_jsx_import_source(text: &str) -> Result<Option<String>, String> {
    let mut source: Option<String> = None;
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = trim_js_start(line);
        if trimmed.starts_with('[') {
            break;
        }
        let after_key = trimmed
            .strip_prefix("jsxImportSource")
            .or_else(|| trimmed.strip_prefix("\"jsxImportSource\""))
            .or_else(|| trimmed.strip_prefix("'jsxImportSource'"));
        let Some(after_key) = after_key else {
            continue;
        };
        let Some(after_eq) = trim_js_start(after_key).strip_prefix('=') else {
            continue;
        };
        let value = trim_js_start(after_eq);
        let parsed = if value.starts_with('"') {
            parse_bunfig_jsx_basic(value)
        } else if value.starts_with('\'') {
            parse_bunfig_jsx_literal(value)
        } else {
            None
        };
        match parsed {
            Some(s) if !s.is_empty() => source = Some(s),
            _ => return Err("TEST_CLOSURE_BUNFIG_JSX_UNSUPPORTED".to_string()),
        }
    }
    Ok(source)
}

fn parse_bunfig_jsx_basic(value: &str) -> Option<String> {
    let inner = value.strip_prefix('"')?;
    let mut chars = inner.char_indices();
    let mut end_quote = None;
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            let _ = chars.next()?;
        } else if ch == '"' {
            end_quote = Some(1 + idx + 1);
            break;
        }
    }
    let end = end_quote?;
    let (quoted, after) = value.split_at_checked(end)?;
    let trailing = trim_js_start(after);
    if !(trailing.is_empty() || trailing.starts_with('#')) {
        return None;
    }
    serde_json::from_str::<String>(quoted).ok()
}

fn parse_bunfig_jsx_literal(value: &str) -> Option<String> {
    let after_open = value.strip_prefix('\'')?;
    let (inner, after_close) = after_open.split_once('\'')?;
    let trailing = trim_js_start(after_close);
    if !(trailing.is_empty() || trailing.starts_with('#')) {
        return None;
    }
    Some(inner.to_string())
}

fn extract_jsx_import_source_directives(text: &str) -> Vec<String> {
    const NEEDLE: &str = "@jsxImportSource";
    let mut found = Vec::new();
    let mut remaining = text;
    while let Some((_, after_needle)) = remaining.split_once(NEEDLE) {
        remaining = after_needle;
        let trimmed = trim_js_start(after_needle);
        if trimmed.len() == after_needle.len() {
            continue;
        }
        let token = trimmed
            .split(|c: char| is_js_ws(c) || c == '*')
            .next()
            .unwrap_or("");
        if !token.is_empty() {
            found.push(token.to_string());
        }
    }
    found
}

fn collect_import_targets(value: &Value, out: &mut Vec<String>) -> Result<(), String> {
    match value {
        Value::String(s) => {
            out.push(s.clone());
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                collect_import_targets(item, out)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for item in map.values() {
                collect_import_targets(item, out)?;
            }
            Ok(())
        }
        Value::Null => Ok(()),
        _ => Err("TEST_CLOSURE_PACKAGE_IMPORT_UNSUPPORTED".to_string()),
    }
}

struct PathMapping {
    pattern: String,
    targets: Vec<String>,
}

struct ClosureWalk<'a> {
    index: &'a RepositoryIndex,
    mappings: Vec<PathMapping>,
    workspaces: IndexMap<String, String>,
    runner_modules: BTreeSet<String>,
    files: IndexSet<String>,
    links: IndexSet<String>,
    packages: IndexSet<String>,
    followed_trees: IndexSet<String>,
    queue: VecDeque<String>,
    unbounded: IndexMap<String, UnboundedClosureEdge>,
}

impl<'a> ClosureWalk<'a> {
    fn new(
        index: &'a RepositoryIndex,
        mappings: Vec<PathMapping>,
        workspaces: IndexMap<String, String>,
        runner_modules: BTreeSet<String>,
    ) -> Self {
        Self {
            index,
            mappings,
            workspaces,
            runner_modules,
            files: IndexSet::new(),
            links: IndexSet::new(),
            packages: IndexSet::new(),
            followed_trees: IndexSet::new(),
            queue: VecDeque::new(),
            unbounded: IndexMap::new(),
        }
    }

    fn mark_unbounded(&mut self, file: &str, reason: &str) {
        self.unbounded.insert(
            format!("{file}|{reason}"),
            UnboundedClosureEdge {
                file: file.to_string(),
                reason: reason.to_string(),
            },
        );
    }

    fn add_file(&mut self, file: String) {
        if self.files.contains(&file) {
            return;
        }
        let should_queue = !within_node_modules(&file);
        self.files.insert(file.clone());
        if should_queue {
            self.queue.push_back(file);
        }
    }

    fn real_path(&mut self, candidate: &str) -> Result<Option<String>, String> {
        let resolved = self.index.resolve(candidate)?;
        for link in resolved.links {
            self.links.insert(link);
        }
        Ok(if resolved.stopped.is_none() {
            Some(resolved.path)
        } else {
            None
        })
    }

    fn include(&mut self, candidate: &str) -> Result<bool, String> {
        let Some(real) = self.real_path(candidate)? else {
            return Ok(true);
        };
        let Some(file) = self.index.file(&real)?.map(str::to_string) else {
            return Ok(false);
        };
        self.add_file(file);
        Ok(true)
    }

    fn include_links_under(&mut self, directory: &str) -> Result<(), String> {
        let links = self.index.links_under(directory)?;
        let dir_utf16_len = directory.encode_utf16().count();
        for link in links {
            if !self.index.follows_links() {
                self.links.insert(link);
                continue;
            }
            let below = slice_utf16_from(&link, dir_utf16_len + 1);
            if below
                .split('/')
                .any(|segment| portable_path_key(segment).is_ok_and(|k| k == "node_modules"))
            {
                continue;
            }
            let Some(real) = self.real_path(&link)? else {
                continue;
            };
            let real_key = portable_path_key(&real)?;
            if self.followed_trees.contains(&real_key) {
                continue;
            }
            self.followed_trees.insert(real_key);
            if !self.include(&real)? {
                for file in self.index.files_under(&real)? {
                    self.add_file(file);
                }
                self.include_links_under(&real)?;
            }
        }
        Ok(())
    }

    fn include_module_path(&mut self, requested: &str) -> Result<bool, String> {
        let Some(base) = self.real_path(requested)? else {
            return Ok(true);
        };
        let extension = posix_extname(&base);
        let mut candidates = Vec::new();
        candidates.push(base.clone());
        if JS_EXTENSIONS.contains(&extension)
            && let Some(stem) = base.strip_suffix(extension)
        {
            for replacement in TS_REPLACEMENTS {
                candidates.push(format!("{stem}{replacement}"));
            }
        }
        for suffix in RESOLVED_EXTENSIONS {
            candidates.push(format!("{base}{suffix}"));
        }
        for suffix in RESOLVED_EXTENSIONS {
            candidates.push(format!("{base}/index{suffix}"));
        }
        for candidate in candidates {
            if self.include(&candidate)? {
                return Ok(true);
            }
        }
        let below = self.index.files_under(&base)?;
        let below_links = self.index.links_under(&base)?;
        if below.is_empty() && below_links.is_empty() {
            return Ok(false);
        }
        self.include_links_under(&base)?;
        for file in below {
            self.add_file(file);
        }
        Ok(true)
    }

    async fn include_package<F, Fut>(
        &mut self,
        requested: &str,
        read: &mut F,
    ) -> Result<bool, String>
    where
        F: FnMut(String) -> Fut,
        Fut: Future<Output = Result<Vec<String>, String>>,
    {
        let Some(directory) = self.real_path(requested)? else {
            return Ok(true);
        };
        let files = self.index.files_under(&directory)?;
        let links = self.index.links_under(&directory)?;
        if files.is_empty() && links.is_empty() {
            return Ok(false);
        }
        let key = portable_path_key(&directory)?;
        if self.packages.contains(&key) {
            return Ok(true);
        }
        self.packages.insert(key);
        self.include_links_under(&directory)?;
        for file in files {
            self.files.insert(file);
        }
        let manifest_path = format!("{directory}/package.json");
        let Some(manifest) = self.index.file(&manifest_path)?.map(str::to_string) else {
            return Ok(true);
        };
        for text in read(manifest).await? {
            let Ok(document) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            let Some(obj) = document.as_object() else {
                continue;
            };
            for field in ["dependencies", "optionalDependencies", "peerDependencies"] {
                let Some(declared) = obj.get(field).and_then(Value::as_object) else {
                    continue;
                };
                for name in declared.keys() {
                    Box::pin(self.include_node_module(&directory, name, read)).await?;
                }
            }
        }
        Ok(true)
    }

    async fn include_node_module<F, Fut>(
        &mut self,
        from_directory: &str,
        name: &str,
        read: &mut F,
    ) -> Result<bool, String>
    where
        F: FnMut(String) -> Fut,
        Fut: Future<Output = Result<Vec<String>, String>>,
    {
        let mut directory = from_directory.to_string();
        loop {
            let candidate = if directory.is_empty() {
                format!("node_modules/{name}")
            } else {
                format!("{directory}/node_modules/{name}")
            };
            if Box::pin(self.include_package(&candidate, read)).await? {
                return Ok(true);
            }
            if directory.is_empty() {
                return Ok(false);
            }
            let parent = posix_dirname(&directory);
            directory = if parent == "." { String::new() } else { parent };
        }
    }

    async fn resolve_package_import<F, Fut>(
        &mut self,
        file: &str,
        specifier: &str,
        read: &mut F,
    ) -> Result<(), String>
    where
        F: FnMut(String) -> Fut,
        Fut: Future<Output = Result<Vec<String>, String>>,
    {
        let mut directory = posix_dirname(file);
        loop {
            let manifest_candidate = if directory == "." {
                "package.json".to_string()
            } else {
                format!("{directory}/package.json")
            };
            if let Some(manifest) = self.index.file(&manifest_candidate)?.map(str::to_string) {
                self.add_file(manifest.clone());
                for text in read(manifest).await? {
                    let document: Value =
                        serde_json::from_str(&text).map_err(|e| format!("SyntaxError: {e}"))?;
                    let imports = document
                        .as_object()
                        .and_then(|o| o.get("imports"))
                        .and_then(Value::as_object)
                        .ok_or_else(|| "TEST_CLOSURE_PACKAGE_IMPORT_UNSUPPORTED".to_string())?;
                    let mut matching: Vec<&String> = imports
                        .keys()
                        .filter(|key| match key.split_once('*') {
                            None => key.as_str() == specifier,
                            Some((prefix, suffix)) => specifier
                                .strip_prefix(prefix)
                                .and_then(|rest| rest.strip_suffix(suffix))
                                .is_some(),
                        })
                        .collect();
                    matching.sort_by(|a, b| {
                        if a.as_str() == specifier {
                            return Ordering::Less;
                        }
                        if b.as_str() == specifier {
                            return Ordering::Greater;
                        }
                        let a_star = a
                            .split_once('*')
                            .map(|(head, _)| head.encode_utf16().count() as isize)
                            .unwrap_or(-1);
                        let b_star = b
                            .split_once('*')
                            .map(|(head, _)| head.encode_utf16().count() as isize)
                            .unwrap_or(-1);
                        b_star
                            .cmp(&a_star)
                            .then_with(|| b.encode_utf16().count().cmp(&a.encode_utf16().count()))
                    });
                    let Some(&key) = matching.first() else {
                        return Err("TEST_CLOSURE_PACKAGE_IMPORT_UNSUPPORTED".to_string());
                    };
                    let capture = match key.split_once('*') {
                        None => "",
                        Some((prefix, suffix)) => specifier
                            .strip_prefix(prefix)
                            .and_then(|rest| rest.strip_suffix(suffix))
                            .unwrap_or(""),
                    };
                    let mut resolved = Vec::new();
                    if let Some(target_val) = imports.get(key) {
                        collect_import_targets(target_val, &mut resolved)?;
                    }
                    if resolved.is_empty() {
                        return Err("TEST_CLOSURE_PACKAGE_IMPORT_UNSUPPORTED".to_string());
                    }
                    for target in resolved {
                        if !target.starts_with("./") {
                            return Err("TEST_CLOSURE_PACKAGE_IMPORT_UNSUPPORTED".to_string());
                        }
                        let replaced = target.replace('*', capture);
                        let relative = posix_normalize(&posix_join(&[&directory, &replaced]));
                        if relative.starts_with("../")
                            || relative == ".."
                            || !self.include_module_path(&relative)?
                        {
                            return Err("TEST_CLOSURE_PACKAGE_IMPORT_UNSUPPORTED".to_string());
                        }
                    }
                }
                return Ok(());
            }
            if directory == "." {
                return Err("TEST_CLOSURE_PACKAGE_IMPORT_UNSUPPORTED".to_string());
            }
            directory = posix_dirname(&directory);
        }
    }

    async fn resolve<F, Fut>(
        &mut self,
        file: &str,
        specifier: &str,
        read: &mut F,
    ) -> Result<(), String>
    where
        F: FnMut(String) -> Fut,
        Fut: Future<Output = Result<Vec<String>, String>>,
    {
        if is_builtin_module(specifier) {
            return Ok(());
        }
        if self.runner_modules.contains(specifier) {
            return Ok(());
        }
        if specifier.starts_with('#') {
            return self.resolve_package_import(file, specifier, read).await;
        }
        if specifier.starts_with('/') || is_url_scheme_specifier(specifier) {
            self.mark_unbounded(file, "ABSOLUTE_MODULE_SPECIFIER");
            return Ok(());
        }
        if specifier == "."
            || specifier == ".."
            || specifier.starts_with("./")
            || specifier.starts_with("../")
        {
            let dir = posix_dirname(file);
            let base = posix_normalize(&posix_join(&[&dir, specifier]));
            if base == ".." || base.starts_with("../") {
                self.mark_unbounded(file, "MODULE_OUTSIDE_REPOSITORY");
                return Ok(());
            }
            let trimmed = base.strip_suffix('/').unwrap_or(&base);
            let _ = self.include_module_path(trimmed)?;
            return Ok(());
        }

        let mut mapped = false;
        let mut matched_targets: Vec<String> = Vec::new();
        for mapping in &self.mappings {
            let capture: Option<&str> = match mapping.pattern.split_once('*') {
                None => (specifier == mapping.pattern).then_some(""),
                Some((prefix, suffix)) => specifier
                    .strip_prefix(prefix)
                    .and_then(|rest| rest.strip_suffix(suffix)),
            };
            let Some(capture) = capture else {
                continue;
            };
            for target in &mapping.targets {
                let resolved = posix_normalize(&target.replacen('*', capture, 1));
                matched_targets.push(resolved);
            }
        }
        for resolved in matched_targets {
            if resolved == ".." || resolved.starts_with("../") {
                self.mark_unbounded(file, "MODULE_OUTSIDE_REPOSITORY");
                return Ok(());
            }
            if self.include_module_path(&resolved)? {
                mapped = true;
            }
        }
        if mapped && !self.index.follows_links() {
            return Ok(());
        }

        let (name, subpath) = package_name(specifier);
        if let Some(workspace) = self.workspaces.get(&name).cloned() {
            let target = if subpath.is_empty() {
                workspace.clone()
            } else {
                format!("{workspace}/{subpath}")
            };
            let _ = self.include_module_path(&target)?;
            self.include_links_under(&workspace)?;
            for found in self.index.files_under(&workspace)? {
                self.add_file(found);
            }
        }
        let dir = posix_dirname(file);
        let from_dir = if dir == "." { "" } else { &dir };
        let _ = self.include_node_module(from_dir, &name, read).await?;
        Ok(())
    }
}

async fn tsconfig_mappings<F, Fut>(
    index: &RepositoryIndex,
    read: &mut F,
    jsx_sources: &mut IndexSet<String>,
    unresolved_configs: &mut IndexSet<String>,
) -> Result<Vec<PathMapping>, String>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Vec<String>, String>>,
{
    let mut mappings = Vec::new();
    let mut configs: Vec<String> = index
        .file_by_key
        .values()
        .filter(|file| !within_node_modules(file) && is_project_configuration(file))
        .cloned()
        .collect();
    configs.sort_by(|a, b| compare_ordinal(a, b));

    let mut seen = IndexSet::new();
    let mut inherited_configs: IndexMap<String, IndexSet<String>> = IndexMap::new();
    let mut queue: VecDeque<String> = configs.into_iter().collect();
    while let Some(config) = queue.pop_front() {
        if seen.contains(&config) {
            continue;
        }
        seen.insert(config.clone());
        for text in read(config.clone()).await? {
            let Ok(document) = parse_json_with_comments(&text) else {
                continue;
            };
            for specifier in tsconfig_extends(&text) {
                let mut directory = posix_dirname(&config);
                let mut inherited: Option<String> = None;
                let mut stopped = false;
                loop {
                    let candidate = if specifier.starts_with('.') {
                        posix_join(&[&directory, &specifier])
                    } else {
                        posix_join(&[&directory, "node_modules", &specifier])
                    };
                    let resolved = index.resolve(&candidate)?;
                    if resolved.stopped.is_some() {
                        stopped = true;
                        break;
                    }
                    inherited = index
                        .file(&resolved.path)?
                        .or(index.file(&format!("{}.json", resolved.path))?)
                        .or(index.file(&format!("{}/tsconfig.json", resolved.path))?)
                        .map(str::to_string);
                    if inherited.is_some() || specifier.starts_with('.') || directory == "." {
                        break;
                    }
                    directory = posix_dirname(&directory);
                }
                if let Some(inh) = inherited {
                    queue.push_back(inh.clone());
                    inherited_configs
                        .entry(config.clone())
                        .or_default()
                        .insert(inh);
                } else if !stopped {
                    unresolved_configs.insert(config.clone());
                }
            }
            let Some(options) = document
                .as_object()
                .and_then(|o| o.get("compilerOptions"))
                .and_then(Value::as_object)
            else {
                continue;
            };
            if let Some(jsx_src) = options.get("jsxImportSource").and_then(Value::as_str) {
                jsx_sources.insert(jsx_src.to_string());
            }
            let Some(paths) = options.get("paths").and_then(Value::as_object) else {
                continue;
            };
            let directory = posix_dirname(&config);
            let base_url = options
                .get("baseUrl")
                .and_then(Value::as_str)
                .unwrap_or(".");
            let base = posix_normalize(&posix_join(&[&directory, base_url]));
            for (pattern, targets_val) in paths {
                let Some(targets_arr) = targets_val.as_array() else {
                    continue;
                };
                let targets: Vec<String> = targets_arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|t| posix_join(&[&base, t]))
                    .collect();
                mappings.push(PathMapping {
                    pattern: pattern.clone(),
                    targets,
                });
            }
        }
    }

    let mut changed = true;
    while changed {
        changed = false;
        for (config, dependencies) in &inherited_configs {
            if !unresolved_configs.contains(config)
                && dependencies
                    .iter()
                    .any(|dep| unresolved_configs.contains(dep))
            {
                unresolved_configs.insert(config.clone());
                changed = true;
            }
        }
    }

    Ok(mappings)
}

async fn workspace_packages<F, Fut>(
    index: &RepositoryIndex,
    read: &mut F,
) -> Result<IndexMap<String, String>, String>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Vec<String>, String>>,
{
    let mut packages = IndexMap::new();
    let mut files: Vec<String> = index.file_by_key.values().cloned().collect();
    files.sort_by(|a, b| compare_ordinal(a, b));
    for file in files {
        if posix_basename(&file) != "package.json" || within_node_modules(&file) {
            continue;
        }
        let directory = posix_dirname(&file);
        if directory == "." {
            continue;
        }
        for text in read(file).await? {
            if let Ok(document) = serde_json::from_str::<Value>(&text)
                && let Some(name) = document
                    .as_object()
                    .and_then(|o| o.get("name"))
                    .and_then(Value::as_str)
            {
                packages.insert(name.to_string(), directory.clone());
            }
        }
    }
    Ok(packages)
}

async fn walk_ancestor_configurations<F, Fut>(
    file: &str,
    index: &RepositoryIndex,
    walk: &mut ClosureWalk<'_>,
    configurations: &mut IndexSet<String>,
    jsx_sources: &mut IndexSet<String>,
    read: &mut F,
) -> Result<(), String>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Vec<String>, String>>,
{
    let mut directory = posix_dirname(file);
    loop {
        for name in [
            "package.json",
            "tsconfig.json",
            "jsconfig.json",
            "bunfig.toml",
        ] {
            let configuration = if directory == "." {
                name.to_string()
            } else {
                format!("{directory}/{name}")
            };
            let _ = walk.include(&configuration)?;
            if name != "bunfig.toml" {
                continue;
            }
            let Some(found) = index.file(&configuration)?.map(str::to_string) else {
                continue;
            };
            if !configurations.insert(found.clone()) {
                continue;
            }
            for text in read(found.clone()).await? {
                if let Some(jsx_src) = bun_jsx_import_source(&text)? {
                    jsx_sources.insert(jsx_src);
                }
                let Some(preloads) = bun_test_preloads(&text) else {
                    walk.mark_unbounded(&found, "TEST_PRELOAD_UNREADABLE");
                    continue;
                };
                for preload in preloads {
                    walk.resolve(&found, &preload, read).await?;
                }
            }
        }
        if directory == "." {
            break;
        }
        directory = posix_dirname(&directory);
    }
    Ok(())
}

async fn walk_source_file_specifiers<F, Fut>(
    file: &str,
    ext_lower: &str,
    jsx_sources: &IndexSet<String>,
    walk: &mut ClosureWalk<'_>,
    read: &mut F,
) -> Result<(), String>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Vec<String>, String>>,
{
    for text in read(file.to_string()).await? {
        let scan = scan_module_specifiers(&text, Some(file))?;
        if scan.non_literal {
            walk.mark_unbounded(file, "NON_LITERAL_MODULE_SPECIFIER");
        }
        let mut file_jsx_sources = jsx_sources.clone();
        for directive in extract_jsx_import_source_directives(&text) {
            file_jsx_sources.insert(directive);
        }
        let is_jsx = ext_lower == ".tsx" || ext_lower == ".jsx";
        let mut combined_specifiers: IndexSet<String> = scan.specifiers.into_iter().collect();
        if is_jsx {
            for src in &file_jsx_sources {
                combined_specifiers.insert(format!("{src}/jsx-dev-runtime"));
                combined_specifiers.insert(format!("{src}/jsx-runtime"));
            }
        }
        let mut sorted_specifiers: Vec<String> = combined_specifiers.into_iter().collect();
        sorted_specifiers.sort_by(|a, b| compare_ordinal(a, b));
        for specifier in sorted_specifiers {
            walk.resolve(file, &specifier, read).await?;
        }
    }
    Ok(())
}

/// Async port of `computeTestClosure(input)` (`src/engine/test-closure.ts:665-755`).
pub async fn compute_test_closure_async<F, Fut>(
    input: &TestClosureInput,
    mut read: F,
) -> Result<TestClosureResult, String>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Vec<String>, String>>,
{
    let index = RepositoryIndex::new(&input.files, &input.links, input.link_targets.as_ref())?;
    let mut jsx_sources = IndexSet::new();
    jsx_sources.insert("react".to_string());
    let mut unresolved_configs = IndexSet::new();
    let mappings =
        tsconfig_mappings(&index, &mut read, &mut jsx_sources, &mut unresolved_configs).await?;
    let workspaces = workspace_packages(&index, &mut read).await?;
    let runner_modules = input.runner_modules.clone().unwrap_or_default();
    let mut walk = ClosureWalk::new(&index, mappings, workspaces, runner_modules);

    for root in &input.roots {
        let _ = walk.include(root)?;
    }

    let mut scanned = IndexSet::new();
    let mut configurations = IndexSet::new();
    let mut compiler_configurations = IndexSet::new();

    while let Some(file) = walk.queue.pop_front() {
        if !scanned.insert(file.clone()) {
            continue;
        }
        walk_ancestor_configurations(
            &file,
            &index,
            &mut walk,
            &mut configurations,
            &mut jsx_sources,
            &mut read,
        )
        .await?;

        if is_project_configuration(&file) || compiler_configurations.contains(&file) {
            if unresolved_configs.contains(&file) {
                return Err("TEST_CLOSURE_TSCONFIG_EXTENDS_UNSUPPORTED".to_string());
            }
            for text in read(file.clone()).await? {
                for specifier in tsconfig_extends(&text) {
                    let previous: IndexSet<String> = walk.files.clone();
                    walk.resolve(&file, &specifier, &mut read).await?;
                    for added in &walk.files {
                        if !previous.contains(added) && added.ends_with(".json") {
                            compiler_configurations.insert(added.clone());
                        }
                    }
                }
            }
            continue;
        }

        let ext_lower = posix_extname(&file).to_lowercase();
        if SCANNED_EXTENSIONS.contains(&ext_lower.as_str()) {
            walk_source_file_specifiers(&file, &ext_lower, &jsx_sources, &mut walk, &mut read)
                .await?;
        }
    }

    let mut files: Vec<String> = walk.files.into_iter().collect();
    files.sort_by(|a, b| compare_ordinal(a, b));
    let mut links: Vec<String> = walk.links.into_iter().collect();
    links.sort_by(|a, b| compare_ordinal(a, b));
    let mut unbounded: Vec<UnboundedClosureEdge> = walk.unbounded.into_values().collect();
    unbounded.sort_by(|left, right| {
        compare_ordinal(&left.file, &right.file)
            .then_with(|| compare_ordinal(&left.reason, &right.reason))
    });

    Ok(TestClosureResult {
        files,
        links,
        unbounded,
    })
}

/// Synchronous wrapper over `compute_test_closure_async` for in-memory or blocking readers.
pub fn compute_test_closure<F>(
    input: &TestClosureInput,
    mut read: F,
) -> Result<TestClosureResult, String>
where
    F: FnMut(&str) -> Result<Vec<String>, String>,
{
    let future = pin!(compute_test_closure_async(input, |file: String| {
        let res = read(&file);
        std::future::ready(res)
    }));
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match future.poll(&mut cx) {
        Poll::Ready(res) => res,
        Poll::Pending => Err("TEST_CLOSURE_INTERNAL_PENDING".to_string()),
    }
}

/// Port of `expandIncludedPaths(input, paths)` (`src/engine/test-closure.ts:761-802`).
pub fn expand_included_paths(
    input: &TestClosureInput,
    paths: &[String],
) -> Result<ExpandedIncludedPaths, String> {
    let index = RepositoryIndex::new(&input.files, &input.links, input.link_targets.as_ref())?;
    let input_directories = input.directories.as_deref().unwrap_or(&[]);

    struct Expander<'a> {
        index: &'a RepositoryIndex,
        input_directories: &'a [String],
        files: IndexSet<String>,
        links: IndexSet<String>,
        directories: IndexSet<String>,
        visited: IndexSet<String>,
    }

    impl Expander<'_> {
        fn visit(&mut self, candidate: &str) -> Result<bool, String> {
            let resolved = self.index.resolve(candidate)?;
            for link in resolved.links {
                self.links.insert(link);
            }
            if resolved.stopped.is_some() {
                return Ok(true);
            }
            let key = portable_path_key(&resolved.path)?;
            if self.visited.contains(&key) {
                return Ok(true);
            }
            self.visited.insert(key.clone());
            if let Some(file) = self.index.file(&resolved.path)?.map(str::to_string) {
                self.files.insert(file);
                return Ok(true);
            }
            let below = self.index.files_under(&resolved.path)?;
            let below_links = self.index.links_under(&resolved.path)?;
            let prefix = format!("{key}/");
            let mut selected_directories = Vec::new();
            for dir in self.input_directories {
                let dir_key = portable_path_key(dir)?;
                if dir_key == key || dir_key.starts_with(&prefix) {
                    selected_directories.push(dir.clone());
                }
            }
            if below.is_empty() && below_links.is_empty() && selected_directories.is_empty() {
                return Ok(false);
            }
            for dir in selected_directories {
                self.directories.insert(dir);
            }
            for found in below {
                self.files.insert(found);
            }
            for link in below_links {
                let _ = self.visit(&link)?;
            }
            Ok(true)
        }
    }

    let mut expander = Expander {
        index: &index,
        input_directories,
        files: IndexSet::new(),
        links: IndexSet::new(),
        directories: IndexSet::new(),
        visited: IndexSet::new(),
    };

    let mut missing = Vec::new();
    for entry in paths {
        // Ensure relative path normalization is validated consistently when visiting.
        let _ = normalize_relative_path(entry)?;
        if !expander.visit(entry)? {
            missing.push(entry.clone());
        }
    }

    let mut files: Vec<String> = expander.files.into_iter().collect();
    files.sort_by(|a, b| compare_ordinal(a, b));
    let mut links: Vec<String> = expander.links.into_iter().collect();
    links.sort_by(|a, b| compare_ordinal(a, b));
    let mut directories: Vec<String> = expander.directories.into_iter().collect();
    directories.sort_by(|a, b| compare_ordinal(a, b));

    Ok(ExpandedIncludedPaths {
        files,
        links,
        directories,
        missing,
    })
}
