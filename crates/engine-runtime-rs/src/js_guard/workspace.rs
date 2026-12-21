//! Workspace-wide JS/TS assertion-API audit and cross-file taint join.
//!
//! Transitively audits candidate files, every relative module they import (static ESM,
//! dynamic `import(...)`, and CommonJS `require(...)`), and all executable JS/TS files
//! in the workspace (up to `WORKSPACE_JS_SCAN_FILE_LIMIT = 4096`), failing closed on
//! symlinks, workspace escapes, parse failures, and cross-file `stubGlobal` / `spyOn` leaks.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    AssignmentTarget, AssignmentTargetMaybeDefault, AssignmentTargetProperty, BindingPattern,
    Declaration, ExportDefaultDeclarationKind, Expression, FunctionBody, ObjectExpression,
    ObjectPropertyKind, PropertyKey, Statement, TSSignature, TSType, VariableDeclarationKind,
};
use oxc_span::GetSpan;

use super::JsGuardProfile;
use super::imports::{
    extract_relative_module_specifiers, is_executable_js_ts_file_name,
    is_known_non_executable_asset_file_name, normalize_lexical_path,
    path_escapes_or_traverses_symlink, raw_spec_escapes_or_traverses_symlink,
    resolve_local_js_module,
};
use super::parse::{html_entities::decode_html_entities, parse_js_ts};
use super::policy::{
    analyze_file, analyze_file_if_valid_js, analyze_file_with_asymmetric_taint,
    source_leaks_global_spy_mock_state, source_violates_stubbed_globals,
};

const WORKSPACE_JS_SCAN_FILE_LIMIT: usize = 4096;

fn is_sfc_component_file(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "vue" => Some("vue"),
        "svelte" => Some("svelte"),
        "astro" => Some("astro"),
        _ => None,
    }
}

/// Extracts all executable JS/TS code from single-file component formats (`.vue`, `.svelte`,
/// `.astro`): `<script>` blocks, `.astro` frontmatter, AND executable template expressions /
/// directive & event-handler attributes.
///
/// Fails closed (`Err(())`) on malformed/unclosed `<script>`, `<style>`, `<!--`, `{{`, `{`,
/// external `<script src=...>`, `<style src=...>`, or non-HTML `<template lang=...>`.
fn extract_sfc_executable_blocks(
    source: &str,
    kind: &str,
    reject_vue_custom_blocks: bool,
) -> Result<Vec<(String, &'static str)>, ()> {
    let mut blocks: Vec<(String, &'static str)> = Vec::new();
    let mut module_scripts: Vec<(String, &'static str)> = Vec::new();
    let mut setup_scripts: Vec<(String, &'static str)> = Vec::new();
    let mut template_blocks: Vec<(String, &'static str)> = Vec::new();
    let rest_cow: Cow<'_, str> = if kind == "astro" {
        if let Some((fm, remaining)) = extract_astro_frontmatter(source)? {
            if !fm.trim().is_empty() {
                blocks.push((fm.clone(), "sfc_frontmatter.ts"));
                setup_scripts.push((fm, "sfc_frontmatter.ts"));
            }
            remaining
        } else {
            Cow::Borrowed(source)
        }
    } else {
        Cow::Borrowed(source)
    };
    let rest: &str = &rest_cow;

    // 1. Single-pass token-aware top-level scan: skips HTML comments `<!--...-->`, extracts
    //    real `<script>` elements, and strips real `<style>` elements without ever matching
    //    inside quoted tag attributes (`title="<script>...</script>"`) or mustache/brace expressions.
    let bytes = rest.as_bytes();
    let lower = rest.to_ascii_lowercase();
    let tag_mode = match kind {
        "astro" => SfcTagMode::Astro,
        "svelte" => SfcTagMode::Svelte,
        _ => SfcTagMode::Plain,
    };
    let mut pos = 0usize;
    let mut vue_template_depth = 0usize;
    let mut svelte_open_tags: Vec<String> = Vec::new();
    let mut markup = String::with_capacity(rest.len());

    while pos < bytes.len() {
        // Keep Vue `{{ ... }}` mustaches intact so `<script>` inside JS strings is never split
        // (fall through to `extract_vue_template_blocks` on unclosed/raw `v-pre` mustaches).
        if kind == "vue" && bytes[pos..].starts_with(b"{{") {
            if let Ok(end) = find_vue_mustache_end(rest, pos + 2) {
                markup.push_str(&rest[pos..end + 2]);
                pos = end + 2;
            } else {
                markup.push_str("{{");
                pos += 2;
            }
            continue;
        }
        // Keep Svelte/Astro `{ ... }` expressions intact so `<script>` inside JS strings is never split
        // (fall through to `extract_brace_template_blocks` on unclosed/raw `is:raw` braces).
        if kind != "vue" && bytes[pos] == b'{' {
            if let Ok(end) = find_matching_brace(rest, pos + 1, kind == "astro") {
                markup.push_str(&rest[pos..end + 1]);
                pos = end + 1;
            } else {
                markup.push('{');
                pos += 1;
            }
            continue;
        }
        if bytes[pos] != b'<' {
            let start = pos;
            pos += 1;
            while pos < bytes.len()
                && bytes[pos] != b'<'
                && !(kind == "vue" && bytes[pos..].starts_with(b"{{"))
                && !(kind != "vue" && bytes[pos] == b'{')
            {
                pos += 1;
            }
            markup.push_str(&rest[start..pos]);
            continue;
        }

        // HTML comment `<!-- ... -->`
        if bytes[pos..].starts_with(b"<!--") {
            let after = pos + 4;
            let Some(end_rel) = rest[after..].find("-->") else {
                return Err(());
            };
            pos = after + end_rel + 3;
            continue;
        }

        // Closing tag `</...>` or declaration `<!...>`
        if bytes.get(pos + 1).is_some_and(|b| matches!(b, b'/' | b'!')) {
            let tag_end = find_html_tag_end_mode(rest, pos + 2, tag_mode)?;
            if kind == "vue" && bytes.get(pos + 1) == Some(&b'/') {
                let close_name = rest[pos + 2..tag_end]
                    .split(|c: char| c.is_ascii_whitespace() || c == '/')
                    .next()
                    .unwrap_or("");
                if close_name.eq_ignore_ascii_case("template") {
                    vue_template_depth = vue_template_depth.saturating_sub(1);
                }
            } else if kind == "svelte" {
                let close_name = rest[pos + 2..tag_end]
                    .split(|c: char| c.is_ascii_whitespace() || c == '/')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if let Some(idx) = svelte_open_tags.iter().rposition(|t| t == &close_name) {
                    svelte_open_tags.truncate(idx);
                }
            }
            markup.push_str(&rest[pos..=tag_end]);
            pos = tag_end + 1;
            continue;
        }

        // Opening tag `<tagName ...>`
        if bytes
            .get(pos + 1)
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            let tag_end = find_html_tag_end_mode(rest, pos + 1, tag_mode)?;
            let tag_body = &rest[pos + 1..tag_end];
            let name_end = tag_body
                .find(|c: char| c.is_ascii_whitespace() || c == '/')
                .unwrap_or(tag_body.len());
            let tag_name = &tag_body[..name_end];
            // Capitalized `<Script>` / `<Style>` are component tags (not native HTML raw-text
            // `<script>` / `<style>` elements) in Astro, Svelte, and inside Vue `<template>`.
            let is_script = if kind == "vue" && vue_template_depth == 0 {
                tag_name.eq_ignore_ascii_case("script")
            } else {
                tag_name == "script"
            };
            let is_style = if kind == "vue" && vue_template_depth == 0 {
                tag_name.eq_ignore_ascii_case("style")
            } else {
                tag_name == "style"
            };

            if !is_script && !is_style {
                let self_closing = tag_body.trim_end().ends_with('/') || is_html_void_tag(tag_name);
                if kind == "vue" {
                    if tag_name.eq_ignore_ascii_case("template") {
                        if !self_closing {
                            vue_template_depth += 1;
                        }
                    } else if vue_template_depth == 0 {
                        // Top-level Vue SFC custom block (e.g. `<guard>`, `<route>`, `<docs>`,
                        // `<i18n>`): Vue emits custom blocks as plugin-transformed imports
                        // (`?vue&type=<tag>`). Candidate-imported `.vue` files fail closed on ALL
                        // custom blocks; unrelated workspace `.vue` files fail closed on unknown
                        // tags / `src=`, audit JS/TS custom blocks, and allow only validated
                        // non-executable `<docs>`/`<i18n>` blocks.
                        if reject_vue_custom_blocks {
                            return Err(());
                        }
                        let open_attrs = &lower[pos + 1 + name_end..tag_end];
                        if html_attrs_has_name_mode(open_attrs, "src", SfcTagMode::Plain) {
                            return Err(());
                        }
                        let body = if self_closing {
                            pos = tag_end + 1;
                            ""
                        } else {
                            let close_kw = format!("</{}", tag_name.to_ascii_lowercase());
                            let (body_end, close_gt) =
                                find_html_end_tag(&lower, tag_end + 1, &close_kw)?;
                            let b = &rest[tag_end + 1..body_end];
                            pos = close_gt + 1;
                            b
                        };
                        let lang = html_attr_value(open_attrs, "lang")
                            .map(|s| s.trim().to_ascii_lowercase());
                        let is_js_ts_lang = matches!(
                            lang.as_deref(),
                            Some("js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx")
                        );
                        if is_js_ts_lang {
                            let vname = match lang.as_deref() {
                                Some("tsx") => "sfc_custom.tsx",
                                Some("jsx") => "sfc_custom.jsx",
                                Some("js" | "mjs" | "cjs") => "sfc_custom.js",
                                _ => "sfc_custom.ts",
                            };
                            if !body.trim().is_empty() {
                                blocks.push((body.to_string(), vname));
                            }
                            continue;
                        }
                        let lower_tag = tag_name.to_ascii_lowercase();
                        match lower_tag.as_str() {
                            "i18n" => {
                                let trimmed_body = body.trim();
                                match lang.as_deref() {
                                    None | Some("json") => {
                                        if !trimmed_body.is_empty()
                                            && serde_json::from_str::<serde_json::Value>(
                                                trimmed_body,
                                            )
                                            .is_err()
                                        {
                                            return Err(());
                                        }
                                    }
                                    Some("yaml" | "yml" | "json5" | "toml") => {
                                        if !trimmed_body.is_empty() {
                                            let allocator = Allocator::default();
                                            if parse_js_ts(
                                                &allocator,
                                                trimmed_body,
                                                Some(Path::new("sfc_custom.ts")),
                                            )
                                            .is_ok()
                                            {
                                                blocks.push((
                                                    trimmed_body.to_string(),
                                                    "sfc_custom.ts",
                                                ));
                                            }
                                        }
                                    }
                                    _ => return Err(()),
                                }
                            }
                            "docs" => {
                                let trimmed_body = body.trim();
                                if !matches!(
                                    lang.as_deref(),
                                    None | Some("md" | "markdown" | "txt" | "text" | "html")
                                ) {
                                    return Err(());
                                }
                                if !trimmed_body.is_empty() {
                                    let allocator = Allocator::default();
                                    if parse_js_ts(
                                        &allocator,
                                        trimmed_body,
                                        Some(Path::new("sfc_custom.ts")),
                                    )
                                    .is_ok()
                                    {
                                        blocks.push((trimmed_body.to_string(), "sfc_custom.ts"));
                                    }
                                }
                            }
                            _ => return Err(()),
                        }
                        continue;
                    }
                }
                // Preserve HTML5 RCDATA (`<textarea>`, `<title>`) and Astro raw/no-expr bodies
                // (`is:raw`, `<iframe>`, `<noembed>`, `<noframes>`, `<xmp>`, `<plaintext>`)
                // intact during Pass 1 so literal `<script>` text inside them is never extracted
                // as an executable script, while Pass 2 still audits their opening-tag attributes
                // and (for `<textarea>`/`<title>`) any `{...}` / `{{...}}` template expressions.
                if !self_closing {
                    if kind == "astro" && tag_name == "plaintext" {
                        markup.push_str(&rest[pos..]);
                        break;
                    }
                    let preserve_verbatim = is_astro_rcdata_expr_tag(tag_name)
                        || (kind == "astro"
                            && (is_astro_raw_no_expr_tag(tag_name)
                                || html_attrs_has_name_mode(
                                    &lower[pos + 1 + name_end..tag_end],
                                    "is:raw",
                                    tag_mode,
                                )));
                    if preserve_verbatim {
                        let close_kw = format!("</{}", tag_name.to_ascii_lowercase());
                        let (_, close_gt) = find_html_end_tag(&lower, tag_end + 1, &close_kw)?;
                        markup.push_str(&rest[pos..=close_gt]);
                        pos = close_gt + 1;
                        continue;
                    }
                }
                if kind == "svelte" && !self_closing {
                    svelte_open_tags.push(tag_name.to_ascii_lowercase());
                }
                markup.push_str(&rest[pos..=tag_end]);
                pos = tag_end + 1;
                continue;
            }

            let raw_open_attrs = &rest[pos + 1 + name_end..tag_end];
            let open_attrs = &lower[pos + 1 + name_end..tag_end];
            if html_attrs_has_name_mode(open_attrs, "src", tag_mode) {
                return Err(());
            }
            // Audit opening-tag expressions/directives (e.g. Astro `<script define:vars={...}>`
            // and `<style define:vars={...}>`, Svelte `{...}` attrs, Vue directives, DOM events)
            // BEFORE stripping the `<script>` / `<style>` tag.
            if kind == "vue" {
                extract_tag_directive_attrs(
                    raw_open_attrs,
                    true,
                    true,
                    SfcTagMode::Plain,
                    &mut template_blocks,
                )?;
            } else {
                extract_tag_directive_attrs(
                    raw_open_attrs,
                    false,
                    true,
                    tag_mode,
                    &mut template_blocks,
                )?;
                extract_brace_tag_attr_exprs(raw_open_attrs, kind, &mut template_blocks)?;
            }
            if open_attrs.trim_end().ends_with('/') {
                pos = tag_end + 1;
                continue;
            }
            let body_start = tag_end + 1;
            let close_kw = if is_script { "</script" } else { "</style" };
            let (body_end, close_gt) = find_html_end_tag(&lower, body_start, close_kw)?;
            // Vue compiles every top-level `<script>` block as an ES module regardless of HTML
            // `type="..."`. Svelte compiles root-level `<script>` blocks as component modules,
            // whereas nested `<script>` elements (e.g. `<svelte:head><script type="application/ld+json">`)
            // and Astro `<script>` elements follow browser data-MIME classification.
            let is_svelte_nested = kind == "svelte" && !svelte_open_tags.is_empty();
            let is_non_exec_data_script = (kind == "astro" || is_svelte_nested)
                && script_type_is_non_executable_data(open_attrs);
            if is_script && !is_non_exec_data_script {
                let virtual_name = match kind {
                    "svelte" if !is_svelte_nested => {
                        if open_attrs.contains("tsx") {
                            "svelte_sfc.tsx"
                        } else if open_attrs.contains("jsx") {
                            "svelte_sfc.jsx"
                        } else if open_attrs.contains("ts") {
                            "svelte_sfc.ts"
                        } else {
                            "svelte_sfc.js"
                        }
                    }
                    "vue" => {
                        if open_attrs.contains("tsx") {
                            "vue_sfc.tsx"
                        } else if open_attrs.contains("jsx") {
                            "vue_sfc.jsx"
                        } else if open_attrs.contains("ts") {
                            "vue_sfc.ts"
                        } else {
                            "vue_sfc.js"
                        }
                    }
                    _ => {
                        if open_attrs.contains("tsx") {
                            "sfc.tsx"
                        } else if open_attrs.contains("jsx") {
                            "sfc.jsx"
                        } else if open_attrs.contains("ts") {
                            "sfc.ts"
                        } else {
                            "sfc.js"
                        }
                    }
                };
                let script_body = rest[body_start..body_end].to_string();
                match kind {
                    "vue" => {
                        if html_attrs_has_name(open_attrs, "setup") {
                            setup_scripts.push((script_body, virtual_name));
                        } else {
                            blocks.push((script_body.clone(), virtual_name));
                            module_scripts.push((script_body, virtual_name));
                        }
                    }
                    "svelte" if !is_svelte_nested => {
                        let is_module = html_attrs_has_name(open_attrs, "module")
                            || html_attr_value(open_attrs, "context")
                                .is_some_and(|v| v.trim().eq_ignore_ascii_case("module"));
                        if is_module {
                            blocks.push((script_body.clone(), virtual_name));
                            module_scripts.push((script_body, virtual_name));
                        } else {
                            setup_scripts.push((script_body, virtual_name));
                        }
                    }
                    _ => {
                        let audited_script = if kind == "astro" {
                            rewrite_astro_define_vars_script(
                                &script_body,
                                raw_open_attrs,
                                virtual_name,
                            )
                        } else {
                            script_body
                        };
                        blocks.push((audited_script, virtual_name));
                    }
                }
            } else if is_style && kind == "vue" {
                let style_lang = html_attr_value(open_attrs, "lang").unwrap_or("").trim();
                let allow_line_comments = matches!(
                    style_lang,
                    "scss" | "sass" | "less" | "stylus" | "styl" | "postcss"
                );
                extract_vue_style_v_bind_blocks(
                    &rest[body_start..body_end],
                    allow_line_comments,
                    &mut template_blocks,
                )?;
            }
            pos = close_gt + 1;
            continue;
        }

        // Stray literal `<` in text
        markup.push('<');
        pos += 1;
    }

    // 2. Extract executable template expressions and directive/event attributes.
    match kind {
        "vue" => extract_vue_template_blocks(&markup, &mut template_blocks)?,
        "svelte" | "astro" => extract_brace_template_blocks(&markup, kind, &mut template_blocks)?,
        _ => return Err(()),
    }

    // 3. Build a merged lexical-scope view across `<script>` + `<script setup>` / `<script module>`
    //    + template expressions so component-local bindings (e.g. `const parent = 'hello'` or
    //    `import { expect as e }`) remain in scope when auditing instance scripts and template
    //    expressions. Only emit standalone setup/instance scripts when no enclosing `<script>` /
    //    `<script module>` block exists, so module-level bindings remain visible inside instance scripts.
    if module_scripts.is_empty() {
        for (script_body, virtual_name) in &setup_scripts {
            if kind == "svelte" {
                let rewritten =
                    rewrite_svelte_instance_script_standalone(script_body, virtual_name);
                blocks.push((rewritten, *virtual_name));
            } else {
                blocks.push((script_body.clone(), *virtual_name));
            }
        }
    }
    if let Some(merged) =
        build_merged_sfc_scope(&module_scripts, &setup_scripts, &template_blocks, kind)?
    {
        blocks.push(merged);
    } else {
        blocks.extend(template_blocks);
    }

    Ok(blocks)
}

fn split_sfc_script_for_merge(
    src: &str,
    vname: &'static str,
    hoisted_imports: &mut Vec<String>,
    seen_imports: &mut HashSet<String>,
    body_stmts: &mut Vec<String>,
    omit_svelte_uninit_props: bool,
) -> Result<(), ()> {
    let allocator = Allocator::default();
    let parsed = parse_js_ts(&allocator, src, Some(Path::new(vname)))?;
    // Preserve any JSX pragma comments (`@jsx`, `@jsxFrag`, `@jsxImportSource`) in the merged
    // scope so pragma-based bypasses inside `<script setup>` / Svelte instance scripts are still
    // audited when the script is merged with its enclosing module script.
    for comment in &parsed.program.comments {
        let s = comment.span;
        let text = src[s.start as usize..s.end as usize].trim();
        if text.contains("@jsx") && seen_imports.insert(text.to_string()) {
            hoisted_imports.push(text.to_string());
        }
    }
    for stmt in &parsed.program.body {
        if omit_svelte_uninit_props
            && let Some((_, remaining_stmt)) = split_svelte_export_let_props(stmt, src)
        {
            if let Some(rem) = remaining_stmt {
                body_stmts.push(rem);
            }
            continue;
        }
        match stmt {
            Statement::ImportDeclaration(imp) => {
                let s = imp.span;
                let text = src[s.start as usize..s.end as usize].trim().to_string();
                if seen_imports.insert(text.clone()) {
                    hoisted_imports.push(text);
                }
            }
            Statement::TSImportEqualsDeclaration(imp) => {
                let s = imp.span;
                let text = src[s.start as usize..s.end as usize].trim().to_string();
                if seen_imports.insert(text.clone()) {
                    hoisted_imports.push(text);
                }
            }
            Statement::ExportDeclaration(exp) => {
                let s = exp.declaration.span();
                let text = src[s.start as usize..s.end as usize].trim().to_string();
                if exp.declaration.declare() {
                    if seen_imports.insert(text.clone()) {
                        hoisted_imports.push(text);
                    }
                } else {
                    body_stmts.push(text);
                }
            }
            Statement::ExportNamedDeclaration(_) => {}
            Statement::ExportFromDeclaration(_) | Statement::ExportAllDeclaration(_) => {
                let s = stmt.span();
                let text = src[s.start as usize..s.end as usize].trim().to_string();
                if seen_imports.insert(text.clone()) {
                    hoisted_imports.push(text);
                }
            }
            Statement::ExportDefaultDeclaration(exp) => match &exp.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    let text = src[f.span.start as usize..f.span.end as usize].trim();
                    if f.id.is_some() {
                        body_stmts.push(text.to_string());
                    } else {
                        body_stmts.push(format!("void ({text});"));
                    }
                }
                ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                    let text = src[c.span.start as usize..c.span.end as usize].trim();
                    if c.id.is_some() {
                        body_stmts.push(text.to_string());
                    } else {
                        body_stmts.push(format!("void ({text});"));
                    }
                }
                ExportDefaultDeclarationKind::TSInterfaceDeclaration(iface) => {
                    body_stmts.push(
                        src[iface.span.start as usize..iface.span.end as usize]
                            .trim()
                            .to_string(),
                    );
                }
                other => {
                    let s = other.span();
                    let text = src[s.start as usize..s.end as usize].trim();
                    body_stmts.push(format!("void ({text});"));
                }
            },
            other => {
                let s = other.span();
                let text = src[s.start as usize..s.end as usize].trim().to_string();
                if other.is_declaration() && text.starts_with("declare ") {
                    if seen_imports.insert(text.clone()) {
                        hoisted_imports.push(text);
                    }
                } else {
                    body_stmts.push(text);
                }
            }
        }
    }
    Ok(())
}

fn collect_binding_pattern_names(pat: &BindingPattern<'_>, out: &mut HashSet<String>) {
    match pat {
        BindingPattern::BindingIdentifier(id) => {
            out.insert(id.name.as_str().to_string());
        }
        BindingPattern::ObjectPattern(obj) => {
            for prop in &obj.properties {
                collect_binding_pattern_names(&prop.value, out);
            }
            if let Some(rest) = &obj.rest {
                collect_binding_pattern_names(&rest.argument, out);
            }
        }
        BindingPattern::ArrayPattern(arr) => {
            for elem in arr.elements.iter().filter_map(|e| e.as_binding_pattern()) {
                collect_binding_pattern_names(elem, out);
            }
            if let Some(rest) = &arr.rest {
                collect_binding_pattern_names(&rest.argument, out);
            }
        }
        BindingPattern::AssignmentPattern(assign) => {
            collect_binding_pattern_names(&assign.left, out);
        }
    }
}

fn unwrap_ts_and_parens_ws<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    loop {
        match expr {
            Expression::ParenthesizedExpression(p) => expr = &p.expression,
            Expression::TSAsExpression(e) => expr = &e.expression,
            Expression::TSSatisfiesExpression(e) => expr = &e.expression,
            Expression::TSTypeAssertion(e) => expr = &e.expression,
            Expression::TSNonNullExpression(e) => expr = &e.expression,
            _ => return expr,
        }
    }
}

fn vue_prop_key_name(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
        PropertyKey::StringLiteral(s) => s.value.as_str().map(str::to_string),
        _ => None,
    }
}

fn vue_kebab_to_camel(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut upper_next = false;
    for ch in raw.chars() {
        if ch == '-' {
            upper_next = true;
        } else if upper_next {
            for up in ch.to_uppercase() {
                out.push(up);
            }
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_safe_vue_template_param_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first == '_' || first == '$' || first.is_alphabetic()) {
        return false;
    }
    if !chars.all(is_js_ident_continue) {
        return false;
    }
    !matches!(
        name,
        "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "debugger"
            | "default"
            | "delete"
            | "do"
            | "else"
            | "enum"
            | "export"
            | "extends"
            | "false"
            | "finally"
            | "for"
            | "function"
            | "if"
            | "import"
            | "in"
            | "instanceof"
            | "new"
            | "null"
            | "return"
            | "super"
            | "switch"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "typeof"
            | "var"
            | "void"
            | "while"
            | "with"
            | "yield"
            | "await"
            | "let"
            | "static"
            | "implements"
            | "interface"
            | "package"
            | "private"
            | "protected"
            | "public"
            | "arguments"
            | "eval"
            | "Function"
            | "globalThis"
            | "process"
            | "require"
            | "module"
            | "exports"
            | "Proxy"
            | "Reflect"
            | "Object"
            | "Error"
            | "expect"
            | "assert"
            | "vi"
            | "vitest"
            | "chai"
            | "test"
            | "it"
            | "describe"
            | "suite"
            | "beforeEach"
            | "afterEach"
            | "beforeAll"
            | "afterAll"
            | "onTestFailed"
            | "onTestFinished"
    )
}

#[derive(Default)]
struct VueBindingCollector {
    lexical_bindings: HashSet<String>,
    ts_type_members: HashMap<String, Vec<String>>,
    raw_instance_names: Vec<String>,
}

impl VueBindingCollector {
    fn push_raw_name(&mut self, name: &str) {
        self.raw_instance_names.push(name.to_string());
        if name.contains('-') {
            self.raw_instance_names.push(vue_kebab_to_camel(name));
        }
    }

    fn collect_object_keys(&mut self, obj: &ObjectExpression<'_>) {
        for prop in &obj.properties {
            let key = match prop {
                ObjectPropertyKind::ObjectProperty(p) => &p.key,
                ObjectPropertyKind::MethodProperty(m) => &m.key,
                ObjectPropertyKind::SpreadProperty(_) => continue,
            };
            if !key.is_computed()
                && let Some(name) = vue_prop_key_name(key)
            {
                self.push_raw_name(&name);
            }
        }
    }

    fn collect_string_array_or_object_keys(&mut self, expr: &Expression<'_>) {
        match unwrap_ts_and_parens_ws(expr) {
            Expression::ArrayExpression(arr) => {
                for elem in &arr.elements {
                    if let Some(el_expr) = elem.as_expression()
                        && let Expression::StringLiteral(s) = unwrap_ts_and_parens_ws(el_expr)
                        && let Some(sv) = s.value.as_str()
                    {
                        self.push_raw_name(sv);
                    }
                }
            }
            Expression::ObjectExpression(obj) => self.collect_object_keys(obj),
            _ => {}
        }
    }

    fn collect_returned_object_keys_from_stmt(&mut self, stmt: &Statement<'_>) {
        match stmt {
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument
                    && let Expression::ObjectExpression(obj) = unwrap_ts_and_parens_ws(arg)
                {
                    self.collect_object_keys(obj);
                }
            }
            Statement::BlockStatement(b) => {
                for s in &b.body {
                    self.collect_returned_object_keys_from_stmt(s);
                }
            }
            Statement::IfStatement(i) => {
                self.collect_returned_object_keys_from_stmt(&i.consequent);
                if let Some(alt) = &i.alternate {
                    self.collect_returned_object_keys_from_stmt(alt);
                }
            }
            Statement::TryStatement(t) => {
                for s in &t.block.body {
                    self.collect_returned_object_keys_from_stmt(s);
                }
                if let Some(h) = &t.handler {
                    for s in &h.body.body {
                        self.collect_returned_object_keys_from_stmt(s);
                    }
                }
                if let Some(f) = &t.finalizer {
                    for s in &f.body {
                        self.collect_returned_object_keys_from_stmt(s);
                    }
                }
            }
            _ => {}
        }
    }

    fn collect_returned_object_keys_from_fn_body(&mut self, body: &FunctionBody<'_>) {
        for s in &body.statements {
            self.collect_returned_object_keys_from_stmt(s);
        }
    }

    fn collect_returned_object_keys_from_expr(&mut self, expr: &Expression<'_>) {
        match unwrap_ts_and_parens_ws(expr) {
            Expression::FunctionExpression(f) => {
                if let Some(body) = &f.body {
                    self.collect_returned_object_keys_from_fn_body(body);
                }
            }
            Expression::ArrowFunctionExpression(a) => {
                if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &a.body {
                    self.collect_returned_object_keys_from_fn_body(body);
                } else if let Some(ret_expr) = a.body.as_expression()
                    && let Expression::ObjectExpression(obj) = unwrap_ts_and_parens_ws(ret_expr)
                {
                    self.collect_object_keys(obj);
                }
            }
            _ => {}
        }
    }

    fn collect_ts_signature_names(sigs: &[TSSignature<'_>], out: &mut Vec<String>) {
        for sig in sigs {
            match sig {
                TSSignature::TSPropertySignature(p) if !p.key.is_computed() => {
                    if let Some(name) = vue_prop_key_name(&p.key) {
                        out.push(name);
                    }
                }
                TSSignature::TSMethodSignature(m) if !m.key.is_computed() => {
                    if let Some(name) = vue_prop_key_name(&m.key) {
                        out.push(name);
                    }
                }
                _ => {}
            }
        }
    }

    fn collect_ts_type_names(&mut self, ty: &TSType<'_>, depth: usize) {
        if depth > 6 {
            return;
        }
        match ty {
            TSType::TSTypeLiteral(lit) => {
                let mut names = Vec::new();
                Self::collect_ts_signature_names(&lit.members, &mut names);
                for n in names {
                    self.push_raw_name(&n);
                }
            }
            TSType::TSParenthesizedType(p) => {
                self.collect_ts_type_names(&p.type_annotation, depth + 1)
            }
            TSType::TSIntersectionType(inter) => {
                for t in &inter.types {
                    self.collect_ts_type_names(t, depth + 1);
                }
            }
            TSType::TSTypeReference(tr) => {
                if let oxc_ast::ast::TSTypeName::IdentifierReference(id) = &tr.type_name
                    && let Some(members) = self.ts_type_members.get(id.name.as_str()).cloned()
                {
                    for m in members {
                        self.push_raw_name(&m);
                    }
                }
            }
            _ => {}
        }
    }

    fn collect_options_object(&mut self, obj: &ObjectExpression<'_>) {
        for prop in &obj.properties {
            match prop {
                ObjectPropertyKind::ObjectProperty(p) => {
                    if p.key.is_computed() {
                        continue;
                    }
                    let Some(key) = vue_prop_key_name(&p.key) else {
                        continue;
                    };
                    match key.as_str() {
                        "props" | "inject" => self.collect_string_array_or_object_keys(&p.value),
                        "computed" | "methods" => {
                            if let Expression::ObjectExpression(inner) =
                                unwrap_ts_and_parens_ws(&p.value)
                            {
                                self.collect_object_keys(inner);
                            }
                        }
                        "data" | "setup" => self.collect_returned_object_keys_from_expr(&p.value),
                        _ => {}
                    }
                }
                ObjectPropertyKind::MethodProperty(m) => {
                    if m.key.is_computed() {
                        continue;
                    }
                    let Some(key) = vue_prop_key_name(&m.key) else {
                        continue;
                    };
                    if matches!(key.as_str(), "data" | "setup")
                        && let Some(body) = &m.value.body
                    {
                        self.collect_returned_object_keys_from_fn_body(body);
                    }
                }
                ObjectPropertyKind::SpreadProperty(_) => {}
            }
        }
    }

    fn collect_options_expr<'a>(
        &mut self,
        expr: &'a Expression<'a>,
        local_inits: &HashMap<String, &'a Expression<'a>>,
        depth: usize,
    ) {
        if depth > 4 {
            return;
        }
        match unwrap_ts_and_parens_ws(expr) {
            Expression::ObjectExpression(obj) => self.collect_options_object(obj),
            Expression::CallExpression(call) => {
                let is_wrapper = match unwrap_ts_and_parens_ws(&call.callee) {
                    Expression::Identifier(id) => {
                        matches!(id.name.as_str(), "defineComponent" | "defineAsyncComponent")
                    }
                    Expression::StaticMemberExpression(m) => {
                        matches!(m.property.name.as_str(), "extend" | "freeze")
                    }
                    _ => false,
                };
                if is_wrapper
                    && let Some(arg0) = call.arguments.first().and_then(|a| a.as_expression())
                {
                    self.collect_options_expr(arg0, local_inits, depth + 1);
                }
            }
            Expression::Identifier(id) => {
                if let Some(init) = local_inits.get(id.name.as_str()) {
                    self.collect_options_expr(init, local_inits, depth + 1);
                }
            }
            _ => {}
        }
    }

    fn collect_setup_macro_expr(&mut self, expr: &Expression<'_>, depth: usize) {
        if depth > 4 {
            return;
        }
        let Expression::CallExpression(call) = unwrap_ts_and_parens_ws(expr) else {
            return;
        };
        let Expression::Identifier(callee) = unwrap_ts_and_parens_ws(&call.callee) else {
            return;
        };
        match callee.name.as_str() {
            "defineProps" => {
                if let Some(arg0) = call.arguments.first().and_then(|a| a.as_expression()) {
                    self.collect_string_array_or_object_keys(arg0);
                }
                if let Some(type_args) = &call.type_arguments
                    && let Some(first_ty) = type_args.params.first()
                {
                    self.collect_ts_type_names(first_ty, 0);
                }
            }
            "withDefaults" => {
                if let Some(arg0) = call.arguments.first().and_then(|a| a.as_expression()) {
                    self.collect_setup_macro_expr(arg0, depth + 1);
                }
                if let Some(arg1) = call.arguments.get(1).and_then(|a| a.as_expression())
                    && let Expression::ObjectExpression(obj) = unwrap_ts_and_parens_ws(arg1)
                {
                    self.collect_object_keys(obj);
                }
            }
            "defineModel" => {
                if let Some(arg0) = call.arguments.first().and_then(|a| a.as_expression())
                    && let Expression::StringLiteral(s) = unwrap_ts_and_parens_ws(arg0)
                    && let Some(sv) = s.value.as_str()
                {
                    self.push_raw_name(sv);
                } else {
                    self.push_raw_name("modelValue");
                }
            }
            _ => {}
        }
    }

    fn collect_ts_decl_members_from_type(
        ty: &TSType<'_>,
        existing: &HashMap<String, Vec<String>>,
        out: &mut Vec<String>,
        depth: usize,
    ) {
        if depth > 6 {
            return;
        }
        match ty {
            TSType::TSTypeLiteral(lit) => Self::collect_ts_signature_names(&lit.members, out),
            TSType::TSParenthesizedType(p) => Self::collect_ts_decl_members_from_type(
                &p.type_annotation,
                existing,
                out,
                depth + 1,
            ),
            TSType::TSIntersectionType(inter) => {
                for t in &inter.types {
                    Self::collect_ts_decl_members_from_type(t, existing, out, depth + 1);
                }
            }
            TSType::TSTypeReference(tr) => {
                if let oxc_ast::ast::TSTypeName::IdentifierReference(id) = &tr.type_name
                    && let Some(members) = existing.get(id.name.as_str())
                {
                    out.extend(members.iter().cloned());
                }
            }
            _ => {}
        }
    }

    fn record_ts_decl(&mut self, decl: &Declaration<'_>) {
        match decl {
            Declaration::TSInterfaceDeclaration(iface) => {
                let mut names = Vec::new();
                for heritage in &iface.extends {
                    if let oxc_ast::ast::TSTypeName::IdentifierReference(id) = &heritage.type_name
                        && let Some(base_members) = self.ts_type_members.get(id.name.as_str())
                    {
                        names.extend(base_members.iter().cloned());
                    }
                }
                Self::collect_ts_signature_names(&iface.body.body, &mut names);
                if !names.is_empty() {
                    self.ts_type_members
                        .entry(iface.id.name.as_str().to_string())
                        .or_default()
                        .extend(names);
                }
            }
            Declaration::TSTypeAliasDeclaration(alias) => {
                let mut names = Vec::new();
                Self::collect_ts_decl_members_from_type(
                    &alias.type_annotation,
                    &self.ts_type_members,
                    &mut names,
                    0,
                );
                if !names.is_empty() {
                    self.ts_type_members
                        .entry(alias.id.name.as_str().to_string())
                        .or_default()
                        .extend(names);
                }
            }
            _ => {}
        }
    }

    fn record_lexical_decl(&mut self, decl: &Declaration<'_>) {
        match decl {
            Declaration::VariableDeclaration(vd) => {
                for d in &vd.declarations {
                    collect_binding_pattern_names(&d.id, &mut self.lexical_bindings);
                }
            }
            Declaration::FunctionDeclaration(f) => {
                if let Some(id) = &f.id {
                    self.lexical_bindings.insert(id.name.as_str().to_string());
                }
            }
            Declaration::ClassDeclaration(c) => {
                if let Some(id) = &c.id {
                    self.lexical_bindings.insert(id.name.as_str().to_string());
                }
            }
            _ => {}
        }
    }

    fn scan_script_types_and_lexicals(&mut self, program: &oxc_ast::ast::Program<'_>) {
        for stmt in &program.body {
            match stmt {
                Statement::ImportDeclaration(imp) => {
                    if let Some(specs) = &imp.specifiers {
                        for sp in specs {
                            self.lexical_bindings
                                .insert(sp.local().name.as_str().to_string());
                        }
                    }
                }
                Statement::ExportDeclaration(exp) => {
                    self.record_ts_decl(&exp.declaration);
                    self.record_lexical_decl(&exp.declaration);
                }
                Statement::ExportDefaultDeclaration(exp) => match &exp.declaration {
                    ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                        if let Some(id) = &f.id {
                            self.lexical_bindings.insert(id.name.as_str().to_string());
                        }
                    }
                    ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                        if let Some(id) = &c.id {
                            self.lexical_bindings.insert(id.name.as_str().to_string());
                        }
                    }
                    ExportDefaultDeclarationKind::TSInterfaceDeclaration(iface) => {
                        let mut names = Vec::new();
                        Self::collect_ts_signature_names(&iface.body.body, &mut names);
                        if !names.is_empty() {
                            self.ts_type_members
                                .entry(iface.id.name.as_str().to_string())
                                .or_default()
                                .extend(names);
                        }
                    }
                    _ => {}
                },
                Statement::VariableDeclaration(_)
                | Statement::FunctionDeclaration(_)
                | Statement::ClassDeclaration(_)
                | Statement::TSInterfaceDeclaration(_)
                | Statement::TSTypeAliasDeclaration(_) => {
                    if let Some(decl) = stmt.as_declaration() {
                        self.record_ts_decl(decl);
                        self.record_lexical_decl(decl);
                    }
                }
                _ => {}
            }
        }
    }

    fn scan_script_vue_bindings(&mut self, program: &oxc_ast::ast::Program<'_>, is_setup: bool) {
        let mut local_inits: HashMap<String, &Expression<'_>> = HashMap::new();
        for stmt in &program.body {
            let vd = match stmt {
                Statement::VariableDeclaration(vd) => Some(vd.as_ref()),
                Statement::ExportDeclaration(exp) => match &exp.declaration {
                    Declaration::VariableDeclaration(vd) => Some(vd.as_ref()),
                    _ => None,
                },
                _ => None,
            };
            if let Some(vd) = vd {
                for d in &vd.declarations {
                    if let Some(init) = &d.init {
                        if let BindingPattern::BindingIdentifier(id) = &d.id {
                            local_inits.insert(id.name.as_str().to_string(), init);
                        }
                        if is_setup {
                            self.collect_setup_macro_expr(init, 0);
                        }
                    }
                }
            }
            if is_setup && let Statement::ExpressionStatement(es) = stmt {
                self.collect_setup_macro_expr(&es.expression, 0);
            }
            if let Statement::ExportDefaultDeclaration(exp) = stmt
                && let Some(expr) = exp.declaration.as_expression()
            {
                self.collect_options_expr(expr, &local_inits, 0);
            }
        }
    }

    fn finalize_params(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut params = Vec::new();
        for name in &self.raw_instance_names {
            if !self.lexical_bindings.contains(name)
                && is_safe_vue_template_param_ident(name)
                && seen.insert(name.clone())
            {
                params.push(name.clone());
            }
        }
        params
    }
}

fn collect_assignment_target_ident_names(target: &AssignmentTarget<'_>, out: &mut Vec<String>) {
    match target {
        AssignmentTarget::AssignmentTargetIdentifier(id) => {
            out.push(id.name.as_str().to_string());
        }
        AssignmentTarget::ArrayAssignmentTarget(arr) => {
            for elem in arr
                .elements
                .iter()
                .filter_map(|e| e.as_assignment_target_maybe_default())
            {
                match elem {
                    AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(d) => {
                        collect_assignment_target_ident_names(&d.binding, out);
                    }
                    other => {
                        if let Some(at) = other.as_assignment_target() {
                            collect_assignment_target_ident_names(at, out);
                        }
                    }
                }
            }
            if let Some(rest) = &arr.rest {
                collect_assignment_target_ident_names(&rest.target, out);
            }
        }
        AssignmentTarget::ObjectAssignmentTarget(obj) => {
            for prop in &obj.properties {
                match prop {
                    AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(p) => {
                        out.push(p.binding.name.as_str().to_string());
                    }
                    AssignmentTargetProperty::AssignmentTargetPropertyProperty(p) => {
                        match &p.binding {
                            AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(d) => {
                                collect_assignment_target_ident_names(&d.binding, out);
                            }
                            other => {
                                if let Some(at) = other.as_assignment_target() {
                                    collect_assignment_target_ident_names(at, out);
                                }
                            }
                        }
                    }
                }
            }
            if let Some(rest) = &obj.rest {
                collect_assignment_target_ident_names(&rest.target, out);
            }
        }
        _ => {}
    }
}

/// Partitions a Svelte 4 `export let ...` prop declaration per declarator into:
/// - uninitialized safe identifier prop names (e.g. `window` in `export let window, count = 0;`)
/// - an optional rewritten `let ...;` statement preserving any initialized/other sibling declarators.
///
/// Returns `None` if `stmt` has no uninitialized safe prop declarators.
fn split_svelte_export_let_props(
    stmt: &Statement<'_>,
    src: &str,
) -> Option<(Vec<String>, Option<String>)> {
    let Statement::ExportDeclaration(exp) = stmt else {
        return None;
    };
    let Declaration::VariableDeclaration(vd) = &exp.declaration else {
        return None;
    };
    if vd.kind != VariableDeclarationKind::Let || vd.declarations.is_empty() {
        return None;
    }
    let mut uninit_names = Vec::new();
    let mut remaining_decls: Vec<&str> = Vec::new();
    for d in &vd.declarations {
        if d.init.is_none()
            && let BindingPattern::BindingIdentifier(id) = &d.id
            && is_safe_vue_template_param_ident(id.name.as_str())
        {
            uninit_names.push(id.name.as_str().to_string());
        } else {
            let s = d.span();
            remaining_decls.push(src[s.start as usize..s.end as usize].trim());
        }
    }
    if uninit_names.is_empty() {
        return None;
    }
    let remaining_stmt = if remaining_decls.is_empty() {
        None
    } else {
        Some(format!("let {};", remaining_decls.join(", ")))
    };
    Some((uninit_names, remaining_stmt))
}

fn collect_svelte_implicit_instance_params(
    program: &oxc_ast::ast::Program<'_>,
    src: &str,
    outer_lexicals: &HashSet<String>,
) -> Vec<String> {
    let mut lexicals = outer_lexicals.clone();
    let mut raw_names: Vec<String> = Vec::new();

    for stmt in &program.body {
        if let Some((prop_names, _)) = split_svelte_export_let_props(stmt, src) {
            raw_names.extend(prop_names);
            if let Statement::ExportDeclaration(exp) = stmt
                && let Declaration::VariableDeclaration(vd) = &exp.declaration
            {
                for d in &vd.declarations {
                    if d.init.is_some()
                        || !matches!(&d.id, BindingPattern::BindingIdentifier(id) if is_safe_vue_template_param_ident(id.name.as_str()))
                    {
                        collect_binding_pattern_names(&d.id, &mut lexicals);
                    }
                }
            }
            continue;
        }
        match stmt {
            Statement::ImportDeclaration(imp) => {
                if let Some(specs) = &imp.specifiers {
                    for sp in specs {
                        lexicals.insert(sp.local().name.as_str().to_string());
                    }
                }
            }
            Statement::ExportDeclaration(exp) => match &exp.declaration {
                Declaration::VariableDeclaration(vd) => {
                    for d in &vd.declarations {
                        collect_binding_pattern_names(&d.id, &mut lexicals);
                    }
                }
                Declaration::FunctionDeclaration(f) => {
                    if let Some(id) = &f.id {
                        lexicals.insert(id.name.as_str().to_string());
                    }
                }
                Declaration::ClassDeclaration(c) => {
                    if let Some(id) = &c.id {
                        lexicals.insert(id.name.as_str().to_string());
                    }
                }
                _ => {}
            },
            Statement::VariableDeclaration(vd) => {
                for d in &vd.declarations {
                    collect_binding_pattern_names(&d.id, &mut lexicals);
                }
            }
            Statement::FunctionDeclaration(f) => {
                if let Some(id) = &f.id {
                    lexicals.insert(id.name.as_str().to_string());
                }
            }
            Statement::ClassDeclaration(c) => {
                if let Some(id) = &c.id {
                    lexicals.insert(id.name.as_str().to_string());
                }
            }
            Statement::LabeledStatement(ls) if ls.label.name.as_str() == "$" => {
                if let Statement::ExpressionStatement(es) = &ls.body
                    && let Expression::AssignmentExpression(assign) =
                        unwrap_ts_and_parens_ws(&es.expression)
                {
                    collect_assignment_target_ident_names(&assign.left, &mut raw_names);
                }
            }
            _ => {}
        }
    }

    let mut seen = HashSet::new();
    let mut params = Vec::new();
    for name in raw_names {
        if !lexicals.contains(&name)
            && is_safe_vue_template_param_ident(&name)
            && seen.insert(name.clone())
        {
            params.push(name);
        }
    }
    params
}

/// Models Svelte implicit reactive assignment declarations (`$: parent = value;`) and
/// uninitialized Svelte 4 props (`export let parent;`) for standalone script auditing by
/// wrapping non-module-header statements in an arrow parameter scope so bindings remain
/// component-local while still undergoing DOM-global taint confinement.
fn rewrite_svelte_instance_script_standalone(src: &str, vname: &'static str) -> String {
    let allocator = Allocator::default();
    let Ok(parsed) = parse_js_ts(&allocator, src, Some(Path::new(vname))) else {
        return src.to_string();
    };
    let params = collect_svelte_implicit_instance_params(&parsed.program, src, &HashSet::new());
    if params.is_empty() {
        return src.to_string();
    }
    let mut top_level: Vec<&str> = Vec::new();
    let mut body: Vec<String> = Vec::new();
    for stmt in &parsed.program.body {
        if let Some((_, remaining_stmt)) = split_svelte_export_let_props(stmt, src) {
            if let Some(rem) = remaining_stmt {
                body.push(rem);
            }
            continue;
        }
        match stmt {
            Statement::ImportDeclaration(_) | Statement::TSImportEqualsDeclaration(_) => {
                let s = stmt.span();
                top_level.push(src[s.start as usize..s.end as usize].trim());
            }
            Statement::ExportDeclaration(exp) => {
                let s = exp.declaration.span();
                let text = src[s.start as usize..s.end as usize].trim();
                if exp.declaration.declare() {
                    top_level.push(text);
                } else {
                    body.push(text.to_string());
                }
            }
            Statement::ExportNamedDeclaration(_) => {
                // Local `export { foo }` re-export lists reference instance bindings moved into
                // the synthetic scope; omit them here just like `split_sfc_script_for_merge`.
            }
            Statement::ExportFromDeclaration(_) | Statement::ExportAllDeclaration(_) => {
                let s = stmt.span();
                top_level.push(src[s.start as usize..s.end as usize].trim());
            }
            Statement::ExportDefaultDeclaration(exp) => {
                let s = exp.declaration.span();
                body.push(src[s.start as usize..s.end as usize].trim().to_string());
            }
            other => {
                let s = other.span();
                let text = src[s.start as usize..s.end as usize].trim();
                if other.is_declaration() && text.starts_with("declare ") {
                    top_level.push(text);
                } else {
                    body.push(text.to_string());
                }
            }
        }
    }
    let mut out = String::new();
    for s in top_level {
        out.push_str(s);
        out.push('\n');
    }
    out.push_str("((");
    out.push_str(&params.join(", "));
    out.push_str(") => {\n");
    for s in &body {
        out.push_str(s);
        out.push_str("\n;\n");
    }
    out.push_str("})(undefined);\n");
    out
}

fn build_merged_sfc_scope(
    module_scripts: &[(String, &'static str)],
    setup_scripts: &[(String, &'static str)],
    template_blocks: &[(String, &'static str)],
    kind: &str,
) -> Result<Option<(String, &'static str)>, ()> {
    let is_vue = kind == "vue";
    let is_svelte = kind == "svelte";
    let total_scripts = module_scripts.len() + setup_scripts.len();
    // Need at least two scope-sharing blocks (scripts and/or template blocks) to warrant merging.
    if (total_scripts == 0 && template_blocks.len() <= 1)
        || (total_scripts == 1 && template_blocks.is_empty())
    {
        return Ok(None);
    }

    let mut hoisted_imports: Vec<String> = Vec::new();
    let mut seen_imports: HashSet<String> = HashSet::new();
    let mut module_body: Vec<String> = Vec::new();
    let mut setup_body: Vec<String> = Vec::new();
    let mut uses_jsx = false;

    for (src, vname) in module_scripts {
        if vname.ends_with(".tsx") || vname.ends_with(".jsx") {
            uses_jsx = true;
        }
        split_sfc_script_for_merge(
            src,
            vname,
            &mut hoisted_imports,
            &mut seen_imports,
            &mut module_body,
            false,
        )?;
    }
    for (src, vname) in setup_scripts {
        if vname.ends_with(".tsx") || vname.ends_with(".jsx") {
            uses_jsx = true;
        }
        split_sfc_script_for_merge(
            src,
            vname,
            &mut hoisted_imports,
            &mut seen_imports,
            &mut setup_body,
            is_svelte,
        )?;
    }

    let svelte_instance_params = if is_svelte && !setup_scripts.is_empty() {
        let mut module_lexicals = VueBindingCollector::default();
        for (src, vname) in module_scripts {
            let allocator = Allocator::default();
            if let Ok(parsed) = parse_js_ts(&allocator, src, Some(Path::new(vname))) {
                module_lexicals.scan_script_types_and_lexicals(&parsed.program);
            }
        }
        let mut seen = HashSet::new();
        let mut params = Vec::new();
        for (src, vname) in setup_scripts {
            let allocator = Allocator::default();
            if let Ok(parsed) = parse_js_ts(&allocator, src, Some(Path::new(vname))) {
                for p in collect_svelte_implicit_instance_params(
                    &parsed.program,
                    src,
                    &module_lexicals.lexical_bindings,
                ) {
                    if seen.insert(p.clone()) {
                        params.push(p);
                    }
                }
            }
        }
        params
    } else {
        Vec::new()
    };

    let vue_template_params = if is_vue && !template_blocks.is_empty() {
        let mut collector = VueBindingCollector::default();
        for (src, vname) in module_scripts.iter().chain(setup_scripts.iter()) {
            let allocator = Allocator::default();
            if let Ok(parsed) = parse_js_ts(&allocator, src, Some(Path::new(vname))) {
                collector.scan_script_types_and_lexicals(&parsed.program);
            }
        }
        for (src, vname) in module_scripts {
            let allocator = Allocator::default();
            if let Ok(parsed) = parse_js_ts(&allocator, src, Some(Path::new(vname))) {
                collector.scan_script_vue_bindings(&parsed.program, false);
            }
        }
        for (src, vname) in setup_scripts {
            let allocator = Allocator::default();
            if let Ok(parsed) = parse_js_ts(&allocator, src, Some(Path::new(vname))) {
                collector.scan_script_vue_bindings(&parsed.program, true);
            }
        }
        collector.finalize_params()
    } else {
        Vec::new()
    };

    let mut merged = String::new();
    for imp in &hoisted_imports {
        merged.push_str(imp);
        merged.push('\n');
    }
    for stmt in &module_body {
        merged.push_str(stmt);
        merged.push_str("\n;\n");
    }
    if !setup_body.is_empty() || !template_blocks.is_empty() {
        if !svelte_instance_params.is_empty() {
            merged.push_str("void (async (");
            merged.push_str(&svelte_instance_params.join(", "));
            merged.push_str(") => {\n");
        } else {
            merged.push_str("void (async () => {\n");
        }
        for stmt in &setup_body {
            merged.push_str(stmt);
            merged.push_str("\n;\n");
        }
        if !template_blocks.is_empty() {
            for (_, vname) in template_blocks {
                if vname.ends_with(".tsx") || vname.ends_with(".jsx") {
                    uses_jsx = true;
                }
            }
            if !vue_template_params.is_empty() {
                merged.push_str("((");
                merged.push_str(&vue_template_params.join(", "));
                merged.push_str(") => {\n");
            } else {
                merged.push_str("{\n");
            }
            for (tpl_src, _) in template_blocks {
                merged.push_str(tpl_src);
                merged.push_str("\n;\n");
            }
            if !vue_template_params.is_empty() {
                merged.push_str("})(undefined);\n");
            } else {
                merged.push_str("}\n");
            }
        }
        merged.push_str("});\n");
    }

    let vname = match (is_svelte, is_vue, uses_jsx) {
        (true, _, true) => "svelte_sfc_merged.tsx",
        (true, _, false) => "svelte_sfc_merged.ts",
        (_, true, true) => "vue_sfc_merged.tsx",
        (_, true, false) => "vue_sfc_merged.ts",
        (_, _, true) => "sfc_merged.tsx",
        (_, _, false) => "sfc_merged.ts",
    };
    Ok(Some((merged, vname)))
}

/// HTML5 ASCII whitespace (U+0009 TAB, U+000A LF, U+000C FF, U+000D CR, U+0020 SPACE).
/// Explicitly excludes U+000B (vertical tab), which HTML5/Vue/Svelte do NOT treat as tag whitespace.
fn is_html_whitespace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0C)
}

/// Finds a real HTML5 end tag (e.g. `</script>` / `</script >` / `</script\f>`) starting at
/// `from`, enforcing HTML5 tag-name boundary delimiters and whitespace-only padding before `>`
/// so substrings like `</scriptx>`, `</script\x0b>`, or `</script foo\n if (x > 0)` inside
/// comments or strings never terminate the raw-text element prematurely.
fn find_html_end_tag(lower: &str, from: usize, close_kw: &str) -> Result<(usize, usize), ()> {
    let bytes = lower.as_bytes();
    let mut scan = from;
    while scan < bytes.len() {
        let Some(rel) = lower[scan..].find(close_kw) else {
            return Err(());
        };
        let end_start = scan + rel;
        let mut after_kw = end_start + close_kw.len();
        while after_kw < bytes.len() && is_html_whitespace(bytes[after_kw]) {
            after_kw += 1;
        }
        if bytes.get(after_kw) != Some(&b'>') {
            scan = end_start + close_kw.len();
            continue;
        }
        return Ok((end_start, after_kw));
    }
    Err(())
}

fn script_type_is_non_executable_data(lower_attrs: &str) -> bool {
    let bytes = lower_attrs.as_bytes();
    let mut i = 0usize;
    let mut found_static_data_type = false;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        // Standalone `{...spread}` or `{type}` shorthand could supply/override `type` dynamically.
        if bytes[i] == b'{' {
            return false;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let attr_name = &lower_attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            if attr_name == "type" || attr_name == ":type" || attr_name.starts_with("v-bind") {
                return false;
            }
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return false;
        }

        let mut is_dynamic = false;
        let val: &str;
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let vstart = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            if i >= bytes.len() {
                return false;
            }
            val = &lower_attrs[vstart..i];
            i += 1;
        } else if bytes[i] == b'{' {
            let Ok(end) = find_matching_brace(lower_attrs, i + 1, false) else {
                return false;
            };
            is_dynamic = true;
            val = &lower_attrs[i..=end];
            i = end + 1;
        } else if bytes[i] == b'`' {
            let Ok(Some(end)) = skip_js_delimited_token(lower_attrs, i, false, false, 0) else {
                return false;
            };
            is_dynamic = true;
            val = &lower_attrs[i..end];
            i = end;
        } else {
            let vstart = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            val = &lower_attrs[vstart..i];
        }

        if attr_name == ":type" || attr_name == "v-bind:type" || attr_name == "v-bind" {
            return false;
        }
        if attr_name == "type" {
            if is_dynamic || val.contains('{') {
                return false;
            }
            // Per WHATWG HTML5 §4.12.1.1 & MIME Sniffing Standard, a `<script>` with a static
            // non-empty `type` only executes as JS when `type` is `"module"` or one of the 16
            // JavaScript MIME types (plus TS/JSX/Babel compiler MIME types). Every other static
            // type (`x-shader/x-fragment`, `application/geo+json`, `application/ld+json`,
            // `importmap`, `speculationrules`, `text/plain`, etc.) is a non-executable data block.
            let mime = val.split(';').next().unwrap_or("").trim();
            if mime.is_empty()
                || matches!(
                    mime,
                    "module"
                        | "application/ecmascript"
                        | "application/javascript"
                        | "application/x-ecmascript"
                        | "application/x-javascript"
                        | "text/ecmascript"
                        | "text/javascript"
                        | "text/javascript1.0"
                        | "text/javascript1.1"
                        | "text/javascript1.2"
                        | "text/javascript1.3"
                        | "text/javascript1.4"
                        | "text/javascript1.5"
                        | "text/jscript"
                        | "text/livescript"
                        | "text/x-ecmascript"
                        | "text/x-javascript"
                        | "text/typescript"
                        | "application/typescript"
                        | "text/jsx"
                        | "text/tsx"
                        | "text/babel"
                )
            {
                return false;
            }
            found_static_data_type = true;
        }
    }

    found_static_data_type
}

fn html_attr_value<'a>(lower_attrs: &'a str, name: &str) -> Option<&'a str> {
    let bytes = lower_attrs.as_bytes();
    let nb = name.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            i += 1;
            continue;
        }
        let at_boundary = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b'/';
        if at_boundary && bytes[i..].starts_with(nb) {
            let mut j = i + nb.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j >= bytes.len() {
                    return None;
                }
                if bytes[j] == b'"' || bytes[j] == b'\'' {
                    let q = bytes[j];
                    let vstart = j + 1;
                    let vend = lower_attrs[vstart..].find(q as char)? + vstart;
                    return Some(&lower_attrs[vstart..vend]);
                }
                // HTML5 unquoted attribute values run until ASCII whitespace (preserving `/` in
                // MIME types such as `<script type=application/json>`).
                let vstart = j;
                while j < bytes.len() && !bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                return Some(&lower_attrs[vstart..j]);
            }
        }
        if b == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                quote = Some(bytes[i]);
                i += 1;
            } else {
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
            }
            continue;
        }
        i += 1;
    }
    None
}

fn html_attrs_has_name(lower_attrs: &str, name: &str) -> bool {
    html_attrs_has_name_mode(lower_attrs, name, SfcTagMode::Plain)
}

fn html_attrs_has_name_mode(lower_attrs: &str, name: &str, mode: SfcTagMode) -> bool {
    let bytes = lower_attrs.as_bytes();
    let nb = name.as_bytes();
    let allow_jsx = mode == SfcTagMode::Astro;
    let svelte_quoted = mode == SfcTagMode::Svelte;
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if svelte_quoted
                && b == b'{'
                && let Ok(end) = find_matching_brace(lower_attrs, i + 1, false)
            {
                i = end + 1;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if mode != SfcTagMode::Plain
            && b == b'{'
            && let Ok(end) = find_matching_brace(lower_attrs, i + 1, allow_jsx)
        {
            i = end + 1;
            continue;
        }
        if allow_jsx
            && b == b'`'
            && let Ok(Some(end)) = skip_js_delimited_token(lower_attrs, i, false, true, 0)
        {
            i = end;
            continue;
        }
        let at_boundary = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b'/';
        if at_boundary && bytes[i..].starts_with(nb) {
            let after = i + nb.len();
            if after == bytes.len()
                || bytes[after].is_ascii_whitespace()
                || bytes[after] == b'='
                || bytes[after] == b'/'
            {
                return true;
            }
        }
        if b == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                quote = Some(bytes[i]);
                i += 1;
            } else if i < bytes.len()
                && mode != SfcTagMode::Plain
                && bytes[i] == b'{'
                && let Ok(end) = find_matching_brace(lower_attrs, i + 1, allow_jsx)
            {
                i = end + 1;
            } else if i < bytes.len()
                && allow_jsx
                && bytes[i] == b'`'
                && let Ok(Some(end)) = skip_js_delimited_token(lower_attrs, i, false, true, 0)
            {
                i = end;
            } else {
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
            }
            continue;
        }
        i += 1;
    }
    false
}

/// Native HTML void elements (lowercase only, so capitalized framework components like
/// `<Input>child</Input>` or `<Link>Home</Link>` are never misclassified as void tags).
fn is_html_void_tag(tag_name: &str) -> bool {
    matches!(
        tag_name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

struct VueScopeFrame {
    tag_name: String,
    params: Vec<String>,
    stmts: Vec<String>,
}

fn wrap_scoped_stmts(params: &[String], stmts: Vec<String>) -> Option<String> {
    if params.is_empty() && stmts.is_empty() {
        return None;
    }
    let mut body = stmts.join("\n");
    for p in params.iter().rev() {
        body = format!("(({p}) => {{\n{body}\n}})(undefined);");
    }
    Some(body)
}

fn vue_emit_stmt(
    scope_stack: &mut [VueScopeFrame],
    blocks: &mut Vec<(String, &'static str)>,
    stmt: String,
) {
    if let Some(top) = scope_stack.last_mut() {
        top.stmts.push(stmt);
    } else {
        blocks.push((stmt, "sfc_tpl.ts"));
    }
}

fn vue_pop_and_finalize_frame(
    scope_stack: &mut Vec<VueScopeFrame>,
    blocks: &mut Vec<(String, &'static str)>,
) {
    let Some(frame) = scope_stack.pop() else {
        return;
    };
    if let Some(wrapped) = wrap_scoped_stmts(&frame.params, frame.stmts) {
        vue_emit_stmt(scope_stack, blocks, wrapped);
    }
}

fn vue_flush_all_scopes(
    scope_stack: &mut Vec<VueScopeFrame>,
    blocks: &mut Vec<(String, &'static str)>,
) {
    while !scope_stack.is_empty() {
        vue_pop_and_finalize_frame(scope_stack, blocks);
    }
}

fn vue_auto_close_optional_on_open(
    scope_stack: &mut Vec<VueScopeFrame>,
    next_open_lower: &str,
    blocks: &mut Vec<(String, &'static str)>,
) {
    while let Some(top) = scope_stack.last() {
        let should_close = match top.tag_name.as_str() {
            "p" => matches!(
                next_open_lower,
                "address"
                    | "article"
                    | "aside"
                    | "blockquote"
                    | "details"
                    | "div"
                    | "dl"
                    | "fieldset"
                    | "figcaption"
                    | "figure"
                    | "footer"
                    | "form"
                    | "h1"
                    | "h2"
                    | "h3"
                    | "h4"
                    | "h5"
                    | "h6"
                    | "header"
                    | "hgroup"
                    | "hr"
                    | "main"
                    | "menu"
                    | "nav"
                    | "ol"
                    | "p"
                    | "pre"
                    | "search"
                    | "section"
                    | "table"
                    | "ul"
            ),
            "li" => next_open_lower == "li",
            "dt" | "dd" => matches!(next_open_lower, "dt" | "dd"),
            "rt" | "rp" => matches!(next_open_lower, "rt" | "rp"),
            "option" => matches!(next_open_lower, "option" | "optgroup"),
            "optgroup" => next_open_lower == "optgroup",
            "tr" => next_open_lower == "tr",
            "td" | "th" => matches!(next_open_lower, "td" | "th"),
            "thead" | "tbody" | "tfoot" => matches!(next_open_lower, "tbody" | "tfoot"),
            _ => false,
        };
        if !should_close {
            break;
        }
        vue_pop_and_finalize_frame(scope_stack, blocks);
    }
}

fn extract_vue_template_blocks(
    markup: &str,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    let bytes = markup.as_bytes();
    let lower_markup = markup.to_ascii_lowercase();
    let mut i = 0usize;
    let mut template_depth: usize = 0;
    let mut v_pre_stack: Vec<String> = Vec::new();
    let mut scope_stack: Vec<VueScopeFrame> = Vec::new();

    while i < bytes.len() {
        // Mustache interpolation `{{ expr }}` (only inside top-level `<template>` and outside `v-pre`)
        if template_depth > 0 && v_pre_stack.is_empty() && bytes[i..].starts_with(b"{{") {
            let start = i + 2;
            let end = find_vue_mustache_end(markup, start)?;
            let expr = decode_html_entities(markup[start..end].trim(), false);
            if !expr.is_empty() && !is_comment_only_js(&expr) {
                vue_emit_stmt(&mut scope_stack, blocks, format!("void (\n{expr}\n);"));
            }
            i = end + 2;
            continue;
        }

        // Closing HTML/Vue tag `</tag>`
        if bytes[i..].starts_with(b"</") {
            let tag_end = find_html_tag_end(markup, i + 2)?;
            let close_name = markup[i + 2..tag_end]
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if close_name == "template" && template_depth > 0 {
                template_depth -= 1;
                if template_depth == 0 {
                    v_pre_stack.clear();
                    vue_flush_all_scopes(&mut scope_stack, blocks);
                } else if let Some(match_pos) =
                    scope_stack.iter().rposition(|f| f.tag_name == close_name)
                {
                    while scope_stack.len() > match_pos {
                        vue_pop_and_finalize_frame(&mut scope_stack, blocks);
                    }
                }
            } else if let Some(match_pos) =
                scope_stack.iter().rposition(|f| f.tag_name == close_name)
            {
                while scope_stack.len() > match_pos {
                    vue_pop_and_finalize_frame(&mut scope_stack, blocks);
                }
            }
            if !v_pre_stack.is_empty() {
                // HTML5/Vue auto-closing: pop down to and including the matching ancestor tag
                // so unclosed inner elements like `<div v-pre><span></div>` never keep `v-pre` active!
                if let Some(match_pos) = v_pre_stack.iter().rposition(|t| t == &close_name) {
                    v_pre_stack.truncate(match_pos);
                }
            }
            i = tag_end + 1;
            continue;
        }

        // Opening HTML/Vue tag `<tag ...>`
        if bytes[i] == b'<'
            && bytes
                .get(i + 1)
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            let tag_end = find_html_tag_end(markup, i + 1)?;
            let tag_body = &markup[i + 1..tag_end];
            let tag_name_end = tag_body
                .find(|c: char| c.is_ascii_whitespace() || c == '/')
                .unwrap_or(tag_body.len());
            let tag_name = &tag_body[..tag_name_end];
            let lower_tag = tag_name.to_ascii_lowercase();
            let attrs = &tag_body[tag_name_end..];
            let lower_attrs = attrs.to_ascii_lowercase();
            let self_closing = tag_body.trim_end().ends_with('/') || is_html_void_tag(tag_name);

            if template_depth == 0 {
                if tag_name.eq_ignore_ascii_case("template") {
                    if html_attrs_has_name(&lower_attrs, "src") {
                        return Err(());
                    }
                    if let Some(lang) = html_attr_value(&lower_attrs, "lang")
                        && !lang.trim().eq_ignore_ascii_case("html")
                    {
                        return Err(());
                    }
                    if !self_closing {
                        template_depth = 1;
                    }
                    i = tag_end + 1;
                    continue;
                }
                // Non-`<template>` top-level Vue SFC custom blocks (e.g. `<docs>`, `<i18n>`) are
                // not compiled as Vue templates — skip their raw body to the matching closing tag.
                if self_closing {
                    i = tag_end + 1;
                } else {
                    let close_kw = format!("</{lower_tag}");
                    let (_, close_gt) = find_html_end_tag(&lower_markup, tag_end + 1, &close_kw)?;
                    i = close_gt + 1;
                }
                continue;
            }

            if tag_name.eq_ignore_ascii_case("template") && !self_closing {
                template_depth += 1;
            }
            if !scope_stack.is_empty() {
                vue_auto_close_optional_on_open(&mut scope_stack, &lower_tag, blocks);
            }

            let enters_v_pre =
                !v_pre_stack.is_empty() || html_attrs_has_name(&lower_attrs, "v-pre");
            let is_html_el = tag_name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase())
                && (enters_v_pre || !is_astro_component_js_ref(tag_name));
            let is_rcdata = !self_closing && is_astro_rcdata_expr_tag(tag_name);
            let extracted = if enters_v_pre {
                // Inside `v-pre`, Vue ignores directives and mustaches, but raw HTML `on*` handlers
                // can still execute in browsers, so audit known DOM events on HTML elements only.
                if !self_closing && !is_rcdata {
                    v_pre_stack.push(lower_tag.clone());
                }
                extract_tag_directive_attrs_scoped(attrs, false, is_html_el, SfcTagMode::Plain)?
            } else {
                extract_tag_directive_attrs_scoped(attrs, true, is_html_el, SfcTagMode::Plain)?
            };

            for stmt in extracted.outer_stmts {
                vue_emit_stmt(&mut scope_stack, blocks, stmt);
            }
            if is_rcdata {
                // Vue HTML5 RCDATA (`<textarea>`, `<title>`): treat embedded tags as literal text
                // while still auditing mustache interpolations (unless inside `v-pre`).
                let close_kw = format!("</{lower_tag}");
                let (body_end, close_gt) =
                    find_html_end_tag(&lower_markup, tag_end + 1, &close_kw)?;
                let mut inner_stmts = extracted.inner_stmts;
                if !enters_v_pre {
                    extract_vue_rcdata_mustaches_into(
                        &markup[tag_end + 1..body_end],
                        &mut inner_stmts,
                    )?;
                }
                if !extracted.scope_params.is_empty() {
                    if let Some(wrapped) = wrap_scoped_stmts(&extracted.scope_params, inner_stmts) {
                        vue_emit_stmt(&mut scope_stack, blocks, wrapped);
                    }
                } else {
                    for stmt in inner_stmts {
                        vue_emit_stmt(&mut scope_stack, blocks, stmt);
                    }
                }
                i = close_gt + 1;
                continue;
            }
            if !extracted.scope_params.is_empty() {
                if self_closing {
                    if let Some(wrapped) =
                        wrap_scoped_stmts(&extracted.scope_params, extracted.inner_stmts)
                    {
                        vue_emit_stmt(&mut scope_stack, blocks, wrapped);
                    }
                } else {
                    scope_stack.push(VueScopeFrame {
                        tag_name: lower_tag,
                        params: extracted.scope_params,
                        stmts: extracted.inner_stmts,
                    });
                }
            } else {
                for stmt in extracted.inner_stmts {
                    vue_emit_stmt(&mut scope_stack, blocks, stmt);
                }
                if !self_closing && !scope_stack.is_empty() {
                    scope_stack.push(VueScopeFrame {
                        tag_name: lower_tag,
                        params: Vec::new(),
                        stmts: Vec::new(),
                    });
                }
            }
            i = tag_end + 1;
            continue;
        }

        i += 1;
    }
    vue_flush_all_scopes(&mut scope_stack, blocks);
    Ok(())
}

fn extract_vue_rcdata_mustaches_into(body: &str, out: &mut Vec<String>) -> Result<(), ()> {
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"{{") {
            let start = i + 2;
            let end = find_vue_mustache_end(body, start)?;
            let expr = decode_html_entities(body[start..end].trim(), false);
            if !expr.is_empty() && !is_comment_only_js(&expr) {
                out.push(format!("void (\n{expr}\n);"));
            }
            i = end + 2;
            continue;
        }
        i += 1;
    }
    Ok(())
}

const MAX_SFC_TEMPLATE_NESTING: usize = 128;

/// Returns the UTF-8 byte length of an ECMAScript `LineTerminator` starting at `bytes[i]`:
/// LF (`\n`), CR (`\r`), U+2028 Line Separator (`0xE2 0x80 0xA8`), or U+2029 Paragraph Separator
/// (`0xE2 0x80 0xA9`).
fn es_line_terminator_len(bytes: &[u8], i: usize) -> Option<usize> {
    if i >= bytes.len() {
        return None;
    }
    if matches!(bytes[i], b'\n' | b'\r') {
        return Some(1);
    }
    if bytes[i] == 0xE2
        && bytes.get(i + 1) == Some(&0x80)
        && matches!(bytes.get(i + 2), Some(0xA8 | 0xA9))
    {
        return Some(3);
    }
    None
}

fn slice_has_es_line_terminator(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if es_line_terminator_len(bytes, i).is_some() {
            return true;
        }
        i += 1;
    }
    false
}

/// Skips a JS string literal, template literal (including nested `${...}`), line/block comment,
/// or regular-expression literal starting at `bytes[i]`. Returns `Ok(Some(next_index))` if a
/// token was consumed, `Ok(None)` if `bytes[i]` is not one of those tokens, or `Err(())` if
/// the literal/comment is unclosed.
fn skip_js_delimited_token(
    src: &str,
    i: usize,
    prev_was_value: bool,
    allow_jsx: bool,
    nesting: usize,
) -> Result<Option<usize>, ()> {
    let bytes = src.as_bytes();
    let b = bytes[i];
    // Line comment `//...`
    if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
        let mut j = i + 2;
        while j < bytes.len() && es_line_terminator_len(bytes, j).is_none() {
            j += 1;
        }
        return Ok(Some(j));
    }
    // Block comment `/*...*/`
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        let mut j = i + 2;
        while j + 1 < bytes.len() {
            if bytes[j] == b'*' && bytes[j + 1] == b'/' {
                return Ok(Some(j + 2));
            }
            j += 1;
        }
        return Err(());
    }
    // Regex literal `/pattern/flags` (only when `/` starts an expression, not division)
    if b == b'/' && !prev_was_value {
        let mut j = i + 1;
        let mut in_class = false;
        while j < bytes.len() {
            if es_line_terminator_len(bytes, j).is_some() {
                return Err(());
            }
            let c = bytes[j];
            if c == b'\\' {
                if j + 1 >= bytes.len() || es_line_terminator_len(bytes, j + 1).is_some() {
                    return Err(());
                }
                j += 2;
                continue;
            }
            if c == b'[' {
                in_class = true;
            } else if c == b']' {
                in_class = false;
            } else if c == b'/' && !in_class {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                    j += 1;
                }
                return Ok(Some(j));
            }
            j += 1;
        }
        return Err(());
    }
    // Single/double-quoted string
    if b == b'\'' || b == b'"' {
        let mut j = i + 1;
        while j < bytes.len() {
            let c = bytes[j];
            if c == b'\\' {
                if j + 1 >= bytes.len() {
                    return Err(());
                }
                j += 2;
                continue;
            }
            if c == b {
                return Ok(Some(j + 1));
            }
            j += 1;
        }
        return Err(());
    }
    // Template literal `` `...${...}...` ``
    if b == b'`' {
        let mut j = i + 1;
        while j < bytes.len() {
            let c = bytes[j];
            if c == b'\\' {
                if j + 1 >= bytes.len() {
                    return Err(());
                }
                j += 2;
                continue;
            }
            if c == b'$' && bytes.get(j + 1) == Some(&b'{') {
                let close = find_matching_brace_internal(src, j + 2, allow_jsx, nesting + 1)?;
                j = close + 1;
                continue;
            }
            if c == b'`' {
                return Ok(Some(j + 1));
            }
            j += 1;
        }
        return Err(());
    }
    Ok(None)
}

/// Extracts JS expressions from Vue `<style>` CSS `v-bind(...)` bindings while skipping CSS
/// `/* ... */` comments, preprocessor `// ...` line comments (for SCSS/Sass/Less/Stylus/PostCSS),
/// and quoted strings.
fn extract_vue_style_v_bind_blocks(
    css: &str,
    allow_line_comments: bool,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    let bytes = css.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // CSS block comment `/* ... */`
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        // Preprocessor line comment `// ...` (avoid matching `https://` in unquoted `url(...)`)
        if allow_line_comments
            && bytes[i] == b'/'
            && bytes.get(i + 1) == Some(&b'/')
            && !(i > 0 && bytes[i - 1] == b':')
        {
            i += 2;
            while i < bytes.len() && es_line_terminator_len(bytes, i).is_none() {
                i += 1;
            }
            continue;
        }
        // CSS string literal `'...'` or `"..."`
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            let q = bytes[i];
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        let at_boundary = i == 0
            || !(bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'-' | b'_'));
        if at_boundary
            && bytes[i..]
                .get(..7)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"v-bind("))
        {
            let arg_start = i + "v-bind(".len();
            let mut j = arg_start;
            let mut depth = 1usize;
            let mut quote: Option<u8> = None;
            while j < bytes.len() && depth > 0 {
                let c = bytes[j];
                if let Some(q) = quote {
                    if c == b'\\' {
                        j = (j + 2).min(bytes.len());
                        continue;
                    }
                    if c == q {
                        quote = None;
                    }
                    j += 1;
                    continue;
                }
                if c == b'\'' || c == b'"' {
                    quote = Some(c);
                } else if c == b'(' {
                    depth += 1;
                } else if c == b')' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                j += 1;
            }
            if depth != 0 {
                return Err(());
            }
            let raw_arg = css[arg_start..j].trim();
            let expr = if raw_arg.len() >= 2
                && ((raw_arg.starts_with('\'') && raw_arg.ends_with('\''))
                    || (raw_arg.starts_with('"') && raw_arg.ends_with('"')))
            {
                raw_arg[1..raw_arg.len() - 1].trim()
            } else {
                raw_arg
            };
            if !expr.is_empty() && !is_comment_only_js(expr) {
                blocks.push((format!("void (\n{expr}\n);"), "sfc_tpl.ts"));
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
    Ok(())
}

fn is_js_ident_continue(ch: char) -> bool {
    oxc_syntax::identifier::is_identifier_part(ch)
}

fn consume_js_unicode_escape(src: &str, i: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    if bytes.get(i) != Some(&b'\\') || bytes.get(i + 1) != Some(&b'u') {
        return None;
    }
    if bytes.get(i + 2) == Some(&b'{') {
        let mut j = i + 3;
        while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
            j += 1;
        }
        if j > i + 3 && bytes.get(j) == Some(&b'}') {
            return Some(j + 1);
        }
        return None;
    }
    if i + 6 <= bytes.len() && bytes[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit) {
        return Some(i + 6);
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParenKind {
    Normal,
    Control,
    ForHeader { saw_semicolon: bool },
}

#[derive(Default)]
struct JsScanState {
    prev_was_value: bool,
    /// Pending control-flow header paren (`if`, `while`, `for`, `with`, `switch`, `catch`, or
    /// `for await`) whose parenthesized header `(...)` is followed by a statement (where `/`
    /// begins a regex literal rather than division).
    expect_control_paren: Option<ParenKind>,
    /// True immediately after `=>` (so an immediately following `{` opens an arrow block body
    /// rather than an object literal).
    last_was_arrow: bool,
    /// True at statement start (after `;`, block `{`/`}`, control-flow `)`, or `else`/`do`/`try`/
    /// `finally`/`catch`) so `{` opens a statement block rather than an object literal.
    last_was_stmt_end: bool,
    /// True immediately after `async` in expression position so `async function() {}` is
    /// recognized as a function expression rather than a declaration.
    last_was_async_expr: bool,
    /// True immediately after a member-access `.` (or `?.`), preserved across whitespace and
    /// comments so `{obj. /* note */ in / 2}` still recognizes `in` as a property name.
    last_was_dot: bool,
    /// True immediately after `break` or `continue` on the same line (before any line terminator),
    /// so an optional label identifier (`break outer\n /re/`) ends the statement and leaves
    /// `prev_was_value = false` for a following regex literal.
    expect_jump_label: bool,
    /// True immediately after `return` or `yield` on the same line (before any line terminator),
    /// because ECMAScript `[no LineTerminator here]` ASI ends the statement on a line terminator
    /// so a following `{}` / `function` / `class` begins a new statement rather than an expression.
    expect_no_lt_operand: bool,
    /// True immediately after an identifier (or `default`) at statement start, so a following `:`
    /// ends a label / `default:` clause and preserves statement-start context for a following `{`.
    expect_label_colon: bool,
    /// True when an ECMAScript line terminator (`\n`, `\r`, U+2028, U+2029, or a multiline
    /// comment containing one) appeared since the previous non-comment token, so `[no LineTerminator
    /// here]` postfix operators (`++`, `--`, TS `!`) are classified as prefix operators instead.
    saw_line_terminator_since_token: bool,
    /// Stack of active `switch` `case <expr>:` headers as `(brace_depth, paren_depth, ternary_depth)`
    /// so each terminating `:` restores statement-start context for a following `{ ... }` block
    /// without nested `switch` statements clobbering an outer `case` header.
    case_clause_stack: Vec<(usize, usize, usize)>,
    /// True while scanning a TypeScript `as <Type>` or `satisfies <Type>` type expression,
    /// so `as const / 2` and closing `>` of `as Box<number> / 2` preserve value-token state.
    in_ts_type_assertion: bool,
    /// Angle-bracket nesting depth inside a TypeScript `as` / `satisfies` type expression.
    ts_type_angle_depth: usize,
    /// True immediately after a token that can introduce a TypeScript object type literal
    /// (`:`, `|`, `&`, `<`, `,`, `?`, `=`, `=>`, `extends`, `implements`, `is`, `keyof`,
    /// `readonly`, `asserts`, `infer`), so `{ ... }` inside a function/class return type or
    /// generic constraint does not consume `pending_expr_braces`.
    last_was_type_expr_prefix: bool,
    /// Stack of `(brace_depth, paren_depth)` frames where a `function` or `class` keyword
    /// appeared in expression position, so nested function/class expressions inside parameter
    /// defaults or `extends` clauses do not overwrite the enclosing expression's pending body `{`.
    pending_expr_braces: Vec<(usize, usize)>,
    /// Stack of open `(` frames distinguishing normal grouping, control headers, and `for` headers.
    paren_stack: Vec<ParenKind>,
    /// Stack of open `{` frames: `true` if closing `}` ends an expression (object literal or
    /// function/class expression) where a following `/` is division; `false` for statement blocks.
    brace_is_expr: Vec<bool>,
}

impl JsScanState {
    fn new_statement() -> Self {
        Self {
            last_was_stmt_end: true,
            ..Self::default()
        }
    }

    fn on_line_terminator(&mut self) {
        self.expect_jump_label = false;
        self.last_was_async_expr = false;
        self.saw_line_terminator_since_token = true;
        if std::mem::take(&mut self.expect_no_lt_operand) {
            self.prev_was_value = false;
            self.last_was_stmt_end = true;
        }
    }

    fn on_delimited_token(&mut self, token: &[u8]) {
        let is_comment = token.first() == Some(&b'/') && matches!(token.get(1), Some(b'/' | b'*'));
        if is_comment {
            if slice_has_es_line_terminator(token) {
                self.on_line_terminator();
            }
        } else {
            self.on_value();
        }
    }

    fn on_value(&mut self) {
        self.prev_was_value = true;
        self.expect_control_paren = None;
        self.last_was_arrow = false;
        self.last_was_stmt_end = false;
        self.last_was_async_expr = false;
        self.last_was_dot = false;
        self.expect_jump_label = false;
        self.expect_no_lt_operand = false;
        self.expect_label_colon = false;
        self.saw_line_terminator_since_token = false;
        self.last_was_type_expr_prefix = false;
        if self.ts_type_angle_depth == 0 {
            self.in_ts_type_assertion = false;
        }
    }

    fn on_punct(&mut self) {
        self.prev_was_value = false;
        self.expect_control_paren = None;
        self.last_was_arrow = false;
        self.last_was_stmt_end = false;
        self.last_was_async_expr = false;
        self.last_was_dot = false;
        self.expect_jump_label = false;
        self.expect_no_lt_operand = false;
        self.expect_label_colon = false;
        self.saw_line_terminator_since_token = false;
        self.last_was_type_expr_prefix = false;
        if self.ts_type_angle_depth == 0 {
            self.in_ts_type_assertion = false;
        }
    }

    fn on_dot(&mut self) {
        self.prev_was_value = false;
        self.expect_control_paren = None;
        self.last_was_arrow = false;
        self.last_was_stmt_end = false;
        self.last_was_async_expr = false;
        self.last_was_dot = true;
        self.expect_jump_label = false;
        self.expect_no_lt_operand = false;
        self.expect_label_colon = false;
        self.saw_line_terminator_since_token = false;
        self.last_was_type_expr_prefix = false;
    }

    fn on_arrow(&mut self) {
        self.prev_was_value = false;
        self.expect_control_paren = None;
        self.last_was_arrow = true;
        self.last_was_stmt_end = false;
        self.last_was_async_expr = false;
        self.last_was_dot = false;
        self.expect_jump_label = false;
        self.expect_no_lt_operand = false;
        self.expect_label_colon = false;
        self.saw_line_terminator_since_token = false;
        self.last_was_type_expr_prefix = true;
        if self.ts_type_angle_depth == 0 {
            self.in_ts_type_assertion = false;
        }
    }

    fn on_semicolon(&mut self) {
        self.prev_was_value = false;
        self.expect_control_paren = None;
        self.last_was_arrow = false;
        self.last_was_stmt_end = true;
        self.last_was_async_expr = false;
        self.last_was_dot = false;
        self.expect_jump_label = false;
        self.expect_no_lt_operand = false;
        self.expect_label_colon = false;
        self.saw_line_terminator_since_token = false;
        self.last_was_type_expr_prefix = false;
        let cur_depth = (self.brace_is_expr.len(), self.paren_stack.len());
        while self
            .case_clause_stack
            .last()
            .is_some_and(|&(bd, pd, _)| (bd, pd) == cur_depth)
        {
            self.case_clause_stack.pop();
        }
        self.in_ts_type_assertion = false;
        self.ts_type_angle_depth = 0;
        if let Some(ParenKind::ForHeader { saw_semicolon }) = self.paren_stack.last_mut() {
            *saw_semicolon = true;
        }
        while self.pending_expr_braces.last().copied() == Some(cur_depth) {
            self.pending_expr_braces.pop();
        }
    }

    fn on_open_paren(&mut self) {
        let kind = self
            .expect_control_paren
            .take()
            .unwrap_or(ParenKind::Normal);
        self.paren_stack.push(kind);
        self.prev_was_value = false;
        self.last_was_arrow = false;
        self.last_was_stmt_end = false;
        self.last_was_async_expr = false;
        self.last_was_dot = false;
        self.expect_jump_label = false;
        self.expect_no_lt_operand = false;
        self.expect_label_colon = false;
        self.saw_line_terminator_since_token = false;
        self.last_was_type_expr_prefix = false;
    }

    fn on_close_paren(&mut self) {
        let kind = self.paren_stack.pop().unwrap_or(ParenKind::Normal);
        let is_ctrl = !matches!(kind, ParenKind::Normal);
        self.prev_was_value = !is_ctrl;
        self.expect_control_paren = None;
        self.last_was_arrow = false;
        self.last_was_stmt_end = is_ctrl;
        self.last_was_async_expr = false;
        self.last_was_dot = false;
        self.expect_jump_label = false;
        self.expect_no_lt_operand = false;
        self.expect_label_colon = false;
        self.saw_line_terminator_since_token = false;
        self.last_was_type_expr_prefix = false;
        let cur_pd = self.paren_stack.len();
        while self
            .case_clause_stack
            .last()
            .is_some_and(|&(_, pd, _)| pd > cur_pd)
        {
            self.case_clause_stack.pop();
        }
        while self
            .pending_expr_braces
            .last()
            .is_some_and(|&(_, pd)| pd > cur_pd)
        {
            self.pending_expr_braces.pop();
        }
    }

    fn on_open_brace(&mut self) {
        let cur_depth = (self.brace_is_expr.len(), self.paren_stack.len());
        let is_expr_fn_or_class_body = !self.last_was_type_expr_prefix
            && self.pending_expr_braces.last().copied() == Some(cur_depth);
        if is_expr_fn_or_class_body {
            self.pending_expr_braces.pop();
        }
        let is_obj_literal = !is_expr_fn_or_class_body
            && !self.prev_was_value
            && !self.last_was_arrow
            && !self.last_was_stmt_end;
        self.brace_is_expr
            .push(is_obj_literal || is_expr_fn_or_class_body);
        self.prev_was_value = false;
        self.expect_control_paren = None;
        self.last_was_arrow = false;
        self.last_was_async_expr = false;
        self.last_was_dot = false;
        self.expect_jump_label = false;
        self.expect_no_lt_operand = false;
        self.expect_label_colon = false;
        self.saw_line_terminator_since_token = false;
        self.last_was_type_expr_prefix = false;
        self.last_was_stmt_end = !is_obj_literal;
    }

    fn on_close_brace(&mut self) {
        let is_expr = self.brace_is_expr.pop().unwrap_or(false);
        self.prev_was_value = is_expr;
        self.expect_control_paren = None;
        self.last_was_arrow = false;
        self.last_was_async_expr = false;
        self.last_was_dot = false;
        self.expect_jump_label = false;
        self.expect_no_lt_operand = false;
        self.expect_label_colon = false;
        self.saw_line_terminator_since_token = false;
        self.last_was_type_expr_prefix = false;
        let cur_bd = self.brace_is_expr.len();
        while self
            .case_clause_stack
            .last()
            .is_some_and(|&(bd, _, _)| bd > cur_bd)
        {
            self.case_clause_stack.pop();
        }
        self.last_was_stmt_end = !is_expr;
        while self
            .pending_expr_braces
            .last()
            .is_some_and(|&(bd, _)| bd > cur_bd)
        {
            self.pending_expr_braces.pop();
        }
    }
}

fn step_js_expr_token(src: &str, i: usize, state: &mut JsScanState) -> usize {
    let Some(ch) = src[i..].chars().next() else {
        return i + 1;
    };
    if ch.is_whitespace() || ch == '\u{FEFF}' {
        return i + ch.len_utf8();
    }
    if ch == '(' {
        state.on_open_paren();
        return i + 1;
    }
    if ch == ')' {
        state.on_close_paren();
        return i + 1;
    }
    if ch == '{' {
        state.on_open_brace();
        return i + 1;
    }
    if ch == '}' {
        state.on_close_brace();
        return i + 1;
    }
    if ch == ';' {
        state.on_semicolon();
        return i + 1;
    }
    if src[i..].starts_with("=>") {
        state.on_arrow();
        return i + 2;
    }
    if ch == '<' && (state.in_ts_type_assertion || state.ts_type_angle_depth > 0) {
        state.ts_type_angle_depth += 1;
        state.prev_was_value = false;
        state.expect_control_paren = None;
        state.last_was_arrow = false;
        state.last_was_stmt_end = false;
        state.last_was_async_expr = false;
        state.last_was_dot = false;
        state.expect_jump_label = false;
        state.expect_no_lt_operand = false;
        state.last_was_type_expr_prefix = true;
        return i + 1;
    }
    if ch == '>' && state.ts_type_angle_depth > 0 {
        state.ts_type_angle_depth -= 1;
        state.prev_was_value = state.ts_type_angle_depth == 0;
        state.expect_control_paren = None;
        state.last_was_arrow = false;
        state.last_was_stmt_end = false;
        state.last_was_async_expr = false;
        state.last_was_dot = false;
        state.expect_jump_label = false;
        state.expect_no_lt_operand = false;
        state.last_was_type_expr_prefix = false;
        return i + 1;
    }
    if (ch == '|' || ch == '&') && (state.in_ts_type_assertion || state.ts_type_angle_depth > 0) {
        if src[i..].starts_with("||") || src[i..].starts_with("&&") {
            state.in_ts_type_assertion = false;
            state.ts_type_angle_depth = 0;
            state.on_punct();
            return i + 2;
        }
        state.prev_was_value = false;
        state.expect_control_paren = None;
        state.last_was_arrow = false;
        state.last_was_stmt_end = false;
        state.last_was_async_expr = false;
        state.last_was_dot = false;
        state.expect_jump_label = false;
        state.expect_no_lt_operand = false;
        state.last_was_type_expr_prefix = true;
        return i + 1;
    }
    if ch == '?' {
        if src[i..].starts_with("??") {
            state.in_ts_type_assertion = false;
            state.ts_type_angle_depth = 0;
            state.on_punct();
            return i + 2;
        }
        if src[i..].starts_with("?.") {
            state.on_dot();
            return i + 2;
        }
        if !state.in_ts_type_assertion
            && state.ts_type_angle_depth == 0
            && let Some((bd, pd, td)) = state.case_clause_stack.last_mut()
            && (*bd, *pd) == (state.brace_is_expr.len(), state.paren_stack.len())
        {
            *td += 1;
        }
        state.on_punct();
        state.last_was_type_expr_prefix = true;
        return i + 1;
    }
    if ch == ':' {
        let is_label = std::mem::take(&mut state.expect_label_colon);
        let cur_bd = state.brace_is_expr.len();
        let cur_pd = state.paren_stack.len();
        let mut is_case_colon = false;
        if let Some((bd, pd, td)) = state.case_clause_stack.last_mut()
            && (*bd, *pd) == (cur_bd, cur_pd)
        {
            if *td == 0 {
                is_case_colon = true;
                state.case_clause_stack.pop();
            } else {
                *td -= 1;
            }
        }
        state.on_punct();
        if is_label || is_case_colon {
            state.last_was_stmt_end = true;
        } else {
            state.last_was_type_expr_prefix = true;
        }
        return i + 1;
    }
    if ch == ']' {
        let keep_ts_type = state.in_ts_type_assertion;
        state.on_value();
        state.in_ts_type_assertion = keep_ts_type;
        return i + 1;
    }
    if ch == '!' {
        let had_lt = std::mem::take(&mut state.saw_line_terminator_since_token);
        state.expect_control_paren = None;
        state.last_was_arrow = false;
        state.last_was_async_expr = false;
        state.last_was_dot = false;
        state.expect_jump_label = false;
        state.expect_no_lt_operand = false;
        if src[i..].starts_with("!==") {
            state.prev_was_value = false;
            state.last_was_stmt_end = false;
            return i + 3;
        }
        if src[i..].starts_with("!=") {
            state.prev_was_value = false;
            state.last_was_stmt_end = false;
            return i + 2;
        }
        // Single `!`: preserves `prev_was_value` on the same line so TypeScript postfix non-null
        // assertions (`total! / 2`, `arr[0]! / 2`, `total!! / 2`) keep `true` while prefix logical
        // NOT (`!/foo/.test(x)`, `a\n!/foo/.test(x)`) keeps `false`.
        if had_lt {
            state.prev_was_value = false;
        }
        state.last_was_stmt_end = false;
        return i + 1;
    }
    if src[i..].starts_with("++") || src[i..].starts_with("--") {
        if state.prev_was_value && !state.saw_line_terminator_since_token {
            state.on_value();
        } else {
            state.on_punct();
        }
        return i + 2;
    }
    // Consume complete ECMAScript numeric literals (including trailing decimal points like `100. / 2`,
    // leading-dot decimals like `.5 / 2`, scientific notation like `1e+5 / 2`, hex/binary/octal, and
    // BigInt `100n`) so trailing `.` is not misclassified as punctuation before a division `/`.
    let bytes = src.as_bytes();
    if ch.is_ascii_digit() || (ch == '.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) {
        let mut end = i;
        if ch == '0'
            && matches!(
                bytes.get(i + 1),
                Some(b'x' | b'X' | b'b' | b'B' | b'o' | b'O')
            )
        {
            end += 2;
            while end < bytes.len() && (bytes[end].is_ascii_hexdigit() || bytes[end] == b'_') {
                end += 1;
            }
            if bytes.get(end) == Some(&b'n') {
                end += 1;
            }
        } else {
            if ch == '.' {
                end += 1;
                while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'_') {
                    end += 1;
                }
            } else {
                while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'_') {
                    end += 1;
                }
                if bytes.get(end) == Some(&b'.') {
                    end += 1;
                    while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'_') {
                        end += 1;
                    }
                }
            }
            if matches!(bytes.get(end), Some(b'e' | b'E')) {
                let mut exp_end = end + 1;
                if matches!(bytes.get(exp_end), Some(b'+' | b'-')) {
                    exp_end += 1;
                }
                let digits_start = exp_end;
                while exp_end < bytes.len()
                    && (bytes[exp_end].is_ascii_digit() || bytes[exp_end] == b'_')
                {
                    exp_end += 1;
                }
                if exp_end > digits_start {
                    end = exp_end;
                }
            }
            if bytes.get(end) == Some(&b'n') {
                end += 1;
            }
        }
        state.on_value();
        return end;
    }
    if ch == '.' {
        if src[i..].starts_with("...") {
            state.on_punct();
            return i + 3;
        }
        state.on_dot();
        return i + 1;
    }
    // Private identifiers (`#in`, `#break`, `#\u0069n`): always a single identifier token
    // (never a keyword like `in`/`return`/`break`), so `this.#in / 2` and `this?.#break / 2`
    // preserve value state and tokenize `/` as division rather than a regex literal.
    if ch == '#' {
        let after_hash = i + 1;
        let next_ident_end = consume_js_unicode_escape(src, after_hash).or_else(|| {
            src[after_hash..]
                .chars()
                .next()
                .filter(|c| is_js_ident_continue(*c))
                .map(|c| after_hash + c.len_utf8())
        });
        if let Some(mut end) = next_ident_end {
            while end < src.len() {
                if let Some(esc_end) = consume_js_unicode_escape(src, end) {
                    end = esc_end;
                    continue;
                }
                if let Some(next_ch) = src[end..].chars().next()
                    && is_js_ident_continue(next_ch)
                {
                    end += next_ch.len_utf8();
                    continue;
                }
                break;
            }
            state.on_value();
            return end;
        }
        state.on_punct();
        return after_hash;
    }
    if is_js_ident_continue(ch) || consume_js_unicode_escape(src, i).is_some() {
        let mut end = if let Some(esc_end) = consume_js_unicode_escape(src, i) {
            esc_end
        } else {
            i + ch.len_utf8()
        };
        while end < src.len() {
            if let Some(esc_end) = consume_js_unicode_escape(src, end) {
                end = esc_end;
                continue;
            }
            if let Some(next_ch) = src[end..].chars().next()
                && is_js_ident_continue(next_ch)
            {
                end += next_ch.len_utf8();
                continue;
            }
            break;
        }
        let word = &src[i..end];
        let preceded_by_dot = std::mem::take(&mut state.last_was_dot);
        let was_async_expr = std::mem::take(&mut state.last_was_async_expr);
        let was_jump_label = std::mem::take(&mut state.expect_jump_label);
        state.expect_no_lt_operand = false;
        let was_stmt_start = state.last_was_stmt_end;
        state.saw_line_terminator_since_token = false;
        state.last_was_type_expr_prefix = false;
        state.expect_label_colon = false;
        state.last_was_arrow = false;
        if !preceded_by_dot
            && state.prev_was_value
            && matches!(word, "as" | "satisfies")
            && state.ts_type_angle_depth == 0
        {
            state.prev_was_value = false;
            state.expect_control_paren = None;
            state.last_was_stmt_end = false;
            state.in_ts_type_assertion = true;
            return end;
        }
        if !preceded_by_dot && state.in_ts_type_assertion && word == "const" {
            state.on_value();
            return end;
        }
        if !preceded_by_dot && matches!(word, "break" | "continue") {
            state.prev_was_value = false;
            state.expect_control_paren = None;
            state.last_was_stmt_end = true;
            state.expect_jump_label = true;
            return end;
        }
        if !preceded_by_dot && (word == "debugger" || was_jump_label) {
            state.prev_was_value = false;
            state.expect_control_paren = None;
            state.last_was_stmt_end = true;
            return end;
        }
        if !preceded_by_dot && matches!(word, "if" | "while" | "for" | "with" | "switch" | "catch")
        {
            state.prev_was_value = false;
            state.expect_control_paren = Some(if word == "for" {
                ParenKind::ForHeader {
                    saw_semicolon: false,
                }
            } else {
                ParenKind::Control
            });
            state.last_was_stmt_end = word == "catch";
            return end;
        }
        if !preceded_by_dot
            && matches!(
                word,
                "else" | "do" | "try" | "finally" | "export" | "default"
            )
        {
            state.prev_was_value = false;
            state.expect_control_paren = None;
            state.last_was_stmt_end = true;
            state.expect_label_colon = word == "default";
            return end;
        }
        if !preceded_by_dot && word == "async" {
            state.last_was_async_expr = !state.prev_was_value && !state.last_was_stmt_end;
            state.prev_was_value = true;
            state.expect_control_paren = None;
            state.last_was_stmt_end = false;
            state.expect_label_colon = was_stmt_start;
            return end;
        }
        if !preceded_by_dot
            && matches!(word, "function" | "class")
            && ((!state.prev_was_value && !state.last_was_stmt_end)
                || (word == "function" && was_async_expr))
        {
            state
                .pending_expr_braces
                .push((state.brace_is_expr.len(), state.paren_stack.len()));
        }
        // Keep `expect_control_paren` across `for await (...)`.
        let keep_for_await = if !preceded_by_dot
            && matches!(
                state.expect_control_paren,
                Some(ParenKind::ForHeader { .. })
            )
            && word == "await"
        {
            state.expect_control_paren
        } else {
            None
        };
        let in_for_header_before_semi = matches!(
            state.paren_stack.last(),
            Some(ParenKind::ForHeader {
                saw_semicolon: false
            })
        );
        let is_for_of_operator =
            !preceded_by_dot && word == "of" && in_for_header_before_semi && state.prev_was_value;
        let is_for_let_decl =
            !preceded_by_dot && word == "let" && in_for_header_before_semi && !state.prev_was_value;
        state.expect_control_paren = keep_for_await;
        state.last_was_stmt_end = false;
        if !preceded_by_dot && word == "case" {
            state
                .case_clause_stack
                .push((state.brace_is_expr.len(), state.paren_stack.len(), 0));
        }
        state.prev_was_value = preceded_by_dot
            || !(is_for_of_operator
                || is_for_let_decl
                || matches!(
                    word,
                    "return"
                        | "typeof"
                        | "void"
                        | "delete"
                        | "throw"
                        | "new"
                        | "in"
                        | "instanceof"
                        | "extends"
                        | "case"
                        | "yield"
                        | "await"
                        | "else"
                        | "do"
                        | "var"
                        | "const"
                ));
        if !preceded_by_dot
            && matches!(
                word,
                "extends" | "implements" | "is" | "keyof" | "readonly" | "asserts" | "infer"
            )
        {
            state.last_was_type_expr_prefix = true;
        }
        if !preceded_by_dot && matches!(word, "return" | "yield") {
            state.expect_no_lt_operand = true;
        }
        if !preceded_by_dot && was_stmt_start && state.prev_was_value {
            state.expect_label_colon = true;
        }
        return end;
    }
    state.on_punct();
    if matches!(ch, '|' | '&' | '<' | ',' | '=') {
        state.last_was_type_expr_prefix = true;
    }
    i + ch.len_utf8()
}

/// Matches Vue's compiler-core tokenizer (`State.Interpolation`): the interpolation ends at the
/// first literal `}}` in raw markup, and HTML entities are decoded *after* slicing (so encoded
/// expressions like `{{ &quot;don't&quot; }}` are never mis-tokenized as unclosed JS strings).
fn find_vue_mustache_end(src: &str, start: usize) -> Result<usize, ()> {
    src[start..].find("}}").map(|rel| start + rel).ok_or(())
}

/// Extracts an Astro component script (frontmatter) bounded by `---` ... `---` per Astro's
/// `SYNTAX_SPEC.md` §2 and `withastro/compiler`'s tokenizer:
/// - Opening and closing fences may share a line with code (`--- const x = 1; ---`).
/// - Leading whitespace, BOM, plain text, HTML comments `<!-- ... -->`, and markup declarations
///   (`<!DOCTYPE ...>`) may precede the opening fence; seeing an HTML start/end tag before `---`
///   disables frontmatter for the file.
/// - Closing `---` scanning skips JS strings, template literals, comments, and regex literals.
/// - Fails closed (`Err(())`) on unclosed frontmatter, unclosed leading comment/tag/brace, or
///   unclosed JS string/comment/regex inside frontmatter.
fn extract_astro_frontmatter(source: &str) -> Result<Option<(String, Cow<'_, str>)>, ()> {
    let bytes = source.as_bytes();
    let mut i = if source.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    };
    let mut leading_markup = String::new();
    while i < bytes.len() {
        if bytes[i..].starts_with(b"---") {
            let fm_start = i + 3;
            let fm_end = find_astro_frontmatter_end(source, fm_start)?;
            let fm = source[fm_start..fm_end].to_string();
            let after_close = &source[fm_end + 3..];
            let remaining = if leading_markup.is_empty() {
                Cow::Borrowed(after_close)
            } else {
                leading_markup.push_str(after_close);
                Cow::Owned(leading_markup)
            };
            return Ok(Some((fm, remaining)));
        }
        if bytes[i..].starts_with(b"<!--") {
            let after = i + 4;
            let Some(end_rel) = source[after..].find("-->") else {
                return Err(());
            };
            i = after + end_rel + 3;
            continue;
        }
        if bytes[i] == b'<' && bytes.get(i + 1).is_some_and(|b| matches!(b, b'!' | b'?')) {
            let tag_end = find_html_tag_end_mode(source, i + 2, SfcTagMode::Astro)?;
            leading_markup.push_str(&source[i..=tag_end]);
            i = tag_end + 1;
            continue;
        }
        if bytes[i] == b'<'
            && bytes
                .get(i + 1)
                .is_some_and(|b| b.is_ascii_alphabetic() || matches!(b, b'/' | b'>' | b'_'))
        {
            return Ok(None);
        }
        if bytes[i] == b'{' {
            let end = find_matching_brace(source, i + 1, true)?;
            leading_markup.push_str(&source[i..=end]);
            i = end + 1;
            continue;
        }
        let ch = source[i..].chars().next().ok_or(())?;
        if !leading_markup.is_empty() || !ch.is_whitespace() {
            leading_markup.push(ch);
        }
        i += ch.len_utf8();
    }
    Ok(None)
}

fn find_astro_frontmatter_end(src: &str, start: usize) -> Result<usize, ()> {
    let bytes = src.as_bytes();
    let mut i = start;
    let mut state = JsScanState::new_statement();
    while i < bytes.len() {
        if bytes[i..].starts_with(b"---") {
            return Ok(i);
        }
        if let Some(lt_len) = es_line_terminator_len(bytes, i) {
            state.on_line_terminator();
            i += lt_len;
            continue;
        }
        if let Some(next) = skip_js_delimited_token(src, i, state.prev_was_value, false, 0)? {
            state.on_delimited_token(&bytes[i..next]);
            i = next;
            continue;
        }
        i = step_js_expr_token(src, i, &mut state);
    }
    Err(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SfcTagMode {
    Plain,
    Astro,
    Svelte,
}

fn find_html_tag_end(src: &str, start: usize) -> Result<usize, ()> {
    find_html_tag_end_mode(src, start, SfcTagMode::Plain)
}

fn find_html_tag_end_mode(src: &str, start: usize, mode: SfcTagMode) -> Result<usize, ()> {
    find_html_tag_end_internal(src, start, mode, 0)
}

fn find_html_tag_end_internal(
    src: &str,
    start: usize,
    mode: SfcTagMode,
    nesting: usize,
) -> Result<usize, ()> {
    if nesting > MAX_SFC_TEMPLATE_NESTING {
        return Err(());
    }
    let allow_jsx = mode == SfcTagMode::Astro;
    let svelte_quoted_braces = mode == SfcTagMode::Svelte;
    let allow_brace_exprs = mode != SfcTagMode::Plain;
    let bytes = src.as_bytes();
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            // Svelte allows `{...}` JS interpolations inside quoted HTML attribute values,
            // including JS strings that reuse the surrounding quote character (e.g.
            // `<p title="{format("a>b")}">`). Skip the full `{...}` before checking `q` or `>`.
            if svelte_quoted_braces && b == b'{' {
                let close = find_matching_brace_internal(src, i + 1, false, nesting + 1)?;
                i = close + 1;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'\'' | b'"') {
            quote = Some(b);
            i += 1;
            continue;
        }
        if allow_jsx && b == b'`' {
            let next = skip_js_delimited_token(src, i, false, true, nesting + 1)?.ok_or(())?;
            i = next;
            continue;
        }
        if allow_brace_exprs && b == b'{' {
            let close = find_matching_brace_internal(src, i + 1, allow_jsx, nesting + 1)?;
            i = close + 1;
            continue;
        }
        if b == b'>' {
            return Ok(i);
        }
        i += 1;
    }
    Err(())
}

fn is_known_html_event_handler_attr(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "onabort"
            | "onafterprint"
            | "onanimationcancel"
            | "onanimationend"
            | "onanimationiteration"
            | "onanimationstart"
            | "onauxclick"
            | "onbeforeinput"
            | "onbeforematch"
            | "onbeforeprint"
            | "onbeforetoggle"
            | "onbeforeunload"
            | "onblur"
            | "oncancel"
            | "oncanplay"
            | "oncanplaythrough"
            | "onchange"
            | "onclick"
            | "onclose"
            | "oncompositionend"
            | "oncompositionstart"
            | "oncompositionupdate"
            | "oncontextlost"
            | "oncontextmenu"
            | "oncontextrestored"
            | "oncopy"
            | "oncuechange"
            | "oncut"
            | "ondblclick"
            | "ondrag"
            | "ondragend"
            | "ondragenter"
            | "ondragleave"
            | "ondragover"
            | "ondragstart"
            | "ondrop"
            | "ondurationchange"
            | "onemptied"
            | "onended"
            | "onerror"
            | "onfocus"
            | "onfocusin"
            | "onfocusout"
            | "onformdata"
            | "ongotpointercapture"
            | "onhashchange"
            | "oninput"
            | "oninvalid"
            | "onkeydown"
            | "onkeypress"
            | "onkeyup"
            | "onlanguagechange"
            | "onload"
            | "onloadeddata"
            | "onloadedmetadata"
            | "onloadstart"
            | "onlostpointercapture"
            | "onmessage"
            | "onmessageerror"
            | "onmousedown"
            | "onmouseenter"
            | "onmouseleave"
            | "onmousemove"
            | "onmouseout"
            | "onmouseover"
            | "onmouseup"
            | "onoffline"
            | "ononline"
            | "onpagehide"
            | "onpageshow"
            | "onpaste"
            | "onpause"
            | "onplay"
            | "onplaying"
            | "onpointercancel"
            | "onpointerdown"
            | "onpointerenter"
            | "onpointerleave"
            | "onpointermove"
            | "onpointerout"
            | "onpointerover"
            | "onpointerup"
            | "onpopstate"
            | "onprogress"
            | "onratechange"
            | "onrejectionhandled"
            | "onreset"
            | "onresize"
            | "onscroll"
            | "onscrollend"
            | "onsearch"
            | "onsecuritypolicyviolation"
            | "onseeked"
            | "onseeking"
            | "onselect"
            | "onslotchange"
            | "onstalled"
            | "onstorage"
            | "onsubmit"
            | "onsuspend"
            | "ontimeupdate"
            | "ontoggle"
            | "ontouchcancel"
            | "ontouchend"
            | "ontouchmove"
            | "ontouchstart"
            | "ontransitioncancel"
            | "ontransitionend"
            | "ontransitionrun"
            | "ontransitionstart"
            | "onunhandledrejection"
            | "onunload"
            | "onvolumechange"
            | "onwaiting"
            | "onwheel"
    )
}

#[derive(Default)]
struct ExtractedTagDirectiveAttrs {
    outer_stmts: Vec<String>,
    scope_params: Vec<String>,
    inner_stmts: Vec<String>,
}

fn extract_tag_directive_attrs(
    attrs: &str,
    vue_mode: bool,
    is_html_element: bool,
    tag_mode: SfcTagMode,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    let extracted = extract_tag_directive_attrs_scoped(attrs, vue_mode, is_html_element, tag_mode)?;
    for stmt in extracted.outer_stmts {
        blocks.push((stmt, "sfc_tpl.ts"));
    }
    if !extracted.scope_params.is_empty() {
        if let Some(wrapped) = wrap_scoped_stmts(&extracted.scope_params, extracted.inner_stmts) {
            blocks.push((wrapped, "sfc_tpl.ts"));
        }
    } else {
        for stmt in extracted.inner_stmts {
            blocks.push((stmt, "sfc_tpl.ts"));
        }
    }
    Ok(())
}

fn extract_tag_directive_attrs_scoped(
    attrs: &str,
    vue_mode: bool,
    is_html_element: bool,
    tag_mode: SfcTagMode,
) -> Result<ExtractedTagDirectiveAttrs, ()> {
    let mut out = ExtractedTagDirectiveAttrs::default();
    let mut loop_scope_params: Vec<String> = Vec::new();
    let mut slot_scope_params: Vec<String> = Vec::new();
    let allow_jsx = tag_mode == SfcTagMode::Astro;
    let svelte_quoted_braces = tag_mode == SfcTagMode::Svelte;
    let allow_brace_exprs = tag_mode != SfcTagMode::Plain;
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        // Skip `{...}` expression attributes in Svelte/Astro (audited by brace extractor).
        if allow_brace_exprs && bytes[i] == b'{' {
            let end = find_matching_brace(attrs, i + 1, allow_jsx)?;
            i = end + 1;
            continue;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let attr_name = &attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut raw_val: Option<String> = None;
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(());
            }
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                let q = bytes[i];
                i += 1;
                let vstart = i;
                let mut saw_svelte_brace = false;
                let mut svelte_static_template = String::new();
                let mut has_svelte_static_text = false;
                let mut chunk_start = i;
                while i < bytes.len() && bytes[i] != q {
                    if svelte_quoted_braces && bytes[i] == b'{' {
                        let before = &attrs[chunk_start..i];
                        if !before.trim().is_empty() {
                            has_svelte_static_text = true;
                        }
                        svelte_static_template.push_str(before);
                        svelte_static_template.push('0');
                        saw_svelte_brace = true;
                        let end = find_matching_brace(attrs, i + 1, false)?;
                        i = end + 1;
                        chunk_start = i;
                        continue;
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(());
                }
                if saw_svelte_brace {
                    // Svelte `{...}` chunks inside quoted attributes are already audited as JS
                    // expressions by `extract_brace_tag_attr_exprs`. Skip wrapping pure `{expr}`
                    // bindings (e.g. `onclick="{function () { ... }}"`) as HTML handler statements,
                    // while still auditing any surrounding static handler code.
                    let tail = &attrs[chunk_start..i];
                    if !tail.trim().is_empty() {
                        has_svelte_static_text = true;
                    }
                    if has_svelte_static_text {
                        svelte_static_template.push_str(tail);
                        raw_val = Some(decode_html_entities(&svelte_static_template, true));
                    }
                } else {
                    raw_val = Some(decode_html_entities(&attrs[vstart..i], true));
                }
                i += 1;
            } else if allow_brace_exprs && bytes[i] == b'{' {
                let end = find_matching_brace(attrs, i + 1, allow_jsx)?;
                i = end + 1;
                continue;
            } else if allow_jsx && bytes[i] == b'`' {
                let end = skip_js_delimited_token(attrs, i, false, true, 0)?.ok_or(())?;
                i = end;
                continue;
            } else {
                // HTML5 unquoted attribute values run until ASCII whitespace (preserving `/` division operators).
                let vstart = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                raw_val = Some(decode_html_entities(&attrs[vstart..i], true));
            }
        }

        let lower_name = attr_name.to_ascii_lowercase();
        if vue_mode
            && (attr_name.starts_with(':')
                || attr_name.starts_with('@')
                || attr_name.starts_with('#')
                || attr_name.starts_with('.')
                || lower_name.starts_with("v-"))
            && let Some(lb) = attr_name.find('[')
        {
            // Match balanced outer `[...]` brackets so nested indexing like `:[keys[index]]="val"`
            // or `@[events[i]].prevent="fn"` audits the complete dynamic argument expression.
            let ab = attr_name.as_bytes();
            let mut depth = 1usize;
            let mut j = lb + 1;
            let mut q: Option<u8> = None;
            let mut close_idx: Option<usize> = None;
            while j < ab.len() {
                let c = ab[j];
                if let Some(quote) = q {
                    if c == b'\\' {
                        j = (j + 2).min(ab.len());
                        continue;
                    }
                    if c == quote {
                        q = None;
                    }
                    j += 1;
                    continue;
                }
                if c == b'\'' || c == b'"' {
                    q = Some(c);
                } else if c == b'[' {
                    depth += 1;
                } else if c == b']' {
                    depth -= 1;
                    if depth == 0 {
                        close_idx = Some(j);
                        break;
                    }
                }
                j += 1;
            }
            let Some(rb) = close_idx else {
                return Err(());
            };
            let dyn_arg = attr_name[lb + 1..rb].trim();
            if !dyn_arg.is_empty() {
                out.inner_stmts.push(format!("void (\n{dyn_arg}\n);"));
            }
        }

        let Some(val) = raw_val else {
            continue;
        };
        let trimmed = val.trim();
        if trimmed.is_empty() {
            continue;
        }

        let is_dom_event = is_html_element && is_known_html_event_handler_attr(&lower_name);
        if vue_mode {
            if lower_name == "v-for" {
                let (lhs, rhs) = split_top_level_keyword(trimmed, "in")
                    .or_else(|| split_top_level_keyword(trimmed, "of"))
                    .ok_or(())?;
                let lhs_trim = lhs.trim();
                let lhs_params = lhs_trim
                    .strip_prefix('(')
                    .and_then(|s| s.strip_suffix(')'))
                    .unwrap_or(lhs_trim);
                if !lhs_params.trim().is_empty() {
                    loop_scope_params.push(normalize_vue_v_for_params(lhs_params));
                }
                out.outer_stmts.push(format!("void (\n{}\n);", rhs.trim()));
            } else if attr_name.starts_with('#')
                || lower_name == "v-slot"
                || lower_name.starts_with("v-slot:")
            {
                slot_scope_params.push(trimmed.to_string());
            } else if attr_name.starts_with('@') || lower_name.starts_with("v-on:") {
                // Vue `v-on` accepts both expressions (including anonymous `function () { ... }`)
                // and inline statements (`a = 1; b = 2`). Prefer expression context when valid so
                // anonymous function expressions are not misparsed as nameless declarations.
                let expr_block = format!("void (\n{trimmed}\n);");
                let allocator = Allocator::default();
                if parse_js_ts(&allocator, &expr_block, Some(Path::new("sfc_tpl.ts"))).is_ok() {
                    out.inner_stmts.push(expr_block);
                } else {
                    out.inner_stmts
                        .push(format!("(() => {{\n{trimmed}\n}})();"));
                }
            } else if is_dom_event {
                out.inner_stmts
                    .push(format!("(() => {{\n{trimmed}\n}})();"));
            } else if attr_name.starts_with(':')
                || attr_name.starts_with('.')
                || lower_name.starts_with("v-")
            {
                out.inner_stmts.push(format!("void (\n{trimmed}\n);"));
            }
        } else if is_dom_event {
            out.inner_stmts
                .push(format!("(() => {{\n{trimmed}\n}})();"));
        }
    }
    // Always nest Vue `v-slot` scopes inside `v-for` scopes regardless of attribute order.
    out.scope_params.extend(loop_scope_params);
    out.scope_params.extend(slot_scope_params);
    Ok(out)
}

fn extract_svelte_let_bindings(attrs: &str) -> Result<Vec<String>, ()> {
    let mut bindings = Vec::new();
    let ab = attrs.as_bytes();
    let mut i = 0usize;
    while i < ab.len() {
        while i < ab.len() && (ab[i].is_ascii_whitespace() || ab[i] == b'/') {
            i += 1;
        }
        if i >= ab.len() {
            break;
        }
        if ab[i] == b'{' {
            let end = find_matching_brace(attrs, i + 1, false)?;
            i = end + 1;
            continue;
        }
        let name_start = i;
        while i < ab.len() && !ab[i].is_ascii_whitespace() && ab[i] != b'=' && ab[i] != b'/' {
            i += 1;
        }
        let attr_name = &attrs[name_start..i];
        while i < ab.len() && ab[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < ab.len() && ab[i] == b'=' {
            i += 1;
            while i < ab.len() && ab[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= ab.len() {
                return Err(());
            }
            if ab[i] == b'{' {
                let end = find_matching_brace(attrs, i + 1, false)?;
                if attr_name.starts_with("let:") {
                    let pat = attrs[i + 1..end].trim();
                    if pat.is_empty() {
                        return Err(());
                    }
                    bindings.push(pat.to_string());
                }
                i = end + 1;
            } else if ab[i] == b'"' || ab[i] == b'\'' {
                let q = ab[i];
                i += 1;
                while i < ab.len() && ab[i] != q {
                    if ab[i] == b'{' {
                        let end = find_matching_brace(attrs, i + 1, false)?;
                        i = end + 1;
                        continue;
                    }
                    i += 1;
                }
                if i >= ab.len() {
                    return Err(());
                }
                if attr_name.starts_with("let:") {
                    return Err(());
                }
                i += 1;
            } else {
                let vstart = i;
                while i < ab.len() && !ab[i].is_ascii_whitespace() && ab[i] != b'/' {
                    i += 1;
                }
                if attr_name.starts_with("let:") {
                    let pat = attrs[vstart..i].trim();
                    if pat.is_empty() {
                        return Err(());
                    }
                    bindings.push(pat.to_string());
                }
            }
        } else if let Some(short_name) = attr_name.strip_prefix("let:")
            && !short_name.is_empty()
        {
            bindings.push(short_name.to_string());
        }
    }
    Ok(bindings)
}

fn extract_brace_tag_attr_exprs(
    attrs: &str,
    kind: &str,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    // Audit `{...}` expressions inside tag attributes:
    // - Svelte evaluates `{expr}` BOTH unquoted (`on:click={fn}`) AND inside quoted attribute
    //   values (`title="hello {expr}"`), EXCEPT `let:<prop>={<pattern>}` slot-binding directives
    //   which are scoped as arrow parameters by `extract_svelte_let_bindings`.
    // - Astro evaluates `{expr}` ONLY outside quoted HTML attribute values (`title={expr}`,
    //   `define:vars={{ ... }}`, `{...spread}`).
    let allow_jsx = kind == "astro";
    let mut ai = 0usize;
    let ab = attrs.as_bytes();
    let mut q: Option<u8> = None;
    let mut cur_attr_is_svelte_let = false;
    while ai < ab.len() {
        if let Some(quote) = q {
            if ab[ai] == quote {
                q = None;
                ai += 1;
                continue;
            }
            if kind == "svelte" && ab[ai] == b'{' {
                let end = find_matching_brace(attrs, ai + 1, false)?;
                // Svelte decodes HTML entities only in attribute text chunks, never inside `{...}`
                // JS expression chunks (e.g. `title="{label === '&apos;' ? 'yes' : 'no'}"`).
                push_brace_expr(&attrs[ai + 1..end], kind, blocks)?;
                ai = end + 1;
                continue;
            }
            ai += 1;
            continue;
        }
        if ab[ai].is_ascii_whitespace() || ab[ai] == b'/' {
            ai += 1;
            continue;
        }
        if ab[ai] == b'=' {
            ai += 1;
            continue;
        }
        if ab[ai] == b'"' || ab[ai] == b'\'' {
            cur_attr_is_svelte_let = false;
            q = Some(ab[ai]);
            ai += 1;
            continue;
        }
        if allow_jsx && ab[ai] == b'`' {
            cur_attr_is_svelte_let = false;
            let end = skip_js_delimited_token(attrs, ai, false, true, 0)?.ok_or(())?;
            push_brace_expr(&attrs[ai..end], kind, blocks)?;
            ai = end;
            continue;
        }
        if ab[ai] == b'{' {
            let end = find_matching_brace(attrs, ai + 1, allow_jsx)?;
            if !cur_attr_is_svelte_let {
                push_brace_expr(&attrs[ai + 1..end], kind, blocks)?;
            }
            cur_attr_is_svelte_let = false;
            ai = end + 1;
            continue;
        }
        let name_start = ai;
        while ai < ab.len()
            && !ab[ai].is_ascii_whitespace()
            && !matches!(ab[ai], b'=' | b'/' | b'{' | b'"' | b'\'' | b'`')
        {
            ai += 1;
        }
        let attr_tok = &attrs[name_start..ai];
        cur_attr_is_svelte_let = kind == "svelte" && attr_tok.starts_with("let:");
    }
    Ok(())
}

/// Native HTML elements in Astro that treat their inner content as a single raw text span with
/// expression parsing disabled (`SYNTAX_SPEC.md` §3.2). Lowercase only so capitalized Astro
/// components like `<Iframe>` or `<Title>` are treated as normal components.
fn is_astro_raw_no_expr_tag(tag_name: &str) -> bool {
    matches!(tag_name, "iframe" | "noembed" | "noframes" | "xmp")
}

fn is_astro_rcdata_expr_tag(tag_name: &str) -> bool {
    matches!(tag_name, "title" | "textarea")
}

fn extract_rcdata_brace_exprs(
    body: &str,
    kind: &str,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    let allow_jsx = kind == "astro";
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let end = find_matching_brace(body, i + 1, allow_jsx)?;
            push_brace_expr(&body[i + 1..end], kind, blocks)?;
            i = end + 1;
            continue;
        }
        i += 1;
    }
    Ok(())
}

struct SvelteScopeFrame {
    kind: &'static str,
    params: Option<String>,
    snippet_sig: Option<String>,
    let_tag: Option<(String, usize)>,
    stmts: Vec<String>,
}

fn svelte_emit_stmt(
    scope_stack: &mut [SvelteScopeFrame],
    blocks: &mut Vec<(String, &'static str)>,
    stmt: String,
) {
    if let Some(top) = scope_stack.last_mut() {
        top.stmts.push(stmt);
    } else {
        blocks.push((stmt, "sfc_tpl.ts"));
    }
}

fn svelte_finalize_branch(
    params: Option<&str>,
    snippet_sig: Option<&str>,
    stmts: Vec<String>,
) -> Option<String> {
    if let Some(sig) = snippet_sig {
        let body = stmts.join("\n");
        return Some(format!("function {sig} {{\n{body}\n}}"));
    }
    if let Some(p) = params {
        let body = stmts.join("\n");
        return Some(format!("(({p}) => {{\n{body}\n}})(undefined);"));
    }
    if stmts.is_empty() {
        None
    } else {
        Some(format!("{{\n{}\n}}", stmts.join("\n")))
    }
}

fn svelte_pop_and_finalize_frame(
    scope_stack: &mut Vec<SvelteScopeFrame>,
    blocks: &mut Vec<(String, &'static str)>,
) {
    let Some(frame) = scope_stack.pop() else {
        return;
    };
    if let Some(stmt) = svelte_finalize_branch(
        frame.params.as_deref(),
        frame.snippet_sig.as_deref(),
        frame.stmts,
    ) {
        svelte_emit_stmt(scope_stack, blocks, stmt);
    }
}

fn extract_brace_template_blocks(
    markup: &str,
    kind: &str,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    let bytes = markup.as_bytes();
    let lower_markup = markup.to_ascii_lowercase();
    let allow_jsx = kind == "astro";
    let tag_mode = if kind == "astro" {
        SfcTagMode::Astro
    } else {
        SfcTagMode::Svelte
    };
    let mut math_depth: usize = 0;
    let mut svelte_scope_stack: Vec<SvelteScopeFrame> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"</") {
            let tag_end = find_html_tag_end_mode(markup, i + 2, tag_mode)?;
            let close_name = markup[i + 2..tag_end]
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or("");
            if kind == "astro" {
                if close_name == "math" {
                    math_depth = math_depth.saturating_sub(1);
                }
            } else if kind == "svelte"
                && let Some(pos) = svelte_scope_stack.iter().rposition(|f| {
                    f.let_tag
                        .as_ref()
                        .is_some_and(|(t, _)| t.eq_ignore_ascii_case(close_name))
                })
            {
                let should_pop = if let Some((_, depth)) = svelte_scope_stack[pos].let_tag.as_mut()
                {
                    if *depth > 0 {
                        *depth -= 1;
                        false
                    } else {
                        true
                    }
                } else {
                    false
                };
                if should_pop {
                    while svelte_scope_stack.len() > pos {
                        svelte_pop_and_finalize_frame(&mut svelte_scope_stack, blocks);
                    }
                }
            }
            i = tag_end + 1;
            continue;
        }
        if bytes[i] == b'<'
            && bytes
                .get(i + 1)
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            let tag_end = find_html_tag_end_mode(markup, i + 1, tag_mode)?;
            let tag_body = &markup[i + 1..tag_end];
            let tag_name_end = tag_body
                .find(|c: char| c.is_ascii_whitespace() || c == '/')
                .unwrap_or(tag_body.len());
            let tag_name = &tag_body[..tag_name_end];
            let attrs = &tag_body[tag_name_end..];
            let lower_attrs = attrs.to_ascii_lowercase();
            let self_closing = tag_body.trim_end().ends_with('/') || is_html_void_tag(tag_name);
            let is_html_el = tag_name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase())
                && !is_astro_component_js_ref(tag_name);

            let let_bindings = if kind == "svelte" {
                extract_svelte_let_bindings(attrs)?
            } else {
                Vec::new()
            };
            let pushed_let_frame = !let_bindings.is_empty();
            if kind == "svelte"
                && !self_closing
                && !pushed_let_frame
                && let Some(frame) = svelte_scope_stack.iter_mut().rev().find(|f| {
                    f.let_tag
                        .as_ref()
                        .is_some_and(|(t, _)| t.eq_ignore_ascii_case(tag_name))
                })
                && let Some((_, depth)) = frame.let_tag.as_mut()
            {
                *depth += 1;
            }
            if pushed_let_frame {
                svelte_scope_stack.push(SvelteScopeFrame {
                    kind: "let",
                    params: Some(let_bindings.join(", ")),
                    snippet_sig: None,
                    let_tag: (!self_closing).then(|| (tag_name.to_string(), 0)),
                    stmts: Vec::new(),
                });
            }

            // Audit inline HTML `onclick="..."` handlers on HTML elements (even inside `<math>`),
            // and `{...}` / backtick attribute expressions when expression parsing is active.
            if kind == "svelte" && !svelte_scope_stack.is_empty() {
                let mut attr_blocks: Vec<(String, &'static str)> = Vec::new();
                extract_tag_directive_attrs(attrs, false, is_html_el, tag_mode, &mut attr_blocks)?;
                if math_depth == 0 {
                    extract_brace_tag_attr_exprs(attrs, kind, &mut attr_blocks)?;
                }
                for (stmt, _) in attr_blocks {
                    svelte_emit_stmt(&mut svelte_scope_stack, blocks, stmt);
                }
            } else {
                extract_tag_directive_attrs(attrs, false, is_html_el, tag_mode, blocks)?;
                if math_depth == 0 {
                    extract_brace_tag_attr_exprs(attrs, kind, blocks)?;
                }
            }
            if pushed_let_frame && self_closing {
                svelte_pop_and_finalize_frame(&mut svelte_scope_stack, blocks);
            }

            if kind == "astro" {
                if tag_name == "plaintext" && !self_closing {
                    break;
                }
                if html_attrs_has_name_mode(&lower_attrs, "is:raw", tag_mode)
                    || is_astro_raw_no_expr_tag(tag_name)
                {
                    if self_closing {
                        i = tag_end + 1;
                    } else {
                        let close_kw = format!("</{}", tag_name.to_ascii_lowercase());
                        let (_, close_gt) =
                            find_html_end_tag(&lower_markup, tag_end + 1, &close_kw)?;
                        i = close_gt + 1;
                    }
                    continue;
                }
                if tag_name == "math" && !self_closing {
                    math_depth += 1;
                    i = tag_end + 1;
                    continue;
                }
            }
            if is_astro_rcdata_expr_tag(tag_name) && !self_closing {
                let close_kw = format!("</{}", tag_name.to_ascii_lowercase());
                let (body_end, close_gt) =
                    find_html_end_tag(&lower_markup, tag_end + 1, &close_kw)?;
                if math_depth == 0 {
                    if kind == "svelte" && !svelte_scope_stack.is_empty() {
                        let mut rc_blocks: Vec<(String, &'static str)> = Vec::new();
                        extract_rcdata_brace_exprs(
                            &markup[tag_end + 1..body_end],
                            kind,
                            &mut rc_blocks,
                        )?;
                        for (stmt, _) in rc_blocks {
                            svelte_emit_stmt(&mut svelte_scope_stack, blocks, stmt);
                        }
                    } else {
                        extract_rcdata_brace_exprs(&markup[tag_end + 1..body_end], kind, blocks)?;
                    }
                }
                if pushed_let_frame {
                    svelte_pop_and_finalize_frame(&mut svelte_scope_stack, blocks);
                }
                i = close_gt + 1;
                continue;
            }

            i = tag_end + 1;
            continue;
        }
        if bytes[i] == b'{' && math_depth == 0 {
            let end = find_matching_brace(markup, i + 1, allow_jsx)?;
            if kind == "svelte" {
                push_svelte_scoped_brace_expr(
                    &markup[i + 1..end],
                    &mut svelte_scope_stack,
                    blocks,
                )?;
            } else {
                push_brace_expr(&markup[i + 1..end], kind, blocks)?;
            }
            i = end + 1;
            continue;
        }
        i += 1;
    }
    while !svelte_scope_stack.is_empty() {
        svelte_pop_and_finalize_frame(&mut svelte_scope_stack, blocks);
    }
    Ok(())
}

fn find_matching_brace(src: &str, start: usize, allow_jsx: bool) -> Result<usize, ()> {
    find_matching_brace_internal(src, start, allow_jsx, 0)
}

fn starts_astro_jsx_tag(bytes: &[u8], i: usize) -> bool {
    if bytes.get(i) != Some(&b'<') {
        return false;
    }
    // Fragment `<>`
    if bytes.get(i + 1) == Some(&b'>') {
        return true;
    }
    // Element `<tagName ...>` — tag name must start with `[A-Za-z_]` and terminate cleanly
    // at whitespace, `/`, or `>` (excluding TypeScript generic arrows like `<T,>(x: T) => x`).
    if !bytes
        .get(i + 1)
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
    {
        return false;
    }
    let mut k = i + 2;
    while k < bytes.len()
        && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'_' | b'-' | b'.' | b':'))
    {
        k += 1;
    }
    bytes
        .get(k)
        .is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
}

fn consume_astro_jsx_raw_text(
    src: &str,
    body_start: usize,
    tag_name: &str,
    attrs: &str,
    extra_blocks: Option<&mut Vec<(String, &'static str)>>,
) -> Result<usize, ()> {
    let lower = src.to_ascii_lowercase();
    let close_kw = format!("</{}", tag_name.to_ascii_lowercase());
    let (body_end, close_gt) = find_html_end_tag(&lower, body_start, &close_kw)?;
    if tag_name == "script"
        && let Some(blocks) = extra_blocks
    {
        let lower_attrs = attrs.to_ascii_lowercase();
        if html_attrs_has_name_mode(&lower_attrs, "src", SfcTagMode::Astro) {
            return Err(());
        }
        if !script_type_is_non_executable_data(&lower_attrs) {
            let virtual_name = if lower_attrs.contains("tsx") {
                "sfc.tsx"
            } else if lower_attrs.contains("jsx") {
                "sfc.jsx"
            } else if lower_attrs.contains("ts") {
                "sfc.ts"
            } else {
                "sfc.js"
            };
            let audited =
                rewrite_astro_define_vars_script(&src[body_start..body_end], attrs, virtual_name);
            blocks.push((audited, virtual_name));
        }
    }
    Ok(close_gt + 1)
}

/// Extracts injected variable bindings from an Astro `<script define:vars={{ ... }}>` opening-tag
/// attribute list and wraps the script body in an IIFE scope so injected bindings (e.g. `parent`,
/// `window`, `title`) are in scope during standalone auditing without leaking outside the script.
fn rewrite_astro_define_vars_script(
    script_body: &str,
    raw_open_attrs: &str,
    vname: &'static str,
) -> String {
    let Some(expr) = extract_astro_define_vars_expr(raw_open_attrs) else {
        return script_body.to_string();
    };
    let wrapped = format!("const __astro_vars = (\n{expr}\n);\n");
    let var_alloc = Allocator::default();
    let Ok(var_parsed) = parse_js_ts(&var_alloc, &wrapped, Some(Path::new("astro_vars.ts"))) else {
        return script_body.to_string();
    };
    let Some(Statement::VariableDeclaration(vd)) = var_parsed.program.body.first() else {
        return script_body.to_string();
    };
    let Some(init) = vd.declarations.first().and_then(|d| d.init.as_ref()) else {
        return script_body.to_string();
    };
    let Expression::ObjectExpression(obj) = unwrap_ts_and_parens_ws(init) else {
        return script_body.to_string();
    };

    let body_alloc = Allocator::default();
    let Ok(body_parsed) = parse_js_ts(&body_alloc, script_body, Some(Path::new(vname))) else {
        return script_body.to_string();
    };
    let mut existing_lexicals = VueBindingCollector::default();
    existing_lexicals.scan_script_types_and_lexicals(&body_parsed.program);

    let mut seen: HashSet<String> = HashSet::new();
    let mut param_names: Vec<String> = Vec::new();
    let mut literal_decls: Vec<(String, String)> = Vec::new();
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            continue;
        };
        if p.key.is_computed() {
            continue;
        }
        let key_name = match &p.key {
            oxc_ast::ast::PropertyKey::StaticIdentifier(id) => Some(id.name.as_str()),
            oxc_ast::ast::PropertyKey::StringLiteral(s) => s.value.as_str(),
            _ => None,
        };
        let Some(name) = key_name else {
            continue;
        };
        if !is_safe_vue_template_param_ident(name)
            || existing_lexicals.lexical_bindings.contains(name)
            || !seen.insert(name.to_string())
        {
            continue;
        }
        let val = unwrap_ts_and_parens_ws(&p.value);
        let is_primitive_lit = matches!(
            val,
            Expression::StringLiteral(_)
                | Expression::NumericLiteral(_)
                | Expression::BooleanLiteral(_)
                | Expression::NullLiteral(_)
        );
        if is_primitive_lit {
            let s = val.span();
            let lit_src = wrapped[s.start as usize..s.end as usize].trim().to_string();
            literal_decls.push((name.to_string(), lit_src));
        } else {
            param_names.push(name.to_string());
        }
    }
    if param_names.is_empty() && literal_decls.is_empty() {
        return script_body.to_string();
    }

    let mut top_level: Vec<&str> = Vec::new();
    let mut body_stmts: Vec<&str> = Vec::new();
    for stmt in &body_parsed.program.body {
        let s = stmt.span();
        let text = script_body[s.start as usize..s.end as usize].trim();
        match stmt {
            Statement::ImportDeclaration(_)
            | Statement::TSImportEqualsDeclaration(_)
            | Statement::ExportFromDeclaration(_)
            | Statement::ExportAllDeclaration(_) => top_level.push(text),
            other if other.is_declaration() && text.starts_with("declare ") => {
                top_level.push(text);
            }
            _ => body_stmts.push(text),
        }
    }

    let mut out = String::new();
    for comment in &body_parsed.program.comments {
        let s = comment.span;
        let text = script_body[s.start as usize..s.end as usize].trim();
        if text.contains("@jsx") {
            out.push_str(text);
            out.push('\n');
        }
    }
    for s in top_level {
        out.push_str(s);
        out.push('\n');
    }
    out.push_str("((");
    out.push_str(&param_names.join(", "));
    out.push_str(") => {\n");
    for (name, lit_src) in literal_decls {
        out.push_str("let ");
        out.push_str(&name);
        out.push_str(" = ");
        out.push_str(&lit_src);
        out.push_str(";\n");
    }
    for s in body_stmts {
        out.push_str(s);
        out.push_str("\n;\n");
    }
    out.push_str("})(undefined);\n");
    out
}

fn extract_astro_define_vars_expr(raw_open_attrs: &str) -> Option<&str> {
    let bytes = raw_open_attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'{' {
            let end = find_matching_brace(raw_open_attrs, i + 1, false).ok()?;
            i = end + 1;
            continue;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'/' | b'>')
        {
            i += 1;
        }
        let attr_name = &raw_open_attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'{' {
            let end = find_matching_brace(raw_open_attrs, i + 1, false).ok()?;
            if attr_name.eq_ignore_ascii_case("define:vars") {
                return Some(&raw_open_attrs[i + 1..end]);
            }
            i = end + 1;
        } else if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else if bytes[i] == b'`' {
            let end = skip_js_delimited_token(raw_open_attrs, i, false, false, 0).ok()??;
            i = end;
        } else {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                i += 1;
            }
        }
    }
    None
}

fn parse_astro_jsx_opening_tag(
    src: &str,
    start: usize,
    nesting: usize,
) -> Result<(usize, &str, &str, bool), ()> {
    let bytes = src.as_bytes();
    if bytes.get(start) != Some(&b'<') {
        return Err(());
    }
    if bytes.get(start + 1) == Some(&b'>') {
        return Ok((start + 2, "", "", false));
    }
    if !starts_astro_jsx_tag(bytes, start) {
        return Err(());
    }
    let tag_end = find_html_tag_end_internal(src, start + 1, SfcTagMode::Astro, nesting + 1)?;
    let tag_body = &src[start + 1..tag_end];
    let name_end = tag_body
        .find(|c: char| c.is_ascii_whitespace() || c == '/')
        .unwrap_or(tag_body.len());
    let tag_name = &tag_body[..name_end];
    let attrs = &tag_body[name_end..];
    let self_closing = tag_body.trim_end().ends_with('/') || is_html_void_tag(tag_name);
    Ok((tag_end + 1, tag_name, attrs, self_closing))
}

fn is_html_optional_end_tag(tag_lower: &str) -> bool {
    matches!(
        tag_lower,
        "li" | "dt"
            | "dd"
            | "p"
            | "option"
            | "optgroup"
            | "tr"
            | "td"
            | "th"
            | "thead"
            | "tbody"
            | "tfoot"
            | "colgroup"
            | "rt"
            | "rp"
            | "head"
            | "body"
            | "html"
    )
}

fn auto_close_html_optional_on_open(stack: &mut Vec<String>, child_lower: &str) {
    while let Some(top) = stack.last().map(String::as_str) {
        let should_pop = match child_lower {
            "li" => top == "li",
            "dt" | "dd" => matches!(top, "dt" | "dd"),
            "option" => top == "option",
            "optgroup" => matches!(top, "option" | "optgroup"),
            "td" | "th" => matches!(top, "td" | "th"),
            "tr" => matches!(top, "td" | "th" | "tr"),
            "thead" | "tbody" | "tfoot" => {
                matches!(
                    top,
                    "td" | "th" | "tr" | "thead" | "tbody" | "tfoot" | "colgroup"
                )
            }
            "rt" | "rp" => matches!(top, "rt" | "rp"),
            "p" | "address" | "article" | "aside" | "blockquote" | "details" | "dialog" | "div"
            | "dl" | "fieldset" | "figcaption" | "figure" | "footer" | "form" | "h1" | "h2"
            | "h3" | "h4" | "h5" | "h6" | "header" | "hgroup" | "hr" | "main" | "menu" | "nav"
            | "ol" | "pre" | "search" | "section" | "table" | "ul" => top == "p",
            _ => false,
        };
        if should_pop {
            stack.pop();
        } else {
            break;
        }
    }
}

fn pop_astro_close_tag(stack: &mut Vec<String>, close_name: &str) -> Result<(), ()> {
    let Some(match_pos) = stack.iter().rposition(|t| t == close_name) else {
        return Err(());
    };
    if stack[match_pos + 1..]
        .iter()
        .all(|t| is_html_optional_end_tag(t))
    {
        stack.truncate(match_pos);
        Ok(())
    } else {
        Err(())
    }
}

fn skip_astro_jsx_element(src: &str, start: usize, nesting: usize) -> Result<usize, ()> {
    if nesting > MAX_SFC_TEMPLATE_NESTING {
        return Err(());
    }
    let bytes = src.as_bytes();
    let (mut i, root_name, root_attrs, root_self_closing) =
        parse_astro_jsx_opening_tag(src, start, nesting)?;
    if root_self_closing {
        return Ok(i);
    }
    let lower_root_attrs = root_attrs.to_ascii_lowercase();
    if root_name == "plaintext" {
        return Ok(bytes.len());
    }
    if root_name == "script"
        || root_name == "style"
        || is_astro_raw_no_expr_tag(root_name)
        || html_attrs_has_name_mode(&lower_root_attrs, "is:raw", SfcTagMode::Astro)
    {
        return consume_astro_jsx_raw_text(src, i, root_name, root_attrs, None);
    }
    if is_astro_rcdata_expr_tag(root_name) {
        let lower = src.to_ascii_lowercase();
        let close_kw = format!("</{}", root_name.to_ascii_lowercase());
        let (_, close_gt) = find_html_end_tag(&lower, i, &close_kw)?;
        return Ok(close_gt + 1);
    }

    let mut stack: Vec<String> = vec![root_name.to_ascii_lowercase()];
    let mut math_depth: usize = usize::from(root_name == "math");
    while i < bytes.len() && !stack.is_empty() {
        if bytes[i] == b'{' && math_depth == 0 {
            let close = find_matching_brace_internal(src, i + 1, true, nesting + 1)?;
            i = close + 1;
            continue;
        }
        if bytes[i..].starts_with(b"<!--") {
            let after = i + 4;
            let Some(end_rel) = src[after..].find("-->") else {
                return Err(());
            };
            i = after + end_rel + 3;
            continue;
        }
        if bytes[i..].starts_with(b"</") {
            let close_gt = find_html_tag_end_internal(src, i + 2, SfcTagMode::Astro, nesting + 1)?;
            let close_raw = src[i + 2..close_gt]
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or("");
            let close_name = close_raw.to_ascii_lowercase();
            pop_astro_close_tag(&mut stack, &close_name)?;
            if close_raw == "math" {
                math_depth = math_depth.saturating_sub(1);
            }
            i = close_gt + 1;
            continue;
        }
        if starts_astro_jsx_tag(bytes, i) {
            let (after_open, child_name, child_attrs, child_self_closing) =
                parse_astro_jsx_opening_tag(src, i, nesting)?;
            let child_lower = child_name.to_ascii_lowercase();
            auto_close_html_optional_on_open(&mut stack, &child_lower);
            if !child_self_closing {
                let lower_child_attrs = child_attrs.to_ascii_lowercase();
                if child_name == "plaintext" {
                    return Ok(bytes.len());
                }
                if child_name == "script"
                    || child_name == "style"
                    || is_astro_raw_no_expr_tag(child_name)
                    || html_attrs_has_name_mode(&lower_child_attrs, "is:raw", SfcTagMode::Astro)
                {
                    i = consume_astro_jsx_raw_text(src, after_open, child_name, child_attrs, None)?;
                    continue;
                }
                if is_astro_rcdata_expr_tag(child_name) {
                    let lower = src.to_ascii_lowercase();
                    let close_kw = format!("</{child_lower}");
                    let (_, close_gt) = find_html_end_tag(&lower, after_open, &close_kw)?;
                    i = close_gt + 1;
                    continue;
                }
                if child_name == "math" {
                    math_depth += 1;
                }
                stack.push(child_lower);
            }
            i = after_open;
            continue;
        }
        i += 1;
    }

    if !stack.is_empty() {
        return Err(());
    }
    Ok(i)
}

fn is_astro_component_js_ref(tag_name: &str) -> bool {
    let Some(first) = tag_name.bytes().next() else {
        return false;
    };
    let is_component = first.is_ascii_uppercase() || first == b'_' || tag_name.contains('.');
    if !is_component {
        return false;
    }
    !tag_name.starts_with('.')
        && !tag_name.ends_with('.')
        && !tag_name.contains("..")
        && tag_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.'))
}

fn lower_astro_jsx_attrs(
    tag_name: &str,
    attrs: &str,
    expr_enabled: bool,
    parts: &mut Vec<String>,
    blocks: &mut Vec<(String, &'static str)>,
    nesting: usize,
) -> Result<(), ()> {
    let lower_attrs = attrs.to_ascii_lowercase();
    if tag_name == "script" && html_attrs_has_name_mode(&lower_attrs, "src", SfcTagMode::Astro) {
        return Err(());
    }
    let is_html_el = tag_name
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase())
        && !is_astro_component_js_ref(tag_name);
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'{' {
            let end = find_matching_brace_internal(attrs, i + 1, true, nesting + 1)?;
            if expr_enabled {
                let inner = attrs[i + 1..end].trim();
                if !inner.is_empty() && !is_comment_only_js(inner) {
                    if let Some(spread_rest) = inner.strip_prefix("...") {
                        let lowered = lower_astro_expr(spread_rest, blocks, nesting + 1)?;
                        if !lowered.trim().is_empty() {
                            parts.push(format!("({{ ...(\n{lowered}\n) }})"));
                        }
                    } else {
                        let lowered = lower_astro_expr(inner, blocks, nesting + 1)?;
                        if !lowered.trim().is_empty() {
                            parts.push(format!("(\n{lowered}\n)"));
                        }
                    }
                }
            }
            i = end + 1;
            continue;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let attr_name = &attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(());
        }
        let lower_name = attr_name.to_ascii_lowercase();
        let is_dom_event = is_html_el && is_known_html_event_handler_attr(&lower_name);
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let vstart = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(());
            }
            if is_dom_event {
                let decoded = decode_html_entities(&attrs[vstart..i], true);
                let trimmed = decoded.trim();
                if !trimmed.is_empty() {
                    parts.push(format!("(() => {{\n{trimmed}\n}})"));
                }
            }
            i += 1;
        } else if bytes[i] == b'{' {
            let end = find_matching_brace_internal(attrs, i + 1, true, nesting + 1)?;
            if expr_enabled {
                let inner = attrs[i + 1..end].trim();
                if !inner.is_empty() && !is_comment_only_js(inner) {
                    let lowered = lower_astro_expr(inner, blocks, nesting + 1)?;
                    if !lowered.trim().is_empty() {
                        parts.push(format!("(\n{lowered}\n)"));
                    }
                }
            }
            i = end + 1;
        } else if bytes[i] == b'`' {
            let end = skip_js_delimited_token(attrs, i, false, true, nesting + 1)?.ok_or(())?;
            if expr_enabled {
                let lowered = lower_astro_expr(&attrs[i..end], blocks, nesting + 1)?;
                parts.push(lowered);
            }
            i = end;
        } else {
            let vstart = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if is_dom_event {
                let decoded = decode_html_entities(&attrs[vstart..i], true);
                let trimmed = decoded.trim();
                if !trimmed.is_empty() {
                    parts.push(format!("(() => {{\n{trimmed}\n}})"));
                }
            }
        }
    }
    Ok(())
}

fn lower_astro_jsx_element(
    src: &str,
    start: usize,
    blocks: &mut Vec<(String, &'static str)>,
    nesting: usize,
) -> Result<(usize, String), ()> {
    if nesting > MAX_SFC_TEMPLATE_NESTING {
        return Err(());
    }
    let bytes = src.as_bytes();
    let mut parts: Vec<String> = Vec::new();
    let (mut i, root_name, root_attrs, root_self_closing) =
        parse_astro_jsx_opening_tag(src, start, nesting)?;
    if is_astro_component_js_ref(root_name) {
        parts.push(root_name.to_string());
    }
    if !root_name.is_empty() {
        lower_astro_jsx_attrs(root_name, root_attrs, true, &mut parts, blocks, nesting)?;
    }

    let format_parts = |parts: Vec<String>| -> String {
        if parts.is_empty() {
            "(null)".to_string()
        } else {
            format!("[{}]", parts.join(", "))
        }
    };

    if root_self_closing {
        return Ok((i, format_parts(parts)));
    }

    let lower_root_attrs = root_attrs.to_ascii_lowercase();
    if root_name == "plaintext" {
        return Ok((bytes.len(), format_parts(parts)));
    }
    if root_name == "script"
        || root_name == "style"
        || is_astro_raw_no_expr_tag(root_name)
        || html_attrs_has_name_mode(&lower_root_attrs, "is:raw", SfcTagMode::Astro)
    {
        let next = consume_astro_jsx_raw_text(src, i, root_name, root_attrs, Some(blocks))?;
        return Ok((next, format_parts(parts)));
    }
    if is_astro_rcdata_expr_tag(root_name) {
        let lower = src.to_ascii_lowercase();
        let close_kw = format!("</{}", root_name.to_ascii_lowercase());
        let (body_end, close_gt) = find_html_end_tag(&lower, i, &close_kw)?;
        let body = &src[i..body_end];
        let mut bi = 0usize;
        while bi < body.len() {
            if body.as_bytes()[bi] == b'{' {
                let end = find_matching_brace_internal(body, bi + 1, true, nesting + 1)?;
                let inner = body[bi + 1..end].trim();
                if !inner.is_empty() && !is_comment_only_js(inner) {
                    let lowered = lower_astro_expr(inner, blocks, nesting + 1)?;
                    if !lowered.trim().is_empty() {
                        parts.push(format!("(\n{lowered}\n)"));
                    }
                }
                bi = end + 1;
                continue;
            }
            bi += 1;
        }
        return Ok((close_gt + 1, format_parts(parts)));
    }

    let mut stack: Vec<String> = vec![root_name.to_ascii_lowercase()];
    let mut math_depth: usize = usize::from(root_name == "math");
    while i < bytes.len() && !stack.is_empty() {
        if bytes[i] == b'{' && math_depth == 0 {
            let close = find_matching_brace_internal(src, i + 1, true, nesting + 1)?;
            let inner = src[i + 1..close].trim();
            if !inner.is_empty() && !is_comment_only_js(inner) {
                let lowered = lower_astro_expr(inner, blocks, nesting + 1)?;
                if !lowered.trim().is_empty() {
                    parts.push(format!("(\n{lowered}\n)"));
                }
            }
            i = close + 1;
            continue;
        }
        if bytes[i..].starts_with(b"<!--") {
            let after = i + 4;
            let Some(end_rel) = src[after..].find("-->") else {
                return Err(());
            };
            i = after + end_rel + 3;
            continue;
        }
        if bytes[i..].starts_with(b"</") {
            let close_gt = find_html_tag_end_internal(src, i + 2, SfcTagMode::Astro, nesting + 1)?;
            let close_raw = src[i + 2..close_gt]
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or("");
            let close_name = close_raw.to_ascii_lowercase();
            pop_astro_close_tag(&mut stack, &close_name)?;
            if close_raw == "math" {
                math_depth = math_depth.saturating_sub(1);
            }
            i = close_gt + 1;
            continue;
        }
        if starts_astro_jsx_tag(bytes, i) {
            let (after_open, child_name, child_attrs, child_self_closing) =
                parse_astro_jsx_opening_tag(src, i, nesting)?;
            let child_lower = child_name.to_ascii_lowercase();
            auto_close_html_optional_on_open(&mut stack, &child_lower);
            if math_depth == 0 && is_astro_component_js_ref(child_name) {
                parts.push(child_name.to_string());
            }
            if !child_name.is_empty() {
                lower_astro_jsx_attrs(
                    child_name,
                    child_attrs,
                    math_depth == 0,
                    &mut parts,
                    blocks,
                    nesting,
                )?;
            }
            if !child_self_closing {
                let lower_child_attrs = child_attrs.to_ascii_lowercase();
                if child_name == "plaintext" {
                    return Ok((bytes.len(), format_parts(parts)));
                }
                if child_name == "script"
                    || child_name == "style"
                    || is_astro_raw_no_expr_tag(child_name)
                    || html_attrs_has_name_mode(&lower_child_attrs, "is:raw", SfcTagMode::Astro)
                {
                    i = consume_astro_jsx_raw_text(
                        src,
                        after_open,
                        child_name,
                        child_attrs,
                        Some(blocks),
                    )?;
                    continue;
                }
                if is_astro_rcdata_expr_tag(child_name) {
                    let lower = src.to_ascii_lowercase();
                    let close_kw = format!("</{child_lower}");
                    let (body_end, close_gt) = find_html_end_tag(&lower, after_open, &close_kw)?;
                    if math_depth == 0 {
                        let body = &src[after_open..body_end];
                        let mut bi = 0usize;
                        while bi < body.len() {
                            if body.as_bytes()[bi] == b'{' {
                                let end =
                                    find_matching_brace_internal(body, bi + 1, true, nesting + 1)?;
                                let inner = body[bi + 1..end].trim();
                                if !inner.is_empty() && !is_comment_only_js(inner) {
                                    let lowered = lower_astro_expr(inner, blocks, nesting + 1)?;
                                    if !lowered.trim().is_empty() {
                                        parts.push(format!("(\n{lowered}\n)"));
                                    }
                                }
                                bi = end + 1;
                                continue;
                            }
                            bi += 1;
                        }
                    }
                    i = close_gt + 1;
                    continue;
                }
                if child_name == "math" {
                    math_depth += 1;
                }
                stack.push(child_lower);
            }
            i = after_open;
            continue;
        }
        i += 1;
    }

    if !stack.is_empty() {
        return Err(());
    }
    Ok((i, format_parts(parts)))
}

/// Lowers an Astro `{...}` expression into pure TypeScript by replacing embedded Astro HTML/JSX
/// elements (including unclosed HTML void elements like `<img src="x">`, non-JSX HTML attribute
/// names like `@click`, backtick attributes, shorthand `{prop}`, and multiple adjacent root
/// elements) with pure-JS expressions that preserve and audit every component reference,
/// attribute expression, DOM event handler, `<script>` block, and child expression in scope.
fn lower_astro_expr(
    expr: &str,
    blocks: &mut Vec<(String, &'static str)>,
    nesting: usize,
) -> Result<String, ()> {
    if nesting > MAX_SFC_TEMPLATE_NESTING {
        return Err(());
    }
    let bytes = expr.as_bytes();
    let mut out = String::with_capacity(expr.len());
    let mut i = 0usize;
    let mut state = JsScanState::default();
    while i < bytes.len() {
        if let Some(lt_len) = es_line_terminator_len(bytes, i) {
            state.on_line_terminator();
            out.push_str(&expr[i..i + lt_len]);
            i += lt_len;
            continue;
        }
        // HTML comment `<!-- ... -->` inside Astro `{...}` expression
        if bytes[i..].starts_with(b"<!--") {
            let after = i + 4;
            let Some(end_rel) = expr[after..].find("-->") else {
                return Err(());
            };
            out.push(' ');
            i = after + end_rel + 3;
            continue;
        }
        // Template literal: recursively lower any `${...}` interpolations in case they contain JSX.
        if bytes[i] == b'`' {
            out.push('`');
            let mut j = i + 1;
            let mut closed = false;
            while j < bytes.len() {
                let c = bytes[j];
                if c == b'\\' {
                    if j + 1 >= bytes.len() {
                        return Err(());
                    }
                    let ch_len = expr[j + 1..].chars().next().map_or(1, char::len_utf8);
                    out.push_str(&expr[j..j + 1 + ch_len]);
                    j += 1 + ch_len;
                    continue;
                }
                if c == b'$' && bytes.get(j + 1) == Some(&b'{') {
                    let close = find_matching_brace_internal(expr, j + 2, true, nesting + 1)?;
                    let lowered_inner = lower_astro_expr(&expr[j + 2..close], blocks, nesting + 1)?;
                    out.push_str("${");
                    out.push_str(&lowered_inner);
                    out.push('}');
                    j = close + 1;
                    continue;
                }
                if c == b'`' {
                    out.push('`');
                    j += 1;
                    closed = true;
                    break;
                }
                let ch_len = expr[j..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&expr[j..j + ch_len]);
                j += ch_len;
            }
            if !closed {
                return Err(());
            }
            state.on_value();
            i = j;
            continue;
        }
        if let Some(next) = skip_js_delimited_token(expr, i, state.prev_was_value, true, nesting)? {
            state.on_delimited_token(&bytes[i..next]);
            out.push_str(&expr[i..next]);
            i = next;
            continue;
        }
        if !state.prev_was_value && starts_astro_jsx_tag(bytes, i) {
            let mut siblings: Vec<String> = Vec::new();
            let mut cur = i;
            loop {
                let (next, lowered_el) = lower_astro_jsx_element(expr, cur, blocks, nesting + 1)?;
                siblings.push(lowered_el);
                cur = next;
                // Consume whitespace and HTML comments to check for adjacent Astro root elements
                // (e.g. `{<div>1</div><div>2</div>}`).
                let mut look = cur;
                while look < bytes.len() {
                    if let Some(ch) = expr[look..].chars().next()
                        && (ch.is_whitespace() || ch == '\u{FEFF}')
                    {
                        look += ch.len_utf8();
                        continue;
                    }
                    if bytes[look..].starts_with(b"<!--") {
                        let after = look + 4;
                        let Some(end_rel) = expr[after..].find("-->") else {
                            return Err(());
                        };
                        look = after + end_rel + 3;
                        continue;
                    }
                    break;
                }
                if look < bytes.len() && starts_astro_jsx_tag(bytes, look) {
                    cur = look;
                    continue;
                }
                break;
            }
            if siblings.len() == 1 {
                out.push_str(&siblings[0]);
            } else {
                out.push('[');
                out.push_str(&siblings.join(", "));
                out.push(']');
            }
            state.on_value();
            i = cur;
            continue;
        }
        let b = bytes[i];
        if b == b'{' {
            out.push('{');
            state.on_open_brace();
            i += 1;
        } else if b == b'}' {
            out.push('}');
            state.on_close_brace();
            i += 1;
        } else {
            let next = step_js_expr_token(expr, i, &mut state);
            out.push_str(&expr[i..next]);
            i = next;
        }
    }
    Ok(out)
}

fn find_matching_brace_internal(
    src: &str,
    start: usize,
    allow_jsx: bool,
    nesting: usize,
) -> Result<usize, ()> {
    if nesting > MAX_SFC_TEMPLATE_NESTING {
        return Err(());
    }
    let bytes = src.as_bytes();
    let mut i = start;
    // Svelte block/special tags (`{/if}`, `{#if ...}`, `{#key ...}`, `{:else if ...}`,
    // `{@html ...}`, `{@const ...}`, `{@attach ...}`, etc.) begin with a non-JS Svelte tag
    // keyword prefix right after `{`. Skip that prefix before initializing JS expression state
    // so leading regex literals like `{@html /}/.test(x) ? 'a' : 'b'}` or `{#key /}/.test(x)}`
    // are tokenized as regexes rather than division!
    if !allow_jsx && nesting == 0 {
        let trimmed_start = bytes[start..]
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .map(|off| start + off)
            .unwrap_or(bytes.len());
        match bytes.get(trimmed_start) {
            Some(b'/') => {
                let mut k = trimmed_start + 1;
                while k < bytes.len() && bytes[k].is_ascii_alphabetic() {
                    k += 1;
                }
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k > trimmed_start + 1 && bytes.get(k) == Some(&b'}') {
                    return Ok(k);
                }
            }
            Some(b'#' | b':' | b'@') => {
                let sigil = bytes[trimmed_start];
                let mut k = trimmed_start + 1;
                while k < bytes.len() && bytes[k].is_ascii_alphabetic() {
                    k += 1;
                }
                let kw = &src[trimmed_start + 1..k];
                let is_svelte_tag_kw = match sigil {
                    b'#' => matches!(kw, "if" | "each" | "await" | "key" | "snippet"),
                    b':' => matches!(kw, "else" | "then" | "catch"),
                    b'@' => matches!(kw, "html" | "const" | "debug" | "render" | "attach"),
                    _ => false,
                };
                if is_svelte_tag_kw {
                    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if sigil == b':' && kw == "else" && src[k..].starts_with("if") {
                        let after_if = k + 2;
                        if bytes
                            .get(after_if)
                            .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_')
                        {
                            k = after_if;
                            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                                k += 1;
                            }
                        }
                    }
                    i = k;
                }
            }
            _ => {}
        }
    }

    let mut depth = 1usize;
    let mut state = JsScanState::default();
    while i < bytes.len() {
        if let Some(lt_len) = es_line_terminator_len(bytes, i) {
            state.on_line_terminator();
            i += lt_len;
            continue;
        }
        if allow_jsx && bytes[i..].starts_with(b"<!--") {
            let after = i + 4;
            let Some(end_rel) = src[after..].find("-->") else {
                return Err(());
            };
            i = after + end_rel + 3;
            continue;
        }
        if let Some(next) =
            skip_js_delimited_token(src, i, state.prev_was_value, allow_jsx, nesting)?
        {
            state.on_delimited_token(&bytes[i..next]);
            i = next;
            continue;
        }
        if allow_jsx && !state.prev_was_value && starts_astro_jsx_tag(bytes, i) {
            let mut cur = i;
            loop {
                cur = skip_astro_jsx_element(src, cur, nesting + 1)?;
                let mut look = cur;
                while look < bytes.len() {
                    if let Some(ch) = src[look..].chars().next()
                        && (ch.is_whitespace() || ch == '\u{FEFF}')
                    {
                        look += ch.len_utf8();
                        continue;
                    }
                    if bytes[look..].starts_with(b"<!--") {
                        let after = look + 4;
                        let Some(end_rel) = src[after..].find("-->") else {
                            return Err(());
                        };
                        look = after + end_rel + 3;
                        continue;
                    }
                    break;
                }
                if look < bytes.len() && starts_astro_jsx_tag(bytes, look) {
                    cur = look;
                    continue;
                }
                break;
            }
            state.on_value();
            i = cur;
            continue;
        }
        let b = bytes[i];
        if b == b'{' {
            depth += 1;
            state.on_open_brace();
            i += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return Ok(i);
            }
            state.on_close_brace();
            i += 1;
        } else {
            i = step_js_expr_token(src, i, &mut state);
        }
    }
    Err(())
}

fn strip_svelte_keyword<'a>(expr: &'a str, kw: &str) -> Option<&'a str> {
    let rest = expr.strip_prefix(kw)?;
    if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn is_comment_only_js(src: &str) -> bool {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(ch) = src[i..].chars().next()
            && (ch.is_whitespace() || ch == '\u{FEFF}')
        {
            i += ch.len_utf8();
            continue;
        }
        if bytes[i] == b'/' && matches!(bytes.get(i + 1), Some(b'/' | b'*')) {
            match skip_js_delimited_token(src, i, false, false, 0) {
                Ok(Some(next)) => {
                    i = next;
                    continue;
                }
                _ => return false,
            }
        }
        return false;
    }
    true
}

fn push_svelte_scoped_brace_expr(
    raw: &str,
    scope_stack: &mut Vec<SvelteScopeFrame>,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    let expr = raw.trim();
    if expr.is_empty() || is_comment_only_js(expr) {
        return Ok(());
    }
    if expr == "@debug" {
        return Ok(());
    }
    if let Some(close_kind) = match expr {
        "/if" => Some("if"),
        "/each" => Some("each"),
        "/await" => Some("await"),
        "/key" => Some("key"),
        "/snippet" => Some("snippet"),
        _ => None,
    } {
        if let Some(match_pos) = scope_stack.iter().rposition(|f| f.kind == close_kind) {
            while scope_stack.len() > match_pos {
                svelte_pop_and_finalize_frame(scope_stack, blocks);
            }
        }
        return Ok(());
    }
    if expr == ":else" {
        if let Some(top) = scope_stack.last_mut()
            && matches!(top.kind, "if" | "each")
        {
            let prev_params = top.params.take();
            let prev_stmts = std::mem::take(&mut top.stmts);
            if let Some(stmt) = svelte_finalize_branch(prev_params.as_deref(), None, prev_stmts) {
                let len = scope_stack.len();
                svelte_emit_stmt(&mut scope_stack[..len - 1], blocks, stmt);
            }
        }
        return Ok(());
    }
    if let Some(after_else) = strip_svelte_keyword(expr, ":else")
        && let Some(cond) = strip_svelte_keyword(after_else, "if")
    {
        if let Some(top) = scope_stack.last_mut()
            && top.kind == "if"
        {
            let prev_stmts = std::mem::take(&mut top.stmts);
            let len = scope_stack.len();
            if let Some(stmt) = svelte_finalize_branch(None, None, prev_stmts) {
                svelte_emit_stmt(&mut scope_stack[..len - 1], blocks, stmt);
            }
            svelte_emit_stmt(
                &mut scope_stack[..len - 1],
                blocks,
                format!("void (\n{cond}\n);"),
            );
        } else {
            svelte_emit_stmt(scope_stack, blocks, format!("void (\n{cond}\n);"));
        }
        return Ok(());
    }
    if expr == ":then" || expr == ":catch" {
        if let Some(top) = scope_stack.last_mut()
            && top.kind == "await"
        {
            let prev_params = top.params.take();
            let prev_stmts = std::mem::take(&mut top.stmts);
            let len = scope_stack.len();
            if let Some(stmt) = svelte_finalize_branch(prev_params.as_deref(), None, prev_stmts) {
                svelte_emit_stmt(&mut scope_stack[..len - 1], blocks, stmt);
            }
        }
        return Ok(());
    }
    if let Some(binding) =
        strip_svelte_keyword(expr, ":then").or_else(|| strip_svelte_keyword(expr, ":catch"))
    {
        if let Some(top) = scope_stack.last_mut()
            && top.kind == "await"
        {
            let prev_params = top.params.take();
            let prev_stmts = std::mem::take(&mut top.stmts);
            let len = scope_stack.len();
            if let Some(stmt) = svelte_finalize_branch(prev_params.as_deref(), None, prev_stmts) {
                svelte_emit_stmt(&mut scope_stack[..len - 1], blocks, stmt);
            }
            scope_stack.last_mut().unwrap().params = Some(binding.to_string());
        } else {
            svelte_emit_stmt(
                scope_stack,
                blocks,
                format!("(({binding}) => {{}})(undefined);"),
            );
        }
        return Ok(());
    }
    if let Some(rest) = strip_svelte_keyword(expr, "#if") {
        svelte_emit_stmt(scope_stack, blocks, format!("void (\n{rest}\n);"));
        scope_stack.push(SvelteScopeFrame {
            kind: "if",
            params: None,
            snippet_sig: None,
            let_tag: None,
            stmts: Vec::new(),
        });
        return Ok(());
    }
    if let Some(rest) = strip_svelte_keyword(expr, "#key") {
        svelte_emit_stmt(scope_stack, blocks, format!("void (\n{rest}\n);"));
        scope_stack.push(SvelteScopeFrame {
            kind: "key",
            params: None,
            snippet_sig: None,
            let_tag: None,
            stmts: Vec::new(),
        });
        return Ok(());
    }
    for kw in ["@html", "@debug", "@render", "@attach"] {
        if let Some(rest) = strip_svelte_keyword(expr, kw) {
            svelte_emit_stmt(scope_stack, blocks, format!("void (\n{rest}\n);"));
            return Ok(());
        }
    }
    if let Some(rest) = strip_svelte_keyword(expr, "@const") {
        svelte_emit_stmt(scope_stack, blocks, format!("const {rest};"));
        return Ok(());
    }
    if let Some(rest) = strip_svelte_keyword(expr, "#await") {
        if let Some((promise_expr, binding)) =
            split_top_level_keyword(rest, "then").or_else(|| split_top_level_keyword(rest, "catch"))
        {
            svelte_emit_stmt(
                scope_stack,
                blocks,
                format!("void (\n{}\n);", promise_expr.trim()),
            );
            let b = binding.trim();
            scope_stack.push(SvelteScopeFrame {
                kind: "await",
                params: (!b.is_empty()).then(|| b.to_string()),
                snippet_sig: None,
                let_tag: None,
                stmts: Vec::new(),
            });
        } else {
            svelte_emit_stmt(scope_stack, blocks, format!("void (\n{rest}\n);"));
            scope_stack.push(SvelteScopeFrame {
                kind: "await",
                params: None,
                snippet_sig: None,
                let_tag: None,
                stmts: Vec::new(),
            });
        }
        return Ok(());
    }
    if let Some(rest) = strip_svelte_keyword(expr, "#each") {
        let (collection, binding_and_key) = split_svelte_each_as(rest)?;
        svelte_emit_stmt(scope_stack, blocks, format!("void (\n{collection}\n);"));
        let mut init_stmts = Vec::new();
        let params = if let Some((binding_part, key_part)) = binding_and_key {
            if let Some(key_expr) = key_part
                && !key_expr.is_empty()
            {
                init_stmts.push(format!("void (\n{key_expr}\n);"));
            }
            (!binding_part.is_empty()).then(|| binding_part.to_string())
        } else {
            None
        };
        scope_stack.push(SvelteScopeFrame {
            kind: "each",
            params,
            snippet_sig: None,
            let_tag: None,
            stmts: init_stmts,
        });
        return Ok(());
    }
    if let Some(sig) = strip_svelte_keyword(expr, "#snippet") {
        scope_stack.push(SvelteScopeFrame {
            kind: "snippet",
            params: None,
            snippet_sig: Some(sig.to_string()),
            let_tag: None,
            stmts: Vec::new(),
        });
        return Ok(());
    }
    if expr.starts_with("...") {
        svelte_emit_stmt(scope_stack, blocks, format!("void ({{ {expr} }});"));
    } else {
        svelte_emit_stmt(scope_stack, blocks, format!("void (\n{expr}\n);"));
    }
    Ok(())
}

fn push_brace_expr(
    raw: &str,
    kind: &str,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    let expr = raw.trim();
    if expr.is_empty() || is_comment_only_js(expr) {
        return Ok(());
    }
    if kind == "svelte" {
        if matches!(
            expr,
            "/if"
                | "/each"
                | "/await"
                | "/key"
                | "/snippet"
                | ":else"
                | ":then"
                | ":catch"
                | "@debug"
        ) {
            return Ok(());
        }
        // `:else if <expr>` with arbitrary ASCII whitespace between `:else`, `if`, and `<expr>`
        if let Some(after_else) = strip_svelte_keyword(expr, ":else")
            && let Some(cond) = strip_svelte_keyword(after_else, "if")
        {
            blocks.push((format!("void (\n{cond}\n);"), "sfc_tpl.ts"));
            return Ok(());
        }
        for kw in ["#if", "#key", "@html", "@debug", "@render", "@attach"] {
            if let Some(rest) = strip_svelte_keyword(expr, kw) {
                blocks.push((format!("void (\n{rest}\n);"), "sfc_tpl.ts"));
                return Ok(());
            }
        }
        if let Some(rest) = strip_svelte_keyword(expr, "#await") {
            if let Some((promise_expr, binding)) = split_top_level_keyword(rest, "then")
                .or_else(|| split_top_level_keyword(rest, "catch"))
            {
                blocks.push((format!("void (\n{}\n);", promise_expr.trim()), "sfc_tpl.ts"));
                let b = binding.trim();
                if !b.is_empty() {
                    blocks.push((format!("(({b}) => {{}})(undefined);"), "sfc_tpl.ts"));
                }
            } else {
                blocks.push((format!("void (\n{rest}\n);"), "sfc_tpl.ts"));
            }
            return Ok(());
        }
        if let Some(rest) = strip_svelte_keyword(expr, "@const") {
            blocks.push((format!("const {rest};"), "sfc_tpl.ts"));
            return Ok(());
        }
        if let Some(rest) = strip_svelte_keyword(expr, "#each") {
            let (collection, binding_and_key) = split_svelte_each_as(rest)?;
            blocks.push((format!("void (\n{collection}\n);"), "sfc_tpl.ts"));
            if let Some((binding_part, key_part)) = binding_and_key {
                if !binding_part.is_empty() {
                    blocks.push((
                        format!("(({binding_part}) => {{}})(undefined);"),
                        "sfc_tpl.ts",
                    ));
                }
                if let Some(key_expr) = key_part
                    && !key_expr.is_empty()
                {
                    blocks.push((format!("void (\n{key_expr}\n);"), "sfc_tpl.ts"));
                }
            }
            return Ok(());
        }
        if let Some(binding) =
            strip_svelte_keyword(expr, ":then").or_else(|| strip_svelte_keyword(expr, ":catch"))
        {
            blocks.push((format!("(({binding}) => {{}})(undefined);"), "sfc_tpl.ts"));
            return Ok(());
        }
        if let Some(sig) = strip_svelte_keyword(expr, "#snippet") {
            blocks.push((format!("function {sig} {{}}"), "sfc_tpl.ts"));
            return Ok(());
        }
    }
    if kind == "astro" {
        if let Some(spread_rest) = expr.strip_prefix("...") {
            let lowered = lower_astro_expr(spread_rest, blocks, 0)?;
            let trimmed = lowered.trim();
            if !trimmed.is_empty() && !is_comment_only_js(trimmed) {
                blocks.push((format!("void ({{ ...(\n{trimmed}\n) }});"), "sfc_tpl.ts"));
            }
            return Ok(());
        }
        let lowered = lower_astro_expr(expr, blocks, 0)?;
        let trimmed = lowered.trim();
        if !trimmed.is_empty() && !is_comment_only_js(trimmed) {
            blocks.push((format!("void (\n{trimmed}\n);"), "sfc_tpl.ts"));
        }
        return Ok(());
    }
    if expr.starts_with("...") {
        blocks.push((format!("void ({{ {expr} }});"), "sfc_tpl.ts"));
    } else {
        blocks.push((format!("void (\n{expr}\n);"), "sfc_tpl.ts"));
    }
    Ok(())
}

/// Splits a Svelte `{#each ...}` header into `(collection_expr, Option<(binding, Option<key>)>)`,
/// distinguishing TypeScript `as` type assertions (`{#each items as string[] as item}` or
/// Svelte 5 `{#each items as string[]}`) from the `#each` binding delimiter using Oxc.
#[allow(clippy::type_complexity)]
fn split_svelte_each_as(rest: &str) -> Result<(&str, Option<(&str, Option<&str>)>), ()> {
    let mut positions: Vec<usize> = Vec::new();
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut state = JsScanState::default();
    while i < bytes.len() {
        if let Some(lt_len) = es_line_terminator_len(bytes, i) {
            state.on_line_terminator();
            i += lt_len;
            continue;
        }
        if let Ok(Some(next)) = skip_js_delimited_token(rest, i, state.prev_was_value, false, 0) {
            state.on_delimited_token(&bytes[i..next]);
            i = next;
            continue;
        }
        let b = bytes[i];
        match b {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            _ => {}
        }
        if paren == 0 && bracket == 0 && brace == 0 && rest[i..].starts_with("as") {
            let before_ok = i > 0 && bytes[i - 1].is_ascii_whitespace();
            let after_idx = i + 2;
            let after_ok = after_idx < bytes.len() && bytes[after_idx].is_ascii_whitespace();
            if before_ok && after_ok {
                positions.push(i);
            }
        }
        i = step_js_expr_token(rest, i, &mut state);
    }

    for pos in positions.into_iter().rev() {
        let collection = rest[..pos].trim();
        let tail_trim = rest[pos + 2..].trim();
        if collection.is_empty() || tail_trim.is_empty() {
            continue;
        }
        let (binding_part, key_part) = if tail_trim.ends_with(')') {
            let Ok(open_idx) = find_matching_open_paren(tail_trim) else {
                continue;
            };
            (
                tail_trim[..open_idx].trim(),
                Some(tail_trim[open_idx + 1..tail_trim.len() - 1].trim()),
            )
        } else {
            (tail_trim, None)
        };
        if binding_part.is_empty() {
            continue;
        }
        let col_code = format!("void (\n{collection}\n);");
        let bind_code = format!("(({binding_part}) => {{}})(undefined);");
        let a1 = Allocator::default();
        let a2 = Allocator::default();
        if parse_js_ts(&a1, &col_code, Some(Path::new("sfc_tpl.ts"))).is_ok()
            && parse_js_ts(&a2, &bind_code, Some(Path::new("sfc_tpl.ts"))).is_ok()
        {
            if let Some(key_expr) = key_part
                && !key_expr.is_empty()
            {
                let key_code = format!("void (\n{key_expr}\n);");
                let a3 = Allocator::default();
                if parse_js_ts(&a3, &key_code, Some(Path::new("sfc_tpl.ts"))).is_err() {
                    continue;
                }
            }
            return Ok((collection, Some((binding_part, key_part))));
        }
    }

    // Svelte 5 `{#each items}` / `{#each items as string[]}` without an `as` binding.
    Ok((rest.trim(), None))
}

/// Normalizes omitted top-level aliases in Vue `v-for` parameter lists (such as
/// `(value,,index)` or `(, , index)`) into unique placeholder identifiers so the
/// synthetic arrow function parses as valid TypeScript while preserving nested
/// destructuring patterns and default expressions for auditing.
fn normalize_vue_v_for_params(lhs_params: &str) -> String {
    let bytes = lhs_params.as_bytes();
    let mut i = 0usize;
    let mut seg_start = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut state = JsScanState::default();
    let mut parts: Vec<String> = Vec::new();
    let mut slot_idx = 0usize;

    while i < bytes.len() {
        if let Some(lt_len) = es_line_terminator_len(bytes, i) {
            state.on_line_terminator();
            i += lt_len;
            continue;
        }
        if let Ok(Some(next)) =
            skip_js_delimited_token(lhs_params, i, state.prev_was_value, false, 0)
        {
            state.on_delimited_token(&bytes[i..next]);
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => {
                paren += 1;
                state.on_open_paren();
                i += 1;
            }
            b')' => {
                paren = paren.saturating_sub(1);
                state.on_close_paren();
                i += 1;
            }
            b'[' => {
                bracket += 1;
                state.on_punct();
                i += 1;
            }
            b']' => {
                bracket = bracket.saturating_sub(1);
                state.on_value();
                i += 1;
            }
            b'{' => {
                brace += 1;
                state.on_open_brace();
                i += 1;
            }
            b'}' => {
                brace = brace.saturating_sub(1);
                state.on_close_brace();
                i += 1;
            }
            b',' if paren == 0 && bracket == 0 && brace == 0 => {
                let seg = lhs_params[seg_start..i].trim();
                if seg.is_empty() {
                    parts.push(format!("__vue_vfor_unused_{slot_idx}"));
                } else {
                    parts.push(seg.to_string());
                }
                slot_idx += 1;
                seg_start = i + 1;
                state.on_punct();
                i += 1;
            }
            _ => {
                i = step_js_expr_token(lhs_params, i, &mut state);
            }
        }
    }

    let tail = lhs_params[seg_start..].trim();
    if tail.is_empty() {
        if !parts.is_empty() {
            parts.push(format!("__vue_vfor_unused_{slot_idx}"));
        }
    } else {
        parts.push(tail.to_string());
    }
    parts.join(", ")
}

/// Splits `input` on the first top-level occurrence (outside strings, template literals,
/// comments, regex literals, parens, brackets, and braces) of `keyword` surrounded by ASCII
/// whitespace.
fn split_top_level_keyword<'a>(input: &'a str, keyword: &str) -> Option<(&'a str, &'a str)> {
    let bytes = input.as_bytes();
    let kw = keyword.as_bytes();
    let mut i = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut state = JsScanState::default();

    while i < bytes.len() {
        if let Some(lt_len) = es_line_terminator_len(bytes, i) {
            state.on_line_terminator();
            i += lt_len;
            continue;
        }
        if let Ok(Some(next)) = skip_js_delimited_token(input, i, state.prev_was_value, false, 0) {
            state.on_delimited_token(&bytes[i..next]);
            i = next;
            continue;
        }
        let b = bytes[i];
        match b {
            b'(' => {
                paren += 1;
                state.on_open_paren();
                i += 1;
            }
            b')' => {
                paren = paren.saturating_sub(1);
                state.on_close_paren();
                i += 1;
            }
            b'[' => {
                bracket += 1;
                state.on_punct();
                i += 1;
            }
            b']' => {
                bracket = bracket.saturating_sub(1);
                state.on_value();
                i += 1;
            }
            b'{' => {
                brace += 1;
                state.on_open_brace();
                i += 1;
            }
            b'}' => {
                brace = brace.saturating_sub(1);
                state.on_close_brace();
                i += 1;
            }
            _ if paren == 0
                && bracket == 0
                && brace == 0
                && i > 0
                && bytes[i - 1].is_ascii_whitespace()
                && bytes[i..].starts_with(kw)
                && (i + kw.len() == bytes.len() || bytes[i + kw.len()].is_ascii_whitespace()) =>
            {
                return Some((&input[..i], &input[i + kw.len()..]));
            }
            _ => {
                i = step_js_expr_token(input, i, &mut state);
            }
        }
    }
    None
}

/// Given `s` ending with `')'`, returns the byte index of its matching opening `'('`,
/// properly tracking nested parentheses, strings, template literals, comments, and regex literals.
fn find_matching_open_paren(s: &str) -> Result<usize, ()> {
    let bytes = s.as_bytes();
    if !bytes.ends_with(b")") {
        return Err(());
    }
    let mut stack: Vec<usize> = Vec::new();
    let mut i = 0usize;
    let mut state = JsScanState::default();
    let mut matched_open: Option<usize> = None;
    while i < bytes.len() {
        if let Some(lt_len) = es_line_terminator_len(bytes, i) {
            state.on_line_terminator();
            i += lt_len;
            continue;
        }
        if let Some(next) = skip_js_delimited_token(s, i, state.prev_was_value, false, 0)? {
            state.on_delimited_token(&bytes[i..next]);
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => {
                stack.push(i);
                state.on_open_paren();
                i += 1;
            }
            b')' => {
                let open = stack.pop().ok_or(())?;
                if i + 1 == bytes.len() {
                    matched_open = Some(open);
                }
                state.on_close_paren();
                i += 1;
            }
            b'{' => {
                state.on_open_brace();
                i += 1;
            }
            b'}' => {
                state.on_close_brace();
                i += 1;
            }
            _ => {
                i = step_js_expr_token(s, i, &mut state);
            }
        }
    }
    if !stack.is_empty() {
        return Err(());
    }
    matched_open.ok_or(())
}

fn shebang_kind(source: &str) -> Option<bool> {
    let first_line = source.lines().next()?;
    let rest = first_line.strip_prefix("#!")?;
    let lower = rest.to_ascii_lowercase();
    let is_js = lower.contains("node")
        || lower.contains("bun")
        || lower.contains("deno")
        || lower.contains("tsx")
        || lower.contains("ts-node");
    Some(is_js)
}

/// Transitively audits every relative module imported by candidate files regardless of
/// directory name (`dist/`, `coverage/`, etc.), skipping known non-executable static/binary
/// assets (`.png`, `.css`, `.svg`, `.json`), handling circular imports cleanly, and failing
/// closed on symlinks, workspace escapes, or computed dynamic imports.
type AuditedWorkspaceEntries = HashMap<PathBuf, Vec<(String, Option<&'static str>)>>;

fn candidate_imported_helpers_patch_assertions(
    workspace: &Path,
    cand_sources: &HashMap<String, String>,
    profile: JsGuardProfile,
    collected_stubbed_globals: &mut HashSet<String>,
    collected_global_spies: &mut HashSet<String>,
    any_uses_asymmetric_protected_ctor: &mut bool,
    audited_files: &mut AuditedWorkspaceEntries,
) -> bool {
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut queue: VecDeque<(PathBuf, String)> = VecDeque::new();

    for (rel, content) in cand_sources {
        let full_cand = workspace.join(rel);
        let base_dir = normalize_lexical_path(
            &full_cand
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| workspace.to_path_buf()),
        );
        let Ok(specs) = extract_relative_module_specifiers(content, Some(Path::new(rel))) else {
            return true;
        };
        for spec in specs {
            queue.push_back((base_dir.clone(), spec));
        }
    }

    let mut depth_budget = 512usize;
    while let Some((base_dir, spec)) = queue.pop_front() {
        if depth_budget == 0 {
            return true;
        }
        depth_budget -= 1;

        let clean_spec = spec.split(['?', '#']).next().unwrap_or(&spec);
        if raw_spec_escapes_or_traverses_symlink(workspace, &base_dir, clean_spec) {
            return true;
        }
        let Some(target) = resolve_local_js_module(&base_dir, &spec) else {
            // If an explicit relative non-asset spec cannot be resolved on disk inside an
            // existing workspace, fail closed.
            let has_known_asset_ext = is_known_non_executable_asset_file_name(clean_spec);
            if workspace.is_dir() && !has_known_asset_ext {
                return true;
            }
            continue;
        };
        if path_escapes_or_traverses_symlink(workspace, &target) {
            return true;
        }

        let file_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if is_known_non_executable_asset_file_name(file_name) {
            continue;
        }
        if !visited.insert(target.clone()) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&target) else {
            return true;
        };
        if let Some(sfc_kind) = is_sfc_component_file(&target) {
            let Ok(blocks) = extract_sfc_executable_blocks(&text, sfc_kind, true) else {
                return true;
            };
            let mut audited_blocks: Vec<(String, Option<&'static str>)> =
                Vec::with_capacity(blocks.len());
            for (script_src, virtual_name) in blocks {
                let vpath = Path::new(virtual_name);
                let summary = analyze_file(&script_src, Some(vpath), false, profile);
                if summary.rejected {
                    return true;
                }
                collected_stubbed_globals.extend(summary.stubbed_globals);
                collected_global_spies.extend(summary.global_spies);
                *any_uses_asymmetric_protected_ctor |= summary.uses_asymmetric_protected_ctor;
                let Ok(next_specs) = extract_relative_module_specifiers(&script_src, Some(vpath))
                else {
                    return true;
                };
                if let Some(next_dir) = target.parent() {
                    for next_spec in next_specs {
                        queue.push_back((next_dir.to_path_buf(), next_spec));
                    }
                }
                audited_blocks.push((script_src, Some(virtual_name)));
            }
            if !audited_blocks.is_empty() {
                audited_files.insert(target.clone(), audited_blocks);
            }
            continue;
        }
        let summary = analyze_file(&text, Some(&target), false, profile);
        if summary.rejected {
            return true;
        }
        collected_stubbed_globals.extend(summary.stubbed_globals);
        collected_global_spies.extend(summary.global_spies);
        *any_uses_asymmetric_protected_ctor |= summary.uses_asymmetric_protected_ctor;

        let Ok(next_specs) = extract_relative_module_specifiers(&text, Some(&target)) else {
            return true;
        };
        audited_files.insert(target.clone(), vec![(text, None)]);
        if let Some(next_dir) = target.parent() {
            for next_spec in next_specs {
                queue.push_back((next_dir.to_path_buf(), next_spec));
            }
        }
    }

    false
}

/// Audits candidate test files and the full workspace against assertion-API shadowing,
/// global patching, and cross-file `stubGlobal` / `spyOn` taint leaks.
pub(crate) fn workspace_shadows_js_assertion_api(
    workspace: &Path,
    cand_sources: &HashMap<String, String>,
    profile: JsGuardProfile,
) -> bool {
    let mut all_stubbed_globals: HashSet<String> = HashSet::new();
    let mut all_global_spies: HashSet<String> = HashSet::new();
    let mut any_uses_asymmetric_protected_ctor = false;
    let mut cand_already_tainted: HashSet<String> = HashSet::new();
    let mut audited_files: AuditedWorkspaceEntries = HashMap::new();

    // 1. Audit candidate files in strict candidate mode.
    for (rel, src) in cand_sources {
        let summary = analyze_file(src, Some(Path::new(rel)), true, profile);
        if summary.rejected {
            return true;
        }
        all_stubbed_globals.extend(summary.stubbed_globals);
        all_global_spies.extend(summary.global_spies);
        if summary.uses_asymmetric_protected_ctor {
            any_uses_asymmetric_protected_ctor = true;
            cand_already_tainted.insert(rel.clone());
        }
    }

    // 2. Transitively audit relative modules imported by candidates (including `dist/`, extensionless, etc.).
    if candidate_imported_helpers_patch_assertions(
        workspace,
        cand_sources,
        profile,
        &mut all_stubbed_globals,
        &mut all_global_spies,
        &mut any_uses_asymmetric_protected_ctor,
        &mut audited_files,
    ) {
        return true;
    }

    // 3. Walk the workspace directory (skipping only `.git` and `node_modules`, never following symlinks).
    let mut stack = vec![workspace.to_path_buf()];
    let mut inspected = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if matches!(name_str.as_ref(), "node_modules" | ".git") {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let is_js_ext = is_executable_js_ts_file_name(&name_str);
                let sfc_kind = if !is_js_ext {
                    is_sfc_component_file(&path)
                } else {
                    None
                };
                let is_extensionless = !is_js_ext
                    && sfc_kind.is_none()
                    && !name_str.contains('.')
                    && !matches!(
                        name_str.as_ref(),
                        "LICENSE" | "Makefile" | "Dockerfile" | "README" | "CHANGELOG"
                    );
                if !is_js_ext && sfc_kind.is_none() && !is_extensionless {
                    continue;
                }
                inspected += 1;
                if inspected > WORKSPACE_JS_SCAN_FILE_LIMIT {
                    // Fail closed if workspace exceeds our scan budget.
                    return true;
                }
                let norm = normalize_lexical_path(&path);
                if audited_files.contains_key(&norm) {
                    continue;
                }
                if let Ok(text) = std::fs::read_to_string(&path) {
                    if let Some(kind) = sfc_kind {
                        let Ok(blocks) = extract_sfc_executable_blocks(&text, kind, false) else {
                            return true;
                        };
                        let mut audited_blocks: Vec<(String, Option<&'static str>)> =
                            Vec::with_capacity(blocks.len());
                        for (blk_src, vname) in blocks {
                            let summary =
                                analyze_file(&blk_src, Some(Path::new(vname)), false, profile);
                            if summary.rejected {
                                return true;
                            }
                            all_stubbed_globals.extend(summary.stubbed_globals);
                            all_global_spies.extend(summary.global_spies);
                            any_uses_asymmetric_protected_ctor |=
                                summary.uses_asymmetric_protected_ctor;
                            audited_blocks.push((blk_src, Some(vname)));
                        }
                        if !audited_blocks.is_empty() {
                            audited_files.insert(norm, audited_blocks);
                        }
                        continue;
                    }
                    let summary = if is_js_ext {
                        analyze_file(&text, Some(&path), false, profile)
                    } else {
                        match shebang_kind(&text) {
                            // Non-JS shebang (e.g. `#!/bin/sh`, `#!/usr/bin/env bash`, `#!/usr/bin/env python3`): skip.
                            Some(false) => continue,
                            // Explicit JS/TS shebang (`#!/usr/bin/env node`): fail-closed full audit.
                            Some(true) => analyze_file(&text, Some(&path), false, profile),
                            // No shebang on unrelated extensionless file (e.g. `.husky/pre-commit` with `npx lint-staged`,
                            // `CNAME`, `NOTICE`): audit if valid JS/TS, skip non-JS text files (candidate-imported
                            // extensionless files are still audited fail-closed in step 2).
                            None => match analyze_file_if_valid_js(&text, Some(&path), profile) {
                                Some(s) => s,
                                None => continue,
                            },
                        }
                    };
                    if summary.rejected {
                        return true;
                    }
                    all_stubbed_globals.extend(summary.stubbed_globals);
                    all_global_spies.extend(summary.global_spies);
                    any_uses_asymmetric_protected_ctor |= summary.uses_asymmetric_protected_ctor;
                    audited_files.insert(norm, vec![(text, None)]);
                }
            }
        }
    }

    // 4. Cross-file taint join for `vi.stubGlobal('<name>', ...)`.
    if !all_stubbed_globals.is_empty() {
        for (rel, cand_src) in cand_sources {
            if source_violates_stubbed_globals(
                cand_src,
                Some(Path::new(rel)),
                &all_stubbed_globals,
                true,
                profile,
            ) {
                return true;
            }
        }
        for (path, entries) in &audited_files {
            for (text, vname) in entries {
                let parse_path = vname.map(Path::new).unwrap_or(path.as_path());
                if source_violates_stubbed_globals(
                    text,
                    Some(parse_path),
                    &all_stubbed_globals,
                    false,
                    profile,
                ) {
                    return true;
                }
            }
        }
    }

    // 5. Cross-file taint join for `vi.spyOn(globalThis|window, '<prop>')`.
    if !all_global_spies.is_empty() {
        for (rel, cand_src) in cand_sources {
            if source_leaks_global_spy_mock_state(
                cand_src,
                Some(Path::new(rel)),
                &all_global_spies,
                true,
                profile,
            ) {
                return true;
            }
        }
        for (path, entries) in &audited_files {
            for (text, vname) in entries {
                let parse_path = vname.map(Path::new).unwrap_or(path.as_path());
                if source_leaks_global_spy_mock_state(
                    text,
                    Some(parse_path),
                    &all_global_spies,
                    false,
                    profile,
                ) {
                    return true;
                }
            }
        }
    }

    // 6. Cross-file taint join for `expect.any(Function)` / `expect.any(Object)`:
    //    if ANY file in the suite uses an asymmetric protected constructor, re-audit
    //    every candidate and workspace/setup file under asymmetric taint so a second
    //    file cannot register `afterEach(ctx => walk(ctx))` or `onTestFailed(...)` to
    //    recover `expected.sample` across retries.
    if any_uses_asymmetric_protected_ctor {
        for (rel, cand_src) in cand_sources {
            if cand_already_tainted.contains(rel) {
                continue;
            }
            if analyze_file_with_asymmetric_taint(
                cand_src,
                Some(Path::new(rel)),
                true,
                profile,
                true,
            )
            .rejected
            {
                return true;
            }
        }
        for (path, entries) in &audited_files {
            for (text, vname) in entries {
                let parse_path = vname.map(Path::new).unwrap_or(path.as_path());
                if analyze_file_with_asymmetric_taint(text, Some(parse_path), false, profile, true)
                    .rejected
                {
                    return true;
                }
            }
        }
    }

    false
}
