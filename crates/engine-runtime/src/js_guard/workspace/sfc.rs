use std::borrow::Cow;
use std::collections::HashSet;
use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::ast::{ExportDefaultDeclarationKind, Statement};
use oxc_span::GetSpan;

use super::super::parse::parse_js_ts;
use super::astro::{
    extract_astro_frontmatter, is_astro_raw_no_expr_tag, is_astro_rcdata_expr_tag,
    rewrite_astro_define_vars_script,
};
use super::html::{
    SfcTagMode, extract_tag_directive_attrs, find_html_end_tag, find_html_tag_end_mode,
    html_attr_value, html_attrs_has_name, html_attrs_has_name_mode, is_html_void_tag,
    script_type_is_non_executable_data,
};
use super::js_scan::{find_matching_brace, span_trimmed, starts_with_bytes_at};
use super::svelte::{
    collect_svelte_implicit_instance_params, extract_brace_tag_attr_exprs,
    extract_brace_template_blocks, rewrite_svelte_instance_script_standalone,
    split_svelte_export_let_props,
};
use super::vue::{
    VueBindingCollector, extract_vue_style_v_bind_blocks, extract_vue_template_blocks,
    find_vue_mustache_end,
};

pub(super) fn wrap_scoped_stmts(params: &[String], stmts: Vec<String>) -> Option<String> {
    if params.is_empty() && stmts.is_empty() {
        return None;
    }
    let mut body = stmts.join("\n");
    for p in params.iter().rev() {
        body = format!("(({p}) => {{\n{body}\n}})(undefined);");
    }
    Some(body)
}

#[derive(Default)]
struct SfcCollectedBlocks {
    blocks: Vec<(String, &'static str)>,
    module_scripts: Vec<(String, &'static str)>,
    setup_scripts: Vec<(String, &'static str)>,
    template_blocks: Vec<(String, &'static str)>,
}

fn virtual_script_name(kind: &str, is_svelte_nested: bool, open_attrs: &str) -> &'static str {
    match kind {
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
    }
}

struct SfcPass1Input<'a> {
    rest: &'a str,
    lower: &'a str,
    kind: &'a str,
    tag_mode: SfcTagMode,
    reject_vue_custom_blocks: bool,
}

fn handle_vue_top_level_custom_block(
    input: &SfcPass1Input<'_>,
    tag_name: &str,
    open_attrs: &str,
    tag_end: usize,
    self_closing: bool,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<usize, ()> {
    if input.reject_vue_custom_blocks
        || html_attrs_has_name_mode(open_attrs, "src", SfcTagMode::Plain)
    {
        return Err(());
    }
    let (body, next_pos) = if self_closing {
        ("", tag_end + 1)
    } else {
        let close_kw = format!("</{}", tag_name.to_ascii_lowercase());
        let (body_end, close_gt) = find_html_end_tag(input.lower, tag_end + 1, &close_kw)?;
        (
            input.rest.get(tag_end + 1..body_end).ok_or(())?,
            close_gt + 1,
        )
    };
    let lang = html_attr_value(open_attrs, "lang").map(|s| s.trim().to_ascii_lowercase());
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
        return Ok(next_pos);
    }
    let lower_tag = tag_name.to_ascii_lowercase();
    let trimmed_body = body.trim();
    match lower_tag.as_str() {
        "i18n" => match lang.as_deref() {
            None | Some("json") => {
                if !trimmed_body.is_empty()
                    && serde_json::from_str::<serde_json::Value>(trimmed_body).is_err()
                {
                    return Err(());
                }
            }
            Some("yaml" | "yml" | "json5" | "toml") => {
                maybe_push_parseable_custom_ts(trimmed_body, blocks);
            }
            _ => return Err(()),
        },
        "docs" => {
            if !matches!(
                lang.as_deref(),
                None | Some("md" | "markdown" | "txt" | "text" | "html")
            ) {
                return Err(());
            }
            maybe_push_parseable_custom_ts(trimmed_body, blocks);
        }
        _ => return Err(()),
    }
    Ok(next_pos)
}

fn maybe_push_parseable_custom_ts(trimmed_body: &str, blocks: &mut Vec<(String, &'static str)>) {
    if trimmed_body.is_empty() {
        return;
    }
    let allocator = Allocator::default();
    if parse_js_ts(&allocator, trimmed_body, Some(Path::new("sfc_custom.ts"))).is_ok() {
        blocks.push((trimmed_body.to_string(), "sfc_custom.ts"));
    }
}

struct SfcRawTag<'a> {
    rest: &'a str,
    lower: &'a str,
    kind: &'a str,
    tag_mode: SfcTagMode,
    is_script: bool,
    raw_open_attrs: &'a str,
    open_attrs: &'a str,
    tag_end: usize,
}

fn handle_sfc_script_or_style_tag(
    tag: &SfcRawTag<'_>,
    svelte_open_tags: &[String],
    collected: &mut SfcCollectedBlocks,
) -> Result<usize, ()> {
    let SfcRawTag {
        rest,
        lower,
        kind,
        tag_mode,
        is_script,
        raw_open_attrs,
        open_attrs,
        tag_end,
    } = *tag;
    if html_attrs_has_name_mode(open_attrs, "src", tag_mode) {
        return Err(());
    }
    if kind == "vue" {
        extract_tag_directive_attrs(
            raw_open_attrs,
            true,
            true,
            SfcTagMode::Plain,
            &mut collected.template_blocks,
        )?;
    } else {
        extract_tag_directive_attrs(
            raw_open_attrs,
            false,
            true,
            tag_mode,
            &mut collected.template_blocks,
        )?;
        extract_brace_tag_attr_exprs(raw_open_attrs, kind, &mut collected.template_blocks)?;
    }
    if open_attrs.trim_end().ends_with('/') {
        return Ok(tag_end + 1);
    }
    let body_start = tag_end + 1;
    let close_kw = if is_script { "</script" } else { "</style" };
    let (body_end, close_gt) = find_html_end_tag(lower, body_start, close_kw)?;
    let is_svelte_nested = kind == "svelte" && !svelte_open_tags.is_empty();
    let is_non_exec_data_script =
        (kind == "astro" || is_svelte_nested) && script_type_is_non_executable_data(open_attrs);

    if is_script && !is_non_exec_data_script {
        let virtual_name = virtual_script_name(kind, is_svelte_nested, open_attrs);
        let script_body = rest.get(body_start..body_end).ok_or(())?.to_string();
        match kind {
            "vue" => {
                if html_attrs_has_name(open_attrs, "setup") {
                    collected.setup_scripts.push((script_body, virtual_name));
                } else {
                    collected.blocks.push((script_body.clone(), virtual_name));
                    collected.module_scripts.push((script_body, virtual_name));
                }
            }
            "svelte" if !is_svelte_nested => {
                let is_module = html_attrs_has_name(open_attrs, "module")
                    || html_attr_value(open_attrs, "context")
                        .is_some_and(|v| v.trim().eq_ignore_ascii_case("module"));
                if is_module {
                    collected.blocks.push((script_body.clone(), virtual_name));
                    collected.module_scripts.push((script_body, virtual_name));
                } else {
                    collected.setup_scripts.push((script_body, virtual_name));
                }
            }
            _ => {
                let audited_script = if kind == "astro" {
                    rewrite_astro_define_vars_script(&script_body, raw_open_attrs, virtual_name)
                } else {
                    script_body
                };
                collected.blocks.push((audited_script, virtual_name));
            }
        }
    } else if !is_script && kind == "vue" {
        let style_lang = html_attr_value(open_attrs, "lang").unwrap_or("").trim();
        let allow_line_comments = matches!(
            style_lang,
            "scss" | "sass" | "less" | "stylus" | "styl" | "postcss"
        );
        extract_vue_style_v_bind_blocks(
            rest.get(body_start..body_end).ok_or(())?,
            allow_line_comments,
            &mut collected.template_blocks,
        )?;
    }
    Ok(close_gt + 1)
}

struct SfcPass1State {
    vue_template_depth: usize,
    svelte_open_tags: Vec<String>,
    markup: String,
}

enum SfcOpenTagOutcome {
    PlaintextRest,
    ContinueAt(usize),
}

fn handle_sfc_pass1_open_tag(
    input: &SfcPass1Input<'_>,
    pos: usize,
    pass1: &mut SfcPass1State,
    collected: &mut SfcCollectedBlocks,
) -> Result<SfcOpenTagOutcome, ()> {
    let SfcPass1Input {
        rest,
        lower,
        kind,
        tag_mode,
        ..
    } = *input;
    let tag_end = find_html_tag_end_mode(rest, pos + 1, tag_mode)?;
    let tag_body = rest.get(pos + 1..tag_end).ok_or(())?;
    let name_end = tag_body
        .find(|c: char| c.is_ascii_whitespace() || c == '/')
        .unwrap_or(tag_body.len());
    let tag_name = tag_body.get(..name_end).ok_or(())?;
    let is_script = if kind == "vue" && pass1.vue_template_depth == 0 {
        tag_name.eq_ignore_ascii_case("script")
    } else {
        tag_name == "script"
    };
    let is_style = if kind == "vue" && pass1.vue_template_depth == 0 {
        tag_name.eq_ignore_ascii_case("style")
    } else {
        tag_name == "style"
    };

    let attrs_start = pos + 1 + name_end;
    let raw_open_attrs = rest.get(attrs_start..tag_end).ok_or(())?;
    let open_attrs = lower.get(attrs_start..tag_end).ok_or(())?;

    if is_script || is_style {
        let tag = SfcRawTag {
            rest,
            lower,
            kind,
            tag_mode,
            is_script,
            raw_open_attrs,
            open_attrs,
            tag_end,
        };
        let next = handle_sfc_script_or_style_tag(&tag, &pass1.svelte_open_tags, collected)?;
        return Ok(SfcOpenTagOutcome::ContinueAt(next));
    }

    let self_closing = tag_body.trim_end().ends_with('/') || is_html_void_tag(tag_name);
    if kind == "vue" {
        if tag_name.eq_ignore_ascii_case("template") {
            if !self_closing {
                pass1.vue_template_depth += 1;
            }
        } else if pass1.vue_template_depth == 0 {
            let next = handle_vue_top_level_custom_block(
                input,
                tag_name,
                open_attrs,
                tag_end,
                self_closing,
                &mut collected.blocks,
            )?;
            return Ok(SfcOpenTagOutcome::ContinueAt(next));
        }
    }

    if !self_closing {
        if kind == "astro" && tag_name == "plaintext" {
            pass1.markup.push_str(rest.get(pos..).ok_or(())?);
            return Ok(SfcOpenTagOutcome::PlaintextRest);
        }
        let preserve_verbatim = is_astro_rcdata_expr_tag(tag_name)
            || (kind == "astro"
                && (is_astro_raw_no_expr_tag(tag_name)
                    || html_attrs_has_name_mode(open_attrs, "is:raw", tag_mode)));
        if preserve_verbatim {
            let close_kw = format!("</{}", tag_name.to_ascii_lowercase());
            let (_, close_gt) = find_html_end_tag(lower, tag_end + 1, &close_kw)?;
            pass1.markup.push_str(rest.get(pos..=close_gt).ok_or(())?);
            return Ok(SfcOpenTagOutcome::ContinueAt(close_gt + 1));
        }
    }

    if kind == "svelte" && !self_closing {
        pass1.svelte_open_tags.push(tag_name.to_ascii_lowercase());
    }
    pass1.markup.push_str(rest.get(pos..=tag_end).ok_or(())?);
    Ok(SfcOpenTagOutcome::ContinueAt(tag_end + 1))
}

fn scan_sfc_pass1(
    rest: &str,
    kind: &str,
    reject_vue_custom_blocks: bool,
    collected: &mut SfcCollectedBlocks,
) -> Result<String, ()> {
    let bytes = rest.as_bytes();
    let lower = rest.to_ascii_lowercase();
    let tag_mode = match kind {
        "astro" => SfcTagMode::Astro,
        "svelte" => SfcTagMode::Svelte,
        _ => SfcTagMode::Plain,
    };
    let mut pos = 0usize;
    let mut pass1 = SfcPass1State {
        vue_template_depth: 0,
        svelte_open_tags: Vec::new(),
        markup: String::with_capacity(rest.len()),
    };

    while let Some(&b) = bytes.get(pos) {
        if kind == "vue" && starts_with_bytes_at(bytes, pos, b"{{") {
            if let Ok(end) = find_vue_mustache_end(rest, pos + 2) {
                pass1.markup.push_str(rest.get(pos..end + 2).ok_or(())?);
                pos = end + 2;
            } else {
                pass1.markup.push_str("{{");
                pos += 2;
            }
            continue;
        }
        if kind != "vue" && b == b'{' {
            if let Ok(end) = find_matching_brace(rest, pos + 1, kind == "astro") {
                pass1.markup.push_str(rest.get(pos..end + 1).ok_or(())?);
                pos = end + 1;
            } else {
                pass1.markup.push('{');
                pos += 1;
            }
            continue;
        }
        if b != b'<' {
            let start = pos;
            pos += 1;
            while let Some(&c) = bytes.get(pos) {
                if c == b'<'
                    || (kind == "vue" && starts_with_bytes_at(bytes, pos, b"{{"))
                    || (kind != "vue" && c == b'{')
                {
                    break;
                }
                pos += 1;
            }
            pass1.markup.push_str(rest.get(start..pos).ok_or(())?);
            continue;
        }
        if starts_with_bytes_at(bytes, pos, b"<!--") {
            let after = pos + 4;
            let end_rel = rest.get(after..).and_then(|s| s.find("-->")).ok_or(())?;
            pos = after + end_rel + 3;
            continue;
        }
        if bytes.get(pos + 1).is_some_and(|n| matches!(n, b'/' | b'!')) {
            let tag_end = find_html_tag_end_mode(rest, pos + 2, tag_mode)?;
            if kind == "vue" && bytes.get(pos + 1) == Some(&b'/') {
                let close_name = rest
                    .get(pos + 2..tag_end)
                    .ok_or(())?
                    .split(|c: char| c.is_ascii_whitespace() || c == '/')
                    .next()
                    .unwrap_or("");
                if close_name.eq_ignore_ascii_case("template") {
                    pass1.vue_template_depth = pass1.vue_template_depth.saturating_sub(1);
                }
            } else if kind == "svelte" {
                let close_name = rest
                    .get(pos + 2..tag_end)
                    .ok_or(())?
                    .split(|c: char| c.is_ascii_whitespace() || c == '/')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if let Some(idx) = pass1
                    .svelte_open_tags
                    .iter()
                    .rposition(|t| t == &close_name)
                {
                    pass1.svelte_open_tags.truncate(idx);
                }
            }
            pass1.markup.push_str(rest.get(pos..=tag_end).ok_or(())?);
            pos = tag_end + 1;
            continue;
        }
        if bytes
            .get(pos + 1)
            .is_some_and(|n| n.is_ascii_alphabetic() || *n == b'_')
        {
            let input = SfcPass1Input {
                rest,
                lower: &lower,
                kind,
                tag_mode,
                reject_vue_custom_blocks,
            };
            match handle_sfc_pass1_open_tag(&input, pos, &mut pass1, collected)? {
                SfcOpenTagOutcome::PlaintextRest => break,
                SfcOpenTagOutcome::ContinueAt(next) => {
                    pos = next;
                    continue;
                }
            }
        }
        pass1.markup.push('<');
        pos += 1;
    }

    Ok(pass1.markup)
}

/// Extracts all executable JS/TS code from single-file component formats (`.vue`, `.svelte`,
/// `.astro`): `<script>` blocks, `.astro` frontmatter, AND executable template expressions /
/// directive & event-handler attributes.
///
/// Fails closed (`Err(())`) on malformed/unclosed `<script>`, `<style>`, `<!--`, `{{`, `{`,
/// external `<script src=...>`, `<style src=...>`, or non-HTML `<template lang=...>`.
pub(super) fn extract_sfc_executable_blocks(
    source: &str,
    kind: &str,
    reject_vue_custom_blocks: bool,
) -> Result<Vec<(String, &'static str)>, ()> {
    let mut collected = SfcCollectedBlocks::default();
    let rest_cow: Cow<'_, str> = if kind == "astro" {
        if let Some((fm, remaining)) = extract_astro_frontmatter(source)? {
            if !fm.trim().is_empty() {
                collected.blocks.push((fm.clone(), "sfc_frontmatter.ts"));
                collected.setup_scripts.push((fm, "sfc_frontmatter.ts"));
            }
            remaining
        } else {
            Cow::Borrowed(source)
        }
    } else {
        Cow::Borrowed(source)
    };

    let markup = scan_sfc_pass1(&rest_cow, kind, reject_vue_custom_blocks, &mut collected)?;

    match kind {
        "vue" => extract_vue_template_blocks(&markup, &mut collected.template_blocks)?,
        "svelte" | "astro" => {
            extract_brace_template_blocks(&markup, kind, &mut collected.template_blocks)?;
        }
        _ => return Err(()),
    }

    if collected.module_scripts.is_empty() {
        for (script_body, virtual_name) in &collected.setup_scripts {
            if kind == "svelte" {
                let rewritten =
                    rewrite_svelte_instance_script_standalone(script_body, virtual_name);
                collected.blocks.push((rewritten, *virtual_name));
            } else {
                collected.blocks.push((script_body.clone(), *virtual_name));
            }
        }
    }
    if let Some(merged) = build_merged_sfc_scope(
        &collected.module_scripts,
        &collected.setup_scripts,
        &collected.template_blocks,
        kind,
    )? {
        collected.blocks.push(merged);
    } else {
        collected.blocks.extend(collected.template_blocks);
    }

    Ok(collected.blocks)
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
    for comment in &parsed.program.comments {
        let text = span_trimmed(src, comment.span)?;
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
            Statement::ImportDeclaration(_)
            | Statement::TSImportEqualsDeclaration(_)
            | Statement::ExportFromDeclaration(_)
            | Statement::ExportAllDeclaration(_) => {
                let text = span_trimmed(src, stmt.span())?.to_string();
                if seen_imports.insert(text.clone()) {
                    hoisted_imports.push(text);
                }
            }
            Statement::ExportDeclaration(exp) => {
                let text = span_trimmed(src, exp.declaration.span())?.to_string();
                if exp.declaration.declare() {
                    if seen_imports.insert(text.clone()) {
                        hoisted_imports.push(text);
                    }
                } else {
                    body_stmts.push(text);
                }
            }
            Statement::ExportNamedDeclaration(_) => {}
            Statement::ExportDefaultDeclaration(exp) => match &exp.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    let text = span_trimmed(src, f.span)?;
                    if f.id.is_some() {
                        body_stmts.push(text.to_string());
                    } else {
                        body_stmts.push(format!("void ({text});"));
                    }
                }
                ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                    let text = span_trimmed(src, c.span)?;
                    if c.id.is_some() {
                        body_stmts.push(text.to_string());
                    } else {
                        body_stmts.push(format!("void ({text});"));
                    }
                }
                ExportDefaultDeclarationKind::TSInterfaceDeclaration(iface) => {
                    body_stmts.push(span_trimmed(src, iface.span)?.to_string());
                }
                other => {
                    let text = span_trimmed(src, other.span())?;
                    body_stmts.push(format!("void ({text});"));
                }
            },
            other => {
                let text = span_trimmed(src, other.span())?.to_string();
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

fn collect_svelte_merged_params(
    module_scripts: &[(String, &'static str)],
    setup_scripts: &[(String, &'static str)],
) -> Vec<String> {
    if setup_scripts.is_empty() {
        return Vec::new();
    }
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
}

fn collect_vue_merged_params(
    module_scripts: &[(String, &'static str)],
    setup_scripts: &[(String, &'static str)],
) -> Vec<String> {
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
}

fn assemble_merged_sfc_source(
    hoisted_imports: &[String],
    module_body: &[String],
    setup_body: &[String],
    template_blocks: &[(String, &'static str)],
    svelte_instance_params: &[String],
    vue_template_params: &[String],
) -> String {
    let mut merged = String::new();
    for imp in hoisted_imports {
        merged.push_str(imp);
        merged.push('\n');
    }
    for stmt in module_body {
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
        for stmt in setup_body {
            merged.push_str(stmt);
            merged.push_str("\n;\n");
        }
        if !template_blocks.is_empty() {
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
    merged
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
        uses_jsx |= vname.ends_with(".tsx") || vname.ends_with(".jsx");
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
        uses_jsx |= vname.ends_with(".tsx") || vname.ends_with(".jsx");
        split_sfc_script_for_merge(
            src,
            vname,
            &mut hoisted_imports,
            &mut seen_imports,
            &mut setup_body,
            is_svelte,
        )?;
    }
    for (_, vname) in template_blocks {
        uses_jsx |= vname.ends_with(".tsx") || vname.ends_with(".jsx");
    }

    let svelte_instance_params = if is_svelte {
        collect_svelte_merged_params(module_scripts, setup_scripts)
    } else {
        Vec::new()
    };
    let vue_template_params = if is_vue && !template_blocks.is_empty() {
        collect_vue_merged_params(module_scripts, setup_scripts)
    } else {
        Vec::new()
    };

    let merged = assemble_merged_sfc_source(
        &hoisted_imports,
        &module_body,
        &setup_body,
        template_blocks,
        &svelte_instance_params,
        &vue_template_params,
    );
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
