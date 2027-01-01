use std::borrow::Cow;
use std::collections::HashSet;
use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey, Statement};
use oxc_span::GetSpan;

use super::super::parse::{html_entities::decode_html_entities, parse_js_ts};
use super::html::{
    SfcTagMode, auto_close_html_optional_on_open, find_html_end_tag, find_html_tag_end_internal,
    find_html_tag_end_mode, html_attrs_has_name_mode, is_html_optional_end_tag, is_html_void_tag,
    is_known_html_event_handler_attr, scan_html_attr_header, script_type_is_non_executable_data,
};
use super::js_scan::{
    JsScanState, MAX_SFC_TEMPLATE_NESTING, es_line_terminator_len, find_matching_brace,
    find_matching_brace_internal, is_comment_only_js, skip_ascii_ws, skip_ascii_ws_and_slash,
    skip_js_delimited_token, skip_ws_and_html_comments, span_trimmed, starts_with_bytes_at,
    step_js_expr_token,
};
use super::vue::{VueBindingCollector, is_safe_vue_template_param_ident, unwrap_ts_and_parens_ws};

/// Extracts an Astro component script (frontmatter) bounded by `---` ... `---` per Astro's
/// `SYNTAX_SPEC.md` §2 and `withastro/compiler`'s tokenizer:
/// - Opening and closing fences may share a line with code (`--- const x = 1; ---`).
/// - Leading whitespace, BOM, plain text, HTML comments `<!-- ... -->`, and markup declarations
///   (`<!DOCTYPE ...>`) may precede the opening fence; seeing an HTML start/end tag before `---`
///   disables frontmatter for the file.
/// - Closing `---` scanning skips JS strings, template literals, comments, and regex literals.
/// - Fails closed (`Err(())`) on unclosed frontmatter, unclosed leading comment/tag/brace, or
///   unclosed JS string/comment/regex inside frontmatter.
pub(super) fn extract_astro_frontmatter(
    source: &str,
) -> Result<Option<(String, Cow<'_, str>)>, ()> {
    let bytes = source.as_bytes();
    let mut i = if source.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    };
    let mut leading_markup = String::new();
    while let Some(&b) = bytes.get(i) {
        if starts_with_bytes_at(bytes, i, b"---") {
            let fm_start = i + 3;
            let fm_end = find_astro_frontmatter_end(source, fm_start)?;
            let fm = source.get(fm_start..fm_end).ok_or(())?.to_string();
            let after_close = source.get(fm_end + 3..).ok_or(())?;
            let remaining = if leading_markup.is_empty() {
                Cow::Borrowed(after_close)
            } else {
                leading_markup.push_str(after_close);
                Cow::Owned(leading_markup)
            };
            return Ok(Some((fm, remaining)));
        }
        if starts_with_bytes_at(bytes, i, b"<!--") {
            let after = i + 4;
            let end_rel = source.get(after..).and_then(|s| s.find("-->")).ok_or(())?;
            i = after + end_rel + 3;
            continue;
        }
        if b == b'<' && bytes.get(i + 1).is_some_and(|n| matches!(n, b'!' | b'?')) {
            let tag_end = find_html_tag_end_mode(source, i + 2, SfcTagMode::Astro)?;
            leading_markup.push_str(source.get(i..=tag_end).ok_or(())?);
            i = tag_end + 1;
            continue;
        }
        if b == b'<'
            && bytes
                .get(i + 1)
                .is_some_and(|n| n.is_ascii_alphabetic() || matches!(n, b'/' | b'>' | b'_'))
        {
            return Ok(None);
        }
        if b == b'{' {
            let end = find_matching_brace(source, i + 1, true)?;
            leading_markup.push_str(source.get(i..=end).ok_or(())?);
            i = end + 1;
            continue;
        }
        let ch = source.get(i..).and_then(|s| s.chars().next()).ok_or(())?;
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
        if starts_with_bytes_at(bytes, i, b"---") {
            return Ok(i);
        }
        if let Some(lt_len) = es_line_terminator_len(bytes, i) {
            state.on_line_terminator();
            i += lt_len;
            continue;
        }
        if let Some(next) = skip_js_delimited_token(src, i, state.prev_was_value, false, 0)? {
            state.on_delimited_token(bytes.get(i..next).unwrap_or(&[]));
            i = next;
            continue;
        }
        i = step_js_expr_token(src, i, &mut state);
    }
    Err(())
}

/// Native HTML elements in Astro that treat their inner content as a single raw text span with
/// expression parsing disabled (`SYNTAX_SPEC.md` §3.2). Lowercase only so capitalized Astro
/// components like `<Iframe>` or `<Title>` are treated as normal components.
pub(super) fn is_astro_raw_no_expr_tag(tag_name: &str) -> bool {
    matches!(tag_name, "iframe" | "noembed" | "noframes" | "xmp")
}

pub(super) fn is_astro_rcdata_expr_tag(tag_name: &str) -> bool {
    matches!(tag_name, "title" | "textarea")
}

pub(super) fn is_astro_component_js_ref(tag_name: &str) -> bool {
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

pub(super) fn starts_astro_jsx_tag(bytes: &[u8], i: usize) -> bool {
    if bytes.get(i) != Some(&b'<') {
        return false;
    }
    if bytes.get(i + 1) == Some(&b'>') {
        return true;
    }
    if !bytes
        .get(i + 1)
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
    {
        return false;
    }
    let mut k = i + 2;
    while bytes
        .get(k)
        .is_some_and(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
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
            let body = src.get(body_start..body_end).ok_or(())?;
            let audited = rewrite_astro_define_vars_script(body, attrs, virtual_name);
            blocks.push((audited, virtual_name));
        }
    }
    Ok(close_gt + 1)
}

fn collect_define_vars_bindings(
    obj: &oxc_ast::ast::ObjectExpression<'_>,
    wrapped: &str,
    existing_lexicals: &HashSet<String>,
) -> (Vec<String>, Vec<(String, String)>) {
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
            PropertyKey::StaticIdentifier(id) => Some(id.name.as_str()),
            PropertyKey::StringLiteral(s) => s.value.as_str(),
            _ => None,
        };
        let Some(name) = key_name else {
            continue;
        };
        if !is_safe_vue_template_param_ident(name)
            || existing_lexicals.contains(name)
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
        if is_primitive_lit && let Ok(lit_src) = span_trimmed(wrapped, val.span()) {
            literal_decls.push((name.to_string(), lit_src.to_string()));
        } else {
            param_names.push(name.to_string());
        }
    }
    (param_names, literal_decls)
}

/// Extracts injected variable bindings from an Astro `<script define:vars={{ ... }}>` opening-tag
/// attribute list and wraps the script body in an IIFE scope so injected bindings (e.g. `parent`,
/// `window`, `title`) are in scope during standalone auditing without leaking outside the script.
pub(super) fn rewrite_astro_define_vars_script(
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

    let (param_names, literal_decls) =
        collect_define_vars_bindings(obj, &wrapped, &existing_lexicals.lexical_bindings);
    if param_names.is_empty() && literal_decls.is_empty() {
        return script_body.to_string();
    }

    let mut top_level: Vec<&str> = Vec::new();
    let mut body_stmts: Vec<&str> = Vec::new();
    for stmt in &body_parsed.program.body {
        let Ok(text) = span_trimmed(script_body, stmt.span()) else {
            return script_body.to_string();
        };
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
        if let Ok(text) = span_trimmed(script_body, comment.span)
            && text.contains("@jsx")
        {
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
        i = skip_ascii_ws_and_slash(bytes, i);
        let Some(&cur) = bytes.get(i) else {
            break;
        };
        if cur == b'{' {
            let end = find_matching_brace(raw_open_attrs, i + 1, false).ok()?;
            i = end + 1;
            continue;
        }
        let name_start = i;
        while bytes
            .get(i)
            .is_some_and(|&b| !b.is_ascii_whitespace() && !matches!(b, b'=' | b'/' | b'>'))
        {
            i += 1;
        }
        let attr_name = raw_open_attrs.get(name_start..i)?;
        i = skip_ascii_ws(bytes, i);
        if bytes.get(i) != Some(&b'=') {
            continue;
        }
        i = skip_ascii_ws(bytes, i + 1);
        let Some(&val_first) = bytes.get(i) else {
            break;
        };
        if val_first == b'{' {
            let end = find_matching_brace(raw_open_attrs, i + 1, false).ok()?;
            if attr_name.eq_ignore_ascii_case("define:vars") {
                return raw_open_attrs.get(i + 1..end);
            }
            i = end + 1;
        } else if val_first == b'"' || val_first == b'\'' {
            i += 1;
            while bytes.get(i).is_some_and(|&b| b != val_first) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else if val_first == b'`' {
            let end = skip_js_delimited_token(raw_open_attrs, i, false, false, 0).ok()??;
            i = end;
        } else {
            while bytes
                .get(i)
                .is_some_and(|&b| !b.is_ascii_whitespace() && b != b'>')
            {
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
    let tag_body = src.get(start + 1..tag_end).ok_or(())?;
    let name_end = tag_body
        .find(|c: char| c.is_ascii_whitespace() || c == '/')
        .unwrap_or(tag_body.len());
    let tag_name = tag_body.get(..name_end).ok_or(())?;
    let attrs = tag_body.get(name_end..).ok_or(())?;
    let self_closing = tag_body.trim_end().ends_with('/') || is_html_void_tag(tag_name);
    Ok((tag_end + 1, tag_name, attrs, self_closing))
}

fn pop_astro_close_tag(stack: &mut Vec<String>, close_name: &str) -> Result<(), ()> {
    let match_pos = stack.iter().rposition(|t| t == close_name).ok_or(())?;
    if stack
        .get(match_pos + 1..)
        .is_some_and(|tail| tail.iter().all(|t| is_html_optional_end_tag(t)))
    {
        stack.truncate(match_pos);
        Ok(())
    } else {
        Err(())
    }
}

fn push_lowered_astro_inner(
    inner: &str,
    wrap_spread: bool,
    parts: &mut Vec<String>,
    blocks: &mut Vec<(String, &'static str)>,
    nesting: usize,
) -> Result<(), ()> {
    let trimmed = inner.trim();
    if trimmed.is_empty() || is_comment_only_js(trimmed) {
        return Ok(());
    }
    if wrap_spread && let Some(spread_rest) = trimmed.strip_prefix("...") {
        let lowered = lower_astro_expr(spread_rest, blocks, nesting + 1)?;
        if !lowered.trim().is_empty() {
            parts.push(format!("({{ ...(\n{lowered}\n) }})"));
        }
        return Ok(());
    }
    let lowered = lower_astro_expr(trimmed, blocks, nesting + 1)?;
    if !lowered.trim().is_empty() {
        parts.push(format!("(\n{lowered}\n)"));
    }
    Ok(())
}

fn lower_astro_jsx_attr_value(
    attrs: &str,
    val_start: usize,
    is_dom_event: bool,
    expr_enabled: bool,
    parts: &mut Vec<String>,
    blocks: &mut Vec<(String, &'static str)>,
    nesting: usize,
) -> Result<usize, ()> {
    let bytes = attrs.as_bytes();
    let first = *bytes.get(val_start).ok_or(())?;
    if first == b'"' || first == b'\'' {
        let vstart = val_start + 1;
        let mut i = vstart;
        while bytes.get(i).is_some_and(|&b| b != first) {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(());
        }
        if is_dom_event {
            let decoded = decode_html_entities(attrs.get(vstart..i).ok_or(())?, true);
            let trimmed = decoded.trim();
            if !trimmed.is_empty() {
                parts.push(format!("(() => {{\n{trimmed}\n}})"));
            }
        }
        return Ok(i + 1);
    }
    if first == b'{' {
        let end = find_matching_brace_internal(attrs, val_start + 1, true, nesting + 1)?;
        if expr_enabled {
            push_lowered_astro_inner(
                attrs.get(val_start + 1..end).ok_or(())?,
                false,
                parts,
                blocks,
                nesting,
            )?;
        }
        return Ok(end + 1);
    }
    if first == b'`' {
        let end = skip_js_delimited_token(attrs, val_start, false, true, nesting + 1)?.ok_or(())?;
        if expr_enabled {
            let lowered =
                lower_astro_expr(attrs.get(val_start..end).ok_or(())?, blocks, nesting + 1)?;
            parts.push(lowered);
        }
        return Ok(end);
    }
    let mut i = val_start;
    while bytes.get(i).is_some_and(|b| !b.is_ascii_whitespace()) {
        i += 1;
    }
    if is_dom_event {
        let decoded = decode_html_entities(attrs.get(val_start..i).ok_or(())?, true);
        let trimmed = decoded.trim();
        if !trimmed.is_empty() {
            parts.push(format!("(() => {{\n{trimmed}\n}})"));
        }
    }
    Ok(i)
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
        i = skip_ascii_ws_and_slash(bytes, i);
        let Some(&cur) = bytes.get(i) else {
            break;
        };
        if cur == b'{' {
            let end = find_matching_brace_internal(attrs, i + 1, true, nesting + 1)?;
            if expr_enabled {
                push_lowered_astro_inner(
                    attrs.get(i + 1..end).ok_or(())?,
                    true,
                    parts,
                    blocks,
                    nesting,
                )?;
            }
            i = end + 1;
            continue;
        }
        let header = scan_html_attr_header(attrs, i);
        let Some(val_start) = header.value_start else {
            i = header.after_name;
            continue;
        };
        let lower_name = header.name.to_ascii_lowercase();
        let is_dom_event = is_html_el && is_known_html_event_handler_attr(&lower_name);
        i = lower_astro_jsx_attr_value(
            attrs,
            val_start,
            is_dom_event,
            expr_enabled,
            parts,
            blocks,
            nesting,
        )?;
    }
    Ok(())
}

struct AstroLowerCtx<'a> {
    parts: Vec<String>,
    blocks: &'a mut Vec<(String, &'static str)>,
}

impl AstroLowerCtx<'_> {
    fn format_parts(self) -> String {
        if self.parts.is_empty() {
            "(null)".to_string()
        } else {
            format!("[{}]", self.parts.join(", "))
        }
    }
}

fn lower_astro_rcdata_body(
    body: &str,
    ctx: &mut AstroLowerCtx<'_>,
    nesting: usize,
) -> Result<(), ()> {
    let bytes = body.as_bytes();
    let mut bi = 0usize;
    while let Some(&b) = bytes.get(bi) {
        if b == b'{' {
            let end = find_matching_brace_internal(body, bi + 1, true, nesting + 1)?;
            push_lowered_astro_inner(
                body.get(bi + 1..end).ok_or(())?,
                false,
                &mut ctx.parts,
                ctx.blocks,
                nesting,
            )?;
            bi = end + 1;
            continue;
        }
        bi += 1;
    }
    Ok(())
}

enum AstroSpecialTagOutcome {
    PlaintextEnd,
    ConsumedTo(usize),
    Normal,
}

fn handle_astro_special_open_tag(
    src: &str,
    after_open: usize,
    tag_name: &str,
    tag_attrs: &str,
    expr_enabled: bool,
    lower_ctx: Option<&mut AstroLowerCtx<'_>>,
    nesting: usize,
) -> Result<AstroSpecialTagOutcome, ()> {
    if tag_name == "plaintext" {
        return Ok(AstroSpecialTagOutcome::PlaintextEnd);
    }
    let lower_attrs = tag_attrs.to_ascii_lowercase();
    if tag_name == "script"
        || tag_name == "style"
        || is_astro_raw_no_expr_tag(tag_name)
        || html_attrs_has_name_mode(&lower_attrs, "is:raw", SfcTagMode::Astro)
    {
        let extra_blocks = lower_ctx.map(|ctx| &mut *ctx.blocks);
        let next = consume_astro_jsx_raw_text(src, after_open, tag_name, tag_attrs, extra_blocks)?;
        return Ok(AstroSpecialTagOutcome::ConsumedTo(next));
    }
    if is_astro_rcdata_expr_tag(tag_name) {
        let lower = src.to_ascii_lowercase();
        let close_kw = format!("</{}", tag_name.to_ascii_lowercase());
        let (body_end, close_gt) = find_html_end_tag(&lower, after_open, &close_kw)?;
        if expr_enabled && let Some(ctx) = lower_ctx {
            lower_astro_rcdata_body(src.get(after_open..body_end).ok_or(())?, ctx, nesting)?;
        }
        return Ok(AstroSpecialTagOutcome::ConsumedTo(close_gt + 1));
    }
    Ok(AstroSpecialTagOutcome::Normal)
}

fn lower_astro_jsx_tag_header(
    tag_name: &str,
    tag_attrs: &str,
    expr_enabled: bool,
    lower_ctx: Option<&mut AstroLowerCtx<'_>>,
    nesting: usize,
) -> Result<(), ()> {
    let Some(ctx) = lower_ctx else {
        return Ok(());
    };
    if expr_enabled && is_astro_component_js_ref(tag_name) {
        ctx.parts.push(tag_name.to_string());
    }
    if !tag_name.is_empty() {
        lower_astro_jsx_attrs(
            tag_name,
            tag_attrs,
            expr_enabled,
            &mut ctx.parts,
            ctx.blocks,
            nesting,
        )?;
    }
    Ok(())
}

fn walk_astro_jsx_element(
    src: &str,
    start: usize,
    nesting: usize,
    mut lower_ctx: Option<&mut AstroLowerCtx<'_>>,
) -> Result<usize, ()> {
    if nesting > MAX_SFC_TEMPLATE_NESTING {
        return Err(());
    }
    let bytes = src.as_bytes();
    let (mut i, root_name, root_attrs, root_self_closing) =
        parse_astro_jsx_opening_tag(src, start, nesting)?;
    lower_astro_jsx_tag_header(
        root_name,
        root_attrs,
        true,
        lower_ctx.as_deref_mut(),
        nesting,
    )?;
    if root_self_closing {
        return Ok(i);
    }
    match handle_astro_special_open_tag(
        src,
        i,
        root_name,
        root_attrs,
        true,
        lower_ctx.as_deref_mut(),
        nesting,
    )? {
        AstroSpecialTagOutcome::PlaintextEnd => return Ok(bytes.len()),
        AstroSpecialTagOutcome::ConsumedTo(next) => return Ok(next),
        AstroSpecialTagOutcome::Normal => {}
    }

    let mut stack: Vec<String> = vec![root_name.to_ascii_lowercase()];
    let mut math_depth: usize = usize::from(root_name == "math");
    while i < bytes.len() && !stack.is_empty() {
        if bytes.get(i) == Some(&b'{') && math_depth == 0 {
            let close = find_matching_brace_internal(src, i + 1, true, nesting + 1)?;
            if let Some(ctx) = lower_ctx.as_deref_mut() {
                push_lowered_astro_inner(
                    src.get(i + 1..close).ok_or(())?,
                    false,
                    &mut ctx.parts,
                    ctx.blocks,
                    nesting,
                )?;
            }
            i = close + 1;
            continue;
        }
        if starts_with_bytes_at(bytes, i, b"<!--") {
            let after = i + 4;
            let end_rel = src.get(after..).and_then(|s| s.find("-->")).ok_or(())?;
            i = after + end_rel + 3;
            continue;
        }
        if starts_with_bytes_at(bytes, i, b"</") {
            let close_gt = find_html_tag_end_internal(src, i + 2, SfcTagMode::Astro, nesting + 1)?;
            let close_raw = src
                .get(i + 2..close_gt)
                .ok_or(())?
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or("");
            pop_astro_close_tag(&mut stack, &close_raw.to_ascii_lowercase())?;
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
            lower_astro_jsx_tag_header(
                child_name,
                child_attrs,
                math_depth == 0,
                lower_ctx.as_deref_mut(),
                nesting,
            )?;
            if !child_self_closing {
                match handle_astro_special_open_tag(
                    src,
                    after_open,
                    child_name,
                    child_attrs,
                    math_depth == 0,
                    lower_ctx.as_deref_mut(),
                    nesting,
                )? {
                    AstroSpecialTagOutcome::PlaintextEnd => return Ok(bytes.len()),
                    AstroSpecialTagOutcome::ConsumedTo(next) => {
                        i = next;
                        continue;
                    }
                    AstroSpecialTagOutcome::Normal => {}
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

pub(super) fn skip_astro_jsx_element(src: &str, start: usize, nesting: usize) -> Result<usize, ()> {
    walk_astro_jsx_element(src, start, nesting, None)
}

fn lower_astro_jsx_element(
    src: &str,
    start: usize,
    blocks: &mut Vec<(String, &'static str)>,
    nesting: usize,
) -> Result<(usize, String), ()> {
    let mut ctx = AstroLowerCtx {
        parts: Vec::new(),
        blocks,
    };
    let end = walk_astro_jsx_element(src, start, nesting, Some(&mut ctx))?;
    Ok((end, ctx.format_parts()))
}

fn lower_astro_template_literal(
    expr: &str,
    start: usize,
    out: &mut String,
    blocks: &mut Vec<(String, &'static str)>,
    nesting: usize,
) -> Result<usize, ()> {
    let bytes = expr.as_bytes();
    out.push('`');
    let mut j = start + 1;
    while let Some(&c) = bytes.get(j) {
        if c == b'\\' {
            if j + 1 >= bytes.len() {
                return Err(());
            }
            let ch_len = expr
                .get(j + 1..)
                .and_then(|s| s.chars().next())
                .map_or(1, char::len_utf8);
            out.push_str(expr.get(j..j + 1 + ch_len).ok_or(())?);
            j += 1 + ch_len;
            continue;
        }
        if c == b'$' && bytes.get(j + 1) == Some(&b'{') {
            let close = find_matching_brace_internal(expr, j + 2, true, nesting + 1)?;
            let lowered_inner =
                lower_astro_expr(expr.get(j + 2..close).ok_or(())?, blocks, nesting + 1)?;
            out.push_str("${");
            out.push_str(&lowered_inner);
            out.push('}');
            j = close + 1;
            continue;
        }
        if c == b'`' {
            out.push('`');
            return Ok(j + 1);
        }
        let ch_len = expr
            .get(j..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
        out.push_str(expr.get(j..j + ch_len).ok_or(())?);
        j += ch_len;
    }
    Err(())
}

fn lower_astro_jsx_siblings(
    expr: &str,
    start: usize,
    out: &mut String,
    blocks: &mut Vec<(String, &'static str)>,
    nesting: usize,
) -> Result<usize, ()> {
    let bytes = expr.as_bytes();
    let mut siblings: Vec<String> = Vec::new();
    let mut cur = start;
    loop {
        let (next, lowered_el) = lower_astro_jsx_element(expr, cur, blocks, nesting + 1)?;
        siblings.push(lowered_el);
        cur = next;
        let look = skip_ws_and_html_comments(expr, cur)?;
        if look < bytes.len() && starts_astro_jsx_tag(bytes, look) {
            cur = look;
            continue;
        }
        break;
    }
    if let [single] = siblings.as_slice() {
        out.push_str(single);
    } else {
        out.push('[');
        out.push_str(&siblings.join(", "));
        out.push(']');
    }
    Ok(cur)
}

/// Lowers an Astro `{...}` expression into pure TypeScript by replacing embedded Astro HTML/JSX
/// elements (including unclosed HTML void elements like `<img src="x">`, non-JSX HTML attribute
/// names like `@click`, backtick attributes, shorthand `{prop}`, and multiple adjacent root
/// elements) with pure-JS expressions that preserve and audit every component reference,
/// attribute expression, DOM event handler, `<script>` block, and child expression in scope.
pub(super) fn lower_astro_expr(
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
    while let Some(&b) = bytes.get(i) {
        if let Some(lt_len) = es_line_terminator_len(bytes, i) {
            state.on_line_terminator();
            out.push_str(expr.get(i..i + lt_len).ok_or(())?);
            i += lt_len;
            continue;
        }
        if starts_with_bytes_at(bytes, i, b"<!--") {
            let after = i + 4;
            let end_rel = expr.get(after..).and_then(|s| s.find("-->")).ok_or(())?;
            out.push(' ');
            i = after + end_rel + 3;
            continue;
        }
        if b == b'`' {
            i = lower_astro_template_literal(expr, i, &mut out, blocks, nesting)?;
            state.on_value();
            continue;
        }
        if let Some(next) = skip_js_delimited_token(expr, i, state.prev_was_value, true, nesting)? {
            state.on_delimited_token(bytes.get(i..next).unwrap_or(&[]));
            out.push_str(expr.get(i..next).ok_or(())?);
            i = next;
            continue;
        }
        if !state.prev_was_value && starts_astro_jsx_tag(bytes, i) {
            i = lower_astro_jsx_siblings(expr, i, &mut out, blocks, nesting)?;
            state.on_value();
            continue;
        }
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
            out.push_str(expr.get(i..next).ok_or(())?);
            i = next;
        }
    }
    Ok(out)
}
