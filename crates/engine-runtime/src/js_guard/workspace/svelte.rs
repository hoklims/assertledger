use std::collections::HashSet;
use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    AssignmentTarget, AssignmentTargetMaybeDefault, AssignmentTargetProperty, BindingPattern,
    Declaration, Expression, Program, Statement, VariableDeclarationKind,
};
use oxc_span::GetSpan;

use super::super::parse::parse_js_ts;
use super::astro::{
    is_astro_component_js_ref, is_astro_raw_no_expr_tag, is_astro_rcdata_expr_tag, lower_astro_expr,
};
use super::html::{
    SfcTagMode, extract_tag_directive_attrs, find_html_end_tag, find_html_tag_end_mode,
    html_attrs_has_name_mode, is_html_void_tag, scan_html_attr_header,
};
use super::js_scan::{
    JsScanState, es_line_terminator_len, find_matching_brace, find_matching_open_paren,
    is_comment_only_js, skip_ascii_ws_and_slash, skip_js_delimited_token, span_trimmed,
    split_top_level_keyword, starts_with_bytes_at, step_js_expr_token,
};
use super::vue::{
    collect_binding_pattern_names, is_safe_vue_template_param_ident, unwrap_ts_and_parens_ws,
};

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
pub(super) fn split_svelte_export_let_props(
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
            remaining_decls.push(span_trimmed(src, d.span()).ok()?);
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

pub(super) fn collect_svelte_implicit_instance_params(
    program: &Program<'_>,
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
pub(super) fn rewrite_svelte_instance_script_standalone(src: &str, vname: &'static str) -> String {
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
            Statement::ImportDeclaration(_)
            | Statement::TSImportEqualsDeclaration(_)
            | Statement::ExportFromDeclaration(_)
            | Statement::ExportAllDeclaration(_) => {
                if let Ok(text) = span_trimmed(src, stmt.span()) {
                    top_level.push(text);
                }
            }
            Statement::ExportDeclaration(exp) => {
                if let Ok(text) = span_trimmed(src, exp.declaration.span()) {
                    if exp.declaration.declare() {
                        top_level.push(text);
                    } else {
                        body.push(text.to_string());
                    }
                }
            }
            Statement::ExportNamedDeclaration(_) => {}
            Statement::ExportDefaultDeclaration(exp) => {
                if let Ok(text) = span_trimmed(src, exp.declaration.span()) {
                    body.push(text.to_string());
                }
            }
            other => {
                if let Ok(text) = span_trimmed(src, other.span()) {
                    if other.is_declaration() && text.starts_with("declare ") {
                        top_level.push(text);
                    } else {
                        body.push(text.to_string());
                    }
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

fn extract_svelte_let_bindings(attrs: &str) -> Result<Vec<String>, ()> {
    let mut bindings = Vec::new();
    let ab = attrs.as_bytes();
    let mut i = 0usize;
    while i < ab.len() {
        i = skip_ascii_ws_and_slash(ab, i);
        let Some(&cur) = ab.get(i) else {
            break;
        };
        if cur == b'{' {
            let end = find_matching_brace(attrs, i + 1, false)?;
            i = end + 1;
            continue;
        }
        let header = scan_html_attr_header(attrs, i);
        let Some(val_start) = header.value_start else {
            if let Some(short_name) = header.name.strip_prefix("let:")
                && !short_name.is_empty()
            {
                bindings.push(short_name.to_string());
            }
            i = header.after_name;
            continue;
        };
        let first = *ab.get(val_start).ok_or(())?;
        if first == b'{' {
            let end = find_matching_brace(attrs, val_start + 1, false)?;
            if header.name.starts_with("let:") {
                let pat = attrs.get(val_start + 1..end).ok_or(())?.trim();
                if pat.is_empty() {
                    return Err(());
                }
                bindings.push(pat.to_string());
            }
            i = end + 1;
        } else if first == b'"' || first == b'\'' {
            let mut j = val_start + 1;
            while let Some(&c) = ab.get(j) {
                if c == first {
                    break;
                }
                if c == b'{' {
                    let end = find_matching_brace(attrs, j + 1, false)?;
                    j = end + 1;
                    continue;
                }
                j += 1;
            }
            if j >= ab.len() || header.name.starts_with("let:") {
                return Err(());
            }
            i = j + 1;
        } else {
            let mut j = val_start;
            while ab
                .get(j)
                .is_some_and(|&c| !c.is_ascii_whitespace() && c != b'/')
            {
                j += 1;
            }
            if header.name.starts_with("let:") {
                let pat = attrs.get(val_start..j).ok_or(())?.trim();
                if pat.is_empty() {
                    return Err(());
                }
                bindings.push(pat.to_string());
            }
            i = j;
        }
    }
    Ok(bindings)
}

pub(super) fn extract_brace_tag_attr_exprs(
    attrs: &str,
    kind: &str,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    let allow_jsx = kind == "astro";
    let mut ai = 0usize;
    let ab = attrs.as_bytes();
    let mut q: Option<u8> = None;
    let mut cur_attr_is_svelte_let = false;
    while let Some(&b) = ab.get(ai) {
        if let Some(quote) = q {
            if b == quote {
                q = None;
                ai += 1;
                continue;
            }
            if kind == "svelte" && b == b'{' {
                let end = find_matching_brace(attrs, ai + 1, false)?;
                push_brace_expr(attrs.get(ai + 1..end).ok_or(())?, kind, blocks)?;
                ai = end + 1;
                continue;
            }
            ai += 1;
            continue;
        }
        if b.is_ascii_whitespace() || b == b'/' || b == b'=' {
            ai += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            cur_attr_is_svelte_let = false;
            q = Some(b);
            ai += 1;
            continue;
        }
        if allow_jsx && b == b'`' {
            cur_attr_is_svelte_let = false;
            let end = skip_js_delimited_token(attrs, ai, false, true, 0)?.ok_or(())?;
            push_brace_expr(attrs.get(ai..end).ok_or(())?, kind, blocks)?;
            ai = end;
            continue;
        }
        if b == b'{' {
            let end = find_matching_brace(attrs, ai + 1, allow_jsx)?;
            if !cur_attr_is_svelte_let {
                push_brace_expr(attrs.get(ai + 1..end).ok_or(())?, kind, blocks)?;
            }
            cur_attr_is_svelte_let = false;
            ai = end + 1;
            continue;
        }
        let name_start = ai;
        while ab.get(ai).is_some_and(|&c| {
            !c.is_ascii_whitespace() && !matches!(c, b'=' | b'/' | b'{' | b'"' | b'\'' | b'`')
        }) {
            ai += 1;
        }
        let attr_tok = attrs.get(name_start..ai).unwrap_or("");
        cur_attr_is_svelte_let = kind == "svelte" && attr_tok.starts_with("let:");
    }
    Ok(())
}

fn extract_rcdata_brace_exprs(
    body: &str,
    kind: &str,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    let allow_jsx = kind == "astro";
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'{' {
            let end = find_matching_brace(body, i + 1, allow_jsx)?;
            push_brace_expr(body.get(i + 1..end).ok_or(())?, kind, blocks)?;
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

#[derive(Default)]
struct BraceTemplateState {
    math_depth: usize,
    svelte_scope_stack: Vec<SvelteScopeFrame>,
}

fn handle_brace_close_tag(
    markup: &str,
    i: usize,
    kind: &str,
    tag_mode: SfcTagMode,
    state: &mut BraceTemplateState,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<usize, ()> {
    let tag_end = find_html_tag_end_mode(markup, i + 2, tag_mode)?;
    let close_name = markup
        .get(i + 2..tag_end)
        .ok_or(())?
        .split(|c: char| c.is_ascii_whitespace() || c == '/')
        .next()
        .unwrap_or("");
    if kind == "astro" {
        if close_name == "math" {
            state.math_depth = state.math_depth.saturating_sub(1);
        }
    } else if kind == "svelte"
        && let Some(pos) = state.svelte_scope_stack.iter().rposition(|f| {
            f.let_tag
                .as_ref()
                .is_some_and(|(t, _)| t.eq_ignore_ascii_case(close_name))
        })
    {
        let should_pop = if let Some(frame) = state.svelte_scope_stack.get_mut(pos)
            && let Some((_, depth)) = frame.let_tag.as_mut()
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
            while state.svelte_scope_stack.len() > pos {
                svelte_pop_and_finalize_frame(&mut state.svelte_scope_stack, blocks);
            }
        }
    }
    Ok(tag_end + 1)
}

enum BraceOpenOutcome {
    PlaintextEnd,
    ContinueAt(usize),
}

fn handle_brace_open_tag(
    markup: &str,
    lower_markup: &str,
    i: usize,
    kind: &str,
    tag_mode: SfcTagMode,
    state: &mut BraceTemplateState,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<BraceOpenOutcome, ()> {
    let tag_end = find_html_tag_end_mode(markup, i + 1, tag_mode)?;
    let tag_body = markup.get(i + 1..tag_end).ok_or(())?;
    let tag_name_end = tag_body
        .find(|c: char| c.is_ascii_whitespace() || c == '/')
        .unwrap_or(tag_body.len());
    let tag_name = tag_body.get(..tag_name_end).ok_or(())?;
    let attrs = tag_body.get(tag_name_end..).ok_or(())?;
    let lower_attrs = attrs.to_ascii_lowercase();
    let self_closing = tag_body.trim_end().ends_with('/') || is_html_void_tag(tag_name);
    let is_html_el = tag_name
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase())
        && !is_astro_component_js_ref(tag_name);

    let pushed_let_frame = push_svelte_let_frame(
        kind,
        tag_name,
        attrs,
        self_closing,
        &mut state.svelte_scope_stack,
    )?;

    audit_brace_tag_attrs(attrs, kind, is_html_el, tag_mode, state, blocks)?;
    if pushed_let_frame && self_closing {
        svelte_pop_and_finalize_frame(&mut state.svelte_scope_stack, blocks);
    }

    if kind == "astro" {
        if tag_name == "plaintext" && !self_closing {
            return Ok(BraceOpenOutcome::PlaintextEnd);
        }
        if html_attrs_has_name_mode(&lower_attrs, "is:raw", tag_mode)
            || is_astro_raw_no_expr_tag(tag_name)
        {
            if self_closing {
                return Ok(BraceOpenOutcome::ContinueAt(tag_end + 1));
            }
            let close_kw = format!("</{}", tag_name.to_ascii_lowercase());
            let (_, close_gt) = find_html_end_tag(lower_markup, tag_end + 1, &close_kw)?;
            return Ok(BraceOpenOutcome::ContinueAt(close_gt + 1));
        }
        if tag_name == "math" && !self_closing {
            state.math_depth += 1;
            return Ok(BraceOpenOutcome::ContinueAt(tag_end + 1));
        }
    }

    if is_astro_rcdata_expr_tag(tag_name) && !self_closing {
        let close_kw = format!("</{}", tag_name.to_ascii_lowercase());
        let (body_end, close_gt) = find_html_end_tag(lower_markup, tag_end + 1, &close_kw)?;
        if state.math_depth == 0 {
            let body = markup.get(tag_end + 1..body_end).ok_or(())?;
            if kind == "svelte" && !state.svelte_scope_stack.is_empty() {
                let mut rc_blocks: Vec<(String, &'static str)> = Vec::new();
                extract_rcdata_brace_exprs(body, kind, &mut rc_blocks)?;
                for (stmt, _) in rc_blocks {
                    svelte_emit_stmt(&mut state.svelte_scope_stack, blocks, stmt);
                }
            } else {
                extract_rcdata_brace_exprs(body, kind, blocks)?;
            }
        }
        if pushed_let_frame {
            svelte_pop_and_finalize_frame(&mut state.svelte_scope_stack, blocks);
        }
        return Ok(BraceOpenOutcome::ContinueAt(close_gt + 1));
    }

    Ok(BraceOpenOutcome::ContinueAt(tag_end + 1))
}

fn push_svelte_let_frame(
    kind: &str,
    tag_name: &str,
    attrs: &str,
    self_closing: bool,
    scope_stack: &mut Vec<SvelteScopeFrame>,
) -> Result<bool, ()> {
    if kind != "svelte" {
        return Ok(false);
    }
    let let_bindings = extract_svelte_let_bindings(attrs)?;
    if let_bindings.is_empty() {
        if !self_closing
            && let Some(frame) = scope_stack.iter_mut().rev().find(|f| {
                f.let_tag
                    .as_ref()
                    .is_some_and(|(t, _)| t.eq_ignore_ascii_case(tag_name))
            })
            && let Some((_, depth)) = frame.let_tag.as_mut()
        {
            *depth += 1;
        }
        return Ok(false);
    }
    scope_stack.push(SvelteScopeFrame {
        kind: "let",
        params: Some(let_bindings.join(", ")),
        snippet_sig: None,
        let_tag: (!self_closing).then(|| (tag_name.to_string(), 0)),
        stmts: Vec::new(),
    });
    Ok(true)
}

fn audit_brace_tag_attrs(
    attrs: &str,
    kind: &str,
    is_html_el: bool,
    tag_mode: SfcTagMode,
    state: &mut BraceTemplateState,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    if kind == "svelte" && !state.svelte_scope_stack.is_empty() {
        let mut attr_blocks: Vec<(String, &'static str)> = Vec::new();
        extract_tag_directive_attrs(attrs, false, is_html_el, tag_mode, &mut attr_blocks)?;
        if state.math_depth == 0 {
            extract_brace_tag_attr_exprs(attrs, kind, &mut attr_blocks)?;
        }
        for (stmt, _) in attr_blocks {
            svelte_emit_stmt(&mut state.svelte_scope_stack, blocks, stmt);
        }
    } else {
        extract_tag_directive_attrs(attrs, false, is_html_el, tag_mode, blocks)?;
        if state.math_depth == 0 {
            extract_brace_tag_attr_exprs(attrs, kind, blocks)?;
        }
    }
    Ok(())
}

pub(super) fn extract_brace_template_blocks(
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
    let mut state = BraceTemplateState::default();
    let mut i = 0usize;

    while i < bytes.len() {
        if starts_with_bytes_at(bytes, i, b"</") {
            i = handle_brace_close_tag(markup, i, kind, tag_mode, &mut state, blocks)?;
            continue;
        }
        if bytes.get(i) == Some(&b'<')
            && bytes
                .get(i + 1)
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            match handle_brace_open_tag(
                markup,
                &lower_markup,
                i,
                kind,
                tag_mode,
                &mut state,
                blocks,
            )? {
                BraceOpenOutcome::PlaintextEnd => break,
                BraceOpenOutcome::ContinueAt(next) => {
                    i = next;
                    continue;
                }
            }
        }
        if bytes.get(i) == Some(&b'{') && state.math_depth == 0 {
            let end = find_matching_brace(markup, i + 1, allow_jsx)?;
            let inner = markup.get(i + 1..end).ok_or(())?;
            if kind == "svelte" {
                push_svelte_scoped_brace_expr(inner, &mut state.svelte_scope_stack, blocks)?;
            } else {
                push_brace_expr(inner, kind, blocks)?;
            }
            i = end + 1;
            continue;
        }
        i += 1;
    }
    while !state.svelte_scope_stack.is_empty() {
        svelte_pop_and_finalize_frame(&mut state.svelte_scope_stack, blocks);
    }
    Ok(())
}

fn strip_svelte_keyword<'a>(expr: &'a str, kw: &str) -> Option<&'a str> {
    let rest = expr.strip_prefix(kw)?;
    if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn try_handle_svelte_close_or_branch(
    expr: &str,
    scope_stack: &mut Vec<SvelteScopeFrame>,
    blocks: &mut Vec<(String, &'static str)>,
) -> bool {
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
        return true;
    }
    if expr == ":else" {
        if let Some((top, parents)) = scope_stack.split_last_mut()
            && matches!(top.kind, "if" | "each")
        {
            let prev_params = top.params.take();
            let prev_stmts = std::mem::take(&mut top.stmts);
            if let Some(stmt) = svelte_finalize_branch(prev_params.as_deref(), None, prev_stmts) {
                svelte_emit_stmt(parents, blocks, stmt);
            }
        }
        return true;
    }
    if let Some(after_else) = strip_svelte_keyword(expr, ":else")
        && let Some(cond) = strip_svelte_keyword(after_else, "if")
    {
        if let Some((top, parents)) = scope_stack.split_last_mut()
            && top.kind == "if"
        {
            let prev_stmts = std::mem::take(&mut top.stmts);
            if let Some(stmt) = svelte_finalize_branch(None, None, prev_stmts) {
                svelte_emit_stmt(parents, blocks, stmt);
            }
            svelte_emit_stmt(parents, blocks, format!("void (\n{cond}\n);"));
        } else {
            svelte_emit_stmt(scope_stack, blocks, format!("void (\n{cond}\n);"));
        }
        return true;
    }
    if expr == ":then" || expr == ":catch" {
        if let Some((top, parents)) = scope_stack.split_last_mut()
            && top.kind == "await"
        {
            let prev_params = top.params.take();
            let prev_stmts = std::mem::take(&mut top.stmts);
            if let Some(stmt) = svelte_finalize_branch(prev_params.as_deref(), None, prev_stmts) {
                svelte_emit_stmt(parents, blocks, stmt);
            }
        }
        return true;
    }
    if let Some(binding) =
        strip_svelte_keyword(expr, ":then").or_else(|| strip_svelte_keyword(expr, ":catch"))
    {
        if let Some((top, parents)) = scope_stack.split_last_mut()
            && top.kind == "await"
        {
            let prev_params = top.params.take();
            let prev_stmts = std::mem::take(&mut top.stmts);
            if let Some(stmt) = svelte_finalize_branch(prev_params.as_deref(), None, prev_stmts) {
                svelte_emit_stmt(parents, blocks, stmt);
            }
            top.params = Some(binding.to_string());
        } else {
            svelte_emit_stmt(
                scope_stack,
                blocks,
                format!("(({binding}) => {{}})(undefined);"),
            );
        }
        return true;
    }
    false
}

fn push_svelte_scoped_brace_expr(
    raw: &str,
    scope_stack: &mut Vec<SvelteScopeFrame>,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    let expr = raw.trim();
    if expr.is_empty() || is_comment_only_js(expr) || expr == "@debug" {
        return Ok(());
    }
    if try_handle_svelte_close_or_branch(expr, scope_stack, blocks) {
        return Ok(());
    }
    for (kw, kind) in [("#if", "if"), ("#key", "key")] {
        if let Some(rest) = strip_svelte_keyword(expr, kw) {
            svelte_emit_stmt(scope_stack, blocks, format!("void (\n{rest}\n);"));
            scope_stack.push(SvelteScopeFrame {
                kind,
                params: None,
                snippet_sig: None,
                let_tag: None,
                stmts: Vec::new(),
            });
            return Ok(());
        }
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
        let header = split_svelte_each_as(rest)?;
        svelte_emit_stmt(
            scope_stack,
            blocks,
            format!("void (\n{}\n);", header.collection),
        );
        let mut init_stmts = Vec::new();
        let params = if let Some((binding_part, key_part)) = header.binding {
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

fn try_push_svelte_unscoped_tag(
    expr: &str,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<bool, ()> {
    if matches!(
        expr,
        "/if" | "/each" | "/await" | "/key" | "/snippet" | ":else" | ":then" | ":catch" | "@debug"
    ) {
        return Ok(true);
    }
    if let Some(after_else) = strip_svelte_keyword(expr, ":else")
        && let Some(cond) = strip_svelte_keyword(after_else, "if")
    {
        blocks.push((format!("void (\n{cond}\n);"), "sfc_tpl.ts"));
        return Ok(true);
    }
    for kw in ["#if", "#key", "@html", "@debug", "@render", "@attach"] {
        if let Some(rest) = strip_svelte_keyword(expr, kw) {
            blocks.push((format!("void (\n{rest}\n);"), "sfc_tpl.ts"));
            return Ok(true);
        }
    }
    if let Some(rest) = strip_svelte_keyword(expr, "#await") {
        if let Some((promise_expr, binding)) =
            split_top_level_keyword(rest, "then").or_else(|| split_top_level_keyword(rest, "catch"))
        {
            blocks.push((format!("void (\n{}\n);", promise_expr.trim()), "sfc_tpl.ts"));
            let b = binding.trim();
            if !b.is_empty() {
                blocks.push((format!("(({b}) => {{}})(undefined);"), "sfc_tpl.ts"));
            }
        } else {
            blocks.push((format!("void (\n{rest}\n);"), "sfc_tpl.ts"));
        }
        return Ok(true);
    }
    if let Some(rest) = strip_svelte_keyword(expr, "@const") {
        blocks.push((format!("const {rest};"), "sfc_tpl.ts"));
        return Ok(true);
    }
    if let Some(rest) = strip_svelte_keyword(expr, "#each") {
        let header = split_svelte_each_as(rest)?;
        blocks.push((format!("void (\n{}\n);", header.collection), "sfc_tpl.ts"));
        if let Some((binding_part, key_part)) = header.binding {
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
        return Ok(true);
    }
    if let Some(binding) =
        strip_svelte_keyword(expr, ":then").or_else(|| strip_svelte_keyword(expr, ":catch"))
    {
        blocks.push((format!("(({binding}) => {{}})(undefined);"), "sfc_tpl.ts"));
        return Ok(true);
    }
    if let Some(sig) = strip_svelte_keyword(expr, "#snippet") {
        blocks.push((format!("function {sig} {{}}"), "sfc_tpl.ts"));
        return Ok(true);
    }
    Ok(false)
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
    if kind == "svelte" && try_push_svelte_unscoped_tag(expr, blocks)? {
        return Ok(());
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

struct SvelteEachHeader<'a> {
    collection: &'a str,
    binding: Option<(&'a str, Option<&'a str>)>,
}

/// Splits a Svelte `{#each ...}` header into `(collection_expr, Option<(binding, Option<key>)>)`,
/// distinguishing TypeScript `as` type assertions (`{#each items as string[] as item}` or
/// Svelte 5 `{#each items as string[]}`) from the `#each` binding delimiter using Oxc.
fn split_svelte_each_as(rest: &str) -> Result<SvelteEachHeader<'_>, ()> {
    let mut positions: Vec<usize> = Vec::new();
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut state = JsScanState::default();
    while let Some(&b) = bytes.get(i) {
        if let Some(lt_len) = es_line_terminator_len(bytes, i) {
            state.on_line_terminator();
            i += lt_len;
            continue;
        }
        if let Ok(Some(next)) = skip_js_delimited_token(rest, i, state.prev_was_value, false, 0) {
            state.on_delimited_token(bytes.get(i..next).unwrap_or(&[]));
            i = next;
            continue;
        }
        match b {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            _ => {}
        }
        if paren == 0
            && bracket == 0
            && brace == 0
            && starts_with_bytes_at(bytes, i, b"as")
            && i.checked_sub(1)
                .and_then(|p| bytes.get(p))
                .is_some_and(u8::is_ascii_whitespace)
            && bytes.get(i + 2).is_some_and(u8::is_ascii_whitespace)
        {
            positions.push(i);
        }
        i = step_js_expr_token(rest, i, &mut state);
    }

    for pos in positions.into_iter().rev() {
        let Some(collection) = rest.get(..pos).map(str::trim) else {
            continue;
        };
        let Some(tail_trim) = rest.get(pos + 2..).map(str::trim) else {
            continue;
        };
        if collection.is_empty() || tail_trim.is_empty() {
            continue;
        }
        let (binding_part, key_part) = if tail_trim.ends_with(')') {
            let Ok(open_idx) = find_matching_open_paren(tail_trim) else {
                continue;
            };
            let Some(b_part) = tail_trim.get(..open_idx).map(str::trim) else {
                continue;
            };
            let Some(k_part) = tail_trim
                .get(open_idx + 1..tail_trim.len().saturating_sub(1))
                .map(str::trim)
            else {
                continue;
            };
            (b_part, Some(k_part))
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
            return Ok(SvelteEachHeader {
                collection,
                binding: Some((binding_part, key_part)),
            });
        }
    }

    Ok(SvelteEachHeader {
        collection: rest.trim(),
        binding: None,
    })
}
