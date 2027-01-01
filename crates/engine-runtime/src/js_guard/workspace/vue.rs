use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    ArrowFunctionBody, BindingPattern, Declaration, ExportDefaultDeclarationKind, Expression,
    FunctionBody, ObjectExpression, ObjectPropertyKind, Program, PropertyKey, Statement,
    TSSignature, TSType, TSTypeName,
};

use super::super::parse::html_entities::decode_html_entities;
use super::astro::{is_astro_component_js_ref, is_astro_rcdata_expr_tag};
use super::html::{
    SfcTagMode, extract_tag_directive_attrs_scoped, find_html_end_tag, find_html_tag_end,
    html_attr_value, html_attrs_has_name, is_html_void_tag,
};
use super::js_scan::{
    JsScanState, TopLevelDelimiterDepth, es_line_terminator_len, is_comment_only_js,
    is_js_ident_continue, skip_js_delimited_token, starts_with_bytes_at, step_js_expr_token,
};
use super::sfc::wrap_scoped_stmts;

pub(super) fn collect_binding_pattern_names(pat: &BindingPattern<'_>, out: &mut HashSet<String>) {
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

pub(super) fn unwrap_ts_and_parens_ws<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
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

pub(super) fn is_safe_vue_template_param_ident(name: &str) -> bool {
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
            | "jest"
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
pub(super) struct VueBindingCollector {
    pub(super) lexical_bindings: HashSet<String>,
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
                if let ArrowFunctionBody::FunctionBody(body) = &a.body {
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
                self.collect_ts_type_names(&p.type_annotation, depth + 1);
            }
            TSType::TSIntersectionType(inter) => {
                for t in &inter.types {
                    self.collect_ts_type_names(t, depth + 1);
                }
            }
            TSType::TSTypeReference(tr) => {
                if let TSTypeName::IdentifierReference(id) = &tr.type_name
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
                if let TSTypeName::IdentifierReference(id) = &tr.type_name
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
                    if let TSTypeName::IdentifierReference(id) = &heritage.type_name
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

    pub(super) fn scan_script_types_and_lexicals(&mut self, program: &Program<'_>) {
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

    pub(super) fn scan_script_vue_bindings(&mut self, program: &Program<'_>, is_setup: bool) {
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

    pub(super) fn finalize_params(&self) -> Vec<String> {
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

struct VueScopeFrame {
    tag_name: String,
    params: Vec<String>,
    stmts: Vec<String>,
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

#[derive(Default)]
struct VueTemplateState {
    template_depth: usize,
    v_pre_stack: Vec<String>,
    scope_stack: Vec<VueScopeFrame>,
}

fn handle_vue_close_tag(
    markup: &str,
    i: usize,
    state: &mut VueTemplateState,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<usize, ()> {
    let tag_end = find_html_tag_end(markup, i + 2)?;
    let close_name = markup
        .get(i + 2..tag_end)
        .ok_or(())?
        .split(|c: char| c.is_ascii_whitespace() || c == '/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if close_name == "template" && state.template_depth > 0 {
        state.template_depth -= 1;
        if state.template_depth == 0 {
            state.v_pre_stack.clear();
            vue_flush_all_scopes(&mut state.scope_stack, blocks);
        } else if let Some(match_pos) = state
            .scope_stack
            .iter()
            .rposition(|f| f.tag_name == close_name)
        {
            while state.scope_stack.len() > match_pos {
                vue_pop_and_finalize_frame(&mut state.scope_stack, blocks);
            }
        }
    } else if let Some(match_pos) = state
        .scope_stack
        .iter()
        .rposition(|f| f.tag_name == close_name)
    {
        while state.scope_stack.len() > match_pos {
            vue_pop_and_finalize_frame(&mut state.scope_stack, blocks);
        }
    }
    if !state.v_pre_stack.is_empty()
        && let Some(match_pos) = state.v_pre_stack.iter().rposition(|t| t == &close_name)
    {
        state.v_pre_stack.truncate(match_pos);
    }
    Ok(tag_end + 1)
}

fn handle_vue_open_tag(
    markup: &str,
    lower_markup: &str,
    i: usize,
    state: &mut VueTemplateState,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<usize, ()> {
    let tag_end = find_html_tag_end(markup, i + 1)?;
    let tag_body = markup.get(i + 1..tag_end).ok_or(())?;
    let tag_name_end = tag_body
        .find(|c: char| c.is_ascii_whitespace() || c == '/')
        .unwrap_or(tag_body.len());
    let tag_name = tag_body.get(..tag_name_end).ok_or(())?;
    let lower_tag = tag_name.to_ascii_lowercase();
    let attrs = tag_body.get(tag_name_end..).ok_or(())?;
    let lower_attrs = attrs.to_ascii_lowercase();
    let self_closing = tag_body.trim_end().ends_with('/') || is_html_void_tag(tag_name);

    if state.template_depth == 0 {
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
                state.template_depth = 1;
            }
            return Ok(tag_end + 1);
        }
        if self_closing {
            return Ok(tag_end + 1);
        }
        let close_kw = format!("</{lower_tag}");
        let (_, close_gt) = find_html_end_tag(lower_markup, tag_end + 1, &close_kw)?;
        return Ok(close_gt + 1);
    }

    if tag_name.eq_ignore_ascii_case("template") && !self_closing {
        state.template_depth += 1;
    }
    if !state.scope_stack.is_empty() {
        vue_auto_close_optional_on_open(&mut state.scope_stack, &lower_tag, blocks);
    }

    let enters_v_pre = !state.v_pre_stack.is_empty() || html_attrs_has_name(&lower_attrs, "v-pre");
    let is_html_el = tag_name
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase())
        && (enters_v_pre || !is_astro_component_js_ref(tag_name));
    let is_rcdata = !self_closing && is_astro_rcdata_expr_tag(tag_name);
    if enters_v_pre && !self_closing && !is_rcdata {
        state.v_pre_stack.push(lower_tag.clone());
    }
    let extracted =
        extract_tag_directive_attrs_scoped(attrs, !enters_v_pre, is_html_el, SfcTagMode::Plain)?;
    for stmt in extracted.outer_stmts {
        vue_emit_stmt(&mut state.scope_stack, blocks, stmt);
    }

    if is_rcdata {
        let close_kw = format!("</{lower_tag}");
        let (body_end, close_gt) = find_html_end_tag(lower_markup, tag_end + 1, &close_kw)?;
        let mut inner_stmts = extracted.inner_stmts;
        if !enters_v_pre {
            extract_vue_rcdata_mustaches_into(
                markup.get(tag_end + 1..body_end).ok_or(())?,
                &mut inner_stmts,
            )?;
        }
        emit_vue_inner_stmts(
            &extracted.scope_params,
            inner_stmts,
            &mut state.scope_stack,
            blocks,
        );
        return Ok(close_gt + 1);
    }

    if !extracted.scope_params.is_empty() {
        if self_closing {
            emit_vue_inner_stmts(
                &extracted.scope_params,
                extracted.inner_stmts,
                &mut state.scope_stack,
                blocks,
            );
        } else {
            state.scope_stack.push(VueScopeFrame {
                tag_name: lower_tag,
                params: extracted.scope_params,
                stmts: extracted.inner_stmts,
            });
        }
    } else {
        for stmt in extracted.inner_stmts {
            vue_emit_stmt(&mut state.scope_stack, blocks, stmt);
        }
        if !self_closing && !state.scope_stack.is_empty() {
            state.scope_stack.push(VueScopeFrame {
                tag_name: lower_tag,
                params: Vec::new(),
                stmts: Vec::new(),
            });
        }
    }
    Ok(tag_end + 1)
}

fn emit_vue_inner_stmts(
    scope_params: &[String],
    inner_stmts: Vec<String>,
    scope_stack: &mut [VueScopeFrame],
    blocks: &mut Vec<(String, &'static str)>,
) {
    if !scope_params.is_empty() {
        if let Some(wrapped) = wrap_scoped_stmts(scope_params, inner_stmts) {
            vue_emit_stmt(scope_stack, blocks, wrapped);
        }
    } else {
        for stmt in inner_stmts {
            vue_emit_stmt(scope_stack, blocks, stmt);
        }
    }
}

pub(super) fn extract_vue_template_blocks(
    markup: &str,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    let bytes = markup.as_bytes();
    let lower_markup = markup.to_ascii_lowercase();
    let mut i = 0usize;
    let mut state = VueTemplateState::default();

    while i < bytes.len() {
        if state.template_depth > 0
            && state.v_pre_stack.is_empty()
            && starts_with_bytes_at(bytes, i, b"{{")
        {
            let start = i + 2;
            let end = find_vue_mustache_end(markup, start)?;
            let expr = decode_html_entities(markup.get(start..end).ok_or(())?.trim(), false);
            if !expr.is_empty() && !is_comment_only_js(&expr) {
                vue_emit_stmt(
                    &mut state.scope_stack,
                    blocks,
                    format!("void (\n{expr}\n);"),
                );
            }
            i = end + 2;
            continue;
        }
        if starts_with_bytes_at(bytes, i, b"</") {
            i = handle_vue_close_tag(markup, i, &mut state, blocks)?;
            continue;
        }
        if bytes.get(i) == Some(&b'<')
            && bytes
                .get(i + 1)
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            i = handle_vue_open_tag(markup, &lower_markup, i, &mut state, blocks)?;
            continue;
        }
        i += 1;
    }
    vue_flush_all_scopes(&mut state.scope_stack, blocks);
    Ok(())
}

fn extract_vue_rcdata_mustaches_into(body: &str, out: &mut Vec<String>) -> Result<(), ()> {
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if starts_with_bytes_at(bytes, i, b"{{") {
            let start = i + 2;
            let end = find_vue_mustache_end(body, start)?;
            let expr = decode_html_entities(body.get(start..end).ok_or(())?.trim(), false);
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

/// Matches Vue's compiler-core tokenizer (`State.Interpolation`): the interpolation ends at the
/// first literal `}}` in raw markup, and HTML entities are decoded *after* slicing (so encoded
/// expressions like `{{ &quot;don't&quot; }}` are never mis-tokenized as unclosed JS strings).
pub(super) fn find_vue_mustache_end(src: &str, start: usize) -> Result<usize, ()> {
    src.get(start..)
        .and_then(|s| s.find("}}"))
        .map(|rel| start + rel)
        .ok_or(())
}

fn extract_vue_style_v_bind_call(
    css: &str,
    arg_start: usize,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<usize, ()> {
    let bytes = css.as_bytes();
    let mut j = arg_start;
    let mut depth = 1usize;
    let mut quote: Option<u8> = None;
    while let Some(&c) = bytes.get(j) {
        if depth == 0 {
            break;
        }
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
    let raw_arg = css.get(arg_start..j).ok_or(())?.trim();
    let expr = raw_arg
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| raw_arg.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .map_or(raw_arg, str::trim);
    if !expr.is_empty() && !is_comment_only_js(expr) {
        blocks.push((format!("void (\n{expr}\n);"), "sfc_tpl.ts"));
    }
    Ok(j + 1)
}

/// Extracts JS expressions from Vue `<style>` CSS `v-bind(...)` bindings while skipping CSS
/// `/* ... */` comments, preprocessor `// ...` line comments (for SCSS/Sass/Less/Stylus/PostCSS),
/// and quoted strings.
pub(super) fn extract_vue_style_v_bind_blocks(
    css: &str,
    allow_line_comments: bool,
    blocks: &mut Vec<(String, &'static str)>,
) -> Result<(), ()> {
    let bytes = css.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while let (Some(&c0), Some(&c1)) = (bytes.get(i), bytes.get(i + 1)) {
                if c0 == b'*' && c1 == b'/' {
                    break;
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if allow_line_comments
            && b == b'/'
            && bytes.get(i + 1) == Some(&b'/')
            && i.checked_sub(1).and_then(|p| bytes.get(p)) != Some(&b':')
        {
            i += 2;
            while i < bytes.len() && es_line_terminator_len(bytes, i).is_none() {
                i += 1;
            }
            continue;
        }
        if b == b'\'' || b == b'"' {
            i += 1;
            while let Some(&c) = bytes.get(i) {
                if c == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if c == b {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        let at_boundary = i == 0
            || i.checked_sub(1)
                .and_then(|p| bytes.get(p))
                .is_none_or(|&prev| !(prev.is_ascii_alphanumeric() || matches!(prev, b'-' | b'_')));
        if at_boundary
            && bytes
                .get(i..i + 7)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"v-bind("))
        {
            i = extract_vue_style_v_bind_call(css, i + "v-bind(".len(), blocks)?;
            continue;
        }
        i += 1;
    }
    Ok(())
}

/// Normalizes omitted top-level aliases in Vue `v-for` parameter lists (such as
/// `(value,,index)` or `(, , index)`) into unique placeholder identifiers so the
/// synthetic arrow function parses as valid TypeScript while preserving nested
/// destructuring patterns and default expressions for auditing.
pub(super) fn normalize_vue_v_for_params(lhs_params: &str) -> String {
    let bytes = lhs_params.as_bytes();
    let mut i = 0usize;
    let mut seg_start = 0usize;
    let mut depth = TopLevelDelimiterDepth::default();
    let mut state = JsScanState::default();
    let mut parts: Vec<String> = Vec::new();
    let mut slot_idx = 0usize;

    while let Some(&b) = bytes.get(i) {
        if let Some(lt_len) = es_line_terminator_len(bytes, i) {
            state.on_line_terminator();
            i += lt_len;
            continue;
        }
        if let Ok(Some(next)) =
            skip_js_delimited_token(lhs_params, i, state.prev_was_value, false, 0)
        {
            state.on_delimited_token(bytes.get(i..next).unwrap_or(&[]));
            i = next;
            continue;
        }
        if depth.step_delimiter(b, &mut state) {
            i += 1;
            continue;
        }
        if b == b',' && depth.is_top_level() {
            let seg = lhs_params.get(seg_start..i).unwrap_or("").trim();
            if seg.is_empty() {
                parts.push(format!("__vue_vfor_unused_{slot_idx}"));
            } else {
                parts.push(seg.to_string());
            }
            slot_idx += 1;
            seg_start = i + 1;
            state.on_punct();
            i += 1;
            continue;
        }
        i = step_js_expr_token(lhs_params, i, &mut state);
    }

    let tail = lhs_params.get(seg_start..).unwrap_or("").trim();
    if tail.is_empty() {
        if !parts.is_empty() {
            parts.push(format!("__vue_vfor_unused_{slot_idx}"));
        }
    } else {
        parts.push(tail.to_string());
    }
    parts.join(", ")
}
