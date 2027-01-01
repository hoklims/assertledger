use oxc_ast::AstKind;
use oxc_ast::ast::{
    AssignmentTarget, BindingPattern, CallExpression, Expression, ImportDeclarationSpecifier,
    TSModuleReference, VariableDeclarationKind, VariableDeclarator,
};
use oxc_semantic::{NodeId, SymbolId};
use oxc_span::GetSpan;

use super::PolicyCtx;
use super::constants::*;
use crate::js_guard::parse::{
    span_has_backslash, static_string_literal, unwrap_parens, unwrap_ts_and_parens,
};
impl<'a> PolicyCtx<'a> {
    fn register_trusted_named_export(
        &mut self,
        spec: &str,
        orig: &str,
        local: &str,
        sym: SymbolId,
    ) -> bool {
        let helper_name = self.profile.runner_helper_name();
        let primary_mod = self.profile.primary_runner_module();
        if spec == primary_mod
            && self
                .profile
                .allowed_runner_non_assertion_exports()
                .contains(&orig)
        {
            if is_protected_js_binding_name(local) {
                return false;
            }
            if self.profile.lifecycle_hook_names().contains(&orig) {
                self.trusted_lifecycle_symbols.insert(sym);
            }
            if matches!(orig, "onTestFailed" | "onTestFinished") {
                self.trusted_failure_hook_symbols.insert(sym);
            }
            if is_vitest_test_registrar_name(orig) {
                self.trusted_test_registrar_symbols.insert(sym);
            }
            if matches!(orig, "describe" | "suite") {
                self.trusted_suite_registrar_symbols.insert(sym);
            }
            return true;
        }
        if spec == primary_mod && orig == helper_name {
            if local == helper_name {
                self.vi_symbols.insert(sym);
            } else {
                if is_protected_js_binding_name(local) {
                    return false;
                }
                self.imported_assertion_symbols.insert(sym);
            }
            return true;
        }
        if is_allowed_trusted_assertion_export(spec, orig) {
            if orig == "expect" {
                self.imported_expect_symbols.insert(sym);
                if local == "expect" {
                    self.trusted_expect_symbols.insert(sym);
                }
            }
            self.imported_assertion_symbols.insert(sym);
            return true;
        }
        false
    }

    fn register_untrusted_module_binding(
        &mut self,
        spec: &str,
        is_json: bool,
        local: &str,
        sym: SymbolId,
    ) -> bool {
        if self.is_candidate && is_protected_js_binding_name(local) {
            return false;
        }
        if matches!(spec, "node:process" | "process") {
            self.process_namespace_symbols.insert(sym);
        } else if self.is_candidate && is_node_deserializer_module(spec) {
            self.deserializer_symbols.insert(sym);
        } else if self.is_candidate && is_json {
            self.opaque_object_symbols.insert(sym);
        }
        true
    }

    fn spec_is_json_file(spec: &str) -> bool {
        spec.trim()
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
            .ends_with(".json")
    }

    fn audit_import_declaration(&mut self, decl: &oxc_ast::ast::ImportDeclaration<'a>) {
        if decl.import_kind.is_type() {
            return;
        }
        if span_has_backslash(self.source, decl.source.span) {
            self.rejected = true;
            return;
        }
        let Some(spec) = decl.source.value.as_str() else {
            self.rejected = true;
            return;
        };
        if is_dangerous_js_loader_module(spec)
            || (self.is_candidate && is_candidate_process_spawn_module(spec))
            || self.profile.is_assertion_module_subpath_or_query(spec)
        {
            self.rejected = true;
            return;
        }
        let is_trusted_mod = self.profile.is_trusted_assertion_module(spec);
        let is_json = is_json_module_import(decl, spec);
        let Some(specs) = &decl.specifiers else {
            return;
        };
        for sp in specs {
            match sp {
                ImportDeclarationSpecifier::ImportSpecifier(named) => {
                    if named.import_kind.is_type() {
                        continue;
                    }
                    let orig = named.imported.name().as_str();
                    let local = named.local.name.as_str();
                    let sym = named.local.symbol_id();
                    if is_trusted_mod {
                        if !self.register_trusted_named_export(spec, orig, local, sym) {
                            self.rejected = true;
                            return;
                        }
                    } else if is_dangerous_imported_export_name(spec, orig)
                        || (self.is_candidate && is_protected_js_binding_name(local))
                    {
                        self.rejected = true;
                        return;
                    } else if matches!(spec, "node:process" | "process") && orig == "default" {
                        self.process_namespace_symbols.insert(sym);
                    } else if self.is_candidate && is_node_deserializer_module(spec) {
                        self.deserializer_symbols.insert(sym);
                    } else if self.is_candidate && is_json {
                        self.opaque_object_symbols.insert(sym);
                    } else if self.allow_vue_macros
                        && matches!(spec, "vue" | "@vue/reactivity")
                        && matches!(orig, "ref" | "shallowRef")
                    {
                        self.vue_ref_symbols.insert(sym);
                    }
                }
                ImportDeclarationSpecifier::ImportDefaultSpecifier(def) => {
                    let local = def.local.name.as_str();
                    let sym = def.local.symbol_id();
                    if is_trusted_mod {
                        if local == "expect" {
                            self.trusted_expect_symbols.insert(sym);
                        }
                        self.imported_assertion_symbols.insert(sym);
                    } else if !self.register_untrusted_module_binding(spec, is_json, local, sym) {
                        self.rejected = true;
                        return;
                    }
                }
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(ns) => {
                    let local = ns.local.name.as_str();
                    let sym = ns.local.symbol_id();
                    if is_trusted_mod {
                        if spec == self.profile.primary_runner_module() {
                            self.vitest_namespace_symbols.insert(sym);
                        }
                        self.imported_assertion_symbols.insert(sym);
                    } else if !self.register_untrusted_module_binding(spec, is_json, local, sym) {
                        self.rejected = true;
                        return;
                    } else if self.allow_vue_macros && matches!(spec, "vue" | "@vue/reactivity") {
                        self.vue_namespace_symbols.insert(sym);
                    }
                }
            }
        }
    }

    fn audit_ts_import_equals(
        &mut self,
        node_id: NodeId,
        decl: &oxc_ast::ast::TSImportEqualsDeclaration<'a>,
    ) {
        if decl.import_kind.is_type() {
            return;
        }
        let local = decl.id.name.as_str();
        let sym = decl.id.symbol_id();
        match &decl.module_reference {
            TSModuleReference::ExternalModuleReference(ext) => {
                if span_has_backslash(self.source, ext.expression.span) {
                    self.rejected = true;
                    return;
                }
                let Some(spec) = ext.expression.value.as_str() else {
                    self.rejected = true;
                    return;
                };
                if is_dangerous_js_loader_module(spec)
                    || (self.is_candidate && is_candidate_process_spawn_module(spec))
                    || self.profile.is_assertion_module_subpath_or_query(spec)
                {
                    self.rejected = true;
                    return;
                }
                if self.profile.is_trusted_assertion_module(spec) {
                    if matches!(
                        self.nodes.parent_kind(node_id),
                        AstKind::ExportDeclaration(_) | AstKind::ExportNamedDeclaration(_)
                    ) {
                        self.rejected = true;
                        return;
                    }
                    if spec == self.profile.primary_runner_module() {
                        if self.is_candidate && is_protected_js_binding_name(local) {
                            self.rejected = true;
                            return;
                        }
                        self.vitest_namespace_symbols.insert(sym);
                    } else if local == "expect" {
                        self.trusted_expect_symbols.insert(sym);
                    }
                    self.imported_assertion_symbols.insert(sym);
                } else if !self.register_untrusted_module_binding(
                    spec,
                    Self::spec_is_json_file(spec),
                    local,
                    sym,
                ) {
                    self.rejected = true;
                }
            }
            TSModuleReference::IdentifierReference(_) | TSModuleReference::QualifiedName(_) => {
                if self.is_candidate && is_protected_js_binding_name(local) {
                    self.rejected = true;
                }
            }
        }
    }

    fn audit_reexport_source<'b>(
        &mut self,
        source_lit: &'b oxc_ast::ast::StringLiteral<'b>,
        reject_process_always: bool,
    ) -> Option<&'b str> {
        if span_has_backslash(self.source, source_lit.span) {
            self.rejected = true;
            return None;
        }
        let Some(spec) = source_lit.value.as_str() else {
            self.rejected = true;
            return None;
        };
        let is_process = matches!(spec, "node:process" | "process");
        if self.profile.is_trusted_assertion_module(spec)
            || self.profile.is_assertion_module_subpath_or_query(spec)
            || is_dangerous_js_loader_module(spec)
            || (reject_process_always && is_process)
            || (self.is_candidate
                && (is_process
                    || is_candidate_process_spawn_module(spec)
                    || is_node_deserializer_module(spec)
                    || Self::spec_is_json_file(spec)))
        {
            self.rejected = true;
            return None;
        }
        Some(spec)
    }

    fn audit_dynamic_import_expr(&mut self, imp: &oxc_ast::ast::ImportExpression<'a>) {
        if self.is_candidate {
            self.rejected = true;
            return;
        }
        match static_string_literal(&imp.source, self.source) {
            Some((spec, false)) => {
                if self.profile.is_trusted_assertion_module(&spec)
                    || self.profile.is_assertion_module_subpath_or_query(&spec)
                    || is_dangerous_js_loader_module(&spec)
                {
                    self.rejected = true;
                }
            }
            Some((_, true)) => self.rejected = true,
            None => {
                if expr_is_string_concat_or_interp(&imp.source) {
                    self.rejected = true;
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Pass 1: Declarations, imports, requires, error locals, Reflect, DOM syms
    // -----------------------------------------------------------------------
    pub(super) fn collect_declarations(&mut self) {
        if self.has_escaped_identifier() {
            self.rejected = true;
            return;
        }

        for (node_id, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(node_id) {
                continue;
            }
            match node.kind() {
                AstKind::WithStatement(_) => self.rejected = true,
                AstKind::ImportDeclaration(decl) => self.audit_import_declaration(decl),
                AstKind::TSImportEqualsDeclaration(decl) => {
                    self.audit_ts_import_equals(node_id, decl);
                }
                AstKind::ExportFromDeclaration(decl) => {
                    if !decl.export_kind.is_type()
                        && let Some(spec) = self.audit_reexport_source(&decl.source, false)
                    {
                        for sp in &decl.specifiers {
                            if sp.export_kind.is_type() {
                                continue;
                            }
                            let orig = sp.local.name().as_str();
                            if is_dangerous_imported_export_name(spec, orig)
                                || (matches!(spec, "node:process" | "process") && orig == "default")
                            {
                                self.rejected = true;
                                break;
                            }
                        }
                    }
                }
                AstKind::ExportAllDeclaration(decl) => {
                    if !decl.export_kind.is_type() {
                        let _ = self.audit_reexport_source(&decl.source, true);
                    }
                }
                AstKind::ImportExpression(imp) => self.audit_dynamic_import_expr(imp),
                AstKind::VariableDeclarator(decl) => self.inspect_variable_declarator(decl),
                AstKind::CatchParameter(cp) if self.is_candidate => {
                    collect_binding_symbols(&cp.pattern, &mut |sym, name| {
                        if is_protected_js_binding_name(name) {
                            self.rejected = true;
                        } else {
                            self.error_local_symbols.insert(sym);
                        }
                    });
                }
                _ => {}
            }
            if self.rejected {
                return;
            }
        }

        for (node_id, node) in self.nodes.iter_enumerated() {
            if !self.is_in_erased_ts_context(node_id)
                && let AstKind::IdentifierReference(id) = node.kind()
                && id.name.as_str() == "Reflect"
                && self.ref_symbol(id).is_none()
                && !self.is_direct_static_method_call_receiver(node_id)
            {
                self.aliased_reflect = true;
            }
        }

        for sym_id in self.scoping.symbol_ids() {
            let name = self.scoping.symbol_name(sym_id);
            let flags = self.scoping.symbol_flags(sym_id);
            if flags.is_type() && !flags.is_value() {
                continue;
            }
            if name == "JestAssertionError" {
                self.rejected = true;
                return;
            }
            if self.is_candidate
                && (is_protected_js_binding_name(name)
                    || matches!(name, "AssertionError" | "ChaiAssertionError"))
                && !self.imported_assertion_symbols.contains(&sym_id)
            {
                self.rejected = true;
                return;
            }
            if is_shadowable_dom_global_name(name) {
                self.classify_local_dom_symbol(sym_id);
                if self.rejected {
                    return;
                }
            }
        }
    }

    pub(super) fn inspect_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        let Some(init) = &decl.init else {
            return;
        };
        let unwrapped = unwrap_ts_and_parens(init);

        if let Some((spec, call_node_id, member_prop)) = self.match_trusted_require_init(unwrapped)
        {
            self.trusted_require_call_nodes.insert(call_node_id);
            match &decl.id {
                BindingPattern::BindingIdentifier(id) => {
                    let local = id.name.as_str();
                    let sym = id.symbol_id();
                    if let Some(mp) = member_prop.as_deref() {
                        if !self.register_trusted_named_export(&spec, mp, local, sym) {
                            self.rejected = true;
                        }
                    } else {
                        if spec == self.profile.primary_runner_module() {
                            self.vitest_namespace_symbols.insert(sym);
                        } else if local == "expect" {
                            self.trusted_expect_symbols.insert(sym);
                        }
                        self.imported_assertion_symbols.insert(sym);
                    }
                }
                BindingPattern::ObjectPattern(obj) => {
                    if let Some(mp) = member_prop.as_deref()
                        && !matches!(mp, "default" | "strict" | "chai")
                    {
                        self.rejected = true;
                        return;
                    }
                    if obj.rest.is_some() {
                        self.rejected = true;
                        return;
                    }
                    for prop in &obj.properties {
                        let Some(key_name) = static_property_key_name(&prop.key, self.source)
                        else {
                            self.rejected = true;
                            return;
                        };
                        let BindingPattern::BindingIdentifier(id) = &prop.value else {
                            self.rejected = true;
                            return;
                        };
                        if !self.register_trusted_named_export(
                            &spec,
                            &key_name,
                            id.name.as_str(),
                            id.symbol_id(),
                        ) {
                            self.rejected = true;
                            return;
                        }
                    }
                }
                _ => self.rejected = true,
            }
            return;
        }

        if self.is_candidate {
            let is_error_init = match unwrapped {
                Expression::NewExpression(ne) => matches!(
                    unwrap_ts_and_parens(&ne.callee),
                    Expression::Identifier(id) if is_error_ctor_name(id.name.as_str())
                ),
                Expression::CallExpression(ce) => matches!(
                    unwrap_ts_and_parens(&ce.callee),
                    Expression::Identifier(id) if is_error_ctor_name(id.name.as_str())
                ),
                _ => false,
            };
            if is_error_init && let BindingPattern::BindingIdentifier(id) = &decl.id {
                self.error_local_symbols.insert(id.symbol_id());
            }
        }
    }

    pub(super) fn match_trusted_require_init(
        &self,
        expr: &Expression<'a>,
    ) -> Option<(String, NodeId, Option<String>)> {
        match expr {
            Expression::CallExpression(call) => {
                let spec = self.trusted_require_spec(call)?;
                Some((spec, call.node_id(), None))
            }
            Expression::StaticMemberExpression(member) => {
                if let Expression::CallExpression(call) = unwrap_ts_and_parens(&member.object) {
                    let spec = self.trusted_require_spec(call)?;
                    let prop = member.property.name.as_str();
                    if prop == "strict"
                        || prop == "expect"
                        || prop == "assert"
                        || prop == "chai"
                        || prop == self.profile.runner_helper_name()
                    {
                        return Some((spec, call.node_id(), Some(prop.to_string())));
                    }
                }
                None
            }
            _ => None,
        }
    }

    pub(super) fn trusted_require_spec(&self, call: &CallExpression<'_>) -> Option<String> {
        let Expression::Identifier(callee) = unwrap_parens(&call.callee) else {
            return None;
        };
        if callee.name.as_str() != "require" || self.ref_symbol(callee).is_some() {
            return None;
        }
        if call.arguments.len() != 1 {
            return None;
        }
        let arg = call.arguments.first()?.as_expression()?;
        let (spec, escaped) = static_string_literal(arg, self.source)?;
        if escaped {
            return None;
        }
        if self.profile.is_trusted_assertion_module(&spec) {
            Some(spec)
        } else {
            None
        }
    }

    pub(super) fn classify_local_dom_symbol(&mut self, sym_id: SymbolId) {
        let decl_node_id = self.scoping.symbol_declaration(sym_id);

        // Check if this symbol is ever reassigned (outside its declaration / `for` update).
        // Permit direct assignment of a proven-literal RHS (e.g. `window = 'world'` on a
        // Svelte 5 `$state('hello')` variable), while failing closed on any opaque reassignment.
        let mut has_non_literal_reassign = false;
        for reference in self.scoping.get_resolved_references(sym_id) {
            if reference.is_write() {
                let ref_node = reference.node_id();
                let is_for_update = self
                    .nodes
                    .ancestor_kinds(ref_node)
                    .any(|k| matches!(k, AstKind::UpdateExpression(_)));
                if is_for_update {
                    continue;
                }
                let is_direct_literal_assign = matches!(
                    self.nodes.parent_kind(ref_node),
                    AstKind::AssignmentExpression(assign)
                        if assign.operator == oxc_ast::ast::AssignmentOperator::Assign
                            && matches!(
                                &assign.left,
                                AssignmentTarget::AssignmentTargetIdentifier(lhs)
                                    if lhs.span == self.nodes.kind(ref_node).span()
                            )
                            && self.expr_has_proven_literal_provenance(&assign.right)
                );
                if !is_direct_literal_assign {
                    has_non_literal_reassign = true;
                    break;
                }
            }
        }
        if has_non_literal_reassign {
            self.rejected = true;
            return;
        }

        // Check declaration kind via ancestor walk from `decl_node_id`.
        let mut is_param = false;
        let mut is_for_in_of = false;
        let mut var_decl: Option<(&VariableDeclarator<'a>, VariableDeclarationKind)> = None;

        for anc in std::iter::once(self.nodes.get_node(decl_node_id))
            .chain(self.nodes.ancestors(decl_node_id))
        {
            match anc.kind() {
                AstKind::FormalParameter(_) => {
                    is_param = true;
                    break;
                }
                AstKind::ForOfStatement(_) | AstKind::ForInStatement(_) => {
                    is_for_in_of = true;
                    break;
                }
                AstKind::VariableDeclarator(vd) => {
                    // Check if this `VariableDeclarator` is the loop binding of `for (const window of ...)`
                    let is_loop_lhs = self.nodes.ancestor_kinds(anc.id()).take(3).any(|k| {
                        matches!(k, AstKind::ForOfStatement(_) | AstKind::ForInStatement(_))
                    });
                    if is_loop_lhs {
                        is_for_in_of = true;
                        break;
                    }
                    // Find VariableDeclaration kind
                    let kind = self
                        .nodes
                        .ancestor_kinds(anc.id())
                        .find_map(|k| match k {
                            AstKind::VariableDeclaration(d) => Some(d.kind),
                            _ => None,
                        })
                        .unwrap_or(VariableDeclarationKind::Var);
                    var_decl = Some((vd, kind));
                    break;
                }
                AstKind::Function(_) | AstKind::Class(_) | AstKind::ImportDeclaration(_) => {
                    // Function/class/import named `window`/`self`
                    self.tainted_dom_symbols.insert(sym_id);
                    return;
                }
                _ => {}
            }
        }

        if is_param {
            // Parameter default value (if any) will be audited normally; reject global/opaque defaults.
            self.tainted_dom_symbols.insert(sym_id);
            return;
        }

        if is_for_in_of {
            // Check if inside `for (const window of windows)` — safe iterable binding, still confined.
            self.tainted_dom_symbols.insert(sym_id);
            return;
        }

        if let Some((vd, kind)) = var_decl {
            let Some(init) = &vd.init else {
                self.rejected = true;
                return;
            };
            if matches!(
                kind,
                VariableDeclarationKind::Const | VariableDeclarationKind::Let
            ) {
                let has_non_literal_binding_default =
                    self.binding_pattern_has_non_literal_default_for_sym(&vd.id, sym_id);
                if !has_non_literal_binding_default && self.expr_has_proven_literal_provenance(init)
                {
                    self.safe_literal_dom_symbols.insert(sym_id);
                    return;
                }
                if self.is_sfc_prop_or_model_macro_init(init) {
                    self.tainted_dom_symbols.insert(sym_id);
                    return;
                }
            }
            // Non-literal initializer for `const window = ...` (e.g. `const window = x`,
            // `const window = getOpaque()`, `const window = document.defaultView`,
            // `const window = new Date()`): fail closed!
            self.rejected = true;
        }
    }

    pub(super) fn binding_pattern_contains_sym(pat: &BindingPattern<'_>, sym_id: SymbolId) -> bool {
        match pat {
            BindingPattern::BindingIdentifier(id) => id.symbol_id.get() == Some(sym_id),
            BindingPattern::AssignmentPattern(ap) => {
                Self::binding_pattern_contains_sym(&ap.left, sym_id)
            }
            BindingPattern::ObjectPattern(obj) => {
                obj.properties
                    .iter()
                    .any(|p| Self::binding_pattern_contains_sym(&p.value, sym_id))
                    || obj
                        .rest
                        .as_ref()
                        .is_some_and(|r| Self::binding_pattern_contains_sym(&r.argument, sym_id))
            }
            BindingPattern::ArrayPattern(arr) => {
                arr.elements.iter().any(|e| {
                    e.as_binding_pattern()
                        .is_some_and(|el| Self::binding_pattern_contains_sym(el, sym_id))
                }) || arr
                    .rest
                    .as_ref()
                    .is_some_and(|r| Self::binding_pattern_contains_sym(&r.argument, sym_id))
            }
        }
    }

    pub(super) fn binding_pattern_has_non_literal_default_for_sym(
        &self,
        pat: &BindingPattern<'_>,
        sym_id: SymbolId,
    ) -> bool {
        match pat {
            BindingPattern::BindingIdentifier(_) => false,
            BindingPattern::AssignmentPattern(ap) => {
                (Self::binding_pattern_contains_sym(&ap.left, sym_id)
                    && !self.expr_has_proven_literal_provenance(&ap.right))
                    || self.binding_pattern_has_non_literal_default_for_sym(&ap.left, sym_id)
            }
            BindingPattern::ObjectPattern(obj) => {
                obj.properties
                    .iter()
                    .any(|p| self.binding_pattern_has_non_literal_default_for_sym(&p.value, sym_id))
                    || obj.rest.as_ref().is_some_and(|r| {
                        self.binding_pattern_has_non_literal_default_for_sym(&r.argument, sym_id)
                    })
            }
            BindingPattern::ArrayPattern(arr) => {
                arr.elements.iter().any(|e| {
                    e.as_binding_pattern().is_some_and(|el| {
                        self.binding_pattern_has_non_literal_default_for_sym(el, sym_id)
                    })
                }) || arr.rest.as_ref().is_some_and(|r| {
                    self.binding_pattern_has_non_literal_default_for_sym(&r.argument, sym_id)
                })
            }
        }
    }
}
