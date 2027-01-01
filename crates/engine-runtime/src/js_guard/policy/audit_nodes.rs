use oxc_ast::AstKind;
use oxc_ast::ast::{
    AssignmentOperator, AssignmentTarget, CallExpression, Expression, MethodDefinitionKind,
    ObjectPropertyKind, PropertyKey, UnaryOperator,
};
use oxc_semantic::{NodeId, SymbolId};
use oxc_span::GetSpan;

use super::PolicyCtx;
use super::constants::*;
use crate::js_guard::parse::{expr_span, static_string_literal, unwrap_ts_and_parens};
impl<'a> PolicyCtx<'a> {
    fn is_always_forbidden_static_member_prop(prop: &str) -> bool {
        is_internal_runner_state_name(prop)
            || matches!(
                prop,
                "constructor"
                    | "__proto__"
                    | "__defineGetter__"
                    | "__defineSetter__"
                    | "__lookupGetter__"
                    | "__lookupSetter__"
                    | "defaultView"
                    | "contentWindow"
                    | "captureStackTrace"
                    | "prepareStackTrace"
                    | "eval"
                    | "Function"
                    | "AsyncFunction"
                    | "GeneratorFunction"
                    | "AsyncGeneratorFunction"
                    | "require"
                    | "_compile"
                    | "getBuiltinModule"
                    | "getPrototypeOf"
                    | "setPrototypeOf"
                    | "createRequire"
                    | "_linkedBinding"
                    | "dlopen"
                    | "mainModule"
            )
    }

    fn audit_static_member_expr(
        &self,
        node_id: NodeId,
        m: &oxc_ast::ast::StaticMemberExpression<'_>,
    ) -> bool {
        let prop = m.property.name.as_str();
        if Self::is_always_forbidden_static_member_prop(prop) {
            return true;
        }
        let obj = unwrap_ts_and_parens(&m.object);
        if matches!(obj, Expression::ThisExpression(_))
            && !self.is_inside_class_body(node_id)
            && (is_protected_js_binding_name(prop)
                || is_global_object_name(prop)
                || is_dangerous_global_chain_member(prop)
                || is_dangerous_computed_key(prop))
        {
            return true;
        }
        if self.is_candidate
            && matches!(prop, "contexts" | "instances")
            && matches!(
                obj,
                Expression::StaticMemberExpression(inner) if inner.property.name.as_str() == "mock"
            )
        {
            return true;
        }
        if self.is_candidate
            && prop == "reject"
            && self.expr_is_promise_or_resolvers(&m.object)
            && !self.is_direct_call_callee(node_id)
        {
            return true;
        }
        if prop == "binding" && (self.is_candidate || self.expr_is_process_object(&m.object, 0)) {
            return true;
        }
        if self.is_candidate
            && self.expr_is_process_object(&m.object, 0)
            && (prop.starts_with('_')
                || matches!(
                    prop,
                    "on" | "once"
                        | "off"
                        | "addListener"
                        | "prependListener"
                        | "prependOnceListener"
                        | "removeListener"
                        | "removeAllListeners"
                        | "setMaxListeners"
                        | "emit"
                        | "listeners"
                        | "rawListeners"
                        | "setUncaughtExceptionCaptureCallback"
                        | "valueOf"
                        | "send"
                        | "disconnect"
                        | "channel"
                        | "kill"
                        | "abort"
                        | "chdir"
                        | "umask"
                        | "dlopen"
                        | "reallyExit"
                        | "debugPort"
                        | "setSourceMapsEnabled"
                        | "loadEnvFile"
                        | "report"
                ))
        {
            return true;
        }
        if (self.is_candidate || self.uses_asymmetric_protected_ctor)
            && matches!(prop, "onTestFailed" | "onTestFinished")
        {
            return true;
        }
        if matches!(
            prop,
            "getOwnPropertyDescriptor"
                | "getOwnPropertyDescriptors"
                | "defineProperty"
                | "defineProperties"
        ) {
            if self.is_candidate {
                return true;
            }
            let p = self.nodes.parent_id(node_id);
            if !matches!(
                self.nodes.kind(p),
                AstKind::CallExpression(c) if expr_span(&c.callee) == m.span
            ) {
                return true;
            }
        }
        if self.is_candidate
            && prop == "prototype"
            && matches!(
                obj,
                Expression::Identifier(id)
                    if matches!(id.name.as_str(), "Object" | "Error" | "Function" | "Array")
            )
        {
            return true;
        }
        if is_expect_mutator_member(prop) && self.expr_is_expect_like(&m.object) {
            return true;
        }
        if prop == "expect"
            && self.expr_is_test_context(&m.object)
            && !self.assertion_reference_is_safe_with_sym(node_id, "expect", None)
        {
            return true;
        }
        self.uses_asymmetric_protected_ctor
            && (prop == "sample"
                || (prop == "expected" && self.expr_is_error_instance_or_local(&m.object))
                || (prop == "task" && self.expr_is_test_context(&m.object)))
    }

    fn audit_jsx_member_expr(&self, jm: &oxc_ast::ast::JSXMemberExpression<'_>) -> bool {
        let prop = jm.property.name.as_str();
        if is_dangerous_global_chain_member(prop)
            || is_dangerous_computed_key(prop)
            || (prop == "binding" && self.is_candidate)
        {
            return true;
        }
        if let oxc_ast::ast::JSXMemberExpressionObject::IdentifierReference(root) = &jm.object {
            let rname = root.name.as_str();
            return is_protected_js_binding_name(rname)
                || (is_global_object_name(rname) && self.ref_symbol(root).is_none())
                || matches!(
                    rname,
                    "eval"
                        | "process"
                        | "vi"
                        | "jest"
                        | "Proxy"
                        | "AsyncFunction"
                        | "GeneratorFunction"
                        | "AsyncGeneratorFunction"
                );
        }
        false
    }

    fn audit_computed_member_expr(&self, m: &oxc_ast::ast::ComputedMemberExpression<'_>) -> bool {
        if self.is_candidate {
            if !self.candidate_computed_key_is_safe(&m.expression) {
                return true;
            }
        } else if let Some((key, _)) = static_string_literal(&m.expression, self.source) {
            if is_dangerous_computed_key(&key) {
                return true;
            }
        } else if expr_is_string_concat_or_interp(&m.expression) {
            return true;
        }
        if self.expr_is_process_object(&m.object, 0)
            || matches!(
                unwrap_ts_and_parens(&m.object),
                Expression::Identifier(obj)
                    if matches!(
                        obj.name.as_str(),
                        "Object" | "Function" | "Error" | "Reflect" | "process" | "vi" | "jest"
                    )
            )
        {
            return true;
        }
        let static_key = static_string_literal(&m.expression, self.source).map(|(k, _)| k);
        if self.expr_is_test_context(&m.object)
            && (static_key.as_deref() == Some("expect")
                || (static_key.is_none() && self.is_candidate))
        {
            return true;
        }
        if self.expr_is_expect_like(&m.object)
            && (static_key.as_deref().is_some_and(is_expect_mutator_member)
                || (static_key.is_none() && self.is_candidate))
        {
            return true;
        }
        self.uses_asymmetric_protected_ctor
            && static_key.as_deref().is_some_and(|key| {
                key == "sample"
                    || matches!(key, "onTestFailed" | "onTestFinished")
                    || (key == "expected" && self.expr_is_error_instance_or_local(&m.object))
                    || (key == "task" && self.expr_is_test_context(&m.object))
            })
    }

    fn destructure_computed_key_is_forbidden(
        &self,
        key: &PropertyKey<'_>,
        check_imported_export_name: bool,
    ) -> bool {
        if key.is_computed() {
            if let Some(expr) = key.as_expression() {
                if self.is_candidate {
                    return !self.candidate_computed_key_is_safe(expr);
                }
                if let Some((k, _)) = static_string_literal(expr, self.source) {
                    return is_dangerous_destructure_key(&k)
                        || (check_imported_export_name
                            && is_dangerous_imported_export_name("", &k));
                }
                return expr_is_string_concat_or_interp(expr);
            }
            return false;
        }
        static_property_key_name(key, self.source).is_some_and(|k| {
            is_dangerous_destructure_key(&k)
                || (check_imported_export_name && is_dangerous_imported_export_name("", &k))
        })
    }

    fn destructure_key_violates_expect_or_asymmetric(
        &self,
        node_id: NodeId,
        key: &str,
        is_assign_target: bool,
    ) -> bool {
        let parent_is_expect = if is_assign_target {
            self.assign_destructure_parent_is_expect_like(node_id)
        } else {
            self.destructure_parent_is_expect_like(node_id)
        };
        if is_expect_mutator_member(key) && parent_is_expect {
            return true;
        }
        let may_leak = || {
            if is_assign_target {
                self.assign_destructure_source_may_leak_asymmetric_ctor(node_id)
            } else {
                self.destructure_source_may_leak_asymmetric_ctor(node_id)
            }
        };
        if (self.is_candidate || self.uses_asymmetric_protected_ctor)
            && (matches!(key, "onTestFailed" | "onTestFinished") || (key == "task" && may_leak()))
        {
            return true;
        }
        self.uses_asymmetric_protected_ctor && matches!(key, "sample" | "expected") && may_leak()
    }

    fn audit_export_named_decl(&self, exp: &oxc_ast::ast::ExportNamedDeclaration<'_>) -> bool {
        if exp.export_kind.is_type() {
            return false;
        }
        let matches_any = |set: &std::collections::HashSet<SymbolId>, name: &str| {
            set.iter().any(|&s| self.scoping.symbol_name(s) == name)
        };
        for sp in &exp.specifiers {
            if sp.export_kind.is_type() {
                continue;
            }
            let local_name = sp.local.name().as_str();
            if matches_any(&self.process_namespace_symbols, local_name)
                || matches_any(&self.vitest_namespace_symbols, local_name)
                || matches_any(&self.imported_assertion_symbols, local_name)
                || matches_any(&self.vi_symbols, local_name)
                || (self.is_candidate
                    && (matches_any(&self.deserializer_symbols, local_name)
                        || matches_any(&self.opaque_object_symbols, local_name)
                        || matches_any(&self.trusted_failure_hook_symbols, local_name)))
            {
                return true;
            }
        }
        false
    }

    fn audit_identifier_reference(
        &self,
        node_id: NodeId,
        id: &oxc_ast::ast::IdentifierReference<'_>,
    ) -> bool {
        let name = id.name.as_str();
        if is_internal_runner_state_name(name)
            || matches!(
                name,
                "constructor" | "__proto__" | "getPrototypeOf" | "setPrototypeOf"
            )
        {
            return true;
        }
        if self.is_candidate || self.uses_asymmetric_protected_ctor {
            if matches!(name, "onTestFailed" | "onTestFinished")
                || self
                    .ref_symbol(id)
                    .is_some_and(|s| self.trusted_failure_hook_symbols.contains(&s))
            {
                return true;
            }
            if self.ref_symbol(id).is_some_and(|s| {
                self.test_context_symbols.contains(&s)
                    || self.test_context_container_symbols.contains(&s)
            }) && !self.test_context_ref_is_confined(node_id)
            {
                return true;
            }
        }
        self.identifier_reference_is_forbidden(node_id, id)
    }

    fn audit_jsx_opening_element(
        &self,
        node_id: NodeId,
        el: &oxc_ast::ast::JSXOpeningElement<'_>,
    ) -> bool {
        if let oxc_ast::ast::JSXElementName::IdentifierReference(id) = &el.name {
            let name = id.name.as_str();
            if self.ref_symbol(id).is_none()
                && (is_protected_js_binding_name(name)
                    || is_global_object_name(name)
                    || matches!(
                        name,
                        "eval"
                            | "Proxy"
                            | "process"
                            | "vi"
                            | "jest"
                            | "AsyncFunction"
                            | "GeneratorFunction"
                            | "AsyncGeneratorFunction"
                    ))
            {
                return true;
            }
        }
        self.jsx_opening_element_forges_error(node_id, el)
    }

    fn audit_object_or_array_expr(&self, node_id: NodeId, kind: AstKind<'_>) -> bool {
        match kind {
            AstKind::ObjectExpression(obj) => {
                (self.uses_asymmetric_protected_ctor
                    && obj.properties.iter().any(|p| match p {
                        ObjectPropertyKind::ObjectProperty(op) => {
                            self.expr_carries_test_context(&op.value, 0)
                        }
                        ObjectPropertyKind::MethodProperty(_) => false,
                        ObjectPropertyKind::SpreadProperty(sp) => {
                            self.expr_carries_test_context(&sp.argument, 0)
                        }
                    }))
                    || self.object_literal_forges_error(node_id, obj)
            }
            AstKind::ArrayExpression(arr) => {
                self.uses_asymmetric_protected_ctor
                    && arr.elements.iter().any(|el| match el {
                        oxc_ast::ast::ArrayExpressionElement::SpreadElement(sp) => {
                            self.expr_carries_test_context(&sp.argument, 0)
                        }
                        other => other
                            .as_expression()
                            .is_some_and(|e| self.expr_carries_test_context(e, 0)),
                    })
            }
            _ => false,
        }
    }

    fn audit_class_member_node(&self, node_id: NodeId, kind: AstKind<'_>) -> bool {
        match kind {
            AstKind::PropertyDefinition(pd) => {
                let is_ambient =
                    pd.declare || (self.is_in_ambient_declaration(node_id) && pd.value.is_none());
                !is_ambient
                    && self.class_member_forges_error(
                        node_id,
                        &pd.key,
                        pd.key.is_computed(),
                        pd.value.as_ref(),
                    )
            }
            AstKind::AccessorProperty(ap) => {
                let is_ambient = self.is_in_ambient_declaration(node_id) && ap.value.is_none();
                !is_ambient
                    && self.class_member_forges_error(
                        node_id,
                        &ap.key,
                        ap.key.is_computed(),
                        ap.value.as_ref(),
                    )
            }
            AstKind::MethodDefinition(md) => {
                let is_ambient = self.is_in_ambient_declaration(node_id) && md.value.body.is_none();
                !is_ambient
                    && ((!matches!(md.kind, MethodDefinitionKind::Constructor)
                        && self.class_member_forges_error(
                            node_id,
                            &md.key,
                            md.key.is_computed(),
                            None,
                        ))
                        || (matches!(md.kind, MethodDefinitionKind::Get)
                            && self.function_returns_forged_assertion_str(&md.value)))
            }
            _ => false,
        }
    }

    fn audit_single_node(&self, node_id: NodeId, kind: AstKind<'_>) -> bool {
        match kind {
            AstKind::WithStatement(_) => true,
            AstKind::StaticMemberExpression(m) => self.audit_static_member_expr(node_id, m),
            AstKind::JSXMemberExpression(jm) => self.audit_jsx_member_expr(jm),
            AstKind::JSXOpeningElement(el) => self.audit_jsx_opening_element(node_id, el),
            AstKind::ComputedMemberExpression(m) => self.audit_computed_member_expr(m),
            AstKind::AssignmentExpression(assign) => {
                (self.uses_asymmetric_protected_ctor
                    && self.expr_carries_test_context(&assign.right, 0))
                    || self.assignment_is_forbidden(&assign.left, &assign.right, assign.operator)
            }
            AstKind::ForInStatement(fi) => {
                self.expr_touches_protected_or_global(&fi.right)
                    || fi
                        .left
                        .as_assignment_target()
                        .is_some_and(|at| self.assignment_target_is_forbidden(at, false))
            }
            AstKind::ForOfStatement(fo) => fo.left.as_assignment_target().is_some_and(|at| {
                let rhs_forged = self.expr_contains_forged_assertion_str(&fo.right, 0);
                self.assignment_target_is_forbidden(at, rhs_forged)
            }),
            AstKind::UpdateExpression(up) => {
                self.simple_assignment_target_is_forbidden(&up.argument, false)
            }
            AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Delete => {
                self.delete_is_forbidden(&u.argument)
            }
            AstKind::ObjectExpression(_) | AstKind::ArrayExpression(_) => {
                self.audit_object_or_array_expr(node_id, kind)
            }
            AstKind::CallExpression(call) => self.call_is_forbidden(node_id, call),
            AstKind::BindingProperty(bp) => {
                self.destructure_computed_key_is_forbidden(&bp.key, true)
                    || self.binding_property_static_key(bp).is_some_and(|key| {
                        self.destructure_key_violates_expect_or_asymmetric(node_id, &key, false)
                    })
            }
            AstKind::AssignmentTargetPropertyIdentifier(ap) => self
                .destructure_key_violates_expect_or_asymmetric(
                    node_id,
                    ap.binding.name.as_str(),
                    true,
                ),
            AstKind::AssignmentTargetPropertyProperty(ap) => {
                self.destructure_computed_key_is_forbidden(&ap.name, false)
                    || self
                        .assign_target_property_static_key(ap)
                        .is_some_and(|key| {
                            self.destructure_key_violates_expect_or_asymmetric(node_id, &key, true)
                        })
            }
            AstKind::TaggedTemplateExpression(tt) => {
                matches!(
                    unwrap_ts_and_parens(&tt.tag),
                    Expression::Identifier(id) if matches!(id.name.as_str(), "eval" | "Function")
                ) || ((self.is_candidate || self.uses_asymmetric_protected_ctor)
                    && tt
                        .quasi
                        .expressions
                        .iter()
                        .any(|e| self.expr_carries_test_context(e, 0)))
            }
            AstKind::NewExpression(ne) => {
                matches!(
                    unwrap_ts_and_parens(&ne.callee),
                    Expression::Identifier(id) if id.name.as_str() == "Function"
                ) || ((self.is_candidate || self.uses_asymmetric_protected_ctor)
                    && ne.arguments.iter().any(|arg| {
                        arg.as_expression()
                            .is_some_and(|e| self.expr_carries_test_context(e, 0))
                    }))
            }
            AstKind::ExportNamedDeclaration(exp) => self.audit_export_named_decl(exp),
            AstKind::ExportDefaultDeclaration(exp) => {
                exp.declaration.as_expression().is_some_and(|expr| {
                    self.expr_touches_protected_or_global(expr)
                        || (self.is_candidate
                            && (self.expr_is_deserializer_source(expr)
                                || self.expr_is_opaque_deserialized_object(expr, 0)))
                })
            }
            AstKind::ThrowStatement(ts) => {
                self.is_candidate && !self.expr_is_safe_candidate_throw_payload(&ts.argument, 0)
            }
            AstKind::BindingIdentifier(id) => matches!(
                id.name.as_str(),
                "constructor" | "__proto__" | "getPrototypeOf" | "setPrototypeOf"
            ),
            AstKind::IdentifierReference(id) => self.audit_identifier_reference(node_id, id),
            AstKind::TSQualifiedName(qn) => is_dangerous_computed_key(qn.right.name.as_str()),
            AstKind::StringLiteral(s) => {
                self.is_candidate
                    && s.value
                        .as_str()
                        .is_some_and(is_forbidden_candidate_string_key)
            }
            AstKind::TemplateLiteral(tpl) => {
                self.is_candidate
                    && self
                        .fold_candidate_static_template_string(tpl, 0)
                        .as_deref()
                        .is_some_and(is_forbidden_candidate_string_key)
            }
            AstKind::BinaryExpression(b) => {
                self.is_candidate
                    && b.operator == oxc_ast::ast::BinaryOperator::Addition
                    && self
                        .fold_candidate_static_binary_string(b, 0)
                        .as_deref()
                        .is_some_and(is_forbidden_candidate_string_key)
            }
            AstKind::ThisExpression(_) => self.is_candidate && !self.is_inside_class_body(node_id),
            AstKind::PropertyDefinition(_)
            | AstKind::AccessorProperty(_)
            | AstKind::MethodDefinition(_) => self.audit_class_member_node(node_id, kind),
            _ => false,
        }
    }

    // -----------------------------------------------------------------------
    // Pass 4: Node-level security checks
    // -----------------------------------------------------------------------
    pub(super) fn audit_all_nodes(&mut self) {
        for (node_id, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(node_id) {
                continue;
            }
            if self.audit_single_node(node_id, node.kind()) {
                self.rejected = true;
                return;
            }
        }
    }

    pub(super) fn is_inside_class_body(&self, node_id: NodeId) -> bool {
        self.nodes
            .ancestor_kinds(node_id)
            .any(|k| matches!(k, AstKind::ClassBody(_)))
    }

    pub(super) fn is_in_ambient_declaration(&self, node_id: NodeId) -> bool {
        for kind in self.nodes.ancestor_kinds(node_id) {
            match kind {
                AstKind::Class(c) if c.declare => return true,
                AstKind::TSNamespaceDeclaration(ns) if ns.declare => return true,
                AstKind::TSExternalModuleDeclaration(m) if m.declare => return true,
                AstKind::TSGlobalDeclaration(g) if g.declare => return true,
                _ => {}
            }
        }
        false
    }

    pub(super) fn candidate_computed_key_is_safe(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::NumericLiteral(_) => true,
            Expression::StringLiteral(_) | Expression::TemplateLiteral(_) => {
                static_string_literal(expr, self.source)
                    .is_some_and(|(k, escaped)| !escaped && !is_dangerous_computed_key(&k))
            }
            Expression::ConditionalExpression(c) => {
                self.candidate_computed_key_is_safe(&c.consequent)
                    && self.candidate_computed_key_is_safe(&c.alternate)
            }
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|sym| self.symbol_is_provably_numeric_loop_counter(sym)),
            _ => false,
        }
    }

    pub(super) fn symbol_is_provably_numeric_loop_counter(&self, sym: SymbolId) -> bool {
        let decl_node_id = self.scoping.symbol_declaration(sym);
        let vd = std::iter::once(self.nodes.get_node(decl_node_id))
            .chain(self.nodes.ancestors(decl_node_id))
            .find_map(|n| match n.kind() {
                AstKind::VariableDeclarator(vd) => Some((n.id(), vd)),
                _ => None,
            });
        let Some((vd_id, vd)) = vd else {
            return false;
        };
        if !vd
            .init
            .as_ref()
            .is_some_and(|e| matches!(unwrap_ts_and_parens(e), Expression::NumericLiteral(_)))
        {
            return false;
        }
        let in_for_init = self
            .nodes
            .ancestor_kinds(vd_id)
            .take(3)
            .any(|k| matches!(k, AstKind::ForStatement(_)));
        if !in_for_init {
            return false;
        }
        // Every write to this counter must be a numeric `++`/`--` UpdateExpression.
        self.scoping.get_resolved_references(sym).all(|r| {
            !r.is_write()
                || matches!(
                    self.nodes.parent_kind(r.node_id()),
                    AstKind::UpdateExpression(_)
                )
        })
    }

    pub(super) fn expr_contains_forged_assertion_str(
        &self,
        expr: &Expression<'_>,
        depth: usize,
    ) -> bool {
        if depth > 6 {
            return false;
        }
        if matches!(
            static_string_literal(expr, self.source),
            Some((ref s, _))
                if matches!(
                    s.as_str(),
                    "AssertionError" | "ChaiAssertionError" | "JestAssertionError" | "ERR_ASSERTION"
                )
        ) {
            return true;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ArrayExpression(arr) => arr.elements.iter().any(|el| {
                el.as_expression()
                    .is_some_and(|e| self.expr_contains_forged_assertion_str(e, depth + 1))
            }),
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| match p {
                oxc_ast::ast::ObjectPropertyKind::ObjectProperty(op) => {
                    self.expr_contains_forged_assertion_str(&op.value, depth + 1)
                }
                oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => false,
                oxc_ast::ast::ObjectPropertyKind::SpreadProperty(sp) => {
                    self.expr_contains_forged_assertion_str(&sp.argument, depth + 1)
                }
            }),
            Expression::ConditionalExpression(cond) => {
                self.expr_contains_forged_assertion_str(&cond.consequent, depth + 1)
                    || self.expr_contains_forged_assertion_str(&cond.alternate, depth + 1)
            }
            Expression::LogicalExpression(log) => {
                self.expr_contains_forged_assertion_str(&log.left, depth + 1)
                    || self.expr_contains_forged_assertion_str(&log.right, depth + 1)
            }
            Expression::SequenceExpression(seq) => seq
                .expressions
                .last()
                .is_some_and(|last| self.expr_contains_forged_assertion_str(last, depth + 1)),
            _ => false,
        }
    }

    pub(super) fn static_member_write_is_forbidden(
        &self,
        m: &oxc_ast::ast::StaticMemberExpression<'_>,
        rhs_is_forged_assertion_str: bool,
    ) -> bool {
        let prop = m.property.name.as_str();
        if rhs_is_forged_assertion_str
            || matches!(
                prop,
                "stack" | "stacks" | "showDiff" | "matcherResult" | "expect" | "assert" | "chai"
            )
        {
            return true;
        }
        self.member_chain_writes_protected_or_prototype(&m.object, Some(prop))
    }

    pub(super) fn computed_member_write_is_forbidden(
        &self,
        m: &oxc_ast::ast::ComputedMemberExpression<'_>,
        rhs_is_forged_assertion_str: bool,
    ) -> bool {
        if rhs_is_forged_assertion_str {
            return true;
        }
        if let Some((k, _)) = static_string_literal(&m.expression, self.source)
            && matches!(
                k.as_str(),
                "stack" | "stacks" | "showDiff" | "matcherResult" | "expect" | "assert" | "chai"
            )
        {
            return true;
        }
        self.member_chain_writes_protected_or_prototype(&m.object, None)
    }

    pub(super) fn ident_write_is_forbidden(
        &self,
        id: &oxc_ast::ast::IdentifierReference<'_>,
    ) -> bool {
        let name = id.name.as_str();
        if self.is_candidate && is_protected_js_binding_name(name) {
            return true;
        }
        if (is_reserved_js_assertion_name(name)
            || is_vitest_test_registrar_name(name)
            || name == self.profile.runner_helper_name()
            || matches!(name, "describe" | "suite"))
            && self.ref_symbol(id).is_none()
        {
            return true;
        }
        if let Some(sym) = self.ref_symbol(id)
            && (self.imported_assertion_symbols.contains(&sym)
                || self.vi_symbols.contains(&sym)
                || self.trusted_test_registrar_symbols.contains(&sym)
                || self.trusted_suite_registrar_symbols.contains(&sym)
                || self.trusted_lifecycle_symbols.contains(&sym)
                || self.vitest_namespace_symbols.contains(&sym))
        {
            return true;
        }
        false
    }

    pub(super) fn expr_write_target_is_forbidden(
        &self,
        expr: &Expression<'_>,
        rhs_is_forged_assertion_str: bool,
    ) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::StaticMemberExpression(m) => {
                self.static_member_write_is_forbidden(m, rhs_is_forged_assertion_str)
            }
            Expression::ComputedMemberExpression(m) => {
                self.computed_member_write_is_forbidden(m, rhs_is_forged_assertion_str)
            }
            Expression::Identifier(id) => self.ident_write_is_forbidden(id),
            _ => false,
        }
    }

    pub(super) fn simple_assignment_target_is_forbidden(
        &self,
        target: &oxc_ast::ast::SimpleAssignmentTarget<'_>,
        rhs_is_forged_assertion_str: bool,
    ) -> bool {
        match target {
            oxc_ast::ast::SimpleAssignmentTarget::StaticMemberExpression(m) => {
                self.static_member_write_is_forbidden(m, rhs_is_forged_assertion_str)
            }
            oxc_ast::ast::SimpleAssignmentTarget::ComputedMemberExpression(m) => {
                self.computed_member_write_is_forbidden(m, rhs_is_forged_assertion_str)
            }
            oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                self.ident_write_is_forbidden(id)
            }
            oxc_ast::ast::SimpleAssignmentTarget::TSAsExpression(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            oxc_ast::ast::SimpleAssignmentTarget::TSSatisfiesExpression(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            oxc_ast::ast::SimpleAssignmentTarget::TSNonNullExpression(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            oxc_ast::ast::SimpleAssignmentTarget::TSTypeAssertion(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            _ => false,
        }
    }

    pub(super) fn maybe_default_assignment_target_is_forbidden(
        &self,
        target: &oxc_ast::ast::AssignmentTargetMaybeDefault<'_>,
        rhs_is_forged_assertion_str: bool,
    ) -> bool {
        match target {
            oxc_ast::ast::AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(d) => {
                let init_forged = self.expr_contains_forged_assertion_str(&d.init, 0);
                self.assignment_target_is_forbidden(
                    &d.binding,
                    rhs_is_forged_assertion_str || init_forged,
                )
            }
            other => other.as_assignment_target().is_some_and(|at| {
                self.assignment_target_is_forbidden(at, rhs_is_forged_assertion_str)
            }),
        }
    }

    pub(super) fn assignment_target_is_forbidden(
        &self,
        left: &AssignmentTarget<'_>,
        rhs_is_forged_assertion_str: bool,
    ) -> bool {
        match left {
            AssignmentTarget::StaticMemberExpression(m) => {
                self.static_member_write_is_forbidden(m, rhs_is_forged_assertion_str)
            }
            AssignmentTarget::ComputedMemberExpression(m) => {
                self.computed_member_write_is_forbidden(m, rhs_is_forged_assertion_str)
            }
            AssignmentTarget::AssignmentTargetIdentifier(id) => self.ident_write_is_forbidden(id),
            AssignmentTarget::TSAsExpression(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            AssignmentTarget::TSSatisfiesExpression(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            AssignmentTarget::TSNonNullExpression(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            AssignmentTarget::TSTypeAssertion(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            AssignmentTarget::ObjectAssignmentTarget(obj) => {
                for prop in &obj.properties {
                    match prop {
                        oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(
                            p,
                        ) => {
                            if self.ident_write_is_forbidden(&p.binding) {
                                return true;
                            }
                        }
                        oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyProperty(
                            p,
                        ) => {
                            if self.maybe_default_assignment_target_is_forbidden(
                                &p.binding,
                                rhs_is_forged_assertion_str,
                            ) {
                                return true;
                            }
                        }
                    }
                }
                obj.rest.as_ref().is_some_and(|r| {
                    self.assignment_target_is_forbidden(&r.target, rhs_is_forged_assertion_str)
                })
            }
            AssignmentTarget::ArrayAssignmentTarget(arr) => {
                arr.elements
                    .iter()
                    .filter_map(|e| e.as_assignment_target_maybe_default())
                    .any(|el| {
                        self.maybe_default_assignment_target_is_forbidden(
                            el,
                            rhs_is_forged_assertion_str,
                        )
                    })
                    || arr.rest.as_ref().is_some_and(|r| {
                        self.assignment_target_is_forbidden(&r.target, rhs_is_forged_assertion_str)
                    })
            }
            _ => false,
        }
    }

    pub(super) fn assignment_is_forbidden(
        &self,
        left: &AssignmentTarget<'_>,
        right: &Expression<'_>,
        _op: AssignmentOperator,
    ) -> bool {
        let rhs_is_forged_assertion_str = self.expr_contains_forged_assertion_str(right, 0);
        // Allow idiomatic `this.name = 'MyAppError'` inside an `Error` subclass when the RHS is
        // a plain, non-forged static string literal.
        if !rhs_is_forged_assertion_str
            && let AssignmentTarget::StaticMemberExpression(m) = left
            && m.property.name.as_str() == "name"
            && let Expression::ThisExpression(te) = unwrap_ts_and_parens(&m.object)
            && self.span_is_inside_error_subclass(te.span)
            && matches!(static_string_literal(right, self.source), Some((_, false)))
        {
            return false;
        }
        self.assignment_target_is_forbidden(left, rhs_is_forged_assertion_str)
    }

    pub(super) fn delete_is_forbidden(&self, arg: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(arg) {
            Expression::StaticMemberExpression(m) => {
                let prop = m.property.name.as_str();
                matches!(
                    prop,
                    "stack"
                        | "stacks"
                        | "showDiff"
                        | "matcherResult"
                        | "expect"
                        | "assert"
                        | "chai"
                ) || self.member_chain_writes_protected_or_prototype(&m.object, Some(prop))
            }
            Expression::ComputedMemberExpression(m) => {
                self.member_chain_writes_protected_or_prototype(&m.object, None)
            }
            _ => false,
        }
    }

    pub(super) fn member_chain_writes_protected_or_prototype(
        &self,
        root_obj: &Expression<'_>,
        final_prop: Option<&str>,
    ) -> bool {
        let mut cur = unwrap_ts_and_parens(root_obj);
        let mut saw_computed = false;
        let mut intermediate_props: Vec<&str> = Vec::new();
        loop {
            match cur {
                Expression::Identifier(id) => {
                    let name = id.name.as_str();
                    if is_protected_js_binding_name(name) {
                        return true;
                    }
                    if is_global_object_name(name) && self.ref_symbol(id).is_none() {
                        if self.is_candidate || saw_computed {
                            return true;
                        }
                        let Some(fp) = final_prop else {
                            return true;
                        };
                        if is_protected_js_global_stub_target(fp)
                            || is_dangerous_computed_key(fp)
                            || is_dangerous_global_chain_member(fp)
                            || self.stubbed_globals.contains(fp)
                        {
                            return true;
                        }
                        if intermediate_props.iter().any(|p| {
                            is_protected_js_global_stub_target(p)
                                || is_dangerous_computed_key(p)
                                || is_dangerous_global_chain_member(p)
                                || self.stubbed_globals.contains(*p)
                        }) {
                            return true;
                        }
                        return false;
                    }
                    if (is_vitest_test_registrar_name(name)
                        || name == self.profile.runner_helper_name()
                        || matches!(name, "describe" | "suite"))
                        && self.ref_symbol(id).is_none()
                    {
                        return true;
                    }
                    if let Some(sym) = self.ref_symbol(id)
                        && (self.imported_assertion_symbols.contains(&sym)
                            || self.vi_symbols.contains(&sym)
                            || self.trusted_test_registrar_symbols.contains(&sym)
                            || self.trusted_suite_registrar_symbols.contains(&sym)
                            || self.trusted_lifecycle_symbols.contains(&sym)
                            || self.vitest_namespace_symbols.contains(&sym)
                            || self.error_local_symbols.contains(&sym)
                            || self.tainted_dom_symbols.contains(&sym))
                    {
                        return true;
                    }
                    return false;
                }
                Expression::ThisExpression(te) if self.span_is_inside_error_subclass(te.span) => {
                    let Some(fp) = final_prop else {
                        return true;
                    };
                    return matches!(
                        fp,
                        "stack"
                            | "stacks"
                            | "showDiff"
                            | "matcherResult"
                            | "code"
                            | "actual"
                            | "expected"
                            | "operator"
                            | "expect"
                            | "assert"
                            | "chai"
                    ) || (self.is_candidate && fp == "name");
                }
                Expression::StaticMemberExpression(m) => {
                    let prop = m.property.name.as_str();
                    if prop == "prototype" {
                        return true;
                    }
                    intermediate_props.push(prop);
                    cur = unwrap_ts_and_parens(&m.object);
                }
                Expression::ComputedMemberExpression(m) => {
                    saw_computed = true;
                    cur = unwrap_ts_and_parens(&m.object);
                }
                _ => return false,
            }
        }
    }

    pub(super) fn class_member_forges_error(
        &self,
        member_node_id: NodeId,
        key: &PropertyKey<'_>,
        computed: bool,
        value: Option<&Expression<'_>>,
    ) -> bool {
        if computed && let Some(expr) = key.as_expression() {
            if self.is_candidate {
                if !self.candidate_computed_key_is_safe(expr) {
                    return true;
                }
            } else if let Some((k, _)) = static_string_literal(expr, self.source) {
                if is_dangerous_computed_key(&k) {
                    return true;
                }
            } else if expr_is_string_concat_or_interp(expr) {
                return true;
            }
        }
        if let Some(val) = value
            && let Some((s, _)) = static_string_literal(val, self.source)
            && matches!(
                s.as_str(),
                "AssertionError" | "ChaiAssertionError" | "JestAssertionError" | "ERR_ASSERTION"
            )
        {
            return true;
        }
        if let Some(k) = static_property_key_name(key, self.source) {
            if matches!(k.as_str(), "stacks" | "showDiff" | "matcherResult") {
                return true;
            }
            if k == "stack"
                && (self.is_candidate || self.enclosing_class_looks_like_error(member_node_id))
            {
                return true;
            }
        }
        false
    }

    pub(super) fn enclosing_class_looks_like_error(&self, member_node_id: NodeId) -> bool {
        let Some(class) = self
            .nodes
            .ancestors(member_node_id)
            .find_map(|n| match n.kind() {
                AstKind::Class(c) => Some(c),
                _ => None,
            })
        else {
            return false;
        };
        if let Some(heritage) = &class.heritage
            && matches!(
                unwrap_ts_and_parens(&heritage.expression),
                Expression::Identifier(id) if is_error_ctor_name(id.name.as_str())
            )
        {
            return true;
        }
        for el in &class.body.body {
            let key_opt = match el {
                oxc_ast::ast::ClassElement::PropertyDefinition(p) if !p.declare => Some(&p.key),
                oxc_ast::ast::ClassElement::MethodDefinition(m) => Some(&m.key),
                oxc_ast::ast::ClassElement::AccessorProperty(a) => Some(&a.key),
                _ => None,
            };
            if let Some(k) = key_opt.and_then(|k| static_property_key_name(k, self.source))
                && matches!(
                    k.as_str(),
                    "name" | "code" | "message" | "actual" | "expected" | "operator"
                )
            {
                return true;
            }
        }
        false
    }

    pub(super) fn function_returns_forged_assertion_str(
        &self,
        func: &oxc_ast::ast::Function<'_>,
    ) -> bool {
        let Some(body) = &func.body else {
            return false;
        };
        let span = body.span;
        for (nid, node) in self.nodes.iter_enumerated() {
            let ns = node.span();
            if ns.start < span.start || ns.end > span.end || self.is_in_erased_ts_context(nid) {
                continue;
            }
            if let AstKind::ReturnStatement(ret) = node.kind()
                && let Some(arg) = &ret.argument
                && let Some((s, _)) = static_string_literal(arg, self.source)
                && matches!(
                    s.as_str(),
                    "AssertionError"
                        | "ChaiAssertionError"
                        | "JestAssertionError"
                        | "ERR_ASSERTION"
                )
            {
                return true;
            }
        }
        false
    }

    pub(super) fn jsx_opening_element_forges_error(
        &self,
        opening_node_id: NodeId,
        el: &oxc_ast::ast::JSXOpeningElement<'_>,
    ) -> bool {
        let mut has_stack = false;
        let mut has_error_sibling = false;

        for attr_item in &el.attributes {
            let oxc_ast::ast::JSXAttributeItem::Attribute(attr) = attr_item else {
                continue;
            };
            let key = match &attr.name {
                oxc_ast::ast::JSXAttributeName::Identifier(id) => id.name.as_str(),
                oxc_ast::ast::JSXAttributeName::NamespacedName(ns) => {
                    if matches!(
                        ns.namespace.name.as_str(),
                        "__proto__" | "constructor" | "prototype"
                    ) {
                        return true;
                    }
                    ns.name.name.as_str()
                }
            };
            if matches!(
                key,
                "stacks" | "showDiff" | "matcherResult" | "__proto__" | "constructor" | "prototype"
            ) {
                return true;
            }
            if key == "stack" {
                has_stack = true;
            }
            if matches!(
                key,
                "name" | "code" | "message" | "actual" | "expected" | "operator"
            ) {
                has_error_sibling = true;
            }

            if let Some(val) = &attr.value {
                match val {
                    oxc_ast::ast::JSXAttributeValue::StringLiteral(s) => {
                        let Some(raw) = s.value.as_str() else {
                            return true;
                        };
                        let decoded = decode_jsx_numeric_entities(raw);
                        if matches!(
                            decoded.as_str(),
                            "AssertionError"
                                | "ChaiAssertionError"
                                | "JestAssertionError"
                                | "ERR_ASSERTION"
                        ) {
                            return true;
                        }
                    }
                    oxc_ast::ast::JSXAttributeValue::ExpressionContainer(ec) => {
                        if let Some(expr) = ec.expression.as_expression()
                            && let Some((s, _)) = static_string_literal(expr, self.source)
                            && matches!(
                                s.as_str(),
                                "AssertionError"
                                    | "ChaiAssertionError"
                                    | "JestAssertionError"
                                    | "ERR_ASSERTION"
                            )
                        {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
        }

        if has_stack {
            if self.is_candidate || has_error_sibling {
                return true;
            }
            let jsx_el_id = self.nodes.parent_id(opening_node_id);
            if jsx_el_id != opening_node_id
                && matches!(
                    self.nodes.parent_kind(jsx_el_id),
                    AstKind::ThrowStatement(_)
                )
            {
                return true;
            }
        }
        false
    }

    pub(super) fn has_dangerous_jsx_pragma(&self) -> bool {
        for comment in self.comments {
            let start = comment.span.start as usize;
            let end = comment.span.end as usize;
            let Some(mut rest) = self.source.get(start..end) else {
                continue;
            };
            while let Some((_, after)) = rest.split_once("@jsx") {
                let (tag, tail) = if let Some(t) = after.strip_prefix("ImportSource") {
                    ("jsxImportSource", t)
                } else if let Some(t) = after.strip_prefix("Frag") {
                    ("jsxFrag", t)
                } else if let Some(t) = after.strip_prefix("Runtime") {
                    ("jsxRuntime", t)
                } else {
                    ("jsx", after)
                };
                // Only treat as pragma when followed by whitespace (not an identifier like `@jsxHelper`).
                if let Some(first_ch) = tail.chars().next()
                    && first_ch.is_ascii_whitespace()
                {
                    let arg = tail
                        .trim_start()
                        .split(|c: char| c.is_ascii_whitespace() || c == '*' || c == '/')
                        .next()
                        .unwrap_or("");
                    if !arg.is_empty() {
                        if tag == "jsxImportSource" {
                            if is_dangerous_js_loader_module(arg)
                                || self.profile.is_trusted_assertion_module(arg)
                                || self.profile.is_assertion_module_subpath_or_query(arg)
                            {
                                return true;
                            }
                        } else if tag == "jsx" || tag == "jsxFrag" {
                            for seg in arg.split('.') {
                                if is_protected_js_binding_name(seg)
                                    || is_global_object_name(seg)
                                    || is_dangerous_global_chain_member(seg)
                                    || is_dangerous_computed_key(seg)
                                    || matches!(
                                        seg,
                                        "eval"
                                            | "Function"
                                            | "AsyncFunction"
                                            | "GeneratorFunction"
                                            | "AsyncGeneratorFunction"
                                            | "process"
                                            | "vi"
                                            | "jest"
                                            | "Proxy"
                                    )
                                {
                                    return true;
                                }
                            }
                        }
                    }
                }
                rest = after;
            }
        }
        false
    }

    pub(super) fn object_literal_forges_error(
        &self,
        obj_node_id: NodeId,
        obj: &oxc_ast::ast::ObjectExpression<'_>,
    ) -> bool {
        let mut has_stack = false;
        let mut has_error_sibling = false;

        for prop in &obj.properties {
            let key = match prop {
                ObjectPropertyKind::ObjectProperty(p) => &p.key,
                ObjectPropertyKind::MethodProperty(mp) => &mp.key,
                ObjectPropertyKind::SpreadProperty(_) => continue,
            };
            if key.is_computed()
                && let Some(expr) = key.as_expression()
            {
                if self.is_candidate {
                    if !self.candidate_computed_key_is_safe(expr) {
                        return true;
                    }
                } else if let Some((k, _)) = static_string_literal(expr, self.source) {
                    if is_dangerous_computed_key(&k) {
                        return true;
                    }
                } else if expr_is_string_concat_or_interp(expr) {
                    return true;
                }
            }
            if let ObjectPropertyKind::MethodProperty(mp) = prop
                && matches!(mp.kind, oxc_ast::ast::ObjectMethodKind::Get)
                && self.function_returns_forged_assertion_str(&mp.value)
            {
                return true;
            }
            if let Some(key_name) = static_property_key_name(key, self.source) {
                if matches!(
                    key_name.as_str(),
                    "stacks" | "showDiff" | "matcherResult" | "__proto__"
                ) {
                    return true;
                }
                if key_name == "stack" {
                    has_stack = true;
                }
                if matches!(
                    key_name.as_str(),
                    "name" | "code" | "message" | "actual" | "expected" | "operator"
                ) {
                    has_error_sibling = true;
                }
            }
            // Reject `{ name: 'AssertionError' }` / `{ code: 'ERR_ASSERTION' }` everywhere
            if let ObjectPropertyKind::ObjectProperty(p) = prop
                && let Some((val, _)) = static_string_literal(&p.value, self.source)
                && matches!(
                    val.as_str(),
                    "AssertionError"
                        | "ChaiAssertionError"
                        | "JestAssertionError"
                        | "ERR_ASSERTION"
                )
            {
                return true;
            }
        }

        if has_stack {
            if self.is_candidate || has_error_sibling {
                return true;
            }
            if matches!(
                self.nodes.parent_kind(obj_node_id),
                AstKind::ThrowStatement(_)
            ) {
                return true;
            }
        }
        false
    }

    fn call_violates_context_or_lifecycle_confinement(
        &self,
        call_node_id: NodeId,
        call: &CallExpression<'_>,
        callee: &Expression<'_>,
    ) -> bool {
        if !(self.is_candidate || self.uses_asymmetric_protected_ctor) {
            return false;
        }
        if call.arguments.iter().any(|arg| {
            arg.as_expression()
                .is_some_and(|e| self.expr_carries_test_context(e, 0))
        }) && (self.uses_asymmetric_protected_ctor
            || !self.call_is_wrapper_forwarding_context(call_node_id, call))
        {
            return true;
        }
        let is_lifecycle_hook = match callee {
            Expression::Identifier(id) => match self.ref_symbol(id) {
                Some(sym) => self.trusted_lifecycle_symbols.contains(&sym),
                None => self
                    .profile
                    .lifecycle_hook_names()
                    .contains(&id.name.as_str()),
            },
            Expression::StaticMemberExpression(m) => self
                .profile
                .lifecycle_hook_names()
                .contains(&m.property.name.as_str()),
            _ => false,
        };
        is_lifecycle_hook
            && call
                .arguments
                .first()
                .and_then(|a| a.as_expression())
                .is_some_and(|cb| !self.after_hook_callback_is_zero_param(cb))
    }

    fn ident_call_is_forbidden(
        &self,
        call_node_id: NodeId,
        call: &CallExpression<'_>,
        id: &oxc_ast::ast::IdentifierReference<'_>,
    ) -> bool {
        let name = id.name.as_str();
        if matches!(name, "eval" | "Function") {
            return true;
        }
        if self.is_candidate
            && self
                .ref_symbol(id)
                .is_some_and(|sym| self.promise_reject_symbols.contains(&sym))
            && call
                .arguments
                .first()
                .and_then(|a| a.as_expression())
                .is_some_and(|e| !self.expr_is_safe_candidate_throw_payload(e, 0))
        {
            return true;
        }
        if self.is_candidate && CANDIDATE_FORBIDDEN_VI_METHODS.contains(&name) {
            return true;
        }
        if name == "require" && !self.trusted_require_call_nodes.contains(&call_node_id) {
            if call.arguments.len() != 1 {
                return true;
            }
            let Some(arg) = call.arguments.first().and_then(|a| a.as_expression()) else {
                return true;
            };
            let Some((spec, escaped)) = static_string_literal(arg, self.source) else {
                return true;
            };
            if escaped
                || self.profile.is_assertion_module_subpath_or_query(&spec)
                || is_dangerous_js_loader_module(&spec)
                || (self.is_candidate && is_candidate_process_spawn_module(&spec))
            {
                return true;
            }
            if self.is_candidate
                && is_node_process_module(&spec)
                && !self.is_direct_static_member_object(call_node_id)
                && !self.is_simple_var_decl_init(call_node_id)
            {
                return true;
            }
            if self.profile.is_trusted_assertion_module(&spec) {
                if !self.is_candidate {
                    let root_kind = if matches!(
                        spec.as_str(),
                        "node:assert" | "node:assert/strict" | "assert" | "assert/strict"
                    ) {
                        "assert"
                    } else {
                        "chai"
                    };
                    if self.assertion_reference_is_safe(call_node_id, root_kind) {
                        return false;
                    }
                }
                return true;
            }
        }
        false
    }

    fn object_reflection_call_is_forbidden(
        &self,
        call: &CallExpression<'_>,
        obj: &Expression<'_>,
        method: &str,
    ) -> bool {
        if matches!(
            method,
            "defineProperty"
                | "defineProperties"
                | "getOwnPropertyDescriptor"
                | "getOwnPropertyDescriptors"
        ) {
            if self.is_candidate {
                return true;
            }
            if let Some(target) = call.arguments.first().and_then(|a| a.as_expression())
                && self.expr_touches_protected_or_global(target)
            {
                return true;
            }
            if matches!(method, "defineProperty" | "getOwnPropertyDescriptor") {
                let Some(prop_arg) = call.arguments.get(1).and_then(|a| a.as_expression()) else {
                    return true;
                };
                match static_string_literal(prop_arg, self.source) {
                    Some((k, false)) if !is_dangerous_computed_key(&k) => {}
                    _ => return true,
                }
            } else if self.call_args_mention_forged_error_or_protected(call) {
                return true;
            }
        }
        if matches!(
            method,
            "values"
                | "entries"
                | "keys"
                | "getOwnPropertyNames"
                | "getOwnPropertySymbols"
                | "getOwnPropertyDescriptors"
                | "create"
        ) && matches!(obj, Expression::Identifier(id) if id.name.as_str() == "Object")
            && call
                .arguments
                .first()
                .and_then(|a| a.as_expression())
                .is_some_and(|target| {
                    self.expr_touches_protected_or_global(target)
                        || (self.uses_asymmetric_protected_ctor
                            && (self.expr_is_error_instance_or_local(target)
                                || self.expr_is_test_context(target)))
                })
        {
            return true;
        }
        if method == "assign"
            && matches!(obj, Expression::Identifier(id) if id.name.as_str() == "Object")
        {
            if let Some(target) = call.arguments.first().and_then(|a| a.as_expression()) {
                if self.expr_touches_protected_or_global(target) {
                    return true;
                }
                if self.expr_is_error_instance_or_local(target)
                    && (self.is_candidate
                        || !self.object_assign_sources_are_strictly_safe_literals(call))
                {
                    return true;
                }
            }
            if self.call_args_mention_forged_error_or_protected(call) {
                return true;
            }
        }
        false
    }

    fn reflect_member_call_is_forbidden(
        &self,
        call: &CallExpression<'_>,
        obj: &Expression<'_>,
        method: &str,
    ) -> bool {
        let is_reflect_recv = matches!(obj, Expression::Identifier(id) if id.name.as_str() == "Reflect")
            || (self.aliased_reflect
                && matches!(method, "set" | "get" | "defineProperty" | "deleteProperty"));
        if !is_reflect_recv {
            return false;
        }
        if self.is_candidate {
            return true;
        }
        if matches!(method, "set" | "defineProperty" | "deleteProperty") {
            let Some(prop_arg) = call.arguments.get(1).and_then(|a| a.as_expression()) else {
                return true;
            };
            match static_string_literal(prop_arg, self.source) {
                Some((k, false)) if !is_dangerous_computed_key(&k) => {}
                _ => return true,
            }
            if call
                .arguments
                .first()
                .and_then(|a| a.as_expression())
                .is_some_and(|target| self.expr_touches_protected_or_global(target))
            {
                return true;
            }
        }
        method == "get"
            && call
                .arguments
                .first()
                .and_then(|a| a.as_expression())
                .is_some_and(|target| self.expr_touches_protected_or_global(target))
    }

    fn member_call_is_forbidden(
        &self,
        call: &CallExpression<'_>,
        member: &oxc_ast::ast::StaticMemberExpression<'_>,
    ) -> bool {
        let method = member.property.name.as_str();
        let obj = unwrap_ts_and_parens(&member.object);

        if self.is_candidate && CANDIDATE_FORBIDDEN_VI_METHODS.contains(&method) {
            return true;
        }
        if self.is_candidate
            && self.expr_is_process_object(obj, 0)
            && !matches!(
                method,
                "cwd"
                    | "uptime"
                    | "hrtime"
                    | "memoryUsage"
                    | "cpuUsage"
                    | "resourceUsage"
                    | "umask"
                    | "getuid"
                    | "geteuid"
                    | "getgid"
                    | "getegid"
                    | "getgroups"
                    | "hasUncaughtExceptionCaptureCallback"
                    | "getMaxListeners"
                    | "listenerCount"
                    | "eventNames"
                    | "nextTick"
            )
        {
            return true;
        }
        if self.object_reflection_call_is_forbidden(call, obj, method) {
            return true;
        }
        if self.is_candidate
            && ((method == "reject" && self.expr_is_promise_or_resolvers(obj))
                || matches!(method, "mockRejectedValue" | "mockRejectedValueOnce"))
            && call
                .arguments
                .first()
                .and_then(|a| a.as_expression())
                .is_some_and(|e| !self.expr_is_safe_candidate_throw_payload(e, 0))
        {
            return true;
        }
        if self.reflect_member_call_is_forbidden(call, obj, method) {
            return true;
        }
        method == "addEventListener"
            && self.is_unresolved_global_object(obj)
            && call
                .arguments
                .get(1)
                .and_then(|a| a.as_expression())
                .is_some_and(|cb| {
                    matches!(unwrap_ts_and_parens(cb), Expression::FunctionExpression(_))
                })
    }

    pub(super) fn call_is_forbidden(
        &self,
        call_node_id: NodeId,
        call: &CallExpression<'_>,
    ) -> bool {
        let callee = unwrap_ts_and_parens(&call.callee);

        if self.call_violates_context_or_lifecycle_confinement(call_node_id, call, callee) {
            return true;
        }
        if self.is_candidate
            && self
                .fold_candidate_static_call_string(call, 0)
                .as_deref()
                .is_some_and(is_forbidden_candidate_string_key)
        {
            return true;
        }
        match callee {
            Expression::Identifier(id) => self.ident_call_is_forbidden(call_node_id, call, id),
            Expression::StaticMemberExpression(member) => {
                self.member_call_is_forbidden(call, member)
            }
            _ => false,
        }
    }

    pub(super) fn call_args_mention_forged_error_or_protected(
        &self,
        call: &CallExpression<'_>,
    ) -> bool {
        let span = call.span;
        for (nid, node) in self.nodes.iter_enumerated() {
            let ns = node.span();
            if ns.start < span.start || ns.end > span.end || self.is_in_erased_ts_context(nid) {
                continue;
            }
            match node.kind() {
                AstKind::IdentifierReference(id) => {
                    if self.is_candidate && is_error_ctor_name(id.name.as_str()) {
                        return true;
                    }
                    if matches!(
                        id.name.as_str(),
                        "AssertionError"
                            | "ChaiAssertionError"
                            | "JestAssertionError"
                            | "showDiff"
                            | "stacks"
                            | "matcherResult"
                    ) {
                        return true;
                    }
                }
                AstKind::StringLiteral(s) => {
                    if matches!(
                        s.value.as_str(),
                        Some(
                            "AssertionError"
                                | "ChaiAssertionError"
                                | "JestAssertionError"
                                | "ERR_ASSERTION"
                        )
                    ) {
                        return true;
                    }
                    // Reject protected property-name strings (`stack`, `stacks`, `showDiff`, `matcherResult`, `expect`, `assert`, `chai`)
                    // when NOT used as an ordinary `ObjectProperty` value (e.g. `Object.fromEntries([['expect', fake]])`),
                    // while allowing plain config values like `Object.assign({}, { assertionLibrary: 'chai' })`.
                    if matches!(
                        s.value.as_str(),
                        Some(
                            "stack"
                                | "stacks"
                                | "showDiff"
                                | "matcherResult"
                                | "expect"
                                | "assert"
                                | "chai"
                        )
                    ) {
                        let is_ordinary_prop_value = matches!(
                            self.nodes.parent_kind(nid),
                            AstKind::ObjectProperty(op) if expr_span(unwrap_ts_and_parens(&op.value)) == s.span
                        );
                        if !is_ordinary_prop_value {
                            return true;
                        }
                    }
                }
                AstKind::ObjectProperty(p) => {
                    if let Some(k) = static_property_key_name(&p.key, self.source)
                        && matches!(
                            k.as_str(),
                            "stack"
                                | "stacks"
                                | "showDiff"
                                | "matcherResult"
                                | "expect"
                                | "assert"
                                | "chai"
                        )
                    {
                        return true;
                    }
                    if p.key.is_computed()
                        && let Some(expr) = p.key.as_expression()
                        && (self.is_candidate && !self.candidate_computed_key_is_safe(expr)
                            || expr_is_string_concat_or_interp(expr))
                    {
                        return true;
                    }
                }
                AstKind::ObjectMethodProperty(mp) => {
                    if let Some(k) = static_property_key_name(&mp.key, self.source)
                        && matches!(
                            k.as_str(),
                            "stack"
                                | "stacks"
                                | "showDiff"
                                | "matcherResult"
                                | "expect"
                                | "assert"
                                | "chai"
                        )
                    {
                        return true;
                    }
                    if mp.key.is_computed()
                        && let Some(expr) = mp.key.as_expression()
                        && (self.is_candidate && !self.candidate_computed_key_is_safe(expr)
                            || expr_is_string_concat_or_interp(expr))
                    {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    pub(super) fn span_is_inside_error_subclass(&self, span: oxc_span::Span) -> bool {
        self.error_subclass_spans
            .iter()
            .any(|s| span.start >= s.start && span.end <= s.end)
    }

    pub(super) fn has_dangerous_source_map_or_env_directive(&self) -> bool {
        if !self.is_candidate {
            return false;
        }
        if has_source_map_directive_in_text(self.source) {
            return true;
        }
        self.profile == crate::js_guard::JsGuardProfile::Jest
            && self.has_dangerous_jest_env_pragma()
    }

    fn has_dangerous_jest_env_pragma(&self) -> bool {
        for comment in self.comments {
            let start = comment.span.start as usize;
            let end = comment.span.end as usize;
            let Some(mut rest) = self.source.get(start..end) else {
                continue;
            };
            while let Some((_, after)) = rest.split_once("@jest-environment") {
                if after.starts_with("-options") {
                    return true;
                }
                if let Some(first_ch) = after.chars().next()
                    && first_ch.is_ascii_whitespace()
                {
                    let arg = after
                        .trim_start()
                        .split(|c: char| c.is_ascii_whitespace() || c == '*' || c == '/')
                        .next()
                        .unwrap_or("");
                    if !matches!(arg, "node" | "jsdom" | "happy-dom") {
                        return true;
                    }
                }
                rest = after;
            }
        }
        false
    }
}

fn has_source_map_directive_in_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    for needle in ["sourcemappingurl", "sourceurl"] {
        for (idx, _) in lower.match_indices(needle) {
            let prefix = lower.get(..idx).unwrap_or("").trim_end_matches([' ', '\t']);
            let has_pragma_sigil = prefix.ends_with('#') || prefix.ends_with('@');
            let after_start = idx.saturating_add(needle.len());
            let suffix = lower
                .get(after_start..)
                .unwrap_or("")
                .trim_start_matches([' ', '\t']);
            if has_pragma_sigil && suffix.starts_with('=') {
                return true;
            }
        }
    }
    false
}
