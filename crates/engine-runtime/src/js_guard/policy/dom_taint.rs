use oxc_ast::AstKind;
use oxc_ast::ast::{
    Argument, AssignmentTarget, CallExpression, ChainElement, Expression, ObjectPropertyKind,
    Statement, UnaryOperator,
};
use oxc_semantic::NodeId;
use oxc_span::GetSpan;

use super::PolicyCtx;
use super::constants::*;
use crate::js_guard::parse::{
    expr_span, static_string_literal, unwrap_parens, unwrap_ts_and_parens,
};
impl<'a> PolicyCtx<'a> {
    /// Returns `true` ONLY when `expr` is provably a pure non-global literal value
    /// (primitive literal, unresolved `undefined`, or plain object/array of literals).
    pub(super) fn expr_has_proven_literal_provenance(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::StringLiteral(_)
            | Expression::RegExpLiteral(_) => true,
            Expression::Identifier(id) => {
                id.name.as_str() == "undefined" && self.ref_symbol(id).is_none()
            }
            Expression::TemplateLiteral(tpl) => tpl
                .expressions
                .iter()
                .all(|e| self.expr_has_proven_literal_provenance(e)),
            Expression::UnaryExpression(u) => {
                matches!(
                    u.operator,
                    UnaryOperator::UnaryPlus
                        | UnaryOperator::UnaryNegation
                        | UnaryOperator::LogicalNot
                        | UnaryOperator::BitwiseNot
                        | UnaryOperator::Void
                        | UnaryOperator::Typeof
                ) && self.expr_has_proven_literal_provenance(&u.argument)
            }
            Expression::BinaryExpression(b) => {
                self.expr_has_proven_literal_provenance(&b.left)
                    && self.expr_has_proven_literal_provenance(&b.right)
            }
            Expression::ArrayExpression(arr) => arr.elements.iter().all(|el| match el {
                oxc_ast::ast::ArrayExpressionElement::Elision(_) => true,
                oxc_ast::ast::ArrayExpressionElement::SpreadElement(_) => false,
                other => other
                    .as_expression()
                    .is_some_and(|e| self.expr_has_proven_literal_provenance(e)),
            }),
            Expression::ObjectExpression(obj) => obj.properties.iter().all(|prop| match prop {
                ObjectPropertyKind::SpreadProperty(_) | ObjectPropertyKind::MethodProperty(_) => {
                    false
                }
                ObjectPropertyKind::ObjectProperty(p) => {
                    !p.key.is_computed() && self.expr_has_proven_literal_provenance(&p.value)
                }
            }),
            Expression::CallExpression(call) if !call.optional => {
                self.call_has_proven_sfc_literal_provenance(call)
            }
            _ => false,
        }
    }

    fn first_arg_has_proven_literal_provenance(&self, call: &CallExpression<'_>) -> bool {
        call.arguments.len() == 1
            && call
                .arguments
                .first()
                .and_then(|a| a.as_expression())
                .is_some_and(|e| self.expr_has_proven_literal_provenance(e))
    }

    fn optional_single_arg_has_proven_literal_provenance(&self, call: &CallExpression<'_>) -> bool {
        call.arguments.is_empty() || self.first_arg_has_proven_literal_provenance(call)
    }

    /// Recognizes Svelte 5 compiler-provided value runes (`$state`, `$state.raw`, `$state.snapshot`,
    /// `$derived`, `$derived.by`, `$bindable`, `$props.id`) and Vue 3 `ref`/`shallowRef` imported
    /// from `vue`/`@vue/reactivity` ONLY in non-candidate Svelte/Vue contexts when initialized with
    /// proven literal provenance (or empty `undefined`).
    pub(super) fn call_has_proven_sfc_literal_provenance(&self, call: &CallExpression<'_>) -> bool {
        if self.allow_svelte_runes {
            match unwrap_parens(&call.callee) {
                Expression::Identifier(id) if self.ref_symbol(id).is_none() => {
                    match id.name.as_str() {
                        "$state" | "$bindable" => {
                            return self.optional_single_arg_has_proven_literal_provenance(call);
                        }
                        "$derived" => {
                            return self.first_arg_has_proven_literal_provenance(call);
                        }
                        _ => {}
                    }
                }
                Expression::StaticMemberExpression(m) if !m.optional => {
                    if let Expression::Identifier(obj) = unwrap_parens(&m.object)
                        && self.ref_symbol(obj).is_none()
                    {
                        match (obj.name.as_str(), m.property.name.as_str()) {
                            ("$state", "raw") => {
                                return self
                                    .optional_single_arg_has_proven_literal_provenance(call);
                            }
                            ("$state", "snapshot") => {
                                return self.first_arg_has_proven_literal_provenance(call);
                            }
                            ("$props", "id") => {
                                return call.arguments.is_empty();
                            }
                            ("$derived", "by") => {
                                return call.arguments.len() == 1
                                    && call
                                        .arguments
                                        .first()
                                        .and_then(|a| a.as_expression())
                                        .is_some_and(|e| {
                                            if let Expression::ArrowFunctionExpression(arrow) =
                                                unwrap_ts_and_parens(e)
                                                && !arrow.r#async
                                                && arrow.params.items.is_empty()
                                                && arrow.params.rest.is_none()
                                            {
                                                if let Some(body_expr) = arrow.body.as_expression()
                                                {
                                                    return self
                                                        .expr_has_proven_literal_provenance(
                                                            body_expr,
                                                        );
                                                }
                                                if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(
                                                    body,
                                                ) = &arrow.body
                                                    && body.statements.len() == 1
                                                    && let Some(Statement::ReturnStatement(ret)) =
                                                        body.statements.first()
                                                    && let Some(arg) = &ret.argument
                                                {
                                                    return self
                                                        .expr_has_proven_literal_provenance(arg);
                                                }
                                            }
                                            false
                                        });
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        if self.allow_vue_macros {
            let is_vue_ref_call = match unwrap_parens(&call.callee) {
                Expression::Identifier(id) => self
                    .ref_symbol(id)
                    .is_some_and(|s| self.vue_ref_symbols.contains(&s)),
                Expression::StaticMemberExpression(m) if !m.optional => {
                    matches!(m.property.name.as_str(), "ref" | "shallowRef")
                        && matches!(
                            unwrap_parens(&m.object),
                            Expression::Identifier(obj)
                                if self
                                    .ref_symbol(obj)
                                    .is_some_and(|s| self.vue_namespace_symbols.contains(&s))
                        )
                }
                _ => false,
            };
            if is_vue_ref_call {
                return self.optional_single_arg_has_proven_literal_provenance(call);
            }
        }
        false
    }

    /// Recognizes Svelte 5 `$props()` and Vue 3 `<script setup>` `defineProps(...)` /
    /// `withDefaults(defineProps(...), ...)` / `defineModel(...)` initializers so local
    /// DOM-shadowing props (`let { window } = $props()`) are classified as `tainted_dom_symbols`
    /// (allowed for template rendering & confined reads, rejected on any mutation or escape).
    pub(super) fn is_sfc_prop_or_model_macro_init(&self, init: &Expression<'_>) -> bool {
        let Expression::CallExpression(call) = unwrap_ts_and_parens(init) else {
            return false;
        };
        if call.optional {
            return false;
        }
        let Expression::Identifier(callee) = unwrap_parens(&call.callee) else {
            return false;
        };
        if self.ref_symbol(callee).is_some() {
            return false;
        }
        if self.allow_svelte_runes && callee.name.as_str() == "$props" && call.arguments.is_empty()
        {
            return true;
        }
        if self.allow_vue_macros {
            match callee.name.as_str() {
                "defineProps" | "defineModel" => return true,
                "withDefaults" => {
                    return call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .is_some_and(|first| {
                            matches!(
                                unwrap_ts_and_parens(first),
                                Expression::CallExpression(inner)
                                    if !inner.optional
                                        && matches!(
                                            unwrap_parens(&inner.callee),
                                            Expression::Identifier(id)
                                                if id.name.as_str() == "defineProps"
                                                    && self.ref_symbol(id).is_none()
                                        )
                            )
                        });
                }
                _ => {}
            }
        }
        false
    }

    // -----------------------------------------------------------------------
    // Pass 2: Fixpoint taint closure for derived aliases of local DOM params
    // -----------------------------------------------------------------------
    pub(super) fn compute_dom_taint_closure(&mut self) {
        if self.tainted_dom_symbols.is_empty() {
            return;
        }
        loop {
            let mut added = false;
            for (node_id, node) in self.nodes.iter_enumerated() {
                if self.is_in_erased_ts_context(node_id) {
                    continue;
                }
                match node.kind() {
                    AstKind::VariableDeclarator(vd) => {
                        let Some(init) = &vd.init else {
                            continue;
                        };
                        if self.expr_references_tainted_dom(init)
                            && !self.expr_is_pure_scalar_result(init)
                        {
                            collect_binding_symbols(&vd.id, &mut |sym, _| {
                                if self.tainted_dom_symbols.insert(sym) {
                                    added = true;
                                }
                            });
                        }
                    }
                    AstKind::AssignmentPattern(ap) => {
                        if self.expr_references_tainted_dom(&ap.right)
                            && !self.expr_is_pure_scalar_result(&ap.right)
                        {
                            collect_binding_symbols(&ap.left, &mut |sym, _| {
                                if self.tainted_dom_symbols.insert(sym) {
                                    added = true;
                                }
                            });
                        }
                    }
                    AstKind::AssignmentExpression(assign) => {
                        if self.expr_references_tainted_dom(&assign.right)
                            && !self.expr_is_pure_scalar_result(&assign.right)
                            && let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left
                            && let Some(sym) = self.ref_symbol(id)
                            && self.tainted_dom_symbols.insert(sym)
                        {
                            added = true;
                        }
                    }
                    _ => {}
                }
            }
            if !added {
                break;
            }
        }
    }

    pub(super) fn expr_references_tainted_dom(&self, expr: &Expression<'_>) -> bool {
        match expr {
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|sym| self.tainted_dom_symbols.contains(&sym)),
            Expression::ParenthesizedExpression(p) => {
                self.expr_references_tainted_dom(&p.expression)
            }
            Expression::TSAsExpression(e) => self.expr_references_tainted_dom(&e.expression),
            Expression::TSSatisfiesExpression(e) => self.expr_references_tainted_dom(&e.expression),
            Expression::TSTypeAssertion(e) => self.expr_references_tainted_dom(&e.expression),
            Expression::TSNonNullExpression(e) => self.expr_references_tainted_dom(&e.expression),
            Expression::TSInstantiationExpression(e) => {
                self.expr_references_tainted_dom(&e.expression)
            }
            Expression::StaticMemberExpression(m) => self.expr_references_tainted_dom(&m.object),
            Expression::ComputedMemberExpression(m) => {
                self.expr_references_tainted_dom(&m.object)
                    || self.expr_references_tainted_dom(&m.expression)
            }
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::StaticMemberExpression(m) => {
                    self.expr_references_tainted_dom(&m.object)
                }
                ChainElement::ComputedMemberExpression(m) => {
                    self.expr_references_tainted_dom(&m.object)
                        || self.expr_references_tainted_dom(&m.expression)
                }
                ChainElement::CallExpression(call) => {
                    self.expr_references_tainted_dom(&call.callee)
                        || call
                            .arguments
                            .iter()
                            .any(|a| self.arg_references_tainted_dom(a))
                }
                ChainElement::TSNonNullExpression(e) => {
                    self.expr_references_tainted_dom(&e.expression)
                }
                ChainElement::PrivateFieldExpression(m) => {
                    self.expr_references_tainted_dom(&m.object)
                }
            },
            Expression::CallExpression(call) => {
                self.expr_references_tainted_dom(&call.callee)
                    || call
                        .arguments
                        .iter()
                        .any(|a| self.arg_references_tainted_dom(a))
            }
            Expression::BinaryExpression(b) => {
                self.expr_references_tainted_dom(&b.left)
                    || self.expr_references_tainted_dom(&b.right)
            }
            Expression::LogicalExpression(l) => {
                self.expr_references_tainted_dom(&l.left)
                    || self.expr_references_tainted_dom(&l.right)
            }
            Expression::ConditionalExpression(c) => {
                self.expr_references_tainted_dom(&c.test)
                    || self.expr_references_tainted_dom(&c.consequent)
                    || self.expr_references_tainted_dom(&c.alternate)
            }
            Expression::UnaryExpression(u) => self.expr_references_tainted_dom(&u.argument),
            Expression::AssignmentExpression(a) => self.expr_references_tainted_dom(&a.right),
            Expression::AwaitExpression(a) => self.expr_references_tainted_dom(&a.argument),
            Expression::SequenceExpression(s) => s
                .expressions
                .iter()
                .any(|e| self.expr_references_tainted_dom(e)),
            Expression::ArrayExpression(arr) => arr.elements.iter().any(|el| {
                el.as_expression()
                    .is_some_and(|e| self.expr_references_tainted_dom(e))
            }),
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| match p {
                ObjectPropertyKind::ObjectProperty(op) => {
                    self.expr_references_tainted_dom(&op.value)
                }
                ObjectPropertyKind::MethodProperty(_) => false,
                ObjectPropertyKind::SpreadProperty(sp) => {
                    self.expr_references_tainted_dom(&sp.argument)
                }
            }),
            _ => false,
        }
    }

    pub(super) fn arg_references_tainted_dom(&self, arg: &Argument<'_>) -> bool {
        match arg {
            Argument::SpreadElement(sp) => self.expr_references_tainted_dom(&sp.argument),
            other => other
                .as_expression()
                .is_some_and(|e| self.expr_references_tainted_dom(e)),
        }
    }

    /// Returns `true` when `expr` is guaranteed to evaluate to a scalar primitive
    /// (number/boolean/string) without leaking any tainted object reference.
    pub(super) fn expr_is_pure_scalar_result(&self, expr: &Expression<'_>) -> bool {
        match unwrap_parens(expr) {
            Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::StringLiteral(_) => true,
            Expression::BinaryExpression(_) => true,
            Expression::UnaryExpression(u) => matches!(
                u.operator,
                UnaryOperator::UnaryPlus
                    | UnaryOperator::UnaryNegation
                    | UnaryOperator::LogicalNot
                    | UnaryOperator::BitwiseNot
                    | UnaryOperator::Typeof
                    | UnaryOperator::Void
            ),
            Expression::ConditionalExpression(c) => {
                // Only pure scalar if BOTH branches are pure scalars (blocks `d === null ? g : g`)
                self.expr_is_pure_scalar_result(&c.consequent)
                    && self.expr_is_pure_scalar_result(&c.alternate)
            }
            Expression::LogicalExpression(l) => {
                // Only pure scalar if BOTH sides are pure scalars (blocks `d !== null && g`)
                self.expr_is_pure_scalar_result(&l.left)
                    && self.expr_is_pure_scalar_result(&l.right)
            }
            Expression::CallExpression(call) => self.call_returns_guaranteed_scalar(call),
            _ => false,
        }
    }

    pub(super) fn call_returns_guaranteed_scalar(&self, call: &CallExpression<'_>) -> bool {
        match unwrap_parens(&call.callee) {
            Expression::StaticMemberExpression(member) => {
                // `Math.max(...)`, `Math.min(...)`, `Date.parse(...)` (unshadowed global)
                if let Expression::Identifier(obj) = unwrap_parens(&member.object)
                    && self.ref_symbol(obj).is_none()
                    && matches!(obj.name.as_str(), "Math" | "Number" | "Date")
                {
                    return true;
                }
                // Pure value methods (`s.getTime()`, `p.startsWith(prefix)`, etc.)
                SAFE_PURE_VALUE_METHODS.contains(&member.property.name.as_str())
            }
            Expression::Identifier(id) => {
                self.ref_symbol(id).is_none()
                    && matches!(
                        id.name.as_str(),
                        "Number"
                            | "String"
                            | "Boolean"
                            | "parseInt"
                            | "parseFloat"
                            | "isNaN"
                            | "isFinite"
                    )
            }
            _ => false,
        }
    }
    pub(super) fn stub_const_reference_is_safe(&self, ref_node_id: NodeId) -> bool {
        let p = self.nodes.parent_id(ref_node_id);
        match self.nodes.kind(p) {
            // 1. Direct argument to validated `vi.stubGlobal('...', f)` or `vi.mocked(f)`
            AstKind::CallExpression(call) => {
                if self.validated_vi_call_nodes.contains(&p) {
                    return true;
                }
                // 2. Trusted `expect(f).toHaveBeenCalled()`
                self.is_trusted_expect_call_with_arg(p, call, ref_node_id)
            }
            // 3. `f.mockResolvedValue(...)` / `f.mockClear()` / `f.mockName('lit')` in discarded statement,
            //    OR `expect(f.mock.calls[.length]).toBe(...)`
            AstKind::StaticMemberExpression(m)
                if expr_span(&m.object) == self.nodes.kind(ref_node_id).span() =>
            {
                let prop = m.property.name.as_str();
                if prop == "mock" {
                    return self.vi_mocked_dot_mock_is_inside_trusted_expect(p);
                }
                if SAFE_MOCK_CONFIG_METHODS.contains(&prop) {
                    let gp = self.nodes.parent_id(p);
                    if let AstKind::CallExpression(cfg_call) = self.nodes.kind(gp)
                        && expr_span(&cfg_call.callee) == self.nodes.kind(p).span()
                    {
                        return self.mock_config_call_is_safe_for_global(prop, cfg_call)
                            && self.call_is_unescaped_statement(gp);
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn tainted_dom_declarator_is_confined(
        &self,
        decl_node_id: NodeId,
        vd: &oxc_ast::ast::VariableDeclarator<'_>,
        cur_span: oxc_span::Span,
    ) -> bool {
        if !vd.init.as_ref().is_some_and(|e| expr_span(e) == cur_span) {
            return false;
        }
        for anc_k in self.nodes.ancestor_kinds(decl_node_id) {
            match anc_k {
                AstKind::ExportDeclaration(_)
                | AstKind::ExportNamedDeclaration(_)
                | AstKind::ExportDefaultDeclaration(_) => return false,
                AstKind::Function(_)
                | AstKind::ArrowFunctionExpression(_)
                | AstKind::BlockStatement(_) => break,
                _ => {}
            }
        }
        true
    }

    fn tainted_dom_assignment_is_confined(
        &self,
        assign_node_id: NodeId,
        a: &oxc_ast::ast::AssignmentExpression<'_>,
        cur_span: oxc_span::Span,
        stepped_member: bool,
        saw_ts_cast: bool,
    ) -> bool {
        if !matches!(
            self.nodes.parent_kind(assign_node_id),
            AstKind::ExpressionStatement(_)
        ) {
            return false;
        }
        if !stepped_member
            && !saw_ts_cast
            && a.operator == oxc_ast::ast::AssignmentOperator::Assign
            && expr_span(&a.right) != cur_span
        {
            return true;
        }
        expr_span(&a.right) == cur_span
            && matches!(
                &a.left,
                AssignmentTarget::AssignmentTargetIdentifier(lhs)
                    if self
                        .ref_symbol(lhs)
                        .is_some_and(|s| self.tainted_dom_symbols.contains(&s))
            )
    }

    pub(super) fn tainted_dom_reference_is_confined(&self, ref_node_id: NodeId) -> bool {
        let mut cur = ref_node_id;
        let mut stepped_member = false;
        let mut saw_ts_cast = false;

        loop {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return false;
            }
            let cur_span = self.nodes.kind(cur).span();
            match self.nodes.kind(p) {
                AstKind::ParenthesizedExpression(_) | AstKind::ChainExpression(_) => cur = p,
                AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSTypeAssertion(_)
                | AstKind::TSNonNullExpression(_) => {
                    saw_ts_cast = true;
                    cur = p;
                }
                AstKind::TSInstantiationExpression(_) | AstKind::ComputedMemberExpression(_) => {
                    return false;
                }
                AstKind::StaticMemberExpression(m) if expr_span(&m.object) == cur_span => {
                    let prop = m.property.name.as_str();
                    if is_dangerous_global_chain_member(prop) {
                        return false;
                    }
                    let gp = self.nodes.parent_id(p);
                    if let AstKind::CallExpression(call) = self.nodes.kind(gp)
                        && expr_span(&call.callee) == self.nodes.kind(p).span()
                    {
                        return SAFE_PURE_VALUE_METHODS.contains(&prop)
                            && !self.vi_chain_has_dangerous_continuation(gp, false);
                    }
                    if stepped_member {
                        return self.ancestor_consumes_as_pure_scalar(p);
                    }
                    stepped_member = true;
                    cur = p;
                }
                AstKind::BinaryExpression(_)
                | AstKind::UpdateExpression(_)
                | AstKind::IfStatement(_)
                | AstKind::WhileStatement(_)
                | AstKind::DoWhileStatement(_) => return true,
                AstKind::UnaryExpression(u) => {
                    return matches!(
                        u.operator,
                        UnaryOperator::UnaryPlus
                            | UnaryOperator::UnaryNegation
                            | UnaryOperator::LogicalNot
                            | UnaryOperator::BitwiseNot
                            | UnaryOperator::Typeof
                            | UnaryOperator::Void
                    );
                }
                AstKind::VariableDeclarator(vd) => {
                    return self.tainted_dom_declarator_is_confined(p, vd, cur_span);
                }
                AstKind::AssignmentPattern(ap) => return expr_span(&ap.right) == cur_span,
                AstKind::AssignmentTargetPropertyIdentifier(prop)
                    if !stepped_member
                        && !saw_ts_cast
                        && prop.init.as_ref().is_none_or(|e| expr_span(e) != cur_span) =>
                {
                    cur = p;
                }
                AstKind::AssignmentTargetPropertyProperty(_)
                | AstKind::ObjectAssignmentTarget(_)
                | AstKind::ArrayAssignmentTarget(_)
                | AstKind::AssignmentTargetRest(_)
                    if !stepped_member && !saw_ts_cast =>
                {
                    cur = p;
                }
                AstKind::AssignmentTargetWithDefault(d)
                    if !stepped_member && !saw_ts_cast && expr_span(&d.init) != cur_span =>
                {
                    cur = p;
                }
                AstKind::AssignmentExpression(a) => {
                    return self.tainted_dom_assignment_is_confined(
                        p,
                        a,
                        cur_span,
                        stepped_member,
                        saw_ts_cast,
                    );
                }
                AstKind::CallExpression(call) => {
                    return expr_span(&call.callee) != cur_span
                        && (self.call_returns_guaranteed_scalar(call)
                            || self.is_trusted_expect_call_with_arg(p, call, cur));
                }
                AstKind::LogicalExpression(_) => return self.ancestor_is_boolean_condition(p),
                AstKind::ConditionalExpression(c) => {
                    return expr_span(&c.test) == cur_span
                        && self.expr_is_pure_scalar_result(&c.consequent)
                        && self.expr_is_pure_scalar_result(&c.alternate);
                }
                _ => return false,
            }
        }
    }

    pub(super) fn ancestor_consumes_as_pure_scalar(&self, node_id: NodeId) -> bool {
        let p = self.nodes.parent_id(node_id);
        match self.nodes.kind(p) {
            AstKind::BinaryExpression(_) => true,
            AstKind::UnaryExpression(u) => matches!(
                u.operator,
                UnaryOperator::UnaryPlus
                    | UnaryOperator::UnaryNegation
                    | UnaryOperator::LogicalNot
                    | UnaryOperator::BitwiseNot
                    | UnaryOperator::Typeof
            ),
            AstKind::CallExpression(call) => {
                expr_span(&call.callee) != self.nodes.kind(node_id).span()
                    && self.call_returns_guaranteed_scalar(call)
            }
            _ => false,
        }
    }

    pub(super) fn ancestor_is_boolean_condition(&self, node_id: NodeId) -> bool {
        let mut cur = node_id;
        loop {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return false;
            }
            match self.nodes.kind(p) {
                AstKind::ParenthesizedExpression(_) | AstKind::LogicalExpression(_) => cur = p,
                AstKind::IfStatement(_)
                | AstKind::WhileStatement(_)
                | AstKind::DoWhileStatement(_) => {
                    return true;
                }
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
                    return true;
                }
                _ => return false,
            }
        }
    }

    // -----------------------------------------------------------------------
    // Cross-file checks: stubbed globals & global spies
    // -----------------------------------------------------------------------
    pub(super) fn violates_stubbed_global(&self, stub_name: &str, is_candidate: bool) -> bool {
        for (node_id, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(node_id) {
                continue;
            }
            match node.kind() {
                // `globalThis['<stub>']` / `window?.['<stub>']`
                AstKind::ComputedMemberExpression(m) => {
                    if self.is_unresolved_global_object(&m.object)
                        && let Some((k, _)) = static_string_literal(&m.expression, self.source)
                        && k == stub_name
                    {
                        return true;
                    }
                }
                // `globalThis.<stub>` / `window.<stub>`
                AstKind::StaticMemberExpression(m) if m.property.name.as_str() == stub_name => {
                    if self.is_unresolved_global_object(&m.object)
                        && !self.stubbed_global_expr_use_is_safe(node_id, is_candidate)
                    {
                        return true;
                    }
                }
                // Unresolved bare `<stub>` reference (skip locally shadowed variables of same name!)
                AstKind::IdentifierReference(id)
                    if id.name.as_str() == stub_name
                        && self.ref_symbol(id).is_none()
                        && !self.stubbed_global_expr_use_is_safe(node_id, is_candidate) =>
                {
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    /// For a stubbed global `<name>` (or `globalThis.<name>`):
    /// - ONLY allowed: `typeof <name>`, direct call `<name>(...)` without dangerous continuation,
    ///   standalone trusted `expect(<name>).<matcher>(...)`, or (in non-candidate files only)
    ///   discarded, argument-validated mock cleanup/config calls (`fetch.mockClear()`,
    ///   `fetch.mockReset()`, `fetch.mockResolvedValue({ ok: true })`).
    /// - Rejects: `const box = globalThis.box`, `safeText.split('')`, `const g = fetch.mockClear()`,
    ///   `fetch.mockReturnThis()`, `const g = fetch.getMockName()`, `fn(fetch)`, and candidate mutations!
    pub(super) fn stubbed_global_expr_use_is_safe(
        &self,
        expr_node_id: NodeId,
        is_candidate: bool,
    ) -> bool {
        let mut cur = expr_node_id;
        loop {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return false;
            }
            match self.nodes.kind(p) {
                AstKind::ChainExpression(_) => cur = p,
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof => return true,
                AstKind::StaticMemberExpression(m) if !is_candidate => {
                    if expr_span(unwrap_parens(&m.object)) != self.nodes.kind(cur).span() {
                        return false;
                    }
                    let prop = m.property.name.as_str();
                    let gp = self.nodes.parent_id(p);
                    if gp != p
                        && let AstKind::CallExpression(cfg_call) = self.nodes.kind(gp)
                        && expr_span(unwrap_parens(&cfg_call.callee)) == m.span
                        && self.mock_config_call_is_safe_for_global(prop, cfg_call)
                    {
                        return self.call_is_unescaped_statement(gp);
                    }
                    return false;
                }
                AstKind::CallExpression(call) => {
                    // Direct call `<name>(...)` (e.g. `fetch(url)`)
                    if expr_span(&call.callee) == self.nodes.kind(cur).span() {
                        return !self.vi_chain_has_dangerous_continuation(p, false);
                    }
                    // Trusted `expect(<name>).<matcher>(...)`
                    return self.is_trusted_expect_call_with_arg(p, call, cur);
                }
                _ => return false,
            }
        }
    }

    pub(super) fn leaks_global_spy(&self, prop_name: &str) -> bool {
        for (node_id, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(node_id) {
                continue;
            }
            match node.kind() {
                AstKind::ComputedMemberExpression(m) => {
                    if self.is_unresolved_global_object(&m.object)
                        && let Some((k, _)) = static_string_literal(&m.expression, self.source)
                        && k == prop_name
                    {
                        return true;
                    }
                }
                AstKind::StaticMemberExpression(m) if m.property.name.as_str() == prop_name => {
                    if self.is_unresolved_global_object(&m.object)
                        && !self.global_spy_expr_use_is_safe(node_id)
                    {
                        return true;
                    }
                }
                AstKind::IdentifierReference(id)
                    if id.name.as_str() == prop_name
                        && self.ref_symbol(id).is_none()
                        && !self.global_spy_expr_use_is_safe(node_id) =>
                {
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    /// Permits ONLY `typeof <prop>`, direct calls `<prop>(...)` / `window.<prop>(...)` without
    /// dangerous continuations, and standalone trusted `expect(<prop>).<matcher>(...)`.
    /// Rejects `const { mock: m } = structuredClone`, `setTimeout.mock.contexts[0]`,
    /// `const e = expect(structuredClone)`, `vi.mocked(setTimeout).mockReturnThis()`, etc.!
    pub(super) fn global_spy_expr_use_is_safe(&self, expr_node_id: NodeId) -> bool {
        let mut cur = expr_node_id;
        loop {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return false;
            }
            match self.nodes.kind(p) {
                AstKind::ChainExpression(_) => cur = p,
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof => return true,
                AstKind::CallExpression(call) => {
                    if expr_span(&call.callee) == self.nodes.kind(cur).span() {
                        return !self.vi_chain_has_dangerous_continuation(p, false);
                    }
                    // Allow `vi.mocked(<prop>)` ONLY when already validated by Pass 3 (which blocks `mockReturnThis`)!
                    if self.validated_vi_call_nodes.contains(&p) {
                        return true;
                    }
                    return self.is_trusted_expect_call_with_arg(p, call, cur);
                }
                _ => return false,
            }
        }
    }
}
