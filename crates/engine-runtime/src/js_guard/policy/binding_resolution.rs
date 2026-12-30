use std::collections::HashSet;

use oxc_ast::AstKind;
use oxc_ast::ast::{
    AssignmentTarget, BindingPattern, Expression, MethodDefinitionKind, ObjectPropertyKind,
    Statement, UnaryOperator,
};
use oxc_semantic::{NodeId, SymbolId};
use oxc_span::GetSpan;

use super::PolicyCtx;
use super::constants::*;
use crate::js_guard::parse::{expr_span, static_string_literal, unwrap_ts_and_parens};
impl<'a> PolicyCtx<'a> {
    pub(super) fn expr_resolves_to_callable(&self, expr: &'a Expression<'a>) -> bool {
        self.expr_resolves_to_callable_inner(expr, 0)
    }

    pub(super) fn expr_resolves_to_callable_inner(
        &self,
        expr: &'a Expression<'a>,
        depth: usize,
    ) -> bool {
        if depth > 8 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => true,
            Expression::ConditionalExpression(c) => {
                self.expr_resolves_to_callable_inner(&c.consequent, depth + 1)
                    || self.expr_resolves_to_callable_inner(&c.alternate, depth + 1)
            }
            Expression::LogicalExpression(l) => {
                self.expr_resolves_to_callable_inner(&l.left, depth + 1)
                    || self.expr_resolves_to_callable_inner(&l.right, depth + 1)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .is_some_and(|e| self.expr_resolves_to_callable_inner(e, depth + 1)),
            Expression::CallExpression(call) => {
                if let Some(target) = Self::callee_bind_target(&call.callee, self.source) {
                    return self.expr_resolves_to_callable_inner(target, depth + 1);
                }
                if let Some(forwarded) = self.wrapper_forwarded_param_indices(&call.callee)
                    && forwarded.into_iter().any(|idx| {
                        call.arguments
                            .get(idx)
                            .and_then(|a| a.as_expression())
                            .is_some_and(|arg| self.expr_resolves_to_callable_inner(arg, depth + 1))
                    })
                {
                    return true;
                }
                self.callee_expr_returns_callable(&call.callee, depth + 1)
            }
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => {
                self.resolve_unmutated_class_static_method(expr).is_some()
                    || self
                        .resolve_local_member_init(expr, 0)
                        .is_some_and(|val| self.expr_resolves_to_callable_inner(val, depth + 1))
            }
            Expression::Identifier(id) => self.ref_symbol(id).is_some_and(|sym| {
                let decl = self.scoping.symbol_declaration(sym);
                match self.nodes.kind(decl) {
                    AstKind::Function(_) => true,
                    AstKind::VariableDeclarator(vd) => vd.init.as_ref().is_some_and(|init| {
                        self.resolve_binding_init_method(&vd.id, init, sym)
                            .is_some()
                            || self
                                .resolve_binding_init_expr(&vd.id, init, sym)
                                .is_some_and(|e| self.expr_resolves_to_callable_inner(e, depth + 1))
                    }),
                    _ => false,
                }
            }),
            _ => false,
        }
    }

    pub(super) fn callee_expr_returns_callable(
        &self,
        callee: &'a Expression<'a>,
        depth: usize,
    ) -> bool {
        if depth > 8 {
            return false;
        }
        match unwrap_ts_and_parens(callee) {
            Expression::FunctionExpression(f) => f
                .body
                .as_deref()
                .is_some_and(|b| self.fn_body_returns_callable(b, depth + 1)),
            Expression::ArrowFunctionExpression(a) => match &a.body {
                oxc_ast::ast::ArrowFunctionBody::FunctionBody(b) => {
                    self.fn_body_returns_callable(b, depth + 1)
                }
                _ => a
                    .body
                    .as_expression()
                    .is_some_and(|e| self.expr_resolves_to_callable_inner(e, depth + 1)),
            },
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => {
                if let Some(f) = self.resolve_unmutated_class_static_method(callee) {
                    return f
                        .body
                        .as_deref()
                        .is_some_and(|b| self.fn_body_returns_callable(b, depth + 1));
                }
                self.resolve_local_member_init(callee, 0)
                    .is_some_and(|val| self.callee_expr_returns_callable(val, depth + 1))
            }
            Expression::Identifier(id) => self.ref_symbol(id).is_some_and(|sym| {
                let decl = self.scoping.symbol_declaration(sym);
                match self.nodes.kind(decl) {
                    AstKind::Function(f) => f
                        .body
                        .as_deref()
                        .is_some_and(|b| self.fn_body_returns_callable(b, depth + 1)),
                    AstKind::VariableDeclarator(vd) => vd.init.as_ref().is_some_and(|init| {
                        if let Some(f) = self.resolve_binding_init_method(&vd.id, init, sym) {
                            return f
                                .body
                                .as_deref()
                                .is_some_and(|b| self.fn_body_returns_callable(b, depth + 1));
                        }
                        self.resolve_binding_init_expr(&vd.id, init, sym)
                            .is_some_and(|e| self.callee_expr_returns_callable(e, depth + 1))
                    }),
                    _ => false,
                }
            }),
            _ => false,
        }
    }

    pub(super) fn fn_body_returns_callable(
        &self,
        body: &'a oxc_ast::ast::FunctionBody<'a>,
        depth: usize,
    ) -> bool {
        if depth > 8 {
            return false;
        }
        body.statements
            .iter()
            .any(|stmt| self.stmt_returns_callable(stmt, depth + 1))
    }

    pub(super) fn stmt_returns_callable(&self, stmt: &'a Statement<'a>, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        match stmt {
            Statement::ReturnStatement(ret) => ret
                .argument
                .as_ref()
                .is_some_and(|arg| self.expr_resolves_to_callable_inner(arg, depth + 1)),
            Statement::BlockStatement(b) => b
                .body
                .iter()
                .any(|s| self.stmt_returns_callable(s, depth + 1)),
            Statement::IfStatement(i) => {
                self.stmt_returns_callable(&i.consequent, depth + 1)
                    || i.alternate
                        .as_ref()
                        .is_some_and(|alt| self.stmt_returns_callable(alt, depth + 1))
            }
            Statement::SwitchStatement(sw) => sw.cases.iter().any(|c| {
                c.consequent
                    .iter()
                    .any(|s| self.stmt_returns_callable(s, depth + 1))
            }),
            Statement::TryStatement(t) => {
                t.block
                    .body
                    .iter()
                    .any(|s| self.stmt_returns_callable(s, depth + 1))
                    || t.handler.as_ref().is_some_and(|h| {
                        h.body
                            .body
                            .iter()
                            .any(|s| self.stmt_returns_callable(s, depth + 1))
                    })
                    || t.finalizer.as_ref().is_some_and(|f| {
                        f.body
                            .iter()
                            .any(|s| self.stmt_returns_callable(s, depth + 1))
                    })
            }
            Statement::ForStatement(f) => self.stmt_returns_callable(&f.body, depth + 1),
            Statement::ForInStatement(f) => self.stmt_returns_callable(&f.body, depth + 1),
            Statement::ForOfStatement(f) => self.stmt_returns_callable(&f.body, depth + 1),
            Statement::WhileStatement(w) => self.stmt_returns_callable(&w.body, depth + 1),
            Statement::DoWhileStatement(d) => self.stmt_returns_callable(&d.body, depth + 1),
            Statement::LabeledStatement(l) => self.stmt_returns_callable(&l.body, depth + 1),
            _ => false,
        }
    }

    pub(super) fn callee_bind_target<'b>(
        callee: &'b Expression<'b>,
        source: &str,
    ) -> Option<&'b Expression<'b>> {
        match unwrap_ts_and_parens(callee) {
            Expression::StaticMemberExpression(m) if m.property.name.as_str() == "bind" => {
                Some(&m.object)
            }
            Expression::ComputedMemberExpression(m)
                if static_string_literal(&m.expression, source)
                    .is_some_and(|(k, _)| k == "bind") =>
            {
                Some(&m.object)
            }
            _ => None,
        }
    }

    fn collect_bind_alias_symbols(&self, sym: SymbolId) -> HashSet<SymbolId> {
        let mut alias_syms: HashSet<SymbolId> = HashSet::new();
        alias_syms.insert(sym);
        for _ in 0..8 {
            let mut changed = false;
            for node in self.nodes.iter() {
                let pair = match node.kind() {
                    AstKind::VariableDeclarator(vd) => {
                        if let Some(init) = &vd.init
                            && let BindingPattern::BindingIdentifier(lhs_id) = &vd.id
                            && let Some(lhs_sym) = lhs_id.symbol_id.get()
                            && let Expression::Identifier(rhs_id) = unwrap_ts_and_parens(init)
                            && let Some(rhs_sym) = self.ref_symbol(rhs_id)
                        {
                            Some((lhs_sym, rhs_sym))
                        } else {
                            None
                        }
                    }
                    AstKind::AssignmentExpression(assign) => {
                        if let AssignmentTarget::AssignmentTargetIdentifier(lhs_id) = &assign.left
                            && let Some(lhs_sym) = self.ref_symbol(lhs_id)
                            && let Expression::Identifier(rhs_id) =
                                unwrap_ts_and_parens(&assign.right)
                            && let Some(rhs_sym) = self.ref_symbol(rhs_id)
                        {
                            Some((lhs_sym, rhs_sym))
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some((lhs_sym, rhs_sym)) = pair {
                    if alias_syms.contains(&rhs_sym) {
                        changed |= alias_syms.insert(lhs_sym);
                    } else if alias_syms.contains(&lhs_sym) {
                        changed |= alias_syms.insert(rhs_sym);
                    }
                }
            }
            if !changed {
                break;
            }
        }
        alias_syms
    }

    fn bind_aliases_escape_to_container(&self, alias_syms: &HashSet<SymbolId>) -> bool {
        for &a_sym in alias_syms {
            for reference in self.scoping.get_resolved_references(a_sym) {
                let parent_id = self.nodes.parent_id(reference.node_id());
                let is_safe_use = match self.nodes.kind(parent_id) {
                    AstKind::StaticMemberExpression(m) => m.property.name.as_str() == "bind",
                    AstKind::ComputedMemberExpression(m) => {
                        static_string_literal(&m.expression, self.source)
                            .is_some_and(|(k, _)| k == "bind")
                    }
                    AstKind::CallExpression(call) => {
                        matches!(
                            unwrap_ts_and_parens(&call.callee),
                            Expression::Identifier(cid) if self.ref_symbol(cid) == Some(a_sym)
                        )
                    }
                    AstKind::VariableDeclarator(vd) => {
                        matches!(
                            &vd.id,
                            BindingPattern::BindingIdentifier(bid)
                                if bid.symbol_id.get().is_some_and(|s| alias_syms.contains(&s))
                        )
                    }
                    _ => false,
                };
                if !is_safe_use {
                    return true;
                }
            }
        }
        false
    }

    pub(super) fn bind_target_has_unmutated_bind(&self, target: &Expression<'_>) -> bool {
        let target_sym = match unwrap_ts_and_parens(target) {
            Expression::Identifier(id) => self.ref_symbol(id),
            _ => None,
        };
        let Some(sym) = target_sym else {
            return true;
        };
        if self
            .scoping
            .get_resolved_references(sym)
            .any(|r| r.is_write())
        {
            return false;
        }
        let alias_syms = self.collect_bind_alias_symbols(sym);
        let escaped_to_container = self.bind_aliases_escape_to_container(&alias_syms);

        for node in self.nodes.iter() {
            match node.kind() {
                AstKind::AssignmentExpression(assign) => {
                    if self.assignment_target_mutates_bind(
                        &assign.left,
                        &alias_syms,
                        escaped_to_container,
                    ) {
                        return false;
                    }
                }
                AstKind::ForInStatement(fi) => {
                    if let Some(at) = fi.left.as_assignment_target()
                        && self.assignment_target_mutates_bind(
                            at,
                            &alias_syms,
                            escaped_to_container,
                        )
                    {
                        return false;
                    }
                }
                AstKind::ForOfStatement(fo) => {
                    if let Some(at) = fo.left.as_assignment_target()
                        && self.assignment_target_mutates_bind(
                            at,
                            &alias_syms,
                            escaped_to_container,
                        )
                    {
                        return false;
                    }
                }
                AstKind::CallExpression(call) => {
                    if let Expression::StaticMemberExpression(m) =
                        unwrap_ts_and_parens(&call.callee)
                        && m.property.name.as_str() == "assign"
                        && call
                            .arguments
                            .first()
                            .and_then(|a| a.as_expression())
                            .is_some_and(|arg0| {
                                self.receiver_may_alias_bind_target(
                                    arg0,
                                    &alias_syms,
                                    escaped_to_container,
                                )
                            })
                    {
                        return false;
                    }
                }
                _ => {}
            }
        }
        true
    }

    pub(super) fn receiver_may_alias_bind_target(
        &self,
        receiver: &Expression<'_>,
        alias_syms: &HashSet<SymbolId>,
        escaped_to_container: bool,
    ) -> bool {
        match unwrap_ts_and_parens(receiver) {
            Expression::Identifier(id) => {
                self.ref_symbol(id).is_some_and(|s| alias_syms.contains(&s))
            }
            Expression::ConditionalExpression(c) => {
                self.receiver_may_alias_bind_target(&c.consequent, alias_syms, escaped_to_container)
                    || self.receiver_may_alias_bind_target(
                        &c.alternate,
                        alias_syms,
                        escaped_to_container,
                    )
            }
            Expression::LogicalExpression(l) => {
                self.receiver_may_alias_bind_target(&l.left, alias_syms, escaped_to_container)
                    || self.receiver_may_alias_bind_target(
                        &l.right,
                        alias_syms,
                        escaped_to_container,
                    )
            }
            Expression::SequenceExpression(s) => s.expressions.last().is_some_and(|last| {
                self.receiver_may_alias_bind_target(last, alias_syms, escaped_to_container)
            }),
            _ => escaped_to_container,
        }
    }

    fn computed_member_mutates_bind(
        &self,
        object: &Expression<'_>,
        prop_expr: &Expression<'_>,
        alias_syms: &HashSet<SymbolId>,
        escaped_to_container: bool,
    ) -> bool {
        if !self.receiver_may_alias_bind_target(object, alias_syms, escaped_to_container) {
            return false;
        }
        static_string_literal(prop_expr, self.source).is_none_or(|(k, _)| k == "bind")
    }

    pub(super) fn expr_target_mutates_bind(
        &self,
        expr: &Expression<'_>,
        alias_syms: &HashSet<SymbolId>,
        escaped_to_container: bool,
    ) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::StaticMemberExpression(m) => {
                m.property.name.as_str() == "bind"
                    && self.receiver_may_alias_bind_target(
                        &m.object,
                        alias_syms,
                        escaped_to_container,
                    )
            }
            Expression::ComputedMemberExpression(m) => self.computed_member_mutates_bind(
                &m.object,
                &m.expression,
                alias_syms,
                escaped_to_container,
            ),
            _ => false,
        }
    }

    pub(super) fn assignment_target_mutates_bind(
        &self,
        target: &AssignmentTarget<'_>,
        alias_syms: &HashSet<SymbolId>,
        escaped_to_container: bool,
    ) -> bool {
        match target {
            AssignmentTarget::StaticMemberExpression(m) => {
                m.property.name.as_str() == "bind"
                    && self.receiver_may_alias_bind_target(
                        &m.object,
                        alias_syms,
                        escaped_to_container,
                    )
            }
            AssignmentTarget::ComputedMemberExpression(m) => self.computed_member_mutates_bind(
                &m.object,
                &m.expression,
                alias_syms,
                escaped_to_container,
            ),
            AssignmentTarget::TSAsExpression(ts) => {
                self.expr_target_mutates_bind(&ts.expression, alias_syms, escaped_to_container)
            }
            AssignmentTarget::TSSatisfiesExpression(ts) => {
                self.expr_target_mutates_bind(&ts.expression, alias_syms, escaped_to_container)
            }
            AssignmentTarget::TSNonNullExpression(ts) => {
                self.expr_target_mutates_bind(&ts.expression, alias_syms, escaped_to_container)
            }
            AssignmentTarget::TSTypeAssertion(ts) => {
                self.expr_target_mutates_bind(&ts.expression, alias_syms, escaped_to_container)
            }
            AssignmentTarget::ArrayAssignmentTarget(arr) => {
                arr.elements
                    .iter()
                    .filter_map(|e| e.as_assignment_target_maybe_default())
                    .any(|el| {
                        let inner = match el {
                            oxc_ast::ast::AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(
                                d,
                            ) => Some(&d.binding),
                            other => other.as_assignment_target(),
                        };
                        inner.is_some_and(|at| {
                            self.assignment_target_mutates_bind(
                                at,
                                alias_syms,
                                escaped_to_container,
                            )
                        })
                    })
                    || arr.rest.as_ref().is_some_and(|r| {
                        self.assignment_target_mutates_bind(
                            &r.target,
                            alias_syms,
                            escaped_to_container,
                        )
                    })
            }
            AssignmentTarget::ObjectAssignmentTarget(obj) => {
                obj.properties.iter().any(|prop| match prop {
                    oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyProperty(p) => {
                        let inner = match &p.binding {
                            oxc_ast::ast::AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(
                                d,
                            ) => Some(&d.binding),
                            other => other.as_assignment_target(),
                        };
                        inner.is_some_and(|at| {
                            self.assignment_target_mutates_bind(
                                at,
                                alias_syms,
                                escaped_to_container,
                            )
                        })
                    }
                    oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(
                        _,
                    ) => false,
                }) || obj.rest.as_ref().is_some_and(|r| {
                    self.assignment_target_mutates_bind(&r.target, alias_syms, escaped_to_container)
                })
            }
            _ => false,
        }
    }

    fn unwrap_ancestor_wrappers_and_parent(&self, mut cur: NodeId) -> Option<(NodeId, NodeId)> {
        loop {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return None;
            }
            match self.nodes.kind(p) {
                AstKind::ParenthesizedExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSTypeAssertion(_)
                | AstKind::TSNonNullExpression(_)
                | AstKind::ChainExpression(_) => cur = p,
                _ => return Some((cur, p)),
            }
        }
    }

    fn is_member_object_of(&self, member_parent: NodeId, cur: NodeId) -> bool {
        let cur_span = self.nodes.kind(cur).span();
        match self.nodes.kind(member_parent) {
            AstKind::StaticMemberExpression(m) => expr_span(&m.object) == cur_span,
            AstKind::ComputedMemberExpression(m) => expr_span(&m.object) == cur_span,
            _ => false,
        }
    }

    pub(super) fn member_chain_is_mutated_or_escaped(&self, member_node_id: NodeId) -> bool {
        let mut cur = member_node_id;
        loop {
            let Some((inner, p)) = self.unwrap_ancestor_wrappers_and_parent(cur) else {
                return false;
            };
            cur = inner;
            if self.is_member_object_of(p, cur) {
                cur = p;
                continue;
            }
            match self.nodes.kind(p) {
                AstKind::AssignmentExpression(a) => {
                    return expr_span(&a.right) != self.nodes.kind(cur).span();
                }
                AstKind::UpdateExpression(_)
                | AstKind::AssignmentTargetPropertyIdentifier(_)
                | AstKind::AssignmentTargetPropertyProperty(_)
                | AstKind::ObjectAssignmentTarget(_)
                | AstKind::ArrayAssignmentTarget(_)
                | AstKind::AssignmentTargetRest(_) => return true,
                AstKind::AssignmentTargetWithDefault(d) => {
                    return expr_span(&d.init) != self.nodes.kind(cur).span();
                }
                AstKind::UnaryExpression(u) => {
                    return u.operator == UnaryOperator::Delete;
                }
                AstKind::ForInStatement(f) => {
                    return f
                        .left
                        .span()
                        .contains_inclusive(self.nodes.kind(cur).span());
                }
                AstKind::ForOfStatement(f) => {
                    return f
                        .left
                        .span()
                        .contains_inclusive(self.nodes.kind(cur).span());
                }
                AstKind::CallExpression(call) => {
                    if call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .is_some_and(|a0| expr_span(a0) == self.nodes.kind(cur).span())
                        && let Expression::StaticMemberExpression(cm) =
                            unwrap_ts_and_parens(&call.callee)
                        && matches!(
                            cm.property.name.as_str(),
                            "assign"
                                | "defineProperty"
                                | "defineProperties"
                                | "set"
                                | "deleteProperty"
                                | "setPrototypeOf"
                        )
                    {
                        return true;
                    }
                    return false;
                }
                _ => return false,
            }
        }
    }

    pub(super) fn local_object_symbol_is_strictly_unmutated(&self, sym: SymbolId) -> bool {
        for r in self.scoping.get_resolved_references(sym) {
            if r.is_write() {
                return false;
            }
            let Some((cur, p)) = self.unwrap_ancestor_wrappers_and_parent(r.node_id()) else {
                return false;
            };
            if self.is_member_object_of(p, cur) {
                if self.member_chain_is_mutated_or_escaped(p) {
                    return false;
                }
                continue;
            }
            if let AstKind::VariableDeclarator(vd) = self.nodes.kind(p)
                && vd
                    .init
                    .as_ref()
                    .is_some_and(|e| expr_span(e) == self.nodes.kind(cur).span())
                && matches!(
                    vd.id,
                    BindingPattern::ObjectPattern(_) | BindingPattern::ArrayPattern(_)
                )
            {
                continue;
            }
            return false;
        }
        true
    }

    pub(super) fn resolve_unmutated_object_expr(
        &self,
        expr: &'a Expression<'a>,
        depth: usize,
    ) -> Option<&'a oxc_ast::ast::ObjectExpression<'a>> {
        if depth > 4 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ObjectExpression(obj) => Some(obj.as_ref()),
            Expression::Identifier(id) => self.ref_symbol(id).and_then(|sym| {
                if !self.local_object_symbol_is_strictly_unmutated(sym) {
                    return None;
                }
                let decl = self.scoping.symbol_declaration(sym);
                match self.nodes.kind(decl) {
                    AstKind::VariableDeclarator(vd) => vd.init.as_ref().and_then(|init| {
                        self.resolve_binding_init_expr(&vd.id, init, sym)
                            .and_then(|e| self.resolve_unmutated_object_expr(e, depth + 1))
                    }),
                    _ => None,
                }
            }),
            other => self
                .resolve_local_member_init(other, depth + 1)
                .and_then(|init| self.resolve_unmutated_object_expr(init, depth + 1)),
        }
    }

    pub(super) fn resolve_unmutated_array_expr(
        &self,
        expr: &'a Expression<'a>,
        depth: usize,
    ) -> Option<&'a oxc_ast::ast::ArrayExpression<'a>> {
        if depth > 4 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ArrayExpression(arr) => Some(arr.as_ref()),
            Expression::Identifier(id) => self.ref_symbol(id).and_then(|sym| {
                if !self.local_object_symbol_is_strictly_unmutated(sym) {
                    return None;
                }
                let decl = self.scoping.symbol_declaration(sym);
                match self.nodes.kind(decl) {
                    AstKind::VariableDeclarator(vd) => vd.init.as_ref().and_then(|init| {
                        self.resolve_binding_init_expr(&vd.id, init, sym)
                            .and_then(|e| self.resolve_unmutated_array_expr(e, depth + 1))
                    }),
                    _ => None,
                }
            }),
            other => self
                .resolve_local_member_init(other, depth + 1)
                .and_then(|init| self.resolve_unmutated_array_expr(init, depth + 1)),
        }
    }

    pub(super) fn object_literal_unique_prop_init(
        &self,
        obj_expr: &'a oxc_ast::ast::ObjectExpression<'a>,
        prop_name: &str,
    ) -> Option<&'a Expression<'a>> {
        // Fail closed if the object literal contains any spread or computed property that could
        // dynamically override `prop_name`, or if `prop_name` is duplicated or non-init (method/getter/setter).
        let mut matched: Option<&'a Expression<'a>> = None;
        for p in &obj_expr.properties {
            match p {
                ObjectPropertyKind::SpreadProperty(_) => return None,
                ObjectPropertyKind::MethodProperty(mp) => {
                    if mp.key.is_computed()
                        || static_property_key_name(&mp.key, self.source).as_deref()
                            == Some(prop_name)
                    {
                        return None;
                    }
                }
                ObjectPropertyKind::ObjectProperty(prop) => {
                    if prop.key.is_computed() {
                        return None;
                    }
                    if static_property_key_name(&prop.key, self.source).as_deref()
                        == Some(prop_name)
                    {
                        if matched.is_some() {
                            return None;
                        }
                        matched = Some(&prop.value);
                    }
                }
            }
        }
        matched
    }

    pub(super) fn object_literal_unique_method(
        &self,
        obj_expr: &'a oxc_ast::ast::ObjectExpression<'a>,
        prop_name: &str,
    ) -> Option<&'a oxc_ast::ast::Function<'a>> {
        let mut matched: Option<&'a oxc_ast::ast::Function<'a>> = None;
        for p in &obj_expr.properties {
            match p {
                ObjectPropertyKind::SpreadProperty(_) => return None,
                ObjectPropertyKind::ObjectProperty(prop) => {
                    if prop.key.is_computed()
                        || static_property_key_name(&prop.key, self.source).as_deref()
                            == Some(prop_name)
                    {
                        return None;
                    }
                }
                ObjectPropertyKind::MethodProperty(mp) => {
                    if mp.key.is_computed() {
                        return None;
                    }
                    if static_property_key_name(&mp.key, self.source).as_deref() == Some(prop_name)
                    {
                        if !matches!(mp.kind, oxc_ast::ast::ObjectMethodKind::Method)
                            || matched.is_some()
                        {
                            return None;
                        }
                        matched = Some(mp.value.as_ref());
                    }
                }
            }
        }
        matched
    }

    pub(super) fn array_literal_elem_init<'b>(
        arr_expr: &'b oxc_ast::ast::ArrayExpression<'b>,
        index: usize,
    ) -> Option<&'b Expression<'b>> {
        if arr_expr
            .elements
            .iter()
            .any(|el| matches!(el, oxc_ast::ast::ArrayExpressionElement::SpreadElement(_)))
        {
            return None;
        }
        arr_expr.elements.get(index)?.as_expression()
    }

    pub(super) fn resolve_unmutated_class_static_prop(
        &self,
        obj: &'a Expression<'a>,
        prop_name: &str,
    ) -> Option<&'a Expression<'a>> {
        let Expression::Identifier(id) = unwrap_ts_and_parens(obj) else {
            return None;
        };
        let sym = self.ref_symbol(id)?;
        if !self.local_object_symbol_is_strictly_unmutated(sym) {
            return None;
        }
        let decl = self.scoping.symbol_declaration(sym);
        let AstKind::Class(class) = self.nodes.kind(decl) else {
            return None;
        };
        let mut matched: Option<&'a Expression<'a>> = None;
        for el in &class.body.body {
            match el {
                oxc_ast::ast::ClassElement::PropertyDefinition(p) if p.r#static => {
                    if p.key.is_computed() {
                        return None;
                    }
                    if static_property_key_name(&p.key, self.source).as_deref() == Some(prop_name) {
                        if matched.is_some() {
                            return None;
                        }
                        matched = p.value.as_ref();
                    }
                }
                _ => {}
            }
        }
        matched
    }

    pub(super) fn resolve_unmutated_class_static_method(
        &self,
        expr: &'a Expression<'a>,
    ) -> Option<&'a oxc_ast::ast::Function<'a>> {
        let (obj, prop_name) = match unwrap_ts_and_parens(expr) {
            Expression::StaticMemberExpression(m) => {
                (&m.object, m.property.name.as_str().to_string())
            }
            Expression::ComputedMemberExpression(m) => {
                let (k, _) = static_string_literal(&m.expression, self.source)?;
                (&m.object, k)
            }
            _ => return None,
        };
        if let Some(obj_expr) = self.resolve_unmutated_object_expr(obj, 0) {
            return self.object_literal_unique_method(obj_expr, &prop_name);
        }
        let Expression::Identifier(id) = unwrap_ts_and_parens(obj) else {
            return None;
        };
        let sym = self.ref_symbol(id)?;
        if !self.local_object_symbol_is_strictly_unmutated(sym) {
            return None;
        }
        let decl = self.scoping.symbol_declaration(sym);
        let AstKind::Class(class) = self.nodes.kind(decl) else {
            return None;
        };
        let mut matched: Option<&'a oxc_ast::ast::Function<'a>> = None;
        for el in &class.body.body {
            if let oxc_ast::ast::ClassElement::MethodDefinition(md) = el
                && md.r#static
            {
                if md.key.is_computed() {
                    return None;
                }
                if static_property_key_name(&md.key, self.source).as_deref()
                    == Some(prop_name.as_str())
                {
                    if !matches!(md.kind, MethodDefinitionKind::Method) || matched.is_some() {
                        return None;
                    }
                    matched = Some(md.value.as_ref());
                }
            }
        }
        matched
    }

    pub(super) fn resolve_local_member_init(
        &self,
        expr: &'a Expression<'a>,
        depth: usize,
    ) -> Option<&'a Expression<'a>> {
        if depth > 4 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::StaticMemberExpression(m) => {
                let prop_name = m.property.name.as_str();
                if let Some(obj_expr) = self.resolve_unmutated_object_expr(&m.object, depth + 1) {
                    return self.object_literal_unique_prop_init(obj_expr, prop_name);
                }
                self.resolve_unmutated_class_static_prop(&m.object, prop_name)
            }
            Expression::ComputedMemberExpression(m) => {
                if let Some((prop_name, _)) = static_string_literal(&m.expression, self.source) {
                    if let Some(obj_expr) = self.resolve_unmutated_object_expr(&m.object, depth + 1)
                    {
                        return self.object_literal_unique_prop_init(obj_expr, &prop_name);
                    }
                    return self.resolve_unmutated_class_static_prop(&m.object, &prop_name);
                }
                if let Expression::NumericLiteral(n) = unwrap_ts_and_parens(&m.expression)
                    && n.value.is_finite()
                    && n.value >= 0.0
                    && n.value.fract() == 0.0
                    && let Some(arr_expr) = self.resolve_unmutated_array_expr(&m.object, depth + 1)
                {
                    return Self::array_literal_elem_init(arr_expr, n.value as usize);
                }
                None
            }
            _ => None,
        }
    }

    fn resolve_in_array_pattern<T>(
        &self,
        arr_pat: &'a oxc_ast::ast::ArrayPattern<'a>,
        init: &'a Expression<'a>,
        mut resolve: impl FnMut(&'a BindingPattern<'a>, &'a Expression<'a>) -> Option<T>,
    ) -> Option<T> {
        let arr_expr = self.resolve_unmutated_array_expr(init, 0)?;
        for (idx, elem) in arr_pat.elements.iter().enumerate() {
            let Some(el_pat) = elem.as_binding_pattern() else {
                continue;
            };
            if let Some(val) = Self::array_literal_elem_init(arr_expr, idx)
                && let Some(found) = resolve(el_pat, val)
            {
                return Some(found);
            }
        }
        None
    }

    pub(super) fn resolve_binding_init_expr(
        &self,
        pat: &'a BindingPattern<'a>,
        init: &'a Expression<'a>,
        target_sym: SymbolId,
    ) -> Option<&'a Expression<'a>> {
        match pat {
            BindingPattern::BindingIdentifier(id) => {
                (id.symbol_id.get() == Some(target_sym)).then_some(init)
            }
            BindingPattern::ObjectPattern(obj_pat) => {
                let obj_expr = self.resolve_unmutated_object_expr(init, 0)?;
                for prop in &obj_pat.properties {
                    if prop.key.is_computed() {
                        continue;
                    }
                    let Some(key) = static_property_key_name(&prop.key, self.source) else {
                        continue;
                    };
                    if let Some(val) = self.object_literal_unique_prop_init(obj_expr, &key)
                        && let Some(found) =
                            self.resolve_binding_init_expr(&prop.value, val, target_sym)
                    {
                        return Some(found);
                    }
                }
                None
            }
            BindingPattern::ArrayPattern(arr_pat) => {
                self.resolve_in_array_pattern(arr_pat, init, |el_pat, val| {
                    self.resolve_binding_init_expr(el_pat, val, target_sym)
                })
            }
            BindingPattern::AssignmentPattern(_) => None,
        }
    }

    pub(super) fn resolve_binding_init_method(
        &self,
        pat: &'a BindingPattern<'a>,
        init: &'a Expression<'a>,
        target_sym: SymbolId,
    ) -> Option<&'a oxc_ast::ast::Function<'a>> {
        match pat {
            BindingPattern::BindingIdentifier(id) => (id.symbol_id.get() == Some(target_sym))
                .then(|| self.resolve_unmutated_class_static_method(init))
                .flatten(),
            BindingPattern::ObjectPattern(obj_pat) => {
                let obj_expr = self.resolve_unmutated_object_expr(init, 0)?;
                for prop in &obj_pat.properties {
                    if prop.key.is_computed() {
                        continue;
                    }
                    let Some(key) = static_property_key_name(&prop.key, self.source) else {
                        continue;
                    };
                    if let BindingPattern::BindingIdentifier(id) = &prop.value
                        && id.symbol_id.get() == Some(target_sym)
                        && let Some(func) = self.object_literal_unique_method(obj_expr, &key)
                    {
                        return Some(func);
                    }
                    if let Some(val) = self.object_literal_unique_prop_init(obj_expr, &key)
                        && let Some(found) =
                            self.resolve_binding_init_method(&prop.value, val, target_sym)
                    {
                        return Some(found);
                    }
                }
                None
            }
            BindingPattern::ArrayPattern(arr_pat) => {
                self.resolve_in_array_pattern(arr_pat, init, |el_pat, val| {
                    self.resolve_binding_init_method(el_pat, val, target_sym)
                })
            }
            BindingPattern::AssignmentPattern(_) => None,
        }
    }

    pub(super) fn expr_resolves_to_numeric_timeout(&self, expr: &'a Expression<'a>) -> bool {
        self.expr_resolves_to_numeric_timeout_inner(expr, 0)
    }

    pub(super) fn expr_resolves_to_numeric_timeout_inner(
        &self,
        expr: &'a Expression<'a>,
        depth: usize,
    ) -> bool {
        if depth > 6 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::NumericLiteral(_)
            | Expression::UnaryExpression(_)
            | Expression::BinaryExpression(_) => true,
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => self
                .resolve_local_member_init(expr, 0)
                .is_some_and(|val| self.expr_resolves_to_numeric_timeout_inner(val, depth + 1)),
            Expression::Identifier(id) => self.ref_symbol(id).is_some_and(|sym| {
                let decl = self.scoping.symbol_declaration(sym);
                matches!(
                    self.nodes.kind(decl),
                    AstKind::VariableDeclarator(vd)
                        if vd.init.as_ref().is_some_and(|init| {
                            self.resolve_binding_init_expr(&vd.id, init, sym)
                                .is_some_and(|e| {
                                    self.expr_resolves_to_numeric_timeout_inner(e, depth + 1)
                                })
                        })
                )
            }),
            _ => false,
        }
    }

    pub(super) fn expr_resolves_to_options_object(&self, expr: &'a Expression<'a>) -> bool {
        self.expr_resolves_to_options_object_inner(expr, 0)
    }

    pub(super) fn expr_resolves_to_options_object_inner(
        &self,
        expr: &'a Expression<'a>,
        depth: usize,
    ) -> bool {
        if depth > 6 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ObjectExpression(_) => true,
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => self
                .resolve_local_member_init(expr, 0)
                .is_some_and(|val| self.expr_resolves_to_options_object_inner(val, depth + 1)),
            Expression::Identifier(id) => self.ref_symbol(id).is_some_and(|sym| {
                let decl = self.scoping.symbol_declaration(sym);
                matches!(
                    self.nodes.kind(decl),
                    AstKind::VariableDeclarator(vd)
                        if vd.init.as_ref().is_some_and(|init| {
                            self.resolve_binding_init_expr(&vd.id, init, sym)
                                .is_some_and(|e| {
                                    self.expr_resolves_to_options_object_inner(e, depth + 1)
                                })
                        })
                )
            }),
            _ => false,
        }
    }

    pub(super) fn is_obviously_non_callback_arg(expr: &Expression<'_>) -> bool {
        matches!(
            unwrap_ts_and_parens(expr),
            Expression::StringLiteral(_)
                | Expression::TemplateLiteral(_)
                | Expression::NumericLiteral(_)
                | Expression::BooleanLiteral(_)
                | Expression::NullLiteral(_)
                | Expression::ObjectExpression(_)
                | Expression::ArrayExpression(_)
        )
    }

    pub(super) fn symbol_has_local_fn_or_var_decl(&self, sym: SymbolId) -> bool {
        let decl_node = self.scoping.symbol_declaration(sym);
        matches!(
            self.nodes.kind(decl_node),
            AstKind::Function(_) | AstKind::VariableDeclarator(_)
        )
    }
}
