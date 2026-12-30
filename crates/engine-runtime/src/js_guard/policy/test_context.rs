use std::collections::{HashMap, HashSet};

use oxc_ast::AstKind;
use oxc_ast::ast::{
    Argument, AssignmentTarget, BindingPattern, CallExpression, Expression, FormalParameter,
    Statement,
};
use oxc_semantic::{NodeId, SymbolId};

use super::PolicyCtx;
use super::constants::*;
use crate::js_guard::parse::{static_string_literal, unwrap_ts_and_parens};
struct ReturnedCallbackWalk<'w> {
    forwarded_params: Option<&'w HashSet<SymbolId>>,
    ctx_param_idx: usize,
    callback_fn_syms: &'w mut HashSet<(SymbolId, usize)>,
    factory_call_syms: &'w mut HashSet<(SymbolId, usize)>,
    depth: usize,
    saw_return: bool,
    all_resolved: bool,
}

impl<'a> PolicyCtx<'a> {
    fn propagate_runner_symbol_from_expr(
        &mut self,
        runner_symbols: &mut HashMap<SymbolId, TestRegistrarKind>,
        sym: SymbolId,
        expr: &Expression<'_>,
    ) -> bool {
        let mut changed = false;
        if let Some((reg_kind, is_lc)) = self.callee_test_registrar_kind(expr, runner_symbols) {
            changed |= insert_runner_symbol(runner_symbols, sym, reg_kind);
            if is_lc {
                changed |= self.trusted_lifecycle_symbols.insert(sym);
            }
        } else if let Some(ext_kind) = self.expr_test_runner_extension_kind(expr, runner_symbols) {
            changed |= insert_runner_symbol(runner_symbols, sym, ext_kind);
        }
        if self.expr_is_failure_hook_ref(expr) {
            changed |= self.trusted_failure_hook_symbols.insert(sym);
            changed |= self.trusted_lifecycle_symbols.insert(sym);
            changed |=
                insert_runner_symbol(runner_symbols, sym, TestRegistrarKind::DirectContextParam0);
        }
        changed
    }

    fn collect_runner_symbols(&mut self) -> HashMap<SymbolId, TestRegistrarKind> {
        let mut runner_symbols: HashMap<SymbolId, TestRegistrarKind> = self
            .trusted_test_registrar_symbols
            .iter()
            .map(|&s| (s, TestRegistrarKind::DirectContextParam0))
            .collect();
        loop {
            let mut changed = false;
            for node in self.nodes.iter() {
                match node.kind() {
                    AstKind::VariableDeclarator(vd) => {
                        let Some(init) = &vd.init else {
                            continue;
                        };
                        if let BindingPattern::BindingIdentifier(id) = &vd.id
                            && let Some(sym) = id.symbol_id.get()
                        {
                            changed |= self.propagate_runner_symbol_from_expr(
                                &mut runner_symbols,
                                sym,
                                init,
                            );
                        } else if let BindingPattern::ObjectPattern(obj) = &vd.id
                            && let Expression::Identifier(ns_id) = unwrap_ts_and_parens(init)
                            && self
                                .ref_symbol(ns_id)
                                .is_some_and(|s| self.vitest_namespace_symbols.contains(&s))
                        {
                            for prop in &obj.properties {
                                if let Some(key) = static_property_key_name(&prop.key, self.source)
                                    && let BindingPattern::BindingIdentifier(bid) = &prop.value
                                    && let Some(sym) = bid.symbol_id.get()
                                {
                                    if is_vitest_test_registrar_name(&key) {
                                        changed |= insert_runner_symbol(
                                            &mut runner_symbols,
                                            sym,
                                            TestRegistrarKind::DirectContextParam0,
                                        );
                                    }
                                    if self.profile.lifecycle_hook_names().contains(&key.as_str()) {
                                        changed |= self.trusted_lifecycle_symbols.insert(sym);
                                    }
                                    if matches!(key.as_str(), "onTestFailed" | "onTestFinished") {
                                        changed |= self.trusted_failure_hook_symbols.insert(sym);
                                    }
                                }
                            }
                        }
                    }
                    AstKind::AssignmentExpression(assign) => {
                        if let AssignmentTarget::AssignmentTargetIdentifier(lhs_id) = &assign.left
                            && let Some(sym) = self.ref_symbol(lhs_id)
                        {
                            changed |= self.propagate_runner_symbol_from_expr(
                                &mut runner_symbols,
                                sym,
                                &assign.right,
                            );
                        }
                    }
                    _ => {}
                }
            }
            if !changed {
                break;
            }
        }
        runner_symbols
    }

    fn collect_test_registrar_callbacks(
        &mut self,
        runner_symbols: &HashMap<SymbolId, TestRegistrarKind>,
    ) {
        let mut callback_fn_syms: HashSet<(SymbolId, usize)> = HashSet::new();
        let mut factory_call_syms: HashSet<(SymbolId, usize)> = HashSet::new();
        for node in self.nodes.iter() {
            let AstKind::CallExpression(call) = node.kind() else {
                continue;
            };
            let Some((reg_kind, is_lifecycle_hook)) =
                self.callee_test_registrar_kind(&call.callee, runner_symbols)
            else {
                continue;
            };
            let Some(ctx_param_idx) = (match reg_kind {
                TestRegistrarKind::DirectContextParam0 => Some(0usize),
                TestRegistrarKind::ForContextParam1 => Some(1usize),
                TestRegistrarKind::EachTableOnly => None,
            }) else {
                continue;
            };
            let Some(cb_arg) = self.select_test_registrar_callback_arg(call, is_lifecycle_hook)
            else {
                continue;
            };
            if Self::is_obviously_non_callback_arg(cb_arg) {
                continue;
            }
            let resolved = self.register_callback_expr_for_context(
                cb_arg,
                ctx_param_idx,
                &mut callback_fn_syms,
                &mut factory_call_syms,
                0,
            );
            if self.is_candidate && !resolved {
                self.rejected = true;
                return;
            }
        }

        let mut processed_cb_syms: HashSet<(SymbolId, usize)> = HashSet::new();
        let mut processed_factory_syms: HashSet<(SymbolId, usize)> = HashSet::new();
        for _ in 0..8 {
            let pending_cbs: Vec<(SymbolId, usize)> = callback_fn_syms
                .iter()
                .filter(|pair| !processed_cb_syms.contains(*pair))
                .copied()
                .collect();
            let pending_factories: Vec<(SymbolId, usize)> = factory_call_syms
                .iter()
                .filter(|pair| !processed_factory_syms.contains(*pair))
                .copied()
                .collect();
            if pending_cbs.is_empty() && pending_factories.is_empty() {
                break;
            }
            for (sym, ctx_idx) in pending_cbs {
                processed_cb_syms.insert((sym, ctx_idx));
                if !self.resolve_named_callback_symbol(
                    sym,
                    ctx_idx,
                    &mut callback_fn_syms,
                    &mut factory_call_syms,
                ) && self.is_candidate
                {
                    self.rejected = true;
                    return;
                }
            }
            for (sym, ctx_idx) in pending_factories {
                processed_factory_syms.insert((sym, ctx_idx));
                if !self.resolve_factory_callback_symbol(
                    sym,
                    ctx_idx,
                    &mut callback_fn_syms,
                    &mut factory_call_syms,
                ) && self.is_candidate
                {
                    self.rejected = true;
                    return;
                }
            }
        }
    }

    pub(super) fn symbol_formal_parameters(
        &self,
        sym: SymbolId,
    ) -> Option<&'a oxc_ast::ast::FormalParameters<'a>> {
        let decl_node = self.scoping.symbol_declaration(sym);
        match self.nodes.kind(decl_node) {
            AstKind::Function(f) => Some(f.params.as_ref()),
            AstKind::VariableDeclarator(vd) => {
                vd.init
                    .as_ref()
                    .and_then(|init| match unwrap_ts_and_parens(init) {
                        Expression::ArrowFunctionExpression(a) => Some(a.params.as_ref()),
                        Expression::FunctionExpression(f) => Some(f.params.as_ref()),
                        _ => None,
                    })
            }
            _ => None,
        }
    }

    fn propagate_context_arg_to_param(
        &mut self,
        arg_expr: &Expression<'_>,
        pat: &BindingPattern<'_>,
    ) -> bool {
        if self.expr_is_test_context(arg_expr) {
            self.propagate_test_context_pattern(pat)
        } else if self.expr_carries_test_context(arg_expr, 0) {
            let mut changed = false;
            collect_binding_symbols(pat, &mut |sym, _| {
                changed |= self.test_context_container_symbols.insert(sym);
            });
            changed
        } else {
            false
        }
    }

    fn propagate_test_context_call(&mut self, call: &CallExpression<'_>) -> bool {
        let mut changed = false;
        if let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&call.callee)
            && call.arguments.iter().any(|arg| {
                arg.as_expression()
                    .is_some_and(|e| self.expr_carries_test_context(e, 0))
            })
            && let Some(root_sym) = self.expr_root_ident_symbol(&m.object)
        {
            changed |= self.test_context_container_symbols.insert(root_sym);
        }
        if let Expression::Identifier(callee_id) = unwrap_ts_and_parens(&call.callee)
            && let Some(callee_sym) = self.ref_symbol(callee_id)
            && let Some(fp) = self.symbol_formal_parameters(callee_sym)
        {
            for (idx, arg) in call.arguments.iter().enumerate() {
                if let Some(arg_expr) = arg.as_expression()
                    && let Some(param) = fp.items.get(idx)
                {
                    changed |= self.propagate_context_arg_to_param(arg_expr, &param.pattern);
                }
            }
        }
        changed
    }

    fn propagate_test_context_tagged_template(
        &mut self,
        tt: &oxc_ast::ast::TaggedTemplateExpression<'_>,
    ) -> bool {
        let mut changed = false;
        if let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&tt.tag)
            && tt
                .quasi
                .expressions
                .iter()
                .any(|e| self.expr_carries_test_context(e, 0))
            && let Some(root_sym) = self.expr_root_ident_symbol(&m.object)
        {
            changed |= self.test_context_container_symbols.insert(root_sym);
        }
        if let Expression::Identifier(tag_id) = unwrap_ts_and_parens(&tt.tag)
            && let Some(tag_sym) = self.ref_symbol(tag_id)
            && let Some(fp) = self.symbol_formal_parameters(tag_sym)
        {
            for (idx, sub) in tt.quasi.expressions.iter().enumerate() {
                if let Some(param) = fp.items.get(idx + 1) {
                    changed |= self.propagate_context_arg_to_param(sub, &param.pattern);
                } else if let Some(rest) = &fp.rest
                    && self.expr_carries_test_context(sub, 0)
                {
                    collect_binding_symbols(&rest.rest.argument, &mut |sym, _| {
                        changed |= self.test_context_container_symbols.insert(sym);
                    });
                }
            }
        }
        changed
    }

    fn propagate_test_context_and_expect_aliases(&mut self) {
        for _ in 0..8 {
            let mut changed = false;
            for node in self.nodes.iter() {
                match node.kind() {
                    AstKind::VariableDeclarator(vd) => {
                        let Some(init) = &vd.init else {
                            continue;
                        };
                        if self.expr_is_test_context(init) {
                            changed |= self.propagate_test_context_pattern(&vd.id);
                        } else if self.expr_carries_test_context(init, 0) {
                            match &vd.id {
                                BindingPattern::BindingIdentifier(id) => {
                                    if let Some(sym) = id.symbol_id.get() {
                                        changed |= self.test_context_container_symbols.insert(sym);
                                    }
                                }
                                _ => {
                                    collect_binding_symbols(&vd.id, &mut |sym, _| {
                                        changed |= self.test_context_symbols.insert(sym);
                                    });
                                }
                            }
                        } else if self.expr_is_expect_like(init) {
                            collect_binding_symbols(&vd.id, &mut |sym, _| {
                                changed |= self.expect_alias_symbols.insert(sym);
                            });
                        }
                    }
                    AstKind::AssignmentExpression(assign) => match &assign.left {
                        AssignmentTarget::AssignmentTargetIdentifier(lhs_id) => {
                            if let Some(sym) = self.ref_symbol(lhs_id) {
                                if self.expr_is_test_context(&assign.right) {
                                    changed |= self.test_context_symbols.insert(sym);
                                } else if self.expr_carries_test_context(&assign.right, 0) {
                                    changed |= self.test_context_container_symbols.insert(sym);
                                } else if self.expr_is_expect_like(&assign.right) {
                                    changed |= self.expect_alias_symbols.insert(sym);
                                }
                            }
                        }
                        AssignmentTarget::StaticMemberExpression(m) => {
                            if self.expr_carries_test_context(&assign.right, 0)
                                && let Some(root_sym) = self.expr_root_ident_symbol(&m.object)
                            {
                                changed |= self.test_context_container_symbols.insert(root_sym);
                            }
                        }
                        AssignmentTarget::ComputedMemberExpression(m) => {
                            if self.expr_carries_test_context(&assign.right, 0)
                                && let Some(root_sym) = self.expr_root_ident_symbol(&m.object)
                            {
                                changed |= self.test_context_container_symbols.insert(root_sym);
                            }
                        }
                        _ => {}
                    },
                    AstKind::CallExpression(call) => {
                        changed |= self.propagate_test_context_call(call);
                    }
                    AstKind::TaggedTemplateExpression(tt) => {
                        changed |= self.propagate_test_context_tagged_template(tt);
                    }
                    _ => {}
                }
            }
            if !changed {
                break;
            }
        }
    }

    pub(super) fn collect_context_expect_symbols(&mut self) {
        let runner_symbols = self.collect_runner_symbols();
        self.runner_symbols = runner_symbols.clone();

        self.collect_test_registrar_callbacks(&runner_symbols);
        if self.rejected {
            return;
        }

        for (nid, node) in self.nodes.iter_enumerated() {
            if let AstKind::BindingProperty(bp) = node.kind()
                && self.binding_property_static_key(bp).as_deref() == Some("expect")
                && self.binding_property_expect_source_may_be_real_assertion(nid, &runner_symbols)
            {
                collect_binding_symbols(&bp.value, &mut |sym, _| {
                    self.expect_alias_symbols.insert(sym);
                });
            }
        }

        self.propagate_test_context_and_expect_aliases();
    }

    pub(super) fn callee_test_registrar_kind(
        &self,
        callee: &Expression<'_>,
        runner_symbols: &HashMap<SymbolId, TestRegistrarKind>,
    ) -> Option<(TestRegistrarKind, bool)> {
        let mut cur = unwrap_ts_and_parens(callee);
        let mut saw_each = false;
        let mut saw_for = false;
        let mut saw_non_registration = false;
        let mut required_curried_calls = 0usize;
        let mut curried_calls = 0usize;
        for _ in 0..8 {
            match cur {
                Expression::Identifier(id) => {
                    let resolved = self.ref_symbol(id);
                    let base_kind = match resolved {
                        Some(sym) => *runner_symbols.get(&sym)?,
                        None => {
                            if !is_vitest_test_registrar_name(id.name.as_str()) {
                                return None;
                            }
                            TestRegistrarKind::DirectContextParam0
                        }
                    };
                    if saw_non_registration || curried_calls < required_curried_calls {
                        return None;
                    }
                    let is_lifecycle = resolved
                        .is_some_and(|s| self.trusted_lifecycle_symbols.contains(&s))
                        || self
                            .profile
                            .lifecycle_hook_names()
                            .contains(&id.name.as_str());
                    let kind = if saw_each {
                        TestRegistrarKind::EachTableOnly
                    } else if saw_for {
                        TestRegistrarKind::ForContextParam1
                    } else {
                        base_kind
                    };
                    return Some((kind, is_lifecycle));
                }
                Expression::StaticMemberExpression(m) => {
                    let prop = m.property.name.as_str();
                    if let Expression::Identifier(ns_id) = unwrap_ts_and_parens(&m.object)
                        && self
                            .ref_symbol(ns_id)
                            .is_some_and(|s| self.vitest_namespace_symbols.contains(&s))
                        && is_vitest_test_registrar_name(prop)
                    {
                        if saw_non_registration || curried_calls < required_curried_calls {
                            return None;
                        }
                        let is_lifecycle = self.profile.lifecycle_hook_names().contains(&prop);
                        let kind = if saw_each {
                            TestRegistrarKind::EachTableOnly
                        } else if saw_for {
                            TestRegistrarKind::ForContextParam1
                        } else {
                            TestRegistrarKind::DirectContextParam0
                        };
                        return Some((kind, is_lifecycle));
                    }
                    match prop {
                        "each" => saw_each = true,
                        "for" => {
                            saw_for = true;
                            required_curried_calls += 1;
                        }
                        "skipIf" | "runIf" => {
                            required_curried_calls += 1;
                        }
                        "extend" | "scoped" => saw_non_registration = true,
                        _ => {}
                    }
                    cur = unwrap_ts_and_parens(&m.object);
                }
                Expression::CallExpression(inner) => {
                    // Handles curried builders such as `test.skipIf(cond)('name', fn)`,
                    // `test.runIf(cond)('name', fn)`, `test.each([...])('name', fn)`,
                    // and `test.for([...])('name', (row, ctx) => ...)`.
                    curried_calls += 1;
                    cur = unwrap_ts_and_parens(&inner.callee);
                }
                _ => return None,
            }
        }
        None
    }

    pub(super) fn expr_test_runner_extension_kind(
        &self,
        expr: &Expression<'_>,
        runner_symbols: &HashMap<SymbolId, TestRegistrarKind>,
    ) -> Option<TestRegistrarKind> {
        let Expression::CallExpression(call) = unwrap_ts_and_parens(expr) else {
            return None;
        };
        let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&call.callee) else {
            return None;
        };
        if !matches!(m.property.name.as_str(), "extend" | "skipIf" | "runIf") {
            return None;
        }
        self.callee_test_registrar_kind(&m.object, runner_symbols)
            .map(|(k, _)| k)
    }

    pub(super) fn select_test_registrar_callback_arg<'b>(
        &self,
        call: &'b CallExpression<'b>,
        is_lifecycle_hook: bool,
    ) -> Option<&'b Expression<'b>> {
        if is_lifecycle_hook {
            return call.arguments.first().and_then(|a| a.as_expression());
        }
        match call.arguments.len() {
            0 | 1 => None,
            2 => call.arguments.get(1).and_then(|a| a.as_expression()),
            _ => {
                let arg1 = call.arguments.get(1).and_then(|a| a.as_expression());
                let arg2 = call.arguments.get(2).and_then(|a| a.as_expression());
                // Distinguish `test(name, options, body)` from `test(name, body, timeout)` using
                // both direct syntax and resolved local declarations (e.g. `const timeout = 1000;
                // function check() {} test('case', check, timeout)`).
                if let Some(a2) = arg2
                    && self.expr_resolves_to_callable(a2)
                {
                    return Some(a2);
                }
                if let Some(a1) = arg1
                    && self.expr_resolves_to_callable(a1)
                {
                    return Some(a1);
                }
                if let Some(a2) = arg2
                    && self.expr_resolves_to_numeric_timeout(a2)
                {
                    return arg1;
                }
                if let Some(a1) = arg1
                    && self.expr_resolves_to_options_object(a1)
                {
                    return arg2;
                }
                arg2.or(arg1)
            }
        }
    }
    fn register_wrapper_call_for_context(
        &mut self,
        wrapper_call: &'a CallExpression<'a>,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
        depth: usize,
    ) -> bool {
        if let Some(bind_target) = Self::callee_bind_target(&wrapper_call.callee, self.source) {
            if wrapper_call
                .arguments
                .iter()
                .any(|a| matches!(a, Argument::SpreadElement(_)))
                || !self.bind_target_has_unmutated_bind(bind_target)
            {
                return false;
            }
            let bound_arg_count = wrapper_call.arguments.len().saturating_sub(1);
            return self.register_callback_expr_for_context(
                bind_target,
                ctx_param_idx.saturating_add(bound_arg_count),
                callback_fn_syms,
                factory_call_syms,
                depth + 1,
            );
        }
        let forwarded_indices = self.wrapper_forwarded_param_indices(&wrapper_call.callee);
        for (arg_idx, warg) in wrapper_call.arguments.iter().enumerate() {
            let Some(we) = warg.as_expression() else {
                continue;
            };
            if Self::is_obviously_non_callback_arg(we) {
                continue;
            }
            let is_forwarded = forwarded_indices
                .as_ref()
                .is_some_and(|set| set.contains(&arg_idx));
            if is_forwarded || self.expr_is_wrapper_callback_arg(we) {
                let resolved = self.register_callback_expr_for_context(
                    we,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth + 1,
                );
                if is_forwarded && !resolved {
                    return false;
                }
            }
        }
        match unwrap_ts_and_parens(&wrapper_call.callee) {
            Expression::Identifier(callee_id) => {
                if let Some(sym) = self.ref_symbol(callee_id)
                    && self.symbol_has_local_fn_or_var_decl(sym)
                {
                    factory_call_syms.insert((sym, ctx_param_idx));
                    return true;
                }
                false
            }
            _ => {
                let mut visited = HashSet::new();
                self.resolve_factory_callee_expr(
                    &wrapper_call.callee,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    &mut visited,
                    depth + 1,
                )
            }
        }
    }

    pub(super) fn register_callback_expr_for_context(
        &mut self,
        expr: &'a Expression<'a>,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
        depth: usize,
    ) -> bool {
        if depth > 8 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ArrowFunctionExpression(arrow) => {
                self.register_test_callback_context_param(&arrow.params.items, ctx_param_idx);
                true
            }
            Expression::FunctionExpression(func) => {
                self.register_test_callback_context_param(&func.params.items, ctx_param_idx);
                true
            }
            Expression::Identifier(id) => {
                let Some(sym) = self.ref_symbol(id) else {
                    return false;
                };
                callback_fn_syms.insert((sym, ctx_param_idx));
                self.symbol_has_local_fn_or_var_decl(sym)
            }
            Expression::ConditionalExpression(cond) => {
                let a = self.register_callback_expr_for_context(
                    &cond.consequent,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth + 1,
                );
                let b = self.register_callback_expr_for_context(
                    &cond.alternate,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth + 1,
                );
                a && b
            }
            Expression::LogicalExpression(log) => {
                let a = self.register_callback_expr_for_context(
                    &log.left,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth + 1,
                );
                let b = self.register_callback_expr_for_context(
                    &log.right,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth + 1,
                );
                a && b
            }
            Expression::SequenceExpression(seq) => seq.expressions.last().is_some_and(|last| {
                self.register_callback_expr_for_context(
                    last,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth + 1,
                )
            }),
            Expression::CallExpression(wrapper_call) => self.register_wrapper_call_for_context(
                wrapper_call,
                ctx_param_idx,
                callback_fn_syms,
                factory_call_syms,
                depth,
            ),
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => {
                if let Some(func) = self.resolve_unmutated_class_static_method(expr) {
                    self.register_test_callback_context_param(&func.params.items, ctx_param_idx);
                    return true;
                }
                self.resolve_local_member_init(expr, 0).is_some_and(|val| {
                    self.register_callback_expr_for_context(
                        val,
                        ctx_param_idx,
                        callback_fn_syms,
                        factory_call_syms,
                        depth + 1,
                    )
                })
            }
            _ => false,
        }
    }

    pub(super) fn expr_is_wrapper_callback_arg(&self, expr: &'a Expression<'a>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => true,
            Expression::Identifier(_)
            | Expression::CallExpression(_)
            | Expression::StaticMemberExpression(_)
            | Expression::ComputedMemberExpression(_) => self.expr_resolves_to_callable(expr),
            Expression::ConditionalExpression(c) => {
                self.expr_is_wrapper_callback_arg(&c.consequent)
                    || self.expr_is_wrapper_callback_arg(&c.alternate)
            }
            Expression::LogicalExpression(l) => {
                self.expr_is_wrapper_callback_arg(&l.left)
                    || self.expr_is_wrapper_callback_arg(&l.right)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .is_some_and(|last| self.expr_is_wrapper_callback_arg(last)),
            _ => false,
        }
    }

    pub(super) fn wrapper_forwarded_param_indices(
        &self,
        callee: &'a Expression<'a>,
    ) -> Option<HashSet<usize>> {
        let mut visited = HashSet::new();
        self.wrapper_forwarded_param_indices_inner(callee, &mut visited, 0)
    }

    pub(super) fn wrapper_forwarded_param_indices_inner(
        &self,
        callee: &'a Expression<'a>,
        visited: &mut HashSet<SymbolId>,
        depth: usize,
    ) -> Option<HashSet<usize>> {
        if depth > 8 {
            return None;
        }
        let mut indices = HashSet::new();
        let collect_from_arrow = |arrow: &oxc_ast::ast::ArrowFunctionExpression<'_>,
                                  out: &mut HashSet<usize>| {
            let mut param_map: HashMap<SymbolId, usize> = HashMap::new();
            for (idx, p) in arrow.params.items.iter().enumerate() {
                if let BindingPattern::BindingIdentifier(id) = &p.pattern
                    && let Some(sym) = id.symbol_id.get()
                {
                    param_map.insert(sym, idx);
                }
            }
            if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &arrow.body {
                self.collect_returned_param_indices_in_body(body, &param_map, out);
            } else if let Some(expr) = arrow.body.as_expression()
                && let Expression::Identifier(id) = unwrap_ts_and_parens(expr)
                && let Some(sym) = self.ref_symbol(id)
                && let Some(&idx) = param_map.get(&sym)
            {
                out.insert(idx);
            }
        };
        let collect_from_fn = |func: &oxc_ast::ast::Function<'_>, out: &mut HashSet<usize>| {
            let Some(body) = &func.body else {
                return;
            };
            let mut param_map: HashMap<SymbolId, usize> = HashMap::new();
            for (idx, p) in func.params.items.iter().enumerate() {
                if let BindingPattern::BindingIdentifier(id) = &p.pattern
                    && let Some(sym) = id.symbol_id.get()
                {
                    param_map.insert(sym, idx);
                }
            }
            self.collect_returned_param_indices_in_body(body, &param_map, out);
        };
        match unwrap_ts_and_parens(callee) {
            Expression::ArrowFunctionExpression(arrow) => collect_from_arrow(arrow, &mut indices),
            Expression::FunctionExpression(func) => collect_from_fn(func, &mut indices),
            Expression::Identifier(id) => {
                let sym = self.ref_symbol(id)?;
                if self.symbol_is_reassigned(sym) || !visited.insert(sym) {
                    return None;
                }
                let decl = self.scoping.symbol_declaration(sym);
                match self.nodes.kind(decl) {
                    AstKind::Function(f) => collect_from_fn(f, &mut indices),
                    AstKind::VariableDeclarator(vd) => {
                        let init = vd.init.as_ref()?;
                        if let Some(f) = self.resolve_binding_init_method(&vd.id, init, sym) {
                            collect_from_fn(f, &mut indices);
                        } else {
                            let bound_expr = self.resolve_binding_init_expr(&vd.id, init, sym)?;
                            return self.wrapper_forwarded_param_indices_inner(
                                bound_expr,
                                visited,
                                depth + 1,
                            );
                        }
                    }
                    _ => return None,
                }
            }
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => {
                if let Some(func) = self.resolve_unmutated_class_static_method(callee) {
                    collect_from_fn(func, &mut indices);
                } else {
                    let member_init = self.resolve_local_member_init(callee, 0)?;
                    return self.wrapper_forwarded_param_indices_inner(
                        member_init,
                        visited,
                        depth + 1,
                    );
                }
            }
            _ => return None,
        }
        Some(indices)
    }

    pub(super) fn collect_returned_param_indices_in_body(
        &self,
        body: &oxc_ast::ast::FunctionBody<'_>,
        param_map: &HashMap<SymbolId, usize>,
        out: &mut HashSet<usize>,
    ) {
        for stmt in &body.statements {
            self.collect_returned_param_indices_in_stmt(stmt, param_map, out);
        }
    }

    pub(super) fn collect_returned_param_indices_in_stmt(
        &self,
        stmt: &Statement<'_>,
        param_map: &HashMap<SymbolId, usize>,
        out: &mut HashSet<usize>,
    ) {
        match stmt {
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument
                    && let Expression::Identifier(id) = unwrap_ts_and_parens(arg)
                    && let Some(sym) = self.ref_symbol(id)
                    && let Some(&idx) = param_map.get(&sym)
                {
                    out.insert(idx);
                }
            }
            Statement::BlockStatement(b) => {
                for s in &b.body {
                    self.collect_returned_param_indices_in_stmt(s, param_map, out);
                }
            }
            Statement::IfStatement(ifs) => {
                self.collect_returned_param_indices_in_stmt(&ifs.consequent, param_map, out);
                if let Some(alt) = &ifs.alternate {
                    self.collect_returned_param_indices_in_stmt(alt, param_map, out);
                }
            }
            Statement::TryStatement(ts) => {
                for s in &ts.block.body {
                    self.collect_returned_param_indices_in_stmt(s, param_map, out);
                }
                if let Some(h) = &ts.handler {
                    for s in &h.body.body {
                        self.collect_returned_param_indices_in_stmt(s, param_map, out);
                    }
                }
                if let Some(f) = &ts.finalizer {
                    for s in &f.body {
                        self.collect_returned_param_indices_in_stmt(s, param_map, out);
                    }
                }
            }
            Statement::SwitchStatement(sw) => {
                for c in &sw.cases {
                    for s in &c.consequent {
                        self.collect_returned_param_indices_in_stmt(s, param_map, out);
                    }
                }
            }
            Statement::LabeledStatement(ls) => {
                self.collect_returned_param_indices_in_stmt(&ls.body, param_map, out);
            }
            _ => {}
        }
    }

    pub(super) fn symbol_is_reassigned(&self, sym: SymbolId) -> bool {
        self.scoping
            .get_resolved_references(sym)
            .any(|r| r.is_write())
    }

    pub(super) fn resolve_named_callback_symbol(
        &mut self,
        sym: SymbolId,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
    ) -> bool {
        if self.symbol_is_reassigned(sym) {
            return false;
        }
        let decl_node = self.scoping.symbol_declaration(sym);
        match self.nodes.kind(decl_node) {
            AstKind::Function(f) => {
                self.register_test_callback_context_param(&f.params.items, ctx_param_idx);
                true
            }
            AstKind::VariableDeclarator(vd) => {
                let Some(init) = &vd.init else {
                    return false;
                };
                if let Some(func) = self.resolve_binding_init_method(&vd.id, init, sym) {
                    self.register_test_callback_context_param(&func.params.items, ctx_param_idx);
                    return true;
                }
                let Some(bound_expr) = self.resolve_binding_init_expr(&vd.id, init, sym) else {
                    return false;
                };
                self.register_callback_expr_for_context(
                    bound_expr,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    1,
                )
            }
            _ => false,
        }
    }

    pub(super) fn collect_unmodified_param_symbols(
        &self,
        params: &oxc_ast::ast::FormalParameters<'_>,
    ) -> HashSet<SymbolId> {
        let mut out = HashSet::new();
        for p in &params.items {
            collect_binding_symbols(&p.pattern, &mut |sym, _| {
                if !self
                    .scoping
                    .get_resolved_references(sym)
                    .any(|r| r.is_write())
                {
                    out.insert(sym);
                }
            });
        }
        if let Some(rest) = &params.rest {
            collect_binding_symbols(&rest.rest.argument, &mut |sym, _| {
                if !self
                    .scoping
                    .get_resolved_references(sym)
                    .any(|r| r.is_write())
                {
                    out.insert(sym);
                }
            });
        }
        out
    }

    pub(super) fn resolve_factory_callback_symbol(
        &mut self,
        sym: SymbolId,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
    ) -> bool {
        let mut visited = HashSet::new();
        self.resolve_factory_symbol_with_visited(
            sym,
            ctx_param_idx,
            callback_fn_syms,
            factory_call_syms,
            &mut visited,
            1,
        )
    }

    pub(super) fn resolve_factory_symbol_with_visited(
        &mut self,
        sym: SymbolId,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
        visited: &mut HashSet<SymbolId>,
        depth: usize,
    ) -> bool {
        if depth > 8 || self.symbol_is_reassigned(sym) || !visited.insert(sym) {
            return false;
        }
        let decl_node = self.scoping.symbol_declaration(sym);
        match self.nodes.kind(decl_node) {
            AstKind::Function(f) => {
                let forwarded = self.collect_unmodified_param_symbols(&f.params);
                self.register_returned_callbacks_from_fn_body(
                    f.body.as_deref(),
                    Some(&forwarded),
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth,
                )
            }
            AstKind::VariableDeclarator(vd) => {
                let Some(init) = &vd.init else {
                    return false;
                };
                if let Some(func) = self.resolve_binding_init_method(&vd.id, init, sym) {
                    let forwarded = self.collect_unmodified_param_symbols(&func.params);
                    return self.register_returned_callbacks_from_fn_body(
                        func.body.as_deref(),
                        Some(&forwarded),
                        ctx_param_idx,
                        callback_fn_syms,
                        factory_call_syms,
                        depth + 1,
                    );
                }
                let Some(bound_expr) = self.resolve_binding_init_expr(&vd.id, init, sym) else {
                    return false;
                };
                self.resolve_factory_callee_expr(
                    bound_expr,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    visited,
                    depth + 1,
                )
            }
            _ => false,
        }
    }

    pub(super) fn resolve_factory_callee_expr(
        &mut self,
        expr: &'a Expression<'a>,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
        visited: &mut HashSet<SymbolId>,
        depth: usize,
    ) -> bool {
        if depth > 8 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ArrowFunctionExpression(arrow) => self
                .register_returned_callbacks_from_arrow(
                    arrow,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth,
                ),
            Expression::FunctionExpression(func) => {
                let forwarded = self.collect_unmodified_param_symbols(&func.params);
                self.register_returned_callbacks_from_fn_body(
                    func.body.as_deref(),
                    Some(&forwarded),
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth,
                )
            }
            Expression::Identifier(id) => {
                let Some(next_sym) = self.ref_symbol(id) else {
                    return false;
                };
                self.resolve_factory_symbol_with_visited(
                    next_sym,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    visited,
                    depth + 1,
                )
            }
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => {
                if let Some(func) = self.resolve_unmutated_class_static_method(expr) {
                    let forwarded = self.collect_unmodified_param_symbols(&func.params);
                    return self.register_returned_callbacks_from_fn_body(
                        func.body.as_deref(),
                        Some(&forwarded),
                        ctx_param_idx,
                        callback_fn_syms,
                        factory_call_syms,
                        depth,
                    );
                }
                let Some(member_init) = self.resolve_local_member_init(expr, 0) else {
                    return false;
                };
                self.resolve_factory_callee_expr(
                    member_init,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    visited,
                    depth + 1,
                )
            }
            Expression::CallExpression(call) => {
                if let Some(bind_target) = Self::callee_bind_target(&call.callee, self.source) {
                    if call
                        .arguments
                        .iter()
                        .any(|a| matches!(a, Argument::SpreadElement(_)))
                        || !self.bind_target_has_unmutated_bind(bind_target)
                    {
                        return false;
                    }
                    return self.resolve_factory_callee_expr(
                        bind_target,
                        ctx_param_idx,
                        callback_fn_syms,
                        factory_call_syms,
                        visited,
                        depth + 1,
                    );
                }
                false
            }
            Expression::ConditionalExpression(cond) => {
                let mut visited_a = visited.clone();
                let a = self.resolve_factory_callee_expr(
                    &cond.consequent,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    &mut visited_a,
                    depth + 1,
                );
                let mut visited_b = visited.clone();
                let b = self.resolve_factory_callee_expr(
                    &cond.alternate,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    &mut visited_b,
                    depth + 1,
                );
                a && b
            }
            _ => false,
        }
    }

    pub(super) fn register_returned_callbacks_from_arrow(
        &mut self,
        arrow: &'a oxc_ast::ast::ArrowFunctionExpression<'a>,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
        depth: usize,
    ) -> bool {
        let forwarded = self.collect_unmodified_param_symbols(&arrow.params);
        if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &arrow.body {
            return self.register_returned_callbacks_from_fn_body(
                Some(body),
                Some(&forwarded),
                ctx_param_idx,
                callback_fn_syms,
                factory_call_syms,
                depth,
            );
        }
        let Some(expr) = arrow.body.as_expression() else {
            return false;
        };
        // If the wrapper directly returns one of its own unmodified parameters
        // (e.g. `const wrap = fn => fn`), we already propagated context into the wrapper's call arguments!
        if let Expression::Identifier(id) = unwrap_ts_and_parens(expr)
            && self.ref_symbol(id).is_some_and(|s| forwarded.contains(&s))
        {
            return true;
        }
        self.register_callback_expr_for_context(
            expr,
            ctx_param_idx,
            callback_fn_syms,
            factory_call_syms,
            depth + 1,
        )
    }

    pub(super) fn register_returned_callbacks_from_fn_body(
        &mut self,
        body: Option<&'a oxc_ast::ast::FunctionBody<'a>>,
        forwarded_params: Option<&HashSet<SymbolId>>,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
        depth: usize,
    ) -> bool {
        let Some(body) = body else {
            return false;
        };
        let mut walk = ReturnedCallbackWalk {
            forwarded_params,
            ctx_param_idx,
            callback_fn_syms,
            factory_call_syms,
            depth,
            saw_return: false,
            all_resolved: true,
        };
        self.visit_stmts_for_returned_callbacks(&body.statements, &mut walk);
        walk.saw_return && walk.all_resolved
    }

    fn visit_stmts_for_returned_callbacks(
        &mut self,
        stmts: &'a [Statement<'a>],
        walk: &mut ReturnedCallbackWalk<'_>,
    ) {
        for s in stmts {
            self.visit_stmt_for_returned_callbacks(s, walk);
        }
    }

    fn visit_stmt_for_returned_callbacks(
        &mut self,
        stmt: &'a Statement<'a>,
        walk: &mut ReturnedCallbackWalk<'_>,
    ) {
        match stmt {
            Statement::ReturnStatement(ret) => {
                walk.saw_return = true;
                let Some(arg) = &ret.argument else {
                    walk.all_resolved = false;
                    return;
                };
                if let Some(fps) = walk.forwarded_params
                    && let Expression::Identifier(id) = unwrap_ts_and_parens(arg)
                    && self.ref_symbol(id).is_some_and(|s| fps.contains(&s))
                {
                    return;
                }
                if !self.register_callback_expr_for_context(
                    arg,
                    walk.ctx_param_idx,
                    walk.callback_fn_syms,
                    walk.factory_call_syms,
                    walk.depth + 1,
                ) {
                    walk.all_resolved = false;
                }
            }
            Statement::BlockStatement(b) => self.visit_stmts_for_returned_callbacks(&b.body, walk),
            Statement::IfStatement(ifs) => {
                self.visit_stmt_for_returned_callbacks(&ifs.consequent, walk);
                if let Some(alt) = &ifs.alternate {
                    self.visit_stmt_for_returned_callbacks(alt, walk);
                }
            }
            Statement::TryStatement(ts) => {
                self.visit_stmts_for_returned_callbacks(&ts.block.body, walk);
                if let Some(h) = &ts.handler {
                    self.visit_stmts_for_returned_callbacks(&h.body.body, walk);
                }
                if let Some(f) = &ts.finalizer {
                    self.visit_stmts_for_returned_callbacks(&f.body, walk);
                }
            }
            Statement::SwitchStatement(sw) => {
                for c in &sw.cases {
                    self.visit_stmts_for_returned_callbacks(&c.consequent, walk);
                }
            }
            Statement::LabeledStatement(ls) => {
                self.visit_stmt_for_returned_callbacks(&ls.body, walk);
            }
            Statement::ForStatement(fs) => self.visit_stmt_for_returned_callbacks(&fs.body, walk),
            Statement::ForInStatement(fi) => self.visit_stmt_for_returned_callbacks(&fi.body, walk),
            Statement::ForOfStatement(fo) => self.visit_stmt_for_returned_callbacks(&fo.body, walk),
            Statement::WhileStatement(ws) => self.visit_stmt_for_returned_callbacks(&ws.body, walk),
            Statement::DoWhileStatement(dw) => {
                self.visit_stmt_for_returned_callbacks(&dw.body, walk);
            }
            _ => {}
        }
    }

    pub(super) fn register_test_callback_context_param(
        &mut self,
        params: &[FormalParameter<'_>],
        ctx_param_idx: usize,
    ) {
        if let Some(param) = params.get(ctx_param_idx) {
            self.propagate_test_context_pattern(&param.pattern);
        }
    }

    pub(super) fn propagate_test_context_pattern(&mut self, pat: &BindingPattern<'_>) -> bool {
        let mut changed = false;
        match pat {
            BindingPattern::BindingIdentifier(id) => {
                if let Some(sym) = id.symbol_id.get()
                    && self.test_context_symbols.insert(sym)
                {
                    changed = true;
                }
            }
            BindingPattern::ObjectPattern(obj) => {
                for prop in &obj.properties {
                    if self.binding_property_static_key(prop).as_deref() == Some("expect") {
                        collect_binding_symbols(&prop.value, &mut |sym, _| {
                            if self.imported_expect_symbols.insert(sym) {
                                changed = true;
                            }
                            if self.imported_assertion_symbols.insert(sym) {
                                changed = true;
                            }
                            if self.expect_alias_symbols.insert(sym) {
                                changed = true;
                            }
                        });
                    }
                }
                if let Some(rest) = &obj.rest {
                    collect_binding_symbols(&rest.argument, &mut |sym, _| {
                        if self.test_context_symbols.insert(sym) {
                            changed = true;
                        }
                    });
                }
            }
            BindingPattern::AssignmentPattern(ap) => {
                changed |= self.propagate_test_context_pattern(&ap.left);
            }
            BindingPattern::ArrayPattern(_) => {}
        }
        changed
    }

    pub(super) fn expr_root_ident_symbol(&self, expr: &Expression<'_>) -> Option<SymbolId> {
        let mut cur = unwrap_ts_and_parens(expr);
        for _ in 0..8 {
            match cur {
                Expression::Identifier(id) => return self.ref_symbol(id),
                Expression::StaticMemberExpression(m) => cur = unwrap_ts_and_parens(&m.object),
                Expression::ComputedMemberExpression(m) => cur = unwrap_ts_and_parens(&m.object),
                _ => return None,
            }
        }
        None
    }

    pub(super) fn expr_carries_test_context(&self, expr: &Expression<'_>, depth: usize) -> bool {
        if depth > 6 {
            return false;
        }
        if self.expr_is_test_context_inner(expr, depth) {
            return true;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|s| self.test_context_container_symbols.contains(&s)),
            Expression::StaticMemberExpression(m) => {
                self.expr_carries_test_context(&m.object, depth + 1)
            }
            Expression::ComputedMemberExpression(m) => {
                self.expr_carries_test_context(&m.object, depth + 1)
            }
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| match p {
                oxc_ast::ast::ObjectPropertyKind::ObjectProperty(op) => {
                    self.expr_carries_test_context(&op.value, depth + 1)
                }
                oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => false,
                oxc_ast::ast::ObjectPropertyKind::SpreadProperty(sp) => {
                    self.expr_carries_test_context(&sp.argument, depth + 1)
                }
            }),
            Expression::ArrayExpression(arr) => arr.elements.iter().any(|el| match el {
                oxc_ast::ast::ArrayExpressionElement::SpreadElement(sp) => {
                    self.expr_carries_test_context(&sp.argument, depth + 1)
                }
                other => other
                    .as_expression()
                    .is_some_and(|e| self.expr_carries_test_context(e, depth + 1)),
            }),
            Expression::NewExpression(ne) => ne.arguments.iter().any(|arg| {
                arg.as_expression()
                    .is_some_and(|e| self.expr_carries_test_context(e, depth + 1))
            }),
            Expression::TaggedTemplateExpression(tt) => tt
                .quasi
                .expressions
                .iter()
                .any(|e| self.expr_carries_test_context(e, depth + 1)),
            Expression::ConditionalExpression(c) => {
                self.expr_carries_test_context(&c.consequent, depth + 1)
                    || self.expr_carries_test_context(&c.alternate, depth + 1)
            }
            Expression::LogicalExpression(l) => {
                self.expr_carries_test_context(&l.left, depth + 1)
                    || self.expr_carries_test_context(&l.right, depth + 1)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .is_some_and(|last| self.expr_carries_test_context(last, depth + 1)),
            _ => false,
        }
    }

    pub(super) fn expr_is_test_context(&self, expr: &Expression<'_>) -> bool {
        self.expr_is_test_context_inner(expr, 0)
    }

    pub(super) fn expr_is_test_context_inner(&self, expr: &Expression<'_>, depth: usize) -> bool {
        if depth > 6 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|s| self.test_context_symbols.contains(&s)),
            Expression::StaticMemberExpression(m) => self
                .expr_root_ident_symbol(&m.object)
                .is_some_and(|s| self.test_context_container_symbols.contains(&s)),
            Expression::ComputedMemberExpression(m) => self
                .expr_root_ident_symbol(&m.object)
                .is_some_and(|s| self.test_context_container_symbols.contains(&s)),
            Expression::CallExpression(ce) => match unwrap_ts_and_parens(&ce.callee) {
                Expression::StaticMemberExpression(m) => self
                    .expr_root_ident_symbol(&m.object)
                    .is_some_and(|s| self.test_context_container_symbols.contains(&s)),
                Expression::ComputedMemberExpression(m) => self
                    .expr_root_ident_symbol(&m.object)
                    .is_some_and(|s| self.test_context_container_symbols.contains(&s)),
                _ => false,
            },
            Expression::ObjectExpression(obj) if self.uses_asymmetric_protected_ctor => {
                obj.properties.iter().any(|p| match p {
                    oxc_ast::ast::ObjectPropertyKind::SpreadProperty(sp) => {
                        self.expr_is_test_context_inner(&sp.argument, depth + 1)
                    }
                    oxc_ast::ast::ObjectPropertyKind::ObjectProperty(_)
                    | oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => false,
                })
            }
            Expression::ConditionalExpression(c) => {
                self.expr_is_test_context_inner(&c.consequent, depth + 1)
                    || self.expr_is_test_context_inner(&c.alternate, depth + 1)
            }
            Expression::LogicalExpression(l) => {
                self.expr_is_test_context_inner(&l.left, depth + 1)
                    || self.expr_is_test_context_inner(&l.right, depth + 1)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .is_some_and(|last| self.expr_is_test_context_inner(last, depth + 1)),
            _ => false,
        }
    }

    pub(super) fn enclosing_binding_pattern_owner(&self, bp_node_id: NodeId) -> Option<NodeId> {
        let mut cur = bp_node_id;
        for _ in 0..8 {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return None;
            }
            match self.nodes.kind(p) {
                AstKind::ObjectPattern(_)
                | AstKind::AssignmentPattern(_)
                | AstKind::BindingRestElement(_) => cur = p,
                _ => return Some(p),
            }
        }
        None
    }

    pub(super) fn binding_property_expect_source_may_be_real_assertion(
        &self,
        bp_node_id: NodeId,
        runner_symbols: &HashMap<SymbolId, TestRegistrarKind>,
    ) -> bool {
        let Some(owner) = self.enclosing_binding_pattern_owner(bp_node_id) else {
            return true;
        };
        match self.nodes.kind(owner) {
            AstKind::VariableDeclarator(vd) => {
                let Some(init) = &vd.init else {
                    return true;
                };
                self.expr_may_carry_real_expect_prop(init, 0)
            }
            AstKind::FormalParameter(_) => {
                let mut anc = owner;
                for _ in 0..6 {
                    let gp = self.nodes.parent_id(anc);
                    if gp == anc {
                        break;
                    }
                    if let AstKind::CallExpression(outer_call) = self.nodes.kind(gp)
                        && let Some((TestRegistrarKind::EachTableOnly, false)) =
                            self.callee_test_registrar_kind(&outer_call.callee, runner_symbols)
                    {
                        let each_call_opt = match unwrap_ts_and_parens(&outer_call.callee) {
                            Expression::CallExpression(each_call) => Some(each_call),
                            Expression::Identifier(alias_id) => {
                                self.ref_symbol(alias_id).and_then(|sym| {
                                    if let AstKind::VariableDeclarator(vd) =
                                        self.nodes.kind(self.scoping.symbol_declaration(sym))
                                        && let Some(init) = &vd.init
                                        && let Expression::CallExpression(each_call) =
                                            unwrap_ts_and_parens(init)
                                    {
                                        Some(each_call)
                                    } else {
                                        None
                                    }
                                })
                            }
                            _ => None,
                        };
                        if let Some(each_call) = each_call_opt
                            && let Some(table_arg) =
                                each_call.arguments.first().and_then(|a| a.as_expression())
                            && let Expression::ArrayExpression(arr) =
                                unwrap_ts_and_parens(table_arg)
                            && arr.elements.iter().all(|el| {
                                el.as_expression()
                                    .is_some_and(|e| !self.expr_may_carry_real_expect_prop(e, 0))
                            })
                        {
                            return false;
                        }
                    }
                    anc = gp;
                }
                true
            }
            _ => true,
        }
    }

    pub(super) fn expr_may_carry_real_expect_prop(
        &self,
        expr: &Expression<'_>,
        depth: usize,
    ) -> bool {
        if depth > 6 {
            return true;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    match prop {
                        oxc_ast::ast::ObjectPropertyKind::SpreadProperty(_) => return true,
                        oxc_ast::ast::ObjectPropertyKind::ObjectProperty(op) => {
                            if op.key.is_computed() {
                                return true;
                            }
                            if static_property_key_name(&op.key, self.source).as_deref()
                                == Some("expect")
                                && self.value_may_be_real_expect(&op.value)
                            {
                                return true;
                            }
                        }
                        oxc_ast::ast::ObjectPropertyKind::MethodProperty(mp) => {
                            if mp.key.is_computed()
                                || static_property_key_name(&mp.key, self.source).as_deref()
                                    == Some("expect")
                            {
                                return true;
                            }
                        }
                    }
                }
                false
            }
            Expression::Identifier(id) => {
                let Some(sym) = self.ref_symbol(id) else {
                    return true;
                };
                if self.test_context_symbols.contains(&sym)
                    || self.vitest_namespace_symbols.contains(&sym)
                    || self.imported_assertion_symbols.contains(&sym)
                {
                    return true;
                }
                if self
                    .scoping
                    .get_resolved_references(sym)
                    .any(|r| r.is_write())
                {
                    return true;
                }
                let decl = self.scoping.symbol_declaration(sym);
                let AstKind::VariableDeclarator(vd) = self.nodes.kind(decl) else {
                    return true;
                };
                let Some(init) = &vd.init else {
                    return true;
                };
                self.expr_may_carry_real_expect_prop(init, depth + 1)
            }
            _ => true,
        }
    }

    pub(super) fn value_may_be_real_expect(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::NumericLiteral(_)
            | Expression::StringLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::RegExpLiteral(_)
            | Expression::TemplateLiteral(_) => false,
            Expression::ArrayExpression(arr) => arr.elements.iter().any(|el| {
                el.as_expression()
                    .is_none_or(|e| self.value_may_be_real_expect(e))
            }),
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| match p {
                oxc_ast::ast::ObjectPropertyKind::SpreadProperty(_)
                | oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => true,
                oxc_ast::ast::ObjectPropertyKind::ObjectProperty(op) => {
                    self.value_may_be_real_expect(&op.value)
                }
            }),
            _ => true,
        }
    }

    pub(super) fn expr_is_expect_like(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => {
                id.name.as_str() == "expect"
                    || self.ref_symbol(id).is_some_and(|s| {
                        self.imported_expect_symbols.contains(&s)
                            || self.expect_alias_symbols.contains(&s)
                    })
            }
            Expression::StaticMemberExpression(m) => m.property.name.as_str() == "expect",
            Expression::ComputedMemberExpression(m) => {
                static_string_literal(&m.expression, self.source)
                    .is_some_and(|(k, _)| k == "expect")
            }
            _ => false,
        }
    }

    pub(super) fn binding_property_static_key(
        &self,
        bp: &oxc_ast::ast::BindingProperty<'_>,
    ) -> Option<String> {
        if bp.key.is_computed() {
            bp.key
                .as_expression()
                .and_then(|e| static_string_literal(e, self.source))
                .map(|(k, _)| k)
        } else {
            static_property_key_name(&bp.key, self.source)
        }
    }

    pub(super) fn assign_target_property_static_key(
        &self,
        ap: &oxc_ast::ast::AssignmentTargetPropertyProperty<'_>,
    ) -> Option<String> {
        if ap.name.is_computed() {
            ap.name
                .as_expression()
                .and_then(|e| static_string_literal(e, self.source))
                .map(|(k, _)| k)
        } else {
            static_property_key_name(&ap.name, self.source)
        }
    }

    pub(super) fn destructure_parent_is_expect_like(&self, prop_node_id: NodeId) -> bool {
        let mut cur = self.nodes.parent_id(prop_node_id);
        for _ in 0..4 {
            match self.nodes.kind(cur) {
                AstKind::ObjectPattern(_) | AstKind::AssignmentPattern(_) => {
                    let parent = self.nodes.parent_id(cur);
                    if parent == cur {
                        return false;
                    }
                    cur = parent;
                }
                AstKind::VariableDeclarator(vd) => {
                    return vd
                        .init
                        .as_ref()
                        .is_some_and(|init| self.expr_is_expect_like(init));
                }
                _ => return false,
            }
        }
        false
    }

    pub(super) fn assign_destructure_parent_is_expect_like(&self, prop_node_id: NodeId) -> bool {
        let mut cur = self.nodes.parent_id(prop_node_id);
        for _ in 0..4 {
            match self.nodes.kind(cur) {
                AstKind::ObjectAssignmentTarget(_) => {
                    let parent = self.nodes.parent_id(cur);
                    if parent == cur {
                        return false;
                    }
                    cur = parent;
                }
                AstKind::AssignmentExpression(assign) => {
                    return self.expr_is_expect_like(&assign.right);
                }
                _ => return false,
            }
        }
        false
    }
}
