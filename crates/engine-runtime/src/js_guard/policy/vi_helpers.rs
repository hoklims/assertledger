use oxc_ast::AstKind;
use oxc_ast::ast::{
    BindingPattern, CallExpression, Expression, ObjectPropertyKind, Statement, UnaryOperator,
};
use oxc_semantic::{NodeId, SymbolFlags, SymbolId};
use oxc_span::GetSpan;

use super::PolicyCtx;
use super::constants::*;
use crate::js_guard::parse::{
    expr_span, static_string_literal, unwrap_parens, unwrap_ts_and_parens,
};
impl<'a> PolicyCtx<'a> {
    // -----------------------------------------------------------------------
    // Pass 3: Validate `vi.*` calls and register stubbed globals / spies
    // -----------------------------------------------------------------------
    pub(super) fn validate_runner_helper_calls(&mut self) {
        for (node_id, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(node_id) {
                continue;
            }
            let AstKind::CallExpression(call) = node.kind() else {
                continue;
            };
            let Expression::StaticMemberExpression(member) = unwrap_parens(&call.callee) else {
                continue;
            };
            let method = member.property.name.as_str();

            if matches!(method, "mock" | "doMock" | "unmock" | "doUnmock")
                && let Some(first_arg) = call.arguments.first().and_then(|a| a.as_expression())
                && let Some((spec, _)) = static_string_literal(first_arg, self.source)
                && (self.profile.is_trusted_assertion_module(&spec)
                    || self.profile.is_assertion_module_subpath_or_query(&spec)
                    || is_dangerous_js_loader_module(&spec)
                    || (self.is_candidate && is_candidate_process_spawn_module(&spec)))
            {
                self.rejected = true;
                return;
            }

            let is_direct_vi = self.is_vi_receiver(&member.object);
            let is_fluent_vi = !is_direct_vi && self.is_fluent_chainable_vi_expr(&member.object);
            if !is_direct_vi && !is_fluent_vi {
                continue;
            }

            if !self.validate_vi_method_call(node_id, call, method, is_fluent_vi) {
                self.rejected = true;
                return;
            }
            self.validated_vi_call_nodes.insert(node_id);
        }
    }

    fn validate_vi_method_call(
        &mut self,
        node_id: NodeId,
        call: &CallExpression<'a>,
        method: &str,
        is_fluent_vi: bool,
    ) -> bool {
        if self.is_candidate && CANDIDATE_FORBIDDEN_VI_METHODS.contains(&method) {
            return false;
        }
        if is_fluent_vi
            && !ALLOWED_VI_CHAINABLE_METHODS.contains(&method)
            && !ALLOWED_VI_VALUE_METHODS.contains(&method)
        {
            return false;
        }
        match method {
            "fn" => !self.vi_chain_has_dangerous_continuation(node_id, true),
            m if ALLOWED_VI_VALUE_METHODS.contains(&m) => {
                !self.vi_chain_has_dangerous_continuation(node_id, false)
            }
            m if ALLOWED_VI_CHAINABLE_METHODS.contains(&m) => {
                self.vi_chainable_call_is_unescaped(node_id)
            }
            "stubEnv" => {
                self.profile == crate::js_guard::JsGuardProfile::Vitest
                    && self.call_is_unescaped_statement(node_id)
                    && call.arguments.len() >= 2
                    && call.arguments.iter().all(|a| {
                        a.as_expression()
                            .is_some_and(|e| self.expr_is_safe_non_evaluative_arg(e))
                    })
            }
            "unstubAllGlobals" | "unstubAllEnvs" => {
                self.profile == crate::js_guard::JsGuardProfile::Vitest
                    && self.call_is_unescaped_statement(node_id)
            }
            "mock" | "doMock" | "unmock" | "doUnmock" => {
                self.call_is_unescaped_statement(node_id)
                    && call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .and_then(|arg| static_string_literal(arg, self.source))
                        .is_some_and(|(spec, escaped)| {
                            !escaped
                                && !self.profile.is_trusted_assertion_module(&spec)
                                && !self.profile.is_assertion_module_subpath_or_query(&spec)
                                && !is_dangerous_js_loader_module(&spec)
                        })
            }
            "mocked" => self.validate_vi_mocked_call(node_id, call),
            "spyOn" => self.validate_vi_spy_on_call(node_id, call),
            "stubGlobal" => {
                self.profile == crate::js_guard::JsGuardProfile::Vitest
                    && self.validate_vi_stub_global_call(node_id, call)
            }
            _ => false,
        }
    }

    pub(super) fn is_fluent_chainable_vi_expr(&self, expr: &Expression<'_>) -> bool {
        let Expression::CallExpression(call) = unwrap_parens(expr) else {
            return false;
        };
        let Expression::StaticMemberExpression(member) = unwrap_parens(&call.callee) else {
            return false;
        };
        if !ALLOWED_VI_CHAINABLE_METHODS.contains(&member.property.name.as_str()) {
            return false;
        }
        self.is_vi_receiver(&member.object) || self.is_fluent_chainable_vi_expr(&member.object)
    }

    /// Walks up from a chainable `vi.<method>()` call: allows fluent chaining into other
    /// `ALLOWED_VI_CHAINABLE_METHODS`, then requires the outermost call to be unescaped.
    pub(super) fn vi_chainable_call_is_unescaped(&self, call_node_id: NodeId) -> bool {
        let mut cur = call_node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_) => {
                    cur = parent_id;
                }
                AstKind::StaticMemberExpression(m) => {
                    let prop = m.property.name.as_str();
                    let gp = self.nodes.parent_id(parent_id);
                    let is_direct_call = gp != parent_id
                        && matches!(
                            self.nodes.kind(gp),
                            AstKind::CallExpression(call)
                                if expr_span(unwrap_parens(&call.callee)) == m.span
                        );
                    if is_direct_call && ALLOWED_VI_CHAINABLE_METHODS.contains(&prop) {
                        cur = gp;
                        continue;
                    }
                    // A terminal value/Promise-returning helper (e.g. `vi.useFakeTimers().advanceTimersByTimeAsync(100)`
                    // or `vi.useFakeTimers().getTimerCount()`) consumes the `vi` namespace without returning it;
                    // its own continuation is validated by the `ALLOWED_VI_VALUE_METHODS` branch.
                    if is_direct_call && ALLOWED_VI_VALUE_METHODS.contains(&prop) {
                        return true;
                    }
                    return false;
                }
                _ => return self.call_is_unescaped_statement(cur),
            }
        }
    }

    /// Returns `true` ONLY if the expression at `node_id` has its return value discarded:
    /// - directly in an `ExpressionStatement` (optionally wrapped in parens, `void`, or `await`), OR
    /// - directly as the concise body of an arrow passed as arg 0 to a trusted lifecycle hook
    ///   (`beforeEach(() => vi.clearAllMocks(), 1000)`).
    pub(super) fn call_is_unescaped_statement(&self, node_id: NodeId) -> bool {
        self.expr_is_unescaped_statement(node_id, false)
    }

    fn expr_is_unescaped_statement(&self, node_id: NodeId, allow_test_callback: bool) -> bool {
        let mut cur = node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_) | AstKind::AwaitExpression(_) => {
                    cur = parent_id;
                }
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Void => {
                    cur = parent_id;
                }
                AstKind::ExpressionStatement(_) => return true,
                AstKind::ArrowFunctionExpression(arrow) => {
                    if arrow.body.as_expression().is_some() {
                        return self.arrow_is_trusted_lifecycle_hook_arg(parent_id)
                            || (allow_test_callback
                                && self.arrow_is_trusted_test_callback_arg(parent_id));
                    }
                    return false;
                }
                _ => return false,
            }
        }
    }

    pub(super) fn arrow_is_trusted_lifecycle_hook_arg(&self, arrow_node_id: NodeId) -> bool {
        let mut cur = arrow_node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_) => cur = parent_id,
                AstKind::CallExpression(call) => {
                    // Arrow must be the first argument of a trusted lifecycle hook call
                    // AND that lifecycle hook call itself must be a statement (not `const v = beforeEach(...)`)!
                    let is_first_arg = call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .is_some_and(|e| expr_span(e) == self.nodes.kind(cur).span());
                    if !is_first_arg {
                        return false;
                    }
                    let is_trusted_hook = match unwrap_parens(&call.callee) {
                        Expression::Identifier(id) => self.is_trusted_lifecycle_ident(id),
                        Expression::StaticMemberExpression(m) => {
                            self.profile
                                .lifecycle_hook_names()
                                .contains(&m.property.name.as_str())
                                && matches!(
                                    unwrap_parens(&m.object),
                                    Expression::Identifier(id)
                                        if self
                                            .ref_symbol(id)
                                            .is_some_and(|sym| {
                                                self.vitest_namespace_symbols.contains(&sym)
                                            })
                                )
                        }
                        _ => false,
                    };
                    return is_trusted_hook && self.call_is_unescaped_statement(parent_id);
                }
                _ => return false,
            }
        }
    }

    pub(super) fn vi_chain_has_dangerous_continuation(
        &self,
        start_node_id: NodeId,
        allow_local_mock_impl: bool,
    ) -> bool {
        let mut cur = start_node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSTypeAssertion(_)
                | AstKind::TSNonNullExpression(_)
                | AstKind::ChainExpression(_) => {
                    cur = parent_id;
                }
                AstKind::StaticMemberExpression(m) => {
                    if expr_span(&m.object) != self.nodes.kind(cur).span() {
                        return false;
                    }
                    let prop = m.property.name.as_str();
                    let is_allowed_local_mock = allow_local_mock_impl
                        && matches!(
                            prop,
                            "mockReturnThis"
                                | "mockImplementation"
                                | "mockImplementationOnce"
                                | "mockResolvedValue"
                                | "mockResolvedValueOnce"
                                | "mockReturnValue"
                                | "mockReturnValueOnce"
                                | "mockRejectedValue"
                                | "mockRejectedValueOnce"
                                | "mockClear"
                                | "mockReset"
                                | "mockRestore"
                                | "mockName"
                                | "mock"
                        );
                    if !is_allowed_local_mock
                        && (is_dangerous_global_chain_member(prop)
                            || matches!(
                                prop,
                                "stubGlobal"
                                    | "stubEnv"
                                    | "unstubAllGlobals"
                                    | "unstubAllEnvs"
                                    | "spyOn"
                                    | "mock"
                                    | "doMock"
                                    | "unmock"
                                    | "doUnmock"
                            ))
                    {
                        return true;
                    }
                    cur = parent_id;
                }
                AstKind::ComputedMemberExpression(m) => {
                    if expr_span(&m.object) != self.nodes.kind(cur).span() {
                        return false;
                    }
                    // Reject any computed indexing on `vi.*` results
                    return true;
                }
                AstKind::CallExpression(call) => {
                    if expr_span(&call.callee) != self.nodes.kind(cur).span() {
                        return false;
                    }
                    cur = parent_id;
                }
                _ => return false,
            }
        }
    }

    pub(super) fn expr_is_safe_non_evaluative_arg(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::StringLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::BigIntLiteral(_) => true,
            Expression::Identifier(id) => !is_global_object_name(id.name.as_str()),
            Expression::TemplateLiteral(tpl) => tpl
                .expressions
                .iter()
                .all(|e| self.expr_is_safe_non_evaluative_arg(e)),
            Expression::ObjectExpression(obj) => obj.properties.iter().all(|p| match p {
                ObjectPropertyKind::ObjectProperty(op) => {
                    !op.key.is_computed() && self.expr_is_safe_non_evaluative_arg(&op.value)
                }
                ObjectPropertyKind::MethodProperty(_) | ObjectPropertyKind::SpreadProperty(_) => {
                    false
                }
            }),
            _ => false,
        }
    }

    pub(super) fn validate_vi_mocked_call(
        &mut self,
        node_id: NodeId,
        call: &CallExpression<'a>,
    ) -> bool {
        if call.arguments.is_empty() || call.arguments.len() > 2 {
            return false;
        }
        let Some(target) = call.arguments.first().and_then(|a| a.as_expression()) else {
            return false;
        };
        // Target must be a plain identifier or safe static dot-member chain (e.g. `api.fetchUser`),
        // never a global object, protected binding, tainted DOM alias, or dangerous member.
        let Some(target_spy_key) = self.safe_vi_mocked_target_key(target) else {
            return false;
        };
        // Optional 2nd arg (options) must be non-evaluative (e.g. `{ deep: true }` or `true`).
        if let Some(opt_arg) = call.arguments.get(1) {
            let Some(opt_expr) = opt_arg.as_expression() else {
                return false;
            };
            if !self.expr_is_safe_non_evaluative_arg(opt_expr) {
                return false;
            }
        }

        // Check how `vi.mocked(target)` is consumed by its parent:
        // Case 1: `vi.mocked(f).<SAFE_MOCK_CONFIG_METHOD>(...)` (without dangerous continuation!)
        // Case 2: `expect(vi.mocked(f)).<matcher>(...)` or `expect(vi.mocked(f).mock.calls[.length]).<matcher>(...)`
        let parent_id = self.nodes.parent_id(node_id);
        match self.nodes.kind(parent_id) {
            AstKind::StaticMemberExpression(m) => {
                let prop = m.property.name.as_str();
                if prop == "mock" {
                    // Only allowed inside trusted `expect(vi.mocked(f).mock.calls[.length]).<matcher>(...)`
                    return self.vi_mocked_dot_mock_is_inside_trusted_expect(parent_id);
                }
                if SAFE_MOCK_CONFIG_METHODS.contains(&prop) || prop == "mockReturnThis" {
                    let gp_id = self.nodes.parent_id(parent_id);
                    if let AstKind::CallExpression(cfg_call) = self.nodes.kind(gp_id) {
                        // Block `.mockReturnThis()` / unsafe `.mockImplementation` on global spies!
                        if target_spy_key
                            .as_deref()
                            .is_some_and(|k| self.global_spies.contains(k))
                            && (prop == "mockReturnThis"
                                || !self.mock_config_call_is_safe_for_global(prop, cfg_call))
                        {
                            return false;
                        }
                        return !self.vi_chain_has_dangerous_continuation(gp_id, false);
                    }
                }
                false
            }
            AstKind::CallExpression(parent_call) => {
                self.is_trusted_expect_call_with_arg(parent_id, parent_call, node_id)
            }
            _ => false,
        }
    }

    pub(super) fn vi_mocked_dot_mock_is_inside_trusted_expect(
        &self,
        dot_mock_node_id: NodeId,
    ) -> bool {
        // Expect `.calls` / `.results` / `.lastCall` (optionally `.length`), then directly arg 0 of trusted `expect(...)` with matcher!
        let p1 = self.nodes.parent_id(dot_mock_node_id);
        let AstKind::StaticMemberExpression(m1) = self.nodes.kind(p1) else {
            return false;
        };
        if !matches!(m1.property.name.as_str(), "calls" | "results" | "lastCall") {
            return false;
        }
        let mut cur = p1;
        let p2 = self.nodes.parent_id(cur);
        if let AstKind::StaticMemberExpression(m2) = self.nodes.kind(p2) {
            if m2.property.name.as_str() == "length" {
                cur = p2;
            } else {
                return false;
            }
        }
        let expect_call_id = self.nodes.parent_id(cur);
        if let AstKind::CallExpression(call) = self.nodes.kind(expect_call_id) {
            return self.is_trusted_expect_call_with_arg(expect_call_id, call, cur);
        }
        false
    }

    /// Returns `true` iff `call` is a trusted `expect(<arg>)` whose result is directly chained
    /// into an assertion matcher call (NOT `const e = expect(...)` and NOT `.constructor(...)`).
    pub(super) fn is_trusted_expect_call_with_arg(
        &self,
        call_node_id: NodeId,
        call: &CallExpression<'_>,
        arg_node_id: NodeId,
    ) -> bool {
        let Expression::Identifier(callee) = unwrap_parens(&call.callee) else {
            return false;
        };
        if !self.is_trusted_expect_ident(callee) {
            return false;
        }
        let arg_span = self.nodes.kind(arg_node_id).span();
        if !call
            .arguments
            .first()
            .and_then(|a| a.as_expression())
            .is_some_and(|e| expr_span(e) == arg_span)
        {
            return false;
        }
        self.expect_call_ends_in_safe_matcher(call_node_id)
    }

    pub(super) fn expect_call_ends_in_safe_matcher(&self, expect_call_node_id: NodeId) -> bool {
        let mut cur = expect_call_node_id;
        let mut steps = 0usize;
        while steps < 12 {
            steps += 1;
            let parent_id = self.nodes.parent_id(cur);
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_) => cur = parent_id,
                AstKind::StaticMemberExpression(m) => {
                    let prop = m.property.name.as_str();
                    if is_dangerous_global_chain_member(prop) || prop == "extend" {
                        return false;
                    }
                    // Check for terminal matcher invocation BEFORE advancing as a chain modifier
                    // so dual-purpose Chai matchers like `.to.be.a('string')` / `.an('object')` work!
                    let gp_id = self.nodes.parent_id(parent_id);
                    if gp_id != parent_id
                        && let AstKind::CallExpression(call) = self.nodes.kind(gp_id)
                        && expr_span(&call.callee) == self.nodes.kind(parent_id).span()
                    {
                        return !self.vi_chain_has_dangerous_continuation(gp_id, false);
                    }
                    if EXPECT_CHAIN_MODIFIERS.contains(&prop) {
                        cur = parent_id;
                        continue;
                    }
                    if CHAI_TERMINAL_ASSERTION_GETTERS.contains(&prop) {
                        // Allow chaining further through Chai modifiers (e.g. `.to.exist.and.to.equal(1)`).
                        if gp_id != parent_id
                            && let AstKind::StaticMemberExpression(next_m) = self.nodes.kind(gp_id)
                            && expr_span(unwrap_parens(&next_m.object)) == m.span
                            && EXPECT_CHAIN_MODIFIERS.contains(&next_m.property.name.as_str())
                        {
                            cur = parent_id;
                            continue;
                        }
                        // Otherwise the getter must terminate an unescaped assertion statement
                        // (e.g. `expect(val).to.be.true;` or `test('ok', () => expect(val).to.be.empty)`).
                        return self.chai_getter_is_unescaped(parent_id);
                    }
                    return false;
                }
                _ => return false,
            }
        }
        false
    }

    pub(super) fn chai_getter_is_unescaped(&self, getter_node_id: NodeId) -> bool {
        self.expr_is_unescaped_statement(getter_node_id, true)
    }

    pub(super) fn arrow_is_trusted_test_callback_arg(&self, arrow_node_id: NodeId) -> bool {
        let mut cur = arrow_node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_) => cur = parent_id,
                AstKind::CallExpression(call) => {
                    let is_arg = call
                        .arguments
                        .iter()
                        .filter_map(|a| a.as_expression())
                        .any(|e| expr_span(e) == self.nodes.kind(cur).span());
                    if !is_arg {
                        return false;
                    }
                    let is_test_call = self
                        .callee_test_registrar_kind(&call.callee, &self.runner_symbols)
                        .is_some();
                    return is_test_call && self.call_is_unescaped_statement(parent_id);
                }
                _ => return false,
            }
        }
    }

    pub(super) fn validate_vi_spy_on_call(
        &mut self,
        node_id: NodeId,
        call: &CallExpression<'a>,
    ) -> bool {
        if call.arguments.len() < 2 || call.arguments.len() > 3 {
            return false;
        }
        let Some(target) = call.arguments.first().and_then(|a| a.as_expression()) else {
            return false;
        };
        let Some(prop_expr) = call.arguments.get(1).and_then(|a| a.as_expression()) else {
            return false;
        };
        let Some((prop_name, escaped)) = static_string_literal(prop_expr, self.source) else {
            return false;
        };
        if escaped || prop_name.is_empty() || is_protected_js_global_stub_target(&prop_name) {
            return false;
        }
        if is_dangerous_computed_key(&prop_name) {
            return false;
        }
        // Optional 3rd arg (`'get'` | `'set'`) must be a plain string literal (no IIFE!).
        if let Some(acc) = call.arguments.get(2) {
            let Some(acc_expr) = acc.as_expression() else {
                return false;
            };
            let Some((acc_str, acc_esc)) = static_string_literal(acc_expr, self.source) else {
                return false;
            };
            if acc_esc || !matches!(acc_str.as_str(), "get" | "set") {
                return false;
            }
        }

        let is_global_target = self.is_unresolved_global_object(target);
        if !is_global_target && self.expr_touches_protected_or_global(target) {
            return false;
        }
        if is_global_target {
            // Mark the target node so Pass 4 doesn't flag `window` / `globalThis` inside `vi.spyOn(window, ...)`.
            if let Expression::Identifier(id) = unwrap_parens(target) {
                self.validated_spy_global_nodes.insert(id.node_id());
            }
            self.global_spies.insert(prop_name);
        }

        // Check continuation of `vi.spyOn(...)`:
        // - Never `.constructor(...)` or computed bracket!
        // - Must end in discarded statement position (optionally after safe mock config calls).
        let mut cur = node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_) => cur = parent_id,
                AstKind::StaticMemberExpression(m) => {
                    let prop = m.property.name.as_str();
                    if prop == "mockReturnThis" && is_global_target {
                        return false;
                    }
                    if !SAFE_MOCK_CONFIG_METHODS.contains(&prop)
                        && !(prop == "mockReturnThis" && !is_global_target)
                    {
                        return false;
                    }
                    let gp_id = self.nodes.parent_id(parent_id);
                    let AstKind::CallExpression(cfg_call) = self.nodes.kind(gp_id) else {
                        return false;
                    };
                    if is_global_target && !self.mock_config_call_is_safe_for_global(prop, cfg_call)
                    {
                        return false;
                    }
                    cur = gp_id;
                }
                _ => return self.call_is_unescaped_statement(cur),
            }
        }
    }

    pub(super) fn validate_vi_stub_global_call(
        &mut self,
        node_id: NodeId,
        call: &CallExpression<'a>,
    ) -> bool {
        if !self.call_is_unescaped_statement(node_id) {
            return false;
        }
        if call.arguments.len() != 2 {
            return false;
        }
        let Some(name_expr) = call.arguments.first().and_then(|a| a.as_expression()) else {
            return false;
        };
        let Some((stub_name, escaped)) = static_string_literal(name_expr, self.source) else {
            return false;
        };
        if escaped || stub_name.is_empty() || is_protected_js_global_stub_target(&stub_name) {
            return false;
        }
        let Some(val_expr) = call.arguments.get(1).and_then(|a| a.as_expression()) else {
            return false;
        };

        if !self.validate_stub_global_value(val_expr) {
            return false;
        }

        self.stubbed_globals.insert(stub_name);
        true
    }

    pub(super) fn validate_stub_global_value(&mut self, expr: &Expression<'a>) -> bool {
        let unwrapped = unwrap_ts_and_parens(expr);
        // Case A: local non-exported `const` mock variable (e.g. `const mockFetch = vi.fn(); vi.stubGlobal('fetch', mockFetch);`)
        if let Expression::Identifier(id) = unwrapped {
            if id.name.as_str() == "undefined" && self.ref_symbol(id).is_none() {
                return true;
            }
            let Some(sym) = self.ref_symbol(id) else {
                return false;
            };
            return self.validate_stub_global_const_symbol(sym);
        }
        self.expr_is_safe_stub_global_inline(unwrapped)
    }

    pub(super) fn validate_stub_global_const_symbol(&mut self, sym: SymbolId) -> bool {
        if self.validated_stub_const_symbols.contains_key(&sym) {
            return true;
        }
        let flags = self.scoping.symbol_flags(sym);
        // Must be a `const` variable (never parameter, import, function, let, var).
        if !flags.contains(SymbolFlags::ConstVariable) {
            return false;
        }
        let decl_node_id = self.scoping.symbol_declaration(sym);

        // Must NOT be exported (`export const f = vi.fn();`, `export { f };`, or `export default f;`).
        for kind in self.nodes.ancestor_kinds(decl_node_id) {
            match kind {
                AstKind::ExportDeclaration(_)
                | AstKind::ExportNamedDeclaration(_)
                | AstKind::ExportDefaultDeclaration(_) => return false,
                AstKind::Function(_) | AstKind::ArrowFunctionExpression(_) => break,
                _ => {}
            }
        }
        let sym_name = self.scoping.symbol_name(sym);
        for (nid, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(nid) {
                continue;
            }
            if let AstKind::ExportNamedDeclaration(exp) = node.kind()
                && !exp.export_kind.is_type()
                && exp
                    .specifiers
                    .iter()
                    .any(|sp| !sp.export_kind.is_type() && sp.local.name().as_str() == sym_name)
            {
                return false;
            }
        }

        // Find the `VariableDeclarator` and verify its initializer is a safe inline stub value.
        let declarator = std::iter::once(self.nodes.get_node(decl_node_id))
            .chain(self.nodes.ancestors(decl_node_id))
            .find_map(|n| match n.kind() {
                AstKind::VariableDeclarator(vd) => Some((n.id(), vd)),
                _ => None,
            });
        let Some((vd_node_id, vd)) = declarator else {
            return false;
        };
        let Some(init) = &vd.init else {
            return false;
        };
        if !self.expr_is_safe_stub_global_inline(unwrap_ts_and_parens(init)) {
            return false;
        }
        self.validated_stub_const_symbols.insert(sym, vd_node_id);
        true
    }

    pub(super) fn expr_is_safe_stub_global_inline(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::StringLiteral(_) => true,
            Expression::Identifier(id) => {
                // Only unresolved global `undefined` is allowed; shadowed `undefined` is rejected!
                id.name.as_str() == "undefined" && self.ref_symbol(id).is_none()
            }
            Expression::TemplateLiteral(tpl) => tpl
                .expressions
                .iter()
                .all(|e| self.expr_is_safe_stub_global_inline(e)),
            Expression::UnaryExpression(u) => {
                matches!(
                    u.operator,
                    UnaryOperator::UnaryPlus
                        | UnaryOperator::UnaryNegation
                        | UnaryOperator::LogicalNot
                        | UnaryOperator::BitwiseNot
                        | UnaryOperator::Void
                ) && self.expr_is_safe_stub_global_inline(&u.argument)
            }
            Expression::BinaryExpression(b) => {
                self.expr_is_safe_stub_global_inline(&b.left)
                    && self.expr_is_safe_stub_global_inline(&b.right)
            }
            Expression::ArrayExpression(arr) => arr.elements.iter().all(|el| match el {
                oxc_ast::ast::ArrayExpressionElement::Elision(_) => true,
                oxc_ast::ast::ArrayExpressionElement::SpreadElement(_) => false,
                other => other
                    .as_expression()
                    .is_some_and(|e| self.expr_is_safe_stub_global_inline(e)),
            }),
            Expression::ObjectExpression(obj) => obj.properties.iter().all(|p| match p {
                ObjectPropertyKind::SpreadProperty(_) | ObjectPropertyKind::MethodProperty(_) => {
                    false
                }
                ObjectPropertyKind::ObjectProperty(op) => {
                    !op.key.is_computed() && self.expr_is_safe_stub_global_inline(&op.value)
                }
            }),
            Expression::ArrowFunctionExpression(arrow) => self.arrow_is_pure_constant_stub(arrow),
            Expression::CallExpression(call) => self.call_is_safe_stub_vi_fn_chain(call),
            // Reject `FunctionExpression` (`function() { return this; }`), arbitrary calls, variables, etc.
            _ => false,
        }
    }

    /// Validates that an arrow function installed into `vi.stubGlobal` or a global spy:
    /// - has non-evaluative parameters (no default values!),
    /// - NEVER references its own parameters, `this`, `arguments`, or globals,
    /// - only returns pure constant expressions (or has an empty block body `{}`).
    pub(super) fn arrow_is_pure_constant_stub(
        &self,
        arrow: &oxc_ast::ast::ArrowFunctionExpression<'_>,
    ) -> bool {
        // Reject any default parameter initializers (`(x, y = box.push(x)) => 0`) or computed keys.
        for param in &arrow.params.items {
            if param_has_default_or_computed(param) {
                return false;
            }
        }
        if let Some(rest) = &arrow.params.rest
            && matches!(rest.rest.argument, BindingPattern::AssignmentPattern(_))
        {
            return false;
        }

        match &arrow.body {
            oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) => {
                // Block body: allow empty `{}` or single `return <safe_const>;`
                if body.statements.is_empty() {
                    return true;
                }
                if body.statements.len() == 1
                    && let Some(Statement::ReturnStatement(ret)) = body.statements.first()
                {
                    return ret
                        .argument
                        .as_ref()
                        .is_none_or(|arg| self.expr_is_safe_stub_global_inline(arg));
                }
                false
            }
            other => other
                .as_expression()
                .is_some_and(|e| self.expr_is_safe_stub_global_inline(e)),
        }
    }

    pub(super) fn call_is_safe_stub_vi_fn_chain(&self, call: &CallExpression<'_>) -> bool {
        let Expression::StaticMemberExpression(member) = unwrap_parens(&call.callee) else {
            return false;
        };
        let prop = member.property.name.as_str();
        if prop == "fn" && self.is_vi_receiver(&member.object) {
            return call.arguments.is_empty()
                || (call.arguments.len() == 1
                    && call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .is_some_and(|e| self.expr_is_safe_stub_global_inline(e)));
        }
        if SAFE_MOCK_CONFIG_METHODS.contains(&prop)
            && self.mock_config_call_is_safe_for_global(prop, call)
            && let Expression::CallExpression(prev_call) = unwrap_parens(&member.object)
        {
            return self.call_is_safe_stub_vi_fn_chain(prev_call);
        }
        false
    }

    pub(super) fn mock_config_call_is_safe_for_global(
        &self,
        method: &str,
        call: &CallExpression<'_>,
    ) -> bool {
        let first_arg = call.arguments.first().and_then(|a| a.as_expression());
        match method {
            "mockClear" | "mockReset" | "mockRestore" => call.arguments.is_empty(),
            "mockName" => {
                call.arguments.len() == 1
                    && first_arg
                        .and_then(|e| static_string_literal(e, self.source))
                        .is_some_and(|(_, esc)| !esc)
            }
            "mockReturnValue"
            | "mockReturnValueOnce"
            | "mockResolvedValue"
            | "mockResolvedValueOnce"
            | "mockRejectedValue"
            | "mockRejectedValueOnce" => {
                call.arguments.is_empty()
                    || (call.arguments.len() == 1
                        && first_arg.is_some_and(|e| self.expr_is_safe_stub_global_inline(e)))
            }
            "mockImplementation" | "mockImplementationOnce" => {
                call.arguments.len() == 1
                    && first_arg.is_some_and(|e| match unwrap_ts_and_parens(e) {
                        Expression::ArrowFunctionExpression(arrow) => {
                            self.arrow_is_pure_constant_stub(arrow)
                        }
                        _ => false,
                    })
            }
            _ => false,
        }
    }
}
