use oxc_ast::AstKind;
use oxc_ast::ast::{Expression, UnaryOperator};
use oxc_semantic::{NodeId, SymbolId};
use oxc_span::GetSpan;

use super::PolicyCtx;
use super::constants::*;
use crate::js_guard::parse::{
    expr_span, static_string_literal, unwrap_parens, unwrap_ts_and_parens,
};
impl<'a> PolicyCtx<'a> {
    fn is_readonly_type_check(&self, node_id: NodeId) -> bool {
        let p = self.nodes.parent_id(node_id);
        match self.nodes.kind(p) {
            AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof => true,
            AstKind::BinaryExpression(b)
                if b.operator == oxc_ast::ast::BinaryOperator::Instanceof
                    && expr_span(&b.right) == self.nodes.kind(node_id).span() =>
            {
                true
            }
            _ => false,
        }
    }

    fn is_allowed_candidate_object_ref(&self, node_id: NodeId) -> bool {
        let p = self.nodes.parent_id(node_id);
        let span = self.nodes.kind(node_id).span();
        match self.nodes.kind(p) {
            AstKind::StaticMemberExpression(m) if expr_span(&m.object) == span => {
                let prop = m.property.name.as_str();
                let gp = self.nodes.parent_id(p);
                let is_direct_call = gp != p
                    && matches!(
                        self.nodes.kind(gp),
                        AstKind::CallExpression(c) if expr_span(&c.callee) == m.span
                    );
                is_direct_call
                    && matches!(
                        prop,
                        "keys"
                            | "values"
                            | "entries"
                            | "fromEntries"
                            | "assign"
                            | "is"
                            | "hasOwn"
                            | "freeze"
                            | "seal"
                            | "isFrozen"
                            | "isSealed"
                            | "isExtensible"
                            | "preventExtensions"
                            | "create"
                    )
            }
            AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof => true,
            AstKind::BinaryExpression(b)
                if b.operator == oxc_ast::ast::BinaryOperator::Instanceof
                    && expr_span(&b.right) == span =>
            {
                true
            }
            AstKind::CallExpression(c) => expr_span(unwrap_parens(&c.callee)) == span,
            AstKind::NewExpression(ne) => expr_span(unwrap_parens(&ne.callee)) == span,
            _ => false,
        }
    }

    fn candidate_identifier_reference_is_forbidden(
        &self,
        node_id: NodeId,
        id: &oxc_ast::ast::IdentifierReference<'_>,
        name: &str,
    ) -> bool {
        if name == "Reflect"
            || matches!(
                name,
                "stacks"
                    | "showDiff"
                    | "matcherResult"
                    | "ChaiAssertionError"
                    | "JestAssertionError"
            )
        {
            return true;
        }
        let is_unresolved = self.ref_symbol(id).is_none();
        if name == "Proxy" && is_unresolved {
            let p = self.nodes.parent_id(node_id);
            if !matches!(
                self.nodes.kind(p),
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof
            ) {
                return true;
            }
        }
        if name == "Error" && is_unresolved && self.ident_is_aliased_value(node_id) {
            return true;
        }
        if name == "Object" && is_unresolved && !self.is_allowed_candidate_object_ref(node_id) {
            return true;
        }
        ((name == "process" && is_unresolved)
            || self
                .ref_symbol(id)
                .is_some_and(|sym| self.process_namespace_symbols.contains(&sym)))
            && !self.is_direct_static_member_object(node_id)
    }

    fn is_allowed_unresolved_require_or_module(&self, node_id: NodeId, name: &str) -> bool {
        let p = self.nodes.parent_id(node_id);
        let span = self.nodes.kind(node_id).span();
        match (name, self.nodes.kind(p)) {
            (_, AstKind::UnaryExpression(u)) if u.operator == UnaryOperator::Typeof => true,
            ("require", AstKind::CallExpression(call)) => {
                expr_span(unwrap_parens(&call.callee)) == span
            }
            ("require", AstKind::StaticMemberExpression(m))
                if !self.is_candidate
                    && m.property.name.as_str() == "resolve"
                    && expr_span(unwrap_parens(&m.object)) == span =>
            {
                let gp = self.nodes.parent_id(p);
                gp != p
                    && matches!(
                        self.nodes.kind(gp),
                        AstKind::CallExpression(c) if expr_span(unwrap_parens(&c.callee)) == m.span
                    )
            }
            ("module", AstKind::StaticMemberExpression(m))
                if m.property.name.as_str() == "exports"
                    && expr_span(unwrap_parens(&m.object)) == span =>
            {
                true
            }
            _ => false,
        }
    }

    pub(super) fn identifier_reference_is_forbidden(
        &self,
        node_id: NodeId,
        id: &oxc_ast::ast::IdentifierReference<'_>,
    ) -> bool {
        let name = id.name.as_str();
        let is_unresolved = self.ref_symbol(id).is_none();

        if matches!(
            name,
            "eval"
                | "Function"
                | "AsyncFunction"
                | "GeneratorFunction"
                | "AsyncGeneratorFunction"
                | "createRequire"
                | "_linkedBinding"
        ) && is_unresolved
            && !self.is_readonly_type_check(node_id)
        {
            return true;
        }
        if self.is_candidate && self.candidate_identifier_reference_is_forbidden(node_id, id, name)
        {
            return true;
        }
        if matches!(name, "require" | "module")
            && is_unresolved
            && !self.is_allowed_unresolved_require_or_module(node_id, name)
        {
            return true;
        }
        if name == self.profile.runner_helper_name()
            && is_unresolved
            && !self.vi_reference_is_validated(node_id)
        {
            return true;
        }
        if is_reserved_js_assertion_name(name)
            && is_unresolved
            && !self.assertion_reference_is_safe(node_id, name)
        {
            return true;
        }
        is_global_object_name(name)
            && is_unresolved
            && !self.validated_spy_global_nodes.contains(&node_id)
            && !self.unresolved_global_object_reference_is_safe(node_id, name)
    }

    pub(super) fn ident_is_aliased_value(&self, node_id: NodeId) -> bool {
        let mut cur = node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSTypeAssertion(_) => cur = parent_id,
                AstKind::VariableDeclarator(vd) => {
                    return vd
                        .init
                        .as_ref()
                        .is_some_and(|e| expr_span(e) == self.nodes.kind(cur).span());
                }
                AstKind::AssignmentExpression(a) => {
                    return expr_span(&a.right) == self.nodes.kind(cur).span();
                }
                _ => return false,
            }
        }
    }

    pub(super) fn is_direct_static_member_object(&self, node_id: NodeId) -> bool {
        let p = self.nodes.parent_id(node_id);
        match self.nodes.kind(p) {
            AstKind::StaticMemberExpression(m) => {
                expr_span(&m.object) == self.nodes.kind(node_id).span()
            }
            _ => false,
        }
    }

    pub(super) fn is_direct_static_method_call_receiver(&self, node_id: NodeId) -> bool {
        let p = self.nodes.parent_id(node_id);
        if let AstKind::StaticMemberExpression(m) = self.nodes.kind(p)
            && expr_span(&m.object) == self.nodes.kind(node_id).span()
        {
            let gp = self.nodes.parent_id(p);
            return matches!(self.nodes.kind(gp), AstKind::CallExpression(c) if expr_span(&c.callee) == self.nodes.kind(p).span());
        }
        false
    }

    pub(super) fn vi_reference_is_validated(&self, ident_node_id: NodeId) -> bool {
        let p = self.nodes.parent_id(ident_node_id);
        if let AstKind::StaticMemberExpression(m) = self.nodes.kind(p)
            && expr_span(&m.object) == self.nodes.kind(ident_node_id).span()
        {
            let gp = self.nodes.parent_id(p);
            if self.validated_vi_call_nodes.contains(&gp) {
                return true;
            }
        }
        false
    }

    fn global_object_direct_nullish_or_typeof(&self, node_id: NodeId) -> Option<bool> {
        let p = self.nodes.parent_id(node_id);
        match self.nodes.kind(p) {
            AstKind::UnaryExpression(u)
                if matches!(
                    u.operator,
                    UnaryOperator::Typeof | UnaryOperator::LogicalNot
                ) =>
            {
                Some(true)
            }
            AstKind::BinaryExpression(b)
                if matches!(
                    b.operator,
                    oxc_ast::ast::BinaryOperator::StrictEquality
                        | oxc_ast::ast::BinaryOperator::StrictInequality
                        | oxc_ast::ast::BinaryOperator::Equality
                        | oxc_ast::ast::BinaryOperator::Inequality
                ) =>
            {
                let my_span = self.nodes.kind(node_id).span();
                let other = if expr_span(&b.left) == my_span {
                    &b.right
                } else {
                    &b.left
                };
                Some(match unwrap_parens(other) {
                    Expression::NullLiteral(_) => true,
                    Expression::Identifier(id) if id.name.as_str() == "undefined" => true,
                    _ => false,
                })
            }
            _ => None,
        }
    }

    fn global_object_computed_member_is_safe(
        &self,
        m: &oxc_ast::ast::ComputedMemberExpression<'_>,
        saw_member: bool,
        prev_method_or_prop: Option<&str>,
    ) -> bool {
        if self.is_candidate || !saw_member {
            return false;
        }
        if let Some((k, esc)) = static_string_literal(&m.expression, self.source) {
            return !esc && !is_dangerous_computed_key(&k);
        }
        matches!(unwrap_parens(&m.expression), Expression::NumericLiteral(_))
            && prev_method_or_prop.is_some_and(|pm| SAFE_PURE_STRING_OR_ARRAY_METHODS.contains(&pm))
    }

    /// Validates that an unresolved global object reference (`globalThis`, `window`, `self`,
    /// `frames`, `top`, `parent`, `global`) is ONLY used in read-only benign ways.
    pub(super) fn unresolved_global_object_reference_is_safe(
        &self,
        node_id: NodeId,
        _name: &str,
    ) -> bool {
        if let Some(direct) = self.global_object_direct_nullish_or_typeof(node_id) {
            return direct;
        }

        let mut cur = node_id;
        let mut saw_member = false;
        let mut prev_method_or_prop: Option<&str> = None;

        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return saw_member;
            }
            let cur_span = self.nodes.kind(cur).span();
            match self.nodes.kind(parent_id) {
                AstKind::ChainExpression(_) | AstKind::TSNonNullExpression(_) => cur = parent_id,
                AstKind::ParenthesizedExpression(_) => {
                    if !saw_member {
                        return false;
                    }
                    cur = parent_id;
                }
                AstKind::StaticMemberExpression(m) => {
                    if expr_span(&m.object) != cur_span {
                        return saw_member;
                    }
                    let prop = m.property.name.as_str();
                    if !saw_member && prop == self.profile.runner_helper_name() {
                        let gp = self.nodes.parent_id(parent_id);
                        return matches!(self.nodes.kind(gp), AstKind::StaticMemberExpression(_))
                            && self
                                .validated_vi_call_nodes
                                .contains(&self.nodes.parent_id(gp));
                    }
                    if !saw_member
                        && matches!(
                            self.nodes.parent_kind(parent_id),
                            AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof
                        )
                    {
                        return true;
                    }
                    if !saw_member
                        && !self.is_candidate
                        && is_reserved_js_assertion_name(prop)
                        && self.assertion_reference_is_safe(parent_id, prop)
                    {
                        return true;
                    }
                    let is_safe_css_or_rect_top = prop == "top"
                        && matches!(
                            prev_method_or_prop,
                            Some("getBoundingClientRect" | "getComputedStyle" | "style")
                        );
                    if (!is_safe_css_or_rect_top && is_dangerous_global_chain_member(prop))
                        || (!saw_member && prop == "open")
                    {
                        return false;
                    }
                    saw_member = true;
                    prev_method_or_prop = Some(prop);
                    cur = parent_id;
                }
                AstKind::ComputedMemberExpression(m) => {
                    if expr_span(&m.object) != cur_span {
                        return saw_member;
                    }
                    if !self.global_object_computed_member_is_safe(
                        m,
                        saw_member,
                        prev_method_or_prop,
                    ) {
                        return false;
                    }
                    prev_method_or_prop = None;
                    cur = parent_id;
                }
                AstKind::CallExpression(call) => {
                    if expr_span(&call.callee) != cur_span {
                        return saw_member;
                    }
                    if !saw_member {
                        return false;
                    }
                    cur = parent_id;
                }
                AstKind::AssignmentExpression(a) => {
                    if expr_span(&a.right) == cur_span {
                        return saw_member;
                    }
                    return !self.is_candidate
                        && saw_member
                        && !self.assignment_is_forbidden(&a.left, &a.right, a.operator);
                }
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Delete => return false,
                _ => return saw_member,
            }
        }
    }

    // -----------------------------------------------------------------------
    // Pass 5: Audit all references to tracked symbol sets
    // -----------------------------------------------------------------------
    pub(super) fn audit_tracked_symbols(&mut self) {
        // 5a. Imported assertion symbols: NEVER reassigned, NEVER mutated, NEVER escaped!
        let assertion_syms: Vec<SymbolId> =
            self.imported_assertion_symbols.iter().copied().collect();
        for sym in assertion_syms {
            let name = self.scoping.symbol_name(sym);
            for reference in self.scoping.get_resolved_references(sym) {
                if reference.is_write() {
                    self.rejected = true;
                    return;
                }
                let ref_node = reference.node_id();
                if self.is_in_erased_ts_context(ref_node) {
                    continue;
                }
                if !self.assertion_reference_is_safe_with_sym(ref_node, name, Some(sym)) {
                    self.rejected = true;
                    return;
                }
            }
        }

        // 5b. `vi` symbols: ONLY allowed inside validated `vi.*` calls!
        let vi_syms: Vec<SymbolId> = self.vi_symbols.iter().copied().collect();
        for sym in vi_syms {
            for reference in self.scoping.get_resolved_references(sym) {
                if reference.is_write() {
                    self.rejected = true;
                    return;
                }
                let ref_node = reference.node_id();
                if self.is_in_erased_ts_context(ref_node) {
                    continue;
                }
                if !self.vi_reference_is_validated(ref_node) {
                    self.rejected = true;
                    return;
                }
            }
        }

        // 5c. Validated `const` mock variables installed via `vi.stubGlobal('<name>', f)`:
        //     every reference MUST be either the `vi.stubGlobal` arg, a safe mock config call
        //     in discarded statement position, `vi.mocked(f).<safe>`, or a standalone trusted `expect(f...)`.
        let stub_syms: Vec<SymbolId> = self.validated_stub_const_symbols.keys().copied().collect();
        for sym in stub_syms {
            for reference in self.scoping.get_resolved_references(sym) {
                if reference.is_write() {
                    self.rejected = true;
                    return;
                }
                let ref_node = reference.node_id();
                if self.is_in_erased_ts_context(ref_node) {
                    continue;
                }
                if !self.stub_const_reference_is_safe(ref_node) {
                    self.rejected = true;
                    return;
                }
            }
        }

        // 5d. Tainted DOM parameter symbols & their derived aliases (`window`, `self`, `d`, `a1..a12`):
        //     every reference MUST remain strictly confined (no returns, no arbitrary calls/sinks,
        //     no container stores, no mutations, no indexing, no non-standalone assignments).
        let tainted_syms: Vec<SymbolId> = self.tainted_dom_symbols.iter().copied().collect();
        for sym in tainted_syms {
            for reference in self.scoping.get_resolved_references(sym) {
                let ref_node = reference.node_id();
                if self.is_in_erased_ts_context(ref_node) {
                    continue;
                }
                if !self.tainted_dom_reference_is_confined(ref_node) {
                    self.rejected = true;
                    return;
                }
            }
        }

        // 5e. Candidate `Promise` `reject` callbacks (`new Promise((_, reject) => ...)` and
        //     `const { reject } = Promise.withResolvers()`): every reference MUST be a direct call
        //     callee (whose argument is allowlisted in `call_is_forbidden`), preventing smuggling
        //     `reject` to opaque helpers (`pass(reject)`) or `reject.call(null, forged)`.
        if self.is_candidate {
            let reject_syms: Vec<SymbolId> = self.promise_reject_symbols.iter().copied().collect();
            for sym in reject_syms {
                for reference in self.scoping.get_resolved_references(sym) {
                    let ref_node = reference.node_id();
                    if self.is_in_erased_ts_context(ref_node) {
                        continue;
                    }
                    if !self.is_direct_call_callee(ref_node) {
                        self.rejected = true;
                        return;
                    }
                }
            }
        }
    }

    pub(super) fn safe_vi_mocked_target_key(
        &self,
        expr: &Expression<'_>,
    ) -> Option<Option<String>> {
        let mut cur = unwrap_ts_and_parens(expr);
        let mut stepped = false;
        let mut steps = 0usize;
        while steps < 8 {
            steps += 1;
            match cur {
                Expression::Identifier(id) => {
                    let name = id.name.as_str();
                    if is_global_object_name(name)
                        || is_protected_js_binding_name(name)
                        || self.ref_symbol(id).is_some_and(|sym| {
                            self.tainted_dom_symbols.contains(&sym)
                                || self.imported_assertion_symbols.contains(&sym)
                                || self.vi_symbols.contains(&sym)
                        })
                    {
                        return None;
                    }
                    return Some(if stepped {
                        None
                    } else {
                        Some(name.to_string())
                    });
                }
                Expression::StaticMemberExpression(m) => {
                    let prop = m.property.name.as_str();
                    if is_dangerous_global_chain_member(prop) || is_dangerous_computed_key(prop) {
                        return None;
                    }
                    stepped = true;
                    cur = unwrap_ts_and_parens(&m.object);
                }
                _ => return None,
            }
        }
        None
    }

    pub(super) fn assertion_reference_is_safe(&self, ident_node_id: NodeId, name: &str) -> bool {
        self.assertion_reference_is_safe_with_sym(ident_node_id, name, None)
    }

    fn nested_assertion_member_is_safe(&self, member_id: NodeId, prop: &str) -> bool {
        let gp = self.nodes.parent_id(member_id);
        match self.nodes.kind(gp) {
            AstKind::CallExpression(call)
                if expr_span(&call.callee) == self.nodes.kind(member_id).span() =>
            {
                if prop == "expect" {
                    self.expect_call_ends_in_safe_matcher(gp)
                } else {
                    !self.vi_chain_has_dangerous_continuation(gp, false)
                }
            }
            AstKind::StaticMemberExpression(m2)
                if expr_span(&m2.object) == self.nodes.kind(member_id).span() =>
            {
                let m2_prop = m2.property.name.as_str();
                if prop == "expect" && !ALLOWED_EXPECT_STATIC_MEMBERS.contains(&m2_prop) {
                    return false;
                }
                if prop != "expect" && !ALLOWED_ASSERT_METHODS.contains(&m2_prop) {
                    return false;
                }
                let ggp = self.nodes.parent_id(gp);
                if matches!(
                    self.nodes.kind(ggp),
                    AstKind::CallExpression(c) if expr_span(&c.callee) == self.nodes.kind(gp).span()
                ) {
                    if prop == "expect" && matches!(m2_prop, "soft" | "poll") {
                        return self.expect_call_ends_in_safe_matcher(ggp);
                    }
                    return !self.vi_chain_has_dangerous_continuation(ggp, false);
                }
                false
            }
            _ => false,
        }
    }

    fn vitest_namespace_member_is_safe(&self, member_id: NodeId, prop: &str) -> bool {
        if prop == self.profile.runner_helper_name() {
            let gp = self.nodes.parent_id(member_id);
            return gp != member_id
                && matches!(self.nodes.kind(gp), AstKind::StaticMemberExpression(_))
                && self
                    .validated_vi_call_nodes
                    .contains(&self.nodes.parent_id(gp));
        }
        if self
            .profile
            .allowed_runner_non_assertion_exports()
            .contains(&prop)
        {
            let gp = self.nodes.parent_id(member_id);
            return gp != member_id
                && matches!(
                    self.nodes.kind(gp),
                    AstKind::CallExpression(c)
                        if expr_span(&c.callee) == self.nodes.kind(member_id).span()
                )
                && !self.vi_chain_has_dangerous_continuation(gp, false);
        }
        false
    }

    fn assertion_static_member_is_safe(
        &self,
        member_id: NodeId,
        prop: &str,
        is_expect_role: bool,
        sym: Option<SymbolId>,
    ) -> bool {
        if matches!(
            self.nodes.parent_kind(member_id),
            AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof
        ) {
            return true;
        }
        if is_expect_role {
            if !ALLOWED_EXPECT_STATIC_MEMBERS.contains(&prop) {
                return false;
            }
            let gp = self.nodes.parent_id(member_id);
            if let AstKind::CallExpression(call) = self.nodes.kind(gp)
                && expr_span(&call.callee) == self.nodes.kind(member_id).span()
            {
                return if matches!(prop, "soft" | "poll") {
                    self.expect_call_ends_in_safe_matcher(gp)
                } else {
                    !self.vi_chain_has_dangerous_continuation(gp, false)
                };
            }
            return false;
        }
        if matches!(prop, "strict" | "assert" | "expect") {
            return self.nested_assertion_member_is_safe(member_id, prop);
        }
        if sym.is_some_and(|s| self.vitest_namespace_symbols.contains(&s))
            && self.vitest_namespace_member_is_safe(member_id, prop)
        {
            return true;
        }
        if !ALLOWED_ASSERT_METHODS.contains(&prop) {
            return false;
        }
        let gp = self.nodes.parent_id(member_id);
        matches!(
            self.nodes.kind(gp),
            AstKind::CallExpression(c) if expr_span(&c.callee) == self.nodes.kind(member_id).span()
        ) && !self.vi_chain_has_dangerous_continuation(gp, false)
    }

    pub(super) fn assertion_reference_is_safe_with_sym(
        &self,
        ident_node_id: NodeId,
        name: &str,
        sym: Option<SymbolId>,
    ) -> bool {
        let p = self.nodes.parent_id(ident_node_id);
        if matches!(
            self.nodes.kind(p),
            AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof
        ) {
            return true;
        }
        let is_expect_role =
            name == "expect" || sym.is_some_and(|s| self.imported_expect_symbols.contains(&s));
        let ident_span = self.nodes.kind(ident_node_id).span();

        match self.nodes.kind(p) {
            AstKind::CallExpression(call) if expr_span(&call.callee) == ident_span => {
                if is_expect_role {
                    self.expect_call_ends_in_safe_matcher(p)
                } else {
                    !self.vi_chain_has_dangerous_continuation(p, false)
                }
            }
            AstKind::StaticMemberExpression(m) if expr_span(&m.object) == ident_span => self
                .assertion_static_member_is_safe(p, m.property.name.as_str(), is_expect_role, sym),
            _ => false,
        }
    }
}
