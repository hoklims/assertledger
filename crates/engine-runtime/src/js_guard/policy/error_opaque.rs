use oxc_ast::AstKind;
use oxc_ast::ast::{
    AssignmentTarget, BindingPattern, CallExpression, Expression, FormalParameter,
    ObjectPropertyKind, Statement, UnaryOperator,
};
use oxc_semantic::{NodeId, SymbolId};
use oxc_span::GetSpan;

use super::PolicyCtx;
use super::constants::*;
use crate::js_guard::parse::{expr_span, static_string_literal, unwrap_ts_and_parens};
impl<'a> PolicyCtx<'a> {
    fn detect_asymmetric_protected_ctor(&mut self) {
        for node in self.nodes.iter() {
            if let AstKind::CallExpression(call) = node.kind()
                && let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&call.callee)
                && m.property.name.as_str() == "any"
                && call
                    .arguments
                    .first()
                    .and_then(|a| a.as_expression())
                    .is_some_and(|arg| {
                        matches!(
                            unwrap_ts_and_parens(arg),
                            Expression::Identifier(id)
                                if matches!(id.name.as_str(), "Function" | "Object")
                                    && self.ref_symbol(id).is_none()
                        )
                    })
            {
                self.uses_asymmetric_protected_ctor = true;
                break;
            }
        }
    }

    fn collect_error_subclasses(&mut self) {
        for _ in 0..8 {
            let mut changed = false;
            for (nid, node) in self.nodes.iter_enumerated() {
                let AstKind::Class(cls) = node.kind() else {
                    continue;
                };
                let Some(heritage) = &cls.heritage else {
                    continue;
                };
                let extends_error = match unwrap_ts_and_parens(&heritage.expression) {
                    Expression::Identifier(id) => {
                        is_error_ctor_name(id.name.as_str())
                            || self
                                .ref_symbol(id)
                                .is_some_and(|s| self.error_subclass_symbols.contains(&s))
                    }
                    Expression::StaticMemberExpression(m) => {
                        is_error_ctor_name(m.property.name.as_str())
                    }
                    _ => false,
                };
                if !extends_error {
                    continue;
                }
                if !self.error_subclass_spans.contains(&cls.span) {
                    self.error_subclass_spans.push(cls.span);
                    changed = true;
                }
                if let Some(cid) = &cls.id
                    && let Some(sym) = cid.symbol_id.get()
                {
                    changed |= self.error_subclass_symbols.insert(sym);
                }
                if let AstKind::VariableDeclarator(vd) = self.nodes.parent_kind(nid)
                    && let BindingPattern::BindingIdentifier(bid) = &vd.id
                    && let Some(sym) = bid.symbol_id.get()
                {
                    changed |= self.error_subclass_symbols.insert(sym);
                }
            }
            if !changed {
                break;
            }
        }
    }

    fn propagate_error_local_symbols(&mut self) {
        for _ in 0..8 {
            let mut changed = false;
            for node in self.nodes.iter() {
                match node.kind() {
                    AstKind::VariableDeclarator(vd) => {
                        if let Some(init) = &vd.init
                            && self.expr_is_error_instance_or_local(init)
                            && let BindingPattern::BindingIdentifier(bid) = &vd.id
                            && let Some(sym) = bid.symbol_id.get()
                        {
                            changed |= self.error_local_symbols.insert(sym);
                        }
                    }
                    AstKind::AssignmentExpression(assign) => {
                        if self.expr_is_error_instance_or_local(&assign.right)
                            && let AssignmentTarget::AssignmentTargetIdentifier(lhs_id) =
                                &assign.left
                            && let Some(sym) = self.ref_symbol(lhs_id)
                        {
                            changed |= self.error_local_symbols.insert(sym);
                        }
                    }
                    AstKind::ForOfStatement(fo) if self.uses_asymmetric_protected_ctor => {
                        if self.expr_is_error_instance_or_local(&fo.right)
                            && let oxc_ast::ast::ForStatementLeft::VariableDeclaration(vd) =
                                &fo.left
                        {
                            for decl in &vd.declarations {
                                collect_binding_symbols(&decl.id, &mut |sym, _| {
                                    changed |= self.error_local_symbols.insert(sym);
                                });
                            }
                        }
                    }
                    AstKind::CallExpression(call) => {
                        let Expression::Identifier(callee_id) = unwrap_ts_and_parens(&call.callee)
                        else {
                            continue;
                        };
                        let Some(callee_sym) = self.ref_symbol(callee_id) else {
                            continue;
                        };
                        let Some(fp) = self.symbol_formal_parameters(callee_sym) else {
                            continue;
                        };
                        for (idx, arg) in call.arguments.iter().enumerate() {
                            if let Some(arg_expr) = arg.as_expression()
                                && self.expr_is_error_instance_or_local(arg_expr)
                                && let Some(param) = fp.items.get(idx)
                            {
                                collect_binding_symbols(&param.pattern, &mut |psym, _| {
                                    changed |= self.error_local_symbols.insert(psym);
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
            if !changed {
                break;
            }
        }
    }

    fn propagate_process_symbols(&mut self) {
        for _ in 0..4 {
            let mut changed = false;
            for node in self.nodes.iter() {
                match node.kind() {
                    AstKind::VariableDeclarator(vd) => {
                        if let Some(init) = &vd.init
                            && let BindingPattern::BindingIdentifier(bid) = &vd.id
                            && let Some(sym) = bid.symbol_id.get()
                        {
                            if self.expr_is_process_object(init, 0) {
                                changed |= self.process_namespace_symbols.insert(sym);
                            } else if self.expr_is_fn_returning_process(init) {
                                changed |= self.process_returning_fn_symbols.insert(sym);
                            }
                        }
                    }
                    AstKind::AssignmentExpression(assign) => {
                        if let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left
                            && let Some(sym) = self.ref_symbol(id)
                        {
                            if self.expr_is_process_object(&assign.right, 0) {
                                changed |= self.process_namespace_symbols.insert(sym);
                            } else if self.expr_is_fn_returning_process(&assign.right) {
                                changed |= self.process_returning_fn_symbols.insert(sym);
                            }
                        }
                    }
                    AstKind::Function(func) => {
                        if let Some(id) = &func.id
                            && let Some(sym) = id.symbol_id.get()
                            && let Some(body) = &func.body
                            && self.function_body_returns_process(body)
                        {
                            changed |= self.process_returning_fn_symbols.insert(sym);
                        }
                    }
                    _ => {}
                }
            }
            if !changed {
                break;
            }
        }
    }

    fn collect_promise_reject_symbols(&mut self) {
        for node in self.nodes.iter() {
            match node.kind() {
                AstKind::NewExpression(ne) => {
                    if matches!(
                        unwrap_ts_and_parens(&ne.callee),
                        Expression::Identifier(id)
                            if id.name.as_str() == "Promise" && self.ref_symbol(id).is_none()
                    ) && let Some(exec_arg) =
                        ne.arguments.first().and_then(|a| a.as_expression())
                    {
                        let params_opt: Option<&[FormalParameter<'_>]> =
                            match unwrap_ts_and_parens(exec_arg) {
                                Expression::ArrowFunctionExpression(a) => {
                                    Some(a.params.items.as_slice())
                                }
                                Expression::FunctionExpression(f) => {
                                    Some(f.params.items.as_slice())
                                }
                                Expression::Identifier(fn_id) => self
                                    .ref_symbol(fn_id)
                                    .and_then(|sym| self.symbol_formal_parameters(sym))
                                    .map(|fp| fp.items.as_slice()),
                                _ => None,
                            };
                        if let Some(params) = params_opt
                            && let Some(reject_param) = params.get(1)
                        {
                            collect_binding_symbols(&reject_param.pattern, &mut |sym, _| {
                                self.promise_reject_symbols.insert(sym);
                            });
                        }
                    }
                }
                AstKind::VariableDeclarator(vd) => {
                    if let Some(init) = &vd.init
                        && let Expression::CallExpression(call) = unwrap_ts_and_parens(init)
                        && let Expression::StaticMemberExpression(m) =
                            unwrap_ts_and_parens(&call.callee)
                        && m.property.name.as_str() == "withResolvers"
                        && matches!(
                            unwrap_ts_and_parens(&m.object),
                            Expression::Identifier(id)
                                if id.name.as_str() == "Promise" && self.ref_symbol(id).is_none()
                        )
                    {
                        match &vd.id {
                            BindingPattern::BindingIdentifier(bid) => {
                                if let Some(sym) = bid.symbol_id.get() {
                                    self.promise_resolvers_symbols.insert(sym);
                                }
                            }
                            BindingPattern::ObjectPattern(obj) => {
                                for prop in &obj.properties {
                                    if static_property_key_name(&prop.key, self.source)
                                        .is_some_and(|k| k == "reject")
                                    {
                                        collect_binding_symbols(&prop.value, &mut |sym, _| {
                                            self.promise_reject_symbols.insert(sym);
                                        });
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn propagate_candidate_opaque_symbols(&mut self) {
        for _ in 0..8 {
            let mut changed = false;
            for node in self.nodes.iter() {
                match node.kind() {
                    AstKind::VariableDeclarator(vd) => {
                        let Some(init) = &vd.init else {
                            continue;
                        };
                        if self.expr_is_deserializer_source(init) {
                            collect_binding_symbols(&vd.id, &mut |sym, _| {
                                changed |= self.deserializer_symbols.insert(sym);
                            });
                        }
                        if self.expr_is_opaque_deserialized_object(init, 0) {
                            collect_binding_symbols(&vd.id, &mut |sym, _| {
                                changed |= self.opaque_object_symbols.insert(sym);
                            });
                        }
                        if let BindingPattern::BindingIdentifier(bid) = &vd.id
                            && let Some(sym) = bid.symbol_id.get()
                        {
                            if let Expression::Identifier(rid) = unwrap_ts_and_parens(init)
                                && self
                                    .ref_symbol(rid)
                                    .is_some_and(|s| self.promise_reject_symbols.contains(&s))
                            {
                                changed |= self.promise_reject_symbols.insert(sym);
                            }
                            if self.expr_is_fn_returning_opaque(init) {
                                changed |= self.opaque_returning_fn_symbols.insert(sym);
                            }
                        }
                    }
                    AstKind::Function(f) => {
                        if let Some(fid) = &f.id
                            && let Some(sym) = fid.symbol_id.get()
                            && let Some(body) = &f.body
                            && self.function_body_returns_opaque(body)
                        {
                            changed |= self.opaque_returning_fn_symbols.insert(sym);
                        }
                    }
                    AstKind::AssignmentExpression(assign) => match &assign.left {
                        AssignmentTarget::AssignmentTargetIdentifier(lhs_id) => {
                            if let Some(sym) = self.ref_symbol(lhs_id) {
                                if self.expr_is_deserializer_source(&assign.right) {
                                    changed |= self.deserializer_symbols.insert(sym);
                                }
                                if self.expr_is_opaque_deserialized_object(&assign.right, 0) {
                                    changed |= self.opaque_object_symbols.insert(sym);
                                }
                                if self.expr_is_fn_returning_opaque(&assign.right) {
                                    changed |= self.opaque_returning_fn_symbols.insert(sym);
                                }
                            }
                        }
                        AssignmentTarget::ComputedMemberExpression(cm) => {
                            let is_safe_static_key = match unwrap_ts_and_parens(&cm.expression) {
                                Expression::NumericLiteral(_) => true,
                                other => static_string_literal(other, self.source).is_some_and(
                                    |(k, escaped)| {
                                        !escaped
                                            && !matches!(
                                                k.as_str(),
                                                "name"
                                                    | "code"
                                                    | "stack"
                                                    | "stacks"
                                                    | "showDiff"
                                                    | "matcherResult"
                                                    | "actual"
                                                    | "expected"
                                                    | "operator"
                                                    | "__proto__"
                                                    | "constructor"
                                                    | "prototype"
                                            )
                                    },
                                ),
                            };
                            if !is_safe_static_key
                                && let Expression::Identifier(obj_id) =
                                    unwrap_ts_and_parens(&cm.object)
                                && let Some(sym) = self.ref_symbol(obj_id)
                            {
                                changed |= self.opaque_object_symbols.insert(sym);
                            }
                        }
                        _ => {}
                    },
                    AstKind::CallExpression(call) => {
                        if let Expression::StaticMemberExpression(m) =
                            unwrap_ts_and_parens(&call.callee)
                            && m.property.name.as_str() == "assign"
                            && matches!(
                                unwrap_ts_and_parens(&m.object),
                                Expression::Identifier(id) if id.name.as_str() == "Object"
                            )
                            && !self.object_assign_sources_are_strictly_safe_literals(call)
                            && let Some(arg0) =
                                call.arguments.first().and_then(|a| a.as_expression())
                            && let Expression::Identifier(tid) = unwrap_ts_and_parens(arg0)
                            && let Some(sym) = self.ref_symbol(tid)
                        {
                            changed |= self.opaque_object_symbols.insert(sym);
                        }
                    }
                    _ => {}
                }
            }
            if !changed {
                break;
            }
        }
    }

    pub(super) fn collect_error_subclasses_and_opaque_objects(&mut self) {
        self.detect_asymmetric_protected_ctor();
        self.collect_error_subclasses();
        self.propagate_error_local_symbols();
        self.propagate_process_symbols();
        if self.is_candidate {
            self.collect_promise_reject_symbols();
            self.propagate_candidate_opaque_symbols();
        }
    }

    pub(super) fn expr_is_deserializer_source(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|s| self.deserializer_symbols.contains(&s)),
            Expression::StaticMemberExpression(m) => self.expr_is_deserializer_source(&m.object),
            Expression::ComputedMemberExpression(m) => self.expr_is_deserializer_source(&m.object),
            Expression::NewExpression(ne) => match unwrap_ts_and_parens(&ne.callee) {
                Expression::Identifier(id) => {
                    self.ref_symbol(id)
                        .is_some_and(|s| self.deserializer_symbols.contains(&s))
                        || (self.ref_symbol(id).is_none()
                            && matches!(
                                id.name.as_str(),
                                "Response" | "Request" | "MessageChannel" | "BroadcastChannel"
                            ))
                }
                Expression::StaticMemberExpression(m) => {
                    self.expr_is_deserializer_source(&m.object)
                }
                _ => false,
            },
            Expression::CallExpression(call) => {
                if self.call_is_deserializer_or_json_require(call) {
                    return true;
                }
                match unwrap_ts_and_parens(&call.callee) {
                    Expression::StaticMemberExpression(m) => {
                        self.expr_is_deserializer_source(&m.object)
                    }
                    Expression::Identifier(id) => self
                        .ref_symbol(id)
                        .is_some_and(|s| self.deserializer_symbols.contains(&s)),
                    _ => false,
                }
            }
            _ => false,
        }
    }

    pub(super) fn function_body_returns_opaque(
        &self,
        body: &oxc_ast::ast::FunctionBody<'_>,
    ) -> bool {
        fn stmt_returns_opaque(ctx: &PolicyCtx<'_>, stmt: &Statement<'_>) -> bool {
            match stmt {
                Statement::ReturnStatement(ret) => ret
                    .argument
                    .as_ref()
                    .is_some_and(|e| ctx.expr_is_opaque_deserialized_object(e, 0)),
                Statement::BlockStatement(b) => b.body.iter().any(|s| stmt_returns_opaque(ctx, s)),
                Statement::IfStatement(ifs) => {
                    stmt_returns_opaque(ctx, &ifs.consequent)
                        || ifs
                            .alternate
                            .as_ref()
                            .is_some_and(|alt| stmt_returns_opaque(ctx, alt))
                }
                Statement::TryStatement(ts) => {
                    ts.block.body.iter().any(|s| stmt_returns_opaque(ctx, s))
                        || ts.handler.as_ref().is_some_and(|h| {
                            h.body.body.iter().any(|s| stmt_returns_opaque(ctx, s))
                        })
                        || ts
                            .finalizer
                            .as_ref()
                            .is_some_and(|f| f.body.iter().any(|s| stmt_returns_opaque(ctx, s)))
                }
                _ => false,
            }
        }
        body.statements.iter().any(|s| stmt_returns_opaque(self, s))
    }

    pub(super) fn expr_is_fn_returning_opaque(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::ArrowFunctionExpression(arrow) => {
                if let Some(body_expr) = arrow.body.as_expression() {
                    return self.expr_is_opaque_deserialized_object(body_expr, 0);
                }
                if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &arrow.body {
                    return self.function_body_returns_opaque(body);
                }
                false
            }
            Expression::FunctionExpression(f) => f
                .body
                .as_ref()
                .is_some_and(|body| self.function_body_returns_opaque(body)),
            _ => false,
        }
    }

    pub(super) fn object_assign_sources_are_strictly_safe_literals(
        &self,
        call: &CallExpression<'_>,
    ) -> bool {
        for arg in call.arguments.iter().skip(1) {
            let Some(expr) = arg.as_expression() else {
                return false;
            };
            let Expression::ObjectExpression(obj) = unwrap_ts_and_parens(expr) else {
                return false;
            };
            for prop in &obj.properties {
                match prop {
                    oxc_ast::ast::ObjectPropertyKind::SpreadProperty(_)
                    | oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => return false,
                    oxc_ast::ast::ObjectPropertyKind::ObjectProperty(p) => {
                        if p.key.is_computed() {
                            return false;
                        }
                        let Some(key) = static_property_key_name(&p.key, self.source) else {
                            return false;
                        };
                        if matches!(
                            key.as_str(),
                            "name"
                                | "code"
                                | "stack"
                                | "stacks"
                                | "showDiff"
                                | "matcherResult"
                                | "actual"
                                | "expected"
                                | "operator"
                                | "expect"
                                | "assert"
                                | "chai"
                                | "__proto__"
                                | "constructor"
                                | "prototype"
                        ) {
                            return false;
                        }
                    }
                }
            }
        }
        true
    }
    pub(super) fn expr_is_opaque_deserialized_object(
        &self,
        expr: &Expression<'_>,
        depth: usize,
    ) -> bool {
        if depth > 6 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::AwaitExpression(a) => {
                self.expr_is_opaque_deserialized_object(&a.argument, depth + 1)
            }
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|s| self.opaque_object_symbols.contains(&s)),
            Expression::StaticMemberExpression(m) => {
                self.expr_is_opaque_deserialized_object(&m.object, depth + 1)
            }
            Expression::ComputedMemberExpression(m) => {
                self.expr_is_opaque_deserialized_object(&m.object, depth + 1)
            }
            Expression::CallExpression(call) => {
                if self.call_is_deserializer_or_json_require(call) {
                    return true;
                }
                match unwrap_ts_and_parens(&call.callee) {
                    Expression::StaticMemberExpression(m) => {
                        let prop = m.property.name.as_str();
                        if matches!(prop, "json" | "deserialize" | "readValue") {
                            return true;
                        }
                        if prop == "then"
                            && self.expr_is_opaque_deserialized_object(&m.object, depth + 1)
                        {
                            return true;
                        }
                        if self.expr_is_deserializer_source(&m.object)
                            || self.expr_is_opaque_deserialized_object(&m.object, depth + 1)
                        {
                            return true;
                        }
                        match unwrap_ts_and_parens(&m.object) {
                            Expression::Identifier(id) if id.name.as_str() == "JSON" => {
                                prop == "parse"
                            }
                            Expression::Identifier(id) if id.name.as_str() == "Object" => {
                                prop == "fromEntries"
                                    || (prop == "assign"
                                        && !self
                                            .object_assign_sources_are_strictly_safe_literals(call))
                                    || (prop == "create"
                                        && call.arguments.iter().any(|arg| {
                                            arg.as_expression().is_some_and(|e| {
                                                self.expr_is_opaque_deserialized_object(
                                                    e,
                                                    depth + 1,
                                                )
                                            })
                                        }))
                            }
                            _ => false,
                        }
                    }
                    Expression::ComputedMemberExpression(m) => {
                        self.expr_is_deserializer_source(&m.object)
                            || self.expr_is_opaque_deserialized_object(&m.object, depth + 1)
                    }
                    Expression::Identifier(id) => {
                        id.name.as_str() == "structuredClone"
                            || self.ref_symbol(id).is_some_and(|s| {
                                self.deserializer_symbols.contains(&s)
                                    || self.opaque_returning_fn_symbols.contains(&s)
                            })
                    }
                    other @ (Expression::ArrowFunctionExpression(_)
                    | Expression::FunctionExpression(_)) => self.expr_is_fn_returning_opaque(other),
                    _ => false,
                }
            }
            Expression::NewExpression(ne) => {
                self.expr_is_deserializer_source(expr)
                    || match unwrap_ts_and_parens(&ne.callee) {
                        Expression::Identifier(id) => self
                            .ref_symbol(id)
                            .is_some_and(|s| self.deserializer_symbols.contains(&s)),
                        _ => false,
                    }
            }
            Expression::ArrayExpression(arr) => arr.elements.iter().any(|el| {
                el.as_expression()
                    .is_some_and(|e| self.expr_is_opaque_deserialized_object(e, depth + 1))
            }),
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| match p {
                oxc_ast::ast::ObjectPropertyKind::SpreadProperty(sp) => {
                    self.expr_is_opaque_deserialized_object(&sp.argument, depth + 1)
                }
                oxc_ast::ast::ObjectPropertyKind::ObjectProperty(prop) => {
                    prop.key.is_computed()
                        || static_property_key_name(&prop.key, self.source)
                            .is_some_and(|k| k == "__proto__")
                }
                oxc_ast::ast::ObjectPropertyKind::MethodProperty(mp) => {
                    mp.key.is_computed()
                        || static_property_key_name(&mp.key, self.source)
                            .is_some_and(|k| k == "__proto__")
                }
            }),
            Expression::ConditionalExpression(c) => {
                self.expr_is_opaque_deserialized_object(&c.consequent, depth + 1)
                    || self.expr_is_opaque_deserialized_object(&c.alternate, depth + 1)
            }
            Expression::LogicalExpression(l) => {
                self.expr_is_opaque_deserialized_object(&l.left, depth + 1)
                    || self.expr_is_opaque_deserialized_object(&l.right, depth + 1)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .is_some_and(|last| self.expr_is_opaque_deserialized_object(last, depth + 1)),
            _ => false,
        }
    }

    fn unwrap_ts_paren_parent(&self, node_id: NodeId) -> Option<(NodeId, NodeId)> {
        let mut cur = node_id;
        for _ in 0..8 {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return None;
            }
            match self.nodes.kind(p) {
                AstKind::ParenthesizedExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSTypeAssertion(_)
                | AstKind::TSNonNullExpression(_) => cur = p,
                _ => return Some((cur, p)),
            }
        }
        None
    }

    pub(super) fn test_context_ref_is_confined(&self, ident_node_id: NodeId) -> bool {
        let Some((cur, p)) = self.unwrap_ts_paren_parent(ident_node_id) else {
            return false;
        };
        let cur_span = self.nodes.kind(cur).span();
        match self.nodes.kind(p) {
            AstKind::StaticMemberExpression(m) => {
                if expr_span(&m.object) != cur_span {
                    return false;
                }
                !matches!(
                    m.property.name.as_str(),
                    "task" | "onTestFailed" | "onTestFinished" | "valueOf" | "toJSON" | "toString"
                )
            }
            AstKind::VariableDeclarator(vd) => {
                vd.init.as_ref().is_some_and(|e| expr_span(e) == cur_span)
                    && matches!(
                        &vd.id,
                        BindingPattern::ObjectPattern(obj) if obj.rest.is_none()
                    )
            }
            AstKind::CallExpression(call)
                if !self.uses_asymmetric_protected_ctor && expr_span(&call.callee) != cur_span =>
            {
                self.call_is_wrapper_forwarding_context(p, call)
            }
            _ => false,
        }
    }

    pub(super) fn call_is_wrapper_forwarding_context(
        &self,
        call_node_id: NodeId,
        call: &CallExpression<'_>,
    ) -> bool {
        let Expression::Identifier(fn_id) = unwrap_ts_and_parens(&call.callee) else {
            return false;
        };
        let Some(fn_sym) = self.ref_symbol(fn_id) else {
            return false;
        };
        if self.symbol_is_reassigned(fn_sym) || self.test_context_symbols.contains(&fn_sym) {
            return false;
        }
        let decl_node = self.scoping.symbol_declaration(fn_sym);
        let mut param_owner: Option<NodeId> = None;
        for anc in self.nodes.ancestors(decl_node) {
            match anc.kind() {
                AstKind::FormalParameter(_) => {}
                AstKind::ArrowFunctionExpression(_) | AstKind::Function(_) => {
                    param_owner = Some(anc.id());
                    break;
                }
                _ => {}
            }
        }
        let Some(owner_id) = param_owner else {
            return false;
        };
        let mut enclosing_fn_count = 0usize;
        for anc in self.nodes.ancestors(call_node_id) {
            if matches!(
                anc.kind(),
                AstKind::ArrowFunctionExpression(_) | AstKind::Function(_)
            ) {
                enclosing_fn_count += 1;
                if anc.id() == owner_id {
                    return enclosing_fn_count >= 2;
                }
            }
        }
        false
    }

    pub(super) fn expr_is_failure_hook_ref(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => match self.ref_symbol(id) {
                Some(sym) => self.trusted_failure_hook_symbols.contains(&sym),
                None => matches!(id.name.as_str(), "onTestFailed" | "onTestFinished"),
            },
            Expression::StaticMemberExpression(m) => {
                matches!(m.property.name.as_str(), "onTestFailed" | "onTestFinished")
                    && match unwrap_ts_and_parens(&m.object) {
                        Expression::Identifier(ns) => self
                            .ref_symbol(ns)
                            .is_some_and(|s| self.vitest_namespace_symbols.contains(&s)),
                        _ => self.expr_is_test_context(&m.object),
                    }
            }
            _ => false,
        }
    }

    pub(super) fn after_hook_callback_is_zero_param(&self, cb: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(cb) {
            Expression::ArrowFunctionExpression(arrow) => {
                arrow.params.items.is_empty() && arrow.params.rest.is_none()
            }
            Expression::FunctionExpression(func) => {
                func.params.items.is_empty()
                    && func.params.rest.is_none()
                    && !self.span_mentions_arguments_ident(func.span)
            }
            Expression::Identifier(id) => {
                let Some(sym) = self.ref_symbol(id) else {
                    return false;
                };
                if !self
                    .scoping
                    .get_resolved_references(sym)
                    .all(|r| !r.is_write())
                {
                    return false;
                }
                let decl_node = self.scoping.symbol_declaration(sym);
                match self.nodes.kind(decl_node) {
                    AstKind::Function(func) => {
                        func.params.items.is_empty()
                            && func.params.rest.is_none()
                            && !self.span_mentions_arguments_ident(func.span)
                    }
                    AstKind::VariableDeclarator(vd) => {
                        vd.init
                            .as_ref()
                            .is_some_and(|init| match unwrap_ts_and_parens(init) {
                                Expression::ArrowFunctionExpression(arrow) => {
                                    arrow.params.items.is_empty() && arrow.params.rest.is_none()
                                }
                                Expression::FunctionExpression(func) => {
                                    func.params.items.is_empty()
                                        && func.params.rest.is_none()
                                        && !self.span_mentions_arguments_ident(func.span)
                                }
                                _ => false,
                            })
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    pub(super) fn span_mentions_arguments_ident(&self, span: oxc_span::Span) -> bool {
        for node in self.nodes.iter() {
            let ns = node.span();
            if ns.start < span.start || ns.end > span.end {
                continue;
            }
            if let AstKind::IdentifierReference(id) = node.kind()
                && id.name.as_str() == "arguments"
                && self.ref_symbol(id).is_none()
            {
                return true;
            }
        }
        false
    }

    pub(super) fn destructure_source_may_leak_asymmetric_ctor(&self, bp_node_id: NodeId) -> bool {
        let Some(owner) = self.enclosing_binding_pattern_owner(bp_node_id) else {
            return true;
        };
        match self.nodes.kind(owner) {
            AstKind::VariableDeclarator(vd) => vd
                .init
                .as_ref()
                .is_none_or(|init| !self.expr_is_plain_safe_data_object(init, 0)),
            _ => true,
        }
    }

    pub(super) fn assign_destructure_source_may_leak_asymmetric_ctor(
        &self,
        ap_node_id: NodeId,
    ) -> bool {
        let mut cur = ap_node_id;
        for _ in 0..8 {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return true;
            }
            match self.nodes.kind(p) {
                AstKind::ObjectAssignmentTarget(_)
                | AstKind::ArrayAssignmentTarget(_)
                | AstKind::AssignmentTargetWithDefault(_)
                | AstKind::AssignmentTargetRest(_) => {
                    cur = p;
                }
                AstKind::AssignmentExpression(assign) => {
                    return !self.expr_is_plain_safe_data_object(&assign.right, 0);
                }
                _ => return true,
            }
        }
        true
    }

    pub(super) fn expr_is_plain_safe_data_object(
        &self,
        expr: &Expression<'_>,
        depth: usize,
    ) -> bool {
        if depth > 6 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ObjectExpression(obj) => obj.properties.iter().all(|prop| match prop {
                oxc_ast::ast::ObjectPropertyKind::SpreadProperty(_)
                | oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => false,
                oxc_ast::ast::ObjectPropertyKind::ObjectProperty(op) => {
                    !op.key.is_computed() && !self.value_may_be_real_expect(&op.value)
                }
            }),
            Expression::Identifier(id) => {
                let Some(sym) = self.ref_symbol(id) else {
                    return false;
                };
                if self.error_local_symbols.contains(&sym)
                    || self.test_context_symbols.contains(&sym)
                    || self
                        .scoping
                        .get_resolved_references(sym)
                        .any(|r| r.is_write())
                {
                    return false;
                }
                let decl = self.scoping.symbol_declaration(sym);
                let AstKind::VariableDeclarator(vd) = self.nodes.kind(decl) else {
                    return false;
                };
                vd.init
                    .as_ref()
                    .is_some_and(|init| self.expr_is_plain_safe_data_object(init, depth + 1))
            }
            _ => false,
        }
    }

    pub(super) fn expr_is_error_instance_or_local(&self, expr: &Expression<'_>) -> bool {
        self.expr_is_error_instance_or_local_inner(expr, 0)
    }

    pub(super) fn expr_is_error_instance_or_local_inner(
        &self,
        expr: &Expression<'_>,
        depth: usize,
    ) -> bool {
        if depth > 8 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ThisExpression(te) => self.span_is_inside_error_subclass(te.span),
            Expression::NewExpression(ne) => match unwrap_ts_and_parens(&ne.callee) {
                Expression::Identifier(id) => {
                    is_error_ctor_name(id.name.as_str())
                        || self
                            .ref_symbol(id)
                            .is_some_and(|s| self.error_subclass_symbols.contains(&s))
                }
                _ => false,
            },
            Expression::CallExpression(ce) => match unwrap_ts_and_parens(&ce.callee) {
                Expression::Identifier(id) => {
                    is_error_ctor_name(id.name.as_str())
                        || (self.uses_asymmetric_protected_ctor
                            && id.name.as_str() == "structuredClone"
                            && ce
                                .arguments
                                .first()
                                .and_then(|a| a.as_expression())
                                .is_some_and(|arg| {
                                    self.expr_is_error_instance_or_local_inner(arg, depth + 1)
                                }))
                }
                Expression::StaticMemberExpression(m) if self.uses_asymmetric_protected_ctor => {
                    self.expr_is_error_instance_or_local_inner(&m.object, depth + 1)
                        || (matches!(
                            unwrap_ts_and_parens(&m.object),
                            Expression::Identifier(id) if matches!(id.name.as_str(), "Object" | "JSON" | "Array")
                        ) && ce.arguments.iter().any(|arg| {
                            arg.as_expression().is_some_and(|e| {
                                self.expr_is_error_instance_or_local_inner(e, depth + 1)
                            })
                        }))
                }
                Expression::ComputedMemberExpression(m) if self.uses_asymmetric_protected_ctor => {
                    self.expr_is_error_instance_or_local_inner(&m.object, depth + 1)
                }
                _ => false,
            },
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|sym| self.error_local_symbols.contains(&sym)),
            Expression::ObjectExpression(obj) if self.uses_asymmetric_protected_ctor => {
                obj.properties.iter().any(|p| match p {
                    oxc_ast::ast::ObjectPropertyKind::SpreadProperty(sp) => {
                        self.expr_is_error_instance_or_local_inner(&sp.argument, depth + 1)
                    }
                    oxc_ast::ast::ObjectPropertyKind::ObjectProperty(_)
                    | oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => false,
                })
            }
            Expression::ArrayExpression(arr) if self.uses_asymmetric_protected_ctor => {
                arr.elements.iter().any(|el| match el {
                    oxc_ast::ast::ArrayExpressionElement::SpreadElement(sp) => {
                        self.expr_is_error_instance_or_local_inner(&sp.argument, depth + 1)
                    }
                    other => other
                        .as_expression()
                        .is_some_and(|e| self.expr_is_error_instance_or_local_inner(e, depth + 1)),
                })
            }
            Expression::StaticMemberExpression(m) if self.uses_asymmetric_protected_ctor => {
                self.expr_is_error_instance_or_local_inner(&m.object, depth + 1)
            }
            Expression::ComputedMemberExpression(m) if self.uses_asymmetric_protected_ctor => {
                self.expr_is_error_instance_or_local_inner(&m.object, depth + 1)
            }
            Expression::ConditionalExpression(c) => {
                self.expr_is_error_instance_or_local_inner(&c.consequent, depth + 1)
                    || self.expr_is_error_instance_or_local_inner(&c.alternate, depth + 1)
            }
            Expression::LogicalExpression(l) => {
                self.expr_is_error_instance_or_local_inner(&l.left, depth + 1)
                    || self.expr_is_error_instance_or_local_inner(&l.right, depth + 1)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .is_some_and(|last| self.expr_is_error_instance_or_local_inner(last, depth + 1)),
            _ => false,
        }
    }

    pub(super) fn expr_is_promise_or_resolvers(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => {
                (id.name.as_str() == "Promise" && self.ref_symbol(id).is_none())
                    || self
                        .ref_symbol(id)
                        .is_some_and(|s| self.promise_resolvers_symbols.contains(&s))
            }
            Expression::CallExpression(call) => {
                let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&call.callee)
                else {
                    return false;
                };
                m.property.name.as_str() == "withResolvers"
                    && matches!(
                        unwrap_ts_and_parens(&m.object),
                        Expression::Identifier(id)
                            if id.name.as_str() == "Promise" && self.ref_symbol(id).is_none()
                    )
            }
            _ => false,
        }
    }

    pub(super) fn is_direct_call_callee(&self, node_id: NodeId) -> bool {
        let Some((cur, p)) = self.unwrap_ts_paren_parent(node_id) else {
            return false;
        };
        matches!(
            self.nodes.kind(p),
            AstKind::CallExpression(call) if expr_span(&call.callee) == self.nodes.kind(cur).span()
        )
    }

    pub(super) fn symbol_has_member_writes(&self, sym: SymbolId) -> bool {
        for r in self.scoping.get_resolved_references(sym) {
            let ref_id = r.node_id();
            if self.is_in_erased_ts_context(ref_id) {
                continue;
            }
            let p = self.nodes.parent_id(ref_id);
            if p == ref_id {
                continue;
            }
            match self.nodes.kind(p) {
                AstKind::StaticMemberExpression(_) | AstKind::ComputedMemberExpression(_) => {
                    let gp = self.nodes.parent_id(p);
                    if gp != p {
                        match self.nodes.kind(gp) {
                            AstKind::AssignmentExpression(a)
                                if a.left.span() == self.nodes.kind(p).span() =>
                            {
                                return true;
                            }
                            AstKind::UpdateExpression(_) => return true,
                            AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Delete => {
                                return true;
                            }
                            _ => {}
                        }
                    }
                }
                AstKind::CallExpression(call) => {
                    if call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .is_some_and(|e| expr_span(e) == self.nodes.kind(ref_id).span())
                        && let Expression::StaticMemberExpression(m) =
                            unwrap_ts_and_parens(&call.callee)
                        && matches!(
                            unwrap_ts_and_parens(&m.object),
                            Expression::Identifier(id)
                                if id.name.as_str() == "Object" && self.ref_symbol(id).is_none()
                        )
                        && matches!(
                            m.property.name.as_str(),
                            "assign" | "defineProperty" | "defineProperties" | "setPrototypeOf"
                        )
                    {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn new_expr_is_safe_candidate_throw_payload(
        &self,
        ne: &oxc_ast::ast::NewExpression<'_>,
    ) -> bool {
        let Expression::Identifier(id) = unwrap_ts_and_parens(&ne.callee) else {
            return false;
        };
        if self.ref_symbol(id).is_none() {
            return matches!(
                id.name.as_str(),
                "Error"
                    | "TypeError"
                    | "RangeError"
                    | "SyntaxError"
                    | "ReferenceError"
                    | "URIError"
                    | "EvalError"
                    | "AggregateError"
                    | "DOMException"
            );
        }
        let Some(sym) = self.ref_symbol(id) else {
            return false;
        };
        if self.deserializer_symbols.contains(&sym)
            || self.imported_assertion_symbols.contains(&sym)
        {
            return false;
        }
        let decl = self.scoping.symbol_declaration(sym);
        match self.nodes.kind(decl) {
            AstKind::Class(_) => true,
            AstKind::VariableDeclarator(vd) => vd
                .init
                .as_ref()
                .is_some_and(|i| matches!(unwrap_ts_and_parens(i), Expression::ClassExpression(_))),
            _ => false,
        }
    }

    fn object_expr_is_safe_candidate_throw_payload(
        &self,
        obj: &oxc_ast::ast::ObjectExpression<'_>,
    ) -> bool {
        obj.properties.iter().all(|p| {
            let ObjectPropertyKind::ObjectProperty(op) = p else {
                return false;
            };
            if op.key.is_computed() {
                return false;
            }
            let Some(key) = static_property_key_name(&op.key, self.source) else {
                return false;
            };
            if key == "name" {
                return matches!(
                    unwrap_ts_and_parens(&op.value),
                    Expression::StringLiteral(s)
                        if s.value.as_str().is_some_and(|v| {
                            !matches!(v, "AssertionError" | "ChaiAssertionError")
                                && !v.contains("AssertionError")
                        })
                );
            }
            !matches!(
                key.as_str(),
                "actual"
                    | "expected"
                    | "operator"
                    | "showDiff"
                    | "stacks"
                    | "stack"
                    | "matcherResult"
                    | "__proto__"
                    | "constructor"
                    | "prototype"
                    | "toJSON"
                    | "valueOf"
                    | "toString"
            )
        })
    }

    /// Fail-closed allowlist for candidate `throw <expr>`, `Promise.reject(<expr>)`,
    /// `reject(<expr>)`, and `.mockRejectedValue(<expr>)` payloads.
    pub(super) fn expr_is_safe_candidate_throw_payload(
        &self,
        expr: &Expression<'_>,
        depth: usize,
    ) -> bool {
        if depth > 8 || self.expr_is_opaque_deserialized_object(expr, 0) {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::StringLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::TemplateLiteral(_)
            | Expression::BinaryExpression(_) => true,
            Expression::UnaryExpression(u) => matches!(
                u.operator,
                UnaryOperator::UnaryPlus
                    | UnaryOperator::UnaryNegation
                    | UnaryOperator::LogicalNot
                    | UnaryOperator::BitwiseNot
                    | UnaryOperator::Typeof
                    | UnaryOperator::Void
            ),
            Expression::NewExpression(ne) => self.new_expr_is_safe_candidate_throw_payload(ne),
            Expression::ObjectExpression(obj) => {
                self.object_expr_is_safe_candidate_throw_payload(obj)
            }
            Expression::ConditionalExpression(c) => {
                self.expr_is_safe_candidate_throw_payload(&c.consequent, depth + 1)
                    && self.expr_is_safe_candidate_throw_payload(&c.alternate, depth + 1)
            }
            Expression::LogicalExpression(l) => {
                self.expr_is_safe_candidate_throw_payload(&l.left, depth + 1)
                    && self.expr_is_safe_candidate_throw_payload(&l.right, depth + 1)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .is_some_and(|last| self.expr_is_safe_candidate_throw_payload(last, depth + 1)),
            Expression::Identifier(id) => {
                if id.name.as_str() == "undefined" && self.ref_symbol(id).is_none() {
                    return true;
                }
                let Some(sym) = self.ref_symbol(id) else {
                    return false;
                };
                if self.symbol_is_reassigned(sym) || self.opaque_object_symbols.contains(&sym) {
                    return false;
                }
                let decl = self.scoping.symbol_declaration(sym);
                if matches!(self.nodes.kind(decl), AstKind::CatchParameter(_))
                    || matches!(self.nodes.parent_kind(decl), AstKind::CatchParameter(_))
                {
                    return !self.symbol_has_member_writes(sym);
                }
                if let AstKind::VariableDeclarator(vd) = self.nodes.kind(decl)
                    && matches!(&vd.id, BindingPattern::BindingIdentifier(bid) if bid.symbol_id.get() == Some(sym))
                    && let Some(init) = vd.init.as_ref()
                {
                    if matches!(unwrap_ts_and_parens(init), Expression::ObjectExpression(_))
                        && self.symbol_has_member_writes(sym)
                    {
                        return false;
                    }
                    return self.expr_is_safe_candidate_throw_payload(init, depth + 1);
                }
                false
            }
            _ => false,
        }
    }

    pub(super) fn call_require_static_spec(&self, call: &CallExpression<'_>) -> Option<String> {
        let Expression::Identifier(id) = unwrap_ts_and_parens(&call.callee) else {
            return None;
        };
        if id.name.as_str() != "require" || self.ref_symbol(id).is_some() {
            return None;
        }
        let arg = call.arguments.first()?.as_expression()?;
        static_string_literal(arg, self.source).map(|(spec, _)| spec)
    }

    pub(super) fn call_is_process_require(&self, call: &CallExpression<'_>) -> bool {
        self.call_require_static_spec(call)
            .as_deref()
            .is_some_and(is_node_process_module)
    }

    pub(super) fn call_is_deserializer_or_json_require(&self, call: &CallExpression<'_>) -> bool {
        self.call_require_static_spec(call)
            .as_deref()
            .is_some_and(|spec| {
                let base = spec.trim().split(['?', '#']).next().unwrap_or(spec.trim());
                is_node_deserializer_module(spec) || base.to_ascii_lowercase().ends_with(".json")
            })
    }

    pub(super) fn call_is_protected_require(&self, call: &CallExpression<'_>) -> bool {
        self.call_require_static_spec(call)
            .as_deref()
            .is_some_and(|spec| {
                is_node_process_module(spec)
                    || is_dangerous_js_loader_module(spec)
                    || self.profile.is_trusted_assertion_module(spec)
                    || self.profile.is_assertion_module_subpath_or_query(spec)
                    || matches!(spec, "vitest" | "@jest/globals")
            })
    }

    pub(super) fn is_simple_var_decl_init(&self, expr_node_id: NodeId) -> bool {
        let Some((cur, p)) = self.unwrap_ts_paren_parent(expr_node_id) else {
            return false;
        };
        matches!(
            self.nodes.kind(p),
            AstKind::VariableDeclarator(vd)
                if vd
                    .init
                    .as_ref()
                    .is_some_and(|e| expr_span(e) == self.nodes.kind(cur).span())
                    && matches!(&vd.id, BindingPattern::BindingIdentifier(_))
        )
    }

    pub(super) fn function_body_returns_process(
        &self,
        body: &oxc_ast::ast::FunctionBody<'_>,
    ) -> bool {
        fn stmt_returns_process(ctx: &PolicyCtx<'_>, stmt: &Statement<'_>) -> bool {
            match stmt {
                Statement::ReturnStatement(ret) => ret
                    .argument
                    .as_ref()
                    .is_some_and(|e| ctx.expr_is_process_object(e, 0)),
                Statement::BlockStatement(b) => b.body.iter().any(|s| stmt_returns_process(ctx, s)),
                Statement::IfStatement(ifs) => {
                    stmt_returns_process(ctx, &ifs.consequent)
                        || ifs
                            .alternate
                            .as_ref()
                            .is_some_and(|alt| stmt_returns_process(ctx, alt))
                }
                Statement::TryStatement(ts) => {
                    ts.block.body.iter().any(|s| stmt_returns_process(ctx, s))
                        || ts.handler.as_ref().is_some_and(|h| {
                            h.body.body.iter().any(|s| stmt_returns_process(ctx, s))
                        })
                        || ts
                            .finalizer
                            .as_ref()
                            .is_some_and(|f| f.body.iter().any(|s| stmt_returns_process(ctx, s)))
                }
                _ => false,
            }
        }
        body.statements
            .iter()
            .any(|s| stmt_returns_process(self, s))
    }

    pub(super) fn expr_is_fn_returning_process(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::ArrowFunctionExpression(arrow) => {
                if let Some(body_expr) = arrow.body.as_expression() {
                    return self.expr_is_process_object(body_expr, 0);
                }
                if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &arrow.body {
                    return self.function_body_returns_process(body);
                }
                false
            }
            Expression::FunctionExpression(func) => func
                .body
                .as_ref()
                .is_some_and(|body| self.function_body_returns_process(body)),
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|s| self.process_returning_fn_symbols.contains(&s)),
            _ => false,
        }
    }

    pub(super) fn expr_is_process_object(&self, expr: &Expression<'_>, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => {
                (id.name.as_str() == "process" && self.ref_symbol(id).is_none())
                    || self
                        .ref_symbol(id)
                        .is_some_and(|s| self.process_namespace_symbols.contains(&s))
            }
            Expression::StaticMemberExpression(m) => m.property.name.as_str() == "process",
            Expression::CallExpression(call) => {
                if self.call_is_process_require(call) {
                    return true;
                }
                match unwrap_ts_and_parens(&call.callee) {
                    Expression::Identifier(id) => {
                        if id.name.as_str() == "structuredClone" && self.ref_symbol(id).is_none() {
                            return call
                                .arguments
                                .first()
                                .and_then(|a| a.as_expression())
                                .is_some_and(|e| self.expr_is_process_object(e, depth + 1));
                        }
                        self.ref_symbol(id)
                            .is_some_and(|s| self.process_returning_fn_symbols.contains(&s))
                    }
                    Expression::StaticMemberExpression(m)
                        if matches!(
                            unwrap_ts_and_parens(&m.object),
                            Expression::Identifier(id)
                                if id.name.as_str() == "Object" && self.ref_symbol(id).is_none()
                        ) && matches!(
                            m.property.name.as_str(),
                            "assign" | "freeze" | "seal" | "create" | "preventExtensions"
                        ) =>
                    {
                        call.arguments.iter().any(|arg| {
                            arg.as_expression()
                                .is_some_and(|e| self.expr_is_process_object(e, depth + 1))
                        })
                    }
                    // Preserve `process` provenance fail-closed across fluent EventEmitter /
                    // mutator calls (`process.on(...)`, `process.once(...)`, `process.addListener(...)`,
                    // `process.valueOf()`, etc.), exempting only pure-data readers.
                    Expression::StaticMemberExpression(m)
                        if self.expr_is_process_object(&m.object, depth + 1) =>
                    {
                        !matches!(
                            m.property.name.as_str(),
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
                                | "kill"
                                | "emit"
                                | "nextTick"
                                | "chdir"
                        )
                    }
                    Expression::ComputedMemberExpression(m)
                        if self.expr_is_process_object(&m.object, depth + 1) =>
                    {
                        true
                    }
                    other @ (Expression::ArrowFunctionExpression(_)
                    | Expression::FunctionExpression(_)) => {
                        self.expr_is_fn_returning_process(other)
                    }
                    _ => false,
                }
            }
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| {
                matches!(
                    p,
                    ObjectPropertyKind::SpreadProperty(sp)
                        if self.expr_is_process_object(&sp.argument, depth + 1)
                )
            }),
            Expression::SequenceExpression(seq) => seq
                .expressions
                .last()
                .is_some_and(|last| self.expr_is_process_object(last, depth + 1)),
            Expression::LogicalExpression(l) => {
                self.expr_is_process_object(&l.left, depth + 1)
                    || self.expr_is_process_object(&l.right, depth + 1)
            }
            Expression::ConditionalExpression(c) => {
                self.expr_is_process_object(&c.consequent, depth + 1)
                    || self.expr_is_process_object(&c.alternate, depth + 1)
            }
            Expression::AssignmentExpression(a) => self.expr_is_process_object(&a.right, depth + 1),
            Expression::AwaitExpression(a) => self.expr_is_process_object(&a.argument, depth + 1),
            _ => false,
        }
    }

    pub(super) fn expr_touches_protected_or_global(&self, expr: &Expression<'_>) -> bool {
        self.expr_touches_protected_or_global_inner(expr, 0)
    }

    pub(super) fn expr_touches_protected_or_global_inner(
        &self,
        expr: &Expression<'_>,
        depth: usize,
    ) -> bool {
        if depth > 8 {
            return false;
        }
        if self.expr_is_process_object(expr, depth) {
            return true;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                is_protected_js_binding_name(name)
                    || ((is_global_object_name(name)
                        || name == "process"
                        || name == self.profile.runner_helper_name())
                        && self.ref_symbol(id).is_none())
                    || self.ref_symbol(id).is_some_and(|sym| {
                        self.imported_assertion_symbols.contains(&sym)
                            || self.vi_symbols.contains(&sym)
                            || self.process_namespace_symbols.contains(&sym)
                            || self.vitest_namespace_symbols.contains(&sym)
                    })
            }
            Expression::StaticMemberExpression(m) => {
                m.property.name.as_str() == "prototype"
                    || self.expr_touches_protected_or_global_inner(&m.object, depth + 1)
            }
            Expression::ComputedMemberExpression(m) => {
                self.expr_touches_protected_or_global_inner(&m.object, depth + 1)
            }
            Expression::CallExpression(call) => {
                if self.call_is_protected_require(call) {
                    return true;
                }
                match unwrap_ts_and_parens(&call.callee) {
                    Expression::StaticMemberExpression(m)
                        if matches!(
                            unwrap_ts_and_parens(&m.object),
                            Expression::Identifier(id)
                                if id.name.as_str() == "Object" && self.ref_symbol(id).is_none()
                        ) && matches!(
                            m.property.name.as_str(),
                            "assign" | "freeze" | "seal" | "create" | "preventExtensions"
                        ) =>
                    {
                        call.arguments.iter().any(|arg| {
                            arg.as_expression().is_some_and(|e| {
                                self.expr_touches_protected_or_global_inner(e, depth + 1)
                            })
                        })
                    }
                    Expression::Identifier(id)
                        if id.name.as_str() == "structuredClone"
                            && self.ref_symbol(id).is_none() =>
                    {
                        call.arguments
                            .first()
                            .and_then(|a| a.as_expression())
                            .is_some_and(|e| {
                                self.expr_touches_protected_or_global_inner(e, depth + 1)
                            })
                    }
                    Expression::ArrowFunctionExpression(af) => {
                        if let Some(body_expr) = af.body.as_expression() {
                            return self
                                .expr_touches_protected_or_global_inner(body_expr, depth + 1);
                        }
                        if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &af.body {
                            return body.statements.iter().any(|st| {
                                matches!(
                                    st,
                                    Statement::ReturnStatement(r)
                                        if r.argument.as_ref().is_some_and(|e| {
                                            self.expr_touches_protected_or_global_inner(e, depth + 1)
                                        })
                                )
                            });
                        }
                        false
                    }
                    Expression::FunctionExpression(func) => {
                        func.body.as_ref().is_some_and(|body| {
                            body.statements.iter().any(|st| {
                            matches!(
                                st,
                                Statement::ReturnStatement(r)
                                    if r.argument.as_ref().is_some_and(|e| {
                                        self.expr_touches_protected_or_global_inner(e, depth + 1)
                                    })
                            )
                        })
                        })
                    }
                    _ => false,
                }
            }
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| {
                matches!(
                    p,
                    ObjectPropertyKind::SpreadProperty(sp)
                        if self.expr_touches_protected_or_global_inner(&sp.argument, depth + 1)
                )
            }),
            Expression::SequenceExpression(seq) => seq
                .expressions
                .last()
                .is_some_and(|last| self.expr_touches_protected_or_global_inner(last, depth + 1)),
            Expression::LogicalExpression(l) => {
                self.expr_touches_protected_or_global_inner(&l.left, depth + 1)
                    || self.expr_touches_protected_or_global_inner(&l.right, depth + 1)
            }
            Expression::ConditionalExpression(c) => {
                self.expr_touches_protected_or_global_inner(&c.consequent, depth + 1)
                    || self.expr_touches_protected_or_global_inner(&c.alternate, depth + 1)
            }
            Expression::AssignmentExpression(a) => {
                self.expr_touches_protected_or_global_inner(&a.right, depth + 1)
            }
            Expression::AwaitExpression(a) => {
                self.expr_touches_protected_or_global_inner(&a.argument, depth + 1)
            }
            _ => false,
        }
    }
}
