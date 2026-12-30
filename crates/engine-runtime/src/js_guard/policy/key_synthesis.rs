use std::collections::HashMap;

use oxc_ast::AstKind;
use oxc_ast::ast::{
    Argument, AssignmentOperator, AssignmentTarget, BindingPattern, Expression, ObjectPropertyKind,
    Statement,
};
use oxc_semantic::SymbolId;

use super::PolicyCtx;
use super::constants::*;
use super::key_folding::FoldedCandidateVal;
use crate::js_guard::parse::unwrap_ts_and_parens;
impl<'a> PolicyCtx<'a> {
    pub(super) fn audit_candidate_static_key_synthesis(&mut self) {
        let mut prog_opt = None;
        for (_, node) in self.nodes.iter_enumerated() {
            if let AstKind::Program(prog) = node.kind() {
                prog_opt = Some(prog);
                break;
            }
        }
        let Some(prog) = prog_opt else {
            return;
        };
        let mut vars: HashMap<SymbolId, FoldedCandidateVal> = HashMap::new();
        self.walk_candidate_stmts_for_keys(&prog.body, &mut vars, 0);
    }

    pub(super) fn walk_candidate_stmts_for_keys(
        &mut self,
        stmts: &'a [Statement<'a>],
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
        depth: usize,
    ) {
        if self.rejected || depth > 24 {
            return;
        }
        for stmt in stmts {
            self.walk_candidate_stmt_for_keys(stmt, vars, depth);
            if self.rejected {
                return;
            }
        }
    }

    fn walk_candidate_var_decl_for_keys(
        &mut self,
        decl: &'a oxc_ast::ast::VariableDeclaration<'a>,
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
        depth: usize,
    ) {
        for vd in &decl.declarations {
            if let Some(init) = vd.init.as_ref() {
                self.walk_candidate_expr_for_keys(init, vars, depth + 1);
                if self.rejected {
                    return;
                }
                self.bind_candidate_pattern_val(&vd.id, init, vars);
                if self.rejected {
                    return;
                }
            }
        }
    }

    fn walk_candidate_for_of_stmt(
        &mut self,
        fo: &'a oxc_ast::ast::ForOfStatement<'a>,
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
        depth: usize,
    ) {
        self.walk_candidate_expr_for_keys(&fo.right, vars, depth + 1);
        if self.rejected {
            return;
        }
        let loop_sym = match &fo.left {
            oxc_ast::ast::ForStatementLeft::VariableDeclaration(decl) => {
                decl.declarations.first().and_then(|vd| match &vd.id {
                    BindingPattern::BindingIdentifier(bid) => bid.symbol_id.get(),
                    _ => None,
                })
            }
            oxc_ast::ast::ForStatementLeft::AssignmentTargetIdentifier(id) => self.ref_symbol(id),
            _ => None,
        };
        let unrolled_items: Option<Vec<FoldedCandidateVal>> = if let Some(arr) =
            self.fold_candidate_static_string_array_with_env(&fo.right, 0, vars)
        {
            (arr.len() <= 64).then(|| arr.into_iter().map(FoldedCandidateVal::Str).collect())
        } else if let Some(arr) =
            self.fold_candidate_static_number_array_with_env(&fo.right, 0, vars)
        {
            (arr.len() <= 64).then(|| arr.into_iter().map(FoldedCandidateVal::Num).collect())
        } else if let Some(s) = self.fold_candidate_static_string_expr_with_env(&fo.right, 0, vars)
        {
            let chars: Vec<FoldedCandidateVal> = s
                .chars()
                .map(|c| FoldedCandidateVal::Str(c.to_string()))
                .collect();
            (chars.len() <= 64).then_some(chars)
        } else {
            None
        };
        if let (Some(sym), Some(items)) = (loop_sym, unrolled_items) {
            for item in items {
                vars.insert(sym, item);
                self.walk_candidate_stmt_for_keys(&fo.body, vars, depth + 1);
                if self.rejected {
                    return;
                }
            }
            vars.remove(&sym);
        } else {
            let mut inner = vars.clone();
            self.walk_candidate_stmt_for_keys(&fo.body, &mut inner, depth + 1);
        }
    }

    fn walk_candidate_class_decl(
        &mut self,
        cls: &'a oxc_ast::ast::Class<'a>,
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
        depth: usize,
    ) {
        for el in &cls.body.body {
            match el {
                oxc_ast::ast::ClassElement::MethodDefinition(md) => {
                    if let Some(body) = md.value.body.as_ref() {
                        let mut m_vars = vars.clone();
                        self.walk_candidate_stmts_for_keys(
                            &body.statements,
                            &mut m_vars,
                            depth + 1,
                        );
                    }
                }
                oxc_ast::ast::ClassElement::PropertyDefinition(pd) => {
                    if let Some(val) = pd.value.as_ref() {
                        self.walk_candidate_expr_for_keys(val, vars, depth + 1);
                    }
                }
                oxc_ast::ast::ClassElement::StaticBlock(sb) => {
                    let mut sb_vars = vars.clone();
                    self.walk_candidate_stmts_for_keys(&sb.body, &mut sb_vars, depth + 1);
                }
                _ => {}
            }
        }
    }

    fn walk_candidate_for_stmt(
        &mut self,
        fs: &'a oxc_ast::ast::ForStatement<'a>,
        vars: &HashMap<SymbolId, FoldedCandidateVal>,
        depth: usize,
    ) {
        let mut inner = vars.clone();
        if let Some(init) = fs.init.as_ref() {
            match init {
                oxc_ast::ast::ForStatementInit::VariableDeclaration(decl) => {
                    self.walk_candidate_var_decl_for_keys(decl, &mut inner, depth);
                }
                _ => {
                    if let Some(e) = init.as_expression() {
                        self.walk_candidate_expr_for_keys(e, &mut inner, depth + 1);
                    }
                }
            }
        }
        if let Some(test) = fs.test.as_ref() {
            self.walk_candidate_expr_for_keys(test, &mut inner, depth + 1);
        }
        if let Some(upd) = fs.update.as_ref() {
            self.walk_candidate_expr_for_keys(upd, &mut inner, depth + 1);
        }
        self.walk_candidate_stmt_for_keys(&fs.body, &mut inner, depth + 1);
    }

    pub(super) fn walk_candidate_stmt_for_keys(
        &mut self,
        stmt: &'a Statement<'a>,
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
        depth: usize,
    ) {
        if self.rejected || depth > 24 {
            return;
        }
        match stmt {
            Statement::VariableDeclaration(decl) => {
                self.walk_candidate_var_decl_for_keys(decl, vars, depth);
            }
            Statement::ExpressionStatement(es) => {
                self.walk_candidate_expr_for_keys(&es.expression, vars, depth + 1);
            }
            Statement::BlockStatement(bs) => {
                let mut inner = vars.clone();
                self.walk_candidate_stmts_for_keys(&bs.body, &mut inner, depth + 1);
            }
            Statement::IfStatement(ifs) => {
                self.walk_candidate_expr_for_keys(&ifs.test, vars, depth + 1);
                let mut cons_vars = vars.clone();
                self.walk_candidate_stmt_for_keys(&ifs.consequent, &mut cons_vars, depth + 1);
                if let Some(alt) = ifs.alternate.as_ref() {
                    let mut alt_vars = vars.clone();
                    self.walk_candidate_stmt_for_keys(alt, &mut alt_vars, depth + 1);
                }
            }
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = ret.argument.as_ref() {
                    self.walk_candidate_expr_for_keys(arg, vars, depth + 1);
                }
            }
            Statement::ThrowStatement(ts) => {
                self.walk_candidate_expr_for_keys(&ts.argument, vars, depth + 1);
            }
            Statement::ForStatement(fs) => self.walk_candidate_for_stmt(fs, vars, depth),
            Statement::ForInStatement(fi) => {
                self.walk_candidate_expr_for_keys(&fi.right, vars, depth + 1);
                let mut inner = vars.clone();
                self.walk_candidate_stmt_for_keys(&fi.body, &mut inner, depth + 1);
            }
            Statement::ForOfStatement(fo) => self.walk_candidate_for_of_stmt(fo, vars, depth),
            Statement::WhileStatement(ws) => {
                self.walk_candidate_expr_for_keys(&ws.test, vars, depth + 1);
                let mut inner = vars.clone();
                self.walk_candidate_stmt_for_keys(&ws.body, &mut inner, depth + 1);
            }
            Statement::DoWhileStatement(dw) => {
                let mut inner = vars.clone();
                self.walk_candidate_stmt_for_keys(&dw.body, &mut inner, depth + 1);
                self.walk_candidate_expr_for_keys(&dw.test, &mut inner, depth + 1);
            }
            Statement::SwitchStatement(sw) => {
                self.walk_candidate_expr_for_keys(&sw.discriminant, vars, depth + 1);
                for c in &sw.cases {
                    if let Some(t) = c.test.as_ref() {
                        self.walk_candidate_expr_for_keys(t, vars, depth + 1);
                    }
                    let mut case_vars = vars.clone();
                    self.walk_candidate_stmts_for_keys(&c.consequent, &mut case_vars, depth + 1);
                }
            }
            Statement::TryStatement(ts) => {
                let mut try_vars = vars.clone();
                self.walk_candidate_stmts_for_keys(&ts.block.body, &mut try_vars, depth + 1);
                if let Some(h) = ts.handler.as_ref() {
                    let mut catch_vars = vars.clone();
                    self.walk_candidate_stmts_for_keys(&h.body.body, &mut catch_vars, depth + 1);
                }
                if let Some(f) = ts.finalizer.as_ref() {
                    let mut fin_vars = vars.clone();
                    self.walk_candidate_stmts_for_keys(&f.body, &mut fin_vars, depth + 1);
                }
            }
            Statement::LabeledStatement(ls) => {
                self.walk_candidate_stmt_for_keys(&ls.body, vars, depth + 1);
            }
            Statement::FunctionDeclaration(func) => {
                if let Some(body) = func.body.as_ref() {
                    let mut fn_vars = vars.clone();
                    self.walk_candidate_stmts_for_keys(&body.statements, &mut fn_vars, depth + 1);
                }
            }
            Statement::ClassDeclaration(cls) => self.walk_candidate_class_decl(cls, vars, depth),
            Statement::ExportDeclaration(exp) => match &exp.declaration {
                oxc_ast::ast::Declaration::VariableDeclaration(vd_decl) => {
                    self.walk_candidate_var_decl_for_keys(vd_decl, vars, depth);
                }
                oxc_ast::ast::Declaration::FunctionDeclaration(func) => {
                    if let Some(body) = func.body.as_ref() {
                        let mut fn_vars = vars.clone();
                        self.walk_candidate_stmts_for_keys(
                            &body.statements,
                            &mut fn_vars,
                            depth + 1,
                        );
                    }
                }
                _ => {}
            },
            Statement::ExportDefaultDeclaration(exp) => {
                if let Some(e) = exp.declaration.as_expression() {
                    self.walk_candidate_expr_for_keys(e, vars, depth + 1);
                }
            }
            _ => {}
        }
    }

    pub(super) fn bind_candidate_pattern_val(
        &mut self,
        pat: &BindingPattern<'_>,
        init: &'a Expression<'a>,
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
    ) {
        let folded = self.fold_candidate_val_with_env(init, 0, vars);
        if let Some(FoldedCandidateVal::Str(ref s)) = folded
            && is_forbidden_candidate_string_key(s)
        {
            self.rejected = true;
            return;
        }
        match pat {
            BindingPattern::BindingIdentifier(bid) => {
                if let Some(sym) = bid.symbol_id.get() {
                    if let Some(v) = folded {
                        vars.insert(sym, v);
                    } else {
                        vars.remove(&sym);
                    }
                }
            }
            BindingPattern::ArrayPattern(ap) => match folded {
                Some(FoldedCandidateVal::StrArr(items)) => {
                    for (idx, el) in ap.elements.iter().enumerate() {
                        if let Some(BindingPattern::BindingIdentifier(bid)) =
                            el.as_binding_pattern()
                            && let Some(sym) = bid.symbol_id.get()
                            && let Some(val) = items.get(idx)
                        {
                            if is_forbidden_candidate_string_key(val) {
                                self.rejected = true;
                                return;
                            }
                            vars.insert(sym, FoldedCandidateVal::Str(val.clone()));
                        }
                    }
                }
                Some(FoldedCandidateVal::NumArr(items)) => {
                    for (idx, el) in ap.elements.iter().enumerate() {
                        if let Some(BindingPattern::BindingIdentifier(bid)) =
                            el.as_binding_pattern()
                            && let Some(sym) = bid.symbol_id.get()
                            && let Some(&val) = items.get(idx)
                        {
                            vars.insert(sym, FoldedCandidateVal::Num(val));
                        }
                    }
                }
                _ => {}
            },
            BindingPattern::ObjectPattern(op) => {
                if let Some(obj_lit) = self.resolve_static_object_literal(init) {
                    for prop in &op.properties {
                        if prop.key.is_computed() {
                            continue;
                        }
                        let Some(key) = static_property_key_name(&prop.key, self.source) else {
                            continue;
                        };
                        let BindingPattern::BindingIdentifier(bid) = &prop.value else {
                            continue;
                        };
                        let Some(sym) = bid.symbol_id.get() else {
                            continue;
                        };
                        for p in &obj_lit.properties {
                            let ObjectPropertyKind::ObjectProperty(obj_p) = p else {
                                continue;
                            };
                            if !obj_p.key.is_computed()
                                && static_property_key_name(&obj_p.key, self.source).as_deref()
                                    == Some(key.as_str())
                                && let Some(v) =
                                    self.fold_candidate_val_with_env(&obj_p.value, 0, vars)
                            {
                                if let FoldedCandidateVal::Str(ref s) = v
                                    && is_forbidden_candidate_string_key(s)
                                {
                                    self.rejected = true;
                                    return;
                                }
                                vars.insert(sym, v);
                            }
                        }
                    }
                }
            }
            BindingPattern::AssignmentPattern(ap) => {
                self.bind_candidate_pattern_val(&ap.left, init, vars);
            }
        }
    }

    fn walk_candidate_assignment_expr(
        &mut self,
        a: &'a oxc_ast::ast::AssignmentExpression<'a>,
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
        depth: usize,
    ) {
        self.walk_candidate_expr_for_keys(&a.right, vars, depth + 1);
        if self.rejected {
            return;
        }
        let AssignmentTarget::AssignmentTargetIdentifier(id) = &a.left else {
            return;
        };
        let Some(sym) = self.ref_symbol(id) else {
            return;
        };
        match a.operator {
            AssignmentOperator::Assign => {
                if let Some(v) = self.fold_candidate_val_with_env(&a.right, 0, vars) {
                    if let FoldedCandidateVal::Str(ref s) = v
                        && is_forbidden_candidate_string_key(s)
                    {
                        self.rejected = true;
                        return;
                    }
                    vars.insert(sym, v);
                } else {
                    vars.remove(&sym);
                }
            }
            AssignmentOperator::Addition => {
                if let Some(FoldedCandidateVal::Str(prev)) = vars.get(&sym).cloned()
                    && let Some(rhs) =
                        self.fold_candidate_static_string_expr_with_env(&a.right, 0, vars)
                {
                    let next = format!("{prev}{rhs}");
                    if is_forbidden_candidate_string_key(&next) {
                        self.rejected = true;
                        return;
                    }
                    vars.insert(sym, FoldedCandidateVal::Str(next));
                } else if let Some(FoldedCandidateVal::Num(prev)) = vars.get(&sym).cloned()
                    && let Some(rhs) =
                        self.fold_candidate_static_number_expr_with_env(&a.right, 0, vars)
                {
                    vars.insert(sym, FoldedCandidateVal::Num(prev + rhs));
                } else {
                    vars.remove(&sym);
                }
            }
            _ => {
                vars.remove(&sym);
            }
        }
    }

    fn apply_candidate_array_mutator_call(
        &self,
        call: &oxc_ast::ast::CallExpression<'a>,
        sym: SymbolId,
        method: &str,
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
    ) {
        match method {
            "push" | "unshift" => {
                let is_unshift = method == "unshift";
                match vars.get(&sym).cloned() {
                    Some(FoldedCandidateVal::StrArr(mut arr)) => {
                        let additions: Option<Vec<String>> = call
                            .arguments
                            .iter()
                            .map(|arg| {
                                arg.as_expression().and_then(|e| {
                                    self.fold_candidate_static_string_expr_with_env(e, 0, vars)
                                })
                            })
                            .collect();
                        if let Some(mut adds) = additions
                            && arr.len() + adds.len() <= 256
                        {
                            if is_unshift {
                                adds.extend(arr);
                                arr = adds;
                            } else {
                                arr.extend(adds);
                            }
                            vars.insert(sym, FoldedCandidateVal::StrArr(arr));
                        } else {
                            vars.remove(&sym);
                        }
                    }
                    Some(FoldedCandidateVal::NumArr(mut arr)) => {
                        let additions: Option<Vec<f64>> = call
                            .arguments
                            .iter()
                            .map(|arg| {
                                arg.as_expression().and_then(|e| {
                                    self.fold_candidate_static_number_expr_with_env(e, 0, vars)
                                })
                            })
                            .collect();
                        if let Some(mut adds) = additions
                            && arr.len() + adds.len() <= 256
                        {
                            if is_unshift {
                                adds.extend(arr);
                                arr = adds;
                            } else {
                                arr.extend(adds);
                            }
                            vars.insert(sym, FoldedCandidateVal::NumArr(arr));
                        } else {
                            vars.remove(&sym);
                        }
                    }
                    _ => {}
                }
            }
            "reverse" => {
                if let Some(val) = vars.get_mut(&sym) {
                    match val {
                        FoldedCandidateVal::StrArr(arr) => arr.reverse(),
                        FoldedCandidateVal::NumArr(arr) => arr.reverse(),
                        _ => {}
                    }
                }
            }
            "shift" => {
                if let Some(val) = vars.get_mut(&sym) {
                    match val {
                        FoldedCandidateVal::StrArr(arr) if !arr.is_empty() => {
                            arr.remove(0);
                        }
                        FoldedCandidateVal::NumArr(arr) if !arr.is_empty() => {
                            arr.remove(0);
                        }
                        _ => {}
                    }
                }
            }
            "pop" => {
                if let Some(val) = vars.get_mut(&sym) {
                    match val {
                        FoldedCandidateVal::StrArr(arr) => {
                            arr.pop();
                        }
                        FoldedCandidateVal::NumArr(arr) => {
                            arr.pop();
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn unroll_candidate_for_each_call(
        &mut self,
        m: &'a oxc_ast::ast::StaticMemberExpression<'a>,
        cb: &'a Expression<'a>,
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
        depth: usize,
    ) {
        let items: Option<Vec<FoldedCandidateVal>> = if let Some(arr) =
            self.fold_candidate_static_string_array_with_env(&m.object, 0, vars)
        {
            (arr.len() <= 64).then(|| arr.into_iter().map(FoldedCandidateVal::Str).collect())
        } else if let Some(arr) =
            self.fold_candidate_static_number_array_with_env(&m.object, 0, vars)
        {
            (arr.len() <= 64).then(|| arr.into_iter().map(FoldedCandidateVal::Num).collect())
        } else {
            None
        };
        let Some(items) = items else {
            return;
        };
        let (params, body_expr, body_stmts) = match unwrap_ts_and_parens(cb) {
            Expression::ArrowFunctionExpression(af)
                if af.params.rest.is_none()
                    && !af.params.items.is_empty()
                    && af.params.items.len() <= 2 =>
            {
                let expr = af.body.as_expression();
                let stmts = match &af.body {
                    oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) => {
                        Some(body.statements.as_slice())
                    }
                    _ => None,
                };
                (&af.params.items, expr, stmts)
            }
            Expression::FunctionExpression(func)
                if func.params.rest.is_none()
                    && !func.params.items.is_empty()
                    && func.params.items.len() <= 2 =>
            {
                (
                    &func.params.items,
                    None,
                    func.body.as_ref().map(|b| b.statements.as_slice()),
                )
            }
            _ => return,
        };
        let p0 = params.first().and_then(|p| match &p.pattern {
            BindingPattern::BindingIdentifier(b) => b.symbol_id.get(),
            _ => None,
        });
        let p1 = params.get(1).and_then(|p| match &p.pattern {
            BindingPattern::BindingIdentifier(b) => b.symbol_id.get(),
            _ => None,
        });
        let Some(sym0) = p0 else {
            return;
        };
        for (idx, item) in items.into_iter().enumerate() {
            vars.insert(sym0, item);
            if let Some(sym1) = p1 {
                vars.insert(sym1, FoldedCandidateVal::Num(idx as f64));
            }
            if let Some(be) = body_expr {
                self.walk_candidate_expr_for_keys(be, vars, depth + 1);
            } else if let Some(stmts) = body_stmts {
                self.walk_candidate_stmts_for_keys(stmts, vars, depth + 1);
            }
            if self.rejected {
                return;
            }
        }
        vars.remove(&sym0);
        if let Some(sym1) = p1 {
            vars.remove(&sym1);
        }
    }

    fn walk_candidate_call_expr(
        &mut self,
        call: &'a oxc_ast::ast::CallExpression<'a>,
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
        depth: usize,
    ) {
        self.walk_candidate_expr_for_keys(&call.callee, vars, depth + 1);
        for arg in &call.arguments {
            match arg {
                Argument::SpreadElement(sp) => {
                    self.walk_candidate_expr_for_keys(&sp.argument, vars, depth + 1);
                }
                _ => {
                    if let Some(e) = arg.as_expression() {
                        self.walk_candidate_expr_for_keys(e, vars, depth + 1);
                    }
                }
            }
            if self.rejected {
                return;
            }
        }
        if let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&call.callee) {
            if let Expression::Identifier(id) = unwrap_ts_and_parens(&m.object)
                && let Some(sym) = self.ref_symbol(id)
            {
                self.apply_candidate_array_mutator_call(call, sym, m.property.name.as_str(), vars);
            }
            if m.property.name.as_str() == "forEach"
                && let Some(cb) = call.arguments.first().and_then(|a| a.as_expression())
            {
                self.unroll_candidate_for_each_call(m, cb, vars, depth);
            }
        }
    }

    fn walk_candidate_object_expr(
        &mut self,
        obj: &'a oxc_ast::ast::ObjectExpression<'a>,
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
        depth: usize,
    ) {
        for prop in &obj.properties {
            match prop {
                ObjectPropertyKind::ObjectProperty(op) => {
                    if op.key.is_computed()
                        && let Some(ke) = op.key.as_expression()
                    {
                        self.walk_candidate_expr_for_keys(ke, vars, depth + 1);
                    }
                    self.walk_candidate_expr_for_keys(&op.value, vars, depth + 1);
                }
                ObjectPropertyKind::MethodProperty(mp) => {
                    if mp.key.is_computed()
                        && let Some(ke) = mp.key.as_expression()
                    {
                        self.walk_candidate_expr_for_keys(ke, vars, depth + 1);
                    }
                    if let Some(body) = mp.value.body.as_ref() {
                        let mut fn_vars = vars.clone();
                        self.walk_candidate_stmts_for_keys(
                            &body.statements,
                            &mut fn_vars,
                            depth + 1,
                        );
                    }
                }
                ObjectPropertyKind::SpreadProperty(sp) => {
                    self.walk_candidate_expr_for_keys(&sp.argument, vars, depth + 1);
                }
            }
        }
    }

    pub(super) fn walk_candidate_expr_for_keys(
        &mut self,
        expr: &'a Expression<'a>,
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
        depth: usize,
    ) {
        if self.rejected || depth > 24 {
            return;
        }
        if self
            .fold_candidate_static_string_expr_with_env(expr, 0, vars)
            .as_deref()
            .is_some_and(is_forbidden_candidate_string_key)
        {
            self.rejected = true;
            return;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::AssignmentExpression(a) => {
                self.walk_candidate_assignment_expr(a, vars, depth);
            }
            Expression::CallExpression(call) => self.walk_candidate_call_expr(call, vars, depth),
            Expression::NewExpression(ne) => {
                self.walk_candidate_expr_for_keys(&ne.callee, vars, depth + 1);
                for arg in &ne.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.walk_candidate_expr_for_keys(e, vars, depth + 1);
                    }
                }
            }
            Expression::SequenceExpression(seq) => {
                for e in &seq.expressions {
                    self.walk_candidate_expr_for_keys(e, vars, depth + 1);
                }
            }
            Expression::BinaryExpression(b) => {
                self.walk_candidate_expr_for_keys(&b.left, vars, depth + 1);
                self.walk_candidate_expr_for_keys(&b.right, vars, depth + 1);
            }
            Expression::LogicalExpression(l) => {
                self.walk_candidate_expr_for_keys(&l.left, vars, depth + 1);
                self.walk_candidate_expr_for_keys(&l.right, vars, depth + 1);
            }
            Expression::ConditionalExpression(c) => {
                self.walk_candidate_expr_for_keys(&c.test, vars, depth + 1);
                self.walk_candidate_expr_for_keys(&c.consequent, vars, depth + 1);
                self.walk_candidate_expr_for_keys(&c.alternate, vars, depth + 1);
            }
            Expression::UnaryExpression(u) => {
                self.walk_candidate_expr_for_keys(&u.argument, vars, depth + 1);
            }
            Expression::AwaitExpression(a) => {
                self.walk_candidate_expr_for_keys(&a.argument, vars, depth + 1);
            }
            Expression::TemplateLiteral(tpl) => {
                for e in &tpl.expressions {
                    self.walk_candidate_expr_for_keys(e, vars, depth + 1);
                }
            }
            Expression::TaggedTemplateExpression(tt) => {
                self.walk_candidate_expr_for_keys(&tt.tag, vars, depth + 1);
                for e in &tt.quasi.expressions {
                    self.walk_candidate_expr_for_keys(e, vars, depth + 1);
                }
            }
            Expression::StaticMemberExpression(m) => {
                self.walk_candidate_expr_for_keys(&m.object, vars, depth + 1);
            }
            Expression::ComputedMemberExpression(m) => {
                self.walk_candidate_expr_for_keys(&m.object, vars, depth + 1);
                self.walk_candidate_expr_for_keys(&m.expression, vars, depth + 1);
            }
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    match el {
                        oxc_ast::ast::ArrayExpressionElement::SpreadElement(sp) => {
                            self.walk_candidate_expr_for_keys(&sp.argument, vars, depth + 1);
                        }
                        _ => {
                            if let Some(e) = el.as_expression() {
                                self.walk_candidate_expr_for_keys(e, vars, depth + 1);
                            }
                        }
                    }
                }
            }
            Expression::ObjectExpression(obj) => self.walk_candidate_object_expr(obj, vars, depth),
            Expression::ArrowFunctionExpression(af) => {
                let mut fn_vars = vars.clone();
                if let Some(body_expr) = af.body.as_expression() {
                    self.walk_candidate_expr_for_keys(body_expr, &mut fn_vars, depth + 1);
                } else if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &af.body {
                    self.walk_candidate_stmts_for_keys(&body.statements, &mut fn_vars, depth + 1);
                }
            }
            Expression::FunctionExpression(func) => {
                if let Some(body) = func.body.as_ref() {
                    let mut fn_vars = vars.clone();
                    self.walk_candidate_stmts_for_keys(&body.statements, &mut fn_vars, depth + 1);
                }
            }
            _ => {}
        }
    }
}
