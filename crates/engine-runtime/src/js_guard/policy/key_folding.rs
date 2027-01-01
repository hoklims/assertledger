use std::collections::HashMap;

use oxc_ast::AstKind;
use oxc_ast::ast::{
    Argument, BindingPattern, CallExpression, Expression, ObjectPropertyKind, Statement,
    UnaryOperator,
};
use oxc_semantic::SymbolId;

use super::PolicyCtx;
use super::constants::*;
use crate::js_guard::parse::unwrap_ts_and_parens;

pub(super) fn decode_simple_base64_utf8(input: &str) -> Option<String> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for chunk in cleaned.as_chunks::<4>().0 {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (idx, (val_slot, &b)) in vals.iter_mut().zip(chunk.iter()).enumerate() {
            if b == b'=' {
                if idx < 2 {
                    return None;
                }
                pad += 1;
                *val_slot = 0;
            } else if pad > 0 {
                return None;
            } else {
                *val_slot = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return None,
                };
            }
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | (vals[3] as u32);
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad == 0 {
            out.push((n & 0xff) as u8);
        }
    }
    String::from_utf8(out).ok()
}

#[derive(Clone)]
pub(super) enum FoldedCandidateVal {
    Str(String),
    Num(f64),
    StrArr(Vec<String>),
    NumArr(Vec<f64>),
}

pub(super) fn decode_percent_encoded_utf8(input: &str, allow_u_escape: bool) -> Option<String> {
    let mut rest = input.as_bytes();
    let mut out = Vec::with_capacity(rest.len());
    while let Some((&b, tail)) = rest.split_first() {
        if b == b'%' {
            if allow_u_escape
                && let Some((&u_marker, after_u)) = tail.split_first()
                && matches!(u_marker, b'u' | b'U')
                && let Some((hex_bytes, rem)) = after_u.split_at_checked(4)
                && hex_bytes.iter().all(u8::is_ascii_hexdigit)
            {
                let hex = std::str::from_utf8(hex_bytes).ok()?;
                let code = u32::from_str_radix(hex, 16).ok()?;
                let ch = char::from_u32(code)?;
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                rest = rem;
                continue;
            }
            if let Some((hex_bytes, rem)) = tail.split_at_checked(2)
                && hex_bytes.iter().all(u8::is_ascii_hexdigit)
            {
                let hex = std::str::from_utf8(hex_bytes).ok()?;
                let val = u8::from_str_radix(hex, 16).ok()?;
                out.push(val);
                rest = rem;
                continue;
            }
            if !allow_u_escape {
                return None;
            }
        }
        out.push(b);
        rest = tail;
    }
    String::from_utf8(out).ok()
}

fn clamp_js_slice_bounds(len_usize: usize, start: Option<i64>, end: Option<i64>) -> (usize, usize) {
    let len = len_usize as i64;
    let s_idx = match start {
        None => 0,
        Some(v) if v < 0 => (len + v).max(0),
        Some(v) => v.min(len),
    } as usize;
    let e_idx = match end {
        None => len,
        Some(v) if v < 0 => (len + v).max(0),
        Some(v) => v.min(len),
    } as usize;
    (s_idx, e_idx)
}

pub(super) fn js_slice_str(s: &str, start: Option<i64>, end: Option<i64>) -> Option<String> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let (s_idx, e_idx) = clamp_js_slice_bounds(units.len(), start, end);
    if s_idx >= e_idx {
        Some(String::new())
    } else {
        units
            .get(s_idx..e_idx)
            .and_then(|slice| String::from_utf16(slice).ok())
    }
}

pub(super) fn js_substring_str(s: &str, start: Option<i64>, end: Option<i64>) -> Option<String> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let len = units.len() as i64;
    let s_idx = start.unwrap_or(0).clamp(0, len) as usize;
    let e_idx = end.unwrap_or(len).clamp(0, len) as usize;
    let (lo, hi) = if s_idx <= e_idx {
        (s_idx, e_idx)
    } else {
        (e_idx, s_idx)
    };
    units
        .get(lo..hi)
        .and_then(|slice| String::from_utf16(slice).ok())
}

pub(super) fn js_substr_str(s: &str, start: Option<i64>, count: Option<i64>) -> Option<String> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let len = units.len() as i64;
    let s_idx = match start {
        None => 0,
        Some(v) if v < 0 => (len + v).max(0),
        Some(v) => v.min(len),
    } as usize;
    let rem = (units.len().saturating_sub(s_idx)) as i64;
    let take = count.unwrap_or(rem).clamp(0, rem) as usize;
    units
        .get(s_idx..s_idx.saturating_add(take))
        .and_then(|slice| String::from_utf16(slice).ok())
}

pub(super) fn js_slice_vec<T: Clone>(items: &[T], start: Option<i64>, end: Option<i64>) -> Vec<T> {
    let (s_idx, e_idx) = clamp_js_slice_bounds(items.len(), start, end);
    if s_idx >= e_idx {
        Vec::new()
    } else {
        items
            .get(s_idx..e_idx)
            .map(<[T]>::to_vec)
            .unwrap_or_default()
    }
}

pub(super) fn parse_simple_regex_literal(pattern: &str) -> Option<(bool, bool, String)> {
    let (anchored_start, rest) = match pattern.strip_prefix('^') {
        Some(stripped) => (true, stripped),
        None => (false, pattern),
    };
    let mut anchored_end = false;
    let mut chars = rest.chars().peekable();
    let mut literal = String::with_capacity(rest.len());
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let next = chars.next()?;
            if matches!(
                next,
                'd' | 'D'
                    | 'w'
                    | 'W'
                    | 's'
                    | 'S'
                    | 'b'
                    | 'B'
                    | 'p'
                    | 'P'
                    | 'k'
                    | 'x'
                    | 'u'
                    | 'c'
                    | '0'..='9'
            ) {
                return None;
            }
            literal.push(next);
            continue;
        }
        if ch == '$' && chars.peek().is_none() {
            anchored_end = true;
            break;
        }
        if matches!(
            ch,
            '.' | '*' | '+' | '?' | '[' | ']' | '(' | ')' | '{' | '}' | '|' | '^' | '$'
        ) {
            return None;
        }
        literal.push(ch);
    }
    Some((anchored_start, anchored_end, literal))
}

fn simple_regex_eq(a: &str, b: &str, case_insensitive: bool) -> bool {
    if case_insensitive {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

pub(super) fn apply_simple_regex_replace(
    haystack: &str,
    pattern: &str,
    case_insensitive: bool,
    global: bool,
    replacement: &str,
) -> Option<String> {
    let (anchored_start, anchored_end, lit) = parse_simple_regex_literal(pattern)?;
    if lit.is_empty() {
        return None;
    }
    if anchored_start && anchored_end {
        return Some(if simple_regex_eq(haystack, &lit, case_insensitive) {
            replacement.to_string()
        } else {
            haystack.to_string()
        });
    }
    if anchored_start {
        if let Some((head, tail)) = haystack.split_at_checked(lit.len())
            && simple_regex_eq(head, &lit, case_insensitive)
        {
            return Some(format!("{replacement}{tail}"));
        }
        return Some(haystack.to_string());
    }
    if anchored_end {
        if let Some(st) = haystack.len().checked_sub(lit.len())
            && let Some((head, tail)) = haystack.split_at_checked(st)
            && simple_regex_eq(tail, &lit, case_insensitive)
        {
            return Some(format!("{head}{replacement}"));
        }
        return Some(haystack.to_string());
    }
    if !case_insensitive {
        return Some(if global {
            haystack.replace(&lit, replacement)
        } else {
            haystack.replacen(&lit, replacement, 1)
        });
    }
    if !haystack.is_ascii() || !lit.is_ascii() {
        return None;
    }
    let lower_h = haystack.to_ascii_lowercase();
    let lower_l = lit.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut pos = 0usize;
    while let Some(rel) = lower_h.get(pos..).and_then(|s| s.find(&lower_l)) {
        let abs = pos + rel;
        out.push_str(haystack.get(pos..abs)?);
        out.push_str(replacement);
        pos = abs + lit.len();
        if !global {
            break;
        }
    }
    out.push_str(haystack.get(pos..)?);
    Some(out)
}

pub(super) fn match_simple_regex(
    haystack: &str,
    pattern: &str,
    case_insensitive: bool,
) -> Option<String> {
    let (anchored_start, anchored_end, lit) = parse_simple_regex_literal(pattern)?;
    if lit.is_empty() {
        return None;
    }
    if anchored_start && anchored_end {
        return simple_regex_eq(haystack, &lit, case_insensitive).then(|| haystack.to_string());
    }
    if anchored_start {
        let (head, _) = haystack.split_at_checked(lit.len())?;
        return simple_regex_eq(head, &lit, case_insensitive).then(|| head.to_string());
    }
    if anchored_end {
        let st = haystack.len().checked_sub(lit.len())?;
        let (_, tail) = haystack.split_at_checked(st)?;
        return simple_regex_eq(tail, &lit, case_insensitive).then(|| tail.to_string());
    }
    if !case_insensitive {
        let idx = haystack.find(&lit)?;
        return haystack.get(idx..idx + lit.len()).map(str::to_string);
    }
    if !haystack.is_ascii() || !lit.is_ascii() {
        return None;
    }
    let idx = haystack
        .to_ascii_lowercase()
        .find(&lit.to_ascii_lowercase())?;
    haystack.get(idx..idx + lit.len()).map(str::to_string)
}

fn extract_single_expr_from_function<'b>(
    func: &'b oxc_ast::ast::Function<'b>,
) -> Option<(Vec<SymbolId>, &'b Expression<'b>)> {
    if func.params.rest.is_some() || func.params.items.len() > 6 {
        return None;
    }
    let mut params = Vec::with_capacity(func.params.items.len());
    for p in &func.params.items {
        let BindingPattern::BindingIdentifier(bid) = &p.pattern else {
            return None;
        };
        params.push(bid.symbol_id.get()?);
    }
    let body = func.body.as_ref()?;
    if body.statements.len() == 1
        && let Some(Statement::ReturnStatement(ret)) = body.statements.first()
    {
        return Some((params, ret.argument.as_ref()?));
    }
    None
}

fn decode_utf8_number_array(nums: &[f64]) -> Option<String> {
    let mut bytes = Vec::with_capacity(nums.len());
    for &n in nums {
        if !n.is_finite() || n < 0.0 || n > 255.0 || n.fract() != 0.0 {
            return None;
        }
        bytes.push(n as u8);
    }
    String::from_utf8(bytes).ok()
}

impl<'a> PolicyCtx<'a> {
    fn unmodified_var_decl_init(&self, sym: SymbolId) -> Option<&'a Expression<'a>> {
        if self.symbol_is_reassigned(sym) {
            return None;
        }
        let decl = self.scoping.symbol_declaration(sym);
        let AstKind::VariableDeclarator(vd) = self.nodes.kind(decl) else {
            return None;
        };
        if !matches!(
            &vd.id,
            BindingPattern::BindingIdentifier(bid) if bid.symbol_id.get() == Some(sym)
        ) {
            return None;
        }
        vd.init.as_ref()
    }

    fn fold_optional_int_pair(
        &self,
        call: &CallExpression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<(Option<i64>, Option<i64>)> {
        let first = match call.arguments.first() {
            None => None,
            Some(a) => Some(self.fold_candidate_static_int_expr_with_env(
                a.as_expression()?,
                depth + 1,
                env,
            )?),
        };
        let second = match call.arguments.get(1) {
            None => None,
            Some(a) => Some(self.fold_candidate_static_int_expr_with_env(
                a.as_expression()?,
                depth + 1,
                env,
            )?),
        };
        Some((first, second))
    }

    pub(super) fn fold_candidate_static_template_string(
        &self,
        tpl: &oxc_ast::ast::TemplateLiteral<'_>,
        depth: usize,
    ) -> Option<String> {
        let empty = HashMap::new();
        self.fold_candidate_static_template_string_with_env(tpl, depth, &empty)
    }

    pub(super) fn fold_candidate_static_template_string_with_env(
        &self,
        tpl: &oxc_ast::ast::TemplateLiteral<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        if depth > 8 {
            return None;
        }
        let mut out = String::new();
        for (idx, q) in tpl.quasis.iter().enumerate() {
            let chunk = q
                .value
                .cooked
                .as_ref()
                .and_then(|c| c.as_str())
                .unwrap_or(q.value.raw.as_str());
            out.push_str(chunk);
            if let Some(expr) = tpl.expressions.get(idx) {
                out.push_str(&self.fold_candidate_static_string_expr_with_env(
                    expr,
                    depth + 1,
                    env,
                )?);
            }
        }
        Some(out)
    }

    pub(super) fn fold_candidate_static_binary_string(
        &self,
        b: &oxc_ast::ast::BinaryExpression<'_>,
        depth: usize,
    ) -> Option<String> {
        let empty = HashMap::new();
        self.fold_candidate_static_binary_string_with_env(b, depth, &empty)
    }

    pub(super) fn fold_candidate_static_binary_string_with_env(
        &self,
        b: &oxc_ast::ast::BinaryExpression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        if depth > 8 || b.operator != oxc_ast::ast::BinaryOperator::Addition {
            return None;
        }
        let left = self.fold_candidate_static_string_expr_with_env(&b.left, depth + 1, env)?;
        let right = self.fold_candidate_static_string_expr_with_env(&b.right, depth + 1, env)?;
        Some(format!("{left}{right}"))
    }

    pub(super) fn fold_candidate_static_number_expr_with_env(
        &self,
        expr: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<f64> {
        if depth > 8 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::NumericLiteral(n) if n.value.is_finite() => Some(n.value),
            Expression::UnaryExpression(u) => {
                let v =
                    self.fold_candidate_static_number_expr_with_env(&u.argument, depth + 1, env)?;
                let res = match u.operator {
                    UnaryOperator::UnaryPlus => v,
                    UnaryOperator::UnaryNegation => -v,
                    UnaryOperator::BitwiseNot => (!(v as i32)) as f64,
                    _ => return None,
                };
                res.is_finite().then_some(res)
            }
            Expression::BinaryExpression(b) => {
                let l = self.fold_candidate_static_number_expr_with_env(&b.left, depth + 1, env)?;
                let r =
                    self.fold_candidate_static_number_expr_with_env(&b.right, depth + 1, env)?;
                let res = match b.operator {
                    oxc_ast::ast::BinaryOperator::Addition => l + r,
                    oxc_ast::ast::BinaryOperator::Subtraction => l - r,
                    oxc_ast::ast::BinaryOperator::Multiplication => l * r,
                    oxc_ast::ast::BinaryOperator::Division => {
                        if r == 0.0 {
                            return None;
                        }
                        l / r
                    }
                    oxc_ast::ast::BinaryOperator::Remainder => {
                        if r == 0.0 {
                            return None;
                        }
                        l % r
                    }
                    oxc_ast::ast::BinaryOperator::BitwiseOR => ((l as i32) | (r as i32)) as f64,
                    oxc_ast::ast::BinaryOperator::BitwiseAnd => ((l as i32) & (r as i32)) as f64,
                    oxc_ast::ast::BinaryOperator::BitwiseXOR => ((l as i32) ^ (r as i32)) as f64,
                    oxc_ast::ast::BinaryOperator::ShiftLeft => {
                        ((l as i32).wrapping_shl((r as u32) & 0x1f)) as f64
                    }
                    oxc_ast::ast::BinaryOperator::ShiftRight => {
                        ((l as i32).wrapping_shr((r as u32) & 0x1f)) as f64
                    }
                    oxc_ast::ast::BinaryOperator::ShiftRightZeroFill => {
                        (((l as i32) as u32).wrapping_shr((r as u32) & 0x1f)) as f64
                    }
                    _ => return None,
                };
                res.is_finite().then_some(res)
            }
            Expression::StaticMemberExpression(m)
                if !m.optional && m.property.name.as_str() == "length" =>
            {
                if let Some(s) =
                    self.fold_candidate_static_string_expr_with_env(&m.object, depth + 1, env)
                {
                    return Some(s.encode_utf16().count() as f64);
                }
                if let Some(arr) =
                    self.fold_candidate_static_string_array_with_env(&m.object, depth + 1, env)
                {
                    return Some(arr.len() as f64);
                }
                if let Some(arr) =
                    self.fold_candidate_static_number_array_with_env(&m.object, depth + 1, env)
                {
                    return Some(arr.len() as f64);
                }
                None
            }
            Expression::Identifier(id) => {
                let sym = self.ref_symbol(id)?;
                if let Some(FoldedCandidateVal::Num(n)) = env.get(&sym) {
                    return Some(*n);
                }
                let init = self.unmodified_var_decl_init(sym)?;
                self.fold_candidate_static_number_expr_with_env(init, depth + 1, env)
            }
            _ => None,
        }
    }

    pub(super) fn fold_candidate_static_int_expr_with_env(
        &self,
        expr: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<i64> {
        let v = self.fold_candidate_static_number_expr_with_env(expr, depth, env)?;
        if !v.is_finite() || v.fract() != 0.0 || v.abs() > 1_000_000.0 {
            return None;
        }
        Some(v as i64)
    }

    fn fold_number_array_call_with_env(
        &self,
        call: &CallExpression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<Vec<f64>> {
        let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&call.callee) else {
            return None;
        };
        if m.optional {
            return None;
        }
        let prop = m.property.name.as_str();
        match (unwrap_ts_and_parens(&m.object), prop) {
            (Expression::Identifier(id), "from")
                if id.name.as_str() == "Uint8Array" && self.ref_symbol(id).is_none() =>
            {
                let arg0 = call.arguments.first()?.as_expression()?;
                self.fold_candidate_static_number_array_with_env(arg0, depth + 1, env)
            }
            (Expression::Identifier(id), "of")
                if id.name.as_str() == "Uint8Array" && self.ref_symbol(id).is_none() =>
            {
                let mut out = Vec::with_capacity(call.arguments.len());
                for arg in &call.arguments {
                    out.push(self.fold_candidate_static_number_expr_with_env(
                        arg.as_expression()?,
                        depth + 1,
                        env,
                    )?);
                }
                Some(out)
            }
            (recv, "reverse") => {
                let mut arr =
                    self.fold_candidate_static_number_array_with_env(recv, depth + 1, env)?;
                arr.reverse();
                Some(arr)
            }
            (recv, "slice") => {
                let arr = self.fold_candidate_static_number_array_with_env(recv, depth + 1, env)?;
                let (start, end) = self.fold_optional_int_pair(call, depth, env)?;
                Some(js_slice_vec(&arr, start, end))
            }
            (recv, "concat") => {
                let mut out =
                    self.fold_candidate_static_number_array_with_env(recv, depth + 1, env)?;
                for arg in &call.arguments {
                    let e = arg.as_expression()?;
                    if let Some(sub) =
                        self.fold_candidate_static_number_array_with_env(e, depth + 1, env)
                    {
                        out.extend(sub);
                    } else {
                        out.push(self.fold_candidate_static_number_expr_with_env(
                            e,
                            depth + 1,
                            env,
                        )?);
                    }
                    if out.len() > 256 {
                        return None;
                    }
                }
                Some(out)
            }
            (recv, "map") => {
                let arr = self.fold_candidate_static_number_array_with_env(recv, depth + 1, env)?;
                let cb = call.arguments.first()?.as_expression()?;
                let (params, body_expr) = Self::extract_inline_single_expr_fn(cb)?;
                if params.is_empty() || params.len() > 2 {
                    return None;
                }
                let &p0 = params.first()?;
                let mut out = Vec::with_capacity(arr.len());
                let mut child_env = env.clone();
                for (idx, val) in arr.into_iter().enumerate() {
                    child_env.insert(p0, FoldedCandidateVal::Num(val));
                    if let Some(&idx_sym) = params.get(1) {
                        child_env.insert(idx_sym, FoldedCandidateVal::Num(idx as f64));
                    }
                    out.push(self.fold_candidate_static_number_expr_with_env(
                        body_expr,
                        depth + 1,
                        &child_env,
                    )?);
                }
                Some(out)
            }
            _ => None,
        }
    }

    fn fold_array_expr_elements<T>(
        arr: &oxc_ast::ast::ArrayExpression<'_>,
        mut fold_spread: impl FnMut(&Expression<'_>) -> Option<Vec<T>>,
        mut fold_elem: impl FnMut(&Expression<'_>) -> Option<T>,
    ) -> Option<Vec<T>> {
        if arr.elements.len() > 256 {
            return None;
        }
        let mut out = Vec::with_capacity(arr.elements.len());
        for el in &arr.elements {
            match el {
                oxc_ast::ast::ArrayExpressionElement::SpreadElement(sp) => {
                    out.extend(fold_spread(&sp.argument)?);
                }
                _ => out.push(fold_elem(el.as_expression()?)?),
            }
            if out.len() > 256 {
                return None;
            }
        }
        Some(out)
    }

    pub(super) fn fold_candidate_static_number_array_with_env(
        &self,
        expr: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<Vec<f64>> {
        if depth > 8 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ArrayExpression(arr) => Self::fold_array_expr_elements(
                arr,
                |sp| self.fold_candidate_static_number_array_with_env(sp, depth + 1, env),
                |el| self.fold_candidate_static_number_expr_with_env(el, depth + 1, env),
            ),
            Expression::Identifier(id) => {
                let sym = self.ref_symbol(id)?;
                if let Some(FoldedCandidateVal::NumArr(arr)) = env.get(&sym) {
                    return Some(arr.clone());
                }
                let init = self.unmodified_var_decl_init(sym)?;
                self.fold_candidate_static_number_array_with_env(init, depth + 1, env)
            }
            Expression::NewExpression(ne) => {
                let Expression::Identifier(id) = unwrap_ts_and_parens(&ne.callee) else {
                    return None;
                };
                if id.name.as_str() != "Uint8Array" || self.ref_symbol(id).is_some() {
                    return None;
                }
                let arg0 = ne.arguments.first()?.as_expression()?;
                self.fold_candidate_static_number_array_with_env(arg0, depth + 1, env)
            }
            Expression::CallExpression(call) if !call.optional => {
                self.fold_number_array_call_with_env(call, depth, env)
            }
            _ => None,
        }
    }

    fn map_items_to_strings(
        &self,
        items: Vec<FoldedCandidateVal>,
        cb: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<Vec<String>> {
        let (params, body_expr) = Self::extract_inline_single_expr_fn(cb)?;
        if params.is_empty() || params.len() > 2 {
            return None;
        }
        let &p0 = params.first()?;
        let mut out = Vec::with_capacity(items.len());
        let mut child_env = env.clone();
        for (idx, val) in items.into_iter().enumerate() {
            child_env.insert(p0, val);
            if let Some(&idx_sym) = params.get(1) {
                child_env.insert(idx_sym, FoldedCandidateVal::Num(idx as f64));
            }
            out.push(self.fold_candidate_static_string_expr_with_env(
                body_expr,
                depth + 1,
                &child_env,
            )?);
        }
        Some(out)
    }

    fn fold_string_array_object_or_array_static(
        &self,
        id: &oxc_ast::ast::IdentifierReference<'_>,
        prop: &str,
        call: &CallExpression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<Vec<String>> {
        if self.ref_symbol(id).is_some() {
            return None;
        }
        match (id.name.as_str(), prop) {
            ("Object", "keys" | "values") => {
                let arg0 = call.arguments.first()?.as_expression()?;
                let obj_lit = self.resolve_static_object_literal(arg0)?;
                let mut out = Vec::with_capacity(obj_lit.properties.len());
                for p in &obj_lit.properties {
                    let ObjectPropertyKind::ObjectProperty(op) = p else {
                        return None;
                    };
                    if op.key.is_computed() {
                        return None;
                    }
                    if prop == "keys" {
                        out.push(static_property_key_name(&op.key, self.source)?);
                    } else {
                        out.push(self.fold_candidate_static_string_expr_with_env(
                            &op.value,
                            depth + 1,
                            env,
                        )?);
                    }
                }
                Some(out)
            }
            ("Array", "from") => {
                let arg0 = call.arguments.first()?.as_expression()?;
                let base = if let Some(s) =
                    self.fold_candidate_static_string_expr_with_env(arg0, depth + 1, env)
                {
                    s.chars().map(|c| c.to_string()).collect::<Vec<_>>()
                } else {
                    self.fold_candidate_static_string_array_with_env(arg0, depth + 1, env)?
                };
                if let Some(cb_arg) = call.arguments.get(1) {
                    let items = base.into_iter().map(FoldedCandidateVal::Str).collect();
                    return self.map_items_to_strings(items, cb_arg.as_expression()?, depth, env);
                }
                Some(base)
            }
            _ => None,
        }
    }

    fn fold_string_array_filter_with_env(
        &self,
        recv: &Expression<'_>,
        call: &CallExpression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<Vec<String>> {
        let arr = self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)?;
        let cb = call.arguments.first()?.as_expression()?;
        let (params, body_expr) = Self::extract_inline_single_expr_fn(cb)?;
        if params.is_empty() || params.len() > 2 {
            return None;
        }
        let &p0 = params.first()?;
        let mut out = Vec::with_capacity(arr.len());
        let mut child_env = env.clone();
        for (idx, val) in arr.into_iter().enumerate() {
            child_env.insert(p0, FoldedCandidateVal::Str(val.clone()));
            if let Some(&idx_sym) = params.get(1) {
                child_env.insert(idx_sym, FoldedCandidateVal::Num(idx as f64));
            }
            if self.fold_candidate_static_bool_expr_with_env(body_expr, depth + 1, &child_env)? {
                out.push(val);
            }
        }
        Some(out)
    }

    fn fold_string_array_call_with_env(
        &self,
        call: &CallExpression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<Vec<String>> {
        let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&call.callee) else {
            return None;
        };
        if m.optional {
            return None;
        }
        let prop = m.property.name.as_str();
        let recv = unwrap_ts_and_parens(&m.object);
        if let Expression::Identifier(id) = recv
            && let Some(res) =
                self.fold_string_array_object_or_array_static(id, prop, call, depth, env)
        {
            return Some(res);
        }
        match (recv, prop) {
            (recv, "split") => {
                let s = self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                let Some(arg0) = call.arguments.first() else {
                    return Some(vec![s]);
                };
                let sep = self.fold_candidate_static_string_expr_with_env(
                    arg0.as_expression()?,
                    depth + 1,
                    env,
                )?;
                Some(if sep.is_empty() {
                    s.chars().map(|c| c.to_string()).collect()
                } else {
                    s.split(&sep).map(str::to_string).collect()
                })
            }
            (recv, "match") => {
                let s = self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                let Expression::RegExpLiteral(re) =
                    unwrap_ts_and_parens(call.arguments.first()?.as_expression()?)
                else {
                    return None;
                };
                let flags = re.regex.flags.to_string();
                let matched =
                    match_simple_regex(&s, re.regex.pattern.text.as_str(), flags.contains('i'))?;
                Some(vec![matched])
            }
            (Expression::RegExpLiteral(re), "exec") => {
                let s = self.fold_candidate_static_string_expr_with_env(
                    call.arguments.first()?.as_expression()?,
                    depth + 1,
                    env,
                )?;
                let flags = re.regex.flags.to_string();
                let matched =
                    match_simple_regex(&s, re.regex.pattern.text.as_str(), flags.contains('i'))?;
                Some(vec![matched])
            }
            (recv, "reverse") => {
                let mut arr =
                    self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)?;
                arr.reverse();
                Some(arr)
            }
            (recv, "slice") => {
                let arr = self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)?;
                let (start, end) = self.fold_optional_int_pair(call, depth, env)?;
                Some(js_slice_vec(&arr, start, end))
            }
            (recv, "concat") => {
                let mut out =
                    self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)?;
                for arg in &call.arguments {
                    let e = arg.as_expression()?;
                    if let Some(sub) =
                        self.fold_candidate_static_string_array_with_env(e, depth + 1, env)
                    {
                        out.extend(sub);
                    } else {
                        out.push(self.fold_candidate_static_string_expr_with_env(
                            e,
                            depth + 1,
                            env,
                        )?);
                    }
                    if out.len() > 256 {
                        return None;
                    }
                }
                Some(out)
            }
            (recv, "map") => {
                let cb = call.arguments.first()?.as_expression()?;
                let items: Vec<FoldedCandidateVal> = if let Some(arr) =
                    self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)
                {
                    arr.into_iter().map(FoldedCandidateVal::Str).collect()
                } else {
                    self.fold_candidate_static_number_array_with_env(recv, depth + 1, env)?
                        .into_iter()
                        .map(FoldedCandidateVal::Num)
                        .collect()
                };
                self.map_items_to_strings(items, cb, depth, env)
            }
            (recv, "filter") => self.fold_string_array_filter_with_env(recv, call, depth, env),
            _ => None,
        }
    }

    pub(super) fn fold_candidate_static_string_array_with_env(
        &self,
        expr: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<Vec<String>> {
        if depth > 8 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ArrayExpression(arr) => Self::fold_array_expr_elements(
                arr,
                |sp| {
                    if let Some(sub) =
                        self.fold_candidate_static_string_array_with_env(sp, depth + 1, env)
                    {
                        Some(sub)
                    } else {
                        let s =
                            self.fold_candidate_static_string_expr_with_env(sp, depth + 1, env)?;
                        Some(s.chars().map(|c| c.to_string()).collect())
                    }
                },
                |el| self.fold_candidate_static_string_expr_with_env(el, depth + 1, env),
            ),
            Expression::Identifier(id) => {
                let sym = self.ref_symbol(id)?;
                if let Some(FoldedCandidateVal::StrArr(arr)) = env.get(&sym) {
                    return Some(arr.clone());
                }
                let init = self.unmodified_var_decl_init(sym)?;
                self.fold_candidate_static_string_array_with_env(init, depth + 1, env)
            }
            Expression::CallExpression(call) if !call.optional => {
                self.fold_string_array_call_with_env(call, depth, env)
            }
            _ => None,
        }
    }

    pub(super) fn fold_candidate_static_bool_expr_with_env(
        &self,
        expr: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<bool> {
        if depth > 8 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::BooleanLiteral(b) => Some(b.value),
            Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
                Some(!self.fold_candidate_static_bool_expr_with_env(&u.argument, depth + 1, env)?)
            }
            Expression::BinaryExpression(b) => {
                if let (Some(l), Some(r)) = (
                    self.fold_candidate_static_number_expr_with_env(&b.left, depth + 1, env),
                    self.fold_candidate_static_number_expr_with_env(&b.right, depth + 1, env),
                ) {
                    return match b.operator {
                        oxc_ast::ast::BinaryOperator::StrictEquality
                        | oxc_ast::ast::BinaryOperator::Equality => Some(l == r),
                        oxc_ast::ast::BinaryOperator::StrictInequality
                        | oxc_ast::ast::BinaryOperator::Inequality => Some(l != r),
                        oxc_ast::ast::BinaryOperator::LessThan => Some(l < r),
                        oxc_ast::ast::BinaryOperator::LessEqualThan => Some(l <= r),
                        oxc_ast::ast::BinaryOperator::GreaterThan => Some(l > r),
                        oxc_ast::ast::BinaryOperator::GreaterEqualThan => Some(l >= r),
                        _ => None,
                    };
                }
                if let (Some(l), Some(r)) = (
                    self.fold_candidate_static_string_expr_with_env(&b.left, depth + 1, env),
                    self.fold_candidate_static_string_expr_with_env(&b.right, depth + 1, env),
                ) {
                    return match b.operator {
                        oxc_ast::ast::BinaryOperator::StrictEquality
                        | oxc_ast::ast::BinaryOperator::Equality => Some(l == r),
                        oxc_ast::ast::BinaryOperator::StrictInequality
                        | oxc_ast::ast::BinaryOperator::Inequality => Some(l != r),
                        _ => None,
                    };
                }
                None
            }
            _ => None,
        }
    }

    pub(super) fn extract_inline_single_expr_fn<'b>(
        expr: &'b Expression<'b>,
    ) -> Option<(Vec<SymbolId>, &'b Expression<'b>)> {
        match unwrap_ts_and_parens(expr) {
            Expression::ArrowFunctionExpression(af) => {
                if af.params.rest.is_some() || af.params.items.len() > 6 {
                    return None;
                }
                let mut params = Vec::with_capacity(af.params.items.len());
                for p in &af.params.items {
                    let BindingPattern::BindingIdentifier(bid) = &p.pattern else {
                        return None;
                    };
                    params.push(bid.symbol_id.get()?);
                }
                if let Some(body_expr) = af.body.as_expression() {
                    return Some((params, body_expr));
                }
                if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &af.body
                    && body.statements.len() == 1
                    && let Some(Statement::ReturnStatement(ret)) = body.statements.first()
                {
                    return Some((params, ret.argument.as_ref()?));
                }
                None
            }
            Expression::FunctionExpression(func) => extract_single_expr_from_function(func),
            _ => None,
        }
    }

    pub(super) fn resolve_local_single_expr_helper(
        &self,
        sym: SymbolId,
    ) -> Option<(Vec<SymbolId>, &'a Expression<'a>)> {
        if self.symbol_is_reassigned(sym) {
            return None;
        }
        let decl = self.scoping.symbol_declaration(sym);
        match self.nodes.kind(decl) {
            AstKind::Function(func) => extract_single_expr_from_function(func),
            AstKind::VariableDeclarator(vd) => {
                if !matches!(
                    &vd.id,
                    BindingPattern::BindingIdentifier(bid) if bid.symbol_id.get() == Some(sym)
                ) {
                    return None;
                }
                Self::extract_inline_single_expr_fn(vd.init.as_ref()?)
            }
            _ => None,
        }
    }

    pub(super) fn fold_candidate_val_with_env(
        &self,
        expr: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<FoldedCandidateVal> {
        if let Some(s) = self.fold_candidate_static_string_expr_with_env(expr, depth, env) {
            return Some(FoldedCandidateVal::Str(s));
        }
        if let Some(n) = self.fold_candidate_static_number_expr_with_env(expr, depth, env) {
            return Some(FoldedCandidateVal::Num(n));
        }
        if let Some(arr) = self.fold_candidate_static_string_array_with_env(expr, depth, env) {
            return Some(FoldedCandidateVal::StrArr(arr));
        }
        if let Some(arr) = self.fold_candidate_static_number_array_with_env(expr, depth, env) {
            return Some(FoldedCandidateVal::NumArr(arr));
        }
        None
    }

    pub(super) fn fold_candidate_static_call_string(
        &self,
        call: &CallExpression<'_>,
        depth: usize,
    ) -> Option<String> {
        let empty = HashMap::new();
        self.fold_candidate_static_call_string_with_env(call, depth, &empty)
    }

    fn fold_string_from_char_codes_with_env(
        &self,
        call: &CallExpression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        let mut codes = Vec::new();
        for arg in &call.arguments {
            match arg {
                Argument::SpreadElement(sp) => {
                    codes.extend(self.fold_candidate_static_number_array_with_env(
                        &sp.argument,
                        depth + 1,
                        env,
                    )?);
                }
                _ => {
                    codes.push(self.fold_candidate_static_number_expr_with_env(
                        arg.as_expression()?,
                        depth + 1,
                        env,
                    )?);
                }
            }
            if codes.len() > 256 {
                return None;
            }
        }
        let mut out = String::with_capacity(codes.len());
        for n in codes {
            if !n.is_finite() || n < 0.0 || n.fract() != 0.0 || n > 0x10_FFFF as f64 {
                return None;
            }
            out.push(char::from_u32(n as u32)?);
        }
        Some(out)
    }

    fn fold_array_reduce_string_with_env(
        &self,
        recv: &Expression<'_>,
        call: &CallExpression<'_>,
        is_right: bool,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        let cb = call.arguments.first()?.as_expression()?;
        let (params, body_expr) = Self::extract_inline_single_expr_fn(cb)?;
        if params.len() < 2 || params.len() > 3 {
            return None;
        }
        let (&p0, &p1) = (params.first()?, params.get(1)?);
        let init_val = match call.arguments.get(1) {
            None => None,
            Some(a) => Some(self.fold_candidate_static_string_expr_with_env(
                a.as_expression()?,
                depth + 1,
                env,
            )?),
        };
        let mut child_env = env.clone();
        if let Some(mut arr) =
            self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)
        {
            if is_right {
                arr.reverse();
            }
            let mut iter = arr.into_iter().enumerate();
            let mut acc = match init_val {
                Some(v) => v,
                None => iter.next()?.1,
            };
            for (idx, item) in iter {
                child_env.insert(p0, FoldedCandidateVal::Str(acc));
                child_env.insert(p1, FoldedCandidateVal::Str(item));
                if let Some(&idx_sym) = params.get(2) {
                    child_env.insert(idx_sym, FoldedCandidateVal::Num(idx as f64));
                }
                acc = self.fold_candidate_static_string_expr_with_env(
                    body_expr,
                    depth + 1,
                    &child_env,
                )?;
            }
            return Some(acc);
        }
        let mut arr = self.fold_candidate_static_number_array_with_env(recv, depth + 1, env)?;
        if is_right {
            arr.reverse();
        }
        let mut acc = init_val?;
        for (idx, item) in arr.into_iter().enumerate() {
            child_env.insert(p0, FoldedCandidateVal::Str(acc));
            child_env.insert(p1, FoldedCandidateVal::Num(item));
            if let Some(&idx_sym) = params.get(2) {
                child_env.insert(idx_sym, FoldedCandidateVal::Num(idx as f64));
            }
            acc =
                self.fold_candidate_static_string_expr_with_env(body_expr, depth + 1, &child_env)?;
        }
        Some(acc)
    }

    fn fold_string_pad_with_env(
        &self,
        recv: &Expression<'_>,
        call: &CallExpression<'_>,
        is_start: bool,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        let s = self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
        let target_len = self.fold_candidate_static_int_expr_with_env(
            call.arguments.first()?.as_expression()?,
            depth + 1,
            env,
        )?;
        if !(0..=128).contains(&target_len) {
            return None;
        }
        let target_len = target_len as usize;
        let cur_len = s.encode_utf16().count();
        if cur_len >= target_len {
            return Some(s);
        }
        let pad = match call.arguments.get(1) {
            None => " ".to_string(),
            Some(a) => {
                self.fold_candidate_static_string_expr_with_env(a.as_expression()?, depth + 1, env)?
            }
        };
        if pad.is_empty() {
            return Some(s);
        }
        let needed = target_len - cur_len;
        let mut fill_units = Vec::with_capacity(needed);
        let pad_units: Vec<u16> = pad.encode_utf16().collect();
        while fill_units.len() < needed {
            for &u in &pad_units {
                if fill_units.len() == needed {
                    break;
                }
                fill_units.push(u);
            }
        }
        let fill_str = String::from_utf16(&fill_units).ok()?;
        Some(if is_start {
            format!("{fill_str}{s}")
        } else {
            format!("{s}{fill_str}")
        })
    }

    fn fold_buffer_from_to_string_with_env(
        &self,
        inner: &CallExpression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        if let Expression::StaticMemberExpression(im) = unwrap_ts_and_parens(&inner.callee)
            && im.property.name.as_str() == "from"
            && let Expression::Identifier(buf_id) = unwrap_ts_and_parens(&im.object)
            && buf_id.name.as_str() == "Buffer"
            && self.ref_symbol(buf_id).is_none()
        {
            let src_arg = inner.arguments.first()?.as_expression()?;
            let enc = inner.arguments.get(1).and_then(|a| {
                self.fold_candidate_static_string_expr_with_env(a.as_expression()?, depth + 1, env)
            });
            if let Some(nums) =
                self.fold_candidate_static_number_array_with_env(src_arg, depth + 1, env)
            {
                return decode_utf8_number_array(&nums);
            }
            let s = self.fold_candidate_static_string_expr_with_env(src_arg, depth + 1, env)?;
            return match enc.as_deref() {
                Some("base64") => decode_simple_base64_utf8(&s),
                Some("hex") => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
                        return None;
                    }
                    let mut bytes = Vec::with_capacity(trimmed.len() / 2);
                    for chunk in trimmed.as_bytes().as_chunks::<2>().0 {
                        let hi = (chunk[0] as char).to_digit(16)?;
                        let lo = (chunk[1] as char).to_digit(16)?;
                        bytes.push(((hi << 4) | lo) as u8);
                    }
                    String::from_utf8(bytes).ok()
                }
                None | Some("utf8" | "utf-8" | "ascii" | "latin1") => Some(s),
                _ => None,
            };
        }
        self.fold_candidate_static_call_string_with_env(inner, depth + 1, env)
    }

    fn fold_string_replace_with_env(
        &self,
        recv: &Expression<'_>,
        call: &CallExpression<'_>,
        is_all: bool,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        let s = self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
        let pat_arg = call.arguments.first()?.as_expression()?;
        let rep = self.fold_candidate_static_string_expr_with_env(
            call.arguments.get(1)?.as_expression()?,
            depth + 1,
            env,
        )?;
        if let Expression::RegExpLiteral(re) = unwrap_ts_and_parens(pat_arg) {
            let flags = re.regex.flags.to_string();
            return apply_simple_regex_replace(
                &s,
                re.regex.pattern.text.as_str(),
                flags.contains('i'),
                is_all || flags.contains('g'),
                &rep,
            );
        }
        let pat = self.fold_candidate_static_string_expr_with_env(pat_arg, depth + 1, env)?;
        Some(if is_all {
            s.replace(&pat, &rep)
        } else {
            s.replacen(&pat, &rep, 1)
        })
    }

    fn fold_string_char_at_or_at_with_env(
        &self,
        recv: &Expression<'_>,
        prop: &str,
        call: &CallExpression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        if prop == "charAt" {
            let s = self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
            let idx = match call.arguments.first() {
                None => 0,
                Some(a) => self.fold_candidate_static_int_expr_with_env(
                    a.as_expression()?,
                    depth + 1,
                    env,
                )?,
            };
            let units: Vec<u16> = s.encode_utf16().collect();
            return if idx < 0 {
                Some(String::new())
            } else {
                match units.get(idx as usize) {
                    None => Some(String::new()),
                    Some(&ch) => String::from_utf16(&[ch]).ok(),
                }
            };
        }
        let idx = self.fold_candidate_static_int_expr_with_env(
            call.arguments.first()?.as_expression()?,
            depth + 1,
            env,
        )?;
        if let Some(s) = self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env) {
            let units: Vec<u16> = s.encode_utf16().collect();
            let len = units.len() as i64;
            let resolved = if idx < 0 { len + idx } else { idx };
            if resolved < 0 || resolved >= len {
                return None;
            }
            return units
                .get(resolved as usize)
                .and_then(|&ch| String::from_utf16(&[ch]).ok());
        }
        let arr = self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)?;
        let len = arr.len() as i64;
        let resolved = if idx < 0 { len + idx } else { idx };
        if resolved < 0 || resolved >= len {
            return None;
        }
        arr.get(resolved as usize).cloned()
    }

    fn fold_string_transform_method_with_env(
        &self,
        recv: &Expression<'_>,
        prop: &str,
        call: &CallExpression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        match prop {
            "concat" => {
                let mut out =
                    self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                for arg in &call.arguments {
                    out.push_str(&self.fold_candidate_static_string_expr_with_env(
                        arg.as_expression()?,
                        depth + 1,
                        env,
                    )?);
                }
                Some(out)
            }
            "slice" | "substring" | "substr" => {
                let s = self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                let (a, b) = self.fold_optional_int_pair(call, depth, env)?;
                match prop {
                    "slice" => js_slice_str(&s, a, b),
                    "substring" => js_substring_str(&s, a, b),
                    _ => js_substr_str(&s, a, b),
                }
            }
            "trim" => Some(
                self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?
                    .trim()
                    .to_string(),
            ),
            "trimStart" | "trimLeft" => Some(
                self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?
                    .trim_start()
                    .to_string(),
            ),
            "trimEnd" | "trimRight" => Some(
                self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?
                    .trim_end()
                    .to_string(),
            ),
            "toLowerCase" | "toLocaleLowerCase" => Some(
                self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?
                    .to_lowercase(),
            ),
            "toUpperCase" | "toLocaleUpperCase" => Some(
                self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?
                    .to_uppercase(),
            ),
            "normalize" => {
                let s = self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                s.is_ascii().then_some(s)
            }
            "replace" | "replaceAll" => {
                self.fold_string_replace_with_env(recv, call, prop == "replaceAll", depth, env)
            }
            "repeat" => {
                let s = self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                let count = self.fold_candidate_static_int_expr_with_env(
                    call.arguments.first()?.as_expression()?,
                    depth + 1,
                    env,
                )?;
                if !(0..=64).contains(&count) {
                    return None;
                }
                let total = s.len().saturating_mul(count as usize);
                (total <= 512).then(|| s.repeat(count as usize))
            }
            "padStart" | "padEnd" => {
                self.fold_string_pad_with_env(recv, call, prop == "padStart", depth, env)
            }
            "charAt" | "at" => {
                self.fold_string_char_at_or_at_with_env(recv, prop, call, depth, env)
            }
            _ => None,
        }
    }

    fn fold_member_call_string_with_env(
        &self,
        m: &oxc_ast::ast::StaticMemberExpression<'_>,
        call: &CallExpression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        let prop = m.property.name.as_str();
        match (unwrap_ts_and_parens(&m.object), prop) {
            (Expression::Identifier(id), "fromCharCode" | "fromCodePoint")
                if id.name.as_str() == "String" && self.ref_symbol(id).is_none() =>
            {
                self.fold_string_from_char_codes_with_env(call, depth, env)
            }
            (Expression::Identifier(id), "parse")
                if id.name.as_str() == "JSON" && self.ref_symbol(id).is_none() =>
            {
                let raw = self.fold_candidate_static_string_expr_with_env(
                    call.arguments.first()?.as_expression()?,
                    depth + 1,
                    env,
                )?;
                serde_json::from_str::<String>(&raw).ok()
            }
            (Expression::NewExpression(ne), "decode") => {
                let Expression::Identifier(td_id) = unwrap_ts_and_parens(&ne.callee) else {
                    return None;
                };
                if td_id.name.as_str() != "TextDecoder" || self.ref_symbol(td_id).is_some() {
                    return None;
                }
                let nums = self.fold_candidate_static_number_array_with_env(
                    call.arguments.first()?.as_expression()?,
                    depth + 1,
                    env,
                )?;
                decode_utf8_number_array(&nums)
            }
            (recv, "join") => {
                let sep = match call.arguments.first() {
                    None => ",".to_string(),
                    Some(a) => self.fold_candidate_static_string_expr_with_env(
                        a.as_expression()?,
                        depth + 1,
                        env,
                    )?,
                };
                let parts =
                    self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)?;
                Some(parts.join(&sep))
            }
            (recv, "reduce" | "reduceRight") => self.fold_array_reduce_string_with_env(
                recv,
                call,
                prop == "reduceRight",
                depth,
                env,
            ),
            (Expression::CallExpression(inner), "toString") => {
                self.fold_buffer_from_to_string_with_env(inner, depth, env)
            }
            (recv, "toString") => {
                self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)
            }
            (recv, _) => self.fold_string_transform_method_with_env(recv, prop, call, depth, env),
        }
    }

    pub(super) fn fold_candidate_static_call_string_with_env(
        &self,
        call: &CallExpression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        if depth > 8 || call.optional {
            return None;
        }
        match unwrap_ts_and_parens(&call.callee) {
            Expression::Identifier(id) if self.ref_symbol(id).is_none() => {
                let arg0 = call.arguments.first()?.as_expression()?;
                match id.name.as_str() {
                    "atob" => {
                        let raw =
                            self.fold_candidate_static_string_expr_with_env(arg0, depth + 1, env)?;
                        decode_simple_base64_utf8(&raw)
                    }
                    "decodeURI" | "decodeURIComponent" => {
                        let raw =
                            self.fold_candidate_static_string_expr_with_env(arg0, depth + 1, env)?;
                        decode_percent_encoded_utf8(&raw, false)
                    }
                    "unescape" => {
                        let raw =
                            self.fold_candidate_static_string_expr_with_env(arg0, depth + 1, env)?;
                        decode_percent_encoded_utf8(&raw, true)
                    }
                    "String" => {
                        self.fold_candidate_static_string_expr_with_env(arg0, depth + 1, env)
                    }
                    _ => None,
                }
            }
            Expression::Identifier(id) => {
                let sym = self.ref_symbol(id)?;
                let (params, body_expr) = self.resolve_local_single_expr_helper(sym)?;
                if call.arguments.len() > params.len() {
                    return None;
                }
                let mut child_env = env.clone();
                for (param_sym, arg) in params.iter().zip(call.arguments.iter()) {
                    let val =
                        self.fold_candidate_val_with_env(arg.as_expression()?, depth + 1, env)?;
                    child_env.insert(*param_sym, val);
                }
                self.fold_candidate_static_string_expr_with_env(body_expr, depth + 1, &child_env)
            }
            Expression::StaticMemberExpression(m) if !m.optional => {
                self.fold_member_call_string_with_env(m, call, depth, env)
            }
            _ => None,
        }
    }

    fn lookup_static_object_string_prop(
        &self,
        obj_expr: &Expression<'_>,
        prop_name: &str,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        let obj_lit = self.resolve_static_object_literal(obj_expr)?;
        for p in &obj_lit.properties {
            let ObjectPropertyKind::ObjectProperty(op) = p else {
                continue;
            };
            if !op.key.is_computed()
                && static_property_key_name(&op.key, self.source).as_deref() == Some(prop_name)
            {
                return self.fold_candidate_static_string_expr_with_env(&op.value, depth + 1, env);
            }
        }
        None
    }

    pub(super) fn fold_candidate_static_string_expr_with_env(
        &self,
        expr: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        if depth > 8 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::StringLiteral(s) => s.value.as_str().map(str::to_string),
            Expression::TemplateLiteral(tpl) => {
                self.fold_candidate_static_template_string_with_env(tpl, depth + 1, env)
            }
            Expression::TaggedTemplateExpression(tt) => {
                let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&tt.tag) else {
                    return None;
                };
                let Expression::Identifier(id) = unwrap_ts_and_parens(&m.object) else {
                    return None;
                };
                if id.name.as_str() != "String"
                    || self.ref_symbol(id).is_some()
                    || m.property.name.as_str() != "raw"
                {
                    return None;
                }
                let mut out = String::new();
                for (idx, q) in tt.quasi.quasis.iter().enumerate() {
                    out.push_str(q.value.raw.as_str());
                    if let Some(e) = tt.quasi.expressions.get(idx) {
                        out.push_str(&self.fold_candidate_static_string_expr_with_env(
                            e,
                            depth + 1,
                            env,
                        )?);
                    }
                }
                Some(out)
            }
            Expression::BinaryExpression(b) => {
                self.fold_candidate_static_binary_string_with_env(b, depth + 1, env)
            }
            Expression::CallExpression(call) => {
                self.fold_candidate_static_call_string_with_env(call, depth + 1, env)
            }
            Expression::NewExpression(ne) => {
                let Expression::Identifier(id) = unwrap_ts_and_parens(&ne.callee) else {
                    return None;
                };
                if id.name.as_str() != "String" || self.ref_symbol(id).is_some() {
                    return None;
                }
                self.fold_candidate_static_string_expr_with_env(
                    ne.arguments.first()?.as_expression()?,
                    depth + 1,
                    env,
                )
            }
            Expression::StaticMemberExpression(m) if !m.optional => {
                let prop = m.property.name.as_str();
                match unwrap_ts_and_parens(&m.object) {
                    Expression::RegExpLiteral(re) if prop == "source" => {
                        Some(re.regex.pattern.text.to_string())
                    }
                    obj_expr => self.lookup_static_object_string_prop(obj_expr, prop, depth, env),
                }
            }
            Expression::ComputedMemberExpression(m) if !m.optional => {
                if let Some(idx) =
                    self.fold_candidate_static_int_expr_with_env(&m.expression, depth + 1, env)
                {
                    if idx < 0 {
                        return None;
                    }
                    let u = idx as usize;
                    if let Some(arr) =
                        self.fold_candidate_static_string_array_with_env(&m.object, depth + 1, env)
                    {
                        return arr.get(u).cloned();
                    }
                    if let Some(s) =
                        self.fold_candidate_static_string_expr_with_env(&m.object, depth + 1, env)
                    {
                        let units: Vec<u16> = s.encode_utf16().collect();
                        return units.get(u).and_then(|&ch| String::from_utf16(&[ch]).ok());
                    }
                }
                let key =
                    self.fold_candidate_static_string_expr_with_env(&m.expression, depth + 1, env)?;
                self.lookup_static_object_string_prop(&m.object, &key, depth, env)
            }
            Expression::Identifier(id) => {
                let sym = self.ref_symbol(id)?;
                if let Some(FoldedCandidateVal::Str(s)) = env.get(&sym) {
                    return Some(s.clone());
                }
                let init = self.unmodified_var_decl_init(sym)?;
                self.fold_candidate_static_string_expr_with_env(init, depth + 1, env)
            }
            _ => None,
        }
    }

    pub(super) fn resolve_static_object_literal<'b>(
        &'b self,
        expr: &'b Expression<'b>,
    ) -> Option<&'b oxc_ast::ast::ObjectExpression<'b>> {
        match unwrap_ts_and_parens(expr) {
            Expression::ObjectExpression(obj) => Some(obj),
            Expression::Identifier(id) => {
                let sym = self.ref_symbol(id)?;
                let init = self.unmodified_var_decl_init(sym)?;
                match unwrap_ts_and_parens(init) {
                    Expression::ObjectExpression(obj) => Some(obj),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}
