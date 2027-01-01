//! AST verification of reported failure throw sites `(line, column)`.
//!
//! Independently verifies that a runner-reported stack frame `(line, column)` inside a
//! declared candidate file lands directly on a genuine assertion invocation
//! (`expect(...).<matcher>(...)`, `expect.soft(...).<matcher>(...)`, `expect.poll(...)`,
//! `expect.fail(...)`, `assert(...)`, `assert.<method>(...)`, or `chai.expect`/`chai.assert`).

use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::ast::{CallExpression, ChainElement, Expression, StaticMemberExpression};
use oxc_ast_visit::Visit;
use oxc_ast_visit::walk;
use oxc_span::Span;

use super::parse::{
    line_col_to_byte_offset, parse_js_ts, span_contains_offset, unwrap_ts_and_parens,
};
use super::policy::{CHAI_TERMINAL_ASSERTION_GETTERS, EXPECT_CHAIN_MODIFIERS as CHAIN_MODIFIERS};

/// Independently verifies that the exact `(line, column)` throw site inside `source`
/// invokes a genuine assertion call rather than a forged `throw` or decoy expression.
pub(crate) fn source_site_is_js_assertion_call(
    source: &str,
    path: Option<&Path>,
    line: usize,
    column: usize,
) -> bool {
    source_site_is_js_assertion_call_inner(source, path, line, column, false)
}

/// Independently verifies that the exact `(line, column)` throw site inside `source`
/// invokes a genuine promise assertion chain (`expect(...).resolves.<matcher>(...)` or
/// `expect(...).rejects.<matcher>(...)`), rejecting dormant sync `expect(...)` calls.
pub(crate) fn source_site_is_js_promise_assertion_call(
    source: &str,
    path: Option<&Path>,
    line: usize,
    column: usize,
) -> bool {
    source_site_is_js_assertion_call_inner(source, path, line, column, true)
}

fn source_site_is_js_assertion_call_inner(
    source: &str,
    path: Option<&Path>,
    line: usize,
    column: usize,
    require_promise_modifier: bool,
) -> bool {
    let Some(mut offset) = line_col_to_byte_offset(source, line, column) else {
        return false;
    };

    // Allow column anchored on `.` directly preceding a matcher (e.g. `.toBe(...)`).
    if source.as_bytes().get(offset as usize) == Some(&b'.') {
        let mut next = offset as usize + 1;
        while let Some(&b) = source.as_bytes().get(next) {
            if b.is_ascii_whitespace() {
                next += 1;
            } else {
                break;
            }
        }
        let Ok(snapped) = u32::try_from(next) else {
            return false;
        };
        offset = snapped;
    }

    let allocator = Allocator::default();
    let Ok(parsed) = parse_js_ts(&allocator, source, path) else {
        return false;
    };

    let mut finder = CallSiteFinder {
        target: offset,
        require_promise_modifier,
        matched: false,
    };
    finder.visit_program(&parsed.program);
    finder.matched
}

struct CallSiteFinder {
    target: u32,
    require_promise_modifier: bool,
    matched: bool,
}

impl<'a> Visit<'a> for CallSiteFinder {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if self.matched {
            return;
        }
        if call_matches_assertion_site(call, self.target, self.require_promise_modifier) {
            self.matched = true;
            return;
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
        if self.matched || self.require_promise_modifier {
            return;
        }
        let prop_name = member.property.name.as_str();
        if CHAI_TERMINAL_ASSERTION_GETTERS.contains(&prop_name)
            && let Some((root_span, _)) = resolve_assertion_receiver_root(&member.object, prop_name)
            && (span_contains_offset(member.property.span, self.target)
                || span_contains_offset(root_span, self.target))
        {
            self.matched = true;
            return;
        }
        walk::walk_static_member_expression(self, member);
    }
}

/// Checks whether `target` falls on the root `expect`/`assert` identifier or the final
/// matcher/method identifier of a genuine assertion `CallExpression`.
fn call_matches_assertion_site(
    call: &CallExpression<'_>,
    target: u32,
    require_promise_modifier: bool,
) -> bool {
    let callee = unwrap_ts_and_parens(&call.callee);

    match callee {
        // Direct `assert(...)` or `expect(...)` call.
        Expression::Identifier(ident)
            if !require_promise_modifier && matches!(ident.name.as_str(), "assert" | "expect") =>
        {
            span_contains_offset(ident.span, target)
        }
        // Member-rooted assertion call:
        // - `chai.assert(...)` / `chai.expect(...)`
        // - `assert.<method>(...)` / `assert.strict.<method>(...)` / `chai.assert.<method>(...)`
        // - `expect.<staticMethod>(...)` (e.g. `expect.fail(...)`)
        // - `expect(...).<modifiers*>.<matcher>(...)` / `expect.soft(...).<matcher>(...)`
        Expression::StaticMemberExpression(member) => {
            let prop_name = member.property.name.as_str();
            if matches!(prop_name, "extend" | "AssertionError") {
                return false;
            }
            let prop_span = member.property.span;
            if let Some((root_span, saw_promise_modifier)) =
                resolve_assertion_receiver_root(&member.object, prop_name)
                && (!require_promise_modifier || saw_promise_modifier)
            {
                return span_contains_offset(prop_span, target)
                    || span_contains_offset(root_span, target);
            }
            false
        }
        _ => false,
    }
}

/// Walks back through a member/call receiver chain from an assertion method/matcher call
/// and returns `(root_span, saw_promise_modifier)` if the chain is a genuine assertion chain
/// (`expect`, `assert`, `chai.expect`, `chai.assert`), where `saw_promise_modifier` is `true`
/// iff `.resolves` or `.rejects` was traversed in the receiver chain.
fn resolve_assertion_receiver_root(
    receiver: &Expression<'_>,
    final_prop: &str,
) -> Option<(Span, bool)> {
    let mut cur = unwrap_ts_and_parens(receiver);

    // Direct `chai.assert(...)` or `chai.expect(...)`.
    if let Expression::Identifier(id) = cur {
        return match id.name.as_str() {
            "chai" if matches!(final_prop, "assert" | "expect") => Some((id.span, false)),
            "expect" | "assert" => Some((id.span, false)),
            _ => None,
        };
    }

    let mut saw_promise_modifier = false;
    let mut steps = 0usize;
    while steps < 16 {
        steps += 1;
        cur = unwrap_ts_and_parens(cur);
        match cur {
            Expression::Identifier(id) => {
                return if matches!(id.name.as_str(), "expect" | "assert") {
                    Some((id.span, saw_promise_modifier))
                } else {
                    None
                };
            }
            Expression::StaticMemberExpression(member) => {
                let prop = member.property.name.as_str();
                if matches!(prop, "expect" | "assert") {
                    if is_bare_ident(&member.object, "chai") {
                        return Some((member.property.span, saw_promise_modifier));
                    }
                    return None;
                }
                if CHAIN_MODIFIERS.contains(&prop) {
                    if matches!(prop, "resolves" | "rejects") {
                        saw_promise_modifier = true;
                    }
                    cur = &member.object;
                    continue;
                }
                return None;
            }
            Expression::CallExpression(call) => {
                return resolve_expect_call_root(&call.callee)
                    .map(|span| (span, saw_promise_modifier));
            }
            Expression::ChainExpression(chain) => match &chain.expression {
                ChainElement::CallExpression(call) => {
                    return resolve_expect_call_root(&call.callee)
                        .map(|span| (span, saw_promise_modifier));
                }
                ChainElement::StaticMemberExpression(member) => {
                    let prop = member.property.name.as_str();
                    if matches!(prop, "expect" | "assert") {
                        return is_bare_ident(&member.object, "chai")
                            .then_some((member.property.span, saw_promise_modifier));
                    }
                    if CHAIN_MODIFIERS.contains(&prop) {
                        if matches!(prop, "resolves" | "rejects") {
                            saw_promise_modifier = true;
                        }
                        cur = &member.object;
                        continue;
                    }
                    return None;
                }
                _ => return None,
            },
            _ => return None,
        }
    }
    None
}

/// Validates that the callee of `expect(...)`, `expect.soft(...)`, `expect.poll(...)`,
/// or `chai.expect(...)` is rooted cleanly at `expect` and returns its `Span`.
fn resolve_expect_call_root(callee: &Expression<'_>) -> Option<Span> {
    match unwrap_ts_and_parens(callee) {
        Expression::Identifier(id) if id.name.as_str() == "expect" => Some(id.span),
        Expression::StaticMemberExpression(member) => {
            let prop = member.property.name.as_str();
            if prop == "expect" && is_bare_ident(&member.object, "chai") {
                return Some(member.property.span);
            }
            if matches!(prop, "soft" | "poll") {
                return resolve_expect_call_root(&member.object);
            }
            None
        }
        Expression::ComputedMemberExpression(_) => None,
        Expression::ChainExpression(chain) => match &chain.expression {
            ChainElement::StaticMemberExpression(member) => {
                let prop = member.property.name.as_str();
                if prop == "expect" && is_bare_ident(&member.object, "chai") {
                    return Some(member.property.span);
                }
                if matches!(prop, "soft" | "poll") {
                    return resolve_expect_call_root(&member.object);
                }
                None
            }
            _ => None,
        },
        _ => None,
    }
}

fn is_bare_ident(expr: &Expression<'_>, expected: &str) -> bool {
    matches!(unwrap_ts_and_parens(expr), Expression::Identifier(id) if id.name.as_str() == expected)
}
