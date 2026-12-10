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

const CHAIN_MODIFIERS: &[&str] = &[
    "not",
    "resolves",
    "rejects",
    "to",
    "be",
    "been",
    "is",
    "that",
    "which",
    "and",
    "has",
    "have",
    "with",
    "at",
    "of",
    "same",
    "but",
    "does",
    "still",
    "also",
    "deep",
    "nested",
    "own",
    "ordered",
    "any",
    "all",
    "a",
    "an",
    "include",
    "includes",
    "contain",
    "contains",
    "length",
    "lengthOf",
    "eventually",
    "soft",
    "poll",
    "strict",
];

const CHAI_TERMINAL_ASSERTION_GETTERS: &[&str] = &[
    "ok",
    "true",
    "false",
    "null",
    "undefined",
    "NaN",
    "exist",
    "empty",
    "arguments",
    "Arguments",
    "extensible",
    "sealed",
    "frozen",
    "finite",
];

/// Independently verifies that the exact `(line, column)` throw site inside `source`
/// invokes a genuine assertion call rather than a forged `throw` or decoy expression.
pub(crate) fn source_site_is_js_assertion_call(
    source: &str,
    path: Option<&Path>,
    line: usize,
    column: usize,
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
        matched: false,
    };
    finder.visit_program(&parsed.program);
    finder.matched
}

struct CallSiteFinder {
    target: u32,
    matched: bool,
}

impl<'a> Visit<'a> for CallSiteFinder {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if self.matched {
            return;
        }
        if call_matches_assertion_site(call, self.target) {
            self.matched = true;
            return;
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
        if self.matched {
            return;
        }
        let prop_name = member.property.name.as_str();
        if CHAI_TERMINAL_ASSERTION_GETTERS.contains(&prop_name)
            && let Some(root_span) = resolve_assertion_receiver_root(&member.object, prop_name)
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
fn call_matches_assertion_site(call: &CallExpression<'_>, target: u32) -> bool {
    let callee = unwrap_ts_and_parens(&call.callee);

    match callee {
        // Direct `assert(...)` or `expect(...)` call.
        Expression::Identifier(ident) if matches!(ident.name.as_str(), "assert" | "expect") => {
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
            if let Some(root_span) = resolve_assertion_receiver_root(&member.object, prop_name) {
                return span_contains_offset(prop_span, target)
                    || span_contains_offset(root_span, target);
            }
            false
        }
        _ => false,
    }
}

/// Walks back through a member/call receiver chain from an assertion method/matcher call
/// and returns the `Span` of the root `expect` or `assert` identifier if the chain is a
/// genuine assertion chain (`expect`, `assert`, `chai.expect`, `chai.assert`).
fn resolve_assertion_receiver_root(receiver: &Expression<'_>, final_prop: &str) -> Option<Span> {
    let mut cur = unwrap_ts_and_parens(receiver);

    // Direct `chai.assert(...)` or `chai.expect(...)`.
    if let Expression::Identifier(id) = cur {
        return match id.name.as_str() {
            "chai" if matches!(final_prop, "assert" | "expect") => Some(id.span),
            "expect" | "assert" => Some(id.span),
            _ => None,
        };
    }

    let mut steps = 0usize;
    while steps < 16 {
        steps += 1;
        cur = unwrap_ts_and_parens(cur);
        match cur {
            Expression::Identifier(id) => {
                return if matches!(id.name.as_str(), "expect" | "assert") {
                    Some(id.span)
                } else {
                    None
                };
            }
            Expression::StaticMemberExpression(member) => {
                let prop = member.property.name.as_str();
                if matches!(prop, "expect" | "assert") {
                    if is_bare_ident(&member.object, "chai") {
                        return Some(member.property.span);
                    }
                    return None;
                }
                if CHAIN_MODIFIERS.contains(&prop) {
                    cur = &member.object;
                    continue;
                }
                return None;
            }
            Expression::CallExpression(call) => {
                return resolve_expect_call_root(&call.callee);
            }
            Expression::ChainExpression(chain) => match &chain.expression {
                ChainElement::CallExpression(call) => {
                    return resolve_expect_call_root(&call.callee);
                }
                ChainElement::StaticMemberExpression(member) => {
                    let prop = member.property.name.as_str();
                    if matches!(prop, "expect" | "assert") {
                        return is_bare_ident(&member.object, "chai")
                            .then_some(member.property.span);
                    }
                    if CHAIN_MODIFIERS.contains(&prop) {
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
