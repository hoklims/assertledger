//! Oxc-based JS/TS/JSX/TSX parsing, UTF-16 source-position mapping, and AST helpers.

use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::ast::{Expression, Program};
use oxc_parser::{ParseOptions, Parser};
use oxc_span::{GetSpan, SourceType, Span};

pub(crate) struct ParsedJs<'a> {
    pub(crate) program: Program<'a>,
    #[allow(dead_code)]
    pub(crate) source_type: SourceType,
}

/// Parses JavaScript / TypeScript / JSX / TSX source text with Oxc.
///
/// When `path` is provided, its extension selects the initial `SourceType`. If that
/// parse fails (or when no path is known, e.g. extensionless files or inline snippets),
/// falls back deterministically through TS -> TSX -> CJS script mode.
///
/// Returns `Err(())` if no grammar parses cleanly without errors or panics so all
/// security callers fail closed.
pub(crate) fn parse_js_ts<'a>(
    allocator: &'a Allocator,
    source: &'a str,
    path: Option<&Path>,
) -> Result<ParsedJs<'a>, ()> {
    let mut candidates: Vec<SourceType> = Vec::with_capacity(4);
    if let Some(p) = path
        && let Ok(st) = SourceType::from_path(p)
    {
        candidates.push(st);
    }
    for st in [SourceType::ts(), SourceType::tsx(), SourceType::cjs()] {
        if !candidates.contains(&st) {
            candidates.push(st);
        }
    }

    // Astro component frontmatter permits top-level `return` (e.g. `return Astro.redirect(...)`)
    // alongside TypeScript syntax and ESM imports (`SYNTAX_SPEC.md` §2.1).
    let allow_top_level_return = path == Some(Path::new("sfc_frontmatter.ts"));
    let options = ParseOptions {
        allow_return_outside_function: allow_top_level_return,
        ..ParseOptions::default()
    };

    for st in candidates {
        let ret = Parser::new(allocator, source, st)
            .with_options(options)
            .parse();
        if !ret.fatal_error && ret.diagnostics.is_empty() {
            return Ok(ParsedJs {
                program: ret.program,
                source_type: st,
            });
        }
    }

    Err(())
}

/// Converts a 1-based `(line, column)` location (where `column` counts UTF-16 code units,
/// matching V8 / Node / Vitest stack frames) into a UTF-8 byte offset in `source`.
pub(crate) fn line_col_to_byte_offset(source: &str, line: usize, column: usize) -> Option<u32> {
    if line == 0 || column == 0 || source.len() > u32::MAX as usize {
        return None;
    }

    let mut cur_line = 1usize;
    let mut cur_col = 1usize;
    let mut chars = source.char_indices().peekable();

    while let Some((byte_idx, ch)) = chars.next() {
        if cur_line == line && cur_col == column {
            return u32::try_from(byte_idx).ok();
        }
        match ch {
            '\r' => {
                if matches!(chars.peek(), Some(&(_, '\n'))) {
                    chars.next();
                }
                if cur_line == line {
                    return None;
                }
                cur_line += 1;
                cur_col = 1;
            }
            '\n' | '\u{2028}' | '\u{2029}' => {
                if cur_line == line {
                    return None;
                }
                cur_line += 1;
                cur_col = 1;
            }
            other => {
                cur_col += other.len_utf16();
                if cur_line == line && cur_col > column {
                    // Column pointed inside a surrogate pair (non-BMP char); snap to that char.
                    return u32::try_from(byte_idx).ok();
                }
            }
        }
    }

    None
}

/// Returns the raw source slice for `span` (empty string if out of bounds).
pub(crate) fn span_raw(source: &str, span: Span) -> &str {
    source
        .get(span.start as usize..span.end as usize)
        .unwrap_or("")
}

/// Returns `true` if the raw source slice for `span` contains a backslash escape.
pub(crate) fn span_has_backslash(source: &str, span: Span) -> bool {
    span_raw(source, span).contains('\\')
}

/// Unwraps grouping parentheses only.
pub(crate) fn unwrap_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(paren) = expr {
        expr = &paren.expression;
    }
    expr
}

/// Unwraps parentheses and erased TypeScript expression wrappers (`as`, `satisfies`,
/// `<T>expr`, `expr!`, `fn<T>`).
pub(crate) fn unwrap_ts_and_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    loop {
        match expr {
            Expression::ParenthesizedExpression(p) => expr = &p.expression,
            Expression::TSAsExpression(e) => expr = &e.expression,
            Expression::TSSatisfiesExpression(e) => expr = &e.expression,
            Expression::TSTypeAssertion(e) => expr = &e.expression,
            Expression::TSNonNullExpression(e) => expr = &e.expression,
            Expression::TSInstantiationExpression(e) => expr = &e.expression,
            _ => return expr,
        }
    }
}

/// Extracts a static string literal (or no-substitution template literal) along with
/// whether its raw source text contained any backslash escape.
pub(crate) fn static_string_literal(expr: &Expression<'_>, source: &str) -> Option<(String, bool)> {
    match unwrap_parens(expr) {
        Expression::StringLiteral(s) => Some((
            s.value.as_str()?.to_string(),
            span_has_backslash(source, s.span),
        )),
        Expression::TemplateLiteral(tpl) if tpl.expressions.is_empty() && tpl.quasis.len() == 1 => {
            let quasi = &tpl.quasis[0];
            let val = quasi
                .value
                .cooked
                .as_ref()
                .and_then(|c| c.as_str())
                .unwrap_or_else(|| quasi.value.raw.as_str());
            Some((val.to_string(), span_has_backslash(source, tpl.span)))
        }
        _ => None,
    }
}

/// Returns `true` when `offset` lies within `span` (start <= offset < end).
pub(crate) fn span_contains_offset(span: Span, offset: u32) -> bool {
    span.start <= offset && offset < span.end
}

/// Returns the span of a static member property, or `None` for computed members.
pub(crate) fn expr_span(expr: &Expression<'_>) -> Span {
    expr.span()
}
