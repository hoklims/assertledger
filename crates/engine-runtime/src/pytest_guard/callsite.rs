//! Candidate Python assertion call-site verifier (`source_site_is_python_assertion_for_path`).
//!
//! Accepts genuine `assert <expr>`, `pytest.raises(...)` (direct or `with` / `async with`),
//! `pytest.fail(...)`, `pytest.approx(...)`, and standard `unittest.TestCase` `self.assert*`
//! invocations in candidate `.py` test files, while strictly rejecting `raise ...`,
//! `exec`/`eval`/`compile`/`__import__`, generator `.throw(...)`, direct `AssertionError(...)`
//! instantiation inside `assert`, multi-statement smuggling (`assert True; raise ...`), and
//! production (non-test) files.

use super::UNITTEST_ASSERT_METHODS;
use super::is_python_test_path;
use super::lex::{PyStatement, PyToken, PyTokenKind, lex_python_source};
use std::collections::HashSet;
use std::path::Path;

#[derive(Default)]
struct PytestImports {
    pytest_aliases: HashSet<String>,
    raises_aliases: HashSet<String>,
    raises_exc_aliases: HashSet<String>,
    raises_group_aliases: HashSet<String>,
    warns_aliases: HashSet<String>,
    deprecated_call_aliases: HashSet<String>,
    fail_aliases: HashSet<String>,
    approx_aliases: HashSet<String>,
    builtins_aliases: HashSet<String>,
    dynamic_exec_aliases: HashSet<String>,
    shadowed_names: HashSet<String>,
    excinfo_vars: HashSet<String>,
}

fn collect_pytest_imports(statements: &[PyStatement]) -> PytestImports {
    let mut info = PytestImports::default();
    info.pytest_aliases.insert("pytest".to_string());
    info.builtins_aliases.insert("builtins".to_string());
    info.builtins_aliases.insert("__builtins__".to_string());
    for name in ["exec", "eval", "compile", "__import__"] {
        info.dynamic_exec_aliases.insert(name.to_string());
    }

    for stmt in statements {
        let toks = &stmt.tokens;
        let first = toks.first().map(|t| t.text.as_str());
        match first {
            Some("import") => parse_import_stmt(toks, &mut info),
            Some("from") => parse_from_import_stmt(toks, &mut info),
            Some("def" | "class") => {
                if let Some(name) = toks.get(1).filter(|t| t.kind == PyTokenKind::Ident) {
                    info.shadowed_names.insert(name.text.clone());
                }
            }
            Some("async")
                if toks.get(1).map(|t| t.text.as_str()) == Some("def")
                    && let Some(name) = toks.get(2).filter(|t| t.kind == PyTokenKind::Ident) =>
            {
                info.shadowed_names.insert(name.text.clone());
            }
            _ => {
                record_simple_assignment_shadow(toks, &mut info);
            }
        }
    }
    for stmt in statements {
        collect_excinfo_bindings_from_tokens(&stmt.tokens, &mut info);
    }
    info
}

fn parse_import_stmt(toks: &[PyToken], info: &mut PytestImports) {
    let mut i = 1usize;
    while let Some(tok) = toks.get(i) {
        if tok.kind == PyTokenKind::Ident && tok.text == "pytest" {
            if toks.get(i + 1).map(|t| t.text.as_str()) == Some("as")
                && let Some(alias) = toks.get(i + 2).filter(|t| t.kind == PyTokenKind::Ident)
            {
                info.pytest_aliases.insert(alias.text.clone());
                i += 3;
                continue;
            }
        } else if tok.kind == PyTokenKind::Ident
            && matches!(tok.text.as_str(), "builtins" | "__builtin__")
        {
            if toks.get(i + 1).map(|t| t.text.as_str()) == Some("as")
                && let Some(alias) = toks.get(i + 2).filter(|t| t.kind == PyTokenKind::Ident)
            {
                info.builtins_aliases.insert(alias.text.clone());
                i += 3;
                continue;
            }
        } else if tok.text == "as"
            && let Some(alias) = toks.get(i + 1).filter(|t| t.kind == PyTokenKind::Ident)
        {
            info.shadowed_names.insert(alias.text.clone());
        }
        i += 1;
    }
}

fn parse_from_import_stmt(toks: &[PyToken], info: &mut PytestImports) {
    let is_pytest_mod = toks.get(1).map(|t| t.text.as_str()) == Some("pytest")
        && toks.get(2).map(|t| t.text.as_str()) == Some("import");
    let is_builtins_mod = matches!(
        toks.get(1).map(|t| t.text.as_str()),
        Some("builtins" | "__builtin__")
    ) && toks.get(2).map(|t| t.text.as_str()) == Some("import");
    let Some(import_pos) = toks
        .iter()
        .position(|t| t.kind == PyTokenKind::Ident && t.text == "import")
    else {
        return;
    };
    let mut i = import_pos + 1;
    while let Some(tok) = toks.get(i) {
        if tok.kind != PyTokenKind::Ident {
            i += 1;
            continue;
        }
        let (orig, bound, step) = if toks.get(i + 1).map(|t| t.text.as_str()) == Some("as")
            && let Some(alias) = toks.get(i + 2).filter(|t| t.kind == PyTokenKind::Ident)
        {
            (tok.text.as_str(), alias.text.as_str(), 3usize)
        } else {
            (tok.text.as_str(), tok.text.as_str(), 1usize)
        };
        if is_pytest_mod {
            match orig {
                "raises" => {
                    info.raises_aliases.insert(bound.to_string());
                }
                "RaisesExc" => {
                    info.raises_exc_aliases.insert(bound.to_string());
                }
                "RaisesGroup" => {
                    info.raises_group_aliases.insert(bound.to_string());
                }
                "warns" => {
                    info.warns_aliases.insert(bound.to_string());
                }
                "deprecated_call" => {
                    info.deprecated_call_aliases.insert(bound.to_string());
                }
                "fail" => {
                    info.fail_aliases.insert(bound.to_string());
                }
                "approx" => {
                    info.approx_aliases.insert(bound.to_string());
                }
                _ => {}
            }
        } else if is_builtins_mod {
            if matches!(orig, "exec" | "eval" | "compile" | "__import__") {
                info.dynamic_exec_aliases.insert(bound.to_string());
            }
            info.shadowed_names.insert(bound.to_string());
        } else {
            info.shadowed_names.insert(bound.to_string());
        }
        i += step;
    }
}

fn record_simple_assignment_shadow(toks: &[PyToken], info: &mut PytestImports) {
    if let Some(first) = toks.first()
        && first.kind == PyTokenKind::Ident
        && toks.get(1).is_some_and(|t| t.text == "=")
    {
        info.shadowed_names.insert(first.text.clone());
    }
}

fn is_forbidden_dynamic_exec_call_at(
    tokens: &[PyToken],
    i: usize,
    tok: &PyToken,
    imports: &PytestImports,
) -> bool {
    if !imports.dynamic_exec_aliases.contains(&tok.text)
        || !tokens.get(i + 1).is_some_and(|n| n.text == "(")
    {
        return false;
    }
    let is_attr = i > 0 && tokens.get(i - 1).is_some_and(|p| p.text == ".");
    if !is_attr {
        return true;
    }
    matches!(
        tok.text.as_str(),
        "exec" | "eval" | "compile" | "__import__"
    ) && i >= 2
        && tokens
            .get(i - 2)
            .is_some_and(|p| imports.builtins_aliases.contains(&p.text))
}

fn tokens_contain_forbidden_dynamic_call(tokens: &[PyToken], imports: &PytestImports) -> bool {
    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind == PyTokenKind::Ident
            && is_forbidden_dynamic_exec_call_at(tokens, i, tok, imports)
        {
            return true;
        }
        if tok.kind == PyTokenKind::Ident
            && tok.text == "throw"
            && i > 0
            && tokens.get(i - 1).is_some_and(|p| p.text == ".")
            && tokens.get(i + 1).is_some_and(|n| n.text == "(")
        {
            return true;
        }
        if tok.kind == PyTokenKind::Ident && tok.text == "raise" {
            return true;
        }
    }
    false
}

fn tokens_instantiate_assertion_error(tokens: &[PyToken]) -> bool {
    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind == PyTokenKind::Ident
            && tok.text == "AssertionError"
            && tokens.get(i + 1).is_some_and(|n| n.text == "(")
        {
            return true;
        }
    }
    false
}

/// Finds the top-level `:` terminating a single-line compound statement header
/// (`def f(): <body...>`, `if c: <body...>`, `with ctx: <body...>`, etc.), if any tokens follow.
fn split_inline_compound_header(tokens: &[PyToken]) -> Option<(&[PyToken], &[PyToken])> {
    let is_compound = match tokens.first().map(|t| t.text.as_str()) {
        Some(
            "if" | "elif" | "else" | "for" | "while" | "with" | "try" | "except" | "finally"
            | "def" | "class",
        ) => true,
        Some("async") => matches!(
            tokens.get(1).map(|t| t.text.as_str()),
            Some("def" | "with" | "for")
        ),
        _ => false,
    };
    if !is_compound {
        return None;
    }
    let mut depth = 0usize;
    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind == PyTokenKind::Op {
            if matches!(tok.text.as_str(), "(" | "[" | "{") {
                depth += 1;
            } else if matches!(tok.text.as_str(), ")" | "]" | "}") {
                depth = depth.saturating_sub(1);
            } else if tok.text == ":" && depth == 0 {
                let head = tokens.get(..=i)?;
                let body = tokens.get(i + 1..)?;
                if !body.is_empty() {
                    return Some((head, body));
                }
                return None;
            }
        }
    }
    None
}

fn is_pytest_attr_call_at(
    tokens: &[PyToken],
    idx: usize,
    method: &str,
    imports: &PytestImports,
) -> bool {
    let Some(base) = tokens.get(idx) else {
        return false;
    };
    if base.kind != PyTokenKind::Ident
        || !imports.pytest_aliases.contains(&base.text)
        || imports.shadowed_names.contains(&base.text)
    {
        return false;
    }
    tokens.get(idx + 1).is_some_and(|t| t.text == ".")
        && tokens
            .get(idx + 2)
            .is_some_and(|t| t.kind == PyTokenKind::Ident && t.text == method)
        && tokens.get(idx + 3).is_some_and(|t| t.text == "(")
}

fn is_imported_pytest_call_at(
    tokens: &[PyToken],
    idx: usize,
    aliases: &HashSet<String>,
    imports: &PytestImports,
) -> bool {
    let Some(tok) = tokens.get(idx) else {
        return false;
    };
    if tok.kind != PyTokenKind::Ident
        || !aliases.contains(&tok.text)
        || imports.shadowed_names.contains(&tok.text)
    {
        return false;
    }
    if idx > 0 && tokens.get(idx - 1).is_some_and(|p| p.text == ".") {
        return false;
    }
    tokens.get(idx + 1).is_some_and(|t| t.text == "(")
}

fn is_unittest_self_assert_call_at(tokens: &[PyToken], idx: usize) -> bool {
    let Some(recv) = tokens.get(idx) else {
        return false;
    };
    if recv.kind != PyTokenKind::Ident || recv.text != "self" {
        return false;
    }
    if idx > 0 && tokens.get(idx - 1).is_some_and(|p| p.text == ".") {
        return false;
    }
    let Some(dot) = tokens.get(idx + 1) else {
        return false;
    };
    let Some(method) = tokens.get(idx + 2) else {
        return false;
    };
    let Some(lparen) = tokens.get(idx + 3) else {
        return false;
    };
    dot.text == "."
        && method.kind == PyTokenKind::Ident
        && (UNITTEST_ASSERT_METHODS.contains(&method.text.as_str()) || method.text == "fail")
        && lparen.text == "("
}

fn tokens_contain_pytest_approx_call(tokens: &[PyToken], imports: &PytestImports) -> bool {
    for i in 0..tokens.len() {
        if is_pytest_attr_call_at(tokens, i, "approx", imports)
            || is_imported_pytest_call_at(tokens, i, &imports.approx_aliases, imports)
        {
            return true;
        }
    }
    false
}

fn raises_call_lparen_index(
    tokens: &[PyToken],
    idx: usize,
    imports: &PytestImports,
) -> Option<usize> {
    if is_pytest_attr_call_at(tokens, idx, "raises", imports)
        || is_pytest_attr_call_at(tokens, idx, "RaisesExc", imports)
        || is_pytest_attr_call_at(tokens, idx, "RaisesGroup", imports)
    {
        return Some(idx + 3);
    }
    if is_imported_pytest_call_at(tokens, idx, &imports.raises_aliases, imports)
        || is_imported_pytest_call_at(tokens, idx, &imports.raises_exc_aliases, imports)
        || is_imported_pytest_call_at(tokens, idx, &imports.raises_group_aliases, imports)
    {
        return Some(idx + 1);
    }
    None
}

fn skip_balanced_parens(tokens: &[PyToken], open_idx: usize) -> Option<usize> {
    if !tokens.get(open_idx).is_some_and(|t| t.text == "(") {
        return None;
    }
    let mut depth = 0usize;
    for (i, tok) in tokens.iter().enumerate().skip(open_idx) {
        if tok.kind == PyTokenKind::Op {
            if tok.text == "(" {
                depth += 1;
            } else if tok.text == ")" {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i + 1);
                }
            }
        }
    }
    None
}

fn collect_excinfo_bindings_from_tokens(tokens: &[PyToken], info: &mut PytestImports) {
    if let Some((head, body)) = split_inline_compound_header(tokens) {
        collect_excinfo_bindings_from_tokens(head, info);
        collect_excinfo_bindings_from_tokens(body, info);
        return;
    }
    let with_start = match (
        tokens.first().map(|t| t.text.as_str()),
        tokens.get(1).map(|t| t.text.as_str()),
    ) {
        (Some("with"), _) => Some(1usize),
        (Some("async"), Some("with")) => Some(2usize),
        _ => None,
    };
    if let Some(start) = with_start {
        for i in start..tokens.len() {
            if let Some(lparen) = raises_call_lparen_index(tokens, i, info)
                && let Some(after) = skip_balanced_parens(tokens, lparen)
                && tokens
                    .get(after)
                    .is_some_and(|t| t.kind == PyTokenKind::Ident && t.text == "as")
                && let Some(var) = tokens
                    .get(after + 1)
                    .filter(|t| t.kind == PyTokenKind::Ident)
            {
                info.excinfo_vars.insert(var.text.clone());
            }
        }
        return;
    }
    if let Some(lhs) = tokens.first().filter(|t| t.kind == PyTokenKind::Ident)
        && tokens.get(1).is_some_and(|t| t.text == "=")
        && raises_call_lparen_index(tokens, 2, info).is_some()
    {
        info.excinfo_vars.insert(lhs.text.clone());
    }
}

fn is_captured_excinfo_match_call_at(
    tokens: &[PyToken],
    idx: usize,
    imports: &PytestImports,
) -> bool {
    let Some(recv) = tokens.get(idx) else {
        return false;
    };
    if recv.kind != PyTokenKind::Ident || !imports.excinfo_vars.contains(&recv.text) {
        return false;
    }
    if idx > 0 && tokens.get(idx - 1).is_some_and(|p| p.text == ".") {
        return false;
    }
    tokens.get(idx + 1).is_some_and(|t| t.text == ".")
        && tokens
            .get(idx + 2)
            .is_some_and(|t| t.kind == PyTokenKind::Ident && t.text == "match")
        && tokens.get(idx + 3).is_some_and(|t| t.text == "(")
}

fn is_pytest_context_assertion_call_at(
    tokens: &[PyToken],
    idx: usize,
    imports: &PytestImports,
) -> bool {
    is_pytest_attr_call_at(tokens, idx, "raises", imports)
        || is_imported_pytest_call_at(tokens, idx, &imports.raises_aliases, imports)
        || is_pytest_attr_call_at(tokens, idx, "RaisesExc", imports)
        || is_imported_pytest_call_at(tokens, idx, &imports.raises_exc_aliases, imports)
        || is_pytest_attr_call_at(tokens, idx, "RaisesGroup", imports)
        || is_imported_pytest_call_at(tokens, idx, &imports.raises_group_aliases, imports)
        || is_pytest_attr_call_at(tokens, idx, "warns", imports)
        || is_imported_pytest_call_at(tokens, idx, &imports.warns_aliases, imports)
        || is_pytest_attr_call_at(tokens, idx, "deprecated_call", imports)
        || is_imported_pytest_call_at(tokens, idx, &imports.deprecated_call_aliases, imports)
}

fn is_with_assertion_header(tokens: &[PyToken], imports: &PytestImports) -> bool {
    let start = match (
        tokens.first().map(|t| t.text.as_str()),
        tokens.get(1).map(|t| t.text.as_str()),
    ) {
        (Some("with"), _) => 1usize,
        (Some("async"), Some("with")) => 2usize,
        _ => return false,
    };
    let Some(rest) = tokens.get(start..) else {
        return false;
    };
    for i in 0..rest.len() {
        if is_pytest_context_assertion_call_at(rest, i, imports)
            || is_unittest_self_assert_call_at(rest, i)
        {
            return true;
        }
    }
    false
}

fn is_direct_assertion_statement(tokens: &[PyToken], imports: &PytestImports) -> bool {
    if tokens.is_empty() || tokens_contain_forbidden_dynamic_call(tokens, imports) {
        return false;
    }

    if let Some((head, body)) = split_inline_compound_header(tokens) {
        if tokens_contain_forbidden_dynamic_call(head, imports)
            || tokens_contain_forbidden_dynamic_call(body, imports)
        {
            return false;
        }
        if is_with_assertion_header(head, imports) {
            return !tokens_instantiate_assertion_error(body);
        }
        return is_direct_assertion_statement(body, imports);
    }

    let first = tokens.first().map(|t| t.text.as_str());
    if first == Some("assert") {
        let rest = tokens.get(1..).unwrap_or(&[]);
        return !rest.is_empty() && !tokens_instantiate_assertion_error(rest);
    }
    if is_with_assertion_header(tokens, imports) {
        return true;
    }
    if is_pytest_context_assertion_call_at(tokens, 0, imports)
        || is_pytest_attr_call_at(tokens, 0, "fail", imports)
        || is_imported_pytest_call_at(tokens, 0, &imports.fail_aliases, imports)
        || is_unittest_self_assert_call_at(tokens, 0)
        || (is_captured_excinfo_match_call_at(tokens, 0, imports)
            && !tokens_instantiate_assertion_error(tokens))
    {
        return true;
    }
    if tokens_contain_pytest_approx_call(tokens, imports) {
        return !tokens_instantiate_assertion_error(tokens);
    }
    false
}

fn statement_is_safe_assertion(stmt: &PyStatement, imports: &PytestImports) -> bool {
    for emb in &stmt.embedded_exprs {
        if tokens_contain_forbidden_dynamic_call(emb, imports)
            || tokens_instantiate_assertion_error(emb)
        {
            return false;
        }
    }
    is_direct_assertion_statement(&stmt.tokens, imports)
}

pub(crate) fn source_site_is_python_assertion_for_path(
    source: &str,
    path: Option<&Path>,
    line: usize,
) -> bool {
    if line == 0 {
        return false;
    }
    if let Some(p) = path
        && !is_python_test_path(p)
    {
        return false;
    }
    let Ok(lexed) = lex_python_source(source) else {
        return false;
    };
    if lexed.has_nfkc_compat_ident {
        return false;
    }
    let imports = collect_pytest_imports(&lexed.statements);

    let overlapping: Vec<&PyStatement> = lexed
        .statements
        .iter()
        .filter(|s| line >= s.start_line && line <= s.end_line)
        .collect();
    if overlapping.is_empty() {
        return false;
    }

    // Fail closed if ANY overlapping statement on the same physical line is non-assertion
    // (e.g. `assert True; raise AssertionError("forged")`) or forbidden.
    overlapping
        .iter()
        .all(|stmt| statement_is_safe_assertion(stmt, &imports))
}
