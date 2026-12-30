use super::{WalkControl, WalkEvent, skip_rust_raw_string, walk_cargo_workspace_files};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RustAssertionMacroKind {
    BoolAssert,
    EqualityAssert,
}

/// Strips single-line and multi-line comments and string literal interiors from one line
/// for lightweight brace-depth and `mod` block tracking.
fn strip_comments_and_strings_for_braces(line: &str, in_block_comment: &mut bool) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut in_string = false;
    while let Some(rest) = chars.get(i..) {
        if *in_block_comment {
            if matches!(rest, ['*', '/', ..]) {
                *in_block_comment = false;
                out.push(' ');
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_string {
            if matches!(rest, ['\\', _, ..]) {
                i += 2;
                continue;
            }
            if matches!(rest, ['"', ..]) {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match rest {
            ['/', '/', ..] => break,
            ['/', '*', ..] => {
                *in_block_comment = true;
                i += 2;
            }
            ['"', ..] => {
                in_string = true;
                i += 1;
            }
            ['\'', ch, '\'', ..] if *ch != '\\' => i += 3,
            ['\'', '\\', _, '\'', ..] => i += 4,
            [ch, ..] => {
                out.push(*ch);
                i += 1;
            }
            [] => break,
        }
    }
    out
}

/// Extracts a valid Rust identifier prefix, preserving Unicode characters and `r#` raw identifiers.
fn extract_rust_ident_prefix(raw: &str) -> String {
    let (prefix, rest) = if let Some(after) = raw.strip_prefix("r#") {
        ("r#", after)
    } else {
        ("", raw)
    };
    let body: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if body.is_empty() {
        String::new()
    } else {
        format!("{prefix}{body}")
    }
}

fn parse_inline_mod_decl(cleaned: &str) -> Option<(String, bool)> {
    let tokens: Vec<&str> = cleaned.split_whitespace().collect();
    let mod_pos = tokens.iter().position(|&t| t == "mod")?;
    let before = tokens.get(..mod_pos)?;
    if !before
        .iter()
        .all(|&t| t == "pub" || t.starts_with("pub(") || t == "unsafe" || t.starts_with("#["))
    {
        return None;
    }
    let raw_name = tokens.get(mod_pos + 1)?;
    if cleaned.contains(';') && !cleaned.contains('{') {
        return None;
    }
    let ident = extract_rust_ident_prefix(raw_name);
    if ident.is_empty() {
        return None;
    }
    Some((ident, cleaned.contains('{')))
}

/// Extracts module-qualified Rust `#[test]` / `#[tokio::test]` / `#[async_std::test]` / `#[rstest]`
/// function names from a Rust source file with an optional file-level module prefix.
pub fn extract_rust_qualified_tests(file_prefix: &[String], source: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut pending_test_attr = false;
    let mut pending_mod_name: Option<String> = None;
    let mut mod_stack: Vec<(String, usize)> = Vec::new();
    let mut brace_depth = 0usize;
    let mut in_block_comment = false;

    for raw_line in source.lines() {
        let cleaned = strip_comments_and_strings_for_braces(raw_line, &mut in_block_comment);
        let mut line = cleaned.trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with("#[") {
            let mut rest = line;
            while let Some(after_open) = rest.strip_prefix("#[") {
                if let Some((attr_raw, after_close)) = after_open.split_once(']') {
                    let attr = attr_raw.trim();
                    if attr == "test"
                        || attr.ends_with("::test")
                        || attr.starts_with("tokio::test")
                        || attr.starts_with("async_std::test")
                        || attr == "rstest"
                        || attr.starts_with("rstest(")
                    {
                        pending_test_attr = true;
                    }
                    rest = after_close.trim();
                } else {
                    rest = "";
                    break;
                }
            }
            line = rest;
        }

        if !line.is_empty() {
            if let Some((mod_name, has_open_brace)) = parse_inline_mod_decl(line) {
                if has_open_brace {
                    mod_stack.push((mod_name, brace_depth + 1));
                } else {
                    pending_mod_name = Some(mod_name);
                }
            } else if pending_mod_name.is_some() && line.contains('{') {
                if let Some(mod_name) = pending_mod_name.take() {
                    mod_stack.push((mod_name, brace_depth + 1));
                }
            } else if pending_mod_name.is_some() && line.contains(';') {
                pending_mod_name = None;
            }

            if pending_test_attr {
                let tokens: Vec<&str> = line.split_whitespace().collect();
                if let Some(fn_pos) = tokens.iter().position(|&t| t == "fn")
                    && let Some(raw_ident) = tokens.get(fn_pos + 1)
                {
                    let ident = extract_rust_ident_prefix(raw_ident);
                    if !ident.is_empty() {
                        let mut full_parts: Vec<&str> =
                            file_prefix.iter().map(String::as_str).collect();
                        for (m, _) in &mod_stack {
                            full_parts.push(m.as_str());
                        }
                        full_parts.push(&ident);
                        names.push(full_parts.join("::"));
                    }
                    pending_test_attr = false;
                } else if line.contains('{') || line.contains(';') {
                    pending_test_attr = false;
                }
            }
        }

        for ch in line.chars() {
            if ch == '{' {
                brace_depth += 1;
            } else if ch == '}' {
                brace_depth = brace_depth.saturating_sub(1);
                while mod_stack.last().is_some_and(|(_, d)| *d > brace_depth) {
                    mod_stack.pop();
                }
            }
        }
    }

    names.sort();
    names.dedup();
    names
}

/// Extracts unqualified/module-qualified Rust test names from a standalone source string.
pub fn extract_rust_test_names(source: &str) -> Vec<String> {
    extract_rust_qualified_tests(&[], source)
}

/// Verifies that the exact `(line_num, col_num)` site in the candidate Rust source invokes
/// a genuine Rust assertion macro (`assert!`, `assert_eq!`, `assert_ne!`, `debug_assert*!`),
/// rejecting forged `panic!("assertion failed: ...")` or `.expect("assertion failed: ...")`.
pub(super) fn source_site_assertion_macro_kind(
    source: &str,
    line_num: usize,
    col_num: usize,
) -> Option<RustAssertionMacroKind> {
    let raw_line = source.lines().nth(line_num.saturating_sub(1))?;
    let rest: String = raw_line.chars().skip(col_num.saturating_sub(1)).collect();
    let trimmed = rest.trim_start();
    let without_leading_colons = trimmed.strip_prefix("::").unwrap_or(trimmed);
    let without_ns = without_leading_colons
        .strip_prefix("std::")
        .or_else(|| without_leading_colons.strip_prefix("core::"))
        .unwrap_or(trimmed);
    const MACROS: &[(&str, RustAssertionMacroKind)] = &[
        ("assert_eq!", RustAssertionMacroKind::EqualityAssert),
        ("assert_ne!", RustAssertionMacroKind::EqualityAssert),
        ("debug_assert_eq!", RustAssertionMacroKind::EqualityAssert),
        ("debug_assert_ne!", RustAssertionMacroKind::EqualityAssert),
        ("assert!", RustAssertionMacroKind::BoolAssert),
        ("debug_assert!", RustAssertionMacroKind::BoolAssert),
    ];
    for &(mac, kind) in MACROS {
        if let Some(after) = without_ns.strip_prefix(mac) {
            let after_ws = after.trim_start();
            if after_ws.starts_with('(') || after_ws.starts_with('[') || after_ws.starts_with('{') {
                return Some(kind);
            }
        }
    }
    None
}

fn skip_rust_line_comment(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while let Some(&b) = bytes.get(i) {
        if b == b'\n' {
            break;
        }
        i += 1;
    }
    i
}

fn skip_rust_block_comment(bytes: &[u8], start: usize) -> usize {
    let mut depth = 1usize;
    let mut i = start;
    while depth > 0 {
        match bytes.get(i..) {
            Some([b'/', b'*', ..]) => {
                depth += 1;
                i += 2;
            }
            Some([b'*', b'/', ..]) => {
                depth -= 1;
                i += 2;
            }
            Some([_, ..]) => i += 1,
            _ => break,
        }
    }
    i
}

fn skip_rust_quoted_string(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        i += 1;
        if b == b'"' {
            break;
        }
    }
    i
}

fn try_skip_rust_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    if matches!(bytes.get(start + 1..), Some([b, b'\'', ..]) if *b != b'\\') {
        return Some(start + 3);
    }
    if bytes.get(start + 1) == Some(&b'\\') {
        let mut j = start + 2;
        while let Some(&b) = bytes.get(j) {
            if b == b'\'' || b == b'\n' || j - start >= 16 {
                break;
            }
            j += 1;
        }
        if bytes.get(j) == Some(&b'\'') {
            return Some(j + 1);
        }
    }
    None
}

fn scan_rust_ascii_ident_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while bytes
        .get(i)
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        i += 1;
    }
    i
}

/// Lightweight lexical tokenizer for Rust source used by the macro-shadowing scanner.
/// Properly skips line comments, nested `/* /* */ */` block comments, regular/byte strings,
/// raw strings (`r#"..."#`, `br#"..."#`), and char literals, and separates Rust punctuation
/// (`::`, `!`, `{`, `}`, `;`, `,`, etc.) from identifiers independently of whitespace.
pub(super) fn tokenize_rust_for_shadow_scan(source: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while let Some(rest) = bytes.get(i..) {
        let Some(&b) = rest.first() else {
            break;
        };
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if matches!(rest, [b'/', b'/', ..]) {
            i = skip_rust_line_comment(bytes, i + 2);
            continue;
        }
        if matches!(rest, [b'/', b'*', ..]) {
            i = skip_rust_block_comment(bytes, i + 2);
            continue;
        }
        if (b == b'r' || matches!(rest, [b'b' | b'c', b'r', ..]))
            && let Some(end_idx) = skip_rust_raw_string(bytes, i)
        {
            i = end_idx;
            continue;
        }
        if b == b'"' || matches!(rest, [b'b' | b'c', b'"', ..]) {
            let quote_advance = if b == b'"' { 1 } else { 2 };
            i = skip_rust_quoted_string(bytes, i + quote_advance);
            continue;
        }
        if b == b'\'' || matches!(rest, [b'b', b'\'', ..]) {
            let quote_start = if b == b'b' { i + 1 } else { i };
            if let Some(end_idx) = try_skip_rust_char_literal(bytes, quote_start) {
                i = end_idx;
                continue;
            }
        }
        if matches!(rest, [b'r', b'#', next, ..] if next.is_ascii_alphabetic() || *next == b'_') {
            let start = i + 2;
            i = scan_rust_ascii_ident_end(bytes, start);
            if let Some(tok) = source.get(start..i) {
                tokens.push(tok.to_string());
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i = scan_rust_ascii_ident_end(bytes, start);
            if let Some(tok) = source.get(start..i) {
                tokens.push(tok.to_string());
            }
            continue;
        }
        if matches!(rest, [b':', b':', ..]) {
            tokens.push("::".to_string());
            i += 2;
            continue;
        }
        let ch_len = source
            .get(i..)
            .and_then(|s| s.chars().next())
            .map(char::len_utf8)
            .unwrap_or(1);
        if let Some(tok) = source.get(i..i + ch_len) {
            tokens.push(tok.to_string());
        }
        i += ch_len;
    }

    tokens
}

fn use_item_shadows_reserved(
    prefix_stack: &[Vec<&str>],
    current_segs: &[&str],
    alias: Option<&str>,
    reserved: &[&str],
) -> bool {
    let mut full: Vec<&str> = Vec::new();
    for p in prefix_stack {
        full.extend_from_slice(p);
    }
    full.extend_from_slice(current_segs);
    let Some(&last) = full.last() else {
        return false;
    };
    let imported_name = alias.unwrap_or(last);
    if matches!(imported_name, "std" | "core") && full.as_slice() != [imported_name] {
        return true;
    }
    if !reserved.contains(&imported_name) {
        return false;
    }
    let is_std_root = matches!(full.first().copied(), Some("std" | "core"));
    let allowed = is_std_root && alias.is_none_or(|a| a == last);
    !allowed
}

fn attr_contains_token(tokens: &[&str], hash_idx: usize, needle: &str) -> bool {
    if tokens.get(hash_idx) != Some(&"#") || tokens.get(hash_idx + 1) != Some(&"[") {
        return false;
    }
    let mut j = hash_idx + 2;
    while let Some(&tok) = tokens.get(j) {
        if tok == "]" {
            break;
        }
        if tok == needle {
            return true;
        }
        j += 1;
    }
    false
}

fn tokens_contain_pub_glob_reexport_or_macro_escape(tokens: &[&str]) -> bool {
    for (i, &tok) in tokens.iter().enumerate() {
        if attr_contains_token(tokens, i, "macro_use") {
            return true;
        }
        if tok == "include" && tokens.get(i + 1) == Some(&"!") {
            return true;
        }
        if tok == "pub" {
            let mut j = i + 1;
            if tokens.get(j) == Some(&"(") {
                let mut depth = 1usize;
                j += 1;
                while depth > 0
                    && let Some(&inner) = tokens.get(j)
                {
                    if inner == "(" {
                        depth += 1;
                    } else if inner == ")" {
                        depth -= 1;
                    }
                    j += 1;
                }
            }
            if tokens.get(j) == Some(&"use") {
                j += 1;
                while let Some(&inner) = tokens.get(j) {
                    if inner == ";" {
                        break;
                    }
                    if inner == "*" {
                        return true;
                    }
                    j += 1;
                }
            }
        }
    }
    false
}

/// Returns true if the attributes immediately preceding `mod_idx` (stepping back past optional
/// `pub` / `pub(...)` visibility and contiguous `#[...]` attributes) include `#[path ...]`.
fn mod_decl_has_path_attr(tokens: &[&str], mod_idx: usize) -> bool {
    let mut k = mod_idx;
    if k == 0 {
        return false;
    }
    if tokens.get(k - 1) == Some(&")") {
        let mut depth = 1usize;
        let mut scan = k - 1;
        while scan > 0 && depth > 0 {
            scan -= 1;
            match tokens.get(scan).copied() {
                Some(")") => depth += 1,
                Some("(") => depth -= 1,
                _ => {}
            }
        }
        if scan > 0 && tokens.get(scan - 1) == Some(&"pub") {
            k = scan - 1;
        }
    } else if tokens.get(k - 1) == Some(&"pub") {
        k -= 1;
    }
    while k >= 3 && tokens.get(k - 1) == Some(&"]") {
        let mut depth = 1usize;
        let mut scan = k - 1;
        while scan > 0 && depth > 0 {
            scan -= 1;
            match tokens.get(scan).copied() {
                Some("]") => depth += 1,
                Some("[") => depth -= 1,
                _ => {}
            }
        }
        if scan == 0 || tokens.get(scan - 1) != Some(&"#") {
            break;
        }
        if tokens
            .get(scan + 1..k - 1)
            .and_then(|attr_inner| attr_inner.first())
            == Some(&"path")
        {
            return true;
        }
        k = scan - 1;
    }
    false
}

fn is_core_module_file(path: &Path) -> bool {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy()) else {
        return false;
    };
    if name.eq_ignore_ascii_case("core.rs") {
        return true;
    }
    name.eq_ignore_ascii_case("mod.rs")
        && path
            .parent()
            .and_then(|p| p.file_name())
            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("core"))
}

fn mod_decl_shadows(tokens: &[&str], mod_idx: usize, is_candidate: bool) -> bool {
    let Some(&next) = tokens.get(mod_idx + 1) else {
        return false;
    };
    if next == "std" || (is_candidate && next == "core") {
        return true;
    }
    if next != "core" {
        return false;
    }
    if mod_decl_has_path_attr(tokens, mod_idx) {
        return true;
    }
    if tokens.get(mod_idx + 2) != Some(&"{") {
        return false;
    }
    let mut j = mod_idx + 3;
    let mut depth = 1usize;
    while depth > 0
        && let Some(&inner) = tokens.get(j)
    {
        if inner == "{" {
            depth += 1;
        } else if inner == "}" {
            depth -= 1;
        }
        j += 1;
    }
    let body_end = j.saturating_sub(1);
    tokens
        .get(mod_idx + 3..body_end)
        .is_some_and(tokens_contain_pub_glob_reexport_or_macro_escape)
}

fn scan_use_tree_shadows(tokens: &[&str], use_idx: usize, reserved: &[&str]) -> (bool, usize) {
    let mut j = use_idx + 1;
    let mut prefix_stack: Vec<Vec<&str>> = Vec::new();
    let mut current_segs: Vec<&str> = Vec::new();
    let mut alias: Option<&str> = None;
    let mut expect_alias = false;
    while let Some(&t) = tokens.get(j) {
        match t {
            "::" => {}
            "as" => {
                expect_alias = true;
            }
            "{" => {
                prefix_stack.push(std::mem::take(&mut current_segs));
                alias = None;
                expect_alias = false;
            }
            "," => {
                if use_item_shadows_reserved(&prefix_stack, &current_segs, alias, reserved) {
                    return (true, j + 1);
                }
                current_segs.clear();
                alias = None;
                expect_alias = false;
            }
            "}" => {
                if use_item_shadows_reserved(&prefix_stack, &current_segs, alias, reserved) {
                    return (true, j + 1);
                }
                current_segs.clear();
                alias = None;
                expect_alias = false;
                prefix_stack.pop();
            }
            ";" => {
                return (
                    use_item_shadows_reserved(&prefix_stack, &current_segs, alias, reserved),
                    j + 1,
                );
            }
            other => {
                if expect_alias {
                    alias = Some(other);
                    expect_alias = false;
                } else if other
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                {
                    current_segs.push(other);
                }
            }
        }
        j += 1;
    }
    (false, j + 1)
}

/// Checks whether a Rust source file defines or imports a shadowing macro/symbol named
/// `assert`, `assert_eq`, `assert_ne`, `debug_assert`, `debug_assert_eq`, or `debug_assert_ne`,
/// or shadows/aliases the `std`/`core` namespace (excluding explicit non-aliased `std::`/`core::`
/// imports). When `is_candidate` is true, also forbids `macro_rules!`/`macro` definitions and
/// `#[track_caller]` inside candidate test files to defeat macro-generating macros and
/// caller-forwarded panics.
pub(super) fn source_shadows_rust_assertion_macro_scoped(source: &str, is_candidate: bool) -> bool {
    const RESERVED: &[&str] = &[
        "assert",
        "assert_eq",
        "assert_ne",
        "debug_assert",
        "debug_assert_eq",
        "debug_assert_ne",
    ];
    let raw_tokens = tokenize_rust_for_shadow_scan(source);
    let tokens: Vec<&str> = raw_tokens.iter().map(String::as_str).collect();
    if tokens
        .iter()
        .any(|t| matches!(*t, "set_hook" | "take_hook" | "update_hook"))
    {
        return true;
    }
    let mut i = 0usize;
    while let Some(&tok) = tokens.get(i) {
        if tok == "macro_rules"
            && tokens.get(i + 1) == Some(&"!")
            && (is_candidate
                || tokens
                    .get(i + 2)
                    .is_some_and(|next| RESERVED.contains(next) || *next == "$"))
        {
            return true;
        }
        if tok == "macro"
            && (is_candidate
                || tokens
                    .get(i + 1)
                    .is_some_and(|next| RESERVED.contains(next) || *next == "$"))
        {
            return true;
        }
        if tok == "mod" && mod_decl_shadows(&tokens, i, is_candidate) {
            return true;
        }
        if is_candidate && attr_contains_token(&tokens, i, "track_caller") {
            return true;
        }
        if tok == "use" {
            let (shadowed, next_i) = scan_use_tree_shadows(&tokens, i, RESERVED);
            if shadowed {
                return true;
            }
            i = next_i;
            continue;
        }
        if tok == "as"
            && let Some(next) = tokens.get(i + 1)
            && (RESERVED.contains(next) || matches!(*next, "std" | "core"))
            && tokens.get(i + 2) != Some(&"::")
        {
            return true;
        }
        i += 1;
    }
    false
}

pub(super) fn source_shadows_rust_assertion_macro(source: &str) -> bool {
    source_shadows_rust_assertion_macro_scoped(source, false)
}

#[cfg(test)]
pub(super) fn workspace_shadows_rust_assertion_macro(
    workspace: &Path,
    cand_sources: &[(String, String)],
) -> bool {
    workspace_shadows_rust_assertion_macro_in_roots(workspace, None, cand_sources)
}

fn tokens_reference_external_source_file(tokens: &[&str]) -> bool {
    for (i, &tok) in tokens.iter().enumerate() {
        if tok == "include" && tokens.get(i + 1) == Some(&"!") {
            return true;
        }
        if tok == "#" && tokens.get(i + 1) == Some(&"[") {
            let mut j = i + 2;
            while let Some(&inner) = tokens.get(j) {
                if inner == "]" {
                    break;
                }
                if inner == "path" && tokens.get(j + 1) == Some(&"=") {
                    return true;
                }
                j += 1;
            }
        }
    }
    false
}

fn scan_rust_dirs_for_shadowing(
    roots: &[PathBuf],
    fail_on_external_include: bool,
) -> Result<bool, ()> {
    let mut inspected = 0usize;
    let mut result: Result<bool, ()> = Ok(false);
    walk_cargo_workspace_files(roots, |event| {
        let WalkEvent::File {
            path,
            name: name_str,
        } = event
        else {
            return WalkControl::Continue;
        };
        if !name_str.ends_with(".rs") {
            return WalkControl::Continue;
        }
        inspected += 1;
        if inspected > 4096 {
            result = Ok(true);
            return WalkControl::Stop;
        }
        let Ok(text) = std::fs::read_to_string(path) else {
            return WalkControl::Continue;
        };
        if source_shadows_rust_assertion_macro(&text) {
            result = Ok(true);
            return WalkControl::Stop;
        }
        let raw_tokens = tokenize_rust_for_shadow_scan(&text);
        let tok_refs: Vec<&str> = raw_tokens.iter().map(String::as_str).collect();
        if is_core_module_file(path) && tokens_contain_pub_glob_reexport_or_macro_escape(&tok_refs)
        {
            result = Ok(true);
            return WalkControl::Stop;
        }
        if fail_on_external_include && tokens_reference_external_source_file(&tok_refs) {
            result = Err(());
            return WalkControl::Stop;
        }
        WalkControl::Continue
    });
    result
}

pub(super) fn workspace_shadows_rust_assertion_macro_in_roots(
    workspace: &Path,
    scoped_roots: Option<&[PathBuf]>,
    cand_sources: &[(String, String)],
) -> bool {
    if cand_sources
        .iter()
        .any(|(_, content)| source_shadows_rust_assertion_macro_scoped(content, true))
    {
        return true;
    }
    if let Some(roots) = scoped_roots
        && !roots.is_empty()
        && let Ok(shadowed) = scan_rust_dirs_for_shadowing(roots, true)
    {
        return shadowed;
    }
    scan_rust_dirs_for_shadowing(&[workspace.to_path_buf()], false).unwrap_or(true)
}

#[derive(PartialEq, Eq)]
enum ImplScanTok {
    Ident(String),
    Punct(char),
}

fn tokenize_rust_for_impl_scan(src: &str) -> Vec<ImplScanTok> {
    let bytes = src.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while let Some(rest) = bytes.get(i..) {
        let Some(&b) = rest.first() else {
            break;
        };
        if matches!(rest, [b'/', b'/', ..]) {
            i = skip_rust_line_comment(bytes, i + 2);
            continue;
        }
        if matches!(rest, [b'/', b'*', ..]) {
            i = skip_rust_block_comment(bytes, i + 2);
            continue;
        }
        if b == b'"' {
            i = skip_rust_quoted_string(bytes, i + 1);
            continue;
        }
        let preceded_by_ident = i > 0
            && bytes
                .get(i - 1)
                .is_some_and(|p| p.is_ascii_alphanumeric() || *p == b'_');
        if b == b'r'
            && !preceded_by_ident
            && matches!(rest, [b'r', b'#' | b'"', ..])
            && let Some(end_idx) = skip_rust_raw_string(bytes, i)
        {
            i = end_idx;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i = scan_rust_ascii_ident_end(bytes, start);
            if let Some(ident) = src.get(start..i) {
                toks.push(ImplScanTok::Ident(ident.to_string()));
            }
            continue;
        }
        if matches!(b, b'{' | b'}' | b';' | b'(' | b')' | b'<' | b'>' | b'=') {
            toks.push(ImplScanTok::Punct(b as char));
        }
        i += 1;
    }
    toks
}

fn collect_local_type_aliases<'a>(
    toks: &'a [ImplScanTok],
    trait_leaf: &'a str,
    self_leaf: &'a str,
) -> (HashSet<&'a str>, HashSet<&'a str>) {
    let mut trait_names: HashSet<&str> = HashSet::from([trait_leaf]);
    let mut self_names: HashSet<&str> = HashSet::from([self_leaf]);
    loop {
        let mut added = false;
        for (idx, tok) in toks.iter().enumerate() {
            if idx > 0
                && matches!(tok, ImplScanTok::Ident(kw) if kw == "as")
                && let (Some(ImplScanTok::Ident(orig)), Some(ImplScanTok::Ident(alias))) =
                    (toks.get(idx - 1), toks.get(idx + 1))
            {
                if trait_names.contains(orig.as_str()) && trait_names.insert(alias.as_str()) {
                    added = true;
                }
                if self_names.contains(orig.as_str()) && self_names.insert(alias.as_str()) {
                    added = true;
                }
            }
            if matches!(tok, ImplScanTok::Ident(kw) if kw == "type")
                && let Some(ImplScanTok::Ident(alias)) = toks.get(idx + 1)
            {
                let mut k = idx + 2;
                let mut saw_eq = false;
                while let Some(cur) = toks.get(k) {
                    if matches!(cur, ImplScanTok::Punct(';' | '{' | '}')) {
                        break;
                    }
                    if matches!(cur, ImplScanTok::Punct('=')) {
                        saw_eq = true;
                    } else if saw_eq && let ImplScanTok::Ident(rhs_id) = cur {
                        if self_names.contains(rhs_id.as_str()) && self_names.insert(alias.as_str())
                        {
                            added = true;
                        }
                        if trait_names.contains(rhs_id.as_str())
                            && trait_names.insert(alias.as_str())
                        {
                            added = true;
                        }
                    }
                    k += 1;
                }
            }
        }
        if !added {
            break;
        }
    }
    (trait_names, self_names)
}

fn impl_block_matches_method(
    toks: &[ImplScanTok],
    impl_idx: usize,
    trait_names: &HashSet<&str>,
    self_names: &HashSet<&str>,
    method_leaf: &str,
) -> bool {
    let mut saw_trait = false;
    let mut saw_for = false;
    let mut saw_self = false;
    let mut body_open = None;
    let mut j = impl_idx + 1;
    while let Some(tok) = toks.get(j) {
        match tok {
            ImplScanTok::Punct('{') => {
                body_open = Some(j);
                break;
            }
            ImplScanTok::Punct(';' | '}') => break,
            ImplScanTok::Ident(s) if s == "for" && !saw_for => saw_for = true,
            ImplScanTok::Ident(s) if !saw_for && trait_names.contains(s.as_str()) => {
                saw_trait = true;
            }
            ImplScanTok::Ident(s) if saw_for && self_names.contains(s.as_str()) => {
                saw_self = true;
            }
            _ => {}
        }
        j += 1;
    }
    if !(saw_trait && saw_for && saw_self) {
        return false;
    }
    let Some(open_b) = body_open else {
        return false;
    };
    let mut depth = 1usize;
    let mut k = open_b + 1;
    while depth > 0
        && let Some(tok) = toks.get(k)
    {
        match tok {
            ImplScanTok::Punct('{') => depth += 1,
            ImplScanTok::Punct('}') => depth -= 1,
            ImplScanTok::Ident(s)
                if depth == 1
                    && s == "fn"
                    && matches!(toks.get(k + 1), Some(ImplScanTok::Ident(m)) if m == method_leaf) =>
            {
                return true;
            }
            _ => {}
        }
        k += 1;
    }
    false
}

/// Checks whether Rust source `src` defines a concrete `impl ... <trait_leaf> ... for ... <self_leaf> { ... fn <method_leaf> ... }`
/// block (stripping comments and string literals), defeating blanket-impl spoofing (`impl<T> external::Check for T`).
pub(super) fn rust_source_defines_trait_impl(
    src: &str,
    trait_leaf: &str,
    self_leaf: &str,
    method_leaf: &str,
) -> bool {
    let toks = tokenize_rust_for_impl_scan(src);
    let (trait_names, self_names) = collect_local_type_aliases(&toks, trait_leaf, self_leaf);
    for (idx, tok) in toks.iter().enumerate() {
        if matches!(tok, ImplScanTok::Ident(s) if s == "impl")
            && impl_block_matches_method(&toks, idx, &trait_names, &self_names, method_leaf)
        {
            return true;
        }
    }
    false
}
