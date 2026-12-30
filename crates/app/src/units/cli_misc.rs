//! Handles `help` / `--help` / `-h`, empty invocation, unknown commands, and shared
//! V8 JSON / Zod v4 error formatting for `rust/app`.

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use clap::ArgMatches;
use serde_json::{Value, json};

use crate::units::usage::USAGE;

fn is_known_command(name: &str) -> bool {
    matches!(
        name,
        "version"
            | "--version"
            | "-v"
            | "schema"
            | "explain"
            | "replay"
            | "export"
            | "export-replay"
            | "provider"
            | "qualification-plan"
            | "qualification-replay"
            | "qualification-ci"
            | "profile"
            | "profile-replay"
            | "profile-v2"
            | "profile-v2-replay"
            | "benchmark"
            | "benchmark-replay"
            | "benchmark-acquire-replay"
            | "corpus-allocate"
            | "corpus-allocation-replay"
            | "corpus-experiment-replay"
            | "corpus-status"
            | "corpus-evaluate-public"
            | "corpus-evaluate-holdout"
            | "doctor"
            | "setup"
            | "demo"
            | "connect"
            | "disconnect"
            | "analyze"
            | "init"
            | "audit"
            | "check"
            | "import-witness"
            | "verify"
            | "qualify"
            | "benchmark-acquire"
            | "mcp"
            | "view"
    )
}

fn resolve_command(argv: &[OsString]) -> Option<String> {
    let first = argv.first().and_then(|arg| arg.to_str());
    if matches!(first, Some("--help" | "-h" | "--version" | "-v")) {
        return first.map(ToOwned::to_owned);
    }
    argv.iter()
        .find(|arg| !arg.to_str().is_some_and(|text| text.starts_with("--")))
        .and_then(|arg| arg.to_str())
        .map(ToOwned::to_owned)
}

fn run_with_writers(
    argv: &[OsString],
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Option<ExitCode> {
    if argv.is_empty() {
        let _ = stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    }

    let resolved = resolve_command(argv);
    match resolved.as_deref() {
        Some("help" | "--help" | "-h") => {
            if argv.len() == 1 {
                let _ = stdout.write_all(USAGE.as_bytes());
                Some(ExitCode::SUCCESS)
            } else {
                let _ = stderr.write_all(USAGE.as_bytes());
                Some(ExitCode::from(64))
            }
        }
        Some(cmd) if is_known_command(cmd) => {
            // Known commands (including `mcp` and any unit whose kill switch is active)
            // must not be swallowed here.
            None
        }
        _ => {
            let _ = stderr.write_all(USAGE.as_bytes());
            Some(ExitCode::from(64))
        }
    }
}

pub(crate) fn run(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    let mut argv = Vec::new();
    if command != crate::cli::ROOT {
        argv.push(OsString::from(command));
    }
    if let Some(rest) = matches.get_many::<OsString>("args") {
        argv.extend(rest.cloned());
    }

    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_with_writers(&argv, &mut stdout, &mut stderr)
}

// ---- Shared V8 JSON.parse SyntaxError formatter ----

fn is_json_whitespace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn line_col_at_byte(text: &str, byte_pos: usize) -> (usize, usize) {
    let mut line = 1usize;
    let mut col = 1usize;
    for ch in text.get(..byte_pos).unwrap_or("").chars() {
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += ch.len_utf16();
        }
    }
    (line, col)
}

fn utf16_len_until(text: &str, byte_pos: usize) -> usize {
    text.get(..byte_pos)
        .unwrap_or("")
        .chars()
        .map(char::len_utf16)
        .sum()
}

fn format_v8_snippet(text: &str, err_utf16_pos: usize) -> String {
    let total_utf16: usize = text.chars().map(char::len_utf16).sum();
    if total_utf16 <= 20 {
        return format!("\"{text}\"");
    }
    let limit = err_utf16_pos.saturating_add(10).min(total_utf16);
    let mut acc = 0usize;
    let mut end_byte = 0usize;
    for (idx, ch) in text.char_indices() {
        let w = ch.len_utf16();
        if acc + w > limit {
            break;
        }
        acc += w;
        end_byte = idx + ch.len_utf8();
    }
    let prefix = text.get(..end_byte).unwrap_or(text);
    format!("\"{prefix}\"...")
}

/// Formats common V8 `JSON.parse` SyntaxError messages with exact V8 snippet and position rules.
pub(crate) fn format_v8_json_parse_error(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while let Some(&b) = bytes.get(pos) {
        if !is_json_whitespace(b) {
            break;
        }
        pos += 1;
    }
    let Some(&first) = bytes.get(pos) else {
        return Some("Unexpected end of JSON input".to_string());
    };

    match first {
        b'{' => {
            let mut next = pos + 1;
            while let Some(&b) = bytes.get(next) {
                if !is_json_whitespace(b) {
                    break;
                }
                next += 1;
            }
            if next >= bytes.len() {
                let u16_pos = utf16_len_until(text, next);
                let (line, col) = line_col_at_byte(text, next);
                return Some(format!(
                    "Expected property name or '}}' in JSON at position {u16_pos} (line {line} column {col})"
                ));
            }
            None
        }
        b'n' | b't' | b'f' => {
            let expected: &[u8] = match first {
                b'n' => b"null",
                b't' => b"true",
                _ => b"false",
            };
            let mut idx = 0usize;
            while let (Some(&exp), Some(&actual)) = (expected.get(idx), bytes.get(pos + idx)) {
                if actual != exp {
                    break;
                }
                idx += 1;
            }
            let err_byte = pos + idx;
            let ch = text.get(err_byte..)?.chars().next()?;
            let err_u16 = utf16_len_until(text, err_byte);
            let snippet = format_v8_snippet(text, err_u16);
            Some(format!(
                "Unexpected token '{ch}', {snippet} is not valid JSON"
            ))
        }
        b'[' | b'"' | b'-' | b'0'..=b'9' => None,
        _ => {
            let ch = text.get(pos..)?.chars().next()?;
            let err_u16 = utf16_len_until(text, pos);
            let snippet = format_v8_snippet(text, err_u16);
            Some(format!(
                "Unexpected token '{ch}', {snippet} is not valid JSON"
            ))
        }
    }
}

// ---- Shared Zod v4 top-level strict object issue collector & formatters ----

#[derive(Debug, Clone, Copy)]
pub(crate) enum ZodExpected {
    Literal(&'static str),
    Type(&'static str),
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ZodFieldSpec {
    pub name: &'static str,
    pub expected: ZodExpected,
    pub required: bool,
}

impl ZodFieldSpec {
    pub(crate) const fn literal(name: &'static str, value: &'static str) -> Self {
        Self {
            name,
            expected: ZodExpected::Literal(value),
            required: true,
        }
    }

    pub(crate) const fn req_type(name: &'static str, ty: &'static str) -> Self {
        Self {
            name,
            expected: ZodExpected::Type(ty),
            required: true,
        }
    }

    pub(crate) const fn opt_type(name: &'static str, ty: &'static str) -> Self {
        Self {
            name,
            expected: ZodExpected::Type(ty),
            required: false,
        }
    }
}

pub(crate) const EVIDENCE_EXPORT_REQUEST_FIELDS: &[ZodFieldSpec] = &[
    ZodFieldSpec::literal("schemaVersion", "1.0.0"),
    ZodFieldSpec::req_type("manifest", "object"),
    ZodFieldSpec::req_type("consumerRequest", "object"),
];

pub(crate) const AGENTIC_PROFILE_REQUEST_FIELDS: &[ZodFieldSpec] = &[
    ZodFieldSpec::literal("schemaVersion", "1.0.0"),
    ZodFieldSpec::req_type("manifest", "object"),
    ZodFieldSpec::req_type("policy", "object"),
];

pub(crate) const AGENTIC_PROFILE_V2_REQUEST_FIELDS: &[ZodFieldSpec] = &[
    ZodFieldSpec::literal("schemaVersion", "2.0.0"),
    ZodFieldSpec::req_type("benchmarkArtifact", "object"),
    ZodFieldSpec::req_type("policy", "object"),
];

pub(crate) const AGENTIC_BENCHMARK_REQUEST_FIELDS: &[ZodFieldSpec] = &[
    ZodFieldSpec::literal("schemaVersion", "1.0.0"),
    ZodFieldSpec::req_type("sourceManifest", "object"),
    ZodFieldSpec::req_type("referenceWorldId", "string"),
    ZodFieldSpec::req_type("policy", "object"),
    ZodFieldSpec::req_type("protocol", "object"),
    ZodFieldSpec::req_type("fingerprint", "object"),
    ZodFieldSpec::req_type("runs", "array"),
];

pub(crate) const AGENTIC_BENCHMARK_ACQUISITION_REQUEST_FIELDS: &[ZodFieldSpec] = &[
    ZodFieldSpec::literal("schemaVersion", "1.0.0"),
    ZodFieldSpec::req_type("verificationRequest", "object"),
    ZodFieldSpec::req_type("referenceWorldId", "string"),
    ZodFieldSpec::req_type("policy", "object"),
    ZodFieldSpec::req_type("protocol", "object"),
    ZodFieldSpec::req_type("environment", "object"),
    ZodFieldSpec::req_type("identityFiles", "object"),
];

pub(crate) const AGENTIC_CORPUS_ALLOCATION_REQUEST_FIELDS: &[ZodFieldSpec] = &[
    ZodFieldSpec::literal("schemaVersion", "1.0.0"),
    ZodFieldSpec::req_type("allocationId", "string"),
    ZodFieldSpec::req_type("seedDigest", "string"),
    ZodFieldSpec::req_type("strata", "array"),
];

pub(crate) const QUALIFICATION_PLAN_FIELDS: &[ZodFieldSpec] = &[
    ZodFieldSpec::literal("schemaVersion", "1.0.0"),
    ZodFieldSpec::req_type("profileId", "string"),
    ZodFieldSpec::req_type("subject", "object"),
    ZodFieldSpec::req_type("tools", "array"),
    ZodFieldSpec::req_type("suites", "array"),
    ZodFieldSpec::req_type("obligations", "array"),
    ZodFieldSpec::req_type("actions", "array"),
    ZodFieldSpec::req_type("worlds", "array"),
    ZodFieldSpec::req_type("requiredAttempts", "number"),
    ZodFieldSpec::req_type("timeoutMs", "number"),
    ZodFieldSpec::req_type("maximumOutputBytes", "number"),
    ZodFieldSpec::req_type("isolation", "object"),
    ZodFieldSpec::req_type("allowedCandidatePaths", "array"),
    ZodFieldSpec::opt_type("ciTrust", "object"),
];

pub(crate) const QUALIFICATION_EXECUTION_REQUEST_FIELDS: &[ZodFieldSpec] = &[
    ZodFieldSpec::req_type("root", "string"),
    ZodFieldSpec::req_type("plan", "object"),
    ZodFieldSpec::req_type("planDigest", "string"),
    ZodFieldSpec::req_type("candidate", "object"),
];

fn js_array_index(key: &str) -> Option<u32> {
    if key.is_empty() || (key.len() > 1 && key.starts_with('0')) {
        return None;
    }
    if !key.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parsed: u32 = key.parse().ok()?;
    if parsed == u32::MAX {
        return None;
    }
    Some(parsed)
}

/// Orders object keys identically to ECMAScript `OrdinaryOwnPropertyKeys` (`Object.keys`):
/// canonical array-index keys ascending first, then remaining string keys in insertion order.
fn js_ordered_keys(keys: &[String]) -> Vec<String> {
    let mut indices: Vec<(u32, String)> = Vec::new();
    let mut strings: Vec<String> = Vec::new();
    for key in keys {
        if let Some(idx) = js_array_index(key) {
            indices.push((idx, key.clone()));
        } else {
            strings.push(key.clone());
        }
    }
    indices.sort_by_key(|(idx, _)| *idx);
    let mut ordered: Vec<String> = indices.into_iter().map(|(_, k)| k).collect();
    ordered.extend(strings);
    ordered
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn collect_top_level_object_issues(
    value: &Value,
    fields: &[ZodFieldSpec],
) -> Option<(Vec<Value>, Option<Vec<String>>)> {
    let obj = value.as_object()?;
    let mut field_issues: Vec<Value> = Vec::new();

    for spec in fields {
        match obj.get(spec.name) {
            None => {
                if !spec.required {
                    continue;
                }
                match spec.expected {
                    ZodExpected::Literal(expected) => {
                        field_issues.push(json!({
                            "code": "invalid_value",
                            "values": [expected],
                            "path": [spec.name],
                            "message": format!("Invalid input: expected \"{expected}\""),
                        }));
                    }
                    ZodExpected::Type(expected_ty) => {
                        field_issues.push(json!({
                            "expected": expected_ty,
                            "code": "invalid_type",
                            "path": [spec.name],
                            "message": format!("Invalid input: expected {expected_ty}, received undefined"),
                        }));
                    }
                }
            }
            Some(actual) => match spec.expected {
                ZodExpected::Literal(expected) => {
                    if actual.as_str() != Some(expected) {
                        field_issues.push(json!({
                            "code": "invalid_value",
                            "values": [expected],
                            "path": [spec.name],
                            "message": format!("Invalid input: expected \"{expected}\""),
                        }));
                    }
                }
                ZodExpected::Type(expected_ty) => {
                    let actual_ty = json_type_name(actual);
                    if actual_ty != expected_ty {
                        field_issues.push(json!({
                            "expected": expected_ty,
                            "code": "invalid_type",
                            "path": [spec.name],
                            "message": format!("Invalid input: expected {expected_ty}, received {actual_ty}"),
                        }));
                    }
                }
            },
        }
    }

    let raw_unknown: Vec<String> = obj
        .keys()
        .filter(|key| !fields.iter().any(|spec| spec.name == key.as_str()))
        .cloned()
        .collect();
    let unknown = if raw_unknown.is_empty() {
        None
    } else {
        Some(js_ordered_keys(&raw_unknown))
    };

    if field_issues.is_empty() && unknown.is_none() {
        return None;
    }
    Some((field_issues, unknown))
}

fn format_unrecognized_keys_message(keys: &[String]) -> String {
    let quoted: Vec<String> = keys
        .iter()
        .map(|k| serde_json::to_string(k).unwrap_or_else(|_| format!("\"{k}\"")))
        .collect();
    if keys.len() == 1 {
        format!("Unrecognized key: {}", quoted.join(", "))
    } else {
        format!("Unrecognized keys: {}", quoted.join(", "))
    }
}

/// Formats Zod v4 `z.prettifyError` prefixed with `<prefix>: ` for top-level strict object errors.
pub(crate) fn format_zod_pretty_object_error(
    prefix: &str,
    value: &Value,
    fields: &[ZodFieldSpec],
) -> Option<String> {
    let (field_issues, unknown) = collect_top_level_object_issues(value, fields)?;
    let mut lines: Vec<String> = Vec::new();
    if let Some(keys) = unknown {
        lines.push(format!("✖ {}", format_unrecognized_keys_message(&keys)));
    }
    for issue in &field_issues {
        let msg = issue.get("message").and_then(Value::as_str)?;
        let path = issue
            .get("path")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)?;
        lines.push(format!("✖ {msg}\n  → at {path}"));
    }
    Some(format!("{prefix}: {}", lines.join("\n")))
}

/// Formats Zod v4 `JSON.stringify(zodError.issues, null, 2)` for top-level strict object errors.
pub(crate) fn format_zod_issues_json_object_error(
    value: &Value,
    fields: &[ZodFieldSpec],
) -> Option<String> {
    let (mut issues, unknown) = collect_top_level_object_issues(value, fields)?;
    if let Some(keys) = unknown {
        let msg = format_unrecognized_keys_message(&keys);
        issues.push(json!({
            "code": "unrecognized_keys",
            "keys": keys,
            "path": [],
            "message": msg,
        }));
    }
    serde_json::to_string_pretty(&issues).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_no_arg_and_unknown_commands_match_contract() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_with_writers(&[], &mut out, &mut err),
            Some(ExitCode::from(64))
        );
        assert!(out.is_empty());
        assert_eq!(String::from_utf8_lossy(&err), USAGE);

        for flag in ["help", "--help", "-h"] {
            out.clear();
            err.clear();
            assert_eq!(
                run_with_writers(&[OsString::from(flag)], &mut out, &mut err),
                Some(ExitCode::SUCCESS)
            );
            assert_eq!(String::from_utf8_lossy(&out), USAGE);
            assert!(err.is_empty());
        }

        out.clear();
        err.clear();
        assert_eq!(
            run_with_writers(
                &[OsString::from("--help"), OsString::from("extra")],
                &mut out,
                &mut err
            ),
            Some(ExitCode::from(64))
        );
        assert_eq!(String::from_utf8_lossy(&err), USAGE);

        out.clear();
        err.clear();
        assert_eq!(
            run_with_writers(&[OsString::from("unknown-command")], &mut out, &mut err),
            Some(ExitCode::from(64))
        );
        assert_eq!(String::from_utf8_lossy(&err), USAGE);

        // `mcp` is dispatched to `units::mcp_cli` before `cli_misc`
        out.clear();
        err.clear();
        assert_eq!(
            run_with_writers(&[OsString::from("mcp")], &mut out, &mut err),
            None
        );
    }

    #[test]
    fn v8_json_parse_error_formatting_matches_node() {
        assert_eq!(
            format_v8_json_parse_error("{").as_deref(),
            Some("Expected property name or '}' in JSON at position 1 (line 1 column 2)")
        );
        assert_eq!(
            format_v8_json_parse_error("naïve café 👍🏽\nsecond line\n").as_deref(),
            Some("Unexpected token 'a', \"naïve café \"... is not valid JSON")
        );
        assert_eq!(
            format_v8_json_parse_error("日本語 テキスト\r\nline two\r\n").as_deref(),
            Some("Unexpected token '日', \"日本語 テキスト\r\nline two\r\n\" is not valid JSON")
        );
        assert_eq!(
            format_v8_json_parse_error("  spaced   out  \n\n").as_deref(),
            Some("Unexpected token 's', \"  spaced   out  \n\n\" is not valid JSON")
        );
    }

    #[test]
    fn zod_pretty_and_json_errors_preserve_js_key_order() {
        let val = json!({
            "zebra": 1,
            "apple": 2,
            "10": 3,
            "2": 4,
            "é": 5,
            "Apple": 6
        });
        let pretty = format_zod_pretty_object_error(
            "EVIDENCE_EXPORT_REQUEST_INVALID",
            &val,
            EVIDENCE_EXPORT_REQUEST_FIELDS,
        );
        let expected = concat!(
            "EVIDENCE_EXPORT_REQUEST_INVALID: ✖ Unrecognized keys: \"2\", \"10\", \"zebra\", \"apple\", \"é\", \"Apple\"\n",
            "✖ Invalid input: expected \"1.0.0\"\n",
            "  → at schemaVersion\n",
            "✖ Invalid input: expected object, received undefined\n",
            "  → at manifest\n",
            "✖ Invalid input: expected object, received undefined\n",
            "  → at consumerRequest"
        );
        assert_eq!(pretty.as_deref(), Some(expected));
    }
}
