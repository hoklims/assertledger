#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use clap::ArgMatches;
use core_rs::corpus::{
    AgenticCorpusAllocationCommitmentSignatureResult, AgenticCorpusExperimentReplayDependencies,
    SubjectEvidenceItem, replay_agentic_corpus_experiment_artifact,
};
use evaluation_rs::corpus::{
    CorpusStatusKind, HoldoutEvaluationOutcome, PublicEvaluationOutcome,
    evaluate_agentic_corpus_holdout, evaluate_agentic_corpus_public, inspect_agentic_corpus,
    replay_agentic_corpus_provenance, verify_agentic_corpus_allocation_commitment_signatures_value,
};
use serde_json::{Value, json};

use crate::units::cli_misc::format_v8_json_parse_error;

/// Matches `MAXIMUM_JSON_INPUT_BYTES` in `src/cli.ts:134`.
const MAXIMUM_JSON_INPUT_BYTES: usize = 16 * 1024 * 1024;

fn is_evaluation_command(name: &str) -> bool {
    matches!(
        name,
        "corpus-experiment-replay"
            | "corpus-status"
            | "corpus-evaluate-public"
            | "corpus-evaluate-holdout"
    )
}

/// Resolves top-level command identically to `src/cli.ts:759-762`.
fn resolve_command(argv: &[OsString]) -> Option<String> {
    let first = argv.first().and_then(|arg| arg.to_str());
    if matches!(first, Some("--help" | "-h" | "--version" | "-v")) {
        return None;
    }
    argv.iter()
        .find(|arg| !arg.to_str().is_some_and(|text| text.starts_with("--")))
        .and_then(|arg| arg.to_str())
        .map(ToOwned::to_owned)
}

fn positional_arguments(argv: &[OsString]) -> Vec<String> {
    argv.iter()
        .filter_map(|arg| {
            let text = arg.to_string_lossy();
            if text.starts_with("--") {
                None
            } else {
                Some(text.into_owned())
            }
        })
        .collect()
}

/// Port of `requiredFlag` (`src/cli.ts:200`).
fn required_flag(argv: &[OsString], name: &str) -> Result<String, String> {
    let index = argv
        .iter()
        .position(|arg| arg.to_str().is_some_and(|text| text == name));
    let value = index.and_then(|i| argv.get(i + 1)).and_then(|a| a.to_str());
    match value {
        Some(v) if !v.starts_with("--") => Ok(v.to_owned()),
        _ => {
            let suffix = name
                .trim_start_matches("--")
                .to_ascii_uppercase()
                .replace('-', "_");
            Err(format!("MISSING_{suffix}"))
        }
    }
}

/// Lexical path resolution matching Node's `path.resolve(cwd, argument)`.
fn resolve_path_like_node(cwd: &Path, argument: &str) -> PathBuf {
    let input = Path::new(argument);
    let mut resolved = if input.is_absolute() {
        PathBuf::new()
    } else {
        cwd.to_path_buf()
    };

    for component in input.components() {
        match component {
            Component::Prefix(prefix) => {
                resolved = PathBuf::from(prefix.as_os_str());
            }
            Component::RootDir => {
                resolved.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(part) => {
                resolved.push(part);
            }
        }
    }
    resolved
}

enum InputOutcome {
    Value(Value),
    Exit(ExitCode),
}

fn read_json_input(
    argument: Option<&str>,
    cwd: &Path,
    stdin_cache: &mut Option<Vec<u8>>,
    stderr: &mut impl Write,
) -> InputOutcome {
    let raw_bytes = match argument {
        None | Some("-") => {
            if let Some(cached) = stdin_cache.as_ref() {
                cached.clone()
            } else {
                let mut buf = Vec::new();
                let mut limited = io::stdin()
                    .lock()
                    .take((MAXIMUM_JSON_INPUT_BYTES + 1) as u64);
                if let Err(err) = limited.read_to_end(&mut buf) {
                    let _ = writeln!(stderr, "{err}");
                    return InputOutcome::Exit(ExitCode::from(5));
                }
                *stdin_cache = Some(buf.clone());
                buf
            }
        }
        Some(path_arg) => {
            let resolved = resolve_path_like_node(cwd, path_arg);
            match fs::metadata(&resolved) {
                Ok(meta) => {
                    if meta.is_dir() {
                        let _ = writeln!(
                            stderr,
                            "EISDIR: illegal operation on a directory, read '{}'",
                            resolved.display()
                        );
                        return InputOutcome::Exit(ExitCode::from(5));
                    }
                    if meta.len() > MAXIMUM_JSON_INPUT_BYTES as u64 {
                        let _ = writeln!(stderr, "JSON_INPUT_TOO_LARGE");
                        return InputOutcome::Exit(ExitCode::from(4));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    let _ = writeln!(
                        stderr,
                        "ENOENT: no such file or directory, stat '{}'",
                        resolved.display()
                    );
                    return InputOutcome::Exit(ExitCode::from(5));
                }
                Err(err) => {
                    let _ = writeln!(stderr, "{err}");
                    return InputOutcome::Exit(ExitCode::from(5));
                }
            }
            match fs::read(&resolved) {
                Ok(bytes) => bytes,
                Err(err) => {
                    let _ = writeln!(stderr, "{err}");
                    return InputOutcome::Exit(ExitCode::from(5));
                }
            }
        }
    };

    if raw_bytes.len() > MAXIMUM_JSON_INPUT_BYTES {
        let _ = writeln!(stderr, "JSON_INPUT_TOO_LARGE");
        return InputOutcome::Exit(ExitCode::from(4));
    }

    let text = match String::from_utf8(raw_bytes) {
        Ok(text) => text,
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            return InputOutcome::Exit(ExitCode::from(4));
        }
    };
    if text.trim().is_empty() {
        let _ = writeln!(stderr, "JSON input is required");
        return InputOutcome::Exit(ExitCode::from(4));
    }

    match serde_json::from_str::<Value>(&text) {
        Ok(value) => InputOutcome::Value(value),
        Err(err) => {
            if let Some(message) = format_v8_json_parse_error(&text) {
                let _ = writeln!(stderr, "{message}");
            } else {
                let _ = writeln!(stderr, "{err}");
            }
            InputOutcome::Exit(ExitCode::from(4))
        }
    }
}

/// Normalizes integral `f64` JSON numbers so `serde_json::to_string` matches JS `JSON.stringify`.
fn normalize_js_numbers(value: &mut Value) {
    match value {
        Value::Number(num) => {
            if let Some(f) = num.as_f64()
                && f.is_finite()
                && f.fract() == 0.0
                && (-9_007_199_254_740_991.0..=9_007_199_254_740_991.0).contains(&f)
            {
                let int = if f == 0.0 { 0i64 } else { f as i64 };
                *num = serde_json::Number::from(int);
            }
        }
        Value::Array(items) => {
            for item in items {
                normalize_js_numbers(item);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                normalize_js_numbers(v);
            }
        }
        _ => {}
    }
}

fn write_json_value(stdout: &mut impl Write, value: &Value) -> ExitCode {
    let mut normalized = value.clone();
    normalize_js_numbers(&mut normalized);
    match serde_json::to_string(&normalized) {
        Ok(serialized) => {
            let _ = writeln!(stdout, "{serialized}");
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::from(5),
    }
}

/// Lenient base64url decoder matching Node's `Buffer.from(text, "base64url")`.
fn decode_node_base64url(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((text.len() * 3) / 4);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for byte in text.bytes() {
        if byte == b'=' {
            break;
        }
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
            acc &= (1u32 << bits) - 1;
        }
    }
    out
}

/// Port of `evidenceContentMap` (`src/cli.ts:491`).
fn parse_evidence_content_map(value: &Value) -> Result<HashMap<String, Vec<u8>>, &'static str> {
    let Some(entries) = value.as_array() else {
        return Err("EVIDENCE_CONTENTS_INVALID");
    };
    let mut map = HashMap::with_capacity(entries.len());
    for entry in entries {
        let Some(obj) = entry.as_object() else {
            return Err("EVIDENCE_CONTENTS_INVALID");
        };
        let Some(digest) = obj.get("digest").and_then(Value::as_str) else {
            return Err("EVIDENCE_CONTENTS_INVALID");
        };
        if obj.get("encoding").and_then(Value::as_str) != Some("BASE64URL") {
            return Err("EVIDENCE_CONTENTS_INVALID");
        }
        let Some(content) = obj.get("content").and_then(Value::as_str) else {
            return Err("EVIDENCE_CONTENTS_INVALID");
        };
        if map.contains_key(digest) {
            return Err("EVIDENCE_CONTENTS_INVALID");
        }
        map.insert(digest.to_string(), decode_node_base64url(content));
    }
    Ok(map)
}

fn read_required_flag_json(
    argv: &[OsString],
    flag_name: &str,
    cwd: &Path,
    stdin_cache: &mut Option<Vec<u8>>,
    stderr: &mut impl Write,
) -> InputOutcome {
    let path_arg = match required_flag(argv, flag_name) {
        Ok(value) => value,
        Err(code) => {
            let _ = writeln!(stderr, "{code}");
            return InputOutcome::Exit(ExitCode::from(4));
        }
    };
    read_json_input(Some(&path_arg), cwd, stdin_cache, stderr)
}

#[derive(Clone, Copy)]
enum CorpusAction {
    Status,
    Public,
    Holdout,
}

fn run_corpus_command(action: CorpusAction, root: &Path, stdout: &mut impl Write) -> ExitCode {
    match action {
        CorpusAction::Status => match inspect_agentic_corpus(root, None) {
            Ok(result) => {
                let not_ready = result.status == CorpusStatusKind::NotReady;
                match serde_json::to_value(&result) {
                    Ok(val) => {
                        let _ = write_json_value(stdout, &val);
                        if not_ready {
                            ExitCode::from(3)
                        } else {
                            ExitCode::SUCCESS
                        }
                    }
                    Err(_) => ExitCode::from(5),
                }
            }
            Err(error) => {
                let doc = json!({
                    "schemaVersion": "1.0.0",
                    "status": "INVALID_CORPUS",
                    "reasonCodes": [error.code],
                });
                let _ = write_json_value(stdout, &doc);
                ExitCode::from(4)
            }
        },
        CorpusAction::Public => match evaluate_agentic_corpus_public(root, None) {
            Ok(result) => {
                let not_ready = matches!(result, PublicEvaluationOutcome::NotReady(_));
                match serde_json::to_value(&result) {
                    Ok(val) => {
                        let _ = write_json_value(stdout, &val);
                        if not_ready {
                            ExitCode::from(3)
                        } else {
                            ExitCode::SUCCESS
                        }
                    }
                    Err(_) => ExitCode::from(5),
                }
            }
            Err(error) => {
                let doc = json!({
                    "schemaVersion": "1.0.0",
                    "status": "INVALID_CORPUS",
                    "reasonCodes": [error.code],
                });
                let _ = write_json_value(stdout, &doc);
                ExitCode::from(4)
            }
        },
        CorpusAction::Holdout => {
            let result = evaluate_agentic_corpus_holdout(root, None);
            let not_ready = matches!(result, HoldoutEvaluationOutcome::NotReady { .. });
            match serde_json::to_value(&result) {
                Ok(val) => {
                    let _ = write_json_value(stdout, &val);
                    if not_ready {
                        ExitCode::from(3)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(_) => ExitCode::from(5),
            }
        }
    }
}

fn handle_command(
    command: &str,
    argv: &[OsString],
    cwd: &Path,
    stdin_cache: &mut Option<Vec<u8>>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Option<ExitCode> {
    let positional = positional_arguments(argv);

    match command {
        "corpus-status" => {
            let root_arg = positional
                .get(1)
                .map(String::as_str)
                .unwrap_or("benchmarks/agentic-profile");
            let root = resolve_path_like_node(cwd, root_arg);
            Some(run_corpus_command(CorpusAction::Status, &root, stdout))
        }
        "corpus-evaluate-public" => {
            let root_arg = positional
                .get(1)
                .map(String::as_str)
                .unwrap_or("benchmarks/agentic-profile");
            let root = resolve_path_like_node(cwd, root_arg);
            Some(run_corpus_command(CorpusAction::Public, &root, stdout))
        }
        "corpus-evaluate-holdout" => {
            let root_arg = positional
                .get(1)
                .map(String::as_str)
                .unwrap_or("benchmarks/agentic-profile");
            let root = resolve_path_like_node(cwd, root_arg);
            Some(run_corpus_command(CorpusAction::Holdout, &root, stdout))
        }
        "corpus-experiment-replay" => {
            let artifact = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            let trust_policy =
                match read_required_flag_json(argv, "--trust-policy", cwd, stdin_cache, stderr) {
                    InputOutcome::Value(v) => v,
                    InputOutcome::Exit(code) => return Some(code),
                };
            let allocation_commitment = match read_required_flag_json(
                argv,
                "--allocation-commitment",
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            let allocation_reveal = match read_required_flag_json(
                argv,
                "--allocation-reveal",
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            let allocation =
                match read_required_flag_json(argv, "--allocation", cwd, stdin_cache, stderr) {
                    InputOutcome::Value(v) => v,
                    InputOutcome::Exit(code) => return Some(code),
                };
            let experiment_plan = match read_required_flag_json(
                argv,
                "--experiment-plan",
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            let subject_evidence_val =
                match read_required_flag_json(argv, "--subject-evidence", cwd, stdin_cache, stderr)
                {
                    InputOutcome::Value(v) => v,
                    InputOutcome::Exit(code) => return Some(code),
                };
            let Some(subject_evidence_arr) = subject_evidence_val.as_array() else {
                let _ = writeln!(stderr, "SUBJECT_EVIDENCE_INVALID");
                return Some(ExitCode::from(4));
            };
            let evidence_contents_val = match read_required_flag_json(
                argv,
                "--evidence-contents",
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            let evidence_contents = match parse_evidence_content_map(&evidence_contents_val) {
                Ok(map) => map,
                Err(code) => {
                    let _ = writeln!(stderr, "{code}");
                    return Some(ExitCode::from(4));
                }
            };

            let expected_trust_policy_digest = match required_flag(argv, "--trust-policy-digest") {
                Ok(v) => v,
                Err(code) => {
                    let _ = writeln!(stderr, "{code}");
                    return Some(ExitCode::from(4));
                }
            };
            let expected_allocation_commitment_digest =
                match required_flag(argv, "--allocation-commitment-digest") {
                    Ok(v) => v,
                    Err(code) => {
                        let _ = writeln!(stderr, "{code}");
                        return Some(ExitCode::from(4));
                    }
                };
            let expected_experiment_plan_digest =
                match required_flag(argv, "--experiment-plan-digest") {
                    Ok(v) => v,
                    Err(code) => {
                        let _ = writeln!(stderr, "{code}");
                        return Some(ExitCode::from(4));
                    }
                };

            let null_val = Value::Null;
            let subject_evidence: Vec<SubjectEvidenceItem<'_>> = subject_evidence_arr
                .iter()
                .map(|item| SubjectEvidenceItem {
                    case_document: item.get("caseDocument").unwrap_or(&null_val),
                    provenance: item.get("provenance").unwrap_or(&null_val),
                })
                .collect();

            let request = json!({ "artifact": artifact });
            let result = replay_agentic_corpus_experiment_artifact(
                &request,
                Some(AgenticCorpusExperimentReplayDependencies {
                    expected_trust_policy_digest: &expected_trust_policy_digest,
                    expected_allocation_commitment_digest: &expected_allocation_commitment_digest,
                    expected_experiment_plan_digest: &expected_experiment_plan_digest,
                    trust_policy: &trust_policy,
                    allocation_commitment: &allocation_commitment,
                    allocation_reveal: &allocation_reveal,
                    allocation: &allocation,
                    experiment_plan: &experiment_plan,
                    subject_evidence: &subject_evidence,
                    evidence_contents: &evidence_contents,
                    replay_provenance: |case_doc, prov, policy, expected_digest| {
                        replay_agentic_corpus_provenance(case_doc, prov, policy, expected_digest)
                            .valid
                    },
                    verify_commitment_signatures: |commitment, policy, expected_digest| {
                        let res = verify_agentic_corpus_allocation_commitment_signatures_value(
                            commitment,
                            policy,
                            expected_digest,
                        );
                        AgenticCorpusAllocationCommitmentSignatureResult {
                            valid: res.valid,
                            principals_distinct: res.principals_distinct,
                        }
                    },
                }),
            );

            let _ = write_json_value(stdout, &result);
            if result.get("valid").and_then(Value::as_bool) != Some(true) {
                return Some(ExitCode::from(4));
            }
            let status = artifact
                .get("result")
                .and_then(|r| r.get("status"))
                .and_then(Value::as_str);
            Some(match status {
                Some("SUPPORTED") => ExitCode::SUCCESS,
                Some("NOT_SUPPORTED") => ExitCode::from(2),
                Some("INSUFFICIENT") => ExitCode::from(3),
                _ => ExitCode::from(4),
            })
        }
        _ => None,
    }
}

pub fn run(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    let mut argv = Vec::new();
    if command != crate::cli::ROOT {
        argv.push(OsString::from(command));
    }
    if let Some(rest) = matches.get_many::<OsString>("args") {
        argv.extend(rest.cloned());
    }

    let resolved = resolve_command(&argv)?;
    if !is_evaluation_command(&resolved) {
        return None;
    }

    let Ok(cwd) = std::env::current_dir() else {
        return None;
    };

    let mut stdin_cache: Option<Vec<u8>> = None;
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    handle_command(
        &resolved,
        &argv,
        &cwd,
        &mut stdin_cache,
        &mut stdout,
        &mut stderr,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn corpus_status_public_and_holdout_return_not_ready_exit_3_without_policy() {
        let mut cache = None;
        let cwd = Path::new(".");

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = handle_command(
            "corpus-status",
            &os_args(&["corpus-status", "nonexistent-corpus"]),
            cwd,
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code, Some(ExitCode::from(3)));
        assert!(err.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out),
            "{\"schemaVersion\":\"1.0.0\",\"status\":\"NOT_READY\",\"failedGates\":[\"PROVENANCE_POLICY_REQUIRED\"],\"counts\":{\"totalCases\":0,\"publicCases\":0,\"holdoutCases\":0,\"distinctSources\":0,\"evaluable\":{\"H1\":0,\"H2\":0,\"H3\":0,\"H4\":0}}}\n"
        );

        let mut out_pub = Vec::new();
        let mut err_pub = Vec::new();
        let code_pub = handle_command(
            "corpus-evaluate-public",
            &os_args(&["corpus-evaluate-public", "nonexistent-corpus"]),
            cwd,
            &mut cache,
            &mut out_pub,
            &mut err_pub,
        );
        assert_eq!(code_pub, Some(ExitCode::from(3)));
        assert_eq!(out_pub, out);

        let mut out_hold = Vec::new();
        let mut err_hold = Vec::new();
        let code_hold = handle_command(
            "corpus-evaluate-holdout",
            &os_args(&["corpus-evaluate-holdout", "nonexistent-corpus"]),
            cwd,
            &mut cache,
            &mut out_hold,
            &mut err_hold,
        );
        assert_eq!(code_hold, Some(ExitCode::from(3)));
        assert!(err_hold.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out_hold),
            "{\"schemaVersion\":\"1.0.0\",\"status\":\"NOT_READY\",\"failedGates\":[\"CORPUS_NOT_READY\"]}\n"
        );
    }

    #[test]
    fn corpus_experiment_replay_missing_flag_and_invalid_contents_match_src_cli() {
        let mut cache = Some(b"{}".to_vec());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = handle_command(
            "corpus-experiment-replay",
            &os_args(&["corpus-experiment-replay", "-"]),
            Path::new("."),
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code, Some(ExitCode::from(4)));
        assert!(out.is_empty());
        assert_eq!(String::from_utf8_lossy(&err), "MISSING_TRUST_POLICY\n");

        assert_eq!(
            parse_evidence_content_map(&json!({})).err(),
            Some("EVIDENCE_CONTENTS_INVALID")
        );
        assert_eq!(
            parse_evidence_content_map(&json!([
                { "digest": "sha256:a", "encoding": "BASE64URL", "content": "aGVsbG8" },
                { "digest": "sha256:a", "encoding": "BASE64URL", "content": "aGVsbG8" }
            ]))
            .err(),
            Some("EVIDENCE_CONTENTS_INVALID")
        );
        let decoded = parse_evidence_content_map(&json!([
            { "digest": "sha256:a", "encoding": "BASE64URL", "content": "aGVsbG8" }
        ]));
        assert!(decoded.is_ok());
        if let Ok(map) = decoded {
            assert_eq!(
                map.get("sha256:a").map(Vec::as_slice),
                Some(b"hello".as_slice())
            );
        }
    }
}
