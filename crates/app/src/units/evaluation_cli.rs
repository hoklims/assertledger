use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use assertledger_core::corpus::{
    AgenticCorpusAllocationCommitmentSignatureResult, AgenticCorpusExperimentReplayDependencies,
    SubjectEvidenceItem, replay_agentic_corpus_experiment_artifact,
};
use assertledger_evaluation::corpus::{
    CorpusStatusKind, HoldoutEvaluationOutcome, PublicEvaluationOutcome,
    evaluate_agentic_corpus_holdout, evaluate_agentic_corpus_public, inspect_agentic_corpus,
    replay_agentic_corpus_provenance, verify_agentic_corpus_allocation_commitment_signatures_value,
};
use clap::ArgMatches;
use serde_json::{Value, json};

use crate::units::cli_common::{
    InputOutcome, collect_command_argv, positional_arguments_os, read_json_input, required_flag_os,
    resolve_command, resolve_path_like_node, write_json_value,
};

fn is_evaluation_command(name: &str) -> bool {
    matches!(
        name,
        "corpus-experiment-replay"
            | "corpus-status"
            | "corpus-evaluate-public"
            | "corpus-evaluate-holdout"
    )
}

fn required_flag(argv: &[OsString], name: &str) -> Result<String, String> {
    required_flag_os(argv, name)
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

fn write_corpus_outcome(
    val: Result<Value, serde_json::Error>,
    not_ready: bool,
    stdout: &mut impl Write,
) -> ExitCode {
    match val {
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

fn write_invalid_corpus_error(code: &str, stdout: &mut impl Write) -> ExitCode {
    let doc = json!({
        "schemaVersion": "1.0.0",
        "status": "INVALID_CORPUS",
        "reasonCodes": [code],
    });
    let _ = write_json_value(stdout, &doc);
    ExitCode::from(4)
}

fn run_corpus_command(action: CorpusAction, root: &Path, stdout: &mut impl Write) -> ExitCode {
    match action {
        CorpusAction::Status => match inspect_agentic_corpus(root, None) {
            Ok(result) => {
                let not_ready = result.status == CorpusStatusKind::NotReady;
                write_corpus_outcome(serde_json::to_value(&result), not_ready, stdout)
            }
            Err(error) => write_invalid_corpus_error(&error.code, stdout),
        },
        CorpusAction::Public => match evaluate_agentic_corpus_public(root, None) {
            Ok(result) => {
                let not_ready = matches!(result, PublicEvaluationOutcome::NotReady(_));
                write_corpus_outcome(serde_json::to_value(&result), not_ready, stdout)
            }
            Err(error) => write_invalid_corpus_error(&error.code, stdout),
        },
        CorpusAction::Holdout => {
            let result = evaluate_agentic_corpus_holdout(root, None);
            let not_ready = matches!(result, HoldoutEvaluationOutcome::NotReady { .. });
            write_corpus_outcome(serde_json::to_value(&result), not_ready, stdout)
        }
    }
}

struct CorpusExperimentInputs {
    artifact: Value,
    trust_policy: Value,
    allocation_commitment: Value,
    allocation_reveal: Value,
    allocation: Value,
    experiment_plan: Value,
    subject_evidence_val: Value,
    evidence_contents: HashMap<String, Vec<u8>>,
    expected_trust_policy_digest: String,
    expected_allocation_commitment_digest: String,
    expected_experiment_plan_digest: String,
}

fn load_corpus_experiment_inputs<WErr: Write>(
    argv: &[OsString],
    positional: &[String],
    cwd: &Path,
    stdin_cache: &mut Option<Vec<u8>>,
    stderr: &mut WErr,
) -> Result<CorpusExperimentInputs, ExitCode> {
    let read_opt =
        |arg: Option<&str>, cache: &mut Option<Vec<u8>>, err: &mut WErr| match read_json_input(
            arg, cwd, cache, err,
        ) {
            InputOutcome::Value(v) => Ok(v),
            InputOutcome::Exit(code) => Err(code),
        };
    let read_req =
        |flag: &str, cache: &mut Option<Vec<u8>>, err: &mut WErr| match read_required_flag_json(
            argv, flag, cwd, cache, err,
        ) {
            InputOutcome::Value(v) => Ok(v),
            InputOutcome::Exit(code) => Err(code),
        };
    let req_str = |flag: &str, err: &mut WErr| {
        required_flag(argv, flag).map_err(|code| {
            let _ = writeln!(err, "{code}");
            ExitCode::from(4)
        })
    };

    let artifact = read_opt(positional.get(1).map(String::as_str), stdin_cache, stderr)?;
    let trust_policy = read_req("--trust-policy", stdin_cache, stderr)?;
    let allocation_commitment = read_req("--allocation-commitment", stdin_cache, stderr)?;
    let allocation_reveal = read_req("--allocation-reveal", stdin_cache, stderr)?;
    let allocation = read_req("--allocation", stdin_cache, stderr)?;
    let experiment_plan = read_req("--experiment-plan", stdin_cache, stderr)?;
    let subject_evidence_val = read_req("--subject-evidence", stdin_cache, stderr)?;
    if !subject_evidence_val.is_array() {
        let _ = writeln!(stderr, "SUBJECT_EVIDENCE_INVALID");
        return Err(ExitCode::from(4));
    }
    let evidence_contents_val = read_req("--evidence-contents", stdin_cache, stderr)?;
    let evidence_contents = parse_evidence_content_map(&evidence_contents_val).map_err(|code| {
        let _ = writeln!(stderr, "{code}");
        ExitCode::from(4)
    })?;
    let expected_trust_policy_digest = req_str("--trust-policy-digest", stderr)?;
    let expected_allocation_commitment_digest = req_str("--allocation-commitment-digest", stderr)?;
    let expected_experiment_plan_digest = req_str("--experiment-plan-digest", stderr)?;

    Ok(CorpusExperimentInputs {
        artifact,
        trust_policy,
        allocation_commitment,
        allocation_reveal,
        allocation,
        experiment_plan,
        subject_evidence_val,
        evidence_contents,
        expected_trust_policy_digest,
        expected_allocation_commitment_digest,
        expected_experiment_plan_digest,
    })
}

fn handle_corpus_experiment_replay(
    argv: &[OsString],
    positional: &[String],
    cwd: &Path,
    stdin_cache: &mut Option<Vec<u8>>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> ExitCode {
    let inputs = match load_corpus_experiment_inputs(argv, positional, cwd, stdin_cache, stderr) {
        Ok(inputs) => inputs,
        Err(code) => return code,
    };
    let null_val = Value::Null;
    let subject_evidence: Vec<SubjectEvidenceItem<'_>> = inputs
        .subject_evidence_val
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|item| SubjectEvidenceItem {
                    case_document: item.get("caseDocument").unwrap_or(&null_val),
                    provenance: item.get("provenance").unwrap_or(&null_val),
                })
                .collect()
        })
        .unwrap_or_default();

    let request = json!({ "artifact": inputs.artifact });
    let result = replay_agentic_corpus_experiment_artifact(
        &request,
        Some(AgenticCorpusExperimentReplayDependencies {
            expected_trust_policy_digest: &inputs.expected_trust_policy_digest,
            expected_allocation_commitment_digest: &inputs.expected_allocation_commitment_digest,
            expected_experiment_plan_digest: &inputs.expected_experiment_plan_digest,
            trust_policy: &inputs.trust_policy,
            allocation_commitment: &inputs.allocation_commitment,
            allocation_reveal: &inputs.allocation_reveal,
            allocation: &inputs.allocation,
            experiment_plan: &inputs.experiment_plan,
            subject_evidence: &subject_evidence,
            evidence_contents: &inputs.evidence_contents,
            replay_provenance: |case_doc, prov, policy, expected_digest| {
                replay_agentic_corpus_provenance(case_doc, prov, policy, expected_digest).valid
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
        return ExitCode::from(4);
    }
    let status = inputs
        .artifact
        .get("result")
        .and_then(|r| r.get("status"))
        .and_then(Value::as_str);
    match status {
        Some("SUPPORTED") => ExitCode::SUCCESS,
        Some("NOT_SUPPORTED") => ExitCode::from(2),
        Some("INSUFFICIENT") => ExitCode::from(3),
        _ => ExitCode::from(4),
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
    let positional = positional_arguments_os(argv, &[]);

    match command {
        "corpus-status" | "corpus-evaluate-public" | "corpus-evaluate-holdout" => {
            let action = match command {
                "corpus-status" => CorpusAction::Status,
                "corpus-evaluate-public" => CorpusAction::Public,
                _ => CorpusAction::Holdout,
            };
            let root_arg = positional
                .get(1)
                .map(String::as_str)
                .unwrap_or("benchmarks/agentic-profile");
            let root = resolve_path_like_node(cwd, root_arg);
            Some(run_corpus_command(action, &root, stdout))
        }
        "corpus-experiment-replay" => Some(handle_corpus_experiment_replay(
            argv,
            &positional,
            cwd,
            stdin_cache,
            stdout,
            stderr,
        )),
        _ => None,
    }
}

pub(crate) fn run(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    let argv = collect_command_argv(command, matches);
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
