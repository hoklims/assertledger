use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use assertledger_core::benchmark::{
    create_agentic_benchmark, replay_agentic_benchmark, replay_agentic_benchmark_acquisition,
};
use assertledger_core::contracts::parsers::manifest::parse_versioned_evidence_manifest;
use assertledger_core::contracts::qualification::validate_qualification_expected_domain;
use assertledger_core::corpus::{
    create_agentic_corpus_allocation, replay_agentic_corpus_allocation,
};
use assertledger_core::evidence::replay_evidence_manifest;
use assertledger_core::export::{
    create_evidence_export, create_evidence_provider_manifest, replay_evidence_export,
};
use assertledger_core::profile::{
    create_agentic_profile, create_agentic_profile_v2, replay_agentic_profile,
    replay_agentic_profile_v2,
};
use assertledger_core::qualification::{
    admit_qualification_ci, replay_qualification_receipt, seal_qualification_plan,
};
use clap::ArgMatches;
use serde_json::{Value, json};

use crate::units::brief::{self, Lang};
use crate::units::cli_misc::{
    AGENTIC_BENCHMARK_REQUEST_FIELDS, AGENTIC_CORPUS_ALLOCATION_REQUEST_FIELDS,
    AGENTIC_PROFILE_REQUEST_FIELDS, AGENTIC_PROFILE_V2_REQUEST_FIELDS,
    EVIDENCE_EXPORT_REQUEST_FIELDS, QUALIFICATION_PLAN_FIELDS, format_v8_json_parse_error,
    format_zod_issues_json_object_error, format_zod_pretty_object_error,
};
use crate::units::tty::{self, Style};
use crate::units::usage::USAGE;

/// Matches `MAXIMUM_JSON_INPUT_BYTES` in `src/cli.ts:134`.
const MAXIMUM_JSON_INPUT_BYTES: usize = 16 * 1024 * 1024;

fn is_core_command(name: &str) -> bool {
    matches!(
        name,
        "replay"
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
    )
}

/// Resolves positional arguments and top-level command identically to `src/cli.ts:759-762`.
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

fn positional_arguments(argv: &[OsString], value_flags: &[&str]) -> Vec<String> {
    let mut values = Vec::new();
    let mut index = 0;
    while index < argv.len() {
        let argument = argv[index].to_string_lossy();
        if value_flags.iter().any(|flag| *flag == argument.as_ref()) {
            index += 2;
        } else {
            if !argument.starts_with("--") {
                values.push(argument.into_owned());
            }
            index += 1;
        }
    }
    values
}

fn optional_flag(argv: &[OsString], name: &str) -> Result<Option<String>, String> {
    let Some(index) = argv
        .iter()
        .position(|arg| arg.to_str().is_some_and(|text| text == name))
    else {
        return Ok(None);
    };
    let value = argv.get(index + 1).and_then(|arg| arg.to_str());
    match value {
        Some(v) if !v.starts_with("--") => Ok(Some(v.to_owned())),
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

/// Normalizes integral `f64` JSON numbers so `serde_json::to_string` matches JS `JSON.stringify`
/// (e.g., `3041.0` -> `3041`, `-0.0` -> `0`, while preserving non-integral floats like `1.5`).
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

fn replay_valid_exit_code(value: &Value) -> ExitCode {
    if value.get("valid").and_then(Value::as_bool) == Some(true) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(4)
    }
}

fn profile_exit_code(value: &Value) -> ExitCode {
    match value.get("status").and_then(Value::as_str) {
        Some("QUALIFIED") => ExitCode::SUCCESS,
        Some("NOT_QUALIFIED" | "BUDGET_MISSED") => ExitCode::from(2),
        Some("INSUFFICIENT_TIMING_EVIDENCE") => ExitCode::from(3),
        Some("OBSERVED_BENCHMARK_FAILURE" | "COMPARISON_SCOPE_MISMATCH") => ExitCode::from(4),
        _ => ExitCode::from(5),
    }
}

fn benchmark_exit_code(value: &Value) -> ExitCode {
    let Some(summaries) = value.get("summaries").and_then(Value::as_array) else {
        return ExitCode::from(5);
    };
    let statuses: Vec<Option<&str>> = summaries
        .iter()
        .map(|summary| summary.get("status").and_then(Value::as_str))
        .collect();
    if statuses.iter().all(|status| *status == Some("MEASURED")) {
        ExitCode::SUCCESS
    } else if statuses.contains(&Some("OBSERVED_RUN_FAILURE")) {
        ExitCode::from(2)
    } else if statuses.contains(&Some("INSUFFICIENT_SAMPLES")) {
        ExitCode::from(3)
    } else {
        ExitCode::from(5)
    }
}

fn qualification_decision_exit_code(decision: &str) -> ExitCode {
    match decision {
        "QUALIFIED" => ExitCode::SUCCESS,
        "OPEN" => ExitCode::from(3),
        _ => ExitCode::from(2),
    }
}

fn build_provider_manifest() -> Result<Value, String> {
    let source_revision =
        serde_json::to_value(assertledger_build_info::ASSERTLEDGER_SOURCE_REVISION)
            .map_err(|err| err.to_string())?;
    let identity = json!({
        "version": assertledger_version::ASSERTLEDGER_VERSION,
        "sourceRevision": source_revision,
        "adapters": [
            {
                "kind": "node-test",
                "profileId": "node-test",
                "profileVersion": "1.0.0",
                "official": true,
            },
            {
                "kind": "testforge-command",
                "profileId": null,
                "profileVersion": null,
                "official": false,
            },
        ],
    });
    create_evidence_provider_manifest(&identity).map_err(|err| err.to_string())
}

fn render_replay_human(
    result: &Value,
    manifest_arg: Option<&str>,
    artifact_digest: Option<&str>,
    use_color: bool,
) -> String {
    let style = Style::new(use_color);
    let valid = result.get("valid").and_then(Value::as_bool) == Some(true);
    let verdict = if valid { "VALID" } else { "INVALID" };
    let rail = |key: &str| {
        if result.get(key).and_then(Value::as_bool) == Some(true) {
            "PASS".to_string()
        } else {
            "FAIL".to_string()
        }
    };
    let rows = vec![
        vec!["Schema".to_string(), rail("schemaValid")],
        vec!["Decision digest".to_string(), rail("decisionDigestValid")],
        vec!["Artifact digest".to_string(), rail("artifactDigestValid")],
        vec![
            "Decision semantics".to_string(),
            rail("decisionSemanticsValid"),
        ],
    ];
    let mut lines = vec![
        style.verdict_header("AssertLedger replay", verdict),
        style.table(&["Rail", "Status"], &rows),
    ];
    if let Some(digest) = artifact_digest {
        lines.push(format!("Artifact digest: {digest}"));
    }
    let target = manifest_arg
        .filter(|path| !path.is_empty() && *path != "-")
        .unwrap_or("<manifest.json>");
    lines.push(style.tip(&format!(
        "run 'assertledger view {target} --open' to inspect interactively"
    )));
    format!("{}\n", lines.join("\n"))
}

#[cfg(test)]
fn handle_command(
    command: &str,
    argv: &[OsString],
    cwd: &Path,
    stdin_cache: &mut Option<Vec<u8>>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Option<ExitCode> {
    handle_command_with_tty(
        command,
        argv,
        cwd,
        stdin_cache,
        stdout,
        stderr,
        false,
        false,
    )
}

const QUALIFICATION_PLAN_USAGE: &str = "\
Usage: assertledger qualification-plan [plan.json|-]

Seal an operator-owned qualification obligation inventory with a canonical digest.

Options:
  -h, --help  Show this help message
";

const QUALIFICATION_REPLAY_USAGE: &str = "\
Usage: assertledger qualification-replay [receipt.json|-] [--domain domain.json]

Replay a qualification receipt offline and verify its integrity and optional validity domain.

Options:
  --domain <path>  Explicit validity domain JSON to verify against
  -h, --help       Show this help message
";

const QUALIFICATION_CI_USAGE: &str = "\
Usage: assertledger qualification-ci [receipt.json|-] --observation observation.json

Admit an independently signed CI observation into a qualification receipt.

Options:
  --observation <path>  Signed CI observation JSON file (required)
  -h, --help            Show this help message
";

fn core_subcommand_help_text(command: &str) -> &'static str {
    match command {
        "qualification-plan" => QUALIFICATION_PLAN_USAGE,
        "qualification-replay" => QUALIFICATION_REPLAY_USAGE,
        "qualification-ci" => QUALIFICATION_CI_USAGE,
        _ => USAGE,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_command_with_tty(
    command: &str,
    argv: &[OsString],
    cwd: &Path,
    stdin_cache: &mut Option<Vec<u8>>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    is_tty: bool,
    use_color: bool,
) -> Option<ExitCode> {
    if argv.get(1..).is_some_and(|rest| {
        rest.iter()
            .any(|a| a.as_os_str() == OsStr::new("--help") || a.as_os_str() == OsStr::new("-h"))
    }) {
        let _ = stdout.write_all(core_subcommand_help_text(command).as_bytes());
        return Some(ExitCode::SUCCESS);
    }

    let positional = positional_arguments(argv, &[]);
    let json_flag = argv.iter().any(|a| a.as_os_str() == OsStr::new("--json"));

    match command {
        "provider" => match build_provider_manifest() {
            Ok(manifest) => Some(write_json_value(stdout, &manifest)),
            Err(_) => None,
        },
        "replay" => {
            let brief_flag = argv.iter().any(|a| a.as_os_str() == OsStr::new("--brief"));
            let mut explicit_lang: Option<Lang> = None;
            let mut lang_error = false;
            let mut idx = 1;
            while idx < argv.len() {
                if let Some(text) = argv[idx].to_str() {
                    if text == "--lang" {
                        match argv.get(idx + 1).and_then(|v| v.to_str()) {
                            Some(val) if !val.starts_with('-') => match brief::parse_lang(val) {
                                Ok(l) if explicit_lang.is_none() => {
                                    explicit_lang = Some(l);
                                    idx += 2;
                                    continue;
                                }
                                _ => {
                                    lang_error = true;
                                    break;
                                }
                            },
                            _ => {
                                lang_error = true;
                                break;
                            }
                        }
                    } else if let Some(val) = text.strip_prefix("--lang=") {
                        match brief::parse_lang(val) {
                            Ok(l) if explicit_lang.is_none() => {
                                explicit_lang = Some(l);
                            }
                            _ => {
                                lang_error = true;
                                break;
                            }
                        }
                    }
                }
                idx += 1;
            }
            if lang_error || (brief_flag && json_flag) {
                let _ = stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            }
            let lang = brief::resolve_lang(explicit_lang);
            let replay_pos = positional_arguments(argv, &["--lang"]);
            let manifest_arg = replay_pos.get(1).map(String::as_str);
            let input = match read_json_input(manifest_arg, cwd, stdin_cache, stderr) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            let artifact_digest = input.get("artifactDigest").and_then(Value::as_str);

            if parse_versioned_evidence_manifest(&input).is_err() {
                let result = json!({
                    "valid": false,
                    "schemaValid": false,
                    "decisionDigestValid": false,
                    "artifactDigestValid": false,
                    "decisionSemanticsValid": false,
                });
                if brief_flag {
                    let rendered = brief::render_replay_brief(&input, &result, lang, manifest_arg);
                    let _ = stdout.write_all(rendered.as_bytes());
                } else if !json_flag && is_tty {
                    let rendered =
                        render_replay_human(&result, manifest_arg, artifact_digest, use_color);
                    let _ = stdout.write_all(rendered.as_bytes());
                } else {
                    let _ = write_json_value(stdout, &result);
                }
                return Some(ExitCode::from(4));
            }
            let replayed = replay_evidence_manifest(&input);
            let result = json!({
                "valid": replayed.valid,
                "schemaValid": true,
                "decisionDigestValid": replayed.decision_digest_valid,
                "artifactDigestValid": replayed.artifact_digest_valid,
                "decisionSemanticsValid": replayed.decision_semantics_valid,
            });
            if brief_flag {
                let rendered = brief::render_replay_brief(&input, &result, lang, manifest_arg);
                let _ = stdout.write_all(rendered.as_bytes());
            } else if !json_flag && is_tty {
                let rendered =
                    render_replay_human(&result, manifest_arg, artifact_digest, use_color);
                let _ = stdout.write_all(rendered.as_bytes());
            } else {
                let _ = write_json_value(stdout, &result);
            }
            Some(if replayed.valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(4)
            })
        }
        "export" => {
            let input = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            match create_evidence_export(&input) {
                Ok(out) => Some(write_json_value(stdout, &out)),
                Err(_) => {
                    let message = format_zod_pretty_object_error(
                        "EVIDENCE_EXPORT_REQUEST_INVALID",
                        &input,
                        EVIDENCE_EXPORT_REQUEST_FIELDS,
                    )?;
                    let _ = writeln!(stderr, "{message}");
                    Some(ExitCode::from(4))
                }
            }
        }
        "export-replay" => {
            let input = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            let result = replay_evidence_export(&input);
            let _ = write_json_value(stdout, &result);
            Some(replay_valid_exit_code(&result))
        }
        "qualification-plan" => {
            let rest = argv.get(1..).unwrap_or(&[]);
            let non_json_count = rest
                .iter()
                .filter(|item| item.as_os_str() != OsStr::new("--json"))
                .count();
            let unknown_flag = rest.iter().any(|item| {
                item.to_str()
                    .is_some_and(|text| text.starts_with("--") && text != "--json")
            });
            if non_json_count > 1 || unknown_flag {
                let _ = stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            }
            let input = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            match seal_qualification_plan(&input) {
                Ok(sealed) => match serde_json::to_string(&sealed) {
                    Ok(serialized) => {
                        let _ = writeln!(stdout, "{serialized}");
                        Some(ExitCode::SUCCESS)
                    }
                    Err(_) => None,
                },
                Err(_) => {
                    let message =
                        format_zod_issues_json_object_error(&input, QUALIFICATION_PLAN_FIELDS)?;
                    let _ = writeln!(stderr, "{message}");
                    Some(ExitCode::from(5))
                }
            }
        }
        "qualification-replay" => {
            let domain_path = match optional_flag(argv, "--domain") {
                Ok(path) => path,
                Err(code) => {
                    let _ = writeln!(stderr, "{code}");
                    return Some(ExitCode::from(4));
                }
            };
            let args = positional_arguments(argv, &["--domain"]);
            let unknown_flag = argv.get(1..).unwrap_or(&[]).iter().any(|item| {
                item.to_str().is_some_and(|text| {
                    text.starts_with("--") && text != "--domain" && text != "--json"
                })
            });
            if args.len() > 2 || unknown_flag {
                let _ = stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            }
            let domain = match domain_path {
                None => None,
                Some(path) => {
                    let domain_json = match read_json_input(Some(&path), cwd, stdin_cache, stderr) {
                        InputOutcome::Value(v) => v,
                        InputOutcome::Exit(code) => return Some(code),
                    };
                    match validate_qualification_expected_domain(&domain_json) {
                        Ok(parsed) => Some(parsed),
                        Err(_) => return None,
                    }
                }
            };
            let receipt_json =
                match read_json_input(args.get(1).map(String::as_str), cwd, stdin_cache, stderr) {
                    InputOutcome::Value(v) => v,
                    InputOutcome::Exit(code) => return Some(code),
                };
            let result = replay_qualification_receipt(&receipt_json, domain.as_ref());
            match serde_json::to_string(&result) {
                Ok(serialized) => {
                    let _ = writeln!(stdout, "{serialized}");
                    Some(if result.valid {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(4)
                    })
                }
                Err(_) => None,
            }
        }
        "qualification-ci" => {
            let observation_path = match optional_flag(argv, "--observation") {
                Ok(path) => path,
                Err(code) => {
                    let _ = writeln!(stderr, "{code}");
                    return Some(ExitCode::from(4));
                }
            };
            let args = positional_arguments(argv, &["--observation"]);
            let unknown_flag = argv.get(1..).unwrap_or(&[]).iter().any(|item| {
                item.to_str().is_some_and(|text| {
                    text.starts_with("--") && text != "--observation" && text != "--json"
                })
            });
            let Some(obs_path) = observation_path else {
                let _ = stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            };
            if args.len() > 2 || unknown_flag {
                let _ = stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            }
            let receipt_json =
                match read_json_input(args.get(1).map(String::as_str), cwd, stdin_cache, stderr) {
                    InputOutcome::Value(v) => v,
                    InputOutcome::Exit(code) => return Some(code),
                };
            let obs_json = match read_json_input(Some(&obs_path), cwd, stdin_cache, stderr) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            match admit_qualification_ci(&receipt_json, &obs_json) {
                Ok(result) => match serde_json::to_string(&result) {
                    Ok(serialized) => {
                        let _ = writeln!(stdout, "{serialized}");
                        Some(qualification_decision_exit_code(&result.decision))
                    }
                    Err(_) => None,
                },
                Err(err) if err.to_string() == "QUALIFICATION_SOURCE_RECEIPT_INVALID" => {
                    let _ = writeln!(stderr, "QUALIFICATION_SOURCE_RECEIPT_INVALID");
                    Some(ExitCode::from(5))
                }
                Err(_) => None,
            }
        }
        "profile" => {
            let input = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            match create_agentic_profile(&input) {
                Ok(out) => {
                    let _ = write_json_value(stdout, &out);
                    Some(profile_exit_code(&out))
                }
                Err(_) => {
                    let message = format_zod_pretty_object_error(
                        "AGENTIC_PROFILE_REQUEST_INVALID",
                        &input,
                        AGENTIC_PROFILE_REQUEST_FIELDS,
                    )?;
                    let _ = writeln!(stderr, "{message}");
                    Some(ExitCode::from(4))
                }
            }
        }
        "profile-replay" => {
            let input = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            let result = replay_agentic_profile(&input);
            let _ = write_json_value(stdout, &result);
            Some(replay_valid_exit_code(&result))
        }
        "profile-v2" => {
            let input = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            match create_agentic_profile_v2(&input) {
                Ok(out) => {
                    let _ = write_json_value(stdout, &out);
                    Some(profile_exit_code(&out))
                }
                Err(_) => {
                    let message = format_zod_pretty_object_error(
                        "AGENTIC_PROFILE_V2_REQUEST_INVALID",
                        &input,
                        AGENTIC_PROFILE_V2_REQUEST_FIELDS,
                    )?;
                    let _ = writeln!(stderr, "{message}");
                    Some(ExitCode::from(4))
                }
            }
        }
        "profile-v2-replay" => {
            let input = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            let result = replay_agentic_profile_v2(&input);
            let _ = write_json_value(stdout, &result);
            Some(replay_valid_exit_code(&result))
        }
        "benchmark" => {
            let input = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            match create_agentic_benchmark(&input) {
                Ok(out) => {
                    let _ = write_json_value(stdout, &out);
                    Some(benchmark_exit_code(&out))
                }
                Err(_) => {
                    let message = format_zod_pretty_object_error(
                        "AGENTIC_BENCHMARK_REQUEST_INVALID",
                        &input,
                        AGENTIC_BENCHMARK_REQUEST_FIELDS,
                    )?;
                    let _ = writeln!(stderr, "{message}");
                    Some(ExitCode::from(4))
                }
            }
        }
        "benchmark-replay" => {
            let input = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            let result = replay_agentic_benchmark(&input);
            let _ = write_json_value(stdout, &result);
            Some(replay_valid_exit_code(&result))
        }
        "benchmark-acquire-replay" => {
            let input = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            let result = replay_agentic_benchmark_acquisition(&input);
            let _ = write_json_value(stdout, &result);
            Some(replay_valid_exit_code(&result))
        }
        "corpus-allocate" => {
            let input = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            match create_agentic_corpus_allocation(&input) {
                Ok(out) => Some(write_json_value(stdout, &out)),
                Err(_) => {
                    let message = format_zod_pretty_object_error(
                        "AGENTIC_CORPUS_ALLOCATION_REQUEST_INVALID",
                        &input,
                        AGENTIC_CORPUS_ALLOCATION_REQUEST_FIELDS,
                    )?;
                    let _ = writeln!(stderr, "{message}");
                    Some(ExitCode::from(4))
                }
            }
        }
        "corpus-allocation-replay" => {
            let input = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            let result = replay_agentic_corpus_allocation(&input);
            let _ = write_json_value(stdout, &result);
            Some(replay_valid_exit_code(&result))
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
    if !is_core_command(&resolved) {
        return None;
    }

    let Ok(cwd) = std::env::current_dir() else {
        return None;
    };

    let mut stdin_cache: Option<Vec<u8>> = None;
    let is_tty = tty::stdout_is_terminal();
    let use_color = tty::color_enabled();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    handle_command_with_tty(
        &resolved,
        &argv,
        &cwd,
        &mut stdin_cache,
        &mut stdout,
        &mut stderr,
        is_tty,
        use_color,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn builds_valid_provider_manifest_with_embedded_version_and_build_info() -> Result<(), String> {
        let manifest = build_provider_manifest()?;
        assert_eq!(manifest["schemaVersion"], "1.0.0");
        assert_eq!(manifest["provider"]["name"], "assertledger");
        assert_eq!(
            manifest["provider"]["version"],
            assertledger_version::ASSERTLEDGER_VERSION
        );
        assert!(manifest["manifestDigest"].as_str().is_some());
        Ok(())
    }

    #[test]
    fn replays_invalid_manifest_as_structured_json_exit_4() {
        let mut stdin_cache = Some(b"{}".to_vec());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let cwd = Path::new(".");
        let code = handle_command(
            "replay",
            &os_args(&["replay", "-"]),
            cwd,
            &mut stdin_cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code, Some(ExitCode::from(4)));
        assert!(err.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out),
            "{\"valid\":false,\"schemaValid\":false,\"decisionDigestValid\":false,\"artifactDigestValid\":false,\"decisionSemanticsValid\":false}\n"
        );
    }

    #[test]
    fn rejects_empty_stdin_and_missing_files_with_exact_messages() {
        let mut stdin_cache = Some(b"   \n".to_vec());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = handle_command(
            "replay",
            &os_args(&["replay", "-"]),
            Path::new("."),
            &mut stdin_cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code, Some(ExitCode::from(4)));
        assert!(out.is_empty());
        assert_eq!(String::from_utf8_lossy(&err), "JSON input is required\n");

        let mut none_cache = None;
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let code2 = handle_command(
            "replay",
            &os_args(&["replay", "definitely-missing-assertledger-file.json"]),
            Path::new("."),
            &mut none_cache,
            &mut out2,
            &mut err2,
        );
        assert_eq!(code2, Some(ExitCode::from(5)));
        assert!(out2.is_empty());
        assert!(
            String::from_utf8_lossy(&err2).starts_with("ENOENT: no such file or directory, stat '")
        );
    }

    #[test]
    fn qualification_cli_usage_and_missing_flag_errors_match_src_cli() {
        let mut cache = None;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = handle_command(
            "qualification-ci",
            &os_args(&["qualification-ci", "-"]),
            Path::new("."),
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code, Some(ExitCode::from(64)));
        assert_eq!(err, USAGE.as_bytes());

        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let code2 = handle_command(
            "qualification-replay",
            &os_args(&["qualification-replay", "-", "--domain"]),
            Path::new("."),
            &mut cache,
            &mut out2,
            &mut err2,
        );
        assert_eq!(code2, Some(ExitCode::from(4)));
        assert_eq!(String::from_utf8_lossy(&err2), "MISSING_DOMAIN\n");
    }

    #[test]
    fn normalizes_integral_f64_values_like_js_json_stringify() {
        let mut out = Vec::new();
        let val = json!({ "wall": 3041.0, "negZero": -0.0, "frac": 1.25, "nested": [10.0] });
        assert_eq!(write_json_value(&mut out, &val), ExitCode::SUCCESS);
        assert_eq!(
            String::from_utf8_lossy(&out),
            "{\"wall\":3041,\"negZero\":0,\"frac\":1.25,\"nested\":[10]}\n"
        );
    }

    #[test]
    fn replay_json_flag_is_pure_even_on_colored_tty_and_tty_renders_rails_table() {
        let mut stdin_cache = Some(b"{}".to_vec());
        let mut json_out = Vec::new();
        let mut json_err = Vec::new();
        let code_json = handle_command_with_tty(
            "replay",
            &os_args(&["replay", "-", "--json"]),
            Path::new("."),
            &mut stdin_cache,
            &mut json_out,
            &mut json_err,
            true,
            true,
        );
        assert_eq!(code_json, Some(ExitCode::from(4)));
        assert!(json_err.is_empty());
        let json_text = String::from_utf8_lossy(&json_out);
        assert!(!json_text.contains('\x1b'));
        let parsed: Value = serde_json::from_str(json_text.trim()).expect("pure json");
        assert_eq!(parsed["valid"], false);

        let mut tty_out = Vec::new();
        let mut tty_err = Vec::new();
        let code_tty = handle_command_with_tty(
            "replay",
            &os_args(&["replay", "-"]),
            Path::new("."),
            &mut stdin_cache,
            &mut tty_out,
            &mut tty_err,
            true,
            false,
        );
        assert_eq!(code_tty, Some(ExitCode::from(4)));
        assert!(tty_err.is_empty());
        let tty_text = String::from_utf8_lossy(&tty_out);
        assert!(!tty_text.contains('\x1b'));
        assert!(tty_text.contains("[INVALID]"));
        assert!(tty_text.contains("Decision digest"));
        assert!(tty_text.contains("Tip: run 'assertledger view <manifest.json> --open'"));
    }
}
