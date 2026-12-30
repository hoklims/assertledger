use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::path::Path;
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
use crate::units::cli_common::{
    InputOutcome, collect_command_argv, optional_flag_os, positional_arguments_os, read_json_input,
    resolve_command, write_json_value,
};
use crate::units::cli_misc::{
    AGENTIC_BENCHMARK_REQUEST_FIELDS, AGENTIC_CORPUS_ALLOCATION_REQUEST_FIELDS,
    AGENTIC_PROFILE_REQUEST_FIELDS, AGENTIC_PROFILE_V2_REQUEST_FIELDS,
    EVIDENCE_EXPORT_REQUEST_FIELDS, QUALIFICATION_PLAN_FIELDS, format_zod_issues_json_object_error,
    format_zod_pretty_object_error,
};
use crate::units::tty::{self, Style};
use crate::units::usage::USAGE;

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
    let mut ctx = CoreExecCtx {
        argv,
        cwd,
        stdin_cache,
        stdout,
        stderr,
        is_tty: false,
        use_color: false,
    };
    handle_command_with_tty(command, &mut ctx)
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

struct CoreExecCtx<'a, WOut, WErr> {
    argv: &'a [OsString],
    cwd: &'a Path,
    stdin_cache: &'a mut Option<Vec<u8>>,
    stdout: &'a mut WOut,
    stderr: &'a mut WErr,
    is_tty: bool,
    use_color: bool,
}

fn parse_replay_lang(argv: &[OsString]) -> Result<Option<Lang>, ()> {
    let mut explicit_lang: Option<Lang> = None;
    let mut idx = 1;
    while let Some(arg) = argv.get(idx) {
        if let Some(text) = arg.to_str() {
            if text == "--lang" {
                let Some(val) = argv.get(idx + 1).and_then(|v| v.to_str()) else {
                    return Err(());
                };
                if val.starts_with('-') || explicit_lang.is_some() {
                    return Err(());
                }
                explicit_lang = Some(brief::parse_lang(val).map_err(|_| ())?);
                idx += 2;
                continue;
            } else if let Some(val) = text.strip_prefix("--lang=") {
                if explicit_lang.is_some() {
                    return Err(());
                }
                explicit_lang = Some(brief::parse_lang(val).map_err(|_| ())?);
            }
        }
        idx += 1;
    }
    Ok(explicit_lang)
}

fn emit_replay_output<WOut: Write, WErr: Write>(
    ctx: &mut CoreExecCtx<'_, WOut, WErr>,
    input: &Value,
    result: &Value,
    manifest_arg: Option<&str>,
    brief_flag: bool,
    json_flag: bool,
    lang: Lang,
) {
    let artifact_digest = input.get("artifactDigest").and_then(Value::as_str);
    if brief_flag {
        let rendered = brief::render_replay_brief(input, result, lang, manifest_arg);
        let _ = ctx.stdout.write_all(rendered.as_bytes());
    } else if !json_flag && ctx.is_tty {
        let rendered = render_replay_human(result, manifest_arg, artifact_digest, ctx.use_color);
        let _ = ctx.stdout.write_all(rendered.as_bytes());
    } else {
        let _ = write_json_value(ctx.stdout, result);
    }
}

fn handle_replay_command<WOut: Write, WErr: Write>(
    ctx: &mut CoreExecCtx<'_, WOut, WErr>,
    json_flag: bool,
) -> Option<ExitCode> {
    let brief_flag = ctx
        .argv
        .iter()
        .any(|a| a.as_os_str() == OsStr::new("--brief"));
    let Ok(explicit_lang) = parse_replay_lang(ctx.argv) else {
        let _ = ctx.stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    };
    if brief_flag && json_flag {
        let _ = ctx.stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    }
    let lang = brief::resolve_lang(explicit_lang);
    let replay_pos = positional_arguments_os(ctx.argv, &["--lang"]);
    let manifest_arg = replay_pos.get(1).map(String::as_str);
    let input = match read_json_input(manifest_arg, ctx.cwd, ctx.stdin_cache, ctx.stderr) {
        InputOutcome::Value(v) => v,
        InputOutcome::Exit(code) => return Some(code),
    };

    if parse_versioned_evidence_manifest(&input).is_err() {
        let result = json!({
            "valid": false,
            "schemaValid": false,
            "decisionDigestValid": false,
            "artifactDigestValid": false,
            "decisionSemanticsValid": false,
        });
        emit_replay_output(
            ctx,
            &input,
            &result,
            manifest_arg,
            brief_flag,
            json_flag,
            lang,
        );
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
    emit_replay_output(
        ctx,
        &input,
        &result,
        manifest_arg,
        brief_flag,
        json_flag,
        lang,
    );
    Some(if replayed.valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(4)
    })
}

fn handle_qualification_plan<WOut: Write, WErr: Write>(
    ctx: &mut CoreExecCtx<'_, WOut, WErr>,
    positional: &[String],
) -> Option<ExitCode> {
    let rest = ctx.argv.get(1..).unwrap_or(&[]);
    let non_json_count = rest
        .iter()
        .filter(|item| item.as_os_str() != OsStr::new("--json"))
        .count();
    let unknown_flag = rest.iter().any(|item| {
        item.to_str()
            .is_some_and(|text| text.starts_with("--") && text != "--json")
    });
    if non_json_count > 1 || unknown_flag {
        let _ = ctx.stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    }
    let input = match read_json_input(
        positional.get(1).map(String::as_str),
        ctx.cwd,
        ctx.stdin_cache,
        ctx.stderr,
    ) {
        InputOutcome::Value(v) => v,
        InputOutcome::Exit(code) => return Some(code),
    };
    match seal_qualification_plan(&input) {
        Ok(sealed) => match serde_json::to_string(&sealed) {
            Ok(serialized) => {
                let _ = writeln!(ctx.stdout, "{serialized}");
                Some(ExitCode::SUCCESS)
            }
            Err(_) => None,
        },
        Err(_) => {
            let message = format_zod_issues_json_object_error(&input, QUALIFICATION_PLAN_FIELDS)?;
            let _ = writeln!(ctx.stderr, "{message}");
            Some(ExitCode::from(5))
        }
    }
}

fn handle_qualification_replay<WOut: Write, WErr: Write>(
    ctx: &mut CoreExecCtx<'_, WOut, WErr>,
) -> Option<ExitCode> {
    let domain_path = match optional_flag_os(ctx.argv, "--domain") {
        Ok(path) => path,
        Err(code) => {
            let _ = writeln!(ctx.stderr, "{code}");
            return Some(ExitCode::from(4));
        }
    };
    let args = positional_arguments_os(ctx.argv, &["--domain"]);
    let unknown_flag = ctx.argv.get(1..).unwrap_or(&[]).iter().any(|item| {
        item.to_str()
            .is_some_and(|text| text.starts_with("--") && text != "--domain" && text != "--json")
    });
    if args.len() > 2 || unknown_flag {
        let _ = ctx.stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    }
    let domain = match domain_path {
        None => None,
        Some(path) => {
            let domain_json =
                match read_json_input(Some(&path), ctx.cwd, ctx.stdin_cache, ctx.stderr) {
                    InputOutcome::Value(v) => v,
                    InputOutcome::Exit(code) => return Some(code),
                };
            match validate_qualification_expected_domain(&domain_json) {
                Ok(parsed) => Some(parsed),
                Err(_) => return None,
            }
        }
    };
    let receipt_json = match read_json_input(
        args.get(1).map(String::as_str),
        ctx.cwd,
        ctx.stdin_cache,
        ctx.stderr,
    ) {
        InputOutcome::Value(v) => v,
        InputOutcome::Exit(code) => return Some(code),
    };
    let result = replay_qualification_receipt(&receipt_json, domain.as_ref());
    match serde_json::to_string(&result) {
        Ok(serialized) => {
            let _ = writeln!(ctx.stdout, "{serialized}");
            Some(if result.valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(4)
            })
        }
        Err(_) => None,
    }
}

fn handle_qualification_ci<WOut: Write, WErr: Write>(
    ctx: &mut CoreExecCtx<'_, WOut, WErr>,
) -> Option<ExitCode> {
    let observation_path = match optional_flag_os(ctx.argv, "--observation") {
        Ok(path) => path,
        Err(code) => {
            let _ = writeln!(ctx.stderr, "{code}");
            return Some(ExitCode::from(4));
        }
    };
    let args = positional_arguments_os(ctx.argv, &["--observation"]);
    let unknown_flag = ctx.argv.get(1..).unwrap_or(&[]).iter().any(|item| {
        item.to_str().is_some_and(|text| {
            text.starts_with("--") && text != "--observation" && text != "--json"
        })
    });
    let Some(obs_path) = observation_path else {
        let _ = ctx.stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    };
    if args.len() > 2 || unknown_flag {
        let _ = ctx.stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    }
    let receipt_json = match read_json_input(
        args.get(1).map(String::as_str),
        ctx.cwd,
        ctx.stdin_cache,
        ctx.stderr,
    ) {
        InputOutcome::Value(v) => v,
        InputOutcome::Exit(code) => return Some(code),
    };
    let obs_json = match read_json_input(Some(&obs_path), ctx.cwd, ctx.stdin_cache, ctx.stderr) {
        InputOutcome::Value(v) => v,
        InputOutcome::Exit(code) => return Some(code),
    };
    match admit_qualification_ci(&receipt_json, &obs_json) {
        Ok(result) => match serde_json::to_string(&result) {
            Ok(serialized) => {
                let _ = writeln!(ctx.stdout, "{serialized}");
                Some(qualification_decision_exit_code(&result.decision))
            }
            Err(_) => None,
        },
        Err(err) if err.to_string() == "QUALIFICATION_SOURCE_RECEIPT_INVALID" => {
            let _ = writeln!(ctx.stderr, "QUALIFICATION_SOURCE_RECEIPT_INVALID");
            Some(ExitCode::from(5))
        }
        Err(_) => None,
    }
}

fn run_json_create_command<WOut: Write, WErr: Write, E>(
    ctx: &mut CoreExecCtx<'_, WOut, WErr>,
    positional: &[String],
    create_fn: fn(&Value) -> Result<Value, E>,
    exit_fn: fn(&Value) -> ExitCode,
    err_code: &str,
    fields: &[crate::units::cli_misc::ZodFieldSpec],
) -> Option<ExitCode> {
    let input = match read_json_input(
        positional.get(1).map(String::as_str),
        ctx.cwd,
        ctx.stdin_cache,
        ctx.stderr,
    ) {
        InputOutcome::Value(v) => v,
        InputOutcome::Exit(code) => return Some(code),
    };
    match create_fn(&input) {
        Ok(out) => {
            let write_code = write_json_value(ctx.stdout, &out);
            let status_code = exit_fn(&out);
            Some(if status_code == ExitCode::SUCCESS {
                write_code
            } else {
                status_code
            })
        }
        Err(_) => {
            let message = format_zod_pretty_object_error(err_code, &input, fields)?;
            let _ = writeln!(ctx.stderr, "{message}");
            Some(ExitCode::from(4))
        }
    }
}

fn run_json_replay_command<WOut: Write, WErr: Write>(
    ctx: &mut CoreExecCtx<'_, WOut, WErr>,
    positional: &[String],
    replay_fn: fn(&Value) -> Value,
) -> Option<ExitCode> {
    let input = match read_json_input(
        positional.get(1).map(String::as_str),
        ctx.cwd,
        ctx.stdin_cache,
        ctx.stderr,
    ) {
        InputOutcome::Value(v) => v,
        InputOutcome::Exit(code) => return Some(code),
    };
    let result = replay_fn(&input);
    let _ = write_json_value(ctx.stdout, &result);
    Some(replay_valid_exit_code(&result))
}

fn always_success(_value: &Value) -> ExitCode {
    ExitCode::SUCCESS
}

fn handle_command_with_tty<WOut: Write, WErr: Write>(
    command: &str,
    ctx: &mut CoreExecCtx<'_, WOut, WErr>,
) -> Option<ExitCode> {
    if ctx.argv.get(1..).is_some_and(|rest| {
        rest.iter()
            .any(|a| a.as_os_str() == OsStr::new("--help") || a.as_os_str() == OsStr::new("-h"))
    }) {
        let _ = ctx
            .stdout
            .write_all(core_subcommand_help_text(command).as_bytes());
        return Some(ExitCode::SUCCESS);
    }

    let positional = positional_arguments_os(ctx.argv, &[]);
    let json_flag = ctx
        .argv
        .iter()
        .any(|a| a.as_os_str() == OsStr::new("--json"));

    match command {
        "provider" => match build_provider_manifest() {
            Ok(manifest) => Some(write_json_value(ctx.stdout, &manifest)),
            Err(_) => None,
        },
        "replay" => handle_replay_command(ctx, json_flag),
        "qualification-plan" => handle_qualification_plan(ctx, &positional),
        "qualification-replay" => handle_qualification_replay(ctx),
        "qualification-ci" => handle_qualification_ci(ctx),
        "export" => run_json_create_command(
            ctx,
            &positional,
            create_evidence_export,
            always_success,
            "EVIDENCE_EXPORT_REQUEST_INVALID",
            EVIDENCE_EXPORT_REQUEST_FIELDS,
        ),
        "export-replay" => run_json_replay_command(ctx, &positional, replay_evidence_export),
        "profile" => run_json_create_command(
            ctx,
            &positional,
            create_agentic_profile,
            profile_exit_code,
            "AGENTIC_PROFILE_REQUEST_INVALID",
            AGENTIC_PROFILE_REQUEST_FIELDS,
        ),
        "profile-replay" => run_json_replay_command(ctx, &positional, replay_agentic_profile),
        "profile-v2" => run_json_create_command(
            ctx,
            &positional,
            create_agentic_profile_v2,
            profile_exit_code,
            "AGENTIC_PROFILE_V2_REQUEST_INVALID",
            AGENTIC_PROFILE_V2_REQUEST_FIELDS,
        ),
        "profile-v2-replay" => run_json_replay_command(ctx, &positional, replay_agentic_profile_v2),
        "benchmark" => run_json_create_command(
            ctx,
            &positional,
            create_agentic_benchmark,
            benchmark_exit_code,
            "AGENTIC_BENCHMARK_REQUEST_INVALID",
            AGENTIC_BENCHMARK_REQUEST_FIELDS,
        ),
        "benchmark-replay" => run_json_replay_command(ctx, &positional, replay_agentic_benchmark),
        "benchmark-acquire-replay" => {
            run_json_replay_command(ctx, &positional, replay_agentic_benchmark_acquisition)
        }
        "corpus-allocate" => run_json_create_command(
            ctx,
            &positional,
            create_agentic_corpus_allocation,
            always_success,
            "AGENTIC_CORPUS_ALLOCATION_REQUEST_INVALID",
            AGENTIC_CORPUS_ALLOCATION_REQUEST_FIELDS,
        ),
        "corpus-allocation-replay" => {
            run_json_replay_command(ctx, &positional, replay_agentic_corpus_allocation)
        }
        _ => None,
    }
}

pub(crate) fn run(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    let argv = collect_command_argv(command, matches);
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
    let mut ctx = CoreExecCtx {
        argv: &argv,
        cwd: &cwd,
        stdin_cache: &mut stdin_cache,
        stdout: &mut stdout,
        stderr: &mut stderr,
        is_tty,
        use_color,
    };
    handle_command_with_tty(&resolved, &mut ctx)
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
        let json_argv = os_args(&["replay", "-", "--json"]);
        let mut json_ctx = CoreExecCtx {
            argv: &json_argv,
            cwd: Path::new("."),
            stdin_cache: &mut stdin_cache,
            stdout: &mut json_out,
            stderr: &mut json_err,
            is_tty: true,
            use_color: true,
        };
        let code_json = handle_command_with_tty("replay", &mut json_ctx);
        assert_eq!(code_json, Some(ExitCode::from(4)));
        assert!(json_err.is_empty());
        let json_text = String::from_utf8_lossy(&json_out);
        assert!(!json_text.contains('\x1b'));
        let parsed: Value = serde_json::from_str(json_text.trim()).expect("pure json");
        assert_eq!(parsed["valid"], false);

        let mut tty_out = Vec::new();
        let mut tty_err = Vec::new();
        let tty_argv = os_args(&["replay", "-"]);
        let mut tty_ctx = CoreExecCtx {
            argv: &tty_argv,
            cwd: Path::new("."),
            stdin_cache: &mut stdin_cache,
            stdout: &mut tty_out,
            stderr: &mut tty_err,
            is_tty: true,
            use_color: false,
        };
        let code_tty = handle_command_with_tty("replay", &mut tty_ctx);
        assert_eq!(code_tty, Some(ExitCode::from(4)));
        assert!(tty_err.is_empty());
        let tty_text = String::from_utf8_lossy(&tty_out);
        assert!(!tty_text.contains('\x1b'));
        assert!(tty_text.contains("[INVALID]"));
        assert!(tty_text.contains("Decision digest"));
        assert!(tty_text.contains("Tip: run 'assertledger view <manifest.json> --open'"));
    }
}
