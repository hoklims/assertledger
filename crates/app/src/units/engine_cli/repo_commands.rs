use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use assertledger_engine::demo::run_fixture_demo_with;
use assertledger_engine::engine::{RepositoryAuditOptions, analyze_repository, audit_repository};
use assertledger_engine_runtime::verify::{VerifyCampaignOptions, verify_campaign};
use assertledger_mcp::static_doctor::{INIT_CONFIG_FILE, configured_repository_excludes};
use serde_json::{Value, json};

use super::*;

pub(super) fn handle_setup_command<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
) -> Option<ExitCode> {
    let Some(parsed) = parse_setup_arguments(ctx.argv, ctx.cwd) else {
        let failure = setup_command_failure_value(
            "BLOCKED",
            "SETUP_ARGUMENT_INVALID",
            "Correct the setup arguments and rerun setup.",
            "NOT_REQUIRED",
            None,
            None,
            &[],
        );
        write_setup_report(ctx.stdout, &failure, ctx.has_flag("--json"));
        return Some(ExitCode::from(64));
    };
    let executable = match resolve_assertledger_executable() {
        Ok(exe) => exe,
        Err(expected) => {
            let failure = setup_command_failure_value(
                "BLOCKED",
                "SETUP_BUILD_REQUIRED",
                "Ensure the assertledger executable exists (or set ASSERTLEDGER_BIN), then rerun setup.",
                "NOT_REQUIRED",
                Some(&parsed.client),
                Some(if parsed.write { "write" } else { "dry-run" }),
                &[expected.to_string_lossy().into_owned()],
            );
            if parsed.json {
                write_setup_report(ctx.stdout, &failure, true);
            } else {
                let _ = writeln!(
                    ctx.stderr,
                    "SETUP_BUILD_REQUIRED: assertledger executable not found (check ASSERTLEDGER_BIN)."
                );
            }
            return Some(ExitCode::from(3));
        }
    };
    match setup_repository_cli(&parsed.root, &executable, &parsed.client, parsed.write) {
        Ok(result) => {
            let exit = setup_exit_code(&result.status);
            match serde_json::to_value(&result) {
                Ok(val) => {
                    write_setup_report(ctx.stdout, &val, parsed.json);
                    Some(exit)
                }
                Err(_) => None,
            }
        }
        Err(_) => {
            let failure = setup_command_failure_value(
                "PARTIAL_FAILURE",
                "SETUP_UNEXPECTED_FAILURE",
                "Inspect repository state and managed paths, then rerun setup.",
                "UNKNOWN",
                Some(&parsed.client),
                Some(if parsed.write { "write" } else { "dry-run" }),
                &[parsed.root.to_string_lossy().into_owned()],
            );
            write_setup_report(ctx.stdout, &failure, parsed.json);
            Some(ExitCode::from(5))
        }
    }
}

struct ParsedDemoArgs {
    allow_unsafe: bool,
    json_mode: bool,
    brief_mode: bool,
    explicit_lang: Option<Lang>,
    report_html_arg: Option<String>,
}

fn parse_demo_args(argv: &[String]) -> Option<ParsedDemoArgs> {
    let mut allow_unsafe = false;
    let mut json_mode = false;
    let mut brief_mode = false;
    let mut explicit_lang: Option<Lang> = None;
    let mut report_html_arg: Option<String> = None;
    let mut index = 1;
    while let Some(arg) = argv.get(index).map(String::as_str) {
        match arg {
            "--allow-unsafe-execution" if !allow_unsafe => {
                allow_unsafe = true;
                index += 1;
            }
            "--json" if !json_mode => {
                json_mode = true;
                index += 1;
            }
            "--brief" if !brief_mode => {
                brief_mode = true;
                index += 1;
            }
            "--lang" if explicit_lang.is_none() => {
                let val = argv.get(index + 1).map(String::as_str)?;
                if val.starts_with('-') {
                    return None;
                }
                explicit_lang = Some(brief::parse_lang(val).ok()?);
                index += 2;
            }
            other if other.starts_with("--lang=") && explicit_lang.is_none() => {
                let val = other.strip_prefix("--lang=")?;
                explicit_lang = Some(brief::parse_lang(val).ok()?);
                index += 1;
            }
            "--report-html" if report_html_arg.is_none() => {
                let val = argv.get(index + 1)?;
                if val.starts_with("--") || val.is_empty() {
                    return None;
                }
                report_html_arg = Some(val.clone());
                index += 2;
            }
            _ => return None,
        }
    }
    if brief_mode && json_mode {
        return None;
    }
    Some(ParsedDemoArgs {
        allow_unsafe,
        json_mode,
        brief_mode,
        explicit_lang,
        report_html_arg,
    })
}

pub(super) fn handle_demo_command<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
) -> Option<ExitCode> {
    let Some(parsed) = parse_demo_args(ctx.argv) else {
        if ctx.has_flag("--json") {
            let _ = write_json_value(
                ctx.stdout,
                &json!({
                    "schemaVersion": "1.0.0",
                    "status": "REFUSED",
                    "scope": "SHIPPED_FIXTURE_ONLY",
                    "reasonCodes": ["DEMO_ARGUMENT_INVALID"],
                    "nextActions": ["Remove unsupported or duplicate demo flags, then rerun demo."],
                    "execution": "NOT_STARTED",
                }),
            );
        } else {
            let _ = ctx.stderr.write_all(USAGE.as_bytes());
        }
        return Some(ExitCode::from(64));
    };
    let saved_prefs = prefs::load_user_preferences_for_session(ctx.is_tty);
    let lang = prefs::resolve_lang_with_prefs(parsed.explicit_lang, saved_prefs.lang);
    if !parsed.allow_unsafe {
        if parsed.json_mode {
            let _ = write_json_value(
                ctx.stdout,
                &json!({
                    "schemaVersion": "1.0.0",
                    "status": "REFUSED",
                    "reasonCodes": ["UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED"],
                    "scope": "SHIPPED_FIXTURE_ONLY",
                    "requiredFlag": "--allow-unsafe-execution",
                    "execution": "UNSANDBOXED",
                }),
            );
        } else {
            let _ = writeln!(
                ctx.stderr,
                "Refusing UNSANDBOXED fixture execution without --allow-unsafe-execution."
            );
        }
        return Some(ExitCode::from(4));
    }

    let captured_manifest = Arc::new(Mutex::new(None::<Value>));
    let capture_ref = Arc::clone(&captured_manifest);
    let demo_res = block_on_future(run_fixture_demo_with(None, true, move |req| async move {
        let manifest = verify_campaign(req, &VerifyCampaignOptions::default()).await?;
        if let Ok(mut guard) = capture_ref.lock() {
            *guard = Some(manifest.clone());
        }
        Ok(manifest)
    }))?;
    match demo_res {
        Ok(result) => {
            let manifest_opt = captured_manifest
                .lock()
                .ok()
                .and_then(|guard| guard.clone());
            let mut resolved_report_path: Option<PathBuf> = None;
            if let Some(ref raw_path) = parsed.report_html_arg {
                let Some(ref manifest_val) = manifest_opt else {
                    return Some(emit_engine_error("DEMO_MANIFEST_UNAVAILABLE", ctx.stderr));
                };
                let manifest_json = match serialize_manifest_json(manifest_val) {
                    Ok(text) => text,
                    Err(err) => return Some(emit_engine_error(&err, ctx.stderr)),
                };
                let out_path = resolve_path_like_node(ctx.cwd, raw_path);
                if let Err(err) =
                    crate::units::view_cli::write_proof_explorer_html(&manifest_json, &out_path)
                {
                    return Some(emit_engine_error(&err, ctx.stderr));
                }
                resolved_report_path = Some(out_path);
            }
            if parsed.json_mode {
                match serde_json::to_value(&result) {
                    Ok(val) => {
                        let _ = write_json_value(ctx.stdout, &val);
                    }
                    Err(_) => return None,
                }
            } else if parsed.brief_mode {
                let rendered = brief::render_demo_brief(&result, manifest_opt.as_ref(), lang);
                let _ = ctx.stdout.write_all(rendered.as_bytes());
            } else {
                let rendered = render_demo_human(
                    &result,
                    manifest_opt.as_ref(),
                    ctx.use_color,
                    resolved_report_path.as_deref(),
                );
                let _ = ctx.stdout.write_all(rendered.as_bytes());
            }
            Some(decision_status_exit_code(Some(&result.status)))
        }
        Err(_) => {
            if parsed.json_mode {
                let _ = write_json_value(
                    ctx.stdout,
                    &json!({
                        "schemaVersion": "1.0.0",
                        "status": "ENGINE_ERROR",
                        "scope": "SHIPPED_FIXTURE_ONLY",
                        "reasonCodes": ["DEMO_UNEXPECTED_FAILURE"],
                        "nextActions": ["Inspect the installed package and rerun the shipped fixture demo."],
                        "execution": "UNSANDBOXED",
                    }),
                );
            } else {
                let _ = writeln!(
                    ctx.stderr,
                    "DEMO_UNEXPECTED_FAILURE: inspect the installed package and rerun the shipped fixture demo."
                );
            }
            Some(ExitCode::from(5))
        }
    }
}

pub(super) fn handle_connect_or_disconnect_command<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
    is_disconnect: bool,
) -> Option<ExitCode> {
    let Some(parsed) = parse_client_arguments(ctx.argv, ctx.cwd, is_disconnect) else {
        let _ = ctx.stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    };
    let executable = match resolve_assertledger_executable() {
        Ok(exe) => exe,
        Err(_) => {
            let _ = writeln!(
                ctx.stderr,
                "CONNECT_BUILD_REQUIRED: assertledger executable not found (check ASSERTLEDGER_BIN)."
            );
            return Some(ExitCode::from(3));
        }
    };
    let result = if is_disconnect {
        disconnect_client_cli(&parsed.root, &executable, &parsed.client, parsed.write)
    } else {
        connect_client_cli(&parsed.root, &executable, &parsed.client, parsed.write)
    };
    let result = match result {
        Ok(r) => r,
        Err(err) => return Some(emit_engine_error(&err, ctx.stderr)),
    };
    if !is_disconnect && parsed.client == "mcp" {
        if let Some(art) = result.artifacts.first() {
            let _ = ctx.stdout.write_all(art.content.as_bytes());
        }
        return Some(ExitCode::SUCCESS);
    }
    if result.status == "CONFLICT" {
        let paths: Vec<&str> = result
            .artifacts
            .iter()
            .filter_map(|a| a.path.as_deref())
            .collect();
        let detail = if is_disconnect {
            "includes content AssertLedger does not own byte-for-byte; no files changed."
        } else {
            "includes different operator-owned content; no files changed."
        };
        let _ = writeln!(ctx.stderr, "CONFLICT: {} {detail}", paths.join(", "));
        return Some(ExitCode::from(4));
    }
    for artifact in &result.artifacts {
        let p = artifact.path.as_deref().unwrap_or("");
        let _ = writeln!(ctx.stdout, "{}: {p}", result.status);
        if !is_disconnect && result.status == "EMITTED" {
            let label = artifact.kind.to_ascii_uppercase();
            let _ = writeln!(ctx.stdout, "--- BEGIN ASSERTLEDGER {label} ---");
            let _ = ctx.stdout.write_all(artifact.content.as_bytes());
            if !artifact.content.ends_with('\n') {
                let _ = writeln!(ctx.stdout);
            }
            let _ = writeln!(ctx.stdout, "--- END ASSERTLEDGER {label} ---");
        }
    }
    if result.status == "EMITTED" {
        let note = if is_disconnect {
            "No files changed. Re-run with --write to remove only byte-identical AssertLedger artifacts."
        } else {
            "No files changed. Re-run with --write to install these artifacts."
        };
        let _ = writeln!(ctx.stdout, "{note}");
    }
    Some(ExitCode::SUCCESS)
}

pub(super) fn handle_analyze_command<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
    positional: &[String],
) -> Option<ExitCode> {
    if ctx
        .argv
        .get(1..)
        .unwrap_or(&[])
        .iter()
        .any(|arg| arg.starts_with('-') && arg != "--json")
    {
        let _ = ctx.stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    }
    let root = resolve_path_like_node(ctx.cwd, positional.get(1).map_or(".", String::as_str));
    if !fs::metadata(&root).map(|m| m.is_dir()).unwrap_or(false) {
        return Some(emit_engine_error("INVALID_REPOSITORY_ROOT", ctx.stderr));
    }
    let excludes = configured_repository_excludes(&root);
    let excludes_opt = if excludes.is_empty() {
        None
    } else {
        Some(excludes.as_slice())
    };
    let root_str = root.to_string_lossy().into_owned();
    match block_on_future(analyze_repository(&root_str, excludes_opt))? {
        Ok(result) => Some(write_json_value(ctx.stdout, &result)),
        Err(err) => Some(emit_engine_error(&err, ctx.stderr)),
    }
}

pub(super) fn handle_audit_command<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
) -> Option<ExitCode> {
    let root_argument = ctx
        .argv
        .get(1)
        .filter(|a| !a.starts_with("--"))
        .map_or(".", String::as_str);
    let root = resolve_path_like_node(ctx.cwd, root_argument);
    let explicit_request = match optional_flag_str(
        ctx.argv,
        "--verification-request",
        Some("MISSING_VERIFICATION_REQUEST"),
    ) {
        Ok(v) => v,
        Err(code) => return Some(emit_engine_error(&code, ctx.stderr)),
    };
    let _request: Option<Value> = if let Some(ref req_path) = explicit_request {
        match read_json_input(Some(req_path), ctx.cwd, ctx.stdin_cache, ctx.stderr) {
            InputOutcome::Value(v) => Some(v),
            InputOutcome::Exit(code) => return Some(code),
        }
    } else {
        let default_req = root.join("assertledger.request.json");
        match fs::read_to_string(&default_req) {
            Ok(text) => match serde_json::from_str::<Value>(&text) {
                Ok(v) => Some(v),
                Err(err) => {
                    if let Some(message) = format_v8_json_parse_error(&text) {
                        let _ = writeln!(ctx.stderr, "{message}");
                    } else {
                        let _ = writeln!(ctx.stderr, "{err}");
                    }
                    return Some(ExitCode::from(4));
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(err) => {
                let _ = writeln!(ctx.stderr, "{err}");
                return Some(ExitCode::from(5));
            }
        }
    };
    if !fs::metadata(&root).map(|m| m.is_dir()).unwrap_or(false) {
        return Some(emit_engine_error("INVALID_REPOSITORY_ROOT", ctx.stderr));
    }
    let no_git = ctx.has_flag("--no-git");
    let excludes = configured_repository_excludes(&root);
    let opts = RepositoryAuditOptions {
        no_git,
        excludes: if excludes.is_empty() {
            None
        } else {
            Some(excludes)
        },
    };
    let root_str = root.to_string_lossy().into_owned();
    let raw = match block_on_future(audit_repository(&root_str, &opts))? {
        Ok(v) => v,
        Err(err) => return Some(emit_engine_error(&err, ctx.stderr)),
    };
    let result = reorder_audit_result(raw);
    if ctx.has_flag("--emit-verification-request") {
        return match result.get("verificationRequest") {
            None | Some(Value::Null) => {
                let mut reasons: Vec<String> = result
                    .get("reasonCodes")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                let init_missing = !root.join(INIT_CONFIG_FILE).is_file()
                    && explicit_request.is_none()
                    && !root.join("assertledger.request.json").is_file();
                let reason_code = if init_missing {
                    "INIT_REQUIRED"
                } else {
                    "AUDIT_VERIFICATION_REQUEST_UNAVAILABLE"
                };
                if reasons.is_empty() {
                    reasons.push(reason_code.to_string());
                }
                let next_action = if init_missing {
                    "Run 'assertledger init .' first (or pass --verification-request PATH) so AssertLedger can build a verification request."
                } else {
                    "Run 'assertledger audit .' without --emit-verification-request to inspect the blocking audit diagnostics."
                };
                let err_payload = json!({
                    "schemaVersion": "1.0.0",
                    "status": "ERROR",
                    "reasonCode": reason_code,
                    "auditReasonCodes": reasons,
                    "explanation": "Audit could not emit a verification request for this repository.",
                    "nextAction": next_action,
                });
                if let Ok(line) = serde_json::to_string(&err_payload) {
                    let _ = writeln!(ctx.stderr, "{line}");
                }
                Some(ExitCode::from(3))
            }
            Some(vr) => {
                let _ = write_json_value(ctx.stdout, vr);
                Some(ExitCode::SUCCESS)
            }
        };
    }
    Some(write_json_value(ctx.stdout, &result))
}
