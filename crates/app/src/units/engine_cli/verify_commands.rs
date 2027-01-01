use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use assertledger_contracts::parsers::agentic::parse_agentic_benchmark_acquisition_request;
use assertledger_contracts::parsers::verification::{
    parse_verification_request, parse_verification_request_v2, parse_verification_request_v3,
    parse_verification_request_v4, parse_verification_request_v5, parse_verification_request_v6,
    parse_verification_request_v7, parse_versioned_witness_import_request,
};
use assertledger_engine::container::{parse_container_runtime_command, parse_container_transport};
use assertledger_engine::git_regression::{
    GitRegressionContainerOptions, GitRegressionOptions, render_git_regression_summary,
};
use assertledger_engine::witness_import::{
    DEFAULT_WITNESS_ENVIRONMENT_ALLOWLIST, WitnessImportIsolation, WitnessImportOptions,
};
use assertledger_engine_runtime::git_regression::{
    GitRegressionExecOptions, qualify_git_regression_v2_with_exec, qualify_git_regression_with_exec,
};
use assertledger_engine_runtime::head_binding::{
    HeadBinding, bind_reference_to_head, declares_reference_commit,
};
use assertledger_engine_runtime::qualification::qualify_orchestration;
use assertledger_engine_runtime::verify::{
    VerifyCampaignOptions, verify_campaign_with_diagnostics,
};
use assertledger_engine_runtime::witness_import::import_witness;
use serde_json::{Value, json};

use super::*;

struct CheckContainerResolution {
    image: Option<String>,
    runtime: Option<String>,
    transport: Option<String>,
}

struct CheckDisplayMode {
    allow_unsafe: bool,
    json_mode: bool,
    brief_mode: bool,
    lang: Lang,
}

fn resolve_check_container_settings(
    parsed: &ParsedCheckArgs,
    allow_unsafe: bool,
    env_image: Option<String>,
    env_runtime: Option<String>,
    env_transport: Option<String>,
) -> Result<CheckContainerResolution, &'static str> {
    let has_container_override =
        parsed.container_runtime.is_some() || parsed.container_transport.is_some();
    if allow_unsafe && (parsed.container_image.is_some() || has_container_override) {
        return Err("ISOLATION_MODE_CONFLICT");
    }
    let image = parsed
        .container_image
        .clone()
        .or(if !allow_unsafe { env_image } else { None });
    if image.is_none() && has_container_override {
        return Err("ISOLATION_MODE_CONFLICT");
    }
    let runtime = image
        .as_ref()
        .and_then(|_| parsed.container_runtime.clone().or(env_runtime));
    let transport = image
        .as_ref()
        .and_then(|_| parsed.container_transport.clone().or(env_transport));
    Ok(CheckContainerResolution {
        image,
        runtime,
        transport,
    })
}

fn render_check_dry_run_plan<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
    parsed: &ParsedCheckArgs,
    container: &CheckContainerResolution,
    mode: CheckDisplayMode,
) -> Option<ExitCode> {
    if let Some(raw) = container.runtime.as_deref()
        && let Err(code) = parse_container_runtime_command(&Value::String(raw.to_string()))
    {
        return Some(emit_check_error(
            &code,
            mode.json_mode,
            ctx.stdout,
            ctx.stderr,
        ));
    }
    if let Some(raw) = container.transport.as_deref()
        && let Err(code) = parse_container_transport(&Value::String(raw.to_string()))
    {
        return Some(emit_check_error(
            &code,
            mode.json_mode,
            ctx.stdout,
            ctx.stderr,
        ));
    }
    let effective_after = parsed.after.as_deref().unwrap_or("HEAD");
    let execution_mode = if container.image.is_some() {
        "container"
    } else if mode.allow_unsafe {
        "trusted-local"
    } else {
        "not-authorized"
    };
    let mut plan = json!({
        "schemaVersion": "1.0.0",
        "status": "DRY_RUN",
        "mode": "dry-run",
        "proofMode": parsed.proof_mode.as_str(),
        "requiredAttempts": parsed.proof_mode.required_attempts(),
        "changed": parsed.changed,
        "repository": parsed.repository,
        "adapter": parsed.adapter,
        "before": parsed.before,
        "after": effective_after,
        "neutral": parsed.neutral,
        "neutralReason": parsed.neutral_reason,
        "neutralAutoSelected": parsed.neutral_auto_selected,
        "test": parsed.test,
        "tests": std::iter::once(&parsed.test).chain(parsed.extra_tests.iter()).collect::<Vec<_>>(),
        "testAutoSelected": parsed.test_auto_selected,
        "baseTests": parsed.base_tests,
        "out": parsed.out,
        "overwrite": parsed.overwrite,
        "executionMode": execution_mode,
    });
    if let Some(ref base_source) = parsed.base_source
        && let Some(obj) = plan.as_object_mut()
    {
        obj.insert(
            "baseResolvedFrom".to_string(),
            Value::String(base_source.clone()),
        );
    }
    if parsed.proof_mode.is_dev()
        && let Some(obj) = plan.as_object_mut()
    {
        obj.insert(
            "modeWarning".to_string(),
            Value::String(brief::DEV_MODE_MANIFEST_LABEL.to_string()),
        );
    }
    if let Some(total) = parsed.auto_base_tests_total
        && let Some(obj) = plan.as_object_mut()
    {
        obj.insert(
            "baseTestSelectionNote".to_string(),
            Value::String(format!(
                "Auto-selected {} nearest base test(s) out of {} configured; pass --base-test PATH to override.",
                parsed.base_tests.len(),
                total
            )),
        );
    }
    if let Some(image) = container.image.as_deref()
        && let Some(obj) = plan.as_object_mut()
    {
        obj.insert(
            "containerImage".to_string(),
            Value::String(image.to_string()),
        );
    }
    if let Some(ms) = parsed.timeout_ms
        && let Some(obj) = plan.as_object_mut()
    {
        obj.insert("timeoutMs".to_string(), json!(ms));
    }
    if mode.json_mode {
        let _ = write_json_value(ctx.stdout, &plan);
    } else if mode.brief_mode {
        let rendered = brief::render_check_dry_run_brief(&plan, mode.lang);
        let _ = ctx.stdout.write_all(rendered.as_bytes());
    } else {
        let mut display_plan = plan.clone();
        if let Some(obj) = display_plan.as_object_mut() {
            obj.insert("test".to_string(), json!(brief::check_test_display(&plan)));
        }
        let rendered = render_check_dry_run_human(&display_plan, ctx.use_color);
        let _ = ctx.stdout.write_all(rendered.as_bytes());
    }
    Some(ExitCode::SUCCESS)
}

fn emit_check_result<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
    result: &Value,
    options: &GitRegressionOptions,
    brief_mode: bool,
    lang: Lang,
) -> Option<ExitCode> {
    if ctx.has_flag("--json") {
        let _ = write_json_value(ctx.stdout, result);
    } else if brief_mode {
        let manifest_path = format!(
            "{}/manifest.json",
            options.out.trim_end_matches(['/', '\\'])
        );
        let next = match lang {
            Lang::Fr => {
                format!("Action : inspectez avec 'assertledger view {manifest_path} --open'.")
            }
            Lang::En => {
                format!("Next: inspect with 'assertledger view {manifest_path} --open'.")
            }
        };
        let rendered = brief::render_manifest_brief(result, lang, Some(&next));
        let _ = ctx.stdout.write_all(rendered.as_bytes());
    } else {
        match render_git_regression_summary(result, options) {
            Ok(summary) => {
                let style = Style::new(ctx.use_color);
                let verdict = result
                    .get("decision")
                    .and_then(|d| d.get("status"))
                    .and_then(Value::as_str)
                    .unwrap_or("UNKNOWN");
                let _ = writeln!(
                    ctx.stdout,
                    "{}",
                    style.verdict_header("AssertLedger check", verdict)
                );
                let _ = ctx.stdout.write_all(summary.as_bytes());
                let manifest_path = format!(
                    "{}/manifest.json",
                    options.out.trim_end_matches(['/', '\\'])
                );
                let _ = writeln!(
                    ctx.stdout,
                    "{}",
                    style.tip(&format!(
                        "run 'assertledger view {manifest_path} --open' to inspect interactively"
                    ))
                );
            }
            Err(err) => return Some(emit_engine_error(&err, ctx.stderr)),
        }
    }
    Some(decision_exit_code(result))
}

pub(super) fn handle_check_command<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
) -> Option<ExitCode> {
    let Ok((brief_mode, lang)) = extract_brief_and_lang(ctx.argv) else {
        let _ = ctx.stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    };
    let allow_unsafe = ctx.has_flag("--allow-unsafe-execution");
    let dry_run = ctx.has_flag("--dry-run");
    let json_mode = ctx.has_flag("--json");
    let env_container_image = operator_env_opt("ASSERTLEDGER_CONTAINER_IMAGE");
    let env_container_runtime = operator_env_opt("ASSERTLEDGER_CONTAINER_RUNTIME");
    let env_container_transport = operator_env_opt("ASSERTLEDGER_CONTAINER_TRANSPORT");
    if !dry_run
        && !allow_unsafe
        && !ctx.has_flag("--container-image")
        && env_container_image.is_none()
    {
        if json_mode {
            return Some(emit_check_error(
                "GIT_REGRESSION_UNSAFE_EXECUTION_NOT_ALLOWED",
                true,
                ctx.stdout,
                ctx.stderr,
            ));
        }
        let _ = ctx.stderr.write_all(
            b"Refusing trusted-local execution without --allow-unsafe-execution.\n\
Pass --container-image NAME@sha256:DIGEST (or set ASSERTLEDGER_CONTAINER_IMAGE) to qualify inside an isolated container,\n\
run 'assertledger doctor --container' to check container readiness,\n\
or authorize UNSANDBOXED trusted-local execution with --allow-unsafe-execution only for reviewed code.\n",
        );
        return Some(ExitCode::from(4));
    }
    let parsed = match parse_check_arguments(ctx.argv, ctx.cwd) {
        Ok(p) => p,
        Err(code) => return Some(emit_check_error(&code, json_mode, ctx.stdout, ctx.stderr)),
    };
    let container = match resolve_check_container_settings(
        &parsed,
        allow_unsafe,
        env_container_image,
        env_container_runtime,
        env_container_transport,
    ) {
        Ok(c) => c,
        Err(code) => return Some(emit_check_error(code, json_mode, ctx.stdout, ctx.stderr)),
    };

    if parsed.dry_run {
        return render_check_dry_run_plan(
            ctx,
            &parsed,
            &container,
            CheckDisplayMode {
                allow_unsafe,
                json_mode,
                brief_mode,
                lang,
            },
        );
    }

    let container_opts = if let Some(ref image) = container.image {
        let runtime_command = match &container.runtime {
            None => None,
            Some(raw) => match parse_container_runtime_command(&Value::String(raw.clone())) {
                Ok(cmd) => Some(cmd),
                Err(code) => {
                    return Some(emit_check_error(&code, json_mode, ctx.stdout, ctx.stderr));
                }
            },
        };
        let transport = match &container.transport {
            None => None,
            Some(raw) => match parse_container_transport(&Value::String(raw.clone())) {
                Ok(t) => Some(t),
                Err(code) => {
                    return Some(emit_check_error(&code, json_mode, ctx.stdout, ctx.stderr));
                }
            },
        };
        Some(GitRegressionContainerOptions {
            image: image.clone(),
            runtime_command,
            transport,
        })
    } else {
        None
    };

    let options = GitRegressionOptions {
        repository: parsed.repository,
        before: parsed.before,
        after: parsed.after,
        neutral: parsed.neutral,
        neutral_reason: parsed.neutral_reason,
        test: parsed.test,
        base_tests: parsed.base_tests,
        out: parsed.out,
        allow_unsafe_execution: if container_opts.is_some() {
            false
        } else {
            allow_unsafe
        },
        container: container_opts,
    };
    let exec_opts = GitRegressionExecOptions {
        extra_tests: parsed.extra_tests,
        overwrite: parsed.overwrite,
        sync_last_manifest: true,
        timeout_ms: parsed.timeout_ms,
        required_attempts: Some(parsed.proof_mode.required_attempts()),
        project_neutral_onto_after: parsed.neutral_auto_selected,
    };
    let run_res = if options.container.is_some() {
        block_on_future(qualify_git_regression_v2_with_exec(&options, exec_opts))?
    } else {
        block_on_future(qualify_git_regression_with_exec(&options, exec_opts))?
    };
    let result = match run_res {
        Ok(v) => v,
        Err(err) => return Some(emit_check_error(&err, json_mode, ctx.stdout, ctx.stderr)),
    };
    emit_check_result(ctx, &result, &options, brief_mode, lang)
}

fn parse_import_witness_positional(argv: &[String]) -> Option<Option<String>> {
    let value_flags = [
        "--out",
        "--container-image",
        "--container-runtime",
        "--container-transport",
        "--env",
    ];
    let boolean_flags = [
        "--allow-unsafe-execution",
        "--allow-windows-native-execution",
        "--json",
    ];
    let mut input_arg: Option<String> = None;
    let mut index = 1;
    while let Some(argument) = argv.get(index).map(String::as_str) {
        if value_flags.contains(&argument) {
            let value = argv.get(index + 1).map(String::as_str);
            if value.is_none() || value.is_some_and(|v| v.starts_with("--")) {
                return None;
            }
            index += 2;
        } else if !boolean_flags.contains(&argument) {
            if argument.starts_with("--") || input_arg.is_some() {
                return None;
            }
            input_arg = Some(argument.to_string());
            index += 1;
        } else {
            index += 1;
        }
    }
    Some(input_arg)
}

pub(super) fn handle_import_witness_command<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
) -> Option<ExitCode> {
    let Some(input_arg) = parse_import_witness_positional(ctx.argv) else {
        let _ = ctx.stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    };
    let out = match optional_flag_str(ctx.argv, "--out", None) {
        Ok(Some(v)) => v,
        Ok(None) => {
            let _ = ctx.stderr.write_all(USAGE.as_bytes());
            return Some(ExitCode::from(64));
        }
        Err(code) => return Some(emit_engine_error(&code, ctx.stderr)),
    };
    let allow_unsafe = ctx.has_flag("--allow-unsafe-execution");
    let allow_windows_native = ctx.has_flag("--allow-windows-native-execution");
    let container_image = match optional_flag_str(ctx.argv, "--container-image", None) {
        Ok(v) => v,
        Err(code) => return Some(emit_engine_error(&code, ctx.stderr)),
    };
    let container_runtime = match optional_flag_str(ctx.argv, "--container-runtime", None) {
        Ok(v) => v,
        Err(code) => return Some(emit_engine_error(&code, ctx.stderr)),
    };
    let container_transport = match optional_flag_str(ctx.argv, "--container-transport", None) {
        Ok(v) => v,
        Err(code) => return Some(emit_engine_error(&code, ctx.stderr)),
    };
    let environment = repeated_flag_values(ctx.argv, "--env");
    let selected_count = usize::from(allow_unsafe)
        + usize::from(allow_windows_native)
        + usize::from(container_image.is_some());
    if selected_count > 1
        || (container_image.is_none()
            && (container_runtime.is_some() || container_transport.is_some()))
        || (container_image.is_some() && !environment.is_empty())
    {
        return Some(emit_engine_error("ISOLATION_MODE_CONFLICT", ctx.stderr));
    }
    if selected_count == 0 {
        let _ = ctx.stderr.write_all(
            concat!(
                "Refusing to replay a witness without an authorized backend: pass --container-image, ",
                "--allow-unsafe-execution or --allow-windows-native-execution.\n",
            )
            .as_bytes(),
        );
        return Some(ExitCode::from(4));
    }
    let witness = match read_json_input(input_arg.as_deref(), ctx.cwd, ctx.stdin_cache, ctx.stderr)
    {
        InputOutcome::Value(v) => v,
        InputOutcome::Exit(code) => return Some(code),
    };
    if let Err(err) = parse_versioned_witness_import_request(&witness) {
        match err.detail {
            None => {
                let _ = writeln!(ctx.stderr, "{}", err.code);
            }
            Some(detail) => {
                let _ = writeln!(ctx.stderr, "{}: {detail}", err.code);
            }
        }
        return Some(ExitCode::from(4));
    }
    let env_allowlist = if environment.is_empty() {
        DEFAULT_WITNESS_ENVIRONMENT_ALLOWLIST
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        environment
    };
    let isolation = if let Some(image) = container_image {
        let runtime_command = match container_runtime {
            None => None,
            Some(raw) => match parse_container_runtime_command(&Value::String(raw)) {
                Ok(cmd) => Some(cmd),
                Err(code) => return Some(emit_engine_error(&code, ctx.stderr)),
            },
        };
        let transport = match container_transport {
            None => None,
            Some(raw) => match parse_container_transport(&Value::String(raw)) {
                Ok(t) => Some(t),
                Err(code) => return Some(emit_engine_error(&code, ctx.stderr)),
            },
        };
        WitnessImportIsolation::Container {
            image,
            runtime_command,
            transport,
        }
    } else if allow_windows_native {
        WitnessImportIsolation::WindowsNative {
            environment_allowlist: env_allowlist,
        }
    } else {
        WitnessImportIsolation::TrustedLocal {
            environment_allowlist: env_allowlist,
        }
    };
    let out_resolved = resolve_path_like_node(ctx.cwd, &out);
    let options = WitnessImportOptions {
        out: out_resolved.to_string_lossy().into_owned(),
        isolation,
    };
    let result = match block_on_future(import_witness(&witness, &options))? {
        Ok(v) => v,
        Err(err) => return Some(emit_engine_error(&err, ctx.stderr)),
    };
    if ctx.has_flag("--json") {
        let _ = write_json_value(ctx.stdout, &result);
    } else {
        match fs::read_to_string(out_resolved.join("summary.md")) {
            Ok(summary) => {
                let _ = ctx.stdout.write_all(summary.as_bytes());
            }
            Err(e) => return Some(emit_engine_error(&e.to_string(), ctx.stderr)),
        }
    }
    Some(decision_exit_code(&result))
}

fn validate_and_authorize_verify_request<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
    request: &Value,
) -> Result<(Value, VerifyCampaignOptions), ExitCode> {
    let allow_unsafe = ctx.has_flag("--allow-unsafe-execution");
    let allow_windows_native = ctx.has_flag("--allow-windows-native-execution");
    let runtime_arg = optional_flag_str(ctx.argv, "--container-runtime", None)
        .map_err(|code| emit_engine_error(&code, ctx.stderr))?;
    let transport_arg = optional_flag_str(ctx.argv, "--container-transport", None)
        .map_err(|code| emit_engine_error(&code, ctx.stderr))?;
    let isolation_kind = request
        .as_object()
        .and_then(|o| o.get("isolation"))
        .and_then(Value::as_object)
        .and_then(|iso| iso.get("kind"))
        .and_then(Value::as_str);
    let container_request = isolation_kind == Some("container");
    let windows_native_request = isolation_kind == Some("windows-native");

    if (container_request && (allow_unsafe || allow_windows_native))
        || (windows_native_request
            && (allow_unsafe || runtime_arg.is_some() || transport_arg.is_some()))
        || (!container_request
            && !windows_native_request
            && (allow_windows_native || runtime_arg.is_some() || transport_arg.is_some()))
    {
        return Err(emit_engine_error("ISOLATION_MODE_CONFLICT", ctx.stderr));
    }
    if windows_native_request && !allow_windows_native {
        let _ = writeln!(
            ctx.stderr,
            "Refusing WINDOWS_NATIVE_UNSANDBOXED execution without --allow-windows-native-execution."
        );
        return Err(ExitCode::from(4));
    }
    if !container_request && !windows_native_request && !allow_unsafe {
        let _ = writeln!(
            ctx.stderr,
            "Refusing trusted-local execution without --allow-unsafe-execution."
        );
        return Err(ExitCode::from(4));
    }

    let effective_runtime_arg = if container_request {
        runtime_arg.or_else(|| operator_env_opt("ASSERTLEDGER_CONTAINER_RUNTIME"))
    } else {
        runtime_arg
    };
    let effective_transport_arg = if container_request {
        transport_arg.or_else(|| operator_env_opt("ASSERTLEDGER_CONTAINER_TRANSPORT"))
    } else {
        transport_arg
    };
    let container_runtime_command = match effective_runtime_arg {
        None => None,
        Some(raw) => Some(
            parse_container_runtime_command(&Value::String(raw))
                .map_err(|code| emit_engine_error(&code, ctx.stderr))?,
        ),
    };
    let container_transport = match effective_transport_arg {
        None => None,
        Some(raw) => Some(
            parse_container_transport(&Value::String(raw))
                .map_err(|code| emit_engine_error(&code, ctx.stderr))?,
        ),
    };

    let authorized = if container_request {
        request.clone()
    } else {
        authorize_trusted_local(request)
    };
    let schema_version = request.get("schemaVersion").and_then(Value::as_str);
    let validation_err = match schema_version {
        Some("7.0.0") => parse_verification_request_v7(&authorized).err(),
        Some("6.0.0") => parse_verification_request_v6(&authorized).err(),
        Some("5.0.0") => parse_verification_request_v5(&authorized).err(),
        Some("4.0.0") => parse_verification_request_v4(&authorized).err(),
        Some("3.0.0") => parse_verification_request_v3(&authorized).err(),
        Some("2.0.0") => parse_verification_request_v2(&authorized).err(),
        _ if container_request => parse_verification_request_v2(&authorized).err(),
        _ => parse_verification_request(&authorized).err(),
    };
    if let Some(err) = validation_err {
        match err.detail {
            None => {
                let _ = writeln!(ctx.stderr, "{}", err.code);
            }
            Some(detail) => {
                let _ = writeln!(ctx.stderr, "{}: {detail}", err.code);
            }
        }
        return Err(ExitCode::from(4));
    }

    Ok((
        authorized,
        VerifyCampaignOptions {
            container_runtime_command,
            container_transport,
            vitest_dependency_root: None,
        },
    ))
}

pub(super) fn handle_verify_command<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
) -> Option<ExitCode> {
    let Ok((brief_mode, lang)) = extract_brief_and_lang(ctx.argv) else {
        let _ = ctx.stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    };
    let verify_pos = positional_arguments_str(
        ctx.argv,
        &[
            "--out",
            "--container-runtime",
            "--container-transport",
            "--report-html",
            "--lang",
        ],
    );
    let out_manifest_arg = match optional_flag_eq(ctx.argv, "--out", None) {
        Ok(v) => v,
        Err(code) => return Some(emit_engine_error(&code, ctx.stderr)),
    };
    let report_html_arg = match optional_flag_str(ctx.argv, "--report-html", None) {
        Ok(v) => v,
        Err(code) => return Some(emit_engine_error(&code, ctx.stderr)),
    };
    let request = match read_json_input(
        verify_pos.get(1).map(String::as_str),
        ctx.cwd,
        ctx.stdin_cache,
        ctx.stderr,
    ) {
        InputOutcome::Value(v) => v,
        InputOutcome::Exit(code) => return Some(code),
    };
    let (authorized, runtime_options) = match validate_and_authorize_verify_request(ctx, &request) {
        Ok(pair) => pair,
        Err(code) => return Some(code),
    };

    let gate_root = out_manifest_arg
        .as_deref()
        .and_then(|raw_out| gate_manifest_root(&resolve_path_like_node(ctx.cwd, raw_out)));
    let binding = match gate_root.as_deref() {
        Some(root) => block_on_future(bind_reference_to_head(root, ctx.cwd, &authorized))?,
        None => HeadBinding::NoCommit,
    };
    let (authorized, _export) = match binding {
        HeadBinding::Bound { request, export } => {
            let _ = writeln!(
                ctx.stderr,
                "{}",
                brief::render_bound_proof_note(&export.commit, lang)
            );
            (request, Some(export))
        }
        HeadBinding::Unbound { .. } if declares_reference_commit(&authorized) => {
            return Some(emit_engine_error(
                "VERIFY_DECLARED_COMMIT_UNVERIFIED",
                ctx.stderr,
            ));
        }
        HeadBinding::Unbound { reason } => {
            let _ = writeln!(
                ctx.stderr,
                "{}",
                brief::render_unbound_proof_note(&reason, lang)
            );
            (authorized, None)
        }
        HeadBinding::NoCommit => (authorized, None),
    };

    let (result, infra_diagnostics) = match block_on_future(verify_campaign_with_diagnostics(
        authorized,
        &runtime_options,
    ))? {
        Ok(v) => v,
        Err(err) => return Some(emit_engine_error(&err, ctx.stderr)),
    };
    if !infra_diagnostics.is_empty() {
        let mut seen: HashSet<String> = HashSet::new();
        for diag in infra_diagnostics
            .iter()
            .filter(|d| seen.insert((*d).clone()))
            .take(6)
        {
            let _ = writeln!(ctx.stderr, "[INFRA_ERROR diagnostic] {diag}");
        }
    }
    if let Some(ref raw_out) = out_manifest_arg {
        let manifest_json = match serde_json::to_string_pretty(&result) {
            Ok(text) => format!("{text}\n"),
            Err(err) => return Some(emit_engine_error(&err.to_string(), ctx.stderr)),
        };
        let out_path = resolve_path_like_node(ctx.cwd, raw_out);
        if let Err(err) = write_utf8_no_bom_refusing_symlinks(&out_path, &manifest_json) {
            return Some(emit_engine_error(&err, ctx.stderr));
        }
    }
    let mut resolved_report_path: Option<PathBuf> = None;
    if let Some(ref raw_path) = report_html_arg {
        let manifest_json = match serialize_manifest_json(&result) {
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
    if brief_mode {
        let rendered = brief::render_manifest_brief(&result, lang, None);
        let _ = ctx.stdout.write_all(rendered.as_bytes());
    } else if ctx.has_flag("--json") || !ctx.is_tty {
        let _ = write_json_value(ctx.stdout, &result);
    } else {
        let rendered = render_verify_human(&result, ctx.use_color, resolved_report_path.as_deref());
        let _ = ctx.stdout.write_all(rendered.as_bytes());
    }
    Some(decision_exit_code(&result))
}

pub(super) fn handle_qualify_command<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
    positional: &[String],
) -> Option<ExitCode> {
    let unknown_flag = ctx.argv.get(1..).unwrap_or(&[]).iter().any(|item| {
        item.starts_with("--") && item != "--allow-unsafe-execution" && item != "--json"
    });
    if unknown_flag || positional.len() > 2 {
        let _ = ctx.stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    }
    if !ctx.has_flag("--allow-unsafe-execution") {
        let _ = writeln!(
            ctx.stderr,
            "Refusing UNSANDBOXED qualification without --allow-unsafe-execution."
        );
        return Some(ExitCode::from(4));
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
    if assertledger_engine::qualification::validate_qualification_execution_request(&input).is_err()
    {
        if let Some(message) =
            format_zod_issues_json_object_error(&input, QUALIFICATION_EXECUTION_REQUEST_FIELDS)
        {
            let _ = writeln!(ctx.stderr, "{message}");
        } else {
            let _ = writeln!(ctx.stderr, "QUALIFICATION_EXECUTION_REQUEST_INVALID");
        }
        return Some(ExitCode::from(5));
    }
    let result = match block_on_future(qualify_orchestration(
        input,
        Some(json!({ "allowUnsafeExecution": true })),
    ))? {
        Ok(v) => v,
        Err(err) => return Some(emit_engine_error(&err, ctx.stderr)),
    };
    let _ = write_json_value(ctx.stdout, &result);
    let decision = result.get("decision").and_then(Value::as_str);
    Some(match decision {
        Some("QUALIFIED") => ExitCode::SUCCESS,
        Some("OPEN") => ExitCode::from(3),
        _ => ExitCode::from(2),
    })
}

pub(super) fn handle_benchmark_acquire_command<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
    positional: &[String],
) -> Option<ExitCode> {
    let request = match read_json_input(
        positional.get(1).map(String::as_str),
        ctx.cwd,
        ctx.stdin_cache,
        ctx.stderr,
    ) {
        InputOutcome::Value(v) => v,
        InputOutcome::Exit(code) => return Some(code),
    };
    if !ctx.has_flag("--allow-unsafe-execution") {
        let _ = writeln!(
            ctx.stderr,
            "Refusing trusted-local execution without --allow-unsafe-execution."
        );
        return Some(ExitCode::from(4));
    }
    if parse_agentic_benchmark_acquisition_request(&request).is_err() {
        if let Some(message) = format_zod_pretty_object_error(
            "AGENTIC_BENCHMARK_ACQUISITION_REQUEST_INVALID",
            &request,
            AGENTIC_BENCHMARK_ACQUISITION_REQUEST_FIELDS,
        ) {
            let _ = writeln!(ctx.stderr, "{message}");
        } else {
            let _ = writeln!(ctx.stderr, "AGENTIC_BENCHMARK_ACQUISITION_REQUEST_INVALID");
        }
        return Some(ExitCode::from(4));
    }
    let adapter_kind = request
        .get("verificationRequest")
        .and_then(|vr| vr.get("adapter"))
        .and_then(|a| a.get("kind"))
        .and_then(Value::as_str);
    if adapter_kind != Some("testforge-command") {
        return Some(emit_engine_error(
            "BENCHMARK_PHASE_ACQUISITION_UNSUPPORTED_NODE_TEST",
            ctx.stderr,
        ));
    }
    Some(emit_engine_error(
        "BENCHMARK_ACQUISITION_RUNTIME_UNAVAILABLE",
        ctx.stderr,
    ))
}
