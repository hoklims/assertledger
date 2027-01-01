//! Client integration (`connect` / `disconnect` / `setup`) CLI adapters delegating
//! shared artifact planning, path safety, and setup diagnostics to `assertledger_engine`.

use std::fs::OpenOptions;

use assertledger_engine::connection::{
    create_safe_parents, disconnect_client_for_resolved, plan_client_connection_for_resolved,
};

use super::*;

pub(super) fn resolve_root_or_node_enoent(requested_root: &Path) -> Result<PathBuf, String> {
    let root = match node_realpath(requested_root) {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(format!(
                "ENOENT: no such file or directory, realpath '{}'",
                requested_root.display()
            ));
        }
        Err(e) => return Err(e.to_string()),
    };
    let meta = fs::metadata(&root).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }
    Ok(root)
}

pub(super) fn plan_client_connection_cli(
    requested_root: &Path,
    executable: &Path,
    client: &str,
) -> Result<ClientConnectionPlan, String> {
    let root = resolve_root_or_node_enoent(requested_root)?;
    plan_client_connection_for_resolved(&root, executable, client)
}

pub(super) fn connect_client_cli(
    requested_root: &Path,
    executable: &Path,
    client: &str,
    write: bool,
) -> Result<ClientConnectionResult, String> {
    let plan = plan_client_connection_cli(requested_root, executable, client)?;
    if plan.result.status == "CONFLICT" || client == "mcp" || !write {
        return Ok(plan.result);
    }
    let root = resolve_root_or_node_enoent(requested_root)?;
    if plan
        .states
        .iter()
        .all(|&s| s == ClientConnectionArtifactState::Unchanged)
    {
        return Ok(ClientConnectionResult {
            client: client.to_string(),
            status: "UNCHANGED".to_string(),
            artifacts: plan.result.artifacts,
            reason_codes: None,
            diagnostic_paths: None,
        });
    }

    for (idx, artifact) in plan.result.artifacts.iter().enumerate() {
        if artifact.path.is_none()
            || plan.states.get(idx) == Some(&ClientConnectionArtifactState::Unchanged)
        {
            continue;
        }
        if let Some(ref p) = artifact.path {
            create_safe_parents(&root, Path::new(p))?;
        }
    }
    for (idx, artifact) in plan.result.artifacts.iter().enumerate() {
        if plan.states.get(idx) == Some(&ClientConnectionArtifactState::Unchanged) {
            continue;
        }
        let Some(ref p) = artifact.path else {
            continue;
        };
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(p)
            .map_err(|e| e.to_string())?;
        f.write_all(artifact.content.as_bytes())
            .map_err(|e| e.to_string())?;
    }

    Ok(ClientConnectionResult {
        client: client.to_string(),
        status: "CREATED".to_string(),
        artifacts: plan.result.artifacts,
        reason_codes: None,
        diagnostic_paths: None,
    })
}

pub(super) fn disconnect_client_cli(
    requested_root: &Path,
    executable: &Path,
    client: &str,
    write: bool,
) -> Result<ClientConnectionResult, String> {
    let root = resolve_root_or_node_enoent(requested_root)?;
    disconnect_client_for_resolved(&root, executable, client, write)
}

fn build_setup_result(
    status: &str,
    client: &str,
    mode: &str,
    init: Value,
    connection: ClientConnectionResult,
    artifacts: Vec<RepositorySetupArtifact>,
    diagnostics: SetupDiagnostics,
) -> RepositorySetupResult {
    let (reason_codes, next_actions, diagnostic_paths) = diagnostics;
    RepositorySetupResult {
        status: status.to_string(),
        client: client.to_string(),
        mode: mode.to_string(),
        init,
        connection,
        artifacts,
        rollback: no_rollback(),
        limitations: SETUP_LIMITATIONS.iter().map(|s| (*s).to_string()).collect(),
        reason_codes,
        next_actions,
        diagnostic_paths,
    }
}

fn apply_setup_writes(
    resolved_root: &Path,
    resolved_root_str: &str,
    executable: &Path,
    client: &str,
    conn_plan_result: ClientConnectionResult,
    artifacts: Vec<RepositorySetupArtifact>,
    diagnostics: SetupDiagnostics,
) -> Result<RepositorySetupResult, String> {
    let (applied_init_raw, _) = initialize_repository_cli(
        resolved_root_str,
        &CliInitOptions {
            dry_run: false,
            ..CliInitOptions::default()
        },
        &mut Vec::new(),
    )?;
    let applied_init = setup_init_result(applied_init_raw);
    let applied_init_status = applied_init
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("CONFLICT")
        .to_string();
    if applied_init_status == "CONFLICT" || applied_init_status == "BLOCKED" {
        return Ok(build_setup_result(
            &applied_init_status,
            client,
            "write",
            applied_init,
            conn_plan_result,
            artifacts,
            diagnostics,
        ));
    }

    let applied_connection = connect_client_cli(resolved_root, executable, client, true)?;
    let final_artifacts = artifacts
        .into_iter()
        .map(|mut a| {
            a.state = if a.state == "WOULD_CREATE" {
                "CREATED"
            } else {
                "UNCHANGED"
            }
            .to_string();
            a
        })
        .collect();
    let final_status =
        if applied_init_status == "UNCHANGED" && applied_connection.status == "UNCHANGED" {
            "UNCHANGED"
        } else {
            "CREATED"
        };

    Ok(build_setup_result(
        final_status,
        client,
        "write",
        applied_init,
        applied_connection,
        final_artifacts,
        diagnostics,
    ))
}

pub(super) fn setup_repository_cli(
    requested_root: &Path,
    executable: &Path,
    client: &str,
    write: bool,
) -> Result<RepositorySetupResult, String> {
    let mode = if write { "write" } else { "dry-run" };
    let requested_root_str = requested_root.to_string_lossy().into_owned();

    let (init_plan_raw, _) = initialize_repository_cli(
        &requested_root_str,
        &CliInitOptions {
            dry_run: true,
            ..CliInitOptions::default()
        },
        &mut Vec::new(),
    )?;
    let init_plan = setup_init_result(init_plan_raw);
    let (init_status, init_reason_codes) = extract_init_plan_summary(&init_plan);

    if init_status == "CONFLICT"
        && init_reason_codes
            .iter()
            .any(|c| c == "REPOSITORY_ROOT_INVALID")
    {
        return Ok(build_setup_result(
            "CONFLICT",
            client,
            mode,
            init_plan,
            ClientConnectionResult {
                client: client.to_string(),
                status: "CONFLICT".to_string(),
                artifacts: Vec::new(),
                reason_codes: None,
                diagnostic_paths: None,
            },
            Vec::new(),
            (
                Some(init_reason_codes),
                Some(vec![
                    "Provide an existing readable repository directory, then rerun setup."
                        .to_string(),
                ]),
                Some(vec![requested_root_str]),
            ),
        ));
    }

    let resolved_root = node_realpath(requested_root).map_err(|e| e.to_string())?;
    let resolved_root_str = resolved_root.to_string_lossy().into_owned();
    let conn_plan = plan_client_connection_cli(&resolved_root, executable, client)?;
    let artifacts =
        collect_planned_setup_artifacts(&init_plan, &init_status, &resolved_root, &conn_plan);
    let diagnostics = collect_setup_diagnostics(
        &init_status,
        &init_reason_codes,
        &conn_plan,
        &resolved_root_str,
    );

    if init_status == "CONFLICT" || conn_plan.result.status == "CONFLICT" {
        return Ok(build_setup_result(
            "CONFLICT",
            client,
            mode,
            init_plan,
            conn_plan.result,
            artifacts,
            diagnostics,
        ));
    }
    if init_status == "BLOCKED" {
        return Ok(build_setup_result(
            "BLOCKED",
            client,
            mode,
            init_plan,
            conn_plan.result,
            artifacts,
            diagnostics,
        ));
    }

    let unchanged = artifacts.iter().all(|a| a.state == "UNCHANGED");
    if !write {
        let dry_status = if unchanged {
            "UNCHANGED"
        } else {
            "WOULD_CREATE"
        };
        return Ok(build_setup_result(
            dry_status,
            client,
            mode,
            init_plan,
            conn_plan.result,
            artifacts,
            diagnostics,
        ));
    }

    apply_setup_writes(
        &resolved_root,
        &resolved_root_str,
        executable,
        client,
        conn_plan.result,
        artifacts,
        diagnostics,
    )
}

pub(super) fn setup_command_failure_value(
    status: &str,
    code: &str,
    next_action: &str,
    rollback_status: &str,
    client: Option<&str>,
    mode: Option<&str>,
    diagnostic_paths: &[String],
) -> Value {
    let mut map = Map::new();
    map.insert("status".to_string(), Value::String(status.to_string()));
    map.insert("code".to_string(), Value::String(code.to_string()));
    if let Some(c) = client {
        map.insert("client".to_string(), Value::String(c.to_string()));
    }
    if let Some(m) = mode {
        map.insert("mode".to_string(), Value::String(m.to_string()));
    }
    map.insert("artifacts".to_string(), json!([]));
    map.insert(
        "rollback".to_string(),
        json!({ "status": rollback_status, "removed": [], "unresolved": [] }),
    );
    map.insert("reasonCodes".to_string(), json!([code]));
    map.insert("diagnosticPaths".to_string(), json!(diagnostic_paths));
    map.insert("nextActions".to_string(), json!([next_action]));
    map.insert("limitations".to_string(), json!([]));
    Value::Object(map)
}

pub(super) fn write_setup_report(stdout: &mut impl Write, report: &Value, json_mode: bool) {
    if json_mode {
        let _ = write_json_value(stdout, report);
        return;
    }
    let status = report.get("status").and_then(Value::as_str).unwrap_or("");
    let _ = writeln!(stdout, "Setup status: {status}");
    if let Some(arts) = report.get("artifacts").and_then(Value::as_array) {
        for art in arts {
            let state = art.get("state").and_then(Value::as_str).unwrap_or("");
            let path = art.get("path").and_then(Value::as_str).unwrap_or("");
            let _ = writeln!(stdout, "{state}: {path}");
        }
    }
    if let Some(rb) = report.get("rollback")
        && let Some(rb_status) = rb.get("status").and_then(Value::as_str)
        && rb_status != "NOT_REQUIRED"
    {
        let _ = writeln!(stdout, "Rollback: {rb_status}");
        if let Some(unresolved) = rb.get("unresolved").and_then(Value::as_array) {
            for u in unresolved.iter().filter_map(Value::as_str) {
                let _ = writeln!(stdout, "Unresolved managed file: {u}");
            }
        }
    }
    let reason_codes = report
        .get("reasonCodes")
        .and_then(Value::as_array)
        .or_else(|| {
            report
                .get("init")
                .and_then(|i| i.get("reasonCodes"))
                .and_then(Value::as_array)
        });
    if let Some(codes) = reason_codes {
        for code in codes.iter().filter_map(Value::as_str) {
            let _ = writeln!(stdout, "Reason code: {code}");
        }
    }
    if let Some(paths) = report.get("diagnosticPaths").and_then(Value::as_array) {
        for p in paths.iter().filter_map(Value::as_str) {
            let _ = writeln!(stdout, "Diagnostic path: {p}");
        }
    }
    if let Some(actions) = report.get("nextActions").and_then(Value::as_array) {
        for a in actions.iter().filter_map(Value::as_str) {
            let _ = writeln!(stdout, "Next action: {a}");
        }
    }
    if let Some(lims) = report.get("limitations").and_then(Value::as_array) {
        for lim in lims.iter().filter_map(Value::as_str) {
            let _ = writeln!(stdout, "Limit: {lim}");
        }
    }
    if report.get("init").is_some()
        && report.get("mode").and_then(Value::as_str) == Some("dry-run")
        && status == "WOULD_CREATE"
    {
        let _ = writeln!(
            stdout,
            "No files changed. Re-run with --write to apply this plan."
        );
    }
}

pub(super) fn setup_exit_code(status: &str) -> ExitCode {
    match status {
        "BLOCKED" => ExitCode::from(3),
        "CONFLICT" => ExitCode::from(4),
        "PARTIAL_FAILURE" => ExitCode::from(5),
        _ => ExitCode::SUCCESS,
    }
}

pub(super) struct SetupArgs {
    pub(super) root: PathBuf,
    pub(super) client: String,
    pub(super) write: bool,
    pub(super) json: bool,
}

fn parse_common_client_flags(
    argv: &[String],
    cwd: &Path,
    allow_dry_run_and_json: bool,
) -> Option<(PathBuf, String, bool, bool)> {
    let mut client: Option<String> = None;
    let mut root_arg = ".".to_string();
    let mut root_seen = false;
    let mut client_seen = false;
    let mut dry_run_seen = false;
    let mut write_seen = false;
    let mut json_seen = false;
    let mut index = 1;
    while let Some(argument) = argv.get(index) {
        if argument == "--client" {
            if client_seen {
                return None;
            }
            let value = argv.get(index + 1)?;
            if value.starts_with('-') {
                return None;
            }
            client = Some(value.clone());
            client_seen = true;
            index += 2;
        } else if allow_dry_run_and_json && argument == "--dry-run" {
            if dry_run_seen || write_seen {
                return None;
            }
            dry_run_seen = true;
            index += 1;
        } else if argument == "--write" {
            if write_seen || (allow_dry_run_and_json && dry_run_seen) {
                return None;
            }
            write_seen = true;
            index += 1;
        } else if allow_dry_run_and_json && argument == "--json" {
            if json_seen {
                return None;
            }
            json_seen = true;
            index += 1;
        } else if argument.starts_with('-') || root_seen {
            return None;
        } else {
            root_arg = argument.clone();
            root_seen = true;
            index += 1;
        }
    }
    Some((
        resolve_path_like_node(cwd, &root_arg),
        client?,
        write_seen,
        json_seen,
    ))
}

pub(super) fn parse_setup_arguments(argv: &[String], cwd: &Path) -> Option<SetupArgs> {
    let (root, client, write, json) = parse_common_client_flags(argv, cwd, true)?;
    if !matches!(
        client.as_str(),
        "codex" | "claude-code" | "mcp-json" | "cursor" | "vscode"
    ) {
        return None;
    }
    Some(SetupArgs {
        root,
        client,
        write,
        json,
    })
}

pub(super) struct ClientArgs {
    pub(super) root: PathBuf,
    pub(super) client: String,
    pub(super) write: bool,
}

pub(super) fn parse_client_arguments(
    argv: &[String],
    cwd: &Path,
    is_disconnect: bool,
) -> Option<ClientArgs> {
    let (root, client, write, _) = parse_common_client_flags(argv, cwd, false)?;
    if !matches!(
        client.as_str(),
        "codex" | "claude-code" | "mcp" | "mcp-json" | "cursor" | "vscode"
    ) {
        return None;
    }
    if is_disconnect && client == "mcp" {
        return None;
    }
    if client == "mcp" && write {
        return None;
    }
    Some(ClientArgs {
        root,
        client,
        write,
    })
}
