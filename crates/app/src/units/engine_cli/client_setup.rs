//! Client integration (`connect` / `disconnect` / `setup`) planners and config builders.

#![forbid(unsafe_code)]

use super::*;

// ---- CLIENT CONNECT / DISCONNECT / SETUP (pure-Rust executable launch) ----

pub(super) fn toml_string(value: &str) -> String {
    json_stringify_string(value)
}

pub(super) fn resolve_client_launch(executable: &str, root: &str) -> (String, Vec<String>) {
    (
        executable.to_string(),
        vec!["mcp".to_string(), "--root".to_string(), root.to_string()],
    )
}

pub(super) fn codex_config(executable: &str, root: &str) -> String {
    let (command, args) = resolve_client_launch(executable, root);
    let args_toml = args
        .iter()
        .map(|s| toml_string(s))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "[mcp_servers.assertledger]\ncommand = {}\nargs = [{}]\ncwd = {}\n",
        toml_string(&command),
        args_toml,
        toml_string(root),
    )
}

pub(super) fn mcp_descriptor(executable: &str, root: &str) -> String {
    let (command, args) = resolve_client_launch(executable, root);
    let val = json!({
        "transport": "stdio",
        "command": command,
        "args": args,
        "cwd": root,
    });
    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
    format!("{text}\n")
}

pub(super) fn claude_code_config(executable: &str, root: &str) -> String {
    let (command, args) = resolve_client_launch(executable, root);
    let val = json!({
        "mcpServers": {
            "assertledger": {
                "type": "stdio",
                "command": command,
                "args": args,
            }
        }
    });
    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
    format!("{text}\n")
}

pub(super) fn mcp_json_config(executable: &str, root: &str) -> String {
    let (command, args) = resolve_client_launch(executable, root);
    let val = json!({
        "mcpServers": {
            "assertledger": {
                "command": command,
                "args": args,
            }
        }
    });
    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
    format!("{text}\n")
}

pub(super) fn cursor_config(executable: &str, root: &str) -> String {
    mcp_json_config(executable, root)
}

pub(super) fn vscode_config(executable: &str, root: &str) -> String {
    let (command, args) = resolve_client_launch(executable, root);
    let val = json!({
        "servers": {
            "assertledger": {
                "type": "stdio",
                "command": command,
                "args": args,
            }
        }
    });
    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
    format!("{text}\n")
}

pub(super) fn client_requires_skill(client: &str) -> bool {
    matches!(client, "codex" | "claude-code")
}

pub(super) fn packaged_skill(executable: &Path) -> Result<String, String> {
    let Some(pkg_root) = executable.parent().and_then(Path::parent) else {
        return Ok(engine_rs::assets::PACKAGED_SKILL_MD.to_string());
    };
    let skill_path = pkg_root.join("integrations").join("skill").join("SKILL.md");
    let meta = match fs::symlink_metadata(&skill_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(engine_rs::assets::PACKAGED_SKILL_MD.to_string());
        }
        Err(e) => return Err(e.to_string()),
    };
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err("CONNECT_SKILL_PATH_UNSAFE".to_string());
    }
    fs::read_to_string(&skill_path).map_err(|e| e.to_string())
}

pub(super) fn build_client_artifacts(
    client: &str,
    root: &Path,
    executable: &Path,
    skill: Option<String>,
) -> Result<Vec<ClientConnectionArtifact>, String> {
    let root_str = root.to_string_lossy().into_owned();
    let exe_str = executable.to_string_lossy().into_owned();
    match client {
        "mcp" => Ok(vec![ClientConnectionArtifact {
            kind: "descriptor".to_string(),
            path: None,
            content: mcp_descriptor(&exe_str, &root_str),
        }]),
        "mcp-json" => Ok(vec![ClientConnectionArtifact {
            kind: "configuration".to_string(),
            path: Some(root.join(".mcp.json").to_string_lossy().into_owned()),
            content: mcp_json_config(&exe_str, &root_str),
        }]),
        "cursor" => Ok(vec![ClientConnectionArtifact {
            kind: "configuration".to_string(),
            path: Some(
                root.join(".cursor")
                    .join("mcp.json")
                    .to_string_lossy()
                    .into_owned(),
            ),
            content: cursor_config(&exe_str, &root_str),
        }]),
        "vscode" => Ok(vec![ClientConnectionArtifact {
            kind: "configuration".to_string(),
            path: Some(
                root.join(".vscode")
                    .join("mcp.json")
                    .to_string_lossy()
                    .into_owned(),
            ),
            content: vscode_config(&exe_str, &root_str),
        }]),
        "codex" => {
            let skill = skill.ok_or_else(|| "CONNECT_SKILL_REQUIRED".to_string())?;
            Ok(vec![
                ClientConnectionArtifact {
                    kind: "configuration".to_string(),
                    path: Some(
                        root.join(".codex")
                            .join("config.toml")
                            .to_string_lossy()
                            .into_owned(),
                    ),
                    content: codex_config(&exe_str, &root_str),
                },
                ClientConnectionArtifact {
                    kind: "skill".to_string(),
                    path: Some(
                        root.join(".agents")
                            .join("skills")
                            .join("assertledger")
                            .join("SKILL.md")
                            .to_string_lossy()
                            .into_owned(),
                    ),
                    content: skill,
                },
            ])
        }
        "claude-code" => {
            let skill = skill.ok_or_else(|| "CONNECT_SKILL_REQUIRED".to_string())?;
            Ok(vec![
                ClientConnectionArtifact {
                    kind: "configuration".to_string(),
                    path: Some(root.join(".mcp.json").to_string_lossy().into_owned()),
                    content: claude_code_config(&exe_str, &root_str),
                },
                ClientConnectionArtifact {
                    kind: "skill".to_string(),
                    path: Some(
                        root.join(".claude")
                            .join("skills")
                            .join("assertledger")
                            .join("SKILL.md")
                            .to_string_lossy()
                            .into_owned(),
                    ),
                    content: skill,
                },
            ])
        }
        _ => Err("CONNECT_CLIENT_UNSUPPORTED".to_string()),
    }
}

pub(super) fn validate_client_parent(
    root: &Path,
    target_path: &Path,
    error_code: &str,
) -> Result<(), String> {
    let parent = target_path.parent().ok_or_else(|| error_code.to_string())?;
    let rel = parent
        .strip_prefix(root)
        .map_err(|_| error_code.to_string())?;
    let mut current = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                    Err(e) => return Err(e.to_string()),
                    Ok(meta) => {
                        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                            return Err(error_code.to_string());
                        }
                        let resolved = node_realpath(&current).map_err(|e| e.to_string())?;
                        if resolved != current {
                            return Err(error_code.to_string());
                        }
                    }
                }
            }
            _ => return Err(error_code.to_string()),
        }
    }
    Ok(())
}

pub(super) fn inspect_client_artifact(
    artifact: &ClientConnectionArtifact,
    error_code: &str,
) -> Result<ClientConnectionArtifactState, String> {
    let Some(ref p) = artifact.path else {
        return Ok(ClientConnectionArtifactState::Absent);
    };
    let path = Path::new(p);
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(ClientConnectionArtifactState::Absent),
        Err(e) => Err(e.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Err(error_code.to_string());
            }
            let bytes = fs::read(path).map_err(|e| e.to_string())?;
            if bytes == artifact.content.as_bytes() {
                Ok(ClientConnectionArtifactState::Unchanged)
            } else {
                Ok(ClientConnectionArtifactState::Conflict)
            }
        }
    }
}

pub(super) fn create_safe_client_parents(root: &Path, target_path: &Path) -> Result<(), String> {
    let parent = target_path
        .parent()
        .ok_or_else(|| "CONNECT_CONFIG_PATH_UNSAFE".to_string())?;
    let rel = parent
        .strip_prefix(root)
        .map_err(|_| "CONNECT_CONFIG_PATH_UNSAFE".to_string())?;
    let mut current = root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            return Err("CONNECT_CONFIG_PATH_UNSAFE".to_string());
        };
        current.push(part);
        match fs::create_dir(&current) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.to_string()),
        }
        let meta = fs::symlink_metadata(&current).map_err(|e| e.to_string())?;
        let resolved = node_realpath(&current).map_err(|e| e.to_string())?;
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() || resolved != current {
            return Err("CONNECT_CONFIG_PATH_UNSAFE".to_string());
        }
    }
    Ok(())
}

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

pub(super) struct CliConnectionPlan {
    result: ClientConnectionResult,
    states: Vec<ClientConnectionArtifactState>,
    reason_codes: Option<Vec<String>>,
    diagnostic_paths: Option<Vec<String>>,
}

pub(super) fn plan_client_connection_cli(
    requested_root: &Path,
    executable: &Path,
    client: &str,
) -> Result<CliConnectionPlan, String> {
    let root = resolve_root_or_node_enoent(requested_root)?;
    if client == "mcp" {
        let artifacts = build_client_artifacts(client, &root, executable, None)?;
        return Ok(CliConnectionPlan {
            result: ClientConnectionResult {
                client: client.to_string(),
                status: "EMITTED".to_string(),
                artifacts,
                reason_codes: None,
                diagnostic_paths: None,
            },
            states: vec![ClientConnectionArtifactState::Absent],
            reason_codes: None,
            diagnostic_paths: None,
        });
    }
    let skill = if client_requires_skill(client) {
        Some(packaged_skill(executable)?)
    } else {
        None
    };
    let artifacts = build_client_artifacts(client, &root, executable, skill)?;
    let mut states = Vec::with_capacity(artifacts.len());
    let mut unsafe_paths = Vec::new();
    let mut conflict_paths = Vec::new();
    for artifact in &artifacts {
        let Some(ref path_str) = artifact.path else {
            continue;
        };
        match validate_client_parent(&root, Path::new(path_str), "CONNECT_CONFIG_PATH_UNSAFE")
            .and_then(|()| inspect_client_artifact(artifact, "CONNECT_CONFIG_PATH_UNSAFE"))
        {
            Ok(state) => {
                states.push(state);
                if state == ClientConnectionArtifactState::Conflict {
                    conflict_paths.push(path_str.clone());
                }
            }
            Err(e) if e == "CONNECT_CONFIG_PATH_UNSAFE" => {
                states.push(ClientConnectionArtifactState::Conflict);
                unsafe_paths.push(path_str.clone());
            }
            Err(e) => return Err(e),
        }
    }
    let mut reason_codes = Vec::new();
    if !unsafe_paths.is_empty() {
        reason_codes.push("CONNECTION_TARGET_PATH_UNSAFE".to_string());
    }
    if !conflict_paths.is_empty() {
        reason_codes.push("CONNECTION_CONTENT_CONFLICT".to_string());
    }
    let mut diagnostic_paths = Vec::new();
    diagnostic_paths.extend(unsafe_paths);
    diagnostic_paths.extend(conflict_paths);
    diagnostic_paths.sort();

    let has_conflict = states.contains(&ClientConnectionArtifactState::Conflict);
    let rc_opt = if reason_codes.is_empty() {
        None
    } else {
        Some(reason_codes)
    };
    let dp_opt = if rc_opt.is_none() {
        None
    } else {
        Some(diagnostic_paths)
    };
    Ok(CliConnectionPlan {
        result: ClientConnectionResult {
            client: client.to_string(),
            status: if has_conflict { "CONFLICT" } else { "EMITTED" }.to_string(),
            artifacts,
            reason_codes: rc_opt.clone(),
            diagnostic_paths: dp_opt.clone(),
        },
        states,
        reason_codes: rc_opt,
        diagnostic_paths: dp_opt,
    })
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
            create_safe_client_parents(&root, Path::new(p))?;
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
    let skill = if client_requires_skill(client) {
        Some(packaged_skill(executable)?)
    } else {
        None
    };
    let artifacts = build_client_artifacts(client, &root, executable, skill)?;
    let mut states = Vec::with_capacity(artifacts.len());
    for artifact in &artifacts {
        let Some(ref path_str) = artifact.path else {
            continue;
        };
        validate_client_parent(&root, Path::new(path_str), "DISCONNECT_PATH_UNSAFE")?;
        states.push(inspect_client_artifact(artifact, "DISCONNECT_PATH_UNSAFE")?);
    }
    if states.contains(&ClientConnectionArtifactState::Conflict) {
        return Ok(ClientConnectionResult {
            client: client.to_string(),
            status: "CONFLICT".to_string(),
            artifacts,
            reason_codes: None,
            diagnostic_paths: None,
        });
    }
    if !write {
        return Ok(ClientConnectionResult {
            client: client.to_string(),
            status: "EMITTED".to_string(),
            artifacts,
            reason_codes: None,
            diagnostic_paths: None,
        });
    }
    if states
        .iter()
        .all(|&s| s == ClientConnectionArtifactState::Absent)
    {
        return Ok(ClientConnectionResult {
            client: client.to_string(),
            status: "ABSENT".to_string(),
            artifacts,
            reason_codes: None,
            diagnostic_paths: None,
        });
    }

    for (idx, artifact) in artifacts.iter().enumerate() {
        if states.get(idx) == Some(&ClientConnectionArtifactState::Absent) {
            continue;
        }
        let Some(ref p) = artifact.path else {
            continue;
        };
        fs::remove_file(p).map_err(|e| e.to_string())?;
    }

    Ok(ClientConnectionResult {
        client: client.to_string(),
        status: "REMOVED".to_string(),
        artifacts,
        reason_codes: None,
        diagnostic_paths: None,
    })
}

pub(super) fn setup_init_result(mut result: Value) -> Value {
    if result.get("schemaVersion").and_then(Value::as_str) == Some("3.0.0")
        && let Some(obj) = result.as_object_mut()
    {
        obj.shift_remove("detectedFrameworks");
        obj.insert(
            "schemaVersion".to_string(),
            Value::String("1.0.0".to_string()),
        );
    }
    result
}

pub(super) fn setup_repository_cli(
    requested_root: &Path,
    executable: &Path,
    client: &str,
    write: bool,
) -> Result<RepositorySetupResult, String> {
    let mode = if write { "write" } else { "dry-run" }.to_string();
    let limitations: Vec<String> = SETUP_LIMITATIONS.iter().map(|s| (*s).to_string()).collect();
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
    let init_status = init_plan
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("CONFLICT")
        .to_string();
    let init_reason_codes: Vec<String> = init_plan
        .get("reasonCodes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    if init_status == "CONFLICT"
        && init_reason_codes
            .iter()
            .any(|c| c == "REPOSITORY_ROOT_INVALID")
    {
        return Ok(RepositorySetupResult {
            status: "CONFLICT".to_string(),
            client: client.to_string(),
            mode,
            init: init_plan,
            connection: ClientConnectionResult {
                client: client.to_string(),
                status: "CONFLICT".to_string(),
                artifacts: Vec::new(),
                reason_codes: None,
                diagnostic_paths: None,
            },
            artifacts: Vec::new(),
            rollback: RepositorySetupRollback {
                status: "NOT_REQUIRED".to_string(),
                removed: Vec::new(),
                unresolved: Vec::new(),
            },
            limitations,
            reason_codes: Some(init_reason_codes),
            next_actions: Some(vec![
                "Provide an existing readable repository directory, then rerun setup.".to_string(),
            ]),
            diagnostic_paths: Some(vec![requested_root_str]),
        });
    }

    let resolved_root = node_realpath(requested_root).map_err(|e| e.to_string())?;
    let resolved_root_str = resolved_root.to_string_lossy().into_owned();

    let action_paths: Vec<String> = init_plan
        .get("actions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|a| a.get("path").and_then(Value::as_str).map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let mut artifacts: Vec<RepositorySetupArtifact> = init_plan
        .get("files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|f| f.get("path").and_then(Value::as_str))
                .map(|rel| {
                    let state = if init_status == "CONFLICT" {
                        "CONFLICT"
                    } else if action_paths.iter().any(|a| a == rel) {
                        "WOULD_CREATE"
                    } else {
                        "UNCHANGED"
                    };
                    RepositorySetupArtifact {
                        owner: "init".to_string(),
                        path: resolved_root.join(rel).to_string_lossy().into_owned(),
                        state: state.to_string(),
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let conn_plan = plan_client_connection_cli(&resolved_root, executable, client)?;
    for (idx, art) in conn_plan.result.artifacts.iter().enumerate() {
        let Some(ref p) = art.path else {
            continue;
        };
        let state = match conn_plan.states.get(idx) {
            Some(ClientConnectionArtifactState::Absent) => "WOULD_CREATE",
            Some(ClientConnectionArtifactState::Unchanged) => "UNCHANGED",
            _ => "CONFLICT",
        };
        artifacts.push(RepositorySetupArtifact {
            owner: "connection".to_string(),
            path: p.clone(),
            state: state.to_string(),
        });
    }

    let mut combined_reasons: Vec<String> = Vec::new();
    if init_status == "CONFLICT" || init_status == "BLOCKED" {
        for r in &init_reason_codes {
            if !combined_reasons.contains(r) {
                combined_reasons.push(r.clone());
            }
        }
    }
    if let Some(ref conn_rcs) = conn_plan.reason_codes {
        for r in conn_rcs {
            if !combined_reasons.contains(r) {
                combined_reasons.push(r.clone());
            }
        }
    }

    let mut next_actions = Vec::new();
    if (init_status == "CONFLICT" || init_status == "BLOCKED") && !init_reason_codes.is_empty() {
        next_actions.push(
            "Resolve the repository initialization reason codes, then rerun setup.".to_string(),
        );
    }
    if conn_plan
        .reason_codes
        .as_ref()
        .is_some_and(|rcs| rcs.iter().any(|c| c == "CONNECTION_TARGET_PATH_UNSAFE"))
    {
        next_actions.push(
            "Replace unsafe client target paths with regular local paths, then rerun setup."
                .to_string(),
        );
    }
    if conn_plan
        .reason_codes
        .as_ref()
        .is_some_and(|rcs| rcs.iter().any(|c| c == "CONNECTION_CONTENT_CONFLICT"))
    {
        next_actions.push(
            "Inspect and resolve conflicting client artifact contents, then rerun setup."
                .to_string(),
        );
    }
    let mut diag_paths = Vec::new();
    if (init_status == "CONFLICT" || init_status == "BLOCKED") && !init_reason_codes.is_empty() {
        diag_paths.push(resolved_root_str.clone());
    }
    if let Some(ref cp) = conn_plan.diagnostic_paths {
        diag_paths.extend(cp.iter().cloned());
    }

    let (rc_opt, na_opt, dp_opt) = if combined_reasons.is_empty() {
        (None, None, None)
    } else {
        (Some(combined_reasons), Some(next_actions), Some(diag_paths))
    };

    if init_status == "CONFLICT" || conn_plan.result.status == "CONFLICT" {
        return Ok(RepositorySetupResult {
            status: "CONFLICT".to_string(),
            client: client.to_string(),
            mode,
            init: init_plan,
            connection: conn_plan.result,
            artifacts,
            rollback: RepositorySetupRollback {
                status: "NOT_REQUIRED".to_string(),
                removed: Vec::new(),
                unresolved: Vec::new(),
            },
            limitations,
            reason_codes: rc_opt,
            next_actions: na_opt,
            diagnostic_paths: dp_opt,
        });
    }
    if init_status == "BLOCKED" {
        return Ok(RepositorySetupResult {
            status: "BLOCKED".to_string(),
            client: client.to_string(),
            mode,
            init: init_plan,
            connection: conn_plan.result,
            artifacts,
            rollback: RepositorySetupRollback {
                status: "NOT_REQUIRED".to_string(),
                removed: Vec::new(),
                unresolved: Vec::new(),
            },
            limitations,
            reason_codes: rc_opt,
            next_actions: na_opt,
            diagnostic_paths: dp_opt,
        });
    }

    let unchanged = artifacts.iter().all(|a| a.state == "UNCHANGED");
    if !write {
        return Ok(RepositorySetupResult {
            status: if unchanged {
                "UNCHANGED"
            } else {
                "WOULD_CREATE"
            }
            .to_string(),
            client: client.to_string(),
            mode,
            init: init_plan,
            connection: conn_plan.result,
            artifacts,
            rollback: RepositorySetupRollback {
                status: "NOT_REQUIRED".to_string(),
                removed: Vec::new(),
                unresolved: Vec::new(),
            },
            limitations,
            reason_codes: rc_opt,
            next_actions: na_opt,
            diagnostic_paths: dp_opt,
        });
    }

    let (applied_init_raw, _) = initialize_repository_cli(
        &resolved_root_str,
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
        return Ok(RepositorySetupResult {
            status: applied_init_status,
            client: client.to_string(),
            mode,
            init: applied_init,
            connection: conn_plan.result,
            artifacts,
            rollback: RepositorySetupRollback {
                status: "NOT_REQUIRED".to_string(),
                removed: Vec::new(),
                unresolved: Vec::new(),
            },
            limitations,
            reason_codes: rc_opt,
            next_actions: na_opt,
            diagnostic_paths: dp_opt,
        });
    }

    let applied_connection = connect_client_cli(&resolved_root, executable, client, true)?;

    let final_artifacts = artifacts
        .into_iter()
        .map(|mut a| {
            if a.state == "WOULD_CREATE" {
                a.state = "CREATED".to_string();
            } else {
                a.state = "UNCHANGED".to_string();
            }
            a
        })
        .collect();
    let final_status =
        if applied_init_status == "UNCHANGED" && applied_connection.status == "UNCHANGED" {
            "UNCHANGED"
        } else {
            "CREATED"
        }
        .to_string();

    Ok(RepositorySetupResult {
        status: final_status,
        client: client.to_string(),
        mode,
        init: applied_init,
        connection: applied_connection,
        artifacts: final_artifacts,
        rollback: RepositorySetupRollback {
            status: "NOT_REQUIRED".to_string(),
            removed: Vec::new(),
            unresolved: Vec::new(),
        },
        limitations,
        reason_codes: rc_opt,
        next_actions: na_opt,
        diagnostic_paths: dp_opt,
    })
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

pub(super) fn parse_setup_arguments(argv: &[String], cwd: &Path) -> Option<SetupArgs> {
    let mut client: Option<String> = None;
    let mut root_arg = ".".to_string();
    let mut root_seen = false;
    let mut client_seen = false;
    let mut dry_run_seen = false;
    let mut write_seen = false;
    let mut json_seen = false;
    let mut index = 1;
    while index < argv.len() {
        let argument = &argv[index];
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
        } else if argument == "--dry-run" {
            if dry_run_seen || write_seen {
                return None;
            }
            dry_run_seen = true;
            index += 1;
        } else if argument == "--write" {
            if write_seen || dry_run_seen {
                return None;
            }
            write_seen = true;
            index += 1;
        } else if argument == "--json" {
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
    let client = client?;
    if !matches!(
        client.as_str(),
        "codex" | "claude-code" | "mcp-json" | "cursor" | "vscode"
    ) {
        return None;
    }
    Some(SetupArgs {
        root: resolve_path_like_node(cwd, &root_arg),
        client,
        write: write_seen,
        json: json_seen,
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
    let mut client: Option<String> = None;
    let mut root_arg = ".".to_string();
    let mut root_seen = false;
    let mut client_seen = false;
    let mut write_seen = false;
    let mut index = 1;
    while index < argv.len() {
        let argument = &argv[index];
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
        } else if argument == "--write" {
            if write_seen {
                return None;
            }
            write_seen = true;
            index += 1;
        } else if argument.starts_with('-') || root_seen {
            return None;
        } else {
            root_arg = argument.clone();
            root_seen = true;
            index += 1;
        }
    }
    let client = client?;
    if !matches!(
        client.as_str(),
        "codex" | "claude-code" | "mcp" | "mcp-json" | "cursor" | "vscode"
    ) {
        return None;
    }
    if is_disconnect && client == "mcp" {
        return None;
    }
    if client == "mcp" && write_seen {
        return None;
    }
    Some(ClientArgs {
        root: resolve_path_like_node(cwd, &root_arg),
        client,
        write: write_seen,
    })
}
