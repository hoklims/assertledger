//! Client connection configuration and disconnect workflows (`src/engine/connection.ts`).

use crate::common::{json_stringify_string, node_realpath};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

const CONFIG_DIRECTORY: &str = ".codex";
const CONFIG_FILE: &str = "config.toml";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CodexProjectConfigResult {
    pub status: String,
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClientConnectionArtifact {
    pub kind: String,
    pub path: Option<String>,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClientConnectionResult {
    pub client: String,
    pub status: String,
    pub artifacts: Vec<ClientConnectionArtifact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_codes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic_paths: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientConnectionArtifactState {
    Absent,
    Unchanged,
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConnectionPlan {
    pub result: ClientConnectionResult,
    pub states: Vec<ClientConnectionArtifactState>,
    pub reason_codes: Option<Vec<String>>,
    pub diagnostic_paths: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClientConnectionRollback {
    pub removed: Vec<String>,
    pub unresolved: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ClientConnectionApplyError {
    pub message: String,
    pub rollback: ClientConnectionRollback,
}

fn explicit_assertledger_bin() -> Option<String> {
    std::env::var("ASSERTLEDGER_BIN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn toml_string(value: &str) -> String {
    json_stringify_string(value)
}

fn codex_config(executable: &str, root: &str) -> String {
    let args_toml = ["mcp", "--root", root]
        .iter()
        .map(|s| toml_string(s))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "[mcp_servers.assertledger]\ncommand = {}\nargs = [{}]\ncwd = {}\n",
        toml_string(executable),
        args_toml,
        toml_string(root),
    )
}

fn mcp_descriptor(executable: &str, root: &str) -> String {
    let val = json!({
        "transport": "stdio",
        "command": executable,
        "args": ["mcp", "--root", root],
        "cwd": root,
    });
    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
    format!("{text}\n")
}

fn claude_code_config(executable: &str, root: &str) -> String {
    let val = json!({
        "mcpServers": {
            "assertledger": {
                "type": "stdio",
                "command": executable,
                "args": ["mcp", "--root", root],
            }
        }
    });
    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
    format!("{text}\n")
}

fn mcp_json_config(executable: &str, root: &str) -> String {
    let val = json!({
        "mcpServers": {
            "assertledger": {
                "command": executable,
                "args": ["mcp", "--root", root],
            }
        }
    });
    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
    format!("{text}\n")
}

fn cursor_config(executable: &str, root: &str) -> String {
    mcp_json_config(executable, root)
}

fn vscode_config(executable: &str, root: &str) -> String {
    let val = json!({
        "servers": {
            "assertledger": {
                "type": "stdio",
                "command": executable,
                "args": ["mcp", "--root", root],
            }
        }
    });
    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
    format!("{text}\n")
}

fn existing_config_status(
    config_path: &Path,
    expected_content: &str,
) -> Result<ClientConnectionArtifactState, String> {
    match std::fs::symlink_metadata(config_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(ClientConnectionArtifactState::Absent)
        }
        Err(e) => Err(e.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Err("CONNECT_CONFIG_PATH_UNSAFE".to_string());
            }
            let bytes = std::fs::read(config_path).map_err(|e| e.to_string())?;
            if bytes == expected_content.as_bytes() {
                Ok(ClientConnectionArtifactState::Unchanged)
            } else {
                Ok(ClientConnectionArtifactState::Conflict)
            }
        }
    }
}

fn ensure_safe_config_directory(root: &Path, directory: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(directory) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(directory).map_err(|err| err.to_string())?;
        }
        Err(e) => return Err(e.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                return Err("CONNECT_CONFIG_PATH_UNSAFE".to_string());
            }
        }
    }
    let resolved = node_realpath(directory).map_err(|e| e.to_string())?;
    let parent_ok = resolved.parent().is_some_and(|p| p == root);
    let name_ok = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == CONFIG_DIRECTORY);
    if !parent_ok || !name_ok {
        return Err("CONNECT_CONFIG_PATH_UNSAFE".to_string());
    }
    Ok(())
}

/// Port of `createCodexProjectConfig` (`src/engine/connection.ts:130`).
pub async fn create_codex_project_config(
    requested_root: &str,
    requested_cli_entry: &str,
    write: bool,
) -> Result<CodexProjectConfigResult, String> {
    let root = node_realpath(Path::new(requested_root)).map_err(|e| e.to_string())?;
    let root_meta = std::fs::metadata(&root).map_err(|e| e.to_string())?;
    if !root_meta.is_dir() {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }
    let cli_entry = resolve_built_entry(requested_cli_entry)?;

    let root_str = root.to_string_lossy().into_owned();
    let cli_str = cli_entry.to_string_lossy().into_owned();
    let content = codex_config(&cli_str, &root_str);
    let config_directory = root.join(CONFIG_DIRECTORY);
    let config_path = config_directory.join(CONFIG_FILE);
    let config_path_str = config_path.to_string_lossy().into_owned();

    if !write {
        return Ok(CodexProjectConfigResult {
            status: "EMITTED".to_string(),
            path: config_path_str,
            content,
        });
    }

    ensure_safe_config_directory(&root, &config_directory)?;
    let existing = existing_config_status(&config_path, &content)?;
    match existing {
        ClientConnectionArtifactState::Unchanged => {
            return Ok(CodexProjectConfigResult {
                status: "UNCHANGED".to_string(),
                path: config_path_str,
                content,
            });
        }
        ClientConnectionArtifactState::Conflict => {
            return Ok(CodexProjectConfigResult {
                status: "CONFLICT".to_string(),
                path: config_path_str,
                content,
            });
        }
        ClientConnectionArtifactState::Absent => {}
    }

    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&config_path)
    {
        Ok(mut f) => {
            f.write_all(content.as_bytes()).map_err(|e| e.to_string())?;
            Ok(CodexProjectConfigResult {
                status: "CREATED".to_string(),
                path: config_path_str,
                content,
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let raced = existing_config_status(&config_path, &content)?;
            Ok(CodexProjectConfigResult {
                status: if raced == ClientConnectionArtifactState::Unchanged {
                    "UNCHANGED".to_string()
                } else {
                    "CONFLICT".to_string()
                },
                path: config_path_str,
                content,
            })
        }
        Err(e) => Err(e.to_string()),
    }
}

fn resolve_built_entry(requested_cli_entry: &str) -> Result<PathBuf, String> {
    let candidate = if let Some(bin) = explicit_assertledger_bin() {
        PathBuf::from(bin)
    } else if !requested_cli_entry.trim().is_empty() {
        PathBuf::from(requested_cli_entry)
    } else {
        std::env::current_exe().map_err(|_| "CONNECT_BUILD_REQUIRED".to_string())?
    };
    let cli_entry = match node_realpath(&candidate) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err("CONNECT_BUILD_REQUIRED".to_string());
        }
        Err(e) => return Err(e.to_string()),
    };
    let meta = match std::fs::metadata(&cli_entry) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err("CONNECT_BUILD_REQUIRED".to_string());
        }
        Err(e) => return Err(e.to_string()),
    };
    if !meta.is_file() {
        return Err("CONNECT_BUILD_REQUIRED".to_string());
    }
    Ok(cli_entry)
}

fn resolve_repository_root(requested_root: &str) -> Result<PathBuf, String> {
    let root = node_realpath(Path::new(requested_root)).map_err(|e| e.to_string())?;
    let meta = std::fs::metadata(&root).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }
    Ok(root)
}

pub fn packaged_skill(cli_entry: &Path) -> Result<String, String> {
    let Some(pkg_root) = cli_entry.parent().and_then(Path::parent) else {
        return Ok(crate::assets::PACKAGED_SKILL_MD.to_string());
    };
    let skill_path = pkg_root.join("integrations").join("skill").join("SKILL.md");
    let meta = match std::fs::symlink_metadata(&skill_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(crate::assets::PACKAGED_SKILL_MD.to_string());
        }
        Err(e) => return Err(e.to_string()),
    };
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err("CONNECT_SKILL_PATH_UNSAFE".to_string());
    }
    match std::fs::read_to_string(&skill_path) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(crate::assets::PACKAGED_SKILL_MD.to_string())
        }
        Err(e) => Err(e.to_string()),
    }
}

pub fn client_requires_skill(client: &str) -> bool {
    matches!(client, "codex" | "claude-code")
}

pub fn client_artifacts(
    client: &str,
    root: &Path,
    cli_entry: &Path,
    skill: Option<String>,
) -> Result<Vec<ClientConnectionArtifact>, String> {
    let root_str = root.to_string_lossy().into_owned();
    let cli_str = cli_entry.to_string_lossy().into_owned();
    match client {
        "mcp" => Ok(vec![ClientConnectionArtifact {
            kind: "descriptor".to_string(),
            path: None,
            content: mcp_descriptor(&cli_str, &root_str),
        }]),
        "mcp-json" => Ok(vec![ClientConnectionArtifact {
            kind: "configuration".to_string(),
            path: Some(root.join(".mcp.json").to_string_lossy().into_owned()),
            content: mcp_json_config(&cli_str, &root_str),
        }]),
        "cursor" => Ok(vec![ClientConnectionArtifact {
            kind: "configuration".to_string(),
            path: Some(
                root.join(".cursor")
                    .join("mcp.json")
                    .to_string_lossy()
                    .into_owned(),
            ),
            content: cursor_config(&cli_str, &root_str),
        }]),
        "vscode" => Ok(vec![ClientConnectionArtifact {
            kind: "configuration".to_string(),
            path: Some(
                root.join(".vscode")
                    .join("mcp.json")
                    .to_string_lossy()
                    .into_owned(),
            ),
            content: vscode_config(&cli_str, &root_str),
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
                    content: codex_config(&cli_str, &root_str),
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
                    content: claude_code_config(&cli_str, &root_str),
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

pub fn validate_parent_path(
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
            std::path::Component::Normal(part) => {
                current.push(part);
                match std::fs::symlink_metadata(&current) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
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

pub fn inspect_artifact(
    artifact: &ClientConnectionArtifact,
    error_code: &str,
) -> Result<ClientConnectionArtifactState, String> {
    let Some(ref p) = artifact.path else {
        return Ok(ClientConnectionArtifactState::Absent);
    };
    let path = Path::new(p);
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(ClientConnectionArtifactState::Absent)
        }
        Err(e) => Err(e.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Err(error_code.to_string());
            }
            let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
            if bytes == artifact.content.as_bytes() {
                Ok(ClientConnectionArtifactState::Unchanged)
            } else {
                Ok(ClientConnectionArtifactState::Conflict)
            }
        }
    }
}

pub fn create_safe_parents(root: &Path, target_path: &Path) -> Result<(), String> {
    let parent = target_path
        .parent()
        .ok_or_else(|| "CONNECT_CONFIG_PATH_UNSAFE".to_string())?;
    let rel = parent
        .strip_prefix(root)
        .map_err(|_| "CONNECT_CONFIG_PATH_UNSAFE".to_string())?;
    let mut current = root.to_path_buf();
    for comp in rel.components() {
        let std::path::Component::Normal(part) = comp else {
            return Err("CONNECT_CONFIG_PATH_UNSAFE".to_string());
        };
        current.push(part);
        match std::fs::create_dir(&current) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.to_string()),
        }
        let meta = std::fs::symlink_metadata(&current).map_err(|e| e.to_string())?;
        let resolved = node_realpath(&current).map_err(|e| e.to_string())?;
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() || resolved != current {
            return Err("CONNECT_CONFIG_PATH_UNSAFE".to_string());
        }
    }
    Ok(())
}

pub fn plan_client_connection_for_resolved(
    root: &Path,
    cli_entry: &Path,
    client: &str,
) -> Result<ClientConnectionPlan, String> {
    if client == "mcp" {
        let artifacts = client_artifacts(client, root, cli_entry, None)?;
        return Ok(ClientConnectionPlan {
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
        Some(packaged_skill(cli_entry)?)
    } else {
        None
    };
    let artifacts = client_artifacts(client, root, cli_entry, skill)?;
    let mut states = Vec::with_capacity(artifacts.len());
    let mut unsafe_paths = Vec::new();
    let mut conflict_paths = Vec::new();
    for artifact in &artifacts {
        let Some(ref path_str) = artifact.path else {
            continue;
        };
        match validate_parent_path(root, Path::new(path_str), "CONNECT_CONFIG_PATH_UNSAFE")
            .and_then(|()| inspect_artifact(artifact, "CONNECT_CONFIG_PATH_UNSAFE"))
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
    Ok(ClientConnectionPlan {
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

/// Port of `planClientConnection` (`src/engine/connection.ts:470`).
pub async fn plan_client_connection(
    requested_root: &str,
    requested_cli_entry: &str,
    client: &str,
) -> Result<ClientConnectionPlan, String> {
    if !matches!(
        client,
        "codex" | "claude-code" | "mcp" | "mcp-json" | "cursor" | "vscode"
    ) {
        return Err("CONNECT_CLIENT_UNSUPPORTED".to_string());
    }
    let root = resolve_repository_root(requested_root)?;
    let cli_entry = resolve_built_entry(requested_cli_entry)?;
    plan_client_connection_for_resolved(&root, &cli_entry, client)
}

/// Port of `connectClient` (`src/engine/connection.ts:391`).
pub async fn connect_client(
    requested_root: &str,
    requested_cli_entry: &str,
    client: &str,
    write: bool,
) -> Result<ClientConnectionResult, ClientConnectionApplyError> {
    let plan = plan_client_connection(requested_root, requested_cli_entry, client)
        .await
        .map_err(|message| ClientConnectionApplyError {
            message,
            rollback: ClientConnectionRollback {
                removed: Vec::new(),
                unresolved: Vec::new(),
            },
        })?;
    if plan.result.status == "CONFLICT" || client == "mcp" || !write {
        return Ok(plan.result);
    }
    let root =
        resolve_repository_root(requested_root).map_err(|message| ClientConnectionApplyError {
            message,
            rollback: ClientConnectionRollback {
                removed: Vec::new(),
                unresolved: Vec::new(),
            },
        })?;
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

    let mut created: Vec<ClientConnectionArtifact> = Vec::new();
    let mut apply_err: Option<String> = None;

    for (idx, artifact) in plan.result.artifacts.iter().enumerate() {
        if artifact.path.is_none()
            || plan.states.get(idx) == Some(&ClientConnectionArtifactState::Unchanged)
        {
            continue;
        }
        if let Some(ref p) = artifact.path
            && let Err(e) = create_safe_parents(&root, Path::new(p))
        {
            apply_err = Some(e);
            break;
        }
    }

    if apply_err.is_none() {
        for (idx, artifact) in plan.result.artifacts.iter().enumerate() {
            if plan.states.get(idx) == Some(&ClientConnectionArtifactState::Unchanged) {
                continue;
            }
            let Some(ref p) = artifact.path else {
                continue;
            };
            match OpenOptions::new().write(true).create_new(true).open(p) {
                Ok(mut f) => {
                    created.push(artifact.clone());
                    if let Err(e) = f.write_all(artifact.content.as_bytes()) {
                        apply_err = Some(e.to_string());
                        break;
                    }
                }
                Err(e) => {
                    apply_err = Some(e.to_string());
                    break;
                }
            }
        }
    }

    if let Some(_err) = apply_err {
        let mut removed = Vec::new();
        let mut unresolved = Vec::new();
        for artifact in created.iter().rev() {
            let Some(ref p) = artifact.path else {
                continue;
            };
            match inspect_artifact(artifact, "CONNECT_CONFIG_PATH_UNSAFE") {
                Ok(ClientConnectionArtifactState::Absent) => {}
                Ok(_) => {
                    if std::fs::remove_file(p).is_ok() {
                        removed.push(p.clone());
                    } else {
                        unresolved.push(p.clone());
                    }
                }
                Err(_) => unresolved.push(p.clone()),
            }
        }
        removed.sort();
        unresolved.sort();
        return Err(ClientConnectionApplyError {
            message: "CONNECT_APPLY_FAILED".to_string(),
            rollback: ClientConnectionRollback {
                removed,
                unresolved,
            },
        });
    }

    Ok(ClientConnectionResult {
        client: client.to_string(),
        status: "CREATED".to_string(),
        artifacts: plan.result.artifacts,
        reason_codes: None,
        diagnostic_paths: None,
    })
}

pub fn disconnect_client_for_resolved(
    root: &Path,
    cli_entry: &Path,
    client: &str,
    write: bool,
) -> Result<ClientConnectionResult, String> {
    let skill = if client_requires_skill(client) {
        Some(packaged_skill(cli_entry)?)
    } else {
        None
    };
    let artifacts = client_artifacts(client, root, cli_entry, skill)?;
    let mut states = Vec::with_capacity(artifacts.len());
    for artifact in &artifacts {
        let Some(ref path_str) = artifact.path else {
            continue;
        };
        validate_parent_path(root, Path::new(path_str), "DISCONNECT_PATH_UNSAFE")?;
        states.push(inspect_artifact(artifact, "DISCONNECT_PATH_UNSAFE")?);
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

    let mut removed: Vec<&ClientConnectionArtifact> = Vec::new();
    for (idx, artifact) in artifacts.iter().enumerate() {
        if states.get(idx) == Some(&ClientConnectionArtifactState::Absent) {
            continue;
        }
        let Some(ref p) = artifact.path else {
            continue;
        };
        if let Err(err) = std::fs::remove_file(p) {
            for prior in removed.iter().rev() {
                if let Some(ref prior_path) = prior.path
                    && let Ok(mut f) = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(prior_path)
                {
                    let _ = f.write_all(prior.content.as_bytes());
                }
            }
            return Err(err.to_string());
        }
        removed.push(artifact);
    }

    Ok(ClientConnectionResult {
        client: client.to_string(),
        status: "REMOVED".to_string(),
        artifacts,
        reason_codes: None,
        diagnostic_paths: None,
    })
}

/// Port of `disconnectClient` (`src/engine/connection.ts:524`).
pub async fn disconnect_client(
    requested_root: &str,
    requested_cli_entry: &str,
    client: &str,
    write: bool,
) -> Result<ClientConnectionResult, String> {
    if !matches!(
        client,
        "codex" | "claude-code" | "mcp-json" | "cursor" | "vscode"
    ) {
        return Err("DISCONNECT_CLIENT_UNSUPPORTED".to_string());
    }
    let root = resolve_repository_root(requested_root)?;
    let cli_entry = resolve_built_entry(requested_cli_entry)?;
    disconnect_client_for_resolved(&root, &cli_entry, client, write)
}
