//! Repository static setup orchestration (`src/engine/setup.ts`).
//!
//! Configures static initialization and a read-only client connection only; never
//! authorizes unsandboxed execution or runs repository tests.

use crate::common::node_realpath;
use crate::connection::{
    ClientConnectionArtifactState, ClientConnectionPlan, ClientConnectionResult,
    ClientConnectionRollback, connect_client, plan_client_connection,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::future::Future;
use std::path::{Path, PathBuf};

pub const SETUP_LIMITATIONS: &[&str] = &[
    "Setup configures static initialization and a read-only client connection only.",
    "It does not authorize UNSANDBOXED execution, reload the client, or prove repository behavior.",
    "Setup has no cross-process filesystem lock. Concurrent edits can be overwritten during lock regeneration or removed between a rollback byte check and unlink; run only while the trusted repository tree is stable.",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RepositorySetupRollback {
    pub status: String,
    pub removed: Vec<String>,
    pub unresolved: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RepositorySetupArtifact {
    pub owner: String,
    pub path: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RepositorySetupResult {
    pub status: String,
    pub client: String,
    pub mode: String,
    pub init: Value,
    pub connection: ClientConnectionResult,
    pub artifacts: Vec<RepositorySetupArtifact>,
    pub rollback: RepositorySetupRollback,
    pub limitations: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_codes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_actions: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic_paths: Option<Vec<String>>,
}

fn failed_init_preflight() -> Value {
    json!({
        "schemaVersion": "1.0.0",
        "status": "CONFLICT",
        "reasonCodes": ["INIT_PREFLIGHT_FAILED"],
        "detections": {
            "packageManager": Value::Null,
            "framework": Value::Null,
            "testCommand": Value::Null,
            "ciProviders": [],
            "adapterRecommendation": "unavailable",
            "reasonCodes": ["INIT_PREFLIGHT_FAILED"],
        },
        "actions": [],
        "files": [],
        "requiredOperatorInputs": ["worlds", "candidates"],
        "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
    })
}

pub fn extract_init_plan_summary(init_plan: &Value) -> (String, Vec<String>) {
    let status = init_plan
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("CONFLICT")
        .to_string();
    let reason_codes: Vec<String> = init_plan
        .get("reasonCodes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    (status, reason_codes)
}

pub fn setup_init_result(mut result: Value) -> Value {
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

fn connection_preflight_diagnostic(code: &str, cli_entry: &str) -> (String, Vec<String>, String) {
    let resolved_cli = if Path::new(cli_entry).is_absolute() {
        PathBuf::from(cli_entry)
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(cli_entry)
    };
    let skill_path = resolved_cli
        .parent()
        .and_then(Path::parent)
        .map(|p| p.join("integrations").join("skill").join("SKILL.md"))
        .unwrap_or_else(|| PathBuf::from("integrations/skill/SKILL.md"));
    let skill_str = skill_path.to_string_lossy().into_owned();
    match code {
        "CONNECT_BUILD_REQUIRED" => (
            "CONNECTION_BUILD_REQUIRED".to_string(),
            vec![resolved_cli.to_string_lossy().into_owned()],
            "Ensure the assertledger executable exists (or set ASSERTLEDGER_BIN), then rerun setup."
                .to_string(),
        ),
        "CONNECT_SKILL_REQUIRED" => (
            "CONNECTION_SKILL_REQUIRED".to_string(),
            vec![skill_str],
            "Restore integrations/skill/SKILL.md from the installed package, then rerun setup."
                .to_string(),
        ),
        "CONNECT_SKILL_PATH_UNSAFE" => (
            "CONNECTION_SKILL_PATH_UNSAFE".to_string(),
            vec![skill_str],
            "Replace the packaged skill path with a regular file, then rerun setup.".to_string(),
        ),
        "CONNECT_CLIENT_UNSUPPORTED" => (
            "CONNECTION_CLIENT_UNSUPPORTED".to_string(),
            Vec::new(),
            "Choose a supported client (codex, claude-code, mcp-json, cursor, or vscode), then rerun setup.".to_string(),
        ),
        _ => (
            "CONNECTION_PREFLIGHT_FAILED".to_string(),
            Vec::new(),
            "Inspect the installed package and client configuration paths, then rerun setup."
                .to_string(),
        ),
    }
}

fn rel_posix(root: &Path, target: &Path) -> String {
    target
        .strip_prefix(root)
        .unwrap_or(target)
        .to_string_lossy()
        .replace('\\', "/")
}

fn rollback_created_init_files(
    root: &Path,
    plan: &Value,
    owned_paths: &[PathBuf],
    changed_unowned_paths: &[PathBuf],
) -> RepositorySetupRollback {
    let mut removed = Vec::new();
    let mut unresolved: Vec<String> = changed_unowned_paths
        .iter()
        .map(|p| rel_posix(root, p))
        .collect();
    let planned_files = plan.get("files").and_then(Value::as_array);

    for owned in owned_paths {
        let rel = rel_posix(root, owned);
        let planned_content = planned_files.and_then(|arr| {
            arr.iter()
                .find(|f| f.get("path").and_then(Value::as_str) == Some(rel.as_str()))
                .and_then(|f| f.get("content").and_then(Value::as_str))
        });
        let Some(expected) = planned_content else {
            unresolved.push(rel);
            continue;
        };
        match std::fs::symlink_metadata(owned) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => removed.push(rel),
            Err(_) => unresolved.push(rel),
            Ok(meta) => {
                if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                    unresolved.push(rel);
                    continue;
                }
                match std::fs::read(owned) {
                    Ok(bytes) if bytes == expected.as_bytes() => {
                        if std::fs::remove_file(owned).is_ok() {
                            removed.push(rel);
                        } else {
                            unresolved.push(rel);
                        }
                    }
                    _ => unresolved.push(rel),
                }
            }
        }
    }
    removed.sort();
    unresolved.sort();
    RepositorySetupRollback {
        status: if unresolved.is_empty() {
            "COMPLETE"
        } else {
            "PARTIAL"
        }
        .to_string(),
        removed,
        unresolved,
    }
}

fn merge_rollback(
    root: &Path,
    init_rb: &RepositorySetupRollback,
    conn_rb: &ClientConnectionRollback,
) -> RepositorySetupRollback {
    let mut removed = init_rb.removed.clone();
    for p in &conn_rb.removed {
        removed.push(rel_posix(root, Path::new(p)));
    }
    removed.sort();
    let mut unresolved = init_rb.unresolved.clone();
    for p in &conn_rb.unresolved {
        unresolved.push(rel_posix(root, Path::new(p)));
    }
    unresolved.sort();
    RepositorySetupRollback {
        status: if unresolved.is_empty() {
            "COMPLETE"
        } else {
            "PARTIAL"
        }
        .to_string(),
        removed,
        unresolved,
    }
}

fn rollback_artifact_state(
    root: &Path,
    artifact: &RepositorySetupArtifact,
    rollback: &RepositorySetupRollback,
) -> String {
    let rel = rel_posix(root, Path::new(&artifact.path));
    if rollback.removed.contains(&rel) {
        "ROLLED_BACK".to_string()
    } else if rollback.unresolved.contains(&rel) {
        "PARTIAL".to_string()
    } else {
        artifact.state.clone()
    }
}

pub fn no_rollback() -> RepositorySetupRollback {
    RepositorySetupRollback {
        status: "NOT_REQUIRED".to_string(),
        removed: Vec::new(),
        unresolved: Vec::new(),
    }
}

fn conflict_connection(client: &str) -> ClientConnectionResult {
    ClientConnectionResult {
        client: client.to_string(),
        status: "CONFLICT".to_string(),
        artifacts: Vec::new(),
        reason_codes: None,
        diagnostic_paths: None,
    }
}

struct SetupEnvelope {
    client: String,
    mode: String,
    limitations: Vec<String>,
}

impl SetupEnvelope {
    fn preflight_conflict(
        self,
        init: Value,
        artifacts: Vec<RepositorySetupArtifact>,
        reason_codes: Vec<String>,
        next_action: String,
        diagnostic_paths: Vec<String>,
    ) -> RepositorySetupResult {
        let connection = conflict_connection(&self.client);
        RepositorySetupResult {
            status: "CONFLICT".to_string(),
            client: self.client,
            mode: self.mode,
            init,
            connection,
            artifacts,
            rollback: no_rollback(),
            limitations: self.limitations,
            reason_codes: Some(reason_codes),
            next_actions: Some(vec![next_action]),
            diagnostic_paths: Some(diagnostic_paths),
        }
    }
}

pub type SetupDiagnostics = (
    Option<Vec<String>>,
    Option<Vec<String>>,
    Option<Vec<String>>,
);

pub fn collect_setup_diagnostics(
    init_status: &str,
    init_reason_codes: &[String],
    conn_plan: &ClientConnectionPlan,
    resolved_root_str: &str,
) -> SetupDiagnostics {
    let mut combined_reasons: Vec<String> = Vec::new();
    if init_status == "CONFLICT" || init_status == "BLOCKED" {
        for r in init_reason_codes {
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
    if combined_reasons.is_empty() {
        return (None, None, None);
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
        diag_paths.push(resolved_root_str.to_string());
    }
    if let Some(ref cp) = conn_plan.diagnostic_paths {
        diag_paths.extend(cp.iter().cloned());
    }
    (Some(combined_reasons), Some(next_actions), Some(diag_paths))
}

pub fn collect_planned_setup_artifacts(
    init_plan: &Value,
    init_status: &str,
    resolved_root: &Path,
    conn_plan: &ClientConnectionPlan,
) -> Vec<RepositorySetupArtifact> {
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
    artifacts
}

struct SetupWriteContext<'a> {
    resolved_root: &'a Path,
    resolved_root_str: &'a str,
    cli_entry: &'a str,
    init_plan: Value,
    conn_plan: ClientConnectionPlan,
    artifacts: Vec<RepositorySetupArtifact>,
    diagnostics: SetupDiagnostics,
}

struct AppliedInitPaths {
    created: Vec<PathBuf>,
    updated: Vec<PathBuf>,
}

fn handle_connection_apply_error(
    env: SetupEnvelope,
    resolved_root: &Path,
    applied_init: Value,
    conn_result: ClientConnectionResult,
    artifacts: &[RepositorySetupArtifact],
    init_paths: &AppliedInitPaths,
    err_rollback: &crate::connection::ClientConnectionRollback,
) -> RepositorySetupResult {
    let init_rb = rollback_created_init_files(
        resolved_root,
        &applied_init,
        &init_paths.created,
        &init_paths.updated,
    );
    let rb = merge_rollback(resolved_root, &init_rb, err_rollback);
    let updated_arts = artifacts
        .iter()
        .map(|a| RepositorySetupArtifact {
            owner: a.owner.clone(),
            path: a.path.clone(),
            state: rollback_artifact_state(resolved_root, a, &rb),
        })
        .collect();
    let diag: Vec<String> = rb
        .unresolved
        .iter()
        .map(|r| resolved_root.join(r).to_string_lossy().into_owned())
        .collect();
    RepositorySetupResult {
        status: "PARTIAL_FAILURE".to_string(),
        client: env.client,
        mode: env.mode,
        init: applied_init,
        connection: conn_result,
        artifacts: updated_arts,
        rollback: rb,
        limitations: env.limitations,
        reason_codes: Some(vec!["CONNECTION_APPLY_FAILED".to_string()]),
        next_actions: Some(vec![
            "Inspect rollback details, resolve unresolved paths, then rerun setup.".to_string(),
        ]),
        diagnostic_paths: Some(diag),
    }
}

async fn apply_setup_write<FApply, FutApply>(
    env: SetupEnvelope,
    ctx: SetupWriteContext<'_>,
    apply_init: FApply,
) -> RepositorySetupResult
where
    FApply: FnOnce(String) -> FutApply,
    FutApply: Future<Output = Result<Value, String>>,
{
    let (rc_opt, na_opt, dp_opt) = ctx.diagnostics;
    let applied_init = match apply_init(ctx.resolved_root_str.to_string()).await {
        Ok(v) => setup_init_result(v),
        Err(_) => {
            let rb = rollback_created_init_files(ctx.resolved_root, &ctx.init_plan, &[], &[]);
            return RepositorySetupResult {
                status: "PARTIAL_FAILURE".to_string(),
                client: env.client,
                mode: env.mode,
                init: ctx.init_plan,
                connection: ctx.conn_plan.result,
                artifacts: ctx.artifacts,
                rollback: rb,
                limitations: env.limitations,
                reason_codes: Some(vec!["INIT_APPLY_FAILED".to_string()]),
                next_actions: Some(vec![
                    "Inspect rollback details, resolve unresolved paths, then rerun setup."
                        .to_string(),
                ]),
                diagnostic_paths: Some(Vec::new()),
            };
        }
    };

    let applied_init_status = applied_init
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("CONFLICT")
        .to_string();
    if applied_init_status == "CONFLICT" || applied_init_status == "BLOCKED" {
        return RepositorySetupResult {
            status: applied_init_status,
            client: env.client,
            mode: env.mode,
            init: applied_init,
            connection: ctx.conn_plan.result,
            artifacts: ctx.artifacts,
            rollback: no_rollback(),
            limitations: env.limitations,
            reason_codes: rc_opt,
            next_actions: na_opt,
            diagnostic_paths: dp_opt,
        };
    }

    let init_paths = partition_applied_init_paths(ctx.resolved_root, &applied_init);

    let applied_connection =
        match connect_client(ctx.resolved_root_str, ctx.cli_entry, &env.client, true).await {
            Ok(res) => res,
            Err(err) => {
                return handle_connection_apply_error(
                    env,
                    ctx.resolved_root,
                    applied_init,
                    ctx.conn_plan.result,
                    &ctx.artifacts,
                    &init_paths,
                    &err.rollback,
                );
            }
        };

    if applied_connection.status == "CONFLICT" {
        return handle_connection_apply_conflict(
            env,
            ctx.resolved_root,
            applied_init,
            applied_connection,
            &ctx.artifacts,
            &init_paths,
        );
    }

    let final_artifacts = ctx
        .artifacts
        .into_iter()
        .map(|mut a| {
            a.state = if a.state == "WOULD_CREATE" {
                "CREATED".to_string()
            } else {
                "UNCHANGED".to_string()
            };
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

    RepositorySetupResult {
        status: final_status,
        client: env.client,
        mode: env.mode,
        init: applied_init,
        connection: applied_connection,
        artifacts: final_artifacts,
        rollback: no_rollback(),
        limitations: env.limitations,
        reason_codes: rc_opt,
        next_actions: na_opt,
        diagnostic_paths: dp_opt,
    }
}

fn partition_applied_init_paths(resolved_root: &Path, applied_init: &Value) -> AppliedInitPaths {
    let mut created = Vec::new();
    let mut updated = Vec::new();
    if let Some(arr) = applied_init.get("actions").and_then(Value::as_array) {
        for action in arr {
            let Some(rel) = action.get("path").and_then(Value::as_str) else {
                continue;
            };
            let full = resolved_root.join(rel);
            if action.get("kind").and_then(Value::as_str) == Some("CREATE") {
                created.push(full);
            } else {
                updated.push(full);
            }
        }
    }
    AppliedInitPaths { created, updated }
}

fn handle_connection_apply_conflict(
    env: SetupEnvelope,
    resolved_root: &Path,
    applied_init: Value,
    applied_connection: ClientConnectionResult,
    artifacts: &[RepositorySetupArtifact],
    init_paths: &AppliedInitPaths,
) -> RepositorySetupResult {
    let rb = rollback_created_init_files(
        resolved_root,
        &applied_init,
        &init_paths.created,
        &init_paths.updated,
    );
    let updated_arts = artifacts
        .iter()
        .map(|a| RepositorySetupArtifact {
            owner: a.owner.clone(),
            path: a.path.clone(),
            state: if a.owner == "connection" {
                "CONFLICT".to_string()
            } else {
                rollback_artifact_state(resolved_root, a, &rb)
            },
        })
        .collect();
    let applied_rcs = applied_connection
        .reason_codes
        .clone()
        .unwrap_or_else(|| vec!["CONNECTION_APPLY_CONFLICT".to_string()]);
    let status = if rb.status == "COMPLETE" {
        "CONFLICT"
    } else {
        "PARTIAL_FAILURE"
    }
    .to_string();
    RepositorySetupResult {
        status,
        client: env.client,
        mode: env.mode,
        init: applied_init,
        connection: applied_connection,
        artifacts: updated_arts,
        rollback: rb,
        limitations: env.limitations,
        reason_codes: Some(applied_rcs),
        next_actions: Some(vec![
            "Inspect conflicting client artifacts, then rerun setup.".to_string(),
        ]),
        diagnostic_paths: None,
    }
}

fn finish_non_write_setup(
    env: SetupEnvelope,
    init_status: &str,
    init_plan: Value,
    conn_plan: ClientConnectionPlan,
    artifacts: Vec<RepositorySetupArtifact>,
    diagnostics: SetupDiagnostics,
) -> RepositorySetupResult {
    let status = if init_status == "CONFLICT" || conn_plan.result.status == "CONFLICT" {
        "CONFLICT"
    } else if init_status == "BLOCKED" {
        "BLOCKED"
    } else if artifacts.iter().all(|a| a.state == "UNCHANGED") {
        "UNCHANGED"
    } else {
        "WOULD_CREATE"
    };
    let (rc_opt, na_opt, dp_opt) = diagnostics;
    RepositorySetupResult {
        status: status.to_string(),
        client: env.client,
        mode: env.mode,
        init: init_plan,
        connection: conn_plan.result,
        artifacts,
        rollback: no_rollback(),
        limitations: env.limitations,
        reason_codes: rc_opt,
        next_actions: na_opt,
        diagnostic_paths: dp_opt,
    }
}

/// Port of `setupRepository` (`src/engine/setup.ts:223`).
pub async fn setup_repository_with<FPlan, FutPlan, FApply, FutApply>(
    root: &str,
    cli_entry: &str,
    client: &str,
    write: bool,
    plan_init: FPlan,
    apply_init: FApply,
) -> RepositorySetupResult
where
    FPlan: FnOnce(String) -> FutPlan,
    FutPlan: Future<Output = Result<Value, String>>,
    FApply: FnOnce(String) -> FutApply,
    FutApply: Future<Output = Result<Value, String>>,
{
    let env = SetupEnvelope {
        client: client.to_string(),
        mode: if write { "write" } else { "dry-run" }.to_string(),
        limitations: SETUP_LIMITATIONS.iter().map(|s| (*s).to_string()).collect(),
    };
    let requested_root = if Path::new(root).is_absolute() {
        PathBuf::from(root)
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(root)
    };
    let requested_root_str = requested_root.to_string_lossy().into_owned();

    let init_plan = match plan_init(root.to_string()).await {
        Ok(v) => setup_init_result(v),
        Err(_) => {
            return env.preflight_conflict(
                failed_init_preflight(),
                Vec::new(),
                vec!["INIT_PREFLIGHT_FAILED".to_string()],
                "Inspect repository readability and permissions, then rerun setup.".to_string(),
                vec![requested_root_str],
            );
        }
    };

    let (init_status, init_reason_codes) = extract_init_plan_summary(&init_plan);

    if init_status == "CONFLICT"
        && init_reason_codes
            .iter()
            .any(|c| c == "REPOSITORY_ROOT_INVALID")
    {
        return env.preflight_conflict(
            init_plan,
            Vec::new(),
            init_reason_codes,
            "Provide an existing readable repository directory, then rerun setup.".to_string(),
            vec![requested_root_str],
        );
    }

    let resolved_root = match node_realpath(Path::new(root)) {
        Ok(p) => p,
        Err(_) => {
            return env.preflight_conflict(
                init_plan,
                Vec::new(),
                vec!["SETUP_ROOT_RESOLUTION_FAILED".to_string()],
                "Restore the repository directory, then rerun setup.".to_string(),
                vec![requested_root_str],
            );
        }
    };
    let resolved_root_str = resolved_root.to_string_lossy().into_owned();

    let conn_plan: ClientConnectionPlan =
        match plan_client_connection(&resolved_root_str, cli_entry, client).await {
            Ok(p) => p,
            Err(err) => {
                let init_artifacts = collect_planned_setup_artifacts(
                    &init_plan,
                    &init_status,
                    &resolved_root,
                    &ClientConnectionPlan {
                        result: conflict_connection(client),
                        states: Vec::new(),
                        reason_codes: None,
                        diagnostic_paths: None,
                    },
                );
                let (rc, paths, action) = connection_preflight_diagnostic(&err, cli_entry);
                return env.preflight_conflict(init_plan, init_artifacts, vec![rc], action, paths);
            }
        };

    let artifacts =
        collect_planned_setup_artifacts(&init_plan, &init_status, &resolved_root, &conn_plan);
    let diagnostics = collect_setup_diagnostics(
        &init_status,
        &init_reason_codes,
        &conn_plan,
        &resolved_root_str,
    );

    if init_status == "CONFLICT"
        || conn_plan.result.status == "CONFLICT"
        || init_status == "BLOCKED"
        || !write
    {
        return finish_non_write_setup(
            env,
            &init_status,
            init_plan,
            conn_plan,
            artifacts,
            diagnostics,
        );
    }

    let ctx = SetupWriteContext {
        resolved_root: &resolved_root,
        resolved_root_str: &resolved_root_str,
        cli_entry,
        init_plan,
        conn_plan,
        artifacts,
        diagnostics,
    };
    apply_setup_write(env, ctx, apply_init).await
}
