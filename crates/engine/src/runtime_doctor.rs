//! Runtime doctor check orchestration (`src/engine/runtime-doctor.ts`).
//!
//! Safety invariant: runtime probes require explicit authorization
//! (`allow_unsafe_execution == true`) because they execute UNSANDBOXED trusted-local processes.

use crate::common::compare_ordinal;
use serde::{Deserialize, Serialize};
use std::future::Future;

const BUN_LIMITATION: &str = "Runtime doctor uses controlled synthetic Bun callback probes and does not run repository tests or prove campaign evidence.";
const NODE_LIMITATION: &str = "Runtime doctor uses controlled synthetic node:test probes and does not run repository tests or prove campaign evidence.";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeDoctorCheck {
    pub id: String,
    pub status: String,
    pub reason_code: Option<String>,
    pub summary: String,
    pub next_action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeDoctorResult {
    pub schema_version: String,
    pub status: String,
    pub execution_mode: String,
    pub repository_root: String,
    pub adapter: Option<String>,
    pub node_version: Option<String>,
    pub checks: Vec<RuntimeDoctorCheck>,
    pub reason_codes: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeDoctorResultV2 {
    pub schema_version: String,
    pub status: String,
    pub execution_mode: String,
    pub repository_root: String,
    pub adapter: Option<String>,
    pub node_version: Option<String>,
    pub bun_version: Option<String>,
    pub checks: Vec<RuntimeDoctorCheck>,
    pub reason_codes: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct InitConfigurationSummary {
    pub status: String,
    pub framework: Option<String>,
    pub adapter_recommendation: String,
}

fn make_check(
    id: &str,
    status: &str,
    summary: impl Into<String>,
    reason_code: Option<&str>,
    next_action: Option<&str>,
) -> RuntimeDoctorCheck {
    RuntimeDoctorCheck {
        id: id.to_string(),
        status: status.to_string(),
        reason_code: reason_code.map(String::from),
        summary: summary.into(),
        next_action: next_action.map(String::from),
    }
}

fn collect_blocked_reason_codes(checks: &[RuntimeDoctorCheck]) -> Vec<String> {
    let mut codes: Vec<String> = checks
        .iter()
        .filter(|c| c.status == "BLOCKED")
        .filter_map(|c| c.reason_code.clone())
        .collect();
    codes.sort_by(|a, b| compare_ordinal(a, b));
    codes.dedup();
    codes
}

fn finish_bun_doctor(
    repository_root: &str,
    mut checks: Vec<RuntimeDoctorCheck>,
    adapter: Option<&str>,
    bun_version: Option<String>,
) -> RuntimeDoctorResultV2 {
    let reason_codes = collect_blocked_reason_codes(&checks);
    checks.push(make_check(
        "repository-campaign",
        "LIMITATION",
        BUN_LIMITATION,
        Some("RUNTIME_REPOSITORY_TESTS_NOT_EXECUTED"),
        Some("Run an explicitly authorized AssertLedger v3 verification campaign."),
    ));
    RuntimeDoctorResultV2 {
        schema_version: "2.0.0".to_string(),
        status: if reason_codes.is_empty() {
            "READY"
        } else {
            "BLOCKED"
        }
        .to_string(),
        execution_mode: "UNSANDBOXED_TRUSTED_LOCAL".to_string(),
        repository_root: repository_root.to_string(),
        adapter: adapter.map(String::from),
        node_version: None,
        bun_version,
        checks,
        reason_codes,
        limitations: vec![BUN_LIMITATION.to_string()],
    }
}

fn finish_node_doctor(
    repository_root: &str,
    mut checks: Vec<RuntimeDoctorCheck>,
    adapter: Option<&str>,
    node_version: Option<String>,
) -> RuntimeDoctorResult {
    let reason_codes = collect_blocked_reason_codes(&checks);
    checks.push(make_check(
        "repository-campaign",
        "LIMITATION",
        NODE_LIMITATION,
        Some("RUNTIME_REPOSITORY_TESTS_NOT_EXECUTED"),
        Some("Run an explicitly authorized AssertLedger verification campaign to evaluate repository tests."),
    ));
    RuntimeDoctorResult {
        schema_version: "1.0.0".to_string(),
        status: if reason_codes.is_empty() {
            "READY"
        } else {
            "BLOCKED"
        }
        .to_string(),
        execution_mode: "UNSANDBOXED_TRUSTED_LOCAL".to_string(),
        repository_root: repository_root.to_string(),
        adapter: adapter.map(String::from),
        node_version,
        checks,
        reason_codes,
        limitations: vec![NODE_LIMITATION.to_string()],
    }
}

struct RuntimeProbeMessages {
    dep_fail_summary: &'static str,
    dep_fail_code: &'static str,
    dep_fail_action: &'static str,
    dep_pass_summary: &'static str,
    ws_fail_summary: &'static str,
    ws_fail_action: &'static str,
    ws_pass_summary: &'static str,
    preflight_fail_summary: &'static str,
    preflight_fail_code: &'static str,
    preflight_fail_action: &'static str,
    preflight_pass_summary: &'static str,
}

async fn run_runtime_probe_steps<F2, Fut2, F3, Fut3, F4, Fut4>(
    checks: &mut Vec<RuntimeDoctorCheck>,
    msgs: &RuntimeProbeMessages,
    probe_dependencies: F2,
    probe_temporary_workspace: F3,
    run_synthetic_preflight: F4,
) where
    F2: FnOnce() -> Fut2,
    Fut2: Future<Output = Result<(), String>>,
    F3: FnOnce() -> Fut3,
    Fut3: Future<Output = Result<(), String>>,
    F4: FnOnce() -> Fut4,
    Fut4: Future<Output = Result<(), String>>,
{
    if probe_dependencies().await.is_err() {
        checks.push(make_check(
            "dependencies",
            "BLOCKED",
            msgs.dep_fail_summary,
            Some(msgs.dep_fail_code),
            Some(msgs.dep_fail_action),
        ));
        return;
    }
    checks.push(make_check(
        "dependencies",
        "PASS",
        msgs.dep_pass_summary,
        None,
        None,
    ));

    if probe_temporary_workspace().await.is_err() {
        checks.push(make_check(
            "temporary-workspace",
            "BLOCKED",
            msgs.ws_fail_summary,
            Some("RUNTIME_TEMPORARY_WORKSPACE_UNAVAILABLE"),
            Some(msgs.ws_fail_action),
        ));
        return;
    }
    checks.push(make_check(
        "temporary-workspace",
        "PASS",
        msgs.ws_pass_summary,
        None,
        None,
    ));

    if run_synthetic_preflight().await.is_err() {
        checks.push(make_check(
            "synthetic-preflight",
            "BLOCKED",
            msgs.preflight_fail_summary,
            Some(msgs.preflight_fail_code),
            Some(msgs.preflight_fail_action),
        ));
        return;
    }
    checks.push(make_check(
        "synthetic-preflight",
        "PASS",
        msgs.preflight_pass_summary,
        None,
        None,
    ));
}

const BUN_PROBE_MESSAGES: RuntimeProbeMessages = RuntimeProbeMessages {
    dep_fail_summary: "The Bun test module could not be loaded.",
    dep_fail_code: "RUNTIME_BUN_DEPENDENCY_UNAVAILABLE",
    dep_fail_action: "Repair the Bun installation and rerun runtime doctor.",
    dep_pass_summary: "bun:test is available.",
    ws_fail_summary: "A disposable runtime workspace could not be created and cleaned up.",
    ws_fail_action: "Grant access to the operating-system temporary directory.",
    ws_pass_summary: "Disposable workspace is available.",
    preflight_fail_summary: "Bun callback or assertion probes failed.",
    preflight_fail_code: "RUNTIME_BUN_PREFLIGHT_FAILED",
    preflight_fail_action: "Reinstall AssertLedger and rerun runtime doctor.",
    preflight_pass_summary: "Bun callback probes passed.",
};

const NODE_PROBE_MESSAGES: RuntimeProbeMessages = RuntimeProbeMessages {
    dep_fail_summary: "The built-in node:test dependency could not be loaded by the resolved executable.",
    dep_fail_code: "RUNTIME_DEPENDENCY_UNAVAILABLE",
    dep_fail_action: "Repair the Node.js installation and rerun runtime doctor.",
    dep_pass_summary: "The built-in node:test dependency is available.",
    ws_fail_summary: "A disposable runtime workspace could not be created, written, and cleaned up.",
    ws_fail_action: "Grant the current user access to the operating-system temporary directory.",
    ws_pass_summary: "A disposable workspace was created and cleaned up.",
    preflight_fail_summary: "Controlled reporter, discovery, liveness, or attribution probes failed.",
    preflight_fail_code: "RUNTIME_PREFLIGHT_FAILED",
    preflight_fail_action: "Reinstall AssertLedger and rerun runtime doctor before starting a campaign.",
    preflight_pass_summary: "Controlled discovery and liveness passed; assertion failure was attributed and generic throw was not.",
};

/// Port of `runBunRuntimeDoctorChecks` (`src/engine/runtime-doctor.ts:81`).
pub async fn run_bun_runtime_doctor_checks<F1, Fut1, F2, Fut2, F3, Fut3, F4, Fut4>(
    repository_root: &str,
    configuration: &InitConfigurationSummary,
    probe_executable: F1,
    probe_dependencies: F2,
    probe_temporary_workspace: F3,
    run_synthetic_preflight: F4,
) -> RuntimeDoctorResultV2
where
    F1: FnOnce() -> Fut1,
    Fut1: Future<Output = Result<String, String>>,
    F2: FnOnce() -> Fut2,
    Fut2: Future<Output = Result<(), String>>,
    F3: FnOnce() -> Fut3,
    Fut3: Future<Output = Result<(), String>>,
    F4: FnOnce() -> Fut4,
    Fut4: Future<Output = Result<(), String>>,
{
    let mut checks = vec![make_check(
        "authorization",
        "PASS",
        "UNSANDBOXED trusted-local runtime probing was authorized.",
        None,
        None,
    )];
    if configuration.status != "UNCHANGED" {
        let stale = configuration.status == "WOULD_CREATE" || configuration.status == "CREATED";
        checks.push(make_check(
            "configuration",
            "BLOCKED",
            "Bun adapter configuration does not match the repository evidence.",
            Some(if stale {
                "RUNTIME_CONFIGURATION_STALE"
            } else {
                "RUNTIME_CONFIGURATION_BLOCKED"
            }),
            Some("Run assertledger init and repair the reported configuration or lock."),
        ));
        return finish_bun_doctor(repository_root, checks, None, None);
    }
    checks.push(make_check(
        "configuration",
        "PASS",
        "Bun adapter configuration and lock are current.",
        None,
        None,
    ));
    if configuration.framework.as_deref() != Some("bun:test")
        || configuration.adapter_recommendation != "bun-test"
    {
        checks.push(make_check(
            "adapter",
            "BLOCKED",
            "The generated adapter is not the official Bun test profile.",
            Some("RUNTIME_ADAPTER_UNSUPPORTED"),
            Some("Generate the Bun test adapter with assertledger init."),
        ));
        return finish_bun_doctor(repository_root, checks, None, None);
    }
    checks.push(make_check(
        "adapter",
        "PASS",
        "The official Bun test adapter is configured.",
        None,
        None,
    ));

    let bun_version = match probe_executable().await {
        Ok(v) => v,
        Err(err) => {
            let unsupported = err == "BUN_TEST_VERSION_UNSUPPORTED";
            checks.push(make_check(
                "executable",
                "BLOCKED",
                if unsupported {
                    "The resolved Bun version is unsupported."
                } else {
                    "Bun is unavailable."
                },
                Some(if unsupported {
                    "RUNTIME_BUN_VERSION_UNSUPPORTED"
                } else {
                    "RUNTIME_BUN_EXECUTABLE_UNAVAILABLE"
                }),
                Some("Install the qualified Bun release and rerun runtime doctor."),
            ));
            return finish_bun_doctor(repository_root, checks, Some("bun:test"), None);
        }
    };
    checks.push(make_check(
        "executable",
        "PASS",
        format!("Resolved Bun {bun_version}."),
        None,
        None,
    ));

    run_runtime_probe_steps(
        &mut checks,
        &BUN_PROBE_MESSAGES,
        probe_dependencies,
        probe_temporary_workspace,
        run_synthetic_preflight,
    )
    .await;
    finish_bun_doctor(repository_root, checks, Some("bun:test"), Some(bun_version))
}

fn check_node_configuration_and_adapter(
    configuration: &InitConfigurationSummary,
    checks: &mut Vec<RuntimeDoctorCheck>,
) -> bool {
    if configuration.status != "UNCHANGED" {
        let stale = configuration.status == "WOULD_CREATE" || configuration.status == "CREATED";
        checks.push(make_check(
            "configuration",
            "BLOCKED",
            if stale {
                "AssertLedger configuration does not match the current repository evidence."
            } else {
                "AssertLedger configuration is blocked or conflicted."
            },
            Some(if stale {
                "RUNTIME_CONFIGURATION_STALE"
            } else {
                "RUNTIME_CONFIGURATION_BLOCKED"
            }),
            Some("Run assertledger doctor --json, then apply or repair the reported initialization plan."),
        ));
        return false;
    }
    checks.push(make_check(
        "configuration",
        "PASS",
        "AssertLedger configuration and lock evidence are current.",
        None,
        None,
    ));

    if configuration.framework.as_deref() != Some("node:test")
        || configuration.adapter_recommendation != "node-test"
    {
        checks.push(make_check(
            "adapter",
            "BLOCKED",
            "Runtime doctor 1.0 supports only the generated official node:test adapter.",
            Some("RUNTIME_ADAPTER_UNSUPPORTED"),
            Some("Use static doctor output or configure a supported node:test repository."),
        ));
        return false;
    }
    checks.push(make_check(
        "adapter",
        "PASS",
        "The generated official node:test adapter is supported.",
        None,
        None,
    ));
    true
}

/// Port of `runRuntimeDoctorChecks` (`src/engine/runtime-doctor.ts:255`).
pub async fn run_runtime_doctor_checks<F0, Fut0, F1, Fut1, F2, Fut2, F3, Fut3, F4, Fut4>(
    repository_root: &str,
    allow_unsafe_execution: bool,
    inspect_configuration: F0,
    probe_executable: F1,
    probe_dependencies: F2,
    probe_temporary_workspace: F3,
    run_synthetic_preflight: F4,
) -> RuntimeDoctorResult
where
    F0: FnOnce() -> Fut0,
    Fut0: Future<Output = Result<InitConfigurationSummary, String>>,
    F1: FnOnce() -> Fut1,
    Fut1: Future<Output = Result<String, String>>,
    F2: FnOnce() -> Fut2,
    Fut2: Future<Output = Result<(), String>>,
    F3: FnOnce() -> Fut3,
    Fut3: Future<Output = Result<(), String>>,
    F4: FnOnce() -> Fut4,
    Fut4: Future<Output = Result<(), String>>,
{
    let mut checks = Vec::new();
    if !allow_unsafe_execution {
        checks.push(make_check(
            "authorization",
            "BLOCKED",
            "Runtime probes require explicit authorization because they execute UNSANDBOXED trusted-local processes.",
            Some("RUNTIME_EXECUTION_NOT_AUTHORIZED"),
            Some("Rerun with --runtime --allow-unsafe-execution only for a trusted local repository."),
        ));
        return finish_node_doctor(repository_root, checks, None, None);
    }
    checks.push(make_check(
        "authorization",
        "PASS",
        "UNSANDBOXED trusted-local runtime probing was explicitly authorized.",
        None,
        None,
    ));

    let configuration = match inspect_configuration().await {
        Ok(cfg) => cfg,
        Err(_) => {
            checks.push(make_check(
                "configuration",
                "BLOCKED",
                "Repository configuration could not be inspected safely.",
                Some("RUNTIME_CONFIGURATION_UNAVAILABLE"),
                Some("Run assertledger doctor --json and resolve its static diagnostics."),
            ));
            return finish_node_doctor(repository_root, checks, None, None);
        }
    };
    if !check_node_configuration_and_adapter(&configuration, &mut checks) {
        return finish_node_doctor(repository_root, checks, None, None);
    }

    let node_version = match probe_executable().await {
        Ok(v) => v,
        Err(err) => {
            let unsupported = err == "NODE_TEST_VERSION_UNSUPPORTED";
            checks.push(make_check(
                "executable",
                "BLOCKED",
                if unsupported {
                    "The resolved Node.js version is unsupported."
                } else {
                    "Node.js is unavailable or could not be resolved consistently."
                },
                Some(if unsupported {
                    "RUNTIME_NODE_VERSION_UNSUPPORTED"
                } else {
                    "RUNTIME_EXECUTABLE_UNAVAILABLE"
                }),
                Some("Install Node.js 22.15 or newer and rerun runtime doctor."),
            ));
            return finish_node_doctor(repository_root, checks, Some("node:test"), None);
        }
    };
    checks.push(make_check(
        "executable",
        "PASS",
        format!("Resolved a supported Node.js {node_version} executable."),
        None,
        None,
    ));

    run_runtime_probe_steps(
        &mut checks,
        &NODE_PROBE_MESSAGES,
        probe_dependencies,
        probe_temporary_workspace,
        run_synthetic_preflight,
    )
    .await;
    finish_node_doctor(
        repository_root,
        checks,
        Some("node:test"),
        Some(node_version),
    )
}
