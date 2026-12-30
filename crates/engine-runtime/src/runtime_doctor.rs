//! Live runtime doctor probing (`src/engine/index.ts:doctorRepositoryRuntime`).

use crate::bun_verify::execute_bun_test_observation;
use crate::node_test_runtime::run_node_test_runtime_preflight;
use crate::process::{ProcessInput, ProcessOutcome, run_process};
use assertledger_engine::adapters::node_test_reporter::NODE_TEST_REPORTER_SOURCE;
use assertledger_engine::engine::{RepositoryInitOptions, initialize_repository};
use assertledger_engine::runtime_doctor::{
    InitConfigurationSummary, RuntimeDoctorResult, RuntimeDoctorResultV2,
    run_bun_runtime_doctor_checks, run_runtime_doctor_checks,
};
use indexmap::IndexMap;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const CONTROLLED_REPORT_MAXIMUM_BYTES: usize = 64 * 1024;
static DOCTOR_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub enum RuntimeDoctorOutcome {
    Node(RuntimeDoctorResult),
    Bun(RuntimeDoctorResultV2),
}

impl RuntimeDoctorOutcome {
    pub fn status(&self) -> &str {
        match self {
            Self::Node(r) => &r.status,
            Self::Bun(r) => &r.status,
        }
    }

    pub fn to_json_value(&self) -> Result<Value, String> {
        match self {
            Self::Node(r) => serde_json::to_value(r).map_err(|e| e.to_string()),
            Self::Bun(r) => serde_json::to_value(r).map_err(|e| e.to_string()),
        }
    }

    /// Projects into `RuntimeDoctorResult` for unified human/brief CLI rendering.
    pub fn into_render_result(self) -> RuntimeDoctorResult {
        match self {
            Self::Node(r) => r,
            Self::Bun(r) => RuntimeDoctorResult {
                schema_version: r.schema_version,
                status: r.status,
                execution_mode: r.execution_mode,
                repository_root: r.repository_root,
                adapter: r.adapter,
                node_version: r.bun_version.map(|v| format!("bun {v}")),
                checks: r.checks,
                reason_codes: r.reason_codes,
                limitations: r.limitations,
            },
        }
    }
}

fn load_configured_excludes(root: &Path) -> Option<Vec<String>> {
    let raw = std::fs::read_to_string(root.join("assertledger.config.json")).ok()?;
    let parsed: Value = serde_json::from_str(&raw).ok()?;
    let arr = parsed
        .get("repository")
        .and_then(|r| r.get("exclude"))
        .and_then(Value::as_array)?;
    let list: Vec<String> = arr
        .iter()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect();
    if list.is_empty() { None } else { Some(list) }
}

fn runtime_probe_env() -> IndexMap<String, String> {
    let mut env_path = IndexMap::new();
    for key in [
        "PATH",
        "Path",
        "PATHEXT",
        "SystemRoot",
        "WINDIR",
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
    ] {
        if let Ok(val) = std::env::var(key) {
            env_path.insert(key.to_string(), val);
        }
    }
    env_path
}

async fn run_bun_synthetic_preflight(env: &IndexMap<String, String>) -> Result<(), String> {
    let seq = DOCTOR_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "assertledger-bun-doctor-preflight-{}-{seq}",
        std::process::id()
    ));
    let ws = base.join("ws");
    let run_dir = base.join("run");
    std::fs::create_dir_all(ws.join("tests")).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
    std::fs::write(
        ws.join("tests/base.test.ts"),
        "import { test, expect } from \"bun:test\";\ntest(\"base\", () => { expect(1).toBe(1); });\n",
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(
        ws.join("tests/cand.test.ts"),
        "import { test, expect } from \"bun:test\";\ntest(\"cand\", () => { expect(1).toBe(2); });\n",
    )
    .map_err(|e| e.to_string())?;

    let pass_res = execute_bun_test_observation(
        "bun",
        &["tests/base.test.ts".to_string()],
        &[],
        false,
        &ws,
        &run_dir,
        env,
        15_000,
        CONTROLLED_REPORT_MAXIMUM_BYTES,
    )
    .await;

    let fail_res = execute_bun_test_observation(
        "bun",
        &["tests/base.test.ts".to_string()],
        &["tests/cand.test.ts".to_string()],
        true,
        &ws,
        &run_dir,
        env,
        15_000,
        CONTROLLED_REPORT_MAXIMUM_BYTES,
    )
    .await;

    let _ = std::fs::remove_dir_all(&base);

    let pass = pass_res?;
    if pass.outcome != "PASS" {
        return Err(pass
            .diagnostic
            .unwrap_or_else(|| format!("BUN_PREFLIGHT_PASS_FAILED:{}", pass.outcome)));
    }
    let fail = fail_res?;
    if fail.outcome != "ASSERTION_FAILURE" || !fail.attributed {
        return Err(fail
            .diagnostic
            .unwrap_or_else(|| format!("BUN_PREFLIGHT_ATTRIBUTION_FAILED:{}", fail.outcome)));
    }
    Ok(())
}

/// Runs runtime doctor using a pre-inspected static configuration summary (so `doctor --runtime`
/// never duplicates full monorepo walks or contradicts static `doctor --json`).
pub async fn doctor_repository_runtime_with_summary(
    requested_root: &str,
    allow_unsafe_execution: bool,
    configuration: InitConfigurationSummary,
    config_detail: Option<String>,
) -> Result<RuntimeDoctorOutcome, String> {
    let abs_root = if Path::new(requested_root).is_absolute() {
        PathBuf::from(requested_root)
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(requested_root)
    };
    let root_str = abs_root.to_string_lossy().into_owned();

    if !allow_unsafe_execution {
        let res = run_runtime_doctor_checks(
            &root_str,
            false,
            || async { Ok(configuration) },
            || async { Err("SKIPPED".to_string()) },
            || async { Err("SKIPPED".to_string()) },
            || async { Err("SKIPPED".to_string()) },
            || async { Err("SKIPPED".to_string()) },
        )
        .await;
        return Ok(RuntimeDoctorOutcome::Node(res));
    }

    let env_path = runtime_probe_env();
    let is_bun = configuration.framework.as_deref() == Some("bun:test")
        || configuration.adapter_recommendation == "bun-test";

    if is_bun {
        let env_ver = env_path.clone();
        let env_pre = env_path;
        let root_for_ver = root_str.clone();
        let mut bun_res = run_bun_runtime_doctor_checks(
            &root_str,
            &configuration,
            || async {
                let res = run_process(ProcessInput {
                    executable: "bun".to_string(),
                    args: vec!["--version".to_string()],
                    cwd: root_for_ver,
                    environment: env_ver,
                    timeout_ms: 15_000,
                    maximum_output_bytes: CONTROLLED_REPORT_MAXIMUM_BYTES,
                })
                .await?;
                if res.outcome != ProcessOutcome::Pass {
                    return Err("BUN_UNAVAILABLE".to_string());
                }
                Ok(res.stdout.text.trim().to_string())
            },
            || async { Ok(()) },
            || async {
                let tmp = std::env::temp_dir().join(format!(
                    "assertledger-runtime-doctor-{}-{}",
                    std::process::id(),
                    DOCTOR_SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::create_dir(&tmp).map_err(|e| e.to_string())?;
                std::fs::write(tmp.join("permission-probe"), "assertledger\n")
                    .map_err(|e| e.to_string())?;
                std::fs::remove_dir_all(&tmp).map_err(|e| e.to_string())?;
                Ok(())
            },
            || async { run_bun_synthetic_preflight(&env_pre).await },
        )
        .await;
        if let Some(detail) = config_detail {
            for check in &mut bun_res.checks {
                if check.id == "configuration" && check.status == "BLOCKED" {
                    check.summary = format!("{} ({detail})", check.summary);
                }
            }
        }
        return Ok(RuntimeDoctorOutcome::Bun(bun_res));
    }

    let env_for_ver = env_path.clone();
    let env_for_dep = env_path.clone();
    let env_for_pre = env_path;
    let mut node_res = run_runtime_doctor_checks(
        &root_str,
        allow_unsafe_execution,
        || async { Ok(configuration) },
        || async {
            let res = run_process(ProcessInput {
                executable: "node".to_string(),
                args: vec!["--version".to_string()],
                cwd: root_str.clone(),
                environment: env_for_ver,
                timeout_ms: 15_000,
                maximum_output_bytes: CONTROLLED_REPORT_MAXIMUM_BYTES,
            })
            .await?;
            if res.outcome != ProcessOutcome::Pass {
                return Err("NODE_UNAVAILABLE".to_string());
            }
            let ver = res.stdout.text.trim().trim_start_matches('v').to_string();
            Ok(ver)
        },
        || async {
            let res = run_process(ProcessInput {
                executable: "node".to_string(),
                args: vec![
                    "-e".to_string(),
                    "import(\"node:test\").then(() => process.exit(0)).catch(() => process.exit(1))"
                        .to_string(),
                ],
                cwd: root_str.clone(),
                environment: env_for_dep,
                timeout_ms: 15_000,
                maximum_output_bytes: CONTROLLED_REPORT_MAXIMUM_BYTES,
            })
            .await?;
            if res.outcome != ProcessOutcome::Pass
                || res.stdout.total_bytes != 0
                || res.stderr.total_bytes != 0
            {
                return Err("NODE_TEST_DEPENDENCY_UNAVAILABLE".to_string());
            }
            Ok(())
        },
        || async {
            let tmp = std::env::temp_dir().join(format!(
                "assertledger-runtime-doctor-{}-{}",
                std::process::id(),
                DOCTOR_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&tmp).map_err(|e| e.to_string())?;
            std::fs::write(tmp.join("permission-probe"), "assertledger\n")
                .map_err(|e| e.to_string())?;
            std::fs::remove_dir_all(&tmp).map_err(|e| e.to_string())?;
            Ok(())
        },
        || async {
            run_node_test_runtime_preflight(
                "node",
                NODE_TEST_REPORTER_SOURCE,
                &env_for_pre,
                15_000,
                CONTROLLED_REPORT_MAXIMUM_BYTES,
            )
            .await?;
            Ok(())
        },
    )
    .await;
    if let Some(detail) = config_detail {
        for check in &mut node_res.checks {
            if check.id == "configuration" && check.status == "BLOCKED" {
                check.summary = format!("{} ({detail})", check.summary);
            }
        }
    }
    Ok(RuntimeDoctorOutcome::Node(node_res))
}

pub async fn doctor_repository_runtime(
    requested_root: &str,
    allow_unsafe_execution: bool,
) -> Result<RuntimeDoctorResult, String> {
    let abs_root = if Path::new(requested_root).is_absolute() {
        PathBuf::from(requested_root)
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(requested_root)
    };
    let root_str = abs_root.to_string_lossy().into_owned();
    if !allow_unsafe_execution {
        let outcome = doctor_repository_runtime_with_summary(
            &root_str,
            false,
            InitConfigurationSummary {
                status: "CONFLICT".to_string(),
                framework: None,
                adapter_recommendation: "unavailable".to_string(),
            },
            None,
        )
        .await?;
        return Ok(outcome.into_render_result());
    }

    let excludes = load_configured_excludes(&abs_root);
    let init = initialize_repository(
        &root_str,
        &RepositoryInitOptions {
            dry_run: true,
            excludes,
        },
    )
    .await?;
    let status = init
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("CONFLICT")
        .to_string();
    let framework = init
        .get("detections")
        .and_then(|d| d.get("framework"))
        .and_then(Value::as_str)
        .map(String::from);
    let adapter_recommendation = init
        .get("detections")
        .and_then(|d| d.get("adapterRecommendation"))
        .and_then(Value::as_str)
        .unwrap_or("unavailable")
        .to_string();
    let reasons: Vec<String> = init
        .get("reasonCodes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let detail = if status != "UNCHANGED" {
        if reasons.is_empty() {
            Some(format!("static doctor status={status}"))
        } else {
            Some(format!(
                "static doctor status={status}, reasonCodes={}",
                reasons.join(", ")
            ))
        }
    } else {
        None
    };

    let outcome = doctor_repository_runtime_with_summary(
        &root_str,
        allow_unsafe_execution,
        InitConfigurationSummary {
            status,
            framework,
            adapter_recommendation,
        },
        detail,
    )
    .await?;
    Ok(outcome.into_render_result())
}
