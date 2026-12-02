//! Live runtime doctor probing (`src/engine/index.ts:doctorRepositoryRuntime`).

#![forbid(unsafe_code)]

use crate::node_test_runtime::run_node_test_runtime_preflight;
use crate::process::{ProcessInput, ProcessOutcome, run_process};
use engine_rs::adapters::node_test_reporter::NODE_TEST_REPORTER_SOURCE;
use engine_rs::engine::{RepositoryInitOptions, initialize_repository};
use engine_rs::runtime_doctor::{
    InitConfigurationSummary, RuntimeDoctorResult, run_runtime_doctor_checks,
};
use indexmap::IndexMap;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const CONTROLLED_REPORT_MAXIMUM_BYTES: usize = 64 * 1024;
static DOCTOR_SEQ: AtomicU64 = AtomicU64::new(1);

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

    let mut env_path = IndexMap::new();
    for key in ["PATH", "SystemRoot", "WINDIR", "TEMP", "TMP"] {
        if let Ok(val) = std::env::var(key) {
            env_path.insert(key.to_string(), val);
        }
    }
    let env_for_ver = env_path.clone();
    let env_for_dep = env_path.clone();
    let env_for_pre = env_path;

    let result = run_runtime_doctor_checks(
        &root_str,
        allow_unsafe_execution,
        || async {
            let init = initialize_repository(
                &root_str,
                &RepositoryInitOptions {
                    dry_run: true,
                    excludes: None,
                },
            )
            .await?;
            Ok(InitConfigurationSummary {
                status: init
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("CONFLICT")
                    .to_string(),
                framework: init
                    .get("detections")
                    .and_then(|d| d.get("framework"))
                    .and_then(Value::as_str)
                    .map(String::from),
                adapter_recommendation: init
                    .get("detections")
                    .and_then(|d| d.get("adapterRecommendation"))
                    .and_then(Value::as_str)
                    .unwrap_or("unavailable")
                    .to_string(),
            })
        },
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

    Ok(result)
}
