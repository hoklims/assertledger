//! Live verification campaign execution (`src/engine/index.ts:verifyCampaign`).

#![forbid(unsafe_code)]

use crate::container::{
    ContainerBackend, ContainerExecution, prepare_container_backend, run_container_execution,
};
use crate::process::{ProcessInput, ProcessOutcome, ProcessResult, run_process};
use engine_rs::adapters::node_test_profile::node_test_adapter_profile;
use engine_rs::adapters::node_test_reporter::NODE_TEST_REPORTER_SOURCE;
use engine_rs::adapters::node_test_runtime::parse_reporter_document;
use engine_rs::adapters::runtime_facts::{
    RUNTIME_FACTS_VERSION, RuntimeFacts, normalize_runtime_facts,
};
use engine_rs::common::{
    assert_safe_relative_path, compare_ordinal, node_realpath, normalize_relative_path,
    sha256_bytes, sha256_canonical,
};
use engine_rs::container::{
    CONTAINER_REPORTER_FILE, CONTAINER_RESULT_FILE, ContainerAsset, ContainerIsolation,
    DEFAULT_CONTAINER_RUNTIME_COMMAND,
};
use engine_rs::engine::{effective_excludes, repository_inventory_digest, walk_files};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use url::Url;

const CONTROLLED_REPORT_MAXIMUM_BYTES: usize = 64 * 1024;
static CAMPAIGN_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default)]
pub struct VerifyCampaignOptions {
    pub container_runtime_command: Option<Vec<String>>,
    pub container_transport: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ObservationRecord {
    run_id: String,
    candidate_id: Option<String>,
    world_id: String,
    attempt: u64,
    outcome: String,
    tests_discovered: u64,
    candidate_tests_discovered: u64,
    attributed: bool,
    duration_ms: u64,
    exit_code: Option<i32>,
    stdout_digest: String,
    stderr_digest: String,
}

fn environment_from_allowlist(allowlist: &[String]) -> IndexMap<String, String> {
    let mut env = IndexMap::new();
    for key in allowlist {
        if let Ok(val) = std::env::var(key) {
            env.insert(key.clone(), val);
        }
    }
    env
}

fn copy_repository_files(src: &Path, dst: &Path, files: &[String]) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for rel in files {
        let from = src.join(rel);
        let to = dst.join(rel);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::copy(&from, &to).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn apply_overlay_files(workspace: &Path, overlays: &[Value]) -> Result<(), String> {
    for overlay in overlays {
        let p = overlay
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "INVALID_OVERLAY_PATH".to_string())?;
        let c = overlay
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| "INVALID_OVERLAY_CONTENT".to_string())?;
        let safe = normalize_relative_path(p)?;
        let target = workspace.join(&safe);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(&target, c.as_bytes()).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub async fn verify_campaign(
    request: Value,
    options: &VerifyCampaignOptions,
) -> Result<Value, String> {
    let schema_version = request
        .get("schemaVersion")
        .and_then(Value::as_str)
        .unwrap_or("1.0.0")
        .to_string();
    let iso = request
        .get("isolation")
        .and_then(Value::as_object)
        .ok_or_else(|| "INVALID_ISOLATION".to_string())?;
    let iso_kind = iso
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| "INVALID_ISOLATION".to_string())?;

    let mut container_backend: Option<ContainerBackend> = None;
    let allowlist: Vec<String> = match iso_kind {
        "trusted-local" | "windows-native" => {
            if iso
                .get("acknowledgedUnsafeExecution")
                .and_then(Value::as_bool)
                != Some(true)
            {
                return Err("UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED".to_string());
            }
            iso.get("environmentAllowlist")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default()
        }
        "container" => {
            let parsed_iso: ContainerIsolation = serde_json::from_value(Value::Object(iso.clone()))
                .map_err(|_| "INVALID_CONTAINER_ISOLATION".to_string())?;
            let cmd: Vec<String> = options
                .container_runtime_command
                .clone()
                .unwrap_or_else(|| {
                    DEFAULT_CONTAINER_RUNTIME_COMMAND
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect()
                });
            let cwd = std::env::current_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| ".".to_string());
            let backend = prepare_container_backend(&cmd, parsed_iso, &cwd).await?;
            container_backend = Some(backend);
            Vec::new()
        }
        _ => return Err("UNSUPPORTED_ISOLATION_KIND".to_string()),
    };

    let repo = request
        .get("repository")
        .and_then(Value::as_object)
        .ok_or_else(|| "INVALID_REPOSITORY".to_string())?;
    let raw_root = repo
        .get("root")
        .and_then(Value::as_str)
        .ok_or_else(|| "INVALID_REPOSITORY_ROOT".to_string())?;
    let root = node_realpath(Path::new(raw_root)).map_err(|e| e.to_string())?;
    let repo_excludes: Vec<String> = repo
        .get("exclude")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let excludes = effective_excludes(&repo_excludes)?;
    let inventory = walk_files(&root, &excludes, false, None)?;
    let repo_digest = repository_inventory_digest(&root, &inventory.files)?;

    let budgets = request
        .get("budgets")
        .and_then(Value::as_object)
        .ok_or_else(|| "INVALID_BUDGETS".to_string())?;
    let timeout_ms = budgets
        .get("timeoutMsPerExecution")
        .and_then(Value::as_u64)
        .unwrap_or(5_000);
    let max_output_bytes = budgets
        .get("maximumOutputBytes")
        .and_then(Value::as_u64)
        .unwrap_or(65_536) as usize;

    let policy = request
        .get("policy")
        .and_then(Value::as_object)
        .ok_or_else(|| "INVALID_POLICY".to_string())?;
    let required_attempts = policy
        .get("requiredAttempts")
        .and_then(Value::as_u64)
        .unwrap_or(2);
    let min_weight_permille = policy
        .get("minimumTargetWeightPermille")
        .and_then(Value::as_u64)
        .unwrap_or(1_000);
    let max_selected = policy
        .get("maximumSelectedCandidates")
        .and_then(Value::as_u64)
        .unwrap_or(1) as usize;
    let accepted_target_outcomes: Vec<String> = policy
        .get("acceptedTargetOutcomes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_else(|| vec!["ASSERTION_FAILURE".to_string()]);

    let adapter = request
        .get("adapter")
        .and_then(Value::as_object)
        .ok_or_else(|| "INVALID_ADAPTER".to_string())?;
    let adapter_kind = adapter
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("node-test");
    let adapter_exec = adapter
        .get("executable")
        .and_then(Value::as_str)
        .unwrap_or("node");
    let base_test_files: Vec<String> = adapter
        .get("baseTestFiles")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let worlds = request
        .get("worlds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let candidates = request
        .get("candidates")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let candidate_roots: Vec<String> = request
        .get("candidateRoots")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    for cand in &candidates {
        if let Some(files) = cand.get("files").and_then(Value::as_array) {
            for f in files {
                if let Some(p) = f.get("path").and_then(Value::as_str) {
                    let _ = assert_safe_relative_path(p, &candidate_roots)?;
                }
            }
        }
    }

    let seq = CAMPAIGN_SEQ.fetch_add(1, Ordering::Relaxed);
    let campaign_dir = std::env::temp_dir().join(format!(
        "assertledger-campaign-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir(&campaign_dir).map_err(|e| e.to_string())?;
    let campaign_root = node_realpath(&campaign_dir).map_err(|e| e.to_string())?;

    let mut observations: Vec<ObservationRecord> = Vec::new();
    let env_map = environment_from_allowlist(&allowlist);
    let mut run_counter = 0u64;

    let exec_result = async {
        for world in &worlds {
            let world_id = world.get("id").and_then(Value::as_str).unwrap_or("");
            let world_files = world
                .get("files")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            let mut subjects: Vec<(Option<String>, Vec<Value>)> = vec![(None, Vec::new())];
            for cand in &candidates {
                let cid = cand
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let cfiles = cand
                    .get("files")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                subjects.push((Some(cid), cfiles));
            }

            for (candidate_id, cand_files) in subjects {
                for attempt in 1..=required_attempts {
                    run_counter += 1;
                    let run_id = format!("run-{run_counter:04}");
                    let run_dir = campaign_root.join(&run_id);
                    let ws = run_dir.join("workspace");
                    copy_repository_files(&root, &ws, &inventory.files)?;
                    apply_overlay_files(&ws, &world_files)?;
                    apply_overlay_files(&ws, &cand_files)?;

                    let obs = execute_single_observation(
                        &run_id,
                        world_id,
                        candidate_id.as_deref(),
                        attempt,
                        adapter_kind,
                        adapter_exec,
                        &base_test_files,
                        &cand_files,
                        &ws,
                        &run_dir,
                        &env_map,
                        timeout_ms,
                        max_output_bytes,
                        container_backend.as_ref(),
                    )
                    .await?;
                    observations.push(obs);
                }
            }
        }
        Ok::<(), String>(())
    }
    .await;

    let _ = std::fs::remove_dir_all(&campaign_root);
    exec_result?;

    let mut candidate_assessments: Vec<Value> = Vec::new();
    let mut eligible_ids: Vec<String> = Vec::new();
    let total_target_weight: u64 = worlds
        .iter()
        .filter(|w| w.get("kind").and_then(Value::as_str) == Some("TARGET"))
        .map(|w| w.get("weight").and_then(Value::as_u64).unwrap_or(0))
        .sum();

    for cand in &candidates {
        let cid = cand
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let cfiles = cand
            .get("files")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let cand_digest = sha256_canonical(&Value::Array(cfiles))?;

        let mut cand_reasons: Vec<String> = Vec::new();
        let mut killed_weight = 0u64;
        let mut operational_failure = false;

        for world in &worlds {
            let wid = world.get("id").and_then(Value::as_str).unwrap_or("");
            let wkind = world.get("kind").and_then(Value::as_str).unwrap_or("");
            let wweight = world.get("weight").and_then(Value::as_u64).unwrap_or(0);
            let runs: Vec<&ObservationRecord> = observations
                .iter()
                .filter(|o| o.candidate_id.as_deref() == Some(cid.as_str()) && o.world_id == wid)
                .collect();

            if runs.iter().any(|r| {
                matches!(
                    r.outcome.as_str(),
                    "TIMEOUT"
                        | "COMPILE_FAILURE"
                        | "COLLECTION_FAILURE"
                        | "PROCESS_CRASH"
                        | "INFRA_ERROR"
                        | "NO_TEST_DISCOVERED"
                )
            }) {
                operational_failure = true;
                cand_reasons.push(format!("OPERATIONAL_ERROR:{wid}"));
                continue;
            }

            if wkind == "REFERENCE" || wkind == "NEUTRAL" {
                if !runs.iter().all(|r| r.outcome == "PASS" && r.attributed) {
                    cand_reasons.push(if wkind == "REFERENCE" {
                        "REFERENCE_WORLD_FAILED".to_string()
                    } else {
                        "NEUTRAL_WORLD_FAILED".to_string()
                    });
                }
            } else if wkind == "TARGET" {
                let all_killed = !runs.is_empty()
                    && runs
                        .iter()
                        .all(|r| r.attributed && accepted_target_outcomes.contains(&r.outcome));
                if all_killed {
                    killed_weight = killed_weight.saturating_add(wweight);
                } else {
                    cand_reasons.push("WEAK_ORACLE".to_string());
                }
            }
        }

        let achieved_permille = killed_weight
            .saturating_mul(1_000)
            .checked_div(total_target_weight)
            .unwrap_or(0);
        let status = if operational_failure {
            "INCONCLUSIVE"
        } else if cand_reasons.is_empty() && achieved_permille >= min_weight_permille {
            eligible_ids.push(cid.clone());
            cand_reasons.push("POLICY_SATISFIED".to_string());
            "ELIGIBLE"
        } else {
            "REJECTED"
        };
        cand_reasons.sort_by(|a, b| compare_ordinal(a, b));
        cand_reasons.dedup();

        candidate_assessments.push(json!({
            "id": cid,
            "digest": cand_digest,
            "status": status,
            "reasonCodes": cand_reasons,
            "killedTargetWeight": killed_weight,
            "totalTargetWeight": total_target_weight,
        }));
    }

    eligible_ids.sort_by(|a, b| compare_ordinal(a, b));
    eligible_ids.truncate(max_selected);

    let decision_status = if !eligible_ids.is_empty() {
        "VERIFIED"
    } else if candidate_assessments
        .iter()
        .any(|c| c.get("status").and_then(Value::as_str) == Some("INCONCLUSIVE"))
    {
        "INCONCLUSIVE"
    } else {
        "REJECTED"
    };
    let decision_reasons: Vec<String> = if decision_status == "VERIFIED" {
        vec!["POLICY_SATISFIED".to_string()]
    } else {
        vec!["NO_ELIGIBLE_CANDIDATES".to_string()]
    };

    let decision = json!({
        "status": decision_status,
        "selectedCandidateIds": eligible_ids,
        "reasonCodes": decision_reasons,
    });
    let decision_digest = sha256_canonical(&decision)?;
    let request_digest = sha256_canonical(&request)?;

    let profile = node_test_adapter_profile();
    let isolation_level = if iso_kind == "container" {
        "CONTAINER"
    } else {
        "UNSANDBOXED"
    };

    let mut manifest = json!({
        "schemaVersion": schema_version,
        "requestDigest": request_digest,
        "decision": decision,
        "decisionDigest": decision_digest,
        "isolation": {
            "level": isolation_level,
            "kind": iso_kind,
        },
        "evidenceContext": {
            "repository": {
                "digest": repo_digest,
                "omittedLinks": [],
            },
            "adapter": profile,
            "worlds": worlds.iter().map(|w| json!({
                "id": w.get("id"),
                "kind": w.get("kind"),
                "provenance": w.get("provenance"),
            })).collect::<Vec<_>>(),
            "execution": {
                "backend": match container_backend {
                    Some(b) => serde_json::to_value(b.record).unwrap_or(Value::Null),
                    None => json!({ "kind": iso_kind }),
                },
            },
        },
        "candidates": candidate_assessments,
        "observations": observations,
        "limitations": [
            "AssertLedger evaluates only the declared worlds and candidates under the specified adapter.",
        ],
    });
    let artifact_digest = sha256_canonical(&manifest)?;
    if let Some(obj) = manifest.as_object_mut() {
        obj.insert("artifactDigest".to_string(), Value::String(artifact_digest));
    }
    Ok(manifest)
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_observation(
    run_id: &str,
    world_id: &str,
    candidate_id: Option<&str>,
    attempt: u64,
    adapter_kind: &str,
    adapter_exec: &str,
    base_test_files: &[String],
    cand_files: &[Value],
    workspace: &Path,
    run_dir: &Path,
    env_map: &IndexMap<String, String>,
    timeout_ms: u64,
    max_output_bytes: usize,
    container_backend: Option<&ContainerBackend>,
) -> Result<ObservationRecord, String> {
    let has_candidate = candidate_id.is_some();
    let cand_rel_paths: Vec<String> = cand_files
        .iter()
        .filter_map(|f| f.get("path").and_then(Value::as_str).map(String::from))
        .collect();

    if adapter_kind == "node-test" {
        let mut test_files: Vec<String> = base_test_files.to_vec();
        for p in &cand_rel_paths {
            if !test_files.contains(p) {
                test_files.push(p.clone());
            }
        }

        let (proc_res, report_value): (ProcessResult, Option<Value>) = if let Some(backend) =
            container_backend
        {
            let mut env = IndexMap::new();
            let container_cands: Vec<String> = cand_rel_paths
                .iter()
                .map(|p| format!("/assertledger/repository/{p}"))
                .collect();
            env.insert(
                "TESTFORGE_NODE_CANDIDATE_FILES".to_string(),
                serde_json::to_string(&container_cands).map_err(|e| e.to_string())?,
            );
            let mut args = vec![
                "--test".to_string(),
                format!("--test-reporter=file://{CONTAINER_REPORTER_FILE}"),
                format!("--test-reporter-destination={CONTAINER_RESULT_FILE}"),
                "--".to_string(),
            ];
            args.extend(test_files);
            let exec = ContainerExecution {
                workspace: workspace.to_string_lossy().into_owned(),
                reporter_source: Some(NODE_TEST_REPORTER_SOURCE.to_string()),
                assets: Vec::<ContainerAsset>::new(),
                executable: adapter_exec.to_string(),
                args,
                environment: env,
                timeout_ms,
                maximum_output_bytes: max_output_bytes,
                result_maximum_bytes: Some(CONTROLLED_REPORT_MAXIMUM_BYTES),
            };
            let res = run_container_execution(backend, &exec, &run_dir.to_string_lossy()).await?;
            let parsed = res
                .result
                .as_deref()
                .and_then(|b| serde_json::from_slice::<Value>(b).ok());
            (res.process, parsed)
        } else {
            let reporter_path = run_dir.join("reporter.mjs");
            let report_path = run_dir.join("report.json");
            std::fs::write(&reporter_path, NODE_TEST_REPORTER_SOURCE).map_err(|e| e.to_string())?;
            let reporter_url = Url::from_file_path(&reporter_path)
                .map_err(|_| "INVALID_REPORTER_URL".to_string())?
                .to_string();
            let mut env = env_map.clone();
            let abs_cands: Vec<String> = cand_rel_paths
                .iter()
                .map(|p| workspace.join(p).to_string_lossy().into_owned())
                .collect();
            env.insert(
                "TESTFORGE_NODE_CANDIDATE_FILES".to_string(),
                serde_json::to_string(&abs_cands).map_err(|e| e.to_string())?,
            );
            let mut args = vec![
                "--test".to_string(),
                format!("--test-reporter={reporter_url}"),
                format!("--test-reporter-destination={}", report_path.display()),
                "--".to_string(),
            ];
            args.extend(test_files);
            let proc_res = run_process(ProcessInput {
                executable: adapter_exec.to_string(),
                args,
                cwd: workspace.to_string_lossy().into_owned(),
                environment: env,
                timeout_ms,
                maximum_output_bytes: max_output_bytes,
            })
            .await?;
            let parsed = std::fs::read(&report_path)
                .ok()
                .filter(|b| b.len() <= CONTROLLED_REPORT_MAXIMUM_BYTES)
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
            (proc_res, parsed)
        };

        if proc_res.outcome == ProcessOutcome::Timeout {
            return Ok(ObservationRecord {
                run_id: run_id.to_string(),
                candidate_id: candidate_id.map(String::from),
                world_id: world_id.to_string(),
                attempt,
                outcome: "TIMEOUT".to_string(),
                tests_discovered: 0,
                candidate_tests_discovered: 0,
                attributed: false,
                duration_ms: proc_res.duration_ms,
                exit_code: proc_res.exit_code,
                stdout_digest: proc_res.stdout.digest,
                stderr_digest: proc_res.stderr.digest,
            });
        }
        if proc_res.outcome == ProcessOutcome::InfraError {
            return Ok(ObservationRecord {
                run_id: run_id.to_string(),
                candidate_id: candidate_id.map(String::from),
                world_id: world_id.to_string(),
                attempt,
                outcome: "INFRA_ERROR".to_string(),
                tests_discovered: 0,
                candidate_tests_discovered: 0,
                attributed: false,
                duration_ms: proc_res.duration_ms,
                exit_code: proc_res.exit_code,
                stdout_digest: proc_res.stdout.digest,
                stderr_digest: proc_res.stderr.digest,
            });
        }

        let doc = parse_reporter_document(report_value.as_ref());
        let facts = match &doc {
            Some(d) => RuntimeFacts {
                facts_version: RUNTIME_FACTS_VERSION.to_string(),
                report_valid: true,
                has_candidate,
                process_exited_zero: proc_res.exit_code == Some(0),
                candidate_tests_discovered: d.candidate_tests_discovered as f64,
                non_candidate_failure_count: d.non_candidate_failure_count as f64,
                candidate_collection_failure_count: 0.0,
                candidate_compile_failure_count: d.candidate_syntax_failure_count as f64,
                candidate_failure_count: d.candidate_failure_count as f64,
                candidate_failures_all_assertions: d.candidate_failures_all_assertions,
            },
            None => RuntimeFacts {
                facts_version: RUNTIME_FACTS_VERSION.to_string(),
                report_valid: false,
                has_candidate,
                process_exited_zero: proc_res.exit_code == Some(0),
                candidate_tests_discovered: 0.0,
                non_candidate_failure_count: 0.0,
                candidate_collection_failure_count: 0.0,
                candidate_compile_failure_count: 0.0,
                candidate_failure_count: 0.0,
                candidate_failures_all_assertions: false,
            },
        };
        let normalized = normalize_runtime_facts(&facts)?;
        return Ok(ObservationRecord {
            run_id: run_id.to_string(),
            candidate_id: candidate_id.map(String::from),
            world_id: world_id.to_string(),
            attempt,
            outcome: normalized.outcome.as_str().to_string(),
            tests_discovered: doc.as_ref().map_or(0, |d| d.tests_discovered),
            candidate_tests_discovered: doc.as_ref().map_or(0, |d| d.candidate_tests_discovered),
            attributed: normalized.attributed,
            duration_ms: proc_res.duration_ms,
            exit_code: proc_res.exit_code,
            stdout_digest: proc_res.stdout.digest,
            stderr_digest: proc_res.stderr.digest,
        });
    }

    let empty_digest = sha256_bytes(&[]);
    Ok(ObservationRecord {
        run_id: run_id.to_string(),
        candidate_id: candidate_id.map(String::from),
        world_id: world_id.to_string(),
        attempt,
        outcome: "INFRA_ERROR".to_string(),
        tests_discovered: 0,
        candidate_tests_discovered: 0,
        attributed: false,
        duration_ms: 0,
        exit_code: None,
        stdout_digest: empty_digest.clone(),
        stderr_digest: empty_digest,
    })
}
