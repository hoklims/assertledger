//! Opt-in UNSANDBOXED benchmark acquisition runner (`src/engine/index.ts:acquireAgenticBenchmark`).
//!
//! Reachable ONLY when the MCP server was started with `allow_unsafe_execution == true`.
//! Delegates verification campaigns and bounded process execution to `assertledger-engine-runtime`
//! (strictly argv-only, zero shell strings) and benchmark summarization/replay to `assertledger-core`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use assertledger_contracts::parsers::agentic::{
    parse_agentic_benchmark_acquisition_request, parse_agentic_benchmark_acquisition_result,
};
use assertledger_core::benchmark::{create_agentic_benchmark, replay_agentic_benchmark};
use assertledger_core::evidence::replay_evidence_manifest;
use assertledger_engine::common::{
    assert_safe_relative_path, node_realpath, normalize_relative_path, portable_path_key,
    sha256_bytes, sha256_canonical,
};
use assertledger_engine::engine::{
    analyze_repository, benchmark_cache_directory_key, effective_excludes, walk_files,
};
use assertledger_engine_runtime::process::{
    ProcessInput, ProcessOutcome, ProcessResult, run_process,
};
use assertledger_engine_runtime::verify::{VerifyCampaignOptions, verify_campaign};
use indexmap::IndexMap;
use serde_json::{Value, json};

const CONTROLLED_REPORT_MAXIMUM_BYTES: usize = 64 * 1024;
static ACQ_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!(
        "{prefix}{}-{}",
        std::process::id(),
        ACQ_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).map_err(|e| e.to_string())?;
    node_realpath(&dir).map_err(|e| e.to_string())
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    Ok(sha256_bytes(&bytes))
}

fn copy_repository(src: &Path, dst: &Path, excludes: &HashSet<String>) -> Result<(), String> {
    let inv = walk_files(src, excludes, false, None)?;
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for rel in &inv.files {
        let from = src.join(rel);
        let to = dst.join(rel);
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::copy(&from, &to).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn apply_files(workspace: &Path, files: &[Value]) -> Result<(), String> {
    for overlay in files {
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
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&target, c.as_bytes()).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn resolve_snapshot_identity_file(
    snapshot_root: &Path,
    input_path: &str,
) -> Result<PathBuf, String> {
    let safe_path = assert_safe_relative_path(input_path, &[".".to_string()])?;
    let mut target = snapshot_root.to_path_buf();
    for segment in safe_path.split('/') {
        target.push(segment);
    }
    let resolved = node_realpath(&target)
        .map_err(|_| "AGENTIC_BENCHMARK_ACQUISITION_IDENTITY_INVALID".to_string())?;
    if resolved.strip_prefix(snapshot_root).is_err()
        || !fs::metadata(&resolved)
            .map(|m| m.is_file())
            .unwrap_or(false)
    {
        return Err("AGENTIC_BENCHMARK_ACQUISITION_IDENTITY_INVALID".to_string());
    }
    Ok(resolved)
}

fn assert_acquisition_identity_isolation(request: &Value) -> Result<(), String> {
    let phase_reporter = request
        .get("identityFiles")
        .and_then(|v| v.get("phaseReporter"))
        .and_then(Value::as_str)
        .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_IDENTITY_INVALID".to_string())?;
    let dep_graph = request
        .get("identityFiles")
        .and_then(|v| v.get("dependencyGraph"))
        .and_then(Value::as_array)
        .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_IDENTITY_INVALID".to_string())?;

    let mut identity_keys = Vec::with_capacity(1 + dep_graph.len());
    let mut seen = HashSet::new();
    let safe_reporter = assert_safe_relative_path(phase_reporter, &[".".to_string()])?;
    let reporter_key = portable_path_key(&safe_reporter)?;
    seen.insert(reporter_key.clone());
    identity_keys.push(reporter_key);

    for item in dep_graph {
        let path_str = item
            .as_str()
            .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_IDENTITY_INVALID".to_string())?;
        let safe = assert_safe_relative_path(path_str, &[".".to_string()])?;
        let key = portable_path_key(&safe)?;
        if !seen.insert(key.clone()) {
            return Err("AGENTIC_BENCHMARK_ACQUISITION_IDENTITY_INVALID".to_string());
        }
        identity_keys.push(key);
    }

    let mut overlay_keys = Vec::new();
    if let Some(worlds) = request
        .get("verificationRequest")
        .and_then(|v| v.get("worlds"))
        .and_then(Value::as_array)
    {
        for world in worlds {
            if let Some(files) = world.get("files").and_then(Value::as_array) {
                for f in files {
                    if let Some(p) = f.get("path").and_then(Value::as_str) {
                        overlay_keys.push(portable_path_key(p)?);
                    }
                }
            }
        }
    }
    if let Some(candidates) = request
        .get("verificationRequest")
        .and_then(|v| v.get("candidates"))
        .and_then(Value::as_array)
    {
        for cand in candidates {
            if let Some(files) = cand.get("files").and_then(Value::as_array) {
                for f in files {
                    if let Some(p) = f.get("path").and_then(Value::as_str) {
                        overlay_keys.push(portable_path_key(p)?);
                    }
                }
            }
        }
    }

    for identity_key in &identity_keys {
        if overlay_keys.iter().any(|overlay_key| {
            overlay_key == identity_key
                || overlay_key.starts_with(&format!("{identity_key}/"))
                || identity_key.starts_with(&format!("{overlay_key}/"))
        }) {
            return Err("AGENTIC_BENCHMARK_ACQUISITION_IDENTITY_OVERLAY_FORBIDDEN".to_string());
        }
    }
    Ok(())
}

struct ParsedPhaseReport {
    outcome: String,
    phases: Option<Vec<(String, u64)>>,
    cpu_time_us: Option<u64>,
}

fn parse_benchmark_phase_report(raw: Option<Value>) -> Option<ParsedPhaseReport> {
    let obj = raw?.as_object()?.clone();
    if obj.get("protocolVersion").and_then(Value::as_str) != Some("1.0.0") {
        return None;
    }
    let outcome = obj.get("outcome").and_then(Value::as_str)?.to_string();
    let valid_outcome = matches!(
        outcome.as_str(),
        "PASS"
            | "ASSERTION_FAILURE"
            | "TIMEOUT"
            | "COMPILE_FAILURE"
            | "COLLECTION_FAILURE"
            | "PROCESS_CRASH"
            | "INFRA_ERROR"
    );
    if !valid_outcome {
        return None;
    }
    let phases = match obj.get("phases") {
        Some(Value::Null) | None => None,
        Some(Value::Array(arr)) => {
            let mut parsed = Vec::with_capacity(arr.len());
            for item in arr {
                let item_obj = item.as_object()?;
                let phase = item_obj.get("phase").and_then(Value::as_str)?;
                if !matches!(phase, "STARTUP" | "DISCOVERY" | "EXECUTION" | "TEARDOWN") {
                    return None;
                }
                let dur = item_obj.get("durationUs").and_then(Value::as_u64)?;
                parsed.push((phase.to_string(), dur));
            }
            Some(parsed)
        }
        _ => return None,
    };
    let cpu_time_us = match obj.get("cpuTimeUs") {
        Some(Value::Null) | None => None,
        Some(v) => Some(v.as_u64()?),
    };
    Some(ParsedPhaseReport {
        outcome,
        phases,
        cpu_time_us,
    })
}

fn benchmark_failure_outcome(
    process_result: &ProcessResult,
    report: Option<&ParsedPhaseReport>,
) -> &'static str {
    if process_result.outcome == ProcessOutcome::Timeout {
        return "TIMEOUT";
    }
    if process_result.outcome == ProcessOutcome::ProcessCrash {
        return "PROCESS_CRASH";
    }
    if process_result.outcome == ProcessOutcome::InfraError {
        return "INFRA_ERROR";
    }
    match report.map(|r| r.outcome.as_str()) {
        Some("ASSERTION_FAILURE") => "ASSERTION_FAILURE",
        Some("TIMEOUT") => "TIMEOUT",
        Some("COMPILE_FAILURE") => "COMPILE_FAILURE",
        Some("COLLECTION_FAILURE") => "COLLECTION_FAILURE",
        Some("PROCESS_CRASH") => "PROCESS_CRASH",
        _ => "INFRA_ERROR",
    }
}

fn read_bounded_json_file(path: &Path, max_bytes: usize) -> Option<Value> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() as usize > max_bytes {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    if bytes.len() > max_bytes {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

struct BenchmarkMeasurementContext<'a> {
    request: &'a Value,
    snapshot_root: &'a Path,
    reference_world_files: &'a [Value],
    resolved_executable: &'a str,
    adapter_arguments: &'a [String],
}

fn build_benchmark_env(
    request: &Value,
    cand_files: &[Value],
    result_file: &Path,
    cache_directory: &Path,
    regime: &str,
    role: &str,
    ordinal: usize,
) -> Result<IndexMap<String, String>, String> {
    let mut env = IndexMap::new();
    if let Some(allowlist) = request
        .get("verificationRequest")
        .and_then(|v| v.get("isolation"))
        .and_then(|i| i.get("environmentAllowlist"))
        .and_then(Value::as_array)
    {
        for key_val in allowlist {
            if let Some(key) = key_val.as_str()
                && let Ok(val) = std::env::var(key)
            {
                env.insert(key.to_string(), val);
            }
        }
    }
    let cand_paths: Vec<&str> = cand_files
        .iter()
        .filter_map(|f| f.get("path").and_then(Value::as_str))
        .collect();
    let cand_paths_json = serde_json::to_string(&cand_paths).map_err(|e| e.to_string())?;
    env.insert(
        "TESTFORGE_BENCHMARK_RESULT_FILE".to_string(),
        result_file.to_string_lossy().into_owned(),
    );
    env.insert("TESTFORGE_CANDIDATE_FILES".to_string(), cand_paths_json);
    env.insert(
        "TESTFORGE_BENCHMARK_CACHE_DIR".to_string(),
        cache_directory.to_string_lossy().into_owned(),
    );
    env.insert("TESTFORGE_BENCHMARK_REGIME".to_string(), regime.to_string());
    env.insert("TESTFORGE_BENCHMARK_ROLE".to_string(), role.to_string());
    env.insert(
        "TESTFORGE_BENCHMARK_ORDINAL".to_string(),
        ordinal.to_string(),
    );
    Ok(env)
}

struct MeasurementSpec<'a> {
    cand_id: &'a str,
    candidate_digest: &'a str,
    regime: &'a str,
    role: &'a str,
    ordinal: usize,
    preparation_us: u64,
}

fn build_measurement_result(
    spec: &MeasurementSpec<'_>,
    proc_res: &ProcessResult,
    phase_report: Option<ParsedPhaseReport>,
) -> Result<Value, String> {
    let is_pass = proc_res.outcome == ProcessOutcome::Pass
        && proc_res.exit_code == Some(0)
        && phase_report
            .as_ref()
            .is_some_and(|r| r.outcome == "PASS" && r.phases.is_some());

    if !is_pass {
        return Ok(json!({
            "candidateId": spec.cand_id,
            "candidateDigest": spec.candidate_digest,
            "regime": spec.regime,
            "role": spec.role,
            "ordinal": spec.ordinal,
            "status": "INCOMPLETE",
            "outcome": benchmark_failure_outcome(proc_res, phase_report.as_ref()),
            "phases": Value::Null,
            "totalUs": Value::Null,
            "cpuTimeUs": Value::Null,
        }));
    }

    let Some(report) = phase_report else {
        return Err("AGENTIC_BENCHMARK_ACQUISITION_REPORT_MISSING".to_string());
    };
    let Some(report_phases) = report.phases else {
        return Err("AGENTIC_BENCHMARK_ACQUISITION_REPORT_MISSING".to_string());
    };

    let mut phases_json = Vec::with_capacity(1 + report_phases.len());
    let mut total_us = spec.preparation_us;
    phases_json.push(json!({ "phase": "PREPARATION", "durationUs": spec.preparation_us }));
    for (phase_name, dur) in report_phases {
        total_us = total_us.saturating_add(dur);
        phases_json.push(json!({ "phase": phase_name, "durationUs": dur }));
    }

    let mut out = json!({
        "candidateId": spec.cand_id,
        "candidateDigest": spec.candidate_digest,
        "regime": spec.regime,
        "role": spec.role,
        "ordinal": spec.ordinal,
        "status": "COMPLETE",
        "outcome": "PASS",
        "phases": phases_json,
        "totalUs": total_us,
    });
    if let Some(cpu) = report.cpu_time_us
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("cpuTimeUs".to_string(), json!(cpu));
    }
    Ok(out)
}

async fn execute_benchmark_measurement(
    ctx: &BenchmarkMeasurementContext<'_>,
    candidate: &Value,
    candidate_digest: &str,
    cache_directory: &Path,
    regime: &str,
    role: &str,
    ordinal: usize,
) -> Result<Value, String> {
    let temp_root = unique_temp_dir("testforge-benchmark-run-")?;
    let workspace = temp_root.join("repository");
    let result_file = temp_root.join("benchmark-result.json");

    let run_res = async {
        let excludes_vec: Vec<String> = ctx
            .request
            .get("verificationRequest")
            .and_then(|v| v.get("repository"))
            .and_then(|r| r.get("exclude"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        let excludes = effective_excludes(&excludes_vec)?;

        let cand_id = candidate
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "INVALID_CANDIDATE_ID".to_string())?;
        let cand_files = candidate
            .get("files")
            .and_then(Value::as_array)
            .ok_or_else(|| "INVALID_CANDIDATE_FILES".to_string())?;

        let started = Instant::now();
        copy_repository(ctx.snapshot_root, &workspace, &excludes)?;
        apply_files(&workspace, ctx.reference_world_files)?;
        apply_files(&workspace, cand_files)?;
        let preparation_us = started.elapsed().as_micros() as u64;

        let env = build_benchmark_env(
            ctx.request,
            cand_files,
            &result_file,
            cache_directory,
            regime,
            role,
            ordinal,
        )?;
        let timeout_ms = ctx
            .request
            .get("verificationRequest")
            .and_then(|v| v.get("budgets"))
            .and_then(|b| b.get("timeoutMsPerExecution"))
            .and_then(Value::as_u64)
            .unwrap_or(5_000);
        let max_output_bytes = ctx
            .request
            .get("verificationRequest")
            .and_then(|v| v.get("budgets"))
            .and_then(|b| b.get("maximumOutputBytes"))
            .and_then(Value::as_u64)
            .unwrap_or(65_536) as usize;

        let proc_res = run_process(ProcessInput {
            executable: ctx.resolved_executable.to_string(),
            args: ctx.adapter_arguments.to_vec(),
            cwd: workspace.to_string_lossy().into_owned(),
            environment: env,
            timeout_ms,
            maximum_output_bytes: max_output_bytes,
        })
        .await?;

        let phase_report = parse_benchmark_phase_report(read_bounded_json_file(
            &result_file,
            CONTROLLED_REPORT_MAXIMUM_BYTES,
        ));
        build_measurement_result(
            &MeasurementSpec {
                cand_id,
                candidate_digest,
                regime,
                role,
                ordinal,
                preparation_us,
            },
            &proc_res,
            phase_report,
        )
    }
    .await;

    let _ = fs::remove_dir_all(&temp_root);
    run_res
}

struct SnapshotIdentityContext {
    initial_digest: String,
    phase_reporter_rel: String,
    identity_digest: String,
    dependency_graph_digest: String,
    resolved_exec: String,
    executable_digest: String,
    adapter_arguments: Vec<String>,
    reference_world_id: String,
    base_context: Value,
}

async fn prepare_snapshot_context(
    request: &Value,
    adapter: &Value,
    snapshot_root: &Path,
) -> Result<SnapshotIdentityContext, String> {
    let snapshot_str = snapshot_root.to_string_lossy().into_owned();
    let initial_analysis = analyze_repository(&snapshot_str, None).await?;
    let initial_digest = initial_analysis
        .get("repositoryDigest")
        .and_then(Value::as_str)
        .ok_or_else(|| "REPOSITORY_ANALYSIS_INVALID".to_string())?
        .to_string();

    let phase_reporter_rel = request
        .get("identityFiles")
        .and_then(|v| v.get("phaseReporter"))
        .and_then(Value::as_str)
        .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_IDENTITY_INVALID".to_string())?
        .to_string();
    let phase_reporter_file = resolve_snapshot_identity_file(snapshot_root, &phase_reporter_rel)?;

    let dep_paths = request
        .get("identityFiles")
        .and_then(|v| v.get("dependencyGraph"))
        .and_then(Value::as_array)
        .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_IDENTITY_INVALID".to_string())?;
    let mut dependency_files = Vec::with_capacity(dep_paths.len());
    for dep in dep_paths {
        let dep_str = dep
            .as_str()
            .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_IDENTITY_INVALID".to_string())?;
        let resolved = resolve_snapshot_identity_file(snapshot_root, dep_str)?;
        dependency_files.push(json!({
            "path": dep_str,
            "digest": sha256_file(&resolved)?,
        }));
    }

    let exec_raw = adapter
        .get("executable")
        .and_then(Value::as_str)
        .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_EXECUTABLE_INVALID".to_string())?;
    let resolved_exec_path = node_realpath(Path::new(exec_raw))
        .map_err(|_| "AGENTIC_BENCHMARK_ACQUISITION_EXECUTABLE_INVALID".to_string())?;
    if !fs::metadata(&resolved_exec_path)
        .map(|m| m.is_file())
        .unwrap_or(false)
    {
        return Err("AGENTIC_BENCHMARK_ACQUISITION_EXECUTABLE_INVALID".to_string());
    }
    let resolved_exec = resolved_exec_path.to_string_lossy().into_owned();
    let executable_digest = sha256_file(&resolved_exec_path)?;
    let identity_digest = sha256_file(&phase_reporter_file)?;
    let dependency_graph_digest = sha256_canonical(&Value::Array(dependency_files.clone()))?;
    let adapter_arguments: Vec<String> = adapter
        .get("arguments")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let reference_world_id = request
        .get("referenceWorldId")
        .and_then(Value::as_str)
        .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_REFERENCE_INVALID".to_string())?
        .to_string();

    let base_context = json!({
        "snapshotRepositoryDigest": initial_digest,
        "referenceWorldId": reference_world_id,
        "candidateIds": [],
        "adapter": {
            "executable": resolved_exec,
            "arguments": adapter_arguments,
            "executableDigest": executable_digest,
            "identityFilePath": phase_reporter_rel,
            "identityDigest": identity_digest,
        },
        "dependencyFiles": dependency_files,
        "dependencyGraphDigest": dependency_graph_digest,
        "cachePolicy": {
            "cold": "UNIQUE_EMPTY_DIRECTORY_PER_RUN",
            "warm": "ONE_INITIALLY_EMPTY_DIRECTORY_PER_CANDIDATE",
            "sharedAcrossCandidates": false,
        },
    });

    Ok(SnapshotIdentityContext {
        initial_digest,
        phase_reporter_rel,
        identity_digest,
        dependency_graph_digest,
        resolved_exec,
        executable_digest,
        adapter_arguments,
        reference_world_id,
        base_context,
    })
}

struct SelectedCandidates {
    entries: Vec<(Value, String)>,
    id_values: Vec<Value>,
}

fn collect_selected_candidates(
    request: &Value,
    source_manifest: &Value,
) -> Result<SelectedCandidates, String> {
    let selected_ids = source_manifest
        .get("decision")
        .and_then(|d| d.get("selectedCandidateIds"))
        .and_then(Value::as_array)
        .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_SOURCE_BINDING_INVALID".to_string())?;
    let manifest_cands = source_manifest
        .get("candidates")
        .and_then(Value::as_array)
        .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_SOURCE_BINDING_INVALID".to_string())?;
    let req_cands = request
        .get("verificationRequest")
        .and_then(|v| v.get("candidates"))
        .and_then(Value::as_array)
        .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_SOURCE_BINDING_INVALID".to_string())?;

    let mut selected = Vec::with_capacity(selected_ids.len());
    let mut selected_id_strings = Vec::with_capacity(selected_ids.len());
    for id_val in selected_ids {
        let id = id_val
            .as_str()
            .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_SOURCE_BINDING_INVALID".to_string())?;
        let assessment = manifest_cands
            .iter()
            .find(|c| {
                c.get("id").and_then(Value::as_str) == Some(id)
                    && c.get("status").and_then(Value::as_str) == Some("ELIGIBLE")
            })
            .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_SOURCE_BINDING_INVALID".to_string())?;
        let digest = assessment
            .get("digest")
            .and_then(Value::as_str)
            .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_SOURCE_BINDING_INVALID".to_string())?
            .to_string();
        let candidate = req_cands
            .iter()
            .find(|c| c.get("id").and_then(Value::as_str) == Some(id))
            .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_SOURCE_BINDING_INVALID".to_string())?;
        selected_id_strings.push(Value::String(id.to_string()));
        selected.push((candidate.clone(), digest));
    }
    Ok(SelectedCandidates {
        entries: selected,
        id_values: selected_id_strings,
    })
}

async fn run_benchmark_schedule(
    ctx: &BenchmarkMeasurementContext<'_>,
    selected: &[(Value, String)],
    cache_root: &Path,
) -> Result<Vec<Value>, String> {
    let cold_samples = ctx
        .request
        .get("policy")
        .and_then(|p| p.get("coldMeasuredSamples"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let warmup_samples = ctx
        .request
        .get("policy")
        .and_then(|p| p.get("warmupSamples"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let warm_samples = ctx
        .request
        .get("policy")
        .and_then(|p| p.get("warmMeasuredSamples"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;

    let mut runs = Vec::new();
    for (cand_index, (cand, digest)) in selected.iter().enumerate() {
        let cand_id = cand.get("id").and_then(Value::as_str).unwrap_or("");
        for ordinal in 1..=cold_samples {
            let cache_dir = cache_root.join(benchmark_cache_directory_key(
                cand_id,
                (cand_index + 1) as f64,
                "COLD",
                ordinal as f64,
            ));
            fs::create_dir(&cache_dir).map_err(|e| e.to_string())?;
            runs.push(
                execute_benchmark_measurement(
                    ctx,
                    cand,
                    digest,
                    &cache_dir,
                    "COLD",
                    "MEASUREMENT",
                    ordinal,
                )
                .await?,
            );
        }
        let warm_cache_dir = cache_root.join(benchmark_cache_directory_key(
            cand_id,
            (cand_index + 1) as f64,
            "WARM",
            1.0,
        ));
        fs::create_dir(&warm_cache_dir).map_err(|e| e.to_string())?;
        for ordinal in 1..=warmup_samples {
            runs.push(
                execute_benchmark_measurement(
                    ctx,
                    cand,
                    digest,
                    &warm_cache_dir,
                    "WARM",
                    "WARMUP",
                    ordinal,
                )
                .await?,
            );
        }
        for ordinal in 1..=warm_samples {
            runs.push(
                execute_benchmark_measurement(
                    ctx,
                    cand,
                    digest,
                    &warm_cache_dir,
                    "WARM",
                    "MEASUREMENT",
                    ordinal,
                )
                .await?,
            );
        }
    }
    Ok(runs)
}

fn assemble_benchmark_acquisition_result(
    request: &Value,
    adapter: &Value,
    request_digest: &str,
    source_manifest: Value,
    snap: &SnapshotIdentityContext,
    context: Value,
    runs: Vec<Value>,
) -> Result<Value, String> {
    let platform = if cfg!(windows) {
        "win32"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    };
    let arch = if cfg!(target_arch = "x86_64") {
        "x64"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        std::env::consts::ARCH
    };
    let logical_cores = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .max(1);
    let protocol_version = adapter
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or("1.0.0");
    let cfg_digest = sha256_canonical(&json!({
        "arguments": snap.adapter_arguments,
        "identityFilePath": snap.phase_reporter_rel,
        "identityDigest": snap.identity_digest,
    }))?;

    let bench_request = json!({
        "schemaVersion": "1.0.0",
        "sourceManifest": source_manifest,
        "referenceWorldId": snap.reference_world_id,
        "policy": request.get("policy").cloned().unwrap_or(Value::Null),
        "protocol": request.get("protocol").cloned().unwrap_or(Value::Null),
        "fingerprint": {
            "environmentId": request.get("environment").and_then(|e| e.get("environmentId")).cloned().unwrap_or(Value::Null),
            "os": { "platform": platform, "release": "unknown", "arch": arch },
            "cpu": { "arch": arch, "model": "unknown", "logicalCores": logical_cores },
            "logicalCpuLimit": request.get("environment").and_then(|e| e.get("logicalCpuLimit")).cloned().unwrap_or(Value::Null),
            "memoryLimitBytes": request.get("environment").and_then(|e| e.get("memoryLimitBytes")).cloned().unwrap_or(Value::Null),
            "executionBoundary": "UNSANDBOXED",
            "tools": [{
                "role": "phase-adapter",
                "name": "testforge-command",
                "version": protocol_version,
                "digest": snap.executable_digest,
                "configurationDigest": cfg_digest,
            }],
            "dependencyGraphDigest": snap.dependency_graph_digest,
            "phaseReporterDigest": snap.identity_digest,
        },
        "runs": runs,
    });

    let benchmark_artifact = create_agentic_benchmark(&bench_request).map_err(|e| e.to_string())?;
    let replayed = replay_agentic_benchmark(&benchmark_artifact);
    if replayed.get("valid").and_then(Value::as_bool) != Some(true) {
        return Err("AGENTIC_BENCHMARK_ACQUISITION_REPLAY_FAILED".to_string());
    }

    let summaries = benchmark_artifact
        .get("summaries")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let has_failure = summaries
        .iter()
        .any(|s| s.get("status").and_then(Value::as_str) == Some("OBSERVED_RUN_FAILURE"));
    let has_insufficient = summaries
        .iter()
        .any(|s| s.get("status").and_then(Value::as_str) == Some("INSUFFICIENT_SAMPLES"));
    let status = if has_failure {
        "OBSERVED_RUN_FAILURE"
    } else if has_insufficient {
        "INSUFFICIENT_SAMPLES"
    } else {
        "COMPLETE"
    };
    let reason_code = if status == "COMPLETE" {
        "ACQUISITION_COMPLETE"
    } else {
        status
    };

    let mut base = json!({
        "schemaVersion": "1.0.0",
        "requestDigest": request_digest,
        "status": status,
        "reasonCodes": [reason_code],
        "sourceManifest": source_manifest,
        "benchmarkArtifact": benchmark_artifact,
        "acquisitionContext": context,
        "limitations": [
            "The phase adapter is part of the trusted computing base and its declarations are not independently authenticated.",
            "STARTUP is adapter-observed initialization and excludes operating-system process spawn latency.",
            "A benchmark cache directory is provided, but the adapter may ignore it.",
            "Benchmark timing outcomes never alter the embedded source VERIFIED decision or its digests.",
        ],
    });
    let result_digest = sha256_canonical(&base)?;
    if let Some(obj) = base.as_object_mut() {
        obj.insert("resultDigest".to_string(), Value::String(result_digest));
    }
    parse_agentic_benchmark_acquisition_result(&base).map_err(|e| e.to_string())
}

fn validate_acquisition_repository_budget(
    request: &Value,
) -> Result<(PathBuf, HashSet<String>), String> {
    let repo_root_str = request
        .get("verificationRequest")
        .and_then(|v| v.get("repository"))
        .and_then(|r| r.get("root"))
        .and_then(Value::as_str)
        .ok_or_else(|| "INVALID_REPOSITORY_ROOT".to_string())?;
    let repo_root = node_realpath(Path::new(repo_root_str)).map_err(|e| e.to_string())?;
    if !fs::metadata(&repo_root)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }

    let exclude_list: Vec<String> = request
        .get("verificationRequest")
        .and_then(|v| v.get("repository"))
        .and_then(|r| r.get("exclude"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let excludes = effective_excludes(&exclude_list)?;
    let source_inv = walk_files(&repo_root, &excludes, false, None)?;

    let max_files = request
        .get("verificationRequest")
        .and_then(|v| v.get("budgets"))
        .and_then(|b| b.get("maximumRepositoryFiles"))
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX) as usize;
    let max_bytes = request
        .get("verificationRequest")
        .and_then(|v| v.get("budgets"))
        .and_then(|b| b.get("maximumRepositoryBytes"))
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    if source_inv.files.len() > max_files {
        return Err("REPOSITORY_FILE_BUDGET_EXCEEDED".to_string());
    }
    if source_inv.total_bytes > max_bytes {
        return Err("REPOSITORY_BYTES_BUDGET_EXCEEDED".to_string());
    }
    Ok((repo_root, excludes))
}

fn build_source_not_verified_result(
    request_digest: &str,
    source_manifest: Value,
    source_replay_valid: bool,
    base_context: Value,
) -> Result<Value, String> {
    let reason = if source_replay_valid {
        "SOURCE_NOT_VERIFIED"
    } else {
        "SOURCE_REPLAY_INVALID"
    };
    let mut base = json!({
        "schemaVersion": "1.0.0",
        "requestDigest": request_digest,
        "status": "SOURCE_NOT_VERIFIED",
        "reasonCodes": [reason],
        "sourceManifest": source_manifest,
        "benchmarkArtifact": Value::Null,
        "acquisitionContext": base_context,
        "limitations": [
            "No benchmark process runs unless the fresh source campaign is VERIFIED and replay-valid."
        ],
    });
    let result_digest = sha256_canonical(&base)?;
    if let Some(obj) = base.as_object_mut() {
        obj.insert("resultDigest".to_string(), Value::String(result_digest));
    }
    parse_agentic_benchmark_acquisition_result(&base).map_err(|e| e.to_string())
}

/// Port of `acquireAgenticBenchmark(value)` (`src/engine/index.ts:7692`).
pub async fn acquire_agentic_benchmark(value: &Value) -> Result<Value, String> {
    let request = parse_agentic_benchmark_acquisition_request(value).map_err(|e| e.to_string())?;
    assert_acquisition_identity_isolation(&request)?;

    let adapter = request
        .get("verificationRequest")
        .and_then(|v| v.get("adapter"))
        .ok_or_else(|| "INVALID_ADAPTER".to_string())?;
    if adapter.get("kind").and_then(Value::as_str) != Some("testforge-command") {
        return Err("BENCHMARK_PHASE_ACQUISITION_UNSUPPORTED_NODE_TEST".to_string());
    }

    let request_digest = sha256_canonical(&request)?;
    let (repo_root, excludes) = validate_acquisition_repository_budget(&request)?;
    let acquisition_root = unique_temp_dir("testforge-benchmark-acquisition-")?;
    let snapshot_root = acquisition_root.join("repository");

    let run_res = async {
        copy_repository(&repo_root, &snapshot_root, &excludes)?;
        let snapshot_str = snapshot_root.to_string_lossy().into_owned();
        let snap = prepare_snapshot_context(&request, adapter, &snapshot_root).await?;

        let mut verify_req = request
            .get("verificationRequest")
            .cloned()
            .ok_or_else(|| "INVALID_VERIFICATION_REQUEST".to_string())?;
        if let Some(repo) = verify_req
            .get_mut("repository")
            .and_then(Value::as_object_mut)
        {
            repo.insert("root".to_string(), Value::String(snapshot_str.clone()));
        }
        if let Some(ad) = verify_req.get_mut("adapter").and_then(Value::as_object_mut) {
            ad.insert(
                "executable".to_string(),
                Value::String(snap.resolved_exec.clone()),
            );
        }

        let source_manifest =
            verify_campaign(verify_req, &VerifyCampaignOptions::default()).await?;
        let post_analysis = analyze_repository(&snapshot_str, None).await?;
        if post_analysis
            .get("repositoryDigest")
            .and_then(Value::as_str)
            != Some(snap.initial_digest.as_str())
        {
            return Err("AGENTIC_BENCHMARK_ACQUISITION_SNAPSHOT_DRIFT".to_string());
        }

        let source_replay = replay_evidence_manifest(&source_manifest);
        let source_status = source_manifest
            .get("decision")
            .and_then(|d| d.get("status"))
            .and_then(Value::as_str);
        if !source_replay.valid || source_status != Some("VERIFIED") {
            return build_source_not_verified_result(
                &request_digest,
                source_manifest,
                source_replay.valid,
                snap.base_context,
            );
        }

        let worlds = request
            .get("verificationRequest")
            .and_then(|v| v.get("worlds"))
            .and_then(Value::as_array)
            .ok_or_else(|| "INVALID_WORLDS".to_string())?;
        let reference_world = worlds
            .iter()
            .find(|w| {
                w.get("id").and_then(Value::as_str) == Some(snap.reference_world_id.as_str())
                    && w.get("kind").and_then(Value::as_str) == Some("REFERENCE")
                    && w.get("required").and_then(Value::as_bool) == Some(true)
            })
            .ok_or_else(|| "AGENTIC_BENCHMARK_ACQUISITION_REFERENCE_INVALID".to_string())?;
        let reference_world_files = reference_world
            .get("files")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let selected = collect_selected_candidates(&request, &source_manifest)?;
        let mut context = snap.base_context.clone();
        if let Some(obj) = context.as_object_mut() {
            obj.insert("candidateIds".to_string(), Value::Array(selected.id_values));
        }

        let cache_root = acquisition_root.join("cache");
        fs::create_dir(&cache_root).map_err(|e| e.to_string())?;
        let mctx = BenchmarkMeasurementContext {
            request: &request,
            snapshot_root: &snapshot_root,
            reference_world_files: &reference_world_files,
            resolved_executable: &snap.resolved_exec,
            adapter_arguments: &snap.adapter_arguments,
        };
        let runs = run_benchmark_schedule(&mctx, &selected.entries, &cache_root).await?;

        let final_analysis = analyze_repository(&snapshot_str, None).await?;
        if final_analysis
            .get("repositoryDigest")
            .and_then(Value::as_str)
            != Some(snap.initial_digest.as_str())
        {
            return Err("AGENTIC_BENCHMARK_ACQUISITION_SNAPSHOT_DRIFT".to_string());
        }

        assemble_benchmark_acquisition_result(
            &request,
            adapter,
            &request_digest,
            source_manifest,
            &snap,
            context,
            runs,
        )
    }
    .await;

    let _ = fs::remove_dir_all(&acquisition_root);
    run_res
}
