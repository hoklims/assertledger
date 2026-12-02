//! Live `node:test` runtime preflight runner (`src/engine/adapters/node-test-runtime.ts`).

#![forbid(unsafe_code)]

use crate::process::{ProcessInput, ProcessOutcome, ProcessResult, run_process};
use engine_rs::adapters::node_test_runtime::{
    NodeTestPreflightProbeOutcome, NodeTestRuntimePreflight, evaluate_preflight_probe_outcome,
    node_test_preflight_probes,
};
use engine_rs::common::node_realpath;
use indexmap::IndexMap;
use serde_json::Value;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use url::Url;

const PREFLIGHT_ERROR: &str = "NODE_TEST_PROFILE_PREFLIGHT_FAILED";
const PREFLIGHT_REPORT_LIMIT_BYTES: usize = 64 * 1024;
static PREFLIGHT_SEQ: AtomicU64 = AtomicU64::new(1);

fn read_bounded_reporter_document(report_path: &Path) -> Result<Value, String> {
    let mut file = OpenOptions::new()
        .read(true)
        .open(report_path)
        .map_err(|_| PREFLIGHT_ERROR.to_string())?;
    let mut buf = vec![0u8; PREFLIGHT_REPORT_LIMIT_BYTES + 1];
    let mut total = 0usize;
    while total < buf.len() {
        let n = file
            .read(&mut buf[total..])
            .map_err(|_| PREFLIGHT_ERROR.to_string())?;
        if n == 0 {
            break;
        }
        total += n;
    }
    if total > PREFLIGHT_REPORT_LIMIT_BYTES {
        return Err(PREFLIGHT_ERROR.to_string());
    }
    serde_json::from_slice(&buf[..total]).map_err(|_| PREFLIGHT_ERROR.to_string())
}

fn write_exclusive_file(path: &Path, content: &str) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| PREFLIGHT_ERROR.to_string())?;
    file.write_all(content.as_bytes())
        .map_err(|_| PREFLIGHT_ERROR.to_string())
}

fn create_temp_preflight_dir() -> Result<std::path::PathBuf, String> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = PREFLIGHT_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("assertledger-node-test-preflight-{pid}-{seq}"));
        match std::fs::create_dir(&dir) {
            Ok(()) => {
                return node_realpath(&dir).map_err(|_| PREFLIGHT_ERROR.to_string());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(PREFLIGHT_ERROR.to_string()),
        }
    }
    Err(PREFLIGHT_ERROR.to_string())
}

pub async fn run_node_test_runtime_preflight(
    executable: &str,
    reporter_source: &str,
    environment: &IndexMap<String, String>,
    timeout_ms: u64,
    maximum_output_bytes: usize,
) -> Result<NodeTestRuntimePreflight, String> {
    let root = create_temp_preflight_dir()?;
    let result = run_preflight_in_root(
        &root,
        executable,
        reporter_source,
        environment,
        timeout_ms,
        maximum_output_bytes,
    )
    .await;
    let cleanup = std::fs::remove_dir_all(&root);
    if result.is_err() || cleanup.is_err() {
        return Err(PREFLIGHT_ERROR.to_string());
    }
    result
}

async fn run_preflight_in_root(
    root: &Path,
    executable: &str,
    reporter_source: &str,
    environment: &IndexMap<String, String>,
    timeout_ms: u64,
    maximum_output_bytes: usize,
) -> Result<NodeTestRuntimePreflight, String> {
    let probes = node_test_preflight_probes(reporter_source, timeout_ms, maximum_output_bytes);
    let reporter_path = root.join("reporter.mjs");
    let control_path = root.join("control.test.mjs");
    write_exclusive_file(&reporter_path, reporter_source)?;
    write_exclusive_file(&control_path, &probes[0].control_source)?;
    let reporter_url = Url::from_file_path(&reporter_path)
        .map_err(|_| PREFLIGHT_ERROR.to_string())?
        .to_string();

    let mut evidences = Vec::with_capacity(2);
    for probe in &probes {
        let candidate_path = root.join(format!("{}.test.mjs", probe.name));
        let report_path = root.join(format!("{}.json", probe.name));
        write_exclusive_file(&candidate_path, &probe.candidate_source)?;
        let mut env = environment.clone();
        let candidate_json =
            serde_json::to_string(&vec![candidate_path.to_string_lossy().as_ref()])
                .map_err(|_| PREFLIGHT_ERROR.to_string())?;
        env.insert("TESTFORGE_NODE_CANDIDATE_FILES".to_string(), candidate_json);

        let proc_result: ProcessResult = run_process(ProcessInput {
            executable: executable.to_string(),
            args: vec![
                "--test".to_string(),
                format!("--test-reporter={reporter_url}"),
                format!("--test-reporter-destination={}", report_path.display()),
                "--".to_string(),
                control_path.to_string_lossy().into_owned(),
                candidate_path.to_string_lossy().into_owned(),
            ],
            cwd: root.to_string_lossy().into_owned(),
            environment: env,
            timeout_ms: probe.timeout_ms,
            maximum_output_bytes: probe.maximum_output_bytes,
        })
        .await
        .map_err(|_| PREFLIGHT_ERROR.to_string())?;

        let crashed = proc_result.outcome == ProcessOutcome::ProcessCrash
            && proc_result.exit_code.is_some()
            && proc_result.exit_code != Some(0);
        let report = if crashed {
            Some(read_bounded_reporter_document(&report_path)?)
        } else {
            None
        };
        let evidence = evaluate_preflight_probe_outcome(
            &probe.name,
            &NodeTestPreflightProbeOutcome {
                outcome: proc_result.outcome.as_str().to_string(),
                exit_code: proc_result.exit_code,
                report,
            },
        )?;
        evidences.push(evidence);
    }

    let mut iter = evidences.into_iter();
    let assertion_probe = iter.next().ok_or_else(|| PREFLIGHT_ERROR.to_string())?;
    let generic_throw_probe = iter.next().ok_or_else(|| PREFLIGHT_ERROR.to_string())?;
    if assertion_probe.outcome != "ASSERTION_FAILURE"
        || !assertion_probe.attributed
        || generic_throw_probe.outcome != "PROCESS_CRASH"
        || generic_throw_probe.attributed
    {
        return Err(PREFLIGHT_ERROR.to_string());
    }
    Ok(NodeTestRuntimePreflight {
        protocol_version: "1.0.0".to_string(),
        assertion_probe,
        generic_throw_probe,
    })
}
