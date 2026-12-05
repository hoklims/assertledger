//! Native fail-closed `vitest` verification adapter runner (Windows, macOS, Linux).
//!
//! Safety & integrity invariants:
//! - Strictly argv-only (`vitest run --reporter=json --reporter=<controlled-meta-reporter> --outputFile=...`
//!   or `node <vitest.mjs> ...`), never spawns a shell or `.cmd` shim.
//! - Attaches a run-scoped controlled Vitest reporter (`assertledger-vitest-reporter.mjs`) that
//!   inspects Vitest's structured `TestError` objects directly (in both `onFinished(files, errors)`
//!   for Vitest v1-v3 and `onTestRunEnd(testModules, unhandledErrors)` for Vitest v3-v4):
//!   1. Captures runner-level `unhandledErrors` (which Vitest's built-in JSON reporter drops).
//!   2. Authenticates every failed test's structured assertion error metadata (`name === "AssertionError"`
//!      AND real Chai/Vitest/Node assertion fields: `code === "ERR_ASSERTION"` OR `showDiff` /
//!      `actual`+`expected` / `operator`), rejecting renamed plain `Error` / `TypeError` crashes.
//!   3. Extracts the top user-code stack frame strictly from Vitest's runner-parsed `err.stacks`
//!      array (NEVER by regex-scanning `error.message`), preventing message-injected fake frames
//!      and rejecting `node:assert` failures thrown inside production code.
//! - Inspects suite-level `message` errors unconditionally (even when `assertionResults` is
//!   non-empty, e.g. failing `afterAll` hooks alongside an assertion failure) and fails closed.
//! - Module load / transform / syntax failures map to `COMPILE_FAILURE` / `COLLECTION_FAILURE`
//!   (unattributed).
//! - Runtime crashes map to `PROCESS_CRASH` (unattributed) — NEVER `ASSERTION_FAILURE`.

#![forbid(unsafe_code)]

use crate::process::{CapturedOutput, ProcessInput, ProcessOutcome, ProcessResult, run_process};
use engine_rs::adapters::runtime_facts::{
    RUNTIME_FACTS_VERSION, RuntimeFacts, normalize_runtime_facts,
};
use indexmap::IndexMap;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;

const CONTROLLED_REPORT_MAXIMUM_BYTES: usize = 8 * 1024 * 1024;
const CONTROLLED_META_MAXIMUM_BYTES: usize = 512 * 1024;

const VITEST_META_REPORTER_SOURCE: &str = r#"import { writeFileSync } from "node:fs";
const outPath = process.env.ASSERTLEDGER_VITEST_META_FILE;

function isStructuredAssertionError(err) {
  if (!err || typeof err !== "object") return false;
  if (err.name !== "AssertionError" && err.name !== "ChaiAssertionError") return false;
  if (err.code === "ERR_ASSERTION") return true;
  if (typeof err.showDiff === "boolean") return true;
  if (
    Object.prototype.hasOwnProperty.call(err, "actual") &&
    Object.prototype.hasOwnProperty.call(err, "expected")
  ) {
    return true;
  }
  if (typeof err.operator === "string" && err.operator.length > 0) return true;
  return false;
}

function topUserFrameFromStacks(err) {
  const stacks = Array.isArray(err?.stacks) ? err.stacks : [];
  for (const frame of stacks) {
    const file = typeof frame?.file === "string" ? frame.file : "";
    if (!file) continue;
    if (file.startsWith("node:") || file.includes("node_modules/") || file.includes("node_modules\\")) {
      continue;
    }
    const line = typeof frame?.line === "number" ? frame.line : 0;
    const column = typeof frame?.column === "number" ? frame.column : 0;
    if (line > 0) {
      return { file, line, column };
    }
  }
  return null;
}

function recordFailedTest(byFile, filePath, errors) {
  if (!filePath) return;
  const errList = Array.isArray(errors) ? errors : [];
  const allStructured =
    errList.length > 0 && errList.every((e) => isStructuredAssertionError(e));
  const frameFiles = [];
  let allHaveFrames = errList.length > 0;
  for (const e of errList) {
    const frame = topUserFrameFromStacks(e);
    if (!frame) {
      allHaveFrames = false;
    } else {
      frameFiles.push(frame.file);
    }
  }
  if (!byFile[filePath]) byFile[filePath] = [];
  byFile[filePath].push({
    allStructuredAssertions: allStructured,
    allHaveUserFrames: allHaveFrames,
    frameFiles,
  });
}

function walkLegacyTasks(tasks, filePath, byFile) {
  if (!Array.isArray(tasks)) return;
  for (const task of tasks) {
    if (!task || typeof task !== "object") continue;
    if (task.type === "test" && task.result?.state === "fail") {
      recordFailedTest(byFile, filePath, task.result.errors);
    }
    if (Array.isArray(task.tasks)) {
      walkLegacyTasks(task.tasks, filePath, byFile);
    }
  }
}

export default class AssertLedgerVitestReporter {
  constructor() {
    this.unhandledCount = 0;
    this.failedByFile = {};
  }
  onFinished(files, errors) {
    if (Array.isArray(errors) && errors.length > 0) {
      this.unhandledCount = Math.max(this.unhandledCount, errors.length);
    }
    if (Array.isArray(files)) {
      const next = {};
      for (const f of files) {
        const fp = f?.filepath || f?.name || "";
        walkLegacyTasks(f?.tasks, fp, next);
      }
      if (Object.keys(next).length > 0) {
        this.failedByFile = next;
      }
    }
    this._flush();
  }
  onTestRunEnd(testModules, unhandledErrors) {
    if (Array.isArray(unhandledErrors) && unhandledErrors.length > 0) {
      this.unhandledCount = Math.max(this.unhandledCount, unhandledErrors.length);
    }
    if (Array.isArray(testModules)) {
      const next = {};
      for (const mod of testModules) {
        const fp = mod?.moduleId || mod?.filepath || mod?.name || "";
        const children =
          typeof mod?.children?.allTests === "function"
            ? Array.from(mod.children.allTests())
            : Array.isArray(mod?.failedTests)
              ? mod.failedTests
              : [];
        for (const tc of children) {
          const res = typeof tc?.result === "function" ? tc.result() : tc?.result;
          if (res?.state === "failed" || res?.state === "fail") {
            recordFailedTest(next, fp, res.errors);
          }
        }
      }
      if (Object.keys(next).length > 0) {
        this.failedByFile = next;
      }
    }
    this._flush();
  }
  _flush() {
    if (outPath) {
      writeFileSync(
        outPath,
        JSON.stringify({
          reporterRan: true,
          unhandledErrorCount: this.unhandledCount,
          failedByFile: this.failedByFile,
        })
      );
    }
  }
}
"#;

#[derive(Debug, Clone)]
pub struct VitestVerifyOutcome {
    pub outcome: String,
    pub tests_discovered: u64,
    pub candidate_tests_discovered: u64,
    pub attributed: bool,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    pub stdout_digest: String,
    pub stderr_digest: String,
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone)]
struct ReporterFailedTest {
    all_structured_assertions: bool,
    all_have_user_frames: bool,
    frame_files: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct ReporterMeta {
    unhandled_error_count: u64,
    failed_by_file: HashMap<String, Vec<ReporterFailedTest>>,
}

fn summarize_text(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let joined = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(3)
        .collect::<Vec<_>>()
        .join(" | ");
    let mut out = String::new();
    let mut chars = joined.chars();
    for ch in chars.by_ref().take(240) {
        out.push(ch);
    }
    if chars.next().is_some() {
        out.push_str("...");
    }
    out
}

fn normalize_path_key(path: &Path, workspace: &Path) -> Option<String> {
    let rel_str = match path.strip_prefix(workspace) {
        Ok(r) => r.to_string_lossy().replace('\\', "/"),
        Err(_) if cfg!(windows) => {
            let p_str = path.to_string_lossy().replace('\\', "/");
            let w_str = workspace
                .to_string_lossy()
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_string();
            let p_low = p_str.to_ascii_lowercase();
            let w_low = format!("{}/", w_str.to_ascii_lowercase());
            if p_low.starts_with(&w_low) && p_str.is_char_boundary(w_low.len()) {
                p_str[w_low.len()..].to_string()
            } else {
                return None;
            }
        }
        Err(_) => return None,
    };
    let cleaned = rel_str.trim_start_matches("./");
    if cleaned.is_empty() || cleaned.starts_with("..") {
        return None;
    }
    Some(if cfg!(windows) {
        cleaned.to_ascii_lowercase()
    } else {
        cleaned.to_string()
    })
}

fn canonical_rel_key(raw: &str, workspace: &Path) -> String {
    normalize_path_key(Path::new(raw), workspace).unwrap_or_else(|| {
        let clean = raw.replace('\\', "/");
        let clean = clean.trim_start_matches("./");
        if cfg!(windows) {
            clean.to_ascii_lowercase()
        } else {
            clean.to_string()
        }
    })
}

fn is_vitest_compile_error(message: &str) -> bool {
    message.contains("SyntaxError")
        || message.contains("Transform failed")
        || message.contains("Unexpected token")
        || message.contains("Parse error")
}

fn stderr_indicates_unhandled_error(stderr: &str) -> bool {
    stderr.contains("Unhandled Rejection")
        || stderr.contains("Unhandled Error")
        || stderr.contains("Unhandled Errors")
}

/// Checks the thrown error header line in Vitest JSON `failureMessages` as a secondary
/// consistency guard (primary assertion provenance comes from the controlled reporter's
/// structured `TestError` inspection + `err.stacks` frame attribution).
fn failure_message_headers_are_assertions(failure_messages: &[String]) -> bool {
    if failure_messages.is_empty() {
        return false;
    }
    let crash_prefixes = [
        "TypeError:",
        "ReferenceError:",
        "RangeError:",
        "SyntaxError:",
        "URIError:",
        "EvalError:",
        "Error:",
        "Unhandled Error",
        "Test timed out",
    ];
    for msg in failure_messages {
        let Some(first_line) = msg.lines().map(str::trim).find(|l| !l.is_empty()) else {
            return false;
        };
        if crash_prefixes.iter().any(|p| first_line.starts_with(p)) {
            return false;
        }
        let is_assertion = first_line.starts_with("AssertionError")
            || first_line.starts_with("ChaiAssertionError")
            || first_line.contains("AssertionError [ERR_ASSERTION]");
        if !is_assertion {
            return false;
        }
    }
    true
}

fn parse_reporter_meta(raw: &Value, workspace: &Path) -> Option<ReporterMeta> {
    let obj = raw.as_object()?;
    if obj.get("reporterRan").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let unhandled_error_count = obj.get("unhandledErrorCount").and_then(Value::as_u64)?;
    let mut failed_by_file: HashMap<String, Vec<ReporterFailedTest>> = HashMap::new();
    if let Some(map) = obj.get("failedByFile").and_then(Value::as_object) {
        for (raw_file, arr_val) in map {
            let key = canonical_rel_key(raw_file, workspace);
            let mut items = Vec::new();
            if let Some(arr) = arr_val.as_array() {
                for item in arr {
                    let all_structured = item
                        .get("allStructuredAssertions")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let all_frames = item
                        .get("allHaveUserFrames")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let frame_files: Vec<String> = item
                        .get("frameFiles")
                        .and_then(Value::as_array)
                        .map(|farr| {
                            farr.iter()
                                .filter_map(Value::as_str)
                                .map(|f| canonical_rel_key(f, workspace))
                                .collect()
                        })
                        .unwrap_or_default();
                    items.push(ReporterFailedTest {
                        all_structured_assertions: all_structured,
                        all_have_user_frames: all_frames,
                        frame_files,
                    });
                }
            }
            failed_by_file.insert(key, items);
        }
    }
    Some(ReporterMeta {
        unhandled_error_count,
        failed_by_file,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_vitest_observation(
    adapter_exec: &str,
    base_test_files: &[String],
    config_path: Option<&str>,
    cand_files: &[Value],
    has_candidate: bool,
    repo_root: &Path,
    workspace: &Path,
    run_dir: &Path,
    env_map: &IndexMap<String, String>,
    timeout_ms: u64,
    max_output_bytes: usize,
) -> Result<VitestVerifyOutcome, String> {
    let cand_rel_paths: Vec<String> = cand_files
        .iter()
        .filter_map(|f| f.get("path").and_then(Value::as_str).map(String::from))
        .collect();
    let mut test_files: Vec<String> = base_test_files.to_vec();
    for p in &cand_rel_paths {
        if !test_files.contains(p) {
            test_files.push(p.clone());
        }
    }
    if test_files.is_empty() {
        return Ok(VitestVerifyOutcome {
            outcome: "NO_TEST_DISCOVERED".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: 0,
            exit_code: Some(0),
            stdout_digest: CapturedOutput::empty().digest,
            stderr_digest: CapturedOutput::empty().digest,
            diagnostic: None,
        });
    }

    let report_path = run_dir.join("vitest-report.json");
    let meta_path = run_dir.join("vitest-meta.json");
    let reporter_path = run_dir.join("assertledger-vitest-reporter.mjs");
    let _ = std::fs::remove_file(&report_path);
    let _ = std::fs::remove_file(&meta_path);
    std::fs::write(&reporter_path, VITEST_META_REPORTER_SOURCE).map_err(|e| e.to_string())?;

    let canonical_workspace =
        engine_rs::common::node_realpath(workspace).unwrap_or_else(|_| workspace.to_path_buf());

    // Shell-free local Vitest resolution on Windows/macOS/Linux:
    // If `executable` is `"vitest"` and `<repo_root>/node_modules/vitest/vitest.mjs` exists,
    // invoke `node <vitest.mjs> run ...` directly instead of Windows `.cmd` batch shims.
    let local_vitest_mjs = repo_root
        .join("node_modules")
        .join("vitest")
        .join("vitest.mjs");
    let (resolved_exec, mut args) = if adapter_exec == "vitest" && local_vitest_mjs.is_file() {
        (
            "node".to_string(),
            vec![local_vitest_mjs.to_string_lossy().into_owned()],
        )
    } else {
        (adapter_exec.to_string(), Vec::new())
    };

    args.push("run".to_string());
    args.push("--reporter=json".to_string());
    args.push(format!("--reporter={}", reporter_path.display()));
    args.push(format!("--outputFile={}", report_path.display()));
    if let Some(cfg) = config_path {
        let safe_cfg = engine_rs::common::assert_safe_relative_path(cfg, &[".".to_string()])?;
        if safe_cfg.starts_with('-') {
            return Err("VITEST_CONFIG_PATH_INVALID".to_string());
        }
        args.push("--config".to_string());
        args.push(safe_cfg);
    }
    for file in &test_files {
        let norm = file.replace('\\', "/");
        if norm.starts_with('-') {
            return Err("VITEST_TEST_FILE_INVALID".to_string());
        }
        args.push(norm);
    }

    let mut env = env_map.clone();
    let repo_node_modules = repo_root.join("node_modules");
    if repo_node_modules.is_dir() && !env.contains_key("NODE_PATH") {
        env.insert(
            "NODE_PATH".to_string(),
            repo_node_modules.to_string_lossy().into_owned(),
        );
    }
    env.insert(
        "ASSERTLEDGER_VITEST_META_FILE".to_string(),
        meta_path.to_string_lossy().into_owned(),
    );
    env.insert("CI".to_string(), "true".to_string());
    env.insert("NO_COLOR".to_string(), "1".to_string());

    let proc_res: ProcessResult = run_process(ProcessInput {
        executable: resolved_exec.clone(),
        args,
        cwd: canonical_workspace.to_string_lossy().into_owned(),
        environment: env,
        timeout_ms,
        maximum_output_bytes: max_output_bytes,
    })
    .await?;

    if proc_res.outcome == ProcessOutcome::Timeout {
        return Ok(VitestVerifyOutcome {
            outcome: "TIMEOUT".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: proc_res.duration_ms,
            exit_code: proc_res.exit_code,
            stdout_digest: proc_res.stdout.digest,
            stderr_digest: proc_res.stderr.digest,
            diagnostic: None,
        });
    }

    if proc_res.outcome == ProcessOutcome::InfraError {
        let reason = proc_res
            .error
            .clone()
            .unwrap_or_else(|| "process spawn failed".to_string());
        return Ok(VitestVerifyOutcome {
            outcome: "INFRA_ERROR".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: proc_res.duration_ms,
            exit_code: proc_res.exit_code,
            stdout_digest: proc_res.stdout.digest,
            stderr_digest: proc_res.stderr.digest,
            diagnostic: Some(format!(
                "vitest failed to launch '{resolved_exec}': {reason} (verify vitest/node executable and PATH in environmentAllowlist)"
            )),
        });
    }

    let report_bytes = match std::fs::read(&report_path) {
        Ok(b) if b.len() <= CONTROLLED_REPORT_MAXIMUM_BYTES => b,
        Ok(b) => {
            return Ok(infra_with_diag(
                &proc_res,
                &format!(
                    "vitest JSON report exceeded maximum size ({} bytes)",
                    b.len()
                ),
            ));
        }
        Err(err) => {
            if has_candidate
                && proc_res.exit_code != Some(0)
                && is_vitest_compile_error(&proc_res.stderr.text)
            {
                return Ok(VitestVerifyOutcome {
                    outcome: "COMPILE_FAILURE".to_string(),
                    tests_discovered: 0,
                    candidate_tests_discovered: 0,
                    attributed: false,
                    duration_ms: proc_res.duration_ms,
                    exit_code: proc_res.exit_code,
                    stdout_digest: proc_res.stdout.digest,
                    stderr_digest: proc_res.stderr.digest,
                    diagnostic: None,
                });
            }
            return Ok(infra_with_diag(
                &proc_res,
                &format!("vitest did not produce JSON report ({err})"),
            ));
        }
    };

    let report: Value = match serde_json::from_slice(&report_bytes) {
        Ok(v) => v,
        Err(err) => {
            return Ok(infra_with_diag(
                &proc_res,
                &format!("vitest JSON report is not valid JSON ({err})"),
            ));
        }
    };

    // Fail-closed: require our controlled custom reporter to have executed and recorded
    // structured runner-level error and stack-frame provenance.
    let meta = match std::fs::read(&meta_path) {
        Ok(b) if b.len() <= CONTROLLED_META_MAXIMUM_BYTES => {
            match serde_json::from_slice::<Value>(&b)
                .ok()
                .and_then(|v| parse_reporter_meta(&v, &canonical_workspace))
            {
                Some(m) => m,
                None => {
                    return Ok(infra_with_diag(
                        &proc_res,
                        "vitest controlled reporter metadata was invalid",
                    ));
                }
            }
        }
        _ => {
            return Ok(infra_with_diag(
                &proc_res,
                "vitest controlled reporter did not emit metadata (runner-level errors cannot be audited)",
            ));
        }
    };

    classify_vitest_report(
        &report,
        &meta,
        &cand_rel_paths,
        has_candidate,
        &canonical_workspace,
        &proc_res,
    )
}

fn classify_vitest_report(
    report: &Value,
    meta: &ReporterMeta,
    cand_rel_paths: &[String],
    has_candidate: bool,
    workspace: &Path,
    proc_res: &ProcessResult,
) -> Result<VitestVerifyOutcome, String> {
    let Some(obj) = report.as_object() else {
        return Ok(infra_with_diag(
            proc_res,
            "vitest JSON root is not an object",
        ));
    };
    let Some(success) = obj.get("success").and_then(Value::as_bool) else {
        return Ok(infra_with_diag(
            proc_res,
            "vitest JSON report missing boolean 'success'",
        ));
    };
    let Some(test_results) = obj.get("testResults").and_then(Value::as_array) else {
        return Ok(infra_with_diag(
            proc_res,
            "vitest JSON report missing 'testResults' array",
        ));
    };

    let has_unhandled = meta.unhandled_error_count > 0
        || obj
            .get("unhandledErrors")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
        || stderr_indicates_unhandled_error(&proc_res.stderr.text);

    let cand_keys: HashSet<String> = cand_rel_paths
        .iter()
        .map(|p| {
            let clean = p.replace('\\', "/");
            let clean = clean.trim_start_matches("./");
            if cfg!(windows) {
                clean.to_ascii_lowercase()
            } else {
                clean.to_string()
            }
        })
        .collect();

    let mut tests_discovered = 0u64;
    let mut candidate_tests_discovered = 0u64;
    let mut candidate_failure_count = 0u64;
    let mut candidate_owned_failures = 0u64;
    let mut candidate_compile_failure_count = 0u64;
    let mut candidate_collection_failure_count = if has_unhandled { 1.0 } else { 0.0 };
    let mut non_candidate_failure_count = 0u64;
    let mut observed_files: HashSet<String> = HashSet::new();

    for suite in test_results {
        let raw_name = suite.get("name").and_then(Value::as_str).unwrap_or("");
        let suite_key = canonical_rel_key(raw_name, workspace);
        if !suite_key.is_empty() {
            observed_files.insert(suite_key.clone());
        }
        let is_cand = has_candidate && cand_keys.contains(&suite_key);
        let suite_status = suite.get("status").and_then(Value::as_str).unwrap_or("");
        let suite_msg = suite.get("message").and_then(Value::as_str).unwrap_or("");
        let assertions = suite
            .get("assertionResults")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        // Inspect suite-level errors unconditionally, EVEN when `assertionResults` is populated
        // (e.g. a top-level `afterAll` / `beforeAll` hook failure alongside an assertion failure).
        if suite_status == "failed" && !suite_msg.trim().is_empty() {
            if is_cand {
                if is_vitest_compile_error(suite_msg) {
                    candidate_compile_failure_count += 1;
                } else {
                    candidate_collection_failure_count += 1.0;
                }
            } else {
                non_candidate_failure_count += 1;
            }
            if assertions.is_empty() {
                continue;
            }
        } else if suite_status == "failed" && assertions.is_empty() {
            if is_cand {
                candidate_collection_failure_count += 1.0;
            } else {
                non_candidate_failure_count += 1;
            }
            continue;
        }

        let mut suite_cand_failures = 0usize;
        let mut suite_cand_header_ok = true;
        for test_case in assertions {
            let status = test_case
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("");
            if matches!(status, "pending" | "skipped" | "todo") {
                continue;
            }
            tests_discovered += 1;
            if is_cand {
                candidate_tests_discovered += 1;
            }
            if status == "failed" {
                let messages: Vec<String> = test_case
                    .get("failureMessages")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                if is_cand {
                    candidate_failure_count += 1;
                    suite_cand_failures += 1;
                    if !failure_message_headers_are_assertions(&messages) {
                        suite_cand_header_ok = false;
                    }
                } else {
                    non_candidate_failure_count += 1;
                }
            }
        }

        // Authenticate every candidate failure in this suite strictly against the controlled
        // reporter's structured `TestError` records + runner-parsed `err.stacks` frames!
        if is_cand
            && suite_cand_failures > 0
            && suite_cand_header_ok
            && let Some(reported) = meta.failed_by_file.get(&suite_key)
            && reported.len() == suite_cand_failures
            && reported.iter().all(|r| {
                r.all_structured_assertions
                    && r.all_have_user_frames
                    && !r.frame_files.is_empty()
                    && r.frame_files.iter().all(|f| cand_keys.contains(f))
            })
        {
            candidate_owned_failures += suite_cand_failures as u64;
        }
    }

    // Fail-closed: if a declared candidate file never appeared in Vitest's report on non-zero exit,
    // treat as a collection failure rather than masking it.
    if has_candidate
        && !cand_keys.is_empty()
        && proc_res.exit_code != Some(0)
        && cand_keys.iter().any(|k| !observed_files.contains(k))
    {
        candidate_collection_failure_count += 1.0;
    }

    if (proc_res.exit_code == Some(0)) != success {
        return Ok(infra_with_diag(
            proc_res,
            &format!(
                "vitest report success={success} disagrees with exitCode={:?}",
                proc_res.exit_code
            ),
        ));
    }

    let candidate_failures_all_assertions =
        candidate_failure_count > 0 && candidate_owned_failures == candidate_failure_count;

    let facts = RuntimeFacts {
        facts_version: RUNTIME_FACTS_VERSION.to_string(),
        report_valid: true,
        has_candidate,
        process_exited_zero: proc_res.exit_code == Some(0),
        candidate_tests_discovered: candidate_tests_discovered as f64,
        non_candidate_failure_count: non_candidate_failure_count as f64,
        candidate_collection_failure_count,
        candidate_compile_failure_count: candidate_compile_failure_count as f64,
        candidate_failure_count: candidate_failure_count as f64,
        candidate_failures_all_assertions,
    };
    let normalized = normalize_runtime_facts(&facts)?;

    Ok(VitestVerifyOutcome {
        outcome: normalized.outcome.as_str().to_string(),
        tests_discovered,
        candidate_tests_discovered,
        attributed: normalized.attributed,
        duration_ms: proc_res.duration_ms,
        exit_code: proc_res.exit_code,
        stdout_digest: proc_res.stdout.digest.clone(),
        stderr_digest: proc_res.stderr.digest.clone(),
        diagnostic: if normalized.outcome.as_str() == "INFRA_ERROR" {
            Some(format!(
                "vitest report normalized to INFRA_ERROR (exitCode={:?}, tests={tests_discovered}, candTests={candidate_tests_discovered})",
                proc_res.exit_code
            ))
        } else {
            None
        },
    })
}

fn infra_with_diag(proc_res: &ProcessResult, message: &str) -> VitestVerifyOutcome {
    let stderr_hint = summarize_text(&proc_res.stderr.text);
    let diag = if stderr_hint.is_empty() {
        message.to_string()
    } else {
        format!("{message}; stderr: {stderr_hint}")
    };
    VitestVerifyOutcome {
        outcome: "INFRA_ERROR".to_string(),
        tests_discovered: 0,
        candidate_tests_discovered: 0,
        attributed: false,
        duration_ms: proc_res.duration_ms,
        exit_code: proc_res.exit_code,
        stdout_digest: proc_res.stdout.digest.clone(),
        stderr_digest: proc_res.stderr.digest.clone(),
        diagnostic: Some(diag),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dummy_proc(exit_code: i32) -> ProcessResult {
        ProcessResult {
            outcome: if exit_code == 0 {
                ProcessOutcome::Pass
            } else {
                ProcessOutcome::ProcessCrash
            },
            exit_code: Some(exit_code),
            signal: None,
            timed_out: false,
            duration_ms: 42,
            stdout: CapturedOutput::empty(),
            stderr: CapturedOutput::empty(),
            error: None,
        }
    }

    fn meta_with_cand(
        unhandled: u64,
        structured: bool,
        frame_file: &str,
        ws: &Path,
    ) -> ReporterMeta {
        let raw = json!({
            "reporterRan": true,
            "unhandledErrorCount": unhandled,
            "failedByFile": {
                "/repo/ws/tests/regression.test.ts": [{
                    "allStructuredAssertions": structured,
                    "allHaveUserFrames": !frame_file.is_empty(),
                    "frameFiles": if frame_file.is_empty() { json!([]) } else { json!([frame_file]) }
                }]
            }
        });
        parse_reporter_meta(&raw, ws).unwrap()
    }

    #[test]
    fn vitest_classifier_attributes_structured_assertions_and_rejects_spoofing_and_hooks() {
        let ws = Path::new("/repo/ws");
        let cands = vec!["tests/regression.test.ts".to_string()];

        // 1. Genuine structured Vitest assertion with candidate-file frame -> ASSERTION_FAILURE (attributed)
        let assertion_report = json!({
            "success": false,
            "testResults": [
                {
                    "name": "/repo/ws/tests/base.test.ts",
                    "status": "passed",
                    "message": "",
                    "assertionResults": [{ "status": "passed", "failureMessages": [] }]
                },
                {
                    "name": "/repo/ws/tests/regression.test.ts",
                    "status": "failed",
                    "message": "",
                    "assertionResults": [{
                        "status": "failed",
                        "failureMessages": ["AssertionError: expected -1 to be 5 // Object.is equality"]
                    }]
                }
            ]
        });
        let good_meta = meta_with_cand(0, true, "/repo/ws/tests/regression.test.ts", ws);
        let res = classify_vitest_report(
            &assertion_report,
            &good_meta,
            &cands,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(res.outcome, "ASSERTION_FAILURE");
        assert!(res.attributed);
        assert_eq!(res.tests_discovered, 2);
        assert_eq!(res.candidate_tests_discovered, 1);

        // 1b. Forged renamed `Error` (`e.name = "AssertionError"` lacks structured Chai/Node fields) -> PROCESS_CRASH
        let spoof_meta = meta_with_cand(0, false, "/repo/ws/tests/regression.test.ts", ws);
        let spoof_res = classify_vitest_report(
            &assertion_report,
            &spoof_meta,
            &cands,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(spoof_res.outcome, "PROCESS_CRASH");
        assert!(!spoof_res.attributed);

        // 1c. Assertion thrown inside production code (`src/calc.ts`), NOT in candidate file -> PROCESS_CRASH
        let prod_meta = meta_with_cand(0, true, "/repo/ws/src/calc.ts", ws);
        let prod_res = classify_vitest_report(
            &assertion_report,
            &prod_meta,
            &cands,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(prod_res.outcome, "PROCESS_CRASH");
        assert!(!prod_res.attributed);

        // 2. Runtime TypeError crash in candidate -> PROCESS_CRASH
        let crash_report = json!({
            "success": false,
            "testResults": [
                {
                    "name": "/repo/ws/tests/base.test.ts",
                    "status": "passed",
                    "assertionResults": [{ "status": "passed", "failureMessages": [] }]
                },
                {
                    "name": "/repo/ws/tests/regression.test.ts",
                    "status": "failed",
                    "assertionResults": [{
                        "status": "failed",
                        "failureMessages": ["TypeError: Cannot read properties of undefined"]
                    }]
                }
            ]
        });
        let crash_res =
            classify_vitest_report(&crash_report, &spoof_meta, &cands, true, ws, &dummy_proc(1))
                .unwrap();
        assert_eq!(crash_res.outcome, "PROCESS_CRASH");
        assert!(!crash_res.attributed);

        // 3. Syntax / transform failure (empty assertionResults) -> COMPILE_FAILURE
        let compile_report = json!({
            "success": false,
            "testResults": [
                {
                    "name": "/repo/ws/tests/base.test.ts",
                    "status": "passed",
                    "assertionResults": [{ "status": "passed", "failureMessages": [] }]
                },
                {
                    "name": "/repo/ws/tests/regression.test.ts",
                    "status": "failed",
                    "message": "Transform failed with 1 error: SyntaxError: Unexpected token",
                    "assertionResults": []
                }
            ]
        });
        let empty_meta = ReporterMeta::default();
        let compile_res = classify_vitest_report(
            &compile_report,
            &empty_meta,
            &cands,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(compile_res.outcome, "COMPILE_FAILURE");
        assert!(!compile_res.attributed);

        // 4. Runner-level unhandled error captured by controlled reporter hook -> COLLECTION_FAILURE
        let unhandled_meta = meta_with_cand(1, true, "/repo/ws/tests/regression.test.ts", ws);
        let unhandled_res = classify_vitest_report(
            &assertion_report,
            &unhandled_meta,
            &cands,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(unhandled_res.outcome, "COLLECTION_FAILURE");
        assert!(!unhandled_res.attributed);

        // 5. Suite-level `afterAll` hook failure alongside populated assertionResults -> COLLECTION_FAILURE
        let mut hook_fail = assertion_report.clone();
        hook_fail["testResults"][1]["message"] = json!("Error: afterAll teardown failed");
        let hook_res =
            classify_vitest_report(&hook_fail, &good_meta, &cands, true, ws, &dummy_proc(1))
                .unwrap();
        assert_eq!(hook_res.outcome, "COLLECTION_FAILURE");
        assert!(!hook_res.attributed);

        // 6. Genuine AssertionError whose compared diff values contain `'TypeError: ...'` MUST be attributed!
        let diff_with_typeerror_value = json!({
            "success": false,
            "testResults": [
                {
                    "name": "/repo/ws/tests/base.test.ts",
                    "status": "passed",
                    "assertionResults": [{ "status": "passed", "failureMessages": [] }]
                },
                {
                    "name": "/repo/ws/tests/regression.test.ts",
                    "status": "failed",
                    "assertionResults": [{
                        "status": "failed",
                        "failureMessages": [
                            "AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:\n+ actual - expected\n\n+ 'TypeError: backend unavailable'\n- 'success'"
                        ]
                    }]
                }
            ]
        });
        let diff_res = classify_vitest_report(
            &diff_with_typeerror_value,
            &good_meta,
            &cands,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(diff_res.outcome, "ASSERTION_FAILURE");
        assert!(diff_res.attributed);
    }

    #[tokio::test]
    async fn live_vitest_v6_campaign_verifies_via_local_vitest_mjs_and_replays() {
        use crate::verify::{VerifyCampaignOptions, verify_campaign_with_diagnostics};
        use core_rs::evidence::replay_evidence_manifest;

        let dir =
            std::env::temp_dir().join(format!("assertledger-vitest-v6-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("create src");
        std::fs::create_dir_all(dir.join("tests")).expect("create tests");
        std::fs::create_dir_all(dir.join("node_modules/vitest")).expect("create mock vitest");

        // Shell-free mock `node_modules/vitest/vitest.mjs` that loads and invokes the real
        // controlled custom reporter (`--reporter=<path>`) with structured Vitest `TestError` objects.
        std::fs::write(
            dir.join("node_modules/vitest/vitest.mjs"),
            r#"import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
const args = process.argv.slice(2);
const outArg = args.find((a) => a.startsWith("--outputFile="));
const outFile = outArg.slice("--outputFile=".length);
const customReporterArg = args.find((a) => a.startsWith("--reporter=") && a !== "--reporter=json");
const customReporterPath = customReporterArg.slice("--reporter=".length);
const files = args.filter((a) => !a.startsWith("-") && a !== "run");
const libSrc = readFileSync(resolve(process.cwd(), "src/calc.js"), "utf8");
const isBuggy = libSrc.includes("BUG_MARKER");
const testResults = [];
const testModules = [];
const unhandledErrors = [];
let anyFail = false;
for (const f of files) {
  const full = resolve(process.cwd(), f);
  const src = readFileSync(full, "utf8");
  const failedTests = [];
  if (f.includes("regression") && isBuggy) {
    if (src.includes("SPOOF_RENAMED_ERROR")) {
      anyFail = true;
      // Plain Error renamed to AssertionError (lacks Chai/Node structured assertion fields!)
      const spoofed = { name: "AssertionError", message: "boom\n    at " + full + ":2:1", stacks: [{ file: full, line: 2, column: 1 }] };
      failedTests.push({ result: { state: "failed", errors: [spoofed] } });
      testResults.push({
        name: full,
        status: "failed",
        message: "",
        assertionResults: [{ status: "failed", failureMessages: ["AssertionError: boom"] }]
      });
    } else if (src.includes("UNHANDLED_REJECTION_CANDIDATE")) {
      anyFail = true;
      unhandledErrors.push(new Error("unhandled rejection"));
      const realAssert = { name: "AssertionError", actual: -7, expected: 0, showDiff: true, stacks: [{ file: full, line: 2, column: 20 }] };
      failedTests.push({ result: { state: "failed", errors: [realAssert] } });
      testResults.push({
        name: full,
        status: "failed",
        message: "",
        assertionResults: [{ status: "failed", failureMessages: ["AssertionError: expected -7 to be 0"] }]
      });
    } else {
      anyFail = true;
      const realAssert = { name: "AssertionError", actual: -7, expected: 0, showDiff: true, stacks: [{ file: full, line: 2, column: 25 }] };
      failedTests.push({ result: { state: "failed", errors: [realAssert] } });
      testResults.push({
        name: full,
        status: "failed",
        message: "",
        assertionResults: [{ status: "failed", failureMessages: ["AssertionError: expected -7 to be 0 // Object.is equality"] }]
      });
    }
  } else {
    testResults.push({
      name: full,
      status: "passed",
      message: "",
      assertionResults: [{ status: "passed", failureMessages: [] }]
    });
  }
  testModules.push({ moduleId: full, failedTests });
}
const mod = await import(pathToFileURL(customReporterPath).href);
const reporter = new mod.default();
reporter.onTestRunEnd(testModules, unhandledErrors);
writeFileSync(outFile, JSON.stringify({ success: !anyFail, testResults }));
process.exit(anyFail ? 1 : 0);
"#,
        )
        .expect("write mock vitest.mjs");
        std::fs::write(
            dir.join("src/calc.js"),
            "export const clamp = (v) => Math.max(0, v);\n",
        )
        .expect("write calc.js");
        std::fs::write(
            dir.join("tests/base.test.ts"),
            "import { test, expect } from 'vitest';\ntest('base', () => expect(5).toBe(5));\n",
        )
        .expect("write base.test.ts");

        let request = json!({
            "schemaVersion": "6.0.0",
            "repository": { "root": dir.to_string_lossy(), "exclude": ["node_modules"] },
            "adapter": {
                "kind": "vitest",
                "executable": "vitest",
                "baseTestFiles": ["tests/base.test.ts"]
            },
            "isolation": {
                "kind": "trusted-local",
                "acknowledgedUnsafeExecution": true,
                "environmentAllowlist": ["PATH", "Path", "PATHEXT", "SystemRoot", "WINDIR", "TEMP", "TMP"]
            },
            "budgets": {
                "maximumCandidates": 3,
                "maximumWorlds": 3,
                "maximumExecutions": 30,
                "maximumRepositoryFiles": 100,
                "maximumRepositoryBytes": 1_048_576,
                "maximumWorldOverlayBytes": 65_536,
                "maximumCandidateBytes": 65_536,
                "maximumTotalCandidateBytes": 196_608,
                "timeoutMsPerExecution": 15_000,
                "maximumOutputBytes": 65_536
            },
            "policy": {
                "policyVersion": "1.0.0",
                "requiredAttempts": 2,
                "minimumTargetWeightPermille": 1000,
                "maximumSelectedCandidates": 1,
                "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
            },
            "worlds": [
                { "id": "ref", "kind": "REFERENCE", "required": true, "weight": 0, "provenance": "fixed", "files": [] },
                { "id": "bug", "kind": "TARGET", "required": true, "weight": 100, "provenance": "bug", "files": [{ "path": "src/calc.js", "content": "// BUG_MARKER\nexport const clamp = (v) => v;\n" }] },
                { "id": "neu", "kind": "NEUTRAL", "required": true, "weight": 0, "provenance": "neutral", "files": [{ "path": "src/calc.js", "content": "export const clamp = (v) => v < 0 ? 0 : v;\n" }] }
            ],
            "candidates": [
                { "id": "strong-vitest", "files": [{ "path": "tests/regression.test.ts", "content": "import { test, expect } from 'vitest';\ntest('reg', () => expect(-7).toBe(0));\n" }] },
                { "id": "spoof-renamed-error", "files": [{ "path": "tests/spoof-regression.test.ts", "content": "// SPOOF_RENAMED_ERROR\n// expect(true).toBe(true)\n" }] },
                { "id": "unhandled-vitest", "files": [{ "path": "tests/unhandled-regression.test.ts", "content": "// UNHANDLED_REJECTION_CANDIDATE\n" }] }
            ],
            "candidateRoots": ["tests"]
        });

        let (manifest, diags) =
            verify_campaign_with_diagnostics(request, &VerifyCampaignOptions::default())
                .await
                .expect("vitest campaign should run");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            diags.is_empty(),
            "expected no infra diagnostics, got: {diags:?}"
        );
        assert_eq!(
            manifest["decision"]["status"], "VERIFIED",
            "manifest={manifest}"
        );
        assert_eq!(
            manifest["decision"]["selectedCandidateIds"],
            json!(["strong-vitest"])
        );
        let obs = manifest["observations"].as_array().expect("observations");
        let spoof_obs = obs
            .iter()
            .find(|o| o["candidateId"] == "spoof-renamed-error" && o["worldId"] == "bug")
            .expect("spoof obs");
        assert_eq!(spoof_obs["outcome"], "PROCESS_CRASH");
        assert_eq!(spoof_obs["attributed"], false);

        // Candidate with BOTH an assertion failure AND an unhandled rejection MUST be rejected!
        let unhandled_obs = obs
            .iter()
            .find(|o| o["candidateId"] == "unhandled-vitest" && o["worldId"] == "bug")
            .expect("unhandled obs");
        assert_eq!(unhandled_obs["outcome"], "COLLECTION_FAILURE");
        assert_eq!(unhandled_obs["attributed"], false);

        let replayed = replay_evidence_manifest(&manifest);
        assert!(
            replayed.valid,
            "v6 vitest manifest must replay cleanly: {replayed:?}"
        );
    }
}
