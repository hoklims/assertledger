//! Native fail-closed `vitest` verification adapter runner (Windows, macOS, Linux).
//!
//! Safety & integrity invariants:
//! - Strictly argv-only (`vitest run --reporter=json --reporter=<controlled-meta-reporter> --outputFile=...`
//!   or `node <vitest.mjs> ...`), never spawns a shell or `.cmd` shim.
//! - Attaches a run-scoped controlled Vitest reporter (`assertledger-vitest-reporter.mjs`) that
//!   captures runner-level `unhandledErrors` via both `onFinished(files, errors)` (Vitest v1-v3)
//!   and `onTestRunEnd(testModules, unhandledErrors)` (Vitest v3-v4), since Vitest's built-in
//!   JSON reporter drops `unhandledErrors`.
//! - Inspects suite-level `message` errors unconditionally (even when `assertionResults` is
//!   non-empty, e.g. failing `afterAll` hooks alongside an assertion failure) and fails closed.
//! - Module load / transform / syntax failures map to `COMPILE_FAILURE` / `COLLECTION_FAILURE`
//!   (unattributed).
//! - Runtime crashes (`TypeError`, `ReferenceError`, `RangeError`, generic `Error`) map to
//!   `PROCESS_CRASH` (unattributed) — NEVER `ASSERTION_FAILURE`.
//! - Only genuine Vitest/Chai/Node `AssertionError` / `ERR_ASSERTION` failures inside declared
//!   candidate files with zero runner/suite-level errors are attributed as `ASSERTION_FAILURE`.

#![forbid(unsafe_code)]

use crate::process::{CapturedOutput, ProcessInput, ProcessOutcome, ProcessResult, run_process};
use engine_rs::adapters::runtime_facts::{
    RUNTIME_FACTS_VERSION, RuntimeFacts, normalize_runtime_facts,
};
use indexmap::IndexMap;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

const CONTROLLED_REPORT_MAXIMUM_BYTES: usize = 8 * 1024 * 1024;
const CONTROLLED_META_MAXIMUM_BYTES: usize = 64 * 1024;

const VITEST_META_REPORTER_SOURCE: &str = r#"import { writeFileSync } from "node:fs";
const outPath = process.env.ASSERTLEDGER_VITEST_META_FILE;
export default class AssertLedgerVitestReporter {
  constructor() {
    this.unhandledCount = 0;
  }
  onFinished(_files, errors) {
    if (Array.isArray(errors) && errors.length > 0) {
      this.unhandledCount = Math.max(this.unhandledCount, errors.length);
    }
    this._flush();
  }
  onTestRunEnd(_testModules, unhandledErrors) {
    if (Array.isArray(unhandledErrors) && unhandledErrors.length > 0) {
      this.unhandledCount = Math.max(this.unhandledCount, unhandledErrors.length);
    }
    this._flush();
  }
  _flush() {
    if (outPath) {
      writeFileSync(
        outPath,
        JSON.stringify({
          reporterRan: true,
          unhandledErrorCount: this.unhandledCount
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

/// Extracts the top user-code stack frame `(file_path, line_1based)` from a Vitest / Node
/// failure message stack trace (skipping `node:internal/...` and `node_modules/...` frames).
fn extract_top_user_stack_frame(msg: &str) -> Option<(String, usize)> {
    for raw_line in msg.lines().skip(1) {
        let trimmed = raw_line.trim();
        let Some(after_at) = trimmed.strip_prefix("at ") else {
            continue;
        };
        // Strip optional `fnName (` ... `)` wrapper
        let loc = if let Some(open) = after_at.rfind('(')
            && let Some(close) = after_at.rfind(')')
            && close > open
        {
            &after_at[open + 1..close]
        } else {
            after_at
        };
        let loc = loc.strip_prefix("file:///").unwrap_or(loc);
        let loc = loc.strip_prefix("file://").unwrap_or(loc);
        if loc.starts_with("node:")
            || loc.contains("node_modules/")
            || loc.contains("node_modules\\")
        {
            continue;
        }
        // Parse trailing `:<line>:<col>`
        let (before_col, col_str) = loc.rsplit_once(':')?;
        let (file_part, line_str) = before_col.rsplit_once(':')?;
        if file_part.is_empty() || !col_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(line_num) = line_str.parse::<usize>() else {
            continue;
        };
        if line_num == 0 {
            continue;
        }
        return Some((file_part.to_string(), line_num));
    }
    None
}

fn vitest_source_line_is_assertion_call(source: &str, line_num: usize) -> bool {
    let Some(raw_line) = source.lines().nth(line_num.saturating_sub(1)) else {
        return false;
    };
    let trimmed = raw_line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("throw ")
        || trimmed.contains("new Error")
        || trimmed.contains(".name =")
        || trimmed.contains(".name=")
    {
        return false;
    }
    trimmed.contains("expect(")
        || trimmed.contains("expect.")
        || trimmed.contains("expectTypeOf(")
        || trimmed.contains("assert.")
        || trimmed.contains("assert(")
        || trimmed.contains("assertSame(")
}

/// Fail-closed check that every failure message in a Vitest `assertionResult` was thrown
/// as a genuine Vitest/Chai/Node assertion error (`AssertionError` / `ERR_ASSERTION` /
/// `ChaiAssertionError`) originating from an actual assertion call site inside a declared
/// candidate file.
///
/// Safety invariants:
/// - Inspects the thrown error header line (not compared diff values, so asserting on strings
///   like `'TypeError: ...'` still works).
/// - Requires a top user-code stack frame pointing to a declared candidate file (rejecting
///   `node:assert` failures thrown inside production code).
/// - Requires the candidate source line at that stack frame to invoke an assertion API
///   (`expect(...)`, `assert.*`, `assert(...)`), rejecting forged `err.name = "AssertionError"; throw err;`.
fn is_vitest_assertion_failure(
    failure_messages: &[String],
    cand_sources: &[(String, String)],
    workspace: &Path,
) -> bool {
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
        // Require stack-frame + candidate-source-site provenance (fail closed when absent).
        let Some((frame_file, line_num)) = extract_top_user_stack_frame(msg) else {
            return false;
        };
        let frame_key =
            normalize_path_key(Path::new(&frame_file), workspace).unwrap_or_else(|| {
                let clean = frame_file.replace('\\', "/");
                let clean = clean.trim_start_matches("./");
                if cfg!(windows) {
                    clean.to_ascii_lowercase()
                } else {
                    clean.to_string()
                }
            });
        let matched_source = cand_sources.iter().find_map(|(rel, content)| {
            let clean = rel.replace('\\', "/");
            let clean = clean.trim_start_matches("./");
            let rel_key = if cfg!(windows) {
                clean.to_ascii_lowercase()
            } else {
                clean.to_string()
            };
            if frame_key == rel_key {
                Some(content.as_str())
            } else {
                None
            }
        });
        let Some(cand_src) = matched_source else {
            return false;
        };
        if !vitest_source_line_is_assertion_call(cand_src, line_num) {
            return false;
        }
    }
    true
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
    let cand_sources: Vec<(String, String)> = cand_files
        .iter()
        .filter_map(|f| {
            let p = f.get("path").and_then(Value::as_str)?;
            let c = f.get("content").and_then(Value::as_str)?;
            Some((p.to_string(), c.to_string()))
        })
        .collect();
    let cand_rel_paths: Vec<String> = cand_sources.iter().map(|(p, _)| p.clone()).collect();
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

    // Fail-closed: require our controlled custom reporter to have executed and reported
    // runner-level `unhandledErrorCount`.
    let meta_unhandled_count = match std::fs::read(&meta_path) {
        Ok(b) if b.len() <= CONTROLLED_META_MAXIMUM_BYTES => {
            match serde_json::from_slice::<Value>(&b) {
                Ok(v) if v.get("reporterRan").and_then(Value::as_bool) == Some(true) => v
                    .get("unhandledErrorCount")
                    .and_then(Value::as_u64)
                    .unwrap_or(1),
                _ => {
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
        meta_unhandled_count,
        &cand_sources,
        has_candidate,
        &canonical_workspace,
        &proc_res,
    )
}

fn classify_vitest_report(
    report: &Value,
    reporter_unhandled_errors: u64,
    cand_sources: &[(String, String)],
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

    let has_unhandled = reporter_unhandled_errors > 0
        || obj
            .get("unhandledErrors")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
        || stderr_indicates_unhandled_error(&proc_res.stderr.text);

    let cand_keys: HashSet<String> = cand_sources
        .iter()
        .map(|(p, _)| {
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
        let suite_key = normalize_path_key(Path::new(raw_name), workspace).unwrap_or_else(|| {
            let clean = raw_name.replace('\\', "/");
            let clean = clean.trim_start_matches("./");
            if cfg!(windows) {
                clean.to_ascii_lowercase()
            } else {
                clean.to_string()
            }
        });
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
                    if is_vitest_assertion_failure(&messages, cand_sources, workspace) {
                        candidate_owned_failures += 1;
                    }
                } else {
                    non_candidate_failure_count += 1;
                }
            }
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

    #[test]
    fn vitest_classifier_attributes_assertions_and_rejects_crashes_hooks_and_unhandled_errors() {
        let ws = Path::new("/repo/ws");
        let cand_src = concat!(
            "import { test, expect } from 'vitest';\n",
            "test('reg', () => expect(-1).toBe(5));\n",
            "test('spoof', () => { const e = new Error('boom'); e.name = 'AssertionError'; throw e; });\n",
            "test('diff', () => assert.equal('TypeError: backend unavailable', 'success'));\n",
        );
        let cands = vec![("tests/regression.test.ts".to_string(), cand_src.to_string())];

        // 1. Genuine Vitest assertion failure in candidate with candidate stack frame -> ASSERTION_FAILURE (attributed)
        let assertion_report = json!({
            "success": false,
            "numTotalTests": 2,
            "numPassedTests": 1,
            "numFailedTests": 1,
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
                        "failureMessages": ["AssertionError: expected -1 to be 5 // Object.is equality\n    at /repo/ws/tests/regression.test.ts:2:28"]
                    }]
                }
            ]
        });
        let res =
            classify_vitest_report(&assertion_report, 0, &cands, true, ws, &dummy_proc(1)).unwrap();
        assert_eq!(res.outcome, "ASSERTION_FAILURE");
        assert!(res.attributed);
        assert_eq!(res.tests_discovered, 2);
        assert_eq!(res.candidate_tests_discovered, 1);

        // 1b. Forged `error.name = "AssertionError"; throw error` -> MUST be PROCESS_CRASH (unattributed)
        let spoof_name_report = json!({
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
                        "failureMessages": ["AssertionError: boom\n    at /repo/ws/tests/regression.test.ts:3:31"]
                    }]
                }
            ]
        });
        let spoof_name_res =
            classify_vitest_report(&spoof_name_report, 0, &cands, true, ws, &dummy_proc(1))
                .unwrap();
        assert_eq!(spoof_name_res.outcome, "PROCESS_CRASH");
        assert!(!spoof_name_res.attributed);

        // 1c. Assertion thrown inside production code (`src/calc.ts`), NOT in candidate file -> PROCESS_CRASH
        let prod_assert_report = json!({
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
                        "failureMessages": ["AssertionError [ERR_ASSERTION]: internal\n    at /repo/ws/src/calc.ts:10:5"]
                    }]
                }
            ]
        });
        let prod_assert_res =
            classify_vitest_report(&prod_assert_report, 0, &cands, true, ws, &dummy_proc(1))
                .unwrap();
        assert_eq!(prod_assert_res.outcome, "PROCESS_CRASH");
        assert!(!prod_assert_res.attributed);

        // 2. Runtime TypeError crash in candidate -> PROCESS_CRASH (unattributed)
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
                        "failureMessages": ["TypeError: Cannot read properties of undefined (reading 'foo')"]
                    }]
                }
            ]
        });
        let crash_res =
            classify_vitest_report(&crash_report, 0, &cands, true, ws, &dummy_proc(1)).unwrap();
        assert_eq!(crash_res.outcome, "PROCESS_CRASH");
        assert!(!crash_res.attributed);

        // 3. Syntax / transform failure (empty assertionResults) -> COMPILE_FAILURE (unattributed)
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
        let compile_res =
            classify_vitest_report(&compile_report, 0, &cands, true, ws, &dummy_proc(1)).unwrap();
        assert_eq!(compile_res.outcome, "COMPILE_FAILURE");
        assert!(!compile_res.attributed);

        // 4. Runner-level unhandled error captured by controlled reporter hook -> COLLECTION_FAILURE
        let unhandled_res =
            classify_vitest_report(&assertion_report, 1, &cands, true, ws, &dummy_proc(1)).unwrap();
        assert_eq!(unhandled_res.outcome, "COLLECTION_FAILURE");
        assert!(!unhandled_res.attributed);

        // 5. Suite-level `afterAll` hook failure alongside populated assertionResults -> COLLECTION_FAILURE
        let mut hook_fail = assertion_report.clone();
        hook_fail["testResults"][1]["message"] = json!("Error: afterAll teardown failed");
        let hook_res =
            classify_vitest_report(&hook_fail, 0, &cands, true, ws, &dummy_proc(1)).unwrap();
        assert_eq!(hook_res.outcome, "COLLECTION_FAILURE");
        assert!(!hook_res.attributed);

        // 6. Generic `throw new Error("expected something")` must NOT spoof ASSERTION_FAILURE
        let generic_error_report = json!({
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
                        "failureMessages": ["Error: expected something to work\n    at /repo/ws/tests/regression.test.ts:3:20"]
                    }]
                }
            ]
        });
        let generic_res =
            classify_vitest_report(&generic_error_report, 0, &cands, true, ws, &dummy_proc(1))
                .unwrap();
        assert_eq!(generic_res.outcome, "PROCESS_CRASH");
        assert!(!generic_res.attributed);

        // 7. Genuine AssertionError whose compared diff values contain `'TypeError: ...'` MUST be attributed!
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
                            "AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:\n+ actual - expected\n\n+ 'TypeError: backend unavailable'\n- 'success'\n    at /repo/ws/tests/regression.test.ts:4:25"
                        ]
                    }]
                }
            ]
        });
        let diff_res = classify_vitest_report(
            &diff_with_typeerror_value,
            0,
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
        // controlled custom reporter (`--reporter=<path>`) and emits Vitest's exact JSON report.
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
const unhandledErrors = [];
let anyFail = false;
for (const f of files) {
  const full = resolve(process.cwd(), f);
  const src = readFileSync(full, "utf8");
  if (f.includes("regression") && isBuggy) {
    if (src.includes("CRASH_CANDIDATE")) {
      anyFail = true;
      testResults.push({
        name: full,
        status: "failed",
        message: "",
        assertionResults: [{ status: "failed", failureMessages: ["TypeError: Cannot read properties of undefined"] }]
      });
    } else if (src.includes("UNHANDLED_REJECTION_CANDIDATE")) {
      anyFail = true;
      unhandledErrors.push(new Error("unhandled rejection"));
      testResults.push({
        name: full,
        status: "failed",
        message: "",
        assertionResults: [{ status: "failed", failureMessages: ["AssertionError: expected -7 to be 0"] }]
      });
    } else {
      anyFail = true;
      testResults.push({
        name: full,
        status: "failed",
        message: "",
        assertionResults: [{ status: "failed", failureMessages: [`AssertionError: expected -7 to be 0 // Object.is equality\n    at ${full}:2:25`] }]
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
}
// Invoke the real AssertLedger custom reporter hook (just like Vitest v3/v4 does)
const mod = await import(pathToFileURL(customReporterPath).href);
const reporter = new mod.default();
reporter.onTestRunEnd([], unhandledErrors);
// Note: like real Vitest 3.2.4 JsonReporter, `unhandledErrors` is intentionally NOT serialized here!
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
                { "id": "crash-vitest", "files": [{ "path": "tests/crash-regression.test.ts", "content": "// CRASH_CANDIDATE\n" }] },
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
        let crash_obs = obs
            .iter()
            .find(|o| o["candidateId"] == "crash-vitest" && o["worldId"] == "bug")
            .expect("crash obs");
        assert_eq!(crash_obs["outcome"], "PROCESS_CRASH");
        assert_eq!(crash_obs["attributed"], false);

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
