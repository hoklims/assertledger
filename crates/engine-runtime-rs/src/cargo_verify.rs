//! Native fail-closed `cargo-test` verification adapter runner (Windows, macOS, Linux).
//!
//! Safety & integrity invariants:
//! - Strictly argv-only (`cargo test ...`), never spawns a shell.
//! - Uses a run-scoped `CARGO_TARGET_DIR` inside each isolated `run_dir` so runs never mutate
//!   the repository's `target/`, never share stale artifacts across worlds, and avoid Windows
//!   linker lock (`LNK1104`) races across consecutive builds.
//! - Compilation errors (`error[E...]`, `could not compile`) map to `COMPILE_FAILURE` (unattributed).
//! - Non-assertion panics (`unwrap()`, `index out of bounds`, `todo!()`, etc.) map to `PROCESS_CRASH`
//!   (unattributed) — NEVER `ASSERTION_FAILURE`.
//! - Only genuine Rust assertion failures (`assert!`, `assert_eq!`, `assert_ne!`) inside declared
//!   candidate test functions are attributed as `ASSERTION_FAILURE`.

#![forbid(unsafe_code)]

use crate::process::{CapturedOutput, ProcessInput, ProcessOutcome, ProcessResult, run_process};
use engine_rs::adapters::runtime_facts::{
    RUNTIME_FACTS_VERSION, RuntimeFacts, normalize_runtime_facts,
};
use indexmap::IndexMap;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct CargoVerifyConfig<'a> {
    pub executable: &'a str,
    pub base_tests: &'a [String],
    pub package: Option<&'a str>,
    pub test_target: Option<&'a str>,
    pub extra_args: &'a [String],
}

#[derive(Debug, Clone)]
pub struct CargoVerifyOutcome {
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

/// Extracts Rust `#[test]` / `#[tokio::test]` / `#[async_std::test]` / `#[rstest]` function names
/// from candidate Rust source files for deterministic test filtering and attribution.
pub fn extract_rust_test_names(source: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut pending_test_attr = false;
    let mut in_block_comment = false;

    for raw_line in source.lines() {
        let mut line = raw_line.trim();
        if in_block_comment {
            if let Some(end_idx) = line.find("*/") {
                line = line[end_idx + 2..].trim();
                in_block_comment = false;
            } else {
                continue;
            }
        }
        if line.starts_with("//") || line.is_empty() {
            continue;
        }
        if let Some(start_idx) = line.find("/*") {
            if !line[start_idx + 2..].contains("*/") {
                in_block_comment = true;
            }
            line = line[..start_idx].trim();
            if line.is_empty() {
                continue;
            }
        }
        if line.starts_with("#[") {
            let mut rest = line;
            while let Some(after_open) = rest.strip_prefix("#[") {
                if let Some(close_idx) = after_open.find(']') {
                    let attr = after_open[..close_idx].trim();
                    if attr == "test"
                        || attr.ends_with("::test")
                        || attr.starts_with("tokio::test")
                        || attr.starts_with("async_std::test")
                        || attr == "rstest"
                        || attr.starts_with("rstest(")
                    {
                        pending_test_attr = true;
                    }
                    rest = after_open[close_idx + 1..].trim();
                } else {
                    rest = "";
                    break;
                }
            }
            if rest.is_empty() {
                continue;
            }
            line = rest;
        }
        if pending_test_attr {
            // Strip optional visibility / async / unsafe prefixes before `fn <ident>`.
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if let Some(fn_pos) = tokens.iter().position(|&t| t == "fn")
                && let Some(raw_ident) = tokens.get(fn_pos + 1)
            {
                let ident: String = raw_ident
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !ident.is_empty() {
                    names.push(ident);
                }
                pending_test_attr = false;
            } else if line.contains('{') || line.contains(';') {
                pending_test_attr = false;
            }
        }
    }

    names.sort();
    names.dedup();
    names
}

fn integration_test_stem_from_path(rel_path: &str) -> Option<String> {
    let norm = rel_path.replace('\\', "/");
    if !norm.ends_with(".rs") {
        return None;
    }
    let parts: Vec<&str> = norm.split('/').collect();
    // Matches `tests/<stem>.rs` or `crates/<pkg>/tests/<stem>.rs`
    if parts.len() >= 2 && parts[parts.len() - 2] == "tests" {
        let stem = parts[parts.len() - 1].strip_suffix(".rs")?;
        if !stem.is_empty() && stem != "mod" && stem != "common" {
            return Some(stem.to_string());
        }
    }
    None
}

fn is_safe_cargo_arg(arg: &str) -> bool {
    !arg.is_empty() && !arg.contains('\0') && arg.len() <= 256 && arg != "--"
}

fn is_safe_cargo_value(arg: &str) -> bool {
    is_safe_cargo_arg(arg) && !arg.starts_with('-')
}

fn detect_cargo_compile_failure(stderr: &str) -> bool {
    stderr.contains("error: could not compile ")
        || stderr.contains("error[E")
        || stderr.contains("error: failed to parse manifest")
        || stderr.contains("error: failed to select a version")
        || stderr.contains("error: no test target named")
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
        .take(4)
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

/// Checks whether a libtest failure stdout block represents a genuine Rust assertion failure
/// (`assert!`, `assert_eq!`, `assert_ne!`, `debug_assert*!`) rather than a runtime crash/panic.
fn is_rust_assertion_failure_block(block: &str) -> bool {
    // Explicitly reject classic non-assertion runtime panics even if user code prints words.
    let crash_markers = [
        "index out of bounds",
        "called `Option::unwrap()` on a `None` value",
        "called `Result::unwrap()` on an `Err` value",
        "attempt to divide by zero",
        "attempt to calculate the remainder with a divisor of zero",
        "attempt to add with overflow",
        "attempt to subtract with overflow",
        "attempt to multiply with overflow",
        "not yet implemented",
        "not implemented",
        "entered unreachable code",
    ];
    if crash_markers.iter().any(|m| block.contains(m)) {
        return false;
    }
    // Standard Rust `assert_eq!` / `assert_ne!` (1.73+ and legacy) and `assert!`:
    block.contains("assertion `left == right` failed")
        || block.contains("assertion `left != right` failed")
        || block.contains("assertion failed:")
        || block.contains("assertion left == right failed")
        || block.contains("assertion left != right failed")
}

#[derive(Debug, Default)]
struct ParsedCargoTestOutput {
    passed: Vec<String>,
    failed: Vec<String>,
    ignored: Vec<String>,
    failure_blocks: HashMap<String, String>,
    summary_passed: u64,
    summary_failed: u64,
    summary_count: u64,
}

fn parse_libtest_stdout(stdout: &str) -> ParsedCargoTestOutput {
    let mut out = ParsedCargoTestOutput::default();
    let mut current_failure_test: Option<String> = None;
    let mut current_failure_buf = String::new();

    for line in stdout.lines() {
        let trimmed = line.trim_end_matches('\r');

        // Failure detail sections:
        // ---- test_name stdout ----
        if let Some(rest) = trimmed.strip_prefix("---- ")
            && let Some(name) = rest.strip_suffix(" stdout ----")
        {
            if let Some(prev) = current_failure_test.take() {
                out.failure_blocks
                    .insert(prev, std::mem::take(&mut current_failure_buf));
            }
            current_failure_test = Some(name.trim().to_string());
            continue;
        }
        if current_failure_test.is_some() {
            if trimmed == "failures:" || trimmed.starts_with("test result: ") {
                if let Some(prev) = current_failure_test.take() {
                    out.failure_blocks
                        .insert(prev, std::mem::take(&mut current_failure_buf));
                }
            } else {
                current_failure_buf.push_str(trimmed);
                current_failure_buf.push('\n');
                continue;
            }
        }

        // Individual test result lines: `test foo::bar ... ok` / `FAILED` / `ignored`
        if let Some(rest) = trimmed.strip_prefix("test ") {
            if let Some(name) = rest.strip_suffix(" ... ok") {
                out.passed.push(name.trim().to_string());
                continue;
            }
            if let Some(name) = rest.strip_suffix(" ... FAILED") {
                out.failed.push(name.trim().to_string());
                continue;
            }
            if let Some((name, status)) = rest.rsplit_once(" ... ")
                && status.starts_with("ignored")
            {
                out.ignored.push(name.trim().to_string());
                continue;
            }
        }

        // Summary line: `test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s`
        if let Some(rest) = trimmed.strip_prefix("test result: ")
            && let Some((_, stats)) = rest.split_once(". ")
        {
            out.summary_count += 1;
            for part in stats.split(';') {
                let p = part.trim();
                if let Some(num) = p.strip_suffix(" passed")
                    && let Ok(v) = num.trim().parse::<u64>()
                {
                    out.summary_passed = out.summary_passed.saturating_add(v);
                } else if let Some(num) = p.strip_suffix(" failed")
                    && let Ok(v) = num.trim().parse::<u64>()
                {
                    out.summary_failed = out.summary_failed.saturating_add(v);
                }
            }
        }
    }

    if let Some(prev) = current_failure_test.take() {
        out.failure_blocks.insert(prev, current_failure_buf);
    }
    out
}

fn test_matches_candidate(full_test_name: &str, candidate_names: &HashSet<String>) -> bool {
    if candidate_names.contains(full_test_name) {
        return true;
    }
    let short = full_test_name.rsplit("::").next().unwrap_or(full_test_name);
    candidate_names.contains(short)
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_cargo_test_observation(
    cfg: &CargoVerifyConfig<'_>,
    cand_files: &[Value],
    has_candidate: bool,
    workspace: &Path,
    run_dir: &Path,
    env_map: &IndexMap<String, String>,
    timeout_ms: u64,
    max_output_bytes: usize,
) -> Result<CargoVerifyOutcome, String> {
    if cfg.base_tests.is_empty() {
        return Ok(CargoVerifyOutcome {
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

    let base_test_set: HashSet<&str> = cfg.base_tests.iter().map(String::as_str).collect();
    let mut cand_test_names: HashSet<String> = HashSet::new();
    let mut cand_integration_targets: Vec<String> = Vec::new();
    if has_candidate {
        for f in cand_files {
            if let Some(p) = f.get("path").and_then(Value::as_str)
                && let Some(stem) = integration_test_stem_from_path(p)
                && !cand_integration_targets.contains(&stem)
            {
                cand_integration_targets.push(stem);
            }
            if let Some(content) = f.get("content").and_then(Value::as_str) {
                for name in extract_rust_test_names(content) {
                    if !base_test_set.contains(name.as_str()) {
                        cand_test_names.insert(name);
                    }
                }
            }
        }
    }

    let mut args: Vec<String> = vec!["test".to_string(), "--no-fail-fast".to_string()];
    if let Some(pkg) = cfg.package {
        if !is_safe_cargo_value(pkg) {
            return Err("CARGO_PACKAGE_INVALID".to_string());
        }
        args.push("-p".to_string());
        args.push(pkg.to_string());
    }
    if let Some(target) = cfg.test_target {
        if !is_safe_cargo_value(target) {
            return Err("CARGO_TEST_TARGET_INVALID".to_string());
        }
        args.push("--test".to_string());
        args.push(target.to_string());
        for cand_target in &cand_integration_targets {
            if cand_target != target && is_safe_cargo_value(cand_target) {
                args.push("--test".to_string());
                args.push(cand_target.clone());
            }
        }
    }
    for extra in cfg.extra_args {
        if !is_safe_cargo_arg(extra) {
            return Err("CARGO_EXTRA_ARG_INVALID".to_string());
        }
        args.push(extra.clone());
    }

    args.push("--".to_string());
    args.push("--test-threads=1".to_string());
    let mut filters: Vec<String> = cfg.base_tests.to_vec();
    let mut sorted_cands: Vec<String> = cand_test_names.iter().cloned().collect();
    sorted_cands.sort();
    for c in sorted_cands {
        if !filters.contains(&c) {
            filters.push(c);
        }
    }
    args.extend(filters);

    let run_target_dir = run_dir.join("cargo-target");
    let mut env = env_map.clone();
    env.insert(
        "CARGO_TARGET_DIR".to_string(),
        run_target_dir.to_string_lossy().into_owned(),
    );
    env.insert("CARGO_TERM_COLOR".to_string(), "never".to_string());
    env.insert("RUST_BACKTRACE".to_string(), "0".to_string());

    let canonical_workspace =
        engine_rs::common::node_realpath(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let proc_res: ProcessResult = run_process(ProcessInput {
        executable: cfg.executable.to_string(),
        args,
        cwd: canonical_workspace.to_string_lossy().into_owned(),
        environment: env,
        timeout_ms,
        maximum_output_bytes: max_output_bytes,
    })
    .await?;

    if proc_res.outcome == ProcessOutcome::Timeout {
        return Ok(CargoVerifyOutcome {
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
        return Ok(CargoVerifyOutcome {
            outcome: "INFRA_ERROR".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: proc_res.duration_ms,
            exit_code: proc_res.exit_code,
            stdout_digest: proc_res.stdout.digest,
            stderr_digest: proc_res.stderr.digest,
            diagnostic: Some(format!(
                "cargo-test failed to launch '{}': {reason} (check executable and PATH/CARGO_HOME/RUSTUP_HOME in environmentAllowlist)",
                cfg.executable
            )),
        });
    }

    if proc_res.exit_code != Some(0) && detect_cargo_compile_failure(&proc_res.stderr.text) {
        return Ok(CargoVerifyOutcome {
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

    let parsed = parse_libtest_stdout(&proc_res.stdout.text);
    if parsed.summary_count == 0 {
        let stderr_hint = summarize_text(&proc_res.stderr.text);
        let diag = if stderr_hint.is_empty() {
            format!(
                "cargo-test produced no libtest summary (exitCode={:?})",
                proc_res.exit_code
            )
        } else {
            format!(
                "cargo-test produced no libtest summary (exitCode={:?}); stderr: {stderr_hint}",
                proc_res.exit_code
            )
        };
        return Ok(CargoVerifyOutcome {
            outcome: "INFRA_ERROR".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: proc_res.duration_ms,
            exit_code: proc_res.exit_code,
            stdout_digest: proc_res.stdout.digest,
            stderr_digest: proc_res.stderr.digest,
            diagnostic: Some(diag),
        });
    }

    let observed_passed = parsed.passed.len() as u64;
    let observed_failed = parsed.failed.len() as u64;
    if observed_passed != parsed.summary_passed || observed_failed != parsed.summary_failed {
        return Ok(CargoVerifyOutcome {
            outcome: "INFRA_ERROR".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: proc_res.duration_ms,
            exit_code: proc_res.exit_code,
            stdout_digest: proc_res.stdout.digest,
            stderr_digest: proc_res.stderr.digest,
            diagnostic: Some(format!(
                "cargo-test output truncated or inconsistent (lines passed={observed_passed}/failed={observed_failed}, summary passed={}/failed={}; increase budgets.maximumOutputBytes if needed)",
                parsed.summary_passed, parsed.summary_failed
            )),
        });
    }

    let total_executed = observed_passed + observed_failed;
    let mut candidate_tests_discovered = 0u64;
    let mut candidate_failure_count = 0u64;
    let mut candidate_owned_failures = 0u64;
    let mut non_candidate_failure_count = 0u64;

    for name in &parsed.passed {
        if has_candidate && test_matches_candidate(name, &cand_test_names) {
            candidate_tests_discovered += 1;
        }
    }
    for name in &parsed.failed {
        let is_cand = has_candidate && test_matches_candidate(name, &cand_test_names);
        if is_cand {
            candidate_tests_discovered += 1;
            candidate_failure_count += 1;
            if let Some(block) = parsed.failure_blocks.get(name)
                && is_rust_assertion_failure_block(block)
            {
                candidate_owned_failures += 1;
            }
        } else {
            non_candidate_failure_count += 1;
        }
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
        candidate_collection_failure_count: 0.0,
        candidate_compile_failure_count: 0.0,
        candidate_failure_count: candidate_failure_count as f64,
        candidate_failures_all_assertions,
    };
    let normalized = normalize_runtime_facts(&facts)?;

    Ok(CargoVerifyOutcome {
        outcome: normalized.outcome.as_str().to_string(),
        tests_discovered: total_executed,
        candidate_tests_discovered,
        attributed: normalized.attributed,
        duration_ms: proc_res.duration_ms,
        exit_code: proc_res.exit_code,
        stdout_digest: proc_res.stdout.digest,
        stderr_digest: proc_res.stderr.digest,
        diagnostic: if normalized.outcome.as_str() == "INFRA_ERROR" {
            Some(format!(
                "cargo-test normalized to INFRA_ERROR (exitCode={:?}, tests={total_executed}, candTests={candidate_tests_discovered})",
                proc_res.exit_code
            ))
        } else {
            None
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_rust_test_names_and_distinguishes_assertions_from_panics() {
        let src = r#"
// #[test] fn commented_out() {}
#[test]
fn adds_positive_numbers() {
    assert_eq!(2 + 2, 4);
}
#[tokio::test]
pub async fn async_regression_check() {
    assert!(true);
}
"#;
        assert_eq!(
            extract_rust_test_names(src),
            vec!["adds_positive_numbers", "async_regression_check"]
        );

        assert!(is_rust_assertion_failure_block(
            "thread 'adds_positive_numbers' panicked at src/lib.rs:5:9:\nassertion `left == right` failed\n  left: -1\n right: 5\n"
        ));
        assert!(is_rust_assertion_failure_block(
            "thread 'x' panicked at src/lib.rs:3:5:\nassertion failed: result.is_ok()\n"
        ));
        assert!(!is_rust_assertion_failure_block(
            "thread 'x' panicked at src/lib.rs:3:5:\ncalled `Option::unwrap()` on a `None` value\n"
        ));
        assert!(!is_rust_assertion_failure_block(
            "thread 'x' panicked at src/lib.rs:3:5:\nindex out of bounds: the len is 1 but the index is 2\n"
        ));
    }

    #[test]
    fn parses_libtest_stdout_and_failure_blocks_accurately() {
        let sample = "\
running 2 tests
test base_smoke ... ok
test regression_check ... FAILED

failures:

---- regression_check stdout ----
thread 'regression_check' panicked at tests/regression.rs:4:5:
assertion `left == right` failed
  left: -1
 right: 5

failures:
    regression_check

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
";
        let parsed = parse_libtest_stdout(sample);
        assert_eq!(parsed.passed, vec!["base_smoke"]);
        assert_eq!(parsed.failed, vec!["regression_check"]);
        assert_eq!(parsed.summary_passed, 1);
        assert_eq!(parsed.summary_failed, 1);
        assert!(is_rust_assertion_failure_block(
            parsed.failure_blocks.get("regression_check").unwrap()
        ));
    }

    #[test]
    fn extracts_inline_test_attribute_and_rejects_flag_injection() {
        let src = "#[test] fn inline_regression() { assert_eq!(1, 1); }\n";
        assert_eq!(extract_rust_test_names(src), vec!["inline_regression"]);
        assert!(!is_safe_cargo_value("--manifest-path"));
        assert!(!is_safe_cargo_arg("--"));
        assert!(is_safe_cargo_value("my-crate"));
    }

    #[tokio::test]
    async fn live_cargo_test_v6_campaign_verifies_and_rejects_panics() {
        use crate::verify::{VerifyCampaignOptions, verify_campaign_with_diagnostics};
        use core_rs::evidence::replay_evidence_manifest;
        use serde_json::json;

        let dir =
            std::env::temp_dir().join(format!("assertledger-cargo-v6-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("create src");
        std::fs::create_dir_all(dir.join("tests")).expect("create tests");
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"demo_calc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write Cargo.toml");
        std::fs::write(
            dir.join("src/lib.rs"),
            "pub fn clamp_non_negative(v: i32) -> i32 { if v < 0 { 0 } else { v } }\n",
        )
        .expect("write lib.rs");
        std::fs::write(
            dir.join("tests/base.rs"),
            "#[test]\nfn base_positive_value() {\n    assert_eq!(demo_calc::clamp_non_negative(5), 5);\n}\n",
        )
        .expect("write base.rs");

        let allowlist = vec![
            "PATH",
            "Path",
            "PATHEXT",
            "SystemRoot",
            "WINDIR",
            "TEMP",
            "TMP",
            "HOME",
            "USERPROFILE",
            "CARGO_HOME",
            "RUSTUP_HOME",
        ];

        let request = json!({
            "schemaVersion": "6.0.0",
            "repository": { "root": dir.to_string_lossy() },
            "adapter": {
                "kind": "cargo-test",
                "executable": "cargo",
                "baseTests": ["base_positive_value"]
            },
            "isolation": {
                "kind": "trusted-local",
                "acknowledgedUnsafeExecution": true,
                "environmentAllowlist": allowlist
            },
            "budgets": {
                "maximumCandidates": 2,
                "maximumWorlds": 3,
                "maximumExecutions": 30,
                "maximumRepositoryFiles": 100,
                "maximumRepositoryBytes": 1_048_576,
                "maximumWorldOverlayBytes": 65_536,
                "maximumCandidateBytes": 65_536,
                "maximumTotalCandidateBytes": 131_072,
                "timeoutMsPerExecution": 60_000,
                "maximumOutputBytes": 262_144
            },
            "policy": {
                "policyVersion": "1.0.0",
                "requiredAttempts": 1,
                "minimumTargetWeightPermille": 1000,
                "maximumSelectedCandidates": 1,
                "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
            },
            "worlds": [
                {
                    "id": "ref",
                    "kind": "REFERENCE",
                    "required": true,
                    "weight": 0,
                    "provenance": "fixed",
                    "files": []
                },
                {
                    "id": "bug",
                    "kind": "TARGET",
                    "required": true,
                    "weight": 100,
                    "provenance": "buggy",
                    "files": [{
                        "path": "src/lib.rs",
                        "content": "pub fn clamp_non_negative(v: i32) -> i32 { v }\n"
                    }]
                },
                {
                    "id": "neu",
                    "kind": "NEUTRAL",
                    "required": true,
                    "weight": 0,
                    "provenance": "neutral",
                    "files": [{
                        "path": "src/lib.rs",
                        "content": "pub fn clamp_non_negative(v: i32) -> i32 { v.max(0) }\n"
                    }]
                }
            ],
            "candidates": [
                {
                    "id": "real-assertion",
                    "files": [{
                        "path": "tests/regression.rs",
                        "content": "#[test]\nfn clamps_negative_to_zero() {\n    assert_eq!(demo_calc::clamp_non_negative(-7), 0);\n}\n"
                    }]
                },
                {
                    "id": "crash-unwrap",
                    "files": [{
                        "path": "tests/crash_regression.rs",
                        "content": "#[test]\nfn panics_with_unwrap_on_bug() {\n    let v = demo_calc::clamp_non_negative(-7);\n    let opt: Option<i32> = if v == 0 { Some(0) } else { None };\n    let _ = opt.unwrap();\n}\n"
                    }]
                }
            ],
            "candidateRoots": ["tests"]
        });

        let (manifest, diags) =
            verify_campaign_with_diagnostics(request, &VerifyCampaignOptions::default())
                .await
                .expect("cargo-test campaign should run");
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
            json!(["real-assertion"])
        );
        // Verify the unwrap()-crashing candidate was classified as PROCESS_CRASH (NOT VERIFIED)
        let obs = manifest["observations"].as_array().expect("observations");
        let crash_obs = obs
            .iter()
            .find(|o| o["candidateId"] == "crash-unwrap" && o["worldId"] == "bug")
            .expect("crash observation");
        assert_eq!(crash_obs["outcome"], "PROCESS_CRASH");
        assert_eq!(crash_obs["attributed"], false);

        let replayed = replay_evidence_manifest(&manifest);
        assert!(
            replayed.valid,
            "v6 cargo-test manifest must replay cleanly: {replayed:?}"
        );
    }
}
