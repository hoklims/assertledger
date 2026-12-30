//! Native Bun collector runner (`src/engine/adapters/bun-native.ts:65-216`).

use crate::process::{ProcessInput, ProcessOutcome, run_process};
use assertledger_engine::adapters::bun_native::{
    BUN_NATIVE_ADAPTER_VERSION, BunNativeCollection, BunNativeFacts, BunNativeInput,
    BunNativeRuntime, is_canonical_file_list,
};
use assertledger_engine::assets::{BUN_NATIVE_DRIVER_MJS, BUN_NATIVE_PRELOAD_MJS};
use assertledger_engine::common::{compare_ordinal, is_safe_integer, node_realpath, sha256_hex};
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const BUN_NATIVE_MIN_MAJOR: u64 = 1;
const BUN_NATIVE_REVISION_DEFAULT: &str = "1.4.4+38afee6c8";
static BUN_NATIVE_SEQ: AtomicU64 = AtomicU64::new(1);

fn is_supported_bun_version(version_or_rev: &str) -> bool {
    let ver = version_or_rev
        .split('+')
        .next()
        .unwrap_or("")
        .split('-')
        .next()
        .unwrap_or("")
        .trim();
    let mut parts = ver.split('.');
    let major = parts.next().and_then(|p| p.parse::<u64>().ok());
    let minor = parts.next().and_then(|p| p.parse::<u64>().ok());
    let patch = parts.next().and_then(|p| p.parse::<u64>().ok());
    matches!((major, minor, patch), (Some(maj), Some(_), Some(_)) if maj >= BUN_NATIVE_MIN_MAJOR)
}

fn normalize_path_separators(file: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in file.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(last) = parts.last()
                && *last != ".."
            {
                parts.pop();
                continue;
            }
            parts.push("..");
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join(std::path::MAIN_SEPARATOR_STR)
    }
}

fn empty_collection(state: &str, runtime: BunNativeRuntime) -> BunNativeCollection {
    BunNativeCollection {
        state: state.to_string(),
        facts: BunNativeFacts {
            exit_code: None,
            tests_discovered: 0,
            test_outcome: state.to_string(),
            attributed: false,
            test_files: Vec::new(),
            assertion_failure_files: Vec::new(),
            stdout_digest: None,
            stderr_digest: None,
        },
        runtime,
    }
}

pub async fn collect_bun_native(input: BunNativeInput) -> BunNativeCollection {
    let mut runtime = BunNativeRuntime {
        adapter_version: BUN_NATIVE_ADAPTER_VERSION.to_string(),
        bun_revision: BUN_NATIVE_REVISION_DEFAULT.to_string(),
        executable: input.executable.clone(),
        executable_digest: String::new(),
        driver_digest: sha256_hex(BUN_NATIVE_DRIVER_MJS.as_bytes()),
        preload_digest: sha256_hex(BUN_NATIVE_PRELOAD_MJS.as_bytes()),
        isolation: "trusted-local-unsandboxed".to_string(),
        provenance: "controlled-local-pipe-not-producer-authentication".to_string(),
    };

    let probe = match run_process(ProcessInput {
        executable: input.executable.clone(),
        args: vec![
            "-e".to_string(),
            "console.log(JSON.stringify({execPath:process.execPath,revision:Bun.version+'+'+Bun.revision}))"
                .to_string(),
        ],
        cwd: input.cwd.clone(),
        environment: input.environment.clone(),
        timeout_ms: input.timeout_ms,
        maximum_output_bytes: input.maximum_output_bytes,
    })
    .await
    {
        Ok(p) => p,
        Err(_) => return empty_collection("INFRA_ERROR", runtime),
    };

    if probe.outcome != ProcessOutcome::Pass || probe.stdout.truncated {
        return empty_collection("INFRA_ERROR", runtime);
    }
    let identity: Value = match serde_json::from_str(&probe.stdout.text) {
        Ok(v) => v,
        Err(_) => return empty_collection("INFRA_ERROR", runtime),
    };
    let rev = identity.get("revision").and_then(Value::as_str);
    let exec_path = identity.get("execPath").and_then(Value::as_str);
    let Some(resolved_rev) = rev.filter(|r| is_supported_bun_version(r)) else {
        return empty_collection("INFRA_ERROR", runtime);
    };
    runtime.bun_revision = resolved_rev.to_string();
    let Some(exec_path) = exec_path else {
        return empty_collection("INFRA_ERROR", runtime);
    };
    let resolved_exec = match node_realpath(Path::new(exec_path)) {
        Ok(p) => p,
        Err(_) => return empty_collection("INFRA_ERROR", runtime),
    };
    let exec_bytes = match std::fs::read(&resolved_exec) {
        Ok(b) => b,
        Err(_) => return empty_collection("INFRA_ERROR", runtime),
    };
    runtime.executable = resolved_exec.to_string_lossy().into_owned();
    runtime.executable_digest = sha256_hex(&exec_bytes);

    if input.files.is_empty() {
        return empty_collection("NO_TESTS", runtime);
    }

    let mut declared_file_names: HashMap<String, String> = HashMap::new();
    for file in &input.files {
        let normalized = normalize_path_separators(file);
        let key = if cfg!(windows) {
            normalized.to_lowercase()
        } else {
            normalized.clone()
        };
        let canonical = normalized.replace(std::path::MAIN_SEPARATOR, "/");
        if declared_file_names.contains_key(&key) || canonical.contains('\\') {
            return empty_collection("INFRA_ERROR", runtime);
        }
        declared_file_names.insert(key, canonical);
    }

    let asset_dir = std::env::temp_dir().join(format!(
        "assertledger-bun-native-{}-{}",
        std::process::id(),
        BUN_NATIVE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    if std::fs::create_dir(&asset_dir).is_err() {
        return empty_collection("INFRA_ERROR", runtime);
    }
    let driver_path = asset_dir.join("driver.mjs");
    let preload_path = asset_dir.join("preload.mjs");
    if std::fs::write(&driver_path, BUN_NATIVE_DRIVER_MJS).is_err()
        || std::fs::write(&preload_path, BUN_NATIVE_PRELOAD_MJS).is_err()
    {
        let _ = std::fs::remove_dir_all(&asset_dir);
        return empty_collection("INFRA_ERROR", runtime);
    }

    let mut driver_args = Vec::with_capacity(input.files.len() + 2);
    driver_args.push(driver_path.to_string_lossy().into_owned());
    driver_args.push(runtime.executable.clone());
    driver_args.extend(input.files.iter().cloned());

    let execution = run_process(ProcessInput {
        executable: "node".to_string(),
        args: driver_args,
        cwd: input.cwd,
        environment: input.environment,
        timeout_ms: input.timeout_ms,
        maximum_output_bytes: input.maximum_output_bytes,
    })
    .await;
    let _ = std::fs::remove_dir_all(&asset_dir);

    let execution = match execution {
        Ok(e) => e,
        Err(_) => return empty_collection("INFRA_ERROR", runtime),
    };
    if execution.timed_out {
        return empty_collection("TIMEOUT", runtime);
    }
    if execution.outcome == ProcessOutcome::InfraError || execution.error.is_some() {
        return empty_collection("INFRA_ERROR", runtime);
    }
    if execution.signal.is_some() || execution.exit_code.is_none() {
        return empty_collection("CRASH", runtime);
    }
    if execution.exit_code != Some(0) || execution.outcome != ProcessOutcome::Pass {
        return empty_collection("CRASH", runtime);
    }
    if execution.stdout.truncated || execution.stderr.truncated {
        return empty_collection("INFRA_ERROR", runtime);
    }

    let report: Value = match serde_json::from_str(&execution.stdout.text) {
        Ok(v) => v,
        Err(_) => return empty_collection("INFRA_ERROR", runtime),
    };
    let Some(row) = report.as_object() else {
        return empty_collection("INFRA_ERROR", runtime);
    };
    let mut keys: Vec<&str> = row.keys().map(String::as_str).collect();
    keys.sort_unstable();
    if keys
        != [
            "assertionFailureFiles",
            "attributed",
            "candidateTestsDiscovered",
            "exitCode",
            "outcome",
            "protocolVersion",
            "testFiles",
            "testsDiscovered",
        ]
    {
        return empty_collection("INFRA_ERROR", runtime);
    }
    if row.get("protocolVersion").and_then(Value::as_str) != Some("1.0.0") {
        return empty_collection("INFRA_ERROR", runtime);
    }
    let Some(tests_discovered_f) = row.get("testsDiscovered").and_then(Value::as_f64) else {
        return empty_collection("INFRA_ERROR", runtime);
    };
    let Some(candidate_discovered_f) = row.get("candidateTestsDiscovered").and_then(Value::as_f64)
    else {
        return empty_collection("INFRA_ERROR", runtime);
    };
    if !is_safe_integer(tests_discovered_f)
        || tests_discovered_f < 0.0
        || !is_safe_integer(candidate_discovered_f)
        || candidate_discovered_f < 0.0
        || candidate_discovered_f > tests_discovered_f
    {
        return empty_collection("INFRA_ERROR", runtime);
    }
    let Some(attributed) = row.get("attributed").and_then(Value::as_bool) else {
        return empty_collection("INFRA_ERROR", runtime);
    };
    let Some(test_files) = is_canonical_file_list(row.get("testFiles")) else {
        return empty_collection("INFRA_ERROR", runtime);
    };
    let Some(assertion_failure_files) = is_canonical_file_list(row.get("assertionFailureFiles"))
    else {
        return empty_collection("INFRA_ERROR", runtime);
    };
    if (test_files.len() as f64) > tests_discovered_f {
        return empty_collection("INFRA_ERROR", runtime);
    }
    let exit_code: Option<i32> = match row.get("exitCode") {
        Some(Value::Null) => None,
        Some(v) => {
            let Some(n) = v.as_f64() else {
                return empty_collection("INFRA_ERROR", runtime);
            };
            if !is_safe_integer(n) || n < 0.0 || n > i32::MAX as f64 {
                return empty_collection("INFRA_ERROR", runtime);
            }
            Some(n as i32)
        }
        None => return empty_collection("INFRA_ERROR", runtime),
    };
    let Some(outcome_str) = row.get("outcome").and_then(Value::as_str) else {
        return empty_collection("INFRA_ERROR", runtime);
    };
    let state = match outcome_str {
        "PASS" | "ASSERTION_FAILURE" => "COMPLETED",
        "PROCESS_CRASH" => "CRASH",
        "INFRA_ERROR" => "INFRA_ERROR",
        "NO_TEST_DISCOVERED" => "NO_TESTS",
        _ => return empty_collection("INFRA_ERROR", runtime),
    };
    let completed = outcome_str == "PASS" || outcome_str == "ASSERTION_FAILURE";
    let invalid = assertion_failure_files
        .iter()
        .any(|f| !test_files.contains(f))
        || test_files
            .iter()
            .any(|f| !declared_file_names.contains_key(f))
        || if outcome_str == "ASSERTION_FAILURE" {
            assertion_failure_files.is_empty()
        } else {
            !assertion_failure_files.is_empty()
        }
        || if completed {
            !attributed
                || tests_discovered_f == 0.0
                || candidate_discovered_f != tests_discovered_f
                || declared_file_names.keys().any(|f| !test_files.contains(f))
                || if outcome_str == "PASS" {
                    exit_code != Some(0)
                } else {
                    exit_code.is_none() || exit_code == Some(0)
                }
        } else {
            attributed
        };
    if invalid {
        return empty_collection("INFRA_ERROR", runtime);
    }

    let mut canonical_test_files: Vec<String> = test_files
        .iter()
        .filter_map(|f| declared_file_names.get(f).cloned())
        .collect();
    let mut canonical_failure_files: Vec<String> = assertion_failure_files
        .iter()
        .filter_map(|f| declared_file_names.get(f).cloned())
        .collect();
    if canonical_test_files.len() != test_files.len()
        || canonical_failure_files.len() != assertion_failure_files.len()
    {
        return empty_collection("INFRA_ERROR", runtime);
    }
    canonical_test_files.sort_by(|a, b| compare_ordinal(a, b));
    canonical_failure_files.sort_by(|a, b| compare_ordinal(a, b));

    BunNativeCollection {
        state: state.to_string(),
        facts: BunNativeFacts {
            exit_code,
            tests_discovered: tests_discovered_f as u64,
            test_outcome: outcome_str.to_string(),
            attributed,
            test_files: canonical_test_files,
            assertion_failure_files: canonical_failure_files,
            stdout_digest: Some(execution.stdout.digest),
            stderr_digest: Some(execution.stderr.digest),
        },
        runtime,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bun_version_check_accepts_compatible_semver_not_only_pinned_revision() {
        assert!(is_supported_bun_version("1.4.2+abcdef1234"));
        assert!(is_supported_bun_version(
            "1.4.4+38afee6c84fcf48c0edb2466aa4b27d287a59c30"
        ));
        assert!(is_supported_bun_version("1.5.0-canary.1+deadbeef"));
        assert!(is_supported_bun_version("2.0.0+0000"));
        assert!(!is_supported_bun_version("0.9.5+abc"));
        assert!(!is_supported_bun_version(""));
        assert!(!is_supported_bun_version("invalid"));
    }

    #[tokio::test]
    async fn collect_bun_native_runs_embedded_driver_against_installed_bun() {
        // Verify the embedded driver.mjs revision check matches bun_native.rs whenever `bun` is available.
        let probe = std::process::Command::new("bun").arg("--version").output();
        let Ok(out) = probe else {
            return;
        };
        if !out.status.success() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "assertledger-bun-native-e2e-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("tests")).expect("mkdir tests");
        std::fs::write(
            dir.join("tests/sample.test.ts"),
            "import { test, expect } from 'bun:test';\ntest('ok', () => { expect(1).toBe(1); });\n",
        )
        .expect("write test");

        let mut env = indexmap::IndexMap::new();
        for key in [
            "PATH",
            "Path",
            "PATHEXT",
            "SystemRoot",
            "TEMP",
            "TMP",
            "HOME",
            "USERPROFILE",
        ] {
            if let Ok(v) = std::env::var(key) {
                env.insert(key.to_string(), v);
            }
        }
        let res = collect_bun_native(BunNativeInput {
            executable: "bun".to_string(),
            cwd: dir.to_string_lossy().into_owned(),
            files: vec!["tests/sample.test.ts".to_string()],
            environment: env,
            timeout_ms: 15_000,
            maximum_output_bytes: 64 * 1024,
        })
        .await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            res.state, "COMPLETED",
            "expected COMPLETED from embedded driver.mjs on installed Bun, got: {res:?}"
        );
        assert_eq!(res.facts.test_outcome, "PASS");
        assert_eq!(res.facts.tests_discovered, 1);
    }
}
