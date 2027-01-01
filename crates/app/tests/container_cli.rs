#![forbid(unsafe_code)]
#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "Integration test fixture helpers"
)]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static CLI_SEQ: AtomicU64 = AtomicU64::new(1);

const PINNED_DIGEST: &str =
    "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const PINNED_IMAGE: &str =
    "node@sha256:2222222222222222222222222222222222222222222222222222222222222222";

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_assertledger"))
}

fn temp_dir(label: &str) -> PathBuf {
    let seq = CLI_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "assertledger-container-cli-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_fake_probe_docker(dir: &Path, stopped: bool) -> PathBuf {
    std::fs::create_dir_all(dir).expect("create fake probe dir");
    let script = dir.join("fake-probe-docker.mjs");
    let body = format!(
        r#"const args = process.argv.slice(2);
const stopped = {stopped};
if (args[0] === "version") {{
  if (stopped) {{
    process.stderr.write("Cannot connect to the Docker daemon.\n");
    process.exit(1);
  }}
  process.stdout.write(JSON.stringify({{
    Client: {{ Version: "27.3.1" }},
    Server: {{ Version: "27.3.1", Os: "linux", Arch: "amd64" }}
  }}));
  process.exit(0);
}}
if (args[0] === "info") {{
  process.stdout.write(JSON.stringify({{
    CgroupVersion: "2",
    SecurityOptions: ["name=seccomp,profile=builtin"]
  }}));
  process.exit(0);
}}
if (args[0] === "image" && args[1] === "inspect") {{
  process.stdout.write(JSON.stringify({{
    Id: {digest},
    Os: "linux",
    Architecture: "amd64",
    RepoDigests: ["node@" + {digest}]
  }}));
  process.exit(0);
}}
process.exit(1);
"#,
        stopped = if stopped { "true" } else { "false" },
        digest = serde_json::to_string(PINNED_DIGEST).unwrap(),
    );
    std::fs::write(&script, body).expect("write fake probe script");
    script
}

fn git_ok(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "AssertLedger Test")
        .env("GIT_AUTHOR_EMAIL", "test@assertledger.local")
        .env("GIT_COMMITTER_NAME", "AssertLedger Test")
        .env("GIT_COMMITTER_EMAIL", "test@assertledger.local")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn doctor_container_reports_actionable_diagnostics_for_missing_stopped_and_ready_runtimes() {
    let dir = temp_dir("doctor-container");

    // 1. Missing runtime -> exit 5 + structured explanation & nextAction
    let out = Command::new(bin_path())
        .args([
            "doctor",
            "--container",
            "--container-runtime",
            r#"["assertledger-missing-docker-xyz"]"#,
            "--json",
        ])
        .env_remove("ASSERTLEDGER_CONTAINER_IMAGE")
        .env_remove("ASSERTLEDGER_CONTAINER_RUNTIME")
        .output()
        .expect("run doctor --container");
    assert_eq!(out.status.code(), Some(4));
    let payload: Value = serde_json::from_slice(&out.stdout).expect("parse error json");
    assert_eq!(payload["status"], "ERROR");
    assert_eq!(payload["reasonCode"], "CONTAINER_RUNTIME_NOT_FOUND");
    assert!(
        payload["nextAction"]
            .as_str()
            .unwrap_or("")
            .contains("doctor --container"),
        "nextAction should guide the operator: {payload}"
    );

    // 2. Stopped daemon -> exit 5 + CONTAINER_RUNTIME_UNAVAILABLE
    let stopped_script = write_fake_probe_docker(&dir.join("stopped"), true);
    let stopped_rt =
        serde_json::to_string(&vec!["node", &stopped_script.to_string_lossy()]).unwrap();
    let out = Command::new(bin_path())
        .args([
            "doctor",
            "--container",
            "--container-runtime",
            &stopped_rt,
            "--json",
        ])
        .env_remove("ASSERTLEDGER_CONTAINER_IMAGE")
        .env_remove("ASSERTLEDGER_CONTAINER_RUNTIME")
        .output()
        .expect("run doctor --container stopped");
    assert_eq!(out.status.code(), Some(4));
    let payload: Value = serde_json::from_slice(&out.stdout).expect("parse stopped json");
    assert_eq!(payload["reasonCode"], "CONTAINER_RUNTIME_UNAVAILABLE");

    // 3. Ready runtime + pinned image via operator env vars -> exit 0 + READY
    let ok_script = write_fake_probe_docker(&dir.join("ok"), false);
    let ok_rt = serde_json::to_string(&vec!["node", &ok_script.to_string_lossy()]).unwrap();
    let out = Command::new(bin_path())
        .args(["doctor", "--container", "--json"])
        .env("ASSERTLEDGER_CONTAINER_RUNTIME", &ok_rt)
        .env("ASSERTLEDGER_CONTAINER_IMAGE", PINNED_IMAGE)
        .output()
        .expect("run doctor --container ready");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: Value = serde_json::from_slice(&out.stdout).expect("parse ready json");
    assert_eq!(payload["status"], "READY");
    assert_eq!(payload["runtime"]["serverOs"], "linux");
    assert_eq!(payload["image"]["reference"], PINNED_IMAGE);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_uses_operator_container_env_vars_and_preserves_explicit_conflict_guards() {
    let dir = temp_dir("check-env");
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join("tests")).expect("create repo tests dir");
    git_ok(&repo, &["init", "-q"]);
    git_ok(&repo, &["config", "user.name", "AssertLedger Test"]);
    git_ok(&repo, &["config", "user.email", "test@assertledger.local"]);
    git_ok(&repo, &["config", "commit.gpgsign", "false"]);
    std::fs::write(
        repo.join("tests/base.test.ts"),
        "import { test, expect } from \"bun:test\";\ntest(\"b\", () => { expect(1).toBe(1); });\n",
    )
    .unwrap();
    git_ok(&repo, &["add", "-A"]);
    git_ok(&repo, &["commit", "-q", "-m", "base"]);
    std::fs::write(
        repo.join("tests/reg.test.ts"),
        "import { test, expect } from \"bun:test\";\ntest(\"r\", () => { expect(2).toBe(2); });\n",
    )
    .unwrap();
    git_ok(&repo, &["add", "-A"]);
    git_ok(&repo, &["commit", "-q", "-m", "reg"]);

    // 1. Operator env ASSERTLEDGER_CONTAINER_IMAGE enables container mode cleanly for bun:test
    let out = Command::new(bin_path())
        .args([
            "check",
            &repo.to_string_lossy(),
            "--before",
            "HEAD~1",
            "--after",
            "HEAD",
            "--neutral",
            "HEAD",
            "--neutral-reason",
            "fixed head",
            "--test",
            "tests/reg.test.ts",
            "--base-test",
            "tests/base.test.ts",
            "--dry-run",
            "--json",
        ])
        .env("ASSERTLEDGER_CONTAINER_IMAGE", PINNED_IMAGE)
        .env_remove("ASSERTLEDGER_CONTAINER_RUNTIME")
        .env_remove("ASSERTLEDGER_CONTAINER_TRANSPORT")
        .output()
        .expect("run check dry-run with env image");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: Value = serde_json::from_slice(&out.stdout).expect("parse dry-run json");
    assert_eq!(plan["adapter"], "bun-test");
    assert_eq!(plan["executionMode"], "container");
    assert_eq!(plan["containerImage"], PINNED_IMAGE);

    // 2. Explicit --allow-unsafe-execution is NOT blocked by ambient ASSERTLEDGER_CONTAINER_IMAGE
    let out = Command::new(bin_path())
        .args([
            "check",
            &repo.to_string_lossy(),
            "--before",
            "HEAD~1",
            "--after",
            "HEAD",
            "--neutral",
            "HEAD",
            "--neutral-reason",
            "fixed head",
            "--test",
            "tests/reg.test.ts",
            "--base-test",
            "tests/base.test.ts",
            "--allow-unsafe-execution",
            "--dry-run",
            "--json",
        ])
        .env("ASSERTLEDGER_CONTAINER_IMAGE", PINNED_IMAGE)
        .output()
        .expect("run check dry-run explicit unsafe");
    assert_eq!(out.status.code(), Some(0));
    let plan: Value = serde_json::from_slice(&out.stdout).expect("parse dry-run unsafe json");
    assert_eq!(plan["executionMode"], "trusted-local");
    assert!(plan.get("containerImage").is_none());

    // 3. Explicit CLI --container-image + --allow-unsafe-execution STILL fails with ISOLATION_MODE_CONFLICT
    let out = Command::new(bin_path())
        .args([
            "check",
            &repo.to_string_lossy(),
            "--before",
            "HEAD~1",
            "--after",
            "HEAD",
            "--neutral",
            "HEAD",
            "--neutral-reason",
            "fixed head",
            "--test",
            "tests/reg.test.ts",
            "--base-test",
            "tests/base.test.ts",
            "--container-image",
            PINNED_IMAGE,
            "--allow-unsafe-execution",
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("run check conflict");
    assert_eq!(out.status.code(), Some(4));
    let err_json: Value = serde_json::from_slice(&out.stdout).expect("parse conflict json");
    assert_eq!(err_json["reasonCode"], "ISOLATION_MODE_CONFLICT");

    let _ = std::fs::remove_dir_all(&dir);
}
