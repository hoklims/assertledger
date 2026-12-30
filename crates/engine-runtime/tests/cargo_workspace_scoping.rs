#![forbid(unsafe_code)]
#![expect(clippy::expect_used, reason = "Integration test fixture helpers")]

use assertledger_engine::git_regression::GitRegressionOptions;
use assertledger_engine_runtime::git_regression::{
    GitRegressionExecOptions, qualify_git_regression_with_exec,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_repo_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "assertledger-cargo-ws-scope-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp repo dir");
    dir
}

fn git_ok(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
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
        output.status.success(),
        "git {:?} failed: stdout={}, stderr={}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn write_file(repo: &Path, rel: &str, content: &str) {
    let path = repo.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(&path, content).expect("write fixture file");
}

fn init_git_repo(repo: &Path) {
    git_ok(repo, &["init", "-q"]);
    git_ok(repo, &["config", "user.name", "AssertLedger Test"]);
    git_ok(repo, &["config", "user.email", "test@assertledger.local"]);
    git_ok(repo, &["config", "commit.gpgsign", "false"]);
}

fn commit_all(repo: &Path, message: &str) -> String {
    git_ok(repo, &["add", "-A"]);
    git_ok(repo, &["commit", "-q", "-m", message]);
    git_ok(repo, &["rev-parse", "HEAD"])
}

fn run_check_options(
    repo: &Path,
    before: &str,
    after: &str,
    test: &str,
    base_tests: Vec<&str>,
) -> (GitRegressionOptions, GitRegressionExecOptions) {
    let opts = GitRegressionOptions {
        repository: repo.to_string_lossy().into_owned(),
        before: before.to_string(),
        after: Some(after.to_string()),
        neutral: after.to_string(),
        neutral_reason: "fixed head".to_string(),
        test: test.to_string(),
        base_tests: base_tests.into_iter().map(String::from).collect(),
        out: ".assertledger/out".to_string(),
        allow_unsafe_execution: true,
        container: None,
    };
    let exec = GitRegressionExecOptions {
        timeout_ms: Some(120_000),
        overwrite: true,
        sync_last_manifest: false,
        ..Default::default()
    };
    (opts, exec)
}

#[tokio::test]
async fn git_regression_infers_and_seals_workspace_package_skipping_unrelated_broken_crate() {
    let repo = temp_repo_dir("skip-broken");
    init_git_repo(&repo);

    write_file(
        &repo,
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/pkg_target\", \"crates/pkg_broken\"]\n",
    );
    write_file(
        &repo,
        "crates/pkg_target/Cargo.toml",
        "[package]\nname = \"pkg_target\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &repo,
        "crates/pkg_target/src/lib.rs",
        "pub fn double(x: i32) -> i32 { x * 2 }\npub fn add(a: i32, b: i32) -> i32 { a - b }\n",
    );
    write_file(
        &repo,
        "crates/pkg_target/tests/base.rs",
        "#[test]\nfn base_double() { assert_eq!(pkg_target::double(4), 8); }\n",
    );
    write_file(
        &repo,
        "crates/pkg_broken/Cargo.toml",
        "[package]\nname = \"pkg_broken\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &repo,
        "crates/pkg_broken/src/lib.rs",
        "pub fn intentionally_does_not_compile() -> i32 { \"broken\" }\n",
    );
    let before = commit_all(&repo, "buggy pkg_target with unrelated broken crate");

    // Also modify pkg_target/Cargo.toml (non-renaming metadata edit) to prove cross-revision
    // manifest checks preserve package inference when the package name is unchanged.
    write_file(
        &repo,
        "crates/pkg_target/Cargo.toml",
        "[package]\nname = \"pkg_target\"\nversion = \"0.1.0\"\nedition = \"2021\"\ndescription = \"fixed\"\n",
    );
    write_file(
        &repo,
        "crates/pkg_target/src/lib.rs",
        "pub fn double(x: i32) -> i32 { x * 2 }\npub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    write_file(
        &repo,
        "crates/pkg_target/tests/regression.rs",
        "#[test]\nfn reg_add() { assert_eq!(pkg_target::add(2, 3), 5); }\n",
    );
    let after = commit_all(&repo, "fix add and add regression test");

    let (opts, exec) = run_check_options(
        &repo,
        &before,
        &after,
        "crates/pkg_target/tests/regression.rs",
        vec!["crates/pkg_target/tests/base.rs"],
    );
    let result = qualify_git_regression_with_exec(&opts, exec).await;
    assert!(
        result.is_ok(),
        "scoped workspace check should verify without compiling pkg_broken: {:?}",
        result.as_ref().err()
    );
    let manifest = result.unwrap();

    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_eq!(
        manifest["evidenceContext"]["adapter"]["configuration"]["package"],
        "pkg_target"
    );
    let executed_req: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo.join(".assertledger/out/executed-request.json"))
            .expect("read executed-request.json"),
    )
    .expect("parse executed-request.json");
    assert_eq!(executed_req["adapter"]["package"], "pkg_target");
    assert!(
        manifest["limitations"]
            .as_array()
            .expect("limitations array")
            .iter()
            .filter_map(|v| v.as_str())
            .any(|s| s.contains("pkg_target") && s.contains("adapter.package")),
        "manifest limitations should document inferred adapter.package"
    );

    let _ = std::fs::remove_dir_all(&repo);
}

#[tokio::test]
async fn git_regression_does_not_infer_package_when_tests_span_multiple_workspace_members() {
    let repo = temp_repo_dir("cross-pkg");
    init_git_repo(&repo);

    write_file(
        &repo,
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/pkg_a\", \"crates/pkg_b\"]\n",
    );
    write_file(
        &repo,
        "crates/pkg_a/Cargo.toml",
        "[package]\nname = \"pkg_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &repo,
        "crates/pkg_a/src/lib.rs",
        "pub fn ok() -> bool { true }\n",
    );
    write_file(
        &repo,
        "crates/pkg_a/tests/base_a.rs",
        "#[test]\nfn base_in_pkg_a() { assert!(pkg_a::ok()); }\n",
    );
    write_file(
        &repo,
        "crates/pkg_b/Cargo.toml",
        "[package]\nname = \"pkg_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &repo,
        "crates/pkg_b/src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 { a - b }\n",
    );
    let before = commit_all(&repo, "buggy pkg_b");

    write_file(
        &repo,
        "crates/pkg_b/src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    write_file(
        &repo,
        "crates/pkg_b/tests/reg_b.rs",
        "#[test]\nfn reg_in_pkg_b() { assert_eq!(pkg_b::add(2, 3), 5); }\n",
    );
    let after = commit_all(&repo, "fix pkg_b");

    let (opts, exec) = run_check_options(
        &repo,
        &before,
        &after,
        "crates/pkg_b/tests/reg_b.rs",
        vec!["crates/pkg_a/tests/base_a.rs"],
    );
    let manifest = qualify_git_regression_with_exec(&opts, exec)
        .await
        .expect("cross-package workspace check should succeed without package narrowing");

    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert!(
        manifest["evidenceContext"]["adapter"]["configuration"]
            .get("package")
            .is_none(),
        "adapter.package must stay omitted when tests span multiple workspace members"
    );

    let _ = std::fs::remove_dir_all(&repo);
}

#[tokio::test]
async fn git_regression_respects_explicit_workspace_extra_args_without_inferring_package() {
    let repo = temp_repo_dir("explicit-ws");
    init_git_repo(&repo);

    write_file(
        &repo,
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/pkg_a\", \"crates/pkg_b\"]\n",
    );
    write_file(
        &repo,
        "assertledger.config.json",
        "{\n  \"adapter\": {\n    \"kind\": \"cargo-test\",\n    \"extraArgs\": [\"--workspace\"]\n  }\n}\n",
    );
    write_file(
        &repo,
        "crates/pkg_a/Cargo.toml",
        "[package]\nname = \"pkg_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &repo,
        "crates/pkg_a/src/lib.rs",
        "pub fn double(x: i32) -> i32 { x * 2 }\npub fn add(a: i32, b: i32) -> i32 { a - b }\n",
    );
    write_file(
        &repo,
        "crates/pkg_a/tests/base.rs",
        "#[test]\nfn base_double() { assert_eq!(pkg_a::double(3), 6); }\n",
    );
    write_file(
        &repo,
        "crates/pkg_b/Cargo.toml",
        "[package]\nname = \"pkg_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &repo,
        "crates/pkg_b/src/lib.rs",
        "pub fn untouched() -> i32 { 1 }\n",
    );
    let before = commit_all(&repo, "buggy pkg_a with explicit --workspace");

    write_file(
        &repo,
        "crates/pkg_a/src/lib.rs",
        "pub fn double(x: i32) -> i32 { x * 2 }\npub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    write_file(
        &repo,
        "crates/pkg_a/tests/regression.rs",
        "#[test]\nfn reg_add() { assert_eq!(pkg_a::add(4, 5), 9); }\n",
    );
    let after = commit_all(&repo, "fix pkg_a");

    let (opts, exec) = run_check_options(
        &repo,
        &before,
        &after,
        "crates/pkg_a/tests/regression.rs",
        vec!["crates/pkg_a/tests/base.rs"],
    );
    let manifest = qualify_git_regression_with_exec(&opts, exec)
        .await
        .expect("explicit --workspace config should succeed without inferring package");

    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert!(
        manifest["evidenceContext"]["adapter"]["configuration"]
            .get("package")
            .is_none(),
        "adapter.package must stay omitted when extraArgs explicitly requests --workspace"
    );

    let _ = std::fs::remove_dir_all(&repo);
}
