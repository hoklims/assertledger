//! Comprehensive live integration tests for `assertledger-engine-runtime` (ADR-009):
//! argv-only process execution & timeout termination, shipped fixture demo,
//! live `verify_campaign` (VERIFIED / WEAK_ORACLE REJECTED / generic-throw INCONCLUSIVE),
//! live `qualify_git_regression` against a real temporary git repository,
//! `import_witness` safety refusals, live `doctor_repository_runtime`,
//! `qualification_mechanism_digest` / `qualify_orchestration` refusal, and `DockerStdioControl` refusal.

#![expect(clippy::expect_used, reason = "Integration test fixture helpers")]

use assertledger_contracts::parsers::manifest::parse_versioned_evidence_manifest;
use assertledger_core::evidence::replay_evidence_manifest;
use assertledger_engine::common::sha256_bytes;
use assertledger_engine::docker_stdio::ExpectedContainerIdentity;
use assertledger_engine::engine::{RepositoryInitOptions, initialize_repository};
use assertledger_engine::git_regression::GitRegressionOptions;
use assertledger_engine::witness_import::{WitnessImportIsolation, WitnessImportOptions};
use assertledger_engine_runtime::demo::run_fixture_demo;
use assertledger_engine_runtime::docker_stdio::DockerStdioControl;
use assertledger_engine_runtime::git_regression::qualify_git_regression;
use assertledger_engine_runtime::process::{ProcessInput, ProcessOutcome, run_process};
use assertledger_engine_runtime::qualification::{
    qualification_mechanism_digest, qualify_orchestration,
};
use assertledger_engine_runtime::runtime_doctor::doctor_repository_runtime;
use assertledger_engine_runtime::verify::{VerifyCampaignOptions, verify_campaign};
use assertledger_engine_runtime::witness_import::import_witness;
use indexmap::IndexMap;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static RUNTIME_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "assertledger-engine-runtime-test-{label}-{}-{}",
        std::process::id(),
        RUNTIME_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn minimal_env() -> IndexMap<String, String> {
    let mut env = IndexMap::new();
    for key in ["PATH", "SystemRoot", "WINDIR", "TEMP", "TMP"] {
        if let Ok(val) = std::env::var(key) {
            env.insert(key.to_string(), val);
        }
    }
    env
}

async fn run_git(repo: &Path, args: &[&str]) {
    let mut env = minimal_env();
    env.insert(
        "GIT_AUTHOR_NAME".to_string(),
        "AssertLedger Test".to_string(),
    );
    env.insert(
        "GIT_AUTHOR_EMAIL".to_string(),
        "test@assertledger.local".to_string(),
    );
    env.insert(
        "GIT_COMMITTER_NAME".to_string(),
        "AssertLedger Test".to_string(),
    );
    env.insert(
        "GIT_COMMITTER_EMAIL".to_string(),
        "test@assertledger.local".to_string(),
    );
    let res = run_process(ProcessInput {
        executable: "git".to_string(),
        args: args.iter().map(|s| (*s).to_string()).collect(),
        cwd: repo.to_string_lossy().into_owned(),
        environment: env,
        timeout_ms: 10_000,
        maximum_output_bytes: 65_536,
    })
    .await
    .expect("spawn git");
    assert_eq!(
        res.outcome,
        ProcessOutcome::Pass,
        "git {args:?} failed: stdout={} stderr={}",
        res.stdout.text,
        res.stderr.text
    );
}

#[tokio::test]
async fn process_runner_argv_only_exit_codes_and_timeout_termination() {
    let cwd = temp_dir("proc");
    let cwd_str = cwd.to_string_lossy().into_owned();
    let env = minimal_env();

    // 1. Pass with stdout capture.
    let pass = run_process(ProcessInput {
        executable: "node".to_string(),
        args: vec!["-e".to_string(), "console.log('ok-argv')".to_string()],
        cwd: cwd_str.clone(),
        environment: env.clone(),
        timeout_ms: 15_000,
        maximum_output_bytes: 4_096,
    })
    .await
    .expect("run node pass");
    assert_eq!(pass.outcome, ProcessOutcome::Pass);
    assert_eq!(pass.exit_code, Some(0));
    assert_eq!(pass.stdout.text.trim(), "ok-argv");

    // 2. Non-zero exit -> PROCESS_CRASH.
    let crash = run_process(ProcessInput {
        executable: "node".to_string(),
        args: vec!["-e".to_string(), "process.exit(3)".to_string()],
        cwd: cwd_str.clone(),
        environment: env.clone(),
        timeout_ms: 15_000,
        maximum_output_bytes: 4_096,
    })
    .await
    .expect("run node crash");
    assert_eq!(crash.outcome, ProcessOutcome::ProcessCrash);
    assert_eq!(crash.exit_code, Some(3));

    // 3. Timeout kills process tree and yields TIMEOUT.
    let timeout = run_process(ProcessInput {
        executable: "node".to_string(),
        args: vec!["-e".to_string(), "setTimeout(() => {}, 10000)".to_string()],
        cwd: cwd_str.clone(),
        environment: env.clone(),
        timeout_ms: 200,
        maximum_output_bytes: 4_096,
    })
    .await
    .expect("run node timeout");
    assert_eq!(timeout.outcome, ProcessOutcome::Timeout);
    assert!(timeout.timed_out);

    // 4. Empty executable rejected before spawn.
    let bad = run_process(ProcessInput {
        executable: String::new(),
        args: Vec::new(),
        cwd: cwd_str,
        environment: env,
        timeout_ms: 1_000,
        maximum_output_bytes: 4_096,
    })
    .await;
    assert!(bad.is_err());

    let _ = std::fs::remove_dir_all(&cwd);
}

#[tokio::test]
async fn fixture_demo_refuses_without_opt_in_and_verifies_when_authorized() {
    let refused = run_fixture_demo(None, false).await;
    assert_eq!(
        refused.unwrap_err(),
        "UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED"
    );

    let ok = run_fixture_demo(None, true)
        .await
        .expect("live fixture demo");
    assert_eq!(ok.status, "VERIFIED");
    assert_eq!(ok.reason_codes, vec!["POLICY_SATISFIED"]);
    assert!(!ok.selected_candidate_ids.is_empty());
    assert!(ok.temporary_workspace_removed);
    assert!(ok.artifact_digest.starts_with("sha256:"));
}

#[tokio::test]
async fn verify_campaign_verifies_kills_rejects_weak_oracle_and_never_credits_crashes() {
    // 1. Refusal without explicit opt-in.
    let refused = verify_campaign(
        json!({
            "schemaVersion": "1.0.0",
            "isolation": { "kind": "trusted-local", "acknowledgedUnsafeExecution": false }
        }),
        &VerifyCampaignOptions::default(),
    )
    .await;
    assert_eq!(
        refused.unwrap_err(),
        "UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED"
    );

    let repo = temp_dir("campaign");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("tests")).unwrap();
    std::fs::write(
        repo.join("package.json"),
        r#"{"name":"campaign-fixture","type":"module"}"#,
    )
    .unwrap();
    std::fs::write(
        repo.join("src/calc.js"),
        "export function clamp(x) { return x < 0 ? 0 : x; }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("tests/base.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clamp } from '../src/calc.js';\ntest('positive', () => { assert.equal(clamp(5), 5); });\n",
    )
    .unwrap();

    let make_req = |cand_id: &str, cand_src: &str| {
        json!({
            "schemaVersion": "1.0.0",
            "repository": {
                "root": repo.to_string_lossy(),
                "exclude": ["node_modules", ".git", ".testforge"]
            },
            "adapter": {
                "kind": "node-test",
                "executable": "node",
                "baseTestFiles": ["tests/base.test.js"]
            },
            "isolation": {
                "kind": "trusted-local",
                "acknowledgedUnsafeExecution": true,
                "environmentAllowlist": ["PATH", "SystemRoot", "WINDIR", "TEMP", "TMP"]
            },
            "candidateRoots": ["tests"],
            "budgets": {
                "timeoutMsPerExecution": 15000,
                "maximumOutputBytes": 65536
            },
            "policy": {
                "requiredAttempts": 2,
                "minimumTargetWeightPermille": 1000,
                "maximumSelectedCandidates": 1,
                "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
            },
            "worlds": [
                {
                    "id": "reference",
                    "kind": "REFERENCE",
                    "weight": 0,
                    "provenance": "fixed",
                    "files": []
                },
                {
                    "id": "bug",
                    "kind": "TARGET",
                    "weight": 1,
                    "provenance": "broken-clamp",
                    "files": [{
                        "path": "src/calc.js",
                        "content": "export function clamp(x) { return x; }\n"
                    }]
                },
                {
                    "id": "neutral",
                    "kind": "NEUTRAL",
                    "weight": 0,
                    "provenance": "comment-only",
                    "files": [{
                        "path": "src/calc.js",
                        "content": "// comment\nexport function clamp(x) { return x < 0 ? 0 : x; }\n"
                    }]
                }
            ],
            "candidates": [{
                "id": cand_id,
                "files": [{
                    "path": "tests/candidate.test.js",
                    "content": cand_src
                }]
            }]
        })
    };

    // 2. Real regression assertion -> VERIFIED.
    let strong = verify_campaign(
        make_req(
            "strong",
            "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clamp } from '../src/calc.js';\ntest('clamps negative', () => { assert.equal(clamp(-3), 0); });\n",
        ),
        &VerifyCampaignOptions::default(),
    )
    .await
    .expect("strong campaign");
    assert_eq!(strong["decision"]["status"], "VERIFIED");
    assert_eq!(
        strong["decision"]["reasonCodes"],
        json!(["POLICY_SATISFIED"])
    );
    assert_eq!(
        strong["candidates"][0]["reasonCodes"],
        json!(["POLICY_SATISFIED"])
    );
    assert_eq!(
        strong["decision"]["selectedCandidateIds"],
        json!(["strong"])
    );
    parse_versioned_evidence_manifest(&strong).expect("strong manifest schemaValid");
    let strong_replay = replay_evidence_manifest(&strong);
    assert!(strong_replay.valid, "strong replay: {strong_replay:?}");
    assert!(strong_replay.decision_digest_valid);
    assert!(strong_replay.artifact_digest_valid);
    assert!(strong_replay.decision_semantics_valid);

    // 3. Tautology test -> REJECTED (WEAK_ORACLE / TARGET_STRENGTH_INSUFFICIENT).
    let weak = verify_campaign(
        make_req(
            "weak",
            "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('tautology', () => { assert.equal(1, 1); });\n",
        ),
        &VerifyCampaignOptions::default(),
    )
    .await
    .expect("weak campaign");
    assert_eq!(weak["decision"]["status"], "REJECTED");
    assert_eq!(weak["candidates"][0]["status"], "WEAK_ORACLE");
    assert_eq!(
        weak["candidates"][0]["reasonCodes"],
        json!(["TARGET_STRENGTH_INSUFFICIENT"])
    );
    parse_versioned_evidence_manifest(&weak).expect("weak manifest schemaValid");
    let weak_replay = replay_evidence_manifest(&weak);
    assert!(weak_replay.valid, "weak replay: {weak_replay:?}");
    assert!(weak_replay.decision_digest_valid);
    assert!(weak_replay.artifact_digest_valid);
    assert!(weak_replay.decision_semantics_valid);

    // 4. Generic non-assertion throw on bug world -> REJECTED / INVALID (NEVER credited as kill!).
    let crash = verify_campaign(
        make_req(
            "crash",
            "import test from 'node:test';\nimport { clamp } from '../src/calc.js';\ntest('throws non-assertion', () => { if (clamp(-3) !== 0) { throw new Error('boom'); } });\n",
        ),
        &VerifyCampaignOptions::default(),
    )
    .await
    .expect("crash campaign");
    assert_eq!(crash["decision"]["status"], "REJECTED");
    assert_eq!(crash["candidates"][0]["status"], "INVALID");
    assert_eq!(crash["candidates"][0]["targetWeightKilled"], 0);
    assert_eq!(crash["candidates"][0]["killedTargetIds"], json!([]));
    parse_versioned_evidence_manifest(&crash).expect("crash manifest schemaValid");
    let crash_replay = replay_evidence_manifest(&crash);
    assert!(crash_replay.valid, "crash replay: {crash_replay:?}");
    assert!(crash_replay.decision_digest_valid);
    assert!(crash_replay.artifact_digest_valid);
    assert!(crash_replay.decision_semantics_valid);

    let _ = std::fs::remove_dir_all(&repo);
}

#[tokio::test]
async fn shipped_example_node_test_verifies_and_replays_cleanly() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let req_path = repo_root.join("examples/node-test/request.json");
    let raw = std::fs::read_to_string(&req_path).expect("read examples/node-test/request.json");
    let mut req: serde_json::Value = serde_json::from_str(&raw).expect("parse example request");
    let example_repo = repo_root.join("examples/node-test/repository");
    req["repository"]["root"] =
        serde_json::Value::String(example_repo.to_string_lossy().into_owned());
    req["budgets"]["timeoutMsPerExecution"] = json!(15_000);

    let manifest = verify_campaign(req, &VerifyCampaignOptions::default())
        .await
        .expect("verify shipped example");
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_eq!(
        manifest["decision"]["selectedCandidateIds"],
        json!(["strong"])
    );

    parse_versioned_evidence_manifest(&manifest).expect("shipped example schemaValid");
    let replay = replay_evidence_manifest(&manifest);
    assert!(replay.valid, "shipped example replay: {replay:?}");
    assert!(replay.decision_digest_valid);
    assert!(replay.artifact_digest_valid);
    assert!(replay.decision_semantics_valid);
}

#[tokio::test]
async fn git_regression_refuses_without_opt_in_and_verifies_real_git_repo() {
    let repo = temp_dir("git-reg");
    run_git(&repo, &["init"]).await;
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("tests")).unwrap();
    std::fs::write(
        repo.join("package.json"),
        r#"{"name":"git-reg-fixture","type":"module"}"#,
    )
    .unwrap();
    std::fs::write(
        repo.join("src/discount.js"),
        "export function applyDiscount(price) { return price; }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("tests/base.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { applyDiscount } from '../src/discount.js';\ntest('zero price', () => { assert.equal(applyDiscount(0), 0); });\n",
    )
    .unwrap();
    run_git(&repo, &["add", "."]).await;
    run_git(&repo, &["commit", "-m", "buggy before"]).await;
    run_git(&repo, &["tag", "before-bug"]).await;

    // Fix commit with regression test.
    std::fs::write(
        repo.join("src/discount.js"),
        "export function applyDiscount(price) { return price >= 100 ? price - 10 : price; }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("tests/discount.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { applyDiscount } from '../src/discount.js';\ntest('applies discount at 100', () => { assert.equal(applyDiscount(100), 90); });\n",
    )
    .unwrap();
    run_git(&repo, &["add", "."]).await;
    run_git(
        &repo,
        &["commit", "-m", "fix discount and add regression test"],
    )
    .await;
    run_git(&repo, &["tag", "after-fix"]).await;

    // Neutral commit (comment refactor only).
    std::fs::write(
        repo.join("src/discount.js"),
        "// neutral refactor\nexport function applyDiscount(price) { return price >= 100 ? price - 10 : price; }\n",
    )
    .unwrap();
    run_git(&repo, &["add", "."]).await;
    run_git(&repo, &["commit", "-m", "neutral refactor"]).await;
    run_git(&repo, &["tag", "neutral-rev"]).await;

    let mut opts = GitRegressionOptions {
        repository: repo.to_string_lossy().into_owned(),
        before: "before-bug".to_string(),
        after: Some("after-fix".to_string()),
        neutral: "neutral-rev".to_string(),
        neutral_reason: "comment-only refactor".to_string(),
        test: "tests/discount.test.js".to_string(),
        base_tests: vec!["tests/base.test.js".to_string()],
        out: "evidence/run-1".to_string(),
        allow_unsafe_execution: false,
        container: None,
    };

    // 1. Refused without opt-in.
    assert_eq!(
        qualify_git_regression(&opts).await.unwrap_err(),
        "GIT_REGRESSION_UNSAFE_EXECUTION_NOT_ALLOWED"
    );

    // 2. Live qualification passes and writes manifest + summary + executed-request.
    opts.allow_unsafe_execution = true;
    let manifest = qualify_git_regression(&opts)
        .await
        .expect("qualify git regression");
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_eq!(
        manifest["decision"]["reasonCodes"],
        json!(["POLICY_SATISFIED"])
    );
    assert!(repo.join("evidence/run-1/manifest.json").is_file());
    assert!(repo.join("evidence/run-1/summary.md").is_file());
    assert!(repo.join("evidence/run-1/executed-request.json").is_file());

    // 3. Non-existent repository path preserves Node ENOENT parity.
    let missing_path = repo.join("does-not-exist-repo");
    let mut missing_opts = opts.clone();
    missing_opts.repository = missing_path.to_string_lossy().into_owned();
    missing_opts.out = "evidence/run-missing".to_string();
    let missing_err = qualify_git_regression(&missing_opts).await.unwrap_err();
    assert!(
        missing_err.starts_with("ENOENT: no such file or directory, realpath '"),
        "expected ENOENT parity, got: {missing_err}"
    );

    // 4. Existing non-directory file keeps GIT_REPOSITORY_INVALID behavior.
    let file_path = repo.join("package.json");
    let mut file_opts = opts.clone();
    file_opts.repository = file_path.to_string_lossy().into_owned();
    file_opts.out = "evidence/run-file".to_string();
    assert_eq!(
        qualify_git_regression(&file_opts).await.unwrap_err(),
        "GIT_REPOSITORY_INVALID"
    );

    // 5. Existing non-git directory fails with git rev-parse error (not ENOENT).
    let non_git_dir = temp_dir("non-git-dir");
    let mut non_git_opts = opts.clone();
    non_git_opts.repository = non_git_dir.to_string_lossy().into_owned();
    non_git_opts.out = "evidence/run-nongit".to_string();
    let non_git_err = qualify_git_regression(&non_git_opts).await.unwrap_err();
    assert!(
        !non_git_err.starts_with("ENOENT:"),
        "existing non-git dir should not return ENOENT, got: {non_git_err}"
    );
    let _ = std::fs::remove_dir_all(&non_git_dir);

    let _ = std::fs::remove_dir_all(&repo);
}

#[tokio::test]
async fn runtime_doctor_witness_qualification_and_docker_stdio_guards() {
    let repo = temp_dir("doctor-witness");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("tests")).unwrap();
    std::fs::write(
        repo.join("package.json"),
        r#"{"name":"doc-fixture","type":"module","scripts":{"test":"node --test"}}"#,
    )
    .unwrap();
    std::fs::write(repo.join("src/a.js"), "export const a = 1;\n").unwrap();
    std::fs::write(
        repo.join("tests/a.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { a } from '../src/a.js';\ntest('a', () => assert.equal(a, 1));\n",
    )
    .unwrap();
    let repo_str = repo.to_string_lossy().into_owned();

    // 1. Runtime doctor refuses without opt-in, detects uninitialized config, and passes live probes once initialized.
    let blocked = doctor_repository_runtime(&repo_str, false)
        .await
        .expect("doctor blocked");
    assert_eq!(blocked.status, "BLOCKED");
    assert_eq!(
        blocked.reason_codes,
        vec!["RUNTIME_EXECUTION_NOT_AUTHORIZED"]
    );

    let stale = doctor_repository_runtime(&repo_str, true)
        .await
        .expect("doctor stale");
    assert_eq!(stale.status, "BLOCKED");
    assert_eq!(stale.reason_codes, vec!["RUNTIME_CONFIGURATION_STALE"]);

    let init_res = initialize_repository(
        &repo_str,
        &RepositoryInitOptions {
            dry_run: false,
            excludes: None,
        },
    )
    .await
    .expect("init repo for runtime doctor");
    assert_eq!(init_res["status"], "CREATED");

    let ready = doctor_repository_runtime(&repo_str, true)
        .await
        .expect("doctor ready");
    assert_eq!(ready.status, "READY", "doctor checks: {:?}", ready.checks);
    assert!(ready.node_version.is_some());

    // 2. Witness import refuses output inside repository.
    let base_bytes = std::fs::read(repo.join("src/a.js")).unwrap();
    let witness = json!({
        "schemaVersion": "1.0.0",
        "provenance": "runtime-test",
        "repository": {
            "root": repo_str,
            "exclude": [],
            "includeDependencies": false,
            "git": "excluded"
        },
        "adapter": {
            "kind": "bun-test-designated",
            "executable": "bun",
            "testTimeoutMs": 5000
        },
        "requiredAttempts": 2,
        "timeoutMsPerExecution": 5000,
        "test": { "file": "tests/a.test.js", "path": ["a"] },
        "expectedFailure": "boom",
        "neutral": null,
        "targets": [{
            "path": "src/a.js",
            "beforeDigest": sha256_bytes(&base_bytes),
            "content": "export const a = 2;\n"
        }]
    });
    let witness_err = import_witness(
        &witness,
        &WitnessImportOptions {
            out: repo.join("inside-out").to_string_lossy().into_owned(),
            isolation: WitnessImportIsolation::TrustedLocal {
                environment_allowlist: vec!["PATH".to_string()],
            },
        },
    )
    .await;
    assert_eq!(witness_err.unwrap_err(), "WITNESS_OUTPUT_INSIDE_REPOSITORY");

    // 3. Standalone qualification mechanism digest is deterministic & qualify_orchestration refuses without opt-in.
    let d1 = qualification_mechanism_digest()
        .await
        .expect("mechanism digest 1");
    let d2 = qualification_mechanism_digest()
        .await
        .expect("mechanism digest 2");
    assert_eq!(d1, d2);
    assert!(d1.starts_with("sha256:"));
    assert_eq!(d1.len(), 7 + 64);

    assert_eq!(
        qualify_orchestration(json!({}), None).await.unwrap_err(),
        "QUALIFICATION_UNSAFE_EXECUTION_NOT_AUTHORIZED"
    );

    // 4. DockerStdioControl refuses invalid / nonexistent runtime executable.
    let expected = ExpectedContainerIdentity {
        image_reference: format!("node@sha256:{}", "a".repeat(64)),
        image_id: format!("sha256:{}", "a".repeat(64)),
        image_os: "linux".to_string(),
        image_architecture: "amd64".to_string(),
        server_version: "27.0.0".to_string(),
        server_os: "linux".to_string(),
        server_architecture: "x86_64".to_string(),
        cgroup_version: "2".to_string(),
        security_options: vec!["name=seccomp,profile=builtin".to_string()],
    };
    let stdio_err = DockerStdioControl::open(
        &["nonexistent-container-runtime-binary-assertledger".to_string()],
        &repo_str,
        &expected,
    )
    .await;
    assert!(stdio_err.is_err());

    let _ = std::fs::remove_dir_all(&repo);
}
