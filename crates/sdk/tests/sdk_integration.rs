//! Comprehensive integration tests for `assertledger-sdk` covering every `AssertLedger` / `TestForge`
//! facade method, schema lookup, contract validation, live runtime execution, replay,
//! setup/connect/disconnect, proof-planner delegation, and opt-in unsafe-execution refusals.

#![forbid(unsafe_code)]
#![expect(clippy::expect_used, reason = "Integration test fixture helpers")]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use assertledger_contracts::runtime_doctor::VersionedRuntimeDoctorResult;
use assertledger_core::canonical::sha256_canonical;
use assertledger_engine::common::sha256_bytes;
#[allow(deprecated)]
use assertledger_sdk::TestForge;
use assertledger_sdk::{
    AgenticCorpusAllocationCommitmentReplayInput, AgenticCorpusExperimentReplayOptions,
    AssertLedger, AssertLedgerError, GitRegressionOptions, QualificationExpectedDomain,
    RepositoryAuditOptions, RepositoryInitOptions, SchemaName, VerifyCampaignOptions,
    WitnessImportIsolation, WitnessImportOptions,
};
use serde_json::{Value, json};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest_dir)
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "assertledger-sdk-test-{label}-{}-{}",
        std::process::id(),
        TEST_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn fixture_digest(label: &str) -> String {
    sha256_canonical(&json!({ "fixture": label })).expect("fixture digest")
}

fn create_node_test_fixture(label: &str) -> PathBuf {
    let repo = temp_dir(label);
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
    fs::write(
        repo.join("package.json"),
        r#"{"name":"sdk-fixture","type":"module","scripts":{"test":"node --test"}}"#,
    )
    .expect("write package.json");
    fs::write(
        repo.join("src/calc.js"),
        "export function clamp(x) { return x < 0 ? 0 : x; }\n",
    )
    .expect("write src/calc.js");
    fs::write(
        repo.join("tests/base.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clamp } from '../src/calc.js';\ntest('positive', () => { assert.equal(clamp(5), 5); });\n",
    )
    .expect("write tests/base.test.js");
    repo
}

#[test]
#[allow(deprecated)]
fn assert_ledger_and_testforge_alias_identity_and_errors() {
    let ledger = AssertLedger::new();
    let legacy: TestForge = TestForge::new();

    assert_eq!(ledger.version(), legacy.version());
    assert!(!ledger.version().is_empty());
    assert_eq!(ledger.source_revision(), legacy.source_revision());

    let err_auto = AssertLedgerError::new("UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED");
    assert_eq!(
        err_auto.code(),
        Some("UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED")
    );
    assert_eq!(
        err_auto.to_string(),
        "UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED"
    );

    let err_with_code = AssertLedgerError::with_code("CUSTOM_CODE", "human detail");
    assert_eq!(err_with_code.code(), Some("CUSTOM_CODE"));
    assert_eq!(err_with_code.message(), "human detail");

    let err_plain = AssertLedgerError::new("plain lowercase message");
    assert_eq!(err_plain.code(), None);
}

#[test]
fn explain_and_all_63_schemas() {
    let ledger = AssertLedger::new();

    let report = ledger
        .explain(&["POLICY_SATISFIED", "WEAK_ORACLE"])
        .expect("explain known codes");
    assert_eq!(report.diagnostics.len(), 2);

    let unknown_diag = ledger
        .explain(&["NOT_A_REAL_DIAGNOSTIC_CODE_999"])
        .expect("syntactically valid unknown code yields known=false entry");
    assert_eq!(unknown_diag.diagnostics.len(), 1);
    assert!(!unknown_diag.diagnostics[0].known);

    let invalid_diag = ledger.explain(&["invalid-lowercase!"]);
    assert!(invalid_diag.is_err());

    assert_eq!(SchemaName::ALL.len(), 63);
    for &schema_name in SchemaName::ALL {
        let parsed = SchemaName::from_str(schema_name.as_str()).expect("roundtrip SchemaName");
        assert_eq!(parsed, schema_name);

        let schema = ledger.schema(schema_name).expect("load schema by enum");
        assert!(schema.is_object(), "schema {schema_name} must be an object");
        assert!(
            schema.get("$id").is_some() || schema.get("type").is_some(),
            "schema {schema_name} missing $id/type"
        );

        let by_str = ledger
            .schema_by_name(schema_name.as_str())
            .expect("load schema by str");
        assert_eq!(schema, by_str);
    }

    let missing = ledger.schema_by_name("nonexistent-schema").unwrap_err();
    assert_eq!(missing.code(), Some("UNKNOWN_SCHEMA_NAME"));
}

#[test]
fn provider_manifest_matches_contract() {
    let ledger = AssertLedger::new();
    let manifest = ledger.provider_manifest().expect("provider manifest");

    assert_eq!(manifest["schemaVersion"], "1.0.0");
    assert_eq!(manifest["provider"]["name"], "assertledger");
    assert_eq!(manifest["provider"]["version"], ledger.version());
    assert!(
        manifest["manifestDigest"]
            .as_str()
            .is_some_and(|d| d.starts_with("sha256:"))
    );

    let adapters = manifest["adapters"].as_array().expect("adapters array");
    assert_eq!(adapters.len(), 2);
    assert_eq!(adapters[0]["kind"], "node-test");
    assert_eq!(adapters[0]["official"], true);
    assert_eq!(adapters[1]["kind"], "testforge-command");
    assert_eq!(adapters[1]["official"], false);
}

#[tokio::test]
async fn analyze_audit_init_doctor_and_doctor_runtime_lifecycle() {
    let ledger = AssertLedger::new();
    let repo = create_node_test_fixture("lifecycle");
    let root = repo.to_string_lossy().into_owned();

    // 1. analyze
    let analysis = ledger.analyze(&root).await.expect("analyze repo");
    assert!(analysis.file_count >= 3);
    assert!(analysis.repository_digest.starts_with("sha256:"));

    // 2. audit
    let audit = ledger
        .audit(&root, &RepositoryAuditOptions::default())
        .await
        .expect("audit repo");
    assert_eq!(audit.schema_version, "2.0.0");
    assert!(audit.file_count >= 3);

    // 3. doctor (always dry-run: must not write config/lock files)
    let doc = ledger
        .doctor(
            &root,
            &RepositoryInitOptions {
                dry_run: false, // SDK doctor forces dry_run = true
                excludes: None,
            },
        )
        .await
        .expect("doctor repo");
    assert_eq!(doc["status"], "WOULD_CREATE");
    assert!(!repo.join("assertledger.config.json").exists());
    assert!(!repo.join("assertledger.lock.json").exists());

    // 4. doctor_runtime without opt-in -> BLOCKED (RUNTIME_EXECUTION_NOT_AUTHORIZED)
    let blocked = ledger
        .doctor_runtime(&root, false)
        .await
        .expect("doctor_runtime blocked");
    match blocked {
        VersionedRuntimeDoctorResult::V1(r) => {
            assert_eq!(r.status, "BLOCKED");
            assert_eq!(r.reason_codes, vec!["RUNTIME_EXECUTION_NOT_AUTHORIZED"]);
        }
        VersionedRuntimeDoctorResult::V2(_) => panic!("expected v1 runtime doctor result"),
    }

    // 5. doctor_runtime with opt-in before init -> BLOCKED (RUNTIME_CONFIGURATION_STALE)
    let stale = ledger
        .doctor_runtime(&root, true)
        .await
        .expect("doctor_runtime stale");
    match stale {
        VersionedRuntimeDoctorResult::V1(r) => {
            assert_eq!(r.status, "BLOCKED");
            assert_eq!(r.reason_codes, vec!["RUNTIME_CONFIGURATION_STALE"]);
        }
        VersionedRuntimeDoctorResult::V2(_) => panic!("expected v1 runtime doctor result"),
    }

    // 6. init writes config + lock
    let created = ledger
        .init(
            &root,
            &RepositoryInitOptions {
                dry_run: false,
                excludes: None,
            },
        )
        .await
        .expect("init repo");
    assert_eq!(created["status"], "CREATED");
    assert!(repo.join("assertledger.config.json").is_file());
    assert!(repo.join("assertledger.lock.json").is_file());

    // 7. doctor_runtime with opt-in after init -> READY
    let ready = ledger
        .doctor_runtime(&root, true)
        .await
        .expect("doctor_runtime ready");
    match ready {
        VersionedRuntimeDoctorResult::V1(r) => {
            assert_eq!(r.status, "READY", "checks: {:?}", r.checks);
            assert!(r.node_version.is_some());
        }
        VersionedRuntimeDoctorResult::V2(_) => panic!("expected v1 runtime doctor result"),
    }

    let _ = fs::remove_dir_all(&repo);
}

#[tokio::test]
async fn demo_opt_in_refusal_and_live_verification() {
    let ledger = AssertLedger::new();

    let refused = ledger.demo(None, false).await.unwrap_err();
    assert_eq!(
        refused.code(),
        Some("UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED")
    );

    let ok = ledger.demo(None, true).await.expect("live fixture demo");
    assert_eq!(ok.status, "VERIFIED");
    assert_eq!(ok.reason_codes, vec!["POLICY_SATISFIED"]);
    assert!(!ok.selected_candidate_ids.is_empty());
    assert!(ok.temporary_workspace_removed);
    assert!(ok.artifact_digest.starts_with("sha256:"));
}

#[tokio::test]
async fn verify_v1_through_v5_refusals_and_live_campaign() {
    let ledger = AssertLedger::new();
    let repo = create_node_test_fixture("verify");
    let root = repo.to_string_lossy().into_owned();

    let make_v1_req = |acknowledged: bool, cand_id: &str, cand_src: &str| {
        json!({
            "schemaVersion": "1.0.0",
            "repository": {
                "root": root,
                "exclude": ["node_modules", ".git", ".testforge"]
            },
            "adapter": {
                "kind": "node-test",
                "executable": "node",
                "baseTestFiles": ["tests/base.test.js"]
            },
            "isolation": {
                "kind": "trusted-local",
                "acknowledgedUnsafeExecution": acknowledged,
                "environmentAllowlist": ["PATH", "SystemRoot", "WINDIR", "TEMP", "TMP"]
            },
            "candidateRoots": ["tests"],
            "budgets": {
                "maximumCandidates": 1,
                "maximumWorlds": 3,
                "maximumExecutions": 12,
                "maximumRepositoryFiles": 1000,
                "maximumRepositoryBytes": 1000000,
                "maximumWorldOverlayBytes": 100000,
                "maximumCandidateBytes": 100000,
                "maximumTotalCandidateBytes": 100000,
                "timeoutMsPerExecution": 20000,
                "maximumOutputBytes": 65536
            },
            "policy": {
                "policyVersion": "1.0.0",
                "requiredAttempts": 2,
                "minimumTargetWeightPermille": 1000,
                "maximumSelectedCandidates": 1,
                "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
            },
            "worlds": [
                {
                    "id": "reference",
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
                    "required": true,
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

    // 1. Unsafe opt-in refusal (v1)
    let unack = make_v1_req(
        false,
        "strong",
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('x', () => assert.equal(1, 1));\n",
    );
    assert!(ledger.verify(&unack).await.is_err());

    // 2. Contract rejection on v2..v5 for invalid requests
    let opts = VerifyCampaignOptions::default();
    assert!(ledger.verify_v2(&json!({}), &opts).await.is_err());
    assert!(ledger.verify_v3(&json!({}), &opts).await.is_err());
    assert!(ledger.verify_v4(&json!({}), &opts).await.is_err());
    assert!(ledger.verify_v5(&json!({}), &opts).await.is_err());

    // 3. Live v1 VERIFIED with POLICY_SATISFIED
    let strong_req = make_v1_req(
        true,
        "strong",
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { clamp } from '../src/calc.js';\ntest('clamps negative', () => { assert.equal(clamp(-3), 0); });\n",
    );
    let strong = ledger
        .verify(&strong_req)
        .await
        .expect("live verify strong");
    assert_eq!(strong["decision"]["status"], "VERIFIED");
    assert_eq!(
        strong["decision"]["reasonCodes"],
        json!(["POLICY_SATISFIED"])
    );
    assert_eq!(
        strong["candidates"][0]["reasonCodes"],
        json!(["POLICY_SATISFIED"])
    );

    // 4. Live v1 REJECTED (WEAK_ORACLE)
    let weak_req = make_v1_req(
        true,
        "weak",
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('tautology', () => { assert.equal(1, 1); });\n",
    );
    let weak = ledger.verify(&weak_req).await.expect("live verify weak");
    assert_eq!(weak["decision"]["status"], "REJECTED");
    assert_eq!(weak["candidates"][0]["status"], "WEAK_ORACLE");
    assert_eq!(
        weak["candidates"][0]["reasonCodes"],
        json!(["TARGET_STRENGTH_INSUFFICIENT"])
    );
    let replay_strong = ledger.replay(&strong);
    assert!(replay_strong.valid, "sdk replay strong: {replay_strong:?}");
    let replay_weak = ledger.replay(&weak);
    assert!(replay_weak.valid, "sdk replay weak: {replay_weak:?}");

    let _ = fs::remove_dir_all(&repo);
}

#[tokio::test]
async fn replay_export_profile_benchmark_and_profile_v2_roundtrips() {
    let ledger = AssertLedger::new();

    let prof_req_str = fs::read_to_string(
        repo_root().join("conformance/v1/inputs/create-profile-v1-qualified.json"),
    )
    .expect("read create-profile-v1-qualified.json");
    let prof_req: Value = serde_json::from_str(&prof_req_str).expect("parse profile req");
    let v1_manifest = prof_req["manifest"].clone();

    // 1. replay (valid, tampered, malformed)
    let replayed = ledger.replay(&v1_manifest);
    assert!(replayed.valid);
    assert!(replayed.schema_valid);
    assert!(replayed.decision_digest_valid);
    assert!(replayed.artifact_digest_valid);
    assert!(replayed.decision_semantics_valid);

    let mut tampered = v1_manifest.clone();
    tampered["artifactDigest"] = json!(format!("sha256:{}", "0".repeat(64)));
    let tampered_replay = ledger.replay(&tampered);
    assert!(!tampered_replay.valid);
    assert!(tampered_replay.schema_valid);
    assert!(!tampered_replay.artifact_digest_valid);

    let malformed_replay = ledger.replay(&json!({"not": "a manifest"}));
    assert!(!malformed_replay.valid);
    assert!(!malformed_replay.schema_valid);

    // 2. export_evidence + replay_evidence_export
    let exported = ledger
        .export_evidence(&json!({
            "schemaVersion": "1.0.0",
            "manifest": v1_manifest,
            "consumerRequest": null,
        }))
        .expect("export evidence");
    assert_eq!(ledger.replay_evidence_export(&exported)["valid"], true);
    assert_eq!(ledger.replay_evidence_export(&json!({}))["valid"], false);

    // 3. profile + replay_profile
    let profile_v1 = ledger.profile(&prof_req).expect("profile v1");
    assert_eq!(ledger.replay_profile(&profile_v1)["valid"], true);
    assert_eq!(ledger.replay_profile(&json!({}))["valid"], false);

    // 4. benchmark + replay_benchmark
    let bench_req_str = fs::read_to_string(
        repo_root().join("conformance/v1/inputs/create-benchmark-v1-measured.json"),
    )
    .expect("read create-benchmark-v1-measured.json");
    let bench_req: Value = serde_json::from_str(&bench_req_str).expect("parse bench req");
    let benchmark = ledger.benchmark(&bench_req).expect("benchmark");
    assert_eq!(ledger.replay_benchmark(&benchmark)["valid"], true);
    assert_eq!(ledger.replay_benchmark(&json!({}))["valid"], false);

    // 5. profile_v2 + replay_profile_v2
    let profile_v2 = ledger
        .profile_v2(&json!({
            "schemaVersion": "2.0.0",
            "benchmarkArtifact": benchmark,
            "policy": {
                "profileVersion": "2.0.0",
                "profileId": "fast-v2",
                "mode": "HARDENING",
                "requiredComparisonScopeDigest": benchmark["comparisonScopeDigest"],
                "costBasis": {
                    "regime": "WARM",
                    "measure": "WALL",
                    "aggregation": "TOTAL",
                    "statistic": "P95",
                    "unit": "MICROSECOND",
                    "portfolioAggregation": "SUM_OF_INDIVIDUAL_P95",
                },
                "lanes": [{ "id": "fast", "maximumWarmTotalWallP95Us": 10_000_000 }],
            },
        }))
        .expect("profile v2");
    assert_eq!(ledger.replay_profile_v2(&profile_v2)["valid"], true);
    assert_eq!(ledger.replay_profile_v2(&json!({}))["valid"], false);

    // 6. acquire_benchmark + replay_benchmark_acquisition
    assert!(ledger.acquire_benchmark(&json!({})).await.is_err());
    let acq_replay = ledger
        .replay_benchmark_acquisition(&json!({}))
        .expect("replay_benchmark_acquisition returns structured invalid result");
    assert_eq!(acq_replay["valid"], false);
}

#[test]
fn corpus_allocation_commitment_and_experiment_facade() {
    let ledger = AssertLedger::new();

    // 1. allocate_corpus + replay_corpus_allocation
    let alloc = ledger
        .allocate_corpus(&json!({
            "schemaVersion": "1.0.0",
            "allocationId": "sdk-alloc-1",
            "seedDigest": fixture_digest("sdk-seed-1"),
            "strata": [{
                "sourceId": "src-a",
                "sourceIdentityDigest": fixture_digest("src-a"),
                "calibrationCount": 1,
                "caseIds": ["case-1", "case-2", "case-3"],
            }],
        }))
        .expect("allocate corpus");
    assert_eq!(ledger.replay_corpus_allocation(&alloc)["valid"], true);
    assert_eq!(ledger.replay_corpus_allocation(&json!({}))["valid"], false);

    // 2. replay_corpus_allocation_commitment (delegates signature verification to assertledger-evaluation)
    let commitment_replay = ledger
        .replay_corpus_allocation_commitment(&AgenticCorpusAllocationCommitmentReplayInput {
            commitment: None,
            reveal: None,
            allocation: Some(&alloc),
            trust_policy: None,
            expected_trust_policy_digest: None,
            expected_allocation_commitment_digest: None,
        })
        .expect("structured commitment replay result");
    assert_eq!(commitment_replay["valid"], false);

    // 3. corpus_experiment + replay_corpus_experiment (delegates provenance & sigs to assertledger-evaluation)
    assert!(ledger.corpus_experiment(&json!({}), &json!({})).is_err());
    let empty_contents: HashMap<String, Vec<u8>> = HashMap::new();
    let empty_val = json!({});
    let exp_replay = ledger
        .replay_corpus_experiment(
            &empty_val,
            &AgenticCorpusExperimentReplayOptions {
                expected_trust_policy_digest: "sha256:0",
                expected_allocation_commitment_digest: "sha256:0",
                expected_experiment_plan_digest: "sha256:0",
                trust_policy: &empty_val,
                allocation_commitment: &empty_val,
                allocation_reveal: &empty_val,
                allocation: &alloc,
                experiment_plan: &empty_val,
                subject_evidence: &[],
                evidence_contents: &empty_contents,
            },
        )
        .expect("structured experiment replay result");
    assert_eq!(exp_replay["valid"], false);
}

#[tokio::test]
async fn qualification_seal_replay_ci_admission_and_opt_in_refusal() {
    let ledger = AssertLedger::new();

    // Load a frozen qualification receipt from the official replay corpus.
    let replay_dir = repo_root().join("crates/core/tests/fixtures/replay-corpus");
    let corpus_raw =
        fs::read_to_string(replay_dir.join("corpus.json")).expect("read replay corpus");
    let corpus: Value = serde_json::from_str(&corpus_raw).expect("parse replay corpus");
    let qual_entry = corpus["entries"]
        .as_array()
        .expect("entries array")
        .iter()
        .find(|e| {
            e.get("kind").and_then(Value::as_str) == Some("qualification")
                && e.get("replay")
                    .and_then(|r| r.get("valid"))
                    .and_then(Value::as_bool)
                    == Some(true)
        })
        .expect("valid qualification receipt entry in replay corpus");
    let doc_rel = qual_entry["document"].as_str().expect("entry document");
    let receipt_path = if let Some(rel) = doc_rel.strip_prefix("tests/replay-corpus/") {
        replay_dir.join(rel)
    } else {
        repo_root().join(doc_rel)
    };
    let receipt_raw = fs::read_to_string(&receipt_path).expect("read frozen receipt");
    let receipt: Value = serde_json::from_str(&receipt_raw).expect("parse frozen receipt");

    // 1. seal_qualification_plan
    let sealed = ledger
        .seal_qualification_plan(&receipt["plan"])
        .expect("seal qualification plan");
    assert_eq!(sealed.plan_digest, receipt["planDigest"]);

    // 2. replay_qualification (valid + domain mismatch)
    let ok = ledger.replay_qualification(&receipt, None);
    assert!(ok.valid, "frozen receipt replay should be valid: {ok:?}");

    let wrong_domain = QualificationExpectedDomain {
        plan_digest: fixture_digest("wrong-plan"),
        candidate_digest: receipt["candidateDigest"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        input_digest: receipt["plan"]["subject"]["inputDigest"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        commit: receipt["plan"]["subject"]["commit"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        base_commit: receipt["plan"]["subject"]["baseCommit"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        mechanism_digest: None,
    };
    let bad = ledger.replay_qualification(&receipt, Some(&wrong_domain));
    assert!(!bad.valid);
    assert!(!bad.domain_valid);

    // 3. admit_qualification_ci rejects invalid source receipt
    let admit_err = ledger
        .admit_qualification_ci(&json!({}), &json!({}))
        .unwrap_err();
    assert_eq!(
        admit_err.code(),
        Some("QUALIFICATION_SOURCE_RECEIPT_INVALID")
    );

    // 4. qualify_orchestration rejects invalid request and unauthorized execution
    assert!(ledger.qualify_orchestration(json!({}), None).await.is_err());
}

#[tokio::test]
async fn witness_import_and_git_regression_guards() {
    let ledger = AssertLedger::new();
    let repo = create_node_test_fixture("witness-git");
    let root = repo.to_string_lossy().into_owned();

    // 1. import_witness refuses output inside repository
    let base_bytes = fs::read(repo.join("src/calc.js")).expect("read calc.js");
    let witness = json!({
        "schemaVersion": "1.0.0",
        "provenance": "sdk-test",
        "repository": {
            "root": root,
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
        "test": { "file": "tests/base.test.js", "path": ["positive"] },
        "expectedFailure": "boom",
        "neutral": null,
        "targets": [{
            "path": "src/calc.js",
            "beforeDigest": sha256_bytes(&base_bytes),
            "content": "export function clamp(x) { return x; }\n"
        }]
    });
    let witness_err = ledger
        .import_witness(
            &witness,
            &WitnessImportOptions {
                out: repo.join("inside-out").to_string_lossy().into_owned(),
                isolation: WitnessImportIsolation::TrustedLocal {
                    environment_allowlist: vec!["PATH".to_string()],
                },
            },
        )
        .await
        .unwrap_err();
    assert_eq!(witness_err.code(), Some("WITNESS_OUTPUT_INSIDE_REPOSITORY"));

    // 2. check_git_regression refuses without opt-in
    let mut git_opts = GitRegressionOptions {
        repository: root.clone(),
        before: "HEAD~1".to_string(),
        after: Some("HEAD".to_string()),
        neutral: "HEAD".to_string(),
        neutral_reason: "refactor".to_string(),
        test: "tests/base.test.js".to_string(),
        base_tests: vec!["tests/other.test.js".to_string()],
        out: "evidence/run-1".to_string(),
        allow_unsafe_execution: false,
        container: None,
    };
    let git_unack = ledger.check_git_regression(&git_opts).await.unwrap_err();
    assert_eq!(
        git_unack.code(),
        Some("GIT_REGRESSION_UNSAFE_EXECUTION_NOT_ALLOWED")
    );

    // 3. check_git_regression preserves Node ENOENT parity for missing repo
    git_opts.allow_unsafe_execution = true;
    git_opts.repository = repo.join("does-not-exist").to_string_lossy().into_owned();
    let missing_err = ledger.check_git_regression(&git_opts).await.unwrap_err();
    assert!(
        missing_err
            .message()
            .starts_with("ENOENT: no such file or directory, realpath '"),
        "expected ENOENT parity, got: {}",
        missing_err.message()
    );

    // 4. check_git_regression_v2 refuses allow_unsafe_execution = true (isolation conflict)
    let conflict_err = ledger.check_git_regression_v2(&git_opts).await.unwrap_err();
    assert_eq!(conflict_err.code(), Some("ISOLATION_MODE_CONFLICT"));

    let _ = fs::remove_dir_all(&repo);
}

#[tokio::test]
async fn setup_connect_disconnect_and_proof_planner() {
    let ledger = AssertLedger::new();
    let repo = create_node_test_fixture("setup-connect");
    let root = repo.to_string_lossy().into_owned();

    // Standalone AssertLedger binary + packaged skill fallback
    let pkg = temp_dir("sdk-pkg");
    fs::create_dir_all(pkg.join("bin")).expect("mkdir bin");
    let cli_entry = pkg.join("bin/assertledger");
    fs::write(&cli_entry, "binary-placeholder\n").expect("write binary");
    let cli_entry_str = cli_entry.to_string_lossy().into_owned();

    // 1. plan_connection + connect (dry-run, then write) + disconnect (dry-run, then write)
    let plan = ledger
        .plan_connection(&root, &cli_entry_str, "codex")
        .await
        .expect("plan connection");
    assert_eq!(plan.result.client, "codex");

    let dry_conn = ledger
        .connect(&root, &cli_entry_str, "codex", false)
        .await
        .expect("connect dry-run");
    assert_eq!(dry_conn.status, "EMITTED");
    assert!(!repo.join(".codex/config.toml").exists());

    let wrote_conn = ledger
        .connect(&root, &cli_entry_str, "codex", true)
        .await
        .expect("connect write");
    assert_eq!(wrote_conn.status, "CREATED");
    assert!(repo.join(".codex/config.toml").is_file());

    let dry_disc = ledger
        .disconnect(&root, &cli_entry_str, "codex", false)
        .await
        .expect("disconnect dry-run");
    assert_eq!(dry_disc.status, "EMITTED");

    let wrote_disc = ledger
        .disconnect(&root, &cli_entry_str, "codex", true)
        .await
        .expect("disconnect write");
    assert_eq!(wrote_disc.status, "REMOVED");
    assert!(!repo.join(".codex/config.toml").exists());

    // 2. setup (dry-run, then write)
    let setup_dry = ledger.setup(&root, &cli_entry_str, "codex", false).await;
    assert_eq!(setup_dry.mode, "dry-run");
    assert_eq!(setup_dry.status, "WOULD_CREATE");

    let setup_write = ledger.setup(&root, &cli_entry_str, "codex", true).await;
    assert_eq!(setup_write.mode, "write");
    assert_eq!(setup_write.status, "CREATED");
    assert!(repo.join("assertledger.config.json").is_file());
    assert!(repo.join(".codex/config.toml").is_file());

    // 3. proof-planner delegation: plan_assurance_value, carry_over_evidence, render_assurance_plan
    let plan_input = json!({
        "impact": {
            "schemaVersion": "1.0.0",
            "revision": {
                "id": "1".repeat(40),
                "baseline": "0".repeat(40),
                "runtimeTreeDigest": fixture_digest("tree@1")
            },
            "surfaces": [{
                "id": "src/calc.js",
                "role": "product",
                "reach": "direct",
                "runtime": "offline-analysis",
                "boundaries": [],
                "behaviorChange": "none",
                "coverage": "tested",
                "environmentSensitive": false,
                "contentDigest": fixture_digest("src/calc.js@1")
            }],
            "analysis": {
                "method": "static-graph",
                "completeness": "complete",
                "uncertainty": "low",
                "unknowns": [],
                "omittedSurfaceCount": 0
            },
            "reversibility": "reversible",
            "causalWitness": "available"
        }
    });
    let assurance_plan = ledger
        .plan_assurance_value(&plan_input)
        .expect("plan assurance");
    assert_eq!(assurance_plan.schema_version, "1.0.0");
    assert!(assurance_plan.plan_digest.starts_with("sha256:"));
    let carry = ledger.carry_over_evidence(&assurance_plan, &assurance_plan);
    assert_eq!(carry.previous_revision, carry.next_revision);
    let rendered = ledger.render_assurance_plan(&assurance_plan);
    assert!(!rendered.is_empty());

    let _ = fs::remove_dir_all(&repo);
    let _ = fs::remove_dir_all(&pkg);
}
