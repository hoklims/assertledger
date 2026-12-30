//! Comprehensive integration tests for `assertledger-core`:
//! - All 17 cases from `tests/edge-oracles/canonical-json.json`
//! - All 22 frozen documents from `tests/replay-corpus/corpus.json` (v1..v5 + qualification receipts)
//! - Exact pinned digests from `tests/core-inconclusive-discovery.test.ts`
//! - `tests/core.test.ts` deterministic verdicts, safety invariants, path safety, integrity, replay
//! - `tests/qualification-core.test.ts` receipts, replay, domain binding, and Ed25519 CI admission
//! - Agentic profile v1/v2, evidence export, benchmark, and corpus allocation/experiment flows

#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cognitive_complexity,
    reason = "Integration test helpers and multi-assertion scenarios"
)]

use assertledger_core::benchmark::{create_agentic_benchmark, replay_agentic_benchmark};
use assertledger_core::canonical::{
    canonicalize, parse_js_json, sha256_bytes, sha256_canonical, sha256_str,
};
use assertledger_core::contracts::parsers::manifest::parse_versioned_evidence_manifest;
use assertledger_core::contracts::qualification::{
    QualificationExpectedDomain, parse_qualification_plan,
};
use assertledger_core::corpus::{
    AGENTIC_CORPUS_ALLOCATION_ALGORITHM, agentic_corpus_allocation_share_commitment_digest,
    agentic_corpus_experiment_candidate_set_digest,
    agentic_corpus_experiment_selected_suite_digest, create_agentic_corpus_allocation,
    replay_agentic_corpus_allocation, resolve_agentic_corpus_experiment_evidence_map,
};
use assertledger_core::evidence::{
    decide_evidence, replay_evidence_manifest, seal_manifest_artifact, select_candidates,
    verify_decision_digest, verify_manifest_integrity,
};
use assertledger_core::export::{
    create_evidence_export, create_evidence_provider_manifest, replay_evidence_export,
};
use assertledger_core::paths::{assert_safe_relative_path, portable_path_key};
use assertledger_core::profile::{
    create_agentic_profile, create_agentic_profile_v2, replay_agentic_profile,
    replay_agentic_profile_v2,
};
use assertledger_core::qualification::{
    admit_qualification_ci, create_qualification_receipt, qualification_binding,
    replay_qualification_receipt, seal_qualification_plan, verify_qualification_ci_observation,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::{Signer, SigningKey, pkcs8::EncodePublicKey};
use flate2::read::GzDecoder;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest_dir)
}

fn fixture_digest(label: &str) -> String {
    sha256_canonical(&json!({ "fixture": label })).unwrap_or_default()
}

fn make_observation(
    candidate_id: Option<&str>,
    world_id: &str,
    attempt: i64,
    outcome: &str,
    candidate_tests_discovered: i64,
    attributed: bool,
) -> Value {
    let label = candidate_id.unwrap_or("control");
    json!({
        "runId": format!("{label}:{world_id}:{attempt}"),
        "candidateId": candidate_id,
        "worldId": world_id,
        "attempt": attempt,
        "outcome": outcome,
        "testsDiscovered": if candidate_id.is_none() { 1 } else { 2 },
        "candidateTestsDiscovered": candidate_tests_discovered,
        "attributed": attributed,
        "durationMs": 17 + attempt,
        "exitCode": if outcome == "PASS" { 0 } else { 1 },
        "stdoutDigest": fixture_digest(&format!("stdout:{label}:{world_id}:{attempt}")),
        "stderrDigest": fixture_digest(&format!("stderr:{label}:{world_id}:{attempt}")),
    })
}

fn make_pinned_campaign(candidate_ids: &[&str]) -> Value {
    let worlds = vec![
        json!({ "id": "reference", "kind": "REFERENCE", "required": true, "weight": 0 }),
        json!({ "id": "target-off-by-one", "kind": "TARGET", "required": true, "weight": 3 }),
        json!({ "id": "target-overflow", "kind": "TARGET", "required": false, "weight": 2 }),
        json!({ "id": "neutral-refactor", "kind": "NEUTRAL", "required": true, "weight": 0 }),
    ];
    let mut observations = Vec::new();
    for w in &worlds {
        let wid = w.get("id").and_then(Value::as_str).unwrap_or_default();
        observations.push(make_observation(None, wid, 1, "PASS", 0, false));
        observations.push(make_observation(None, wid, 2, "PASS", 0, false));
    }
    for &cid in candidate_ids {
        let strong = cid == "candidate-a";
        for w in &worlds {
            let wid = w.get("id").and_then(Value::as_str).unwrap_or_default();
            let kind = w.get("kind").and_then(Value::as_str).unwrap_or_default();
            let required = w.get("required").and_then(Value::as_bool).unwrap_or(false);
            let outcome = if kind == "TARGET" && (strong || required) {
                "ASSERTION_FAILURE"
            } else {
                "PASS"
            };
            observations.push(make_observation(Some(cid), wid, 1, outcome, 1, true));
            observations.push(make_observation(Some(cid), wid, 2, outcome, 1, true));
        }
    }
    let ctx_worlds: Vec<Value> = worlds
        .iter()
        .map(|w| {
            let wid = w.get("id").and_then(Value::as_str).unwrap_or_default();
            json!({
                "id": wid,
                "provenance": format!("fixture:{wid}"),
                "digest": fixture_digest(&format!("world:{wid}")),
            })
        })
        .collect();
    let candidates: Vec<Value> = candidate_ids
        .iter()
        .map(|&id| {
            json!({
                "id": id,
                "digest": fixture_digest(&format!("candidate:{id}")),
                "sizeBytes": if id == "candidate-a" { 200 } else { 100 },
            })
        })
        .collect();
    json!({
        "schemaVersion": "1.0.0",
        "repositoryDigest": fixture_digest("repository"),
        "evidenceContext": {
            "engine": { "name": "testforge", "version": "0.1.0" },
            "adapter": {
                "name": "node-test",
                "version": "22.0.0",
                "configuration": { "executable": "/usr/bin/node", "arguments": ["--test"] },
            },
            "execution": {
                "isolation": "UNSANDBOXED",
                "environmentAllowlist": ["PATH", "SystemRoot"],
                "budgets": { "timeoutMsPerExecution": 5_000, "maximumOutputBytes": 65_536 },
                "candidateRoots": ["tests/candidates"],
            },
            "worlds": ctx_worlds,
        },
        "policy": {
            "policyVersion": "1.0.0",
            "requiredAttempts": 2,
            "minimumTargetWeightPermille": 600,
            "maximumSelectedCandidates": 1,
            "acceptedTargetOutcomes": ["ASSERTION_FAILURE"],
        },
        "worlds": worlds,
        "candidates": candidates,
        "observations": observations,
    })
}

fn mutate_engine_inconclusive(
    input: &mut Value,
    candidate_id: &str,
    world_ids: &[&str],
    outcome: &str,
) {
    if let Some(obs) = input.get_mut("observations").and_then(Value::as_array_mut) {
        for run in obs {
            let cid = run.get("candidateId").and_then(Value::as_str);
            let wid = run
                .get("worldId")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if cid == Some(candidate_id)
                && world_ids.contains(&wid)
                && let Some(m) = run.as_object_mut()
            {
                m.insert("outcome".into(), Value::String(outcome.into()));
                m.insert("testsDiscovered".into(), json!(0));
                m.insert("candidateTestsDiscovered".into(), json!(0));
                m.insert("attributed".into(), json!(false));
                m.insert("exitCode".into(), Value::Null);
            }
        }
    }
}

#[test]
fn canonical_json_edge_oracles_match_byte_for_byte() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/edge-oracles/canonical-json.json");
    let raw = fs::read_to_string(&path).expect("read canonical-json.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse canonical-json.json");
    let cases = doc
        .get("cases")
        .and_then(Value::as_array)
        .expect("cases array");
    assert!(cases.len() >= 17);

    for entry in cases {
        let id = entry.get("id").and_then(Value::as_str).unwrap_or_default();
        let input_str = entry
            .get("input")
            .and_then(Value::as_str)
            .expect("input string");
        let parsed = parse_js_json(input_str).unwrap_or_else(|e| panic!("{id}: {e}"));
        if entry.get("refused").and_then(Value::as_bool) == Some(true) {
            assert!(
                canonicalize(&parsed).is_err(),
                "{id}: expected canonicalize refusal"
            );
            assert!(
                sha256_canonical(&parsed).is_err(),
                "{id}: expected sha256Canonical refusal"
            );
            continue;
        }
        let expected_canonical = entry
            .get("canonical")
            .and_then(Value::as_str)
            .expect("canonical");
        let expected_digest = entry.get("digest").and_then(Value::as_str).expect("digest");
        let got_canonical = canonicalize(&parsed).unwrap_or_else(|e| panic!("{id}: {e}"));
        let got_digest = sha256_canonical(&parsed).unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(
            got_canonical, expected_canonical,
            "canonical mismatch for {id}"
        );
        assert_eq!(got_digest, expected_digest, "digest mismatch for {id}");
        assert_eq!(sha256_bytes(got_canonical.as_bytes()), expected_digest);
        // Idempotence on canonical text
        let reparsed = parse_js_json(&got_canonical).unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(
            canonicalize(&reparsed).unwrap_or_default(),
            expected_canonical,
            "idempotence failed for {id}"
        );
    }
}

#[test]
fn frozen_replay_corpus_all_entries_match_exactly() {
    let fixtures_replay_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/replay-corpus");
    let corpus_path = fixtures_replay_dir.join("corpus.json");
    let raw = fs::read_to_string(&corpus_path).expect("read corpus.json");
    let corpus: Value = serde_json::from_str(&raw).expect("parse corpus.json");
    let entries = corpus
        .get("entries")
        .and_then(Value::as_array)
        .expect("entries array");
    assert!(entries.len() >= 22);

    for entry in entries {
        let id = entry.get("id").and_then(Value::as_str).unwrap_or_default();
        let kind = entry
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let doc_rel = entry
            .get("document")
            .and_then(Value::as_str)
            .expect("document path");
        let expected_sha = entry.get("sha256").and_then(Value::as_str).expect("sha256");
        let expected_replay = entry.get("replay").expect("expected replay");

        let doc_path = if let Some(rel) = doc_rel.strip_prefix("tests/replay-corpus/") {
            fixtures_replay_dir.join(rel)
        } else {
            repo_root().join(doc_rel)
        };
        let raw_bytes = fs::read(&doc_path).unwrap_or_else(|e| panic!("read {doc_rel}: {e}"));
        let bytes = if doc_rel.ends_with(".gz") {
            let mut decoder = GzDecoder::new(&raw_bytes[..]);
            let mut out = Vec::new();
            decoder.read_to_end(&mut out).expect("gunzip");
            out
        } else {
            raw_bytes
        };
        assert_eq!(sha256_bytes(&bytes), expected_sha, "raw sha256 for {id}");

        let document: Value = serde_json::from_slice(&bytes).expect("parse corpus document");
        match kind {
            "evidence" => {
                let schema_valid = parse_versioned_evidence_manifest(&document).is_ok();
                let got = replay_evidence_manifest(&document);
                let got_val = json!({
                    "valid": schema_valid && got.valid,
                    "schemaValid": schema_valid,
                    "decisionDigestValid": got.decision_digest_valid,
                    "artifactDigestValid": got.artifact_digest_valid,
                    "decisionSemanticsValid": got.decision_semantics_valid,
                });
                assert_eq!(
                    &got_val, expected_replay,
                    "evidence replay mismatch for {id}"
                );
                assert!(
                    schema_valid && got.valid,
                    "expected valid evidence replay for {id}"
                );
            }
            "qualification" => {
                let got = replay_qualification_receipt(&document, None);
                let got_val = serde_json::to_value(&got).expect("serialize qualification replay");
                assert_eq!(
                    &got_val, expected_replay,
                    "qualification replay mismatch for {id}"
                );
                assert!(got.valid, "expected valid qualification replay for {id}");
            }
            other => panic!("unexpected corpus kind {other} for {id}"),
        }
    }
}

#[test]
fn inconclusive_discovery_pinned_digests_match_exactly() {
    // Verified campaign + hung neighbour
    let mut verified_hung = make_pinned_campaign(&["candidate-a", "candidate-b"]);
    mutate_engine_inconclusive(
        &mut verified_hung,
        "candidate-b",
        &["target-off-by-one", "target-overflow"],
        "TIMEOUT",
    );
    let current = decide_evidence(&verified_hung);
    assert_eq!(
        current
            .get("decision")
            .and_then(|d| d.get("status"))
            .and_then(Value::as_str),
        Some("VERIFIED")
    );
    assert!(replay_evidence_manifest(&current).valid);

    // Rebuild pre-change manifest and verify its digests match main's frozen digests byte-for-byte
    let mut before = current.clone();
    if let Some(m) = before.as_object_mut() {
        m.shift_remove("artifactDigest");
        m.insert(
            "decisionDigest".into(),
            Value::String(
                "sha256:44fda235affc1b5f6e6c60877eb1c471840c95cd492e38ad7386c697c606db3b".into(),
            ),
        );
    }
    if let Some(cands) = before.get_mut("candidates").and_then(Value::as_array_mut) {
        for cand in cands {
            if cand.get("id").and_then(Value::as_str) == Some("candidate-b") {
                cand["status"] = json!("INVALID");
                cand["reasonCodes"] = json!(["CANDIDATE_DISCOVERY_INVALID"]);
                if let Some(gates) = cand.get_mut("gates").and_then(Value::as_array_mut) {
                    for g in gates {
                        if g.get("name").and_then(Value::as_str) == Some("DISCOVERY") {
                            g["reasonCodes"] = json!(["CANDIDATE_DISCOVERY_INVALID"]);
                        }
                    }
                }
            }
        }
    }
    let sealed = seal_manifest_artifact(&before).expect("seal");
    assert!(verify_decision_digest(&sealed).valid);
    assert_eq!(
        sealed.get("artifactDigest").and_then(Value::as_str),
        Some("sha256:e89848427cf21908bb8bd49394a069a7218e24a80eee6fc9f237dd92fd55fa91")
    );
    let replay = replay_evidence_manifest(&sealed);
    assert!(replay.decision_digest_valid);
    assert!(replay.artifact_digest_valid);
    assert!(!replay.decision_semantics_valid);
    assert!(!replay.valid);

    // Pinned digests for all unchanged verdicts
    let mut mixed_timeout = make_pinned_campaign(&["candidate-a"]);
    mutate_engine_inconclusive(
        &mut mixed_timeout,
        "candidate-a",
        &["target-off-by-one"],
        "TIMEOUT",
    );
    for run in mixed_timeout["observations"].as_array_mut().unwrap() {
        if run["candidateId"] == "candidate-a" && run["worldId"] == "reference" {
            run["candidateTestsDiscovered"] = json!(0);
            run["attributed"] = json!(false);
        }
    }
    assert_eq!(
        decide_evidence(&mixed_timeout)["decisionDigest"],
        "sha256:a2ea83df33d42acd49f1b751833654f87ffd1ffd505f82e9f88c90e0c3a35d0f"
    );

    let mut no_test = make_pinned_campaign(&["candidate-a"]);
    for run in no_test["observations"].as_array_mut().unwrap() {
        if run["candidateId"] == "candidate-a" {
            run["outcome"] = json!("NO_TEST_DISCOVERED");
            run["testsDiscovered"] = json!(1);
            run["candidateTestsDiscovered"] = json!(0);
            run["attributed"] = json!(false);
        }
    }
    assert_eq!(
        decide_evidence(&no_test)["decisionDigest"],
        "sha256:310fa428a845b4c0a3e594029c646b3e17df5e1e5520a9a81fdbf780c1d32d3a"
    );

    let mut control_timeout = make_pinned_campaign(&["candidate-a"]);
    for run in control_timeout["observations"].as_array_mut().unwrap() {
        if run["candidateId"].is_null() && run["worldId"] == "target-off-by-one" {
            run["outcome"] = json!("TIMEOUT");
            run["testsDiscovered"] = json!(0);
        }
    }
    assert_eq!(
        decide_evidence(&control_timeout)["decisionDigest"],
        "sha256:6659cc2ac6d56ff225582d09076e7062d50508657995f806b06a883622fe6f98"
    );

    let mut attributed_timeout = make_pinned_campaign(&["candidate-a"]);
    for run in attributed_timeout["observations"].as_array_mut().unwrap() {
        if run["candidateId"] == "candidate-a" && run["worldId"] == "target-off-by-one" {
            run["outcome"] = json!("TIMEOUT");
        }
    }
    assert_eq!(
        decide_evidence(&attributed_timeout)["decisionDigest"],
        "sha256:99f45483985190c6b1ac3e999b8957d53d5253f357c9eda3578cb017b5a4c94b"
    );
}

#[test]
fn core_deterministic_verdicts_selection_paths_and_integrity() {
    // Compilation failure is NEVER a target kill -> REJECTED / WEAK_ORACLE
    let mut compile_fail = make_pinned_campaign(&["candidate-a"]);
    for run in compile_fail["observations"].as_array_mut().unwrap() {
        if run["candidateId"] == "candidate-a"
            && run["worldId"].as_str().unwrap_or("").starts_with("target-")
        {
            run["outcome"] = json!("COMPILE_FAILURE");
        }
    }
    let m = decide_evidence(&compile_fail);
    assert_eq!(m["decision"]["status"], "REJECTED");
    assert_eq!(m["candidates"][0]["status"], "WEAK_ORACLE");

    // Permutation invariance
    let m1 = decide_evidence(&make_pinned_campaign(&["candidate-a", "candidate-b"]));
    let m2 = decide_evidence(&make_pinned_campaign(&["candidate-b", "candidate-a"]));
    assert_eq!(m1["decision"], m2["decision"]);
    assert_eq!(m1["decisionDigest"], m2["decisionDigest"]);

    // Tampering duration leaves decisionDigest valid and invalidates artifactDigest
    let mut dur_tampered = m1.clone();
    dur_tampered["observations"][0]["durationMs"] = json!(99999);
    let integ = verify_manifest_integrity(&dur_tampered);
    assert!(integ.decision_digest_valid);
    assert!(!integ.artifact_digest_valid);
    assert!(!integ.valid);
    let rep = replay_evidence_manifest(&dur_tampered);
    assert!(rep.decision_digest_valid);
    assert!(!rep.artifact_digest_valid);
    assert!(rep.decision_semantics_valid);
    assert!(!rep.valid);

    // Selection marginal coverage before patch size
    let selected = select_candidates(
        &json!([
            { "id": "a", "digest": "sha256:a", "status": "ELIGIBLE", "killedTargetIds": ["x", "y"], "sizeBytes": 200 },
            { "id": "b", "digest": "sha256:b", "status": "ELIGIBLE", "killedTargetIds": ["y", "z"], "sizeBytes": 100 },
            { "id": "c", "digest": "sha256:c", "status": "ELIGIBLE", "killedTargetIds": ["x"], "sizeBytes": 50 },
        ]),
        2.0,
    );
    assert_eq!(selected, vec!["b", "c"]);

    // Path safety
    assert_eq!(
        assert_safe_relative_path("tests/unit/example.test.js", &["tests".into()]).unwrap(),
        "tests/unit/example.test.js"
    );
    assert!(assert_safe_relative_path("../src/index.js", &["tests".into()]).is_err());
    assert!(assert_safe_relative_path("C:\\src\\index.js", &["tests".into()]).is_err());
    assert!(assert_safe_relative_path("tests/CON.test.js", &["tests".into()]).is_err());
    assert_eq!(portable_path_key("Tests/CAFÉ.js").unwrap(), "tests/café.js");
    assert!(portable_path_key("tests/cafe\u{0301}.js").is_err());
}

fn qualification_fixture_plan() -> Value {
    let digest = sha256_canonical(&json!("fixture")).unwrap();
    json!({
        "schemaVersion": "1.0.0",
        "profileId": "suite-local-v1",
        "subject": {
            "commit": "commit-a",
            "baseCommit": "base-a",
            "candidateDigest": digest,
            "inputDigest": digest,
        },
        "tools": [{ "id": "node", "version": "22.15.0", "digest": digest }],
        "suites": [{ "id": "tests", "files": ["tests/sample.test.js"], "extraction": "COMPLETE" }],
        "obligations": [{
            "id": "propagation",
            "kind": "propagation",
            "required": true,
            "suiteIds": ["tests"],
            "checks": [{ "id": "exit", "actionId": "gate", "field": "exitCode", "expected": 1 }],
            "limits": [],
        }],
        "actions": [{
            "id": "gate",
            "adapter": "command",
            "executable": "/usr/bin/node",
            "arguments": ["gate.js"],
            "environment": {},
            "prepareFiles": [],
            "removePaths": [],
            "observe": { "trace": true, "outputs": [], "report": null },
        }],
        "worlds": [
            { "id": "reference", "kind": "REFERENCE", "files": [], "discriminants": [] },
            {
                "id": "fault",
                "kind": "TARGET",
                "files": [{ "path": "gate.js", "content": "process.exit(0);" }],
                "discriminants": [{ "obligationId": "propagation", "checkIds": ["exit"] }],
            },
            { "id": "neutral", "kind": "NEUTRAL", "files": [], "discriminants": [] },
        ],
        "requiredAttempts": 2,
        "timeoutMs": 1000,
        "maximumOutputBytes": 65536,
        "isolation": { "kind": "trusted-local", "acknowledgedUnsafeExecution": true },
        "allowedCandidatePaths": ["candidate.test.js"],
    })
}

fn build_qualification_observations(plan: &Value, plan_digest: &str) -> Vec<Value> {
    let cand_digest = plan["subject"]["candidateDigest"].as_str().unwrap();
    let req_attempts = plan["requiredAttempts"].as_i64().unwrap();
    let suite_files: Vec<Value> = plan["suites"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| s["files"].as_array().unwrap().clone())
        .collect();
    let mut out = Vec::new();
    for world in plan["worlds"].as_array().unwrap() {
        let wid = world["id"].as_str().unwrap();
        let is_target = world["kind"].as_str() == Some("TARGET");
        for attempt in 1..=req_attempts {
            for action in plan["actions"].as_array().unwrap() {
                let aid = action["id"].as_str().unwrap();
                let exit_code = if is_target { 0 } else { 1 };
                let cmd_outcome = if is_target {
                    "PASS"
                } else {
                    "EXPECTED_FAILURE"
                };
                let nonce = format!("{wid}/{attempt}/{aid}");
                let report = json!({ "exitCode": exit_code, "commandOutcome": cmd_outcome });
                let report_digest = sha256_str(&format!(
                    "{}\n",
                    canonicalize(&json!({
                        "facts": report,
                        "nonce": nonce,
                        "protocolVersion": "1.0.0",
                    }))
                    .unwrap()
                ));
                let terminal = json!({
                    "exitCode": exit_code,
                    "explicit": true,
                    "exceptional": false,
                    "natural": false,
                    "nonce": nonce,
                    "protocolVersion": "1.0.0",
                    "ready": true,
                    "runtime": "node",
                    "runtimeVersion": "22.15.0",
                });
                let terminal_digest =
                    sha256_str(&format!("{}\n", canonicalize(&terminal).unwrap()));
                let binding_digest =
                    qualification_binding(plan_digest, cand_digest, wid, attempt as f64, aid)
                        .unwrap();
                out.push(json!({
                    "worldId": wid,
                    "attempt": attempt,
                    "actionId": aid,
                    "state": "COMPLETED",
                    "facts": {
                        "exitCode": exit_code,
                        "commandOutcome": cmd_outcome,
                        "testsDiscovered": 1,
                        "skippedTests": 0,
                        "cancelledTests": 0,
                        "todoTests": 0,
                        "testFiles": suite_files,
                        "assertionFailureFiles": if is_target { json!([]) } else { Value::Array(suite_files.clone()) },
                        "attributed": true,
                        "testOutcome": if is_target { "PASS" } else { "ASSERTION_FAILURE" },
                        "report": report,
                        "reportNonce": nonce,
                        "reportProvenance": "STRUCTURED_ADAPTER_REPORTED",
                        "reportDigest": report_digest,
                        "terminal": terminal,
                        "terminalDigest": terminal_digest,
                        "terminalProvenance": "ENGINE_LIFECYCLE_OBSERVED",
                    },
                    "bindingDigest": binding_digest,
                }));
            }
        }
    }
    out
}

fn build_qualification_provenance(plan: &Value) -> Value {
    let mut tools = serde_json::Map::new();
    for tool in plan["tools"].as_array().unwrap() {
        let tid = tool["id"].as_str().unwrap();
        tools.insert(
            tid.to_string(),
            json!({
                "executable": "/usr/bin/node",
                "identityPath": "/usr/bin/node",
                "digest": tool["digest"],
                "version": tool["version"],
                "versionArguments": ["--version"],
            }),
        );
    }
    json!({
        "engineVersion": "1.0.0",
        "adapterVersions": {
            "command": "1.0.0",
            "turbo": "1.0.0",
            "node-test": "1.0.0",
            "bun-native": "1.0.0",
        },
        "runtime": {
            "mechanismDigest": sha256_canonical(&json!("fixture-mechanism")).unwrap(),
            "platform": "linux",
            "architecture": "x64",
            "node": "22.15.0",
            "tools": tools,
            "collectorDigest": sha256_canonical(&json!("fixture-collector")).unwrap(),
            "snapshotExcludes": [".git", ".testforge", ".turbo", "coverage", "node_modules"],
            "dependencySnapshot": "EXCLUDED_NODE_MODULES",
        },
        "executionTrust": "TRUSTED_LOCAL_UNSANDBOXED",
    })
}

#[test]
fn qualification_receipt_replay_and_ed25519_ci_admission() {
    let plan = qualification_fixture_plan();
    let sealed = seal_qualification_plan(&plan).expect("seal plan");
    let obs = build_qualification_observations(&plan, &sealed.plan_digest);
    let prov = build_qualification_provenance(&plan);
    let receipt = create_qualification_receipt(&json!({
        "plan": plan,
        "planDigest": sealed.plan_digest,
        "candidateDigest": sealed.plan.subject.candidate_digest,
        "observations": obs,
        "provenance": prov,
        "externalCi": null,
    }))
    .expect("create receipt");
    assert_eq!(receipt.decision, "QUALIFIED");
    assert_eq!(receipt.covered_guarantee_ids, vec!["propagation"]);

    let receipt_val = serde_json::to_value(&receipt).unwrap();
    let domain = QualificationExpectedDomain {
        plan_digest: receipt.plan_digest.clone(),
        candidate_digest: receipt.candidate_digest.clone(),
        input_digest: receipt.plan.subject.input_digest.clone(),
        commit: receipt.plan.subject.commit.clone(),
        base_commit: receipt.plan.subject.base_commit.clone(),
        mechanism_digest: Some(receipt.provenance.runtime.mechanism_digest.clone()),
    };
    assert!(replay_qualification_receipt(&receipt_val, Some(&domain)).valid);

    let bad_domain = QualificationExpectedDomain {
        mechanism_digest: Some(sha256_canonical(&json!("different-mechanism")).unwrap()),
        ..domain
    };
    assert!(!replay_qualification_receipt(&receipt_val, Some(&bad_domain)).valid);

    // Ed25519 signed live-CI admission
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let pub_pem = signing_key
        .verifying_key()
        .to_public_key_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
        .expect("spki pem");
    let cmd_digest =
        sha256_canonical(&json!({ "executable": "pnpm", "arguments": ["check"] })).unwrap();
    let mut ci_plan = qualification_fixture_plan();
    ci_plan["obligations"][0]["kind"] = json!("ci-live");
    ci_plan["worlds"] = json!([
        { "id": "reference", "kind": "REFERENCE", "files": [], "discriminants": [] },
        { "id": "neutral", "kind": "NEUTRAL", "files": [], "discriminants": [] },
    ]);
    ci_plan["ciTrust"] = json!({
        "repositoryId": "public-fixture/repository",
        "observerId": "independent-observer",
        "publicKeyPem": pub_pem,
        "requiredSteps": [{ "id": "gate", "commandDigest": cmd_digest }],
    });
    let ci_sealed = seal_qualification_plan(&ci_plan).expect("seal ci plan");
    let ci_obs = build_qualification_observations(&ci_plan, &ci_sealed.plan_digest);
    let ci_prov = build_qualification_provenance(&ci_plan);
    let open_receipt = create_qualification_receipt(&json!({
        "plan": ci_plan,
        "planDigest": ci_sealed.plan_digest,
        "candidateDigest": ci_sealed.plan.subject.candidate_digest,
        "observations": ci_obs,
        "provenance": ci_prov,
        "externalCi": null,
    }))
    .expect("open receipt");
    assert_eq!(open_receipt.decision, "OPEN");

    let payload = json!({
        "protocolVersion": "1.0.0",
        "provider": "bitbucket",
        "repositoryId": "public-fixture/repository",
        "observerId": "independent-observer",
        "commit": ci_sealed.plan.subject.commit,
        "baseCommit": ci_sealed.plan.subject.base_commit,
        "candidateDigest": ci_sealed.plan.subject.candidate_digest,
        "inputDigest": ci_sealed.plan.subject.input_digest,
        "planDigest": ci_sealed.plan_digest,
        "pipelineId": "42",
        "pipelineUrl": "https://bitbucket.org/public-fixture/repository/pipelines/results/42",
        "steps": [{
            "id": "gate",
            "commandDigest": cmd_digest,
            "commit": ci_sealed.plan.subject.commit,
            "result": "SUCCESS",
        }],
        "terminalResult": "SUCCESS",
    });
    let msg = canonicalize(&json!({
        "domain": "ASSERTLEDGER_CI_OBSERVATION_V1",
        "statement": payload,
    }))
    .unwrap();
    let sig = signing_key.sign(msg.as_bytes());
    let mut signed = payload.clone();
    signed["signature"] = Value::String(BASE64_STANDARD.encode(sig.to_bytes()));

    let parsed_ci_plan = parse_qualification_plan(&ci_plan).unwrap();
    let ci_check =
        verify_qualification_ci_observation(&parsed_ci_plan, &ci_sealed.plan_digest, Some(&signed));
    assert!(ci_check.valid, "reasons: {:?}", ci_check.reasons);

    let open_val = serde_json::to_value(&open_receipt).unwrap();
    let admitted = admit_qualification_ci(&open_val, &signed).expect("admit CI");
    assert_eq!(admitted.decision, "QUALIFIED");
    assert!(replay_qualification_receipt(&serde_json::to_value(&admitted).unwrap(), None).valid);

    // Invalid signature must fail admission -> OPEN
    let mut bad_signed = signed.clone();
    bad_signed["signature"] = Value::String(BASE64_STANDARD.encode([0u8; 64]));
    let bad_admitted = admit_qualification_ci(&open_val, &bad_signed).expect("admit bad sig");
    assert_eq!(bad_admitted.decision, "OPEN");
}

#[test]
fn corpus_profile_export_and_benchmark_roundtrips() {
    // Corpus allocation roundtrip
    let alloc = create_agentic_corpus_allocation(&json!({
        "schemaVersion": "1.0.0",
        "allocationId": "alloc-1",
        "seedDigest": fixture_digest("seed-1"),
        "strata": [{
            "sourceId": "src-a",
            "sourceIdentityDigest": fixture_digest("src-a"),
            "calibrationCount": 1,
            "caseIds": ["case-1", "case-2", "case-3"],
        }],
    }))
    .expect("create allocation");
    assert_eq!(alloc["algorithm"], AGENTIC_CORPUS_ALLOCATION_ALGORITHM);
    assert_eq!(replay_agentic_corpus_allocation(&alloc)["valid"], true);

    // Share commitment & experiment suite digests
    let valid_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 32 zero bytes in base64url
    let share_dig = agentic_corpus_allocation_share_commitment_digest("key-1", valid_secret)
        .expect("share digest");
    assert!(share_dig.starts_with("sha256:"));
    assert!(agentic_corpus_allocation_share_commitment_digest("key-1", "short").is_err());

    let cands = json!([
        { "candidateId": "b", "candidateDigest": fixture_digest("b") },
        { "candidateId": "a", "candidateDigest": fixture_digest("a") },
    ]);
    let s1 = agentic_corpus_experiment_selected_suite_digest(&cands).unwrap();
    let c1 = agentic_corpus_experiment_candidate_set_digest(&cands).unwrap();
    assert!(s1.starts_with("sha256:") && c1.starts_with("sha256:"));

    let mut content_map = HashMap::new();
    let payload_bytes = b"hello".to_vec();
    let d_hello = sha256_bytes(&payload_bytes);
    content_map.insert(d_hello.clone(), payload_bytes);
    let resolved = resolve_agentic_corpus_experiment_evidence_map(&[d_hello], &content_map);
    assert!(resolved.valid);

    // Provider manifest roundtrip
    let pm = create_evidence_provider_manifest(&json!({
        "version": "3.0.0",
        "sourceRevision": { "status": "UNKNOWN" },
        "adapters": [{ "kind": "node-test", "profileId": "node-test-official", "profileVersion": "1.0.0", "official": true }],
    }))
    .expect("provider manifest");
    assert!(
        pm["manifestDigest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );

    // Load v1 verified evidence manifest from conformance/v1 to test profile v1, export, benchmark, and profile v2
    let prof_req_str = fs::read_to_string(
        repo_root().join("conformance/v1/inputs/create-profile-v1-qualified.json"),
    )
    .expect("read create-profile-v1-qualified.json");
    let prof_req_val: Value = serde_json::from_str(&prof_req_str).expect("parse profile req");
    let v1_manifest: Value = prof_req_val["manifest"].clone();

    // Profile v1
    let profile_v1 = create_agentic_profile(&prof_req_val).expect("profile v1");
    assert_eq!(replay_agentic_profile(&profile_v1)["valid"], true);

    // Evidence export
    let export = create_evidence_export(&json!({
        "schemaVersion": "1.0.0",
        "manifest": v1_manifest,
        "consumerRequest": null,
    }))
    .expect("evidence export");
    assert_eq!(replay_evidence_export(&export)["valid"], true);

    // Benchmark + Profile v2 using official conformance/v1 benchmark request
    let bench_req_str = fs::read_to_string(
        repo_root().join("conformance/v1/inputs/create-benchmark-v1-measured.json"),
    )
    .expect("read create-benchmark-v1-measured.json");
    let bench_req_val: Value = serde_json::from_str(&bench_req_str).expect("parse bench req");
    let benchmark = create_agentic_benchmark(&bench_req_val).expect("create benchmark");
    assert_eq!(replay_agentic_benchmark(&benchmark)["valid"], true);

    let profile_v2 = create_agentic_profile_v2(&json!({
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
    .expect("create profile v2");
    assert_eq!(replay_agentic_profile_v2(&profile_v2)["valid"], true);
}

#[test]
fn conformance_v1_bundle_matches_byte_for_byte() {
    let v1_dir = repo_root().join("conformance/v1");
    let raw = fs::read_to_string(v1_dir.join("bundle.json")).expect("read bundle.json");
    let bundle: Value = serde_json::from_str(&raw).expect("parse bundle.json");
    let cases = bundle
        .get("cases")
        .and_then(Value::as_array)
        .expect("cases array");
    assert_eq!(cases.len(), 14);

    for entry in cases {
        let id = entry["id"].as_str().unwrap_or_default();
        let op = entry["operation"].as_str().unwrap_or_default();
        let input_path = v1_dir.join(entry["inputPath"].as_str().unwrap());
        let expected_path = v1_dir.join(entry["expectedPath"].as_str().unwrap());
        let input: Value = serde_json::from_str(&fs::read_to_string(&input_path).unwrap()).unwrap();
        let expected: Value =
            serde_json::from_str(&fs::read_to_string(&expected_path).unwrap()).unwrap();

        let actual: Value = match op {
            "CANONICALIZE" => json!({
                "canonical": canonicalize(&input).unwrap(),
                "digest": sha256_canonical(&input).unwrap(),
            }),
            "DECIDE_EVIDENCE" => decide_evidence(&input),
            "REPLAY_EVIDENCE" => serde_json::to_value(replay_evidence_manifest(&input)).unwrap(),
            "CREATE_PROFILE_V1" => create_agentic_profile(&input).unwrap(),
            "CREATE_BENCHMARK_V1" => create_agentic_benchmark(&input).unwrap(),
            "REPLAY_BENCHMARK_V1" => replay_agentic_benchmark(&input),
            other => panic!("unexpected conformance op {other} for {id}"),
        };
        assert_eq!(
            canonicalize(&actual).unwrap(),
            canonicalize(&expected).unwrap(),
            "conformance/v1 mismatch for {id} ({op})"
        );
    }
}
