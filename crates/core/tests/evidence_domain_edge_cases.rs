#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "Integration test fixture helpers"
)]

use assertledger_core::canonical::sha256_str;
use assertledger_core::evidence::{decide_evidence, select_candidates, verify_decision_digest};
use serde_json::{Value, json};

fn campaign(attempts: u32, targets: &[(&str, bool, u32)], candidates: &[(&str, &[&str])]) -> Value {
    let mut worlds = vec![
        json!({"id": "reference", "kind": "REFERENCE", "required": true, "weight": 0}),
        json!({"id": "neutral", "kind": "NEUTRAL", "required": true, "weight": 0}),
    ];
    for &(id, required, weight) in targets {
        worlds.push(json!({"id": id, "kind": "TARGET", "required": required, "weight": weight}));
    }

    let mut context_worlds = Vec::new();
    let mut observations = Vec::new();
    for world in &worlds {
        let id = world["id"].as_str().unwrap();
        context_worlds.push(json!({"id": id, "provenance": "test", "digest": sha256_str(id)}));
        for attempt in 1..=attempts {
            observations.push(json!({
                "runId": format!("control:{id}:{attempt}"),
                "candidateId": null, "worldId": id, "attempt": attempt, "outcome": "PASS",
                "testsDiscovered": 1, "candidateTestsDiscovered": 0, "attributed": false,
            }));
            for &(candidate, kills) in candidates {
                observations.push(json!({
                    "runId": format!("{candidate}:{id}:{attempt}"),
                    "candidateId": candidate, "worldId": id, "attempt": attempt,
                    "outcome": if kills.contains(&id) { "ASSERTION_FAILURE" } else { "PASS" },
                    "testsDiscovered": 1, "candidateTestsDiscovered": 1, "attributed": true,
                }));
            }
        }
    }
    let candidates: Vec<_> = candidates
        .iter()
        .map(|(id, _)| json!({"id": id, "digest": sha256_str(id), "sizeBytes": 100}))
        .collect();
    json!({
        "schemaVersion": "1.0.0",
        "repositoryDigest": sha256_str("repository"),
        "evidenceContext": {
            "engine": {"name": "test", "version": "1"},
            "adapter": {"name": "test", "version": "1", "configuration": {}},
            "execution": {
                "isolation": "UNSANDBOXED", "environmentAllowlist": [],
                "budgets": {}, "candidateRoots": [],
            },
            "worlds": context_worlds,
        },
        "policy": {
            "policyVersion": "1.0.0", "requiredAttempts": attempts,
            "minimumTargetWeightPermille": 1000, "maximumSelectedCandidates": 2,
            "acceptedTargetOutcomes": ["ASSERTION_FAILURE"],
        },
        "worlds": worlds, "candidates": candidates, "observations": observations,
    })
}

fn single_target(attempts: u32) -> Value {
    campaign(
        attempts,
        &[("target", true, 7)],
        &[("candidate", &["target"])],
    )
}

fn candidate_run<'a>(input: &'a mut Value, world: &str, attempt: u32) -> &'a mut Value {
    input["observations"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|run| {
            run["candidateId"] == "candidate"
                && run["worldId"] == world
                && run["attempt"] == attempt
        })
        .expect("candidate run")
}

fn gate_status<'a>(candidate: &'a Value, name: &str) -> &'a Value {
    let gate = candidate["gates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|gate| gate["name"] == name)
        .unwrap_or_else(|| panic!("missing gate {name}"));
    &gate["status"]
}

fn check_decision(input: &Value, status: &str, selected: &[&str]) -> Value {
    let manifest = decide_evidence(input);
    assert_eq!(manifest["decision"]["status"], status);
    assert_eq!(
        manifest["decision"]["selectedCandidateIds"],
        json!(selected)
    );
    assert!(verify_decision_digest(&manifest).valid);
    manifest
}

#[test]
fn failed_reference_or_neutral_keeps_diagnostic_kills_out_of_selection() {
    for (world, outcome, status, reason, decision) in [
        (
            "reference",
            "ASSERTION_FAILURE",
            "INVALID",
            "REFERENCE_NOT_GREEN",
            "REJECTED",
        ),
        (
            "neutral",
            "ASSERTION_FAILURE",
            "INVALID",
            "NEUTRAL_NOT_GREEN",
            "REJECTED",
        ),
        (
            "neutral",
            "TIMEOUT",
            "INCONCLUSIVE",
            "CANDIDATE_EXECUTION_INCONCLUSIVE",
            "INCONCLUSIVE",
        ),
    ] {
        let mut input = single_target(1);
        candidate_run(&mut input, world, 1)["outcome"] = json!(outcome);
        let manifest = check_decision(&input, decision, &[]);
        let candidate = &manifest["candidates"][0];
        assert_eq!(candidate["status"], status);
        assert_eq!(candidate["reasonCodes"], json!([reason]));
        assert_eq!(gate_status(candidate, "DISCOVERY"), "PASSED");
        for (id, gate) in [("reference", "REFERENCE"), ("neutral", "NEUTRAL")] {
            let expected = if world == id { "FAILED" } else { "PASSED" };
            assert_eq!(
                gate_status(candidate, gate),
                expected,
                "{gate} on {outcome}"
            );
        }
        assert_eq!(gate_status(candidate, "TARGET_STRENGTH"), "PASSED");
        assert_eq!(candidate["killedTargetIds"], json!(["target"]));
        assert_eq!(candidate["targetWeightKilled"], 7);
        assert!(select_candidates(&manifest["candidates"], 2.0).is_empty());

        for (field, cleared) in [
            ("killedTargetIds", json!([])),
            ("targetWeightKilled", json!(0)),
        ] {
            let mut changed = manifest.clone();
            changed["candidates"][0][field] = cleared;
            assert!(!verify_decision_digest(&changed).valid, "{field}");
        }
    }
}

#[test]
fn sufficient_optional_weight_cannot_replace_a_required_target() {
    let mut input = campaign(
        1,
        &[("required", true, 1), ("a", false, 3), ("b", false, 6)],
        &[("candidate", &["a", "b"])],
    );
    input["policy"]["minimumTargetWeightPermille"] = json!(800);
    let manifest = check_decision(&input, "REJECTED", &[]);
    let candidate = &manifest["candidates"][0];
    assert_eq!(candidate["killedTargetIds"], json!(["a", "b"]));
    assert_eq!(candidate["targetWeightKilled"], 9);
    assert_eq!(candidate["status"], "WEAK_ORACLE");
    assert_eq!(
        candidate["reasonCodes"],
        json!(["TARGET_STRENGTH_INSUFFICIENT"])
    );
    assert_eq!(gate_status(candidate, "TARGET_STRENGTH"), "FAILED");
}

#[test]
fn two_thirds_meets_666_permille_but_does_not_round_up_to_667() {
    let mut input = campaign(
        1,
        &[("required", true, 2), ("optional", false, 1)],
        &[("candidate", &["required"])],
    );
    input["policy"]["minimumTargetWeightPermille"] = json!(667);
    let rejected = check_decision(&input, "REJECTED", &[]);
    let candidate = &rejected["candidates"][0];
    assert_eq!(candidate["targetWeightKilled"], 2);
    assert_eq!(candidate["status"], "WEAK_ORACLE");
    assert_eq!(
        candidate["reasonCodes"],
        json!(["TARGET_STRENGTH_INSUFFICIENT"])
    );

    input["policy"]["minimumTargetWeightPermille"] = json!(666);
    let verified = check_decision(&input, "VERIFIED", &["candidate"]);
    assert_eq!(verified["candidates"][0]["status"], "ELIGIBLE");
    assert_eq!(
        gate_status(&verified["candidates"][0], "TARGET_STRENGTH"),
        "PASSED"
    );
}

#[test]
fn greedy_selection_recomputes_uncovered_targets_and_respects_the_policy_limit() {
    let mut input = campaign(
        1,
        &[
            ("r", true, 1),
            ("a", false, 1),
            ("b", false, 1),
            ("c", false, 1),
            ("d", false, 1),
            ("e", false, 10),
            ("f", false, 1),
            ("g", false, 1),
        ],
        &[
            ("wide", &["r", "a", "b", "c", "d"]),
            ("overlap", &["r", "a", "b", "e"]),
            ("fresh", &["r", "f", "g"]),
        ],
    );
    input["policy"]["minimumTargetWeightPermille"] = json!(100);
    // After "wide", "fresh" adds two targets and "overlap" adds only one, despite its weight.
    let manifest = check_decision(&input, "VERIFIED", &["wide", "fresh"]);
    assert_eq!(
        select_candidates(&manifest["candidates"], 2.0),
        ["wide", "fresh"]
    );
    input["policy"]["maximumSelectedCandidates"] = json!(3);
    let all = ["wide", "fresh", "overlap"];
    check_decision(&input, "VERIFIED", &all);
    assert_eq!(select_candidates(&manifest["candidates"], 3.0), all);
}

#[test]
fn equal_gain_prefers_size_then_digest_then_id_and_stops_at_zero_gain() {
    let eligible = |id: &str, size: u32, digest: &str| {
        json!({
            "id": id, "sizeBytes": size, "digest": digest, "status": "ELIGIBLE",
            "killedTargetIds": ["shared"],
        })
    };
    let low = format!("sha256:{}", "a".repeat(64));
    let high = format!("sha256:{}", "b".repeat(64));
    for (first, second, winner) in [
        (eligible("a", 11, &low), eligible("z", 10, &high), "z"),
        (eligible("a", 10, &high), eligible("z", 10, &low), "z"),
        (eligible("z", 10, &low), eligible("a", 10, &low), "a"),
    ] {
        assert_eq!(select_candidates(&json!([first, second]), 2.0), [winner]);
    }
}

#[test]
fn zero_candidate_tests_fails_discovery_before_any_world_is_assessed() {
    for (outcome, status, reason, decision) in [
        (
            "ASSERTION_FAILURE",
            "INVALID",
            "CANDIDATE_DISCOVERY_INVALID",
            "REJECTED",
        ),
        (
            "TIMEOUT",
            "INCONCLUSIVE",
            "CANDIDATE_EXECUTION_INCONCLUSIVE",
            "INCONCLUSIVE",
        ),
    ] {
        let mut input = single_target(1);
        let run = candidate_run(&mut input, "target", 1);
        run["outcome"] = json!(outcome);
        run["candidateTestsDiscovered"] = json!(0);
        let manifest = check_decision(&input, decision, &[]);
        let candidate = &manifest["candidates"][0];
        assert_eq!(candidate["status"], status);
        assert_eq!(candidate["reasonCodes"], json!([reason]));
        assert_eq!(gate_status(candidate, "DISCOVERY"), "FAILED");
        for name in ["REFERENCE", "NEUTRAL", "TARGET_STRENGTH"] {
            assert_eq!(gate_status(candidate, name), "NOT_RUN", "{name}");
        }
        assert_eq!(candidate["killedTargetIds"], json!([]));
        assert_eq!(candidate["targetWeightKilled"], 0);
    }
}

#[test]
fn candidate_discovery_exceeding_total_is_an_input_error() {
    let mut input = single_target(1);
    candidate_run(&mut input, "target", 1)["candidateTestsDiscovered"] = json!(2);
    let manifest = check_decision(&input, "ENGINE_ERROR", &[]);
    assert_eq!(
        manifest["decision"]["reasonCodes"],
        json!(["EVIDENCE_INPUT_INVALID"])
    );
    assert_eq!(manifest["candidates"], json!([]));
}

#[test]
fn a_nonzero_exit_code_does_not_override_a_passing_outcome() {
    let mut input = single_target(1);
    candidate_run(&mut input, "reference", 1)["exitCode"] = json!(0);
    let baseline = check_decision(&input, "VERIFIED", &["candidate"]);
    candidate_run(&mut input, "reference", 1)["exitCode"] = json!(1);
    let manifest = check_decision(&input, "VERIFIED", &["candidate"]);
    assert_eq!(manifest["candidates"][0]["status"], "ELIGIBLE");
    assert_eq!(
        gate_status(&manifest["candidates"][0], "REFERENCE"),
        "PASSED"
    );
    assert_eq!(manifest["decisionDigest"], baseline["decisionDigest"]);
    assert_ne!(manifest["artifactDigest"], baseline["artifactDigest"]);
}

#[test]
fn one_or_three_complete_attempts_satisfy_the_configured_policy() {
    for required in [1, 3] {
        let complete = check_decision(&single_target(required), "VERIFIED", &["candidate"]);
        assert_eq!(complete["candidates"][0]["status"], "ELIGIBLE");
    }
}

#[test]
fn a_missing_candidate_attempt_fails_completeness_even_in_a_single_world() {
    let all = ["reference", "neutral", "target"].as_slice();
    for (required, missing_in) in [(1, all), (3, all), (3, &["target"])] {
        let mut input = single_target(required);
        input["observations"].as_array_mut().unwrap().retain(|run| {
            run["candidateId"].is_null()
                || run["attempt"] != required
                || !missing_in.contains(&run["worldId"].as_str().unwrap())
        });
        let incomplete = check_decision(&input, "INCONCLUSIVE", &[]);
        let candidate = &incomplete["candidates"][0];
        assert_eq!(candidate["status"], "INCONCLUSIVE");
        assert_eq!(
            candidate["reasonCodes"],
            json!(["CANDIDATE_EVIDENCE_INCOMPLETE"])
        );
        assert_eq!(gate_status(candidate, "COMPLETENESS"), "FAILED");
        assert_eq!(
            incomplete["decision"]["reasonCodes"],
            json!(["CANDIDATE_EVIDENCE_INCONCLUSIVE"])
        );
    }
}

#[test]
fn a_divergent_third_target_attempt_is_unstable() {
    let mut input = single_target(3);
    candidate_run(&mut input, "target", 3)["outcome"] = json!("PASS");
    let manifest = check_decision(&input, "INCONCLUSIVE", &[]);
    let candidate = &manifest["candidates"][0];
    assert_eq!(candidate["status"], "UNSTABLE");
    assert_eq!(candidate["reasonCodes"], json!(["OBSERVATIONS_DIVERGE"]));
    assert_eq!(gate_status(candidate, "COMPLETENESS"), "PASSED");
    assert_eq!(gate_status(candidate, "STABILITY"), "FAILED");
    assert_eq!(candidate["killedTargetIds"], json!([]));
}

#[test]
fn v7_jest_and_pytest_manifests_decide_and_replay_deterministically() {
    use assertledger_core::contracts::parsers::manifest::parse_evidence_manifest_v7;
    use assertledger_core::evidence::{
        EVIDENCE_SCHEMA_VERSION_V7, decide_evidence, replay_evidence_manifest,
        seal_manifest_artifact,
    };

    for (adapter_kind, adapter_cfg) in [
        (
            "jest",
            json!({
                "kind": "jest",
                "requestedExecutable": "node",
                "baseTestFiles": ["tests/base.test.js"],
                "config": "jest.config.cjs"
            }),
        ),
        (
            "pytest",
            json!({
                "kind": "pytest",
                "requestedExecutable": "python3",
                "baseTestFiles": ["tests/test_base.py"],
                "extraArgs": ["-v"]
            }),
        ),
    ] {
        let mut input = single_target(2);
        input["schemaVersion"] = json!(EVIDENCE_SCHEMA_VERSION_V7);
        input["evidenceContext"]["adapter"] = json!({
            "name": adapter_kind,
            "version": "1.0.0",
            "configuration": adapter_cfg,
        });
        input["evidenceContext"]["execution"]["backend"] = json!({
            "kind": "trusted-local",
            "level": "UNSANDBOXED"
        });
        input["evidenceContext"]["repository"] = json!({
            "includeDependencies": false,
            "omittedLinks": [],
            "git": null,
            "snapshot": "repository",
            "include": [],
            "preservedLinkCount": 0,
            "unboundedClosureEdges": []
        });

        let decided_a = decide_evidence(&input);
        let decided_b = decide_evidence(&input);
        assert_eq!(decided_a, decided_b, "v7 decision must be deterministic");
        assert_eq!(decided_a["schemaVersion"], json!("7.0.0"));
        assert_eq!(decided_a["decision"]["status"], json!("VERIFIED"));
        assert_eq!(
            decided_a["decision"]["selectedCandidateIds"],
            json!(["candidate"])
        );

        let mut full = decided_a;
        let obj = full.as_object_mut().unwrap();
        obj.insert("adapter".into(), json!({ "kind": adapter_kind }));
        obj.insert(
            "isolation".into(),
            json!({
                "kind": "trusted-local",
                "level": "UNSANDBOXED",
                "acknowledgedUnsafeExecution": true
            }),
        );
        obj.insert(
            "limitations".into(),
            json!(["UNSANDBOXED trusted-local execution."]),
        );
        let sealed = seal_manifest_artifact(&full).unwrap();

        // Both contract parser and deterministic core replay must accept the sealed v7 manifest
        assert!(parse_evidence_manifest_v7(&sealed).is_ok());
        let replay = replay_evidence_manifest(&sealed);
        assert!(replay.valid, "v7 {adapter_kind} replay failed: {replay:?}");
        assert!(replay.decision_digest_valid);
        assert!(replay.artifact_digest_valid);
        assert!(replay.decision_semantics_valid);

        // Tampering with decisionDigest or artifactDigest fails replay closed
        let mut tampered_decision = sealed.clone();
        tampered_decision["decisionDigest"] = json!(format!("sha256:{}", "0".repeat(64)));
        let bad_d = replay_evidence_manifest(&tampered_decision);
        assert!(!bad_d.valid);
        assert!(!bad_d.decision_digest_valid);

        let mut tampered_artifact = sealed.clone();
        tampered_artifact["artifactDigest"] = json!(format!("sha256:{}", "f".repeat(64)));
        let bad_a = replay_evidence_manifest(&tampered_artifact);
        assert!(!bad_a.valid);
        assert!(!bad_a.artifact_digest_valid);
    }
}
