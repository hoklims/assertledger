//! Comprehensive conformance and edge-case tests for `assertledger-contracts`:
//! 1. All 211 oracle cases from `tests/schema-zod-corpus/{corpus,results}.json.gz`
//! 2. All 57 embedded `schemas/*.json` SHA-256 locks (`conformance/v1`, extensions, qualification, audit)
//! 3. `tests/contracts.test.ts` edge cases (Unicode code points vs UTF-8 bytes, safe ints, preconditions, manifests)
//! 4. `runtime-doctor`, `diagnostics`, `diagnostic-catalogue`, and `canonical` UTF-16/number semantics

#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "Integration test helper functions"
)]

use assertledger_contracts::canonical::{canonicalize_value, sha256_bytes};
use assertledger_contracts::diagnostic_catalogue::{
    CATALOGUE, assert_known_diagnostic_codes, is_known_diagnostic_code, known_diagnostic_code,
};
use assertledger_contracts::diagnostics::{
    parse_bun_preflight_refusal, parse_diagnostic_codes, parse_diagnostic_report,
};
use assertledger_contracts::error::ContractError;
use assertledger_contracts::parsers::*;
use assertledger_contracts::qualification::{
    QualificationError, parse_qualification_plan, validate_qualification_execution_request,
    validate_qualification_plan_schema, validate_qualification_receipt,
};
use assertledger_contracts::runtime_doctor::{
    RUNTIME_DOCTOR_REASON_CODES_V2, RuntimeDoctorError, parse_runtime_doctor_result,
    parse_runtime_doctor_result_v2, parse_versioned_runtime_doctor_result,
};
use assertledger_contracts::schemas::{
    ALL_EMBEDDED_SCHEMAS, format_schema_compact, format_schema_pretty, schema_by_cli_name,
};
use assertledger_contracts::validate::{OptionalNullable, parse_js_safe_int};
use flate2::read::GzDecoder;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn read_gzip_json(rel_path: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel_path);
    let file = File::open(&path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    let mut decoder = GzDecoder::new(file);
    let mut text = String::new();
    decoder.read_to_string(&mut text).unwrap();
    serde_json::from_str(&text).unwrap()
}

#[derive(Debug, Deserialize)]
struct CorpusCase {
    id: String,
    family: String,
    filename: String,
    input: Value,
}

#[derive(Debug, Deserialize)]
struct ExpectedParser {
    accepted: bool,
    #[serde(rename = "type")]
    err_type: Option<String>,
    code: Option<String>,
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExpectedObservation {
    id: String,
    family: String,
    filename: String,
    zod: bool,
    parser: Option<ExpectedParser>,
}

#[derive(Debug, Deserialize)]
struct ResultsFile {
    results: Vec<ExpectedObservation>,
}

enum BoundaryParseOutcome {
    Accepted,
    ContractErr(ContractError),
    ZodErr,
    PlainErr(String),
}

fn check_boundary_schema(filename: &str, input: &Value) -> bool {
    match filename {
        "agentic-corpus-allocation-request.v1.json" => {
            validate_agentic_corpus_allocation_request_schema(input).is_ok()
        }
        "agentic-corpus-trust-policy.v1.json" => {
            validate_agentic_corpus_trust_policy_schema(input).is_ok()
        }
        "evidence-manifest.v1.json" => validate_evidence_manifest_v1_schema(input).is_ok(),
        "evidence-manifest.v2.json" => validate_evidence_manifest_v2_schema(input).is_ok(),
        "evidence-manifest.v3.json" => validate_evidence_manifest_v3_schema(input).is_ok(),
        "evidence-manifest.v4.json" => validate_evidence_manifest_v4_schema(input).is_ok(),
        "evidence-manifest.v5.json" => validate_evidence_manifest_v5_schema(input).is_ok(),
        "qualification-execution-request.v1.json" => {
            validate_qualification_execution_request(input).is_ok()
        }
        "qualification-plan.v1.json" => validate_qualification_plan_schema(input).is_ok(),
        "qualification-receipt.v1.json" => validate_qualification_receipt(input).is_ok(),
        "replay-result.v1.json" => validate_replay_result_schema(input).is_ok(),
        "verification-request.v1.json" => validate_verification_request_v1_schema(input).is_ok(),
        "verification-request.v2.json" => validate_verification_request_v2_schema(input).is_ok(),
        "verification-request.v3.json" => validate_verification_request_v3_schema(input).is_ok(),
        "verification-request.v4.json" => validate_verification_request_v4_schema(input).is_ok(),
        "verification-request.v5.json" => validate_verification_request_v5_schema(input).is_ok(),
        other => panic!("unexpected corpus filename: {other}"),
    }
}

fn check_boundary_parser(filename: &str, input: &Value) -> Option<BoundaryParseOutcome> {
    fn map_contract<T>(res: Result<T, ContractError>) -> BoundaryParseOutcome {
        match res {
            Ok(_) => BoundaryParseOutcome::Accepted,
            Err(e) => BoundaryParseOutcome::ContractErr(e),
        }
    }
    match filename {
        "agentic-corpus-allocation-request.v1.json" => {
            Some(map_contract(parse_agentic_corpus_allocation_request(input)))
        }
        "agentic-corpus-trust-policy.v1.json" => {
            Some(map_contract(parse_agentic_corpus_trust_policy(input)))
        }
        "evidence-manifest.v1.json" => Some(map_contract(parse_evidence_manifest(input))),
        "evidence-manifest.v2.json" => Some(map_contract(parse_evidence_manifest_v2(input))),
        "evidence-manifest.v3.json" => Some(map_contract(parse_evidence_manifest_v3(input))),
        "evidence-manifest.v4.json" => Some(map_contract(parse_evidence_manifest_v4(input))),
        "evidence-manifest.v5.json" => Some(map_contract(parse_evidence_manifest_v5(input))),
        "qualification-execution-request.v1.json" => None,
        "qualification-plan.v1.json" => Some(match parse_qualification_plan(input) {
            Ok(_) => BoundaryParseOutcome::Accepted,
            Err(QualificationError::Schema(_)) => BoundaryParseOutcome::ZodErr,
            Err(QualificationError::PlanInvariant(m)) => BoundaryParseOutcome::PlainErr(m),
        }),
        "qualification-receipt.v1.json" => None,
        "replay-result.v1.json" => Some(map_contract(parse_replay_result(input))),
        "verification-request.v1.json" => Some(map_contract(parse_verification_request(input))),
        "verification-request.v2.json" => Some(map_contract(parse_verification_request_v2(input))),
        "verification-request.v3.json" => Some(map_contract(parse_verification_request_v3(input))),
        "verification-request.v4.json" => Some(map_contract(parse_verification_request_v4(input))),
        "verification-request.v5.json" => Some(map_contract(parse_verification_request_v5(input))),
        other => panic!("unexpected corpus filename: {other}"),
    }
}

#[test]
fn schema_zod_211_case_oracle_corpus_matches_100_percent() {
    let corpus_val = read_gzip_json("tests/fixtures/schema-zod-corpus/corpus.json.gz");
    let results_val = read_gzip_json("tests/fixtures/schema-zod-corpus/results.json.gz");
    let corpus: Vec<CorpusCase> = serde_json::from_value(corpus_val).unwrap();
    let results: ResultsFile = serde_json::from_value(results_val).unwrap();

    assert_eq!(corpus.len(), 211);
    assert_eq!(results.results.len(), 211);

    let expected_by_id: HashMap<&str, &ExpectedObservation> =
        results.results.iter().map(|r| (r.id.as_str(), r)).collect();

    for item in &corpus {
        let expected = expected_by_id
            .get(item.id.as_str())
            .unwrap_or_else(|| panic!("missing expected result for {}", item.id));
        assert_eq!(expected.filename, item.filename);
        assert_eq!(expected.family, item.family);

        let actual_zod = check_boundary_schema(&item.filename, &item.input);
        assert_eq!(
            actual_zod, expected.zod,
            "Zod schema parity mismatch on [{}] {} ({})",
            item.family, item.id, item.filename
        );

        let actual_parser = check_boundary_parser(&item.filename, &item.input);
        match (&actual_parser, &expected.parser) {
            (None, None) => {}
            (Some(outcome), Some(exp)) => {
                if exp.accepted {
                    assert!(
                        matches!(outcome, BoundaryParseOutcome::Accepted),
                        "Expected parser ACCEPT on [{}] {}, got error",
                        item.family,
                        item.id
                    );
                } else {
                    match exp.err_type.as_deref() {
                        Some("ContractError") => match outcome {
                            BoundaryParseOutcome::ContractErr(err) => {
                                assert_eq!(
                                    Some(err.code.as_str()),
                                    exp.code.as_deref(),
                                    "ContractError.code mismatch on [{}] {} (detail={:?})",
                                    item.family,
                                    item.id,
                                    err.detail
                                );
                            }
                            BoundaryParseOutcome::Accepted => panic!(
                                "Expected ContractError({:?}) on [{}] {}, but accepted",
                                exp.code, item.family, item.id
                            ),
                            _ => panic!(
                                "Expected ContractError({:?}) on [{}] {}, got different error type",
                                exp.code, item.family, item.id
                            ),
                        },
                        Some("ZodError") => {
                            assert!(
                                matches!(outcome, BoundaryParseOutcome::ZodErr),
                                "Expected ZodError on [{}] {}",
                                item.family,
                                item.id
                            );
                        }
                        _ => match outcome {
                            BoundaryParseOutcome::PlainErr(msg) => {
                                assert_eq!(
                                    Some(msg.as_str()),
                                    exp.message.as_deref(),
                                    "Plain Error message mismatch on [{}] {}",
                                    item.family,
                                    item.id
                                );
                            }
                            _ => panic!(
                                "Expected Plain Error({:?}) on [{}] {}",
                                exp.message, item.family, item.id
                            ),
                        },
                    }
                }
            }
            _ => panic!("parser presence mismatch on {}", item.id),
        }
    }
}

#[test]
fn all_67_embedded_schemas_match_locked_sha256_digests() {
    assert_eq!(ALL_EMBEDDED_SCHEMAS.len(), 67);
    let embedded_by_path: HashMap<String, &str> = ALL_EMBEDDED_SCHEMAS
        .iter()
        .map(|s| (format!("schemas/{}", s.filename), s.raw))
        .collect();

    let mut locked_paths = HashSet::new();

    // 1. conformance/v1/schemas/expected-digests.json (34 schemas)
    let v1_text =
        std::fs::read_to_string(repo_root().join("conformance/v1/schemas/expected-digests.json"))
            .unwrap();
    let v1_json: Value = serde_json::from_str(&v1_text).unwrap();
    for entry in v1_json["schemas"].as_array().unwrap() {
        let p = entry["path"].as_str().unwrap();
        let expected_sha = entry["rawSha256"].as_str().unwrap();
        let raw = embedded_by_path
            .get(p)
            .unwrap_or_else(|| panic!("missing embedded schema for {p}"));
        assert_eq!(
            sha256_bytes(raw.as_bytes()),
            expected_sha,
            "digest mismatch for {p}"
        );
        locked_paths.insert(p.to_string());
    }

    // 2. conformance/schema-extensions.json (18 schemas)
    let ext_text =
        std::fs::read_to_string(repo_root().join("conformance/schema-extensions.json")).unwrap();
    let ext_json: Value = serde_json::from_str(&ext_text).unwrap();
    for entry in ext_json["schemas"].as_array().unwrap() {
        let p = entry["path"].as_str().unwrap();
        let expected_sha = entry["rawSha256"].as_str().unwrap();
        let raw = embedded_by_path
            .get(p)
            .unwrap_or_else(|| panic!("missing embedded schema for {p}"));
        assert_eq!(
            sha256_bytes(raw.as_bytes()),
            expected_sha,
            "digest mismatch for {p}"
        );
        locked_paths.insert(p.to_string());
    }

    // 3. Additive qualification (4 schemas) & audit-v2 (1 schema) SHA-256 locks
    const ADDITIVE_SCHEMA_LOCKS: &[(&str, &str)] = &[
        (
            "schemas/qualification-plan.v1.json",
            "sha256:9031c5a1cfa7a7b6a6c8928f8b3acb8d464b2b110f47f647374da2ae5360c9ca",
        ),
        (
            "schemas/qualification-execution-request.v1.json",
            "sha256:55660a7cc1324f28d5e3f2f6c3a46babea53388a5fbc120b84512116edfbee79",
        ),
        (
            "schemas/qualification-receipt.v1.json",
            "sha256:9c04acd147b66bc1cf6776eab98613e3ff4a67ab87ef7175a749e44fa42b0848",
        ),
        (
            "schemas/qualification-replay-result.v1.json",
            "sha256:dcba32bdd1d9e5dcc435b29963debba9a715bed12afffd307c7443649c92fb35",
        ),
        (
            "schemas/repository-audit.v2.json",
            "sha256:c65998d453aa2cc9e5ebb96ab1dc2a20123477b8d6fffde74a280911aa323600",
        ),
        (
            "schemas/verification-request.v6.json",
            "sha256:208b8f56d17876176f7872b500a5009b3a028933de44983a3ce55ac0ba4411f0",
        ),
        (
            "schemas/evidence-manifest.v6.json",
            "sha256:9e663e6c3c8647300b5bc57d0492b14b36bba390d9db11cbad642f956862db02",
        ),
        (
            "schemas/repository-init-config.v4.json",
            "sha256:b6d16b98a4fc3ea20a96a45327f4b306a1aec3d6e03f6be50ba7b54969048ac3",
        ),
        (
            "schemas/repository-init-lock.v4.json",
            "sha256:6267bdcb35cbab80caa88f2fa8ca99b9ec3b16dcce31f010b012f13438f739a4",
        ),
        (
            "schemas/repository-init-result.v4.json",
            "sha256:71bd8f48b3d0ad56de7137a3bc4996832a34c254179ff1d15516ce3750aee51c",
        ),
        (
            "schemas/verification-request.v7.json",
            "sha256:4aad1bb8f510e11beb25eb93760baf4ae14a193d7be5b4bd44da8a06379b418d",
        ),
        (
            "schemas/evidence-manifest.v7.json",
            "sha256:4780b364c0653f5067b2d94ee3280da04eb457999b4dec7d935fbafb47f88a03",
        ),
        (
            "schemas/repository-init-config.v5.json",
            "sha256:440bd011dc416f579023308edc2ac5331b280facb4b7849047acb5d5c955e8e6",
        ),
        (
            "schemas/repository-init-lock.v5.json",
            "sha256:b3d66379184dd4a96c7a6ff895be6e34dcecfde0fc0e02c48be31e91a75aa1b7",
        ),
        (
            "schemas/repository-init-result.v5.json",
            "sha256:7b826e86e5e8431c1f05d402ffd9def8453beac95c333ac1d0f55f56841754f0",
        ),
    ];
    for &(p, expected_sha) in ADDITIVE_SCHEMA_LOCKS {
        let raw = embedded_by_path
            .get(p)
            .unwrap_or_else(|| panic!("missing embedded schema for {p}"));
        assert_eq!(
            sha256_bytes(raw.as_bytes()),
            expected_sha,
            "digest mismatch for {p}"
        );
        locked_paths.insert(p.to_string());
    }

    assert_eq!(
        locked_paths.len(),
        67,
        "every one of the 67 embedded schemas must be SHA-256 locked"
    );

    // Verify all 57 match repo-root schemas/*.json byte-for-byte, parse cleanly, and format cleanly.
    for entry in ALL_EMBEDDED_SCHEMAS {
        let repo_raw =
            std::fs::read_to_string(repo_root().join("schemas").join(entry.filename)).unwrap();
        assert_eq!(
            entry.raw, repo_raw,
            "vendored schema drifted from schemas/{}",
            entry.filename
        );
        let val: Value = serde_json::from_str(entry.raw).unwrap();
        let pretty = format_schema_pretty(&val).unwrap();
        assert!(pretty.ends_with('\n'));
        assert!(val.get("$id").and_then(Value::as_str).is_some());
    }
}

#[test]
fn cli_schema_lookup_exposes_all_63_names() {
    let cli_names = [
        "qualification-plan",
        "qualification-execution-request",
        "qualification-receipt",
        "qualification-replay-result",
        "agentic-corpus-allocation-request",
        "agentic-corpus-allocation",
        "agentic-corpus-allocation-replay-result",
        "agentic-corpus-allocation-commitment",
        "agentic-corpus-allocation-reveal",
        "agentic-corpus-allocation-commitment-replay-result",
        "agentic-corpus-experiment-plan",
        "agentic-corpus-experiment-plan-replay-result",
        "agentic-corpus-experiment-request",
        "agentic-corpus-experiment-artifact",
        "agentic-corpus-experiment-replay-request",
        "agentic-corpus-experiment-replay-result",
        "agentic-benchmark-request",
        "agentic-benchmark-artifact",
        "agentic-benchmark-replay-result",
        "agentic-benchmark-acquisition-request",
        "agentic-benchmark-acquisition-result",
        "agentic-benchmark-acquisition-replay-result",
        "agentic-profile-request",
        "agentic-profile-report",
        "agentic-profile-replay-result",
        "agentic-profile-request-v2",
        "agentic-profile-report-v2",
        "agentic-profile-replay-result-v2",
        "verification-request",
        "verification-request-v2",
        "verification-request-v3",
        "verification-request-v4",
        "verification-request-v5",
        "verification-request-v6",
        "verification-request-v7",
        "repository-analysis",
        "repository-audit",
        "repository-audit-v2",
        "repository-init-config",
        "repository-init-config-v2",
        "repository-init-config-v4",
        "repository-init-config-v5",
        "repository-init-lock",
        "repository-init-lock-v2",
        "repository-init-lock-v4",
        "repository-init-lock-v5",
        "repository-init-result",
        "repository-init-result-v2",
        "repository-init-result-v3",
        "repository-init-result-v4",
        "repository-init-result-v5",
        "evidence-manifest",
        "evidence-manifest-v2",
        "evidence-manifest-v3",
        "evidence-manifest-v4",
        "evidence-manifest-v5",
        "evidence-manifest-v6",
        "evidence-manifest-v7",
        "replay-result",
        "evidence-provider-manifest",
        "evidence-export-request",
        "evidence-export",
        "evidence-export-replay-result",
    ];
    assert_eq!(cli_names.len(), 63);
    for name in cli_names {
        let val = schema_by_cli_name(name)
            .unwrap_or_else(|| panic!("missing CLI schema {name}"))
            .unwrap();
        assert!(val.is_object());
    }
    assert!(schema_by_cli_name("does-not-exist").is_none());
}

fn valid_v1_request() -> Value {
    json!({
        "schemaVersion": "1.0.0",
        "repository": { "root": ".", "exclude": [".git", "node_modules"] },
        "adapter": {
            "kind": "node-test",
            "executable": "node",
            "baseTestFiles": ["tests/base.test.js"]
        },
        "isolation": {
            "kind": "trusted-local",
            "acknowledgedUnsafeExecution": true,
            "environmentAllowlist": ["PATH"]
        },
        "candidateRoots": ["tests/candidates"],
        "budgets": {
            "maximumCandidates": 4,
            "maximumWorlds": 4,
            "maximumExecutions": 32,
            "maximumRepositoryFiles": 10000,
            "maximumRepositoryBytes": 100000000,
            "maximumWorldOverlayBytes": 1000000,
            "maximumCandidateBytes": 16384,
            "maximumTotalCandidateBytes": 65536,
            "timeoutMsPerExecution": 5000,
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
            { "id": "reference", "kind": "REFERENCE", "required": true, "weight": 0, "provenance": "git:abc", "files": [] },
            { "id": "target", "kind": "TARGET", "required": true, "weight": 1, "provenance": "issue:123", "files": [{ "path": "src/value.js", "content": "export const value = 0;\n" }] },
            { "id": "neutral", "kind": "NEUTRAL", "required": true, "weight": 0, "provenance": "equivalence-review:1", "files": [] }
        ],
        "candidates": [
            { "id": "candidate", "files": [{ "path": "tests/candidates/value.test.js", "content": "// candidate\n" }] }
        ]
    })
}

#[test]
fn verification_request_edge_cases_from_contracts_test_ts() {
    // 1. Unicode code points at path length boundary (512 astral chars accepted, 513 rejected)
    let mut req = valid_v1_request();
    req["repository"]["exclude"] = json!(["😀".repeat(512)]);
    assert!(parse_verification_request(&req).is_ok());
    req["repository"]["exclude"] = json!(["😀".repeat(513)]);
    assert_eq!(
        parse_verification_request(&req).unwrap_err().code,
        "REQUEST_SCHEMA_INVALID"
    );

    // 2. Oversized command argument collection reported before invalid elements
    let mut oversized = valid_v1_request();
    oversized["adapter"] = json!({
        "kind": "testforge-command",
        "executable": "node",
        "arguments": vec![Value::Null; 101],
        "protocolVersion": "1.0.0"
    });
    let err = parse_verification_request(&oversized).unwrap_err();
    assert_eq!(err.code, "REQUEST_SCHEMA_INVALID");
    let msg = err.to_string();
    assert!(msg.contains("Too big"), "expected 'Too big', got {msg}");
    assert!(
        !msg.contains("expected string"),
        "unexpected element error in {msg}"
    );

    // 3. Preconditions run before schema validation
    let mut unsafe_outcome = valid_v1_request();
    unsafe_outcome["policy"]["acceptedTargetOutcomes"] = json!(["TIMEOUT"]);
    assert_eq!(
        parse_verification_request(&unsafe_outcome)
            .unwrap_err()
            .code,
        "UNSAFE_TARGET_OUTCOME"
    );

    let mut extra_arg = valid_v1_request();
    extra_arg["adapter"]["extraArguments"] = json!(["--test-only"]);
    assert_eq!(
        parse_verification_request(&extra_arg).unwrap_err().code,
        "UNSAFE_NODE_TEST_ARGUMENT"
    );

    let mut empty_extra = valid_v1_request();
    empty_extra["adapter"]["extraArguments"] = json!([]);
    assert_eq!(
        parse_verification_request(&empty_extra).unwrap().adapter,
        assertledger_contracts::types::Adapter::NodeTest(
            assertledger_contracts::types::NodeTestAdapter {
                kind: "node-test".to_string(),
                executable: "node".to_string(),
                base_test_files: vec!["tests/base.test.js".to_string()],
                extra_arguments: Some(vec![]),
            }
        )
    );

    for var in [
        "NODE_OPTIONS",
        "node_options",
        "TESTFORGE_RESULT_FILE",
        "testforge_candidate_files",
        "NODE_TEST_CONTEXT",
        "node_test_reporter",
    ] {
        let mut env_req = valid_v1_request();
        env_req["isolation"]["environmentAllowlist"] = json!(["PATH", var]);
        assert_eq!(
            parse_verification_request(&env_req).unwrap_err().code,
            "RESERVED_ENVIRONMENT_VARIABLE"
        );
    }

    // 4. UTF-8 byte budgets (multi-byte "éééé\n" = 9 UTF-8 bytes + 13 = 22 > 20)
    let mut bytes_req = valid_v1_request();
    bytes_req["candidates"].as_array_mut().unwrap().push(json!({
        "id": "candidate-two",
        "files": [{ "path": "tests/candidates/two.test.js", "content": "éééé\n" }]
    }));
    bytes_req["budgets"]["maximumTotalCandidateBytes"] = json!(20);
    assert_eq!(
        parse_verification_request(&bytes_req).unwrap_err().code,
        "TOTAL_CANDIDATE_BYTES_EXCEEDED"
    );

    // 5. Safe integer edge cases: 1.0 accepted, 2^53 rejected
    assert_eq!(parse_js_safe_int(&json!(1.0)), Some(1));
    assert_eq!(parse_js_safe_int(&json!(-0.0)), Some(0));
    assert_eq!(
        parse_js_safe_int(&json!(9_007_199_254_740_991_i64)),
        Some(9_007_199_254_740_991)
    );
    assert_eq!(parse_js_safe_int(&json!(9_007_199_254_740_992_i64)), None);
    assert_eq!(parse_js_safe_int(&json!(1.5)), None);
    assert_eq!(parse_js_safe_int(&json!("1")), None);

    let mut float_int_req = valid_v1_request();
    float_int_req["policy"]["requiredAttempts"] = json!(2.0);
    assert_eq!(
        parse_verification_request(&float_int_req)
            .unwrap()
            .policy
            .required_attempts,
        2
    );
}

#[test]
fn evidence_manifest_exit_code_optional_nullable_and_invariants() {
    let digest = |c: &str| format!("sha256:{}", c.repeat(64));
    let mut manifest = json!({
        "schemaVersion": "1.0.0",
        "repositoryDigest": digest("a"),
        "evidenceContext": {
            "engine": { "name": "testforge", "version": "0.1.0" },
            "adapter": {
                "name": "node-test",
                "version": "24.0.0",
                "configuration": {
                    "kind": "node-test",
                    "executable": "node",
                    "baseTestFiles": ["tests/base.test.js"]
                }
            },
            "execution": {
                "isolation": "UNSANDBOXED",
                "environmentAllowlist": ["PATH"],
                "budgets": { "maximumExecutions": 8 },
                "candidateRoots": ["tests/candidates"]
            },
            "worlds": [
                { "id": "reference", "provenance": "git:abc", "digest": digest("b") },
                { "id": "target", "provenance": "issue:123", "digest": digest("c") },
                { "id": "neutral", "provenance": "review:1", "digest": digest("d") }
            ]
        },
        "policy": {
            "policyVersion": "1.0.0",
            "requiredAttempts": 1,
            "minimumTargetWeightPermille": 1000,
            "maximumSelectedCandidates": 1,
            "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
        },
        "worlds": [
            { "id": "reference", "kind": "REFERENCE", "required": true, "weight": 0 },
            { "id": "target", "kind": "TARGET", "required": true, "weight": 1 },
            { "id": "neutral", "kind": "NEUTRAL", "required": true, "weight": 0 }
        ],
        "candidates": [
            {
                "id": "candidate",
                "digest": digest("e"),
                "sizeBytes": 123,
                "status": "ELIGIBLE",
                "killedTargetIds": ["target"],
                "targetWeightKilled": 1,
                "gates": [{ "name": "TARGET_STRENGTH", "status": "PASSED", "evidenceRunIds": ["candidate:target:1"], "reasonCodes": [] }],
                "reasonCodes": ["POLICY_SATISFIED"]
            }
        ],
        "observations": [
            {
                "runId": "candidate:target:1",
                "candidateId": "candidate",
                "worldId": "target",
                "attempt": 1,
                "outcome": "ASSERTION_FAILURE",
                "testsDiscovered": 1,
                "candidateTestsDiscovered": 1,
                "attributed": true,
                "durationMs": 12,
                "exitCode": 1,
                "stdoutDigest": digest("f"),
                "stderrDigest": digest("0")
            }
        ],
        "decision": { "status": "VERIFIED", "selectedCandidateIds": ["candidate"], "reasonCodes": ["POLICY_SATISFIED"] },
        "decisionDigest": digest("1"),
        "artifactDigest": digest("2"),
        "adapter": { "kind": "node-test" },
        "isolation": { "kind": "trusted-local", "level": "UNSANDBOXED", "acknowledgedUnsafeExecution": true },
        "limitations": ["UNSANDBOXED trusted-local execution."]
    });

    // exitCode = 1 -> Value(1)
    let parsed = parse_evidence_manifest(&manifest).unwrap();
    assert_eq!(parsed.observations[0].exit_code, OptionalNullable::Value(1));

    // exitCode = null -> Null
    manifest["observations"][0]["exitCode"] = Value::Null;
    let parsed_null = parse_evidence_manifest(&manifest).unwrap();
    assert_eq!(
        parsed_null.observations[0].exit_code,
        OptionalNullable::Null
    );

    // exitCode absent -> Absent
    manifest["observations"][0]
        .as_object_mut()
        .unwrap()
        .remove("exitCode");
    let parsed_absent = parse_evidence_manifest(&manifest).unwrap();
    assert_eq!(
        parsed_absent.observations[0].exit_code,
        OptionalNullable::Absent
    );

    // exitCode = -1 -> EVIDENCE_MANIFEST_INVALID
    manifest["observations"][0]["exitCode"] = json!(-1);
    assert_eq!(
        parse_evidence_manifest(&manifest).unwrap_err().code,
        "EVIDENCE_MANIFEST_INVALID"
    );
}

#[test]
fn diagnostics_catalogue_and_runtime_doctor_contracts() {
    // Every RuntimeDoctorReasonCodeV2 must be in CATALOGUE (matches tests/diagnostics.test.ts:40)
    assert!(assert_known_diagnostic_codes(RUNTIME_DOCTOR_REASON_CODES_V2).is_ok());
    assert!(CATALOGUE.len() >= 180);
    assert!(is_known_diagnostic_code("POLICY_SATISFIED"));
    assert_eq!(known_diagnostic_code("TIMEOUT").unwrap(), "TIMEOUT");
    assert!(known_diagnostic_code("NONEXISTENT_CODE_XYZ").is_err());

    // DiagnosticCodes bounds & regex
    assert!(parse_diagnostic_codes(&json!(["TIMEOUT", "POLICY_SATISFIED"])).is_ok());
    assert!(parse_diagnostic_codes(&json!(["SECRET=credential\nPASS"])).is_err());
    assert!(parse_diagnostic_codes(&Value::Array(vec![json!("TIMEOUT"); 129])).is_err());

    // DiagnosticReport strictness
    let valid_report = json!({
        "catalogueVersion": "1.0.0",
        "diagnostics": [{
            "code": "TIMEOUT",
            "known": true,
            "severity": "blocking",
            "explanation": "Execution exceeded its allowed duration.",
            "nextAction": "Diagnose the slow or stuck process and rerun."
        }]
    });
    assert!(parse_diagnostic_report(&valid_report).is_ok());
    let mut extra_field = valid_report.clone();
    extra_field["verdict"] = json!("VERIFIED");
    assert!(parse_diagnostic_report(&extra_field).is_err());

    // BunPreflightRefusal
    let refusal = json!({
        "schemaVersion": "1.0.0",
        "status": "REFUSED",
        "code": "BUN_TEST_PROFILE_PREFLIGHT_FAILED",
        "profile": "bun-test",
        "probe": "pass-probe",
        "failure": "REPORT_UNAVAILABLE",
        "expected": { "outcome": "PASS", "attributed": false, "testsDiscovered": 1, "candidateTestsDiscovered": 0 },
        "observed": { "outcome": null, "attributed": null, "testsDiscovered": null, "candidateTestsDiscovered": null },
        "process": { "outcome": "TIMEOUT", "exitCode": null, "signal": "SIGKILL", "timedOut": true, "durationMs": 5000 },
        "detail": "timed out"
    });
    assert!(parse_bun_preflight_refusal(&refusal).is_ok());

    // RuntimeDoctor v1 & v2
    let doctor_v1_blocked = json!({
        "schemaVersion": "1.0.0",
        "status": "BLOCKED",
        "executionMode": "UNSANDBOXED_TRUSTED_LOCAL",
        "repositoryRoot": "/repo",
        "adapter": null,
        "nodeVersion": null,
        "checks": [
            {
                "id": "authorization",
                "status": "BLOCKED",
                "reasonCode": "RUNTIME_EXECUTION_NOT_AUTHORIZED",
                "summary": "Not authorized",
                "nextAction": "Pass --allow-unsafe-execution"
            },
            {
                "id": "repository-campaign",
                "status": "LIMITATION",
                "reasonCode": "RUNTIME_REPOSITORY_TESTS_NOT_EXECUTED",
                "summary": "No repo tests run",
                "nextAction": "Run verify"
            }
        ],
        "reasonCodes": ["RUNTIME_EXECUTION_NOT_AUTHORIZED"],
        "limitations": [
            "Runtime doctor uses controlled synthetic node:test probes and does not run repository tests or prove campaign evidence."
        ]
    });
    assert!(parse_runtime_doctor_result(&doctor_v1_blocked).is_ok());
    assert!(parse_versioned_runtime_doctor_result(&doctor_v1_blocked).is_ok());

    // Mutate reasonCodes to break invariant -> RuntimeDoctorError::InvariantInvalid
    let mut bad_inv = doctor_v1_blocked.clone();
    bad_inv["reasonCodes"] = json!([]);
    assert_eq!(
        parse_runtime_doctor_result(&bad_inv).unwrap_err(),
        RuntimeDoctorError::InvariantInvalid
    );

    let doctor_v2_blocked = json!({
        "schemaVersion": "2.0.0",
        "status": "BLOCKED",
        "executionMode": "UNSANDBOXED_TRUSTED_LOCAL",
        "repositoryRoot": "/repo",
        "adapter": null,
        "nodeVersion": null,
        "bunVersion": null,
        "checks": [
            {
                "id": "authorization",
                "status": "BLOCKED",
                "reasonCode": "RUNTIME_BUN_PREFLIGHT_FAILED",
                "summary": "Blocked",
                "nextAction": "Fix Bun"
            },
            {
                "id": "repository-campaign",
                "status": "LIMITATION",
                "reasonCode": "RUNTIME_REPOSITORY_TESTS_NOT_EXECUTED",
                "summary": "No repo tests run",
                "nextAction": "Run verify"
            }
        ],
        "reasonCodes": ["RUNTIME_BUN_PREFLIGHT_FAILED"],
        "limitations": [
            "Runtime doctor uses controlled synthetic Bun callback probes and does not run repository tests or prove campaign evidence."
        ]
    });
    assert!(parse_runtime_doctor_result_v2(&doctor_v2_blocked).is_ok());
}

#[test]
fn canonical_json_utf16_key_order_and_js_number_formatting() {
    // Astral U+1F600 encodes as UTF-16 surrogates 0xD83D 0xDE00, which sort BEFORE U+E000!
    let obj = json!({
        "\u{E000}": 1,
        "\u{1F600}": 2
    });
    let canonical = canonicalize_value(&obj).unwrap();
    assert_eq!(canonical, "{\"😀\":2,\"\u{E000}\":1}");

    // JS number formatting: -0.0 -> "0", 1.0 -> "1", 1e21 -> "1e+21"
    assert_eq!(canonicalize_value(&json!(-0.0)).unwrap(), "0");
    assert_eq!(canonicalize_value(&json!(1.0)).unwrap(), "1");
    assert_eq!(canonicalize_value(&json!(1e21)).unwrap(), "1e+21");
}

#[test]
fn cli_formatted_schemas_are_valid_compact_json_with_trailing_newline() {
    for name in [
        "verification-request",
        "verification-request-v7",
        "evidence-manifest",
        "evidence-manifest-v7",
        "repository-init-config-v5",
        "repository-init-lock-v5",
        "repository-init-result-v5",
        "qualification-plan",
        "repository-audit-v2",
        "replay-result",
    ] {
        let val = schema_by_cli_name(name).unwrap().unwrap();
        let actual = format_schema_compact(&val).unwrap();
        assert!(
            actual.ends_with('\n'),
            "missing trailing newline for `{name}`"
        );
        let reparsed: Value = serde_json::from_str(&actual).unwrap();
        assert_eq!(
            reparsed, val,
            "compact schema roundtrip mismatch for `{name}`"
        );
    }
}

fn valid_v7_request(adapter: Value) -> Value {
    json!({
        "schemaVersion": "7.0.0",
        "repository": {
            "root": ".",
            "exclude": [".git", "node_modules"],
            "includeDependencies": false,
            "git": "excluded",
            "snapshot": "repository",
            "include": []
        },
        "adapter": adapter,
        "isolation": {
            "kind": "trusted-local",
            "acknowledgedUnsafeExecution": true,
            "environmentAllowlist": ["PATH"]
        },
        "candidateRoots": ["tests/candidates"],
        "budgets": {
            "maximumCandidates": 4,
            "maximumWorlds": 4,
            "maximumExecutions": 32,
            "maximumRepositoryFiles": 10000,
            "maximumRepositoryBytes": 100000000,
            "maximumWorldOverlayBytes": 1000000,
            "maximumCandidateBytes": 16384,
            "maximumTotalCandidateBytes": 65536,
            "timeoutMsPerExecution": 5000,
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
            { "id": "reference", "kind": "REFERENCE", "required": true, "weight": 0, "provenance": "git:abc", "files": [] },
            { "id": "target", "kind": "TARGET", "required": true, "weight": 1, "provenance": "issue:123", "files": [{ "path": "src/value.js", "content": "export const value = 0;\n" }] },
            { "id": "neutral", "kind": "NEUTRAL", "required": true, "weight": 0, "provenance": "equivalence-review:1", "files": [] }
        ],
        "candidates": [
            { "id": "candidate", "files": [{ "path": "tests/candidates/value.test.js", "content": "// candidate\n" }] }
        ]
    })
}

fn valid_v7_manifest(adapter_kind: &str, adapter_config: Value) -> Value {
    let digest = |c: &str| format!("sha256:{}", c.repeat(64));
    json!({
        "schemaVersion": "7.0.0",
        "repositoryDigest": digest("a"),
        "evidenceContext": {
            "engine": { "name": "assertledger", "version": "3.19.0" },
            "adapter": {
                "name": adapter_kind,
                "version": "1.0.0",
                "configuration": adapter_config
            },
            "execution": {
                "isolation": "UNSANDBOXED",
                "environmentAllowlist": ["PATH"],
                "budgets": { "maximumExecutions": 8 },
                "candidateRoots": ["tests/candidates"],
                "backend": { "kind": "trusted-local", "level": "UNSANDBOXED" }
            },
            "worlds": [
                { "id": "reference", "provenance": "git:abc", "digest": digest("b") },
                { "id": "target", "provenance": "issue:123", "digest": digest("c") },
                { "id": "neutral", "provenance": "review:1", "digest": digest("d") }
            ],
            "repository": {
                "includeDependencies": false,
                "omittedLinks": [],
                "git": null,
                "snapshot": "repository",
                "include": [],
                "preservedLinkCount": 0,
                "unboundedClosureEdges": []
            }
        },
        "policy": {
            "policyVersion": "1.0.0",
            "requiredAttempts": 1,
            "minimumTargetWeightPermille": 1000,
            "maximumSelectedCandidates": 1,
            "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
        },
        "worlds": [
            { "id": "reference", "kind": "REFERENCE", "required": true, "weight": 0 },
            { "id": "target", "kind": "TARGET", "required": true, "weight": 1 },
            { "id": "neutral", "kind": "NEUTRAL", "required": true, "weight": 0 }
        ],
        "candidates": [
            {
                "id": "candidate",
                "digest": digest("e"),
                "sizeBytes": 123,
                "status": "ELIGIBLE",
                "killedTargetIds": ["target"],
                "targetWeightKilled": 1,
                "gates": [{ "name": "TARGET_STRENGTH", "status": "PASSED", "evidenceRunIds": ["candidate:target:1"], "reasonCodes": [] }],
                "reasonCodes": ["POLICY_SATISFIED"]
            }
        ],
        "observations": [
            {
                "runId": "candidate:target:1",
                "candidateId": "candidate",
                "worldId": "target",
                "attempt": 1,
                "outcome": "ASSERTION_FAILURE",
                "testsDiscovered": 1,
                "candidateTestsDiscovered": 1,
                "attributed": true,
                "durationMs": 12,
                "exitCode": 1,
                "stdoutDigest": digest("f"),
                "stderrDigest": digest("0")
            }
        ],
        "decision": { "status": "VERIFIED", "selectedCandidateIds": ["candidate"], "reasonCodes": ["POLICY_SATISFIED"] },
        "decisionDigest": digest("1"),
        "artifactDigest": digest("2"),
        "adapter": { "kind": adapter_kind },
        "isolation": { "kind": "trusted-local", "level": "UNSANDBOXED", "acknowledgedUnsafeExecution": true },
        "limitations": ["UNSANDBOXED trusted-local execution."]
    })
}

#[test]
fn v7_jest_and_pytest_requests_and_manifests_parse_cleanly() {
    use assertledger_contracts::types::{
        AdapterV7, FinalAdapterSummary, JestAdapter, PytestAdapter, VersionedEvidenceManifest,
        VersionedVerificationRequest,
    };

    // 1. Valid jest request (with and without config)
    let jest_req = valid_v7_request(json!({
        "kind": "jest",
        "executable": "node",
        "baseTestFiles": ["tests/base.test.js"],
        "config": "config/jest.config.cjs"
    }));
    let parsed_jest = parse_verification_request_v7(&jest_req).unwrap();
    assert_eq!(
        parsed_jest.adapter,
        AdapterV7::Jest(JestAdapter {
            kind: "jest".to_string(),
            executable: "node".to_string(),
            base_test_files: vec!["tests/base.test.js".to_string()],
            config: Some("config/jest.config.cjs".to_string()),
        })
    );
    assert!(matches!(
        parse_versioned_verification_request(&jest_req).unwrap(),
        VersionedVerificationRequest::V7(_)
    ));
    let jest_raw = serde_json::to_string(&jest_req).unwrap();
    assert_eq!(
        parse_verification_request_v7_str(&jest_raw).unwrap(),
        parsed_jest
    );

    let jest_no_cfg = valid_v7_request(json!({
        "kind": "jest",
        "executable": "node",
        "baseTestFiles": ["tests/base.test.ts"]
    }));
    assert!(parse_verification_request_v7(&jest_no_cfg).is_ok());

    // 2. Valid pytest request (with and without safe extraArgs)
    let pytest_req = valid_v7_request(json!({
        "kind": "pytest",
        "executable": "python3",
        "baseTestFiles": ["tests/test_base.py"],
        "extraArgs": ["-v", "-m", "not slow", "-W", "ignore::DeprecationWarning", "--strict-markers"]
    }));
    let parsed_pytest = parse_verification_request_v7(&pytest_req).unwrap();
    assert_eq!(
        parsed_pytest.adapter,
        AdapterV7::Pytest(PytestAdapter {
            kind: "pytest".to_string(),
            executable: "python3".to_string(),
            base_test_files: vec!["tests/test_base.py".to_string()],
            extra_args: Some(vec![
                "-v".to_string(),
                "-m".to_string(),
                "not slow".to_string(),
                "-W".to_string(),
                "ignore::DeprecationWarning".to_string(),
                "--strict-markers".to_string(),
            ]),
        })
    );
    let pytest_raw = serde_json::to_string(&pytest_req).unwrap();
    assert_eq!(
        parse_verification_request_v7_str(&pytest_raw).unwrap(),
        parsed_pytest
    );

    let pytest_no_args = valid_v7_request(json!({
        "kind": "pytest",
        "executable": "python",
        "baseTestFiles": ["tests/calc_test.py"]
    }));
    assert!(parse_verification_request_v7(&pytest_no_args).is_ok());

    // 3. Valid v7 manifests for jest and pytest
    let jest_manifest = valid_v7_manifest(
        "jest",
        json!({ "kind": "jest", "requestedExecutable": "node", "baseTestFiles": ["tests/base.test.js"] }),
    );
    let parsed_jm = parse_evidence_manifest_v7(&jest_manifest).unwrap();
    assert_eq!(parsed_jm.adapter, FinalAdapterSummary::Jest);
    assert!(matches!(
        parse_versioned_evidence_manifest(&jest_manifest).unwrap(),
        VersionedEvidenceManifest::V7(_)
    ));
    let jm_raw = serde_json::to_string(&jest_manifest).unwrap();
    assert_eq!(parse_evidence_manifest_v7_str(&jm_raw).unwrap(), parsed_jm);

    let pytest_manifest = valid_v7_manifest(
        "pytest",
        json!({ "kind": "pytest", "requestedExecutable": "python3", "baseTestFiles": ["tests/test_base.py"] }),
    );
    let parsed_pm = parse_evidence_manifest_v7(&pytest_manifest).unwrap();
    assert_eq!(parsed_pm.adapter, FinalAdapterSummary::Pytest);
    let pm_raw = serde_json::to_string(&pytest_manifest).unwrap();
    assert_eq!(parse_evidence_manifest_v7_str(&pm_raw).unwrap(), parsed_pm);

    // 4. Cross-version fail-closed: v6 MUST reject jest and pytest
    let mut v6_jest = jest_req.clone();
    v6_jest["schemaVersion"] = json!("6.0.0");
    assert_eq!(
        parse_verification_request_v6(&v6_jest).unwrap_err().code,
        "REQUEST_SCHEMA_INVALID"
    );

    let mut v6_pytest = pytest_req.clone();
    v6_pytest["schemaVersion"] = json!("6.0.0");
    assert_eq!(
        parse_verification_request_v6(&v6_pytest).unwrap_err().code,
        "REQUEST_SCHEMA_INVALID"
    );

    let mut v6_jest_manifest = jest_manifest.clone();
    v6_jest_manifest["schemaVersion"] = json!("6.0.0");
    assert_eq!(
        parse_evidence_manifest_v6(&v6_jest_manifest)
            .unwrap_err()
            .code,
        "EVIDENCE_MANIFEST_INVALID"
    );

    let mut v6_pytest_manifest = pytest_manifest.clone();
    v6_pytest_manifest["schemaVersion"] = json!("6.0.0");
    assert_eq!(
        parse_evidence_manifest_v6(&v6_pytest_manifest)
            .unwrap_err()
            .code,
        "EVIDENCE_MANIFEST_INVALID"
    );
}

#[test]
fn v7_fail_closed_invalid_fields_duplicate_keys_flag_injection_and_path_traversal() {
    assert!(
        assert_known_diagnostic_codes(&[
            "UNSAFE_PYTEST_ARGUMENT",
            "UNSAFE_JEST_CONFIG_PATH",
            "UNSAFE_ADAPTER_TEST_PATH",
            "DUPLICATE_BASE_TEST_FILE",
        ])
        .is_ok()
    );

    // 1. Invalid adapter fields (schema-level)
    let invalid_adapters = [
        // Missing baseTestFiles
        json!({ "kind": "jest", "executable": "node" }),
        // Empty baseTestFiles
        json!({ "kind": "jest", "executable": "node", "baseTestFiles": [] }),
        // Empty executable
        json!({ "kind": "pytest", "executable": "", "baseTestFiles": ["tests/test_a.py"] }),
        // Null optional config
        json!({ "kind": "jest", "executable": "node", "baseTestFiles": ["tests/a.test.js"], "config": null }),
        // Empty config
        json!({ "kind": "jest", "executable": "node", "baseTestFiles": ["tests/a.test.js"], "config": "" }),
        // Oversized config (>512 code points)
        json!({ "kind": "jest", "executable": "node", "baseTestFiles": ["tests/a.test.js"], "config": "a".repeat(513) }),
        // Cross-adapter unknown property (extraArgs on jest, config on pytest)
        json!({ "kind": "jest", "executable": "node", "baseTestFiles": ["tests/a.test.js"], "extraArgs": ["-v"] }),
        json!({ "kind": "pytest", "executable": "python3", "baseTestFiles": ["tests/test_a.py"], "config": "pyproject.toml" }),
        // Null optional extraArgs
        json!({ "kind": "pytest", "executable": "python3", "baseTestFiles": ["tests/test_a.py"], "extraArgs": null }),
        // >32 extraArgs
        json!({ "kind": "pytest", "executable": "python3", "baseTestFiles": ["tests/test_a.py"], "extraArgs": vec!["-v"; 33] }),
        // >256 char extraArgs element
        json!({ "kind": "pytest", "executable": "python3", "baseTestFiles": ["tests/test_a.py"], "extraArgs": ["a".repeat(257)] }),
        // Empty extraArgs element
        json!({ "kind": "pytest", "executable": "python3", "baseTestFiles": ["tests/test_a.py"], "extraArgs": [""] }),
        // >1000 baseTestFiles
        json!({ "kind": "jest", "executable": "node", "baseTestFiles": (0..1001).map(|i| format!("tests/t{i}.test.js")).collect::<Vec<_>>() }),
        // Unknown extra key
        json!({ "kind": "jest", "executable": "node", "baseTestFiles": ["tests/a.test.js"], "shell": true }),
    ];
    for adapter in invalid_adapters {
        let req = valid_v7_request(adapter.clone());
        assert_eq!(
            parse_verification_request_v7(&req).unwrap_err().code,
            "REQUEST_SCHEMA_INVALID",
            "expected REQUEST_SCHEMA_INVALID for {adapter}"
        );
    }

    // 2. Duplicate JSON keys fail closed on raw string parsing
    let base_req = valid_v7_request(json!({
        "kind": "jest",
        "executable": "node",
        "baseTestFiles": ["tests/base.test.js"]
    }));
    let raw_ok = serde_json::to_string(&base_req).unwrap();
    let dup_top = raw_ok.replacen(
        "\"schemaVersion\":\"7.0.0\"",
        "\"schemaVersion\":\"7.0.0\",\"schemaVersion\":\"7.0.0\"",
        1,
    );
    assert_eq!(
        parse_verification_request_v7_str(&dup_top)
            .unwrap_err()
            .code,
        "REQUEST_SCHEMA_INVALID"
    );
    let dup_nested = raw_ok.replacen(
        "\"kind\":\"jest\"",
        "\"kind\":\"pytest\",\"kind\":\"jest\"",
        1,
    );
    assert_eq!(
        parse_verification_request_v7_str(&dup_nested)
            .unwrap_err()
            .code,
        "REQUEST_SCHEMA_INVALID"
    );

    let base_manifest = valid_v7_manifest(
        "pytest",
        json!({ "kind": "pytest", "requestedExecutable": "python3", "baseTestFiles": ["tests/test_a.py"] }),
    );
    let manifest_raw = serde_json::to_string(&base_manifest).unwrap();
    let dup_manifest = manifest_raw.replacen(
        "\"kind\":\"pytest\"",
        "\"kind\":\"node-test\",\"kind\":\"pytest\"",
        1,
    );
    assert_eq!(
        parse_evidence_manifest_v7_str(&dup_manifest)
            .unwrap_err()
            .code,
        "EVIDENCE_MANIFEST_INVALID"
    );

    // 3. Duplicate baseTestFiles (exact and case-insensitive portable collision)
    for dup_files in [
        json!(["tests/base.test.js", "tests/base.test.js"]),
        json!(["tests/Base.test.js", "tests/base.test.js"]),
    ] {
        let req = valid_v7_request(json!({
            "kind": "jest",
            "executable": "node",
            "baseTestFiles": dup_files
        }));
        assert_eq!(
            parse_verification_request_v7(&req).unwrap_err().code,
            "DUPLICATE_BASE_TEST_FILE"
        );
    }

    // 4. Flag-injecting pytest extraArgs fail closed
    for bad_args in [
        vec!["-p", "evil_plugin"],
        vec!["-pno:_assertledger_pytest_plugin"],
        vec!["-p=evil"],
        vec!["-vp"],
        vec!["-o", "addopts=-p no:assertledger"],
        vec!["-oaddopts="],
        vec!["-qo"],
        vec!["--override-ini", "addopts="],
        vec!["--override-ini=addopts=-v"],
        vec!["--OVERRIDE-INI=addopts="],
        vec!["-c", "evil.ini"],
        vec!["-cevil.ini"],
        vec!["-vc"],
        vec!["--rootdir", "/tmp"],
        vec!["--rootdir=/tmp"],
        vec!["--confcutdir", ".."],
        vec!["--confcutdir=.."],
        vec!["--import-mode", "importlib"],
        vec!["--import-mode=importlib"],
        vec!["--basetemp=/tmp/evil"],
        vec!["--pythonpath=."],
        vec!["--noconftest"],
        vec!["--assert=plain"],
        vec!["--tb=no"],
        vec!["--collect-only"],
        vec!["--pdb"],
        vec!["--"],
        vec!["-"],
        vec!["@injected_args.txt"],
        vec!["-v\n-p"],
        vec!["-v\0"],
        vec!["   "],
    ] {
        let req = valid_v7_request(json!({
            "kind": "pytest",
            "executable": "python3",
            "baseTestFiles": ["tests/test_base.py"],
            "extraArgs": bad_args
        }));
        assert_eq!(
            parse_verification_request_v7(&req).unwrap_err().code,
            "UNSAFE_PYTEST_ARGUMENT",
            "expected UNSAFE_PYTEST_ARGUMENT for {bad_args:?}"
        );
    }

    // 5. Path-traversal and flag-like jest.config and baseTestFiles fail closed
    for bad_path in [
        "../jest.config.js",
        "config/../../secret.js",
        "/etc/passwd",
        "C:\\evil\\jest.config.js",
        "config\\jest.config.js",
        "./jest.config.js",
        "--config=evil.js",
        "-c",
        "config/CON.js",
        "config/a.js\0b",
    ] {
        let req_cfg = valid_v7_request(json!({
            "kind": "jest",
            "executable": "node",
            "baseTestFiles": ["tests/base.test.js"],
            "config": bad_path
        }));
        assert_eq!(
            parse_verification_request_v7(&req_cfg).unwrap_err().code,
            "UNSAFE_JEST_CONFIG_PATH",
            "expected UNSAFE_JEST_CONFIG_PATH for {bad_path:?}"
        );

        let req_jest_test = valid_v7_request(json!({
            "kind": "jest",
            "executable": "node",
            "baseTestFiles": [bad_path]
        }));
        assert_eq!(
            parse_verification_request_v7(&req_jest_test)
                .unwrap_err()
                .code,
            "UNSAFE_ADAPTER_TEST_PATH",
            "expected UNSAFE_ADAPTER_TEST_PATH for jest baseTestFiles {bad_path:?}"
        );

        let req_pytest_test = valid_v7_request(json!({
            "kind": "pytest",
            "executable": "python3",
            "baseTestFiles": [bad_path]
        }));
        assert_eq!(
            parse_verification_request_v7(&req_pytest_test)
                .unwrap_err()
                .code,
            "UNSAFE_ADAPTER_TEST_PATH",
            "expected UNSAFE_ADAPTER_TEST_PATH for pytest baseTestFiles {bad_path:?}"
        );
    }
}

#[test]
fn repository_init_v5_supports_jest_and_pytest_and_preserves_v4_rejection() {
    use assertledger_contracts::types::{
        RepositoryInitDetections, RepositoryInitDetector, RepositoryInitEvidence,
        RepositoryInitLock, StructuredCommand, VersionedRepositoryInitConfig,
        VersionedRepositoryInitResult,
    };

    let digest = |c: &str| format!("sha256:{}", c.repeat(64));

    for (pm, fw, cmd_exec, cmd_args, adapter_kind, adapter_json, manifest_file, test_file) in [
        (
            "npm",
            "jest",
            "jest",
            vec!["--runInBand"],
            "jest",
            json!({
                "kind": "jest",
                "executable": "jest",
                "baseTestFiles": ["tests/app.test.jsx"],
                "config": "jest.config.cjs"
            }),
            "package.json",
            "tests/app.test.jsx",
        ),
        (
            "uv",
            "pytest",
            "pytest",
            vec!["-q"],
            "pytest",
            json!({
                "kind": "pytest",
                "executable": "pytest",
                "baseTestFiles": ["tests/calc_test.py"],
                "extraArgs": ["-v"]
            }),
            "pyproject.toml",
            "tests/calc_test.py",
        ),
    ] {
        let config_json = json!({
            "schemaVersion": "5.0.0",
            "repository": { "root": ".", "exclude": [".git", "node_modules"] },
            "packageManager": pm,
            "framework": fw,
            "testCommand": { "executable": cmd_exec, "arguments": cmd_args },
            "adapter": adapter_json,
            "candidateRoots": ["tests/candidates"]
        });
        let parsed_cfg = parse_repository_init_config_v5(&config_json).unwrap();
        assert!(matches!(
            parse_versioned_repository_init_config(&config_json).unwrap(),
            VersionedRepositoryInitConfig::V5(_)
        ));
        let cfg_digest = repository_init_config_v5_digest(&parsed_cfg).unwrap();
        let cfg_content = format!("{}\n", canonicalize_value(&config_json).unwrap());

        let detections = RepositoryInitDetections {
            package_manager: Some(pm.to_string()),
            framework: Some(fw.to_string()),
            test_command: Some(StructuredCommand {
                executable: cmd_exec.to_string(),
                arguments: cmd_args.iter().map(|s| (*s).to_string()).collect(),
            }),
            ci_providers: vec!["github-actions".to_string()],
            adapter_recommendation: adapter_kind.to_string(),
            reason_codes: vec![],
        };
        let mut evidence = vec![
            RepositoryInitEvidence {
                path: manifest_file.to_string(),
                digest: digest("a"),
                kind: "PACKAGE_MANIFEST".to_string(),
            },
            RepositoryInitEvidence {
                path: test_file.to_string(),
                digest: digest("b"),
                kind: "TEST_SOURCE".to_string(),
            },
        ];
        evidence.sort_by(|l, r| l.path.cmp(&r.path));

        let mut lock = RepositoryInitLock {
            schema_version: "5.0.0".to_string(),
            config_digest: cfg_digest,
            detector: RepositoryInitDetector {
                name: "assertledger-init".to_string(),
                version: "5.0.0".to_string(),
            },
            evidence,
            detections: detections.clone(),
            lock_digest: digest("0"),
        };
        lock.lock_digest = repository_init_lock_digest(&lock).unwrap();
        let lock_val = serde_json::to_value(&lock).unwrap();
        assert!(parse_repository_init_lock_v5(&lock_val).is_ok());
        assert!(parse_versioned_repository_init_lock(&lock_val).is_ok());
        let lock_content = format!("{}\n", canonicalize_value(&lock_val).unwrap());

        let result_val = json!({
            "schemaVersion": "5.0.0",
            "status": "CREATED",
            "reasonCodes": [],
            "detections": detections,
            "actions": [
                { "kind": "CREATE", "path": "assertledger.config.json" },
                { "kind": "CREATE", "path": "assertledger.lock.json" }
            ],
            "files": [
                {
                    "path": "assertledger.config.json",
                    "digest": sha256_bytes(cfg_content.as_bytes()),
                    "content": cfg_content
                },
                {
                    "path": "assertledger.lock.json",
                    "digest": sha256_bytes(lock_content.as_bytes()),
                    "content": lock_content
                }
            ],
            "requiredOperatorInputs": ["worlds", "candidates"],
            "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }]
        });
        assert!(parse_repository_init_result_v5(&result_val).is_ok());
        assert!(matches!(
            parse_versioned_repository_init_result(&result_val).unwrap(),
            VersionedRepositoryInitResult::V5(_)
        ));

        // v4 MUST reject jest and pytest init configs/locks/results
        let mut cfg_v4 = config_json.clone();
        cfg_v4["schemaVersion"] = json!("4.0.0");
        assert_eq!(
            parse_repository_init_config_v4(&cfg_v4).unwrap_err().code,
            "REPOSITORY_INIT_CONFIG_INVALID"
        );
    }
}

#[test]
fn adapter_v7_serde_roundtrip_dispatches_on_kind_for_all_variants() {
    use assertledger_contracts::types::{
        AdapterV7, JestAdapter, PytestAdapter, RepositoryInitConfigV5, VerificationRequestV7,
    };

    let jest_req_val = valid_v7_request(json!({
        "kind": "jest",
        "executable": "node",
        "baseTestFiles": ["tests/base.test.js"],
        "config": "config/jest.config.cjs"
    }));
    let jest_req: VerificationRequestV7 = serde_json::from_value(jest_req_val.clone()).unwrap();
    assert_eq!(jest_req.adapter.kind(), "jest");
    assert_eq!(
        jest_req.adapter,
        AdapterV7::Jest(JestAdapter {
            kind: "jest".to_string(),
            executable: "node".to_string(),
            base_test_files: vec!["tests/base.test.js".to_string()],
            config: Some("config/jest.config.cjs".to_string()),
        })
    );
    let jest_roundtrip = serde_json::to_value(&jest_req).unwrap();
    assert_eq!(jest_roundtrip["adapter"], jest_req_val["adapter"]);

    let pytest_req_val = valid_v7_request(json!({
        "kind": "pytest",
        "executable": "python3",
        "baseTestFiles": ["tests/test_base.py"],
        "extraArgs": ["-v", "-m", "not slow"]
    }));
    let pytest_req: VerificationRequestV7 = serde_json::from_value(pytest_req_val.clone()).unwrap();
    assert_eq!(pytest_req.adapter.kind(), "pytest");
    assert_eq!(
        pytest_req.adapter,
        AdapterV7::Pytest(PytestAdapter {
            kind: "pytest".to_string(),
            executable: "python3".to_string(),
            base_test_files: vec!["tests/test_base.py".to_string()],
            extra_args: Some(vec![
                "-v".to_string(),
                "-m".to_string(),
                "not slow".to_string(),
            ]),
        })
    );
    let pytest_roundtrip = serde_json::to_value(&pytest_req).unwrap();
    assert_eq!(pytest_roundtrip["adapter"], pytest_req_val["adapter"]);

    let init_cfg_val = json!({
        "schemaVersion": "5.0.0",
        "repository": { "root": ".", "exclude": [".git"] },
        "packageManager": "uv",
        "framework": "pytest",
        "testCommand": { "executable": "pytest", "arguments": ["-q"] },
        "adapter": {
            "kind": "pytest",
            "executable": "pytest",
            "baseTestFiles": ["tests/calc_test.py"],
            "extraArgs": ["-v"]
        },
        "candidateRoots": ["tests/candidates"]
    });
    let init_cfg: RepositoryInitConfigV5 = serde_json::from_value(init_cfg_val.clone()).unwrap();
    assert_eq!(init_cfg.adapter.kind(), "pytest");
    assert_eq!(
        serde_json::to_value(&init_cfg).unwrap()["adapter"],
        init_cfg_val["adapter"]
    );

    let vitest_val = json!({
        "kind": "vitest",
        "executable": "vitest",
        "baseTestFiles": ["tests/a.test.ts"],
        "config": "vitest.config.ts"
    });
    let vitest: AdapterV7 = serde_json::from_value(vitest_val.clone()).unwrap();
    assert_eq!(vitest.kind(), "vitest");
    assert_eq!(serde_json::to_value(&vitest).unwrap(), vitest_val);

    let bun_val = json!({
        "kind": "bun-test",
        "executable": "bun",
        "baseTestFiles": ["tests/a.test.ts"]
    });
    let bun: AdapterV7 = serde_json::from_value(bun_val).unwrap();
    assert_eq!(bun.kind(), "bun-test");

    let unknown = json!({
        "kind": "unknown-runner",
        "executable": "x",
        "baseTestFiles": ["tests/a.test.js"]
    });
    assert!(serde_json::from_value::<AdapterV7>(unknown).is_err());
}
