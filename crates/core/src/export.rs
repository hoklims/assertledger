//! Evidence provider manifest and evidence export creation / replay (`src/core/index.ts:1567-2104`).

use crate::canonical::{canonicalize, compare_ordinal, sha256_canonical};
use crate::contracts::parsers::agentic::{
    parse_evidence_export, parse_evidence_export_request, parse_evidence_provider_manifest,
};
use crate::error::EvidenceValidationError;
use crate::evidence::{
    as_plain_object, is_complete_attempts, is_sha256_digest, replay_evidence_manifest,
};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};

const EVIDENCE_EXPORT_COST_ASSUMPTIONS: [&str; 2] = [
    "One candidate-free control run per world and attempt precedes the candidate runs.",
    "Each run is one process execution bounded by the campaign timeout.",
];

/// Port of `createEvidenceProviderManifest(identity)` (`src/core/index.ts:1578`).
pub fn create_evidence_provider_manifest(
    identity: &Value,
) -> Result<Value, EvidenceValidationError> {
    let version = identity.get("version").cloned().unwrap_or(Value::Null);
    let source_revision = identity
        .get("sourceRevision")
        .cloned()
        .unwrap_or(Value::Null);
    let adapters = identity.get("adapters").cloned().unwrap_or(Value::Null);

    let mut assumptions: Vec<Value> = EVIDENCE_EXPORT_COST_ASSUMPTIONS
        .iter()
        .map(|s| Value::String((*s).to_string()))
        .collect();
    assumptions.push(Value::String(
        "Wall time is observed per recorded run and is never estimated.".to_string(),
    ));

    let base = json!({
        "schemaVersion": "1.0.0",
        "provider": {
            "name": "assertledger",
            "version": version,
            "sourceRevision": source_revision,
        },
        "scope": "Qualification of regression tests recorded in AssertLedger evidence manifest v1: candidate-free controls, reference, target, and neutral worlds, repeated attempts, deterministic gates, and replayable digests.",
        "formats": {
            "accepts": [
                {
                    "schemaId": "https://testforge.dev/schemas/evidence-export-request.v1.json",
                    "schemaVersion": "1.0.0",
                },
                {
                    "schemaId": "https://testforge.dev/schemas/evidence-manifest.v1.json",
                    "schemaVersion": "1.0.0",
                },
            ],
            "emits": [
                {
                    "schemaId": "https://testforge.dev/schemas/evidence-export.v1.json",
                    "schemaVersion": "1.0.0",
                },
                {
                    "schemaId": "https://testforge.dev/schemas/evidence-export-replay-result.v1.json",
                    "schemaVersion": "1.0.0",
                },
            ],
        },
        "capabilities": [
            {
                "id": "CONTROL_WITHOUT_CANDIDATE",
                "status": "SUPPORTED",
                "modality": "TEST_OBSERVED",
                "description": "Every world runs without a candidate first; controls must pass without candidate attribution.",
            },
            {
                "id": "REFERENCE_PASS",
                "status": "SUPPORTED",
                "modality": "TEST_OBSERVED",
                "description": "Candidates must pass every reference world.",
            },
            {
                "id": "REGRESSION_DETECTION",
                "status": "SUPPORTED",
                "modality": "TEST_OBSERVED",
                "description": "Only an attributed ASSERTION_FAILURE on a target world is detection; compilation, collection, crash, timeout, infrastructure, and no-test outcomes never are.",
            },
            {
                "id": "NEUTRAL_PASS",
                "status": "SUPPORTED",
                "modality": "TEST_OBSERVED",
                "description": "Candidates must pass every neutral world.",
            },
            {
                "id": "STABILITY_REPETITION",
                "status": "SUPPORTED",
                "modality": "TEST_OBSERVED",
                "description": "Normalized outcomes must agree across the recorded attempts.",
            },
            {
                "id": "GIT_REVISION_PROVENANCE",
                "status": "SUPPORTED_WHEN_RECORDED",
                "modality": "RECORDED_METADATA",
                "description": "Git commits and trees are exported only when committed Git regression qualification recorded them.",
            },
            {
                "id": "EXECUTION_FRESHNESS",
                "status": "UNSUPPORTED",
                "modality": "NONE",
                "description": "Evidence manifest v1 does not record whether observations were freshly executed or reused.",
            },
            {
                "id": "PRODUCER_AUTHENTICATION",
                "status": "UNSUPPORTED",
                "modality": "NONE",
                "description": "Exports are unsigned; digests check integrity, not producer identity.",
            },
            {
                "id": "SANDBOXED_EXECUTION",
                "status": "UNSUPPORTED",
                "modality": "NONE",
                "description": "trusted-local execution is explicitly UNSANDBOXED.",
            },
        ],
        "adapters": adapters,
        "cost": {
            "unit": "PROCESS_EXECUTIONS",
            "estimate": "(candidates + 1) * worlds * requiredAttempts",
            "assumptions": assumptions,
        },
        "limits": [
            "An announced capability does not prove that a control ran; only the recorded observations of an exported manifest do.",
            "Exports cover only the recorded worlds, candidates, and attempts and do not generalize to unexecuted states.",
            "Evidence is unauthenticated and trusted-local execution is unsandboxed.",
            "Consumers decide whether to admit, degrade, or ignore evidence; that decision never changes AssertLedger results.",
        ],
    });

    let digest = sha256_canonical(&base).map_err(EvidenceValidationError::new)?;
    let mut full = match base {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    full.insert("manifestDigest".into(), Value::String(digest));
    Ok(parse_evidence_provider_manifest(&Value::Object(full))?)
}

fn is_lower_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn recorded_git_revision(provenance: &str) -> Value {
    let Ok(parsed) = serde_json::from_str::<Value>(provenance) else {
        return Value::Null;
    };
    let Some(obj) = as_plain_object(&parsed) else {
        return Value::Null;
    };
    if canonicalize(&parsed).ok().as_deref() != Some(provenance) {
        return Value::Null;
    }
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_by(|a, b| compare_ordinal(a, b));
    if keys
        != [
            "commit",
            "format",
            "objectFormat",
            "projection",
            "reason",
            "role",
            "tree",
        ]
    {
        return Value::Null;
    }
    let object_format = obj.get("objectFormat").and_then(Value::as_str);
    let expected_len = match object_format {
        Some("sha1") => 40,
        Some("sha256") => 64,
        _ => return Value::Null,
    };
    let format = obj.get("format").and_then(Value::as_str);
    let role = obj.get("role").and_then(Value::as_str);
    let commit = obj.get("commit").and_then(Value::as_str);
    let tree = obj.get("tree").and_then(Value::as_str);
    let projection = obj.get("projection").and_then(Value::as_str);
    let reason = obj.get("reason").and_then(Value::as_str);

    if format != Some("assertledger-git-regression/1")
        || !matches!(role, Some("reference" | "target" | "neutral"))
        || !commit.is_some_and(|c| is_lower_hex_len(c, expected_len))
        || !tree.is_some_and(|t| is_lower_hex_len(t, expected_len))
        || projection.is_none()
        || reason.is_none()
    {
        return Value::Null;
    }
    json!({
        "role": role.unwrap_or_default(),
        "commit": commit.unwrap_or_default(),
        "tree": tree.unwrap_or_default(),
        "objectFormat": object_format.unwrap_or_default(),
    })
}

fn bounded_text_utf16(value: Option<&Value>) -> Option<&str> {
    let s = value?.as_str()?;
    let len = s.encode_utf16().count();
    if len > 0 && len <= 128 { Some(s) } else { None }
}

fn recorded_framework(manifest: &Value) -> Value {
    let adapter_kind = manifest
        .get("adapter")
        .and_then(|a| a.get("kind"))
        .and_then(Value::as_str);
    let configuration = manifest
        .get("evidenceContext")
        .and_then(|ec| ec.get("adapter"))
        .and_then(|a| a.get("configuration"));
    if adapter_kind != Some("node-test") {
        return json!({ "status": "UNKNOWN" });
    }
    let Some(cfg_obj) = configuration.and_then(as_plain_object) else {
        return json!({ "status": "UNKNOWN" });
    };
    if cfg_obj.get("kind").and_then(Value::as_str) != Some("node-test") {
        return json!({ "status": "UNKNOWN" });
    }
    let Some(profile) = cfg_obj.get("profile").and_then(as_plain_object) else {
        return json!({ "status": "UNKNOWN" });
    };
    let Some(profile_id) = bounded_text_utf16(profile.get("profileId")) else {
        return json!({ "status": "UNKNOWN" });
    };
    let Some(profile_version) = bounded_text_utf16(profile.get("profileVersion")) else {
        return json!({ "status": "UNKNOWN" });
    };
    let Some(official) = profile.get("official").and_then(Value::as_bool) else {
        return json!({ "status": "UNKNOWN" });
    };
    let node_version = bounded_text_utf16(cfg_obj.get("nodeVersion"))
        .map(|s| Value::String(s.to_string()))
        .unwrap_or(Value::Null);
    let executable_digest = cfg_obj
        .get("executableDigest")
        .and_then(Value::as_str)
        .filter(|s| is_sha256_digest(s))
        .map(|s| Value::String(s.to_string()))
        .unwrap_or(Value::Null);
    json!({
        "status": "RECORDED",
        "profileId": profile_id,
        "profileVersion": profile_version,
        "official": official,
        "nodeVersion": node_version,
        "executableDigest": executable_digest,
    })
}

fn exported_world(
    observations: &[Value],
    required_attempts: i64,
    candidate_id: &str,
    world: &Value,
    detection_established: bool,
) -> (Value, String, &'static str) {
    let world_id = world
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let kind = world
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let required = world
        .get("required")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let weight = world.get("weight").and_then(Value::as_i64).unwrap_or(0);

    let runs: Vec<&Value> = observations
        .iter()
        .filter(|o| {
            o.get("candidateId").and_then(Value::as_str) == Some(candidate_id)
                && o.get("worldId").and_then(Value::as_str) == Some(world_id.as_str())
        })
        .collect();
    let attempts_vec: Vec<i64> = runs
        .iter()
        .filter_map(|r| r.get("attempt").and_then(Value::as_i64))
        .collect();
    let complete = is_complete_attempts(&attempts_vec, required_attempts);
    let first_outcome = runs
        .first()
        .and_then(|r| r.get("outcome"))
        .and_then(Value::as_str);
    let outcome = match (complete, first_outcome) {
        (true, Some(first)) => {
            if runs
                .iter()
                .all(|r| r.get("outcome").and_then(Value::as_str) == Some(first))
            {
                first
            } else {
                "DIVERGENT"
            }
        }
        _ => "MISSING",
    };
    let attributed = complete
        && runs.iter().all(|r| {
            r.get("attributed").and_then(Value::as_bool) == Some(true)
                && r.get("candidateTestsDiscovered")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    >= 1
        });
    let signal = if attributed && outcome == "ASSERTION_FAILURE" {
        "RED"
    } else if attributed && outcome == "PASS" {
        "GREEN"
    } else {
        "NONE"
    };
    let detection = if kind != "TARGET" {
        "NOT_APPLICABLE"
    } else if !detection_established {
        "NOT_ESTABLISHED"
    } else if signal == "RED" {
        "OBSERVED"
    } else if signal == "GREEN" {
        "NOT_OBSERVED"
    } else {
        "NOT_ESTABLISHED"
    };
    let obj = json!({
        "worldId": world_id,
        "kind": kind,
        "required": required,
        "weight": weight,
        "outcome": outcome,
        "attempts": runs.len(),
        "signal": signal,
        "detection": detection,
    });
    (obj, kind, detection)
}

struct ExportedCandidatesSummary {
    candidates_out: Vec<Value>,
    detection: &'static str,
    reason_code: &'static str,
}

fn export_candidates_and_detection(
    sorted_candidates: &[Value],
    worlds: &[Value],
    observations: &[Value],
    required_attempts: i64,
    decision_status: &str,
    controls_valid: bool,
    selected_set: &HashSet<&str>,
) -> ExportedCandidatesSummary {
    let mut statuses = HashSet::new();
    let mut target_detections: Vec<&'static str> = Vec::new();
    let mut candidates_out = Vec::with_capacity(sorted_candidates.len());

    for cand in sorted_candidates {
        let cid = cand.get("id").and_then(Value::as_str).unwrap_or_default();
        let cdigest = cand
            .get("digest")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let cstatus = cand
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default();
        statuses.insert(cstatus.to_string());
        let detection_established =
            controls_valid && (cstatus == "ELIGIBLE" || cstatus == "WEAK_ORACLE");
        let mut world_entries = Vec::with_capacity(worlds.len());
        for w in worlds {
            let (entry, kind, det) = exported_world(
                observations,
                required_attempts,
                cid,
                w,
                detection_established,
            );
            if kind == "TARGET" {
                target_detections.push(det);
            }
            world_entries.push(entry);
        }
        let reason_codes: Vec<Value> = cand
            .get("reasonCodes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        candidates_out.push(json!({
            "id": cid,
            "digest": cdigest,
            "status": cstatus,
            "selected": selected_set.contains(cid),
            "reasonCodes": reason_codes,
            "worlds": world_entries,
        }));
    }

    let (detection, reason_code) = if decision_status == "VERIFIED" {
        ("OBSERVED", "REGRESSION_ASSERTION_OBSERVED")
    } else if decision_status == "ENGINE_ERROR" {
        ("NOT_ESTABLISHED", "ENGINE_ERROR")
    } else if !controls_valid {
        ("NOT_ESTABLISHED", "CONTROL_EVIDENCE_INVALID")
    } else if statuses.contains("UNSTABLE") || statuses.contains("INCONCLUSIVE") {
        ("NOT_ESTABLISHED", "CANDIDATE_EVIDENCE_INCONCLUSIVE")
    } else if statuses.contains("INVALID") {
        ("NOT_ESTABLISHED", "CANDIDATE_EVIDENCE_INVALID")
    } else if target_detections.contains(&"NOT_ESTABLISHED") {
        ("NOT_ESTABLISHED", "OPERATIONAL_OUTCOME_NOT_DETECTION")
    } else if target_detections.contains(&"NOT_OBSERVED") {
        ("NOT_OBSERVED", "TARGET_PASSED_WITHOUT_DETECTION")
    } else {
        ("NOT_ESTABLISHED", "TARGET_STRENGTH_INSUFFICIENT")
    };

    ExportedCandidatesSummary {
        candidates_out,
        detection,
        reason_code,
    }
}

fn export_scope_worlds(
    manifest: &Value,
    worlds: &[Value],
) -> Result<(Vec<Value>, Vec<Value>, usize), EvidenceValidationError> {
    let ctx_worlds_arr = manifest
        .get("evidenceContext")
        .and_then(|ec| ec.get("worlds"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let ctx_worlds: HashMap<String, &Value> = ctx_worlds_arr
        .iter()
        .filter_map(|w| Some((w.get("id")?.as_str()?.to_string(), w)))
        .collect();

    let mut scope_worlds = Vec::with_capacity(worlds.len());
    let mut world_digests = Vec::with_capacity(worlds.len());
    let mut recorded_git_count = 0usize;
    for w in worlds {
        let wid = w.get("id").and_then(Value::as_str).unwrap_or_default();
        let Some(ctx) = ctx_worlds.get(wid) else {
            return Err(EvidenceValidationError::new(
                "EVIDENCE_EXPORT_SOURCE_INVALID",
            ));
        };
        let digest = ctx
            .get("digest")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let provenance = ctx
            .get("provenance")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let git = recorded_git_revision(provenance);
        if !git.is_null() {
            recorded_git_count += 1;
        }
        world_digests.push(json!({ "worldId": wid, "digest": digest }));
        scope_worlds.push(json!({
            "id": wid,
            "kind": w.get("kind").cloned().unwrap_or(Value::Null),
            "required": w.get("required").cloned().unwrap_or(Value::Null),
            "weight": w.get("weight").cloned().unwrap_or(Value::Null),
            "digest": digest,
            "declaredProvenance": provenance,
            "git": git,
        }));
    }
    Ok((scope_worlds, world_digests, recorded_git_count))
}

fn export_controls_executed(
    observations: &[Value],
    world_kinds: &HashMap<String, String>,
) -> (HashMap<&'static str, &'static str>, Vec<Value>) {
    let candidate_runs: Vec<&Value> = observations
        .iter()
        .filter(|o| o.get("candidateId").is_some_and(|c| !c.is_null()))
        .collect();
    let candidate_runs_in = |kind: &str| -> usize {
        candidate_runs
            .iter()
            .filter(|o| {
                o.get("worldId")
                    .and_then(Value::as_str)
                    .and_then(|wid| world_kinds.get(wid))
                    .map(String::as_str)
                    == Some(kind)
            })
            .count()
    };
    let stability_obs = observations
        .iter()
        .filter(|o| o.get("attempt").and_then(Value::as_i64).unwrap_or(0) >= 2)
        .count();
    let executed_tuples = [
        (
            "CONTROL_WITHOUT_CANDIDATE",
            observations.len() - candidate_runs.len(),
        ),
        ("REFERENCE_PASS", candidate_runs_in("REFERENCE")),
        ("REGRESSION_DETECTION", candidate_runs_in("TARGET")),
        ("NEUTRAL_PASS", candidate_runs_in("NEUTRAL")),
        ("STABILITY_REPETITION", stability_obs),
    ];
    let mut executed_status: HashMap<&'static str, &'static str> = HashMap::new();
    let mut executed_json = Vec::with_capacity(executed_tuples.len());
    for (ctrl, count) in executed_tuples {
        let status = if count > 0 {
            "EXECUTED"
        } else {
            "NOT_EXECUTED"
        };
        executed_status.insert(ctrl, status);
        executed_json.push(json!({
            "control": ctrl,
            "status": status,
            "observations": count,
        }));
    }
    (executed_status, executed_json)
}

fn export_consumer_request_controls(
    consumer_req_val: Option<&Value>,
    executed_status: &HashMap<&'static str, &'static str>,
) -> (Value, Value, Value) {
    let Some(cr) = consumer_req_val.filter(|v| !v.is_null()) else {
        return (
            Value::Null,
            json!({ "status": "NOT_SUPPLIED" }),
            json!({ "status": "NOT_REQUESTED" }),
        );
    };
    let reference = cr.get("reference").cloned().unwrap_or(Value::Null);
    let profile_id = cr.get("profileId").cloned().unwrap_or(Value::Null);
    let mut obligations: Vec<(String, String)> = cr
        .get("obligations")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|o| {
                    (
                        o.get("id")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        o.get("control")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    obligations.sort_by(|a, b| compare_ordinal(&a.0, &b.0));

    let cr_obligations: Vec<Value> = obligations
        .iter()
        .map(|(id, ctrl)| json!({ "id": id, "control": ctrl }))
        .collect();
    let req_obligations: Vec<Value> = obligations
        .iter()
        .map(|(id, ctrl)| {
            let coverage = executed_status
                .get(ctrl.as_str())
                .copied()
                .unwrap_or("UNSUPPORTED");
            json!({ "id": id, "control": ctrl, "coverage": coverage })
        })
        .collect();
    let covered = req_obligations
        .iter()
        .filter(|o| o.get("coverage").and_then(Value::as_str) == Some("EXECUTED"))
        .count();
    let req_status = if req_obligations.is_empty() {
        "NO_OBLIGATIONS"
    } else if covered == req_obligations.len() {
        "COVERED"
    } else if covered == 0 {
        "NOT_COVERED"
    } else {
        "PARTIAL"
    };
    let prof = if profile_id.is_null() {
        json!({ "status": "NOT_REQUESTED" })
    } else {
        json!({
            "status": "UNKNOWN_PROFILE",
            "requestedProfileId": profile_id,
        })
    };
    (
        json!({
            "reference": reference,
            "profileId": profile_id,
            "obligations": cr_obligations,
        }),
        json!({
            "status": req_status,
            "obligations": req_obligations,
        }),
        prof,
    )
}

fn export_omitted_gates(sorted_candidates: &[Value]) -> Vec<Value> {
    sorted_candidates
        .iter()
        .flat_map(|cand| {
            let cid = cand
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            cand.get("gates")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|g| g.get("status").and_then(Value::as_str) == Some("NOT_RUN"))
                .map(move |g| {
                    json!({
                        "candidateId": cid,
                        "gate": g.get("name").cloned().unwrap_or(Value::Null),
                        "reasonCodes": g.get("reasonCodes").cloned().unwrap_or_else(|| json!([])),
                    })
                })
        })
        .collect()
}

fn extract_string_array(obj: &Value, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn sorted_by_id(manifest: &Value, key: &str) -> Vec<Value> {
    let mut items = manifest
        .get(key)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    items.sort_by(|a, b| {
        compare_ordinal(
            a.get("id").and_then(Value::as_str).unwrap_or_default(),
            b.get("id").and_then(Value::as_str).unwrap_or_default(),
        )
    });
    items
}

fn build_export_cost_section(
    sorted_candidates_len: usize,
    worlds_len: usize,
    required_attempts: i64,
    observations: &[Value],
) -> Value {
    let timed: Vec<f64> = observations
        .iter()
        .filter_map(|o| o.get("durationMs").and_then(Value::as_f64))
        .collect();
    let recorded_wall_time_ms: Value = if timed.is_empty() {
        Value::Null
    } else {
        json!(timed.iter().sum::<f64>())
    };
    let wall_time_coverage = if timed.is_empty() {
        "NOT_RECORDED"
    } else if timed.len() == observations.len() {
        "COMPLETE"
    } else {
        "PARTIAL"
    };
    let estimated_value =
        (sorted_candidates_len as i64 + 1) * (worlds_len as i64) * required_attempts;
    json!({
        "estimated": {
            "unit": "PROCESS_EXECUTIONS",
            "value": estimated_value,
            "basis": "RECORDED_CAMPAIGN_SHAPE",
            "assumptions": EVIDENCE_EXPORT_COST_ASSUMPTIONS,
        },
        "observed": {
            "unit": "PROCESS_EXECUTIONS",
            "executions": observations.len(),
            "recordedWallTimeMs": recorded_wall_time_ms,
            "wallTimeCoverage": wall_time_coverage,
        },
        "execution": { "freshness": "UNKNOWN", "cache": "NOT_RECORDED" },
    })
}

struct ExportAssembly<'a> {
    manifest: &'a Value,
    ec: &'a Value,
    policy: &'a Value,
    policy_digest: String,
    decision_status: &'a str,
    selected_ids: Vec<String>,
    decision_reason_codes: Vec<String>,
    summary: ExportedCandidatesSummary,
    consumer_request: Value,
    world_digests: Vec<Value>,
    scope_worlds: Vec<Value>,
    git_revisions: &'static str,
    required_attempts: i64,
    candidates_count: usize,
    observations_count: usize,
    executed_json: Vec<Value>,
    requested: Value,
    omitted_gates: Vec<Value>,
    profile_val: Value,
    cost_section: Value,
}

fn assemble_evidence_export_base(a: ExportAssembly<'_>) -> Value {
    let artifact_digest = a
        .manifest
        .get("artifactDigest")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let decision_digest = a
        .manifest
        .get("decisionDigest")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let repository_digest = a
        .manifest
        .get("repositoryDigest")
        .and_then(Value::as_str)
        .unwrap_or_default();
    json!({
        "schemaVersion": "1.0.0",
        "sourceManifest": a.manifest,
        "sourceArtifactDigest": artifact_digest,
        "consumerRequest": a.consumer_request,
        "result": {
            "detection": a.summary.detection,
            "modality": if a.summary.detection == "NOT_ESTABLISHED" { "NONE" } else { "TEST_OBSERVED" },
            "reasonCode": a.summary.reason_code,
            "decision": {
                "status": a.decision_status,
                "selectedCandidateIds": a.selected_ids,
                "reasonCodes": a.decision_reason_codes,
            },
            "candidates": a.summary.candidates_out,
        },
        "integrity": {
            "sourceReplay": "VALID",
            "verifiedRails": ["SCHEMA", "DECISION_DIGEST", "ARTIFACT_DIGEST", "DECISION_SEMANTICS"],
            "bindings": {
                "artifactDigest": artifact_digest,
                "decisionDigest": decision_digest,
                "repositoryDigest": repository_digest,
                "policyDigest": a.policy_digest,
                "worldDigests": a.world_digests,
            },
        },
        "authenticity": {
            "status": "UNAUTHENTICATED",
            "attestation": "NONE",
            "declaredProducer": {
                "name": a.ec.get("engine").and_then(|e| e.get("name")).cloned().unwrap_or(Value::Null),
                "version": a.ec.get("engine").and_then(|e| e.get("version")).cloned().unwrap_or(Value::Null),
            },
        },
        "environment": {
            "isolation": {
                "kind": a.manifest.get("isolation").and_then(|i| i.get("kind")).cloned().unwrap_or(Value::Null),
                "level": a.manifest.get("isolation").and_then(|i| i.get("level")).cloned().unwrap_or(Value::Null),
            },
            "environmentAllowlist": a.ec.get("execution").and_then(|e| e.get("environmentAllowlist")).cloned().unwrap_or_else(|| json!([])),
            "adapter": {
                "kind": a.manifest.get("adapter").and_then(|ad| ad.get("kind")).cloned().unwrap_or(Value::Null),
                "name": a.ec.get("adapter").and_then(|ad| ad.get("name")).cloned().unwrap_or(Value::Null),
                "version": a.ec.get("adapter").and_then(|ad| ad.get("version")).cloned().unwrap_or(Value::Null),
                "framework": recorded_framework(a.manifest),
            },
        },
        "confidence": {
            "level": "REPLAY_CONSISTENT_UNAUTHENTICATED",
            "established": [
                "SOURCE_SCHEMA_VALID",
                "DECISION_DIGEST_RECOMPUTED",
                "ARTIFACT_DIGEST_RECOMPUTED",
                "DECISION_RECOMPUTED_FROM_RECORDED_OBSERVATIONS",
            ],
            "notEstablished": [
                "PRODUCER_AUTHENTICITY",
                "OBSERVATION_TRUTHFULNESS",
                "EXECUTION_ISOLATION",
                "EXECUTION_FRESHNESS",
                "WORLD_SEMANTIC_RELEVANCE",
            ],
        },
        "scope": {
            "requiredAttempts": a.required_attempts,
            "candidates": a.candidates_count,
            "observations": a.observations_count,
            "gitRevisions": a.git_revisions,
            "worlds": a.scope_worlds,
        },
        "controls": {
            "executed": a.executed_json,
            "requested": a.requested,
            "omittedGates": a.omitted_gates,
        },
        "profile": a.profile_val,
        "policy": {
            "policyVersion": a.policy.get("policyVersion").cloned().unwrap_or(Value::Null),
            "digest": a.policy_digest,
        },
        "cost": a.cost_section,
        "limitations": [
            "The export restates replay-valid recorded evidence; it does not rerun tests or authenticate the producer.",
            "Detection covers only the recorded target worlds and attempts.",
            "Consumers decide admissibility; rejecting or ignoring an export does not change AssertLedger results.",
        ],
    })
}

/// Port of `createEvidenceExport(request)` (`src/core/index.ts:1802`).
pub fn create_evidence_export(request_value: &Value) -> Result<Value, EvidenceValidationError> {
    let request = parse_evidence_export_request(request_value)?;
    let manifest = request
        .get("manifest")
        .ok_or_else(|| EvidenceValidationError::new("EVIDENCE_EXPORT_SOURCE_INVALID"))?;
    if !replay_evidence_manifest(manifest).valid {
        return Err(EvidenceValidationError::new(
            "EVIDENCE_EXPORT_SOURCE_INVALID",
        ));
    }

    let worlds = sorted_by_id(manifest, "worlds");
    let sorted_candidates = sorted_by_id(manifest, "candidates");
    let world_kinds: HashMap<String, String> = worlds
        .iter()
        .map(|w| {
            (
                w.get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                w.get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            )
        })
        .collect();
    let decision = manifest
        .get("decision")
        .ok_or_else(|| EvidenceValidationError::new("EVIDENCE_EXPORT_SOURCE_INVALID"))?;
    let decision_status = decision
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let decision_reason_codes = extract_string_array(decision, "reasonCodes");
    let selected_ids = extract_string_array(decision, "selectedCandidateIds");
    let selected_set: HashSet<&str> = selected_ids.iter().map(String::as_str).collect();
    let controls_valid = decision_status != "ENGINE_ERROR"
        && !decision_reason_codes
            .iter()
            .any(|r| r == "CONTROL_EVIDENCE_INVALID");
    let observations = manifest
        .get("observations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let required_attempts = manifest
        .get("policy")
        .and_then(|p| p.get("requiredAttempts"))
        .and_then(Value::as_i64)
        .unwrap_or(1);

    let summary = export_candidates_and_detection(
        &sorted_candidates,
        &worlds,
        &observations,
        required_attempts,
        decision_status,
        controls_valid,
        &selected_set,
    );
    let (scope_worlds, world_digests, recorded_git_count) = export_scope_worlds(manifest, &worlds)?;
    let (executed_status, executed_json) = export_controls_executed(&observations, &world_kinds);
    let (consumer_request, requested, profile_val) =
        export_consumer_request_controls(request.get("consumerRequest"), &executed_status);
    let omitted_gates = export_omitted_gates(&sorted_candidates);

    let policy = manifest
        .get("policy")
        .ok_or_else(|| EvidenceValidationError::new("EVIDENCE_EXPORT_SOURCE_INVALID"))?;
    let policy_digest = sha256_canonical(policy).map_err(EvidenceValidationError::new)?;
    let ec = manifest
        .get("evidenceContext")
        .ok_or_else(|| EvidenceValidationError::new("EVIDENCE_EXPORT_SOURCE_INVALID"))?;
    let git_revisions = if recorded_git_count == 0 {
        "NOT_RECORDED"
    } else if recorded_git_count == scope_worlds.len() {
        "RECORDED"
    } else {
        "PARTIAL"
    };
    let cost_section = build_export_cost_section(
        sorted_candidates.len(),
        worlds.len(),
        required_attempts,
        &observations,
    );

    let base = assemble_evidence_export_base(ExportAssembly {
        manifest,
        ec,
        policy,
        policy_digest,
        decision_status,
        selected_ids,
        decision_reason_codes,
        summary,
        consumer_request,
        world_digests,
        scope_worlds,
        git_revisions,
        required_attempts,
        candidates_count: sorted_candidates.len(),
        observations_count: observations.len(),
        executed_json,
        requested,
        omitted_gates,
        profile_val,
        cost_section,
    });

    let export_digest = sha256_canonical(&base).map_err(EvidenceValidationError::new)?;
    let mut out = match base {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    out.insert("exportDigest".into(), Value::String(export_digest));
    Ok(Value::Object(out))
}

fn evidence_export_projection(value: &Value) -> Value {
    let mut map = value.as_object().cloned().unwrap_or_default();
    map.shift_remove("exportDigest");
    Value::Object(map)
}

/// Port of `replayEvidenceExport(value)` (`src/core/index.ts:2066`).
pub fn replay_evidence_export(value: &Value) -> Value {
    let invalid = json!({
        "valid": false,
        "schemaValid": false,
        "sourceManifestValid": false,
        "exportDigestValid": false,
        "semanticsValid": false,
    });
    let Ok(evidence_export) = parse_evidence_export(value) else {
        return invalid;
    };
    let Some(source_manifest) = evidence_export.get("sourceManifest") else {
        return invalid;
    };
    let source_manifest_valid = replay_evidence_manifest(source_manifest).valid;
    let export_digest_valid = evidence_export.get("exportDigest").and_then(Value::as_str)
        == sha256_canonical(&evidence_export_projection(&evidence_export))
            .ok()
            .as_deref();
    let semantics_valid = create_evidence_export(&json!({
        "schemaVersion": "1.0.0",
        "manifest": source_manifest,
        "consumerRequest": evidence_export.get("consumerRequest").cloned().unwrap_or(Value::Null),
    }))
    .ok()
    .and_then(|expected| {
        let a = canonicalize(&evidence_export).ok()?;
        let b = canonicalize(&expected).ok()?;
        Some(a == b)
    })
    .unwrap_or(false);
    json!({
        "valid": source_manifest_valid && export_digest_valid && semantics_valid,
        "schemaValid": true,
        "sourceManifestValid": source_manifest_valid,
        "exportDigestValid": export_digest_valid,
        "semanticsValid": semantics_valid,
    })
}
