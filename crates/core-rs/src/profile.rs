//! Agentic profile v1 and v2 creation and replay (`src/core/index.ts:1274-1565, 2478-2782`).

#![forbid(unsafe_code)]

use crate::benchmark::replay_agentic_benchmark;
use crate::canonical::{canonicalize, compare_ordinal, sha256_canonical};
use crate::contracts::parsers::agentic::{
    parse_agentic_profile_report, parse_agentic_profile_report_v2, parse_agentic_profile_request,
    parse_agentic_profile_request_v2,
};
use crate::error::EvidenceValidationError;
use crate::evidence::replay_evidence_manifest;
use serde_json::{Map, Value, json};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

pub(crate) fn nearest_rank_f64(sorted: &[f64], percentile: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = ((percentile * sorted.len() as f64).ceil() as usize).saturating_sub(1);
    sorted.get(idx).copied()
}

pub(crate) fn nearest_rank_i64(sorted: &[i64], percentile: f64) -> Option<i64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = ((percentile * sorted.len() as f64).ceil() as usize).saturating_sub(1);
    sorted.get(idx).copied()
}

fn agentic_report_projection(report: &Value) -> Value {
    let mut map = report.as_object().cloned().unwrap_or_default();
    map.shift_remove("reportDigest");
    Value::Object(map)
}

struct ProfileV1CandidateInternal {
    id: String,
    evidence_status: String,
    classification: &'static str,
    satisfied_lane_ids: Vec<String>,
    best_lane_id: Option<String>,
    target_weight_killed: i64,
    total_target_weight: i64,
    target_weight_permille: i64,
    required_targets_killed: usize,
    required_targets_total: usize,
    killed_target_ids: Vec<String>,
    marginal_target_weight: i64,
    consistency_claim: &'static str,
    attempts: i64,
    samples: usize,
    minimum_ms: Option<f64>,
    p50_ms: Option<f64>,
    p95_ms: Option<f64>,
    maximum_ms: Option<f64>,
    total_candidate_duration_ms: f64,
    pareto_frontier: bool,
    size_bytes: i64,
    digest: String,
}

/// Port of `createAgenticProfile(request)` (`src/core/index.ts:1286`).
pub fn create_agentic_profile(request_value: &Value) -> Result<Value, EvidenceValidationError> {
    let request = parse_agentic_profile_request(request_value)?;
    let manifest = request
        .get("manifest")
        .ok_or_else(|| EvidenceValidationError::new("AGENTIC_PROFILE_SOURCE_INVALID"))?;
    let policy = request
        .get("policy")
        .ok_or_else(|| EvidenceValidationError::new("AGENTIC_PROFILE_SOURCE_INVALID"))?;

    if !replay_evidence_manifest(manifest).valid {
        return Err(EvidenceValidationError::new(
            "AGENTIC_PROFILE_SOURCE_INVALID",
        ));
    }

    let worlds = manifest
        .get("worlds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut reference_ids = HashSet::new();
    let mut target_weights: HashMap<String, i64> = HashMap::new();
    let mut required_target_ids = HashSet::new();
    let mut total_target_weight: i64 = 0;

    for w in &worlds {
        let id = w.get("id").and_then(Value::as_str).unwrap_or_default();
        let kind = w.get("kind").and_then(Value::as_str).unwrap_or_default();
        let required = w.get("required").and_then(Value::as_bool).unwrap_or(false);
        let weight = w.get("weight").and_then(Value::as_i64).unwrap_or(0);
        if kind == "REFERENCE" {
            reference_ids.insert(id.to_string());
        } else if kind == "TARGET" {
            target_weights.insert(id.to_string(), weight);
            total_target_weight += weight;
            if required {
                required_target_ids.insert(id.to_string());
            }
        }
    }

    let decision_status = manifest
        .get("decision")
        .and_then(|d| d.get("status"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let selected_ids: Vec<String> = manifest
        .get("decision")
        .and_then(|d| d.get("selectedCandidateIds"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let selected_set: HashSet<&str> = selected_ids.iter().map(String::as_str).collect();

    let raw_candidates = manifest
        .get("candidates")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let raw_observations = manifest
        .get("observations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut marginal_weight: HashMap<String, i64> = HashMap::new();
    let mut covered_targets = HashSet::new();
    for id in &selected_ids {
        let candidate = raw_candidates
            .iter()
            .find(|c| c.get("id").and_then(Value::as_str) == Some(id.as_str()));
        let mut weight = 0i64;
        if let Some(killed) = candidate
            .and_then(|c| c.get("killedTargetIds"))
            .and_then(Value::as_array)
        {
            for tid in killed.iter().filter_map(Value::as_str) {
                if !covered_targets.contains(tid) {
                    weight += target_weights.get(tid).copied().unwrap_or(0);
                }
                covered_targets.insert(tid.to_string());
            }
        }
        marginal_weight.insert(id.clone(), weight);
    }

    let min_timing_samples = policy
        .get("minimumTimingSamples")
        .and_then(Value::as_i64)
        .unwrap_or(0) as usize;
    let lanes: Vec<(String, f64)> = policy
        .get("lanes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|l| {
                    (
                        l.get("id")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        l.get("maximumReferenceP95Ms")
                            .and_then(Value::as_f64)
                            .unwrap_or(0.0),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let required_attempts = manifest
        .get("policy")
        .and_then(|p| p.get("requiredAttempts"))
        .and_then(Value::as_i64)
        .unwrap_or(1);

    let mut candidates: Vec<ProfileV1CandidateInternal> = raw_candidates
        .iter()
        .map(|cand| {
            let id = cand
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let status = cand
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let target_weight_killed = cand
                .get("targetWeightKilled")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let mut killed_target_ids: Vec<String> = cand
                .get("killedTargetIds")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            killed_target_ids.sort_by(|a, b| compare_ordinal(a, b));
            let size_bytes = cand.get("sizeBytes").and_then(Value::as_i64).unwrap_or(0);
            let digest = cand
                .get("digest")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();

            let obs: Vec<&Value> = raw_observations
                .iter()
                .filter(|o| o.get("candidateId").and_then(Value::as_str) == Some(id.as_str()))
                .collect();
            let mut ref_durations: Vec<f64> = obs
                .iter()
                .filter(|o| {
                    o.get("worldId")
                        .and_then(Value::as_str)
                        .is_some_and(|w| reference_ids.contains(w))
                })
                .filter_map(|o| o.get("durationMs").and_then(Value::as_f64))
                .collect();
            ref_durations.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
            let total_candidate_duration_ms: f64 = obs
                .iter()
                .map(|o| o.get("durationMs").and_then(Value::as_f64).unwrap_or(0.0))
                .sum();
            let p95_ms = nearest_rank_f64(&ref_durations, 0.95);
            let evidence_qualified = decision_status == "VERIFIED"
                && selected_set.contains(id.as_str())
                && status == "ELIGIBLE";
            let timing_sufficient = ref_durations.len() >= min_timing_samples;
            let satisfied_lane_ids: Vec<String> =
                if let (true, true, Some(p95)) = (evidence_qualified, timing_sufficient, p95_ms) {
                    lanes
                        .iter()
                        .filter(|(_, max_ms)| p95 <= *max_ms)
                        .map(|(lid, _)| lid.clone())
                        .collect()
                } else {
                    Vec::new()
                };
            let classification = if !evidence_qualified {
                "NOT_QUALIFIED"
            } else if !timing_sufficient {
                "INSUFFICIENT_TIMING_EVIDENCE"
            } else if satisfied_lane_ids.is_empty() {
                "BUDGET_MISSED"
            } else {
                "QUALIFIED"
            };
            let stability_passed = cand
                .get("gates")
                .and_then(Value::as_array)
                .and_then(|gates| {
                    gates
                        .iter()
                        .find(|g| g.get("name").and_then(Value::as_str) == Some("STABILITY"))
                })
                .and_then(|g| g.get("status").and_then(Value::as_str))
                == Some("PASSED");
            let required_targets_killed = killed_target_ids
                .iter()
                .filter(|tid| required_target_ids.contains(tid.as_str()))
                .count();
            let target_weight_permille = if total_target_weight == 0 {
                0
            } else {
                ((target_weight_killed as i128 * 1_000) / (total_target_weight as i128)) as i64
            };
            let best_lane_id = satisfied_lane_ids.first().cloned();
            ProfileV1CandidateInternal {
                marginal_target_weight: marginal_weight.get(&id).copied().unwrap_or(0),
                id,
                evidence_status: status,
                classification,
                satisfied_lane_ids,
                best_lane_id,
                target_weight_killed,
                total_target_weight,
                target_weight_permille,
                required_targets_killed,
                required_targets_total: required_target_ids.len(),
                killed_target_ids,
                consistency_claim: if stability_passed {
                    "OBSERVED_CONSISTENT"
                } else {
                    "OBSERVED_INCONSISTENT"
                },
                attempts: required_attempts,
                samples: ref_durations.len(),
                minimum_ms: ref_durations.first().copied(),
                p50_ms: nearest_rank_f64(&ref_durations, 0.5),
                p95_ms,
                maximum_ms: ref_durations.last().copied(),
                total_candidate_duration_ms,
                pareto_frontier: false,
                size_bytes,
                digest,
            }
        })
        .collect();
    candidates.sort_by(|a, b| compare_ordinal(&a.id, &b.id));

    for i in 0..candidates.len() {
        let c_class = candidates[i].classification;
        let Some(c_p95) = candidates[i].p95_ms else {
            continue;
        };
        if c_class != "QUALIFIED" && c_class != "BUDGET_MISSED" {
            continue;
        }
        let dominated = candidates.iter().enumerate().any(|(j, other)| {
            if j == i {
                return false;
            }
            let Some(o_p95) = other.p95_ms else {
                return false;
            };
            (other.classification == "QUALIFIED" || other.classification == "BUDGET_MISSED")
                && other.target_weight_killed >= candidates[i].target_weight_killed
                && other.required_targets_killed >= candidates[i].required_targets_killed
                && o_p95 <= c_p95
                && other.total_candidate_duration_ms <= candidates[i].total_candidate_duration_ms
                && other.size_bytes <= candidates[i].size_bytes
                && (other.target_weight_killed > candidates[i].target_weight_killed
                    || other.required_targets_killed > candidates[i].required_targets_killed
                    || o_p95 < c_p95
                    || other.total_candidate_duration_ms
                        < candidates[i].total_candidate_duration_ms
                    || other.size_bytes < candidates[i].size_bytes)
        });
        candidates[i].pareto_frontier = !dominated;
    }

    let portfolios: Vec<Value> = lanes
        .iter()
        .map(|(lane_id, max_ref_p95_ms)| {
            let mut selected_candidate_ids: Vec<String> = Vec::new();
            let mut selected_targets: HashSet<String> = HashSet::new();
            let mut total_reference_p95_ms: f64 = 0.0;
            loop {
                let remaining_budget = *max_ref_p95_ms - total_reference_p95_ms;
                let mut choices: Vec<(&ProfileV1CandidateInternal, i64)> = candidates
                    .iter()
                    .filter(|c| {
                        c.classification == "QUALIFIED"
                            && c.satisfied_lane_ids.iter().any(|l| l == lane_id)
                            && !selected_candidate_ids.iter().any(|s| s == &c.id)
                            && c.p95_ms.is_some_and(|p| p <= remaining_budget)
                    })
                    .map(|c| {
                        let mw: i64 = c
                            .killed_target_ids
                            .iter()
                            .filter(|tid| !selected_targets.contains(tid.as_str()))
                            .map(|tid| target_weights.get(tid.as_str()).copied().unwrap_or(0))
                            .sum();
                        (c, mw)
                    })
                    .filter(|(_, mw)| *mw > 0)
                    .collect();
                choices.sort_by(|(lc, lmw), (rc, rmw)| {
                    let lcost = lc.p95_ms.unwrap_or(0.0);
                    let rcost = rc.p95_ms.unwrap_or(0.0);
                    if lcost == 0.0 || rcost == 0.0 {
                        if lcost == 0.0 && rcost != 0.0 {
                            return Ordering::Less;
                        }
                        if rcost == 0.0 && lcost != 0.0 {
                            return Ordering::Greater;
                        }
                    } else {
                        let lratio = (*lmw as f64) * rcost;
                        let rratio = (*rmw as f64) * lcost;
                        if lratio != rratio {
                            return if lratio > rratio {
                                Ordering::Less
                            } else {
                                Ordering::Greater
                            };
                        }
                    }
                    rmw.cmp(lmw)
                        .then_with(|| lcost.partial_cmp(&rcost).unwrap_or(Ordering::Equal))
                        .then_with(|| lc.size_bytes.cmp(&rc.size_bytes))
                        .then_with(|| compare_ordinal(&lc.digest, &rc.digest))
                        .then_with(|| compare_ordinal(&lc.id, &rc.id))
                });
                let Some((choice, _)) = choices.first() else {
                    break;
                };
                selected_candidate_ids.push(choice.id.clone());
                total_reference_p95_ms += choice.p95_ms.unwrap_or(0.0);
                for tid in &choice.killed_target_ids {
                    selected_targets.insert(tid.clone());
                }
            }
            let target_weight: i64 = selected_targets
                .iter()
                .map(|tid| target_weights.get(tid.as_str()).copied().unwrap_or(0))
                .sum();
            let target_weight_permille = if total_target_weight == 0 {
                0
            } else {
                ((target_weight as i128 * 1_000) / (total_target_weight as i128)) as i64
            };
            let req_killed = selected_targets
                .iter()
                .filter(|tid| required_target_ids.contains(tid.as_str()))
                .count();
            json!({
                "laneId": lane_id,
                "budgetMs": max_ref_p95_ms,
                "selectedCandidateIds": selected_candidate_ids,
                "totalReferenceP95Ms": total_reference_p95_ms,
                "targetWeight": target_weight,
                "targetWeightPermille": target_weight_permille,
                "requiredTargetsKilled": req_killed,
                "requiredTargetsTotal": required_target_ids.len(),
            })
        })
        .collect();

    let public_candidates: Vec<Value> = candidates
        .iter()
        .map(|c| {
            json!({
                "id": c.id,
                "evidenceStatus": c.evidence_status,
                "classification": c.classification,
                "satisfiedLaneIds": c.satisfied_lane_ids,
                "bestLaneId": c.best_lane_id,
                "targetWeightKilled": c.target_weight_killed,
                "totalTargetWeight": c.total_target_weight,
                "targetWeightPermille": c.target_weight_permille,
                "requiredTargetsKilled": c.required_targets_killed,
                "requiredTargetsTotal": c.required_targets_total,
                "killedTargetIds": c.killed_target_ids,
                "marginalTargetWeight": c.marginal_target_weight,
                "consistency": {
                    "claim": c.consistency_claim,
                    "attempts": c.attempts,
                },
                "latency": {
                    "kind": "RECORDED_REFERENCE_WALL_TIME",
                    "samples": c.samples,
                    "minimumMs": c.minimum_ms,
                    "p50Ms": c.p50_ms,
                    "p95Ms": c.p95_ms,
                    "maximumMs": c.maximum_ms,
                    "totalCandidateDurationMs": c.total_candidate_duration_ms,
                },
                "paretoFrontier": c.pareto_frontier,
            })
        })
        .collect();

    let qualified_candidate_ids: Vec<String> = candidates
        .iter()
        .filter(|c| c.classification == "QUALIFIED")
        .map(|c| c.id.clone())
        .collect();
    let status = if !qualified_candidate_ids.is_empty() {
        "QUALIFIED"
    } else if candidates
        .iter()
        .any(|c| c.classification == "INSUFFICIENT_TIMING_EVIDENCE")
    {
        "INSUFFICIENT_TIMING_EVIDENCE"
    } else if candidates
        .iter()
        .any(|c| c.classification == "BUDGET_MISSED")
    {
        "BUDGET_MISSED"
    } else {
        "NOT_QUALIFIED"
    };

    let policy_digest = sha256_canonical(policy).map_err(EvidenceValidationError::new)?;
    let source_artifact_digest = manifest
        .get("artifactDigest")
        .and_then(Value::as_str)
        .unwrap_or_default();

    let mut base = Map::new();
    base.insert("schemaVersion".into(), Value::String("1.0.0".into()));
    base.insert("sourceManifest".into(), manifest.clone());
    base.insert(
        "sourceArtifactDigest".into(),
        Value::String(source_artifact_digest.into()),
    );
    base.insert("policy".into(), policy.clone());
    base.insert("policyDigest".into(), Value::String(policy_digest));
    base.insert("status".into(), Value::String(status.into()));
    base.insert("candidates".into(), Value::Array(public_candidates));
    base.insert("portfolios".into(), Value::Array(portfolios));
    base.insert(
        "qualifiedCandidateIds".into(),
        json!(qualified_candidate_ids),
    );
    base.insert(
        "limitations".into(),
        json!([
            "Profile strength is limited to the declared worlds and recorded attempts.",
            "RECORDED_REFERENCE_WALL_TIME is local operational evidence, not a portable cold/warm benchmark.",
            "Observed consistency does not prove permanent absence of flakiness.",
        ]),
    );
    let base_val = Value::Object(base);
    let report_digest = sha256_canonical(&base_val).map_err(EvidenceValidationError::new)?;
    let mut out = match base_val {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    out.insert("reportDigest".into(), Value::String(report_digest));
    Ok(Value::Object(out))
}

/// Port of `replayAgenticProfile(value)` (`src/core/index.ts:1524`).
pub fn replay_agentic_profile(value: &Value) -> Value {
    let invalid = json!({
        "valid": false,
        "schemaValid": false,
        "sourceManifestValid": false,
        "policyDigestValid": false,
        "reportDigestValid": false,
        "semanticsValid": false,
    });
    let Ok(report) = parse_agentic_profile_report(value) else {
        return invalid;
    };
    let Some(source_manifest) = report.get("sourceManifest") else {
        return invalid;
    };
    let Some(policy) = report.get("policy") else {
        return invalid;
    };
    let source_manifest_valid = replay_evidence_manifest(source_manifest).valid;
    let policy_digest_valid = report.get("policyDigest").and_then(Value::as_str)
        == sha256_canonical(policy).ok().as_deref();
    let report_digest_valid = report.get("reportDigest").and_then(Value::as_str)
        == sha256_canonical(&agentic_report_projection(&report))
            .ok()
            .as_deref();
    let semantics_valid = create_agentic_profile(&json!({
        "schemaVersion": "1.0.0",
        "manifest": source_manifest,
        "policy": policy,
    }))
    .ok()
    .and_then(|expected| {
        let a = canonicalize(&report).ok()?;
        let b = canonicalize(&expected).ok()?;
        Some(a == b)
    })
    .unwrap_or(false);
    json!({
        "valid": source_manifest_valid && policy_digest_valid && report_digest_valid && semantics_valid,
        "schemaValid": true,
        "sourceManifestValid": source_manifest_valid,
        "policyDigestValid": policy_digest_valid,
        "reportDigestValid": report_digest_valid,
        "semanticsValid": semantics_valid,
    })
}

fn agentic_report_v2_projection(report: &Value) -> Value {
    let mut map = report.as_object().cloned().unwrap_or_default();
    map.shift_remove("reportDigest");
    Value::Object(map)
}

fn profile_v2_candidate_classification(
    scope_matches: bool,
    benchmark_status: &str,
    p95_us: Option<i64>,
    lanes: &[(String, i64)],
) -> &'static str {
    if !scope_matches {
        return "COMPARISON_SCOPE_MISMATCH";
    }
    if benchmark_status == "OBSERVED_RUN_FAILURE" {
        return "OBSERVED_BENCHMARK_FAILURE";
    }
    let Some(p95) = p95_us else {
        return "INSUFFICIENT_TIMING_EVIDENCE";
    };
    if benchmark_status == "INSUFFICIENT_SAMPLES" {
        return "INSUFFICIENT_TIMING_EVIDENCE";
    }
    if lanes.iter().any(|(_, max_us)| p95 <= *max_us) {
        "QUALIFIED"
    } else {
        "BUDGET_MISSED"
    }
}

struct ProfileV2CandidateInternal {
    id: String,
    candidate_digest: String,
    classification: &'static str,
    status: String,
    reason_codes: Vec<String>,
    target_weight_killed: i64,
    total_target_weight: i64,
    target_weight_permille: i64,
    required_targets_killed: usize,
    required_targets_total: usize,
    killed_target_ids: Vec<String>,
    consistency_claim: &'static str,
    attempts: i64,
    accepted_samples: i64,
    p95_us: Option<i64>,
    pareto_status: &'static str,
    size_bytes: i64,
}

/// Port of `createAgenticProfileV2(request)` (`src/core/index.ts:2501`).
pub fn create_agentic_profile_v2(request_value: &Value) -> Result<Value, EvidenceValidationError> {
    let request = parse_agentic_profile_request_v2(request_value)?;
    let benchmark = request
        .get("benchmarkArtifact")
        .ok_or_else(|| EvidenceValidationError::new("AGENTIC_PROFILE_V2_BENCHMARK_INVALID"))?;
    let policy = request
        .get("policy")
        .ok_or_else(|| EvidenceValidationError::new("AGENTIC_PROFILE_V2_BENCHMARK_INVALID"))?;

    if replay_agentic_benchmark(benchmark)
        .get("valid")
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err(EvidenceValidationError::new(
            "AGENTIC_PROFILE_V2_BENCHMARK_INVALID",
        ));
    }

    let manifest = benchmark
        .get("sourceManifest")
        .ok_or_else(|| EvidenceValidationError::new("AGENTIC_PROFILE_V2_COHORT_INVALID"))?;
    let mut selected_ids: Vec<String> = manifest
        .get("decision")
        .and_then(|d| d.get("selectedCandidateIds"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    selected_ids.sort_by(|a, b| compare_ordinal(a, b));
    let selected_set: HashSet<&str> = selected_ids.iter().map(String::as_str).collect();

    let manifest_candidates = manifest
        .get("candidates")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut excluded_eligible_ids: Vec<String> = manifest_candidates
        .iter()
        .filter(|c| {
            c.get("status").and_then(Value::as_str) == Some("ELIGIBLE")
                && c.get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| !selected_set.contains(id))
        })
        .filter_map(|c| c.get("id").and_then(Value::as_str).map(String::from))
        .collect();
    excluded_eligible_ids.sort_by(|a, b| compare_ordinal(a, b));

    let worlds = manifest
        .get("worlds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut target_weights: HashMap<String, i64> = HashMap::new();
    let mut required_target_ids = HashSet::new();
    let mut total_target_weight: i64 = 0;
    for w in &worlds {
        if w.get("kind").and_then(Value::as_str) == Some("TARGET") {
            let id = w.get("id").and_then(Value::as_str).unwrap_or_default();
            let weight = w.get("weight").and_then(Value::as_i64).unwrap_or(0);
            target_weights.insert(id.to_string(), weight);
            total_target_weight += weight;
            if w.get("required").and_then(Value::as_bool) == Some(true) {
                required_target_ids.insert(id.to_string());
            }
        }
    }

    let benchmark_scope_digest = benchmark
        .get("comparisonScopeDigest")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let scope_matches = policy
        .get("requiredComparisonScopeDigest")
        .and_then(Value::as_str)
        == Some(benchmark_scope_digest);

    let lanes: Vec<(String, i64)> = policy
        .get("lanes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|l| {
                    (
                        l.get("id")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        l.get("maximumWarmTotalWallP95Us")
                            .and_then(Value::as_i64)
                            .unwrap_or(0),
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    let summaries = benchmark
        .get("summaries")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut warm_summaries: HashMap<String, &Value> = HashMap::new();
    for s in &summaries {
        if s.get("regime").and_then(Value::as_str) == Some("WARM")
            && let Some(cid) = s.get("candidateId").and_then(Value::as_str)
        {
            warm_summaries.insert(cid.to_string(), s);
        }
    }

    let required_attempts = manifest
        .get("policy")
        .and_then(|p| p.get("requiredAttempts"))
        .and_then(Value::as_i64)
        .unwrap_or(1);

    let mut candidates = Vec::with_capacity(selected_ids.len());
    for id in &selected_ids {
        let Some(source) = manifest_candidates
            .iter()
            .find(|c| c.get("id").and_then(Value::as_str) == Some(id.as_str()))
        else {
            return Err(EvidenceValidationError::new(
                "AGENTIC_PROFILE_V2_COHORT_INVALID",
            ));
        };
        if source.get("status").and_then(Value::as_str) != Some("ELIGIBLE") {
            return Err(EvidenceValidationError::new(
                "AGENTIC_PROFILE_V2_COHORT_INVALID",
            ));
        }
        let Some(summary) = warm_summaries.get(id.as_str()) else {
            return Err(EvidenceValidationError::new(
                "AGENTIC_PROFILE_V2_COHORT_INVALID",
            ));
        };
        let summary_status = summary
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let p95_us = if summary_status == "MEASURED" {
            summary
                .get("wall")
                .and_then(|w| w.get("total"))
                .and_then(|t| t.get("p95Us"))
                .and_then(Value::as_i64)
        } else {
            None
        };
        let target_weight_killed = source
            .get("targetWeightKilled")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let mut killed_target_ids: Vec<String> = source
            .get("killedTargetIds")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        killed_target_ids.sort_by(|a, b| compare_ordinal(a, b));
        let required_targets_killed = killed_target_ids
            .iter()
            .filter(|tid| required_target_ids.contains(tid.as_str()))
            .count();
        let target_weight_permille = if total_target_weight == 0 {
            0
        } else {
            ((target_weight_killed as i128 * 1_000) / (total_target_weight as i128)) as i64
        };
        let stability_passed = source
            .get("gates")
            .and_then(Value::as_array)
            .and_then(|gates| {
                gates
                    .iter()
                    .find(|g| g.get("name").and_then(Value::as_str) == Some("STABILITY"))
            })
            .and_then(|g| g.get("status").and_then(Value::as_str))
            == Some("PASSED");
        let reason_codes: Vec<String> = source
            .get("reasonCodes")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let accepted_samples = summary
            .get("counters")
            .and_then(|c| c.get("accepted"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let classification =
            profile_v2_candidate_classification(scope_matches, &summary_status, p95_us, &lanes);

        candidates.push(ProfileV2CandidateInternal {
            id: id.clone(),
            candidate_digest: source
                .get("digest")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            classification,
            status: summary_status,
            reason_codes,
            target_weight_killed,
            total_target_weight,
            target_weight_permille,
            required_targets_killed,
            required_targets_total: required_target_ids.len(),
            killed_target_ids,
            consistency_claim: if stability_passed {
                "OBSERVED_CONSISTENT"
            } else {
                "OBSERVED_INCONSISTENT"
            },
            attempts: required_attempts,
            accepted_samples,
            p95_us,
            pareto_status: "NOT_EVALUATED",
            size_bytes: source.get("sizeBytes").and_then(Value::as_i64).unwrap_or(0),
        });
    }

    let any_warm_failure = candidates
        .iter()
        .any(|c| c.status == "OBSERVED_RUN_FAILURE");
    let any_warm_insufficient = candidates
        .iter()
        .any(|c| c.status == "INSUFFICIENT_SAMPLES" || c.p95_us.is_none());
    let cohort_evaluable = scope_matches && !any_warm_failure && !any_warm_insufficient;

    if cohort_evaluable {
        for i in 0..candidates.len() {
            let c_cost = candidates[i].p95_us.unwrap_or(0);
            let dominated = candidates.iter().enumerate().any(|(j, other)| {
                if j == i {
                    return false;
                }
                let Some(o_cost) = other.p95_us else {
                    return false;
                };
                other.target_weight_killed >= candidates[i].target_weight_killed
                    && other.required_targets_killed >= candidates[i].required_targets_killed
                    && o_cost <= c_cost
                    && (other.target_weight_killed > candidates[i].target_weight_killed
                        || other.required_targets_killed > candidates[i].required_targets_killed
                        || o_cost < c_cost)
            });
            candidates[i].pareto_status = if dominated {
                "DOMINATED"
            } else {
                "ON_FRONTIER"
            };
        }
    }

    let portfolios: Vec<Value> = if cohort_evaluable {
        lanes
            .iter()
            .map(|(lane_id, max_us)| {
                let mut selected_candidate_ids: Vec<String> = Vec::new();
                let mut selected_targets: HashSet<String> = HashSet::new();
                let mut steps: Vec<Value> = Vec::new();
                let mut cumulative_cost_us: i64 = 0;
                let mut cumulative_target_weight: i64 = 0;
                loop {
                    let remaining_budget = *max_us - cumulative_cost_us;
                    let mut choices: Vec<(&ProfileV2CandidateInternal, Vec<String>, i64)> =
                        candidates
                            .iter()
                            .filter(|c| {
                                !selected_candidate_ids.iter().any(|s| s == &c.id)
                                    && c.p95_us.is_some_and(|p| p <= remaining_budget)
                            })
                            .map(|c| {
                                let marginal_target_ids: Vec<String> = c
                                    .killed_target_ids
                                    .iter()
                                    .filter(|tid| !selected_targets.contains(tid.as_str()))
                                    .cloned()
                                    .collect();
                                let mw: i64 = marginal_target_ids
                                    .iter()
                                    .map(|tid| {
                                        target_weights.get(tid.as_str()).copied().unwrap_or(0)
                                    })
                                    .sum();
                                (c, marginal_target_ids, mw)
                            })
                            .filter(|(_, _, mw)| *mw > 0)
                            .collect();
                    choices.sort_by(|(lc, _, lmw), (rc, _, rmw)| {
                        let lcost = lc.p95_us.unwrap_or(0);
                        let rcost = rc.p95_us.unwrap_or(0);
                        if lcost == 0 || rcost == 0 {
                            if lcost == 0 && rcost != 0 {
                                return Ordering::Less;
                            }
                            if rcost == 0 && lcost != 0 {
                                return Ordering::Greater;
                            }
                        } else {
                            let lratio = (*lmw as i128) * (rcost as i128);
                            let rratio = (*rmw as i128) * (lcost as i128);
                            if lratio != rratio {
                                return if lratio > rratio {
                                    Ordering::Less
                                } else {
                                    Ordering::Greater
                                };
                            }
                        }
                        rmw.cmp(lmw)
                            .then_with(|| lcost.cmp(&rcost))
                            .then_with(|| lc.size_bytes.cmp(&rc.size_bytes))
                            .then_with(|| {
                                compare_ordinal(&lc.candidate_digest, &rc.candidate_digest)
                            })
                            .then_with(|| compare_ordinal(&lc.id, &rc.id))
                    });
                    let Some((choice, mut marginal_ids, mw)) = choices.into_iter().next() else {
                        break;
                    };
                    let choice_cost = choice.p95_us.unwrap_or(0);
                    selected_candidate_ids.push(choice.id.clone());
                    cumulative_cost_us += choice_cost;
                    cumulative_target_weight += mw;
                    for tid in &marginal_ids {
                        selected_targets.insert(tid.clone());
                    }
                    marginal_ids.sort_by(|a, b| compare_ordinal(a, b));
                    steps.push(json!({
                        "ordinal": steps.len() + 1,
                        "candidateId": choice.id,
                        "marginalTargetIds": marginal_ids,
                        "marginalTargetWeight": mw,
                        "candidateWarmTotalWallP95Us": choice_cost,
                        "cumulativeCostUs": cumulative_cost_us,
                        "cumulativeTargetWeight": cumulative_target_weight,
                    }));
                }
                let target_weight_permille = if total_target_weight == 0 {
                    0
                } else {
                    ((cumulative_target_weight as i128 * 1_000) / (total_target_weight as i128))
                        as i64
                };
                let req_killed = selected_targets
                    .iter()
                    .filter(|tid| required_target_ids.contains(tid.as_str()))
                    .count();
                json!({
                    "laneId": lane_id,
                    "maximumWarmTotalWallP95Us": max_us,
                    "costModel": "SUM_OF_INDIVIDUAL_P95",
                    "selectedCandidateIds": selected_candidate_ids,
                    "steps": steps,
                    "sumIndividualWarmTotalWallP95Us": cumulative_cost_us,
                    "targetWeight": cumulative_target_weight,
                    "targetWeightPermille": target_weight_permille,
                    "requiredTargetsKilled": req_killed,
                    "requiredTargetsTotal": required_target_ids.len(),
                })
            })
            .collect()
    } else {
        Vec::new()
    };

    let any_portfolio_selected = portfolios.iter().any(|p| {
        p.get("selectedCandidateIds")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
    });
    let status = if !scope_matches {
        "COMPARISON_SCOPE_MISMATCH"
    } else if any_warm_failure {
        "OBSERVED_BENCHMARK_FAILURE"
    } else if any_warm_insufficient {
        "INSUFFICIENT_TIMING_EVIDENCE"
    } else if any_portfolio_selected {
        "QUALIFIED"
    } else {
        "BUDGET_MISSED"
    };

    let public_candidates: Vec<Value> = candidates
        .iter()
        .map(|c| {
            json!({
                "id": c.id,
                "candidateDigest": c.candidate_digest,
                "evidenceStatus": "ELIGIBLE",
                "classification": c.classification,
                "status": c.status,
                "reasonCodes": c.reason_codes,
                "strength": {
                    "targetWeightKilled": c.target_weight_killed,
                    "totalTargetWeight": c.total_target_weight,
                    "targetWeightPermille": c.target_weight_permille,
                    "requiredTargetsKilled": c.required_targets_killed,
                    "requiredTargetsTotal": c.required_targets_total,
                    "killedTargetIds": c.killed_target_ids,
                },
                "consistency": {
                    "claim": c.consistency_claim,
                    "attempts": c.attempts,
                },
                "cost": {
                    "kind": "BENCHMARK_WARM_TOTAL_WALL_P95",
                    "acceptedSamples": c.accepted_samples,
                    "p95Us": c.p95_us,
                },
                "paretoStatus": c.pareto_status,
            })
        })
        .collect();

    let policy_digest = sha256_canonical(policy).map_err(EvidenceValidationError::new)?;
    let source_benchmark_digest = benchmark
        .get("artifactDigest")
        .and_then(Value::as_str)
        .unwrap_or_default();

    let mut base = Map::new();
    base.insert("schemaVersion".into(), Value::String("2.0.0".into()));
    base.insert("benchmarkArtifact".into(), benchmark.clone());
    base.insert(
        "sourceBenchmarkArtifactDigest".into(),
        Value::String(source_benchmark_digest.into()),
    );
    base.insert(
        "comparisonScopeDigest".into(),
        Value::String(benchmark_scope_digest.into()),
    );
    base.insert("policy".into(), policy.clone());
    base.insert("policyDigest".into(), Value::String(policy_digest));
    base.insert("status".into(), Value::String(status.into()));
    base.insert(
        "candidateUniverse".into(),
        json!({
            "kind": "SOURCE_SELECTED_ELIGIBLE",
            "candidateIds": selected_ids,
            "excludedEligibleCandidateIds": excluded_eligible_ids,
        }),
    );
    base.insert("candidates".into(), Value::Array(public_candidates));
    base.insert("portfolios".into(), Value::Array(portfolios));
    base.insert(
        "limitations".into(),
        json!([
            "The optimized universe is limited to source-selected eligible candidates benchmarked by the source artifact.",
            "Portfolio cost is the sum of individual warm total wall p95 values, not a measured portfolio p95.",
            "The profile does not alter the source TestForge VERIFIED decision.",
        ]),
    );
    let base_val = Value::Object(base);
    let report_digest = sha256_canonical(&base_val).map_err(EvidenceValidationError::new)?;
    let mut out = match base_val {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    out.insert("reportDigest".into(), Value::String(report_digest));
    Ok(Value::Object(out))
}

/// Port of `replayAgenticProfileV2(value)` (`src/core/index.ts:2731`).
pub fn replay_agentic_profile_v2(value: &Value) -> Value {
    let invalid = json!({
        "valid": false,
        "schemaValid": false,
        "sourceBenchmarkValid": false,
        "sourceBindingValid": false,
        "policyDigestValid": false,
        "reportDigestValid": false,
        "semanticsValid": false,
    });
    let Ok(report) = parse_agentic_profile_report_v2(value) else {
        return invalid;
    };
    let Some(benchmark) = report.get("benchmarkArtifact") else {
        return invalid;
    };
    let Some(policy) = report.get("policy") else {
        return invalid;
    };
    let source_benchmark_valid = replay_agentic_benchmark(benchmark)
        .get("valid")
        .and_then(Value::as_bool)
        == Some(true);
    let source_binding_valid = report.get("sourceBenchmarkArtifactDigest")
        == benchmark.get("artifactDigest")
        && report.get("comparisonScopeDigest") == benchmark.get("comparisonScopeDigest");
    let policy_digest_valid = report.get("policyDigest").and_then(Value::as_str)
        == sha256_canonical(policy).ok().as_deref();
    let report_digest_valid = report.get("reportDigest").and_then(Value::as_str)
        == sha256_canonical(&agentic_report_v2_projection(&report))
            .ok()
            .as_deref();
    let semantics_valid = create_agentic_profile_v2(&json!({
        "schemaVersion": "2.0.0",
        "benchmarkArtifact": benchmark,
        "policy": policy,
    }))
    .ok()
    .and_then(|expected| {
        let a = canonicalize(&report).ok()?;
        let b = canonicalize(&expected).ok()?;
        Some(a == b)
    })
    .unwrap_or(false);
    json!({
        "valid": source_benchmark_valid
            && source_binding_valid
            && policy_digest_valid
            && report_digest_valid
            && semantics_valid,
        "schemaValid": true,
        "sourceBenchmarkValid": source_benchmark_valid,
        "sourceBindingValid": source_binding_valid,
        "policyDigestValid": policy_digest_valid,
        "reportDigestValid": report_digest_valid,
        "semanticsValid": semantics_valid,
    })
}
