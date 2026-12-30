//! Agentic benchmark artifact creation and replay, plus benchmark acquisition replay.
//!
//! Port of `src/core/index.ts:2106-2476`.

use crate::canonical::{canonicalize, compare_ordinal, sha256_canonical};
use crate::contracts::parsers::agentic::{
    parse_agentic_benchmark_acquisition_result, parse_agentic_benchmark_artifact,
    parse_agentic_benchmark_request,
};
use crate::error::EvidenceValidationError;
use crate::evidence::{as_plain_object, replay_evidence_manifest};
use crate::profile::nearest_rank_i64;
use serde_json::{Map, Value, json};
use std::cmp::Ordering;

const BENCHMARK_PHASES: [&str; 4] = [
    "PREPARATION",
    "STARTUP",
    "COMPILE_OR_COLLECTION",
    "EXECUTION",
];

fn benchmark_source_binding_valid(request: &Value) -> bool {
    let Some(manifest) = request.get("sourceManifest") else {
        return false;
    };
    let Some(ref_world_id) = request.get("referenceWorldId").and_then(Value::as_str) else {
        return false;
    };
    if manifest
        .get("decision")
        .and_then(|d| d.get("status"))
        .and_then(Value::as_str)
        != Some("VERIFIED")
    {
        return false;
    }
    let ref_world_ok = manifest
        .get("worlds")
        .and_then(Value::as_array)
        .and_then(|worlds| {
            worlds
                .iter()
                .find(|w| w.get("id").and_then(Value::as_str) == Some(ref_world_id))
        })
        .is_some_and(|w| {
            w.get("kind").and_then(Value::as_str) == Some("REFERENCE")
                && w.get("required").and_then(Value::as_bool) == Some(true)
        });
    if !ref_world_ok {
        return false;
    }
    let ctx_world_ok = manifest
        .get("evidenceContext")
        .and_then(|ec| ec.get("worlds"))
        .and_then(Value::as_array)
        .is_some_and(|worlds| {
            worlds
                .iter()
                .any(|w| w.get("id").and_then(Value::as_str) == Some(ref_world_id))
        });
    if !ctx_world_ok {
        return false;
    }
    let Some(selected) = manifest
        .get("decision")
        .and_then(|d| d.get("selectedCandidateIds"))
        .and_then(Value::as_array)
    else {
        return false;
    };
    let Some(candidates) = manifest.get("candidates").and_then(Value::as_array) else {
        return false;
    };
    selected.iter().all(|id| {
        let Some(id_str) = id.as_str() else {
            return false;
        };
        candidates
            .iter()
            .find(|c| c.get("id").and_then(Value::as_str) == Some(id_str))
            .is_some_and(|c| c.get("status").and_then(Value::as_str) == Some("ELIGIBLE"))
    })
}

fn benchmark_comparison_scope_projection(
    request: &Value,
) -> Result<Value, EvidenceValidationError> {
    let ref_world_id = request
        .get("referenceWorldId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let ref_world = request
        .get("sourceManifest")
        .and_then(|m| m.get("evidenceContext"))
        .and_then(|ec| ec.get("worlds"))
        .and_then(Value::as_array)
        .and_then(|worlds| {
            worlds
                .iter()
                .find(|w| w.get("id").and_then(Value::as_str) == Some(ref_world_id))
        })
        .ok_or_else(|| EvidenceValidationError::new("AGENTIC_BENCHMARK_REFERENCE_WORLD_INVALID"))?;
    let fingerprint = request
        .get("fingerprint")
        .ok_or_else(|| EvidenceValidationError::new("AGENTIC_BENCHMARK_SOURCE_INVALID"))?;
    let protocol = request
        .get("protocol")
        .ok_or_else(|| EvidenceValidationError::new("AGENTIC_BENCHMARK_SOURCE_INVALID"))?;
    Ok(json!({
        "environmentId": fingerprint.get("environmentId").cloned().unwrap_or(Value::Null),
        "fingerprintDigest": sha256_canonical(fingerprint).map_err(EvidenceValidationError::new)?,
        "protocolDigest": sha256_canonical(protocol).map_err(EvidenceValidationError::new)?,
        "sourceDecisionDigest": request
            .get("sourceManifest")
            .and_then(|m| m.get("decisionDigest"))
            .cloned()
            .unwrap_or(Value::Null),
        "referenceWorldId": ref_world_id,
        "referenceWorldDigest": ref_world.get("digest").cloned().unwrap_or(Value::Null),
    }))
}

fn compare_benchmark_runs(left: &Value, right: &Value) -> Ordering {
    let l_cid = left
        .get("candidateId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let r_cid = right
        .get("candidateId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let l_regime = if left.get("regime").and_then(Value::as_str) == Some("COLD") {
        0u8
    } else {
        1u8
    };
    let r_regime = if right.get("regime").and_then(Value::as_str) == Some("COLD") {
        0u8
    } else {
        1u8
    };
    let l_role = if left.get("role").and_then(Value::as_str) == Some("WARMUP") {
        0u8
    } else {
        1u8
    };
    let r_role = if right.get("role").and_then(Value::as_str) == Some("WARMUP") {
        0u8
    } else {
        1u8
    };
    let l_ord = left.get("ordinal").and_then(Value::as_i64).unwrap_or(0);
    let r_ord = right.get("ordinal").and_then(Value::as_i64).unwrap_or(0);
    compare_ordinal(l_cid, r_cid)
        .then_with(|| l_regime.cmp(&r_regime))
        .then_with(|| l_role.cmp(&r_role))
        .then_with(|| l_ord.cmp(&r_ord))
}

fn benchmark_quantiles(values: &[i64]) -> Value {
    let mut sorted = values.to_vec();
    sorted.sort();
    let (Some(&min), Some(&max)) = (sorted.first(), sorted.last()) else {
        return Value::Null;
    };
    json!({
        "minimumUs": min,
        "p50Us": nearest_rank_i64(&sorted, 0.5).unwrap_or(min),
        "p95Us": nearest_rank_i64(&sorted, 0.95).unwrap_or(min),
        "maximumUs": max,
    })
}

fn summarize_candidate_regime(
    cid: &str,
    cdigest: &str,
    regime: &str,
    planned: i64,
    min_samples: usize,
    sorted_runs: &[Value],
) -> Value {
    let runs: Vec<&Value> = sorted_runs
        .iter()
        .filter(|r| {
            r.get("candidateId").and_then(Value::as_str) == Some(cid)
                && r.get("regime").and_then(Value::as_str) == Some(regime)
        })
        .collect();
    let measurements: Vec<&Value> = runs
        .iter()
        .copied()
        .filter(|r| r.get("role").and_then(Value::as_str) == Some("MEASUREMENT"))
        .collect();
    let accepted: Vec<&Value> = measurements
        .iter()
        .copied()
        .filter(|r| r.get("status").and_then(Value::as_str) == Some("COMPLETE"))
        .collect();
    let failed = runs
        .iter()
        .filter(|r| r.get("status").and_then(Value::as_str) == Some("INCOMPLETE"))
        .count();
    let warmup = runs
        .iter()
        .filter(|r| r.get("role").and_then(Value::as_str) == Some("WARMUP"))
        .count();
    let status = if failed > 0 {
        "OBSERVED_RUN_FAILURE"
    } else if accepted.len() < min_samples {
        "INSUFFICIENT_SAMPLES"
    } else {
        "MEASURED"
    };
    let cpu_values: Vec<i64> = accepted
        .iter()
        .filter_map(|r| r.get("cpuTimeUs").and_then(Value::as_i64))
        .collect();
    let cpu_availability = if cpu_values.is_empty() {
        "UNAVAILABLE"
    } else if cpu_values.len() == accepted.len() {
        "COMPLETE"
    } else {
        "PARTIAL"
    };
    let mut phase_map = Map::new();
    for phase in BENCHMARK_PHASES {
        let phase_vals: Vec<i64> = accepted
            .iter()
            .filter_map(|r| {
                r.get("phases")
                    .and_then(Value::as_array)?
                    .iter()
                    .find(|t| t.get("phase").and_then(Value::as_str) == Some(phase))?
                    .get("durationUs")
                    .and_then(Value::as_i64)
            })
            .collect();
        phase_map.insert(phase.into(), benchmark_quantiles(&phase_vals));
    }
    let total_vals: Vec<i64> = accepted
        .iter()
        .filter_map(|r| r.get("totalUs").and_then(Value::as_i64))
        .collect();
    json!({
        "candidateId": cid,
        "candidateDigest": cdigest,
        "regime": regime,
        "status": status,
        "counters": {
            "planned": planned,
            "recorded": measurements.len(),
            "accepted": accepted.len(),
            "failed": failed,
            "warmup": warmup,
        },
        "wall": {
            "total": benchmark_quantiles(&total_vals),
            "phases": Value::Object(phase_map),
        },
        "cpu": {
            "availability": cpu_availability,
            "quantiles": if cpu_availability == "COMPLETE" {
                benchmark_quantiles(&cpu_values)
            } else {
                Value::Null
            },
        },
    })
}

fn benchmark_summaries(request: &Value, sorted_runs: &[Value]) -> Vec<Value> {
    let manifest = request.get("sourceManifest");
    let candidates = manifest
        .and_then(|m| m.get("candidates"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut selected: Vec<&Value> = manifest
        .and_then(|m| m.get("decision"))
        .and_then(|d| d.get("selectedCandidateIds"))
        .and_then(Value::as_array)
        .map(|ids| {
            ids.iter()
                .filter_map(|id| {
                    let s = id.as_str()?;
                    candidates
                        .iter()
                        .find(|c| c.get("id").and_then(Value::as_str) == Some(s))
                })
                .collect()
        })
        .unwrap_or_default();
    selected.sort_by(|a, b| {
        compare_ordinal(
            a.get("id").and_then(Value::as_str).unwrap_or_default(),
            b.get("id").and_then(Value::as_str).unwrap_or_default(),
        )
    });

    let policy = request.get("policy");
    let cold_planned = policy
        .and_then(|p| p.get("coldMeasuredSamples"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let warm_planned = policy
        .and_then(|p| p.get("warmMeasuredSamples"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let min_samples = policy
        .and_then(|p| p.get("minimumMeasuredSamplesPerRegime"))
        .and_then(Value::as_i64)
        .unwrap_or(0) as usize;

    let mut out = Vec::new();
    for candidate in selected {
        let cid = candidate
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let cdigest = candidate
            .get("digest")
            .and_then(Value::as_str)
            .unwrap_or_default();
        for (regime, planned) in [("COLD", cold_planned), ("WARM", warm_planned)] {
            out.push(summarize_candidate_regime(
                cid,
                cdigest,
                regime,
                planned,
                min_samples,
                sorted_runs,
            ));
        }
    }
    out
}

fn benchmark_artifact_projection(artifact: &Value) -> Value {
    let mut map = artifact.as_object().cloned().unwrap_or_default();
    map.shift_remove("artifactDigest");
    Value::Object(map)
}

/// Port of `createAgenticBenchmark(request)` (`src/core/index.ts:2244`).
pub fn create_agentic_benchmark(request_value: &Value) -> Result<Value, EvidenceValidationError> {
    let request = parse_agentic_benchmark_request(request_value)?;
    let source_manifest = request
        .get("sourceManifest")
        .ok_or_else(|| EvidenceValidationError::new("AGENTIC_BENCHMARK_SOURCE_INVALID"))?;
    if !replay_evidence_manifest(source_manifest).valid {
        return Err(EvidenceValidationError::new(
            "AGENTIC_BENCHMARK_SOURCE_INVALID",
        ));
    }
    if !benchmark_source_binding_valid(&request) {
        return Err(EvidenceValidationError::new(
            "AGENTIC_BENCHMARK_SOURCE_BINDING_INVALID",
        ));
    }
    let mut runs = request
        .get("runs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    runs.sort_by(compare_benchmark_runs);

    let policy = request
        .get("policy")
        .ok_or_else(|| EvidenceValidationError::new("AGENTIC_BENCHMARK_SOURCE_INVALID"))?;
    let protocol = request
        .get("protocol")
        .ok_or_else(|| EvidenceValidationError::new("AGENTIC_BENCHMARK_SOURCE_INVALID"))?;
    let fingerprint = request
        .get("fingerprint")
        .ok_or_else(|| EvidenceValidationError::new("AGENTIC_BENCHMARK_SOURCE_INVALID"))?;
    let scope_proj = benchmark_comparison_scope_projection(&request)?;

    let summaries = benchmark_summaries(&request, &runs);

    let base = json!({
        "schemaVersion": "1.0.0",
        "sourceManifest": source_manifest,
        "sourceArtifactDigest": source_manifest.get("artifactDigest").cloned().unwrap_or(Value::Null),
        "sourceDecisionDigest": source_manifest.get("decisionDigest").cloned().unwrap_or(Value::Null),
        "referenceWorldId": request.get("referenceWorldId").cloned().unwrap_or(Value::Null),
        "policy": policy,
        "protocol": protocol,
        "fingerprint": fingerprint,
        "policyDigest": sha256_canonical(policy).map_err(EvidenceValidationError::new)?,
        "protocolDigest": sha256_canonical(protocol).map_err(EvidenceValidationError::new)?,
        "fingerprintDigest": sha256_canonical(fingerprint).map_err(EvidenceValidationError::new)?,
        "comparisonScopeDigest": sha256_canonical(&scope_proj).map_err(EvidenceValidationError::new)?,
        "runs": runs,
        "summaries": summaries,
        "limitations": [
            "UNSANDBOXED measurements are trusted-local operational evidence.",
            "Benchmark comparisons are valid only within the declared comparison scope.",
            "Observed timings do not alter the source TestForge VERIFIED decision.",
        ],
    });
    let artifact_digest = sha256_canonical(&base).map_err(EvidenceValidationError::new)?;
    let mut out = match base {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    out.insert("artifactDigest".into(), Value::String(artifact_digest));
    Ok(Value::Object(out))
}

/// Port of `replayAgenticBenchmark(value)` (`src/core/index.ts:2278`).
pub fn replay_agentic_benchmark(value: &Value) -> Value {
    let invalid = json!({
        "valid": false,
        "schemaValid": false,
        "sourceManifestValid": false,
        "sourceBindingValid": false,
        "policyDigestValid": false,
        "protocolDigestValid": false,
        "fingerprintDigestValid": false,
        "comparisonScopeDigestValid": false,
        "artifactDigestValid": false,
        "summarySemanticsValid": false,
    });
    let Ok(artifact) = parse_agentic_benchmark_artifact(value) else {
        return invalid;
    };
    let Some(source_manifest) = artifact.get("sourceManifest") else {
        return invalid;
    };
    let request = json!({
        "schemaVersion": artifact.get("schemaVersion").cloned().unwrap_or(Value::Null),
        "sourceManifest": source_manifest,
        "referenceWorldId": artifact.get("referenceWorldId").cloned().unwrap_or(Value::Null),
        "policy": artifact.get("policy").cloned().unwrap_or(Value::Null),
        "protocol": artifact.get("protocol").cloned().unwrap_or(Value::Null),
        "fingerprint": artifact.get("fingerprint").cloned().unwrap_or(Value::Null),
        "runs": artifact.get("runs").cloned().unwrap_or_else(|| json!([])),
    });

    let source_manifest_valid = replay_evidence_manifest(source_manifest).valid;
    let source_binding_valid = benchmark_source_binding_valid(&request)
        && artifact.get("sourceArtifactDigest") == source_manifest.get("artifactDigest")
        && artifact.get("sourceDecisionDigest") == source_manifest.get("decisionDigest");
    let policy_digest_valid = artifact.get("policyDigest").and_then(Value::as_str)
        == artifact
            .get("policy")
            .and_then(|p| sha256_canonical(p).ok())
            .as_deref();
    let protocol_digest_valid = artifact.get("protocolDigest").and_then(Value::as_str)
        == artifact
            .get("protocol")
            .and_then(|p| sha256_canonical(p).ok())
            .as_deref();
    let fingerprint_digest_valid = artifact.get("fingerprintDigest").and_then(Value::as_str)
        == artifact
            .get("fingerprint")
            .and_then(|f| sha256_canonical(f).ok())
            .as_deref();
    let comparison_scope_digest_valid = benchmark_comparison_scope_projection(&request)
        .ok()
        .and_then(|proj| sha256_canonical(&proj).ok())
        .as_deref()
        == artifact
            .get("comparisonScopeDigest")
            .and_then(Value::as_str);
    let artifact_digest_valid = artifact.get("artifactDigest").and_then(Value::as_str)
        == sha256_canonical(&benchmark_artifact_projection(&artifact))
            .ok()
            .as_deref();
    let summary_semantics_valid = create_agentic_benchmark(&request)
        .ok()
        .and_then(|expected| {
            let runs_eq = canonicalize(artifact.get("runs")?).ok()?
                == canonicalize(expected.get("runs")?).ok()?;
            let sum_eq = canonicalize(artifact.get("summaries")?).ok()?
                == canonicalize(expected.get("summaries")?).ok()?;
            let lim_eq = canonicalize(artifact.get("limitations")?).ok()?
                == canonicalize(expected.get("limitations")?).ok()?;
            Some(runs_eq && sum_eq && lim_eq)
        })
        .unwrap_or(false);

    let valid = source_manifest_valid
        && source_binding_valid
        && policy_digest_valid
        && protocol_digest_valid
        && fingerprint_digest_valid
        && comparison_scope_digest_valid
        && artifact_digest_valid
        && summary_semantics_valid;
    json!({
        "valid": valid,
        "schemaValid": true,
        "sourceManifestValid": source_manifest_valid,
        "sourceBindingValid": source_binding_valid,
        "policyDigestValid": policy_digest_valid,
        "protocolDigestValid": protocol_digest_valid,
        "fingerprintDigestValid": fingerprint_digest_valid,
        "comparisonScopeDigestValid": comparison_scope_digest_valid,
        "artifactDigestValid": artifact_digest_valid,
        "summarySemanticsValid": summary_semantics_valid,
    })
}

fn acquisition_context_binding_valid(
    result: &Value,
    source_manifest: &Value,
    benchmark_artifact: Option<&Value>,
) -> bool {
    (|| -> Option<bool> {
        let ctx = result.get("acquisitionContext")?;
        let adapter_cfg = source_manifest
            .get("evidenceContext")?
            .get("adapter")?
            .get("configuration")?;
        let cfg_obj = as_plain_object(adapter_cfg)?;
        let ref_world_id = ctx.get("referenceWorldId")?.as_str()?;
        let dep_files = ctx.get("dependencyFiles")?;
        let ctx_adapter = ctx.get("adapter")?;

        let base_ok = ctx.get("snapshotRepositoryDigest")
            == source_manifest.get("repositoryDigest")
            && source_manifest.get("worlds")?.as_array()?.iter().any(|w| {
                w.get("id").and_then(Value::as_str) == Some(ref_world_id)
                    && w.get("kind").and_then(Value::as_str) == Some("REFERENCE")
                    && w.get("required").and_then(Value::as_bool) == Some(true)
            })
            && ctx.get("dependencyGraphDigest").and_then(Value::as_str)
                == sha256_canonical(dep_files).ok().as_deref()
            && cfg_obj.get("kind").and_then(Value::as_str) == Some("testforge-command")
            && cfg_obj.get("executable") == ctx_adapter.get("executable")
            && canonicalize(cfg_obj.get("arguments")?).ok()
                == canonicalize(ctx_adapter.get("arguments")?).ok();
        if !base_ok {
            return Some(false);
        }
        let Some(ba) = benchmark_artifact else {
            return Some(false);
        };
        let phase_adapter = ba
            .get("fingerprint")?
            .get("tools")?
            .as_array()?
            .iter()
            .find(|t| t.get("role").and_then(Value::as_str) == Some("phase-adapter"))?;
        let expected_cfg_digest = sha256_canonical(&json!({
            "arguments": ctx_adapter.get("arguments")?.clone(),
            "identityFilePath": ctx_adapter.get("identityFilePath")?.clone(),
            "identityDigest": ctx_adapter.get("identityDigest")?.clone(),
        }))
        .ok()?;
        Some(
            ctx.get("referenceWorldId") == ba.get("referenceWorldId")
                && canonicalize(ctx.get("candidateIds")?).ok()
                    == canonicalize(
                        source_manifest
                            .get("decision")?
                            .get("selectedCandidateIds")?,
                    )
                    .ok()
                && ctx.get("dependencyGraphDigest")
                    == ba.get("fingerprint")?.get("dependencyGraphDigest")
                && ctx_adapter.get("identityDigest")
                    == ba.get("fingerprint")?.get("phaseReporterDigest")
                && phase_adapter.get("digest") == ctx_adapter.get("executableDigest")
                && phase_adapter
                    .get("configurationDigest")
                    .and_then(Value::as_str)
                    == Some(expected_cfg_digest.as_str()),
        )
    })()
    .unwrap_or(false)
}

fn expected_acquisition_status(
    source_manifest_valid: bool,
    source_manifest: &Value,
    benchmark_artifact: Option<&Value>,
) -> Option<&'static str> {
    if source_manifest_valid
        && source_manifest
            .get("decision")
            .and_then(|d| d.get("status"))
            .and_then(Value::as_str)
            != Some("VERIFIED")
    {
        return Some("SOURCE_NOT_VERIFIED");
    }
    if source_manifest_valid && benchmark_artifact.is_some() {
        let summaries = benchmark_artifact
            .and_then(|ba| ba.get("summaries"))
            .and_then(Value::as_array);
        let has_fail = summaries.is_some_and(|arr| {
            arr.iter()
                .any(|s| s.get("status").and_then(Value::as_str) == Some("OBSERVED_RUN_FAILURE"))
        });
        let has_insuff = summaries.is_some_and(|arr| {
            arr.iter()
                .any(|s| s.get("status").and_then(Value::as_str) == Some("INSUFFICIENT_SAMPLES"))
        });
        return Some(if has_fail {
            "OBSERVED_RUN_FAILURE"
        } else if has_insuff {
            "INSUFFICIENT_SAMPLES"
        } else {
            "COMPLETE"
        });
    }
    None
}

/// Port of `replayAgenticBenchmarkAcquisition(value)` (`src/core/index.ts:2357`).
pub fn replay_agentic_benchmark_acquisition(value: &Value) -> Value {
    let invalid = json!({
        "valid": false,
        "schemaValid": false,
        "sourceManifestValid": false,
        "sourceBindingValid": false,
        "artifactReplayValid": false,
        "contextBindingValid": false,
        "resultDigestValid": false,
        "statusSemanticsValid": false,
    });
    let Ok(result) = parse_agentic_benchmark_acquisition_result(value) else {
        return invalid;
    };
    let Some(source_manifest) = result.get("sourceManifest") else {
        return invalid;
    };
    let status = result
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let benchmark_artifact = result.get("benchmarkArtifact").filter(|v| !v.is_null());

    let source_manifest_valid = replay_evidence_manifest(source_manifest).valid;
    let artifact_replay_valid = match benchmark_artifact {
        None => status == "SOURCE_NOT_VERIFIED",
        Some(ba) => {
            replay_agentic_benchmark(ba)
                .get("valid")
                .and_then(Value::as_bool)
                == Some(true)
        }
    };
    let source_binding_valid = match benchmark_artifact {
        None => status == "SOURCE_NOT_VERIFIED",
        Some(ba) => {
            ba.get("sourceManifest")
                .and_then(|sm| canonicalize(sm).ok())
                == canonicalize(source_manifest).ok()
                && ba.get("sourceArtifactDigest") == source_manifest.get("artifactDigest")
                && ba.get("sourceDecisionDigest") == source_manifest.get("decisionDigest")
        }
    };
    let context_binding_valid =
        acquisition_context_binding_valid(&result, source_manifest, benchmark_artifact);

    let mut proj = result.as_object().cloned().unwrap_or_default();
    proj.shift_remove("resultDigest");
    let result_digest_valid = result.get("resultDigest").and_then(Value::as_str)
        == sha256_canonical(&Value::Object(proj)).ok().as_deref();

    let expected_status =
        expected_acquisition_status(source_manifest_valid, source_manifest, benchmark_artifact);
    let status_semantics_valid = match expected_status {
        Some(exp) => {
            let exp_reason = json!([if exp == "COMPLETE" {
                "ACQUISITION_COMPLETE"
            } else {
                exp
            }]);
            exp == status
                && result
                    .get("reasonCodes")
                    .and_then(|rc| canonicalize(rc).ok())
                    == canonicalize(&exp_reason).ok()
                && if exp == "SOURCE_NOT_VERIFIED" {
                    benchmark_artifact.is_none()
                } else {
                    benchmark_artifact.is_some()
                }
        }
        None => false,
    };

    let valid = source_manifest_valid
        && source_binding_valid
        && artifact_replay_valid
        && context_binding_valid
        && result_digest_valid
        && status_semantics_valid;
    json!({
        "valid": valid,
        "schemaValid": true,
        "sourceManifestValid": source_manifest_valid,
        "sourceBindingValid": source_binding_valid,
        "artifactReplayValid": artifact_replay_valid,
        "contextBindingValid": context_binding_valid,
        "resultDigestValid": result_digest_valid,
        "statusSemanticsValid": status_semantics_valid,
    })
}
