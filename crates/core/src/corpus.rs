//! Agentic corpus allocation, commitment/reveal, experiment plan, and experiment artifact replay.
//!
//! Port of `src/core/index.ts:2784-3973`.

use crate::canonical::{canonicalize, compare_ordinal, sha256_bytes, sha256_canonical, sha256_str};
use crate::contracts::parsers::agentic::{
    parse_agentic_corpus_allocation, parse_agentic_corpus_allocation_commitment,
    parse_agentic_corpus_allocation_request, parse_agentic_corpus_allocation_reveal,
    parse_agentic_corpus_experiment_artifact, parse_agentic_corpus_experiment_plan,
    parse_agentic_corpus_experiment_receipt, parse_agentic_corpus_experiment_replay_request,
    parse_agentic_corpus_experiment_request, parse_agentic_corpus_experiment_structured_result,
    parse_agentic_corpus_trust_policy,
};
use crate::error::EvidenceValidationError;
use crate::evidence::{as_plain_object, is_sha256_digest};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};

pub const AGENTIC_CORPUS_ALLOCATION_ALGORITHM: &str = "SHA256_ASCENDING_SPLIT_V1";
const AGENTIC_CORPUS_ALLOCATION_DOMAIN: &str = "TESTFORGE_CORPUS_ALLOCATION_V1";
const AGENTIC_CORPUS_EXPERIMENT_PAYLOAD_SCHEMA_ID: &str =
    "https://testforge.dev/payloads/agentic-corpus-experiment-h3.v1.json";
const ALLOCATION_SHARE_DOMAIN: &str = "TESTFORGE_CORPUS_ALLOCATION_SHARE_V1";
const ALLOCATION_SEED_DOMAIN: &str = "TESTFORGE_CORPUS_ALLOCATION_FINAL_SEED_V1";

const MAX_SAFE_INTEGER_I128: i128 = 9_007_199_254_740_991;

fn corpus_allocation_projection(allocation: &Value) -> Value {
    let mut map = allocation.as_object().cloned().unwrap_or_default();
    map.shift_remove("allocationDigest");
    Value::Object(map)
}

/// Port of `agenticCorpusAllocationDigest(allocation)` (`src/core/index.ts:2797`).
pub fn agentic_corpus_allocation_digest(allocation: &Value) -> Result<String, String> {
    sha256_canonical(&corpus_allocation_projection(allocation))
}

fn corpus_allocation_score(seed_digest: &str, case_id: &str) -> String {
    sha256_str(&format!(
        "{AGENTIC_CORPUS_ALLOCATION_DOMAIN}\0{seed_digest}\0{case_id}"
    ))
}

#[derive(Clone)]
struct ScoredCase {
    case_id: String,
    source_id: String,
    source_identity_digest: String,
    score_digest: String,
}

fn score_allocation_stratum(
    stratum: &Value,
    seed_digest: &str,
) -> (Value, Vec<ScoredCase>, Vec<String>, i64) {
    let source_id = stratum
        .get("sourceId")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let source_identity_digest = stratum
        .get("sourceIdentityDigest")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let calibration_count = stratum
        .get("calibrationCount")
        .and_then(Value::as_i64)
        .unwrap_or(0);

    let case_ids: Vec<String> = stratum
        .get("caseIds")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let mut scored: Vec<ScoredCase> = case_ids
        .iter()
        .map(|case_id| ScoredCase {
            case_id: case_id.clone(),
            source_id: source_id.clone(),
            source_identity_digest: source_identity_digest.clone(),
            score_digest: corpus_allocation_score(seed_digest, case_id),
        })
        .collect();
    scored.sort_by(|l, r| {
        compare_ordinal(&l.score_digest, &r.score_digest)
            .then_with(|| compare_ordinal(&l.case_id, &r.case_id))
    });

    let mut source_case_ids = case_ids;
    source_case_ids.sort_by(|a, b| compare_ordinal(a, b));
    let split_at = (calibration_count.max(0) as usize).min(scored.len());
    let cal_ids: Vec<String> = scored
        .get(..split_at)
        .unwrap_or(&[])
        .iter()
        .map(|s| s.case_id.clone())
        .collect();
    let hold_ids: Vec<String> = scored
        .get(split_at..)
        .unwrap_or(&[])
        .iter()
        .map(|s| s.case_id.clone())
        .collect();
    let stratum_json = json!({
        "sourceId": source_id,
        "sourceIdentityDigest": source_identity_digest,
        "calibrationCount": calibration_count,
        "sourceCaseIds": source_case_ids,
        "calibrationCaseIds": cal_ids,
        "holdoutCaseIds": hold_ids,
    });
    (stratum_json, scored, cal_ids, calibration_count)
}

fn build_allocation_assignments(
    all_scored: &[ScoredCase],
    calibration_set: &HashSet<String>,
) -> (Vec<String>, Vec<String>, Vec<Value>) {
    let mut calibration_case_ids = Vec::new();
    let mut holdout_case_ids = Vec::new();
    let mut assignments = Vec::with_capacity(all_scored.len());
    for item in all_scored {
        let partition = if calibration_set.contains(&item.case_id) {
            calibration_case_ids.push(item.case_id.clone());
            "CALIBRATION"
        } else {
            holdout_case_ids.push(item.case_id.clone());
            "HOLDOUT"
        };
        assignments.push(json!({
            "caseId": item.case_id,
            "sourceId": item.source_id,
            "sourceIdentityDigest": item.source_identity_digest,
            "scoreDigest": item.score_digest,
            "partition": partition,
        }));
    }
    (calibration_case_ids, holdout_case_ids, assignments)
}

/// Port of `createAgenticCorpusAllocation(request)` (`src/core/index.ts:2807`).
pub fn create_agentic_corpus_allocation(
    request_value: &Value,
) -> Result<Value, EvidenceValidationError> {
    let parsed = parse_agentic_corpus_allocation_request(request_value)?;
    let allocation_id = parsed
        .get("allocationId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let seed_digest = parsed
        .get("seedDigest")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mut requested_strata = parsed
        .get("strata")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    requested_strata.sort_by(|left, right| {
        compare_ordinal(
            left.get("sourceId")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            right
                .get("sourceId")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )
        .then_with(|| {
            compare_ordinal(
                left.get("sourceIdentityDigest")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                right
                    .get("sourceIdentityDigest")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )
        })
    });

    let mut strata_out = Vec::with_capacity(requested_strata.len());
    let mut all_scored: Vec<ScoredCase> = Vec::new();
    let mut calibration_set: HashSet<String> = HashSet::new();
    let mut total_calibration_count: i64 = 0;

    for stratum in &requested_strata {
        let (stratum_json, scored, cal_ids, calibration_count) =
            score_allocation_stratum(stratum, seed_digest);
        total_calibration_count += calibration_count;
        calibration_set.extend(cal_ids);
        all_scored.extend(scored);
        strata_out.push(stratum_json);
    }

    all_scored.sort_by(|l, r| {
        compare_ordinal(&l.score_digest, &r.score_digest)
            .then_with(|| compare_ordinal(&l.case_id, &r.case_id))
    });

    let mut source_case_ids: Vec<String> = all_scored.iter().map(|s| s.case_id.clone()).collect();
    source_case_ids.sort_by(|a, b| compare_ordinal(a, b));

    let (calibration_case_ids, holdout_case_ids, assignments) =
        build_allocation_assignments(&all_scored, &calibration_set);

    let projection = json!({
        "schemaVersion": "1.0.0",
        "allocationId": allocation_id,
        "algorithm": AGENTIC_CORPUS_ALLOCATION_ALGORITHM,
        "seedDigest": seed_digest,
        "calibrationCount": total_calibration_count,
        "sourceCaseIds": source_case_ids,
        "strata": strata_out,
        "calibrationCaseIds": calibration_case_ids,
        "holdoutCaseIds": holdout_case_ids,
        "assignments": assignments,
    });
    let digest =
        agentic_corpus_allocation_digest(&projection).map_err(EvidenceValidationError::new)?;
    let mut full = match projection {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    full.insert("allocationDigest".into(), Value::String(digest));
    Ok(parse_agentic_corpus_allocation(&Value::Object(full))?)
}

/// Port of `replayAgenticCorpusAllocation(allocation)` (`src/core/index.ts:2880`).
pub fn replay_agentic_corpus_allocation(allocation: &Value) -> Value {
    let invalid = json!({
        "valid": false,
        "schemaValid": false,
        "allocationDigestValid": false,
        "sourceCaseIdsValid": false,
        "assignmentScoresValid": false,
        "partitionSemanticsValid": false,
    });
    let Ok(parsed) = parse_agentic_corpus_allocation(allocation) else {
        return invalid;
    };
    let req_strata: Vec<Value> = parsed
        .get("strata")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|s| {
                    json!({
                        "sourceId": s.get("sourceId").cloned().unwrap_or(Value::Null),
                        "sourceIdentityDigest": s.get("sourceIdentityDigest").cloned().unwrap_or(Value::Null),
                        "calibrationCount": s.get("calibrationCount").cloned().unwrap_or(Value::Null),
                        "caseIds": s.get("sourceCaseIds").cloned().unwrap_or_else(|| json!([])),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let Ok(expected) = create_agentic_corpus_allocation(&json!({
        "schemaVersion": parsed.get("schemaVersion").cloned().unwrap_or(Value::Null),
        "allocationId": parsed.get("allocationId").cloned().unwrap_or(Value::Null),
        "seedDigest": parsed.get("seedDigest").cloned().unwrap_or(Value::Null),
        "strata": req_strata,
    })) else {
        return invalid;
    };

    let allocation_digest_valid = parsed.get("allocationDigest").and_then(Value::as_str)
        == agentic_corpus_allocation_digest(&parsed).ok().as_deref();
    let source_case_ids_valid = parsed
        .get("sourceCaseIds")
        .and_then(|v| canonicalize(v).ok())
        == expected
            .get("sourceCaseIds")
            .and_then(|v| canonicalize(v).ok());

    let project_scores = |doc: &Value| -> Option<String> {
        let items: Vec<Value> = doc
            .get("assignments")?
            .as_array()?
            .iter()
            .map(|a| {
                json!({
                    "caseId": a.get("caseId").cloned().unwrap_or(Value::Null),
                    "sourceId": a.get("sourceId").cloned().unwrap_or(Value::Null),
                    "sourceIdentityDigest": a.get("sourceIdentityDigest").cloned().unwrap_or(Value::Null),
                    "scoreDigest": a.get("scoreDigest").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        canonicalize(&Value::Array(items)).ok()
    };
    let assignment_scores_valid = project_scores(&parsed) == project_scores(&expected);

    let project_partitions = |doc: &Value| -> Option<String> {
        let items: Vec<Value> = doc
            .get("assignments")?
            .as_array()?
            .iter()
            .map(|a| {
                json!({
                    "caseId": a.get("caseId").cloned().unwrap_or(Value::Null),
                    "partition": a.get("partition").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        canonicalize(&Value::Array(items)).ok()
    };
    let partition_semantics_valid = parsed.get("strata").and_then(|v| canonicalize(v).ok())
        == expected.get("strata").and_then(|v| canonicalize(v).ok())
        && parsed
            .get("calibrationCaseIds")
            .and_then(|v| canonicalize(v).ok())
            == expected
                .get("calibrationCaseIds")
                .and_then(|v| canonicalize(v).ok())
        && parsed
            .get("holdoutCaseIds")
            .and_then(|v| canonicalize(v).ok())
            == expected
                .get("holdoutCaseIds")
                .and_then(|v| canonicalize(v).ok())
        && project_partitions(&parsed) == project_partitions(&expected);

    let valid = allocation_digest_valid
        && source_case_ids_valid
        && assignment_scores_valid
        && partition_semantics_valid;
    json!({
        "valid": valid,
        "schemaValid": true,
        "allocationDigestValid": allocation_digest_valid,
        "sourceCaseIdsValid": source_case_ids_valid,
        "assignmentScoresValid": assignment_scores_valid,
        "partitionSemanticsValid": partition_semantics_valid,
    })
}

fn length_prefix(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + bytes.len());
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    out
}

fn decode_base64_url(value: &str) -> Option<Vec<u8>> {
    if value.is_empty() {
        return None;
    }
    let mut output = Vec::with_capacity((value.len() * 3) / 4);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in value.bytes() {
        let index: u32 = match byte {
            b'A'..=b'Z' => (byte - b'A') as u32,
            b'a'..=b'z' => (byte - b'a') as u32 + 26,
            b'0'..=b'9' => (byte - b'0') as u32 + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | index;
        bits += 6;
        while bits >= 8 {
            bits -= 8;
            output.push(((buffer >> bits) & 0xff) as u8);
            buffer &= (1u32 << bits) - 1;
        }
    }
    if bits > 0 && buffer != 0 {
        return None;
    }
    Some(output)
}

fn allocation_commitment_signing_projection(commitment: &Value) -> Value {
    let signers: Vec<Value> = commitment
        .get("signers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|s| {
                    let mut m = s.as_object().cloned().unwrap_or_default();
                    m.shift_remove("signature");
                    Value::Object(m)
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "schemaVersion": commitment.get("schemaVersion").cloned().unwrap_or(Value::Null),
        "commitmentVersion": commitment.get("commitmentVersion").cloned().unwrap_or(Value::Null),
        "commitmentId": commitment.get("commitmentId").cloned().unwrap_or(Value::Null),
        "allocationId": commitment.get("allocationId").cloned().unwrap_or(Value::Null),
        "trustPolicyDigest": commitment.get("trustPolicyDigest").cloned().unwrap_or(Value::Null),
        "caseSet": commitment.get("caseSet").cloned().unwrap_or(Value::Null),
        "strata": commitment.get("strata").cloned().unwrap_or(Value::Null),
        "signers": signers,
    })
}

/// Port of `agenticCorpusAllocationCommitmentSigningBytes(commitment)` (`src/core/index.ts:3008`).
pub fn agentic_corpus_allocation_commitment_signing_bytes(
    commitment: &Value,
) -> Result<Vec<u8>, String> {
    let canonical = canonicalize(&allocation_commitment_signing_projection(commitment))?;
    Ok(canonical.into_bytes())
}

/// Port of `agenticCorpusAllocationCommitmentDigest(commitment)` (`src/core/index.ts:3014`).
pub fn agentic_corpus_allocation_commitment_digest(commitment: &Value) -> Result<String, String> {
    let mut map = commitment.as_object().cloned().unwrap_or_default();
    map.shift_remove("commitmentDigest");
    sha256_canonical(&Value::Object(map))
}

/// Port of `agenticCorpusAllocationRevealDigest(reveal)` (`src/core/index.ts:3024`).
pub fn agentic_corpus_allocation_reveal_digest(reveal: &Value) -> Result<String, String> {
    let mut map = reveal.as_object().cloned().unwrap_or_default();
    map.shift_remove("revealDigest");
    sha256_canonical(&Value::Object(map))
}

/// Port of `agenticCorpusAllocationShareCommitmentDigest(keyId, secret)` (`src/core/index.ts:3031`).
pub fn agentic_corpus_allocation_share_commitment_digest(
    key_id: &str,
    secret: &str,
) -> Result<String, String> {
    let secret_bytes = decode_base64_url(secret)
        .filter(|b| b.len() == 32)
        .ok_or_else(|| "TypeError: ALLOCATION_SHARE_INVALID".to_string())?;
    let mut buf = Vec::new();
    buf.extend_from_slice(ALLOCATION_SHARE_DOMAIN.as_bytes());
    buf.extend_from_slice(&length_prefix(key_id.as_bytes()));
    buf.extend_from_slice(&length_prefix(&secret_bytes));
    Ok(sha256_bytes(&buf))
}

/// Port of `agenticCorpusAllocationFinalSeedDigest(reveal)` (`src/core/index.ts:3046`).
pub fn agentic_corpus_allocation_final_seed_digest(reveal: &Value) -> Result<String, String> {
    let mut shares = reveal
        .get("shares")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| "TypeError: ALLOCATION_SHARE_INVALID".to_string())?;
    shares.sort_by(|l, r| {
        compare_ordinal(
            l.get("keyId").and_then(Value::as_str).unwrap_or_default(),
            r.get("keyId").and_then(Value::as_str).unwrap_or_default(),
        )
    });
    let mut decoded_shares = Vec::with_capacity(shares.len());
    for share in &shares {
        let secret = share
            .get("secret")
            .and_then(Value::as_str)
            .ok_or_else(|| "TypeError: ALLOCATION_SHARE_INVALID".to_string())?;
        let bytes = decode_base64_url(secret)
            .filter(|b| b.len() == 32)
            .ok_or_else(|| "TypeError: ALLOCATION_SHARE_INVALID".to_string())?;
        decoded_shares.push(bytes);
    }
    let mut buf = Vec::new();
    buf.extend_from_slice(ALLOCATION_SEED_DOMAIN.as_bytes());
    for bytes in &decoded_shares {
        buf.extend_from_slice(&length_prefix(bytes));
    }
    Ok(sha256_bytes(&buf))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusAllocationCommitmentSignatureResult {
    pub valid: bool,
    pub principals_distinct: bool,
}

pub struct AgenticCorpusAllocationCommitmentReplayInput<'a> {
    pub commitment: Option<&'a Value>,
    pub reveal: Option<&'a Value>,
    pub allocation: Option<&'a Value>,
    pub trust_policy: Option<&'a Value>,
    pub expected_trust_policy_digest: Option<&'a str>,
    pub expected_allocation_commitment_digest: Option<&'a str>,
}

fn is_commitment_case_set_canonical(case_set: &[Value], strata: &[Value]) -> bool {
    let mut sorted_case_set = case_set.to_vec();
    sorted_case_set.sort_by(|l, r| {
        compare_ordinal(
            l.get("caseId").and_then(Value::as_str).unwrap_or_default(),
            r.get("caseId").and_then(Value::as_str).unwrap_or_default(),
        )
    });
    let mut sorted_strata = strata.to_vec();
    sorted_strata.sort_by(|l, r| {
        compare_ordinal(
            l.get("sourceId")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            r.get("sourceId")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )
        .then_with(|| {
            compare_ordinal(
                l.get("sourceIdentityDigest")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                r.get("sourceIdentityDigest")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )
        })
    });
    canonicalize(&Value::Array(case_set.to_vec())).ok()
        == canonicalize(&Value::Array(sorted_case_set)).ok()
        && canonicalize(&Value::Array(strata.to_vec())).ok()
            == canonicalize(&Value::Array(sorted_strata)).ok()
}

fn is_commitment_reveal_valid(commitment: &Value, reveal: &Value) -> bool {
    let reveal_shares = reveal
        .get("shares")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let reveal_by_key: HashMap<&str, &Value> = reveal_shares
        .iter()
        .filter_map(|s| Some((s.get("keyId")?.as_str()?, s)))
        .collect();
    let signers = commitment
        .get("signers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    reveal.get("commitmentDigest") == commitment.get("commitmentDigest")
        && reveal.get("revealDigest").and_then(Value::as_str)
            == agentic_corpus_allocation_reveal_digest(reveal)
                .ok()
                .as_deref()
        && signers.iter().all(|signer| {
            let Some(key_id) = signer.get("keyId").and_then(Value::as_str) else {
                return false;
            };
            let Some(expected_share_digest) =
                signer.get("shareCommitmentDigest").and_then(Value::as_str)
            else {
                return false;
            };
            let Some(secret) = reveal_by_key
                .get(key_id)
                .and_then(|s| s.get("secret"))
                .and_then(Value::as_str)
            else {
                return false;
            };
            agentic_corpus_allocation_share_commitment_digest(key_id, secret)
                .is_ok_and(|d| d == expected_share_digest)
        })
}

fn derive_expected_committed_allocation(
    commitment: &Value,
    reveal: &Value,
    allocation: &Value,
    case_set: &[Value],
    strata: &[Value],
) -> (bool, Option<Value>) {
    let mut final_seed_digest_valid = false;
    let expected_allocation = agentic_corpus_allocation_final_seed_digest(reveal)
        .ok()
        .and_then(|final_seed| {
            final_seed_digest_valid =
                allocation.get("seedDigest").and_then(Value::as_str) == Some(final_seed.as_str());
            let strata_req: Vec<Value> = strata
                .iter()
                .map(|st| {
                    let sid = st
                        .get("sourceId")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let sdig = st
                        .get("sourceIdentityDigest")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let cids: Vec<Value> = case_set
                        .iter()
                        .filter(|item| {
                            item.get("sourceId").and_then(Value::as_str) == Some(sid)
                                && item.get("sourceIdentityDigest").and_then(Value::as_str)
                                    == Some(sdig)
                        })
                        .filter_map(|item| item.get("caseId").cloned())
                        .collect();
                    let mut m = st.as_object().cloned().unwrap_or_default();
                    m.insert("caseIds".into(), Value::Array(cids));
                    Value::Object(m)
                })
                .collect();
            create_agentic_corpus_allocation(&json!({
                "schemaVersion": "1.0.0",
                "allocationId": commitment.get("allocationId").cloned().unwrap_or(Value::Null),
                "seedDigest": final_seed,
                "strata": strata_req,
            }))
            .ok()
        });
    (final_seed_digest_valid, expected_allocation)
}

/// Port of `replayAgenticCorpusAllocationCommitment(input, dependencies)` (`src/core/index.ts:3098`).
pub fn replay_agentic_corpus_allocation_commitment<F>(
    input: &AgenticCorpusAllocationCommitmentReplayInput<'_>,
    verify_signatures: Option<F>,
) -> Value
where
    F: FnOnce(&Value, &Value, &str) -> AgenticCorpusAllocationCommitmentSignatureResult,
{
    let invalid = json!({
        "valid": false,
        "schemaValid": false,
        "externalTrustAnchorValid": false,
        "externalCommitmentAnchorValid": false,
        "commitmentDigestValid": false,
        "caseSetValid": false,
        "commitmentSignaturesValid": false,
        "principalsDistinct": false,
        "revealValid": false,
        "finalSeedDigestValid": false,
        "allocationReplayValid": false,
        "allocationBindingValid": false,
    });
    let (Ok(commitment), Ok(reveal), Ok(allocation), Ok(trust_policy)) = (
        input
            .commitment
            .ok_or(())
            .and_then(|v| parse_agentic_corpus_allocation_commitment(v).map_err(|_| ())),
        input
            .reveal
            .ok_or(())
            .and_then(|v| parse_agentic_corpus_allocation_reveal(v).map_err(|_| ())),
        input
            .allocation
            .ok_or(())
            .and_then(|v| parse_agentic_corpus_allocation(v).map_err(|_| ())),
        input
            .trust_policy
            .ok_or(())
            .and_then(|v| parse_agentic_corpus_trust_policy(v).map_err(|_| ())),
    ) else {
        return invalid;
    };

    let exp_policy = input.expected_trust_policy_digest.unwrap_or("");
    let exp_commit = input.expected_allocation_commitment_digest.unwrap_or("");

    let external_trust_anchor_valid = is_sha256_digest(exp_policy)
        && trust_policy.get("policyDigest").and_then(Value::as_str) == Some(exp_policy)
        && commitment.get("trustPolicyDigest").and_then(Value::as_str) == Some(exp_policy);
    let external_commitment_anchor_valid = is_sha256_digest(exp_commit)
        && commitment.get("commitmentDigest").and_then(Value::as_str) == Some(exp_commit);
    let commitment_digest_valid = commitment.get("commitmentDigest").and_then(Value::as_str)
        == agentic_corpus_allocation_commitment_digest(&commitment)
            .ok()
            .as_deref();

    let case_set = commitment
        .get("caseSet")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let strata = commitment
        .get("strata")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let case_set_valid = is_commitment_case_set_canonical(&case_set, &strata);

    let sig_res = match verify_signatures {
        Some(f) => f(&commitment, &trust_policy, exp_policy),
        None => AgenticCorpusAllocationCommitmentSignatureResult {
            valid: false,
            principals_distinct: false,
        },
    };
    let reveal_valid = is_commitment_reveal_valid(&commitment, &reveal);
    let (final_seed_digest_valid, expected_allocation) =
        derive_expected_committed_allocation(&commitment, &reveal, &allocation, &case_set, &strata);

    let allocation_replay_valid = replay_agentic_corpus_allocation(&allocation)
        .get("valid")
        .and_then(Value::as_bool)
        == Some(true);
    let allocation_binding_valid = expected_allocation
        .as_ref()
        .is_some_and(|exp| canonicalize(&allocation).ok() == canonicalize(exp).ok());

    let valid = external_trust_anchor_valid
        && external_commitment_anchor_valid
        && commitment_digest_valid
        && case_set_valid
        && sig_res.valid
        && sig_res.principals_distinct
        && reveal_valid
        && final_seed_digest_valid
        && allocation_replay_valid
        && allocation_binding_valid;
    json!({
        "valid": valid,
        "schemaValid": true,
        "externalTrustAnchorValid": external_trust_anchor_valid,
        "externalCommitmentAnchorValid": external_commitment_anchor_valid,
        "commitmentDigestValid": commitment_digest_valid,
        "caseSetValid": case_set_valid,
        "commitmentSignaturesValid": sig_res.valid,
        "principalsDistinct": sig_res.principals_distinct,
        "revealValid": reveal_valid,
        "finalSeedDigestValid": final_seed_digest_valid,
        "allocationReplayValid": allocation_replay_valid,
        "allocationBindingValid": allocation_binding_valid,
    })
}

/// Port of `agenticCorpusExperimentPlanDigest(plan)` (`src/core/index.ts:3201`).
pub fn agentic_corpus_experiment_plan_digest(plan: &Value) -> Result<String, String> {
    let mut map = plan.as_object().cloned().unwrap_or_default();
    map.shift_remove("planDigest");
    sha256_canonical(&Value::Object(map))
}

/// Port of `agenticCorpusExperimentCommandDigest(command)` (`src/core/index.ts:3208`).
pub fn agentic_corpus_experiment_command_digest(command: &Value) -> Result<String, String> {
    sha256_canonical(command)
}

fn spread_candidates_iterable(candidates: &Value) -> Result<Vec<Value>, String> {
    match candidates {
        Value::Array(arr) => Ok(arr.clone()),
        Value::String(s) => Ok(s.chars().map(|c| Value::String(c.to_string())).collect()),
        _ => Err("TypeError: candidates is not iterable".to_string()),
    }
}

fn compare_candidate_entries(left: &Value, right: &Value) -> std::cmp::Ordering {
    let cmp_field = |key: &str| match (
        left.as_object()
            .and_then(|m| m.get(key))
            .and_then(Value::as_str),
        right
            .as_object()
            .and_then(|m| m.get(key))
            .and_then(Value::as_str),
    ) {
        (Some(l), Some(r)) => compare_ordinal(l, r),
        _ => std::cmp::Ordering::Equal,
    };
    cmp_field("candidateId").then_with(|| cmp_field("candidateDigest"))
}

/// Port of `agenticCorpusExperimentSelectedSuiteDigest(candidates)` (`src/core/index.ts:3214`).
pub fn agentic_corpus_experiment_selected_suite_digest(
    candidates: &Value,
) -> Result<String, String> {
    let mut items = spread_candidates_iterable(candidates)?;
    items.sort_by(compare_candidate_entries);
    sha256_canonical(&json!({
        "domain": "TESTFORGE_H3_SELECTED_SUITE_V1",
        "candidates": items,
    }))
}

/// Port of `agenticCorpusExperimentCandidateSetDigest(candidates)` (`src/core/index.ts:3227`).
pub fn agentic_corpus_experiment_candidate_set_digest(
    candidates: &Value,
) -> Result<String, String> {
    let mut items = spread_candidates_iterable(candidates)?;
    items.sort_by(compare_candidate_entries);
    sha256_canonical(&Value::Array(items))
}

#[derive(Default)]
pub struct AgenticCorpusExperimentPlanReplayContext<'a> {
    pub allocation: Option<&'a Value>,
    pub commitment: Option<&'a Value>,
    pub expected_trust_policy_digest: Option<&'a str>,
    pub expected_allocation_commitment_digest: Option<&'a str>,
}

fn exact_string_set(left: &[String], right: &[String]) -> bool {
    let mut l: Vec<&str> = left
        .iter()
        .map(String::as_str)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let mut r: Vec<&str> = right
        .iter()
        .map(String::as_str)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    l.sort_by(|a, b| compare_ordinal(a, b));
    r.sort_by(|a, b| compare_ordinal(a, b));
    l == r
}

fn are_experiment_subjects_valid(
    subjects: &[Value],
    context: &AgenticCorpusExperimentPlanReplayContext<'_>,
) -> bool {
    let holdout_ids: Vec<String> = context
        .allocation
        .and_then(|a| a.get("holdoutCaseIds"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let commitment_case_set = context
        .commitment
        .and_then(|c| c.get("caseSet"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let commitment_by_case: HashMap<&str, &Value> = commitment_case_set
        .iter()
        .filter_map(|item| Some((item.get("caseId")?.as_str()?, item)))
        .collect();
    let subject_ids: Vec<String> = subjects
        .iter()
        .filter_map(|s| s.get("caseId").and_then(Value::as_str).map(String::from))
        .collect();
    exact_string_set(&subject_ids, &holdout_ids)
        && subjects.iter().all(|subject| {
            let Some(cid) = subject.get("caseId").and_then(Value::as_str) else {
                return false;
            };
            let Some(committed) = commitment_by_case.get(cid) else {
                return false;
            };
            subject.get("caseDigest") == committed.get("caseDigest")
                && subject.get("provenanceDigest") == committed.get("provenanceDigest")
                && subject.get("sourceId") == committed.get("sourceId")
                && subject.get("sourceIdentityDigest") == committed.get("sourceIdentityDigest")
        })
}

fn are_experiment_arms_valid(baseline_arm: Option<&Value>, profile_arm: Option<&Value>) -> bool {
    let (Some(base), Some(prof)) = (baseline_arm, profile_arm) else {
        return false;
    };
    let sort_universe = |arm: &Value| -> Option<String> {
        let mut u = arm.get("candidateUniverse")?.as_array()?.clone();
        u.sort_by(|l, r| {
            compare_ordinal(
                l.get("candidateId")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                r.get("candidateId")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )
        });
        canonicalize(&Value::Array(u)).ok()
    };
    let arm_ok = |arm: &Value| -> bool {
        let Some(u) = arm.get("candidateUniverse").and_then(Value::as_array) else {
            return false;
        };
        let Some(sel) = arm.get("selectedCandidates").and_then(Value::as_array) else {
            return false;
        };
        let u_ids: HashSet<&str> = u
            .iter()
            .filter_map(|c| c.get("candidateId").and_then(Value::as_str))
            .collect();
        let s_ids: HashSet<&str> = sel
            .iter()
            .filter_map(|c| c.get("candidateId").and_then(Value::as_str))
            .collect();
        u_ids.len() == u.len()
            && s_ids.len() == sel.len()
            && arm.get("selectedSuiteDigest").and_then(Value::as_str)
                == agentic_corpus_experiment_selected_suite_digest(&Value::Array(sel.clone()))
                    .ok()
                    .as_deref()
    };
    sort_universe(base) == sort_universe(prof) && arm_ok(base) && arm_ok(prof)
}

fn is_experiment_schedule_valid(
    plan: &Value,
    subjects: &[Value],
    schedule: &[Value],
    command_by_id: &HashMap<&str, &Value>,
) -> bool {
    let schedule_keys: Vec<String> = schedule
        .iter()
        .map(|item| {
            format!(
                "{}\0{}\0{}\0{}",
                item.get("caseId")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                item.get("arm").and_then(Value::as_str).unwrap_or_default(),
                item.get("attemptOrdinal")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                item.get("subjectState")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )
        })
        .collect();
    let min_attempts = plan
        .get("protocol")
        .and_then(|p| p.get("minimumStableAttempts"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let mut expected_keys = Vec::new();
    for subject in subjects {
        let cid = subject
            .get("caseId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        for arm in ["BASELINE", "PROFILE"] {
            for attempt_ordinal in 1..=min_attempts {
                for state in ["BUGGY", "FIXED", "REQUIRED_SUITE"] {
                    expected_keys.push(format!("{cid}\0{arm}\0{attempt_ordinal}\0{state}"));
                }
            }
        }
    }
    let unique_schedule_keys: HashSet<&str> = schedule_keys.iter().map(String::as_str).collect();
    unique_schedule_keys.len() == schedule_keys.len()
        && exact_string_set(&schedule_keys, &expected_keys)
        && schedule.iter().all(|entry| {
            let cmd = entry
                .get("commandId")
                .and_then(Value::as_str)
                .and_then(|id| command_by_id.get(id).copied());
            cmd.and_then(|c| c.get("subjectState")) == entry.get("subjectState")
                && cmd.and_then(|c| c.get("arm")) == entry.get("arm")
        })
}

fn is_experiment_budget_valid(
    plan: &Value,
    schedule: &[Value],
    command_by_id: &HashMap<&str, &Value>,
) -> bool {
    let baseline_count = schedule
        .iter()
        .filter(|i| i.get("arm").and_then(Value::as_str) == Some("BASELINE"))
        .count() as i64;
    let profile_count = schedule
        .iter()
        .filter(|i| i.get("arm").and_then(Value::as_str) == Some("PROFILE"))
        .count() as i64;
    let planned_timeout = |arm_name: &str| -> i128 {
        schedule
            .iter()
            .filter(|i| i.get("arm").and_then(Value::as_str) == Some(arm_name))
            .map(|i| {
                i.get("commandId")
                    .and_then(Value::as_str)
                    .and_then(|id| command_by_id.get(id))
                    .and_then(|c| c.get("timeoutMs"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0) as i128
            })
            .sum()
    };
    let baseline_timeout = planned_timeout("BASELINE");
    let profile_timeout = planned_timeout("PROFILE");
    plan.get("budget").is_some_and(|b| {
        b.get("unit").and_then(Value::as_str) == Some("PLANNED_PROCESS_EXECUTION")
            && b.get("baselinePlannedProcessExecutions")
                .and_then(Value::as_i64)
                == Some(baseline_count)
            && b.get("profilePlannedProcessExecutions")
                .and_then(Value::as_i64)
                == Some(profile_count)
            && b.get("equalPlannedProcessExecutions")
                .and_then(Value::as_bool)
                == Some(baseline_count == profile_count)
            && baseline_count == profile_count
            && baseline_timeout <= MAX_SAFE_INTEGER_I128
            && profile_timeout <= MAX_SAFE_INTEGER_I128
            && b.get("baselinePlannedTimeoutMs").and_then(Value::as_i64)
                == Some(baseline_timeout as i64)
            && b.get("profilePlannedTimeoutMs").and_then(Value::as_i64)
                == Some(profile_timeout as i64)
            && b.get("equalPlannedTimeoutBudget").and_then(Value::as_bool)
                == Some(baseline_timeout == profile_timeout)
            && baseline_timeout == profile_timeout
    })
}

/// Port of `replayAgenticCorpusExperimentPlan(value, expectedExperimentPlanDigest, context)`
/// (`src/core/index.ts:3266`).
pub fn replay_agentic_corpus_experiment_plan(
    value: &Value,
    expected_experiment_plan_digest: &str,
    context: &AgenticCorpusExperimentPlanReplayContext<'_>,
) -> Value {
    let invalid = json!({
        "valid": false,
        "schemaValid": false,
        "externalPlanAnchorValid": false,
        "planDigestValid": false,
        "allocationBindingValid": false,
        "subjectSetValid": false,
        "armsValid": false,
        "commandsValid": false,
        "scheduleValid": false,
        "budgetValid": false,
    });
    let Ok(plan) = parse_agentic_corpus_experiment_plan(value) else {
        return invalid;
    };

    let external_plan_anchor_valid = is_sha256_digest(expected_experiment_plan_digest)
        && plan.get("planDigest").and_then(Value::as_str) == Some(expected_experiment_plan_digest);
    let plan_digest_valid = plan.get("planDigest").and_then(Value::as_str)
        == agentic_corpus_experiment_plan_digest(&plan).ok().as_deref();
    let allocation_binding_valid = context.allocation.is_some()
        && context.commitment.is_some()
        && plan.get("trustPolicyDigest").and_then(Value::as_str)
            == context.expected_trust_policy_digest
        && plan
            .get("allocationCommitmentDigest")
            .and_then(Value::as_str)
            == context.expected_allocation_commitment_digest
        && plan.get("allocationDigest")
            == context.allocation.and_then(|a| a.get("allocationDigest"));

    let subjects = plan
        .get("subjects")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let subject_set_valid = are_experiment_subjects_valid(&subjects, context);

    let arms = plan.get("arms");
    let baseline_arm = arms.and_then(|a| a.get("baseline"));
    let profile_arm = arms.and_then(|a| a.get("profile"));
    let arms_valid = are_experiment_arms_valid(baseline_arm, profile_arm);

    let adapters = plan
        .get("adapters")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let adapter_ids: HashSet<&str> = adapters
        .iter()
        .filter_map(|a| a.get("adapterId").and_then(Value::as_str))
        .collect();
    let commands = plan
        .get("commands")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let command_by_id: HashMap<&str, &Value> = commands
        .iter()
        .filter_map(|c| Some((c.get("commandId")?.as_str()?, c)))
        .collect();
    let commands_valid = command_by_id.len() == commands.len()
        && commands.iter().all(|cmd| {
            let Some(aid) = cmd.get("adapterId").and_then(Value::as_str) else {
                return false;
            };
            let arm_obj = if cmd.get("arm").and_then(Value::as_str) == Some("BASELINE") {
                baseline_arm
            } else {
                profile_arm
            };
            adapter_ids.contains(aid)
                && (cmd.get("subjectState").and_then(Value::as_str) == Some("REQUIRED_SUITE")
                    || cmd.get("testSuiteDigest")
                        == arm_obj.and_then(|a| a.get("selectedSuiteDigest")))
        });

    let schedule = plan
        .get("schedule")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let schedule_valid = is_experiment_schedule_valid(&plan, &subjects, &schedule, &command_by_id);
    let budget_valid = is_experiment_budget_valid(&plan, &schedule, &command_by_id);

    let valid = external_plan_anchor_valid
        && plan_digest_valid
        && allocation_binding_valid
        && subject_set_valid
        && arms_valid
        && commands_valid
        && schedule_valid
        && budget_valid;
    json!({
        "valid": valid,
        "schemaValid": true,
        "externalPlanAnchorValid": external_plan_anchor_valid,
        "planDigestValid": plan_digest_valid,
        "allocationBindingValid": allocation_binding_valid,
        "subjectSetValid": subject_set_valid,
        "armsValid": arms_valid,
        "commandsValid": commands_valid,
        "scheduleValid": schedule_valid,
        "budgetValid": budget_valid,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusEvidenceResolution {
    pub valid: bool,
    pub missing_digests: Vec<String>,
    pub mismatched_digests: Vec<String>,
}

/// Rust-native evidence content resolution over a byte map.
pub fn resolve_agentic_corpus_experiment_evidence_map(
    required_digests: &[String],
    contents: &HashMap<String, Vec<u8>>,
) -> AgenticCorpusEvidenceResolution {
    let mut unique: Vec<&str> = required_digests
        .iter()
        .map(String::as_str)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    unique.sort_by(|a, b| compare_ordinal(a, b));
    let mut missing = Vec::new();
    let mut mismatched = Vec::new();
    for digest in unique {
        match contents.get(digest) {
            None => missing.push(digest.to_string()),
            Some(bytes) => {
                if sha256_bytes(bytes) != digest {
                    mismatched.push(digest.to_string());
                }
            }
        }
    }
    AgenticCorpusEvidenceResolution {
        valid: missing.is_empty() && mismatched.is_empty(),
        missing_digests: missing,
        mismatched_digests: mismatched,
    }
}

fn value_to_bytes(val: &Value) -> Option<Vec<u8>> {
    match val {
        Value::String(s) => Some(s.as_bytes().to_vec()),
        Value::Object(m) if m.len() == 1 => {
            if let Some(arr) = m
                .get("$bytes")
                .or_else(|| m.get("$buffer"))
                .and_then(Value::as_array)
            {
                let mut out = Vec::with_capacity(arr.len());
                for b in arr {
                    out.push(u8::try_from(b.as_u64()?).ok()?);
                }
                return Some(out);
            }
            if let Some(arr) = m.get("$utf16").and_then(Value::as_array) {
                let mut units = Vec::with_capacity(arr.len());
                for u in arr {
                    units.push(u16::try_from(u.as_u64()?).ok()?);
                }
                return Some(String::from_utf16_lossy(&units).into_bytes());
            }
            None
        }
        _ => None,
    }
}

/// Port of `resolveAgenticCorpusExperimentEvidence(requiredDigests, contents)`
/// (`src/core/index.ts:3398`) for the JS bridge (accepting `$map` marker objects).
pub fn resolve_agentic_corpus_experiment_evidence_js(
    required_digests: &[String],
    contents: &Value,
) -> Result<AgenticCorpusEvidenceResolution, String> {
    let mut unique: Vec<&str> = required_digests
        .iter()
        .map(String::as_str)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    unique.sort_by(|a, b| compare_ordinal(a, b));
    if unique.is_empty() {
        return Ok(AgenticCorpusEvidenceResolution {
            valid: true,
            missing_digests: Vec::new(),
            mismatched_digests: Vec::new(),
        });
    }
    if contents.is_null() {
        return Err("TypeError: Cannot read properties of null (reading 'get')".to_string());
    }
    let Some(entries) = contents
        .as_object()
        .filter(|m| m.len() == 1)
        .and_then(|m| m.get("$map"))
        .and_then(Value::as_array)
    else {
        return Err("TypeError: contents.get is not a function".to_string());
    };
    let mut map: HashMap<String, Vec<u8>> = HashMap::new();
    for entry in entries {
        if let Some([first, second]) = entry.as_array().map(Vec::as_slice)
            && let Some(k) = first.as_str()
            && let Some(bytes) = value_to_bytes(second)
        {
            map.insert(k.to_string(), bytes);
        }
    }
    Ok(resolve_agentic_corpus_experiment_evidence_map(
        required_digests,
        &map,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExperimentArmResult {
    Detected,
    NotDetected,
    Insufficient,
}

fn classify_experiment_attempt(attempt: &Value) -> ExperimentArmResult {
    let buggy_outcome = attempt
        .get("buggy")
        .and_then(|b| b.get("outcome"))
        .and_then(Value::as_str);
    let buggy_attr = attempt
        .get("buggy")
        .and_then(|b| b.get("attributed"))
        .and_then(Value::as_bool)
        == Some(true);
    let fixed_outcome = attempt
        .get("fixed")
        .and_then(|f| f.get("outcome"))
        .and_then(Value::as_str);
    let suite_outcome = attempt
        .get("requiredSuite")
        .and_then(|s| s.get("outcome"))
        .and_then(Value::as_str);

    if buggy_outcome == Some("ASSERTION_FAILURE")
        && buggy_attr
        && fixed_outcome == Some("PASS")
        && suite_outcome == Some("PASS")
    {
        ExperimentArmResult::Detected
    } else if buggy_outcome == Some("PASS")
        && fixed_outcome == Some("PASS")
        && suite_outcome == Some("PASS")
    {
        ExperimentArmResult::NotDetected
    } else {
        ExperimentArmResult::Insufficient
    }
}

fn classify_experiment_arm(attempts: &[Value], minimum: i64) -> ExperimentArmResult {
    if minimum < 0 || attempts.len() != minimum as usize {
        return ExperimentArmResult::Insufficient;
    }
    if attempts
        .iter()
        .enumerate()
        .any(|(idx, a)| a.get("ordinal").and_then(Value::as_i64) != Some((idx + 1) as i64))
    {
        return ExperimentArmResult::Insufficient;
    }
    let outcomes: Vec<ExperimentArmResult> =
        attempts.iter().map(classify_experiment_attempt).collect();
    if outcomes.iter().all(|o| *o == ExperimentArmResult::Detected) {
        ExperimentArmResult::Detected
    } else if outcomes
        .iter()
        .all(|o| *o == ExperimentArmResult::NotDetected)
    {
        ExperimentArmResult::NotDetected
    } else {
        ExperimentArmResult::Insufficient
    }
}

fn derive_experiment_source_results(
    plan: &Value,
    baseline_detected: &[String],
    profile_detected: &[String],
    insufficient: &[String],
    max_deficit: i64,
) -> (bool, Vec<Value>) {
    struct SourceStratum {
        source_id: String,
        source_identity_digest: String,
        case_ids: Vec<String>,
    }
    let mut by_source: HashMap<String, SourceStratum> = HashMap::new();
    for subject in plan
        .get("subjects")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let sid = subject
            .get("sourceId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let sdig = subject
            .get("sourceIdentityDigest")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let cid = subject
            .get("caseId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let key = format!("{sid}\0{sdig}");
        by_source
            .entry(key)
            .or_insert_with(|| SourceStratum {
                source_id: sid,
                source_identity_digest: sdig,
                case_ids: Vec::new(),
            })
            .case_ids
            .push(cid);
    }
    let mut strata: Vec<SourceStratum> = by_source.into_values().collect();
    strata.sort_by(|l, r| {
        compare_ordinal(&l.source_id, &r.source_id)
            .then_with(|| compare_ordinal(&l.source_identity_digest, &r.source_identity_digest))
    });

    let mut all_sources_non_inferior = true;
    let source_results: Vec<Value> = strata
        .into_iter()
        .map(|mut st| {
            st.case_ids.sort_by(|a, b| compare_ordinal(a, b));
            let base_cnt = st
                .case_ids
                .iter()
                .filter(|c| baseline_detected.contains(c))
                .count() as i64;
            let prof_cnt = st
                .case_ids
                .iter()
                .filter(|c| profile_detected.contains(c))
                .count() as i64;
            let has_insuff = st.case_ids.iter().any(|c| insufficient.contains(c));
            let ni = !has_insuff && prof_cnt + max_deficit >= base_cnt;
            if !ni {
                all_sources_non_inferior = false;
            }
            json!({
                "sourceId": st.source_id,
                "sourceIdentityDigest": st.source_identity_digest,
                "evaluatedCaseIds": st.case_ids,
                "baselineDetectedCount": base_cnt,
                "profileDetectedCount": prof_cnt,
                "nonInferior": ni,
            })
        })
        .collect();
    (all_sources_non_inferior, source_results)
}

fn derive_experiment_result(payload: &Value, plan: &Value) -> Value {
    let min_attempts = plan
        .get("protocol")
        .and_then(|p| p.get("minimumStableAttempts"))
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let max_deficit = plan
        .get("protocol")
        .and_then(|p| p.get("maximumDetectionDeficitCases"))
        .and_then(Value::as_i64)
        .unwrap_or(0);

    let cases = payload
        .get("cases")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut baseline_detected: Vec<String> = Vec::new();
    let mut profile_detected: Vec<String> = Vec::new();
    let mut insufficient: Vec<String> = Vec::new();
    let mut evaluated: Vec<String> = Vec::new();

    for item in &cases {
        let case_id = item
            .get("caseId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        evaluated.push(case_id.clone());
        let base_att = item
            .get("baselineAttempts")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let prof_att = item
            .get("profileAttempts")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let base_res = classify_experiment_arm(base_att, min_attempts);
        let prof_res = classify_experiment_arm(prof_att, min_attempts);
        if base_res == ExperimentArmResult::Detected {
            baseline_detected.push(case_id.clone());
        }
        if prof_res == ExperimentArmResult::Detected {
            profile_detected.push(case_id.clone());
        }
        if base_res == ExperimentArmResult::Insufficient
            || prof_res == ExperimentArmResult::Insufficient
        {
            insufficient.push(case_id);
        }
    }
    baseline_detected.sort_by(|a, b| compare_ordinal(a, b));
    profile_detected.sort_by(|a, b| compare_ordinal(a, b));
    insufficient.sort_by(|a, b| compare_ordinal(a, b));
    evaluated.sort_by(|a, b| compare_ordinal(a, b));

    let aggregate_non_inferior = insufficient.is_empty()
        && (profile_detected.len() as i64) + max_deficit >= baseline_detected.len() as i64;
    let (all_sources_non_inferior, source_results) = derive_experiment_source_results(
        plan,
        &baseline_detected,
        &profile_detected,
        &insufficient,
        max_deficit,
    );

    let non_inferior = aggregate_non_inferior && all_sources_non_inferior;
    let status = if !insufficient.is_empty() {
        "INSUFFICIENT"
    } else if non_inferior {
        "SUPPORTED"
    } else {
        "NOT_SUPPORTED"
    };
    json!({
        "status": status,
        "evaluatedCaseIds": evaluated,
        "baselineDetectedCaseIds": baseline_detected,
        "profileDetectedCaseIds": profile_detected,
        "insufficientCaseIds": insufficient,
        "baselineDetectedCount": baseline_detected.len(),
        "profileDetectedCount": profile_detected.len(),
        "maximumDetectionDeficitCases": max_deficit,
        "nonInferior": non_inferior,
        "sourceResults": source_results,
    })
}

fn normalize_experiment_request(request: &Value) -> Value {
    let mut map = request.as_object().cloned().unwrap_or_default();
    if let Some(mut bindings) = map
        .get("evidenceBindings")
        .and_then(Value::as_array)
        .cloned()
    {
        bindings.sort_by(|l, r| {
            compare_ordinal(
                l.get("runId").and_then(Value::as_str).unwrap_or_default(),
                r.get("runId").and_then(Value::as_str).unwrap_or_default(),
            )
        });
        map.insert("evidenceBindings".into(), Value::Array(bindings));
    }
    if let Some(cases) = map
        .get("payload")
        .and_then(|p| p.get("cases"))
        .and_then(Value::as_array)
        .cloned()
    {
        let mut normalized_cases: Vec<Value> = cases
            .into_iter()
            .map(|item| {
                let mut base = item
                    .get("baselineAttempts")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                base.sort_by_key(|a| a.get("ordinal").and_then(Value::as_i64).unwrap_or(0));
                let mut prof = item
                    .get("profileAttempts")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                prof.sort_by_key(|a| a.get("ordinal").and_then(Value::as_i64).unwrap_or(0));
                json!({
                    "caseId": item.get("caseId").cloned().unwrap_or(Value::Null),
                    "baselineAttempts": base,
                    "profileAttempts": prof,
                })
            })
            .collect();
        normalized_cases.sort_by(|l, r| {
            compare_ordinal(
                l.get("caseId").and_then(Value::as_str).unwrap_or_default(),
                r.get("caseId").and_then(Value::as_str).unwrap_or_default(),
            )
        });
        map.insert("payload".into(), json!({ "cases": normalized_cases }));
    }
    if let Some(mut limits) = map.get("limitations").and_then(Value::as_array).cloned() {
        limits.sort_by(|l, r| {
            compare_ordinal(
                l.as_str().unwrap_or_default(),
                r.as_str().unwrap_or_default(),
            )
        });
        map.insert("limitations".into(), Value::Array(limits));
    }
    Value::Object(map)
}

/// Port of `agenticCorpusExperimentArtifactDigest(artifact)` (`src/core/index.ts:3572`).
pub fn agentic_corpus_experiment_artifact_digest(artifact: &Value) -> Result<String, String> {
    let mut map = artifact.as_object().cloned().unwrap_or_default();
    map.shift_remove("artifactDigest");
    sha256_canonical(&Value::Object(map))
}

/// Port of `createAgenticCorpusExperimentArtifact(value, plan)` (`src/core/index.ts:3578`).
pub fn create_agentic_corpus_experiment_artifact(
    value: &Value,
    plan: &Value,
) -> Result<Value, EvidenceValidationError> {
    let parsed_req = parse_agentic_corpus_experiment_request(value)?;
    let request = normalize_experiment_request(&parsed_req);
    let universe = plan
        .get("arms")
        .and_then(|a| a.get("baseline"))
        .and_then(|b| b.get("candidateUniverse"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    let candidate_set_digest = agentic_corpus_experiment_candidate_set_digest(&universe)
        .map_err(EvidenceValidationError::new)?;
    let evidence_set_digest = sha256_canonical(
        request
            .get("evidenceBindings")
            .unwrap_or(&Value::Array(Vec::new())),
    )
    .map_err(EvidenceValidationError::new)?;
    let payload_val = request.get("payload").unwrap_or(&Value::Null);
    let payload_digest = sha256_canonical(payload_val).map_err(EvidenceValidationError::new)?;
    let result = derive_experiment_result(payload_val, plan);

    let mut proj = request.as_object().cloned().unwrap_or_default();
    proj.insert(
        "candidateSetDigest".into(),
        Value::String(candidate_set_digest),
    );
    proj.insert(
        "evidenceSetDigest".into(),
        Value::String(evidence_set_digest),
    );
    proj.insert("payloadDigest".into(), Value::String(payload_digest));
    proj.insert("result".into(), result);

    let proj_val = Value::Object(proj);
    let artifact_digest = agentic_corpus_experiment_artifact_digest(&proj_val)
        .map_err(EvidenceValidationError::new)?;
    let mut full = match proj_val {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    full.insert("artifactDigest".into(), Value::String(artifact_digest));
    Ok(parse_agentic_corpus_experiment_artifact(&Value::Object(
        full,
    ))?)
}

fn receipt_digest(receipt: &Value) -> Result<String, String> {
    let mut map = receipt.as_object().cloned().unwrap_or_default();
    map.shift_remove("receiptDigest");
    sha256_canonical(&Value::Object(map))
}

fn parse_canonical_json_bytes(bytes: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(bytes).ok()?;
    let parsed: Value = serde_json::from_str(text).ok()?;
    let canonical = canonicalize(&parsed).ok()?;
    if format!("{canonical}\n") == text {
        Some(parsed)
    } else {
        None
    }
}

pub struct SubjectEvidenceItem<'a> {
    pub case_document: &'a Value,
    pub provenance: &'a Value,
}

pub struct AgenticCorpusExperimentReplayDependencies<'a, FProv, FSig>
where
    FProv: Fn(&Value, &Value, &Value, &str) -> bool,
    FSig: FnOnce(&Value, &Value, &str) -> AgenticCorpusAllocationCommitmentSignatureResult,
{
    pub expected_trust_policy_digest: &'a str,
    pub expected_allocation_commitment_digest: &'a str,
    pub expected_experiment_plan_digest: &'a str,
    pub trust_policy: &'a Value,
    pub allocation_commitment: &'a Value,
    pub allocation_reveal: &'a Value,
    pub allocation: &'a Value,
    pub experiment_plan: &'a Value,
    pub subject_evidence: &'a [SubjectEvidenceItem<'a>],
    pub evidence_contents: &'a HashMap<String, Vec<u8>>,
    pub replay_provenance: FProv,
    pub verify_commitment_signatures: FSig,
}

fn are_subject_digests_valid(
    subjects: &[Value],
    subject_evidence_len: usize,
    subject_evidence_by_case: &HashMap<&str, &SubjectEvidenceItem<'_>>,
) -> bool {
    subjects.len() == subject_evidence_len
        && subjects.iter().all(|subject| {
            let Some(cid) = subject.get("caseId").and_then(Value::as_str) else {
                return false;
            };
            let Some(ev) = subject_evidence_by_case.get(cid) else {
                return false;
            };
            let Some(doc_obj) = as_plain_object(ev.case_document) else {
                return false;
            };
            if doc_obj.contains_key("h1")
                || doc_obj.contains_key("h2")
                || doc_obj.contains_key("h3")
                || doc_obj.contains_key("h4")
            {
                return false;
            }
            subject.get("caseDigest").and_then(Value::as_str)
                == sha256_canonical(ev.case_document).ok().as_deref()
                && subject.get("provenanceDigest") == ev.provenance.get("provenanceDigest")
                && subject.get("sourceId")
                    == ev.provenance.get("source").and_then(|s| s.get("sourceId"))
                && subject.get("sourceIdentityDigest")
                    == ev
                        .provenance
                        .get("source")
                        .and_then(|s| s.get("sourceIdentityDigest"))
        })
}

fn collect_payload_run_ids(artifact: &Value) -> Vec<String> {
    let mut payload_run_ids: Vec<String> = Vec::new();
    if let Some(cases) = artifact
        .get("payload")
        .and_then(|p| p.get("cases"))
        .and_then(Value::as_array)
    {
        for item in cases {
            for arm_key in ["baselineAttempts", "profileAttempts"] {
                if let Some(atts) = item.get(arm_key).and_then(Value::as_array) {
                    for att in atts {
                        if let Some(run_ids) = att.get("runIds").and_then(Value::as_object) {
                            for v in run_ids.values() {
                                if let Some(s) = v.as_str() {
                                    payload_run_ids.push(s.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    payload_run_ids
}

struct ExperimentBindingVerification {
    receipt_bindings_valid: bool,
    output_bytes_resolved: bool,
    structured_results_valid: bool,
    observations: HashMap<String, (String, bool)>,
}

fn verify_experiment_receipt_binding(
    binding: &Value,
    receipt: &Value,
    plan: &Value,
    sched: &Value,
    cmd: &Value,
    subj: &Value,
) -> bool {
    let run_id = binding
        .get("runId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let subj_state = receipt
        .get("subjectState")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let expected_repo_digest = if subj_state == "BUGGY" {
        subj.get("buggyRevisionDigest")
    } else {
        subj.get("fixedRevisionDigest")
    };
    receipt.get("runId").and_then(Value::as_str) == Some(run_id)
        && receipt.get("receiptDigest") == binding.get("receiptDigest")
        && receipt.get("receiptDigest").and_then(Value::as_str)
            == receipt_digest(receipt).ok().as_deref()
        && receipt.get("planDigest") == plan.get("planDigest")
        && receipt.get("commandId") == sched.get("commandId")
        && receipt.get("commandDigest").and_then(Value::as_str)
            == agentic_corpus_experiment_command_digest(cmd)
                .ok()
                .as_deref()
        && receipt.get("caseId") == sched.get("caseId")
        && receipt.get("arm") == sched.get("arm")
        && receipt.get("attemptOrdinal") == sched.get("attemptOrdinal")
        && receipt.get("subjectState") == sched.get("subjectState")
        && receipt.get("subjectState") == cmd.get("subjectState")
        && receipt.get("repositoryDigest") == expected_repo_digest
        && receipt.get("testSuiteDigest") == cmd.get("testSuiteDigest")
        && receipt.get("appliedTimeoutMs") == cmd.get("timeoutMs")
        && (subj_state != "REQUIRED_SUITE"
            || receipt.get("testSuiteDigest") == subj.get("requiredSuiteDigest"))
}

fn verify_experiment_evidence_bindings(
    plan: &Value,
    subjects: &[Value],
    schedule: &[Value],
    evidence_bindings: &[Value],
    evidence_contents: &HashMap<String, Vec<u8>>,
) -> ExperimentBindingVerification {
    let commands = plan
        .get("commands")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let command_by_id: HashMap<&str, &Value> = commands
        .iter()
        .filter_map(|c| Some((c.get("commandId")?.as_str()?, c)))
        .collect();
    let schedule_by_run: HashMap<&str, &Value> = schedule
        .iter()
        .filter_map(|s| Some((s.get("runId")?.as_str()?, s)))
        .collect();
    let subject_by_case: HashMap<&str, &Value> = subjects
        .iter()
        .filter_map(|s| Some((s.get("caseId")?.as_str()?, s)))
        .collect();

    let mut result = ExperimentBindingVerification {
        receipt_bindings_valid: true,
        output_bytes_resolved: true,
        structured_results_valid: true,
        observations: HashMap::new(),
    };

    for binding in evidence_bindings {
        let run_id = binding
            .get("runId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let receipt_content_digest = binding
            .get("receiptContentDigest")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let Some(receipt_bytes) = evidence_contents.get(receipt_content_digest) else {
            result.receipt_bindings_valid = false;
            continue;
        };
        if sha256_bytes(receipt_bytes) != receipt_content_digest {
            result.receipt_bindings_valid = false;
            continue;
        }
        let Some(parsed_receipt_val) = parse_canonical_json_bytes(receipt_bytes) else {
            result.receipt_bindings_valid = false;
            continue;
        };
        let Ok(receipt) = parse_agentic_corpus_experiment_receipt(&parsed_receipt_val) else {
            result.receipt_bindings_valid = false;
            continue;
        };
        let Some(sched) = schedule_by_run.get(run_id).copied() else {
            result.receipt_bindings_valid = false;
            continue;
        };
        let Some(cmd) = receipt
            .get("commandId")
            .and_then(Value::as_str)
            .and_then(|id| command_by_id.get(id).copied())
        else {
            result.receipt_bindings_valid = false;
            continue;
        };
        let Some(subj) = receipt
            .get("caseId")
            .and_then(Value::as_str)
            .and_then(|id| subject_by_case.get(id).copied())
        else {
            result.receipt_bindings_valid = false;
            continue;
        };
        if !verify_experiment_receipt_binding(binding, &receipt, plan, sched, cmd, subj) {
            result.receipt_bindings_valid = false;
        }
        match verify_experiment_structured_output_checked(&receipt, cmd, evidence_contents) {
            Err(()) => result.output_bytes_resolved = false,
            Ok(None) => result.structured_results_valid = false,
            Ok(Some((outcome, attributed, consistent))) => {
                if !consistent {
                    result.structured_results_valid = false;
                }
                result
                    .observations
                    .insert(run_id.to_string(), (outcome, attributed));
            }
        }
    }
    result
}

fn verify_experiment_structured_output_checked(
    receipt: &Value,
    cmd: &Value,
    evidence_contents: &HashMap<String, Vec<u8>>,
) -> Result<Option<(String, bool, bool)>, ()> {
    let stdout_digest = receipt
        .get("process")
        .and_then(|p| p.get("stdoutDigest"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let stderr_digest = receipt
        .get("process")
        .and_then(|p| p.get("stderrDigest"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let structured_digest = receipt
        .get("structuredResultDigest")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let resolution = resolve_agentic_corpus_experiment_evidence_map(
        &[
            stdout_digest.clone(),
            stderr_digest.clone(),
            structured_digest.clone(),
        ],
        evidence_contents,
    );
    if !resolution.valid {
        return Err(());
    }
    let max_stdout = cmd
        .get("maxStdoutBytes")
        .and_then(Value::as_i64)
        .unwrap_or(0) as usize;
    let max_stderr = cmd
        .get("maxStderrBytes")
        .and_then(Value::as_i64)
        .unwrap_or(0) as usize;
    let stdout_ok = evidence_contents
        .get(&stdout_digest)
        .is_some_and(|b| b.len() <= max_stdout);
    let stderr_ok = evidence_contents
        .get(&stderr_digest)
        .is_some_and(|b| b.len() <= max_stderr);
    if !stdout_ok || !stderr_ok {
        return Err(());
    }
    let parsed_structured = evidence_contents
        .get(&structured_digest)
        .and_then(|b| parse_canonical_json_bytes(b));
    let Some(structured) = parsed_structured
        .as_ref()
        .and_then(|v| parse_agentic_corpus_experiment_structured_result(v).ok())
    else {
        return Ok(None);
    };
    let outcome = structured
        .get("outcome")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let attributed = structured
        .get("attributed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let timed_out = receipt
        .get("process")
        .and_then(|p| p.get("timedOut"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let exit_code = receipt
        .get("process")
        .and_then(|p| p.get("exitCode"))
        .and_then(Value::as_i64);
    let process_consistent = match outcome {
        "PASS" => !timed_out && exit_code == Some(0),
        "PROCESS_CRASH" => !timed_out && exit_code.is_none(),
        "TIMEOUT" => timed_out,
        "ASSERTION_FAILURE" | "COMPILE_FAILURE" | "COLLECTION_FAILURE" | "INFRA_ERROR"
        | "NO_TEST_DISCOVERED" => !timed_out && exit_code.is_some_and(|c| c != 0),
        _ => false,
    };
    Ok(Some((outcome.to_string(), attributed, process_consistent)))
}

fn derive_experiment_payload_from_observations(
    plan: &Value,
    subjects: &[Value],
    schedule: &[Value],
    observations: &HashMap<String, (String, bool)>,
) -> Value {
    let min_attempts = plan
        .get("protocol")
        .and_then(|p| p.get("minimumStableAttempts"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let mut derived_cases: Vec<Value> = subjects
        .iter()
        .map(|subject| {
            let case_id = subject
                .get("caseId")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let attempts_for_arm = |arm: &str| -> Vec<Value> {
                (1..=min_attempts)
                    .map(|ordinal| {
                        let run_for = |state: &str| -> String {
                            schedule
                                .iter()
                                .find(|e| {
                                    e.get("caseId").and_then(Value::as_str) == Some(case_id)
                                        && e.get("arm").and_then(Value::as_str) == Some(arm)
                                        && e.get("attemptOrdinal").and_then(Value::as_i64)
                                            == Some(ordinal)
                                        && e.get("subjectState").and_then(Value::as_str)
                                            == Some(state)
                                })
                                .and_then(|e| e.get("runId"))
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string()
                        };
                        let buggy_id = run_for("BUGGY");
                        let fixed_id = run_for("FIXED");
                        let suite_id = run_for("REQUIRED_SUITE");
                        let obs_json = |rid: &str| -> Value {
                            match observations.get(rid) {
                                Some((out, attr)) => json!({ "outcome": out, "attributed": attr }),
                                None => json!({ "outcome": "INFRA_ERROR", "attributed": false }),
                            }
                        };
                        json!({
                            "ordinal": ordinal,
                            "buggy": obs_json(&buggy_id),
                            "fixed": obs_json(&fixed_id),
                            "requiredSuite": obs_json(&suite_id),
                            "runIds": {
                                "buggy": buggy_id,
                                "fixed": fixed_id,
                                "requiredSuite": suite_id,
                            },
                        })
                    })
                    .collect()
            };
            json!({
                "caseId": case_id,
                "baselineAttempts": attempts_for_arm("BASELINE"),
                "profileAttempts": attempts_for_arm("PROFILE"),
            })
        })
        .collect();
    derived_cases.sort_by(|l, r| {
        compare_ordinal(
            l.get("caseId").and_then(Value::as_str).unwrap_or_default(),
            r.get("caseId").and_then(Value::as_str).unwrap_or_default(),
        )
    });
    json!({ "cases": derived_cases })
}

fn invalid_experiment_artifact_replay() -> Value {
    json!({
        "valid": false,
        "schemaValid": false,
        "artifactDigestValid": false,
        "externalTrustAnchorValid": false,
        "externalCommitmentAnchorValid": false,
        "commitmentRevealValid": false,
        "allocationReplayValid": false,
        "allocationBindingValid": false,
        "externalPlanAnchorValid": false,
        "planDigestValid": false,
        "planSemanticsValid": false,
        "subjectDigestsValid": false,
        "provenanceReplayValid": false,
        "scheduleValid": false,
        "budgetValid": false,
        "evidenceSetDigestValid": false,
        "receiptBindingsValid": false,
        "candidateEvidenceValid": false,
        "outputBytesResolved": false,
        "structuredResultsValid": false,
        "payloadSupported": false,
        "payloadDigestValid": false,
        "observationSemanticsValid": false,
        "resultSemanticsValid": false,
    })
}

fn verify_candidate_universe_evidence(
    plan: &Value,
    artifact: &Value,
    evidence_contents: &HashMap<String, Vec<u8>>,
) -> bool {
    let candidate_universe = plan
        .get("arms")
        .and_then(|a| a.get("baseline"))
        .and_then(|b| b.get("candidateUniverse"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    let candidate_digests: Vec<String> = candidate_universe
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|c| {
                    c.get("candidateDigest")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .collect()
        })
        .unwrap_or_default();
    artifact.get("candidateSetDigest").and_then(Value::as_str)
        == agentic_corpus_experiment_candidate_set_digest(&candidate_universe)
            .ok()
            .as_deref()
        && resolve_agentic_corpus_experiment_evidence_map(&candidate_digests, evidence_contents)
            .valid
}

struct ArtifactReplayFlags {
    artifact_digest_valid: bool,
    allocation_binding_valid: bool,
    subject_digests_valid: bool,
    provenance_replay_valid: bool,
    schedule_valid: bool,
    budget_valid: bool,
    evidence_set_digest_valid: bool,
    receipt_bindings_valid: bool,
    candidate_evidence_valid: bool,
    output_bytes_resolved: bool,
    structured_results_valid: bool,
}

fn build_experiment_artifact_replay_report(
    artifact: &Value,
    plan: &Value,
    derived_payload: &Value,
    commitment_replay: &Value,
    plan_replay: &Value,
    flags: ArtifactReplayFlags,
) -> Value {
    let payload_supported = artifact.get("payloadSchemaId").and_then(Value::as_str)
        == Some(AGENTIC_CORPUS_EXPERIMENT_PAYLOAD_SCHEMA_ID);
    let payload_digest_valid = artifact.get("payloadDigest").and_then(Value::as_str)
        == artifact
            .get("payload")
            .and_then(|p| sha256_canonical(p).ok())
            .as_deref();
    let observation_semantics_valid = artifact.get("payload").and_then(|p| canonicalize(p).ok())
        == canonicalize(derived_payload).ok();
    let expected_result = derive_experiment_result(derived_payload, plan);
    let result_semantics_valid = artifact.get("result").and_then(|r| canonicalize(r).ok())
        == canonicalize(&expected_result).ok();
    let artifact_plan_binding_valid = artifact.get("experimentId") == plan.get("experimentId")
        && artifact.get("hypothesis") == plan.get("hypothesis")
        && artifact.get("partition") == plan.get("partition");

    let ext_trust = commitment_replay
        .get("externalTrustAnchorValid")
        .and_then(Value::as_bool)
        == Some(true);
    let ext_commit = commitment_replay
        .get("externalCommitmentAnchorValid")
        .and_then(Value::as_bool)
        == Some(true);
    let commit_reveal = commitment_replay.get("valid").and_then(Value::as_bool) == Some(true);
    let alloc_replay = commitment_replay
        .get("allocationReplayValid")
        .and_then(Value::as_bool)
        == Some(true);
    let ext_plan = plan_replay
        .get("externalPlanAnchorValid")
        .and_then(Value::as_bool)
        == Some(true);
    let plan_dig = plan_replay.get("planDigestValid").and_then(Value::as_bool) == Some(true);
    let plan_sem = plan_replay.get("valid").and_then(Value::as_bool) == Some(true)
        && artifact_plan_binding_valid;

    let valid = flags.artifact_digest_valid
        && ext_trust
        && ext_commit
        && commit_reveal
        && alloc_replay
        && flags.allocation_binding_valid
        && ext_plan
        && plan_dig
        && plan_sem
        && flags.subject_digests_valid
        && flags.provenance_replay_valid
        && flags.schedule_valid
        && flags.budget_valid
        && flags.evidence_set_digest_valid
        && flags.receipt_bindings_valid
        && flags.candidate_evidence_valid
        && flags.output_bytes_resolved
        && flags.structured_results_valid
        && payload_supported
        && payload_digest_valid
        && observation_semantics_valid
        && result_semantics_valid;
    json!({
        "valid": valid,
        "schemaValid": true,
        "artifactDigestValid": flags.artifact_digest_valid,
        "externalTrustAnchorValid": ext_trust,
        "externalCommitmentAnchorValid": ext_commit,
        "commitmentRevealValid": commit_reveal,
        "allocationReplayValid": alloc_replay,
        "allocationBindingValid": flags.allocation_binding_valid,
        "externalPlanAnchorValid": ext_plan,
        "planDigestValid": plan_dig,
        "planSemanticsValid": plan_sem,
        "subjectDigestsValid": flags.subject_digests_valid,
        "provenanceReplayValid": flags.provenance_replay_valid,
        "scheduleValid": flags.schedule_valid,
        "budgetValid": flags.budget_valid,
        "evidenceSetDigestValid": flags.evidence_set_digest_valid,
        "receiptBindingsValid": flags.receipt_bindings_valid,
        "candidateEvidenceValid": flags.candidate_evidence_valid,
        "outputBytesResolved": flags.output_bytes_resolved,
        "structuredResultsValid": flags.structured_results_valid,
        "payloadSupported": payload_supported,
        "payloadDigestValid": payload_digest_valid,
        "observationSemanticsValid": observation_semantics_valid,
        "resultSemanticsValid": result_semantics_valid,
    })
}

fn check_schedule_budget_and_evidence_set(
    artifact: &Value,
    plan_replay: &Value,
    schedule: &[Value],
    evidence_bindings: &[Value],
) -> (bool, bool, bool) {
    let schedule_run_ids: Vec<String> = schedule
        .iter()
        .filter_map(|i| i.get("runId").and_then(Value::as_str).map(String::from))
        .collect();
    let binding_run_ids: Vec<String> = evidence_bindings
        .iter()
        .filter_map(|i| i.get("runId").and_then(Value::as_str).map(String::from))
        .collect();
    let payload_run_ids = collect_payload_run_ids(artifact);
    let schedule_valid = plan_replay.get("scheduleValid").and_then(Value::as_bool) == Some(true)
        && exact_string_set(&schedule_run_ids, &binding_run_ids)
        && exact_string_set(&schedule_run_ids, &payload_run_ids);
    let budget_valid = plan_replay.get("budgetValid").and_then(Value::as_bool) == Some(true)
        && evidence_bindings.len() == schedule.len();
    let evidence_set_digest_valid = artifact.get("evidenceSetDigest").and_then(Value::as_str)
        == sha256_canonical(&Value::Array(evidence_bindings.to_vec()))
            .ok()
            .as_deref();
    (schedule_valid, budget_valid, evidence_set_digest_valid)
}

fn verify_subjects_and_provenance<FProv>(
    subjects: &[Value],
    subject_evidence: &[SubjectEvidenceItem<'_>],
    trust_policy: &Value,
    expected_trust_policy_digest: &str,
    replay_provenance: &FProv,
) -> (bool, bool)
where
    FProv: Fn(&Value, &Value, &Value, &str) -> bool,
{
    let mut subject_evidence_by_case: HashMap<&str, &SubjectEvidenceItem<'_>> = HashMap::new();
    for item in subject_evidence {
        if let Some(cid) = item.case_document.get("caseId").and_then(Value::as_str) {
            subject_evidence_by_case.insert(cid, item);
        }
    }
    let subject_digests_valid =
        are_subject_digests_valid(subjects, subject_evidence.len(), &subject_evidence_by_case);
    let provenance_replay_valid = subjects.iter().all(|subject| {
        subject
            .get("caseId")
            .and_then(Value::as_str)
            .and_then(|cid| subject_evidence_by_case.get(cid))
            .is_some_and(|ev| {
                replay_provenance(
                    ev.case_document,
                    ev.provenance,
                    trust_policy,
                    expected_trust_policy_digest,
                )
            })
    });
    (subject_digests_valid, provenance_replay_valid)
}

/// Port of `replayAgenticCorpusExperimentArtifact(value, dependencies)` (`src/core/index.ts:3664`).
pub fn replay_agentic_corpus_experiment_artifact<FProv, FSig>(
    value: &Value,
    dependencies: Option<AgenticCorpusExperimentReplayDependencies<'_, FProv, FSig>>,
) -> Value
where
    FProv: Fn(&Value, &Value, &Value, &str) -> bool,
    FSig: FnOnce(&Value, &Value, &str) -> AgenticCorpusAllocationCommitmentSignatureResult,
{
    let Some(deps) = dependencies else {
        return invalid_experiment_artifact_replay();
    };
    let (Ok(replay_request), Ok(trust_policy), Ok(commitment), Ok(allocation), Ok(plan)) = (
        parse_agentic_corpus_experiment_replay_request(value),
        parse_agentic_corpus_trust_policy(deps.trust_policy),
        parse_agentic_corpus_allocation_commitment(deps.allocation_commitment),
        parse_agentic_corpus_allocation(deps.allocation),
        parse_agentic_corpus_experiment_plan(deps.experiment_plan),
    ) else {
        return invalid_experiment_artifact_replay();
    };
    let Some(artifact) = replay_request.get("artifact") else {
        return invalid_experiment_artifact_replay();
    };

    let artifact_digest_valid = artifact.get("artifactDigest").and_then(Value::as_str)
        == agentic_corpus_experiment_artifact_digest(artifact)
            .ok()
            .as_deref();
    let commitment_replay = replay_agentic_corpus_allocation_commitment(
        &AgenticCorpusAllocationCommitmentReplayInput {
            commitment: Some(&commitment),
            reveal: Some(deps.allocation_reveal),
            allocation: Some(&allocation),
            trust_policy: Some(&trust_policy),
            expected_trust_policy_digest: Some(deps.expected_trust_policy_digest),
            expected_allocation_commitment_digest: Some(deps.expected_allocation_commitment_digest),
        },
        Some(deps.verify_commitment_signatures),
    );
    let plan_replay = replay_agentic_corpus_experiment_plan(
        &plan,
        deps.expected_experiment_plan_digest,
        &AgenticCorpusExperimentPlanReplayContext {
            allocation: Some(&allocation),
            commitment: Some(&commitment),
            expected_trust_policy_digest: Some(deps.expected_trust_policy_digest),
            expected_allocation_commitment_digest: Some(deps.expected_allocation_commitment_digest),
        },
    );

    let allocation_binding_valid = artifact.get("allocationDigest")
        == allocation.get("allocationDigest")
        && artifact.get("planDigest") == plan.get("planDigest")
        && artifact.get("trustPolicyDigest").and_then(Value::as_str)
            == Some(deps.expected_trust_policy_digest);

    let subjects = plan
        .get("subjects")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let (subject_digests_valid, provenance_replay_valid) = verify_subjects_and_provenance(
        &subjects,
        deps.subject_evidence,
        &trust_policy,
        deps.expected_trust_policy_digest,
        &deps.replay_provenance,
    );

    let schedule = plan
        .get("schedule")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let evidence_bindings = artifact
        .get("evidenceBindings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let (schedule_valid, budget_valid, evidence_set_digest_valid) =
        check_schedule_budget_and_evidence_set(
            artifact,
            &plan_replay,
            &schedule,
            &evidence_bindings,
        );
    let candidate_evidence_valid =
        verify_candidate_universe_evidence(&plan, artifact, deps.evidence_contents);

    let binding_check = verify_experiment_evidence_bindings(
        &plan,
        &subjects,
        &schedule,
        &evidence_bindings,
        deps.evidence_contents,
    );
    let derived_payload = derive_experiment_payload_from_observations(
        &plan,
        &subjects,
        &schedule,
        &binding_check.observations,
    );

    build_experiment_artifact_replay_report(
        artifact,
        &plan,
        &derived_payload,
        &commitment_replay,
        &plan_replay,
        ArtifactReplayFlags {
            artifact_digest_valid,
            allocation_binding_valid,
            subject_digests_valid,
            provenance_replay_valid,
            schedule_valid,
            budget_valid,
            evidence_set_digest_valid,
            receipt_bindings_valid: binding_check.receipt_bindings_valid,
            candidate_evidence_valid,
            output_bytes_resolved: binding_check.output_bytes_resolved,
            structured_results_valid: binding_check.structured_results_valid,
        },
    )
}
