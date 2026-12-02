//! Self-contained contract types and strict parsers for Agentic Corpus evaluation (ADR-008).
//!
//! Mirrors `parseAgenticCorpusTrustPolicy`, `parseAgenticCorpusProvenance` (`src/contracts/index.ts`)
//! and `agenticCorpusAllocationCommitmentSigningBytes` (`src/core/index.ts`) with zero `unwrap`
//! or `panic!`.

#![forbid(unsafe_code)]

use crate::canonical::canonicalize;
use crate::js;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::HashSet;

pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
pub const MIN_SAFE_INTEGER: i64 = -9_007_199_254_740_991;

const MARKER_KEYS: [&str; 10] = [
    "$undefined",
    "$utf16",
    "$num",
    "$bigint",
    "$date",
    "$bytes",
    "$buffer",
    "$map",
    "$set",
    "$object",
];

/// Returns `true` when `value` is the JS bridge marker `{"$undefined": true}`.
pub fn is_js_undefined(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|map| map.len() == 1 && map.get("$undefined") == Some(&Value::Bool(true)))
}

/// Extract a plain JS object map, rejecting non-plain bridge markers (`$undefined`, `$num`,
/// `$date`, `$bytes`, `$buffer`, `$map`, `$set`, `$bigint`, `$utf16`) and unwrapping `$object`.
pub fn as_plain_object(value: &Value) -> Option<&Map<String, Value>> {
    let map = value.as_object()?;
    if map.len() == 1
        && let Some((key, inner)) = map.iter().next()
        && MARKER_KEYS.contains(&key.as_str())
    {
        if key == "$object" {
            return inner.as_object();
        }
        return None;
    }
    Some(map)
}

/// Parse a JSON number (or `{"$num": "-0"}` marker) as a JS safe integer (`Number.isSafeInteger`).
pub fn parse_js_safe_int(value: &Value) -> Option<i64> {
    if let Some(num) = value.as_number() {
        if let Some(i) = num.as_i64() {
            return (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER)
                .contains(&i)
                .then_some(i);
        }
        if let Some(u) = num.as_u64() {
            return (u <= MAX_SAFE_INTEGER as u64).then_some(u as i64);
        }
        if let Some(f) = num.as_f64()
            && f.is_finite()
            && f.fract() == 0.0
            && (MIN_SAFE_INTEGER as f64..=MAX_SAFE_INTEGER as f64).contains(&f)
        {
            let i = f as i64;
            return Some(if i == 0 { 0 } else { i });
        }
        return None;
    }
    if let Some(f) = js::as_number(value)
        && f.is_finite()
        && f.fract() == 0.0
        && (MIN_SAFE_INTEGER as f64..=MAX_SAFE_INTEGER as f64).contains(&f)
    {
        let i = f as i64;
        return Some(if i == 0 { 0 } else { i });
    }
    None
}

/// Matches `/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u`.
pub fn is_valid_identifier(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && rest
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Matches `/^sha256:[a-f0-9]{64}$/u`.
pub fn is_valid_sha256_digest(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Matches `Base64UrlSchema = z.string().min(1).regex(/^[A-Za-z0-9_-]+$/)`.
pub fn is_valid_base64url(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

// ============================================================================
// Typed Contract Models
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgenticCorpusRole {
    Author,
    Reviewer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusTrustPublicKey {
    pub algorithm: String,
    pub format: String,
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusTrustKey {
    pub key_id: String,
    pub subject_id: String,
    pub roles: Vec<AgenticCorpusRole>,
    pub public_key: AgenticCorpusTrustPublicKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusTrustSource {
    pub source_id: String,
    pub source_identity_digest: String,
    pub authorized_author_subject_ids: Vec<String>,
    pub authorized_reviewer_subject_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusTrustPolicyUnsigned {
    pub schema_version: String,
    pub policy_id: String,
    pub keys: Vec<AgenticCorpusTrustKey>,
    pub sources: Vec<AgenticCorpusTrustSource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusTrustPolicy {
    pub schema_version: String,
    pub policy_id: String,
    pub keys: Vec<AgenticCorpusTrustKey>,
    pub sources: Vec<AgenticCorpusTrustSource>,
    pub policy_digest: String,
}

impl AgenticCorpusTrustPolicy {
    pub fn unsigned_projection(&self) -> AgenticCorpusTrustPolicyUnsigned {
        AgenticCorpusTrustPolicyUnsigned {
            schema_version: self.schema_version.clone(),
            policy_id: self.policy_id.clone(),
            keys: self.keys.clone(),
            sources: self.sources.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusProvenanceSource {
    pub source_id: String,
    pub source_revision: String,
    pub source_identity_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusProvenanceExecution {
    pub status: String,
    pub protocol_id: String,
    pub evidence_digests: Vec<String>,
    pub receipt_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusProvenanceSignature {
    pub key_id: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusProvenance {
    pub schema_version: String,
    pub domain: String,
    pub trust_policy_digest: String,
    pub case_id: String,
    pub case_digest: String,
    pub source: AgenticCorpusProvenanceSource,
    pub execution: AgenticCorpusProvenanceExecution,
    pub author: AgenticCorpusProvenanceSignature,
    pub reviewer: AgenticCorpusProvenanceSignature,
    pub provenance_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusAllocationCommitmentCase {
    pub case_id: String,
    pub case_digest: String,
    pub provenance_digest: String,
    pub source_id: String,
    pub source_identity_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusAllocationCommitmentStratum {
    pub source_id: String,
    pub source_identity_digest: String,
    pub calibration_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusAllocationCommitmentSigner {
    pub key_id: String,
    pub role: AgenticCorpusRole,
    pub share_commitment_digest: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusAllocationCommitment {
    pub schema_version: String,
    pub commitment_version: String,
    pub commitment_id: String,
    pub allocation_id: String,
    pub trust_policy_digest: String,
    pub case_set: Vec<AgenticCorpusAllocationCommitmentCase>,
    pub strata: Vec<AgenticCorpusAllocationCommitmentStratum>,
    pub signers: Vec<AgenticCorpusAllocationCommitmentSigner>,
    pub commitment_digest: String,
}

// ============================================================================
// Strict Parsers
// ============================================================================

struct StrictObj<'a> {
    map: &'a Map<String, Value>,
    seen: HashSet<&'static str>,
}

impl<'a> StrictObj<'a> {
    fn new(value: &'a Value, code: &'static str) -> Result<Self, &'static str> {
        let map = as_plain_object(value).ok_or(code)?;
        Ok(Self {
            map,
            seen: HashSet::new(),
        })
    }

    fn req(&mut self, key: &'static str, code: &'static str) -> Result<&'a Value, &'static str> {
        self.seen.insert(key);
        let value = self.map.get(key).ok_or(code)?;
        if is_js_undefined(value) {
            return Err(code);
        }
        Ok(value)
    }

    fn finish(self, code: &'static str) -> Result<(), &'static str> {
        if self.map.keys().any(|k| !self.seen.contains(k.as_str())) {
            return Err(code);
        }
        Ok(())
    }
}

fn req_literal<'a>(
    obj: &mut StrictObj<'a>,
    key: &'static str,
    expected: &str,
    code: &'static str,
) -> Result<String, &'static str> {
    let s = obj.req(key, code)?.as_str().ok_or(code)?;
    if s != expected {
        return Err(code);
    }
    Ok(s.to_string())
}

fn req_identifier<'a>(
    obj: &mut StrictObj<'a>,
    key: &'static str,
    code: &'static str,
) -> Result<String, &'static str> {
    let s = obj.req(key, code)?.as_str().ok_or(code)?;
    if !is_valid_identifier(s) {
        return Err(code);
    }
    Ok(s.to_string())
}

fn req_digest<'a>(
    obj: &mut StrictObj<'a>,
    key: &'static str,
    code: &'static str,
) -> Result<String, &'static str> {
    let s = obj.req(key, code)?.as_str().ok_or(code)?;
    if !is_valid_sha256_digest(s) {
        return Err(code);
    }
    Ok(s.to_string())
}

fn req_base64url<'a>(
    obj: &mut StrictObj<'a>,
    key: &'static str,
    code: &'static str,
) -> Result<String, &'static str> {
    let s = obj.req(key, code)?.as_str().ok_or(code)?;
    if !is_valid_base64url(s) {
        return Err(code);
    }
    Ok(s.to_string())
}

fn assert_unique<'a, T: Eq + std::hash::Hash + 'a>(
    items: impl IntoIterator<Item = &'a T>,
    code: &'static str,
) -> Result<(), &'static str> {
    let mut seen = HashSet::new();
    for item in items {
        if !seen.insert(item) {
            return Err(code);
        }
    }
    Ok(())
}

/// Port of `parseAgenticCorpusTrustPolicy` (`src/contracts/index.ts:4138`).
pub fn parse_agentic_corpus_trust_policy(
    value: &Value,
) -> Result<AgenticCorpusTrustPolicy, &'static str> {
    const CODE: &str = "AGENTIC_CORPUS_TRUST_POLICY_INVALID";
    let mut obj = StrictObj::new(value, CODE)?;
    let schema_version = req_literal(&mut obj, "schemaVersion", "1.0.0", CODE)?;
    let policy_id = req_identifier(&mut obj, "policyId", CODE)?;

    let keys_arr = obj.req("keys", CODE)?.as_array().ok_or(CODE)?;
    if keys_arr.len() < 2 {
        return Err(CODE);
    }
    let mut keys = Vec::with_capacity(keys_arr.len());
    for item in keys_arr {
        let mut k = StrictObj::new(item, CODE)?;
        let key_id = req_digest(&mut k, "keyId", CODE)?;
        let subject_id = req_identifier(&mut k, "subjectId", CODE)?;
        let roles_arr = k.req("roles", CODE)?.as_array().ok_or(CODE)?;
        if roles_arr.is_empty() || roles_arr.len() > 2 {
            return Err(CODE);
        }
        let mut roles = Vec::with_capacity(roles_arr.len());
        for rv in roles_arr {
            let role = match rv.as_str().ok_or(CODE)? {
                "AUTHOR" => AgenticCorpusRole::Author,
                "REVIEWER" => AgenticCorpusRole::Reviewer,
                _ => return Err(CODE),
            };
            roles.push(role);
        }
        let mut pk = StrictObj::new(k.req("publicKey", CODE)?, CODE)?;
        let algorithm = req_literal(&mut pk, "algorithm", "Ed25519", CODE)?;
        let format = req_literal(&mut pk, "format", "SPKI_DER_BASE64URL", CODE)?;
        let data = req_base64url(&mut pk, "data", CODE)?;
        pk.finish(CODE)?;
        k.finish(CODE)?;
        keys.push(AgenticCorpusTrustKey {
            key_id,
            subject_id,
            roles,
            public_key: AgenticCorpusTrustPublicKey {
                algorithm,
                format,
                data,
            },
        });
    }

    let sources_arr = obj.req("sources", CODE)?.as_array().ok_or(CODE)?;
    if sources_arr.is_empty() {
        return Err(CODE);
    }
    let mut sources = Vec::with_capacity(sources_arr.len());
    for item in sources_arr {
        let mut s = StrictObj::new(item, CODE)?;
        let source_id = req_identifier(&mut s, "sourceId", CODE)?;
        let source_identity_digest = req_digest(&mut s, "sourceIdentityDigest", CODE)?;
        let authors_arr = s
            .req("authorizedAuthorSubjectIds", CODE)?
            .as_array()
            .ok_or(CODE)?;
        if authors_arr.is_empty() {
            return Err(CODE);
        }
        let mut authorized_author_subject_ids = Vec::with_capacity(authors_arr.len());
        for a in authors_arr {
            let id = a.as_str().ok_or(CODE)?;
            if !is_valid_identifier(id) {
                return Err(CODE);
            }
            authorized_author_subject_ids.push(id.to_string());
        }
        let reviewers_arr = s
            .req("authorizedReviewerSubjectIds", CODE)?
            .as_array()
            .ok_or(CODE)?;
        if reviewers_arr.is_empty() {
            return Err(CODE);
        }
        let mut authorized_reviewer_subject_ids = Vec::with_capacity(reviewers_arr.len());
        for r in reviewers_arr {
            let id = r.as_str().ok_or(CODE)?;
            if !is_valid_identifier(id) {
                return Err(CODE);
            }
            authorized_reviewer_subject_ids.push(id.to_string());
        }
        s.finish(CODE)?;
        sources.push(AgenticCorpusTrustSource {
            source_id,
            source_identity_digest,
            authorized_author_subject_ids,
            authorized_reviewer_subject_ids,
        });
    }

    let policy_digest = req_digest(&mut obj, "policyDigest", CODE)?;
    obj.finish(CODE)?;

    assert_unique(keys.iter().map(|k| &k.key_id), CODE)?;
    assert_unique(sources.iter().map(|s| &s.source_id), CODE)?;
    assert_unique(sources.iter().map(|s| &s.source_identity_digest), CODE)?;
    for k in &keys {
        assert_unique(k.roles.iter(), CODE)?;
    }
    for s in &sources {
        assert_unique(s.authorized_author_subject_ids.iter(), CODE)?;
        assert_unique(s.authorized_reviewer_subject_ids.iter(), CODE)?;
    }

    Ok(AgenticCorpusTrustPolicy {
        schema_version,
        policy_id,
        keys,
        sources,
        policy_digest,
    })
}

/// Port of `parseAgenticCorpusProvenance` (`src/contracts/index.ts:4166`).
pub fn parse_agentic_corpus_provenance(
    value: &Value,
) -> Result<AgenticCorpusProvenance, &'static str> {
    const CODE: &str = "AGENTIC_CORPUS_PROVENANCE_INVALID";
    let mut obj = StrictObj::new(value, CODE)?;
    let schema_version = req_literal(&mut obj, "schemaVersion", "1.0.0", CODE)?;
    let domain = req_literal(&mut obj, "domain", "TESTFORGE_AGENTIC_CORPUS_CASE_V1", CODE)?;
    let trust_policy_digest = req_digest(&mut obj, "trustPolicyDigest", CODE)?;
    let case_id = req_identifier(&mut obj, "caseId", CODE)?;
    let case_digest = req_digest(&mut obj, "caseDigest", CODE)?;

    let source = {
        let mut s = StrictObj::new(obj.req("source", CODE)?, CODE)?;
        let source_id = req_identifier(&mut s, "sourceId", CODE)?;
        let source_revision = req_digest(&mut s, "sourceRevision", CODE)?;
        let source_identity_digest = req_digest(&mut s, "sourceIdentityDigest", CODE)?;
        s.finish(CODE)?;
        AgenticCorpusProvenanceSource {
            source_id,
            source_revision,
            source_identity_digest,
        }
    };

    let execution = {
        let mut ex = StrictObj::new(obj.req("execution", CODE)?, CODE)?;
        let status = req_literal(&mut ex, "status", "EXECUTED", CODE)?;
        let protocol_id = req_identifier(&mut ex, "protocolId", CODE)?;
        let digests_arr = ex.req("evidenceDigests", CODE)?.as_array().ok_or(CODE)?;
        if digests_arr.is_empty() {
            return Err(CODE);
        }
        let mut evidence_digests = Vec::with_capacity(digests_arr.len());
        for d in digests_arr {
            let s = d.as_str().ok_or(CODE)?;
            if !is_valid_sha256_digest(s) {
                return Err(CODE);
            }
            evidence_digests.push(s.to_string());
        }
        let receipt_digest = req_digest(&mut ex, "receiptDigest", CODE)?;
        ex.finish(CODE)?;
        assert_unique(evidence_digests.iter(), CODE)?;
        AgenticCorpusProvenanceExecution {
            status,
            protocol_id,
            evidence_digests,
            receipt_digest,
        }
    };

    let parse_sig = |field_val: &Value| -> Result<AgenticCorpusProvenanceSignature, &'static str> {
        let mut sig = StrictObj::new(field_val, CODE)?;
        let key_id = req_digest(&mut sig, "keyId", CODE)?;
        let signature = req_base64url(&mut sig, "signature", CODE)?;
        sig.finish(CODE)?;
        Ok(AgenticCorpusProvenanceSignature { key_id, signature })
    };

    let author = parse_sig(obj.req("author", CODE)?)?;
    let reviewer = parse_sig(obj.req("reviewer", CODE)?)?;
    let provenance_digest = req_digest(&mut obj, "provenanceDigest", CODE)?;
    obj.finish(CODE)?;

    Ok(AgenticCorpusProvenance {
        schema_version,
        domain,
        trust_policy_digest,
        case_id,
        case_digest,
        source,
        execution,
        author,
        reviewer,
        provenance_digest,
    })
}

/// Port of `agenticCorpusAllocationCommitmentSigningBytes` (`src/core/index.ts:3008`)
/// operating on a JSON representation (matching `commitment.signers.map(({ signature, ...s }) => s)`).
pub fn agentic_corpus_allocation_commitment_signing_bytes_value(
    commitment: &Value,
) -> Result<Vec<u8>, String> {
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
    let projection = json!({
        "schemaVersion": commitment.get("schemaVersion").cloned().unwrap_or(Value::Null),
        "commitmentVersion": commitment.get("commitmentVersion").cloned().unwrap_or(Value::Null),
        "commitmentId": commitment.get("commitmentId").cloned().unwrap_or(Value::Null),
        "allocationId": commitment.get("allocationId").cloned().unwrap_or(Value::Null),
        "trustPolicyDigest": commitment.get("trustPolicyDigest").cloned().unwrap_or(Value::Null),
        "caseSet": commitment.get("caseSet").cloned().unwrap_or(Value::Null),
        "strata": commitment.get("strata").cloned().unwrap_or(Value::Null),
        "signers": signers,
    });
    let canonical = canonicalize(&projection)?;
    Ok(canonical.into_bytes())
}

/// Port of `agenticCorpusAllocationCommitmentSigningBytes` (`src/core/index.ts:3008`)
/// for a typed `AgenticCorpusAllocationCommitment`.
pub fn agentic_corpus_allocation_commitment_signing_bytes(
    commitment: &AgenticCorpusAllocationCommitment,
) -> Result<Vec<u8>, String> {
    let value = serde_json::to_value(commitment)
        .map_err(|e| format!("TypeError: Failed to serialize commitment: {e}"))?;
    agentic_corpus_allocation_commitment_signing_bytes_value(&value)
}
