//! Full Rust port of `src/evaluation/agentic-corpus.ts`.
//!
//! Preserves exact H1–H4 rational evaluation, dual-signed Ed25519 provenance replay,
//! externally pinned trust policy verification, allocation commitment signature verification,
//! split separation checks, and holdout anti-leakage guarantees.

#![forbid(unsafe_code)]

use crate::canonical::{
    canonicalize, canonicalize_serializable, compare_ordinal, sha256_bytes, sha256_canonical,
    sha256_canonical_serializable,
};
use crate::contracts::{
    AgenticCorpusAllocationCommitment, AgenticCorpusProvenance, AgenticCorpusProvenanceExecution,
    AgenticCorpusProvenanceSource, AgenticCorpusRole, AgenticCorpusTrustKey,
    AgenticCorpusTrustPolicy, AgenticCorpusTrustPolicyUnsigned,
    agentic_corpus_allocation_commitment_signing_bytes,
    agentic_corpus_allocation_commitment_signing_bytes_value, as_plain_object, is_js_undefined,
    is_valid_identifier, is_valid_sha256_digest, parse_agentic_corpus_provenance,
    parse_agentic_corpus_trust_policy, parse_js_safe_int,
};
use crate::paths::portable_path_key;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::pkcs8::{DecodePublicKey, EncodePublicKey};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::Path;

pub const SCHEMA_VERSION: &str = "1.0.0";
const CASE_SUFFIX: &str = ".case.json";
const PROVENANCE_SUFFIX: &str = ".provenance.json";
const PROVENANCE_DOMAIN_PREFIX: &str = "TESTFORGE_AGENTIC_CORPUS_PROVENANCE_V1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Hypothesis {
    H1,
    H2,
    H3,
    H4,
}

pub const HYPOTHESES: [Hypothesis; 4] = [
    Hypothesis::H1,
    Hypothesis::H2,
    Hypothesis::H3,
    Hypothesis::H4,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Outcome {
    Support,
    Opposition,
    Insufficient,
}

/// Port of `AgenticCorpusError` (`src/evaluation/agentic-corpus.ts:28`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgenticCorpusError {
    pub code: String,
}

impl AgenticCorpusError {
    pub fn new(code: impl Into<String>) -> Self {
        Self { code: code.into() }
    }
}

impl fmt::Display for AgenticCorpusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.code)
    }
}

impl std::error::Error for AgenticCorpusError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct H1Evidence {
    pub equal_target_strength: bool,
    pub baseline_warm_p95_us: u64,
    pub profile_warm_p95_us: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct H2Evidence {
    pub baseline_neutral_survived: u64,
    pub baseline_neutral_total: u64,
    pub profile_neutral_survived: u64,
    pub profile_neutral_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct H3Evidence {
    pub equal_budget: bool,
    pub baseline_held_out_faults_detected: u64,
    pub baseline_held_out_faults_total: u64,
    pub profile_held_out_faults_detected: u64,
    pub profile_held_out_faults_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct H4Evidence {
    pub reviewed_reduction: bool,
    pub baseline_historical_faults_detected: u64,
    pub baseline_historical_faults_total: u64,
    pub profile_historical_faults_detected: u64,
    pub profile_historical_faults_total: u64,
    pub baseline_cost_us: u64,
    pub profile_cost_us: u64,
    pub baseline_mutant_count: u64,
    pub profile_mutant_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusCase {
    pub schema_version: String,
    pub case_id: String,
    pub source_id: String,
    pub source_revision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h1: Option<H1Evidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2: Option<H2Evidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h3: Option<H3Evidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h4: Option<H4Evidence>,
}

struct LoadedCase {
    case: AgenticCorpusCase,
    provenance_digest: String,
    source_identity_digest: String,
    file_basename_key: String,
}

struct LoadedCorpus {
    public_cases: Vec<LoadedCase>,
    holdout_cases: Vec<LoadedCase>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AgenticCorpusTrustOptions {
    pub policy: Value,
    pub expected_policy_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusProvenanceReplayResult {
    pub valid: bool,
    pub schema_valid: bool,
    pub canonical_case_digest_valid: bool,
    pub policy_digest_valid: bool,
    pub source_registered: bool,
    pub source_binding_valid: bool,
    pub execution_receipt_digest_valid: bool,
    pub author_trusted: bool,
    pub reviewer_trusted: bool,
    pub principals_distinct: bool,
    pub author_signature_valid: bool,
    pub reviewer_signature_valid: bool,
    pub provenance_digest_valid: bool,
}

impl AgenticCorpusProvenanceReplayResult {
    fn all_false() -> Self {
        Self {
            valid: false,
            schema_valid: false,
            canonical_case_digest_valid: false,
            policy_digest_valid: false,
            source_registered: false,
            source_binding_valid: false,
            execution_receipt_digest_valid: false,
            author_trusted: false,
            reviewer_trusted: false,
            principals_distinct: false,
            author_signature_valid: false,
            reviewer_signature_valid: false,
            provenance_digest_valid: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AllocationCommitmentSignatureResult {
    pub valid: bool,
    pub principals_distinct: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvenanceProjection {
    pub schema_version: String,
    pub domain: String,
    pub trust_policy_digest: String,
    pub case_id: String,
    pub case_digest: String,
    pub source: AgenticCorpusProvenanceSource,
    pub execution: AgenticCorpusProvenanceExecution,
    pub author_key_id: String,
    pub reviewer_key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HypothesisOutcome {
    pub outcome: Outcome,
    pub reason_codes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Aggregate {
    pub support: usize,
    pub opposition: usize,
    pub insufficient: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReadinessGate {
    ProvenancePolicyRequired,
    MinimumCasesNotMet,
    MinimumSourcesNotMet,
    PublicSplitEmpty,
    HoldoutSplitEmpty,
    H1EvidenceMissing,
    H2EvidenceMissing,
    H3EvidenceMissing,
    H4EvidenceMissing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CorpusStatusKind {
    Ready,
    NotReady,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluableCounts {
    #[serde(rename = "H1")]
    pub h1: usize,
    #[serde(rename = "H2")]
    pub h2: usize,
    #[serde(rename = "H3")]
    pub h3: usize,
    #[serde(rename = "H4")]
    pub h4: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusCounts {
    pub total_cases: usize,
    pub public_cases: usize,
    pub holdout_cases: usize,
    pub distinct_sources: usize,
    pub evaluable: EvaluableCounts,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgenticCorpusStatus {
    pub schema_version: String,
    pub status: CorpusStatusKind,
    pub failed_gates: Vec<ReadinessGate>,
    pub counts: AgenticCorpusCounts,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HypothesisOutcomes {
    #[serde(rename = "H1")]
    pub h1: HypothesisOutcome,
    #[serde(rename = "H2")]
    pub h2: HypothesisOutcome,
    #[serde(rename = "H3")]
    pub h3: HypothesisOutcome,
    #[serde(rename = "H4")]
    pub h4: HypothesisOutcome,
}

impl HypothesisOutcomes {
    fn values(&self) -> [&HypothesisOutcome; 4] {
        [&self.h1, &self.h2, &self.h3, &self.h4]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HypothesisAggregates {
    #[serde(rename = "H1")]
    pub h1: Aggregate,
    #[serde(rename = "H2")]
    pub h2: Aggregate,
    #[serde(rename = "H3")]
    pub h3: Aggregate,
    #[serde(rename = "H4")]
    pub h4: Aggregate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Score {
    pub numerator: usize,
    pub denominator: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicCaseEvaluation {
    pub case_id: String,
    pub source_id: String,
    pub source_revision: String,
    pub provenance_digest: String,
    pub hypotheses: HypothesisOutcomes,
    pub score: Score,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicEvaluationReport {
    pub schema_version: String,
    pub status: String,
    pub split: String,
    pub score: Score,
    pub hypotheses: HypothesisAggregates,
    pub cases: Vec<PublicCaseEvaluation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PublicEvaluationOutcome {
    Evaluated(PublicEvaluationReport),
    NotReady(AgenticCorpusStatus),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HoldoutEvaluationOutcome {
    Evaluated {
        #[serde(rename = "schemaVersion")]
        schema_version: String,
        status: String,
        split: String,
        hypotheses: HypothesisAggregates,
    },
    NotReady {
        #[serde(rename = "schemaVersion")]
        schema_version: String,
        status: String,
        #[serde(rename = "failedGates")]
        failed_gates: Vec<String>,
    },
    InvalidCorpus {
        #[serde(rename = "schemaVersion")]
        schema_version: String,
        status: String,
        #[serde(rename = "reasonCodes")]
        reason_codes: Vec<String>,
    },
}

// ============================================================================
// Projections, Digests, Signing Bytes, and Cryptography
// ============================================================================

/// Port of `agenticCorpusTrustPolicyDigest` (`src/evaluation/agentic-corpus.ts:172`).
pub fn agentic_corpus_trust_policy_digest(
    policy: &AgenticCorpusTrustPolicyUnsigned,
) -> Result<String, String> {
    sha256_canonical_serializable(policy)
}

/// Port of `agenticCorpusProvenanceProjection` (`src/evaluation/agentic-corpus.ts:180`).
pub fn agentic_corpus_provenance_projection(
    value: &AgenticCorpusProvenance,
) -> ProvenanceProjection {
    ProvenanceProjection {
        schema_version: value.schema_version.clone(),
        domain: value.domain.clone(),
        trust_policy_digest: value.trust_policy_digest.clone(),
        case_id: value.case_id.clone(),
        case_digest: value.case_digest.clone(),
        source: value.source.clone(),
        execution: value.execution.clone(),
        author_key_id: value.author.key_id.clone(),
        reviewer_key_id: value.reviewer.key_id.clone(),
    }
}

/// Port of `agenticCorpusProvenanceSigningBytes` (`src/evaluation/agentic-corpus.ts:194`).
pub fn agentic_corpus_provenance_signing_bytes(
    value: &AgenticCorpusProvenance,
) -> Result<Vec<u8>, String> {
    let projection = agentic_corpus_provenance_projection(value);
    let canonical = canonicalize_serializable(&projection)?;
    let mut out = Vec::with_capacity(PROVENANCE_DOMAIN_PREFIX.len() + canonical.len());
    out.extend_from_slice(PROVENANCE_DOMAIN_PREFIX.as_bytes());
    out.extend_from_slice(canonical.as_bytes());
    Ok(out)
}

/// Port of `agenticCorpusProvenanceDigest` (`src/evaluation/agentic-corpus.ts:201`).
pub fn agentic_corpus_provenance_digest(value: &AgenticCorpusProvenance) -> Result<String, String> {
    let projection = agentic_corpus_provenance_projection(value);
    let payload = json!({
        "projection": projection,
        "authorSignature": value.author.signature,
        "reviewerSignature": value.reviewer.signature,
    });
    sha256_canonical(&payload)
}

/// Strict unpadded base64url decoding matching `Buffer.from(v, "base64url")` round-trip equality.
pub(crate) fn strict_base64url(value: &str) -> Option<Vec<u8>> {
    let decoded = URL_SAFE_NO_PAD.decode(value.as_bytes()).ok()?;
    if decoded.is_empty() {
        return None;
    }
    if URL_SAFE_NO_PAD.encode(&decoded) != value {
        return None;
    }
    Some(decoded)
}

struct VerifiedTrustedKey<'a> {
    entry: &'a AgenticCorpusTrustKey,
    key: VerifyingKey,
    canonical_key_fingerprint: String,
}

fn trusted_key<'a>(
    policy: &'a AgenticCorpusTrustPolicy,
    key_id: &str,
) -> Option<VerifiedTrustedKey<'a>> {
    let entry = policy.keys.iter().find(|k| k.key_id == key_id)?;
    let der = strict_base64url(&entry.public_key.data)?;
    let key = VerifyingKey::from_public_key_der(&der).ok()?;
    let canonical_doc = key.to_public_key_der().ok()?;
    if canonical_doc.as_bytes() != der.as_slice() {
        return None;
    }
    let derived = sha256_bytes(canonical_doc.as_bytes());
    if derived != entry.key_id {
        return None;
    }
    Some(VerifiedTrustedKey {
        entry,
        key,
        canonical_key_fingerprint: derived,
    })
}

fn all_policy_keys_valid(policy: &AgenticCorpusTrustPolicy) -> bool {
    policy
        .keys
        .iter()
        .all(|entry| trusted_key(policy, &entry.key_id).is_some())
}

fn verify_ed25519(key: &VerifyingKey, bytes: &[u8], signature_b64url: &str) -> bool {
    let Some(sig_bytes) = strict_base64url(signature_b64url) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig_bytes) else {
        return false;
    };
    key.verify(bytes, &sig).is_ok()
}

/// Port of `verifyAgenticCorpusAllocationCommitmentSignatures`
/// (`src/evaluation/agentic-corpus.ts:239`).
pub fn verify_agentic_corpus_allocation_commitment_signatures(
    commitment: &AgenticCorpusAllocationCommitment,
    policy: &AgenticCorpusTrustPolicy,
    expected_policy_digest: &str,
) -> AllocationCommitmentSignatureResult {
    let author_signer = commitment
        .signers
        .iter()
        .find(|item| item.role == AgenticCorpusRole::Author);
    let reviewer_signer = commitment
        .signers
        .iter()
        .find(|item| item.role == AgenticCorpusRole::Reviewer);

    let author = author_signer.and_then(|s| trusted_key(policy, &s.key_id));
    let reviewer = reviewer_signer.and_then(|s| trusted_key(policy, &s.key_id));

    let principals_distinct = match (&author, &reviewer) {
        (Some(a), Some(r)) => {
            a.entry.key_id != r.entry.key_id
                && a.entry.subject_id != r.entry.subject_id
                && a.canonical_key_fingerprint != r.canonical_key_fingerprint
        }
        _ => false,
    };

    let source_policies: Vec<Option<&crate::contracts::AgenticCorpusTrustSource>> = commitment
        .case_set
        .iter()
        .map(|subject| {
            policy.sources.iter().find(|source| {
                source.source_id == subject.source_id
                    && source.source_identity_digest == subject.source_identity_digest
            })
        })
        .collect();

    let author_trusted = match &author {
        Some(a) => {
            a.entry.roles.contains(&AgenticCorpusRole::Author)
                && source_policies.iter().all(|source| {
                    source.is_some_and(|s| {
                        s.authorized_author_subject_ids
                            .contains(&a.entry.subject_id)
                    })
                })
        }
        None => false,
    };

    let reviewer_trusted = match &reviewer {
        Some(r) => {
            r.entry.roles.contains(&AgenticCorpusRole::Reviewer)
                && source_policies.iter().all(|source| {
                    source.is_some_and(|s| {
                        s.authorized_reviewer_subject_ids
                            .contains(&r.entry.subject_id)
                    })
                })
        }
        None => false,
    };

    let Ok(bytes) = agentic_corpus_allocation_commitment_signing_bytes(commitment) else {
        return AllocationCommitmentSignatureResult {
            valid: false,
            principals_distinct,
        };
    };

    let computed_policy_digest =
        agentic_corpus_trust_policy_digest(&policy.unsigned_projection()).ok();
    let policy_valid = policy.policy_digest == expected_policy_digest
        && computed_policy_digest.as_deref() == Some(policy.policy_digest.as_str())
        && all_policy_keys_valid(policy);

    let author_sig_valid = match (&author, author_signer) {
        (Some(a), Some(s)) => verify_ed25519(&a.key, &bytes, &s.signature),
        _ => false,
    };
    let reviewer_sig_valid = match (&reviewer, reviewer_signer) {
        (Some(r), Some(s)) => verify_ed25519(&r.key, &bytes, &s.signature),
        _ => false,
    };

    AllocationCommitmentSignatureResult {
        principals_distinct,
        valid: policy_valid
            && principals_distinct
            && author_trusted
            && reviewer_trusted
            && author_sig_valid
            && reviewer_sig_valid,
    }
}

/// JSON-Value convenience wrapper around `verify_agentic_corpus_allocation_commitment_signatures`
/// for callers passing unparsed commitment/policy JSON values.
pub fn verify_agentic_corpus_allocation_commitment_signatures_value(
    commitment_value: &Value,
    policy_value: &Value,
    expected_policy_digest: &str,
) -> AllocationCommitmentSignatureResult {
    let Ok(policy) = parse_agentic_corpus_trust_policy(policy_value) else {
        return AllocationCommitmentSignatureResult {
            valid: false,
            principals_distinct: false,
        };
    };
    let Ok(commitment) =
        serde_json::from_value::<AgenticCorpusAllocationCommitment>(commitment_value.clone())
    else {
        return AllocationCommitmentSignatureResult {
            valid: false,
            principals_distinct: false,
        };
    };
    let Ok(bytes) = agentic_corpus_allocation_commitment_signing_bytes_value(commitment_value)
    else {
        return AllocationCommitmentSignatureResult {
            valid: false,
            principals_distinct: false,
        };
    };

    let author_signer = commitment
        .signers
        .iter()
        .find(|item| item.role == AgenticCorpusRole::Author);
    let reviewer_signer = commitment
        .signers
        .iter()
        .find(|item| item.role == AgenticCorpusRole::Reviewer);

    let author = author_signer.and_then(|s| trusted_key(&policy, &s.key_id));
    let reviewer = reviewer_signer.and_then(|s| trusted_key(&policy, &s.key_id));

    let principals_distinct = match (&author, &reviewer) {
        (Some(a), Some(r)) => {
            a.entry.key_id != r.entry.key_id
                && a.entry.subject_id != r.entry.subject_id
                && a.canonical_key_fingerprint != r.canonical_key_fingerprint
        }
        _ => false,
    };

    let source_policies: Vec<Option<&crate::contracts::AgenticCorpusTrustSource>> = commitment
        .case_set
        .iter()
        .map(|subject| {
            policy.sources.iter().find(|source| {
                source.source_id == subject.source_id
                    && source.source_identity_digest == subject.source_identity_digest
            })
        })
        .collect();

    let author_trusted = match &author {
        Some(a) => {
            a.entry.roles.contains(&AgenticCorpusRole::Author)
                && source_policies.iter().all(|source| {
                    source.is_some_and(|s| {
                        s.authorized_author_subject_ids
                            .contains(&a.entry.subject_id)
                    })
                })
        }
        None => false,
    };

    let reviewer_trusted = match &reviewer {
        Some(r) => {
            r.entry.roles.contains(&AgenticCorpusRole::Reviewer)
                && source_policies.iter().all(|source| {
                    source.is_some_and(|s| {
                        s.authorized_reviewer_subject_ids
                            .contains(&r.entry.subject_id)
                    })
                })
        }
        None => false,
    };

    let computed_policy_digest =
        agentic_corpus_trust_policy_digest(&policy.unsigned_projection()).ok();
    let policy_valid = policy.policy_digest == expected_policy_digest
        && computed_policy_digest.as_deref() == Some(policy.policy_digest.as_str())
        && all_policy_keys_valid(&policy);

    let author_sig_valid = match (&author, author_signer) {
        (Some(a), Some(s)) => verify_ed25519(&a.key, &bytes, &s.signature),
        _ => false,
    };
    let reviewer_sig_valid = match (&reviewer, reviewer_signer) {
        (Some(r), Some(s)) => verify_ed25519(&r.key, &bytes, &s.signature),
        _ => false,
    };

    AllocationCommitmentSignatureResult {
        principals_distinct,
        valid: policy_valid
            && principals_distinct
            && author_trusted
            && reviewer_trusted
            && author_sig_valid
            && reviewer_sig_valid,
    }
}

/// Core provenance replay over already-validated typed structures.
pub fn replay_agentic_corpus_provenance_typed(
    corpus_case: &AgenticCorpusCase,
    sidecar: &AgenticCorpusProvenance,
    policy: &AgenticCorpusTrustPolicy,
    expected_policy_digest: &str,
) -> AgenticCorpusProvenanceReplayResult {
    let canonical_case_digest_valid = sha256_canonical_serializable(corpus_case)
        .is_ok_and(|digest| sidecar.case_digest == digest);

    let computed_policy_digest =
        agentic_corpus_trust_policy_digest(&policy.unsigned_projection()).ok();
    let policy_digest_valid = is_valid_sha256_digest(expected_policy_digest)
        && policy.policy_digest == expected_policy_digest
        && computed_policy_digest.as_deref() == Some(policy.policy_digest.as_str())
        && all_policy_keys_valid(policy);

    let source = policy
        .sources
        .iter()
        .find(|entry| entry.source_id == sidecar.source.source_id);
    let source_registered = source.is_some();
    let source_binding_valid = source.is_some_and(|src| {
        sidecar.trust_policy_digest == expected_policy_digest
            && sidecar.case_id == corpus_case.case_id
            && sidecar.source.source_id == corpus_case.source_id
            && sidecar.source.source_revision == corpus_case.source_revision
            && sidecar.source.source_identity_digest == src.source_identity_digest
    });

    let receipt_payload = json!({
        "protocolId": sidecar.execution.protocol_id,
        "evidenceDigests": sidecar.execution.evidence_digests,
    });
    let execution_receipt_digest_valid = sha256_canonical(&receipt_payload)
        .is_ok_and(|digest| sidecar.execution.receipt_digest == digest);

    let author = trusted_key(policy, &sidecar.author.key_id);
    let reviewer = trusted_key(policy, &sidecar.reviewer.key_id);

    let author_trusted = match (&author, source) {
        (Some(a), Some(src)) => {
            a.entry.roles.contains(&AgenticCorpusRole::Author)
                && src
                    .authorized_author_subject_ids
                    .contains(&a.entry.subject_id)
        }
        _ => false,
    };
    let reviewer_trusted = match (&reviewer, source) {
        (Some(r), Some(src)) => {
            r.entry.roles.contains(&AgenticCorpusRole::Reviewer)
                && src
                    .authorized_reviewer_subject_ids
                    .contains(&r.entry.subject_id)
        }
        _ => false,
    };
    let principals_distinct = match (&author, &reviewer) {
        (Some(a), Some(r)) => {
            a.entry.key_id != r.entry.key_id
                && a.entry.subject_id != r.entry.subject_id
                && a.canonical_key_fingerprint != r.canonical_key_fingerprint
        }
        _ => false,
    };

    let signing_bytes = agentic_corpus_provenance_signing_bytes(sidecar).ok();
    let author_signature_valid = match (&author, &signing_bytes) {
        (Some(a), Some(bytes)) => verify_ed25519(&a.key, bytes, &sidecar.author.signature),
        _ => false,
    };
    let reviewer_signature_valid = match (&reviewer, &signing_bytes) {
        (Some(r), Some(bytes)) => verify_ed25519(&r.key, bytes, &sidecar.reviewer.signature),
        _ => false,
    };

    let provenance_digest_valid = agentic_corpus_provenance_digest(sidecar)
        .is_ok_and(|digest| sidecar.provenance_digest == digest);

    let valid = canonical_case_digest_valid
        && policy_digest_valid
        && source_registered
        && source_binding_valid
        && execution_receipt_digest_valid
        && author_trusted
        && reviewer_trusted
        && principals_distinct
        && author_signature_valid
        && reviewer_signature_valid
        && provenance_digest_valid;

    AgenticCorpusProvenanceReplayResult {
        valid,
        schema_valid: true,
        canonical_case_digest_valid,
        policy_digest_valid,
        source_registered,
        source_binding_valid,
        execution_receipt_digest_valid,
        author_trusted,
        reviewer_trusted,
        principals_distinct,
        author_signature_valid,
        reviewer_signature_valid,
        provenance_digest_valid,
    }
}

/// Port of `replayAgenticCorpusProvenance` (`src/evaluation/agentic-corpus.ts:302`).
pub fn replay_agentic_corpus_provenance(
    case_value: &Value,
    sidecar_value: &Value,
    policy_value: &Value,
    expected_policy_digest: &str,
) -> AgenticCorpusProvenanceReplayResult {
    let Ok(corpus_case) = parse_agentic_corpus_case(case_value) else {
        return AgenticCorpusProvenanceReplayResult::all_false();
    };
    let Ok(sidecar) = parse_agentic_corpus_provenance(sidecar_value) else {
        return AgenticCorpusProvenanceReplayResult::all_false();
    };
    let Ok(policy) = parse_agentic_corpus_trust_policy(policy_value) else {
        return AgenticCorpusProvenanceReplayResult::all_false();
    };
    replay_agentic_corpus_provenance_typed(&corpus_case, &sidecar, &policy, expected_policy_digest)
}

// ============================================================================
// Case Parsing
// ============================================================================

fn invalid_case<T>() -> Result<T, AgenticCorpusError> {
    Err(AgenticCorpusError::new("AGENTIC_CORPUS_CASE_INVALID"))
}

fn plain_record(value: &Value) -> Result<&Map<String, Value>, AgenticCorpusError> {
    as_plain_object(value).ok_or_else(|| AgenticCorpusError::new("AGENTIC_CORPUS_CASE_INVALID"))
}

fn exact_keys(
    map: &Map<String, Value>,
    required: &[&str],
    optional: &[&str],
) -> Result<(), AgenticCorpusError> {
    if required.iter().any(|key| !map.contains_key(*key)) {
        return invalid_case();
    }
    if map
        .keys()
        .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        return invalid_case();
    }
    Ok(())
}

fn parse_portable_identifier(value: &Value) -> Result<String, AgenticCorpusError> {
    let Some(s) = value.as_str() else {
        return invalid_case();
    };
    if !is_valid_identifier(s) {
        return invalid_case();
    }
    Ok(s.to_string())
}

fn parse_digest(value: &Value) -> Result<String, AgenticCorpusError> {
    let Some(s) = value.as_str() else {
        return invalid_case();
    };
    if !is_valid_sha256_digest(s) {
        return invalid_case();
    }
    Ok(s.to_string())
}

fn parse_bool_field(value: &Value) -> Result<bool, AgenticCorpusError> {
    value
        .as_bool()
        .ok_or_else(|| AgenticCorpusError::new("AGENTIC_CORPUS_CASE_INVALID"))
}

fn parse_count(value: &Value) -> Result<u64, AgenticCorpusError> {
    let Some(n) = parse_js_safe_int(value) else {
        return invalid_case();
    };
    if n < 0 {
        return invalid_case();
    }
    Ok(n as u64)
}

fn parse_fraction(detected: &Value, total: &Value) -> Result<(u64, u64), AgenticCorpusError> {
    let valid_detected = parse_count(detected)?;
    let valid_total = parse_count(total)?;
    if valid_total == 0 || valid_detected > valid_total {
        return invalid_case();
    }
    Ok((valid_detected, valid_total))
}

fn get_required<'a>(
    map: &'a Map<String, Value>,
    key: &str,
) -> Result<&'a Value, AgenticCorpusError> {
    map.get(key)
        .ok_or_else(|| AgenticCorpusError::new("AGENTIC_CORPUS_CASE_INVALID"))
}

fn parse_h1(value: &Value) -> Result<H1Evidence, AgenticCorpusError> {
    let item = plain_record(value)?;
    exact_keys(
        item,
        &[
            "equalTargetStrength",
            "baselineWarmP95Us",
            "profileWarmP95Us",
        ],
        &[],
    )?;
    Ok(H1Evidence {
        equal_target_strength: parse_bool_field(get_required(item, "equalTargetStrength")?)?,
        baseline_warm_p95_us: parse_count(get_required(item, "baselineWarmP95Us")?)?,
        profile_warm_p95_us: parse_count(get_required(item, "profileWarmP95Us")?)?,
    })
}

fn parse_h2(value: &Value) -> Result<H2Evidence, AgenticCorpusError> {
    let item = plain_record(value)?;
    exact_keys(
        item,
        &[
            "baselineNeutralSurvived",
            "baselineNeutralTotal",
            "profileNeutralSurvived",
            "profileNeutralTotal",
        ],
        &[],
    )?;
    let (baseline_neutral_survived, baseline_neutral_total) = parse_fraction(
        get_required(item, "baselineNeutralSurvived")?,
        get_required(item, "baselineNeutralTotal")?,
    )?;
    let (profile_neutral_survived, profile_neutral_total) = parse_fraction(
        get_required(item, "profileNeutralSurvived")?,
        get_required(item, "profileNeutralTotal")?,
    )?;
    Ok(H2Evidence {
        baseline_neutral_survived,
        baseline_neutral_total,
        profile_neutral_survived,
        profile_neutral_total,
    })
}

fn parse_h3(value: &Value) -> Result<H3Evidence, AgenticCorpusError> {
    let item = plain_record(value)?;
    exact_keys(
        item,
        &[
            "equalBudget",
            "baselineHeldOutFaultsDetected",
            "baselineHeldOutFaultsTotal",
            "profileHeldOutFaultsDetected",
            "profileHeldOutFaultsTotal",
        ],
        &[],
    )?;
    let (baseline_held_out_faults_detected, baseline_held_out_faults_total) = parse_fraction(
        get_required(item, "baselineHeldOutFaultsDetected")?,
        get_required(item, "baselineHeldOutFaultsTotal")?,
    )?;
    let (profile_held_out_faults_detected, profile_held_out_faults_total) = parse_fraction(
        get_required(item, "profileHeldOutFaultsDetected")?,
        get_required(item, "profileHeldOutFaultsTotal")?,
    )?;
    Ok(H3Evidence {
        equal_budget: parse_bool_field(get_required(item, "equalBudget")?)?,
        baseline_held_out_faults_detected,
        baseline_held_out_faults_total,
        profile_held_out_faults_detected,
        profile_held_out_faults_total,
    })
}

fn parse_h4(value: &Value) -> Result<H4Evidence, AgenticCorpusError> {
    let item = plain_record(value)?;
    exact_keys(
        item,
        &[
            "reviewedReduction",
            "baselineHistoricalFaultsDetected",
            "baselineHistoricalFaultsTotal",
            "profileHistoricalFaultsDetected",
            "profileHistoricalFaultsTotal",
            "baselineCostUs",
            "profileCostUs",
            "baselineMutantCount",
            "profileMutantCount",
        ],
        &[],
    )?;
    let (baseline_historical_faults_detected, baseline_historical_faults_total) = parse_fraction(
        get_required(item, "baselineHistoricalFaultsDetected")?,
        get_required(item, "baselineHistoricalFaultsTotal")?,
    )?;
    let (profile_historical_faults_detected, profile_historical_faults_total) = parse_fraction(
        get_required(item, "profileHistoricalFaultsDetected")?,
        get_required(item, "profileHistoricalFaultsTotal")?,
    )?;
    Ok(H4Evidence {
        reviewed_reduction: parse_bool_field(get_required(item, "reviewedReduction")?)?,
        baseline_historical_faults_detected,
        baseline_historical_faults_total,
        profile_historical_faults_detected,
        profile_historical_faults_total,
        baseline_cost_us: parse_count(get_required(item, "baselineCostUs")?)?,
        profile_cost_us: parse_count(get_required(item, "profileCostUs")?)?,
        baseline_mutant_count: parse_count(get_required(item, "baselineMutantCount")?)?,
        profile_mutant_count: parse_count(get_required(item, "profileMutantCount")?)?,
    })
}

/// Port of `parseAgenticCorpusCase` (`src/evaluation/agentic-corpus.ts:502`).
pub fn parse_agentic_corpus_case(value: &Value) -> Result<AgenticCorpusCase, AgenticCorpusError> {
    let item = plain_record(value)?;
    exact_keys(
        item,
        &["schemaVersion", "caseId", "sourceId", "sourceRevision"],
        &["h1", "h2", "h3", "h4"],
    )?;
    if get_required(item, "schemaVersion")?.as_str() != Some(SCHEMA_VERSION) {
        return invalid_case();
    }
    let case_id = parse_portable_identifier(get_required(item, "caseId")?)?;
    let source_id = parse_portable_identifier(get_required(item, "sourceId")?)?;
    let source_revision = parse_digest(get_required(item, "sourceRevision")?)?;
    let h1 = match item.get("h1") {
        Some(v) if !is_js_undefined(v) => Some(parse_h1(v)?),
        _ => None,
    };
    let h2 = match item.get("h2") {
        Some(v) if !is_js_undefined(v) => Some(parse_h2(v)?),
        _ => None,
    };
    let h3 = match item.get("h3") {
        Some(v) if !is_js_undefined(v) => Some(parse_h3(v)?),
        _ => None,
    };
    let h4 = match item.get("h4") {
        Some(v) if !is_js_undefined(v) => Some(parse_h4(v)?),
        _ => None,
    };
    Ok(AgenticCorpusCase {
        schema_version: SCHEMA_VERSION.to_string(),
        case_id,
        source_id,
        source_revision,
        h1,
        h2,
        h3,
        h4,
    })
}

// ============================================================================
// Filesystem Split Loading & Trust Verification
// ============================================================================

fn trusted_policy(
    options: &AgenticCorpusTrustOptions,
) -> Result<AgenticCorpusTrustPolicy, AgenticCorpusError> {
    let policy = parse_agentic_corpus_trust_policy(&options.policy)
        .map_err(|_| AgenticCorpusError::new("PROVENANCE_POLICY_INVALID"))?;
    let computed = agentic_corpus_trust_policy_digest(&policy.unsigned_projection())
        .map_err(|_| AgenticCorpusError::new("PROVENANCE_POLICY_DIGEST_MISMATCH"))?;
    if !is_valid_sha256_digest(&options.expected_policy_digest)
        || policy.policy_digest != options.expected_policy_digest
        || policy.policy_digest != computed
        || !all_policy_keys_valid(&policy)
    {
        return Err(AgenticCorpusError::new("PROVENANCE_POLICY_DIGEST_MISMATCH"));
    }
    Ok(policy)
}

/// Parse trust options from a dynamic JS value (`options` argument of `evaluateAgenticCorpusPublic`).
pub(crate) fn parse_trust_options_value(
    value: &Value,
) -> Result<AgenticCorpusTrustOptions, AgenticCorpusError> {
    let Some(map) = as_plain_object(value) else {
        return Err(AgenticCorpusError::new("PROVENANCE_POLICY_INVALID"));
    };
    let policy = map.get("policy").cloned().unwrap_or(Value::Null);
    if is_js_undefined(&policy) {
        return Err(AgenticCorpusError::new("PROVENANCE_POLICY_INVALID"));
    }
    // Validate policy before checking expectedPolicyDigest to match JS evaluation order.
    let _ = parse_agentic_corpus_trust_policy(&policy)
        .map_err(|_| AgenticCorpusError::new("PROVENANCE_POLICY_INVALID"))?;
    let expected_policy_digest = map
        .get("expectedPolicyDigest")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    Ok(AgenticCorpusTrustOptions {
        policy,
        expected_policy_digest,
    })
}

struct DirItem {
    name: String,
    is_regular_file: bool,
}

fn read_split(
    directory: &Path,
    policy: &AgenticCorpusTrustPolicy,
    expected_policy_digest: &str,
) -> Result<Vec<LoadedCase>, AgenticCorpusError> {
    let metadata = fs::symlink_metadata(directory)
        .map_err(|_| AgenticCorpusError::new("SPLIT_DIRECTORY_INVALID"))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(AgenticCorpusError::new("SPLIT_DIRECTORY_INVALID"));
    }

    let read_dir =
        fs::read_dir(directory).map_err(|_| AgenticCorpusError::new("SPLIT_DIRECTORY_INVALID"))?;
    let mut entries = Vec::new();
    for entry_res in read_dir {
        let entry = entry_res.map_err(|_| AgenticCorpusError::new("SPLIT_DIRECTORY_INVALID"))?;
        let file_type = entry
            .file_type()
            .map_err(|_| AgenticCorpusError::new("SPLIT_DIRECTORY_INVALID"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| AgenticCorpusError::new("SPLIT_DIRECTORY_INVALID"))?;
        entries.push(DirItem {
            name,
            is_regular_file: file_type.is_file() && !file_type.is_symlink(),
        });
    }

    let case_names: HashSet<&str> = entries
        .iter()
        .filter(|entry| entry.name.ends_with(CASE_SUFFIX))
        .map(|entry| entry.name.as_str())
        .collect();

    let mut portable_case_names = HashSet::new();
    let mut portable_provenance_names = HashSet::new();
    for entry in &entries {
        let (is_case, stem) = if let Some(s) = entry.name.strip_suffix(CASE_SUFFIX) {
            (true, s)
        } else if let Some(s) = entry.name.strip_suffix(PROVENANCE_SUFFIX) {
            (false, s)
        } else {
            continue;
        };
        let key = portable_path_key(stem)
            .map_err(|_| AgenticCorpusError::new("PORTABLE_CORPUS_FILE_COLLISION"))?;
        let seen = if is_case {
            &mut portable_case_names
        } else {
            &mut portable_provenance_names
        };
        if !seen.insert(key) {
            return Err(AgenticCorpusError::new("PORTABLE_CORPUS_FILE_COLLISION"));
        }
    }

    if entries.iter().any(|entry| {
        entry
            .name
            .strip_suffix(PROVENANCE_SUFFIX)
            .is_some_and(|stem| !case_names.contains(format!("{stem}{CASE_SUFFIX}").as_str()))
    }) {
        return Err(AgenticCorpusError::new("PROVENANCE_FILE_ORPHANED"));
    }

    entries.sort_by(|left, right| compare_ordinal(&left.name, &right.name));

    let mut cases = Vec::new();
    for entry in &entries {
        let Some(basename) = entry.name.strip_suffix(CASE_SUFFIX) else {
            continue;
        };
        if !entry.is_regular_file {
            return Err(AgenticCorpusError::new("CASE_FILE_INVALID"));
        }
        let case_text = fs::read_to_string(directory.join(&entry.name))
            .map_err(|_| AgenticCorpusError::new("CASE_JSON_INVALID"))?;
        let case_value: Value = serde_json::from_str(&case_text)
            .map_err(|_| AgenticCorpusError::new("CASE_JSON_INVALID"))?;
        let corpus_case = parse_agentic_corpus_case(&case_value)?;
        let file_basename_key = portable_path_key(basename)
            .map_err(|_| AgenticCorpusError::new("CASE_FILE_ID_MISMATCH"))?;
        let case_id_key = portable_path_key(&corpus_case.case_id)
            .map_err(|_| AgenticCorpusError::new("CASE_FILE_ID_MISMATCH"))?;
        if file_basename_key != case_id_key {
            return Err(AgenticCorpusError::new("CASE_FILE_ID_MISMATCH"));
        }

        let provenance_path = directory.join(format!("{basename}{PROVENANCE_SUFFIX}"));
        let prov_meta = fs::symlink_metadata(&provenance_path)
            .map_err(|_| AgenticCorpusError::new("PROVENANCE_MISSING_OR_INVALID"))?;
        if !prov_meta.is_file() || prov_meta.file_type().is_symlink() {
            return Err(AgenticCorpusError::new("PROVENANCE_FILE_INVALID"));
        }
        let directory_real = fs::canonicalize(directory)
            .map_err(|_| AgenticCorpusError::new("PROVENANCE_MISSING_OR_INVALID"))?;
        let provenance_real = fs::canonicalize(&provenance_path)
            .map_err(|_| AgenticCorpusError::new("PROVENANCE_MISSING_OR_INVALID"))?;
        if provenance_real.parent() != Some(directory_real.as_path()) {
            return Err(AgenticCorpusError::new("PROVENANCE_FILE_INVALID"));
        }

        let provenance_text = fs::read_to_string(&provenance_path)
            .map_err(|_| AgenticCorpusError::new("PROVENANCE_MISSING_OR_INVALID"))?;
        let provenance_value: Value = serde_json::from_str(&provenance_text)
            .map_err(|_| AgenticCorpusError::new("PROVENANCE_MISSING_OR_INVALID"))?;
        let canonical_prov = canonicalize(&provenance_value)
            .map_err(|_| AgenticCorpusError::new("PROVENANCE_JSON_NONCANONICAL"))?;
        if format!("{canonical_prov}\n") != provenance_text {
            return Err(AgenticCorpusError::new("PROVENANCE_JSON_NONCANONICAL"));
        }

        let provenance = parse_agentic_corpus_provenance(&provenance_value)
            .map_err(|_| AgenticCorpusError::new("PROVENANCE_INVALID"))?;
        let replay = replay_agentic_corpus_provenance_typed(
            &corpus_case,
            &provenance,
            policy,
            expected_policy_digest,
        );
        if !replay.valid {
            return Err(AgenticCorpusError::new("PROVENANCE_INVALID"));
        }

        cases.push(LoadedCase {
            case: corpus_case,
            provenance_digest: provenance.provenance_digest,
            source_identity_digest: provenance.source.source_identity_digest,
            file_basename_key,
        });
    }

    cases.sort_by(|left, right| compare_ordinal(&left.case.case_id, &right.case.case_id));
    Ok(cases)
}

fn load_corpus(
    root: &Path,
    options: &AgenticCorpusTrustOptions,
) -> Result<LoadedCorpus, AgenticCorpusError> {
    let policy = trusted_policy(options)?;
    let public_directory = root.join("public");
    let private_directory = root.join("private");

    let root_real =
        fs::canonicalize(root).map_err(|_| AgenticCorpusError::new("SPLIT_DIRECTORY_INVALID"))?;
    let public_real = fs::canonicalize(&public_directory)
        .map_err(|_| AgenticCorpusError::new("SPLIT_DIRECTORY_INVALID"))?;
    let private_real = fs::canonicalize(&private_directory)
        .map_err(|_| AgenticCorpusError::new("SPLIT_DIRECTORY_INVALID"))?;

    if public_real == private_real
        || public_real.parent() != Some(root_real.as_path())
        || private_real.parent() != Some(root_real.as_path())
    {
        return Err(AgenticCorpusError::new("SPLITS_NOT_PHYSICALLY_SEPARATE"));
    }

    // Public precedes private so two invalid splits always yield the same operator-visible reason.
    let public_cases = read_split(&public_directory, &policy, &options.expected_policy_digest)?;
    let holdout_cases = read_split(&private_directory, &policy, &options.expected_policy_digest)?;

    let mut identifiers: HashMap<String, &str> = HashMap::new();
    let mut basenames: HashSet<&str> = HashSet::new();
    for item in public_cases.iter().chain(holdout_cases.iter()) {
        let identifier_key = portable_path_key(&item.case.case_id)
            .map_err(|_| AgenticCorpusError::new("PORTABLE_CASE_ID_COLLISION"))?;
        if let Some(&existing_id) = identifiers.get(&identifier_key) {
            return Err(AgenticCorpusError::new(
                if existing_id == item.case.case_id {
                    "DUPLICATE_CASE_ID"
                } else {
                    "PORTABLE_CASE_ID_COLLISION"
                },
            ));
        }
        if !basenames.insert(item.file_basename_key.as_str()) {
            return Err(AgenticCorpusError::new("PORTABLE_CORPUS_FILE_COLLISION"));
        }
        identifiers.insert(identifier_key, item.case.case_id.as_str());
    }

    Ok(LoadedCorpus {
        public_cases,
        holdout_cases,
    })
}

// ============================================================================
// H1–H4 Hypothesis Evaluation
// ============================================================================

fn compare_fractions(
    left_numerator: u64,
    left_denominator: u64,
    right_numerator: u64,
    right_denominator: u64,
) -> Ordering {
    let left = u128::from(left_numerator) * u128::from(right_denominator);
    let right = u128::from(right_numerator) * u128::from(left_denominator);
    left.cmp(&right)
}

fn insufficient(reason_code: &str) -> HypothesisOutcome {
    HypothesisOutcome {
        outcome: Outcome::Insufficient,
        reason_codes: vec![reason_code.to_string()],
    }
}

fn evaluate_h1(item: &AgenticCorpusCase) -> HypothesisOutcome {
    let Some(h1) = &item.h1 else {
        return insufficient("HYPOTHESIS_EVIDENCE_MISSING");
    };
    if !h1.equal_target_strength {
        return insufficient("TARGET_STRENGTH_NOT_EQUAL");
    }
    if h1.profile_warm_p95_us < h1.baseline_warm_p95_us {
        HypothesisOutcome {
            outcome: Outcome::Support,
            reason_codes: vec!["PROFILE_WARM_P95_LOWER".to_string()],
        }
    } else {
        HypothesisOutcome {
            outcome: Outcome::Opposition,
            reason_codes: vec!["PROFILE_WARM_P95_NOT_LOWER".to_string()],
        }
    }
}

fn evaluate_h2(item: &AgenticCorpusCase) -> HypothesisOutcome {
    let Some(h2) = &item.h2 else {
        return insufficient("HYPOTHESIS_EVIDENCE_MISSING");
    };
    match compare_fractions(
        h2.profile_neutral_survived,
        h2.profile_neutral_total,
        h2.baseline_neutral_survived,
        h2.baseline_neutral_total,
    ) {
        Ordering::Greater => HypothesisOutcome {
            outcome: Outcome::Support,
            reason_codes: vec!["PROFILE_NEUTRAL_SURVIVAL_HIGHER".to_string()],
        },
        Ordering::Less | Ordering::Equal => HypothesisOutcome {
            outcome: Outcome::Opposition,
            reason_codes: vec!["PROFILE_NEUTRAL_SURVIVAL_NOT_HIGHER".to_string()],
        },
    }
}

fn evaluate_h3(item: &AgenticCorpusCase) -> HypothesisOutcome {
    let Some(h3) = &item.h3 else {
        return insufficient("HYPOTHESIS_EVIDENCE_MISSING");
    };
    if !h3.equal_budget {
        return insufficient("BUDGET_NOT_EQUAL");
    }
    match compare_fractions(
        h3.profile_held_out_faults_detected,
        h3.profile_held_out_faults_total,
        h3.baseline_held_out_faults_detected,
        h3.baseline_held_out_faults_total,
    ) {
        Ordering::Greater | Ordering::Equal => HypothesisOutcome {
            outcome: Outcome::Support,
            reason_codes: vec!["PROFILE_HELD_OUT_RECALL_NON_INFERIOR".to_string()],
        },
        Ordering::Less => HypothesisOutcome {
            outcome: Outcome::Opposition,
            reason_codes: vec!["PROFILE_HELD_OUT_RECALL_INFERIOR".to_string()],
        },
    }
}

fn evaluate_h4(item: &AgenticCorpusCase) -> HypothesisOutcome {
    let Some(h4) = &item.h4 else {
        return insufficient("HYPOTHESIS_EVIDENCE_MISSING");
    };
    if !h4.reviewed_reduction {
        return insufficient("REDUCTION_NOT_REVIEWED");
    }
    let mut reasons = Vec::new();
    let recall_cmp = compare_fractions(
        h4.profile_historical_faults_detected,
        h4.profile_historical_faults_total,
        h4.baseline_historical_faults_detected,
        h4.baseline_historical_faults_total,
    );
    if recall_cmp == Ordering::Less {
        reasons.push("PROFILE_HISTORICAL_RECALL_INFERIOR".to_string());
    }
    if h4.profile_cost_us >= h4.baseline_cost_us {
        reasons.push("PROFILE_COST_NOT_LOWER".to_string());
    }
    if h4.profile_mutant_count >= h4.baseline_mutant_count {
        reasons.push("PROFILE_MUTANT_COUNT_NOT_LOWER".to_string());
    }
    if reasons.is_empty() {
        HypothesisOutcome {
            outcome: Outcome::Support,
            reason_codes: vec!["REVIEWED_REDUCTION_SUPPORTS_H4".to_string()],
        }
    } else {
        HypothesisOutcome {
            outcome: Outcome::Opposition,
            reason_codes: reasons,
        }
    }
}

fn evaluate_case(item: &AgenticCorpusCase) -> HypothesisOutcomes {
    HypothesisOutcomes {
        h1: evaluate_h1(item),
        h2: evaluate_h2(item),
        h3: evaluate_h3(item),
        h4: evaluate_h4(item),
    }
}

fn is_evaluable(item: &AgenticCorpusCase, hypothesis: Hypothesis) -> bool {
    match hypothesis {
        Hypothesis::H1 => item.h1.as_ref().is_some_and(|h| h.equal_target_strength),
        Hypothesis::H2 => item.h2.is_some(),
        Hypothesis::H3 => item.h3.as_ref().is_some_and(|h| h.equal_budget),
        Hypothesis::H4 => item.h4.as_ref().is_some_and(|h| h.reviewed_reduction),
    }
}

fn status_for(corpus: &LoadedCorpus) -> AgenticCorpusStatus {
    let all_cases: Vec<&LoadedCase> = corpus
        .public_cases
        .iter()
        .chain(corpus.holdout_cases.iter())
        .collect();

    let count_eval = |h: Hypothesis| {
        all_cases
            .iter()
            .filter(|item| is_evaluable(&item.case, h))
            .count()
    };
    let evaluable = EvaluableCounts {
        h1: count_eval(Hypothesis::H1),
        h2: count_eval(Hypothesis::H2),
        h3: count_eval(Hypothesis::H3),
        h4: count_eval(Hypothesis::H4),
    };
    let distinct_sources = all_cases
        .iter()
        .map(|item| item.source_identity_digest.as_str())
        .collect::<HashSet<_>>()
        .len();
    let counts = AgenticCorpusCounts {
        total_cases: all_cases.len(),
        public_cases: corpus.public_cases.len(),
        holdout_cases: corpus.holdout_cases.len(),
        distinct_sources,
        evaluable,
    };

    let mut failed_gates = Vec::new();
    if counts.total_cases < 20 {
        failed_gates.push(ReadinessGate::MinimumCasesNotMet);
    }
    if counts.distinct_sources < 3 {
        failed_gates.push(ReadinessGate::MinimumSourcesNotMet);
    }
    if counts.public_cases < 1 {
        failed_gates.push(ReadinessGate::PublicSplitEmpty);
    }
    if counts.holdout_cases < 1 {
        failed_gates.push(ReadinessGate::HoldoutSplitEmpty);
    }
    if counts.evaluable.h1 == 0 {
        failed_gates.push(ReadinessGate::H1EvidenceMissing);
    }
    if counts.evaluable.h2 == 0 {
        failed_gates.push(ReadinessGate::H2EvidenceMissing);
    }
    if counts.evaluable.h3 == 0 {
        failed_gates.push(ReadinessGate::H3EvidenceMissing);
    }
    if counts.evaluable.h4 == 0 {
        failed_gates.push(ReadinessGate::H4EvidenceMissing);
    }

    AgenticCorpusStatus {
        schema_version: SCHEMA_VERSION.to_string(),
        status: if failed_gates.is_empty() {
            CorpusStatusKind::Ready
        } else {
            CorpusStatusKind::NotReady
        },
        failed_gates,
        counts,
    }
}

pub fn policy_required_status() -> AgenticCorpusStatus {
    AgenticCorpusStatus {
        schema_version: SCHEMA_VERSION.to_string(),
        status: CorpusStatusKind::NotReady,
        failed_gates: vec![ReadinessGate::ProvenancePolicyRequired],
        counts: AgenticCorpusCounts {
            total_cases: 0,
            public_cases: 0,
            holdout_cases: 0,
            distinct_sources: 0,
            evaluable: EvaluableCounts {
                h1: 0,
                h2: 0,
                h3: 0,
                h4: 0,
            },
        },
    }
}

fn aggregate<'a>(outcomes: impl IntoIterator<Item = &'a HypothesisOutcome>) -> Aggregate {
    let mut support = 0usize;
    let mut opposition = 0usize;
    let mut insufficient = 0usize;
    for item in outcomes {
        match item.outcome {
            Outcome::Support => support += 1,
            Outcome::Opposition => opposition += 1,
            Outcome::Insufficient => insufficient += 1,
        }
    }
    Aggregate {
        support,
        opposition,
        insufficient,
    }
}

/// Port of `inspectAgenticCorpus` (`src/evaluation/agentic-corpus.ts:836`).
pub fn inspect_agentic_corpus(
    root: &Path,
    options: Option<&AgenticCorpusTrustOptions>,
) -> Result<AgenticCorpusStatus, AgenticCorpusError> {
    let Some(opts) = options else {
        return Ok(policy_required_status());
    };
    let corpus = load_corpus(root, opts)?;
    Ok(status_for(&corpus))
}

/// Port of `evaluateAgenticCorpusPublic` (`src/evaluation/agentic-corpus.ts:852`).
pub fn evaluate_agentic_corpus_public(
    root: &Path,
    options: Option<&AgenticCorpusTrustOptions>,
) -> Result<PublicEvaluationOutcome, AgenticCorpusError> {
    let Some(opts) = options else {
        return Ok(PublicEvaluationOutcome::NotReady(policy_required_status()));
    };
    let corpus = load_corpus(root, opts)?;
    let readiness = status_for(&corpus);
    if readiness.status == CorpusStatusKind::NotReady {
        return Ok(PublicEvaluationOutcome::NotReady(readiness));
    }

    let cases: Vec<PublicCaseEvaluation> = corpus
        .public_cases
        .iter()
        .map(|item| {
            let hypotheses = evaluate_case(&item.case);
            let vals = hypotheses.values();
            let numerator = vals
                .iter()
                .filter(|o| o.outcome == Outcome::Support)
                .count();
            let denominator = vals
                .iter()
                .filter(|o| o.outcome != Outcome::Insufficient)
                .count();
            PublicCaseEvaluation {
                case_id: item.case.case_id.clone(),
                source_id: item.case.source_id.clone(),
                source_revision: item.case.source_revision.clone(),
                provenance_digest: item.provenance_digest.clone(),
                hypotheses,
                score: Score {
                    numerator,
                    denominator,
                },
            }
        })
        .collect();

    let all_outcomes: Vec<&HypothesisOutcome> = cases
        .iter()
        .flat_map(|item| item.hypotheses.values())
        .collect();
    let score = Score {
        numerator: all_outcomes
            .iter()
            .filter(|o| o.outcome == Outcome::Support)
            .count(),
        denominator: all_outcomes
            .iter()
            .filter(|o| o.outcome != Outcome::Insufficient)
            .count(),
    };
    let hypotheses = HypothesisAggregates {
        h1: aggregate(cases.iter().map(|c| &c.hypotheses.h1)),
        h2: aggregate(cases.iter().map(|c| &c.hypotheses.h2)),
        h3: aggregate(cases.iter().map(|c| &c.hypotheses.h3)),
        h4: aggregate(cases.iter().map(|c| &c.hypotheses.h4)),
    };

    Ok(PublicEvaluationOutcome::Evaluated(PublicEvaluationReport {
        schema_version: SCHEMA_VERSION.to_string(),
        status: "EVALUATED".to_string(),
        split: "PUBLIC".to_string(),
        score,
        hypotheses,
        cases,
    }))
}

/// Port of `evaluateAgenticCorpusHoldout` (`src/evaluation/agentic-corpus.ts:894`).
pub fn evaluate_agentic_corpus_holdout(
    root: &Path,
    options: Option<&AgenticCorpusTrustOptions>,
) -> HoldoutEvaluationOutcome {
    let Some(opts) = options else {
        return HoldoutEvaluationOutcome::NotReady {
            schema_version: SCHEMA_VERSION.to_string(),
            status: "NOT_READY".to_string(),
            failed_gates: vec!["CORPUS_NOT_READY".to_string()],
        };
    };
    let corpus = match load_corpus(root, opts) {
        Ok(c) => c,
        Err(_) => {
            return HoldoutEvaluationOutcome::InvalidCorpus {
                schema_version: SCHEMA_VERSION.to_string(),
                status: "INVALID_CORPUS".to_string(),
                reason_codes: vec!["CORPUS_INVALID".to_string()],
            };
        }
    };
    let readiness = status_for(&corpus);
    if readiness.status == CorpusStatusKind::NotReady {
        return HoldoutEvaluationOutcome::NotReady {
            schema_version: SCHEMA_VERSION.to_string(),
            status: "NOT_READY".to_string(),
            failed_gates: vec!["CORPUS_NOT_READY".to_string()],
        };
    }
    let outcomes: Vec<HypothesisOutcomes> = corpus
        .holdout_cases
        .iter()
        .map(|item| evaluate_case(&item.case))
        .collect();
    HoldoutEvaluationOutcome::Evaluated {
        schema_version: SCHEMA_VERSION.to_string(),
        status: "EVALUATED".to_string(),
        split: "HOLDOUT".to_string(),
        hypotheses: HypothesisAggregates {
            h1: aggregate(outcomes.iter().map(|o| &o.h1)),
            h2: aggregate(outcomes.iter().map(|o| &o.h2)),
            h3: aggregate(outcomes.iter().map(|o| &o.h3)),
            h4: aggregate(outcomes.iter().map(|o| &o.h4)),
        },
    }
}
