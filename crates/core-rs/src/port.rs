//! The Rust port of `src/core/`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

use crate::{canonical, corpus, evidence, paths, qualification};

/// Port of `canonicalize` (`src/core/index.ts:253`).
pub fn canonicalize(value: serde_json::Value) -> Result<String, String> {
    canonical::canonicalize(&value)
}

/// Port of `sha256Canonical` (`src/core/index.ts:336`).
pub fn sha256_canonical(value: serde_json::Value) -> Result<String, String> {
    canonical::sha256_canonical(&value)
}

/// Port of `selectCandidates` (`src/core/index.ts:984`).
pub fn select_candidates(
    assessments: serde_json::Value,
    maximum: f64,
) -> Result<Vec<String>, String> {
    Ok(evidence::select_candidates(&assessments, maximum))
}

/// Port of `verifyDecisionDigest` (`src/core/index.ts:1149`).
pub fn verify_decision_digest(manifest: serde_json::Value) -> Result<serde_json::Value, String> {
    let res = evidence::verify_decision_digest(&manifest);
    serde_json::to_value(res).map_err(|e| e.to_string())
}

/// Port of `verifyManifestIntegrity` (`src/core/index.ts:1159`).
pub fn verify_manifest_integrity(manifest: serde_json::Value) -> Result<serde_json::Value, String> {
    let res = evidence::verify_manifest_integrity(&manifest);
    serde_json::to_value(res).map_err(|e| e.to_string())
}

/// Port of `agenticCorpusAllocationShareCommitmentDigest` (`src/core/index.ts:3031`).
pub fn agentic_corpus_allocation_share_commitment_digest(
    key_id: String,
    secret: String,
) -> Result<String, String> {
    corpus::agentic_corpus_allocation_share_commitment_digest(&key_id, &secret)
}

/// Port of `agenticCorpusExperimentSelectedSuiteDigest` (`src/core/index.ts:3214`).
pub fn agentic_corpus_experiment_selected_suite_digest(
    candidates: serde_json::Value,
) -> Result<String, String> {
    corpus::agentic_corpus_experiment_selected_suite_digest(&candidates)
}

/// Port of `agenticCorpusExperimentCandidateSetDigest` (`src/core/index.ts:3227`).
pub fn agentic_corpus_experiment_candidate_set_digest(
    candidates: serde_json::Value,
) -> Result<String, String> {
    corpus::agentic_corpus_experiment_candidate_set_digest(&candidates)
}

/// Port of `resolveAgenticCorpusExperimentEvidence` (`src/core/index.ts:3398`).
pub fn resolve_agentic_corpus_experiment_evidence(
    required_digests: Vec<String>,
    contents: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let res = corpus::resolve_agentic_corpus_experiment_evidence_js(&required_digests, &contents)?;
    serde_json::to_value(res).map_err(|e| e.to_string())
}

/// Port of `portablePathKey` (`src/core/index.ts:4002`).
pub fn portable_path_key(path: String) -> Result<String, String> {
    paths::portable_path_key(&path)
}

/// Port of `assertSafeRelativePath` (`src/core/index.ts:4006`).
pub fn assert_safe_relative_path(path: String, roots: Vec<String>) -> Result<String, String> {
    paths::assert_safe_relative_path(&path, &roots)
}

/// Port of `qualificationBinding` (`src/core/qualification.ts:25`).
pub fn qualification_binding(
    plan_digest: String,
    candidate_digest: String,
    world_id: String,
    attempt: f64,
    action_id: String,
) -> Result<String, String> {
    qualification::qualification_binding(
        &plan_digest,
        &candidate_digest,
        &world_id,
        attempt,
        &action_id,
    )
}
