//! The Rust port of `src/evaluation/`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

use crate::contracts::is_js_undefined;
use crate::corpus;
use std::path::Path;

/// Port of `replayAgenticCorpusProvenance` (`src/evaluation/agentic-corpus.ts:302`).
pub fn replay_agentic_corpus_provenance(
    case_value: serde_json::Value,
    sidecar_value: serde_json::Value,
    policy_value: serde_json::Value,
    expected_policy_digest: String,
) -> Result<serde_json::Value, String> {
    let result = corpus::replay_agentic_corpus_provenance(
        &case_value,
        &sidecar_value,
        &policy_value,
        &expected_policy_digest,
    );
    serde_json::to_value(result).map_err(|e| e.to_string())
}

/// Port of `evaluateAgenticCorpusPublic` (`src/evaluation/agentic-corpus.ts:852`).
pub async fn evaluate_agentic_corpus_public(
    root: String,
    options: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
    // In `index.cjs`, omitted/`undefined` arrives as `Some({"$undefined": true})`, whereas
    // explicit JS `null` deserializes to `None` and throws `PROVENANCE_POLICY_INVALID` inside
    // `trustedPolicy(null)`.
    let trust_options = match options {
        Some(ref value) if is_js_undefined(value) => None,
        None => return Err("PROVENANCE_POLICY_INVALID".to_string()),
        Some(ref value) => Some(corpus::parse_trust_options_value(value).map_err(|e| e.code)?),
    };
    let result = corpus::evaluate_agentic_corpus_public(Path::new(&root), trust_options.as_ref())
        .map_err(|e| e.code)?;
    serde_json::to_value(result).map_err(|e| e.to_string())
}
