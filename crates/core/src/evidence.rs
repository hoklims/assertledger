//! Pure deterministic evidence verification, candidate selection, digests, and manifest replay.
//!
//! Port of `src/core/index.ts:53-1273`.

use crate::canonical::{canonicalize, compare_ordinal, sha256_canonical};
use crate::error::EvidenceValidationError;
use crate::js;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::cmp::Ordering;
use std::collections::HashSet;

pub const EVIDENCE_SCHEMA_VERSION: &str = "1.0.0";
pub const EVIDENCE_SCHEMA_VERSION_V2: &str = "2.0.0";
pub const EVIDENCE_SCHEMA_VERSION_V3: &str = "3.0.0";
pub const EVIDENCE_SCHEMA_VERSION_V4: &str = "4.0.0";
pub const EVIDENCE_SCHEMA_VERSION_V5: &str = "5.0.0";
pub const EVIDENCE_SCHEMA_VERSION_V6: &str = "6.0.0";
pub const EVIDENCE_SCHEMA_VERSION_V7: &str = "7.0.0";
pub const EVIDENCE_POLICY_VERSION: &str = "1.0.0";

const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const MAX_SAFE_INTEGER_F64: f64 = 9_007_199_254_740_991.0;

pub fn is_sha256_digest(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_observation_outcome(s: &str) -> bool {
    matches!(
        s,
        "PASS"
            | "ASSERTION_FAILURE"
            | "COLLECTION_FAILURE"
            | "COMPILE_FAILURE"
            | "PROCESS_CRASH"
            | "TIMEOUT"
            | "INFRA_ERROR"
            | "NO_TEST_DISCOVERED"
    )
}

fn is_inconclusive_outcome(s: &str) -> bool {
    matches!(s, "TIMEOUT" | "INFRA_ERROR")
}

fn is_unbounded_closure_reason(s: &str) -> bool {
    matches!(
        s,
        "NON_LITERAL_MODULE_SPECIFIER"
            | "ABSOLUTE_MODULE_SPECIFIER"
            | "MODULE_OUTSIDE_REPOSITORY"
            | "TEST_PRELOAD_UNREADABLE"
    )
}

fn is_portable_identifier(s: &str) -> bool {
    let len = s.encode_utf16().count();
    if len == 0 || len > 128 {
        return false;
    }
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_git_tree_id(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Extract a JS safe integer (`Number.isSafeInteger(v)`) from a `serde_json::Value`.
pub fn parse_safe_int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&i) {
                    return Some(i);
                }
                return None;
            }
            if let Some(u) = n.as_u64() {
                if u <= MAX_SAFE_INTEGER as u64 {
                    return Some(u as i64);
                }
                return None;
            }
            if let Some(f) = n.as_f64()
                && f.is_finite()
                && f.fract() == 0.0
                && (-MAX_SAFE_INTEGER_F64..=MAX_SAFE_INTEGER_F64).contains(&f)
            {
                return Some(f as i64);
            }
            None
        }
        Value::Object(o) if o.len() == 1 && o.get("$num") == Some(&Value::String("-0".into())) => {
            Some(0)
        }
        _ => None,
    }
}

fn is_js_marker_non_plain(map: &Map<String, Value>) -> bool {
    if map.len() != 1 {
        return false;
    }
    let Some(k) = map.keys().next() else {
        return false;
    };
    matches!(
        k.as_str(),
        "$undefined"
            | "$utf16"
            | "$num"
            | "$bigint"
            | "$date"
            | "$bytes"
            | "$buffer"
            | "$map"
            | "$set"
    )
}

pub fn as_plain_object(value: &Value) -> Option<&Map<String, Value>> {
    let map = value.as_object()?;
    if map.len() == 1
        && let Some(inner) = map.get("$object").and_then(Value::as_object)
    {
        return Some(inner);
    }
    if is_js_marker_non_plain(map) {
        return None;
    }
    Some(map)
}

fn field_absent_or_undefined(record: &Map<String, Value>, key: &str) -> bool {
    match record.get(key) {
        None => true,
        Some(v) => js::is_undefined(v),
    }
}

fn string_field(record: &Map<String, Value>, key: &str) -> Result<String, EvidenceValidationError> {
    match record.get(key).and_then(Value::as_str) {
        Some(s) if !s.is_empty() => Ok(s.to_string()),
        _ => Err(EvidenceValidationError::new(format!(
            "{key} must be a non-empty string"
        ))),
    }
}

fn bounded_string_field(
    record: &Map<String, Value>,
    key: &str,
    maximum: usize,
) -> Result<String, EvidenceValidationError> {
    let value = string_field(record, key)?;
    if value.encode_utf16().count() > maximum {
        return Err(EvidenceValidationError::new(format!(
            "{key} must not exceed {maximum} characters"
        )));
    }
    Ok(value)
}

fn digest_field(record: &Map<String, Value>, key: &str) -> Result<String, EvidenceValidationError> {
    let value = string_field(record, key)?;
    if !is_sha256_digest(&value) {
        return Err(EvidenceValidationError::new(format!(
            "{key} must be a SHA-256 digest"
        )));
    }
    Ok(value)
}

fn identifier_field(
    record: &Map<String, Value>,
    key: &str,
) -> Result<String, EvidenceValidationError> {
    let value = string_field(record, key)?;
    if !is_portable_identifier(&value) {
        return Err(EvidenceValidationError::new(format!(
            "{key} must be a portable ASCII identifier"
        )));
    }
    Ok(value)
}

fn integer_field(
    record: &Map<String, Value>,
    key: &str,
    minimum: i64,
) -> Result<i64, EvidenceValidationError> {
    let Some(val) = record.get(key).and_then(parse_safe_int) else {
        return Err(EvidenceValidationError::new(format!(
            "{key} must be an integer >= {minimum}"
        )));
    };
    if val < minimum {
        return Err(EvidenceValidationError::new(format!(
            "{key} must be an integer >= {minimum}"
        )));
    }
    Ok(val)
}

fn json_field(record: &Map<String, Value>, key: &str) -> Result<Value, EvidenceValidationError> {
    let Some(val) = record.get(key) else {
        return Err(EvidenceValidationError::new(
            "undefined is not a canonical JSON value",
        ));
    };
    let canonical = canonicalize(val).map_err(EvidenceValidationError::new)?;
    // Round-trip through canonical JSON to strip any marker wrappers and normalize -0.
    serde_json::from_str(&canonical).map_err(|e| EvidenceValidationError::new(e.to_string()))
}

fn sorted_unique_strings(
    record: &Map<String, Value>,
    key: &str,
    maximum_items: usize,
    maximum_length: usize,
) -> Result<Vec<String>, EvidenceValidationError> {
    let Some(items) = record.get(key).and_then(Value::as_array) else {
        return Err(EvidenceValidationError::new(format!(
            "{key} exceeds its string-array bounds"
        )));
    };
    if items.len() > maximum_items {
        return Err(EvidenceValidationError::new(format!(
            "{key} exceeds its string-array bounds"
        )));
    }
    let mut set = HashSet::with_capacity(items.len());
    for item in items {
        let Some(s) = item.as_str() else {
            return Err(EvidenceValidationError::new(format!(
                "{key} exceeds its string-array bounds"
            )));
        };
        let len = s.encode_utf16().count();
        if len == 0 || len > maximum_length {
            return Err(EvidenceValidationError::new(format!(
                "{key} exceeds its string-array bounds"
            )));
        }
        set.insert(s.to_string());
    }
    let mut out: Vec<String> = set.into_iter().collect();
    out.sort_by(|a, b| compare_ordinal(a, b));
    Ok(out)
}

fn sorted_unique_paths(
    value: Option<&Value>,
    key: &str,
    maximum_items: usize,
) -> Result<Vec<String>, EvidenceValidationError> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Err(EvidenceValidationError::new(format!(
            "evidenceContext.repository.{key} must be sorted unique paths"
        )));
    };
    if items.len() > maximum_items {
        return Err(EvidenceValidationError::new(format!(
            "evidenceContext.repository.{key} must be sorted unique paths"
        )));
    }
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let Some(s) = item.as_str() else {
            return Err(EvidenceValidationError::new(format!(
                "evidenceContext.repository.{key} must be sorted unique paths"
            )));
        };
        let len = s.encode_utf16().count();
        if len == 0 || len > 1_024 {
            return Err(EvidenceValidationError::new(format!(
                "evidenceContext.repository.{key} must be sorted unique paths"
            )));
        }
        if let Some(prev) = out.last()
            && compare_ordinal(prev, s) != Ordering::Less
        {
            return Err(EvidenceValidationError::new(format!(
                "evidenceContext.repository.{key} must be sorted unique paths"
            )));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

// ---- Public domain types ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WorldKind {
    #[serde(rename = "REFERENCE")]
    Reference,
    #[serde(rename = "TARGET")]
    Target,
    #[serde(rename = "NEUTRAL")]
    Neutral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CandidateStatus {
    #[serde(rename = "ELIGIBLE")]
    Eligible,
    #[serde(rename = "UNSTABLE")]
    Unstable,
    #[serde(rename = "INCONCLUSIVE")]
    Inconclusive,
    #[serde(rename = "INVALID")]
    Invalid,
    #[serde(rename = "WEAK_ORACLE")]
    WeakOracle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DecisionStatus {
    #[serde(rename = "VERIFIED")]
    Verified,
    #[serde(rename = "REJECTED")]
    Rejected,
    #[serde(rename = "INCONCLUSIVE")]
    Inconclusive,
    #[serde(rename = "ENGINE_ERROR")]
    EngineError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GateName {
    #[serde(rename = "COMPLETENESS")]
    Completeness,
    #[serde(rename = "STABILITY")]
    Stability,
    #[serde(rename = "DISCOVERY")]
    Discovery,
    #[serde(rename = "REFERENCE")]
    Reference,
    #[serde(rename = "NEUTRAL")]
    Neutral,
    #[serde(rename = "TARGET_STRENGTH")]
    TargetStrength,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GateStatus {
    #[serde(rename = "PASSED")]
    Passed,
    #[serde(rename = "FAILED")]
    Failed,
    #[serde(rename = "NOT_RUN")]
    NotRun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GateResult {
    pub name: GateName,
    pub status: GateStatus,
    pub evidence_run_ids: Vec<String>,
    pub reason_codes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct World {
    pub id: String,
    pub kind: WorldKind,
    pub required: bool,
    pub weight: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    pub id: String,
    pub digest: String,
    pub size_bytes: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateAssessment {
    pub id: String,
    pub digest: String,
    pub size_bytes: i64,
    pub status: CandidateStatus,
    pub killed_target_ids: Vec<String>,
    pub target_weight_killed: i64,
    pub gates: Vec<GateResult>,
    pub reason_codes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub run_id: String,
    pub candidate_id: Option<String>,
    pub world_id: String,
    pub attempt: i64,
    pub outcome: String,
    pub tests_discovered: i64,
    pub candidate_tests_discovered: i64,
    pub attributed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<Option<i64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_digest: Option<String>,
}

pub use assertledger_contracts::types::Policy;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    pub status: DecisionStatus,
    pub selected_candidate_ids: Vec<String>,
    pub reason_codes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyDecisionDigestResult {
    pub valid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestIntegrityResult {
    pub valid: bool,
    pub decision_digest_valid: bool,
    pub artifact_digest_valid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceReplayResult {
    pub valid: bool,
    pub decision_digest_valid: bool,
    pub artifact_digest_valid: bool,
    pub decision_semantics_valid: bool,
}

struct EvidenceInput {
    schema_version: String,
    repository_digest: String,
    evidence_context: Value,
    policy: Policy,
    worlds: Vec<World>,
    candidates: Vec<Candidate>,
    observations: Vec<Observation>,
}

fn parse_repository_snapshot_extent(
    value: &Map<String, Value>,
) -> Result<Map<String, Value>, EvidenceValidationError> {
    let snapshot = match value.get("snapshot").and_then(Value::as_str) {
        Some("repository") => "repository",
        Some("test-closure") => "test-closure",
        _ => {
            return Err(EvidenceValidationError::new(
                "evidenceContext.repository.snapshot must be repository or test-closure",
            ));
        }
    };
    let include = sorted_unique_paths(value.get("include"), "include", 1_000)?;
    let Some(preserved_link_count) = value.get("preservedLinkCount").and_then(parse_safe_int)
    else {
        return Err(EvidenceValidationError::new(
            "evidenceContext.repository.preservedLinkCount must be a count",
        ));
    };
    if !(0..=10_000_000).contains(&preserved_link_count) {
        return Err(EvidenceValidationError::new(
            "evidenceContext.repository.preservedLinkCount must be a count",
        ));
    }
    let Some(edges) = value.get("unboundedClosureEdges").and_then(Value::as_array) else {
        return Err(EvidenceValidationError::new(
            "evidenceContext.repository.unboundedClosureEdges exceeds its bounds",
        ));
    };
    if edges.len() > 10_000 {
        return Err(EvidenceValidationError::new(
            "evidenceContext.repository.unboundedClosureEdges exceeds its bounds",
        ));
    }
    let mut parsed_edges = Vec::with_capacity(edges.len());
    let mut keys: Vec<String> = Vec::with_capacity(edges.len());
    for edge in edges {
        let Some(obj) = as_plain_object(edge) else {
            return Err(EvidenceValidationError::new(
                "evidenceContext.repository.unboundedClosureEdges has an invalid edge",
            ));
        };
        let mut obj_keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        obj_keys.sort();
        if obj_keys != ["file", "reason"] {
            return Err(EvidenceValidationError::new(
                "evidenceContext.repository.unboundedClosureEdges has an invalid edge",
            ));
        }
        let Some(file) = obj.get("file").and_then(Value::as_str) else {
            return Err(EvidenceValidationError::new(
                "evidenceContext.repository.unboundedClosureEdges has an invalid edge",
            ));
        };
        let file_len = file.encode_utf16().count();
        let Some(reason) = obj.get("reason").and_then(Value::as_str) else {
            return Err(EvidenceValidationError::new(
                "evidenceContext.repository.unboundedClosureEdges has an invalid edge",
            ));
        };
        if file_len == 0 || file_len > 1_024 || !is_unbounded_closure_reason(reason) {
            return Err(EvidenceValidationError::new(
                "evidenceContext.repository.unboundedClosureEdges has an invalid edge",
            ));
        }
        let key = format!("{file}\u{0000}{reason}");
        if let Some(prev) = keys.last()
            && compare_ordinal(prev, &key) != Ordering::Less
        {
            return Err(EvidenceValidationError::new(
                "evidenceContext.repository.unboundedClosureEdges must be sorted unique",
            ));
        }
        keys.push(key);
        parsed_edges.push(json!({ "file": file, "reason": reason }));
    }
    if snapshot == "repository" && (!include.is_empty() || !parsed_edges.is_empty()) {
        return Err(EvidenceValidationError::new(
            "A repository snapshot has no include paths or unfollowed closure edges",
        ));
    }
    let mut out = Map::new();
    out.insert("snapshot".into(), Value::String(snapshot.into()));
    out.insert("include".into(), json!(include));
    out.insert(
        "preservedLinkCount".into(),
        Value::from(preserved_link_count),
    );
    out.insert("unboundedClosureEdges".into(), Value::Array(parsed_edges));
    Ok(out)
}

fn parse_repository_snapshot(
    value: Option<&Value>,
    schema_version: &str,
) -> Result<Value, EvidenceValidationError> {
    let Some(obj) = value.and_then(as_plain_object) else {
        return Err(EvidenceValidationError::new(
            "evidenceContext.repository must be an object",
        ));
    };
    let Some(include_dependencies) = obj.get("includeDependencies").and_then(Value::as_bool) else {
        return Err(EvidenceValidationError::new(
            "evidenceContext.repository.includeDependencies must be boolean",
        ));
    };
    let links = sorted_unique_paths(obj.get("omittedLinks"), "omittedLinks", 10_000)?;
    let extent = if matches!(
        schema_version,
        EVIDENCE_SCHEMA_VERSION_V5 | EVIDENCE_SCHEMA_VERSION_V6 | EVIDENCE_SCHEMA_VERSION_V7
    ) {
        Some(parse_repository_snapshot_extent(obj)?)
    } else {
        None
    };
    let git_val = match obj.get("git") {
        Some(Value::Null) => Value::Null,
        Some(g) => {
            let Some(git_obj) = as_plain_object(g) else {
                return Err(EvidenceValidationError::new(
                    "evidenceContext.repository.git must be null or a synthesized tree record",
                ));
            };
            let mode = git_obj.get("mode").and_then(Value::as_str);
            let tree_id = git_obj.get("treeId").and_then(Value::as_str);
            let git_version = git_obj.get("gitVersion").and_then(Value::as_str);
            if mode != Some("synthesized")
                || !tree_id.is_some_and(is_git_tree_id)
                || !git_version.is_some_and(|v| {
                    let len = v.encode_utf16().count();
                    len > 0 && len <= 256
                })
            {
                return Err(EvidenceValidationError::new(
                    "evidenceContext.repository.git must be null or a synthesized tree record",
                ));
            }
            json!({
                "mode": "synthesized",
                "treeId": tree_id.unwrap_or_default(),
                "gitVersion": git_version.unwrap_or_default(),
            })
        }
        None => {
            return Err(EvidenceValidationError::new(
                "evidenceContext.repository.git must be null or a synthesized tree record",
            ));
        }
    };

    let mut out = Map::new();
    out.insert(
        "includeDependencies".into(),
        Value::Bool(include_dependencies),
    );
    out.insert("omittedLinks".into(), json!(links));
    out.insert("git".into(), git_val);
    if let Some(ext) = extent {
        for (k, v) in ext {
            out.insert(k, v);
        }
    }
    Ok(Value::Object(out))
}

fn parse_context_worlds(
    raw_worlds: &[Value],
) -> Result<(Vec<Value>, Vec<String>), EvidenceValidationError> {
    let mut ctx_worlds = Vec::with_capacity(raw_worlds.len());
    for raw in raw_worlds {
        let Some(w) = as_plain_object(raw) else {
            return Err(EvidenceValidationError::new(
                "evidenceContext world must be an object",
            ));
        };
        let id = identifier_field(w, "id")?;
        let provenance = bounded_string_field(w, "provenance", 1_024)?;
        let digest = digest_field(w, "digest")?;
        ctx_worlds.push((id, provenance, digest));
    }
    ctx_worlds.sort_by(|a, b| compare_ordinal(&a.0, &b.0));
    let mut seen_ids = HashSet::with_capacity(ctx_worlds.len());
    for (id, _, _) in &ctx_worlds {
        if !seen_ids.insert(id.as_str()) {
            return Err(EvidenceValidationError::new(
                "Duplicate evidenceContext world id",
            ));
        }
    }
    let world_ids: Vec<String> = ctx_worlds.iter().map(|(id, _, _)| id.clone()).collect();
    let worlds_json: Vec<Value> = ctx_worlds
        .into_iter()
        .map(|(id, provenance, digest)| {
            json!({
                "id": id,
                "provenance": provenance,
                "digest": digest,
            })
        })
        .collect();
    Ok((worlds_json, world_ids))
}

fn parse_evidence_context(
    value: Option<&Value>,
    schema_version: &str,
) -> Result<(Value, Vec<String>), EvidenceValidationError> {
    let Some(obj) = value.and_then(as_plain_object) else {
        return Err(EvidenceValidationError::new(
            "evidenceContext must be an object",
        ));
    };
    let Some(engine) = obj.get("engine").and_then(as_plain_object) else {
        return Err(EvidenceValidationError::new(
            "evidenceContext.engine must be an object",
        ));
    };
    let Some(adapter) = obj.get("adapter").and_then(as_plain_object) else {
        return Err(EvidenceValidationError::new(
            "evidenceContext.adapter must be an object",
        ));
    };
    let Some(execution) = obj.get("execution").and_then(as_plain_object) else {
        return Err(EvidenceValidationError::new(
            "evidenceContext.execution must be an object",
        ));
    };
    let backend_required = matches!(
        schema_version,
        EVIDENCE_SCHEMA_VERSION_V2
            | EVIDENCE_SCHEMA_VERSION_V3
            | EVIDENCE_SCHEMA_VERSION_V4
            | EVIDENCE_SCHEMA_VERSION_V5
            | EVIDENCE_SCHEMA_VERSION_V6
            | EVIDENCE_SCHEMA_VERSION_V7
    );
    if backend_required && execution.get("backend").and_then(as_plain_object).is_none() {
        return Err(EvidenceValidationError::new(
            "evidenceContext.execution.backend must be an object",
        ));
    }
    let repository_required = matches!(
        schema_version,
        EVIDENCE_SCHEMA_VERSION_V4
            | EVIDENCE_SCHEMA_VERSION_V5
            | EVIDENCE_SCHEMA_VERSION_V6
            | EVIDENCE_SCHEMA_VERSION_V7
    );
    if repository_required && obj.get("repository").and_then(as_plain_object).is_none() {
        return Err(EvidenceValidationError::new(
            "evidenceContext.repository must be an object",
        ));
    }
    let Some(raw_worlds) = obj.get("worlds").and_then(Value::as_array) else {
        return Err(EvidenceValidationError::new(
            "evidenceContext.worlds must be non-empty",
        ));
    };
    if raw_worlds.is_empty() {
        return Err(EvidenceValidationError::new(
            "evidenceContext.worlds must be non-empty",
        ));
    }
    let (worlds_json, world_ids) = parse_context_worlds(raw_worlds)?;

    let mut exec_map = Map::new();
    exec_map.insert(
        "isolation".into(),
        Value::String(bounded_string_field(execution, "isolation", 128)?),
    );
    exec_map.insert(
        "environmentAllowlist".into(),
        json!(sorted_unique_strings(
            execution,
            "environmentAllowlist",
            100,
            128
        )?),
    );
    exec_map.insert("budgets".into(), json_field(execution, "budgets")?);
    exec_map.insert(
        "candidateRoots".into(),
        json!(sorted_unique_strings(
            execution,
            "candidateRoots",
            100,
            512
        )?),
    );
    if backend_required {
        exec_map.insert("backend".into(), json_field(execution, "backend")?);
    }

    let mut out = Map::new();
    out.insert(
        "engine".into(),
        json!({
            "name": bounded_string_field(engine, "name", 128)?,
            "version": bounded_string_field(engine, "version", 128)?,
        }),
    );
    out.insert(
        "adapter".into(),
        json!({
            "name": bounded_string_field(adapter, "name", 128)?,
            "version": bounded_string_field(adapter, "version", 128)?,
            "configuration": json_field(adapter, "configuration")?,
        }),
    );
    out.insert("execution".into(), Value::Object(exec_map));
    if repository_required {
        out.insert(
            "repository".into(),
            parse_repository_snapshot(obj.get("repository"), schema_version)?,
        );
    }
    out.insert("worlds".into(), Value::Array(worlds_json));

    Ok((Value::Object(out), world_ids))
}

fn compare_observations(left: &Observation, right: &Observation) -> Ordering {
    compare_ordinal(
        left.candidate_id.as_deref().unwrap_or(""),
        right.candidate_id.as_deref().unwrap_or(""),
    )
    .then_with(|| compare_ordinal(&left.world_id, &right.world_id))
    .then_with(|| left.attempt.cmp(&right.attempt))
    .then_with(|| compare_ordinal(&left.run_id, &right.run_id))
}

fn parse_input_policy(obj: &Map<String, Value>) -> Result<Policy, EvidenceValidationError> {
    let Some(policy_obj) = obj.get("policy").and_then(as_plain_object) else {
        return Err(EvidenceValidationError::new("policy must be an object"));
    };
    let policy_version = string_field(policy_obj, "policyVersion")?;
    if policy_version != EVIDENCE_POLICY_VERSION {
        return Err(EvidenceValidationError::new(format!(
            "Unsupported policyVersion: {policy_version}"
        )));
    }
    let attempts = integer_field(policy_obj, "requiredAttempts", 1)?;
    if attempts > 1_000 {
        return Err(EvidenceValidationError::new(
            "requiredAttempts must not exceed 1000",
        ));
    }
    let minimum = integer_field(policy_obj, "minimumTargetWeightPermille", 1)?;
    if minimum > 1_000 {
        return Err(EvidenceValidationError::new(
            "minimumTargetWeightPermille must not exceed 1000",
        ));
    }
    let accepted_ok = policy_obj
        .get("acceptedTargetOutcomes")
        .and_then(Value::as_array)
        .is_some_and(
            |arr| matches!(arr.as_slice(), [v] if v.as_str() == Some("ASSERTION_FAILURE")),
        );
    if !accepted_ok {
        return Err(EvidenceValidationError::new(
            "acceptedTargetOutcomes must be exactly [ASSERTION_FAILURE]",
        ));
    }
    let max_selected = integer_field(policy_obj, "maximumSelectedCandidates", 1)?;
    if max_selected > 1_000 {
        return Err(EvidenceValidationError::new(
            "maximumSelectedCandidates must not exceed 1000",
        ));
    }
    Ok(Policy {
        policy_version,
        required_attempts: attempts,
        minimum_target_weight_permille: minimum,
        maximum_selected_candidates: max_selected,
        accepted_target_outcomes: vec!["ASSERTION_FAILURE".to_string()],
    })
}

fn parse_input_worlds(obj: &Map<String, Value>) -> Result<Vec<World>, EvidenceValidationError> {
    let Some(raw_worlds) = obj.get("worlds").and_then(Value::as_array) else {
        return Err(EvidenceValidationError::new("worlds must be non-empty"));
    };
    if raw_worlds.is_empty() {
        return Err(EvidenceValidationError::new("worlds must be non-empty"));
    }
    let mut worlds = Vec::with_capacity(raw_worlds.len());
    for raw in raw_worlds {
        let Some(w) = as_plain_object(raw) else {
            return Err(EvidenceValidationError::new("world must be an object"));
        };
        let kind = match w.get("kind").and_then(Value::as_str) {
            Some("REFERENCE") => WorldKind::Reference,
            Some("TARGET") => WorldKind::Target,
            Some("NEUTRAL") => WorldKind::Neutral,
            _ => return Err(EvidenceValidationError::new("Invalid world kind")),
        };
        let Some(required) = w.get("required").and_then(Value::as_bool) else {
            return Err(EvidenceValidationError::new(
                "world.required must be boolean",
            ));
        };
        let weight = integer_field(w, "weight", 0)?;
        if kind == WorldKind::Target && weight < 1 {
            return Err(EvidenceValidationError::new(
                "TARGET world weight must be at least 1",
            ));
        }
        if kind != WorldKind::Target && weight != 0 {
            return Err(EvidenceValidationError::new(
                "Non-target world weight must be 0",
            ));
        }
        if weight > 1_000_000 {
            return Err(EvidenceValidationError::new(
                "world weight must not exceed 1000000",
            ));
        }
        worlds.push(World {
            id: identifier_field(w, "id")?,
            kind,
            required,
            weight,
        });
    }
    worlds.sort_by(|a, b| compare_ordinal(&a.id, &b.id));
    let mut world_ids = HashSet::with_capacity(worlds.len());
    for w in &worlds {
        if !world_ids.insert(w.id.as_str()) {
            return Err(EvidenceValidationError::new("Duplicate world id"));
        }
    }
    for (kind, name) in [
        (WorldKind::Reference, "REFERENCE"),
        (WorldKind::Target, "TARGET"),
        (WorldKind::Neutral, "NEUTRAL"),
    ] {
        if !worlds.iter().any(|w| w.kind == kind && w.required) {
            return Err(EvidenceValidationError::new(format!(
                "At least one required {name} world is required"
            )));
        }
    }
    Ok(worlds)
}

fn parse_input_candidates(
    obj: &Map<String, Value>,
) -> Result<Vec<Candidate>, EvidenceValidationError> {
    let Some(raw_candidates) = obj.get("candidates").and_then(Value::as_array) else {
        return Err(EvidenceValidationError::new("candidates must be non-empty"));
    };
    if raw_candidates.is_empty() {
        return Err(EvidenceValidationError::new("candidates must be non-empty"));
    }
    let mut candidates = Vec::with_capacity(raw_candidates.len());
    for raw in raw_candidates {
        let Some(c) = as_plain_object(raw) else {
            return Err(EvidenceValidationError::new("candidate must be an object"));
        };
        candidates.push(Candidate {
            id: identifier_field(c, "id")?,
            digest: digest_field(c, "digest")?,
            size_bytes: integer_field(c, "sizeBytes", 0)?,
        });
    }
    candidates.sort_by(|a, b| compare_ordinal(&a.id, &b.id));
    let mut candidate_ids = HashSet::with_capacity(candidates.len());
    for c in &candidates {
        if !candidate_ids.insert(c.id.as_str()) {
            return Err(EvidenceValidationError::new("Duplicate candidate id"));
        }
    }
    Ok(candidates)
}

fn parse_input_observations(
    obj: &Map<String, Value>,
    world_ids: &HashSet<&str>,
    candidate_ids: &HashSet<&str>,
) -> Result<Vec<Observation>, EvidenceValidationError> {
    let Some(raw_observations) = obj.get("observations").and_then(Value::as_array) else {
        return Err(EvidenceValidationError::new(
            "observations must be an array",
        ));
    };
    let mut observations = Vec::with_capacity(raw_observations.len());
    for raw in raw_observations {
        let Some(o) = as_plain_object(raw) else {
            return Err(EvidenceValidationError::new(
                "observation must be an object",
            ));
        };
        let candidate_id = match o.get("candidateId") {
            Some(Value::Null) => None,
            Some(Value::String(s)) if candidate_ids.contains(s.as_str()) => Some(s.clone()),
            _ => return Err(EvidenceValidationError::new("Unknown candidateId")),
        };
        let world_id = string_field(o, "worldId")?;
        if !world_ids.contains(world_id.as_str()) {
            return Err(EvidenceValidationError::new("Unknown worldId"));
        }
        let Some(attributed) = o.get("attributed").and_then(Value::as_bool) else {
            return Err(EvidenceValidationError::new("attributed must be boolean"));
        };
        let duration_ms = if field_absent_or_undefined(o, "durationMs") {
            None
        } else {
            match o.get("durationMs").and_then(js::as_number) {
                Some(v) if v.is_finite() && v >= 0.0 => Some(if v == 0.0 { 0.0 } else { v }),
                _ => {
                    return Err(EvidenceValidationError::new(
                        "durationMs must be finite and non-negative",
                    ));
                }
            }
        };
        let exit_code = if field_absent_or_undefined(o, "exitCode") {
            None
        } else {
            match o.get("exitCode") {
                Some(Value::Null) => Some(None),
                Some(v) => match parse_safe_int(v) {
                    Some(n) if n >= 0 => Some(Some(n)),
                    _ => {
                        return Err(EvidenceValidationError::new(
                            "exitCode must be null or a non-negative integer",
                        ));
                    }
                },
                None => None,
            }
        };
        let stdout_digest = if field_absent_or_undefined(o, "stdoutDigest") {
            None
        } else {
            Some(digest_field(o, "stdoutDigest")?)
        };
        let stderr_digest = if field_absent_or_undefined(o, "stderrDigest") {
            None
        } else {
            Some(digest_field(o, "stderrDigest")?)
        };
        let tests_discovered = integer_field(o, "testsDiscovered", 0)?;
        let candidate_tests_discovered = integer_field(o, "candidateTestsDiscovered", 0)?;
        if candidate_tests_discovered > tests_discovered {
            return Err(EvidenceValidationError::new(
                "candidateTestsDiscovered must not exceed testsDiscovered",
            ));
        }
        let outcome = bounded_string_field(o, "outcome", 64)?;
        if !is_observation_outcome(&outcome) {
            return Err(EvidenceValidationError::new("Invalid observation outcome"));
        }
        observations.push(Observation {
            run_id: bounded_string_field(o, "runId", 512)?,
            candidate_id,
            world_id,
            attempt: integer_field(o, "attempt", 1)?,
            outcome,
            tests_discovered,
            candidate_tests_discovered,
            attributed,
            duration_ms,
            exit_code,
            stdout_digest,
            stderr_digest,
        });
    }
    observations.sort_by(compare_observations);
    let mut seen_run_ids = HashSet::with_capacity(observations.len());
    for obs in &observations {
        if !seen_run_ids.insert(obs.run_id.as_str()) {
            return Err(EvidenceValidationError::new("Duplicate runId"));
        }
    }
    Ok(observations)
}

fn parse_input(input: &Value) -> Result<EvidenceInput, EvidenceValidationError> {
    let Some(obj) = as_plain_object(input) else {
        return Err(EvidenceValidationError::new("Evidence must be an object"));
    };
    let schema_version = string_field(obj, "schemaVersion")?;
    if !matches!(
        schema_version.as_str(),
        EVIDENCE_SCHEMA_VERSION
            | EVIDENCE_SCHEMA_VERSION_V2
            | EVIDENCE_SCHEMA_VERSION_V3
            | EVIDENCE_SCHEMA_VERSION_V4
            | EVIDENCE_SCHEMA_VERSION_V5
            | EVIDENCE_SCHEMA_VERSION_V6
            | EVIDENCE_SCHEMA_VERSION_V7
    ) {
        return Err(EvidenceValidationError::new(format!(
            "Unsupported schemaVersion: {schema_version}"
        )));
    }
    let policy = parse_input_policy(obj)?;
    let worlds = parse_input_worlds(obj)?;
    let world_ids: HashSet<&str> = worlds.iter().map(|w| w.id.as_str()).collect();
    let (evidence_context, ctx_world_ids) =
        parse_evidence_context(obj.get("evidenceContext"), &schema_version)?;
    if ctx_world_ids.len() != worlds.len()
        || ctx_world_ids
            .iter()
            .any(|id| !world_ids.contains(id.as_str()))
    {
        return Err(EvidenceValidationError::new(
            "evidenceContext worlds must exactly match decision worlds",
        ));
    }
    let candidates = parse_input_candidates(obj)?;
    let candidate_ids: HashSet<&str> = candidates.iter().map(|c| c.id.as_str()).collect();
    let observations = parse_input_observations(obj, &world_ids, &candidate_ids)?;

    Ok(EvidenceInput {
        schema_version,
        repository_digest: digest_field(obj, "repositoryDigest")?,
        evidence_context,
        policy,
        worlds,
        candidates,
        observations,
    })
}

fn runs_for<'a>(
    observations: &'a [Observation],
    candidate_id: Option<&str>,
    world_id: &str,
) -> Vec<&'a Observation> {
    observations
        .iter()
        .filter(|run| run.candidate_id.as_deref() == candidate_id && run.world_id == world_id)
        .collect()
}

pub fn is_complete_attempts(attempts: &[i64], required_attempts: i64) -> bool {
    if required_attempts < 0 || attempts.len() != required_attempts as usize {
        return false;
    }
    let set: HashSet<i64> = attempts.iter().copied().collect();
    if set.len() != required_attempts as usize {
        return false;
    }
    (1..=required_attempts).all(|a| set.contains(&a))
}

fn is_complete(runs: &[&Observation], required_attempts: i64) -> bool {
    let attempts: Vec<i64> = runs.iter().map(|r| r.attempt).collect();
    is_complete_attempts(&attempts, required_attempts)
}

fn is_complete_stable(runs: &[&Observation], required_attempts: i64) -> bool {
    if !is_complete(runs, required_attempts) {
        return false;
    }
    let Some(first) = runs.first() else {
        return true;
    };
    runs.iter().all(|run| run.outcome == first.outcome)
}

fn controls_are_valid(input: &EvidenceInput) -> bool {
    input.worlds.iter().all(|world| {
        let runs = runs_for(&input.observations, None, &world.id);
        is_complete_stable(&runs, input.policy.required_attempts)
            && runs.iter().all(|run| {
                run.outcome == "PASS" && run.candidate_tests_discovered == 0 && !run.attributed
            })
    })
}

fn sorted_run_ids(runs: &[&Observation]) -> Vec<String> {
    let mut ids: Vec<String> = runs.iter().map(|r| r.run_id.clone()).collect();
    ids.sort_by(|a, b| compare_ordinal(a, b));
    ids
}

fn not_run_gate(name: GateName) -> GateResult {
    GateResult {
        name,
        status: GateStatus::NotRun,
        evidence_run_ids: Vec::new(),
        reason_codes: vec!["PREREQUISITE_GATE_FAILED".to_string()],
    }
}

fn short_circuit_assessment(
    candidate: &Candidate,
    status: CandidateStatus,
    mut gates: Vec<GateResult>,
    skipped_gates: &[GateName],
    reason_code: &str,
) -> CandidateAssessment {
    gates.extend(skipped_gates.iter().copied().map(not_run_gate));
    CandidateAssessment {
        id: candidate.id.clone(),
        digest: candidate.digest.clone(),
        size_bytes: candidate.size_bytes,
        status,
        killed_target_ids: Vec::new(),
        target_weight_killed: 0,
        gates,
        reason_codes: vec![reason_code.to_string()],
    }
}

fn evaluate_target_strength_gate(
    input: &EvidenceInput,
    world_runs: &[(&World, Vec<&Observation>)],
) -> (Vec<String>, i64, bool, GateResult) {
    let killed_worlds: Vec<&World> = world_runs
        .iter()
        .filter(|(world, runs)| {
            world.kind == WorldKind::Target
                && runs
                    .iter()
                    .all(|run| run.attributed && run.outcome == "ASSERTION_FAILURE")
        })
        .map(|(world, _)| *world)
        .collect();
    let mut killed_target_ids: Vec<String> = killed_worlds.iter().map(|w| w.id.clone()).collect();
    killed_target_ids.sort_by(|a, b| compare_ordinal(a, b));
    let target_weight_killed: i64 = killed_worlds.iter().map(|w| w.weight).sum();
    let all_targets: Vec<&World> = input
        .worlds
        .iter()
        .filter(|w| w.kind == WorldKind::Target)
        .collect();
    let total_weight: i64 = all_targets.iter().map(|w| w.weight).sum();
    let required_killed = all_targets
        .iter()
        .filter(|w| w.required)
        .all(|w| killed_target_ids.contains(&w.id));
    let threshold_met = total_weight > 0
        && (target_weight_killed as i128) * 1_000
            >= (total_weight as i128) * (input.policy.minimum_target_weight_permille as i128);
    let target_passed = required_killed && threshold_met;
    let target_runs: Vec<&Observation> = world_runs
        .iter()
        .filter(|(world, _)| world.kind == WorldKind::Target)
        .flat_map(|(_, runs)| runs.iter().copied())
        .collect();
    let target_execution_inconclusive = target_runs
        .iter()
        .any(|run| is_inconclusive_outcome(&run.outcome));
    let gate = GateResult {
        name: GateName::TargetStrength,
        status: if target_passed {
            GateStatus::Passed
        } else {
            GateStatus::Failed
        },
        evidence_run_ids: sorted_run_ids(&target_runs),
        reason_codes: if target_passed {
            Vec::new()
        } else {
            vec![if target_execution_inconclusive {
                "CANDIDATE_EXECUTION_INCONCLUSIVE".to_string()
            } else {
                "TARGET_STRENGTH_INSUFFICIENT".to_string()
            }]
        },
    };
    (killed_target_ids, target_weight_killed, target_passed, gate)
}

fn evaluate_pass_gate_for_world_kind(
    world_runs: &[(&World, Vec<&Observation>)],
    kind: WorldKind,
    name: GateName,
    failure_reason: &str,
) -> (bool, GateResult) {
    let runs: Vec<&Observation> = world_runs
        .iter()
        .filter(|(world, _)| world.kind == kind)
        .flat_map(|(_, runs)| runs.iter().copied())
        .collect();
    let passed = runs.iter().all(|run| run.outcome == "PASS");
    let gate = GateResult {
        name,
        status: if passed {
            GateStatus::Passed
        } else {
            GateStatus::Failed
        },
        evidence_run_ids: sorted_run_ids(&runs),
        reason_codes: if passed {
            Vec::new()
        } else {
            vec![failure_reason.to_string()]
        },
    };
    (passed, gate)
}

fn evaluate_discovery_gate(all_runs: &[&Observation]) -> (bool, bool, &'static str, GateResult) {
    let undiscovered_runs: Vec<&Observation> = all_runs
        .iter()
        .copied()
        .filter(|run| !(run.candidate_tests_discovered >= 1 && run.attributed))
        .collect();
    let discovery_valid = undiscovered_runs.is_empty();
    let discovery_inconclusive = !discovery_valid
        && undiscovered_runs
            .iter()
            .all(|run| is_inconclusive_outcome(&run.outcome));
    let discovery_reason = if discovery_inconclusive {
        "CANDIDATE_EXECUTION_INCONCLUSIVE"
    } else {
        "CANDIDATE_DISCOVERY_INVALID"
    };
    let gate = GateResult {
        name: GateName::Discovery,
        status: if discovery_valid {
            GateStatus::Passed
        } else {
            GateStatus::Failed
        },
        evidence_run_ids: sorted_run_ids(all_runs),
        reason_codes: if discovery_valid {
            Vec::new()
        } else {
            vec![discovery_reason.to_string()]
        },
    };
    (
        discovery_valid,
        discovery_inconclusive,
        discovery_reason,
        gate,
    )
}

fn evaluate_completeness_and_stability(
    candidate: &Candidate,
    world_runs: &[(&World, Vec<&Observation>)],
    all_runs: &[&Observation],
    required_attempts: i64,
    gates: &mut Vec<GateResult>,
) -> Option<CandidateAssessment> {
    let complete = world_runs
        .iter()
        .all(|(_, runs)| is_complete(runs, required_attempts));
    gates.push(GateResult {
        name: GateName::Completeness,
        status: if complete {
            GateStatus::Passed
        } else {
            GateStatus::Failed
        },
        evidence_run_ids: sorted_run_ids(all_runs),
        reason_codes: if complete {
            Vec::new()
        } else {
            vec!["CANDIDATE_EVIDENCE_INCOMPLETE".to_string()]
        },
    });
    if !complete {
        return Some(short_circuit_assessment(
            candidate,
            CandidateStatus::Inconclusive,
            std::mem::take(gates),
            &[
                GateName::Stability,
                GateName::Discovery,
                GateName::Reference,
                GateName::Neutral,
                GateName::TargetStrength,
            ],
            "CANDIDATE_EVIDENCE_INCOMPLETE",
        ));
    }

    let stable = world_runs
        .iter()
        .all(|(_, runs)| is_complete_stable(runs, required_attempts));
    gates.push(GateResult {
        name: GateName::Stability,
        status: if stable {
            GateStatus::Passed
        } else {
            GateStatus::Failed
        },
        evidence_run_ids: sorted_run_ids(all_runs),
        reason_codes: if stable {
            Vec::new()
        } else {
            vec!["OBSERVATIONS_DIVERGE".to_string()]
        },
    });
    if !stable {
        return Some(short_circuit_assessment(
            candidate,
            CandidateStatus::Unstable,
            std::mem::take(gates),
            &[
                GateName::Discovery,
                GateName::Reference,
                GateName::Neutral,
                GateName::TargetStrength,
            ],
            "OBSERVATIONS_DIVERGE",
        ));
    }
    None
}

fn assess_candidate(input: &EvidenceInput, candidate: &Candidate) -> CandidateAssessment {
    let world_runs: Vec<(&World, Vec<&Observation>)> = input
        .worlds
        .iter()
        .map(|world| {
            (
                world,
                runs_for(&input.observations, Some(&candidate.id), &world.id),
            )
        })
        .collect();
    let mut all_runs: Vec<&Observation> = world_runs
        .iter()
        .flat_map(|(_, runs)| runs.iter().copied())
        .collect();
    all_runs.sort_by(|a, b| compare_observations(a, b));

    let mut gates = Vec::with_capacity(6);
    if let Some(early) = evaluate_completeness_and_stability(
        candidate,
        &world_runs,
        &all_runs,
        input.policy.required_attempts,
        &mut gates,
    ) {
        return early;
    }

    let (discovery_valid, discovery_inconclusive, discovery_reason, discovery_gate) =
        evaluate_discovery_gate(&all_runs);
    gates.push(discovery_gate);
    if !discovery_valid {
        return short_circuit_assessment(
            candidate,
            if discovery_inconclusive {
                CandidateStatus::Inconclusive
            } else {
                CandidateStatus::Invalid
            },
            gates,
            &[
                GateName::Reference,
                GateName::Neutral,
                GateName::TargetStrength,
            ],
            discovery_reason,
        );
    }

    let (reference_passed, reference_gate) = evaluate_pass_gate_for_world_kind(
        &world_runs,
        WorldKind::Reference,
        GateName::Reference,
        "REFERENCE_NOT_GREEN",
    );
    gates.push(reference_gate);

    let (neutral_passed, neutral_gate) = evaluate_pass_gate_for_world_kind(
        &world_runs,
        WorldKind::Neutral,
        GateName::Neutral,
        "NEUTRAL_NOT_GREEN",
    );
    gates.push(neutral_gate);

    let (killed_target_ids, target_weight_killed, target_passed, target_gate) =
        evaluate_target_strength_gate(input, &world_runs);
    gates.push(target_gate);

    let execution_inconclusive = all_runs
        .iter()
        .any(|run| is_inconclusive_outcome(&run.outcome));
    let (status, reason_code) = if execution_inconclusive {
        (
            CandidateStatus::Inconclusive,
            "CANDIDATE_EXECUTION_INCONCLUSIVE",
        )
    } else if !reference_passed {
        (CandidateStatus::Invalid, "REFERENCE_NOT_GREEN")
    } else if !neutral_passed {
        (CandidateStatus::Invalid, "NEUTRAL_NOT_GREEN")
    } else if target_passed {
        (CandidateStatus::Eligible, "POLICY_SATISFIED")
    } else {
        (CandidateStatus::WeakOracle, "TARGET_STRENGTH_INSUFFICIENT")
    };

    CandidateAssessment {
        id: candidate.id.clone(),
        digest: candidate.digest.clone(),
        size_bytes: candidate.size_bytes,
        status,
        killed_target_ids,
        target_weight_killed,
        gates,
        reason_codes: vec![reason_code.to_string()],
    }
}

struct SelectableCandidate {
    id: String,
    digest: String,
    size_bytes: i64,
    killed_target_ids: Vec<String>,
}

fn select_candidates_inner(mut remaining: Vec<SelectableCandidate>, maximum: usize) -> Vec<String> {
    let mut selected = Vec::new();
    let mut covered: HashSet<String> = HashSet::new();
    while selected.len() < maximum && !remaining.is_empty() {
        remaining.sort_by(|left, right| {
            let left_marginal = left
                .killed_target_ids
                .iter()
                .filter(|id| !covered.contains(id.as_str()))
                .count();
            let right_marginal = right
                .killed_target_ids
                .iter()
                .filter(|id| !covered.contains(id.as_str()))
                .count();
            right_marginal
                .cmp(&left_marginal)
                .then_with(|| left.size_bytes.cmp(&right.size_bytes))
                .then_with(|| compare_ordinal(&left.digest, &right.digest))
                .then_with(|| compare_ordinal(&left.id, &right.id))
        });
        let best = remaining.remove(0);
        if best
            .killed_target_ids
            .iter()
            .all(|id| covered.contains(id.as_str()))
        {
            break;
        }
        selected.push(best.id);
        for id in best.killed_target_ids {
            covered.insert(id);
        }
    }
    selected
}

/// Port of `selectCandidates(assessments, maximum)` (`src/core/index.ts:984`).
pub fn select_candidates(assessments: &Value, maximum: f64) -> Vec<String> {
    if !maximum.is_finite()
        || maximum.fract() != 0.0
        || maximum.abs() > MAX_SAFE_INTEGER_F64
        || maximum <= 0.0
    {
        return Vec::new();
    }
    let Some(arr) = assessments.as_array() else {
        return Vec::new();
    };
    let mut eligible = Vec::new();
    for raw in arr {
        let Some(obj) = as_plain_object(raw) else {
            continue;
        };
        if obj.get("status").and_then(Value::as_str) != Some("ELIGIBLE") {
            continue;
        }
        let Some(id) = obj.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(digest) = obj.get("digest").and_then(Value::as_str) else {
            continue;
        };
        let Some(size_bytes) = obj.get("sizeBytes").and_then(parse_safe_int) else {
            continue;
        };
        let Some(killed_arr) = obj.get("killedTargetIds").and_then(Value::as_array) else {
            continue;
        };
        let mut killed_set = HashSet::with_capacity(killed_arr.len());
        let mut all_strings = true;
        for item in killed_arr {
            if let Some(s) = item.as_str() {
                killed_set.insert(s.to_string());
            } else {
                all_strings = false;
                break;
            }
        }
        if !all_strings {
            continue;
        }
        let mut killed_target_ids: Vec<String> = killed_set.into_iter().collect();
        killed_target_ids.sort_by(|a, b| compare_ordinal(a, b));
        eligible.push(SelectableCandidate {
            id: id.to_string(),
            digest: digest.to_string(),
            size_bytes,
            killed_target_ids,
        });
    }
    select_candidates_inner(eligible, maximum as usize)
}

fn select_candidates_typed(assessments: &[CandidateAssessment], maximum: i64) -> Vec<String> {
    if maximum <= 0 {
        return Vec::new();
    }
    let eligible: Vec<SelectableCandidate> = assessments
        .iter()
        .filter(|a| a.status == CandidateStatus::Eligible)
        .map(|a| {
            let mut set: Vec<String> = a
                .killed_target_ids
                .iter()
                .cloned()
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            set.sort_by(|x, y| compare_ordinal(x, y));
            SelectableCandidate {
                id: a.id.clone(),
                digest: a.digest.clone(),
                size_bytes: a.size_bytes,
                killed_target_ids: set,
            }
        })
        .collect();
    select_candidates_inner(eligible, maximum as usize)
}

/// Compare two raw JSON values using JS `compareOrdinal` semantics on string fields (or undefined).
fn value_str_field<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.as_object()?.get(key)?.as_str()
}

fn compare_js_optional_str(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (Some(l), Some(r)) => compare_ordinal(l, r),
        _ => Ordering::Equal,
    }
}

fn compare_raw_observations(left: &Value, right: &Value) -> Ordering {
    let lc = left
        .as_object()
        .and_then(|o| o.get("candidateId"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let rc = right
        .as_object()
        .and_then(|o| o.get("candidateId"))
        .and_then(Value::as_str)
        .unwrap_or("");
    compare_ordinal(lc, rc)
        .then_with(|| {
            compare_js_optional_str(
                value_str_field(left, "worldId"),
                value_str_field(right, "worldId"),
            )
        })
        .then_with(|| {
            let la = left
                .as_object()
                .and_then(|o| o.get("attempt"))
                .and_then(js::as_number);
            let ra = right
                .as_object()
                .and_then(|o| o.get("attempt"))
                .and_then(js::as_number);
            match (la, ra) {
                (Some(l), Some(r)) => l.partial_cmp(&r).unwrap_or(Ordering::Equal),
                _ => Ordering::Equal,
            }
        })
        .then_with(|| {
            compare_js_optional_str(
                value_str_field(left, "runId"),
                value_str_field(right, "runId"),
            )
        })
}

fn digest_projection(manifest: &Map<String, Value>) -> Result<Value, String> {
    let get_req = |k: &str| -> Result<Value, String> {
        match manifest.get(k) {
            Some(v) if !js::is_undefined(v) => Ok(v.clone()),
            _ => Err("TypeError: undefined is not a canonical JSON value".to_string()),
        }
    };
    let mut worlds = manifest
        .get("worlds")
        .and_then(Value::as_array)
        .ok_or_else(|| "TypeError: manifest.worlds is not iterable".to_string())?
        .clone();
    worlds.sort_by(|a, b| {
        compare_js_optional_str(value_str_field(a, "id"), value_str_field(b, "id"))
    });

    let mut candidates = manifest
        .get("candidates")
        .and_then(Value::as_array)
        .ok_or_else(|| "TypeError: manifest.candidates is not iterable".to_string())?
        .clone();
    candidates.sort_by(|a, b| {
        compare_js_optional_str(value_str_field(a, "id"), value_str_field(b, "id"))
    });

    let mut observations = manifest
        .get("observations")
        .and_then(Value::as_array)
        .ok_or_else(|| "TypeError: manifest.observations is not iterable".to_string())?
        .clone();
    observations.sort_by(compare_raw_observations);
    let projected_obs: Vec<Value> = observations
        .into_iter()
        .map(|obs| match obs {
            Value::Object(mut m) => {
                m.shift_remove("durationMs");
                m.shift_remove("exitCode");
                m.shift_remove("stdoutDigest");
                m.shift_remove("stderrDigest");
                Value::Object(m)
            }
            other => other,
        })
        .collect();

    let mut out = Map::new();
    out.insert("schemaVersion".into(), get_req("schemaVersion")?);
    out.insert("repositoryDigest".into(), get_req("repositoryDigest")?);
    out.insert("evidenceContext".into(), get_req("evidenceContext")?);
    out.insert("policy".into(), get_req("policy")?);
    out.insert("worlds".into(), Value::Array(worlds));
    out.insert("candidates".into(), Value::Array(candidates));
    out.insert("observations".into(), Value::Array(projected_obs));
    out.insert("decision".into(), get_req("decision")?);
    Ok(Value::Object(out))
}

fn artifact_projection(manifest: &Map<String, Value>) -> Value {
    let mut out = manifest.clone();
    out.shift_remove("artifactDigest");
    Value::Object(out)
}

/// Port of `sealManifestArtifact(manifest)` (`src/core/index.ts:1060`).
pub fn seal_manifest_artifact(manifest: &Value) -> Result<Value, String> {
    let Some(obj) = as_plain_object(manifest) else {
        return Err("TypeError: manifest must be an object".to_string());
    };
    let digest = sha256_canonical(&artifact_projection(obj))?;
    let mut sealed = obj.clone();
    sealed.insert("artifactDigest".into(), Value::String(digest));
    Ok(Value::Object(sealed))
}

fn finish_manifest(mut base: Map<String, Value>) -> Result<Value, String> {
    let decision_digest = sha256_canonical(&digest_projection(&base)?)?;
    base.insert("decisionDigest".into(), Value::String(decision_digest));
    let artifact_digest = sha256_canonical(&artifact_projection(&base))?;
    base.insert("artifactDigest".into(), Value::String(artifact_digest));
    Ok(Value::Object(base))
}

fn invalid_manifest_fallback() -> Value {
    let mut base = Map::new();
    base.insert("schemaVersion".into(), Value::String("1.0.0".into()));
    base.insert("repositoryDigest".into(), Value::String("invalid".into()));
    base.insert(
        "evidenceContext".into(),
        json!({
            "engine": { "name": "invalid", "version": "invalid" },
            "adapter": { "name": "invalid", "version": "invalid", "configuration": {} },
            "execution": {
                "isolation": "invalid",
                "environmentAllowlist": [],
                "budgets": {},
                "candidateRoots": [],
            },
            "worlds": [],
        }),
    );
    base.insert(
        "policy".into(),
        json!({
            "policyVersion": "invalid",
            "requiredAttempts": 1,
            "minimumTargetWeightPermille": 1_000,
            "maximumSelectedCandidates": 0,
            "acceptedTargetOutcomes": [],
        }),
    );
    base.insert("worlds".into(), Value::Array(Vec::new()));
    base.insert("candidates".into(), Value::Array(Vec::new()));
    base.insert("observations".into(), Value::Array(Vec::new()));
    base.insert(
        "decision".into(),
        json!({
            "status": "ENGINE_ERROR",
            "selectedCandidateIds": [],
            "reasonCodes": ["EVIDENCE_INPUT_INVALID"],
        }),
    );
    finish_manifest(base).unwrap_or(Value::Null)
}

/// Port of `decideEvidence(input)` (`src/core/index.ts:1079`).
pub fn decide_evidence(input: &Value) -> Value {
    let evidence = match parse_input(input) {
        Ok(e) => e,
        Err(_) => return invalid_manifest_fallback(),
    };

    let candidates: Vec<CandidateAssessment> = evidence
        .candidates
        .iter()
        .map(|candidate| assess_candidate(&evidence, candidate))
        .collect();
    let invalid_controls = !controls_are_valid(&evidence);
    let has_inconclusive_candidate = candidates.iter().any(|c| {
        matches!(
            c.status,
            CandidateStatus::Unstable | CandidateStatus::Inconclusive
        )
    });
    let selected_candidate_ids = if invalid_controls {
        Vec::new()
    } else {
        select_candidates_typed(&candidates, evidence.policy.maximum_selected_candidates)
    };
    let status = if invalid_controls {
        DecisionStatus::Inconclusive
    } else if !selected_candidate_ids.is_empty() {
        DecisionStatus::Verified
    } else if has_inconclusive_candidate {
        DecisionStatus::Inconclusive
    } else {
        DecisionStatus::Rejected
    };
    let mut reason_codes = Vec::new();
    if invalid_controls {
        reason_codes.push("CONTROL_EVIDENCE_INVALID".to_string());
    } else if !selected_candidate_ids.is_empty() {
        reason_codes.push("POLICY_SATISFIED".to_string());
    } else if has_inconclusive_candidate {
        reason_codes.push("CANDIDATE_EVIDENCE_INCONCLUSIVE".to_string());
    } else {
        reason_codes.push("NO_ELIGIBLE_CANDIDATE".to_string());
    }

    let decision = Decision {
        status,
        selected_candidate_ids,
        reason_codes,
    };

    let mut base = Map::new();
    base.insert(
        "schemaVersion".into(),
        Value::String(evidence.schema_version),
    );
    base.insert(
        "repositoryDigest".into(),
        Value::String(evidence.repository_digest),
    );
    base.insert("evidenceContext".into(), evidence.evidence_context);
    base.insert(
        "policy".into(),
        serde_json::to_value(&evidence.policy).unwrap_or(Value::Null),
    );
    base.insert(
        "worlds".into(),
        serde_json::to_value(&evidence.worlds).unwrap_or(Value::Null),
    );
    base.insert(
        "candidates".into(),
        serde_json::to_value(&candidates).unwrap_or(Value::Null),
    );
    base.insert(
        "observations".into(),
        serde_json::to_value(&evidence.observations).unwrap_or(Value::Null),
    );
    base.insert(
        "decision".into(),
        serde_json::to_value(&decision).unwrap_or(Value::Null),
    );
    finish_manifest(base).unwrap_or_else(|_| invalid_manifest_fallback())
}

/// Port of `verifyDecisionDigest(manifest)` (`src/core/index.ts:1149`).
pub fn verify_decision_digest(manifest: &Value) -> VerifyDecisionDigestResult {
    let Some(obj) = as_plain_object(manifest) else {
        return VerifyDecisionDigestResult { valid: false };
    };
    let Some(expected) = obj.get("decisionDigest").and_then(Value::as_str) else {
        return VerifyDecisionDigestResult { valid: false };
    };
    let valid = digest_projection(obj)
        .and_then(|proj| sha256_canonical(&proj))
        .is_ok_and(|computed| computed == expected);
    VerifyDecisionDigestResult { valid }
}

/// Port of `verifyManifestIntegrity(manifest)` (`src/core/index.ts:1159`).
pub fn verify_manifest_integrity(manifest: &Value) -> ManifestIntegrityResult {
    let Some(obj) = as_plain_object(manifest) else {
        return ManifestIntegrityResult {
            valid: false,
            decision_digest_valid: false,
            artifact_digest_valid: false,
        };
    };
    let decision_digest_valid = verify_decision_digest(manifest).valid;
    let artifact_digest_valid = obj
        .get("artifactDigest")
        .and_then(Value::as_str)
        .is_some_and(|expected| {
            sha256_canonical(&artifact_projection(obj)).is_ok_and(|computed| computed == expected)
        });
    ManifestIntegrityResult {
        valid: decision_digest_valid && artifact_digest_valid,
        decision_digest_valid,
        artifact_digest_valid,
    }
}

fn replay_candidate_semantics(
    candidates: Option<&Value>,
) -> Result<Value, EvidenceValidationError> {
    let Some(arr) = candidates.and_then(Value::as_array) else {
        return Err(EvidenceValidationError::new(
            "manifest.candidates must be an array",
        ));
    };
    let mut rows = Vec::with_capacity(arr.len());
    for raw in arr {
        let Some(c) = as_plain_object(raw) else {
            return Err(EvidenceValidationError::new(
                "manifest candidate must be an object",
            ));
        };
        let id = string_field(c, "id")?;
        let digest = string_field(c, "digest")?;
        let size_bytes = integer_field(c, "sizeBytes", 0)?;
        let status = string_field(c, "status")?;
        let killed_target_ids = json_field(c, "killedTargetIds")?;
        let target_weight_killed = integer_field(c, "targetWeightKilled", 0)?;
        let gates = json_field(c, "gates")?;
        let reason_codes = json_field(c, "reasonCodes")?;
        let row = json!({
            "id": id,
            "digest": digest,
            "sizeBytes": size_bytes,
            "status": status,
            "killedTargetIds": killed_target_ids,
            "targetWeightKilled": target_weight_killed,
            "gates": gates,
            "reasonCodes": reason_codes,
        });
        rows.push((id, row));
    }
    rows.sort_by(|a, b| compare_ordinal(&a.0, &b.0));
    Ok(Value::Array(rows.into_iter().map(|(_, v)| v).collect()))
}

/// Port of `replayEvidenceManifest(manifest)` (`src/core/index.ts:1209`).
pub fn replay_evidence_manifest(manifest: &Value) -> EvidenceReplayResult {
    let Some(obj) = as_plain_object(manifest) else {
        return EvidenceReplayResult {
            valid: false,
            decision_digest_valid: false,
            artifact_digest_valid: false,
            decision_semantics_valid: false,
        };
    };
    let integrity = verify_manifest_integrity(manifest);

    let semantics_result = (|| -> Result<bool, EvidenceValidationError> {
        if obj
            .get("evidenceContext")
            .and_then(as_plain_object)
            .is_none()
            || obj.get("policy").and_then(as_plain_object).is_none()
            || obj.get("worlds").and_then(Value::as_array).is_none()
            || obj.get("candidates").and_then(Value::as_array).is_none()
            || obj.get("observations").and_then(Value::as_array).is_none()
            || obj.get("decision").and_then(as_plain_object).is_none()
        {
            return Err(EvidenceValidationError::new(
                "Manifest does not contain replayable evidence",
            ));
        }
        let raw_candidates = obj
            .get("candidates")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                EvidenceValidationError::new("Manifest does not contain replayable evidence")
            })?;
        let mut stripped_candidates = Vec::with_capacity(raw_candidates.len());
        for raw in raw_candidates {
            let Some(c) = as_plain_object(raw) else {
                return Err(EvidenceValidationError::new(
                    "manifest candidate must be an object",
                ));
            };
            stripped_candidates.push(json!({
                "id": string_field(c, "id")?,
                "digest": string_field(c, "digest")?,
                "sizeBytes": integer_field(c, "sizeBytes", 0)?,
            }));
        }
        let mut replay_input = Map::new();
        if let Some(v) = obj.get("schemaVersion") {
            replay_input.insert("schemaVersion".into(), v.clone());
        }
        if let Some(v) = obj.get("repositoryDigest") {
            replay_input.insert("repositoryDigest".into(), v.clone());
        }
        if let Some(v) = obj.get("evidenceContext") {
            replay_input.insert("evidenceContext".into(), v.clone());
        }
        if let Some(v) = obj.get("policy") {
            replay_input.insert("policy".into(), v.clone());
        }
        if let Some(v) = obj.get("worlds") {
            replay_input.insert("worlds".into(), v.clone());
        }
        replay_input.insert("candidates".into(), Value::Array(stripped_candidates));
        if let Some(v) = obj.get("observations") {
            replay_input.insert("observations".into(), v.clone());
        }

        let replayed = decide_evidence(&Value::Object(replay_input));
        let replayed_status = replayed
            .get("decision")
            .and_then(|d| d.get("status"))
            .and_then(Value::as_str);
        let replayed_digest = replayed.get("decisionDigest").and_then(Value::as_str);
        let manifest_digest = obj.get("decisionDigest").and_then(Value::as_str);

        if replayed_status == Some("ENGINE_ERROR") || replayed_digest != manifest_digest {
            return Ok(false);
        }
        let left = json!({
            "candidates": replay_candidate_semantics(replayed.get("candidates"))?,
            "decision": replayed.get("decision").cloned().unwrap_or(Value::Null),
        });
        let right = json!({
            "candidates": replay_candidate_semantics(obj.get("candidates"))?,
            "decision": obj.get("decision").cloned().unwrap_or(Value::Null),
        });
        let left_canon = canonicalize(&left).map_err(EvidenceValidationError::new)?;
        let right_canon = canonicalize(&right).map_err(EvidenceValidationError::new)?;
        Ok(left_canon == right_canon)
    })();

    let decision_semantics_valid = semantics_result.unwrap_or(false);
    EvidenceReplayResult {
        valid: integrity.decision_digest_valid
            && integrity.artifact_digest_valid
            && decision_semantics_valid,
        decision_digest_valid: integrity.decision_digest_valid,
        artifact_digest_valid: integrity.artifact_digest_valid,
        decision_semantics_valid,
    }
}
