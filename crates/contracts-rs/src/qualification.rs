//! Port of `src/contracts/qualification.ts`.
//!
//! Includes all 4 `.refine()` rules (`RelativePath`, `identityPath`, `actions[].environment` keys,
//! `RuntimePath`) and all case-insensitive uniqueness and cross-reference invariants in
//! `parse_qualification_plan`.

#![forbid(unsafe_code)]

use crate::port::is_windows_reserved_device_name;
use crate::validate::{
    StrictObj, code_point_len, is_valid_ed25519_base64_sig, is_valid_identifier,
    is_valid_json_value, is_valid_semver_node, parse_array, parse_bool, parse_enum_str,
    parse_identifier, parse_int_range, parse_literal_bool, parse_literal_str, parse_sha256_digest,
    parse_string_bounds,
};
use indexmap::IndexMap;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fmt;
use std::sync::OnceLock;

pub const QUALIFICATION_ADAPTER_VERSIONS: &[(&str, &str)] = &[
    ("command", "1.0.0"),
    ("turbo", "1.0.0"),
    ("node-test", "1.0.0"),
    ("bun-native", "1.0.0"),
    ("ci-config", "1.0.0"),
];

pub const QUALIFICATION_SNAPSHOT_EXCLUDES: [&str; 5] =
    [".git", ".testforge", ".turbo", "coverage", "node_modules"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QualificationError {
    /// Mirrors `ZodError` from `QualificationPlanSchema.parse(value)`.
    Schema(String),
    /// Mirrors plain `Error` with exact message from `parseQualificationPlan`.
    PlanInvariant(String),
}

impl fmt::Display for QualificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Schema(msg) | Self::PlanInvariant(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for QualificationError {}

// ---- Refinement predicates (all 4 `.refine()` rules in `qualification.ts`) ----

/// `.refine()` #1: `RelativePath` (`src/contracts/qualification.ts:20-41`).
pub fn is_valid_relative_path(value: &str) -> bool {
    let cp = code_point_len(value);
    if !(1..=512).contains(&cp) {
        return false;
    }
    if value.contains('\\') || value.contains(':') || value.starts_with('/') {
        return false;
    }
    for part in value.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return false;
        }
        if part.chars().any(|c| (c as u32) < 32) {
            return false;
        }
        if part.ends_with('.') || part.ends_with(' ') {
            return false;
        }
        if is_windows_reserved_device_name(part) {
            return false;
        }
    }
    true
}

/// `.refine()` #2 & #4: `identityPath` (`L84-94`) and `RuntimePath` (`L302-311`).
/// Matches `/^(?:[A-Za-z]:[\\/]|\/|\\\\[^\\]+\\[^\\]+)/` plus all characters `>= 32`.
pub fn is_valid_absolute_tool_path(value: &str) -> bool {
    let cp = code_point_len(value);
    if !(1..=4096).contains(&cp) || !value.chars().all(|c| (c as u32) >= 32) {
        return false;
    }
    let bytes = value.as_bytes();
    if bytes.first() == Some(&b'/') {
        return true;
    }
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    if let Some(rest) = value.strip_prefix("\\\\")
        && let Some((host, share_and_rest)) = rest.split_once('\\')
        && !host.is_empty()
        && share_and_rest.chars().next().is_some_and(|c| c != '\\')
    {
        return true;
    }
    false
}

/// `.refine()` #3: `actions[].environment` key (`src/contracts/qualification.ts:143-155`).
pub fn is_valid_qualification_env_key(key: &str) -> bool {
    static KEY_RE: OnceLock<Regex> = OnceLock::new();
    static RESERVED_RE: OnceLock<Regex> = OnceLock::new();
    let key_re = KEY_RE.get_or_init(|| Regex::new(r"^(?-u)[A-Za-z_][A-Za-z0-9_]*$").unwrap());
    let reserved_re = RESERVED_RE.get_or_init(|| {
        Regex::new(
            r"^(?i)(?-u)(?:NODE_OPTIONS|NODE_TEST_|TESTFORGE_|ASSERTLEDGER_|QUALIFICATION_|HOME$|USERPROFILE$|COMSPEC$|SHELL$)",
        )
        .unwrap()
    });
    key_re.is_match(key) && !reserved_re.is_match(key)
}

fn parse_relative_path(value: &Value, path: &str) -> Result<String, String> {
    let s = parse_string_bounds(value, Some(1), Some(512), path)?;
    if !is_valid_relative_path(&s) {
        return Err(format!("{path}: Expected a portable relative path"));
    }
    Ok(s)
}

fn parse_json_value(value: &Value, path: &str) -> Result<Value, String> {
    if !is_valid_json_value(value) {
        return Err(format!("{path}: Invalid JSON value"));
    }
    Ok(value.clone())
}

// ---- Data structures ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationFile {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationCheck {
    pub id: String,
    pub action_id: String,
    pub field: String,
    pub expected: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationObservation {
    pub world_id: String,
    pub attempt: i64,
    pub action_id: String,
    pub state: String,
    pub facts: IndexMap<String, Value>,
    pub binding_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationSubject {
    pub commit: String,
    pub base_commit: String,
    pub candidate_digest: String,
    pub input_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationCiRequiredStep {
    pub id: String,
    pub command_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationCiTrust {
    pub repository_id: String,
    pub observer_id: String,
    pub public_key_pem: String,
    pub required_steps: Vec<QualificationCiRequiredStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationVersionCommand {
    pub executable: String,
    pub arguments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationTool {
    pub id: String,
    pub version: String,
    pub digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_command: Option<QualificationVersionCommand>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationSuite {
    pub id: String,
    pub files: Vec<String>,
    pub extraction: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationObligation {
    pub id: String,
    pub kind: String,
    pub required: bool,
    pub suite_ids: Vec<String>,
    pub checks: Vec<QualificationCheck>,
    pub limits: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationActionObserve {
    pub trace: bool,
    pub outputs: Vec<String>,
    pub report: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationAction {
    pub id: String,
    pub adapter: String,
    pub executable: String,
    pub arguments: Vec<String>,
    pub environment: IndexMap<String, String>,
    pub prepare_files: Vec<QualificationFile>,
    pub remove_paths: Vec<String>,
    pub observe: QualificationActionObserve,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationDiscriminant {
    pub obligation_id: String,
    pub check_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationWorld {
    pub id: String,
    pub kind: String,
    pub files: Vec<QualificationFile>,
    pub discriminants: Vec<QualificationDiscriminant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationIsolation {
    pub kind: String,
    pub acknowledged_unsafe_execution: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationPlan {
    pub schema_version: String,
    pub profile_id: String,
    pub subject: QualificationSubject,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ci_trust: Option<QualificationCiTrust>,
    pub tools: Vec<QualificationTool>,
    pub suites: Vec<QualificationSuite>,
    pub obligations: Vec<QualificationObligation>,
    pub actions: Vec<QualificationAction>,
    pub worlds: Vec<QualificationWorld>,
    pub required_attempts: i64,
    pub timeout_ms: i64,
    pub maximum_output_bytes: i64,
    pub isolation: QualificationIsolation,
    pub allowed_candidate_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationCandidate {
    pub files: Vec<QualificationFile>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationExecutionRequest {
    pub root: String,
    pub plan: QualificationPlan,
    pub plan_digest: String,
    pub candidate: QualificationCandidate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationExpectedDomain {
    pub plan_digest: String,
    pub candidate_digest: String,
    pub input_digest: String,
    pub commit: String,
    pub base_commit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mechanism_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationRuntimeTool {
    pub executable: String,
    pub identity_path: String,
    pub digest: String,
    pub version: String,
    pub version_arguments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationRuntime {
    pub mechanism_digest: String,
    pub platform: String,
    pub architecture: String,
    pub node: String,
    pub tools: IndexMap<String, QualificationRuntimeTool>,
    pub collector_digest: String,
    pub snapshot_excludes: [String; 5],
    pub dependency_snapshot: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationProvenance {
    pub engine_version: String,
    pub adapter_versions: IndexMap<String, String>,
    pub runtime: QualificationRuntime,
    pub execution_trust: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationCiStep {
    pub id: String,
    pub command_digest: String,
    pub commit: String,
    pub result: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationCiObservation {
    pub protocol_version: String,
    pub provider: String,
    pub repository_id: String,
    pub observer_id: String,
    pub commit: String,
    pub base_commit: String,
    pub candidate_digest: String,
    pub input_digest: String,
    pub plan_digest: String,
    pub pipeline_id: String,
    pub pipeline_url: String,
    pub steps: Vec<QualificationCiStep>,
    pub terminal_result: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationAssessment {
    pub obligation_id: String,
    pub kind: String,
    pub required: bool,
    pub status: String,
    pub reasons: Vec<String>,
    pub mismatch_check_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationReceipt {
    pub schema_version: String,
    pub plan: QualificationPlan,
    pub plan_digest: String,
    pub candidate_digest: String,
    pub observations: Vec<QualificationObservation>,
    pub provenance: QualificationProvenance,
    pub external_ci: Option<Value>,
    pub assessments: Vec<QualificationAssessment>,
    pub covered_guarantee_ids: Vec<String>,
    pub open_guarantee_ids: Vec<String>,
    pub decision: String,
    pub decision_digest: String,
    pub artifact_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationReplayResult {
    pub valid: bool,
    pub integrity_valid: bool,
    pub semantics_valid: bool,
    pub domain_valid: bool,
    pub reexecuted: bool,
    pub producer_authenticated: bool,
}

// ---- Schema parsers ----

fn parse_file(value: &Value, path: &str) -> Result<QualificationFile, String> {
    let mut obj = StrictObj::new(value, path)?;
    let file_path = parse_relative_path(obj.req("path")?, &obj.field_path("path"))?;
    let content = parse_string_bounds(
        obj.req("content")?,
        None,
        Some(1_048_576),
        &obj.field_path("content"),
    )?;
    obj.finish()?;
    Ok(QualificationFile {
        path: file_path,
        content,
    })
}

fn parse_check(value: &Value, path: &str) -> Result<QualificationCheck, String> {
    let mut obj = StrictObj::new(value, path)?;
    let id = parse_identifier(obj.req("id")?, &obj.field_path("id"))?;
    let action_id = parse_identifier(obj.req("actionId")?, &obj.field_path("actionId"))?;
    let field = parse_string_bounds(
        obj.req("field")?,
        Some(1),
        Some(512),
        &obj.field_path("field"),
    )?;
    let expected = parse_json_value(obj.req("expected")?, &obj.field_path("expected"))?;
    obj.finish()?;
    Ok(QualificationCheck {
        id,
        action_id,
        field,
        expected,
    })
}

pub fn validate_qualification_observation(
    value: &Value,
    path: &str,
) -> Result<QualificationObservation, String> {
    let mut obj = StrictObj::new(value, path)?;
    let world_id = parse_identifier(obj.req("worldId")?, &obj.field_path("worldId"))?;
    let attempt = parse_int_range(obj.req("attempt")?, 1, 10, &obj.field_path("attempt"))?;
    let action_id = parse_identifier(obj.req("actionId")?, &obj.field_path("actionId"))?;
    let state = parse_enum_str(
        obj.req("state")?,
        &[
            "COMPLETED",
            "TIMEOUT",
            "CRASH",
            "INFRA_ERROR",
            "COLLECTION_ERROR",
            "NO_TESTS",
        ],
        &obj.field_path("state"),
    )?;
    let facts_val = obj.req("facts")?;
    let facts_map = facts_val.as_object().ok_or_else(|| {
        format!(
            "{}: Invalid input: expected object",
            obj.field_path("facts")
        )
    })?;
    let mut facts = IndexMap::with_capacity(facts_map.len());
    for (k, v) in facts_map {
        facts.insert(
            k.clone(),
            parse_json_value(v, &format!("{}.{k}", obj.field_path("facts")))?,
        );
    }
    let binding_digest =
        parse_sha256_digest(obj.req("bindingDigest")?, &obj.field_path("bindingDigest"))?;
    obj.finish()?;
    Ok(QualificationObservation {
        world_id,
        attempt,
        action_id,
        state,
        facts,
        binding_digest,
    })
}

/// Pure schema validation matching `QualificationPlanSchema.safeParse(value)`.
pub fn validate_qualification_plan_schema(value: &Value) -> Result<QualificationPlan, String> {
    validate_qualification_plan_at(value, "qualificationPlan")
}

fn validate_qualification_plan_at(value: &Value, path: &str) -> Result<QualificationPlan, String> {
    let mut obj = StrictObj::new(value, path)?;
    let schema_version = parse_literal_str(
        obj.req("schemaVersion")?,
        "1.0.0",
        &obj.field_path("schemaVersion"),
    )?;
    let profile_id = parse_identifier(obj.req("profileId")?, &obj.field_path("profileId"))?;

    let subject = {
        let mut s = StrictObj::new(obj.req("subject")?, &obj.field_path("subject"))?;
        let commit = parse_string_bounds(
            s.req("commit")?,
            Some(1),
            Some(128),
            &s.field_path("commit"),
        )?;
        let base_commit = parse_string_bounds(
            s.req("baseCommit")?,
            Some(1),
            Some(128),
            &s.field_path("baseCommit"),
        )?;
        let candidate_digest =
            parse_sha256_digest(s.req("candidateDigest")?, &s.field_path("candidateDigest"))?;
        let input_digest =
            parse_sha256_digest(s.req("inputDigest")?, &s.field_path("inputDigest"))?;
        s.finish()?;
        QualificationSubject {
            commit,
            base_commit,
            candidate_digest,
            input_digest,
        }
    };

    let ci_trust = match obj.opt("ciTrust")? {
        None => None,
        Some(v) => {
            let mut ct = StrictObj::new(v, &obj.field_path("ciTrust"))?;
            let repository_id = parse_string_bounds(
                ct.req("repositoryId")?,
                Some(1),
                Some(512),
                &ct.field_path("repositoryId"),
            )?;
            let observer_id =
                parse_identifier(ct.req("observerId")?, &ct.field_path("observerId"))?;
            let public_key_pem = parse_string_bounds(
                ct.req("publicKeyPem")?,
                Some(1),
                Some(8192),
                &ct.field_path("publicKeyPem"),
            )?;
            let required_steps = parse_array(
                ct.req("requiredSteps")?,
                Some(1),
                Some(1000),
                &ct.field_path("requiredSteps"),
                |item, p| {
                    let mut st = StrictObj::new(item, p)?;
                    let id = parse_identifier(st.req("id")?, &st.field_path("id"))?;
                    let command_digest = parse_sha256_digest(
                        st.req("commandDigest")?,
                        &st.field_path("commandDigest"),
                    )?;
                    st.finish()?;
                    Ok(QualificationCiRequiredStep { id, command_digest })
                },
            )?;
            ct.finish()?;
            Some(QualificationCiTrust {
                repository_id,
                observer_id,
                public_key_pem,
                required_steps,
            })
        }
    };

    let tools = parse_array(
        obj.req("tools")?,
        Some(1),
        Some(100),
        &obj.field_path("tools"),
        |item, p| {
            let mut t = StrictObj::new(item, p)?;
            let id = parse_identifier(t.req("id")?, &t.field_path("id"))?;
            let version = parse_string_bounds(
                t.req("version")?,
                Some(1),
                Some(128),
                &t.field_path("version"),
            )?;
            let digest = parse_sha256_digest(t.req("digest")?, &t.field_path("digest"))?;
            let identity_path = match t.opt("identityPath")? {
                None => None,
                Some(v) => {
                    let s =
                        parse_string_bounds(v, Some(1), Some(4096), &t.field_path("identityPath"))?;
                    if !is_valid_absolute_tool_path(&s) {
                        return Err(format!(
                            "{}: Tool identity must name an absolute path",
                            t.field_path("identityPath")
                        ));
                    }
                    Some(s)
                }
            };
            let version_command = match t.opt("versionCommand")? {
                None => None,
                Some(v) => {
                    let mut vc = StrictObj::new(v, &t.field_path("versionCommand"))?;
                    let executable = parse_string_bounds(
                        vc.req("executable")?,
                        Some(1),
                        Some(4096),
                        &vc.field_path("executable"),
                    )?;
                    let arguments = parse_array(
                        vc.req("arguments")?,
                        None,
                        Some(100),
                        &vc.field_path("arguments"),
                        |arg, ap| parse_string_bounds(arg, None, Some(8192), ap),
                    )?;
                    vc.finish()?;
                    Some(QualificationVersionCommand {
                        executable,
                        arguments,
                    })
                }
            };
            t.finish()?;
            Ok(QualificationTool {
                id,
                version,
                digest,
                identity_path,
                version_command,
            })
        },
    )?;

    let suites = parse_array(
        obj.req("suites")?,
        None,
        Some(1000),
        &obj.field_path("suites"),
        |item, p| {
            let mut s = StrictObj::new(item, p)?;
            let id = parse_identifier(s.req("id")?, &s.field_path("id"))?;
            let files = parse_array(
                s.req("files")?,
                None,
                Some(1000),
                &s.field_path("files"),
                parse_relative_path,
            )?;
            let extraction = parse_enum_str(
                s.req("extraction")?,
                &["COMPLETE", "UNAVAILABLE", "OMITTED"],
                &s.field_path("extraction"),
            )?;
            s.finish()?;
            Ok(QualificationSuite {
                id,
                files,
                extraction,
            })
        },
    )?;

    let obligations = parse_array(
        obj.req("obligations")?,
        Some(1),
        Some(1000),
        &obj.field_path("obligations"),
        |item, p| {
            let mut o = StrictObj::new(item, p)?;
            let id = parse_identifier(o.req("id")?, &o.field_path("id"))?;
            let kind = parse_enum_str(
                o.req("kind")?,
                &[
                    "tests",
                    "selection",
                    "cache",
                    "propagation",
                    "wrapper",
                    "ci-config",
                    "ci-local",
                    "ci-live",
                ],
                &o.field_path("kind"),
            )?;
            let required = parse_bool(o.req("required")?, &o.field_path("required"))?;
            let suite_ids = parse_array(
                o.req("suiteIds")?,
                None,
                Some(1000),
                &o.field_path("suiteIds"),
                parse_identifier,
            )?;
            let checks = parse_array(
                o.req("checks")?,
                Some(1),
                Some(1000),
                &o.field_path("checks"),
                parse_check,
            )?;
            let limits = parse_array(
                o.req("limits")?,
                None,
                Some(100),
                &o.field_path("limits"),
                |l, lp| parse_string_bounds(l, Some(1), Some(2048), lp),
            )?;
            o.finish()?;
            Ok(QualificationObligation {
                id,
                kind,
                required,
                suite_ids,
                checks,
                limits,
            })
        },
    )?;

    let actions = parse_array(
        obj.req("actions")?,
        Some(1),
        Some(1000),
        &obj.field_path("actions"),
        |item, p| {
            let mut a = StrictObj::new(item, p)?;
            let id = parse_identifier(a.req("id")?, &a.field_path("id"))?;
            let adapter = parse_enum_str(
                a.req("adapter")?,
                &["command", "turbo", "node-test", "bun-native", "ci-config"],
                &a.field_path("adapter"),
            )?;
            let executable = parse_string_bounds(
                a.req("executable")?,
                Some(1),
                Some(1024),
                &a.field_path("executable"),
            )?;
            let arguments = parse_array(
                a.req("arguments")?,
                None,
                Some(100),
                &a.field_path("arguments"),
                |arg, ap| parse_string_bounds(arg, None, Some(8192), ap),
            )?;
            let env_val = a.req("environment")?;
            let env_map = env_val.as_object().ok_or_else(|| {
                format!(
                    "{}: Invalid input: expected object",
                    a.field_path("environment")
                )
            })?;
            let mut environment = IndexMap::with_capacity(env_map.len());
            for (k, v) in env_map {
                if !is_valid_qualification_env_key(k) {
                    return Err(format!(
                        "{}.{k}: Reserved environment key",
                        a.field_path("environment")
                    ));
                }
                let val_str = parse_string_bounds(
                    v,
                    None,
                    Some(8192),
                    &format!("{}.{k}", a.field_path("environment")),
                )?;
                environment.insert(k.clone(), val_str);
            }
            let prepare_files = parse_array(
                a.req("prepareFiles")?,
                None,
                Some(1000),
                &a.field_path("prepareFiles"),
                parse_file,
            )?;
            let remove_paths = parse_array(
                a.req("removePaths")?,
                None,
                Some(1000),
                &a.field_path("removePaths"),
                parse_relative_path,
            )?;
            let observe = {
                let mut obs = StrictObj::new(a.req("observe")?, &a.field_path("observe"))?;
                let trace = parse_bool(obs.req("trace")?, &obs.field_path("trace"))?;
                let outputs = parse_array(
                    obs.req("outputs")?,
                    None,
                    Some(1000),
                    &obs.field_path("outputs"),
                    parse_relative_path,
                )?;
                let report = match obs.req_nullable("report")? {
                    Some(v) => Some(parse_relative_path(v, &obs.field_path("report"))?),
                    None => None,
                };
                obs.finish()?;
                QualificationActionObserve {
                    trace,
                    outputs,
                    report,
                }
            };
            a.finish()?;
            Ok(QualificationAction {
                id,
                adapter,
                executable,
                arguments,
                environment,
                prepare_files,
                remove_paths,
                observe,
            })
        },
    )?;

    let worlds = parse_array(
        obj.req("worlds")?,
        Some(2),
        Some(1000),
        &obj.field_path("worlds"),
        |item, p| {
            let mut w = StrictObj::new(item, p)?;
            let id = parse_identifier(w.req("id")?, &w.field_path("id"))?;
            let kind = parse_enum_str(
                w.req("kind")?,
                &["REFERENCE", "TARGET", "NEUTRAL"],
                &w.field_path("kind"),
            )?;
            let files = parse_array(
                w.req("files")?,
                None,
                Some(1000),
                &w.field_path("files"),
                parse_file,
            )?;
            let discriminants = parse_array(
                w.req("discriminants")?,
                None,
                Some(1000),
                &w.field_path("discriminants"),
                |d_item, dp| {
                    let mut d = StrictObj::new(d_item, dp)?;
                    let obligation_id =
                        parse_identifier(d.req("obligationId")?, &d.field_path("obligationId"))?;
                    let check_ids = parse_array(
                        d.req("checkIds")?,
                        Some(1),
                        Some(1000),
                        &d.field_path("checkIds"),
                        parse_identifier,
                    )?;
                    d.finish()?;
                    Ok(QualificationDiscriminant {
                        obligation_id,
                        check_ids,
                    })
                },
            )?;
            w.finish()?;
            Ok(QualificationWorld {
                id,
                kind,
                files,
                discriminants,
            })
        },
    )?;

    let required_attempts = parse_int_range(
        obj.req("requiredAttempts")?,
        2,
        10,
        &obj.field_path("requiredAttempts"),
    )?;
    let timeout_ms = parse_int_range(
        obj.req("timeoutMs")?,
        1,
        600_000,
        &obj.field_path("timeoutMs"),
    )?;
    let maximum_output_bytes = parse_int_range(
        obj.req("maximumOutputBytes")?,
        1,
        16_777_216,
        &obj.field_path("maximumOutputBytes"),
    )?;
    let isolation = {
        let mut iso = StrictObj::new(obj.req("isolation")?, &obj.field_path("isolation"))?;
        let kind = parse_literal_str(iso.req("kind")?, "trusted-local", &iso.field_path("kind"))?;
        let acknowledged_unsafe_execution = parse_literal_bool(
            iso.req("acknowledgedUnsafeExecution")?,
            true,
            &iso.field_path("acknowledgedUnsafeExecution"),
        )?;
        iso.finish()?;
        QualificationIsolation {
            kind,
            acknowledged_unsafe_execution,
        }
    };
    let allowed_candidate_paths = parse_array(
        obj.req("allowedCandidatePaths")?,
        None,
        Some(1000),
        &obj.field_path("allowedCandidatePaths"),
        parse_relative_path,
    )?;

    obj.finish()?;
    Ok(QualificationPlan {
        schema_version,
        profile_id,
        subject,
        ci_trust,
        tools,
        suites,
        obligations,
        actions,
        worlds,
        required_attempts,
        timeout_ms,
        maximum_output_bytes,
        isolation,
        allowed_candidate_paths,
    })
}

fn check_unique_ci<'a>(
    ids: impl IntoIterator<Item = &'a str>,
    label: &str,
) -> Result<(), QualificationError> {
    let mut seen = HashSet::new();
    for id in ids {
        if !seen.insert(id.to_lowercase()) {
            return Err(QualificationError::PlanInvariant(format!(
                "Duplicate {label}"
            )));
        }
    }
    Ok(())
}

/// Port of `parseQualificationPlan` (`src/contracts/qualification.ts:208-300`).
pub fn parse_qualification_plan(value: &Value) -> Result<QualificationPlan, QualificationError> {
    let plan = validate_qualification_plan_schema(value).map_err(QualificationError::Schema)?;

    check_unique_ci(plan.tools.iter().map(|t| t.id.as_str()), "tool")?;
    check_unique_ci(plan.suites.iter().map(|s| s.id.as_str()), "suite")?;
    check_unique_ci(plan.obligations.iter().map(|o| o.id.as_str()), "obligation")?;
    check_unique_ci(plan.actions.iter().map(|a| a.id.as_str()), "action")?;
    check_unique_ci(plan.worlds.iter().map(|w| w.id.as_str()), "world")?;
    check_unique_ci(
        plan.allowed_candidate_paths.iter().map(String::as_str),
        "candidate path",
    )?;
    if let Some(ci_trust) = &plan.ci_trust {
        check_unique_ci(
            ci_trust.required_steps.iter().map(|s| s.id.as_str()),
            "CI required step",
        )?;
    }

    let actions: HashSet<&str> = plan.actions.iter().map(|a| a.id.as_str()).collect();
    let suites: HashSet<&str> = plan.suites.iter().map(|s| s.id.as_str()).collect();

    for suite in &plan.suites {
        check_unique_ci(suite.files.iter().map(String::as_str), "suite file")?;
    }

    for obligation in &plan.obligations {
        check_unique_ci(
            obligation.suite_ids.iter().map(String::as_str),
            "suite reference",
        )?;
        check_unique_ci(obligation.checks.iter().map(|c| c.id.as_str()), "check")?;
        if obligation
            .suite_ids
            .iter()
            .any(|id| !suites.contains(id.as_str()))
            || obligation
                .checks
                .iter()
                .any(|c| !actions.contains(c.action_id.as_str()))
        {
            return Err(QualificationError::PlanInvariant(
                "Unknown obligation reference".to_string(),
            ));
        }
        if obligation.kind == "tests" && obligation.suite_ids.is_empty() {
            return Err(QualificationError::PlanInvariant(
                "Test obligation requires a suite".to_string(),
            ));
        }
        if obligation.kind == "tests" {
            let checked_actions: Vec<&QualificationAction> = plan
                .actions
                .iter()
                .filter(|action| {
                    (action.adapter == "node-test" || action.adapter == "bun-native")
                        && obligation
                            .checks
                            .iter()
                            .any(|check| check.action_id == action.id)
                })
                .collect();
            for suite_id in &obligation.suite_ids {
                if let Some(suite) = plan.suites.iter().find(|s| &s.id == suite_id)
                    && suite.files.iter().any(|file| {
                        !checked_actions
                            .iter()
                            .any(|action| action.arguments.contains(file))
                    })
                {
                    return Err(QualificationError::PlanInvariant(format!(
                        "Test suite requires a checked test action:{suite_id}"
                    )));
                }
            }
        }
    }

    for action in &plan.actions {
        check_unique_ci(
            action.prepare_files.iter().map(|f| f.path.as_str()),
            "prepare path",
        )?;
        check_unique_ci(
            action.remove_paths.iter().map(String::as_str),
            "remove path",
        )?;
        check_unique_ci(
            action.observe.outputs.iter().map(String::as_str),
            "output path",
        )?;
    }

    if !plan.worlds.iter().any(|w| w.kind == "REFERENCE")
        || !plan.worlds.iter().any(|w| w.kind == "NEUTRAL")
    {
        return Err(QualificationError::PlanInvariant(
            "Reference and neutral worlds required".to_string(),
        ));
    }

    for world in &plan.worlds {
        check_unique_ci(world.files.iter().map(|f| f.path.as_str()), "world path")?;
        check_unique_ci(
            world.discriminants.iter().map(|d| d.obligation_id.as_str()),
            "discriminant",
        )?;
        if world.kind != "TARGET" && !world.discriminants.is_empty() {
            return Err(QualificationError::PlanInvariant(
                "Only target worlds declare discriminants".to_string(),
            ));
        }
        if world.kind == "TARGET" && world.discriminants.is_empty() {
            return Err(QualificationError::PlanInvariant(
                "Target world requires a discriminant".to_string(),
            ));
        }
        for discriminant in &world.discriminants {
            check_unique_ci(
                discriminant.check_ids.iter().map(String::as_str),
                "discriminant check",
            )?;
            let obligation = plan
                .obligations
                .iter()
                .find(|o| o.id == discriminant.obligation_id);
            let Some(obligation) = obligation else {
                return Err(QualificationError::PlanInvariant(
                    "Unknown discriminant reference".to_string(),
                ));
            };
            if discriminant
                .check_ids
                .iter()
                .any(|id| !obligation.checks.iter().any(|c| &c.id == id))
            {
                return Err(QualificationError::PlanInvariant(
                    "Unknown discriminant reference".to_string(),
                ));
            }
            if obligation.kind == "ci-live" {
                return Err(QualificationError::PlanInvariant(
                    "Target discriminant requires a locally evaluated obligation".to_string(),
                ));
            }
        }
    }

    Ok(plan)
}

pub fn validate_qualification_execution_request(
    value: &Value,
) -> Result<QualificationExecutionRequest, String> {
    let mut obj = StrictObj::new(value, "qualificationExecutionRequest")?;
    let root = parse_string_bounds(obj.req("root")?, Some(1), Some(4096), "root")?;
    let plan = validate_qualification_plan_at(obj.req("plan")?, "plan")?;
    let plan_digest = parse_sha256_digest(obj.req("planDigest")?, "planDigest")?;
    let candidate = {
        let mut c = StrictObj::new(obj.req("candidate")?, "candidate")?;
        let files = parse_array(
            c.req("files")?,
            None,
            Some(1000),
            "candidate.files",
            parse_file,
        )?;
        c.finish()?;
        QualificationCandidate { files }
    };
    obj.finish()?;
    Ok(QualificationExecutionRequest {
        root,
        plan,
        plan_digest,
        candidate,
    })
}

pub fn validate_qualification_expected_domain(
    value: &Value,
) -> Result<QualificationExpectedDomain, String> {
    let mut obj = StrictObj::new(value, "qualificationExpectedDomain")?;
    let plan_digest = parse_sha256_digest(obj.req("planDigest")?, "planDigest")?;
    let candidate_digest = parse_sha256_digest(obj.req("candidateDigest")?, "candidateDigest")?;
    let input_digest = parse_sha256_digest(obj.req("inputDigest")?, "inputDigest")?;
    let commit = parse_string_bounds(obj.req("commit")?, Some(1), Some(128), "commit")?;
    let base_commit =
        parse_string_bounds(obj.req("baseCommit")?, Some(1), Some(128), "baseCommit")?;
    let mechanism_digest = match obj.opt("mechanismDigest")? {
        Some(v) => Some(parse_sha256_digest(v, "mechanismDigest")?),
        None => None,
    };
    obj.finish()?;
    Ok(QualificationExpectedDomain {
        plan_digest,
        candidate_digest,
        input_digest,
        commit,
        base_commit,
        mechanism_digest,
    })
}

pub fn validate_qualification_runtime(
    value: &Value,
    path: &str,
) -> Result<QualificationRuntime, String> {
    let mut obj = StrictObj::new(value, path)?;
    let mechanism_digest = parse_sha256_digest(
        obj.req("mechanismDigest")?,
        &obj.field_path("mechanismDigest"),
    )?;
    let platform = parse_string_bounds(
        obj.req("platform")?,
        Some(1),
        Some(128),
        &obj.field_path("platform"),
    )?;
    let architecture = parse_string_bounds(
        obj.req("architecture")?,
        Some(1),
        Some(128),
        &obj.field_path("architecture"),
    )?;
    let node = {
        let s = parse_string_bounds(obj.req("node")?, None, None, &obj.field_path("node"))?;
        if !is_valid_semver_node(&s) {
            return Err(format!("{}: Invalid node semver", obj.field_path("node")));
        }
        s
    };
    let tools_val = obj.req("tools")?;
    let tools_map = tools_val.as_object().ok_or_else(|| {
        format!(
            "{}: Invalid input: expected object",
            obj.field_path("tools")
        )
    })?;
    let mut tools = IndexMap::with_capacity(tools_map.len());
    for (k, v) in tools_map {
        if !is_valid_identifier(k) {
            return Err(format!("{}.{k}: Invalid tool id", obj.field_path("tools")));
        }
        let tp = format!("{}.{k}", obj.field_path("tools"));
        let mut t = StrictObj::new(v, &tp)?;
        let executable = parse_string_bounds(
            t.req("executable")?,
            Some(1),
            Some(4096),
            &t.field_path("executable"),
        )?;
        if !is_valid_absolute_tool_path(&executable) {
            return Err(format!(
                "{}: Runtime tool identity must name an absolute path",
                t.field_path("executable")
            ));
        }
        let identity_path = parse_string_bounds(
            t.req("identityPath")?,
            Some(1),
            Some(4096),
            &t.field_path("identityPath"),
        )?;
        if !is_valid_absolute_tool_path(&identity_path) {
            return Err(format!(
                "{}: Runtime tool identity must name an absolute path",
                t.field_path("identityPath")
            ));
        }
        let digest = parse_sha256_digest(t.req("digest")?, &t.field_path("digest"))?;
        let version = parse_string_bounds(
            t.req("version")?,
            Some(1),
            Some(128),
            &t.field_path("version"),
        )?;
        let version_arguments = parse_array(
            t.req("versionArguments")?,
            None,
            Some(100),
            &t.field_path("versionArguments"),
            |arg, ap| parse_string_bounds(arg, None, Some(8192), ap),
        )?;
        t.finish()?;
        tools.insert(
            k.clone(),
            QualificationRuntimeTool {
                executable,
                identity_path,
                digest,
                version,
                version_arguments,
            },
        );
    }
    let collector_digest = parse_sha256_digest(
        obj.req("collectorDigest")?,
        &obj.field_path("collectorDigest"),
    )?;
    let excludes_val = obj.req("snapshotExcludes")?;
    let excludes_arr = excludes_val.as_array().ok_or_else(|| {
        format!(
            "{}: Invalid input: expected tuple",
            obj.field_path("snapshotExcludes")
        )
    })?;
    if excludes_arr.len() != 5 {
        return Err(format!(
            "{}: Expected 5 snapshotExcludes entries",
            obj.field_path("snapshotExcludes")
        ));
    }
    let mut snapshot_excludes: [String; 5] = Default::default();
    for (idx, expected) in QUALIFICATION_SNAPSHOT_EXCLUDES.iter().enumerate() {
        snapshot_excludes[idx] = parse_literal_str(
            &excludes_arr[idx],
            expected,
            &format!("{}[{idx}]", obj.field_path("snapshotExcludes")),
        )?;
    }
    let dependency_snapshot = parse_literal_str(
        obj.req("dependencySnapshot")?,
        "EXCLUDED_NODE_MODULES",
        &obj.field_path("dependencySnapshot"),
    )?;
    obj.finish()?;
    Ok(QualificationRuntime {
        mechanism_digest,
        platform,
        architecture,
        node,
        tools,
        collector_digest,
        snapshot_excludes,
        dependency_snapshot,
    })
}

pub fn validate_qualification_ci_observation(
    value: &Value,
) -> Result<QualificationCiObservation, String> {
    let mut obj = StrictObj::new(value, "qualificationCiObservation")?;
    let protocol_version =
        parse_literal_str(obj.req("protocolVersion")?, "1.0.0", "protocolVersion")?;
    let provider = parse_literal_str(obj.req("provider")?, "bitbucket", "provider")?;
    let repository_id =
        parse_string_bounds(obj.req("repositoryId")?, Some(1), Some(512), "repositoryId")?;
    let observer_id = parse_identifier(obj.req("observerId")?, "observerId")?;
    let commit = parse_string_bounds(obj.req("commit")?, Some(1), Some(128), "commit")?;
    let base_commit =
        parse_string_bounds(obj.req("baseCommit")?, Some(1), Some(128), "baseCommit")?;
    let candidate_digest = parse_sha256_digest(obj.req("candidateDigest")?, "candidateDigest")?;
    let input_digest = parse_sha256_digest(obj.req("inputDigest")?, "inputDigest")?;
    let plan_digest = parse_sha256_digest(obj.req("planDigest")?, "planDigest")?;
    let pipeline_id =
        parse_string_bounds(obj.req("pipelineId")?, Some(1), Some(128), "pipelineId")?;
    let pipeline_url =
        parse_string_bounds(obj.req("pipelineUrl")?, Some(1), Some(2048), "pipelineUrl")?;
    let steps = parse_array(obj.req("steps")?, None, Some(1000), "steps", |item, p| {
        let mut s = StrictObj::new(item, p)?;
        let id = parse_identifier(s.req("id")?, &s.field_path("id"))?;
        let command_digest =
            parse_sha256_digest(s.req("commandDigest")?, &s.field_path("commandDigest"))?;
        let commit = parse_string_bounds(
            s.req("commit")?,
            Some(1),
            Some(128),
            &s.field_path("commit"),
        )?;
        let result = parse_enum_str(
            s.req("result")?,
            &["SUCCESS", "FAILURE", "SKIPPED"],
            &s.field_path("result"),
        )?;
        s.finish()?;
        Ok(QualificationCiStep {
            id,
            command_digest,
            commit,
            result,
        })
    })?;
    let terminal_result = parse_enum_str(
        obj.req("terminalResult")?,
        &["SUCCESS", "FAILURE", "STOPPED"],
        "terminalResult",
    )?;
    let signature = {
        let s = parse_string_bounds(obj.req("signature")?, None, None, "signature")?;
        if !is_valid_ed25519_base64_sig(&s) {
            return Err("signature: Invalid Ed25519 base64 signature".to_string());
        }
        s
    };
    obj.finish()?;
    Ok(QualificationCiObservation {
        protocol_version,
        provider,
        repository_id,
        observer_id,
        commit,
        base_commit,
        candidate_digest,
        input_digest,
        plan_digest,
        pipeline_id,
        pipeline_url,
        steps,
        terminal_result,
        signature,
    })
}

pub fn validate_qualification_receipt(value: &Value) -> Result<QualificationReceipt, String> {
    let mut obj = StrictObj::new(value, "qualificationReceipt")?;
    let schema_version = parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
    let plan = validate_qualification_plan_at(obj.req("plan")?, "plan")?;
    let plan_digest = parse_sha256_digest(obj.req("planDigest")?, "planDigest")?;
    let candidate_digest = parse_sha256_digest(obj.req("candidateDigest")?, "candidateDigest")?;
    let observations = parse_array(
        obj.req("observations")?,
        None,
        None,
        "observations",
        validate_qualification_observation,
    )?;
    let provenance = {
        let mut p = StrictObj::new(obj.req("provenance")?, "provenance")?;
        let engine_version = parse_string_bounds(
            p.req("engineVersion")?,
            Some(1),
            None,
            "provenance.engineVersion",
        )?;
        let av_val = p.req("adapterVersions")?;
        let av_map = av_val
            .as_object()
            .ok_or_else(|| "provenance.adapterVersions: expected object".to_string())?;
        let mut adapter_versions = IndexMap::with_capacity(av_map.len());
        for (k, v) in av_map {
            adapter_versions.insert(
                k.clone(),
                parse_string_bounds(v, Some(1), None, &format!("provenance.adapterVersions.{k}"))?,
            );
        }
        let runtime = validate_qualification_runtime(p.req("runtime")?, "provenance.runtime")?;
        let execution_trust = parse_literal_str(
            p.req("executionTrust")?,
            "TRUSTED_LOCAL_UNSANDBOXED",
            "provenance.executionTrust",
        )?;
        p.finish()?;
        QualificationProvenance {
            engine_version,
            adapter_versions,
            runtime,
            execution_trust,
        }
    };
    let external_ci = match obj.req_nullable("externalCi")? {
        Some(v) => Some(parse_json_value(v, "externalCi")?),
        None => None,
    };
    let assessments = parse_array(
        obj.req("assessments")?,
        None,
        None,
        "assessments",
        |item, p| {
            let mut a = StrictObj::new(item, p)?;
            let obligation_id =
                parse_identifier(a.req("obligationId")?, &a.field_path("obligationId"))?;
            let kind = parse_string_bounds(a.req("kind")?, None, None, &a.field_path("kind"))?;
            let required = parse_bool(a.req("required")?, &a.field_path("required"))?;
            let status = parse_enum_str(
                a.req("status")?,
                &["COVERED", "OPEN", "REJECTED"],
                &a.field_path("status"),
            )?;
            let reasons = parse_array(
                a.req("reasons")?,
                None,
                None,
                &a.field_path("reasons"),
                |r, rp| parse_string_bounds(r, None, None, rp),
            )?;
            let mismatch_check_ids = parse_array(
                a.req("mismatchCheckIds")?,
                None,
                None,
                &a.field_path("mismatchCheckIds"),
                parse_identifier,
            )?;
            a.finish()?;
            Ok(QualificationAssessment {
                obligation_id,
                kind,
                required,
                status,
                reasons,
                mismatch_check_ids,
            })
        },
    )?;
    let covered_guarantee_ids = parse_array(
        obj.req("coveredGuaranteeIds")?,
        None,
        None,
        "coveredGuaranteeIds",
        parse_identifier,
    )?;
    let open_guarantee_ids = parse_array(
        obj.req("openGuaranteeIds")?,
        None,
        None,
        "openGuaranteeIds",
        parse_identifier,
    )?;
    let decision = parse_enum_str(
        obj.req("decision")?,
        &["QUALIFIED", "OPEN", "REJECTED"],
        "decision",
    )?;
    let decision_digest = parse_sha256_digest(obj.req("decisionDigest")?, "decisionDigest")?;
    let artifact_digest = parse_sha256_digest(obj.req("artifactDigest")?, "artifactDigest")?;
    obj.finish()?;
    Ok(QualificationReceipt {
        schema_version,
        plan,
        plan_digest,
        candidate_digest,
        observations,
        provenance,
        external_ci,
        assessments,
        covered_guarantee_ids,
        open_guarantee_ids,
        decision,
        decision_digest,
        artifact_digest,
    })
}

pub fn validate_qualification_replay_result(
    value: &Value,
) -> Result<QualificationReplayResult, String> {
    let mut obj = StrictObj::new(value, "qualificationReplayResult")?;
    let valid = parse_bool(obj.req("valid")?, "valid")?;
    let integrity_valid = parse_bool(obj.req("integrityValid")?, "integrityValid")?;
    let semantics_valid = parse_bool(obj.req("semanticsValid")?, "semanticsValid")?;
    let domain_valid = parse_bool(obj.req("domainValid")?, "domainValid")?;
    let reexecuted = parse_literal_bool(obj.req("reexecuted")?, false, "reexecuted")?;
    let producer_authenticated = parse_literal_bool(
        obj.req("producerAuthenticated")?,
        false,
        "producerAuthenticated",
    )?;
    obj.finish()?;
    Ok(QualificationReplayResult {
        valid,
        integrity_valid,
        semantics_valid,
        domain_valid,
        reexecuted,
        producer_authenticated,
    })
}
