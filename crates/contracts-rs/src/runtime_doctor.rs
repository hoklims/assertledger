//! Port of `src/contracts/runtime-doctor.ts`.

#![forbid(unsafe_code)]

use crate::validate::{
    StrictObj, parse_array, parse_enum_str, parse_literal_str, parse_null, parse_string_bounds,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

pub const RUNTIME_DOCTOR_REASON_CODES_V1: &[&str] = &[
    "RUNTIME_ADAPTER_UNSUPPORTED",
    "RUNTIME_CONFIGURATION_BLOCKED",
    "RUNTIME_CONFIGURATION_STALE",
    "RUNTIME_CONFIGURATION_UNAVAILABLE",
    "RUNTIME_DEPENDENCY_UNAVAILABLE",
    "RUNTIME_EXECUTABLE_UNAVAILABLE",
    "RUNTIME_EXECUTION_NOT_AUTHORIZED",
    "RUNTIME_NODE_VERSION_UNSUPPORTED",
    "RUNTIME_PREFLIGHT_FAILED",
    "RUNTIME_REPOSITORY_TESTS_NOT_EXECUTED",
    "RUNTIME_TEMPORARY_WORKSPACE_UNAVAILABLE",
];

pub const RUNTIME_DOCTOR_REASON_CODES_V2: &[&str] = &[
    "RUNTIME_ADAPTER_UNSUPPORTED",
    "RUNTIME_CONFIGURATION_BLOCKED",
    "RUNTIME_CONFIGURATION_STALE",
    "RUNTIME_CONFIGURATION_UNAVAILABLE",
    "RUNTIME_DEPENDENCY_UNAVAILABLE",
    "RUNTIME_EXECUTABLE_UNAVAILABLE",
    "RUNTIME_EXECUTION_NOT_AUTHORIZED",
    "RUNTIME_NODE_VERSION_UNSUPPORTED",
    "RUNTIME_PREFLIGHT_FAILED",
    "RUNTIME_REPOSITORY_TESTS_NOT_EXECUTED",
    "RUNTIME_TEMPORARY_WORKSPACE_UNAVAILABLE",
    "RUNTIME_BUN_VERSION_UNSUPPORTED",
    "RUNTIME_BUN_EXECUTABLE_UNAVAILABLE",
    "RUNTIME_BUN_DEPENDENCY_UNAVAILABLE",
    "RUNTIME_BUN_PREFLIGHT_FAILED",
];

const RUNTIME_DOCTOR_CHECK_IDS: &[&str] = &[
    "authorization",
    "configuration",
    "adapter",
    "executable",
    "dependencies",
    "temporary-workspace",
    "synthetic-preflight",
    "repository-campaign",
];

const EXECUTED_CHECK_ORDER: &[&str] = &[
    "authorization",
    "configuration",
    "adapter",
    "executable",
    "dependencies",
    "temporary-workspace",
    "synthetic-preflight",
];

const V1_LIMITATION: &str = "Runtime doctor uses controlled synthetic node:test probes and does not run repository tests or prove campaign evidence.";
const V2_LIMITATION: &str = "Runtime doctor uses controlled synthetic Bun callback probes and does not run repository tests or prove campaign evidence.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeDoctorCheck {
    pub id: String,
    pub status: String,
    pub reason_code: Option<String>,
    pub summary: String,
    pub next_action: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeDoctorResult {
    pub schema_version: String,
    pub status: String,
    pub execution_mode: String,
    pub repository_root: String,
    pub adapter: Option<String>,
    pub node_version: Option<String>,
    pub checks: Vec<RuntimeDoctorCheck>,
    pub reason_codes: Vec<String>,
    pub limitations: [String; 1],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeDoctorResultV2 {
    pub schema_version: String,
    pub status: String,
    pub execution_mode: String,
    pub repository_root: String,
    pub adapter: Option<String>,
    pub node_version: Option<()>,
    pub bun_version: Option<String>,
    pub checks: Vec<RuntimeDoctorCheck>,
    pub reason_codes: Vec<String>,
    pub limitations: [String; 1],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionedRuntimeDoctorResult {
    V1(RuntimeDoctorResult),
    V2(RuntimeDoctorResultV2),
}

/// Error returned by `parse_runtime_doctor_result*`: distinguishes schema (`ZodError`) from
/// post-parse invariant (`TypeError("RUNTIME_DOCTOR_RESULT_INVALID")`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeDoctorError {
    Schema(String),
    InvariantInvalid,
}

impl fmt::Display for RuntimeDoctorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Schema(msg) => write!(f, "{msg}"),
            Self::InvariantInvalid => write!(f, "RUNTIME_DOCTOR_RESULT_INVALID"),
        }
    }
}

impl std::error::Error for RuntimeDoctorError {}

fn parse_check(
    value: &Value,
    reason_codes: &[&str],
    path: &str,
) -> Result<RuntimeDoctorCheck, String> {
    let mut obj = StrictObj::new(value, path)?;
    let id = parse_enum_str(
        obj.req("id")?,
        RUNTIME_DOCTOR_CHECK_IDS,
        &obj.field_path("id"),
    )?;
    let status = parse_enum_str(
        obj.req("status")?,
        &["PASS", "BLOCKED", "LIMITATION"],
        &obj.field_path("status"),
    )?;
    let reason_code = match obj.req_nullable("reasonCode")? {
        Some(v) => Some(parse_enum_str(
            v,
            reason_codes,
            &obj.field_path("reasonCode"),
        )?),
        None => None,
    };
    let summary = parse_string_bounds(
        obj.req("summary")?,
        Some(1),
        None,
        &obj.field_path("summary"),
    )?;
    let next_action = match obj.req_nullable("nextAction")? {
        Some(v) => Some(parse_string_bounds(
            v,
            Some(1),
            None,
            &obj.field_path("nextAction"),
        )?),
        None => None,
    };
    obj.finish()?;
    Ok(RuntimeDoctorCheck {
        id,
        status,
        reason_code,
        summary,
        next_action,
    })
}

fn validate_doctor_invariants(
    status: &str,
    checks: &[RuntimeDoctorCheck],
    reason_codes: &[String],
    adapter_present: bool,
    runtime_version_present: bool,
) -> Result<(), RuntimeDoctorError> {
    let Some((limitation, executed)) = checks.split_last() else {
        return Err(RuntimeDoctorError::InvariantInvalid);
    };
    if executed.is_empty() || executed.len() > EXECUTED_CHECK_ORDER.len() {
        return Err(RuntimeDoctorError::InvariantInvalid);
    }
    for (idx, check) in executed.iter().enumerate() {
        if check.id != EXECUTED_CHECK_ORDER[idx] {
            return Err(RuntimeDoctorError::InvariantInvalid);
        }
    }
    if limitation.id != "repository-campaign"
        || limitation.status != "LIMITATION"
        || limitation.reason_code.as_deref() != Some("RUNTIME_REPOSITORY_TESTS_NOT_EXECUTED")
        || limitation.next_action.is_none()
    {
        return Err(RuntimeDoctorError::InvariantInvalid);
    }
    let Some((terminal, prior)) = executed.split_last() else {
        return Err(RuntimeDoctorError::InvariantInvalid);
    };
    let ready = status == "READY";
    let status_invalid = if ready {
        executed.len() != EXECUTED_CHECK_ORDER.len()
            || executed.iter().any(|entry| {
                entry.status != "PASS" || entry.reason_code.is_some() || entry.next_action.is_some()
            })
            || !reason_codes.is_empty()
    } else {
        terminal.status != "BLOCKED"
            || terminal.reason_code.is_none()
            || terminal.next_action.is_none()
            || prior.iter().any(|entry| {
                entry.status != "PASS" || entry.reason_code.is_some() || entry.next_action.is_some()
            })
            || reason_codes.len() != 1
            || reason_codes.first().map(String::as_str) != terminal.reason_code.as_deref()
    };
    if status_invalid
        || adapter_present != (executed.len() >= 4)
        || runtime_version_present != (executed.len() >= 5)
    {
        return Err(RuntimeDoctorError::InvariantInvalid);
    }
    Ok(())
}

pub fn parse_runtime_doctor_result(
    value: &Value,
) -> Result<RuntimeDoctorResult, RuntimeDoctorError> {
    let parse_schema = || -> Result<RuntimeDoctorResult, String> {
        let mut obj = StrictObj::new(value, "runtimeDoctorResult")?;
        let schema_version =
            parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
        let status = parse_enum_str(obj.req("status")?, &["READY", "BLOCKED"], "status")?;
        let execution_mode = parse_literal_str(
            obj.req("executionMode")?,
            "UNSANDBOXED_TRUSTED_LOCAL",
            "executionMode",
        )?;
        let repository_root =
            parse_string_bounds(obj.req("repositoryRoot")?, Some(1), None, "repositoryRoot")?;
        let adapter = match obj.req_nullable("adapter")? {
            Some(v) => Some(parse_literal_str(v, "node:test", "adapter")?),
            None => None,
        };
        let node_version = match obj.req_nullable("nodeVersion")? {
            Some(v) => Some(parse_string_bounds(v, Some(1), None, "nodeVersion")?),
            None => None,
        };
        let checks = parse_array(obj.req("checks")?, Some(2), None, "checks", |item, p| {
            parse_check(item, RUNTIME_DOCTOR_REASON_CODES_V1, p)
        })?;
        let reason_codes = parse_array(
            obj.req("reasonCodes")?,
            None,
            None,
            "reasonCodes",
            |item, p| parse_enum_str(item, RUNTIME_DOCTOR_REASON_CODES_V1, p),
        )?;
        let lim_vec = parse_array(
            obj.req("limitations")?,
            Some(1),
            Some(1),
            "limitations",
            |item, p| parse_literal_str(item, V1_LIMITATION, p),
        )?;
        let limitations = [lim_vec
            .into_iter()
            .next()
            .ok_or_else(|| "limitations: expected 1 item".to_string())?];
        obj.finish()?;
        Ok(RuntimeDoctorResult {
            schema_version,
            status,
            execution_mode,
            repository_root,
            adapter,
            node_version,
            checks,
            reason_codes,
            limitations,
        })
    };

    let parsed = parse_schema().map_err(RuntimeDoctorError::Schema)?;
    validate_doctor_invariants(
        &parsed.status,
        &parsed.checks,
        &parsed.reason_codes,
        parsed.adapter.as_deref() == Some("node:test"),
        parsed.node_version.is_some(),
    )?;
    Ok(parsed)
}

pub fn parse_runtime_doctor_result_v2(
    value: &Value,
) -> Result<RuntimeDoctorResultV2, RuntimeDoctorError> {
    let parse_schema = || -> Result<RuntimeDoctorResultV2, String> {
        let mut obj = StrictObj::new(value, "runtimeDoctorResultV2")?;
        let schema_version =
            parse_literal_str(obj.req("schemaVersion")?, "2.0.0", "schemaVersion")?;
        let status = parse_enum_str(obj.req("status")?, &["READY", "BLOCKED"], "status")?;
        let execution_mode = parse_literal_str(
            obj.req("executionMode")?,
            "UNSANDBOXED_TRUSTED_LOCAL",
            "executionMode",
        )?;
        let repository_root =
            parse_string_bounds(obj.req("repositoryRoot")?, Some(1), None, "repositoryRoot")?;
        let adapter = match obj.req_nullable("adapter")? {
            Some(v) => Some(parse_literal_str(v, "bun:test", "adapter")?),
            None => None,
        };
        parse_null(obj.req("nodeVersion")?, "nodeVersion")?;
        let bun_version = match obj.req_nullable("bunVersion")? {
            Some(v) => Some(parse_string_bounds(v, Some(1), None, "bunVersion")?),
            None => None,
        };
        let checks = parse_array(obj.req("checks")?, Some(2), None, "checks", |item, p| {
            parse_check(item, RUNTIME_DOCTOR_REASON_CODES_V2, p)
        })?;
        let reason_codes = parse_array(
            obj.req("reasonCodes")?,
            None,
            None,
            "reasonCodes",
            |item, p| parse_enum_str(item, RUNTIME_DOCTOR_REASON_CODES_V2, p),
        )?;
        let lim_vec = parse_array(
            obj.req("limitations")?,
            Some(1),
            Some(1),
            "limitations",
            |item, p| parse_literal_str(item, V2_LIMITATION, p),
        )?;
        let limitations = [lim_vec
            .into_iter()
            .next()
            .ok_or_else(|| "limitations: expected 1 item".to_string())?];
        obj.finish()?;
        Ok(RuntimeDoctorResultV2 {
            schema_version,
            status,
            execution_mode,
            repository_root,
            adapter,
            node_version: None,
            bun_version,
            checks,
            reason_codes,
            limitations,
        })
    };

    let parsed = parse_schema().map_err(RuntimeDoctorError::Schema)?;
    validate_doctor_invariants(
        &parsed.status,
        &parsed.checks,
        &parsed.reason_codes,
        parsed.adapter.as_deref() == Some("bun:test"),
        parsed.bun_version.is_some(),
    )?;
    Ok(parsed)
}

pub fn parse_versioned_runtime_doctor_result(
    value: &Value,
) -> Result<VersionedRuntimeDoctorResult, RuntimeDoctorError> {
    if value
        .as_object()
        .and_then(|m| m.get("schemaVersion"))
        .and_then(Value::as_str)
        == Some("2.0.0")
    {
        Ok(VersionedRuntimeDoctorResult::V2(
            parse_runtime_doctor_result_v2(value)?,
        ))
    } else {
        Ok(VersionedRuntimeDoctorResult::V1(
            parse_runtime_doctor_result(value)?,
        ))
    }
}
