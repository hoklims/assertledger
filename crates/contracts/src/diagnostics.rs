//! Port of `src/contracts/diagnostics.ts`.

use crate::diagnostic_catalogue::DiagnosticSeverity;
use crate::types::ObservationOutcome;
use crate::validate::{
    MAX_SAFE_INTEGER, StrictObj, is_valid_diagnostic_code, parse_array, parse_bool,
    parse_int_range, parse_literal_str, parse_string_bounds,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BunProbeResult {
    pub outcome: ObservationOutcome,
    pub attributed: bool,
    pub tests_discovered: i64,
    pub candidate_tests_discovered: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BunProbeObserved {
    pub outcome: Option<ObservationOutcome>,
    pub attributed: Option<bool>,
    pub tests_discovered: Option<i64>,
    pub candidate_tests_discovered: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BunPreflightProcessOutcome {
    #[serde(rename = "PASS")]
    Pass,
    #[serde(rename = "PROCESS_CRASH")]
    ProcessCrash,
    #[serde(rename = "TIMEOUT")]
    Timeout,
    #[serde(rename = "INFRA_ERROR")]
    InfraError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BunPreflightProcess {
    pub outcome: BunPreflightProcessOutcome,
    pub exit_code: Option<i64>,
    pub signal: Option<String>,
    pub timed_out: bool,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BunPreflightProfile {
    #[serde(rename = "bun-test")]
    BunTest,
    #[serde(rename = "bun-test-designated")]
    BunTestDesignated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BunPreflightFailure {
    #[serde(rename = "REPORT_MISMATCH")]
    ReportMismatch,
    #[serde(rename = "REPORT_UNAVAILABLE")]
    ReportUnavailable,
    #[serde(rename = "EXECUTION_ERROR")]
    ExecutionError,
}

/// Port of `BunPreflightRefusalSchema` (`src/contracts/diagnostics.ts:12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BunPreflightRefusal {
    pub schema_version: String,
    pub status: String,
    pub code: String,
    pub profile: BunPreflightProfile,
    pub probe: String,
    pub failure: BunPreflightFailure,
    pub expected: BunProbeResult,
    pub observed: BunProbeObserved,
    pub process: Option<BunPreflightProcess>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticReportEntry {
    pub code: String,
    pub known: bool,
    pub severity: DiagnosticSeverity,
    pub explanation: String,
    pub next_action: String,
}

/// Port of `DiagnosticReportSchema` (`src/contracts/diagnostics.ts:40`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticReport {
    pub catalogue_version: String,
    pub diagnostics: Vec<DiagnosticReportEntry>,
}

/// Validate `DiagnosticCodesSchema` (`src/contracts/diagnostics.ts:39`).
pub fn parse_diagnostic_codes(value: &Value) -> Result<Vec<String>, String> {
    parse_array(value, None, Some(128), "diagnosticCodes", |item, p| {
        let s = item
            .as_str()
            .ok_or_else(|| format!("{p}: Invalid input: expected string"))?;
        if !is_valid_diagnostic_code(s) {
            return Err(format!("{p}: Invalid diagnostic code"));
        }
        Ok(s.to_string())
    })
}

/// Validate `DiagnosticReportSchema` (`src/contracts/diagnostics.ts:40`).
pub fn parse_diagnostic_report(value: &Value) -> Result<DiagnosticReport, String> {
    let mut obj = StrictObj::new(value, "diagnosticReport")?;
    let catalogue_version =
        parse_literal_str(obj.req("catalogueVersion")?, "1.0.0", "catalogueVersion")?;
    let diagnostics = parse_array(
        obj.req("diagnostics")?,
        None,
        None,
        "diagnostics",
        |item, p| {
            let mut entry = StrictObj::new(item, p)?;
            let code =
                parse_string_bounds(entry.req("code")?, None, None, &entry.field_path("code"))?;
            let known = parse_bool(entry.req("known")?, &entry.field_path("known"))?;
            let severity =
                parse_diagnostic_severity(entry.req("severity")?, &entry.field_path("severity"))?;
            let explanation = parse_string_bounds(
                entry.req("explanation")?,
                None,
                None,
                &entry.field_path("explanation"),
            )?;
            let next_action = parse_string_bounds(
                entry.req("nextAction")?,
                None,
                None,
                &entry.field_path("nextAction"),
            )?;
            entry.finish()?;
            Ok(DiagnosticReportEntry {
                code,
                known,
                severity,
                explanation,
                next_action,
            })
        },
    )?;
    obj.finish()?;
    Ok(DiagnosticReport {
        catalogue_version,
        diagnostics,
    })
}

fn parse_diagnostic_severity(value: &Value, path: &str) -> Result<DiagnosticSeverity, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{path}: Invalid input: expected string"))?;
    match s {
        "info" => Ok(DiagnosticSeverity::Info),
        "blocking" => Ok(DiagnosticSeverity::Blocking),
        "limitation" => Ok(DiagnosticSeverity::Limitation),
        _ => Err(format!(
            "{path}: Invalid option: expected one of info|blocking|limitation"
        )),
    }
}

fn parse_bun_preflight_profile(value: &Value, path: &str) -> Result<BunPreflightProfile, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{path}: Invalid input: expected string"))?;
    match s {
        "bun-test" => Ok(BunPreflightProfile::BunTest),
        "bun-test-designated" => Ok(BunPreflightProfile::BunTestDesignated),
        _ => Err(format!(
            "{path}: Invalid option: expected one of bun-test|bun-test-designated"
        )),
    }
}

fn parse_bun_preflight_failure(value: &Value, path: &str) -> Result<BunPreflightFailure, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{path}: Invalid input: expected string"))?;
    match s {
        "REPORT_MISMATCH" => Ok(BunPreflightFailure::ReportMismatch),
        "REPORT_UNAVAILABLE" => Ok(BunPreflightFailure::ReportUnavailable),
        "EXECUTION_ERROR" => Ok(BunPreflightFailure::ExecutionError),
        _ => Err(format!(
            "{path}: Invalid option: expected one of REPORT_MISMATCH|REPORT_UNAVAILABLE|EXECUTION_ERROR"
        )),
    }
}

fn parse_bun_preflight_process_outcome(
    value: &Value,
    path: &str,
) -> Result<BunPreflightProcessOutcome, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{path}: Invalid input: expected string"))?;
    match s {
        "PASS" => Ok(BunPreflightProcessOutcome::Pass),
        "PROCESS_CRASH" => Ok(BunPreflightProcessOutcome::ProcessCrash),
        "TIMEOUT" => Ok(BunPreflightProcessOutcome::Timeout),
        "INFRA_ERROR" => Ok(BunPreflightProcessOutcome::InfraError),
        _ => Err(format!(
            "{path}: Invalid option: expected one of PASS|PROCESS_CRASH|TIMEOUT|INFRA_ERROR"
        )),
    }
}

fn parse_bun_probe_result(value: &Value) -> Result<BunProbeResult, String> {
    let mut exp = StrictObj::new(value, "expected")?;
    let outcome = ObservationOutcome::parse_value(exp.req("outcome")?, "expected.outcome")?;
    let attributed = parse_bool(exp.req("attributed")?, "expected.attributed")?;
    let tests_discovered = parse_int_range(
        exp.req("testsDiscovered")?,
        0,
        MAX_SAFE_INTEGER,
        "expected.testsDiscovered",
    )?;
    let candidate_tests_discovered = parse_int_range(
        exp.req("candidateTestsDiscovered")?,
        0,
        MAX_SAFE_INTEGER,
        "expected.candidateTestsDiscovered",
    )?;
    exp.finish()?;
    Ok(BunProbeResult {
        outcome,
        attributed,
        tests_discovered,
        candidate_tests_discovered,
    })
}

fn parse_bun_probe_observed(value: &Value) -> Result<BunProbeObserved, String> {
    let mut obs = StrictObj::new(value, "observed")?;
    let outcome = match obs.req_nullable("outcome")? {
        Some(v) => Some(ObservationOutcome::parse_value(v, "observed.outcome")?),
        None => None,
    };
    let attributed = match obs.req_nullable("attributed")? {
        Some(v) => Some(parse_bool(v, "observed.attributed")?),
        None => None,
    };
    let tests_discovered = match obs.req_nullable("testsDiscovered")? {
        Some(v) => Some(parse_int_range(
            v,
            0,
            MAX_SAFE_INTEGER,
            "observed.testsDiscovered",
        )?),
        None => None,
    };
    let candidate_tests_discovered = match obs.req_nullable("candidateTestsDiscovered")? {
        Some(v) => Some(parse_int_range(
            v,
            0,
            MAX_SAFE_INTEGER,
            "observed.candidateTestsDiscovered",
        )?),
        None => None,
    };
    obs.finish()?;
    Ok(BunProbeObserved {
        outcome,
        attributed,
        tests_discovered,
        candidate_tests_discovered,
    })
}

fn parse_bun_preflight_process(value: &Value) -> Result<BunPreflightProcess, String> {
    let mut proc_obj = StrictObj::new(value, "process")?;
    let outcome = parse_bun_preflight_process_outcome(proc_obj.req("outcome")?, "process.outcome")?;
    let exit_code = match proc_obj.req_nullable("exitCode")? {
        Some(v) => Some(parse_int_range(
            v,
            crate::validate::MIN_SAFE_INTEGER,
            MAX_SAFE_INTEGER,
            "process.exitCode",
        )?),
        None => None,
    };
    let signal = match proc_obj.req_nullable("signal")? {
        Some(v) => Some(parse_string_bounds(v, None, None, "process.signal")?),
        None => None,
    };
    let timed_out = parse_bool(proc_obj.req("timedOut")?, "process.timedOut")?;
    let duration_ms = parse_int_range(
        proc_obj.req("durationMs")?,
        0,
        MAX_SAFE_INTEGER,
        "process.durationMs",
    )?;
    proc_obj.finish()?;
    Ok(BunPreflightProcess {
        outcome,
        exit_code,
        signal,
        timed_out,
        duration_ms,
    })
}

/// Validate `BunPreflightRefusalSchema` (`src/contracts/diagnostics.ts:12`).
pub fn parse_bun_preflight_refusal(value: &Value) -> Result<BunPreflightRefusal, String> {
    let mut obj = StrictObj::new(value, "bunPreflightRefusal")?;
    let schema_version = parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
    let status = parse_literal_str(obj.req("status")?, "REFUSED", "status")?;
    let code = parse_literal_str(
        obj.req("code")?,
        "BUN_TEST_PROFILE_PREFLIGHT_FAILED",
        "code",
    )?;
    let profile = parse_bun_preflight_profile(obj.req("profile")?, "profile")?;
    let probe = parse_string_bounds(obj.req("probe")?, Some(1), None, "probe")?;
    let failure = parse_bun_preflight_failure(obj.req("failure")?, "failure")?;
    let expected = parse_bun_probe_result(obj.req("expected")?)?;
    let observed = parse_bun_probe_observed(obj.req("observed")?)?;
    let process = match obj.req_nullable("process")? {
        None => None,
        Some(v) => Some(parse_bun_preflight_process(v)?),
    };
    let detail = match obj.req_nullable("detail")? {
        Some(v) => Some(parse_string_bounds(v, None, None, "detail")?),
        None => None,
    };

    obj.finish()?;
    Ok(BunPreflightRefusal {
        schema_version,
        status,
        code,
        profile,
        probe,
        failure,
        expected,
        observed,
        process,
        detail,
    })
}
