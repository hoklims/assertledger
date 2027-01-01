//! MCP tool argument validation and thin dispatch handlers (`src/mcp/index.ts`).
//!
//! Safety invariants (AGENTS.md / ADR-006 / ADR-007):
//! - Thin integration facade: delegates validation, decision replay, analysis, and execution to
//!   `assertledger-contracts`, `assertledger-diagnostics`, `assertledger-core`, `assertledger-engine`, and `assertledger-engine-runtime`.
//! - Tool success ALWAYS omits `isError` (`is_error: None`, NEVER `Some(false)`).
//! - Handler and input-validation failures return `CallToolResult::error` (`is_error: Some(true)`).
//! - Unsafe tools are guarded BOTH by registry exclusion (primary gate) AND by an explicit
//!   `allow_unsafe_execution` assertion inside dispatch (defense in depth).

use std::path::PathBuf;

use assertledger_contracts::diagnostics::parse_diagnostic_codes;
use assertledger_contracts::parsers::agentic::{
    parse_agentic_benchmark_acquisition_result, parse_agentic_benchmark_artifact,
    parse_agentic_benchmark_request, parse_agentic_corpus_allocation,
    parse_agentic_corpus_allocation_request, parse_agentic_profile_report,
    parse_agentic_profile_report_v2, parse_agentic_profile_request,
    parse_agentic_profile_request_v2, parse_evidence_export, parse_evidence_export_request,
    parse_evidence_provider_manifest,
};
use assertledger_contracts::parsers::manifest::parse_evidence_manifest;
use assertledger_contracts::parsers::repository::parse_repository_analysis;
use assertledger_contracts::parsers::verification::{
    parse_verification_request, parse_verification_request_v3,
};
use assertledger_contracts::qualification::{
    validate_qualification_ci_observation, validate_qualification_execution_request,
    validate_qualification_plan_schema, validate_qualification_receipt,
};
use assertledger_contracts::schemas::schema_by_cli_name;
use assertledger_core::benchmark::{
    create_agentic_benchmark, replay_agentic_benchmark, replay_agentic_benchmark_acquisition,
};
use assertledger_core::contracts::qualification::validate_qualification_expected_domain;
use assertledger_core::corpus::{
    create_agentic_corpus_allocation, replay_agentic_corpus_allocation,
};
use assertledger_core::evidence::replay_evidence_manifest;
use assertledger_core::export::{
    create_evidence_export, create_evidence_provider_manifest, replay_evidence_export,
};
use assertledger_core::profile::{
    create_agentic_profile, create_agentic_profile_v2, replay_agentic_profile,
    replay_agentic_profile_v2,
};
use assertledger_core::qualification::{
    admit_qualification_ci, create_qualification_receipt, replay_qualification_receipt,
    seal_qualification_plan,
};
use assertledger_diagnostics::explain_reason_codes;
use assertledger_engine::adapters::node_test_profile::node_test_adapter_profile;
use assertledger_engine::git_regression::GitRegressionOptions;
use assertledger_engine_runtime::git_regression::qualify_git_regression;
use assertledger_engine_runtime::qualification::qualify_orchestration;
use assertledger_engine_runtime::runtime_doctor::doctor_repository_runtime;
use assertledger_engine_runtime::verify::{VerifyCampaignOptions, verify_campaign};
use rmcp::model::{CallToolResult, ContentBlock, JsonObject};
use serde_json::{Value, json};

use crate::benchmark_acquire::acquire_agentic_benchmark;
use crate::confinement::confined_repository_root;
use crate::schemas::MCP_SCHEMA_NAMES;
use crate::static_doctor::{
    StaticDoctorOptions, analyze_repository_for_mcp, static_doctor_repository,
};
use crate::tools::ToolKind;

/// Normalizes integral `f64` JSON numbers so `serde_json::to_string` matches JS `JSON.stringify`
/// (e.g. `1.0` -> `1`, `-0.0` -> `0`).
pub fn normalize_js_numbers(value: &mut Value) {
    match value {
        Value::Number(num) => {
            if let Some(f) = num.as_f64()
                && f.is_finite()
                && f.fract() == 0.0
                && (-9_007_199_254_740_991.0..=9_007_199_254_740_991.0).contains(&f)
            {
                let int = if f == 0.0 { 0i64 } else { f as i64 };
                *num = serde_json::Number::from(int);
            }
        }
        Value::Array(items) => {
            for item in items {
                normalize_js_numbers(item);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                normalize_js_numbers(v);
            }
        }
        _ => {}
    }
}

/// Port of `jsonResult(value)` (`src/mcp/index.ts:53-62`).
///
/// Sets `is_error: None` (NEVER `Some(false)`) so `isError` is omitted on the wire,
/// matching `assert.equal(result.isError, undefined)` in `tests/mcp-stdio.test.ts`.
pub fn json_result(mut value: Value) -> Result<CallToolResult, String> {
    normalize_js_numbers(&mut value);
    let text = serde_json::to_string(&value).map_err(|err| err.to_string())?;
    let structured = if value.is_object() {
        value
    } else {
        json!({ "value": value })
    };
    let mut result = CallToolResult::default();
    result.content = vec![ContentBlock::text(text)];
    result.structured_content = Some(structured);
    result.is_error = None;
    Ok(result)
}

pub fn tool_error(message: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(message.into())])
}

fn check_allowed_keys(args: &JsonObject, allowed: &[&str], tool_name: &str) -> Result<(), String> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!(
                "Input validation error: Invalid arguments for tool {tool_name}: Unrecognized key: \"{key}\""
            ));
        }
    }
    Ok(())
}

fn require_field<'a>(
    args: &'a JsonObject,
    field: &str,
    tool_name: &str,
) -> Result<&'a Value, String> {
    args.get(field).ok_or_else(|| {
        format!(
            "Input validation error: Invalid arguments for tool {tool_name}: Missing required field \"{field}\""
        )
    })
}

fn require_non_empty_string(
    args: &JsonObject,
    field: &str,
    tool_name: &str,
) -> Result<String, String> {
    let val = require_field(args, field, tool_name)?;
    match val.as_str() {
        Some(s) if !s.is_empty() => Ok(s.to_string()),
        _ => Err(format!(
            "Input validation error: Invalid arguments for tool {tool_name}: Field \"{field}\" must be a non-empty string"
        )),
    }
}

fn optional_non_empty_string(
    args: &JsonObject,
    field: &str,
    tool_name: &str,
) -> Result<Option<String>, String> {
    match args.get(field) {
        None => Ok(None),
        Some(val) => match val.as_str() {
            Some(s) if !s.is_empty() => Ok(Some(s.to_string())),
            _ => Err(format!(
                "Input validation error: Invalid arguments for tool {tool_name}: Field \"{field}\" must be a non-empty string"
            )),
        },
    }
}

fn require_non_empty_string_array(
    args: &JsonObject,
    field: &str,
    tool_name: &str,
) -> Result<Vec<String>, String> {
    let val = require_field(args, field, tool_name)?;
    let arr = val.as_array().ok_or_else(|| {
        format!(
            "Input validation error: Invalid arguments for tool {tool_name}: Field \"{field}\" must be an array"
        )
    })?;
    if arr.is_empty() {
        return Err(format!(
            "Input validation error: Invalid arguments for tool {tool_name}: Field \"{field}\" must not be empty"
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        match item.as_str() {
            Some(s) if !s.is_empty() => out.push(s.to_string()),
            _ => {
                return Err(format!(
                    "Input validation error: Invalid arguments for tool {tool_name}: Field \"{field}\" elements must be non-empty strings"
                ));
            }
        }
    }
    Ok(out)
}

fn optional_exclude_array(
    args: &JsonObject,
    field: &str,
    tool_name: &str,
) -> Result<Option<Vec<String>>, String> {
    match args.get(field) {
        None => Ok(None),
        Some(val) => {
            let arr = val.as_array().ok_or_else(|| {
                format!(
                    "Input validation error: Invalid arguments for tool {tool_name}: Field \"{field}\" must be an array"
                )
            })?;
            if arr.len() > 1_000 {
                return Err(format!(
                    "Input validation error: Invalid arguments for tool {tool_name}: Field \"{field}\" exceeds maximum length 1000"
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                match item.as_str() {
                    Some(s) => out.push(s.to_string()),
                    None => {
                        return Err(format!(
                            "Input validation error: Invalid arguments for tool {tool_name}: Field \"{field}\" elements must be strings"
                        ));
                    }
                }
            }
            Ok(Some(out))
        }
    }
}

fn input_err(tool_name: &str, err: impl std::fmt::Display) -> String {
    format!("Input validation error: Invalid arguments for tool {tool_name}: {err}")
}

fn build_provider_manifest() -> Result<Value, String> {
    let source_revision =
        serde_json::to_value(assertledger_build_info::ASSERTLEDGER_SOURCE_REVISION)
            .map_err(|err| err.to_string())?;
    let node_profile = node_test_adapter_profile();
    let identity = json!({
        "version": assertledger_version::ASSERTLEDGER_VERSION,
        "sourceRevision": source_revision,
        "adapters": [
            {
                "kind": "node-test",
                "profileId": node_profile.profile_id,
                "profileVersion": node_profile.profile_version,
                "official": node_profile.official,
            },
            {
                "kind": "testforge-command",
                "profileId": Value::Null,
                "profileVersion": Value::Null,
                "official": false,
            },
        ],
    });
    let manifest = create_evidence_provider_manifest(&identity).map_err(|err| err.to_string())?;
    parse_evidence_provider_manifest(&manifest).map_err(|err| err.to_string())
}

/// Executes a registered tool and wraps its result or error into a `CallToolResult`.
pub async fn dispatch_tool(
    kind: ToolKind,
    tool_name: &str,
    arguments: Option<JsonObject>,
    allow_unsafe_execution: bool,
    allowed_repository_roots: &[PathBuf],
) -> CallToolResult {
    let args = arguments.unwrap_or_default();
    match dispatch_tool_inner(
        kind,
        tool_name,
        &args,
        allow_unsafe_execution,
        allowed_repository_roots,
    )
    .await
    {
        Ok(value) => match json_result(value) {
            Ok(result) => result,
            Err(err) => tool_error(err),
        },
        Err(err) => tool_error(err),
    }
}

async fn dispatch_tool_inner(
    kind: ToolKind,
    tool_name: &str,
    args: &JsonObject,
    allow_unsafe_execution: bool,
    allowed_repository_roots: &[PathBuf],
) -> Result<Value, String> {
    if kind.is_unsafe() && !allow_unsafe_execution {
        return Err("UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED".to_string());
    }

    match kind {
        ToolKind::QualificationPlan
        | ToolKind::QualificationCi
        | ToolKind::QualificationReplay
        | ToolKind::Qualify => {
            dispatch_qualification_tool(kind, tool_name, args, allowed_repository_roots).await
        }
        ToolKind::Explain
        | ToolKind::Analyze
        | ToolKind::Doctor
        | ToolKind::DoctorRuntime
        | ToolKind::Check
        | ToolKind::Verify
        | ToolKind::VerifyV3
        | ToolKind::BenchmarkAcquire => {
            dispatch_repository_and_execution_tool(kind, tool_name, args, allowed_repository_roots)
                .await
        }
        ToolKind::Replay
        | ToolKind::Benchmark
        | ToolKind::BenchmarkReplay
        | ToolKind::BenchmarkAcquireReplay
        | ToolKind::CorpusAllocate
        | ToolKind::CorpusAllocationReplay
        | ToolKind::Profile
        | ToolKind::ProfileReplay
        | ToolKind::ProfileV2
        | ToolKind::ProfileV2Replay
        | ToolKind::Export
        | ToolKind::ExportReplay
        | ToolKind::Provider
        | ToolKind::Schema => dispatch_replay_and_artifact_tool(kind, tool_name, args),
    }
}

async fn dispatch_qualification_tool(
    kind: ToolKind,
    tool_name: &str,
    args: &JsonObject,
    allowed_repository_roots: &[PathBuf],
) -> Result<Value, String> {
    match kind {
        ToolKind::QualificationPlan => {
            check_allowed_keys(args, &["plan"], tool_name)?;
            let plan = require_field(args, "plan", tool_name)?;
            validate_qualification_plan_schema(plan).map_err(|e| input_err(tool_name, e))?;
            let sealed = seal_qualification_plan(plan).map_err(|e| e.to_string())?;
            serde_json::to_value(sealed).map_err(|e| e.to_string())
        }
        ToolKind::QualificationCi => {
            check_allowed_keys(args, &["receipt", "observation"], tool_name)?;
            let receipt = require_field(args, "receipt", tool_name)?;
            let observation = require_field(args, "observation", tool_name)?;
            validate_qualification_receipt(receipt).map_err(|e| input_err(tool_name, e))?;
            validate_qualification_ci_observation(observation)
                .map_err(|e| input_err(tool_name, e))?;
            let admitted =
                admit_qualification_ci(receipt, observation).map_err(|e| e.to_string())?;
            serde_json::to_value(admitted).map_err(|e| e.to_string())
        }
        ToolKind::QualificationReplay => {
            check_allowed_keys(args, &["receipt", "expectedDomain"], tool_name)?;
            let receipt = require_field(args, "receipt", tool_name)?;
            validate_qualification_receipt(receipt).map_err(|e| input_err(tool_name, e))?;
            let expected_domain = match args.get("expectedDomain") {
                None => None,
                Some(domain_val) => Some(
                    validate_qualification_expected_domain(domain_val)
                        .map_err(|e| input_err(tool_name, e))?,
                ),
            };
            let replayed = replay_qualification_receipt(receipt, expected_domain.as_ref());
            serde_json::to_value(replayed).map_err(|e| e.to_string())
        }
        ToolKind::Qualify => {
            check_allowed_keys(args, &["request"], tool_name)?;
            let request = require_field(args, "request", tool_name)?;
            let parsed = validate_qualification_execution_request(request)
                .map_err(|e| input_err(tool_name, e))?;
            let confined = confined_repository_root(&parsed.root, allowed_repository_roots)?;
            let mut confined_req = request.clone();
            if let Some(obj) = confined_req.as_object_mut() {
                obj.insert("root".to_string(), Value::String(confined));
            }
            let raw_receipt =
                qualify_orchestration(confined_req, Some(json!({ "allowUnsafeExecution": true })))
                    .await?;
            let sealed_receipt =
                create_qualification_receipt(&raw_receipt).map_err(|e| e.to_string())?;
            serde_json::to_value(sealed_receipt).map_err(|e| e.to_string())
        }
        _ => Err(format!("Tool {tool_name} not found")),
    }
}

async fn dispatch_verify_tool(
    tool_name: &str,
    args: &JsonObject,
    allowed_repository_roots: &[PathBuf],
    v3: bool,
) -> Result<Value, String> {
    check_allowed_keys(args, &["request"], tool_name)?;
    let request = require_field(args, "request", tool_name)?;
    let requested_root = request
        .get("repository")
        .and_then(|r| r.get("root"))
        .and_then(Value::as_str)
        .ok_or_else(|| input_err(tool_name, "request.repository.root is required"))?;
    let mut authorized = request.clone();
    let should_ack = !v3
        || authorized
            .get("isolation")
            .and_then(|i| i.get("kind"))
            .and_then(Value::as_str)
            == Some("trusted-local");
    if should_ack
        && let Some(iso) = authorized
            .get_mut("isolation")
            .and_then(Value::as_object_mut)
    {
        iso.insert("acknowledgedUnsafeExecution".to_string(), Value::Bool(true));
    }
    if v3 {
        parse_verification_request_v3(&authorized).map_err(|e| input_err(tool_name, e))?;
    } else {
        parse_verification_request(&authorized).map_err(|e| input_err(tool_name, e))?;
    }
    let confined = confined_repository_root(requested_root, allowed_repository_roots)?;
    if let Some(repo) = authorized
        .get_mut("repository")
        .and_then(Value::as_object_mut)
    {
        repo.insert("root".to_string(), Value::String(confined));
    }
    verify_campaign(authorized, &VerifyCampaignOptions::default()).await
}

async fn dispatch_repository_and_execution_tool(
    kind: ToolKind,
    tool_name: &str,
    args: &JsonObject,
    allowed_repository_roots: &[PathBuf],
) -> Result<Value, String> {
    match kind {
        ToolKind::Explain => {
            check_allowed_keys(args, &["codes"], tool_name)?;
            let codes_val = require_field(args, "codes", tool_name)?;
            let codes = parse_diagnostic_codes(codes_val).map_err(|e| input_err(tool_name, e))?;
            let report = explain_reason_codes(&codes)?;
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        ToolKind::Analyze => {
            check_allowed_keys(args, &["root"], tool_name)?;
            let root = require_non_empty_string(args, "root", tool_name)?;
            let confined = confined_repository_root(&root, allowed_repository_roots)?;
            let analysis = analyze_repository_for_mcp(&confined).await?;
            parse_repository_analysis(&analysis).map_err(|e| e.to_string())?;
            Ok(analysis)
        }
        ToolKind::Doctor => {
            check_allowed_keys(args, &["root", "exclude", "framework"], tool_name)?;
            let root = require_non_empty_string(args, "root", tool_name)?;
            let exclude = optional_exclude_array(args, "exclude", tool_name)?;
            let framework = optional_non_empty_string(args, "framework", tool_name)?;
            let confined = confined_repository_root(&root, allowed_repository_roots)?;
            static_doctor_repository(&confined, &StaticDoctorOptions { exclude, framework })
        }
        ToolKind::DoctorRuntime => {
            check_allowed_keys(args, &["root"], tool_name)?;
            let root = require_non_empty_string(args, "root", tool_name)?;
            let confined = confined_repository_root(&root, allowed_repository_roots)?;
            let result = doctor_repository_runtime(&confined, true).await?;
            serde_json::to_value(result).map_err(|e| e.to_string())
        }
        ToolKind::Check => {
            check_allowed_keys(
                args,
                &[
                    "repository",
                    "before",
                    "after",
                    "neutral",
                    "neutralReason",
                    "test",
                    "baseTests",
                    "out",
                ],
                tool_name,
            )?;
            let repository = require_non_empty_string(args, "repository", tool_name)?;
            let before = require_non_empty_string(args, "before", tool_name)?;
            let after = optional_non_empty_string(args, "after", tool_name)?;
            let neutral = require_non_empty_string(args, "neutral", tool_name)?;
            let neutral_reason = require_non_empty_string(args, "neutralReason", tool_name)?;
            let test = require_non_empty_string(args, "test", tool_name)?;
            let base_tests = require_non_empty_string_array(args, "baseTests", tool_name)?;
            let out = require_non_empty_string(args, "out", tool_name)?;
            let confined = confined_repository_root(&repository, allowed_repository_roots)?;
            qualify_git_regression(&GitRegressionOptions {
                repository: confined,
                before,
                after,
                neutral,
                neutral_reason,
                test,
                base_tests,
                out,
                allow_unsafe_execution: true,
                container: None,
            })
            .await
        }
        ToolKind::Verify => {
            dispatch_verify_tool(tool_name, args, allowed_repository_roots, false).await
        }
        ToolKind::VerifyV3 => {
            dispatch_verify_tool(tool_name, args, allowed_repository_roots, true).await
        }
        ToolKind::BenchmarkAcquire => {
            check_allowed_keys(args, &["request"], tool_name)?;
            let request = require_field(args, "request", tool_name)?;
            let requested_root = request
                .get("verificationRequest")
                .and_then(|v| v.get("repository"))
                .and_then(|r| r.get("root"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    input_err(
                        tool_name,
                        "request.verificationRequest.repository.root is required",
                    )
                })?;
            let mut authorized = request.clone();
            if let Some(iso) = authorized
                .get_mut("verificationRequest")
                .and_then(|v| v.get_mut("isolation"))
                .and_then(Value::as_object_mut)
            {
                iso.insert("acknowledgedUnsafeExecution".to_string(), Value::Bool(true));
            }
            let confined = confined_repository_root(requested_root, allowed_repository_roots)?;
            if let Some(repo) = authorized
                .get_mut("verificationRequest")
                .and_then(|v| v.get_mut("repository"))
                .and_then(Value::as_object_mut)
            {
                repo.insert("root".to_string(), Value::String(confined));
            }
            acquire_agentic_benchmark(&authorized).await
        }
        _ => Err(format!("Tool {tool_name} not found")),
    }
}

fn dispatch_replay_and_artifact_tool(
    kind: ToolKind,
    tool_name: &str,
    args: &JsonObject,
) -> Result<Value, String> {
    match kind {
        ToolKind::Replay => {
            check_allowed_keys(args, &["manifest"], tool_name)?;
            let manifest = require_field(args, "manifest", tool_name)?;
            parse_evidence_manifest(manifest).map_err(|e| input_err(tool_name, e))?;
            let replayed = replay_evidence_manifest(manifest);
            Ok(json!({
                "valid": replayed.valid,
                "schemaValid": true,
                "decisionDigestValid": replayed.decision_digest_valid,
                "artifactDigestValid": replayed.artifact_digest_valid,
                "decisionSemanticsValid": replayed.decision_semantics_valid,
            }))
        }
        ToolKind::Benchmark => {
            check_allowed_keys(args, &["request"], tool_name)?;
            let request = require_field(args, "request", tool_name)?;
            parse_agentic_benchmark_request(request).map_err(|e| input_err(tool_name, e))?;
            create_agentic_benchmark(request).map_err(|e| e.to_string())
        }
        ToolKind::BenchmarkReplay => {
            check_allowed_keys(args, &["artifact"], tool_name)?;
            let artifact = require_field(args, "artifact", tool_name)?;
            parse_agentic_benchmark_artifact(artifact).map_err(|e| input_err(tool_name, e))?;
            Ok(replay_agentic_benchmark(artifact))
        }
        ToolKind::BenchmarkAcquireReplay => {
            check_allowed_keys(args, &["result"], tool_name)?;
            let result = require_field(args, "result", tool_name)?;
            parse_agentic_benchmark_acquisition_result(result)
                .map_err(|e| input_err(tool_name, e))?;
            Ok(replay_agentic_benchmark_acquisition(result))
        }
        ToolKind::CorpusAllocate => {
            check_allowed_keys(args, &["request"], tool_name)?;
            let request = require_field(args, "request", tool_name)?;
            parse_agentic_corpus_allocation_request(request)
                .map_err(|e| input_err(tool_name, e))?;
            create_agentic_corpus_allocation(request).map_err(|e| e.to_string())
        }
        ToolKind::CorpusAllocationReplay => {
            check_allowed_keys(args, &["allocation"], tool_name)?;
            let allocation = require_field(args, "allocation", tool_name)?;
            parse_agentic_corpus_allocation(allocation).map_err(|e| input_err(tool_name, e))?;
            Ok(replay_agentic_corpus_allocation(allocation))
        }
        ToolKind::Profile => {
            check_allowed_keys(args, &["request"], tool_name)?;
            let request = require_field(args, "request", tool_name)?;
            parse_agentic_profile_request(request).map_err(|e| input_err(tool_name, e))?;
            create_agentic_profile(request).map_err(|e| e.to_string())
        }
        ToolKind::ProfileReplay => {
            check_allowed_keys(args, &["report"], tool_name)?;
            let report = require_field(args, "report", tool_name)?;
            parse_agentic_profile_report(report).map_err(|e| input_err(tool_name, e))?;
            Ok(replay_agentic_profile(report))
        }
        ToolKind::ProfileV2 => {
            check_allowed_keys(args, &["request"], tool_name)?;
            let request = require_field(args, "request", tool_name)?;
            parse_agentic_profile_request_v2(request).map_err(|e| input_err(tool_name, e))?;
            create_agentic_profile_v2(request).map_err(|e| e.to_string())
        }
        ToolKind::ProfileV2Replay => {
            check_allowed_keys(args, &["report"], tool_name)?;
            let report = require_field(args, "report", tool_name)?;
            parse_agentic_profile_report_v2(report).map_err(|e| input_err(tool_name, e))?;
            Ok(replay_agentic_profile_v2(report))
        }
        ToolKind::Export => {
            check_allowed_keys(args, &["request"], tool_name)?;
            let request = require_field(args, "request", tool_name)?;
            parse_evidence_export_request(request).map_err(|e| input_err(tool_name, e))?;
            create_evidence_export(request).map_err(|e| e.to_string())
        }
        ToolKind::ExportReplay => {
            check_allowed_keys(args, &["evidenceExport"], tool_name)?;
            let export_val = require_field(args, "evidenceExport", tool_name)?;
            parse_evidence_export(export_val).map_err(|e| input_err(tool_name, e))?;
            Ok(replay_evidence_export(export_val))
        }
        ToolKind::Provider => {
            check_allowed_keys(args, &[], tool_name)?;
            build_provider_manifest()
        }
        ToolKind::Schema => {
            check_allowed_keys(args, &["name"], tool_name)?;
            let name = require_non_empty_string(args, "name", tool_name)?;
            if !MCP_SCHEMA_NAMES.contains(&name.as_str()) {
                return Err(input_err(
                    tool_name,
                    format!("Unknown schema name \"{name}\""),
                ));
            }
            match schema_by_cli_name(&name) {
                Some(Ok(schema)) => Ok(schema),
                Some(Err(err)) => Err(err),
                None => Err(input_err(
                    tool_name,
                    format!("Unknown schema name \"{name}\""),
                )),
            }
        }
        _ => Err(format!("Tool {tool_name} not found")),
    }
}
