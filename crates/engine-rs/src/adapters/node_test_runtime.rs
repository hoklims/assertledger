//! Controlled `node:test` runtime preflight parsing & evaluation (`src/engine/adapters/node-test-runtime.ts`).
//!
//! Live process execution lives in `engine-runtime-rs::node_test_runtime` per ADR-009.

#![forbid(unsafe_code)]

use crate::adapters::runtime_facts::{
    RUNTIME_FACTS_VERSION, RuntimeFacts, RuntimeOutcome, normalize_runtime_facts,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const PREFLIGHT_ERROR: &str = "NODE_TEST_PROFILE_PREFLIGHT_FAILED";
const PREFLIGHT_REPORT_LIMIT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeTestPreflightProbe {
    pub name: String,
    pub reporter_source: String,
    pub control_source: String,
    pub candidate_source: String,
    pub timeout_ms: u64,
    pub maximum_output_bytes: usize,
    pub report_maximum_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NodeTestPreflightProbeOutcome {
    pub outcome: String,
    pub exit_code: Option<i32>,
    pub report: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProbeEvidence {
    pub outcome: String,
    pub attributed: bool,
    pub candidate_tests_discovered: u64,
    pub tests_discovered: u64,
    pub candidate_failure_count: u64,
    pub non_candidate_failure_count: u64,
    pub candidate_syntax_failure_count: u64,
    pub candidate_failures_all_assertions: bool,
    pub process_exited_non_zero: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeTestRuntimePreflight {
    pub protocol_version: String,
    pub assertion_probe: ProbeEvidence,
    pub generic_throw_probe: ProbeEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReporterDocument {
    pub protocol_version: String,
    pub tests_discovered: u64,
    pub candidate_tests_discovered: u64,
    pub candidate_failure_count: u64,
    pub non_candidate_failure_count: u64,
    pub candidate_syntax_failure_count: u64,
    pub candidate_failures_all_assertions: bool,
}

fn valid_count(value: Option<&Value>) -> Option<u64> {
    let v = value?.as_f64()?;
    if v.is_finite() && v.fract() == 0.0 && (0.0..=9_007_199_254_740_991.0).contains(&v) {
        Some(v as u64)
    } else {
        None
    }
}

pub fn parse_reporter_document(value: Option<&Value>) -> Option<ReporterDocument> {
    let obj = value?.as_object()?;
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let expected = [
        "candidateFailureCount",
        "candidateFailuresAllAssertions",
        "candidateSyntaxFailureCount",
        "candidateTestsDiscovered",
        "nonCandidateFailureCount",
        "protocolVersion",
        "testsDiscovered",
    ];
    if keys != expected {
        return None;
    }
    if obj.get("protocolVersion").and_then(Value::as_str) != Some("1.0.0") {
        return None;
    }
    let tests_discovered = valid_count(obj.get("testsDiscovered"))?;
    let candidate_tests_discovered = valid_count(obj.get("candidateTestsDiscovered"))?;
    if candidate_tests_discovered > tests_discovered {
        return None;
    }
    let candidate_failure_count = valid_count(obj.get("candidateFailureCount"))?;
    let non_candidate_failure_count = valid_count(obj.get("nonCandidateFailureCount"))?;
    let candidate_syntax_failure_count = valid_count(obj.get("candidateSyntaxFailureCount"))?;
    if candidate_syntax_failure_count > candidate_failure_count {
        return None;
    }
    let candidate_failures_all_assertions = obj
        .get("candidateFailuresAllAssertions")
        .and_then(Value::as_bool)?;
    Some(ReporterDocument {
        protocol_version: "1.0.0".to_string(),
        tests_discovered,
        candidate_tests_discovered,
        candidate_failure_count,
        non_candidate_failure_count,
        candidate_syntax_failure_count,
        candidate_failures_all_assertions,
    })
}

pub fn evaluate_preflight_probe_outcome(
    name: &str,
    outcome: &NodeTestPreflightProbeOutcome,
) -> Result<ProbeEvidence, String> {
    if outcome.outcome != "PROCESS_CRASH"
        || outcome.exit_code.is_none()
        || outcome.exit_code == Some(0)
    {
        return Err(PREFLIGHT_ERROR.to_string());
    }
    let document = parse_reporter_document(outcome.report.as_ref())
        .ok_or_else(|| PREFLIGHT_ERROR.to_string())?;
    let expected_assertion_facts = name == "assertion";
    if document.tests_discovered != 2
        || document.candidate_tests_discovered != 1
        || document.candidate_failure_count != 1
        || document.non_candidate_failure_count != 0
        || document.candidate_syntax_failure_count != 0
        || document.candidate_failures_all_assertions != expected_assertion_facts
    {
        return Err(PREFLIGHT_ERROR.to_string());
    }
    let normalized = normalize_runtime_facts(&RuntimeFacts {
        facts_version: RUNTIME_FACTS_VERSION.to_string(),
        report_valid: true,
        has_candidate: true,
        process_exited_zero: false,
        candidate_tests_discovered: document.candidate_tests_discovered as f64,
        non_candidate_failure_count: document.non_candidate_failure_count as f64,
        candidate_collection_failure_count: 0.0,
        candidate_compile_failure_count: document.candidate_syntax_failure_count as f64,
        candidate_failure_count: document.candidate_failure_count as f64,
        candidate_failures_all_assertions: document.candidate_failures_all_assertions,
    })
    .map_err(|_| PREFLIGHT_ERROR.to_string())?;

    if !matches!(
        normalized.outcome,
        RuntimeOutcome::AssertionFailure | RuntimeOutcome::ProcessCrash
    ) {
        return Err(PREFLIGHT_ERROR.to_string());
    }
    Ok(ProbeEvidence {
        outcome: normalized.outcome.as_str().to_string(),
        attributed: normalized.attributed,
        candidate_tests_discovered: 1,
        tests_discovered: 2,
        candidate_failure_count: 1,
        non_candidate_failure_count: 0,
        candidate_syntax_failure_count: 0,
        candidate_failures_all_assertions: document.candidate_failures_all_assertions,
        process_exited_non_zero: true,
    })
}

pub fn node_test_preflight_probes(
    reporter_source: &str,
    timeout_ms: u64,
    maximum_output_bytes: usize,
) -> [NodeTestPreflightProbe; 2] {
    let control_source =
        "import test from \"node:test\";\ntest(\"control\", () => {});\n".to_string();
    let assertion_source = concat!(
        "import test from \"node:test\";\n",
        "import assert from \"node:assert/strict\";\n",
        "test(\"assertion\", () => assert.equal(false, true));\n"
    )
    .to_string();
    let generic_throw_source = concat!(
        "import test from \"node:test\";\n",
        "import assert from \"node:assert/strict\";\n",
        "test(\"generic throw\", () => {\n",
        "  throw new Error(\"preflight\", { cause: new assert.AssertionError({ message: \"nested\" }) });\n",
        "});\n"
    )
    .to_string();
    let probe_timeout = timeout_ms.min(5_000);
    let probe_out = maximum_output_bytes.min(PREFLIGHT_REPORT_LIMIT_BYTES);
    [
        NodeTestPreflightProbe {
            name: "assertion".to_string(),
            reporter_source: reporter_source.to_string(),
            control_source: control_source.clone(),
            candidate_source: assertion_source,
            timeout_ms: probe_timeout,
            maximum_output_bytes: probe_out,
            report_maximum_bytes: PREFLIGHT_REPORT_LIMIT_BYTES,
        },
        NodeTestPreflightProbe {
            name: "generic-throw".to_string(),
            reporter_source: reporter_source.to_string(),
            control_source,
            candidate_source: generic_throw_source,
            timeout_ms: probe_timeout,
            maximum_output_bytes: probe_out,
            report_maximum_bytes: PREFLIGHT_REPORT_LIMIT_BYTES,
        },
    ]
}
