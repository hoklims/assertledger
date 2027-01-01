//! Pure deterministic qualification receipts, Ed25519 CI admission, and replay.
//!
//! Port of `src/core/qualification.ts` (all 727 lines).

use crate::canonical::{
    canonicalize, canonicalize_serializable, compare_ordinal, sha256_canonical,
    sha256_canonical_serializable, sha256_str,
};
use crate::contracts::qualification::{
    QUALIFICATION_ADAPTER_VERSIONS, QualificationAction, QualificationAssessment,
    QualificationExpectedDomain, QualificationObligation, QualificationObservation,
    QualificationPlan, QualificationProvenance, QualificationReceipt, QualificationReplayResult,
    QualificationWorld, parse_qualification_plan, validate_qualification_ci_observation,
    validate_qualification_observation, validate_qualification_provenance,
    validate_qualification_receipt,
};
use crate::error::QualificationCoreError;
use crate::evidence::{as_plain_object, is_sha256_digest, parse_safe_int};
use crate::js;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey, pkcs8::DecodePublicKey};
use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use url::Url;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealedQualificationPlan {
    pub plan: QualificationPlan,
    pub plan_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualificationCiVerificationResult {
    pub valid: bool,
    pub reasons: Vec<String>,
}

/// Port of `sealQualificationPlan(value)` (`src/core/qualification.ts:17`).
pub fn seal_qualification_plan(
    value: &Value,
) -> Result<SealedQualificationPlan, QualificationCoreError> {
    let plan = parse_qualification_plan(value)?;
    let plan_digest =
        sha256_canonical_serializable(&plan).map_err(QualificationCoreError::message)?;
    Ok(SealedQualificationPlan { plan, plan_digest })
}

/// Port of `qualificationBinding(planDigest, candidateDigest, worldId, attempt, actionId)`
/// (`src/core/qualification.ts:25`).
pub fn qualification_binding(
    plan_digest: &str,
    candidate_digest: &str,
    world_id: &str,
    attempt: f64,
    action_id: &str,
) -> Result<String, String> {
    sha256_canonical(&json!({
        "schemaVersion": "1.0.0",
        "planDigest": plan_digest,
        "candidateDigest": candidate_digest,
        "worldId": world_id,
        "attempt": js::number(attempt),
        "actionId": action_id,
    }))
}

fn field_value<'a>(facts: &'a IndexMap<String, Value>, field: &str) -> Option<&'a Value> {
    if let Some(v) = facts.get(field) {
        return Some(v);
    }
    let mut parts = field.split('.');
    let first = parts.next()?;
    let mut current = facts.get(first)?;
    for part in parts {
        match current {
            Value::Object(map) => {
                current = map.get(part)?;
            }
            Value::Array(arr) => {
                let idx: usize = part.parse().ok()?;
                if idx.to_string() != part {
                    return None;
                }
                current = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

fn matches_expected(actual: Option<&Value>, expected: &Value) -> bool {
    let Some(act) = actual else {
        return false;
    };
    match (canonicalize(act), canonicalize(expected)) {
        (Ok(a), Ok(e)) => a == e,
        _ => false,
    }
}

fn json_same_strict(left: Option<&Value>, right: Option<&Value>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(a), Some(b)) => match (a, b) {
            (Value::Number(na), Value::Number(nb)) => na.as_f64() == nb.as_f64(),
            _ => a == b,
        },
        _ => false,
    }
}

fn is_valid_canonical_test_file(file: &str) -> bool {
    if file.is_empty() || file.contains('\\') || file.starts_with('/') {
        return false;
    }
    if matches!(file.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic()) {
        return false;
    }
    !file
        .split('/')
        .any(|part| part.is_empty() || part == "." || part == "..")
}

fn is_sorted_unique_strings(items: &[&str]) -> bool {
    let mut dedup: Vec<&str> = items
        .iter()
        .copied()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    dedup.sort_by(|a, b| compare_ordinal(a, b));
    items == dedup.as_slice()
}

fn is_zero_number(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Number(n)) => n.as_f64() == Some(0.0),
        _ => false,
    }
}

fn check_structured_report_issues(
    facts: &IndexMap<String, Value>,
    action: Option<&QualificationAction>,
    key: &str,
    report_nonces: &mut HashSet<String>,
    issues: &mut Vec<String>,
) {
    let report = facts.get("report");
    let report_nonce = facts.get("reportNonce");
    let report_digest = facts.get("reportDigest");
    let report_provenance = facts.get("reportProvenance");
    let exit_code = facts.get("exitCode");
    let command_outcome = facts.get("commandOutcome");

    let report_required = action.is_some_and(|a| {
        a.observe.report.is_some()
            || (a.adapter == "command"
                && command_outcome.and_then(Value::as_str) == Some("EXPECTED_FAILURE"))
    });
    let report_present = ["report", "reportNonce", "reportDigest", "reportProvenance"]
        .iter()
        .any(|f| facts.contains_key(*f));
    if !report_required && !report_present {
        return;
    }

    let report_obj = report.and_then(as_plain_object);
    let nonce_str = report_nonce
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let prov_ok = report_provenance.and_then(Value::as_str) == Some("STRUCTURED_ADAPTER_REPORTED");
    let digest_ok = match (report_obj, nonce_str, report_digest.and_then(Value::as_str)) {
        (Some(_), Some(nonce), Some(dig)) => canonicalize(&json!({
            "facts": report.cloned().unwrap_or(Value::Null),
            "nonce": nonce,
            "protocolVersion": "1.0.0",
        }))
        .ok()
        .is_some_and(|c| sha256_str(&format!("{c}\n")) == dig),
        _ => false,
    };
    if report_obj.is_none() || nonce_str.is_none() || !prov_ok || !digest_ok {
        issues.push(format!("INVALID_STRUCTURED_REPORT:{key}"));
        return;
    }
    if let (Some(rep_map), Some(nonce)) = (report_obj, nonce_str) {
        if !report_nonces.insert(nonce.to_string()) {
            issues.push(format!("DUPLICATE_REPORT_NONCE:{key}"));
        }
        if action.is_some_and(|a| a.adapter == "command")
            && (!is_zero_number(exit_code)
                || rep_map.contains_key("exitCode")
                || rep_map.contains_key("commandOutcome"))
            && (!json_same_strict(rep_map.get("exitCode"), exit_code)
                || !json_same_strict(rep_map.get("commandOutcome"), command_outcome))
        {
            issues.push(format!("CONTRADICTORY_COMMAND_REPORT:{key}"));
        }
    }
}

fn validate_command_terminal_object(
    facts: &IndexMap<String, Value>,
    exit_code: Option<&Value>,
    report_nonce: Option<&Value>,
) -> Option<String> {
    let terminal = facts.get("terminal");
    let terminal_digest = facts.get("terminalDigest");
    let terminal_provenance = facts.get("terminalProvenance");
    let t = terminal.and_then(as_plain_object)?;
    let mut t_keys: Vec<&str> = t.keys().map(String::as_str).collect();
    t_keys.sort_by(|a, b| compare_ordinal(a, b));
    if t_keys
        != [
            "exceptional",
            "exitCode",
            "explicit",
            "natural",
            "nonce",
            "protocolVersion",
            "ready",
            "runtime",
            "runtimeVersion",
        ]
    {
        return None;
    }
    if t.get("protocolVersion").and_then(Value::as_str) != Some("1.0.0")
        || t.get("ready").and_then(Value::as_bool) != Some(true)
        || t.get("exceptional").and_then(Value::as_bool) != Some(false)
    {
        return None;
    }
    let explicit = t.get("explicit").and_then(Value::as_bool)?;
    let natural = t.get("natural").and_then(Value::as_bool)?;
    if (!explicit && !natural) || !json_same_strict(t.get("exitCode"), exit_code) {
        return None;
    }
    let t_nonce = t
        .get("nonce")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?;
    if let Some(rn) = report_nonce
        && rn.as_str() != Some(t_nonce)
    {
        return None;
    }
    if !matches!(
        t.get("runtime").and_then(Value::as_str),
        Some("node" | "bun")
    ) || t
        .get("runtimeVersion")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
        || terminal_provenance.and_then(Value::as_str) != Some("ENGINE_LIFECYCLE_OBSERVED")
    {
        return None;
    }
    let expected_tdig = terminal
        .and_then(|tv| canonicalize(tv).ok())
        .map(|c| sha256_str(&format!("{c}\n")))?;
    if terminal_digest.and_then(Value::as_str) != Some(expected_tdig.as_str()) {
        return None;
    }
    Some(t_nonce.to_string())
}

fn check_command_terminal_issues(
    plan: &QualificationPlan,
    act: &QualificationAction,
    facts: &IndexMap<String, Value>,
    key: &str,
    terminal_nonces: &mut HashSet<String>,
    issues: &mut Vec<String>,
) {
    let exit_code = facts.get("exitCode");
    let command_outcome = facts.get("commandOutcome");
    let terminal_provenance = facts.get("terminalProvenance");
    if terminal_provenance.and_then(Value::as_str) == Some("PROCESS_EXIT_ZERO") {
        let mut fact_keys: Vec<&str> = facts.keys().map(String::as_str).collect();
        fact_keys.sort_by(|a, b| compare_ordinal(a, b));
        let keys_match = fact_keys
            == [
                "commandOutcome",
                "exitCode",
                "stderrDigest",
                "stdoutDigest",
                "terminalProvenance",
            ];
        let digests_ok = [facts.get("stdoutDigest"), facts.get("stderrDigest")]
            .iter()
            .all(|v| v.and_then(Value::as_str).is_some_and(is_sha256_digest));
        let bad_check = plan
            .obligations
            .iter()
            .flat_map(|o| o.checks.iter())
            .any(|c| {
                c.action_id == act.id
                    && (c.field != "exitCode" || !is_zero_number(Some(&c.expected)))
            });
        if !keys_match
            || !is_zero_number(exit_code)
            || command_outcome.and_then(Value::as_str) != Some("PASS")
            || !digests_ok
            || act.observe.trace
            || !act.observe.outputs.is_empty()
            || act.observe.report.is_some()
            || bad_check
        {
            issues.push(format!("INVALID_OPAQUE_COMMAND_COMPLETION:{key}"));
        }
        return;
    }
    match validate_command_terminal_object(facts, exit_code, facts.get("reportNonce")) {
        None => issues.push(format!("INVALID_COMMAND_TERMINAL:{key}")),
        Some(t_nonce) => {
            if !terminal_nonces.insert(t_nonce) {
                issues.push(format!("DUPLICATE_TERMINAL_NONCE:{key}"));
            }
        }
    }
}

fn check_test_adapter_observation_issues(
    act: &QualificationAction,
    facts: &IndexMap<String, Value>,
    exit_code: Option<&Value>,
    exit_code_int: Option<i64>,
    key: &str,
    issues: &mut Vec<String>,
) {
    let test_outcome = facts.get("testOutcome").and_then(Value::as_str);
    let attributed = facts.get("attributed").and_then(Value::as_bool);
    let tests_discovered = facts.get("testsDiscovered").and_then(parse_safe_int);
    let bad_test_facts = !matches!(test_outcome, Some("PASS" | "ASSERTION_FAILURE"))
        || (test_outcome == Some("PASS") && !is_zero_number(exit_code))
        || (test_outcome == Some("ASSERTION_FAILURE") && !exit_code_int.is_some_and(|n| n > 0));
    if bad_test_facts {
        issues.push(format!("CONTRADICTORY_TEST_FACTS:{key}"));
    }
    if test_outcome == Some("ASSERTION_FAILURE") && attributed != Some(true) {
        issues.push(format!("UNATTRIBUTED_TEST_ASSERTION:{key}"));
    }

    let test_files_arr = facts.get("testFiles").and_then(Value::as_array);
    let test_files_strs: Option<Vec<&str>> =
        test_files_arr.and_then(|arr| arr.iter().map(Value::as_str).collect::<Option<Vec<&str>>>());
    let canonical_test_files = test_files_strs.as_ref().is_some_and(|files| {
        !files.is_empty()
            && files.iter().all(|f| is_valid_canonical_test_file(f))
            && is_sorted_unique_strings(files)
    });
    if !canonical_test_files {
        issues.push(format!("INVALID_TEST_FILES:{key}"));
    }

    let af_arr = facts.get("assertionFailureFiles").and_then(Value::as_array);
    let af_strs: Option<Vec<&str>> =
        af_arr.and_then(|arr| arr.iter().map(Value::as_str).collect::<Option<Vec<&str>>>());
    let af_ok = match (&af_strs, &test_files_strs) {
        (Some(af), Some(tf)) => {
            af.iter()
                .all(|f| is_valid_canonical_test_file(f) && tf.contains(f))
                && is_sorted_unique_strings(af)
                && !(test_outcome == Some("ASSERTION_FAILURE") && af.is_empty())
                && !(test_outcome == Some("PASS") && !af.is_empty())
        }
        _ => false,
    };
    if !af_ok {
        issues.push(format!("INVALID_ASSERTION_FAILURE_FILES:{key}"));
    }

    let discovery_bad = match tests_discovered {
        Some(n) if n > 0 => test_files_arr.is_some_and(|tf| (n as usize) < tf.len()),
        _ => true,
    };
    if discovery_bad {
        issues.push(format!("INVALID_TEST_DISCOVERY_COUNT:{key}"));
    }

    if act.adapter == "node-test"
        && ["skippedTests", "cancelledTests", "todoTests"]
            .iter()
            .any(|field| !is_zero_number(facts.get(*field)))
    {
        issues.push(format!("INVALID_NODE_TEST_COMPLETION:{key}"));
    }
}

fn check_completed_observation_issues(
    plan: &QualificationPlan,
    action: Option<&QualificationAction>,
    facts: &IndexMap<String, Value>,
    key: &str,
    report_nonces: &mut HashSet<String>,
    terminal_nonces: &mut HashSet<String>,
    issues: &mut Vec<String>,
) {
    let exit_code = facts.get("exitCode");
    let command_outcome = facts.get("commandOutcome");
    check_structured_report_issues(facts, action, key, report_nonces, issues);

    if action.is_some_and(|a| a.adapter == "turbo")
        && command_outcome.and_then(Value::as_str) == Some("EXPECTED_FAILURE")
    {
        issues.push(format!("UNSUPPORTED_TURBO_COMPLETION:{key}"));
    }

    let exit_code_int = exit_code.and_then(parse_safe_int);
    if !exit_code_int.is_some_and(|n| n >= 0) {
        issues.push(format!("CONTRADICTORY_PROCESS_FACTS:{key}"));
    }

    if action.is_some_and(|a| a.adapter == "command" || a.adapter == "turbo")
        && facts.contains_key("commandOutcome")
    {
        let co_str = command_outcome.and_then(Value::as_str);
        let bad = !matches!(co_str, Some("PASS" | "EXPECTED_FAILURE"))
            || (co_str == Some("PASS") && !is_zero_number(exit_code))
            || (co_str == Some("EXPECTED_FAILURE") && !exit_code_int.is_some_and(|n| n > 0));
        if bad {
            issues.push(format!("CONTRADICTORY_COMMAND_FACTS:{key}"));
        }
    }

    if let Some(act) = action {
        if act.adapter == "command" {
            check_command_terminal_issues(plan, act, facts, key, terminal_nonces, issues);
        }
        if act.adapter == "node-test" || act.adapter == "bun-native" {
            check_test_adapter_observation_issues(
                act,
                facts,
                exit_code,
                exit_code_int,
                key,
                issues,
            );
        }
    }
}

fn observation_issues(
    plan: &QualificationPlan,
    plan_digest: &str,
    candidate_digest: &str,
    observations: &[QualificationObservation],
) -> Vec<String> {
    let mut issues = Vec::new();
    let mut expected: IndexSet<String> = IndexSet::new();
    for world in &plan.worlds {
        for attempt in 1..=plan.required_attempts {
            for action in &plan.actions {
                expected.insert(format!("{}/{}/{}", world.id, attempt, action.id));
            }
        }
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut report_nonces: HashSet<String> = HashSet::new();
    let mut terminal_nonces: HashSet<String> = HashSet::new();

    for observation in observations {
        let key = format!(
            "{}/{}/{}",
            observation.world_id, observation.attempt, observation.action_id
        );
        if !expected.contains(&key) {
            issues.push(format!("UNEXPECTED_OBSERVATION:{key}"));
        }
        if !seen.insert(key.clone()) {
            issues.push(format!("DUPLICATE_OBSERVATION:{key}"));
        }
        let action = plan
            .actions
            .iter()
            .find(|item| item.id == observation.action_id);

        if observation.state == "COMPLETED" {
            check_completed_observation_issues(
                plan,
                action,
                &observation.facts,
                &key,
                &mut report_nonces,
                &mut terminal_nonces,
                &mut issues,
            );
        }

        let expected_binding = qualification_binding(
            plan_digest,
            candidate_digest,
            &observation.world_id,
            observation.attempt as f64,
            &observation.action_id,
        );
        if expected_binding.ok().as_deref() != Some(observation.binding_digest.as_str()) {
            issues.push(format!("INVALID_BINDING:{key}"));
        }
    }

    for key in &expected {
        if !seen.contains(key) {
            issues.push(format!("MISSING_OBSERVATION:{key}"));
        }
    }
    issues
}

fn runtime_issues(plan: &QualificationPlan, provenance: &QualificationProvenance) -> Vec<String> {
    let mut issues = Vec::new();
    let tools = &provenance.runtime.tools;
    let mut observed_keys: Vec<&str> = tools.keys().map(String::as_str).collect();
    observed_keys.sort_by(|a, b| compare_ordinal(a, b));
    let mut plan_keys: Vec<&str> = plan.tools.iter().map(|t| t.id.as_str()).collect();
    plan_keys.sort_by(|a, b| compare_ordinal(a, b));
    if observed_keys != plan_keys {
        issues.push("RUNTIME_TOOL_INVENTORY_MISMATCH".to_string());
    }
    let default_args = vec!["--version".to_string()];
    for tool in &plan.tools {
        let Some(observed) = tools.get(&tool.id) else {
            issues.push(format!("RUNTIME_TOOL_CONCORDANCE:{}", tool.id));
            continue;
        };
        let expected_exec = tool
            .version_command
            .as_ref()
            .map(|vc| vc.executable.as_str())
            .unwrap_or(observed.executable.as_str());
        let expected_args = tool
            .version_command
            .as_ref()
            .map(|vc| &vc.arguments)
            .unwrap_or(&default_args);
        if observed.digest != tool.digest
            || observed.version != tool.version
            || observed.executable != expected_exec
            || !plan
                .actions
                .iter()
                .any(|action| action.executable == observed.executable)
            || observed.version_arguments != *expected_args
        {
            issues.push(format!("RUNTIME_TOOL_CONCORDANCE:{}", tool.id));
        }
    }
    issues
}

/// Exact `decodeURIComponent` implementation: decodes `%XX` UTF-8 byte sequences, failing on
/// malformed escapes or invalid UTF-8 (matching JS `URIError`).
fn decode_uri_component(s: &str) -> Result<String, ()> {
    let mut iter = s.as_bytes().iter().copied();
    let mut out = Vec::with_capacity(s.len());
    while let Some(b) = iter.next() {
        if b == b'%' {
            let hi = (iter.next().ok_or(())? as char).to_digit(16).ok_or(())?;
            let lo = (iter.next().ok_or(())? as char).to_digit(16).ok_or(())?;
            out.push(((hi << 4) | lo) as u8);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn verify_ed25519_ci_signature(
    public_key_pem: &str,
    payload_value: &Value,
    signature_b64: &str,
) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_public_key_pem(public_key_pem) else {
        return false;
    };
    let Ok(canonical) = canonicalize(payload_value) else {
        return false;
    };
    let Ok(sig_bytes) = BASE64_STANDARD.decode(signature_b64.as_bytes()) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig_bytes) else {
        return false;
    };
    verifying_key.verify(canonical.as_bytes(), &sig).is_ok()
}

fn is_valid_bitbucket_pipeline_url(
    pipeline_url: &str,
    repository_id: &str,
    pipeline_id: &str,
) -> bool {
    let Ok(url) = Url::parse(pipeline_url) else {
        return false;
    };
    let mut segments = Vec::new();
    for seg in url.path().split('/').filter(|s| !s.is_empty()) {
        let Ok(decoded) = decode_uri_component(seg) else {
            return false;
        };
        segments.push(decoded);
    }
    let host = url.host_str().unwrap_or_default();
    let (repo_identity, immutable_identity) = match segments.iter().rposition(|s| s == "pipelines")
    {
        None => (false, false),
        Some(pi) => {
            let repo_segs: &[String] = if host == "api.bitbucket.org" {
                segments.get(2..pi).unwrap_or(&[])
            } else {
                segments.get(..pi).unwrap_or(&[])
            };
            let repo_ok = matches!(
                repo_segs,
                [owner, repo] if format!("{owner}/{repo}") == repository_id
            ) && (host != "api.bitbucket.org"
                || (segments.first().map(String::as_str) == Some("2.0")
                    && segments.get(1).map(String::as_str) == Some("repositories")));
            let imm_ok = (segments.get(pi + 1).map(String::as_str) == Some("results")
                && segments.len() == pi + 3
                && segments.get(pi + 2).map(String::as_str) == Some(pipeline_id))
                || (host == "api.bitbucket.org"
                    && segments.len() == pi + 2
                    && segments.get(pi + 1).map(String::as_str) == Some(pipeline_id));
            (repo_ok, imm_ok)
        }
    };
    let has_query = url.query().is_some_and(|q| !q.is_empty());
    let has_fragment = url.fragment().is_some_and(|f| !f.is_empty());
    url.scheme() == "https"
        && (host == "bitbucket.org" || host == "api.bitbucket.org")
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && !has_query
        && !has_fragment
        && repo_identity
        && immutable_identity
}

/// Port of `verifyQualificationCiObservation(plan, planDigest, value)`
/// (`src/core/qualification.ts:307`).
pub fn verify_qualification_ci_observation(
    plan: &QualificationPlan,
    plan_digest: &str,
    value: Option<&Value>,
) -> QualificationCiVerificationResult {
    let Some(ci_trust) = &plan.ci_trust else {
        return QualificationCiVerificationResult {
            valid: false,
            reasons: vec!["LIVE_CI_TRUST_ROOT_MISSING".to_string()],
        };
    };
    let Some(val) = value.filter(|v| !v.is_null() && !js::is_undefined(v)) else {
        return QualificationCiVerificationResult {
            valid: false,
            reasons: vec!["LIVE_CI_OBSERVATION_MISSING".to_string()],
        };
    };
    let Ok(statement) = validate_qualification_ci_observation(val) else {
        return QualificationCiVerificationResult {
            valid: false,
            reasons: vec!["LIVE_CI_OBSERVATION_INVALID".to_string()],
        };
    };

    let mut reasons = Vec::new();
    if statement.repository_id != ci_trust.repository_id
        || statement.observer_id != ci_trust.observer_id
    {
        reasons.push("LIVE_CI_OBSERVER_DOMAIN_MISMATCH".to_string());
    }
    if statement.plan_digest != plan_digest
        || statement.candidate_digest != plan.subject.candidate_digest
        || statement.input_digest != plan.subject.input_digest
        || statement.commit != plan.subject.commit
        || statement.base_commit != plan.subject.base_commit
    {
        reasons.push("LIVE_CI_SUBJECT_MISMATCH".to_string());
    }
    if statement.terminal_result != "SUCCESS" {
        reasons.push("LIVE_CI_TERMINAL_NOT_SUCCESS".to_string());
    }
    let unique_step_ids: HashSet<String> = statement
        .steps
        .iter()
        .map(|s| s.id.to_lowercase())
        .collect();
    if unique_step_ids.len() != statement.steps.len() {
        reasons.push("LIVE_CI_DUPLICATE_STEP".to_string());
    }
    for required in &ci_trust.required_steps {
        let observed = statement.steps.iter().find(|s| s.id == required.id);
        let satisfied = observed.is_some_and(|obs| {
            obs.result == "SUCCESS"
                && obs.command_digest == required.command_digest
                && obs.commit == plan.subject.commit
        });
        if !satisfied {
            reasons.push(format!("LIVE_CI_REQUIRED_STEP_UNSATISFIED:{}", required.id));
        }
    }
    if statement
        .steps
        .iter()
        .any(|s| s.commit != plan.subject.commit)
    {
        reasons.push("LIVE_CI_STEP_COMMIT_MISMATCH".to_string());
    }
    if !is_valid_bitbucket_pipeline_url(
        &statement.pipeline_url,
        &statement.repository_id,
        &statement.pipeline_id,
    ) {
        reasons.push("LIVE_CI_PIPELINE_IDENTITY_INVALID".to_string());
    }

    let mut payload_val = serde_json::to_value(&statement).unwrap_or(Value::Null);
    if let Some(m) = payload_val.as_object_mut() {
        m.shift_remove("signature");
    }
    let signed_doc = json!({
        "domain": "ASSERTLEDGER_CI_OBSERVATION_V1",
        "statement": payload_val,
    });
    if !verify_ed25519_ci_signature(&ci_trust.public_key_pem, &signed_doc, &statement.signature) {
        reasons.push("LIVE_CI_SIGNATURE_INVALID".to_string());
    }

    let mut dedup: Vec<String> = reasons
        .into_iter()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    dedup.sort_by(|a, b| compare_ordinal(a, b));
    QualificationCiVerificationResult {
        valid: dedup.is_empty(),
        reasons: dedup,
    }
}

fn is_operational_test_outcome(v: Option<&Value>) -> bool {
    let Some(s) = v.and_then(Value::as_str) else {
        return false;
    };
    matches!(
        s,
        "COLLECTION_FAILURE"
            | "COMPILE_FAILURE"
            | "PROCESS_CRASH"
            | "TIMEOUT"
            | "INFRA_ERROR"
            | "NO_TEST_DISCOVERED"
    )
}

fn collect_global_qualification_issues(
    plan: &QualificationPlan,
    plan_digest: &str,
    candidate_digest: &str,
    observations: &[QualificationObservation],
    provenance: &QualificationProvenance,
) -> Vec<String> {
    let mut global_issues = observation_issues(plan, plan_digest, candidate_digest, observations);
    global_issues.extend(runtime_issues(plan, provenance));

    for observation in observations {
        let action = plan
            .actions
            .iter()
            .find(|item| item.id == observation.action_id);
        if action.map(|a| a.adapter.as_str()) != Some("command") || observation.state != "COMPLETED"
        {
            continue;
        }
        if let Some(act) = action
            && let Some(terminal_obj) = observation.facts.get("terminal").and_then(as_plain_object)
        {
            let rt_ver = terminal_obj.get("runtimeVersion").and_then(Value::as_str);
            let concordant = provenance.runtime.tools.values().any(|tool| {
                tool.executable == act.executable && Some(tool.version.as_str()) == rt_ver
            });
            if !concordant {
                global_issues.push(format!(
                    "COMMAND_TERMINAL_RUNTIME_CONCORDANCE:{}",
                    observation.action_id
                ));
            }
        }
    }

    for action in &plan.actions {
        if !provenance.adapter_versions.contains_key(&action.adapter) {
            global_issues.push(format!("MISSING_ADAPTER_VERSION:{}", action.adapter));
        }
    }
    for (adapter, version) in &provenance.adapter_versions {
        let supported = QUALIFICATION_ADAPTER_VERSIONS
            .iter()
            .find(|(k, _)| *k == adapter.as_str())
            .is_some_and(|(_, v)| *v == version.as_str());
        if !supported {
            global_issues.push(format!("UNSUPPORTED_ADAPTER_VERSION:{adapter}:{version}"));
        }
    }
    global_issues
}

fn check_obligation_suite_coverage(
    plan: &QualificationPlan,
    obligation: &QualificationObligation,
    observations: &[QualificationObservation],
    reasons: &mut Vec<String>,
) {
    let checked_actions: HashSet<&str> = obligation
        .checks
        .iter()
        .map(|c| c.action_id.as_str())
        .collect();
    for suite_id in &obligation.suite_ids {
        let suite = plan.suites.iter().find(|s| &s.id == suite_id);
        if suite.is_none_or(|s| s.extraction != "COMPLETE" || s.files.is_empty()) {
            reasons.push(format!("SUITE_NOT_EXTRACTED:{suite_id}"));
        }
        for world in plan.worlds.iter().filter(|w| {
            w.kind != "TARGET"
                || w.discriminants
                    .iter()
                    .any(|d| d.obligation_id == obligation.id)
        }) {
            for attempt in 1..=plan.required_attempts {
                let mut observed_files: HashSet<&str> = HashSet::new();
                for item in observations {
                    if item.world_id == world.id
                        && item.attempt == attempt
                        && checked_actions.contains(item.action_id.as_str())
                        && item.state == "COMPLETED"
                        && item
                            .facts
                            .get("testsDiscovered")
                            .and_then(Value::as_f64)
                            .is_some_and(|n| n > 0.0)
                        && let Some(tf) = item.facts.get("testFiles").and_then(Value::as_array)
                    {
                        for f in tf.iter().filter_map(Value::as_str) {
                            observed_files.insert(f);
                        }
                    }
                }
                if let Some(s) = suite {
                    for file in &s.files {
                        if !observed_files.contains(file.as_str()) {
                            reasons.push(format!(
                                "SUITE_FILE_NOT_OBSERVED:{suite_id}:{}:{attempt}:{file}",
                                world.id
                            ));
                        }
                    }
                }
            }
        }
    }
}

fn is_target_attempt_discriminating(
    plan: &QualificationPlan,
    obligation: &QualificationObligation,
    world: &QualificationWorld,
    attempt: i64,
    observations: &[QualificationObservation],
    failed: &HashSet<String>,
) -> bool {
    let Some(disc) = world
        .discriminants
        .iter()
        .find(|d| d.obligation_id == obligation.id)
    else {
        return false;
    };
    disc.check_ids.iter().any(|id| {
        if !failed.contains(id) {
            return false;
        }
        if obligation.kind != "tests" {
            return true;
        }
        let Some(check) = obligation.checks.iter().find(|c| &c.id == id) else {
            return false;
        };
        let Some(act) = plan.actions.iter().find(|a| a.id == check.action_id) else {
            return false;
        };
        let Some(obs) = observations.iter().find(|item| {
            item.world_id == world.id
                && item.attempt == attempt
                && item.action_id == check.action_id
        }) else {
            return false;
        };
        let af_owned = obs
            .facts
            .get("assertionFailureFiles")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().filter_map(Value::as_str).any(|file| {
                    act.arguments.iter().any(|arg| arg == file)
                        && plan.suites.iter().any(|suite| {
                            obligation.suite_ids.contains(&suite.id)
                                && suite.files.iter().any(|sf| sf == file)
                        })
                })
            });
        (act.adapter == "node-test" || act.adapter == "bun-native")
            && af_owned
            && obs.state == "COMPLETED"
            && obs.facts.get("testOutcome").and_then(Value::as_str) == Some("ASSERTION_FAILURE")
            && obs.facts.get("attributed").and_then(Value::as_bool) == Some(true)
    })
}

struct AttemptEvaluation {
    signature: String,
    operational: bool,
    failed: HashSet<String>,
}

struct ObligationEvalState {
    rejected: bool,
    reasons: Vec<String>,
    mismatches: HashSet<String>,
}

fn evaluate_world_attempt(
    plan: &QualificationPlan,
    obligation: &QualificationObligation,
    world: &QualificationWorld,
    attempt: i64,
    observations: &[QualificationObservation],
    state: &mut ObligationEvalState,
) -> Result<AttemptEvaluation, QualificationCoreError> {
    let mut failed: HashSet<String> = HashSet::new();
    let mut checked_values: Vec<Value> = Vec::new();
    let mut operational = false;

    for check in &obligation.checks {
        let observation = observations.iter().find(|item| {
            item.world_id == world.id
                && item.attempt == attempt
                && item.action_id == check.action_id
        });
        let action = plan.actions.iter().find(|a| a.id == check.action_id);
        let Some(obs) = observation else {
            operational = true;
            continue;
        };
        let tests_required = action
            .is_some_and(|a| a.adapter == "node-test" || a.adapter == "bun-native")
            || obligation.kind == "tests";

        if obligation.kind == "tests"
            && world.kind != "TARGET"
            && action.is_some_and(|a| a.adapter == "node-test" || a.adapter == "bun-native")
            && obs.state == "COMPLETED"
            && (obs.facts.get("testOutcome").and_then(Value::as_str) != Some("PASS")
                || !is_zero_number(obs.facts.get("exitCode")))
        {
            state.rejected = true;
            state.reasons.push(format!(
                "TEST_BASELINE_NOT_PASS:{}:{attempt}:{}",
                world.id, check.action_id
            ));
        }

        let cmd_non_zero_unreported = action
            .is_some_and(|a| a.adapter == "command" || a.adapter == "turbo")
            && !is_zero_number(obs.facts.get("exitCode"))
            && obs.facts.get("commandOutcome").and_then(Value::as_str) != Some("EXPECTED_FAILURE");
        let tests_not_discovered = tests_required
            && !obs
                .facts
                .get("testsDiscovered")
                .and_then(Value::as_f64)
                .is_some_and(|n| n > 0.0);
        if obs.state != "COMPLETED"
            || cmd_non_zero_unreported
            || tests_not_discovered
            || is_operational_test_outcome(obs.facts.get("testOutcome"))
        {
            operational = true;
            state.reasons.push(format!(
                "OPERATIONAL_FAILURE:{}:{attempt}:{}",
                world.id, check.action_id
            ));
        }

        let actual = field_value(&obs.facts, &check.field);
        match actual {
            None => {
                checked_values.push(json!({ "absent": check.field }));
                operational = true;
                state
                    .reasons
                    .push(format!("MISSING_FACT:{}:{attempt}:{}", world.id, check.id));
            }
            Some(val) => {
                checked_values.push(val.clone());
            }
        }
        if !matches_expected(actual, &check.expected) {
            failed.insert(check.id.clone());
            state.mismatches.insert(check.id.clone());
        }
    }

    let signature = canonicalize(&json!({
        "operational": operational,
        "checkedValues": checked_values,
    }))
    .map_err(QualificationCoreError::message)?;
    Ok(AttemptEvaluation {
        signature,
        operational,
        failed,
    })
}

fn finalize_qualification_assessment(
    obligation: &QualificationObligation,
    state: ObligationEvalState,
) -> QualificationAssessment {
    let mut dedup_reasons: Vec<String> = state
        .reasons
        .into_iter()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    dedup_reasons.sort_by(|a, b| compare_ordinal(a, b));
    let mut sorted_mismatches: Vec<String> = state.mismatches.into_iter().collect();
    sorted_mismatches.sort_by(|a, b| compare_ordinal(a, b));
    let status = if state.rejected {
        "REJECTED"
    } else if !dedup_reasons.is_empty() {
        "OPEN"
    } else {
        "COVERED"
    };
    QualificationAssessment {
        obligation_id: obligation.id.clone(),
        kind: obligation.kind.clone(),
        required: obligation.required,
        status: status.to_string(),
        reasons: dedup_reasons,
        mismatch_check_ids: sorted_mismatches,
    }
}

fn assess_qualification_obligation(
    plan: &QualificationPlan,
    plan_digest: &str,
    obligation: &QualificationObligation,
    observations: &[QualificationObservation],
    external_ci: Option<&Value>,
    global_issues: &[String],
) -> Result<QualificationAssessment, QualificationCoreError> {
    let mut state = ObligationEvalState {
        rejected: !global_issues.is_empty(),
        reasons: global_issues.to_vec(),
        mismatches: HashSet::new(),
    };
    for suite in &plan.suites {
        if !plan
            .obligations
            .iter()
            .any(|item| item.suite_ids.contains(&suite.id))
        {
            state.reasons.push(format!("UNASSIGNED_SUITE:{}", suite.id));
        }
    }

    check_obligation_suite_coverage(plan, obligation, observations, &mut state.reasons);

    if obligation.kind == "ci-live" {
        let admission = verify_qualification_ci_observation(plan, plan_digest, external_ci);
        state.reasons.extend(admission.reasons);
        return Ok(finalize_qualification_assessment(obligation, state));
    }

    let targets: Vec<&str> = plan
        .worlds
        .iter()
        .filter(|w| {
            w.kind == "TARGET"
                && w.discriminants
                    .iter()
                    .any(|d| d.obligation_id == obligation.id)
        })
        .map(|w| w.id.as_str())
        .collect();
    if targets.is_empty() {
        state
            .reasons
            .push("MISSING_TARGET_DISCRIMINANT".to_string());
    }

    for world in &plan.worlds {
        if world.kind == "TARGET" && !targets.contains(&world.id.as_str()) {
            continue;
        }
        let discriminant = world
            .discriminants
            .iter()
            .find(|d| d.obligation_id == obligation.id);
        let mut signatures: HashSet<String> = HashSet::new();
        for attempt in 1..=plan.required_attempts {
            let eval =
                evaluate_world_attempt(plan, obligation, world, attempt, observations, &mut state)?;
            signatures.insert(eval.signature);
            if eval.operational {
                continue;
            }
            if world.kind != "TARGET" && !eval.failed.is_empty() {
                state.rejected = true;
                state
                    .reasons
                    .push(format!("BASELINE_MISMATCH:{}:{attempt}", world.id));
            }
            if world.kind == "TARGET" {
                if !is_target_attempt_discriminating(
                    plan,
                    obligation,
                    world,
                    attempt,
                    observations,
                    &eval.failed,
                ) {
                    state
                        .reasons
                        .push(format!("FAULT_NOT_DETECTED:{}:{attempt}", world.id));
                }
                let has_undeclared = eval
                    .failed
                    .iter()
                    .any(|id| discriminant.is_none_or(|disc| !disc.check_ids.contains(id)));
                if has_undeclared {
                    state
                        .reasons
                        .push(format!("UNDECLARED_MISMATCH:{}:{attempt}", world.id));
                }
            }
        }
        if signatures.len() != 1 {
            state
                .reasons
                .push(format!("UNSTABLE_OBSERVATIONS:{}", world.id));
        }
    }

    Ok(finalize_qualification_assessment(obligation, state))
}

/// Core receipt computation over already-validated inputs.
pub fn create_qualification_receipt_from_parts(
    plan: QualificationPlan,
    plan_digest: String,
    candidate_digest: String,
    observations: Vec<QualificationObservation>,
    provenance: QualificationProvenance,
    external_ci: Option<Value>,
) -> Result<QualificationReceipt, QualificationCoreError> {
    let computed_plan_digest =
        sha256_canonical_serializable(&plan).map_err(QualificationCoreError::message)?;
    if computed_plan_digest != plan_digest {
        return Err(QualificationCoreError::message(
            "Qualification plan digest mismatch",
        ));
    }
    if candidate_digest != plan.subject.candidate_digest {
        return Err(QualificationCoreError::message(
            "Qualification candidate digest mismatch",
        ));
    }

    let global_issues = collect_global_qualification_issues(
        &plan,
        &plan_digest,
        &candidate_digest,
        &observations,
        &provenance,
    );

    let mut assessments = Vec::with_capacity(plan.obligations.len());
    for obligation in &plan.obligations {
        assessments.push(assess_qualification_obligation(
            &plan,
            &plan_digest,
            obligation,
            &observations,
            external_ci.as_ref(),
            &global_issues,
        )?);
    }

    let covered_guarantee_ids: Vec<String> = assessments
        .iter()
        .filter(|a| a.status == "COVERED")
        .map(|a| a.obligation_id.clone())
        .collect();
    let open_guarantee_ids: Vec<String> = assessments
        .iter()
        .filter(|a| a.status != "COVERED")
        .map(|a| a.obligation_id.clone())
        .collect();
    let decision = if !global_issues.is_empty()
        || assessments
            .iter()
            .any(|a| a.required && a.status == "REJECTED")
    {
        "REJECTED"
    } else if assessments
        .iter()
        .any(|a| a.required && a.status != "COVERED")
    {
        "OPEN"
    } else {
        "QUALIFIED"
    }
    .to_string();

    let decision_projection = json!({
        "planDigest": plan_digest,
        "candidateDigest": candidate_digest,
        "assessments": assessments,
        "coveredGuaranteeIds": covered_guarantee_ids,
        "openGuaranteeIds": open_guarantee_ids,
        "decision": decision,
    });
    let decision_digest =
        sha256_canonical(&decision_projection).map_err(QualificationCoreError::message)?;

    let artifact_val = json!({
        "schemaVersion": "1.0.0",
        "plan": plan,
        "planDigest": plan_digest,
        "candidateDigest": candidate_digest,
        "assessments": assessments,
        "coveredGuaranteeIds": covered_guarantee_ids,
        "openGuaranteeIds": open_guarantee_ids,
        "decision": decision,
        "observations": observations,
        "provenance": provenance,
        "externalCi": external_ci,
        "decisionDigest": decision_digest,
    });
    let artifact_digest =
        sha256_canonical(&artifact_val).map_err(QualificationCoreError::message)?;

    let mut full_val = artifact_val;
    if let Some(m) = full_val.as_object_mut() {
        m.insert("artifactDigest".into(), Value::String(artifact_digest));
    }
    validate_qualification_receipt(&full_val).map_err(QualificationCoreError::message)
}

/// Port of `createQualificationReceipt(input)` (`src/core/qualification.ts:404`).
pub fn create_qualification_receipt(
    input: &Value,
) -> Result<QualificationReceipt, QualificationCoreError> {
    let Some(obj) = as_plain_object(input) else {
        return Err(QualificationCoreError::message(
            "Qualification receipt input must be an object",
        ));
    };
    let plan = parse_qualification_plan(obj.get("plan").unwrap_or(&Value::Null))?;
    let plan_digest = obj
        .get("planDigest")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let candidate_digest = obj
        .get("candidateDigest")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let computed_plan_digest =
        sha256_canonical_serializable(&plan).map_err(QualificationCoreError::message)?;
    if computed_plan_digest != plan_digest {
        return Err(QualificationCoreError::message(
            "Qualification plan digest mismatch",
        ));
    }
    if candidate_digest != plan.subject.candidate_digest {
        return Err(QualificationCoreError::message(
            "Qualification candidate digest mismatch",
        ));
    }
    let raw_obs = obj
        .get("observations")
        .and_then(Value::as_array)
        .ok_or_else(|| QualificationCoreError::message("observations must be an array"))?;
    let mut observations = Vec::with_capacity(raw_obs.len());
    for (idx, item) in raw_obs.iter().enumerate() {
        let parsed = validate_qualification_observation(item, &format!("observations[{idx}]"))
            .map_err(QualificationCoreError::message)?;
        observations.push(parsed);
    }
    let provenance =
        validate_qualification_provenance(obj.get("provenance").unwrap_or(&Value::Null))
            .map_err(QualificationCoreError::message)?;
    let external_ci = match obj.get("externalCi") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.clone()),
    };
    create_qualification_receipt_from_parts(
        plan,
        plan_digest,
        candidate_digest,
        observations,
        provenance,
        external_ci,
    )
}

/// Port of `replayQualificationReceipt(value, expectedDomain?)` (`src/core/qualification.ts:659`).
pub fn replay_qualification_receipt(
    value: &Value,
    expected_domain: Option<&QualificationExpectedDomain>,
) -> QualificationReplayResult {
    let mut result = QualificationReplayResult {
        valid: false,
        integrity_valid: false,
        semantics_valid: false,
        domain_valid: false,
        reexecuted: false,
        producer_authenticated: false,
    };

    let Ok(receipt) = validate_qualification_receipt(value) else {
        return result;
    };

    let Ok(mut receipt_val) = serde_json::to_value(&receipt) else {
        return result;
    };
    if let Some(m) = receipt_val.as_object_mut() {
        m.shift_remove("artifactDigest");
    }
    let decision_proj = json!({
        "planDigest": receipt.plan_digest,
        "candidateDigest": receipt.candidate_digest,
        "assessments": receipt.assessments,
        "coveredGuaranteeIds": receipt.covered_guarantee_ids,
        "openGuaranteeIds": receipt.open_guarantee_ids,
        "decision": receipt.decision,
    });
    let Ok(expected_artifact_digest) = sha256_canonical(&receipt_val) else {
        return result;
    };
    let Ok(expected_decision_digest) = sha256_canonical(&decision_proj) else {
        return result;
    };
    result.integrity_valid = receipt.artifact_digest == expected_artifact_digest
        && receipt.decision_digest == expected_decision_digest;

    let computed = match create_qualification_receipt_from_parts(
        receipt.plan.clone(),
        receipt.plan_digest.clone(),
        receipt.candidate_digest.clone(),
        receipt.observations.clone(),
        receipt.provenance.clone(),
        receipt.external_ci.clone(),
    ) {
        Ok(c) => c,
        Err(_) => return result,
    };
    let rt_ok = runtime_issues(&receipt.plan, &receipt.provenance).is_empty();
    let obs_ok = observation_issues(
        &receipt.plan,
        &receipt.plan_digest,
        &receipt.candidate_digest,
        &receipt.observations,
    )
    .is_empty();
    let canon_eq = match (
        canonicalize_serializable(&computed),
        canonicalize_serializable(&receipt),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    result.semantics_valid = rt_ok && obs_ok && canon_eq;

    result.domain_valid = match expected_domain {
        None => true,
        Some(dom) => {
            dom.plan_digest == receipt.plan_digest
                && dom.candidate_digest == receipt.candidate_digest
                && dom.input_digest == receipt.plan.subject.input_digest
                && dom.commit == receipt.plan.subject.commit
                && dom.base_commit == receipt.plan.subject.base_commit
                && dom
                    .mechanism_digest
                    .as_deref()
                    .is_none_or(|md| md == receipt.provenance.runtime.mechanism_digest)
        }
    };
    result.valid = result.integrity_valid && result.semantics_valid && result.domain_valid;
    result
}

/// Port of `admitQualificationCi(value, externalCi)` (`src/core/qualification.ts:719`).
pub fn admit_qualification_ci(
    value: &Value,
    external_ci: &Value,
) -> Result<QualificationReceipt, QualificationCoreError> {
    if !replay_qualification_receipt(value, None).valid {
        return Err(QualificationCoreError::message(
            "QUALIFICATION_SOURCE_RECEIPT_INVALID",
        ));
    }
    let receipt = validate_qualification_receipt(value).map_err(QualificationCoreError::message)?;
    let ext = if external_ci.is_null() || js::is_undefined(external_ci) {
        None
    } else {
        Some(external_ci.clone())
    };
    create_qualification_receipt_from_parts(
        receipt.plan,
        receipt.plan_digest,
        receipt.candidate_digest,
        receipt.observations,
        receipt.provenance,
        ext,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_uri_component_rejects_malformed_percent_sequences() {
        assert_eq!(decode_uri_component("abc%20def").as_deref(), Ok("abc def"));
        assert!(decode_uri_component("%").is_err());
        assert!(decode_uri_component("%2").is_err());
        assert!(decode_uri_component("%ZZ").is_err());
        assert!(decode_uri_component("%FF").is_err());
    }

    #[test]
    fn bitbucket_pipeline_url_and_canonical_test_file_edge_cases() {
        assert!(is_valid_canonical_test_file("tests/a.test.ts"));
        assert!(!is_valid_canonical_test_file(""));
        assert!(!is_valid_canonical_test_file("/abs/path.ts"));
        assert!(!is_valid_canonical_test_file("a/../b.ts"));
        assert!(!is_valid_canonical_test_file("C:foo.ts"));

        assert!(is_valid_bitbucket_pipeline_url(
            "https://bitbucket.org/org/repo/pipelines/results/123",
            "org/repo",
            "123"
        ));
        assert!(!is_valid_bitbucket_pipeline_url(
            "http://bitbucket.org/org/repo/pipelines/results/123",
            "org/repo",
            "123"
        ));
        assert!(!is_valid_bitbucket_pipeline_url(
            "https://bitbucket.org/org/repo/pipelines/results/999",
            "org/repo",
            "123"
        ));
        assert!(!is_valid_bitbucket_pipeline_url(
            "https://bitbucket.org/org/repo/pipelines/results/%ZZ",
            "org/repo",
            "123"
        ));
    }
}
