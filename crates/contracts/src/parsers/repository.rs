//! Parsers and validators for RepositoryAnalysis, RepositoryAudit (v1..v2), and
//! RepositoryInit (Config/Lock/Result v1..v5).

use crate::canonical::{canonicalize_value, compare_utf16, sha256_bytes, sha256_canonical};
use crate::error::ContractError;
use crate::parsers::verification::{
    assert_v7_adapter_invariants, parse_adapter_v1, parse_adapter_v3, parse_adapter_v6,
    parse_adapter_v7, parse_structured_command, validate_verification_request_v1_at,
};
use crate::port::is_init_portable_path;
use crate::types::*;
use crate::validate::*;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use unicode_normalization::UnicodeNormalization;

// ---- Helpers matching `src/contracts/index.ts` ----

fn repository_audit_portable_key(value: &str) -> String {
    value.nfc().collect::<String>().to_lowercase()
}

fn init_portable_key(value: &str) -> String {
    value.to_lowercase().nfc().collect::<String>()
}

fn is_node_absolute_path(p: &str) -> bool {
    #[cfg(windows)]
    {
        let b = p.as_bytes();
        matches!(b, [b'/' | b'\\', ..])
            || matches!(b, [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic())
    }
    #[cfg(not(windows))]
    {
        p.starts_with('/')
    }
}

fn is_absolute_like(value: &str) -> bool {
    let b = value.as_bytes();
    let regex_match = matches!(b, [drive, b':', ..] if drive.is_ascii_alphabetic())
        || matches!(b, [b'/' | b'\\', ..]);
    regex_match || is_node_absolute_path(value)
}

/// Check whether `p` is already normalized according to Node's `path.normalize(p) === p`.
fn is_node_normalized_path(p: &str) -> bool {
    if p.is_empty() {
        return false;
    }
    #[cfg(windows)]
    {
        // On Windows, `path.normalize` converts `/` -> `\`, collapses repeated `\` (except UNC
        // leading `\\`), resolves `.` and `..`.
        if p.contains('/') {
            return false;
        }
        let body = if let Some(rest) = p.strip_prefix("\\\\") {
            rest
        } else if matches!(p.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic()) {
            p.get(3..).unwrap_or("")
        } else if let Some(rest) = p.strip_prefix('\\') {
            rest
        } else {
            p
        };
        if body.is_empty() {
            return true;
        }
        if body.contains("\\\\") {
            return false;
        }
        let trimmed = body.strip_suffix('\\').unwrap_or(body);
        for seg in trimmed.split('\\') {
            if seg == "." || seg == ".." {
                return false;
            }
        }
        true
    }
    #[cfg(not(windows))]
    {
        if p.contains("//") {
            return false;
        }
        let body = p.strip_prefix('/').unwrap_or(p);
        let trimmed = body.strip_suffix('/').unwrap_or(body);
        if trimmed.is_empty() {
            return true;
        }
        for seg in trimmed.split('/') {
            if seg == "." || seg == ".." {
                return false;
            }
        }
        true
    }
}

fn has_unsafe_exec_char(executable: &str) -> bool {
    executable
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '<' | '>' | '`'))
}

fn init_command_safe(cmd: &StructuredCommand) -> bool {
    let has_ctrl = |s: &str| {
        s.chars().any(|c| {
            let cp = c as u32;
            cp <= 0x1f || cp == 0x7f
        })
    };
    !cmd.executable.is_empty()
        && !is_absolute_like(&cmd.executable)
        && !has_unsafe_exec_char(&cmd.executable)
        && !has_ctrl(&cmd.executable)
        && cmd
            .arguments
            .iter()
            .all(|arg| !is_absolute_like(arg) && !has_ctrl(arg))
}

fn is_test_source_path(evidence_path: &str) -> bool {
    const EXTENSIONS: &[&str] = &[".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".tsx", ".py"];
    let Some(stem_path) = EXTENSIONS
        .iter()
        .find_map(|ext| evidence_path.strip_suffix(ext))
    else {
        return false;
    };
    let basename = stem_path.rsplit('/').next().unwrap_or(stem_path);
    basename.starts_with("test") || stem_path.ends_with(".test") || stem_path.ends_with(".spec")
}

fn is_test_source_path_v5(evidence_path: &str) -> bool {
    if is_test_source_path(evidence_path) {
        return true;
    }
    if let Some(stem_path) = evidence_path.strip_suffix(".py") {
        let basename = stem_path.rsplit('/').next().unwrap_or(stem_path);
        return basename.ends_with("_test");
    }
    if let Some(stem_path) = evidence_path.strip_suffix(".jsx") {
        return stem_path.ends_with(".test") || stem_path.ends_with(".spec");
    }
    false
}

fn expected_init_evidence_kind_for_tier(
    evidence_path: &str,
    tier: InitSchemaTier,
) -> Option<&'static str> {
    let v4_plus = matches!(tier, InitSchemaTier::V4 | InitSchemaTier::V5);
    if matches!(
        evidence_path,
        "package.json" | "pyproject.toml" | "requirements.txt"
    ) || (v4_plus && evidence_path == "Cargo.toml")
    {
        return Some("PACKAGE_MANIFEST");
    }
    if matches!(
        evidence_path,
        "pnpm-lock.yaml"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "bun.lock"
            | "bun.lockb"
            | "uv.lock"
            | "poetry.lock"
            | "Pipfile.lock"
    ) || (v4_plus && evidence_path == "Cargo.lock")
    {
        return Some("LOCKFILE");
    }
    if evidence_path.starts_with(".github/workflows/")
        || matches!(
            evidence_path,
            ".gitlab-ci.yml" | "azure-pipelines.yml" | ".circleci/config.yml"
        )
    {
        return Some("CI_CONFIG");
    }
    let is_test = if tier == InitSchemaTier::V5 {
        is_test_source_path_v5(evidence_path)
    } else {
        is_test_source_path(evidence_path)
    };
    if is_test {
        return Some("TEST_SOURCE");
    }
    None
}

// ---- RepositoryAnalysis ----

pub fn validate_repository_analysis_schema(value: &Value) -> Result<RepositoryAnalysis, String> {
    let mut obj = StrictObj::new(value, "repositoryAnalysis")?;
    let root = parse_string_bounds(obj.req("root")?, Some(1), None, "root")?;
    let file_count = parse_int_range(obj.req("fileCount")?, 0, MAX_SAFE_INTEGER, "fileCount")?;
    let files = parse_array(obj.req("files")?, None, Some(1_000_000), "files", |v, p| {
        parse_string_bounds(v, Some(1), Some(1_024), p)
    })?;
    let languages = parse_array(obj.req("languages")?, None, None, "languages", |item, p| {
        let mut l = StrictObj::new(item, p)?;
        let name = parse_string_bounds(l.req("name")?, Some(1), Some(128), &l.field_path("name"))?;
        let count = parse_int_range(l.req("files")?, 1, MAX_SAFE_INTEGER, &l.field_path("files"))?;
        l.finish()?;
        Ok(RepositoryLanguageCount { name, files: count })
    })?;
    let detected_test_frameworks = parse_array(
        obj.req("detectedTestFrameworks")?,
        None,
        None,
        "detectedTestFrameworks",
        |v, p| parse_string_bounds(v, Some(1), Some(128), p),
    )?;
    let repository_digest = parse_sha256_digest(obj.req("repositoryDigest")?, "repositoryDigest")?;
    let capabilities = {
        let mut cap = StrictObj::new(obj.req("capabilities")?, "capabilities")?;
        let can_execute_candidates = parse_bool(
            cap.req("canExecuteCandidates")?,
            "capabilities.canExecuteCandidates",
        )?;
        let supported_adapters = parse_array(
            cap.req("supportedAdapters")?,
            None,
            None,
            "capabilities.supportedAdapters",
            |v, p| parse_enum_str(v, &["node-test", "testforge-command"], p),
        )?;
        let isolation_levels = parse_array(
            cap.req("isolationLevels")?,
            None,
            None,
            "capabilities.isolationLevels",
            |v, p| parse_literal_str(v, "UNSANDBOXED", p),
        )?;
        cap.finish()?;
        RepositoryCapabilities {
            can_execute_candidates,
            supported_adapters,
            isolation_levels,
        }
    };
    obj.finish()?;
    Ok(RepositoryAnalysis {
        root,
        file_count,
        files,
        languages,
        detected_test_frameworks,
        repository_digest,
        capabilities,
    })
}

pub fn parse_repository_analysis(value: &Value) -> Result<RepositoryAnalysis, ContractError> {
    let parsed = validate_repository_analysis_schema(value)
        .map_err(|err| ContractError::known("REPOSITORY_ANALYSIS_INVALID", Some(err)))?;
    if parsed.file_count != parsed.files.len() as i64 {
        return Err(ContractError::known(
            "REPOSITORY_ANALYSIS_INCONSISTENT",
            Some(format!(
                "fileCount={}, files={}",
                parsed.file_count,
                parsed.files.len()
            )),
        ));
    }
    Ok(parsed)
}

// ---- RepositoryAudit v1 & v2 ----

fn parse_audit_git(value: &Value) -> Result<RepositoryAuditGit, String> {
    let mut g = StrictObj::new(value, "git")?;
    let supported = parse_bool(g.req("supported")?, "git.supported")?;
    let head_timestamp = match g.req_nullable("headTimestamp")? {
        Some(v) => Some(parse_int_range(
            v,
            0,
            MAX_SAFE_INTEGER,
            "git.headTimestamp",
        )?),
        None => None,
    };
    let window_days = parse_literal_int(g.req("windowDays")?, 90, "git.windowDays")?;
    let maximum_commits = parse_literal_int(g.req("maximumCommits")?, 1_000, "git.maximumCommits")?;
    let shallow = match g.req_nullable("shallow")? {
        Some(v) => Some(parse_bool(v, "git.shallow")?),
        None => None,
    };
    let truncated = match g.req_nullable("truncated")? {
        Some(v) => Some(parse_bool(v, "git.truncated")?),
        None => None,
    };
    g.finish()?;
    Ok(RepositoryAuditGit {
        supported,
        head_timestamp,
        window_days,
        maximum_commits,
        shallow,
        truncated,
    })
}

fn parse_audit_file(item: &Value, p: &str) -> Result<RepositoryAuditFile, String> {
    let mut f = StrictObj::new(item, p)?;
    let path = parse_string_bounds(f.req("path")?, Some(1), Some(1_024), &f.field_path("path"))?;
    let language = match f.req_nullable("language")? {
        Some(v) => Some(parse_string_bounds(
            v,
            Some(1),
            Some(128),
            &f.field_path("language"),
        )?),
        None => None,
    };
    let supported = parse_bool(f.req("supported")?, &f.field_path("supported"))?;
    let bytes = parse_int_range(f.req("bytes")?, 0, MAX_SAFE_INTEGER, &f.field_path("bytes"))?;
    let decision_points = match f.req_nullable("decisionPoints")? {
        Some(v) => Some(parse_int_range(
            v,
            0,
            MAX_SAFE_INTEGER,
            &f.field_path("decisionPoints"),
        )?),
        None => None,
    };
    let declared_exports = match f.req_nullable("declaredExports")? {
        Some(v) => Some(parse_array(
            v,
            None,
            None,
            &f.field_path("declaredExports"),
            |iv, ip| parse_string_bounds(iv, Some(1), Some(256), ip),
        )?),
        None => None,
    };
    let no_observed_test_reference = match f.req_nullable("noObservedTestReference")? {
        Some(v) => Some(parse_array(
            v,
            None,
            None,
            &f.field_path("noObservedTestReference"),
            |iv, ip| parse_string_bounds(iv, Some(1), Some(256), ip),
        )?),
        None => None,
    };
    let associated_tests = parse_array(
        f.req("associatedTests")?,
        None,
        None,
        &f.field_path("associatedTests"),
        |iv, ip| parse_string_bounds(iv, Some(1), Some(1_024), ip),
    )?;
    let source_changed_after_associated_test =
        match f.req_nullable("sourceChangedAfterAssociatedTest")? {
            Some(v) => Some(parse_bool(
                v,
                &f.field_path("sourceChangedAfterAssociatedTest"),
            )?),
            None => None,
        };
    let commits_in_window = match f.req_nullable("commitsInWindow")? {
        Some(v) => Some(parse_int_range(
            v,
            0,
            MAX_SAFE_INTEGER,
            &f.field_path("commitsInWindow"),
        )?),
        None => None,
    };
    let fix_commits_in_window = match f.req_nullable("fixCommitsInWindow")? {
        Some(v) => Some(parse_int_range(
            v,
            0,
            MAX_SAFE_INTEGER,
            &f.field_path("fixCommitsInWindow"),
        )?),
        None => None,
    };
    let weak_assertions = match f.req_nullable("weakAssertions")? {
        Some(v) => Some(parse_array(
            v,
            None,
            None,
            &f.field_path("weakAssertions"),
            |wi, wp| {
                let mut w = StrictObj::new(wi, wp)?;
                let category = parse_enum_str(
                    w.req("category")?,
                    &[
                        "TRUTHINESS_ONLY",
                        "CONSTANT_BOOLEAN_EQUALITY",
                        "DEFINEDNESS_ONLY",
                        "NON_THROW_ONLY",
                        "TYPE_ONLY",
                    ],
                    &w.field_path("category"),
                )?;
                let count =
                    parse_int_range(w.req("count")?, 1, MAX_SAFE_INTEGER, &w.field_path("count"))?;
                w.finish()?;
                Ok(WeakAssertionCount { category, count })
            },
        )?),
        None => None,
    };
    f.finish()?;
    Ok(RepositoryAuditFile {
        path,
        language,
        supported,
        bytes,
        decision_points,
        declared_exports,
        no_observed_test_reference,
        associated_tests,
        source_changed_after_associated_test,
        commits_in_window,
        fix_commits_in_window,
        weak_assertions,
    })
}

fn parse_audit_module(item: &Value, p: &str) -> Result<RepositoryAuditModule, String> {
    let mut m = StrictObj::new(item, p)?;
    let path_prefix = parse_string_bounds(
        m.req("pathPrefix")?,
        Some(1),
        Some(1_024),
        &m.field_path("pathPrefix"),
    )?;
    let rank = parse_int_range(m.req("rank")?, 1, MAX_SAFE_INTEGER, &m.field_path("rank"))?;
    let file_cnt = parse_int_range(m.req("files")?, 1, MAX_SAFE_INTEGER, &m.field_path("files"))?;
    let tuple_path = m.field_path("factualTuple");
    let tuple_arr = m
        .req("factualTuple")?
        .as_array()
        .ok_or_else(|| format!("{tuple_path}: expected tuple"))?;
    let [v0, v1, v2, v3, v4, v5] = tuple_arr.as_slice() else {
        return Err(format!("{tuple_path}: expected 6 items"));
    };
    let factual_tuple = [
        parse_int_range(v0, 0, MAX_SAFE_INTEGER, &format!("{tuple_path}[0]"))?,
        parse_int_range(v1, 0, MAX_SAFE_INTEGER, &format!("{tuple_path}[1]"))?,
        parse_int_range(v2, 0, MAX_SAFE_INTEGER, &format!("{tuple_path}[2]"))?,
        parse_int_range(v3, 0, MAX_SAFE_INTEGER, &format!("{tuple_path}[3]"))?,
        parse_int_range(v4, 0, MAX_SAFE_INTEGER, &format!("{tuple_path}[4]"))?,
        parse_int_range(v5, 0, MAX_SAFE_INTEGER, &format!("{tuple_path}[5]"))?,
    ];
    m.finish()?;
    Ok(RepositoryAuditModule {
        path_prefix,
        rank,
        files: file_cnt,
        factual_tuple,
    })
}

fn parse_audit_cost(value: &Value) -> Result<RepositoryAuditCost, String> {
    let mut c = StrictObj::new(value, "cost")?;
    let candidates = parse_int_range(c.req("candidates")?, 0, MAX_SAFE_INTEGER, "cost.candidates")?;
    let worlds = parse_int_range(c.req("worlds")?, 0, MAX_SAFE_INTEGER, "cost.worlds")?;
    let attempts = parse_int_range(c.req("attempts")?, 0, MAX_SAFE_INTEGER, "cost.attempts")?;
    let executions = parse_ascii_digits(c.req("executions")?, "cost.executions")?;
    let control_executions =
        parse_ascii_digits(c.req("controlExecutions")?, "cost.controlExecutions")?;
    let candidate_executions =
        parse_ascii_digits(c.req("candidateExecutions")?, "cost.candidateExecutions")?;
    let overlay_bytes = parse_ascii_digits(c.req("overlayBytes")?, "cost.overlayBytes")?;
    let materialization_bytes =
        parse_ascii_digits(c.req("materializationBytes")?, "cost.materializationBytes")?;
    let timeout_limit_ms = parse_ascii_digits(c.req("timeoutLimitMs")?, "cost.timeoutLimitMs")?;
    let captured_stream_limit_bytes = parse_ascii_digits(
        c.req("capturedStreamLimitBytes")?,
        "cost.capturedStreamLimitBytes",
    )?;
    c.finish()?;
    Ok(RepositoryAuditCost {
        candidates,
        worlds,
        attempts,
        executions,
        control_executions,
        candidate_executions,
        overlay_bytes,
        materialization_bytes,
        timeout_limit_ms,
        captured_stream_limit_bytes,
    })
}

fn parse_audit_fields(
    obj: &mut StrictObj<'_>,
    expected_version: &str,
) -> Result<RepositoryAudit, String> {
    let schema_version =
        parse_literal_str(obj.req("schemaVersion")?, expected_version, "schemaVersion")?;
    let root = parse_string_bounds(obj.req("root")?, Some(1), None, "root")?;
    let repository_digest = parse_sha256_digest(obj.req("repositoryDigest")?, "repositoryDigest")?;
    let file_count = parse_int_range(obj.req("fileCount")?, 0, MAX_SAFE_INTEGER, "fileCount")?;
    let repository_bytes = parse_int_range(
        obj.req("repositoryBytes")?,
        0,
        MAX_SAFE_INTEGER,
        "repositoryBytes",
    )?;
    let reason_codes = parse_array(
        obj.req("reasonCodes")?,
        None,
        None,
        "reasonCodes",
        parse_reason_code,
    )?;
    let git = parse_audit_git(obj.req("git")?)?;
    let files = parse_array(obj.req("files")?, None, None, "files", parse_audit_file)?;
    let modules = parse_array(
        obj.req("modules")?,
        None,
        None,
        "modules",
        parse_audit_module,
    )?;
    let cost = parse_audit_cost(obj.req("cost")?)?;
    let verification_request = match obj.req_nullable("verificationRequest")? {
        Some(v) => Some(validate_verification_request_v1_at(
            v,
            "verificationRequest",
        )?),
        None => None,
    };
    Ok(RepositoryAudit {
        schema_version,
        root,
        repository_digest,
        file_count,
        repository_bytes,
        reason_codes,
        git,
        files,
        modules,
        cost,
        verification_request,
    })
}

fn expected_repository_audit_modules(files: &[RepositoryAuditFile]) -> Vec<RepositoryAuditModule> {
    let mut grouped: HashMap<String, Vec<&RepositoryAuditFile>> = HashMap::new();
    for file in files {
        let segs: Vec<&str> = file.path.split('/').collect();
        let prefix = match segs.as_slice() {
            [first, second, _, ..] => format!("{first}/{second}"),
            [first, ..] => (*first).to_string(),
            [] => file.path.clone(),
        };
        grouped.entry(prefix).or_default().push(file);
    }
    let mut modules: Vec<RepositoryAuditModule> = grouped
        .into_iter()
        .map(|(path_prefix, members)| {
            let factual_tuple = [
                members.iter().map(|f| f.decision_points.unwrap_or(0)).sum(),
                members
                    .iter()
                    .map(|f| f.no_observed_test_reference.as_ref().map_or(0, Vec::len) as i64)
                    .sum(),
                members
                    .iter()
                    .map(|f| f.fix_commits_in_window.unwrap_or(0))
                    .sum(),
                members
                    .iter()
                    .map(|f| f.commits_in_window.unwrap_or(0))
                    .sum(),
                members
                    .iter()
                    .filter(|f| f.source_changed_after_associated_test == Some(true))
                    .count() as i64,
                members
                    .iter()
                    .map(|f| {
                        f.weak_assertions
                            .as_ref()
                            .map_or(0, |wa| wa.iter().map(|i| i.count).sum())
                    })
                    .sum(),
            ];
            RepositoryAuditModule {
                path_prefix,
                rank: 0,
                files: members.len() as i64,
                factual_tuple,
            }
        })
        .collect();
    modules.sort_by(|left, right| {
        right
            .factual_tuple
            .iter()
            .zip(left.factual_tuple.iter())
            .map(|(r, l)| r.cmp(l))
            .find(|ord| *ord != std::cmp::Ordering::Equal)
            .unwrap_or_else(|| {
                compare_utf16(
                    &repository_audit_portable_key(&left.path_prefix),
                    &repository_audit_portable_key(&right.path_prefix),
                )
            })
    });
    for (idx, module) in modules.iter_mut().enumerate() {
        module.rank = (idx + 1) as i64;
    }
    modules
}

fn expected_repository_audit_cost(audit: &RepositoryAudit) -> RepositoryAuditCost {
    let req = audit.verification_request.as_ref();
    let candidates = req.map_or(0, |r| r.candidates.len() as i64);
    let worlds = req.map_or(0, |r| r.worlds.len() as i64);
    let attempts = req.map_or(0, |r| r.policy.required_attempts);
    let c = candidates as u128;
    let w = worlds as u128;
    let a = attempts as u128;
    let executions = (c + 1) * w * a;
    let world_bytes: u128 = req.map_or(0, |r| {
        r.worlds
            .iter()
            .flat_map(|w| w.files.iter())
            .map(|f| f.content.len() as u128)
            .sum()
    });
    let candidate_bytes: u128 = req.map_or(0, |r| {
        r.candidates
            .iter()
            .flat_map(|c| c.files.iter())
            .map(|f| f.content.len() as u128)
            .sum()
    });
    let overlay_bytes = a * ((c + 1) * world_bytes + w * candidate_bytes);
    let materialization_bytes = (audit.repository_bytes as u128) * (executions + 1) + overlay_bytes;
    let timeout_limit_ms =
        executions * (req.map_or(0, |r| r.budgets.timeout_ms_per_execution) as u128);
    let captured_stream_limit_bytes =
        executions * (req.map_or(0, |r| r.budgets.maximum_output_bytes) as u128) * 2;
    RepositoryAuditCost {
        candidates,
        worlds,
        attempts,
        executions: executions.to_string(),
        control_executions: (w * a).to_string(),
        candidate_executions: (c * w * a).to_string(),
        overlay_bytes: overlay_bytes.to_string(),
        materialization_bytes: materialization_bytes.to_string(),
        timeout_limit_ms: timeout_limit_ms.to_string(),
        captured_stream_limit_bytes: captured_stream_limit_bytes.to_string(),
    }
}

fn validate_audit_file_facts(files: &[RepositoryAuditFile]) -> Result<(), ContractError> {
    for file in files {
        let weak_cats: Vec<String> = file
            .weak_assertions
            .as_ref()
            .map(|wa| wa.iter().map(|i| i.category.clone()).collect())
            .unwrap_or_default();
        let bad_arrays = file
            .declared_exports
            .as_ref()
            .is_some_and(|a| !strictly_sorted_utf16(a))
            || file
                .no_observed_test_reference
                .as_ref()
                .is_some_and(|a| !strictly_sorted_utf16(a))
            || !strictly_sorted_utf16(&file.associated_tests);
        let bad_unobs = match (&file.declared_exports, &file.no_observed_test_reference) {
            (Some(decl), Some(unobs)) => unobs.iter().any(|name| !decl.contains(name)),
            _ => false,
        };
        let bad_support = if file.supported {
            file.decision_points.is_none()
                || file.declared_exports.is_none()
                || file.no_observed_test_reference.is_none()
                || file.weak_assertions.is_none()
        } else {
            file.decision_points.is_some()
                || file.declared_exports.is_some()
                || file.no_observed_test_reference.is_some()
                || file.weak_assertions.is_some()
        };
        let bad_commits = file.commits_in_window.is_none() != file.fix_commits_in_window.is_none()
            || matches!(
                (file.commits_in_window, file.fix_commits_in_window),
                (Some(c), Some(fc)) if fc > c
            );
        if bad_arrays
            || bad_unobs
            || bad_support
            || bad_commits
            || !strictly_sorted_utf16(&weak_cats)
        {
            return Err(ContractError::known(
                "REPOSITORY_AUDIT_FILE_FACTS_INVALID",
                None,
            ));
        }
    }
    Ok(())
}

fn validate_audit_git_facts(audit: &RepositoryAudit) -> Result<(), ContractError> {
    let git_codes: HashSet<&str> = audit.reason_codes.iter().map(String::as_str).collect();
    let fatal_git = [
        "GIT_DISABLED",
        "GIT_UNAVAILABLE",
        "GIT_HEAD_UNAVAILABLE",
        "GIT_INDEX_UNAVAILABLE",
        "GIT_HISTORY_UNAVAILABLE",
        "GIT_HISTORY_SHALLOW",
        "GIT_HISTORY_TRUNCATED",
    ];
    let git_semantics_valid = if audit.git.supported {
        !fatal_git.iter().any(|c| git_codes.contains(c))
    } else if audit.git.head_timestamp.is_none() {
        audit.git.shallow.is_none()
            && audit.git.truncated.is_none()
            && ["GIT_DISABLED", "GIT_UNAVAILABLE", "GIT_HEAD_UNAVAILABLE"]
                .iter()
                .any(|c| git_codes.contains(c))
    } else if audit.git.shallow == Some(true) {
        git_codes.contains("GIT_HISTORY_SHALLOW") && audit.git.truncated.is_none()
    } else if audit.git.truncated == Some(true) {
        git_codes.contains("GIT_HISTORY_TRUNCATED") && audit.git.shallow == Some(false)
    } else {
        ["GIT_INDEX_UNAVAILABLE", "GIT_HISTORY_UNAVAILABLE"]
            .iter()
            .any(|c| git_codes.contains(c))
    };
    let git_invalid = !strictly_sorted_utf16(&audit.reason_codes)
        || (audit.git.supported
            && (audit.git.head_timestamp.is_none()
                || audit.git.shallow != Some(false)
                || audit.git.truncated != Some(false)))
        || !git_semantics_valid
        || ((!audit.git.supported
            || audit.git.shallow == Some(true)
            || audit.git.truncated == Some(true))
            && audit.files.iter().any(|f| {
                f.commits_in_window.is_some()
                    || f.fix_commits_in_window.is_some()
                    || f.source_changed_after_associated_test.is_some()
            }));
    if git_invalid {
        return Err(ContractError::known(
            "REPOSITORY_AUDIT_GIT_FACTS_INVALID",
            None,
        ));
    }
    Ok(())
}

fn validate_audit_semantics(audit: &RepositoryAudit) -> Result<(), ContractError> {
    if audit
        .modules
        .iter()
        .enumerate()
        .any(|(idx, m)| m.rank != (idx + 1) as i64)
    {
        return Err(ContractError::known("REPOSITORY_AUDIT_RANKS_INVALID", None));
    }
    let total_bytes: i64 = audit.files.iter().map(|f| f.bytes).sum();
    if audit.file_count != audit.files.len() as i64 || audit.repository_bytes != total_bytes {
        return Err(ContractError::known(
            "REPOSITORY_AUDIT_INVENTORY_INCONSISTENT",
            None,
        ));
    }
    let file_keys: Vec<String> = audit
        .files
        .iter()
        .map(|f| repository_audit_portable_key(&f.path))
        .collect();
    if !strictly_sorted_utf16(&file_keys) {
        return Err(ContractError::known("REPOSITORY_AUDIT_FILES_INVALID", None));
    }
    validate_audit_file_facts(&audit.files)?;
    validate_audit_git_facts(audit)?;
    let expected_modules = expected_repository_audit_modules(&audit.files);
    if audit.modules != expected_modules {
        return Err(ContractError::known(
            "REPOSITORY_AUDIT_MODULES_INCONSISTENT",
            None,
        ));
    }
    let expected_cost = expected_repository_audit_cost(audit);
    let has_unavailable = audit
        .reason_codes
        .iter()
        .any(|c| c == "VERIFICATION_REQUEST_UNAVAILABLE");
    if !is_node_absolute_path(&audit.root)
        || !is_node_normalized_path(&audit.root)
        || audit.cost != expected_cost
        || audit.verification_request.is_none() != has_unavailable
        || audit
            .verification_request
            .as_ref()
            .is_some_and(|r| r.isolation.acknowledged_unsafe_execution)
        || audit
            .verification_request
            .as_ref()
            .is_some_and(|r| r.repository.root != audit.root)
    {
        return Err(ContractError::known(
            "REPOSITORY_AUDIT_VERIFICATION_INCONSISTENT",
            None,
        ));
    }
    Ok(())
}

pub fn parse_repository_audit(value: &Value) -> Result<RepositoryAudit, ContractError> {
    let parse_schema = || -> Result<RepositoryAudit, String> {
        let mut obj = StrictObj::new(value, "repositoryAudit")?;
        let audit = parse_audit_fields(&mut obj, "1.0.0")?;
        obj.finish()?;
        Ok(audit)
    };
    let audit = parse_schema()
        .map_err(|err| ContractError::known("REPOSITORY_AUDIT_INVALID", Some(err)))?;
    validate_audit_semantics(&audit)?;
    Ok(audit)
}

pub fn parse_repository_audit_v2(value: &Value) -> Result<RepositoryAuditV2, ContractError> {
    let parse_schema = || -> Result<RepositoryAuditV2, String> {
        let mut obj = StrictObj::new(value, "repositoryAuditV2")?;
        let audit = parse_audit_fields(&mut obj, "2.0.0")?;
        let applied_excludes = {
            let mut ex = StrictObj::new(obj.req("appliedExcludes")?, "appliedExcludes")?;
            let source = parse_enum_str(
                ex.req("source")?,
                &["request", "config", "defaults"],
                "appliedExcludes.source",
            )?;
            let entries = parse_array(
                ex.req("entries")?,
                None,
                None,
                "appliedExcludes.entries",
                |v, p| parse_string_bounds(v, Some(1), None, p),
            )?;
            ex.finish()?;
            AppliedExcludes { source, entries }
        };
        obj.finish()?;
        Ok(RepositoryAuditV2 {
            schema_version: audit.schema_version,
            root: audit.root,
            repository_digest: audit.repository_digest,
            file_count: audit.file_count,
            repository_bytes: audit.repository_bytes,
            reason_codes: audit.reason_codes,
            git: audit.git,
            files: audit.files,
            modules: audit.modules,
            cost: audit.cost,
            verification_request: audit.verification_request,
            applied_excludes,
        })
    };
    let v2 = parse_schema()
        .map_err(|err| ContractError::known("REPOSITORY_AUDIT_INVALID", Some(err)))?;
    let base = RepositoryAudit {
        schema_version: "1.0.0".to_string(),
        root: v2.root.clone(),
        repository_digest: v2.repository_digest.clone(),
        file_count: v2.file_count,
        repository_bytes: v2.repository_bytes,
        reason_codes: v2.reason_codes.clone(),
        git: v2.git.clone(),
        files: v2.files.clone(),
        modules: v2.modules.clone(),
        cost: v2.cost.clone(),
        verification_request: v2.verification_request.clone(),
    };
    validate_audit_semantics(&base)?;
    let entries = &v2.applied_excludes.entries;
    let mut expected_set: HashSet<String> = HashSet::new();
    for def in [".git", ".testforge", "node_modules"] {
        expected_set.insert(repository_audit_portable_key(def));
    }
    if let Some(req) = &v2.verification_request {
        for e in &req.repository.exclude {
            expected_set.insert(repository_audit_portable_key(e));
        }
    }
    let mut expected: Vec<String> = expected_set.into_iter().collect();
    expected.sort_by(|a, b| compare_utf16(a, b));
    let entries_bad = entries
        .iter()
        .any(|e| e != &repository_audit_portable_key(e))
        || !strictly_sorted_utf16(entries)
        || ![".git", ".testforge", "node_modules"]
            .iter()
            .all(|d| entries.iter().any(|e| e == d))
        || (v2.applied_excludes.source == "request") != v2.verification_request.is_some()
        || ((v2.applied_excludes.source == "request" || v2.applied_excludes.source == "defaults")
            && entries != &expected);
    if entries_bad {
        return Err(ContractError::known(
            "REPOSITORY_AUDIT_EXCLUSIONS_INCONSISTENT",
            None,
        ));
    }
    Ok(v2)
}

// ---- RepositoryInit Config, Lock, Result ----

const INIT_PACKAGE_MANAGERS: &[&str] = &["pnpm", "npm", "yarn", "bun", "uv", "poetry", "pip"];
const INIT_PACKAGE_MANAGERS_V4: &[&str] =
    &["pnpm", "npm", "yarn", "bun", "cargo", "uv", "poetry", "pip"];
const INIT_FRAMEWORKS: &[&str] = &["node:test", "vitest", "jest", "bun:test", "pytest"];
const INIT_FRAMEWORKS_V4: &[&str] = &[
    "node:test",
    "vitest",
    "jest",
    "bun:test",
    "cargo:test",
    "pytest",
];
const INIT_CI_PROVIDERS: &[&str] = &["github-actions", "gitlab-ci", "azure-pipelines", "circleci"];

#[derive(Copy, Clone, PartialEq, Eq)]
enum InitSchemaTier {
    V1,
    V2,
    V4,
    V5,
}

fn parse_init_detections(
    value: &Value,
    tier: InitSchemaTier,
    path: &str,
) -> Result<RepositoryInitDetections, String> {
    let mut obj = StrictObj::new(value, path)?;
    let v4_plus = matches!(tier, InitSchemaTier::V4 | InitSchemaTier::V5);
    let pm_enum = if v4_plus {
        INIT_PACKAGE_MANAGERS_V4
    } else {
        INIT_PACKAGE_MANAGERS
    };
    let fw_enum = if v4_plus {
        INIT_FRAMEWORKS_V4
    } else {
        INIT_FRAMEWORKS
    };
    let package_manager = match obj.req_nullable("packageManager")? {
        Some(v) => Some(parse_enum_str(
            v,
            pm_enum,
            &obj.field_path("packageManager"),
        )?),
        None => None,
    };
    let framework = match obj.req_nullable("framework")? {
        Some(v) => Some(parse_enum_str(v, fw_enum, &obj.field_path("framework"))?),
        None => None,
    };
    let test_command = match obj.req_nullable("testCommand")? {
        Some(v) => Some(parse_structured_command(v, &obj.field_path("testCommand"))?),
        None => None,
    };
    let ci_providers = parse_array(
        obj.req("ciProviders")?,
        None,
        None,
        &obj.field_path("ciProviders"),
        |v, p| parse_enum_str(v, INIT_CI_PROVIDERS, p),
    )?;
    let recs: &[&str] = match tier {
        InitSchemaTier::V5 => &[
            "node-test",
            "bun-test",
            "cargo-test",
            "vitest",
            "jest",
            "pytest",
            "operator-supplied",
            "unavailable",
        ],
        InitSchemaTier::V4 => &[
            "node-test",
            "bun-test",
            "cargo-test",
            "vitest",
            "operator-supplied",
            "unavailable",
        ],
        InitSchemaTier::V2 => &["node-test", "bun-test", "operator-supplied", "unavailable"],
        InitSchemaTier::V1 => &["node-test", "operator-supplied", "unavailable"],
    };
    let adapter_recommendation = parse_enum_str(
        obj.req("adapterRecommendation")?,
        recs,
        &obj.field_path("adapterRecommendation"),
    )?;
    let reason_codes = parse_array(
        obj.req("reasonCodes")?,
        None,
        None,
        &obj.field_path("reasonCodes"),
        parse_reason_code,
    )?;
    obj.finish()?;
    Ok(RepositoryInitDetections {
        package_manager,
        framework,
        test_command,
        ci_providers,
        adapter_recommendation,
        reason_codes,
    })
}

fn validate_init_detections(
    detections: &RepositoryInitDetections,
    code: &str,
) -> Result<(), ContractError> {
    if !strictly_sorted_utf16(&detections.ci_providers)
        || !strictly_sorted_utf16(&detections.reason_codes)
        || detections
            .test_command
            .as_ref()
            .is_some_and(|cmd| !init_command_safe(cmd))
    {
        return Err(ContractError::known(code, None));
    }
    Ok(())
}

struct InitConfigConsistencyInput<'a> {
    tier: InitSchemaTier,
    exclude: &'a [String],
    candidate_roots: &'a [String],
    framework: &'a str,
    test_command: &'a StructuredCommand,
    adapter_kind: &'a str,
    adapter_executable: &'a str,
    adapter_args: &'a [String],
    base_test_files: &'a [String],
}

fn init_adapter_matches_framework(adapter_kind: &str, framework: &str) -> bool {
    match adapter_kind {
        "node-test" => framework == "node:test",
        "bun-test" => framework == "bun:test",
        "cargo-test" => framework == "cargo:test",
        "vitest" => framework == "vitest",
        "jest" => framework == "jest",
        "pytest" => framework == "pytest",
        _ => true,
    }
}

fn assert_init_config_consistent(
    input: &InitConfigConsistencyInput<'_>,
) -> Result<(), ContractError> {
    let InitConfigConsistencyInput {
        tier,
        exclude,
        candidate_roots,
        framework,
        test_command,
        adapter_kind,
        adapter_executable,
        adapter_args,
        base_test_files,
    } = *input;
    let candidate_root_keys: Vec<String> = candidate_roots
        .iter()
        .map(|s| init_portable_key(s))
        .collect();
    let base_test_keys: Vec<String> = base_test_files
        .iter()
        .map(|s| init_portable_key(s))
        .collect();
    let adapter_cmd = StructuredCommand {
        executable: adapter_executable.to_string(),
        arguments: adapter_args.to_vec(),
    };
    let is_file_based_adapter = matches!(
        adapter_kind,
        "node-test" | "bun-test" | "vitest" | "jest" | "pytest"
    );
    let invalid = !strictly_sorted_utf16(exclude)
        || !strictly_sorted_utf16(candidate_roots)
        || exclude
            .iter()
            .chain(candidate_roots.iter())
            .any(|e| !is_init_portable_path(e))
        || !init_command_safe(test_command)
        || !init_command_safe(&adapter_cmd)
        || !init_adapter_matches_framework(adapter_kind, framework)
        || (is_file_based_adapter && !strictly_sorted_utf16(&base_test_keys))
        || (adapter_kind == "cargo-test" && !strictly_sorted_utf16(base_test_files))
        || (is_file_based_adapter
            && base_test_files
                .iter()
                .any(|e| expected_init_evidence_kind_for_tier(e, tier) != Some("TEST_SOURCE")))
        || (is_file_based_adapter
            && base_test_keys.iter().any(|bk| {
                candidate_root_keys
                    .iter()
                    .any(|ck| bk == ck || bk.starts_with(&format!("{ck}/")))
            }))
        || (is_file_based_adapter && base_test_files.iter().any(|e| !is_init_portable_path(e)))
        || (adapter_kind == "testforge-command"
            && adapter_args.iter().any(|a| is_node_absolute_path(a)));
    if invalid {
        return Err(ContractError::known(
            "REPOSITORY_INIT_CONFIG_INCONSISTENT",
            None,
        ));
    }
    Ok(())
}

struct ParsedInitConfigFields<A> {
    schema_version: String,
    repository: RepositoryV1,
    package_manager: String,
    framework: String,
    test_command: StructuredCommand,
    adapter: A,
    candidate_roots: Vec<String>,
}

fn parse_init_config_fields<A>(
    value: &Value,
    obj_name: &str,
    expected_version: &str,
    pm_enum: &[&str],
    fw_enum: &[&str],
    parse_adapter: impl FnOnce(&Value, &str) -> Result<A, String>,
) -> Result<ParsedInitConfigFields<A>, ContractError> {
    let parse_schema = || -> Result<ParsedInitConfigFields<A>, String> {
        let mut obj = StrictObj::new(value, obj_name)?;
        let schema_version =
            parse_literal_str(obj.req("schemaVersion")?, expected_version, "schemaVersion")?;
        let repository = {
            let mut r = StrictObj::new(obj.req("repository")?, "repository")?;
            let root = parse_literal_str(r.req("root")?, ".", "repository.root")?;
            let exclude = parse_array(
                r.req("exclude")?,
                None,
                Some(1_000),
                "repository.exclude",
                |v, p| parse_string_bounds(v, Some(1), Some(512), p),
            )?;
            r.finish()?;
            RepositoryV1 { root, exclude }
        };
        let package_manager =
            parse_enum_str(obj.req("packageManager")?, pm_enum, "packageManager")?;
        let framework = parse_enum_str(obj.req("framework")?, fw_enum, "framework")?;
        let test_command = parse_structured_command(obj.req("testCommand")?, "testCommand")?;
        let adapter = parse_adapter(obj.req("adapter")?, "adapter")?;
        let candidate_roots = parse_array(
            obj.req("candidateRoots")?,
            Some(1),
            Some(100),
            "candidateRoots",
            |v, p| parse_string_bounds(v, Some(1), Some(512), p),
        )?;
        obj.finish()?;
        Ok(ParsedInitConfigFields {
            schema_version,
            repository,
            package_manager,
            framework,
            test_command,
            adapter,
            candidate_roots,
        })
    };
    parse_schema().map_err(|err| ContractError::known("REPOSITORY_INIT_CONFIG_INVALID", Some(err)))
}

fn validate_parsed_init_config<A>(
    f: &ParsedInitConfigFields<A>,
    tier: InitSchemaTier,
    adapter_fields: impl FnOnce(&A) -> Result<(&str, &str, &[String], &[String]), ContractError>,
) -> Result<(), ContractError> {
    let (ak, aexec, aargs, btf) = adapter_fields(&f.adapter)?;
    assert_init_config_consistent(&InitConfigConsistencyInput {
        tier,
        exclude: &f.repository.exclude,
        candidate_roots: &f.candidate_roots,
        framework: &f.framework,
        test_command: &f.test_command,
        adapter_kind: ak,
        adapter_executable: aexec,
        adapter_args: aargs,
        base_test_files: btf,
    })
}

pub fn parse_repository_init_config(value: &Value) -> Result<RepositoryInitConfig, ContractError> {
    let f = parse_init_config_fields(
        value,
        "repositoryInitConfig",
        SCHEMA_VERSION,
        INIT_PACKAGE_MANAGERS,
        INIT_FRAMEWORKS,
        parse_adapter_v1,
    )?;
    validate_parsed_init_config(&f, InitSchemaTier::V1, |adapter| match adapter {
        Adapter::NodeTest(a) => Ok(("node-test", &a.executable, &[], &a.base_test_files)),
        Adapter::StructuredCommand(a) => {
            Ok(("testforge-command", &a.executable, &a.arguments, &[]))
        }
    })?;
    Ok(RepositoryInitConfig {
        schema_version: f.schema_version,
        repository: f.repository,
        package_manager: f.package_manager,
        framework: f.framework,
        test_command: f.test_command,
        adapter: f.adapter,
        candidate_roots: f.candidate_roots,
    })
}

pub fn parse_repository_init_config_v2(
    value: &Value,
) -> Result<RepositoryInitConfigV2, ContractError> {
    let f = parse_init_config_fields(
        value,
        "repositoryInitConfigV2",
        REPOSITORY_INIT_SCHEMA_VERSION_V2,
        INIT_PACKAGE_MANAGERS,
        INIT_FRAMEWORKS,
        parse_adapter_v3,
    )?;
    validate_parsed_init_config(&f, InitSchemaTier::V2, |adapter| match adapter {
        AdapterV3::NodeTest(a) => Ok(("node-test", &a.executable, &[], &a.base_test_files)),
        AdapterV3::BunTest(a) => Ok(("bun-test", &a.executable, &[], &a.base_test_files)),
        AdapterV3::StructuredCommand(a) => {
            Ok(("testforge-command", &a.executable, &a.arguments, &[]))
        }
    })?;
    Ok(RepositoryInitConfigV2 {
        schema_version: f.schema_version,
        repository: f.repository,
        package_manager: f.package_manager,
        framework: f.framework,
        test_command: f.test_command,
        adapter: f.adapter,
        candidate_roots: f.candidate_roots,
    })
}

pub fn parse_repository_init_config_v4(
    value: &Value,
) -> Result<RepositoryInitConfigV4, ContractError> {
    let f = parse_init_config_fields(
        value,
        "repositoryInitConfigV4",
        REPOSITORY_INIT_SCHEMA_VERSION_V4,
        INIT_PACKAGE_MANAGERS_V4,
        INIT_FRAMEWORKS_V4,
        parse_adapter_v6,
    )?;
    validate_parsed_init_config(&f, InitSchemaTier::V4, |adapter| match adapter {
        AdapterV6::NodeTest(a) => Ok(("node-test", &a.executable, &[], &a.base_test_files)),
        AdapterV6::BunTest(a) => Ok(("bun-test", &a.executable, &[], &a.base_test_files)),
        AdapterV6::CargoTest(a) => Ok(("cargo-test", &a.executable, &[], &a.base_tests)),
        AdapterV6::Vitest(a) => Ok(("vitest", &a.executable, &[], &a.base_test_files)),
        AdapterV6::StructuredCommand(a) => {
            Ok(("testforge-command", &a.executable, &a.arguments, &[]))
        }
        AdapterV6::BunDesignated(_) => Err(ContractError::known(
            "REPOSITORY_INIT_CONFIG_INVALID",
            Some("adapter.kind: bun-test-designated is not supported in init config".into()),
        )),
    })?;
    Ok(RepositoryInitConfigV4 {
        schema_version: f.schema_version,
        repository: f.repository,
        package_manager: f.package_manager,
        framework: f.framework,
        test_command: f.test_command,
        adapter: f.adapter,
        candidate_roots: f.candidate_roots,
    })
}

pub fn parse_repository_init_config_v5(
    value: &Value,
) -> Result<RepositoryInitConfigV5, ContractError> {
    let f = parse_init_config_fields(
        value,
        "repositoryInitConfigV5",
        REPOSITORY_INIT_SCHEMA_VERSION_V5,
        INIT_PACKAGE_MANAGERS_V4,
        INIT_FRAMEWORKS_V4,
        parse_adapter_v7,
    )?;
    assert_v7_adapter_invariants(&f.adapter)?;
    validate_parsed_init_config(&f, InitSchemaTier::V5, |adapter| match adapter {
        AdapterV7::NodeTest(a) => Ok(("node-test", &a.executable, &[], &a.base_test_files)),
        AdapterV7::BunTest(a) => Ok(("bun-test", &a.executable, &[], &a.base_test_files)),
        AdapterV7::CargoTest(a) => Ok(("cargo-test", &a.executable, &[], &a.base_tests)),
        AdapterV7::Vitest(a) => Ok(("vitest", &a.executable, &[], &a.base_test_files)),
        AdapterV7::Jest(a) => Ok(("jest", &a.executable, &[], &a.base_test_files)),
        AdapterV7::Pytest(a) => Ok(("pytest", &a.executable, &[], &a.base_test_files)),
        AdapterV7::StructuredCommand(a) => {
            Ok(("testforge-command", &a.executable, &a.arguments, &[]))
        }
        AdapterV7::BunDesignated(_) => Err(ContractError::known(
            "REPOSITORY_INIT_CONFIG_INVALID",
            Some("adapter.kind: bun-test-designated is not supported in init config".into()),
        )),
    })?;
    Ok(RepositoryInitConfigV5 {
        schema_version: f.schema_version,
        repository: f.repository,
        package_manager: f.package_manager,
        framework: f.framework,
        test_command: f.test_command,
        adapter: f.adapter,
        candidate_roots: f.candidate_roots,
    })
}

pub fn parse_versioned_repository_init_config(
    value: &Value,
) -> Result<VersionedRepositoryInitConfig, ContractError> {
    match value
        .as_object()
        .and_then(|m| m.get("schemaVersion"))
        .and_then(Value::as_str)
    {
        Some(REPOSITORY_INIT_SCHEMA_VERSION_V5) => Ok(VersionedRepositoryInitConfig::V5(
            parse_repository_init_config_v5(value)?,
        )),
        Some(REPOSITORY_INIT_SCHEMA_VERSION_V4) => Ok(VersionedRepositoryInitConfig::V4(
            parse_repository_init_config_v4(value)?,
        )),
        Some(REPOSITORY_INIT_SCHEMA_VERSION_V2) => Ok(VersionedRepositoryInitConfig::V2(
            parse_repository_init_config_v2(value)?,
        )),
        _ => Ok(VersionedRepositoryInitConfig::V1(
            parse_repository_init_config(value)?,
        )),
    }
}

pub fn repository_init_config_v5_digest(
    config: &RepositoryInitConfigV5,
) -> Result<String, ContractError> {
    let val = serde_json::to_value(config)
        .map_err(|_| ContractError::known("REPOSITORY_INIT_CANONICAL_INVALID", None))?;
    parse_repository_init_config_v5(&val)?;
    sha256_canonical(&val)
}

pub fn repository_init_config_v4_digest(
    config: &RepositoryInitConfigV4,
) -> Result<String, ContractError> {
    let val = serde_json::to_value(config)
        .map_err(|_| ContractError::known("REPOSITORY_INIT_CANONICAL_INVALID", None))?;
    parse_repository_init_config_v4(&val)?;
    sha256_canonical(&val)
}

pub fn repository_init_config_digest(
    config: &RepositoryInitConfig,
) -> Result<String, ContractError> {
    let val = serde_json::to_value(config)
        .map_err(|_| ContractError::known("REPOSITORY_INIT_CANONICAL_INVALID", None))?;
    parse_repository_init_config(&val)?;
    sha256_canonical(&val)
}

pub fn repository_init_config_v2_digest(
    config: &RepositoryInitConfigV2,
) -> Result<String, ContractError> {
    let val = serde_json::to_value(config)
        .map_err(|_| ContractError::known("REPOSITORY_INIT_CANONICAL_INVALID", None))?;
    parse_repository_init_config_v2(&val)?;
    sha256_canonical(&val)
}

pub fn repository_init_lock_digest(lock: &RepositoryInitLock) -> Result<String, ContractError> {
    let payload = json!({
        "schemaVersion": lock.schema_version,
        "configDigest": lock.config_digest,
        "detector": lock.detector,
        "evidence": lock.evidence,
        "detections": lock.detections,
    });
    sha256_canonical(&payload)
}

fn parse_init_lock_inner(
    value: &Value,
    tier: InitSchemaTier,
) -> Result<RepositoryInitLock, ContractError> {
    let expected_version = match tier {
        InitSchemaTier::V5 => REPOSITORY_INIT_SCHEMA_VERSION_V5,
        InitSchemaTier::V4 => REPOSITORY_INIT_SCHEMA_VERSION_V4,
        InitSchemaTier::V2 => REPOSITORY_INIT_SCHEMA_VERSION_V2,
        InitSchemaTier::V1 => SCHEMA_VERSION,
    };
    let parse_schema = || -> Result<RepositoryInitLock, String> {
        let mut obj = StrictObj::new(value, "repositoryInitLock")?;
        let schema_version =
            parse_literal_str(obj.req("schemaVersion")?, expected_version, "schemaVersion")?;
        let config_digest = parse_sha256_digest(obj.req("configDigest")?, "configDigest")?;
        let detector = {
            let mut d = StrictObj::new(obj.req("detector")?, "detector")?;
            let name = parse_literal_str(d.req("name")?, "assertledger-init", "detector.name")?;
            let version =
                parse_literal_str(d.req("version")?, expected_version, "detector.version")?;
            d.finish()?;
            RepositoryInitDetector { name, version }
        };
        let evidence = parse_array(obj.req("evidence")?, None, None, "evidence", |item, p| {
            let mut e = StrictObj::new(item, p)?;
            let ep =
                parse_string_bounds(e.req("path")?, Some(1), Some(1_024), &e.field_path("path"))?;
            let digest = parse_sha256_digest(e.req("digest")?, &e.field_path("digest"))?;
            let kind = parse_enum_str(
                e.req("kind")?,
                &[
                    "PACKAGE_MANIFEST",
                    "LOCKFILE",
                    "TEST_SOURCE",
                    "CI_CONFIG",
                    "ADAPTER_CONFIG",
                ],
                &e.field_path("kind"),
            )?;
            e.finish()?;
            Ok(RepositoryInitEvidence {
                path: ep,
                digest,
                kind,
            })
        })?;
        let detections = parse_init_detections(obj.req("detections")?, tier, "detections")?;
        let lock_digest = parse_sha256_digest(obj.req("lockDigest")?, "lockDigest")?;
        obj.finish()?;
        Ok(RepositoryInitLock {
            schema_version,
            config_digest,
            detector,
            evidence,
            detections,
            lock_digest,
        })
    };
    let lock = parse_schema()
        .map_err(|err| ContractError::known("REPOSITORY_INIT_LOCK_INVALID", Some(err)))?;
    validate_init_detections(&lock.detections, "REPOSITORY_INIT_LOCK_INCONSISTENT")?;
    let adapter_evidence_count = lock
        .evidence
        .iter()
        .filter(|e| e.kind == "ADAPTER_CONFIG")
        .count();
    let evidence_paths: Vec<String> = lock.evidence.iter().map(|e| e.path.clone()).collect();
    let expected_digest = repository_init_lock_digest(&lock)?;
    let invalid = lock.detections.package_manager.is_none()
        || lock.detections.framework.is_none()
        || lock.detections.test_command.is_none()
        || lock.detections.adapter_recommendation == "unavailable"
        || (matches!(
            lock.detections.adapter_recommendation.as_str(),
            "node-test" | "bun-test" | "cargo-test" | "vitest" | "jest" | "pytest"
        ) && adapter_evidence_count != 0)
        || (lock.detections.adapter_recommendation == "operator-supplied"
            && adapter_evidence_count != 1)
        || !strictly_sorted_utf16(&evidence_paths)
        || lock.evidence.iter().any(|entry| {
            if !is_init_portable_path(&entry.path) {
                return true;
            }
            let expected_kind = expected_init_evidence_kind_for_tier(&entry.path, tier);
            if entry.kind == "ADAPTER_CONFIG" {
                expected_kind.is_some()
            } else {
                expected_kind != Some(entry.kind.as_str())
            }
        })
        || lock.lock_digest != expected_digest;
    if invalid {
        return Err(ContractError::known(
            "REPOSITORY_INIT_LOCK_INCONSISTENT",
            None,
        ));
    }
    Ok(lock)
}

pub fn parse_repository_init_lock(value: &Value) -> Result<RepositoryInitLock, ContractError> {
    parse_init_lock_inner(value, InitSchemaTier::V1)
}

pub fn parse_repository_init_lock_v2(value: &Value) -> Result<RepositoryInitLock, ContractError> {
    parse_init_lock_inner(value, InitSchemaTier::V2)
}

pub fn parse_repository_init_lock_v4(value: &Value) -> Result<RepositoryInitLock, ContractError> {
    parse_init_lock_inner(value, InitSchemaTier::V4)
}

pub fn parse_repository_init_lock_v5(value: &Value) -> Result<RepositoryInitLock, ContractError> {
    parse_init_lock_inner(value, InitSchemaTier::V5)
}

pub fn parse_versioned_repository_init_lock(
    value: &Value,
) -> Result<RepositoryInitLock, ContractError> {
    match value
        .as_object()
        .and_then(|m| m.get("schemaVersion"))
        .and_then(Value::as_str)
    {
        Some(REPOSITORY_INIT_SCHEMA_VERSION_V5) => parse_repository_init_lock_v5(value),
        Some(REPOSITORY_INIT_SCHEMA_VERSION_V4) => parse_repository_init_lock_v4(value),
        Some(REPOSITORY_INIT_SCHEMA_VERSION_V2) => parse_repository_init_lock_v2(value),
        _ => parse_repository_init_lock(value),
    }
}

fn parse_init_result_fields(
    obj: &mut StrictObj<'_>,
    version: &str,
    tier: InitSchemaTier,
    force_conflict: bool,
) -> Result<RepositoryInitResult, String> {
    let schema_version = parse_literal_str(obj.req("schemaVersion")?, version, "schemaVersion")?;
    let status = if force_conflict {
        parse_literal_str(obj.req("status")?, "CONFLICT", "status")?
    } else {
        parse_enum_str(
            obj.req("status")?,
            &[
                "CREATED",
                "UNCHANGED",
                "WOULD_CREATE",
                "BLOCKED",
                "CONFLICT",
            ],
            "status",
        )?
    };
    let reason_codes = parse_array(
        obj.req("reasonCodes")?,
        None,
        None,
        "reasonCodes",
        parse_reason_code,
    )?;
    let detections = parse_init_detections(obj.req("detections")?, tier, "detections")?;
    let actions = parse_array(obj.req("actions")?, None, None, "actions", |item, p| {
        let mut a = StrictObj::new(item, p)?;
        let kind = parse_enum_str(
            a.req("kind")?,
            &["CREATE", "REGENERATE"],
            &a.field_path("kind"),
        )?;
        let ap = parse_enum_str(
            a.req("path")?,
            &["assertledger.config.json", "assertledger.lock.json"],
            &a.field_path("path"),
        )?;
        a.finish()?;
        Ok(RepositoryInitAction { kind, path: ap })
    })?;
    let files = parse_array(obj.req("files")?, None, None, "files", |item, p| {
        let mut f = StrictObj::new(item, p)?;
        let fp = parse_enum_str(
            f.req("path")?,
            &["assertledger.config.json", "assertledger.lock.json"],
            &f.field_path("path"),
        )?;
        let digest = parse_sha256_digest(f.req("digest")?, &f.field_path("digest"))?;
        let content = parse_string_bounds(
            f.req("content")?,
            Some(1),
            Some(16 * 1024 * 1024),
            &f.field_path("content"),
        )?;
        f.finish()?;
        Ok(RepositoryInitFile {
            path: fp,
            digest,
            content,
        })
    })?;
    let req_ops_val = obj.req("requiredOperatorInputs")?;
    let req_ops_arr = req_ops_val
        .as_array()
        .ok_or_else(|| "requiredOperatorInputs: expected tuple".to_string())?;
    let [op0, op1] = req_ops_arr.as_slice() else {
        return Err("requiredOperatorInputs: expected 2 items".to_string());
    };
    let required_operator_inputs = [
        parse_literal_str(op0, "worlds", "requiredOperatorInputs[0]")?,
        parse_literal_str(op1, "candidates", "requiredOperatorInputs[1]")?,
    ];
    let next_commands = parse_array(
        obj.req("nextCommands")?,
        None,
        None,
        "nextCommands",
        parse_structured_command,
    )?;
    Ok(RepositoryInitResult {
        schema_version,
        status,
        reason_codes,
        detections,
        actions,
        files,
        required_operator_inputs,
        next_commands,
    })
}

fn is_init_config_lock_inconsistent(
    res: &RepositoryInitResult,
    config: Option<&VersionedRepositoryInitConfig>,
    lock: Option<&RepositoryInitLock>,
    lock_test_evidence: &HashSet<String>,
) -> Result<bool, ContractError> {
    let Some(cfg) = config else {
        return Ok(false);
    };
    let Some(l) = lock else {
        return Ok(true);
    };
    let (cfg_ver, cfg_pm, cfg_fw, cfg_cmd, cfg_digest, base_files): (
        &str,
        &str,
        &str,
        &StructuredCommand,
        String,
        &[String],
    ) = match cfg {
        VersionedRepositoryInitConfig::V1(c) => (
            &c.schema_version,
            &c.package_manager,
            &c.framework,
            &c.test_command,
            repository_init_config_digest(c)?,
            match &c.adapter {
                Adapter::NodeTest(a) => &a.base_test_files,
                Adapter::StructuredCommand(_) => &[],
            },
        ),
        VersionedRepositoryInitConfig::V2(c) => (
            &c.schema_version,
            &c.package_manager,
            &c.framework,
            &c.test_command,
            repository_init_config_v2_digest(c)?,
            match &c.adapter {
                AdapterV3::NodeTest(a) => &a.base_test_files,
                AdapterV3::BunTest(a) => &a.base_test_files,
                AdapterV3::StructuredCommand(_) => &[],
            },
        ),
        VersionedRepositoryInitConfig::V4(c) => (
            &c.schema_version,
            &c.package_manager,
            &c.framework,
            &c.test_command,
            repository_init_config_v4_digest(c)?,
            match &c.adapter {
                AdapterV6::NodeTest(a) => &a.base_test_files,
                AdapterV6::BunTest(a) => &a.base_test_files,
                AdapterV6::Vitest(a) => &a.base_test_files,
                AdapterV6::CargoTest(_)
                | AdapterV6::StructuredCommand(_)
                | AdapterV6::BunDesignated(_) => &[],
            },
        ),
        VersionedRepositoryInitConfig::V5(c) => (
            &c.schema_version,
            &c.package_manager,
            &c.framework,
            &c.test_command,
            repository_init_config_v5_digest(c)?,
            match &c.adapter {
                AdapterV7::NodeTest(a) => &a.base_test_files,
                AdapterV7::BunTest(a) => &a.base_test_files,
                AdapterV7::Vitest(a) => &a.base_test_files,
                AdapterV7::Jest(a) => &a.base_test_files,
                AdapterV7::Pytest(a) => &a.base_test_files,
                AdapterV7::CargoTest(_)
                | AdapterV7::StructuredCommand(_)
                | AdapterV7::BunDesignated(_) => &[],
            },
        ),
    };
    Ok(l.schema_version != res.schema_version
        || cfg_ver != res.schema_version
        || l.config_digest != cfg_digest
        || l.detections.package_manager.as_deref() != Some(cfg_pm)
        || l.detections.framework.as_deref() != Some(cfg_fw)
        || l.detections.test_command.as_ref() != Some(cfg_cmd)
        || l.detections != res.detections
        || base_files
            .iter()
            .any(|bf| !lock_test_evidence.contains(&init_portable_key(bf))))
}

fn assert_init_result_consistent(res: &RepositoryInitResult) -> Result<(), ContractError> {
    validate_init_detections(&res.detections, "REPOSITORY_INIT_RESULT_INCONSISTENT")?;
    let paths: Vec<String> = res.files.iter().map(|f| f.path.clone()).collect();
    let action_paths: Vec<String> = res.actions.iter().map(|a| a.path.clone()).collect();
    let success_with_plan = matches!(res.status.as_str(), "CREATED" | "WOULD_CREATE");

    let config = if let Some(cf) = res
        .files
        .iter()
        .find(|f| f.path == "assertledger.config.json")
    {
        let parsed_json: Value = serde_json::from_str(&cf.content).map_err(|e| {
            ContractError::known("REPOSITORY_INIT_RESULT_INCONSISTENT", Some(e.to_string()))
        })?;
        Some(
            parse_versioned_repository_init_config(&parsed_json).map_err(|e| {
                ContractError::known("REPOSITORY_INIT_RESULT_INCONSISTENT", Some(e.to_string()))
            })?,
        )
    } else {
        None
    };

    let lock = if let Some(lf) = res
        .files
        .iter()
        .find(|f| f.path == "assertledger.lock.json")
    {
        let parsed_json: Value = serde_json::from_str(&lf.content).map_err(|e| {
            ContractError::known("REPOSITORY_INIT_RESULT_INCONSISTENT", Some(e.to_string()))
        })?;
        Some(
            parse_versioned_repository_init_lock(&parsed_json).map_err(|e| {
                ContractError::known("REPOSITORY_INIT_RESULT_INCONSISTENT", Some(e.to_string()))
            })?,
        )
    } else {
        None
    };

    let lock_test_evidence: HashSet<String> = lock
        .as_ref()
        .map(|l| {
            l.evidence
                .iter()
                .filter(|e| e.kind == "TEST_SOURCE")
                .map(|e| init_portable_key(&e.path))
                .collect()
        })
        .unwrap_or_default();

    let files_bad = res.files.iter().any(|f| {
        if f.digest != sha256_bytes(f.content.as_bytes()) || !f.content.ends_with('\n') {
            return true;
        }
        let Ok(v) = serde_json::from_str::<Value>(&f.content) else {
            return true;
        };
        let Ok(c) = canonicalize_value(&v) else {
            return true;
        };
        format!("{c}\n") != f.content
    });

    let config_lock_bad =
        is_init_config_lock_inconsistent(res, config.as_ref(), lock.as_ref(), &lock_test_evidence)?;
    let valid_next_commands = matches!(
        res.next_commands.as_slice(),
        [cmd] if cmd.executable == "assertledger" && cmd.arguments == ["audit", ".", "--json"]
    );

    let invalid = !strictly_sorted_utf16(&res.reason_codes)
        || !strictly_sorted_utf16(&paths)
        || !strictly_sorted_utf16(&action_paths)
        || res.actions.iter().any(|a| !paths.contains(&a.path))
        || res.reason_codes != res.detections.reason_codes
        || files_bad
        || (success_with_plan && (res.files.len() != 2 || res.actions.is_empty()))
        || res.actions.iter().any(|a| {
            (a.path == "assertledger.config.json" && a.kind != "CREATE")
                || (a.kind == "REGENERATE" && a.path != "assertledger.lock.json")
        })
        || (matches!(res.status.as_str(), "BLOCKED" | "CONFLICT" | "UNCHANGED")
            && !res.actions.is_empty())
        || (matches!(res.status.as_str(), "BLOCKED" | "CONFLICT") && !res.files.is_empty())
        || (res.status == "UNCHANGED" && res.files.len() != 2)
        || config_lock_bad
        || !valid_next_commands;
    if invalid {
        return Err(ContractError::known(
            "REPOSITORY_INIT_RESULT_INCONSISTENT",
            None,
        ));
    }
    Ok(())
}

pub fn parse_repository_init_result(value: &Value) -> Result<RepositoryInitResult, ContractError> {
    let parse_schema = || -> Result<RepositoryInitResult, String> {
        let mut obj = StrictObj::new(value, "repositoryInitResult")?;
        let res = parse_init_result_fields(&mut obj, SCHEMA_VERSION, InitSchemaTier::V1, false)?;
        obj.finish()?;
        Ok(res)
    };
    let res = parse_schema()
        .map_err(|err| ContractError::known("REPOSITORY_INIT_RESULT_INVALID", Some(err)))?;
    assert_init_result_consistent(&res)?;
    Ok(res)
}

pub fn parse_repository_init_result_v2(
    value: &Value,
) -> Result<RepositoryInitResult, ContractError> {
    let parse_schema = || -> Result<RepositoryInitResult, String> {
        let mut obj = StrictObj::new(value, "repositoryInitResultV2")?;
        let res = parse_init_result_fields(
            &mut obj,
            REPOSITORY_INIT_SCHEMA_VERSION_V2,
            InitSchemaTier::V2,
            false,
        )?;
        obj.finish()?;
        Ok(res)
    };
    let res = parse_schema()
        .map_err(|err| ContractError::known("REPOSITORY_INIT_RESULT_INVALID", Some(err)))?;
    assert_init_result_consistent(&res)?;
    Ok(res)
}

pub fn parse_repository_init_result_v4(
    value: &Value,
) -> Result<RepositoryInitResult, ContractError> {
    let parse_schema = || -> Result<RepositoryInitResult, String> {
        let mut obj = StrictObj::new(value, "repositoryInitResultV4")?;
        let res = parse_init_result_fields(
            &mut obj,
            REPOSITORY_INIT_SCHEMA_VERSION_V4,
            InitSchemaTier::V4,
            false,
        )?;
        obj.finish()?;
        Ok(res)
    };
    let res = parse_schema()
        .map_err(|err| ContractError::known("REPOSITORY_INIT_RESULT_INVALID", Some(err)))?;
    assert_init_result_consistent(&res)?;
    Ok(res)
}

pub fn parse_repository_init_result_v5(
    value: &Value,
) -> Result<RepositoryInitResult, ContractError> {
    let parse_schema = || -> Result<RepositoryInitResult, String> {
        let mut obj = StrictObj::new(value, "repositoryInitResultV5")?;
        let res = parse_init_result_fields(
            &mut obj,
            REPOSITORY_INIT_SCHEMA_VERSION_V5,
            InitSchemaTier::V5,
            false,
        )?;
        obj.finish()?;
        Ok(res)
    };
    let res = parse_schema()
        .map_err(|err| ContractError::known("REPOSITORY_INIT_RESULT_INVALID", Some(err)))?;
    assert_init_result_consistent(&res)?;
    Ok(res)
}

pub fn parse_versioned_repository_init_result(
    value: &Value,
) -> Result<VersionedRepositoryInitResult, ContractError> {
    match value
        .as_object()
        .and_then(|m| m.get("schemaVersion"))
        .and_then(Value::as_str)
    {
        Some(REPOSITORY_INIT_SCHEMA_VERSION_V5) => Ok(VersionedRepositoryInitResult::V5(
            parse_repository_init_result_v5(value)?,
        )),
        Some(REPOSITORY_INIT_SCHEMA_VERSION_V4) => Ok(VersionedRepositoryInitResult::V4(
            parse_repository_init_result_v4(value)?,
        )),
        Some("3.0.0") => {
            let parse_schema = || -> Result<RepositoryInitResultV3, String> {
                let mut obj = StrictObj::new(value, "repositoryInitResultV3")?;
                let base = parse_init_result_fields(&mut obj, "3.0.0", InitSchemaTier::V1, true)?;
                let detected_frameworks = parse_array(
                    obj.req("detectedFrameworks")?,
                    None,
                    None,
                    "detectedFrameworks",
                    |item, p| {
                        let mut df = StrictObj::new(item, p)?;
                        let framework = parse_enum_str(
                            df.req("framework")?,
                            &["node:test", "bun:test", "vitest", "jest", "pytest"],
                            &df.field_path("framework"),
                        )?;
                        let files = parse_array(
                            df.req("files")?,
                            None,
                            None,
                            &df.field_path("files"),
                            |v, fp| parse_string_bounds(v, Some(1), None, fp),
                        )?;
                        df.finish()?;
                        Ok(DetectedFrameworkEvidence { framework, files })
                    },
                )?;
                obj.finish()?;
                Ok(RepositoryInitResultV3 {
                    schema_version: base.schema_version,
                    status: base.status,
                    reason_codes: base.reason_codes,
                    detections: base.detections,
                    actions: base.actions,
                    files: base.files,
                    required_operator_inputs: base.required_operator_inputs,
                    next_commands: base.next_commands,
                    detected_frameworks,
                })
            };
            let v3 = parse_schema()
                .map_err(|err| ContractError::known("REPOSITORY_INIT_RESULT_INVALID", Some(err)))?;
            let base = RepositoryInitResult {
                schema_version: v3.schema_version.clone(),
                status: v3.status.clone(),
                reason_codes: v3.reason_codes.clone(),
                detections: v3.detections.clone(),
                actions: v3.actions.clone(),
                files: v3.files.clone(),
                required_operator_inputs: v3.required_operator_inputs.clone(),
                next_commands: v3.next_commands.clone(),
            };
            assert_init_result_consistent(&base)?;
            let fw_names: Vec<String> = v3
                .detected_frameworks
                .iter()
                .map(|e| e.framework.clone())
                .collect();
            if !v3.reason_codes.iter().any(|c| c == "FRAMEWORK_AMBIGUOUS")
                || v3.detected_frameworks.is_empty()
                || !strictly_sorted_utf16(&fw_names)
                || v3.detected_frameworks.iter().any(|e| {
                    e.files.is_empty()
                        || !strictly_sorted_utf16(&e.files)
                        || e.files.iter().any(|f| !is_init_portable_path(f))
                })
            {
                return Err(ContractError::known(
                    "REPOSITORY_INIT_RESULT_INCONSISTENT",
                    None,
                ));
            }
            Ok(VersionedRepositoryInitResult::V3(v3))
        }
        Some(REPOSITORY_INIT_SCHEMA_VERSION_V2) => Ok(VersionedRepositoryInitResult::V2(
            parse_repository_init_result_v2(value)?,
        )),
        _ => Ok(VersionedRepositoryInitResult::V1(
            parse_repository_init_result(value)?,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_safety_and_test_source_matching_reject_invalid_cases() {
        assert!(!has_unsafe_exec_char("node"));
        assert!(has_unsafe_exec_char("node;rm"));
        assert!(has_unsafe_exec_char("node --flag"));
        assert!(has_unsafe_exec_char("sh|cat"));

        assert!(is_test_source_path("test.js"));
        assert!(is_test_source_path("tests/test_login.py"));
        assert!(is_test_source_path("src/auth.test.ts"));
        assert!(is_test_source_path("src/auth.spec.tsx"));
        assert!(is_test_source_path("src/auth.test.cjs"));
        assert!(!is_test_source_path("test/helper.js"));
        assert!(!is_test_source_path("src/mytest.js"));
        assert!(!is_test_source_path("src/auth.test.jsx"));
        assert!(!is_test_source_path("src/auth.rs"));
    }
}
