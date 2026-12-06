//! Parsers and validators for EvidenceManifest (v1..v5) and ReplayResult.

#![forbid(unsafe_code)]

use crate::canonical::compare_utf16;
use crate::error::ContractError;
use crate::parsers::verification::{parse_container_env_var, parse_container_limits, parse_policy};
use crate::types::*;
use crate::validate::*;
use serde_json::Value;
use std::collections::HashSet;

fn parse_invalid_evidence_policy(value: &Value, path: &str) -> Result<Policy, String> {
    let mut obj = StrictObj::new(value, path)?;
    let policy_version = parse_literal_str(
        obj.req("policyVersion")?,
        "invalid",
        &obj.field_path("policyVersion"),
    )?;
    let required_attempts = parse_literal_int(
        obj.req("requiredAttempts")?,
        1,
        &obj.field_path("requiredAttempts"),
    )?;
    let minimum_target_weight_permille = parse_literal_int(
        obj.req("minimumTargetWeightPermille")?,
        1_000,
        &obj.field_path("minimumTargetWeightPermille"),
    )?;
    let maximum_selected_candidates = parse_literal_int(
        obj.req("maximumSelectedCandidates")?,
        0,
        &obj.field_path("maximumSelectedCandidates"),
    )?;
    let accepted_target_outcomes = parse_array(
        obj.req("acceptedTargetOutcomes")?,
        None,
        Some(0),
        &obj.field_path("acceptedTargetOutcomes"),
        |v, p| parse_literal_str(v, "ASSERTION_FAILURE", p),
    )?;
    obj.finish()?;
    Ok(Policy {
        policy_version,
        required_attempts,
        minimum_target_weight_permille,
        maximum_selected_candidates,
        accepted_target_outcomes,
    })
}

fn parse_manifest_policy(value: &Value, path: &str) -> Result<Policy, String> {
    if let Ok(p) = parse_policy(value, path) {
        return Ok(p);
    }
    if let Ok(p) = parse_invalid_evidence_policy(value, path) {
        return Ok(p);
    }
    Err(format!("{path}: Invalid policy"))
}

fn parse_repository_digest_or_invalid(value: &Value, path: &str) -> Result<String, String> {
    if let Ok(d) = parse_sha256_digest(value, path) {
        return Ok(d);
    }
    if value.as_str() == Some("invalid") {
        return Ok("invalid".to_string());
    }
    Err(format!("{path}: Expected sha256 digest or \"invalid\""))
}

fn parse_evidence_world(value: &Value, path: &str) -> Result<EvidenceWorld, String> {
    let mut obj = StrictObj::new(value, path)?;
    let id = parse_identifier(obj.req("id")?, &obj.field_path("id"))?;
    let kind = WorldKind::parse_value(obj.req("kind")?, &obj.field_path("kind"))?;
    let required = parse_bool(obj.req("required")?, &obj.field_path("required"))?;
    let weight = parse_int_range(obj.req("weight")?, 0, 1_000_000, &obj.field_path("weight"))?;
    obj.finish()?;
    Ok(EvidenceWorld {
        id,
        kind,
        required,
        weight,
    })
}

fn parse_evidence_context_engine(
    value: &Value,
    path: &str,
) -> Result<EvidenceContextEngine, String> {
    let mut obj = StrictObj::new(value, path)?;
    let name = parse_string_bounds(
        obj.req("name")?,
        Some(1),
        Some(128),
        &obj.field_path("name"),
    )?;
    let version = parse_string_bounds(
        obj.req("version")?,
        Some(1),
        Some(128),
        &obj.field_path("version"),
    )?;
    obj.finish()?;
    Ok(EvidenceContextEngine { name, version })
}

fn parse_evidence_context_adapter(
    value: &Value,
    path: &str,
) -> Result<EvidenceContextAdapter, String> {
    let mut obj = StrictObj::new(value, path)?;
    let name = parse_string_bounds(
        obj.req("name")?,
        Some(1),
        Some(128),
        &obj.field_path("name"),
    )?;
    let version = parse_string_bounds(
        obj.req("version")?,
        Some(1),
        Some(128),
        &obj.field_path("version"),
    )?;
    let config_val = obj.req("configuration")?;
    if !is_valid_json_value(config_val) {
        return Err(format!("{}: Invalid JSON", obj.field_path("configuration")));
    }
    let configuration = config_val.clone();
    obj.finish()?;
    Ok(EvidenceContextAdapter {
        name,
        version,
        configuration,
    })
}

fn parse_evidence_context_worlds(
    value: &Value,
    path: &str,
) -> Result<Vec<EvidenceContextWorld>, String> {
    parse_array(value, None, None, path, |item, p| {
        let mut w = StrictObj::new(item, p)?;
        let id = parse_identifier(w.req("id")?, &w.field_path("id"))?;
        let provenance = parse_string_bounds(
            w.req("provenance")?,
            Some(1),
            Some(1_024),
            &w.field_path("provenance"),
        )?;
        let digest = parse_sha256_digest(w.req("digest")?, &w.field_path("digest"))?;
        w.finish()?;
        Ok(EvidenceContextWorld {
            id,
            provenance,
            digest,
        })
    })
}

fn parse_evidence_context_v1(value: &Value, path: &str) -> Result<EvidenceContext, String> {
    let mut obj = StrictObj::new(value, path)?;
    let engine = parse_evidence_context_engine(obj.req("engine")?, &obj.field_path("engine"))?;
    let adapter = parse_evidence_context_adapter(obj.req("adapter")?, &obj.field_path("adapter"))?;
    let execution = {
        let mut ex = StrictObj::new(obj.req("execution")?, &obj.field_path("execution"))?;
        let isolation = parse_string_bounds(
            ex.req("isolation")?,
            Some(1),
            Some(128),
            &ex.field_path("isolation"),
        )?;
        let environment_allowlist = parse_array(
            ex.req("environmentAllowlist")?,
            None,
            Some(100),
            &ex.field_path("environmentAllowlist"),
            |v, p| parse_string_bounds(v, Some(1), Some(128), p),
        )?;
        let budgets_val = ex.req("budgets")?;
        if !is_valid_json_value(budgets_val) {
            return Err(format!("{}: Invalid JSON", ex.field_path("budgets")));
        }
        let budgets = budgets_val.clone();
        let candidate_roots = parse_array(
            ex.req("candidateRoots")?,
            None,
            Some(100),
            &ex.field_path("candidateRoots"),
            |v, p| parse_string_bounds(v, Some(1), Some(512), p),
        )?;
        ex.finish()?;
        EvidenceContextExecution {
            isolation,
            environment_allowlist,
            budgets,
            candidate_roots,
        }
    };
    let worlds = parse_evidence_context_worlds(obj.req("worlds")?, &obj.field_path("worlds"))?;
    obj.finish()?;
    Ok(EvidenceContext {
        engine,
        adapter,
        execution,
        worlds,
    })
}

fn parse_container_controls(
    value: &Value,
    path: &str,
) -> Result<ContainerExecutionControls, String> {
    let mut obj = StrictObj::new(value, path)?;
    let network = parse_literal_str(obj.req("network")?, "none", &obj.field_path("network"))?;
    let root_filesystem = parse_literal_str(
        obj.req("rootFilesystem")?,
        "read-only",
        &obj.field_path("rootFilesystem"),
    )?;
    let host_mounts = parse_literal_str(
        obj.req("hostMounts")?,
        "none",
        &obj.field_path("hostMounts"),
    )?;
    let workspace = parse_literal_str(
        obj.req("workspace")?,
        "anonymous-volume",
        &obj.field_path("workspace"),
    )?;
    let user = parse_literal_str(obj.req("user")?, "65534:65534", &obj.field_path("user"))?;
    let capabilities = parse_literal_str(
        obj.req("capabilities")?,
        "none",
        &obj.field_path("capabilities"),
    )?;
    let no_new_privileges = parse_literal_bool(
        obj.req("noNewPrivileges")?,
        true,
        &obj.field_path("noNewPrivileges"),
    )?;
    let image_pull =
        parse_literal_str(obj.req("imagePull")?, "never", &obj.field_path("imagePull"))?;
    let log_driver =
        parse_literal_str(obj.req("logDriver")?, "none", &obj.field_path("logDriver"))?;
    let environment = parse_array(
        obj.req("environment")?,
        None,
        Some(100),
        &obj.field_path("environment"),
        parse_container_env_var,
    )?;
    let limits = parse_container_limits(obj.req("limits")?, &obj.field_path("limits"))?;
    obj.finish()?;
    Ok(ContainerExecutionControls {
        network,
        root_filesystem,
        host_mounts,
        workspace,
        user,
        capabilities,
        no_new_privileges,
        image_pull,
        log_driver,
        environment,
        limits,
    })
}

fn parse_execution_backend_record(
    value: &Value,
    allow_windows_native: bool,
    path: &str,
) -> Result<ExecutionBackendRecord, String> {
    let kind = value
        .as_object()
        .and_then(|m| m.get("kind"))
        .and_then(Value::as_str);
    match kind {
        Some("trusted-local") => {
            let mut obj = StrictObj::new(value, path)?;
            let kind =
                parse_literal_str(obj.req("kind")?, "trusted-local", &obj.field_path("kind"))?;
            let level =
                parse_literal_str(obj.req("level")?, "UNSANDBOXED", &obj.field_path("level"))?;
            obj.finish()?;
            Ok(ExecutionBackendRecord::TrustedLocal { kind, level })
        }
        Some("container") => {
            let mut obj = StrictObj::new(value, path)?;
            let kind = parse_literal_str(obj.req("kind")?, "container", &obj.field_path("kind"))?;
            let level =
                parse_literal_str(obj.req("level")?, "CONTAINER", &obj.field_path("level"))?;
            let image = {
                let mut im = StrictObj::new(obj.req("image")?, &obj.field_path("image"))?;
                let reference = parse_container_image_reference(
                    im.req("reference")?,
                    &im.field_path("reference"),
                )?;
                let id = parse_sha256_digest(im.req("id")?, &im.field_path("id"))?;
                let os = parse_literal_str(im.req("os")?, "linux", &im.field_path("os"))?;
                let architecture = parse_string_bounds(
                    im.req("architecture")?,
                    Some(1),
                    Some(64),
                    &im.field_path("architecture"),
                )?;
                im.finish()?;
                ContainerImageRecord {
                    reference,
                    id,
                    os,
                    architecture,
                }
            };
            let runtime = {
                let mut rt = StrictObj::new(obj.req("runtime")?, &obj.field_path("runtime"))?;
                let client_version = parse_string_bounds(
                    rt.req("clientVersion")?,
                    Some(1),
                    Some(128),
                    &rt.field_path("clientVersion"),
                )?;
                let server_version = parse_string_bounds(
                    rt.req("serverVersion")?,
                    Some(1),
                    Some(128),
                    &rt.field_path("serverVersion"),
                )?;
                let server_os =
                    parse_literal_str(rt.req("serverOs")?, "linux", &rt.field_path("serverOs"))?;
                let server_architecture = parse_string_bounds(
                    rt.req("serverArchitecture")?,
                    Some(1),
                    Some(64),
                    &rt.field_path("serverArchitecture"),
                )?;
                let cgroup_version = parse_string_bounds(
                    rt.req("cgroupVersion")?,
                    None,
                    Some(16),
                    &rt.field_path("cgroupVersion"),
                )?;
                let security_options = parse_array(
                    rt.req("securityOptions")?,
                    None,
                    Some(64),
                    &rt.field_path("securityOptions"),
                    |v, p| parse_string_bounds(v, Some(1), Some(512), p),
                )?;
                rt.finish()?;
                ContainerRuntimeRecord {
                    client_version,
                    server_version,
                    server_os,
                    server_architecture,
                    cgroup_version,
                    security_options,
                }
            };
            let controls =
                parse_container_controls(obj.req("controls")?, &obj.field_path("controls"))?;
            obj.finish()?;
            Ok(ExecutionBackendRecord::Container {
                kind,
                level,
                image,
                runtime,
                controls,
            })
        }
        Some("windows-native") if allow_windows_native => {
            let mut obj = StrictObj::new(value, path)?;
            let kind =
                parse_literal_str(obj.req("kind")?, "windows-native", &obj.field_path("kind"))?;
            let level = parse_literal_str(
                obj.req("level")?,
                "WINDOWS_NATIVE_UNSANDBOXED",
                &obj.field_path("level"),
            )?;
            let platform =
                parse_literal_str(obj.req("platform")?, "win32", &obj.field_path("platform"))?;
            obj.finish()?;
            Ok(ExecutionBackendRecord::WindowsNative {
                kind,
                level,
                platform,
            })
        }
        _ => Err(format!("{path}.kind: Invalid backend kind")),
    }
}

fn parse_execution_v2(
    value: &Value,
    allow_windows_native: bool,
    path: &str,
) -> Result<EvidenceContextExecutionV2, String> {
    let mut ex = StrictObj::new(value, path)?;
    let isolation = parse_string_bounds(
        ex.req("isolation")?,
        Some(1),
        Some(128),
        &ex.field_path("isolation"),
    )?;
    let environment_allowlist = parse_array(
        ex.req("environmentAllowlist")?,
        None,
        Some(100),
        &ex.field_path("environmentAllowlist"),
        |v, p| parse_string_bounds(v, Some(1), Some(128), p),
    )?;
    let budgets_val = ex.req("budgets")?;
    if !is_valid_json_value(budgets_val) {
        return Err(format!("{}: Invalid JSON", ex.field_path("budgets")));
    }
    let budgets = budgets_val.clone();
    let candidate_roots = parse_array(
        ex.req("candidateRoots")?,
        None,
        Some(100),
        &ex.field_path("candidateRoots"),
        |v, p| parse_string_bounds(v, Some(1), Some(512), p),
    )?;
    let backend = parse_execution_backend_record(
        ex.req("backend")?,
        allow_windows_native,
        &ex.field_path("backend"),
    )?;
    ex.finish()?;
    Ok(EvidenceContextExecutionV2 {
        isolation,
        environment_allowlist,
        budgets,
        candidate_roots,
        backend,
    })
}

fn parse_evidence_context_v2(value: &Value, path: &str) -> Result<EvidenceContextV2, String> {
    let mut obj = StrictObj::new(value, path)?;
    let engine = parse_evidence_context_engine(obj.req("engine")?, &obj.field_path("engine"))?;
    let adapter = parse_evidence_context_adapter(obj.req("adapter")?, &obj.field_path("adapter"))?;
    let execution = parse_execution_v2(obj.req("execution")?, false, &obj.field_path("execution"))?;
    let worlds = parse_evidence_context_worlds(obj.req("worlds")?, &obj.field_path("worlds"))?;
    obj.finish()?;
    Ok(EvidenceContextV2 {
        engine,
        adapter,
        execution,
        worlds,
    })
}

fn parse_synthesized_git_record(value: &Value, path: &str) -> Result<SynthesizedGitRecord, String> {
    let mut obj = StrictObj::new(value, path)?;
    let mode = parse_literal_str(obj.req("mode")?, "synthesized", &obj.field_path("mode"))?;
    let tree_id = parse_git_object_id(obj.req("treeId")?, &obj.field_path("treeId"))?;
    let git_version = parse_string_bounds(
        obj.req("gitVersion")?,
        Some(1),
        Some(256),
        &obj.field_path("gitVersion"),
    )?;
    obj.finish()?;
    Ok(SynthesizedGitRecord {
        mode,
        tree_id,
        git_version,
    })
}

fn parse_repository_snapshot_record(
    value: &Value,
    path: &str,
) -> Result<RepositorySnapshotRecord, String> {
    let mut obj = StrictObj::new(value, path)?;
    let include_dependencies = parse_bool(
        obj.req("includeDependencies")?,
        &obj.field_path("includeDependencies"),
    )?;
    let omitted_links = parse_array(
        obj.req("omittedLinks")?,
        None,
        Some(10_000),
        &obj.field_path("omittedLinks"),
        |v, p| parse_string_bounds(v, Some(1), Some(1_024), p),
    )?;
    let git = match obj.req_nullable("git")? {
        Some(v) => Some(parse_synthesized_git_record(v, &obj.field_path("git"))?),
        None => None,
    };
    obj.finish()?;
    Ok(RepositorySnapshotRecord {
        include_dependencies,
        omitted_links,
        git,
    })
}

fn parse_repository_snapshot_record_v5(
    value: &Value,
    path: &str,
) -> Result<RepositorySnapshotRecordV5, String> {
    let mut obj = StrictObj::new(value, path)?;
    let include_dependencies = parse_bool(
        obj.req("includeDependencies")?,
        &obj.field_path("includeDependencies"),
    )?;
    let omitted_links = parse_array(
        obj.req("omittedLinks")?,
        None,
        Some(10_000),
        &obj.field_path("omittedLinks"),
        |v, p| parse_string_bounds(v, Some(1), Some(1_024), p),
    )?;
    let git = match obj.req_nullable("git")? {
        Some(v) => Some(parse_synthesized_git_record(v, &obj.field_path("git"))?),
        None => None,
    };
    let snapshot = parse_enum_str(
        obj.req("snapshot")?,
        &["repository", "test-closure"],
        &obj.field_path("snapshot"),
    )?;
    let include = parse_array(
        obj.req("include")?,
        None,
        Some(1_000),
        &obj.field_path("include"),
        |v, p| parse_string_bounds(v, Some(1), Some(512), p),
    )?;
    let preserved_link_count = parse_int_range(
        obj.req("preservedLinkCount")?,
        0,
        10_000_000,
        &obj.field_path("preservedLinkCount"),
    )?;
    let unbounded_closure_edges = parse_array(
        obj.req("unboundedClosureEdges")?,
        None,
        Some(10_000),
        &obj.field_path("unboundedClosureEdges"),
        |item, p| {
            let mut e = StrictObj::new(item, p)?;
            let file =
                parse_string_bounds(e.req("file")?, Some(1), Some(1_024), &e.field_path("file"))?;
            let reason = parse_enum_str(
                e.req("reason")?,
                &[
                    "NON_LITERAL_MODULE_SPECIFIER",
                    "ABSOLUTE_MODULE_SPECIFIER",
                    "MODULE_OUTSIDE_REPOSITORY",
                    "TEST_PRELOAD_UNREADABLE",
                ],
                &e.field_path("reason"),
            )?;
            e.finish()?;
            Ok(UnboundedClosureEdge { file, reason })
        },
    )?;
    obj.finish()?;
    Ok(RepositorySnapshotRecordV5 {
        include_dependencies,
        omitted_links,
        git,
        snapshot,
        include,
        preserved_link_count,
        unbounded_closure_edges,
    })
}

fn parse_evidence_context_v4(value: &Value, path: &str) -> Result<EvidenceContextV4, String> {
    let mut obj = StrictObj::new(value, path)?;
    let engine = parse_evidence_context_engine(obj.req("engine")?, &obj.field_path("engine"))?;
    let adapter = parse_evidence_context_adapter(obj.req("adapter")?, &obj.field_path("adapter"))?;
    let execution = parse_execution_v2(obj.req("execution")?, true, &obj.field_path("execution"))?;
    let worlds = parse_evidence_context_worlds(obj.req("worlds")?, &obj.field_path("worlds"))?;
    let repository =
        parse_repository_snapshot_record(obj.req("repository")?, &obj.field_path("repository"))?;
    obj.finish()?;
    Ok(EvidenceContextV4 {
        engine,
        adapter,
        execution,
        worlds,
        repository,
    })
}

fn parse_evidence_context_v5(value: &Value, path: &str) -> Result<EvidenceContextV5, String> {
    let mut obj = StrictObj::new(value, path)?;
    let engine = parse_evidence_context_engine(obj.req("engine")?, &obj.field_path("engine"))?;
    let adapter = parse_evidence_context_adapter(obj.req("adapter")?, &obj.field_path("adapter"))?;
    let execution = parse_execution_v2(obj.req("execution")?, true, &obj.field_path("execution"))?;
    let worlds = parse_evidence_context_worlds(obj.req("worlds")?, &obj.field_path("worlds"))?;
    let repository =
        parse_repository_snapshot_record_v5(obj.req("repository")?, &obj.field_path("repository"))?;
    obj.finish()?;
    Ok(EvidenceContextV5 {
        engine,
        adapter,
        execution,
        worlds,
        repository,
    })
}

fn parse_gate_result(value: &Value, path: &str) -> Result<GateResult, String> {
    let mut obj = StrictObj::new(value, path)?;
    let name = parse_enum_str(
        obj.req("name")?,
        &[
            "COMPLETENESS",
            "STABILITY",
            "DISCOVERY",
            "REFERENCE",
            "NEUTRAL",
            "TARGET_STRENGTH",
        ],
        &obj.field_path("name"),
    )?;
    let status = parse_enum_str(
        obj.req("status")?,
        &["PASSED", "FAILED", "NOT_RUN"],
        &obj.field_path("status"),
    )?;
    let evidence_run_ids = parse_array(
        obj.req("evidenceRunIds")?,
        None,
        None,
        &obj.field_path("evidenceRunIds"),
        |v, p| parse_string_bounds(v, Some(1), Some(512), p),
    )?;
    let reason_codes = parse_array(
        obj.req("reasonCodes")?,
        None,
        None,
        &obj.field_path("reasonCodes"),
        parse_reason_code,
    )?;
    obj.finish()?;
    Ok(GateResult {
        name,
        status,
        evidence_run_ids,
        reason_codes,
    })
}

fn parse_evidence_observation(value: &Value, path: &str) -> Result<EvidenceObservation, String> {
    let mut obj = StrictObj::new(value, path)?;
    let run_id = parse_string_bounds(
        obj.req("runId")?,
        Some(1),
        Some(512),
        &obj.field_path("runId"),
    )?;
    let candidate_id = match obj.req_nullable("candidateId")? {
        Some(v) => Some(parse_identifier(v, &obj.field_path("candidateId"))?),
        None => None,
    };
    let world_id = parse_identifier(obj.req("worldId")?, &obj.field_path("worldId"))?;
    let attempt = parse_int_range(
        obj.req("attempt")?,
        1,
        MAX_SAFE_INTEGER,
        &obj.field_path("attempt"),
    )?;
    let outcome = ObservationOutcome::parse_value(obj.req("outcome")?, &obj.field_path("outcome"))?;
    let tests_discovered = parse_int_range(
        obj.req("testsDiscovered")?,
        0,
        MAX_SAFE_INTEGER,
        &obj.field_path("testsDiscovered"),
    )?;
    let candidate_tests_discovered = parse_int_range(
        obj.req("candidateTestsDiscovered")?,
        0,
        MAX_SAFE_INTEGER,
        &obj.field_path("candidateTestsDiscovered"),
    )?;
    let attributed = parse_bool(obj.req("attributed")?, &obj.field_path("attributed"))?;
    let duration_ms = match obj.opt("durationMs")? {
        None => None,
        Some(v) => Some(parse_finite_nonneg_f64(v).ok_or_else(|| {
            format!(
                "{}: Expected non-negative finite number",
                obj.field_path("durationMs")
            )
        })?),
    };
    let exit_code = match obj.opt_nullable("exitCode") {
        OptionalNullable::Absent => OptionalNullable::Absent,
        OptionalNullable::Null => OptionalNullable::Null,
        OptionalNullable::Value(v) => OptionalNullable::Value(parse_int_range(
            v,
            0,
            MAX_SAFE_INTEGER,
            &obj.field_path("exitCode"),
        )?),
    };
    let stdout_digest = match obj.opt("stdoutDigest")? {
        Some(v) => Some(parse_sha256_digest(v, &obj.field_path("stdoutDigest"))?),
        None => None,
    };
    let stderr_digest = match obj.opt("stderrDigest")? {
        Some(v) => Some(parse_sha256_digest(v, &obj.field_path("stderrDigest"))?),
        None => None,
    };
    obj.finish()?;
    Ok(EvidenceObservation {
        run_id,
        candidate_id,
        world_id,
        attempt,
        outcome,
        tests_discovered,
        candidate_tests_discovered,
        attributed,
        duration_ms,
        exit_code,
        stdout_digest,
        stderr_digest,
    })
}

fn parse_candidate_assessment(value: &Value, path: &str) -> Result<CandidateAssessment, String> {
    let mut obj = StrictObj::new(value, path)?;
    let id = parse_identifier(obj.req("id")?, &obj.field_path("id"))?;
    let digest = parse_sha256_digest(obj.req("digest")?, &obj.field_path("digest"))?;
    let size_bytes = parse_int_range(
        obj.req("sizeBytes")?,
        0,
        MAX_SAFE_INTEGER,
        &obj.field_path("sizeBytes"),
    )?;
    let status = parse_enum_str(
        obj.req("status")?,
        &[
            "ELIGIBLE",
            "UNSTABLE",
            "INCONCLUSIVE",
            "INVALID",
            "WEAK_ORACLE",
        ],
        &obj.field_path("status"),
    )?;
    let killed_target_ids = parse_array(
        obj.req("killedTargetIds")?,
        None,
        None,
        &obj.field_path("killedTargetIds"),
        parse_identifier,
    )?;
    let target_weight_killed = parse_int_range(
        obj.req("targetWeightKilled")?,
        0,
        MAX_SAFE_INTEGER,
        &obj.field_path("targetWeightKilled"),
    )?;
    let gates = parse_array(
        obj.req("gates")?,
        None,
        None,
        &obj.field_path("gates"),
        parse_gate_result,
    )?;
    let reason_codes = parse_array(
        obj.req("reasonCodes")?,
        None,
        None,
        &obj.field_path("reasonCodes"),
        parse_reason_code,
    )?;
    obj.finish()?;
    Ok(CandidateAssessment {
        id,
        digest,
        size_bytes,
        status,
        killed_target_ids,
        target_weight_killed,
        gates,
        reason_codes,
    })
}

fn parse_manifest_decision(value: &Value, path: &str) -> Result<ManifestDecision, String> {
    let mut obj = StrictObj::new(value, path)?;
    let status = parse_enum_str(
        obj.req("status")?,
        &["VERIFIED", "REJECTED", "INCONCLUSIVE", "ENGINE_ERROR"],
        &obj.field_path("status"),
    )?;
    let selected_candidate_ids = parse_array(
        obj.req("selectedCandidateIds")?,
        None,
        None,
        &obj.field_path("selectedCandidateIds"),
        parse_identifier,
    )?;
    let reason_codes = parse_array(
        obj.req("reasonCodes")?,
        None,
        None,
        &obj.field_path("reasonCodes"),
        parse_reason_code,
    )?;
    obj.finish()?;
    Ok(ManifestDecision {
        status,
        selected_candidate_ids,
        reason_codes,
    })
}

fn parse_final_adapter_summary(
    value: &Value,
    allow_bun: bool,
    allow_bun_designated: bool,
    allow_v6_adapters: bool,
    path: &str,
) -> Result<FinalAdapterSummary, String> {
    let kind = value
        .as_object()
        .and_then(|m| m.get("kind"))
        .and_then(Value::as_str);
    match kind {
        Some("node-test") => {
            let mut obj = StrictObj::new(value, path)?;
            parse_literal_str(obj.req("kind")?, "node-test", &obj.field_path("kind"))?;
            obj.finish()?;
            Ok(FinalAdapterSummary::NodeTest)
        }
        Some("bun-test") if allow_bun => {
            let mut obj = StrictObj::new(value, path)?;
            parse_literal_str(obj.req("kind")?, "bun-test", &obj.field_path("kind"))?;
            obj.finish()?;
            Ok(FinalAdapterSummary::BunTest)
        }
        Some("bun-test-designated") if allow_bun_designated => {
            let mut obj = StrictObj::new(value, path)?;
            parse_literal_str(
                obj.req("kind")?,
                "bun-test-designated",
                &obj.field_path("kind"),
            )?;
            obj.finish()?;
            Ok(FinalAdapterSummary::BunTestDesignated)
        }
        Some("cargo-test") if allow_v6_adapters => {
            let mut obj = StrictObj::new(value, path)?;
            parse_literal_str(obj.req("kind")?, "cargo-test", &obj.field_path("kind"))?;
            obj.finish()?;
            Ok(FinalAdapterSummary::CargoTest)
        }
        Some("vitest") if allow_v6_adapters => {
            let mut obj = StrictObj::new(value, path)?;
            parse_literal_str(obj.req("kind")?, "vitest", &obj.field_path("kind"))?;
            obj.finish()?;
            Ok(FinalAdapterSummary::Vitest)
        }
        Some("testforge-command") => {
            let mut obj = StrictObj::new(value, path)?;
            parse_literal_str(
                obj.req("kind")?,
                "testforge-command",
                &obj.field_path("kind"),
            )?;
            let protocol_version = parse_literal_str(
                obj.req("protocolVersion")?,
                "1.0.0",
                &obj.field_path("protocolVersion"),
            )?;
            obj.finish()?;
            Ok(FinalAdapterSummary::TestforgeCommand { protocol_version })
        }
        _ => Err(format!("{path}.kind: Invalid adapter summary kind")),
    }
}

fn parse_manifest_isolation_v1(
    value: &Value,
    path: &str,
) -> Result<ManifestIsolationTrustedLocal, String> {
    let mut obj = StrictObj::new(value, path)?;
    let kind = parse_literal_str(obj.req("kind")?, "trusted-local", &obj.field_path("kind"))?;
    let level = parse_literal_str(obj.req("level")?, "UNSANDBOXED", &obj.field_path("level"))?;
    let acknowledged_unsafe_execution = parse_literal_bool(
        obj.req("acknowledgedUnsafeExecution")?,
        true,
        &obj.field_path("acknowledgedUnsafeExecution"),
    )?;
    obj.finish()?;
    Ok(ManifestIsolationTrustedLocal {
        kind,
        level,
        acknowledged_unsafe_execution,
    })
}

fn parse_manifest_isolation_v2_or_v4(
    value: &Value,
    allow_windows_native: bool,
    path: &str,
) -> Result<ManifestIsolation, String> {
    let kind = value
        .as_object()
        .and_then(|m| m.get("kind"))
        .and_then(Value::as_str);
    match kind {
        Some("trusted-local") => Ok(ManifestIsolation::TrustedLocal(
            parse_manifest_isolation_v1(value, path)?,
        )),
        Some("container") => {
            let mut obj = StrictObj::new(value, path)?;
            let kind = parse_literal_str(obj.req("kind")?, "container", &obj.field_path("kind"))?;
            let level =
                parse_literal_str(obj.req("level")?, "CONTAINER", &obj.field_path("level"))?;
            let runtime_command = parse_array(
                obj.req("runtimeCommand")?,
                Some(1),
                Some(16),
                &obj.field_path("runtimeCommand"),
                |v, p| parse_string_bounds(v, Some(1), Some(4_096), p),
            )?;
            obj.finish()?;
            Ok(ManifestIsolation::Container(ManifestIsolationContainer {
                kind,
                level,
                runtime_command,
            }))
        }
        Some("windows-native") if allow_windows_native => {
            let mut obj = StrictObj::new(value, path)?;
            let kind =
                parse_literal_str(obj.req("kind")?, "windows-native", &obj.field_path("kind"))?;
            let level = parse_literal_str(
                obj.req("level")?,
                "WINDOWS_NATIVE_UNSANDBOXED",
                &obj.field_path("level"),
            )?;
            let acknowledged_unsafe_execution = parse_literal_bool(
                obj.req("acknowledgedUnsafeExecution")?,
                true,
                &obj.field_path("acknowledgedUnsafeExecution"),
            )?;
            obj.finish()?;
            Ok(ManifestIsolation::WindowsNative(
                ManifestIsolationWindowsNative {
                    kind,
                    level,
                    acknowledged_unsafe_execution,
                },
            ))
        }
        _ => Err(format!("{path}.kind: Invalid manifest isolation kind")),
    }
}

// ---- Pure schema validators ----

pub fn validate_evidence_manifest_v1_schema(value: &Value) -> Result<EvidenceManifest, String> {
    validate_evidence_manifest_v1_at(value, "evidenceManifest")
}

pub(crate) fn validate_evidence_manifest_v1_at(
    value: &Value,
    path: &str,
) -> Result<EvidenceManifest, String> {
    let mut obj = StrictObj::new(value, path)?;
    let schema_version = parse_literal_str(
        obj.req("schemaVersion")?,
        SCHEMA_VERSION,
        &obj.field_path("schemaVersion"),
    )?;
    let repository_digest = parse_repository_digest_or_invalid(
        obj.req("repositoryDigest")?,
        &obj.field_path("repositoryDigest"),
    )?;
    let evidence_context = parse_evidence_context_v1(
        obj.req("evidenceContext")?,
        &obj.field_path("evidenceContext"),
    )?;
    let policy = parse_manifest_policy(obj.req("policy")?, &obj.field_path("policy"))?;
    let worlds = parse_array(
        obj.req("worlds")?,
        None,
        None,
        &obj.field_path("worlds"),
        parse_evidence_world,
    )?;
    let candidates = parse_array(
        obj.req("candidates")?,
        None,
        None,
        &obj.field_path("candidates"),
        parse_candidate_assessment,
    )?;
    let observations = parse_array(
        obj.req("observations")?,
        None,
        None,
        &obj.field_path("observations"),
        parse_evidence_observation,
    )?;
    let decision = parse_manifest_decision(obj.req("decision")?, &obj.field_path("decision"))?;
    let decision_digest = parse_sha256_digest(
        obj.req("decisionDigest")?,
        &obj.field_path("decisionDigest"),
    )?;
    let artifact_digest = parse_sha256_digest(
        obj.req("artifactDigest")?,
        &obj.field_path("artifactDigest"),
    )?;
    let adapter = parse_final_adapter_summary(
        obj.req("adapter")?,
        false,
        false,
        false,
        &obj.field_path("adapter"),
    )?;
    let isolation =
        parse_manifest_isolation_v1(obj.req("isolation")?, &obj.field_path("isolation"))?;
    let limitations = parse_array(
        obj.req("limitations")?,
        None,
        None,
        &obj.field_path("limitations"),
        |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
    )?;
    obj.finish()?;
    Ok(EvidenceManifest {
        schema_version,
        repository_digest,
        evidence_context,
        policy,
        worlds,
        candidates,
        observations,
        decision,
        decision_digest,
        artifact_digest,
        adapter,
        isolation,
        limitations,
    })
}

pub fn validate_evidence_manifest_v2_schema(value: &Value) -> Result<EvidenceManifestV2, String> {
    let mut obj = StrictObj::new(value, "evidenceManifestV2")?;
    let schema_version = parse_literal_str(
        obj.req("schemaVersion")?,
        VERIFICATION_SCHEMA_VERSION_V2,
        "schemaVersion",
    )?;
    let repository_digest =
        parse_repository_digest_or_invalid(obj.req("repositoryDigest")?, "repositoryDigest")?;
    let evidence_context =
        parse_evidence_context_v2(obj.req("evidenceContext")?, "evidenceContext")?;
    let policy = parse_manifest_policy(obj.req("policy")?, "policy")?;
    let worlds = parse_array(
        obj.req("worlds")?,
        None,
        None,
        "worlds",
        parse_evidence_world,
    )?;
    let candidates = parse_array(
        obj.req("candidates")?,
        None,
        None,
        "candidates",
        parse_candidate_assessment,
    )?;
    let observations = parse_array(
        obj.req("observations")?,
        None,
        None,
        "observations",
        parse_evidence_observation,
    )?;
    let decision = parse_manifest_decision(obj.req("decision")?, "decision")?;
    let decision_digest = parse_sha256_digest(obj.req("decisionDigest")?, "decisionDigest")?;
    let artifact_digest = parse_sha256_digest(obj.req("artifactDigest")?, "artifactDigest")?;
    let adapter = parse_final_adapter_summary(obj.req("adapter")?, false, false, false, "adapter")?;
    let isolation = parse_manifest_isolation_v2_or_v4(obj.req("isolation")?, false, "isolation")?;
    let limitations = parse_array(
        obj.req("limitations")?,
        None,
        None,
        "limitations",
        |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
    )?;
    obj.finish()?;
    Ok(EvidenceManifestV2 {
        schema_version,
        repository_digest,
        evidence_context,
        policy,
        worlds,
        candidates,
        observations,
        decision,
        decision_digest,
        artifact_digest,
        adapter,
        isolation,
        limitations,
    })
}

pub fn validate_evidence_manifest_v3_schema(value: &Value) -> Result<EvidenceManifestV3, String> {
    let mut obj = StrictObj::new(value, "evidenceManifestV3")?;
    let schema_version = parse_literal_str(
        obj.req("schemaVersion")?,
        VERIFICATION_SCHEMA_VERSION_V3,
        "schemaVersion",
    )?;
    let repository_digest =
        parse_repository_digest_or_invalid(obj.req("repositoryDigest")?, "repositoryDigest")?;
    let evidence_context =
        parse_evidence_context_v2(obj.req("evidenceContext")?, "evidenceContext")?;
    let policy = parse_manifest_policy(obj.req("policy")?, "policy")?;
    let worlds = parse_array(
        obj.req("worlds")?,
        None,
        None,
        "worlds",
        parse_evidence_world,
    )?;
    let candidates = parse_array(
        obj.req("candidates")?,
        None,
        None,
        "candidates",
        parse_candidate_assessment,
    )?;
    let observations = parse_array(
        obj.req("observations")?,
        None,
        None,
        "observations",
        parse_evidence_observation,
    )?;
    let decision = parse_manifest_decision(obj.req("decision")?, "decision")?;
    let decision_digest = parse_sha256_digest(obj.req("decisionDigest")?, "decisionDigest")?;
    let artifact_digest = parse_sha256_digest(obj.req("artifactDigest")?, "artifactDigest")?;
    let adapter = parse_final_adapter_summary(obj.req("adapter")?, true, false, false, "adapter")?;
    let isolation = parse_manifest_isolation_v2_or_v4(obj.req("isolation")?, false, "isolation")?;
    let limitations = parse_array(
        obj.req("limitations")?,
        None,
        None,
        "limitations",
        |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
    )?;
    obj.finish()?;
    Ok(EvidenceManifestV3 {
        schema_version,
        repository_digest,
        evidence_context,
        policy,
        worlds,
        candidates,
        observations,
        decision,
        decision_digest,
        artifact_digest,
        adapter,
        isolation,
        limitations,
    })
}

pub fn validate_evidence_manifest_v4_schema(value: &Value) -> Result<EvidenceManifestV4, String> {
    let mut obj = StrictObj::new(value, "evidenceManifestV4")?;
    let schema_version = parse_literal_str(
        obj.req("schemaVersion")?,
        VERIFICATION_SCHEMA_VERSION_V4,
        "schemaVersion",
    )?;
    let repository_digest =
        parse_repository_digest_or_invalid(obj.req("repositoryDigest")?, "repositoryDigest")?;
    let evidence_context =
        parse_evidence_context_v4(obj.req("evidenceContext")?, "evidenceContext")?;
    let policy = parse_manifest_policy(obj.req("policy")?, "policy")?;
    let worlds = parse_array(
        obj.req("worlds")?,
        None,
        None,
        "worlds",
        parse_evidence_world,
    )?;
    let candidates = parse_array(
        obj.req("candidates")?,
        None,
        None,
        "candidates",
        parse_candidate_assessment,
    )?;
    let observations = parse_array(
        obj.req("observations")?,
        None,
        None,
        "observations",
        parse_evidence_observation,
    )?;
    let decision = parse_manifest_decision(obj.req("decision")?, "decision")?;
    let decision_digest = parse_sha256_digest(obj.req("decisionDigest")?, "decisionDigest")?;
    let artifact_digest = parse_sha256_digest(obj.req("artifactDigest")?, "artifactDigest")?;
    let adapter = parse_final_adapter_summary(obj.req("adapter")?, true, true, false, "adapter")?;
    let isolation = parse_manifest_isolation_v2_or_v4(obj.req("isolation")?, true, "isolation")?;
    let limitations = parse_array(
        obj.req("limitations")?,
        None,
        None,
        "limitations",
        |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
    )?;
    obj.finish()?;
    Ok(EvidenceManifestV4 {
        schema_version,
        repository_digest,
        evidence_context,
        policy,
        worlds,
        candidates,
        observations,
        decision,
        decision_digest,
        artifact_digest,
        adapter,
        isolation,
        limitations,
    })
}

pub fn validate_evidence_manifest_v5_schema(value: &Value) -> Result<EvidenceManifestV5, String> {
    let mut obj = StrictObj::new(value, "evidenceManifestV5")?;
    let schema_version = parse_literal_str(
        obj.req("schemaVersion")?,
        VERIFICATION_SCHEMA_VERSION_V5,
        "schemaVersion",
    )?;
    let repository_digest =
        parse_repository_digest_or_invalid(obj.req("repositoryDigest")?, "repositoryDigest")?;
    let evidence_context =
        parse_evidence_context_v5(obj.req("evidenceContext")?, "evidenceContext")?;
    let policy = parse_manifest_policy(obj.req("policy")?, "policy")?;
    let worlds = parse_array(
        obj.req("worlds")?,
        None,
        None,
        "worlds",
        parse_evidence_world,
    )?;
    let candidates = parse_array(
        obj.req("candidates")?,
        None,
        None,
        "candidates",
        parse_candidate_assessment,
    )?;
    let observations = parse_array(
        obj.req("observations")?,
        None,
        None,
        "observations",
        parse_evidence_observation,
    )?;
    let decision = parse_manifest_decision(obj.req("decision")?, "decision")?;
    let decision_digest = parse_sha256_digest(obj.req("decisionDigest")?, "decisionDigest")?;
    let artifact_digest = parse_sha256_digest(obj.req("artifactDigest")?, "artifactDigest")?;
    let adapter = parse_final_adapter_summary(obj.req("adapter")?, true, true, false, "adapter")?;
    let isolation = parse_manifest_isolation_v2_or_v4(obj.req("isolation")?, true, "isolation")?;
    let limitations = parse_array(
        obj.req("limitations")?,
        None,
        None,
        "limitations",
        |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
    )?;
    obj.finish()?;
    Ok(EvidenceManifestV5 {
        schema_version,
        repository_digest,
        evidence_context,
        policy,
        worlds,
        candidates,
        observations,
        decision,
        decision_digest,
        artifact_digest,
        adapter,
        isolation,
        limitations,
    })
}

pub fn validate_evidence_manifest_v6_schema(value: &Value) -> Result<EvidenceManifestV6, String> {
    let mut obj = StrictObj::new(value, "evidenceManifestV6")?;
    let schema_version = parse_literal_str(
        obj.req("schemaVersion")?,
        VERIFICATION_SCHEMA_VERSION_V6,
        "schemaVersion",
    )?;
    let repository_digest =
        parse_repository_digest_or_invalid(obj.req("repositoryDigest")?, "repositoryDigest")?;
    let evidence_context =
        parse_evidence_context_v5(obj.req("evidenceContext")?, "evidenceContext")?;
    let policy = parse_manifest_policy(obj.req("policy")?, "policy")?;
    let worlds = parse_array(
        obj.req("worlds")?,
        None,
        None,
        "worlds",
        parse_evidence_world,
    )?;
    let candidates = parse_array(
        obj.req("candidates")?,
        None,
        None,
        "candidates",
        parse_candidate_assessment,
    )?;
    let observations = parse_array(
        obj.req("observations")?,
        None,
        None,
        "observations",
        parse_evidence_observation,
    )?;
    let decision = parse_manifest_decision(obj.req("decision")?, "decision")?;
    let decision_digest = parse_sha256_digest(obj.req("decisionDigest")?, "decisionDigest")?;
    let artifact_digest = parse_sha256_digest(obj.req("artifactDigest")?, "artifactDigest")?;
    let adapter = parse_final_adapter_summary(obj.req("adapter")?, true, true, true, "adapter")?;
    let isolation = parse_manifest_isolation_v2_or_v4(obj.req("isolation")?, true, "isolation")?;
    let limitations = parse_array(
        obj.req("limitations")?,
        None,
        None,
        "limitations",
        |v, p| parse_string_bounds(v, Some(1), Some(2_048), p),
    )?;
    obj.finish()?;
    Ok(EvidenceManifestV6 {
        schema_version,
        repository_digest,
        evidence_context,
        policy,
        worlds,
        candidates,
        observations,
        decision,
        decision_digest,
        artifact_digest,
        adapter,
        isolation,
        limitations,
    })
}

// ---- Consistency helpers ----

fn manifest_summaries_are_consistent(
    decision_status: &str,
    repository_digest: &str,
    policy_version: &str,
    adapter: &FinalAdapterSummary,
    ctx_adapter: &EvidenceContextAdapter,
    isolation_level: &str,
    ctx_execution_isolation: &str,
) -> bool {
    let engine_error = decision_status == "ENGINE_ERROR";
    let invalid_evidence = repository_digest == "invalid" || policy_version == "invalid";
    if engine_error != invalid_evidence {
        return false;
    }
    if engine_error {
        return true;
    }
    if adapter.kind() != ctx_adapter.name || isolation_level != ctx_execution_isolation {
        return false;
    }
    let Some(cfg) = ctx_adapter.configuration.as_object() else {
        return false;
    };
    if cfg.get("kind").and_then(Value::as_str) != Some(adapter.kind()) {
        return false;
    }
    if let Some(proto) = adapter.protocol_version() {
        return proto == ctx_adapter.version
            && cfg.get("protocolVersion").and_then(Value::as_str) == Some(proto);
    }
    true
}

fn manifest_references_are_consistent(
    worlds: &[EvidenceWorld],
    context_worlds: &[EvidenceContextWorld],
    candidates: &[CandidateAssessment],
    observations: &[EvidenceObservation],
    selected_candidate_ids: &[String],
) -> bool {
    let world_ids: HashSet<&str> = worlds.iter().map(|w| w.id.as_str()).collect();
    let candidate_ids: HashSet<&str> = candidates.iter().map(|c| c.id.as_str()).collect();
    let run_ids: HashSet<&str> = observations.iter().map(|o| o.run_id.as_str()).collect();
    let context_world_ids: HashSet<&str> = context_worlds.iter().map(|w| w.id.as_str()).collect();

    if world_ids.len() != worlds.len()
        || candidate_ids.len() != candidates.len()
        || run_ids.len() != observations.len()
        || context_world_ids.len() != context_worlds.len()
        || context_world_ids.len() != world_ids.len()
        || context_world_ids.iter().any(|id| !world_ids.contains(id))
        || selected_candidate_ids
            .iter()
            .any(|id| !candidate_ids.contains(id.as_str()))
    {
        return false;
    }
    if observations.iter().any(|obs| {
        !world_ids.contains(obs.world_id.as_str())
            || obs.candidate_tests_discovered > obs.tests_discovered
            || obs
                .candidate_id
                .as_deref()
                .is_some_and(|cid| !candidate_ids.contains(cid))
    }) {
        return false;
    }
    if candidates.iter().any(|cand| {
        cand.killed_target_ids
            .iter()
            .any(|id| !world_ids.contains(id.as_str()))
            || cand.gates.iter().any(|gate| {
                gate.evidence_run_ids
                    .iter()
                    .any(|id| !run_ids.contains(id.as_str()))
            })
    }) {
        return false;
    }
    true
}

fn execution_backend_is_consistent(
    execution: &EvidenceContextExecutionV2,
    isolation: &ManifestIsolation,
) -> bool {
    if execution.backend.kind() != isolation.kind()
        || execution.backend.level() != isolation.level()
    {
        return false;
    }
    if let ExecutionBackendRecord::Container { controls, .. } = &execution.backend {
        let mut names: Vec<&str> = controls
            .environment
            .iter()
            .map(|v| v.name.as_str())
            .collect();
        let unique: HashSet<&str> = names.iter().copied().collect();
        if unique.len() != names.len() {
            return false;
        }
        names.sort_by(|a, b| compare_utf16(a, b));
        let allowlist: Vec<&str> = execution
            .environment_allowlist
            .iter()
            .map(String::as_str)
            .collect();
        return names == allowlist;
    }
    true
}

pub(crate) fn assert_manifest_v1_consistent(m: &EvidenceManifest) -> Result<(), ContractError> {
    if !manifest_summaries_are_consistent(
        &m.decision.status,
        &m.repository_digest,
        &m.policy.policy_version,
        &m.adapter,
        &m.evidence_context.adapter,
        &m.isolation.level,
        &m.evidence_context.execution.isolation,
    ) || !manifest_references_are_consistent(
        &m.worlds,
        &m.evidence_context.worlds,
        &m.candidates,
        &m.observations,
        &m.decision.selected_candidate_ids,
    ) {
        return Err(ContractError::code_only("EVIDENCE_MANIFEST_INCONSISTENT"));
    }
    Ok(())
}

pub fn parse_evidence_manifest(value: &Value) -> Result<EvidenceManifest, ContractError> {
    let m = validate_evidence_manifest_v1_schema(value)
        .map_err(|err| ContractError::with_detail("EVIDENCE_MANIFEST_INVALID", err))?;
    assert_manifest_v1_consistent(&m)?;
    Ok(m)
}

pub fn parse_evidence_manifest_v2(value: &Value) -> Result<EvidenceManifestV2, ContractError> {
    let m = validate_evidence_manifest_v2_schema(value)
        .map_err(|err| ContractError::with_detail("EVIDENCE_MANIFEST_INVALID", err))?;
    if !manifest_summaries_are_consistent(
        &m.decision.status,
        &m.repository_digest,
        &m.policy.policy_version,
        &m.adapter,
        &m.evidence_context.adapter,
        m.isolation.level(),
        &m.evidence_context.execution.isolation,
    ) || !manifest_references_are_consistent(
        &m.worlds,
        &m.evidence_context.worlds,
        &m.candidates,
        &m.observations,
        &m.decision.selected_candidate_ids,
    ) || !execution_backend_is_consistent(&m.evidence_context.execution, &m.isolation)
    {
        return Err(ContractError::code_only("EVIDENCE_MANIFEST_INCONSISTENT"));
    }
    Ok(m)
}

pub fn parse_evidence_manifest_v3(value: &Value) -> Result<EvidenceManifestV3, ContractError> {
    let m = validate_evidence_manifest_v3_schema(value)
        .map_err(|err| ContractError::with_detail("EVIDENCE_MANIFEST_INVALID", err))?;
    if !manifest_summaries_are_consistent(
        &m.decision.status,
        &m.repository_digest,
        &m.policy.policy_version,
        &m.adapter,
        &m.evidence_context.adapter,
        m.isolation.level(),
        &m.evidence_context.execution.isolation,
    ) || !manifest_references_are_consistent(
        &m.worlds,
        &m.evidence_context.worlds,
        &m.candidates,
        &m.observations,
        &m.decision.selected_candidate_ids,
    ) || !execution_backend_is_consistent(&m.evidence_context.execution, &m.isolation)
    {
        return Err(ContractError::code_only("EVIDENCE_MANIFEST_INCONSISTENT"));
    }
    Ok(m)
}

pub fn parse_evidence_manifest_v4(value: &Value) -> Result<EvidenceManifestV4, ContractError> {
    let m = validate_evidence_manifest_v4_schema(value)
        .map_err(|err| ContractError::with_detail("EVIDENCE_MANIFEST_INVALID", err))?;
    if !manifest_summaries_are_consistent(
        &m.decision.status,
        &m.repository_digest,
        &m.policy.policy_version,
        &m.adapter,
        &m.evidence_context.adapter,
        m.isolation.level(),
        &m.evidence_context.execution.isolation,
    ) || !manifest_references_are_consistent(
        &m.worlds,
        &m.evidence_context.worlds,
        &m.candidates,
        &m.observations,
        &m.decision.selected_candidate_ids,
    ) || !execution_backend_is_consistent(&m.evidence_context.execution, &m.isolation)
        || !strictly_sorted_utf16(&m.evidence_context.repository.omitted_links)
    {
        return Err(ContractError::code_only("EVIDENCE_MANIFEST_INCONSISTENT"));
    }
    Ok(m)
}

pub fn parse_evidence_manifest_v5(value: &Value) -> Result<EvidenceManifestV5, ContractError> {
    let m = validate_evidence_manifest_v5_schema(value)
        .map_err(|err| ContractError::with_detail("EVIDENCE_MANIFEST_INVALID", err))?;
    let repo = &m.evidence_context.repository;
    let edges: Vec<String> = repo
        .unbounded_closure_edges
        .iter()
        .map(|e| format!("{}\0{}", e.file, e.reason))
        .collect();
    if !manifest_summaries_are_consistent(
        &m.decision.status,
        &m.repository_digest,
        &m.policy.policy_version,
        &m.adapter,
        &m.evidence_context.adapter,
        m.isolation.level(),
        &m.evidence_context.execution.isolation,
    ) || !manifest_references_are_consistent(
        &m.worlds,
        &m.evidence_context.worlds,
        &m.candidates,
        &m.observations,
        &m.decision.selected_candidate_ids,
    ) || !execution_backend_is_consistent(&m.evidence_context.execution, &m.isolation)
        || !strictly_sorted_utf16(&repo.omitted_links)
        || !strictly_sorted_utf16(&repo.include)
        || !strictly_sorted_utf16(&edges)
        || (repo.snapshot != "test-closure"
            && (!repo.include.is_empty() || !repo.unbounded_closure_edges.is_empty()))
    {
        return Err(ContractError::code_only("EVIDENCE_MANIFEST_INCONSISTENT"));
    }
    Ok(m)
}

pub fn parse_evidence_manifest_v6(value: &Value) -> Result<EvidenceManifestV6, ContractError> {
    let m = validate_evidence_manifest_v6_schema(value)
        .map_err(|err| ContractError::with_detail("EVIDENCE_MANIFEST_INVALID", err))?;
    let repo = &m.evidence_context.repository;
    let edges: Vec<String> = repo
        .unbounded_closure_edges
        .iter()
        .map(|e| format!("{}\0{}", e.file, e.reason))
        .collect();
    if !manifest_summaries_are_consistent(
        &m.decision.status,
        &m.repository_digest,
        &m.policy.policy_version,
        &m.adapter,
        &m.evidence_context.adapter,
        m.isolation.level(),
        &m.evidence_context.execution.isolation,
    ) || !manifest_references_are_consistent(
        &m.worlds,
        &m.evidence_context.worlds,
        &m.candidates,
        &m.observations,
        &m.decision.selected_candidate_ids,
    ) || !execution_backend_is_consistent(&m.evidence_context.execution, &m.isolation)
        || !strictly_sorted_utf16(&repo.omitted_links)
        || !strictly_sorted_utf16(&repo.include)
        || !strictly_sorted_utf16(&edges)
        || (repo.snapshot != "test-closure"
            && (!repo.include.is_empty() || !repo.unbounded_closure_edges.is_empty()))
    {
        return Err(ContractError::code_only("EVIDENCE_MANIFEST_INCONSISTENT"));
    }
    Ok(m)
}

pub fn parse_versioned_evidence_manifest(
    value: &Value,
) -> Result<VersionedEvidenceManifest, ContractError> {
    match value
        .as_object()
        .and_then(|m| m.get("schemaVersion"))
        .and_then(Value::as_str)
    {
        Some(VERIFICATION_SCHEMA_VERSION_V6) => Ok(VersionedEvidenceManifest::V6(
            parse_evidence_manifest_v6(value)?,
        )),
        Some(VERIFICATION_SCHEMA_VERSION_V5) => Ok(VersionedEvidenceManifest::V5(
            parse_evidence_manifest_v5(value)?,
        )),
        Some(VERIFICATION_SCHEMA_VERSION_V4) => Ok(VersionedEvidenceManifest::V4(
            parse_evidence_manifest_v4(value)?,
        )),
        Some(VERIFICATION_SCHEMA_VERSION_V3) => Ok(VersionedEvidenceManifest::V3(
            parse_evidence_manifest_v3(value)?,
        )),
        Some(VERIFICATION_SCHEMA_VERSION_V2) => Ok(VersionedEvidenceManifest::V2(
            parse_evidence_manifest_v2(value)?,
        )),
        _ => Ok(VersionedEvidenceManifest::V1(parse_evidence_manifest(
            value,
        )?)),
    }
}

// ---- ReplayResult ----

pub fn validate_replay_result_schema(value: &Value) -> Result<ReplayResult, String> {
    let mut obj = StrictObj::new(value, "replayResult")?;
    let valid = parse_bool(obj.req("valid")?, "valid")?;
    let schema_valid = parse_bool(obj.req("schemaValid")?, "schemaValid")?;
    let decision_digest_valid = parse_bool(obj.req("decisionDigestValid")?, "decisionDigestValid")?;
    let artifact_digest_valid = parse_bool(obj.req("artifactDigestValid")?, "artifactDigestValid")?;
    let decision_semantics_valid =
        parse_bool(obj.req("decisionSemanticsValid")?, "decisionSemanticsValid")?;
    obj.finish()?;
    Ok(ReplayResult {
        valid,
        schema_valid,
        decision_digest_valid,
        artifact_digest_valid,
        decision_semantics_valid,
    })
}

pub fn parse_replay_result(value: &Value) -> Result<ReplayResult, ContractError> {
    let res = validate_replay_result_schema(value)
        .map_err(|err| ContractError::with_detail("REPLAY_RESULT_INVALID", err))?;
    if res.valid
        != (res.schema_valid
            && res.decision_digest_valid
            && res.artifact_digest_valid
            && res.decision_semantics_valid)
    {
        return Err(ContractError::code_only("REPLAY_RESULT_INCONSISTENT"));
    }
    Ok(res)
}
