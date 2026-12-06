//! Parsers and validators for VerificationRequest (v1..v5) and WitnessImportRequest (v1..v2).

#![forbid(unsafe_code)]

use crate::error::ContractError;
use crate::types::*;
use crate::validate::*;
use serde_json::Value;
use std::collections::HashSet;

// ---- Shared schema validators ----

pub(crate) fn parse_file_overlay(value: &Value, path: &str) -> Result<FileOverlay, String> {
    let mut obj = StrictObj::new(value, path)?;
    let file_path = parse_string_bounds(
        obj.req("path")?,
        Some(1),
        Some(512),
        &obj.field_path("path"),
    )?;
    let content = parse_string_bounds(
        obj.req("content")?,
        None,
        Some(1_048_576),
        &obj.field_path("content"),
    )?;
    obj.finish()?;
    Ok(FileOverlay {
        path: file_path,
        content,
    })
}

pub(crate) fn parse_world(value: &Value, path: &str) -> Result<World, String> {
    let mut obj = StrictObj::new(value, path)?;
    let id = parse_identifier(obj.req("id")?, &obj.field_path("id"))?;
    let kind = WorldKind::parse_value(obj.req("kind")?, &obj.field_path("kind"))?;
    let required = parse_bool(obj.req("required")?, &obj.field_path("required"))?;
    let weight = parse_int_range(obj.req("weight")?, 0, 1_000_000, &obj.field_path("weight"))?;
    let provenance = parse_string_bounds(
        obj.req("provenance")?,
        Some(1),
        Some(1_024),
        &obj.field_path("provenance"),
    )?;
    let files = parse_array(
        obj.req("files")?,
        None,
        Some(1_000),
        &obj.field_path("files"),
        parse_file_overlay,
    )?;
    obj.finish()?;
    Ok(World {
        id,
        kind,
        required,
        weight,
        provenance,
        files,
    })
}

pub(crate) fn parse_candidate(value: &Value, path: &str) -> Result<Candidate, String> {
    let mut obj = StrictObj::new(value, path)?;
    let id = parse_identifier(obj.req("id")?, &obj.field_path("id"))?;
    let files = parse_array(
        obj.req("files")?,
        Some(1),
        Some(100),
        &obj.field_path("files"),
        parse_file_overlay,
    )?;
    obj.finish()?;
    Ok(Candidate { id, files })
}

pub(crate) fn parse_designated_test(value: &Value, path: &str) -> Result<DesignatedTest, String> {
    let mut obj = StrictObj::new(value, path)?;
    let file = parse_string_bounds(
        obj.req("file")?,
        Some(1),
        Some(512),
        &obj.field_path("file"),
    )?;
    let test_path = parse_array(
        obj.req("path")?,
        Some(1),
        Some(32),
        &obj.field_path("path"),
        |v, p| parse_string_bounds(v, Some(1), Some(1_024), p),
    )?;
    obj.finish()?;
    Ok(DesignatedTest {
        file,
        path: test_path,
    })
}

pub(crate) fn parse_designated_candidate(
    value: &Value,
    path: &str,
) -> Result<DesignatedCandidate, String> {
    let mut obj = StrictObj::new(value, path)?;
    let id = parse_identifier(obj.req("id")?, &obj.field_path("id"))?;
    let test = parse_designated_test(obj.req("test")?, &obj.field_path("test"))?;
    let expected_failure = match obj.req_nullable("expectedFailure")? {
        Some(v) => Some(parse_string_bounds(
            v,
            Some(1),
            Some(1_024),
            &obj.field_path("expectedFailure"),
        )?),
        None => None,
    };
    obj.finish()?;
    Ok(DesignatedCandidate {
        id,
        test,
        expected_failure,
    })
}

pub(crate) fn parse_candidate_v4(value: &Value, path: &str) -> Result<CandidateV4, String> {
    if let Ok(c) = parse_candidate(value, path) {
        return Ok(CandidateV4::Files(c));
    }
    if let Ok(c) = parse_designated_candidate(value, path) {
        return Ok(CandidateV4::Designated(c));
    }
    Err(format!(
        "{path}: Invalid union: expected candidate with files or designated test"
    ))
}

pub(crate) fn parse_node_test_adapter(
    value: &Value,
    path: &str,
) -> Result<NodeTestAdapter, String> {
    let mut obj = StrictObj::new(value, path)?;
    let kind = parse_literal_str(obj.req("kind")?, "node-test", &obj.field_path("kind"))?;
    let executable = parse_string_bounds(
        obj.req("executable")?,
        Some(1),
        None,
        &obj.field_path("executable"),
    )?;
    let base_test_files = parse_array(
        obj.req("baseTestFiles")?,
        Some(1),
        Some(1_000),
        &obj.field_path("baseTestFiles"),
        |v, p| parse_string_bounds(v, Some(1), None, p),
    )?;
    let extra_arguments = match obj.opt("extraArguments")? {
        None => None,
        Some(v) => Some(parse_array(
            v,
            None,
            Some(0),
            &obj.field_path("extraArguments"),
            |item, p| parse_string_bounds(item, None, None, p),
        )?),
    };
    obj.finish()?;
    Ok(NodeTestAdapter {
        kind,
        executable,
        base_test_files,
        extra_arguments,
    })
}

pub(crate) fn parse_bun_test_adapter(value: &Value, path: &str) -> Result<BunTestAdapter, String> {
    let mut obj = StrictObj::new(value, path)?;
    let kind = parse_literal_str(obj.req("kind")?, "bun-test", &obj.field_path("kind"))?;
    let executable = parse_string_bounds(
        obj.req("executable")?,
        Some(1),
        None,
        &obj.field_path("executable"),
    )?;
    let base_test_files = parse_array(
        obj.req("baseTestFiles")?,
        Some(1),
        Some(1_000),
        &obj.field_path("baseTestFiles"),
        |v, p| parse_string_bounds(v, Some(1), None, p),
    )?;
    obj.finish()?;
    Ok(BunTestAdapter {
        kind,
        executable,
        base_test_files,
    })
}

pub(crate) fn parse_structured_command_adapter(
    value: &Value,
    path: &str,
) -> Result<StructuredCommandAdapter, String> {
    let mut obj = StrictObj::new(value, path)?;
    let kind = parse_literal_str(
        obj.req("kind")?,
        "testforge-command",
        &obj.field_path("kind"),
    )?;
    let executable = parse_string_bounds(
        obj.req("executable")?,
        Some(1),
        None,
        &obj.field_path("executable"),
    )?;
    let arguments = parse_array(
        obj.req("arguments")?,
        None,
        Some(100),
        &obj.field_path("arguments"),
        |v, p| parse_string_bounds(v, None, None, p),
    )?;
    let protocol_version = parse_literal_str(
        obj.req("protocolVersion")?,
        "1.0.0",
        &obj.field_path("protocolVersion"),
    )?;
    obj.finish()?;
    Ok(StructuredCommandAdapter {
        kind,
        executable,
        arguments,
        protocol_version,
    })
}

pub(crate) fn parse_bun_designated_adapter(
    value: &Value,
    path: &str,
) -> Result<BunDesignatedTestAdapter, String> {
    let mut obj = StrictObj::new(value, path)?;
    let kind = parse_literal_str(
        obj.req("kind")?,
        "bun-test-designated",
        &obj.field_path("kind"),
    )?;
    let executable = parse_string_bounds(
        obj.req("executable")?,
        Some(1),
        None,
        &obj.field_path("executable"),
    )?;
    let test_timeout_ms = match obj.req_nullable("testTimeoutMs")? {
        Some(v) => Some(parse_int_range(
            v,
            1,
            3_600_000,
            &obj.field_path("testTimeoutMs"),
        )?),
        None => None,
    };
    obj.finish()?;
    Ok(BunDesignatedTestAdapter {
        kind,
        executable,
        test_timeout_ms,
    })
}

pub(crate) fn parse_bun_designated_adapter_v5(
    value: &Value,
    path: &str,
) -> Result<BunDesignatedTestAdapterV5, String> {
    let mut obj = StrictObj::new(value, path)?;
    let kind = parse_literal_str(
        obj.req("kind")?,
        "bun-test-designated",
        &obj.field_path("kind"),
    )?;
    let executable = parse_string_bounds(
        obj.req("executable")?,
        Some(1),
        None,
        &obj.field_path("executable"),
    )?;
    let test_timeout_ms = match obj.req_nullable("testTimeoutMs")? {
        Some(v) => Some(parse_int_range(
            v,
            1,
            3_600_000,
            &obj.field_path("testTimeoutMs"),
        )?),
        None => None,
    };
    let working_directory = parse_enum_str(
        obj.req("workingDirectory")?,
        &["repository-root", "test-package"],
        &obj.field_path("workingDirectory"),
    )?;
    let isolate = parse_bool(obj.req("isolate")?, &obj.field_path("isolate"))?;
    let trusted_matchers = parse_array(
        obj.req("trustedMatchers")?,
        None,
        Some(100),
        &obj.field_path("trustedMatchers"),
        |item, p| {
            let mut m = StrictObj::new(item, p)?;
            let src_path =
                parse_string_bounds(m.req("path")?, Some(1), Some(512), &m.field_path("path"))?;
            let matchers = parse_array(
                m.req("matchers")?,
                Some(1),
                Some(256),
                &m.field_path("matchers"),
                |mv, mp| {
                    let s = parse_string_bounds(mv, Some(1), Some(128), mp)?;
                    if !is_valid_trusted_matcher_name(&s) {
                        return Err(format!("{mp}: Invalid matcher name"));
                    }
                    Ok(s)
                },
            )?;
            m.finish()?;
            Ok(TrustedMatcherSource {
                path: src_path,
                matchers,
            })
        },
    )?;
    obj.finish()?;
    Ok(BunDesignatedTestAdapterV5 {
        kind,
        executable,
        test_timeout_ms,
        working_directory,
        isolate,
        trusted_matchers,
    })
}

pub(crate) fn parse_adapter_v1(value: &Value, path: &str) -> Result<Adapter, String> {
    let kind = value
        .as_object()
        .and_then(|m| m.get("kind"))
        .and_then(Value::as_str);
    match kind {
        Some("node-test") => Ok(Adapter::NodeTest(parse_node_test_adapter(value, path)?)),
        Some("testforge-command") => Ok(Adapter::StructuredCommand(
            parse_structured_command_adapter(value, path)?,
        )),
        _ => Err(format!("{path}.kind: Invalid adapter kind")),
    }
}

pub(crate) fn parse_adapter_v3(value: &Value, path: &str) -> Result<AdapterV3, String> {
    let kind = value
        .as_object()
        .and_then(|m| m.get("kind"))
        .and_then(Value::as_str);
    match kind {
        Some("node-test") => Ok(AdapterV3::NodeTest(parse_node_test_adapter(value, path)?)),
        Some("testforge-command") => Ok(AdapterV3::StructuredCommand(
            parse_structured_command_adapter(value, path)?,
        )),
        Some("bun-test") => Ok(AdapterV3::BunTest(parse_bun_test_adapter(value, path)?)),
        _ => Err(format!("{path}.kind: Invalid adapter kind")),
    }
}

pub(crate) fn parse_adapter_v4(value: &Value, path: &str) -> Result<AdapterV4, String> {
    let kind = value
        .as_object()
        .and_then(|m| m.get("kind"))
        .and_then(Value::as_str);
    match kind {
        Some("node-test") => Ok(AdapterV4::NodeTest(parse_node_test_adapter(value, path)?)),
        Some("testforge-command") => Ok(AdapterV4::StructuredCommand(
            parse_structured_command_adapter(value, path)?,
        )),
        Some("bun-test") => Ok(AdapterV4::BunTest(parse_bun_test_adapter(value, path)?)),
        Some("bun-test-designated") => Ok(AdapterV4::BunDesignated(parse_bun_designated_adapter(
            value, path,
        )?)),
        _ => Err(format!("{path}.kind: Invalid adapter kind")),
    }
}

pub(crate) fn parse_adapter_v5(value: &Value, path: &str) -> Result<AdapterV5, String> {
    let kind = value
        .as_object()
        .and_then(|m| m.get("kind"))
        .and_then(Value::as_str);
    match kind {
        Some("node-test") => Ok(AdapterV5::NodeTest(parse_node_test_adapter(value, path)?)),
        Some("testforge-command") => Ok(AdapterV5::StructuredCommand(
            parse_structured_command_adapter(value, path)?,
        )),
        Some("bun-test") => Ok(AdapterV5::BunTest(parse_bun_test_adapter(value, path)?)),
        Some("bun-test-designated") => Ok(AdapterV5::BunDesignated(
            parse_bun_designated_adapter_v5(value, path)?,
        )),
        _ => Err(format!("{path}.kind: Invalid adapter kind")),
    }
}

pub(crate) fn parse_cargo_test_adapter(
    value: &Value,
    path: &str,
) -> Result<CargoTestAdapter, String> {
    let mut obj = StrictObj::new(value, path)?;
    let kind = parse_literal_str(obj.req("kind")?, "cargo-test", &obj.field_path("kind"))?;
    let executable = parse_string_bounds(
        obj.req("executable")?,
        Some(1),
        None,
        &obj.field_path("executable"),
    )?;
    let base_tests = parse_array(
        obj.req("baseTests")?,
        Some(1),
        Some(1_000),
        &obj.field_path("baseTests"),
        |v, p| parse_string_bounds(v, Some(1), None, p),
    )?;
    let package = match obj.opt("package")? {
        Some(v) => Some(parse_string_bounds(
            v,
            Some(1),
            Some(128),
            &obj.field_path("package"),
        )?),
        None => None,
    };
    let test_target = match obj.opt("testTarget")? {
        Some(v) => Some(parse_string_bounds(
            v,
            Some(1),
            Some(128),
            &obj.field_path("testTarget"),
        )?),
        None => None,
    };
    let extra_args = match obj.opt("extraArgs")? {
        Some(v) => Some(parse_array(
            v,
            None,
            Some(32),
            &obj.field_path("extraArgs"),
            |item, p| parse_string_bounds(item, Some(1), Some(256), p),
        )?),
        None => None,
    };
    obj.finish()?;
    Ok(CargoTestAdapter {
        kind,
        executable,
        base_tests,
        package,
        test_target,
        extra_args,
    })
}

pub(crate) fn parse_vitest_adapter(value: &Value, path: &str) -> Result<VitestAdapter, String> {
    let mut obj = StrictObj::new(value, path)?;
    let kind = parse_literal_str(obj.req("kind")?, "vitest", &obj.field_path("kind"))?;
    let executable = parse_string_bounds(
        obj.req("executable")?,
        Some(1),
        None,
        &obj.field_path("executable"),
    )?;
    let base_test_files = parse_array(
        obj.req("baseTestFiles")?,
        Some(1),
        Some(1_000),
        &obj.field_path("baseTestFiles"),
        |v, p| parse_string_bounds(v, Some(1), None, p),
    )?;
    let config = match obj.opt("config")? {
        Some(v) => Some(parse_string_bounds(
            v,
            Some(1),
            Some(512),
            &obj.field_path("config"),
        )?),
        None => None,
    };
    obj.finish()?;
    Ok(VitestAdapter {
        kind,
        executable,
        base_test_files,
        config,
    })
}

pub(crate) fn parse_adapter_v6(value: &Value, path: &str) -> Result<AdapterV6, String> {
    let kind = value
        .as_object()
        .and_then(|m| m.get("kind"))
        .and_then(Value::as_str);
    match kind {
        Some("node-test") => Ok(AdapterV6::NodeTest(parse_node_test_adapter(value, path)?)),
        Some("testforge-command") => Ok(AdapterV6::StructuredCommand(
            parse_structured_command_adapter(value, path)?,
        )),
        Some("bun-test") => Ok(AdapterV6::BunTest(parse_bun_test_adapter(value, path)?)),
        Some("bun-test-designated") => Ok(AdapterV6::BunDesignated(
            parse_bun_designated_adapter_v5(value, path)?,
        )),
        Some("cargo-test") => Ok(AdapterV6::CargoTest(parse_cargo_test_adapter(value, path)?)),
        Some("vitest") => Ok(AdapterV6::Vitest(parse_vitest_adapter(value, path)?)),
        _ => Err(format!("{path}.kind: Invalid adapter kind")),
    }
}

pub(crate) fn parse_structured_command(
    value: &Value,
    path: &str,
) -> Result<StructuredCommand, String> {
    let mut obj = StrictObj::new(value, path)?;
    let executable = parse_string_bounds(
        obj.req("executable")?,
        Some(1),
        Some(512),
        &obj.field_path("executable"),
    )?;
    let arguments = parse_array(
        obj.req("arguments")?,
        None,
        Some(100),
        &obj.field_path("arguments"),
        |v, p| parse_string_bounds(v, None, Some(1_024), p),
    )?;
    obj.finish()?;
    Ok(StructuredCommand {
        executable,
        arguments,
    })
}

pub(crate) fn parse_trusted_local_isolation(
    value: &Value,
    path: &str,
) -> Result<TrustedLocalIsolation, String> {
    let mut obj = StrictObj::new(value, path)?;
    let kind = parse_literal_str(obj.req("kind")?, "trusted-local", &obj.field_path("kind"))?;
    let acknowledged_unsafe_execution = parse_bool(
        obj.req("acknowledgedUnsafeExecution")?,
        &obj.field_path("acknowledgedUnsafeExecution"),
    )?;
    let environment_allowlist = parse_array(
        obj.req("environmentAllowlist")?,
        None,
        Some(100),
        &obj.field_path("environmentAllowlist"),
        parse_env_var,
    )?;
    obj.finish()?;
    Ok(TrustedLocalIsolation {
        kind,
        acknowledged_unsafe_execution,
        environment_allowlist,
    })
}

pub(crate) fn parse_windows_native_isolation(
    value: &Value,
    path: &str,
) -> Result<WindowsNativeIsolation, String> {
    let mut obj = StrictObj::new(value, path)?;
    let kind = parse_literal_str(obj.req("kind")?, "windows-native", &obj.field_path("kind"))?;
    let acknowledged_unsafe_execution = parse_bool(
        obj.req("acknowledgedUnsafeExecution")?,
        &obj.field_path("acknowledgedUnsafeExecution"),
    )?;
    let environment_allowlist = parse_array(
        obj.req("environmentAllowlist")?,
        None,
        Some(100),
        &obj.field_path("environmentAllowlist"),
        parse_env_var,
    )?;
    obj.finish()?;
    Ok(WindowsNativeIsolation {
        kind,
        acknowledged_unsafe_execution,
        environment_allowlist,
    })
}

pub(crate) fn parse_container_env_var(
    value: &Value,
    path: &str,
) -> Result<ContainerEnvironmentVariable, String> {
    let mut obj = StrictObj::new(value, path)?;
    let name = parse_env_var(obj.req("name")?, &obj.field_path("name"))?;
    let val = parse_string_bounds(
        obj.req("value")?,
        None,
        Some(4_096),
        &obj.field_path("value"),
    )?;
    obj.finish()?;
    Ok(ContainerEnvironmentVariable { name, value: val })
}

pub(crate) fn parse_container_limits(value: &Value, path: &str) -> Result<ContainerLimits, String> {
    let mut obj = StrictObj::new(value, path)?;
    let memory_bytes = parse_int_range(
        obj.req("memoryBytes")?,
        67_108_864,
        68_719_476_736,
        &obj.field_path("memoryBytes"),
    )?;
    let cpu_millicores = parse_int_range(
        obj.req("cpuMillicores")?,
        100,
        256_000,
        &obj.field_path("cpuMillicores"),
    )?;
    let pids = parse_int_range(obj.req("pids")?, 16, 65_536, &obj.field_path("pids"))?;
    let temporary_directory_bytes = parse_int_range(
        obj.req("temporaryDirectoryBytes")?,
        1_048_576,
        17_179_869_184,
        &obj.field_path("temporaryDirectoryBytes"),
    )?;
    obj.finish()?;
    Ok(ContainerLimits {
        memory_bytes,
        cpu_millicores,
        pids,
        temporary_directory_bytes,
    })
}

pub(crate) fn parse_container_isolation(
    value: &Value,
    path: &str,
) -> Result<ContainerIsolation, String> {
    let mut obj = StrictObj::new(value, path)?;
    let kind = parse_literal_str(obj.req("kind")?, "container", &obj.field_path("kind"))?;
    let image = parse_container_image_reference(obj.req("image")?, &obj.field_path("image"))?;
    let environment = parse_array(
        obj.req("environment")?,
        None,
        Some(100),
        &obj.field_path("environment"),
        parse_container_env_var,
    )?;
    let limits = parse_container_limits(obj.req("limits")?, &obj.field_path("limits"))?;
    obj.finish()?;
    Ok(ContainerIsolation {
        kind,
        image,
        environment,
        limits,
    })
}

pub(crate) fn parse_isolation_v2(value: &Value, path: &str) -> Result<IsolationV2, String> {
    let kind = value
        .as_object()
        .and_then(|m| m.get("kind"))
        .and_then(Value::as_str);
    match kind {
        Some("trusted-local") => Ok(IsolationV2::TrustedLocal(parse_trusted_local_isolation(
            value, path,
        )?)),
        Some("container") => Ok(IsolationV2::Container(parse_container_isolation(
            value, path,
        )?)),
        _ => Err(format!("{path}.kind: Invalid isolation kind")),
    }
}

pub(crate) fn parse_isolation_v4(value: &Value, path: &str) -> Result<IsolationV4, String> {
    let kind = value
        .as_object()
        .and_then(|m| m.get("kind"))
        .and_then(Value::as_str);
    match kind {
        Some("trusted-local") => Ok(IsolationV4::TrustedLocal(parse_trusted_local_isolation(
            value, path,
        )?)),
        Some("container") => Ok(IsolationV4::Container(parse_container_isolation(
            value, path,
        )?)),
        Some("windows-native") => Ok(IsolationV4::WindowsNative(parse_windows_native_isolation(
            value, path,
        )?)),
        _ => Err(format!("{path}.kind: Invalid isolation kind")),
    }
}

pub(crate) fn parse_budgets(value: &Value, path: &str) -> Result<Budgets, String> {
    let mut obj = StrictObj::new(value, path)?;
    let maximum_candidates = parse_int_range(
        obj.req("maximumCandidates")?,
        1,
        1_000,
        &obj.field_path("maximumCandidates"),
    )?;
    let maximum_worlds = parse_int_range(
        obj.req("maximumWorlds")?,
        3,
        1_000,
        &obj.field_path("maximumWorlds"),
    )?;
    let maximum_executions = parse_int_range(
        obj.req("maximumExecutions")?,
        1,
        1_000_000,
        &obj.field_path("maximumExecutions"),
    )?;
    let maximum_repository_files = parse_int_range(
        obj.req("maximumRepositoryFiles")?,
        1,
        10_000_000,
        &obj.field_path("maximumRepositoryFiles"),
    )?;
    let maximum_repository_bytes = parse_int_range(
        obj.req("maximumRepositoryBytes")?,
        1,
        1_000_000_000_000,
        &obj.field_path("maximumRepositoryBytes"),
    )?;
    let maximum_world_overlay_bytes = parse_int_range(
        obj.req("maximumWorldOverlayBytes")?,
        1,
        1_000_000_000_000,
        &obj.field_path("maximumWorldOverlayBytes"),
    )?;
    let maximum_candidate_bytes = parse_int_range(
        obj.req("maximumCandidateBytes")?,
        1,
        100_000_000,
        &obj.field_path("maximumCandidateBytes"),
    )?;
    let maximum_total_candidate_bytes = parse_int_range(
        obj.req("maximumTotalCandidateBytes")?,
        1,
        100_000_000_000,
        &obj.field_path("maximumTotalCandidateBytes"),
    )?;
    let timeout_ms_per_execution = parse_int_range(
        obj.req("timeoutMsPerExecution")?,
        10,
        86_400_000,
        &obj.field_path("timeoutMsPerExecution"),
    )?;
    let maximum_output_bytes = parse_int_range(
        obj.req("maximumOutputBytes")?,
        128,
        100_000_000,
        &obj.field_path("maximumOutputBytes"),
    )?;
    obj.finish()?;
    Ok(Budgets {
        maximum_candidates,
        maximum_worlds,
        maximum_executions,
        maximum_repository_files,
        maximum_repository_bytes,
        maximum_world_overlay_bytes,
        maximum_candidate_bytes,
        maximum_total_candidate_bytes,
        timeout_ms_per_execution,
        maximum_output_bytes,
    })
}

pub(crate) fn parse_policy(value: &Value, path: &str) -> Result<Policy, String> {
    let mut obj = StrictObj::new(value, path)?;
    let policy_version = parse_literal_str(
        obj.req("policyVersion")?,
        POLICY_VERSION,
        &obj.field_path("policyVersion"),
    )?;
    let required_attempts = parse_int_range(
        obj.req("requiredAttempts")?,
        1,
        1_000,
        &obj.field_path("requiredAttempts"),
    )?;
    let minimum_target_weight_permille = parse_int_range(
        obj.req("minimumTargetWeightPermille")?,
        1,
        1_000,
        &obj.field_path("minimumTargetWeightPermille"),
    )?;
    let maximum_selected_candidates = parse_int_range(
        obj.req("maximumSelectedCandidates")?,
        1,
        1_000,
        &obj.field_path("maximumSelectedCandidates"),
    )?;
    let accepted_target_outcomes = parse_array(
        obj.req("acceptedTargetOutcomes")?,
        Some(1),
        Some(1),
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

pub(crate) fn parse_repository_v1(value: &Value, path: &str) -> Result<RepositoryV1, String> {
    let mut obj = StrictObj::new(value, path)?;
    let root = parse_string_bounds(obj.req("root")?, Some(1), None, &obj.field_path("root"))?;
    let exclude = parse_array(
        obj.req("exclude")?,
        None,
        Some(1_000),
        &obj.field_path("exclude"),
        |v, p| parse_string_bounds(v, Some(1), Some(512), p),
    )?;
    obj.finish()?;
    Ok(RepositoryV1 { root, exclude })
}

pub(crate) fn parse_repository_v4(value: &Value, path: &str) -> Result<RepositoryV4, String> {
    let mut obj = StrictObj::new(value, path)?;
    let root = parse_string_bounds(obj.req("root")?, Some(1), None, &obj.field_path("root"))?;
    let exclude = parse_array(
        obj.req("exclude")?,
        None,
        Some(1_000),
        &obj.field_path("exclude"),
        |v, p| parse_string_bounds(v, Some(1), Some(512), p),
    )?;
    let include_dependencies = parse_bool(
        obj.req("includeDependencies")?,
        &obj.field_path("includeDependencies"),
    )?;
    let git = parse_enum_str(
        obj.req("git")?,
        &["excluded", "synthesized"],
        &obj.field_path("git"),
    )?;
    obj.finish()?;
    Ok(RepositoryV4 {
        root,
        exclude,
        include_dependencies,
        git,
    })
}

pub(crate) fn parse_repository_v5(value: &Value, path: &str) -> Result<RepositoryV5, String> {
    let mut obj = StrictObj::new(value, path)?;
    let root = parse_string_bounds(obj.req("root")?, Some(1), None, &obj.field_path("root"))?;
    let exclude = parse_array(
        obj.req("exclude")?,
        None,
        Some(1_000),
        &obj.field_path("exclude"),
        |v, p| parse_string_bounds(v, Some(1), Some(512), p),
    )?;
    let include_dependencies = parse_bool(
        obj.req("includeDependencies")?,
        &obj.field_path("includeDependencies"),
    )?;
    let git = parse_enum_str(
        obj.req("git")?,
        &["excluded", "synthesized"],
        &obj.field_path("git"),
    )?;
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
    obj.finish()?;
    Ok(RepositoryV5 {
        root,
        exclude,
        include_dependencies,
        git,
        snapshot,
        include,
    })
}

// ---- Pure schema validators (mirroring `VerificationRequest*Schema.safeParse`) ----

pub fn validate_verification_request_v1_schema(
    value: &Value,
) -> Result<VerificationRequest, String> {
    validate_verification_request_v1_at(value, "verificationRequest")
}

pub(crate) fn validate_verification_request_v1_at(
    value: &Value,
    path: &str,
) -> Result<VerificationRequest, String> {
    let mut obj = StrictObj::new(value, path)?;
    let schema_version = parse_literal_str(
        obj.req("schemaVersion")?,
        SCHEMA_VERSION,
        &obj.field_path("schemaVersion"),
    )?;
    let repository = parse_repository_v1(obj.req("repository")?, &obj.field_path("repository"))?;
    let adapter = parse_adapter_v1(obj.req("adapter")?, &obj.field_path("adapter"))?;
    let isolation =
        parse_trusted_local_isolation(obj.req("isolation")?, &obj.field_path("isolation"))?;
    let candidate_roots = parse_array(
        obj.req("candidateRoots")?,
        Some(1),
        Some(100),
        &obj.field_path("candidateRoots"),
        |v, p| parse_string_bounds(v, Some(1), Some(512), p),
    )?;
    let budgets = parse_budgets(obj.req("budgets")?, &obj.field_path("budgets"))?;
    let policy = parse_policy(obj.req("policy")?, &obj.field_path("policy"))?;
    let worlds = parse_array(
        obj.req("worlds")?,
        Some(1),
        Some(1_000),
        &obj.field_path("worlds"),
        parse_world,
    )?;
    let candidates = parse_array(
        obj.req("candidates")?,
        Some(1),
        Some(1_000),
        &obj.field_path("candidates"),
        parse_candidate,
    )?;
    obj.finish()?;
    Ok(VerificationRequest {
        schema_version,
        repository,
        adapter,
        isolation,
        candidate_roots,
        budgets,
        policy,
        worlds,
        candidates,
    })
}

pub fn validate_verification_request_v2_schema(
    value: &Value,
) -> Result<VerificationRequestV2, String> {
    let mut obj = StrictObj::new(value, "verificationRequestV2")?;
    let schema_version = parse_literal_str(
        obj.req("schemaVersion")?,
        VERIFICATION_SCHEMA_VERSION_V2,
        "schemaVersion",
    )?;
    let repository = parse_repository_v1(obj.req("repository")?, "repository")?;
    let adapter = parse_adapter_v1(obj.req("adapter")?, "adapter")?;
    let isolation = parse_isolation_v2(obj.req("isolation")?, "isolation")?;
    let candidate_roots = parse_array(
        obj.req("candidateRoots")?,
        Some(1),
        Some(100),
        "candidateRoots",
        |v, p| parse_string_bounds(v, Some(1), Some(512), p),
    )?;
    let budgets = parse_budgets(obj.req("budgets")?, "budgets")?;
    let policy = parse_policy(obj.req("policy")?, "policy")?;
    let worlds = parse_array(
        obj.req("worlds")?,
        Some(1),
        Some(1_000),
        "worlds",
        parse_world,
    )?;
    let candidates = parse_array(
        obj.req("candidates")?,
        Some(1),
        Some(1_000),
        "candidates",
        parse_candidate,
    )?;
    obj.finish()?;
    Ok(VerificationRequestV2 {
        schema_version,
        repository,
        adapter,
        isolation,
        candidate_roots,
        budgets,
        policy,
        worlds,
        candidates,
    })
}

pub fn validate_verification_request_v3_schema(
    value: &Value,
) -> Result<VerificationRequestV3, String> {
    let mut obj = StrictObj::new(value, "verificationRequestV3")?;
    let schema_version = parse_literal_str(
        obj.req("schemaVersion")?,
        VERIFICATION_SCHEMA_VERSION_V3,
        "schemaVersion",
    )?;
    let repository = parse_repository_v1(obj.req("repository")?, "repository")?;
    let adapter = parse_adapter_v3(obj.req("adapter")?, "adapter")?;
    let isolation = parse_isolation_v2(obj.req("isolation")?, "isolation")?;
    let candidate_roots = parse_array(
        obj.req("candidateRoots")?,
        Some(1),
        Some(100),
        "candidateRoots",
        |v, p| parse_string_bounds(v, Some(1), Some(512), p),
    )?;
    let budgets = parse_budgets(obj.req("budgets")?, "budgets")?;
    let policy = parse_policy(obj.req("policy")?, "policy")?;
    let worlds = parse_array(
        obj.req("worlds")?,
        Some(1),
        Some(1_000),
        "worlds",
        parse_world,
    )?;
    let candidates = parse_array(
        obj.req("candidates")?,
        Some(1),
        Some(1_000),
        "candidates",
        parse_candidate,
    )?;
    obj.finish()?;
    Ok(VerificationRequestV3 {
        schema_version,
        repository,
        adapter,
        isolation,
        candidate_roots,
        budgets,
        policy,
        worlds,
        candidates,
    })
}

pub fn validate_verification_request_v4_schema(
    value: &Value,
) -> Result<VerificationRequestV4, String> {
    let mut obj = StrictObj::new(value, "verificationRequestV4")?;
    let schema_version = parse_literal_str(
        obj.req("schemaVersion")?,
        VERIFICATION_SCHEMA_VERSION_V4,
        "schemaVersion",
    )?;
    let repository = parse_repository_v4(obj.req("repository")?, "repository")?;
    let adapter = parse_adapter_v4(obj.req("adapter")?, "adapter")?;
    let isolation = parse_isolation_v4(obj.req("isolation")?, "isolation")?;
    let candidate_roots = parse_array(
        obj.req("candidateRoots")?,
        Some(1),
        Some(100),
        "candidateRoots",
        |v, p| parse_string_bounds(v, Some(1), Some(512), p),
    )?;
    let budgets = parse_budgets(obj.req("budgets")?, "budgets")?;
    let policy = parse_policy(obj.req("policy")?, "policy")?;
    let worlds = parse_array(
        obj.req("worlds")?,
        Some(1),
        Some(1_000),
        "worlds",
        parse_world,
    )?;
    let candidates = parse_array(
        obj.req("candidates")?,
        Some(1),
        Some(1_000),
        "candidates",
        parse_candidate_v4,
    )?;
    obj.finish()?;
    Ok(VerificationRequestV4 {
        schema_version,
        repository,
        adapter,
        isolation,
        candidate_roots,
        budgets,
        policy,
        worlds,
        candidates,
    })
}

pub fn validate_verification_request_v5_schema(
    value: &Value,
) -> Result<VerificationRequestV5, String> {
    let mut obj = StrictObj::new(value, "verificationRequestV5")?;
    let schema_version = parse_literal_str(
        obj.req("schemaVersion")?,
        VERIFICATION_SCHEMA_VERSION_V5,
        "schemaVersion",
    )?;
    let repository = parse_repository_v5(obj.req("repository")?, "repository")?;
    let adapter = parse_adapter_v5(obj.req("adapter")?, "adapter")?;
    let isolation = parse_isolation_v4(obj.req("isolation")?, "isolation")?;
    let candidate_roots = parse_array(
        obj.req("candidateRoots")?,
        Some(1),
        Some(100),
        "candidateRoots",
        |v, p| parse_string_bounds(v, Some(1), Some(512), p),
    )?;
    let budgets = parse_budgets(obj.req("budgets")?, "budgets")?;
    let policy = parse_policy(obj.req("policy")?, "policy")?;
    let worlds = parse_array(
        obj.req("worlds")?,
        Some(1),
        Some(1_000),
        "worlds",
        parse_world,
    )?;
    let candidates = parse_array(
        obj.req("candidates")?,
        Some(1),
        Some(1_000),
        "candidates",
        parse_candidate_v4,
    )?;
    obj.finish()?;
    Ok(VerificationRequestV5 {
        schema_version,
        repository,
        adapter,
        isolation,
        candidate_roots,
        budgets,
        policy,
        worlds,
        candidates,
    })
}

pub fn validate_verification_request_v6_schema(
    value: &Value,
) -> Result<VerificationRequestV6, String> {
    let mut obj = StrictObj::new(value, "verificationRequestV6")?;
    let schema_version = parse_literal_str(
        obj.req("schemaVersion")?,
        VERIFICATION_SCHEMA_VERSION_V6,
        "schemaVersion",
    )?;
    let repository = parse_repository_v5(obj.req("repository")?, "repository")?;
    let adapter = parse_adapter_v6(obj.req("adapter")?, "adapter")?;
    let isolation = parse_isolation_v4(obj.req("isolation")?, "isolation")?;
    let candidate_roots = parse_array(
        obj.req("candidateRoots")?,
        Some(1),
        Some(100),
        "candidateRoots",
        |v, p| parse_string_bounds(v, Some(1), Some(512), p),
    )?;
    let budgets = parse_budgets(obj.req("budgets")?, "budgets")?;
    let policy = parse_policy(obj.req("policy")?, "policy")?;
    let worlds = parse_array(
        obj.req("worlds")?,
        Some(1),
        Some(1_000),
        "worlds",
        parse_world,
    )?;
    let candidates = parse_array(
        obj.req("candidates")?,
        Some(1),
        Some(1_000),
        "candidates",
        parse_candidate_v4,
    )?;
    obj.finish()?;
    Ok(VerificationRequestV6 {
        schema_version,
        repository,
        adapter,
        isolation,
        candidate_roots,
        budgets,
        policy,
        worlds,
        candidates,
    })
}

// ---- Preconditions & post-parse invariants ----

fn find_unsafe_node_test_argument(value: &Value) -> Option<String> {
    let adapter = value.as_object()?.get("adapter")?.as_object()?;
    if adapter.get("kind").and_then(Value::as_str) != Some("node-test") {
        return None;
    }
    let extra = adapter.get("extraArguments")?.as_array()?;
    let first = extra.first()?;
    Some(match first.as_str() {
        Some(s) => s.to_string(),
        None => "non-string argument".to_string(),
    })
}

fn find_reserved_environment_variable(value: &Value) -> Option<String> {
    let isolation = value.as_object()?.get("isolation")?.as_object()?;
    let mut names: Vec<&Value> = Vec::new();
    if let Some(arr) = isolation
        .get("environmentAllowlist")
        .and_then(Value::as_array)
    {
        names.extend(arr.iter());
    }
    if let Some(arr) = isolation.get("environment").and_then(Value::as_array) {
        for var in arr {
            if let Some(name) = var.as_object().and_then(|m| m.get("name")) {
                names.push(name);
            }
        }
    }
    for v in names {
        let Some(s) = v.as_str() else { continue };
        let upper = s.to_uppercase();
        if upper == "NODE_OPTIONS"
            || upper.starts_with("TESTFORGE_")
            || upper.starts_with("NODE_TEST_")
        {
            return Some(s.to_string());
        }
    }
    None
}

/// Stage-1 preconditions executed BEFORE schema validation (`src/contracts/index.ts:2884`).
pub fn assert_verification_request_preconditions(value: &Value) -> Result<(), ContractError> {
    if let Some(outcomes) = value
        .as_object()
        .and_then(|m| m.get("policy"))
        .and_then(Value::as_object)
        .and_then(|p| p.get("acceptedTargetOutcomes"))
        .and_then(Value::as_array)
        && outcomes
            .iter()
            .any(|o| o.as_str() != Some("ASSERTION_FAILURE"))
    {
        return Err(ContractError::known(
            "UNSAFE_TARGET_OUTCOME",
            Some("v1 only admits attributed assertion failures as target evidence".to_string()),
        ));
    }

    if let Some(arg) = find_unsafe_node_test_argument(value) {
        return Err(ContractError::known("UNSAFE_NODE_TEST_ARGUMENT", Some(arg)));
    }

    if let Some(var) = find_reserved_environment_variable(value) {
        return Err(ContractError::known(
            "RESERVED_ENVIRONMENT_VARIABLE",
            Some(var),
        ));
    }

    Ok(())
}

pub(crate) fn assert_unique_identifiers<'a>(
    ids: impl IntoIterator<Item = &'a str>,
    code: &str,
) -> Result<(), ContractError> {
    let mut seen = HashSet::new();
    for id in ids {
        if !seen.insert(id) {
            return Err(ContractError::known(code, Some(id.to_string())));
        }
    }
    Ok(())
}

fn assert_world_kinds(worlds: &[World]) -> Result<(), ContractError> {
    if !worlds
        .iter()
        .any(|w| w.kind == WorldKind::Reference && w.required)
    {
        return Err(ContractError::known("REFERENCE_WORLD_REQUIRED", None));
    }
    if !worlds
        .iter()
        .any(|w| w.kind == WorldKind::Target && w.required)
    {
        return Err(ContractError::known("TARGET_WORLD_REQUIRED", None));
    }
    if !worlds
        .iter()
        .any(|w| w.kind == WorldKind::Neutral && w.required)
    {
        return Err(ContractError::known("NEUTRAL_WORLD_REQUIRED", None));
    }
    for world in worlds {
        if world.kind == WorldKind::Target && world.weight < 1 {
            return Err(ContractError::known(
                "TARGET_WEIGHT_REQUIRED",
                Some(world.id.clone()),
            ));
        }
        if world.kind != WorldKind::Target && world.weight != 0 {
            return Err(ContractError::known(
                "NON_TARGET_WEIGHT_FORBIDDEN",
                Some(world.id.clone()),
            ));
        }
    }
    Ok(())
}

fn assert_budgets_raw<'a>(
    worlds: &[World],
    candidates: impl IntoIterator<Item = (&'a str, &'a [FileOverlay])>,
    budgets: &Budgets,
    policy: &Policy,
) -> Result<(), ContractError> {
    let cand_list: Vec<(&str, &[FileOverlay])> = candidates.into_iter().collect();
    if (cand_list.len() as i64) > budgets.maximum_candidates {
        return Err(ContractError::known("CANDIDATE_BUDGET_EXCEEDED", None));
    }
    if (worlds.len() as i64) > budgets.maximum_worlds {
        return Err(ContractError::known("WORLD_BUDGET_EXCEEDED", None));
    }

    let executions: i128 = (worlds.len() as i128)
        * (policy.required_attempts as i128)
        * ((cand_list.len() as i128) + 1);
    if executions > (budgets.maximum_executions as i128) {
        return Err(ContractError::known(
            "EXECUTION_BUDGET_EXCEEDED",
            Some(format!(
                "planned={executions}, maximum={}",
                budgets.maximum_executions
            )),
        ));
    }

    // UTF-8 byte lengths (Buffer.byteLength(file.content, "utf8")).
    let world_overlay_bytes: i128 = worlds
        .iter()
        .flat_map(|w| w.files.iter())
        .map(|f| f.content.len() as i128)
        .sum();
    if world_overlay_bytes > (budgets.maximum_world_overlay_bytes as i128) {
        return Err(ContractError::known(
            "WORLD_OVERLAY_BYTES_EXCEEDED",
            Some(format!(
                "{world_overlay_bytes} > {}",
                budgets.maximum_world_overlay_bytes
            )),
        ));
    }

    let mut total_candidate_bytes: i128 = 0;
    for (id, files) in cand_list {
        let bytes: i128 = files.iter().map(|f| f.content.len() as i128).sum();
        total_candidate_bytes += bytes;
        if bytes > (budgets.maximum_candidate_bytes as i128) {
            return Err(ContractError::known(
                "CANDIDATE_BYTES_EXCEEDED",
                Some(format!(
                    "{id}: {bytes} > {}",
                    budgets.maximum_candidate_bytes
                )),
            ));
        }
    }
    if total_candidate_bytes > (budgets.maximum_total_candidate_bytes as i128) {
        return Err(ContractError::known(
            "TOTAL_CANDIDATE_BYTES_EXCEEDED",
            Some(format!(
                "{total_candidate_bytes} > {}",
                budgets.maximum_total_candidate_bytes
            )),
        ));
    }
    Ok(())
}

fn assert_designated_test_timeout(
    test_timeout_ms: Option<i64>,
    execution_timeout_ms: i64,
) -> Result<(), ContractError> {
    if let Some(t) = test_timeout_ms
        && t >= execution_timeout_ms
    {
        return Err(ContractError::code_only(
            "DESIGNATED_TEST_TIMEOUT_EXCEEDS_EXECUTION",
        ));
    }
    Ok(())
}

fn check_schema_version(value: &Value, expected: &str) -> Result<(), ContractError> {
    let matches = value
        .as_object()
        .and_then(|m| m.get("schemaVersion"))
        .and_then(Value::as_str)
        == Some(expected);
    if !matches {
        return Err(ContractError::known("SCHEMA_VERSION_UNSUPPORTED", None));
    }
    Ok(())
}

pub fn parse_verification_request(value: &Value) -> Result<VerificationRequest, ContractError> {
    check_schema_version(value, SCHEMA_VERSION)?;
    assert_verification_request_preconditions(value)?;
    let req = validate_verification_request_v1_schema(value)
        .map_err(|err| ContractError::known("REQUEST_SCHEMA_INVALID", Some(err)))?;
    assert_unique_identifiers(
        req.worlds.iter().map(|w| w.id.as_str()),
        "DUPLICATE_WORLD_ID",
    )?;
    assert_unique_identifiers(
        req.candidates.iter().map(|c| c.id.as_str()),
        "DUPLICATE_CANDIDATE_ID",
    )?;
    assert_world_kinds(&req.worlds)?;
    assert_budgets_raw(
        &req.worlds,
        req.candidates
            .iter()
            .map(|c| (c.id.as_str(), c.files.as_slice())),
        &req.budgets,
        &req.policy,
    )?;
    Ok(req)
}

pub fn parse_verification_request_v2(
    value: &Value,
) -> Result<VerificationRequestV2, ContractError> {
    check_schema_version(value, VERIFICATION_SCHEMA_VERSION_V2)?;
    assert_verification_request_preconditions(value)?;
    let req = validate_verification_request_v2_schema(value)
        .map_err(|err| ContractError::with_detail("REQUEST_SCHEMA_INVALID", err))?;
    assert_unique_identifiers(
        req.worlds.iter().map(|w| w.id.as_str()),
        "DUPLICATE_WORLD_ID",
    )?;
    assert_unique_identifiers(
        req.candidates.iter().map(|c| c.id.as_str()),
        "DUPLICATE_CANDIDATE_ID",
    )?;
    assert_world_kinds(&req.worlds)?;
    assert_budgets_raw(
        &req.worlds,
        req.candidates
            .iter()
            .map(|c| (c.id.as_str(), c.files.as_slice())),
        &req.budgets,
        &req.policy,
    )?;
    if let IsolationV2::Container(c) = &req.isolation {
        let mut seen = HashSet::new();
        if !c.environment.iter().all(|v| seen.insert(v.name.as_str())) {
            return Err(ContractError::code_only(
                "DUPLICATE_CONTAINER_ENVIRONMENT_VARIABLE",
            ));
        }
    }
    Ok(req)
}

pub fn parse_verification_request_v3(
    value: &Value,
) -> Result<VerificationRequestV3, ContractError> {
    check_schema_version(value, VERIFICATION_SCHEMA_VERSION_V3)?;
    assert_verification_request_preconditions(value)?;
    let req = validate_verification_request_v3_schema(value)
        .map_err(|err| ContractError::with_detail("REQUEST_SCHEMA_INVALID", err))?;
    assert_unique_identifiers(
        req.worlds.iter().map(|w| w.id.as_str()),
        "DUPLICATE_WORLD_ID",
    )?;
    assert_unique_identifiers(
        req.candidates.iter().map(|c| c.id.as_str()),
        "DUPLICATE_CANDIDATE_ID",
    )?;
    assert_world_kinds(&req.worlds)?;
    assert_budgets_raw(
        &req.worlds,
        req.candidates
            .iter()
            .map(|c| (c.id.as_str(), c.files.as_slice())),
        &req.budgets,
        &req.policy,
    )?;
    if let IsolationV2::Container(c) = &req.isolation {
        if req.adapter.kind() == "bun-test" {
            return Err(ContractError::code_only("BUN_TEST_CONTAINER_UNSUPPORTED"));
        }
        let mut seen = HashSet::new();
        if !c.environment.iter().all(|v| seen.insert(v.name.as_str())) {
            return Err(ContractError::code_only(
                "DUPLICATE_CONTAINER_ENVIRONMENT_VARIABLE",
            ));
        }
    }
    Ok(req)
}

pub fn parse_verification_request_v4(
    value: &Value,
) -> Result<VerificationRequestV4, ContractError> {
    check_schema_version(value, VERIFICATION_SCHEMA_VERSION_V4)?;
    assert_verification_request_preconditions(value)?;
    let req = validate_verification_request_v4_schema(value)
        .map_err(|err| ContractError::with_detail("REQUEST_SCHEMA_INVALID", err))?;
    assert_unique_identifiers(
        req.worlds.iter().map(|w| w.id.as_str()),
        "DUPLICATE_WORLD_ID",
    )?;
    assert_unique_identifiers(
        req.candidates.iter().map(CandidateV4::id),
        "DUPLICATE_CANDIDATE_ID",
    )?;
    assert_world_kinds(&req.worlds)?;
    assert_budgets_raw(
        &req.worlds,
        req.candidates.iter().map(|c| (c.id(), c.files())),
        &req.budgets,
        &req.policy,
    )?;
    let designated_count = req.candidates.iter().filter(|c| c.is_designated()).count();
    if let AdapterV4::BunDesignated(a) = &req.adapter {
        if designated_count != req.candidates.len() {
            return Err(ContractError::code_only("DESIGNATED_CANDIDATE_REQUIRED"));
        }
        assert_designated_test_timeout(a.test_timeout_ms, req.budgets.timeout_ms_per_execution)?;
    } else if designated_count > 0 {
        return Err(ContractError::with_detail(
            "DESIGNATED_CANDIDATE_ADAPTER_MISMATCH",
            req.adapter.kind(),
        ));
    }
    if let IsolationV4::Container(c) = &req.isolation {
        if req.adapter.kind() == "bun-test" {
            return Err(ContractError::code_only("BUN_TEST_CONTAINER_UNSUPPORTED"));
        }
        let mut seen = HashSet::new();
        if !c.environment.iter().all(|v| seen.insert(v.name.as_str())) {
            return Err(ContractError::code_only(
                "DUPLICATE_CONTAINER_ENVIRONMENT_VARIABLE",
            ));
        }
    }
    Ok(req)
}

pub fn parse_verification_request_v5(
    value: &Value,
) -> Result<VerificationRequestV5, ContractError> {
    check_schema_version(value, VERIFICATION_SCHEMA_VERSION_V5)?;
    assert_verification_request_preconditions(value)?;
    let req = validate_verification_request_v5_schema(value)
        .map_err(|err| ContractError::with_detail("REQUEST_SCHEMA_INVALID", err))?;
    assert_unique_identifiers(
        req.worlds.iter().map(|w| w.id.as_str()),
        "DUPLICATE_WORLD_ID",
    )?;
    assert_unique_identifiers(
        req.candidates.iter().map(CandidateV4::id),
        "DUPLICATE_CANDIDATE_ID",
    )?;
    assert_world_kinds(&req.worlds)?;
    assert_budgets_raw(
        &req.worlds,
        req.candidates.iter().map(|c| (c.id(), c.files())),
        &req.budgets,
        &req.policy,
    )?;
    let designated_count = req.candidates.iter().filter(|c| c.is_designated()).count();
    if let AdapterV5::BunDesignated(a) = &req.adapter {
        if designated_count != req.candidates.len() {
            return Err(ContractError::code_only("DESIGNATED_CANDIDATE_REQUIRED"));
        }
        assert_designated_test_timeout(a.test_timeout_ms, req.budgets.timeout_ms_per_execution)?;
    } else if designated_count > 0 {
        return Err(ContractError::with_detail(
            "DESIGNATED_CANDIDATE_ADAPTER_MISMATCH",
            req.adapter.kind(),
        ));
    }
    if let IsolationV4::Container(c) = &req.isolation {
        if req.adapter.kind() == "bun-test" {
            return Err(ContractError::code_only("BUN_TEST_CONTAINER_UNSUPPORTED"));
        }
        let mut seen = HashSet::new();
        if !c.environment.iter().all(|v| seen.insert(v.name.as_str())) {
            return Err(ContractError::code_only(
                "DUPLICATE_CONTAINER_ENVIRONMENT_VARIABLE",
            ));
        }
    }
    if req.repository.snapshot == "test-closure" && req.adapter.kind() == "testforge-command" {
        return Err(ContractError::code_only("TEST_CLOSURE_UNSUPPORTED"));
    }
    if !req.repository.include.is_empty() && req.repository.snapshot != "test-closure" {
        return Err(ContractError::code_only(
            "REPOSITORY_INCLUDE_REQUIRES_TEST_CLOSURE",
        ));
    }
    let mut seen_inc = HashSet::new();
    if !req
        .repository
        .include
        .iter()
        .all(|p| seen_inc.insert(p.as_str()))
    {
        return Err(ContractError::code_only("DUPLICATE_REPOSITORY_INCLUDE"));
    }
    Ok(req)
}

pub fn parse_verification_request_v6(
    value: &Value,
) -> Result<VerificationRequestV6, ContractError> {
    check_schema_version(value, VERIFICATION_SCHEMA_VERSION_V6)?;
    assert_verification_request_preconditions(value)?;
    let req = validate_verification_request_v6_schema(value)
        .map_err(|err| ContractError::with_detail("REQUEST_SCHEMA_INVALID", err))?;
    assert_unique_identifiers(
        req.worlds.iter().map(|w| w.id.as_str()),
        "DUPLICATE_WORLD_ID",
    )?;
    assert_unique_identifiers(
        req.candidates.iter().map(CandidateV4::id),
        "DUPLICATE_CANDIDATE_ID",
    )?;
    assert_world_kinds(&req.worlds)?;
    assert_budgets_raw(
        &req.worlds,
        req.candidates.iter().map(|c| (c.id(), c.files())),
        &req.budgets,
        &req.policy,
    )?;
    let designated_count = req.candidates.iter().filter(|c| c.is_designated()).count();
    if let AdapterV6::BunDesignated(a) = &req.adapter {
        if designated_count != req.candidates.len() {
            return Err(ContractError::code_only("DESIGNATED_CANDIDATE_REQUIRED"));
        }
        assert_designated_test_timeout(a.test_timeout_ms, req.budgets.timeout_ms_per_execution)?;
    } else if designated_count > 0 {
        return Err(ContractError::with_detail(
            "DESIGNATED_CANDIDATE_ADAPTER_MISMATCH",
            req.adapter.kind(),
        ));
    }
    if let IsolationV4::Container(c) = &req.isolation {
        if matches!(req.adapter.kind(), "bun-test" | "cargo-test" | "vitest") {
            return Err(ContractError::code_only("BUN_TEST_CONTAINER_UNSUPPORTED"));
        }
        let mut seen = HashSet::new();
        if !c.environment.iter().all(|v| seen.insert(v.name.as_str())) {
            return Err(ContractError::code_only(
                "DUPLICATE_CONTAINER_ENVIRONMENT_VARIABLE",
            ));
        }
    }
    if req.repository.snapshot == "test-closure" && req.adapter.kind() == "testforge-command" {
        return Err(ContractError::code_only("TEST_CLOSURE_UNSUPPORTED"));
    }
    if !req.repository.include.is_empty() && req.repository.snapshot != "test-closure" {
        return Err(ContractError::code_only(
            "REPOSITORY_INCLUDE_REQUIRES_TEST_CLOSURE",
        ));
    }
    let mut seen_inc = HashSet::new();
    if !req
        .repository
        .include
        .iter()
        .all(|p| seen_inc.insert(p.as_str()))
    {
        return Err(ContractError::code_only("DUPLICATE_REPOSITORY_INCLUDE"));
    }
    Ok(req)
}

pub fn parse_versioned_verification_request(
    value: &Value,
) -> Result<VersionedVerificationRequest, ContractError> {
    match value
        .as_object()
        .and_then(|m| m.get("schemaVersion"))
        .and_then(Value::as_str)
    {
        Some(VERIFICATION_SCHEMA_VERSION_V6) => Ok(VersionedVerificationRequest::V6(
            parse_verification_request_v6(value)?,
        )),
        Some(VERIFICATION_SCHEMA_VERSION_V5) => Ok(VersionedVerificationRequest::V5(
            parse_verification_request_v5(value)?,
        )),
        Some(VERIFICATION_SCHEMA_VERSION_V4) => Ok(VersionedVerificationRequest::V4(
            parse_verification_request_v4(value)?,
        )),
        Some(VERIFICATION_SCHEMA_VERSION_V3) => Ok(VersionedVerificationRequest::V3(
            parse_verification_request_v3(value)?,
        )),
        Some(VERIFICATION_SCHEMA_VERSION_V2) => Ok(VersionedVerificationRequest::V2(
            parse_verification_request_v2(value)?,
        )),
        _ => Ok(VersionedVerificationRequest::V1(
            parse_verification_request(value)?,
        )),
    }
}

// ---- Witness Import Request v1 / v2 ----

fn parse_witness_target(value: &Value, path: &str) -> Result<WitnessTarget, String> {
    let mut obj = StrictObj::new(value, path)?;
    let target_path = parse_string_bounds(
        obj.req("path")?,
        Some(1),
        Some(512),
        &obj.field_path("path"),
    )?;
    let before_digest =
        parse_sha256_digest(obj.req("beforeDigest")?, &obj.field_path("beforeDigest"))?;
    let content = parse_string_bounds(
        obj.req("content")?,
        None,
        Some(1_048_576),
        &obj.field_path("content"),
    )?;
    obj.finish()?;
    Ok(WitnessTarget {
        path: target_path,
        before_digest,
        content,
    })
}

fn parse_witness_neutral(value: &Value, path: &str) -> Result<WitnessNeutral, String> {
    let mut obj = StrictObj::new(value, path)?;
    let reason = parse_string_bounds(
        obj.req("reason")?,
        Some(1),
        Some(1_024),
        &obj.field_path("reason"),
    )?;
    let files = parse_array(
        obj.req("files")?,
        Some(1),
        Some(100),
        &obj.field_path("files"),
        parse_file_overlay,
    )?;
    obj.finish()?;
    Ok(WitnessNeutral { reason, files })
}

pub fn validate_witness_import_request_v1_schema(
    value: &Value,
) -> Result<WitnessImportRequest, String> {
    let mut obj = StrictObj::new(value, "witnessImportRequest")?;
    let schema_version = parse_literal_str(obj.req("schemaVersion")?, "1.0.0", "schemaVersion")?;
    let provenance = parse_string_bounds(obj.req("provenance")?, Some(1), Some(512), "provenance")?;
    let repository = parse_repository_v4(obj.req("repository")?, "repository")?;
    let adapter = parse_bun_designated_adapter(obj.req("adapter")?, "adapter")?;
    let test = parse_designated_test(obj.req("test")?, "test")?;
    let expected_failure = parse_string_bounds(
        obj.req("expectedFailure")?,
        Some(1),
        Some(1_024),
        "expectedFailure",
    )?;
    let targets = parse_array(
        obj.req("targets")?,
        Some(1),
        Some(100),
        "targets",
        parse_witness_target,
    )?;
    let neutral = match obj.req_nullable("neutral")? {
        Some(v) => Some(parse_witness_neutral(v, "neutral")?),
        None => None,
    };
    let required_attempts =
        parse_int_range(obj.req("requiredAttempts")?, 2, 10, "requiredAttempts")?;
    let timeout_ms_per_execution = parse_int_range(
        obj.req("timeoutMsPerExecution")?,
        1_000,
        3_600_000,
        "timeoutMsPerExecution",
    )?;
    obj.finish()?;
    Ok(WitnessImportRequest {
        schema_version,
        provenance,
        repository,
        adapter,
        test,
        expected_failure,
        targets,
        neutral,
        required_attempts,
        timeout_ms_per_execution,
    })
}

pub fn validate_witness_import_request_v2_schema(
    value: &Value,
) -> Result<WitnessImportRequestV2, String> {
    let mut obj = StrictObj::new(value, "witnessImportRequestV2")?;
    let schema_version = parse_literal_str(obj.req("schemaVersion")?, "2.0.0", "schemaVersion")?;
    let provenance = parse_string_bounds(obj.req("provenance")?, Some(1), Some(512), "provenance")?;
    let repository = parse_repository_v5(obj.req("repository")?, "repository")?;
    let adapter = parse_bun_designated_adapter_v5(obj.req("adapter")?, "adapter")?;
    let test = parse_designated_test(obj.req("test")?, "test")?;
    let expected_failure = parse_string_bounds(
        obj.req("expectedFailure")?,
        Some(1),
        Some(1_024),
        "expectedFailure",
    )?;
    let targets = parse_array(
        obj.req("targets")?,
        Some(1),
        Some(100),
        "targets",
        parse_witness_target,
    )?;
    let neutral = match obj.req_nullable("neutral")? {
        Some(v) => Some(parse_witness_neutral(v, "neutral")?),
        None => None,
    };
    let required_attempts =
        parse_int_range(obj.req("requiredAttempts")?, 2, 10, "requiredAttempts")?;
    let timeout_ms_per_execution = parse_int_range(
        obj.req("timeoutMsPerExecution")?,
        1_000,
        3_600_000,
        "timeoutMsPerExecution",
    )?;
    obj.finish()?;
    Ok(WitnessImportRequestV2 {
        schema_version,
        provenance,
        repository,
        adapter,
        test,
        expected_failure,
        targets,
        neutral,
        required_attempts,
        timeout_ms_per_execution,
    })
}

pub fn parse_witness_import_request(value: &Value) -> Result<WitnessImportRequest, ContractError> {
    check_schema_version(value, "1.0.0")?;
    let req = validate_witness_import_request_v1_schema(value)
        .map_err(|err| ContractError::with_detail("WITNESS_IMPORT_REQUEST_INVALID", err))?;
    assert_designated_test_timeout(req.adapter.test_timeout_ms, req.timeout_ms_per_execution)?;
    Ok(req)
}

pub fn parse_witness_import_request_v2(
    value: &Value,
) -> Result<WitnessImportRequestV2, ContractError> {
    check_schema_version(value, "2.0.0")?;
    let req = validate_witness_import_request_v2_schema(value)
        .map_err(|err| ContractError::with_detail("WITNESS_IMPORT_REQUEST_INVALID", err))?;
    assert_designated_test_timeout(req.adapter.test_timeout_ms, req.timeout_ms_per_execution)?;
    if !req.repository.include.is_empty() && req.repository.snapshot != "test-closure" {
        return Err(ContractError::code_only(
            "REPOSITORY_INCLUDE_REQUIRES_TEST_CLOSURE",
        ));
    }
    let mut seen = HashSet::new();
    if !req
        .repository
        .include
        .iter()
        .all(|p| seen.insert(p.as_str()))
    {
        return Err(ContractError::code_only("DUPLICATE_REPOSITORY_INCLUDE"));
    }
    Ok(req)
}

pub fn parse_versioned_witness_import_request(
    value: &Value,
) -> Result<VersionedWitnessImportRequest, ContractError> {
    if value
        .as_object()
        .and_then(|m| m.get("schemaVersion"))
        .and_then(Value::as_str)
        == Some("2.0.0")
    {
        Ok(VersionedWitnessImportRequest::V2(
            parse_witness_import_request_v2(value)?,
        ))
    } else {
        Ok(VersionedWitnessImportRequest::V1(
            parse_witness_import_request(value)?,
        ))
    }
}
