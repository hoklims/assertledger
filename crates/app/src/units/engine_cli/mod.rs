use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::future::Future;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use assertledger_diagnostics::{
    quote_repository_entry_str, render_diagnostics_slice, render_repository_link_refusal,
};
use assertledger_engine::common::{json_stringify_string, node_realpath, portable_path_key};
#[cfg(test)]
use assertledger_engine::common::{sha256_bytes, sha256_file_streaming};
use assertledger_engine::connection::{
    ClientConnectionArtifact, ClientConnectionArtifactState, ClientConnectionResult,
};
use assertledger_engine::demo::FixtureDemoResult;
use assertledger_engine::engine::RepositoryLinkAssessment;
use assertledger_engine::plug::{
    HarnessSelection, plug_repository_with_gate, read_plug_gate_status,
};
use assertledger_engine::runtime_doctor::RuntimeDoctorResult;
use assertledger_engine::setup::{
    RepositorySetupArtifact, RepositorySetupResult, RepositorySetupRollback,
};
use assertledger_engine_runtime::git_regression::{
    discover_changed_regression_tests, is_auto_discoverable_regression_test_path,
    list_common_unchanged_git_files,
};
#[cfg(test)]
use assertledger_mcp::static_doctor::summarize_config_diff;
use assertledger_mcp::static_doctor::{INIT_CONFIG_FILE, INIT_LOCK_FILE, read_bounded_utf8};
use clap::ArgMatches;
use serde_json::{Map, Value, json};
#[cfg(test)]
use std::sync::atomic::Ordering;

use crate::units::brief::{self, Lang};
use crate::units::cli_common::{
    InputOutcome, collect_command_argv, optional_flag_str, positional_arguments_str,
    quote_cli_display_arg, read_json_input, repeated_flag_values, resolve_command,
    resolve_path_like_node, write_json_value,
};
use crate::units::cli_misc::{
    AGENTIC_BENCHMARK_ACQUISITION_REQUEST_FIELDS, QUALIFICATION_EXECUTION_REQUEST_FIELDS,
    format_v8_json_parse_error, format_zod_issues_json_object_error,
    format_zod_pretty_object_error,
};
use crate::units::prefs;
use crate::units::tty::{self, Style};
use crate::units::usage::USAGE;

mod check;
mod client_setup;
mod init_ops;
mod render;
mod repo_commands;
mod usage;
mod verify_commands;

use check::*;
use client_setup::*;
use init_ops::*;
pub(crate) use init_ops::{
    ExistingConfigStatus, apply_existing_config_update, check_existing_config_status,
};
use render::*;
use repo_commands::*;
use usage::*;
use verify_commands::*;

const SETUP_LIMITATIONS: &[&str] = &[
    "Setup configures static initialization and a read-only client connection only.",
    "It does not authorize UNSANDBOXED execution, reload the client, or prove repository behavior.",
    "Setup has no cross-process filesystem lock. Concurrent edits can be overwritten during lock regeneration or removed between a rollback byte check and unlink; run only while the trusted repository tree is stable.",
];

const VALIDATION_ERROR_CODES: &[&str] = &[
    "DIAGNOSTIC_CODES_INVALID",
    "CANDIDATE_BUDGET_EXCEEDED",
    "CANDIDATE_BYTES_EXCEEDED",
    "DUPLICATE_BASE_TEST_FILE",
    "DUPLICATE_CANDIDATE_FILE_PATH",
    "DUPLICATE_CANDIDATE_ID",
    "DUPLICATE_CANDIDATE_ROOT",
    "DUPLICATE_ENVIRONMENT_ALLOWLIST_ENTRY",
    "DUPLICATE_WORLD_FILE_PATH",
    "DUPLICATE_WORLD_ID",
    "EXECUTION_BUDGET_EXCEEDED",
    "FORBIDDEN_CANDIDATE_PATH",
    "FORBIDDEN_WORLD_PATH",
    "INVALID_ACCEPTED_TARGET_OUTCOMES",
    "INVALID_ADAPTER",
    "INVALID_ADAPTER_ARGUMENTS",
    "INVALID_ADAPTER_EXECUTABLE",
    "INVALID_BASE_TEST_FILES",
    "INVALID_BUDGETS",
    "INVALID_CANDIDATE",
    "INVALID_CAMPAIGN_COLLECTIONS",
    "INVALID_CANDIDATE_FILES",
    "INVALID_CANDIDATE_ID",
    "INVALID_CANDIDATE_ROOTS",
    "INVALID_ENVIRONMENT_ALLOWLIST",
    "INVALID_ENVIRONMENT_ALLOWLIST_ENTRY",
    "INVALID_FILE_OVERLAY",
    "INVALID_ISOLATION",
    "INVALID_MAXIMUM_CANDIDATE_BYTES",
    "INVALID_MAXIMUM_CANDIDATES",
    "INVALID_MAXIMUM_EXECUTIONS",
    "INVALID_MAXIMUM_OUTPUT_BYTES",
    "INVALID_MAXIMUM_REPOSITORY_BYTES",
    "INVALID_MAXIMUM_REPOSITORY_FILES",
    "INVALID_MAXIMUM_SELECTED_CANDIDATES",
    "INVALID_MAXIMUM_TOTAL_CANDIDATE_BYTES",
    "INVALID_MAXIMUM_WORLD_OVERLAY_BYTES",
    "INVALID_MAXIMUM_WORLDS",
    "INVALID_MINIMUM_TARGET_WEIGHT_PERMILLE",
    "INVALID_OVERLAY_CONTENT",
    "INVALID_OVERLAY_PATH",
    "INVALID_POLICY",
    "INVALID_POLICY_VERSION",
    "INVALID_REPOSITORY",
    "INVALID_REPOSITORY_EXCLUDE",
    "INVALID_REPOSITORY_ROOT",
    "INVALID_REQUIRED_ATTEMPTS",
    "INVALID_SCHEMA_VERSION",
    "INVALID_TIMEOUT_MS",
    "INVALID_TIMEOUT_MS_PER_EXECUTION",
    "INVALID_WORLD",
    "INVALID_WORLD_FILES",
    "INVALID_WORLD_ID",
    "INVALID_WORLD_KIND",
    "INVALID_WORLD_REQUIRED",
    "INVALID_WORLD_WEIGHT",
    "INVALID_WORLDS",
    "JSON_INPUT_TOO_LARGE",
    "AGENTIC_PROFILE_SOURCE_INVALID",
    "EVIDENCE_EXPORT_SOURCE_INVALID",
    "AGENTIC_BENCHMARK_REFERENCE_WORLD_INVALID",
    "AGENTIC_BENCHMARK_SOURCE_INVALID",
    "AGENTIC_BENCHMARK_SOURCE_BINDING_INVALID",
    "AGENTIC_BENCHMARK_ACQUISITION_REQUEST_INVALID",
    "AGENTIC_BENCHMARK_ACQUISITION_IDENTITY_INVALID",
    "BENCHMARK_PHASE_ACQUISITION_UNSUPPORTED_NODE_TEST",
    "AGENTIC_PROFILE_V2_BENCHMARK_INVALID",
    "AGENTIC_PROFILE_V2_COHORT_INVALID",
    "NODE_TEST_EXECUTABLE_PROBE_FAILED",
    "NODE_TEST_VERSION_UNSUPPORTED",
    "BUN_TEST_EXECUTABLE_PROBE_FAILED",
    "BUN_TEST_VERSION_UNSUPPORTED",
    "BUN_TEST_PROFILE_PREFLIGHT_FAILED",
    "BUN_TEST_CONTAINER_UNSUPPORTED",
    "BUN_TEST_ASSET_CHANGED_DURING_CAMPAIGN",
    "PORTABLE_PATH_COLLISION",
    "REPOSITORY_BYTES_BUDGET_EXCEEDED",
    "REPOSITORY_FILE_BUDGET_EXCEEDED",
    "RESERVED_ENVIRONMENT_VARIABLE",
    "SYMLINK_OVERLAY_PATH",
    "TOTAL_CANDIDATE_BYTES_EXCEEDED",
    "UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED",
    "UNSAFE_NODE_TEST_ARGUMENT",
    "UNSUPPORTED_ADAPTER",
    "UNSUPPORTED_ISOLATION",
    "UNSUPPORTED_REPOSITORY_SYMLINK",
    "REPOSITORY_LINK_IN_TEST_CLOSURE",
    "REPOSITORY_LINK_ESCAPES_ROOT",
    "TEST_CLOSURE_UNBOUNDED",
    "TEST_CLOSURE_PACKAGE_IMPORT_UNSUPPORTED",
    "TEST_CLOSURE_TSCONFIG_EXTENDS_UNSUPPORTED",
    "TEST_CLOSURE_BUNFIG_JSX_UNSUPPORTED",
    "WINDOWS_NATIVE_HOST_REQUIRED",
    "WINDOWS_NATIVE_EXECUTION_NOT_ACKNOWLEDGED",
    "DESIGNATED_TEST_OVERLAID",
    "DESIGNATED_TEST_FILE_MISSING",
    "REPOSITORY_DEPENDENCIES_EXCLUDED",
    "WITNESS_REPOSITORY_INVALID",
    "WITNESS_TARGET_PATH_INVALID",
    "WITNESS_TARGET_BASE_MISMATCH",
    "WITNESS_TARGET_UNCHANGED",
    "WITNESS_OUTPUT_INSIDE_REPOSITORY",
    "WITNESS_OUTPUT_EXISTS",
    "VERIFICATION_REQUEST_REPOSITORY_MISMATCH",
    "WORLD_BUDGET_EXCEEDED",
    "WORLD_OVERLAY_BYTES_EXCEEDED",
    "EVIDENCE_CONTENTS_INVALID",
    "SUBJECT_EVIDENCE_INVALID",
    "Absolute paths and Windows ADS are forbidden",
    "Ambiguous Unicode path segment must use NFC",
    "Ambiguous Windows path segment",
    "At least one safe root is required",
    "Control or Windows-forbidden filename character",
    "Path escapes the allowed roots",
    "Path must be a non-empty relative path",
    "Path traversal or ambiguous segments are forbidden",
    "Reserved Windows device name",
    "Safe roots must be strings",
];

fn is_engine_command(name: &str) -> bool {
    matches!(
        name,
        "doctor"
            | "setup"
            | "demo"
            | "connect"
            | "disconnect"
            | "analyze"
            | "init"
            | "audit"
            | "check"
            | "import-witness"
            | "verify"
            | "qualify"
            | "benchmark-acquire"
    )
}

fn argv_strings(argv: &[OsString]) -> Option<Vec<String>> {
    argv.iter()
        .map(|arg| arg.to_str().map(ToOwned::to_owned))
        .collect()
}

fn explicit_assertledger_bin() -> Option<String> {
    std::env::var("ASSERTLEDGER_BIN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn operator_env_opt(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn resolve_assertledger_executable() -> Result<PathBuf, PathBuf> {
    let candidate = if let Some(bin) = explicit_assertledger_bin() {
        PathBuf::from(bin)
    } else {
        match std::env::current_exe() {
            Ok(exe) => exe,
            Err(_) => return Err(PathBuf::from("assertledger")),
        }
    };
    let resolved = node_realpath(&candidate).unwrap_or(candidate);
    if resolved.is_file() {
        Ok(resolved)
    } else {
        Err(resolved)
    }
}

fn block_on_future<F: Future>(future: F) -> Option<F::Output> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .ok()?;
    Some(rt.block_on(future))
}

fn decision_status_exit_code(status: Option<&str>) -> ExitCode {
    match status {
        Some("VERIFIED") => ExitCode::SUCCESS,
        Some("REJECTED") => ExitCode::from(2),
        Some("INCONCLUSIVE") => ExitCode::from(3),
        _ => ExitCode::from(5),
    }
}

fn decision_exit_code(result: &Value) -> ExitCode {
    let status = result
        .get("decision")
        .and_then(|d| d.get("status"))
        .and_then(Value::as_str);
    decision_status_exit_code(status)
}

fn is_container_or_isolation_code(message: &str) -> bool {
    let rest = if let Some(r) = message.strip_prefix("CONTAINER_") {
        r
    } else if let Some(r) = message.strip_prefix("ISOLATION_") {
        r
    } else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
}

fn is_validation_error_code(message: &str) -> bool {
    VALIDATION_ERROR_CODES.contains(&message)
        || message.starts_with("MISSING_")
        || message.starts_with("GIT_")
        || message.starts_with("CONTAINER_")
        || message.starts_with("ISOLATION_")
}

fn emit_engine_error(message: &str, stderr: &mut impl Write) -> ExitCode {
    let cleaned = message
        .strip_prefix("TypeError: ")
        .or_else(|| message.strip_prefix("Error: "))
        .unwrap_or(message);
    let _ = writeln!(stderr, "{cleaned}");
    if is_container_or_isolation_code(cleaned)
        && let Ok(rendered) = render_diagnostics_slice(&[cleaned])
    {
        let _ = writeln!(stderr, "{rendered}");
        if matches!(
            cleaned,
            "CONTAINER_RUNTIME_NOT_FOUND" | "CONTAINER_RUNTIME_UNAVAILABLE"
        ) {
            let _ = writeln!(
                stderr,
                "Tip: run 'assertledger doctor --container' to diagnose container readiness (on Windows with WSL2 Docker, set ASSERTLEDGER_CONTAINER_RUNTIME or pass --container-runtime '[\"wsl.exe\",\"-d\",\"Ubuntu\",\"--exec\",\"docker\"]')."
            );
        }
    }
    if let Some(link_refusal) = render_repository_link_refusal(cleaned, None) {
        let _ = writeln!(stderr, "{link_refusal}");
    }
    if is_validation_error_code(cleaned) {
        ExitCode::from(4)
    } else {
        ExitCode::from(5)
    }
}

fn render_link_assessment(assessment: Option<&RepositoryLinkAssessment>) -> Option<String> {
    let assessment = assessment?;
    if let Some((path, code)) = &assessment.refused {
        return Some(format!(
            "Link detail: {} ({code})",
            quote_repository_entry_str(path)
        ));
    }
    let mut lines = vec![format!(
        "Links outside every test closure: {}",
        assessment.omitted.len()
    )];
    for edge in assessment.unbounded.iter().take(20) {
        lines.push(format!(
            "Unbounded closure: {} ({})",
            quote_repository_entry_str(&edge.file),
            edge.reason
        ));
    }
    Some(lines.join("\n"))
}

fn is_ci_env_value(val: Option<&str>) -> bool {
    val.map(str::trim).is_some_and(|v| {
        !v.is_empty() && !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no")
    })
}

pub(crate) fn is_ci_or_non_interactive_env() -> bool {
    const CI_VARS: &[&str] = &[
        "CI",
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "CIRCLECI",
        "BUILDKITE",
        "TF_BUILD",
        "JENKINS_URL",
        "TRAVIS",
    ];
    if CI_VARS
        .iter()
        .any(|k| is_ci_env_value(std::env::var(k).ok().as_deref()))
    {
        return true;
    }
    std::env::var("TERM")
        .ok()
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("dumb"))
}

fn authorize_trusted_local(request: &Value) -> Value {
    let Some(obj) = request.as_object() else {
        return request.clone();
    };
    let Some(iso) = obj.get("isolation").and_then(Value::as_object) else {
        return request.clone();
    };
    let mut new_iso = iso.clone();
    new_iso.insert("acknowledgedUnsafeExecution".to_string(), Value::Bool(true));
    let mut new_obj = obj.clone();
    new_obj.insert("isolation".to_string(), Value::Object(new_iso));
    Value::Object(new_obj)
}

fn reorder_audit_result(mut value: Value) -> Value {
    let Some(mut obj) = value.as_object_mut().map(std::mem::take) else {
        return value;
    };
    let applied_excludes = obj.shift_remove("appliedExcludes");
    if let Some(Value::Array(modules)) = obj.get_mut("modules") {
        for item in modules.iter_mut() {
            if let Some(m) = item.as_object_mut() {
                let path_prefix = m.shift_remove("pathPrefix");
                let mut reordered = Map::new();
                if let Some(pp) = path_prefix {
                    reordered.insert("pathPrefix".to_string(), pp);
                }
                for (k, v) in std::mem::take(m) {
                    reordered.insert(k, v);
                }
                *m = reordered;
            }
        }
    }
    if let Some(ae) = applied_excludes {
        let mut reordered = Map::new();
        let mut inserted = false;
        for (k, v) in obj {
            let is_repo_digest = k == "repositoryDigest";
            reordered.insert(k, v);
            if is_repo_digest {
                reordered.insert("appliedExcludes".to_string(), ae.clone());
                inserted = true;
            }
        }
        if !inserted {
            reordered.insert("appliedExcludes".to_string(), ae);
        }
        Value::Object(reordered)
    } else {
        Value::Object(obj)
    }
}

fn optional_flag_eq(
    argv: &[String],
    name: &str,
    missing_code: Option<&str>,
) -> Result<Option<String>, String> {
    let eq_prefix = format!("{name}=");
    for (index, arg) in argv.iter().enumerate() {
        if arg == name {
            return match argv.get(index + 1) {
                Some(v) if !v.starts_with("--") => Ok(Some(v.clone())),
                _ => Err(missing_code.map_or_else(
                    || {
                        let suffix = name
                            .trim_start_matches("--")
                            .to_ascii_uppercase()
                            .replace('-', "_");
                        format!("MISSING_{suffix}")
                    },
                    ToOwned::to_owned,
                )),
            };
        }
        if let Some(val) = arg.strip_prefix(&eq_prefix) {
            if !val.is_empty() && !val.starts_with("--") {
                return Ok(Some(val.to_string()));
            }
            return Err(missing_code.map_or_else(
                || {
                    let suffix = name
                        .trim_start_matches("--")
                        .to_ascii_uppercase()
                        .replace('-', "_");
                    format!("MISSING_{suffix}")
                },
                ToOwned::to_owned,
            ));
        }
    }
    Ok(None)
}

fn gate_manifest_root(path: &Path) -> Option<PathBuf> {
    if path.file_name().and_then(|n| n.to_str()) != Some("last-manifest.json") {
        return None;
    }
    let parent = path.parent()?;
    if parent.file_name().and_then(|n| n.to_str()) != Some(".assertledger") {
        return None;
    }
    parent.parent().map(Path::to_path_buf)
}

fn write_utf8_no_bom_refusing_symlinks(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        if let Ok(meta) = fs::symlink_metadata(parent)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "Refused to write through symlink directory: {}",
                parent.display()
            ));
        }
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return Err(format!(
            "Refused to overwrite symlink or directory: {}",
            path.display()
        ));
    }
    fs::write(path, content.as_bytes()).map_err(|e| e.to_string())
}

pub(super) struct EngineExecCtx<'a, WOut, WErr> {
    pub(super) argv: &'a [String],
    pub(super) cwd: &'a Path,
    pub(super) stdin_cache: &'a mut Option<Vec<u8>>,
    pub(super) stdout: &'a mut WOut,
    pub(super) stderr: &'a mut WErr,
    pub(super) is_tty: bool,
    pub(super) use_color: bool,
}

impl<WOut, WErr> EngineExecCtx<'_, WOut, WErr> {
    pub(super) fn has_flag(&self, name: &str) -> bool {
        self.argv.iter().any(|a| a == name)
    }
}

fn dispatch_engine_command<WOut: Write, WErr: Write>(
    command: &str,
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
) -> Option<ExitCode> {
    if is_subcommand_help_request(ctx.argv) {
        let _ = ctx
            .stdout
            .write_all(subcommand_help_text(command).as_bytes());
        return Some(ExitCode::SUCCESS);
    }

    let positional = positional_arguments_str(ctx.argv, &[]);

    match command {
        "doctor" => handle_doctor_command(ctx),
        "setup" => handle_setup_command(ctx),
        "demo" => handle_demo_command(ctx),
        "connect" => handle_connect_or_disconnect_command(ctx, false),
        "disconnect" => handle_connect_or_disconnect_command(ctx, true),
        "analyze" => handle_analyze_command(ctx, &positional),
        "init" => handle_init_command(ctx),
        "audit" => handle_audit_command(ctx),
        "check" => handle_check_command(ctx),
        "import-witness" => handle_import_witness_command(ctx),
        "verify" => handle_verify_command(ctx),
        "qualify" => handle_qualify_command(ctx, &positional),
        "benchmark-acquire" => handle_benchmark_acquire_command(ctx, &positional),
        _ => None,
    }
}

#[cfg(test)]
fn handle_command(
    command: &str,
    argv: &[String],
    cwd: &Path,
    stdin_cache: &mut Option<Vec<u8>>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Option<ExitCode> {
    handle_command_with_tty(
        command,
        argv,
        cwd,
        stdin_cache,
        stdout,
        stderr,
        false,
        false,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn handle_command_with_tty(
    command: &str,
    argv: &[String],
    cwd: &Path,
    stdin_cache: &mut Option<Vec<u8>>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    is_tty: bool,
    use_color: bool,
) -> Option<ExitCode> {
    let mut ctx = EngineExecCtx {
        argv,
        cwd,
        stdin_cache,
        stdout,
        stderr,
        is_tty,
        use_color,
    };
    dispatch_engine_command(command, &mut ctx)
}

pub(crate) fn run(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    let argv = collect_command_argv(command, matches);
    let resolved = resolve_command(&argv)?;
    if !is_engine_command(&resolved) {
        return None;
    }
    let str_argv = argv_strings(&argv)?;

    let Ok(cwd) = std::env::current_dir() else {
        return None;
    };

    let mut stdin_cache: Option<Vec<u8>> = None;
    let is_tty = tty::stdout_is_terminal();
    let use_color = tty::color_enabled();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let mut ctx = EngineExecCtx {
        argv: &str_argv,
        cwd: &cwd,
        stdin_cache: &mut stdin_cache,
        stdout: &mut stdout,
        stderr: &mut stderr,
        is_tty,
        use_color,
    };
    dispatch_engine_command(&resolved, &mut ctx)
}

#[cfg(test)]
mod tests;
