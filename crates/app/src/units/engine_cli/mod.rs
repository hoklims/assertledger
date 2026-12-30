use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use assertledger_contracts::parsers::agentic::parse_agentic_benchmark_acquisition_request;
use assertledger_contracts::parsers::verification::{
    parse_verification_request, parse_verification_request_v2, parse_verification_request_v3,
    parse_verification_request_v4, parse_verification_request_v5, parse_verification_request_v6,
    parse_versioned_witness_import_request,
};
use assertledger_contracts::port::is_repository_exclude_name;
use assertledger_diagnostics::{
    quote_repository_entry_str, render_diagnostics_slice, render_repository_link_refusal,
};
use assertledger_engine::common::{
    canonicalize, compare_ordinal, json_stringify_string, node_realpath, portable_path_key,
    sha256_bytes, sha256_canonical, sha256_file_streaming, sha256_str,
};
use assertledger_engine::connection::{
    ClientConnectionArtifact, ClientConnectionArtifactState, ClientConnectionResult,
};
use assertledger_engine::container::{
    DEFAULT_CONTAINER_RUNTIME_COMMAND, parse_container_runtime_command, parse_container_transport,
};
use assertledger_engine::demo::{FixtureDemoResult, run_fixture_demo_with};
use assertledger_engine::engine::{
    RepositoryAuditOptions, RepositoryLinkAssessment, analyze_repository, assess_repository_links,
    audit_repository, effective_excludes,
};
use assertledger_engine::git_regression::{
    GitRegressionContainerOptions, GitRegressionOptions, render_git_regression_summary,
};
use assertledger_engine::plug::{
    HarnessSelection, plug_repository_with_gate, read_plug_gate_status,
};
use assertledger_engine::runtime_doctor::{InitConfigurationSummary, RuntimeDoctorResult};
use assertledger_engine::setup::{
    RepositorySetupArtifact, RepositorySetupResult, RepositorySetupRollback,
};
use assertledger_engine::test_closure::init_javascript_module_specifiers;
use assertledger_engine::witness_import::{
    DEFAULT_WITNESS_ENVIRONMENT_ALLOWLIST, WitnessImportIsolation, WitnessImportOptions,
};
use assertledger_engine_runtime::container::probe_container_runtime;
use assertledger_engine_runtime::git_regression::{
    GitRegressionExecOptions, discover_changed_regression_tests,
    is_auto_discoverable_regression_test_path, list_common_unchanged_git_files,
    qualify_git_regression_v2_with_exec, qualify_git_regression_with_exec,
};
use assertledger_engine_runtime::head_binding::{
    HeadBinding, bind_reference_to_head, declares_reference_commit,
};
use assertledger_engine_runtime::qualification::qualify_orchestration;
use assertledger_engine_runtime::runtime_doctor::doctor_repository_runtime_with_summary;
use assertledger_engine_runtime::verify::{
    VerifyCampaignOptions, verify_campaign, verify_campaign_with_diagnostics,
};
use assertledger_engine_runtime::witness_import::import_witness;
use clap::ArgMatches;
use serde_json::{Map, Value, json};

use crate::units::brief::{self, Lang};
use crate::units::cli_misc::{
    AGENTIC_BENCHMARK_ACQUISITION_REQUEST_FIELDS, QUALIFICATION_EXECUTION_REQUEST_FIELDS,
    format_v8_json_parse_error, format_zod_issues_json_object_error,
    format_zod_pretty_object_error,
};
use crate::units::prefs;
use crate::units::tty::{self, Style};
use crate::units::usage::USAGE;

/// Matches `MAXIMUM_JSON_INPUT_BYTES` in `src/cli.ts:134`.
const MAXIMUM_JSON_INPUT_BYTES: usize = 16 * 1024 * 1024;

const DEFAULT_EXCLUDES: &[&str] = &[".git", ".testforge", "node_modules"];
const INIT_CONFIG_FILE: &str = "assertledger.config.json";
const INIT_LOCK_FILE: &str = "assertledger.lock.json";
const INIT_MANAGED_FILES: &[&str] = &[INIT_CONFIG_FILE, INIT_LOCK_FILE];
const INIT_STATE_DIR: &str = ".assertledger";
const INIT_STATE_FILE: &str = "init-state.json";
const MAX_INIT_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
const MAX_INIT_TEST_SOURCE_BYTES: u64 = 256 * 1024;

const SETUP_LIMITATIONS: &[&str] = &[
    "Setup configures static initialization and a read-only client connection only.",
    "It does not authorize UNSANDBOXED execution, reload the client, or prove repository behavior.",
    "Setup has no cross-process filesystem lock. Concurrent edits can be overwritten during lock regeneration or removed between a rollback byte check and unlink; run only while the trusted repository tree is stable.",
];

static INIT_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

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

/// Resolves top-level command identically to `src/cli.ts:759-762`.
fn resolve_command(argv: &[OsString]) -> Option<String> {
    let first = argv.first().and_then(|arg| arg.to_str());
    if matches!(first, Some("--help" | "-h" | "--version" | "-v")) {
        return None;
    }
    argv.iter()
        .find(|arg| !arg.to_str().is_some_and(|text| text.starts_with("--")))
        .and_then(|arg| arg.to_str())
        .map(ToOwned::to_owned)
}

fn argv_strings(argv: &[OsString]) -> Option<Vec<String>> {
    argv.iter()
        .map(|arg| arg.to_str().map(ToOwned::to_owned))
        .collect()
}

fn positional_arguments(argv: &[String], value_flags: &[&str]) -> Vec<String> {
    let mut values = Vec::new();
    let mut index = 0;
    while index < argv.len() {
        let argument = &argv[index];
        if value_flags.contains(&argument.as_str()) {
            index += 2;
        } else {
            if !argument.starts_with("--") {
                values.push(argument.clone());
            }
            index += 1;
        }
    }
    values
}

fn optional_flag(
    argv: &[String],
    name: &str,
    missing_code: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(index) = argv.iter().position(|arg| arg == name) else {
        return Ok(None);
    };
    match argv.get(index + 1) {
        Some(v) if !v.starts_with("--") => Ok(Some(v.clone())),
        _ => {
            if let Some(code) = missing_code {
                Err(code.to_string())
            } else {
                let suffix = name
                    .trim_start_matches("--")
                    .to_ascii_uppercase()
                    .replace('-', "_");
                Err(format!("MISSING_{suffix}"))
            }
        }
    }
}

fn repeated_flag_values(argv: &[String], name: &str) -> Vec<String> {
    let mut values = Vec::new();
    for (index, argument) in argv.iter().enumerate() {
        if argument == name
            && let Some(val) = argv.get(index + 1)
        {
            values.push(val.clone());
        }
    }
    values
}

/// Lexical path resolution matching Node's `path.resolve(cwd, argument)`.
fn resolve_path_like_node(cwd: &Path, argument: &str) -> PathBuf {
    let input = Path::new(argument);
    let mut resolved = if input.is_absolute() {
        PathBuf::new()
    } else {
        cwd.to_path_buf()
    };

    for component in input.components() {
        match component {
            Component::Prefix(prefix) => {
                resolved = PathBuf::from(prefix.as_os_str());
            }
            Component::RootDir => {
                resolved.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(part) => {
                resolved.push(part);
            }
        }
    }
    resolved
}

fn explicit_assertledger_bin() -> Option<String> {
    std::env::var("ASSERTLEDGER_BIN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Reads an optional operator-controlled environment variable (never repository files).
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

enum InputOutcome {
    Value(Value),
    Exit(ExitCode),
}

fn read_json_input(
    argument: Option<&str>,
    cwd: &Path,
    stdin_cache: &mut Option<Vec<u8>>,
    stderr: &mut impl Write,
) -> InputOutcome {
    let raw_bytes = match argument {
        None | Some("-") => {
            if let Some(cached) = stdin_cache.as_ref() {
                cached.clone()
            } else {
                let mut buf = Vec::new();
                let mut limited = io::stdin()
                    .lock()
                    .take((MAXIMUM_JSON_INPUT_BYTES + 1) as u64);
                if let Err(err) = limited.read_to_end(&mut buf) {
                    let _ = writeln!(stderr, "{err}");
                    return InputOutcome::Exit(ExitCode::from(5));
                }
                *stdin_cache = Some(buf.clone());
                buf
            }
        }
        Some(path_arg) => {
            let resolved = resolve_path_like_node(cwd, path_arg);
            match fs::metadata(&resolved) {
                Ok(meta) => {
                    if meta.is_dir() {
                        let _ = writeln!(
                            stderr,
                            "EISDIR: illegal operation on a directory, read '{}'",
                            resolved.display()
                        );
                        return InputOutcome::Exit(ExitCode::from(5));
                    }
                    if meta.len() > MAXIMUM_JSON_INPUT_BYTES as u64 {
                        let _ = writeln!(stderr, "JSON_INPUT_TOO_LARGE");
                        return InputOutcome::Exit(ExitCode::from(4));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    let _ = writeln!(
                        stderr,
                        "ENOENT: no such file or directory, stat '{}'",
                        resolved.display()
                    );
                    return InputOutcome::Exit(ExitCode::from(5));
                }
                Err(err) => {
                    let _ = writeln!(stderr, "{err}");
                    return InputOutcome::Exit(ExitCode::from(5));
                }
            }
            match fs::read(&resolved) {
                Ok(bytes) => bytes,
                Err(err) => {
                    let _ = writeln!(stderr, "{err}");
                    return InputOutcome::Exit(ExitCode::from(5));
                }
            }
        }
    };

    if raw_bytes.len() > MAXIMUM_JSON_INPUT_BYTES {
        let _ = writeln!(stderr, "JSON_INPUT_TOO_LARGE");
        return InputOutcome::Exit(ExitCode::from(4));
    }

    let text = match String::from_utf8(raw_bytes) {
        Ok(text) => text,
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            return InputOutcome::Exit(ExitCode::from(4));
        }
    };
    if text.trim().is_empty() {
        let _ = writeln!(stderr, "JSON input is required");
        return InputOutcome::Exit(ExitCode::from(4));
    }

    match serde_json::from_str::<Value>(&text) {
        Ok(value) => InputOutcome::Value(value),
        Err(err) => {
            if let Some(message) = format_v8_json_parse_error(&text) {
                let _ = writeln!(stderr, "{message}");
            } else {
                let _ = writeln!(stderr, "{err}");
            }
            InputOutcome::Exit(ExitCode::from(4))
        }
    }
}

/// Normalizes integral `f64` JSON numbers so `serde_json::to_string` matches JS `JSON.stringify`.
fn normalize_js_numbers(value: &mut Value) {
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

fn write_json_value(stdout: &mut impl Write, value: &Value) -> ExitCode {
    let mut normalized = value.clone();
    normalize_js_numbers(&mut normalized);
    match serde_json::to_string(&normalized) {
        Ok(serialized) => {
            let _ = writeln!(stdout, "{serialized}");
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::from(5),
    }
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
    matches!(
        message,
        "DIAGNOSTIC_CODES_INVALID"
            | "CANDIDATE_BUDGET_EXCEEDED"
            | "CANDIDATE_BYTES_EXCEEDED"
            | "DUPLICATE_BASE_TEST_FILE"
            | "DUPLICATE_CANDIDATE_FILE_PATH"
            | "DUPLICATE_CANDIDATE_ID"
            | "DUPLICATE_CANDIDATE_ROOT"
            | "DUPLICATE_ENVIRONMENT_ALLOWLIST_ENTRY"
            | "DUPLICATE_WORLD_FILE_PATH"
            | "DUPLICATE_WORLD_ID"
            | "EXECUTION_BUDGET_EXCEEDED"
            | "FORBIDDEN_CANDIDATE_PATH"
            | "FORBIDDEN_WORLD_PATH"
            | "INVALID_ACCEPTED_TARGET_OUTCOMES"
            | "INVALID_ADAPTER"
            | "INVALID_ADAPTER_ARGUMENTS"
            | "INVALID_ADAPTER_EXECUTABLE"
            | "INVALID_BASE_TEST_FILES"
            | "INVALID_BUDGETS"
            | "INVALID_CANDIDATE"
            | "INVALID_CAMPAIGN_COLLECTIONS"
            | "INVALID_CANDIDATE_FILES"
            | "INVALID_CANDIDATE_ID"
            | "INVALID_CANDIDATE_ROOTS"
            | "INVALID_ENVIRONMENT_ALLOWLIST"
            | "INVALID_ENVIRONMENT_ALLOWLIST_ENTRY"
            | "INVALID_FILE_OVERLAY"
            | "INVALID_ISOLATION"
            | "INVALID_MAXIMUM_CANDIDATE_BYTES"
            | "INVALID_MAXIMUM_CANDIDATES"
            | "INVALID_MAXIMUM_EXECUTIONS"
            | "INVALID_MAXIMUM_OUTPUT_BYTES"
            | "INVALID_MAXIMUM_REPOSITORY_BYTES"
            | "INVALID_MAXIMUM_REPOSITORY_FILES"
            | "INVALID_MAXIMUM_SELECTED_CANDIDATES"
            | "INVALID_MAXIMUM_TOTAL_CANDIDATE_BYTES"
            | "INVALID_MAXIMUM_WORLD_OVERLAY_BYTES"
            | "INVALID_MAXIMUM_WORLDS"
            | "INVALID_MINIMUM_TARGET_WEIGHT_PERMILLE"
            | "INVALID_OVERLAY_CONTENT"
            | "INVALID_OVERLAY_PATH"
            | "INVALID_POLICY"
            | "INVALID_POLICY_VERSION"
            | "INVALID_REPOSITORY"
            | "INVALID_REPOSITORY_EXCLUDE"
            | "INVALID_REPOSITORY_ROOT"
            | "INVALID_REQUIRED_ATTEMPTS"
            | "INVALID_SCHEMA_VERSION"
            | "INVALID_TIMEOUT_MS"
            | "INVALID_TIMEOUT_MS_PER_EXECUTION"
            | "INVALID_WORLD"
            | "INVALID_WORLD_FILES"
            | "INVALID_WORLD_ID"
            | "INVALID_WORLD_KIND"
            | "INVALID_WORLD_REQUIRED"
            | "INVALID_WORLD_WEIGHT"
            | "INVALID_WORLDS"
            | "JSON_INPUT_TOO_LARGE"
            | "AGENTIC_PROFILE_SOURCE_INVALID"
            | "EVIDENCE_EXPORT_SOURCE_INVALID"
            | "AGENTIC_BENCHMARK_REFERENCE_WORLD_INVALID"
            | "AGENTIC_BENCHMARK_SOURCE_INVALID"
            | "AGENTIC_BENCHMARK_SOURCE_BINDING_INVALID"
            | "AGENTIC_BENCHMARK_ACQUISITION_REQUEST_INVALID"
            | "AGENTIC_BENCHMARK_ACQUISITION_IDENTITY_INVALID"
            | "BENCHMARK_PHASE_ACQUISITION_UNSUPPORTED_NODE_TEST"
            | "AGENTIC_PROFILE_V2_BENCHMARK_INVALID"
            | "AGENTIC_PROFILE_V2_COHORT_INVALID"
            | "NODE_TEST_EXECUTABLE_PROBE_FAILED"
            | "NODE_TEST_VERSION_UNSUPPORTED"
            | "BUN_TEST_EXECUTABLE_PROBE_FAILED"
            | "BUN_TEST_VERSION_UNSUPPORTED"
            | "BUN_TEST_PROFILE_PREFLIGHT_FAILED"
            | "BUN_TEST_CONTAINER_UNSUPPORTED"
            | "BUN_TEST_ASSET_CHANGED_DURING_CAMPAIGN"
            | "PORTABLE_PATH_COLLISION"
            | "REPOSITORY_BYTES_BUDGET_EXCEEDED"
            | "REPOSITORY_FILE_BUDGET_EXCEEDED"
            | "RESERVED_ENVIRONMENT_VARIABLE"
            | "SYMLINK_OVERLAY_PATH"
            | "TOTAL_CANDIDATE_BYTES_EXCEEDED"
            | "UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED"
            | "UNSAFE_NODE_TEST_ARGUMENT"
            | "UNSUPPORTED_ADAPTER"
            | "UNSUPPORTED_ISOLATION"
            | "UNSUPPORTED_REPOSITORY_SYMLINK"
            | "REPOSITORY_LINK_IN_TEST_CLOSURE"
            | "REPOSITORY_LINK_ESCAPES_ROOT"
            | "TEST_CLOSURE_UNBOUNDED"
            | "TEST_CLOSURE_PACKAGE_IMPORT_UNSUPPORTED"
            | "TEST_CLOSURE_TSCONFIG_EXTENDS_UNSUPPORTED"
            | "TEST_CLOSURE_BUNFIG_JSX_UNSUPPORTED"
            | "WINDOWS_NATIVE_HOST_REQUIRED"
            | "WINDOWS_NATIVE_EXECUTION_NOT_ACKNOWLEDGED"
            | "DESIGNATED_TEST_OVERLAID"
            | "DESIGNATED_TEST_FILE_MISSING"
            | "REPOSITORY_DEPENDENCIES_EXCLUDED"
            | "WITNESS_REPOSITORY_INVALID"
            | "WITNESS_TARGET_PATH_INVALID"
            | "WITNESS_TARGET_BASE_MISMATCH"
            | "WITNESS_TARGET_UNCHANGED"
            | "WITNESS_OUTPUT_INSIDE_REPOSITORY"
            | "WITNESS_OUTPUT_EXISTS"
            | "VERIFICATION_REQUEST_REPOSITORY_MISMATCH"
            | "WORLD_BUDGET_EXCEEDED"
            | "WORLD_OVERLAY_BYTES_EXCEEDED"
            | "EVIDENCE_CONTENTS_INVALID"
            | "SUBJECT_EVIDENCE_INVALID"
            | "Absolute paths and Windows ADS are forbidden"
            | "Ambiguous Unicode path segment must use NFC"
            | "Ambiguous Windows path segment"
            | "At least one safe root is required"
            | "Control or Windows-forbidden filename character"
            | "Path escapes the allowed roots"
            | "Path must be a non-empty relative path"
            | "Path traversal or ambiguous segments are forbidden"
            | "Reserved Windows device name"
            | "Safe roots must be strings"
    ) || message.starts_with("MISSING_")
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

// ---- STATIC REPOSITORY INIT / DOCTOR (full parity with `src/engine/index.ts:initializeRepository`) ----

const INIT_PACKAGE_MANAGERS: &[&str] =
    &["pnpm", "npm", "yarn", "bun", "cargo", "uv", "poetry", "pip"];
const INIT_FRAMEWORKS: &[&str] = &[
    "node:test",
    "vitest",
    "jest",
    "bun:test",
    "cargo:test",
    "pytest",
];

#[derive(Debug, Clone, Default)]
struct CliInitOptions {
    dry_run: bool,
    update: bool,
    max_test_source_bytes: Option<u64>,
    exclude: Option<Vec<String>>,
    framework: Option<String>,
    package_manager: Option<String>,
    adapter_config_path: Option<String>,
    test_command: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExistingConfigStatus {
    UpToDate,
    Outdated {
        reason_code: String,
        diff: Vec<String>,
        update_command: String,
    },
}

fn quote_cli_display_arg(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }
    let safe_bare = value.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '/' | '\\' | ':' | '-' | '_' | '@')
    });
    if safe_bare {
        value.to_string()
    } else {
        #[cfg(windows)]
        let escaped = value.replace('\'', "''");
        #[cfg(not(windows))]
        let escaped = value.replace('\'', "'\\''");
        format!("'{escaped}'")
    }
}

fn build_init_args(
    root_display: &str,
    options: &CliInitOptions,
    test_command_path: Option<&str>,
    include_update: bool,
) -> Vec<String> {
    let mut args = vec!["init".to_string(), root_display.to_string()];
    if let Some(ref fw) = options.framework {
        args.push("--framework".to_string());
        args.push(fw.clone());
    }
    if let Some(ref pm) = options.package_manager {
        args.push("--package-manager".to_string());
        args.push(pm.clone());
    }
    if let Some(ref ac) = options.adapter_config_path {
        args.push("--adapter-config".to_string());
        args.push(ac.clone());
    }
    if let Some(tcp) = test_command_path {
        args.push("--test-command-json".to_string());
        args.push(tcp.to_string());
    }
    if let Some(ref excludes) = options.exclude {
        for ex in excludes {
            args.push("--exclude".to_string());
            args.push(ex.clone());
        }
    }
    if include_update {
        args.push("--update".to_string());
    }
    args
}

fn format_init_command(
    root_display: &str,
    options: &CliInitOptions,
    test_command_path: Option<&str>,
    include_update: bool,
) -> String {
    let args = build_init_args(root_display, options, test_command_path, include_update);
    let rendered: Vec<String> = args.iter().map(|a| quote_cli_display_arg(a)).collect();
    format!("assertledger {}", rendered.join(" "))
}

fn format_init_update_command(
    root_display: &str,
    options: &CliInitOptions,
    test_command_path: Option<&str>,
) -> String {
    format_init_command(root_display, options, test_command_path, true)
}

fn compact_json_preview(val: &Value) -> String {
    match val {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => {
            if s.chars().count() > 48 {
                let head: String = s.chars().take(45).collect();
                format!("\"{head}...\"")
            } else {
                format!("\"{s}\"")
            }
        }
        Value::Array(arr) => format!("[{} item(s)]", arr.len()),
        Value::Object(map) => format!("{{{} field(s)}}", map.len()),
    }
}

fn summarize_string_array_diff(path: &str, old_arr: &[Value], new_arr: &[Value]) -> Option<String> {
    let old_strs: Vec<&str> = old_arr.iter().filter_map(Value::as_str).collect();
    let new_strs: Vec<&str> = new_arr.iter().filter_map(Value::as_str).collect();
    if old_strs.len() != old_arr.len() || new_strs.len() != new_arr.len() {
        return None;
    }
    let old_set: BTreeSet<&str> = old_strs.iter().copied().collect();
    let new_set: BTreeSet<&str> = new_strs.iter().copied().collect();
    let added: Vec<&str> = new_set.difference(&old_set).copied().collect();
    let removed: Vec<&str> = old_set.difference(&new_set).copied().collect();

    if added.is_empty() && removed.is_empty() {
        return Some(format!("{path}: order changed ({} entries)", new_arr.len()));
    }

    let mut parts = Vec::new();
    if !added.is_empty() {
        let preview = if added.len() <= 2 {
            format!(" ({})", added.join(", "))
        } else {
            format!(" ({}, ...)", added[..2].join(", "))
        };
        parts.push(format!("+{} added{preview}", added.len()));
    }
    if !removed.is_empty() {
        let preview = if removed.len() <= 2 {
            format!(" ({})", removed.join(", "))
        } else {
            format!(" ({}, ...)", removed[..2].join(", "))
        };
        parts.push(format!("-{} removed{preview}", removed.len()));
    }
    Some(format!(
        "{path}: {} -> {} entries ({})",
        old_arr.len(),
        new_arr.len(),
        parts.join(", ")
    ))
}

fn collect_object_diff(
    prefix: &str,
    old_obj: &Map<String, Value>,
    new_obj: &Map<String, Value>,
    depth: usize,
    out: &mut Vec<String>,
) {
    let mut keys: BTreeSet<&str> = BTreeSet::new();
    for k in old_obj.keys() {
        keys.insert(k.as_str());
    }
    for k in new_obj.keys() {
        keys.insert(k.as_str());
    }

    for key in keys {
        let path = if prefix.is_empty() {
            key.to_string()
        } else {
            format!("{prefix}.{key}")
        };
        match (old_obj.get(key), new_obj.get(key)) {
            (None, Some(new_val)) => {
                out.push(format!("+ {path}: {}", compact_json_preview(new_val)));
            }
            (Some(old_val), None) => {
                out.push(format!("- {path}: {}", compact_json_preview(old_val)));
            }
            (Some(old_val), Some(new_val)) if old_val != new_val => {
                if depth < 2
                    && let (Some(o_map), Some(n_map)) = (old_val.as_object(), new_val.as_object())
                {
                    collect_object_diff(&path, o_map, n_map, depth + 1, out);
                } else if let (Some(o_arr), Some(n_arr)) = (old_val.as_array(), new_val.as_array())
                    && let Some(line) = summarize_string_array_diff(&path, o_arr, n_arr)
                {
                    out.push(line);
                } else {
                    out.push(format!(
                        "{path}: {} -> {}",
                        compact_json_preview(old_val),
                        compact_json_preview(new_val)
                    ));
                }
            }
            _ => {}
        }
    }
}

/// Produces concise, deterministic human-readable diff lines between an existing
/// `assertledger.config.json` and the freshly detected initialization configuration.
fn summarize_config_diff(existing_raw: &str, proposed_raw: &str) -> Vec<String> {
    const MAX_LINES: usize = 8;
    let Ok(Value::Object(old_obj)) = serde_json::from_str::<Value>(existing_raw) else {
        return vec![format!(
            "{INIT_CONFIG_FILE}: invalid JSON -> valid generated configuration"
        )];
    };
    let Ok(Value::Object(new_obj)) = serde_json::from_str::<Value>(proposed_raw) else {
        return vec![format!(
            "{INIT_CONFIG_FILE}: content differs from generated configuration"
        )];
    };

    let mut lines = Vec::new();
    collect_object_diff("", &old_obj, &new_obj, 0, &mut lines);
    if lines.is_empty() {
        lines.push(format!(
            "{INIT_CONFIG_FILE}: formatting or key order differs from canonical configuration"
        ));
    } else if lines.len() > MAX_LINES {
        let extra = lines.len() - MAX_LINES;
        lines.truncate(MAX_LINES);
        lines.push(format!("... (+{extra} more change(s))"));
    }
    lines
}

fn is_affirmative_answer(answer: &str) -> bool {
    matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "o" | "oui" | "y" | "yes"
    )
}

fn is_updatable_config_reason(code: &str) -> bool {
    matches!(
        code,
        "CONFIG_CONFLICT" | "LOCK_INVALID" | "LOCK_CONFIG_MISMATCH"
    )
}

fn result_updatable_conflict_reasons(result: &Value) -> Vec<String> {
    match result.get("status").and_then(Value::as_str) {
        Some("CONFLICT") => {
            let codes: Vec<String> = result
                .get("reasonCodes")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            if codes.iter().any(|c| c == "INIT_MANAGED_PATH_UNSAFE") {
                return Vec::new();
            }
            codes
                .into_iter()
                .filter(|c| is_updatable_config_reason(c))
                .collect()
        }
        Some("WOULD_CREATE") => {
            let actions = result
                .get("actions")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let lock_only_drift = !actions.is_empty()
                && actions.iter().all(|a| {
                    a.get("path").and_then(Value::as_str) == Some(INIT_LOCK_FILE)
                        && matches!(
                            a.get("kind").and_then(Value::as_str),
                            Some("REGENERATE" | "CREATE")
                        )
                });
            if lock_only_drift {
                vec!["LOCK_DRIFT".to_string()]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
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

fn read_bounded_utf8(path: &Path, max_bytes: u64) -> io::Result<String> {
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds {max_bytes}-byte inspection limit"),
        ));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

struct InitOperatorMarker {
    explicit_test_command: bool,
    adapter_config_path: Option<String>,
}

fn read_init_operator_marker(
    root: &Path,
    expected_config_digest: &str,
) -> Option<InitOperatorMarker> {
    let state_dir = root.join(INIT_STATE_DIR);
    let dir_meta = fs::symlink_metadata(&state_dir).ok()?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return None;
    }
    let state_path = state_dir.join(INIT_STATE_FILE);
    let meta = fs::symlink_metadata(&state_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 64 * 1024 {
        return None;
    }
    let raw = fs::read_to_string(&state_path).ok()?;
    let val = serde_json::from_str::<Value>(&raw).ok()?;
    if val.get("configDigest").and_then(Value::as_str) != Some(expected_config_digest) {
        return None;
    }
    let explicit_test_command =
        val.get("explicitTestCommand").and_then(Value::as_bool) == Some(true);
    let adapter_config_path = val
        .get("adapterConfigPath")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from);
    Some(InitOperatorMarker {
        explicit_test_command,
        adapter_config_path,
    })
}

fn sync_init_operator_marker(
    root: &Path,
    config_digest: &str,
    explicit_test_command: bool,
    adapter_config_path: Option<&str>,
) {
    let state_dir = root.join(INIT_STATE_DIR);
    let state_path = state_dir.join(INIT_STATE_FILE);
    if let Ok(meta) = fs::symlink_metadata(&state_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return;
        }
    } else if (!explicit_test_command && adapter_config_path.is_none())
        || fs::create_dir_all(&state_dir).is_err()
    {
        return;
    }
    if !explicit_test_command && adapter_config_path.is_none() {
        if let Ok(meta) = fs::symlink_metadata(&state_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            let _ = fs::remove_file(&state_path);
        }
        return;
    }
    if let Ok(meta) = fs::symlink_metadata(&state_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return;
    }
    let payload = json!({
        "schemaVersion": "1.0.0",
        "configDigest": config_digest,
        "explicitTestCommand": explicit_test_command,
        "adapterConfigPath": adapter_config_path,
    });
    if let Ok(text) = init_json_bytes(&payload) {
        let tmp = state_dir.join(format!(
            ".init-state-{}-{}.tmp",
            std::process::id(),
            INIT_WRITE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        if fs::write(&tmp, text.as_bytes()).is_ok() && fs::rename(&tmp, &state_path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
}

fn recover_operator_init_options(root: &Path) -> CliInitOptions {
    let mut opts = CliInitOptions {
        dry_run: true,
        update: false,
        ..CliInitOptions::default()
    };

    let Ok(cfg_raw) = fs::read_to_string(root.join(INIT_CONFIG_FILE)) else {
        return opts;
    };
    let Ok(cfg_val) = serde_json::from_str::<Value>(&cfg_raw) else {
        return opts;
    };
    let Some(cfg_obj) = cfg_val.as_object() else {
        return opts;
    };

    let lock_val = fs::read_to_string(root.join(INIT_LOCK_FILE))
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());

    let cfg_digest = sha256_canonical(&cfg_val).ok();
    let marker = cfg_digest
        .as_deref()
        .and_then(|d| read_init_operator_marker(root, d));
    let lock_matches_config = lock_val
        .as_ref()
        .and_then(|v| v.get("configDigest"))
        .and_then(Value::as_str)
        .is_some_and(|expected| cfg_digest.as_deref() == Some(expected));

    // Recover `--adapter-config` from the configDigest-verified marker first (independent of
    // `assertledger.lock.json` so lock repair preserves custom adapters), falling back to
    // lockfile `ADAPTER_CONFIG` evidence for legacy repositories.
    if let Some(path) = marker.as_ref().and_then(|m| m.adapter_config_path.clone()) {
        opts.adapter_config_path = Some(path);
    } else if lock_matches_config
        && let Some(evidence) = lock_val
            .as_ref()
            .and_then(|v| v.get("evidence"))
            .and_then(Value::as_array)
    {
        for entry in evidence {
            if entry.get("kind").and_then(Value::as_str) == Some("ADAPTER_CONFIG")
                && let Some(path) = entry.get("path").and_then(Value::as_str)
                && !path.is_empty()
            {
                opts.adapter_config_path = Some(path.to_string());
                break;
            }
        }
    }

    // Preserve an operator-supplied `--test-command-json` ONLY when:
    // 1. Explicitly recorded in `.assertledger/init-state.json` for this exact configDigest
    //    (works independently of `assertledger.lock.json`, so repairing a missing/invalid lock
    //    or bumping `package.json` never clobbers the custom command), OR
    // 2. Legacy fallback (no state file): `lock_matches_config` AND `package.json` evidence
    //    digest is byte-for-byte unchanged AND recorded `testCommand` differs from `scripts.test`
    //    (proving the command did not come from `scripts.test`).
    // If `scripts.test` changed on a non-override repository, neither condition holds, so
    // the new `scripts.test` is detected cleanly instead of preserving a stale command.
    if let Some(cfg_cmd) = cfg_obj.get("testCommand")
        && let Some(parsed_cfg_cmd) = safe_init_command(cfg_cmd)
    {
        let explicitly_recorded = marker.as_ref().is_some_and(|m| m.explicit_test_command);
        let legacy_unchanged_override = if explicitly_recorded || !lock_matches_config {
            false
        } else {
            let pkg_evidence_unchanged = lock_val
                .as_ref()
                .and_then(|v| v.get("evidence"))
                .and_then(Value::as_array)
                .is_none_or(|ev| {
                    ev.iter()
                        .find(|e| e.get("path").and_then(Value::as_str) == Some("package.json"))
                        .is_none_or(|e| {
                            let expected = e.get("digest").and_then(Value::as_str);
                            let actual = sha256_file_streaming(&root.join("package.json")).ok();
                            expected.is_some() && expected == actual.as_deref()
                        })
                });
            let pkg_script_cmd =
                read_bounded_utf8(&root.join("package.json"), MAX_INIT_MANIFEST_BYTES)
                    .ok()
                    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                    .and_then(|v| {
                        v.get("scripts")
                            .and_then(|s| s.get("test"))
                            .and_then(Value::as_str)
                            .and_then(parse_init_script)
                    });
            pkg_evidence_unchanged && pkg_script_cmd.as_ref() != Some(&parsed_cfg_cmd)
        };

        if explicitly_recorded || legacy_unchanged_override {
            opts.test_command = Some(cfg_cmd.clone());
        }
    }

    opts
}

fn resolve_existing_config_init_options(
    root: &Path,
) -> Option<(CliInitOptions, Value, Vec<String>)> {
    if !root.join(INIT_CONFIG_FILE).is_file() {
        return None;
    }
    let root_str = root.to_string_lossy().into_owned();
    let mut opts = recover_operator_init_options(root);
    opts.max_test_source_bytes = Some(MAX_INIT_TEST_SOURCE_BYTES);
    let mut diff = Vec::new();
    let Ok((mut result, _)) = initialize_repository_cli(&root_str, &opts, &mut diff) else {
        return None;
    };

    // On polyglot or lockfile-less repositories where an operator previously supplied
    // `--framework` or `--package-manager`, replay those recorded choices when default
    // detection is ambiguous or undetected (up to 2 passes since PM resolves before FW).
    if let Ok(cfg_raw) = fs::read_to_string(root.join(INIT_CONFIG_FILE))
        && let Ok(Value::Object(cfg_obj)) = serde_json::from_str::<Value>(&cfg_raw)
    {
        for _ in 0..2 {
            let current_reasons: Vec<String> = result
                .get("reasonCodes")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let needs_pm_replay = opts.package_manager.is_none()
                && current_reasons.iter().any(|c| {
                    matches!(
                        c.as_str(),
                        "PACKAGE_MANAGER_AMBIGUOUS" | "PACKAGE_MANAGER_UNDETECTED"
                    )
                });
            let needs_fw_replay = opts.framework.is_none()
                && current_reasons
                    .iter()
                    .any(|c| matches!(c.as_str(), "FRAMEWORK_AMBIGUOUS" | "FRAMEWORK_UNDETECTED"));
            let mut retried = false;
            if needs_pm_replay
                && let Some(pm) = cfg_obj.get("packageManager").and_then(Value::as_str)
                && is_init_package_manager(pm)
            {
                opts.package_manager = Some(pm.to_string());
                retried = true;
            }
            if needs_fw_replay
                && let Some(fw) = cfg_obj.get("framework").and_then(Value::as_str)
                && is_init_framework(fw)
            {
                opts.framework = Some(fw.to_string());
                retried = true;
            }
            if !retried {
                break;
            }
            diff.clear();
            match initialize_repository_cli(&root_str, &opts, &mut diff) {
                Ok((res2, _)) => result = res2,
                Err(_) => break,
            }
        }
    }

    Some((opts, result, diff))
}

pub(crate) fn check_existing_config_status(
    root: &Path,
    repo_display: &str,
) -> Option<ExistingConfigStatus> {
    let (opts, result, mut diff) = resolve_existing_config_init_options(root)?;
    let status = result.get("status").and_then(Value::as_str)?;
    if status == "UNCHANGED" {
        return Some(ExistingConfigStatus::UpToDate);
    }
    let update_command = format_init_update_command(repo_display, &opts, None);
    if status == "WOULD_CREATE" {
        if diff.is_empty() {
            diff.push(format!(
                "{INIT_LOCK_FILE}: repository evidence changed -> regenerate lockfile"
            ));
        }
        return Some(ExistingConfigStatus::Outdated {
            reason_code: "LOCK_DRIFT".to_string(),
            diff,
            update_command,
        });
    }
    let reasons = result_updatable_conflict_reasons(&result);
    if let Some(first_reason) = reasons.into_iter().next() {
        return Some(ExistingConfigStatus::Outdated {
            reason_code: first_reason,
            diff,
            update_command,
        });
    }
    None
}

/// Applies an atomic in-place update of `assertledger.config.json` and `assertledger.lock.json`,
/// preserving recorded operator overrides (`--framework`, `--package-manager`, custom test command,
/// adapter config). Returns `Ok(true)` when updated/unchanged, `Ok(false)` when update cannot proceed.
pub(crate) fn apply_existing_config_update(root: &Path) -> Result<bool, String> {
    let Some((mut opts, _, _)) = resolve_existing_config_init_options(root) else {
        return Ok(false);
    };
    opts.dry_run = false;
    opts.update = true;
    opts.max_test_source_bytes = Some(MAX_INIT_TEST_SOURCE_BYTES);
    let root_str = root.to_string_lossy().into_owned();
    let mut diff = Vec::new();
    let (updated, _) = initialize_repository_cli(&root_str, &opts, &mut diff)?;
    let status = updated.get("status").and_then(Value::as_str).unwrap_or("");
    Ok(matches!(status, "CREATED" | "UPDATED" | "UNCHANGED"))
}

fn is_init_package_manager(value: &str) -> bool {
    INIT_PACKAGE_MANAGERS.contains(&value)
}

fn is_init_framework(value: &str) -> bool {
    INIT_FRAMEWORKS.contains(&value)
}

fn init_empty_detections(reason_codes: &[&str]) -> Value {
    let mut sorted: Vec<&str> = reason_codes.to_vec();
    sorted.sort_unstable();
    json!({
        "packageManager": Value::Null,
        "framework": Value::Null,
        "testCommand": Value::Null,
        "ciProviders": [],
        "adapterRecommendation": "unavailable",
        "reasonCodes": sorted,
    })
}

fn init_terminal_result(status: &str, detections: Value, reason_codes: &[String]) -> Value {
    let rec = detections
        .get("adapterRecommendation")
        .and_then(Value::as_str);
    let pm = detections.get("packageManager").and_then(Value::as_str);
    let fw = detections.get("framework").and_then(Value::as_str);
    let schema_ver = if matches!(rec, Some("cargo-test" | "vitest"))
        || pm == Some("cargo")
        || fw == Some("cargo:test")
    {
        "4.0.0"
    } else if rec == Some("bun-test") {
        "2.0.0"
    } else {
        "1.0.0"
    };
    let mut dedup_reasons: Vec<String> = reason_codes.to_vec();
    dedup_reasons.sort_by(|a, b| compare_ordinal(a, b));
    dedup_reasons.dedup();

    let mut det = detections;
    if let Some(arr) = det.get_mut("reasonCodes").and_then(Value::as_array_mut) {
        let mut codes: Vec<String> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect();
        codes.sort_by(|a, b| compare_ordinal(a, b));
        codes.dedup();
        *arr = codes.into_iter().map(Value::String).collect();
    }

    json!({
        "schemaVersion": schema_ver,
        "status": status,
        "reasonCodes": dedup_reasons,
        "detections": det,
        "actions": [],
        "files": [],
        "requiredOperatorInputs": ["worlds", "candidates"],
        "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
    })
}

fn init_ci_provider(file: &str) -> Option<&'static str> {
    if file.starts_with(".github/workflows/") {
        Some("github-actions")
    } else if file == ".gitlab-ci.yml" {
        Some("gitlab-ci")
    } else if file == "azure-pipelines.yml" {
        Some("azure-pipelines")
    } else if file == ".circleci/config.yml" {
        Some("circleci")
    } else {
        None
    }
}

fn is_js_ts_ext(ext: &str) -> bool {
    matches!(ext, "js" | "cjs" | "mjs" | "ts" | "cts" | "mts" | "tsx")
}

fn is_js_ts_test_source(file: &str) -> bool {
    let base = file.rsplit('/').next().unwrap_or(file);
    let Some((stem, ext)) = base.rsplit_once('.') else {
        return false;
    };
    if !is_js_ts_ext(ext) && ext != "py" {
        return false;
    }
    stem.starts_with("test") || stem.ends_with(".test") || stem.ends_with(".spec")
}

fn init_node_test_source(file: &str) -> bool {
    let base = file.rsplit('/').next().unwrap_or(file);
    let Some((stem, ext)) = base.rsplit_once('.') else {
        return false;
    };
    matches!(ext, "js" | "cjs" | "mjs" | "ts" | "cts" | "mts")
        && stem.ends_with(".test")
        && stem.len() > ".test".len()
}

fn init_bun_test_source(file: &str) -> bool {
    let base = file.rsplit('/').next().unwrap_or(file);
    let Some((stem, ext)) = base.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "js" | "cjs" | "mjs" | "jsx" | "ts" | "cts" | "mts" | "tsx"
    ) && ((stem.ends_with(".test") && stem.len() > ".test".len())
        || (stem.ends_with(".spec") && stem.len() > ".spec".len()))
}

fn init_evidence_kind(file: &str) -> Option<&'static str> {
    if matches!(
        file,
        "package.json" | "pyproject.toml" | "requirements.txt" | "Cargo.toml"
    ) {
        return Some("PACKAGE_MANIFEST");
    }
    if matches!(
        file,
        "pnpm-lock.yaml"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "bun.lock"
            | "bun.lockb"
            | "Cargo.lock"
            | "uv.lock"
            | "poetry.lock"
            | "Pipfile.lock"
    ) {
        return Some("LOCKFILE");
    }
    if init_ci_provider(file).is_some() {
        return Some("CI_CONFIG");
    }
    if is_js_ts_test_source(file) {
        return Some("TEST_SOURCE");
    }
    None
}

fn safe_init_command(value: &Value) -> Option<(String, Vec<String>)> {
    let obj = value.as_object()?;
    let executable = obj.get("executable")?.as_str()?;
    let args_arr = obj.get("arguments")?.as_array()?;
    let mut args = Vec::with_capacity(args_arr.len());
    for item in args_arr {
        args.push(item.as_str()?.to_string());
    }
    if executable.is_empty()
        || executable.len() > 512
        || args.len() > 100
        || args.iter().any(|a| a.len() > 1_024)
        || is_unsafe_command_token(executable, true)
        || args.iter().any(|a| is_unsafe_command_token(a, false))
    {
        return None;
    }
    Some((executable.to_string(), args))
}

fn is_unsafe_command_token(token: &str, check_shell_chars: bool) -> bool {
    let bytes = token.as_bytes();
    let starts_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let starts_slash = matches!(bytes.first(), Some(b'\\' | b'/'));
    if starts_drive || starts_slash || Path::new(token).is_absolute() {
        return true;
    }
    if check_shell_chars
        && token
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '<' | '>' | '`'))
    {
        return true;
    }
    token.chars().any(|c| {
        let cp = c as u32;
        cp <= 0x1F || cp == 0x7F
    })
}

fn parse_init_script(script: &str) -> Option<(String, Vec<String>)> {
    if script.trim() != script
        || script.is_empty()
        || script.chars().any(|c| {
            matches!(
                c,
                ';' | '&' | '|' | '<' | '>' | '`' | '\r' | '\n' | '\'' | '"'
            )
        })
    {
        return None;
    }
    let mut parts = script.split_whitespace();
    let executable = parts.next()?;
    let arguments: Vec<Value> = parts.map(|p| Value::String(p.to_string())).collect();
    safe_init_command(&json!({ "executable": executable, "arguments": arguments }))
}

fn configured_repository_excludes(root: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(root.join(INIT_CONFIG_FILE)) else {
        return Vec::new();
    };
    let Ok(parsed) = serde_json::from_str::<Value>(&text) else {
        return Vec::new();
    };
    parsed
        .get("repository")
        .and_then(|r| r.get("exclude"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

fn configured_repository_framework(root: &Path) -> Option<String> {
    let text = fs::read_to_string(root.join(INIT_CONFIG_FILE)).ok()?;
    let parsed = serde_json::from_str::<Value>(&text).ok()?;
    parsed
        .get("framework")
        .and_then(Value::as_str)
        .map(String::from)
}

fn init_json_bytes(value: &Value) -> Result<String, String> {
    Ok(format!("{}\n", canonicalize(value)?))
}

fn compare_portable_paths(left: &str, right: &str) -> std::cmp::Ordering {
    let lk = portable_path_key(left).unwrap_or_else(|_| left.to_string());
    let rk = portable_path_key(right).unwrap_or_else(|_| right.to_string());
    compare_ordinal(&lk, &rk)
}

fn read_managed_file(root: &Path, file: &str) -> Result<ManagedFileState, String> {
    let p = root.join(file);
    match fs::symlink_metadata(&p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(ManagedFileState::Absent),
        Err(e) => Err(e.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                Ok(ManagedFileState::Unsafe)
            } else {
                let text = fs::read_to_string(&p).map_err(|e| e.to_string())?;
                Ok(ManagedFileState::File(text))
            }
        }
    }
}

enum ManagedFileState {
    Absent,
    File(String),
    Unsafe,
}

fn initialize_repository_cli(
    requested_root: &str,
    options: &CliInitOptions,
    config_diff_out: &mut Vec<String>,
) -> Result<(Value, Option<RepositoryLinkAssessment>), String> {
    let root = match node_realpath(Path::new(requested_root)) {
        Ok(p) if fs::metadata(&p).map(|m| m.is_dir()).unwrap_or(false) => p,
        _ => {
            return Ok((
                init_terminal_result(
                    "CONFLICT",
                    init_empty_detections(&["REPOSITORY_ROOT_INVALID"]),
                    &["REPOSITORY_ROOT_INVALID".to_string()],
                ),
                None,
            ));
        }
    };

    let declared_excludes = match &options.exclude {
        Some(ex) => ex.clone(),
        None => configured_repository_excludes(&root),
    };
    if let Some(ex) = &options.exclude
        && ex
            .iter()
            .any(|entry| !is_repository_exclude_name(entry.clone()).unwrap_or(false))
    {
        return Ok((
            init_terminal_result(
                "CONFLICT",
                init_empty_detections(&["INVALID_REPOSITORY_EXCLUDE"]),
                &["INVALID_REPOSITORY_EXCLUDE".to_string()],
            ),
            None,
        ));
    }
    let mut repo_exclude_set: BTreeSet<String> =
        DEFAULT_EXCLUDES.iter().map(|s| (*s).to_string()).collect();
    for entry in &declared_excludes {
        repo_exclude_set.insert(entry.clone());
    }
    let mut repository_exclude: Vec<String> = repo_exclude_set.into_iter().collect();
    repository_exclude.sort_by(|a, b| compare_ordinal(a, b));
    if repository_exclude.len() > 1_000 {
        return Ok((
            init_terminal_result(
                "CONFLICT",
                init_empty_detections(&["INVALID_REPOSITORY_EXCLUDE"]),
                &["INVALID_REPOSITORY_EXCLUDE".to_string()],
            ),
            None,
        ));
    }

    let mut inv_exclude_list: Vec<String> = INIT_MANAGED_FILES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    inv_exclude_list.extend(repository_exclude.iter().cloned());
    let inv_excludes = effective_excludes(&inv_exclude_list)?;
    let resilient = assertledger_engine::scan::walk_files_resilient(&root, &inv_excludes)?;
    if !resilient.unreadable_paths.is_empty() {
        if !options.dry_run {
            let first = &resilient.unreadable_paths[0];
            return Err(format!("{}: {}", first.path, first.reason));
        }
        let preview: Vec<String> = resilient
            .unreadable_paths
            .iter()
            .take(3)
            .map(|u| format!("{} ({})", u.path, u.reason))
            .collect();
        let extra = resilient.unreadable_paths.len().saturating_sub(3);
        let suffix = if extra > 0 {
            format!(" (+{extra})")
        } else {
            String::new()
        };
        let _ = writeln!(
            io::stderr(),
            "Note: skipped {} unreadable path(s) during doctor scan: {}{}",
            resilient.unreadable_paths.len(),
            preview.join(", "),
            suffix
        );
    }
    let inventory = assertledger_engine::engine::RepositoryInventory {
        files: resilient.files,
        directories: Vec::new(),
        links: resilient.links,
        total_bytes: 0,
    };

    let candidate_roots = ["tests/candidates"];
    let outside_candidate_roots = |file: &str| -> bool {
        let file_key = portable_path_key(file).unwrap_or_else(|_| file.to_lowercase());
        !candidate_roots.iter().any(|cr| {
            let root_key = portable_path_key(cr).unwrap_or_else(|_| cr.to_lowercase());
            file_key == root_key || file_key.starts_with(&format!("{root_key}/"))
        })
    };

    let mut in_scope_files: Vec<String> = inventory
        .files
        .iter()
        .filter(|f| outside_candidate_roots(f))
        .cloned()
        .collect();

    let mut manifest_contents: HashMap<String, String> = HashMap::new();
    let mut test_specifiers: HashMap<String, Vec<String>> = HashMap::new();
    let mut evidence_digests: HashMap<String, String> = HashMap::new();
    let mut unreadable_evidence: BTreeSet<String> = BTreeSet::new();
    for file in &in_scope_files {
        let ev_kind = init_evidence_kind(file);
        if ev_kind.is_some() || file == "package.json" || file == "pyproject.toml" {
            let full_path = root.join(file);
            let is_manifest = ev_kind == Some("PACKAGE_MANIFEST")
                || file == "package.json"
                || file == "pyproject.toml";
            let is_js_test = ev_kind == Some("TEST_SOURCE")
                && matches!(
                    Path::new(&file.to_ascii_lowercase())
                        .extension()
                        .and_then(|e| e.to_str()),
                    Some("js" | "cjs" | "mjs" | "jsx" | "ts" | "cts" | "mts" | "tsx")
                );

            if is_js_test && options.max_test_source_bytes.is_none() {
                // Single read for both SHA-256 digest and JS/TS import specifier scanning.
                let bytes = match fs::read(&full_path) {
                    Ok(b) => b,
                    Err(e) if options.dry_run => {
                        let _ = writeln!(
                            io::stderr(),
                            "Note: skipped unreadable evidence file during doctor scan: {file} ({e})"
                        );
                        unreadable_evidence.insert(file.clone());
                        continue;
                    }
                    Err(e) => return Err(format!("{file}: {e}")),
                };
                evidence_digests.insert(file.clone(), sha256_bytes(&bytes));
                let text = String::from_utf8_lossy(&bytes);
                if let Ok(specs) = init_javascript_module_specifiers(&text, file) {
                    let relevant: Vec<String> = specs
                        .into_iter()
                        .filter(|s| {
                            s == "node:test"
                                || s == "bun:test"
                                || s == "vitest"
                                || s.starts_with("@vitest/")
                                || s == "jest"
                                || s.starts_with("@jest/")
                        })
                        .collect();
                    if !relevant.is_empty() {
                        test_specifiers.insert(file.clone(), relevant);
                    }
                }
                continue;
            }

            let digest = match sha256_file_streaming(&full_path) {
                Ok(d) => d,
                Err(e) if options.dry_run => {
                    let _ = writeln!(
                        io::stderr(),
                        "Note: skipped unreadable evidence file during doctor scan: {file} ({e})"
                    );
                    unreadable_evidence.insert(file.clone());
                    continue;
                }
                Err(e) => return Err(format!("{file}: {e}")),
            };
            evidence_digests.insert(file.clone(), digest);

            if is_manifest {
                let text = match read_bounded_utf8(&full_path, MAX_INIT_MANIFEST_BYTES) {
                    Ok(t) => t,
                    Err(_) if options.dry_run => {
                        unreadable_evidence.insert(file.clone());
                        continue;
                    }
                    Err(e) => return Err(format!("{file}: {e}")),
                };
                manifest_contents.insert(file.clone(), text);
            } else if is_js_test {
                let read_res = match options.max_test_source_bytes {
                    Some(limit) => read_bounded_utf8(&full_path, limit),
                    None => fs::read(&full_path).map(|b| String::from_utf8_lossy(&b).into_owned()),
                };
                let text = match read_res {
                    Ok(t) => t,
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                        return Err(format!("{file}: {e}"));
                    }
                    Err(_) if options.dry_run => {
                        unreadable_evidence.insert(file.clone());
                        continue;
                    }
                    Err(e) => return Err(format!("{file}: {e}")),
                };
                if let Ok(specs) = init_javascript_module_specifiers(&text, file) {
                    let relevant: Vec<String> = specs
                        .into_iter()
                        .filter(|s| {
                            s == "node:test"
                                || s == "bun:test"
                                || s == "vitest"
                                || s.starts_with("@vitest/")
                                || s == "jest"
                                || s.starts_with("@jest/")
                        })
                        .collect();
                    if !relevant.is_empty() {
                        test_specifiers.insert(file.clone(), relevant);
                    }
                }
            }
        }
    }
    if !unreadable_evidence.is_empty() {
        in_scope_files.retain(|f| !unreadable_evidence.contains(f));
    }

    let package_doc: Option<Map<String, Value>> = match manifest_contents.get("package.json") {
        None => None,
        Some(raw) => match serde_json::from_str::<Value>(raw) {
            Ok(Value::Object(obj)) => Some(obj),
            _ => {
                return Ok((
                    init_terminal_result(
                        "CONFLICT",
                        init_empty_detections(&["PACKAGE_MANIFEST_INVALID"]),
                        &["PACKAGE_MANIFEST_INVALID".to_string()],
                    ),
                    None,
                ));
            }
        },
    };

    let mut manager_facts: BTreeSet<String> = BTreeSet::new();
    if let Some(pm_val) = package_doc.as_ref().and_then(|d| d.get("packageManager")) {
        if let Some(pm_str) = pm_val.as_str() {
            let id = pm_str.split('@').next().unwrap_or("");
            if !is_init_package_manager(id) {
                return Ok((
                    init_terminal_result(
                        "CONFLICT",
                        init_empty_detections(&["PACKAGE_MANAGER_INVALID"]),
                        &["PACKAGE_MANAGER_INVALID".to_string()],
                    ),
                    None,
                ));
            }
            manager_facts.insert(id.to_string());
        } else {
            return Ok((
                init_terminal_result(
                    "CONFLICT",
                    init_empty_detections(&["PACKAGE_MANAGER_INVALID"]),
                    &["PACKAGE_MANAGER_INVALID".to_string()],
                ),
                None,
            ));
        }
    }

    let lockfile_table: &[(&str, &[&str])] = &[
        ("pnpm", &["pnpm-lock.yaml"]),
        ("npm", &["package-lock.json", "npm-shrinkwrap.json"]),
        ("yarn", &["yarn.lock"]),
        ("bun", &["bun.lock", "bun.lockb"]),
        ("cargo", &["Cargo.lock", "Cargo.toml"]),
        ("uv", &["uv.lock"]),
        ("poetry", &["poetry.lock"]),
        ("pip", &["Pipfile.lock", "requirements.txt"]),
    ];
    for &(manager, files) in lockfile_table {
        if files
            .iter()
            .any(|lf| in_scope_files.iter().any(|f| f == lf))
        {
            manager_facts.insert(manager.to_string());
        }
    }
    if let Some(pyproject) = manifest_contents.get("pyproject.toml") {
        if pyproject.contains("[tool.uv]") {
            manager_facts.insert("uv".to_string());
        }
        if pyproject.contains("[tool.poetry]") {
            manager_facts.insert("poetry".to_string());
        }
    }

    if let Some(override_pm) = &options.package_manager
        && !is_init_package_manager(override_pm)
    {
        return Ok((
            init_terminal_result(
                "CONFLICT",
                init_empty_detections(&["PACKAGE_MANAGER_OVERRIDE_INVALID"]),
                &["PACKAGE_MANAGER_OVERRIDE_INVALID".to_string()],
            ),
            None,
        ));
    }

    if (manager_facts.len() > 1 && options.package_manager.is_none())
        || (options.package_manager.is_some()
            && !manager_facts.is_empty()
            && options
                .package_manager
                .as_ref()
                .is_some_and(|pm| !manager_facts.contains(pm)))
    {
        return Ok((
            init_terminal_result(
                "CONFLICT",
                init_empty_detections(&["PACKAGE_MANAGER_AMBIGUOUS"]),
                &["PACKAGE_MANAGER_AMBIGUOUS".to_string()],
            ),
            None,
        ));
    }

    let package_manager = options
        .package_manager
        .clone()
        .or_else(|| manager_facts.iter().next().cloned());

    let Some(package_manager) = package_manager else {
        return Ok((
            init_terminal_result(
                "CONFLICT",
                init_empty_detections(&["PACKAGE_MANAGER_UNDETECTED"]),
                &["PACKAGE_MANAGER_UNDETECTED".to_string()],
            ),
            None,
        ));
    };

    let mut framework_facts: BTreeSet<String> = BTreeSet::new();
    let mut framework_evidence: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut record_fw = |fw: &str, file: &str| {
        framework_facts.insert(fw.to_string());
        framework_evidence
            .entry(fw.to_string())
            .or_default()
            .insert(file.to_string());
    };

    if let Some(doc) = &package_doc {
        for field in ["dependencies", "devDependencies", "peerDependencies"] {
            if let Some(deps) = doc.get(field).and_then(Value::as_object) {
                if deps.contains_key("vitest") {
                    record_fw("vitest", "package.json");
                }
                if deps.contains_key("jest") || deps.contains_key("@jest/globals") {
                    record_fw("jest", "package.json");
                }
                if deps.contains_key("pytest") {
                    record_fw("pytest", "package.json");
                }
            }
        }
    }

    for file in &in_scope_files {
        if init_evidence_kind(file) != Some("TEST_SOURCE") {
            continue;
        }
        let lower = file.to_ascii_lowercase();
        if let Some(specs) = test_specifiers.get(file) {
            if specs.iter().any(|s| s == "node:test") {
                record_fw("node:test", file);
            }
            if specs
                .iter()
                .any(|s| s == "vitest" || s.starts_with("@vitest/"))
            {
                record_fw("vitest", file);
            }
            if specs.iter().any(|s| s == "jest" || s.starts_with("@jest/")) {
                record_fw("jest", file);
            }
            if specs.iter().any(|s| s == "bun:test") {
                record_fw("bun:test", file);
            }
        } else if lower.ends_with(".py") {
            let base = lower.rsplit('/').next().unwrap_or(&lower);
            if base.starts_with("test") {
                record_fw("pytest", file);
            }
        }
    }

    let test_script = package_doc
        .as_ref()
        .and_then(|d| d.get("scripts"))
        .and_then(Value::as_object)
        .and_then(|s| s.get("test"))
        .and_then(Value::as_str);

    if let Some(script) = test_script {
        if script.contains("node --test") {
            record_fw("node:test", "package.json");
        }
        if script.contains("vitest") {
            record_fw("vitest", "package.json");
        }
        if script.contains("jest") {
            record_fw("jest", "package.json");
        }
        if script.contains("bun test") {
            record_fw("bun:test", "package.json");
        }
        if script.contains("pytest") {
            record_fw("pytest", "package.json");
        }
    }
    if let Some(pyproject) = manifest_contents.get("pyproject.toml")
        && (pyproject.contains("[tool.pytest.") || pyproject.contains("[tool.pytest]"))
    {
        record_fw("pytest", "pyproject.toml");
    }
    if manifest_contents.contains_key("Cargo.toml") {
        record_fw("cargo:test", "Cargo.toml");
    }

    let has_bun_lock_or_config = in_scope_files
        .iter()
        .any(|f| matches!(f.as_str(), "bun.lock" | "bun.lockb" | "bunfig.toml"));
    let bun_authority = assertledger_engine::scan::resolve_authoritative_bun_framework(
        &framework_facts,
        package_doc.as_ref(),
        has_bun_lock_or_config,
    );

    let framework_override = options
        .framework
        .clone()
        .or_else(|| configured_repository_framework(&root));
    if let Some(fw_ov) = &framework_override
        && !is_init_framework(fw_ov)
    {
        let mut det = init_empty_detections(&["FRAMEWORK_OVERRIDE_INVALID"]);
        if let Some(obj) = det.as_object_mut() {
            obj.insert(
                "packageManager".to_string(),
                Value::String(package_manager.clone()),
            );
        }
        return Ok((
            init_terminal_result("CONFLICT", det, &["FRAMEWORK_OVERRIDE_INVALID".to_string()]),
            None,
        ));
    }

    let resolved_by_root_authority = bun_authority.as_ref().is_some_and(|res| {
        framework_override
            .as_deref()
            .is_none_or(|fw| fw == res.framework)
    });

    if (framework_facts.len() > 1 && framework_override.is_none() && !resolved_by_root_authority)
        || (framework_override.is_some()
            && !framework_facts.is_empty()
            && framework_override
                .as_ref()
                .is_some_and(|fw| !framework_facts.contains(fw)))
    {
        let mut det = init_empty_detections(&["FRAMEWORK_AMBIGUOUS"]);
        if let Some(obj) = det.as_object_mut() {
            obj.insert(
                "packageManager".to_string(),
                Value::String(package_manager.clone()),
            );
        }
        let mut res = init_terminal_result("CONFLICT", det, &["FRAMEWORK_AMBIGUOUS".to_string()]);
        let detected_arr: Vec<Value> = framework_evidence
            .into_iter()
            .map(|(fw, files)| {
                let mut fvec: Vec<String> = files.into_iter().collect();
                fvec.sort_by(|a, b| compare_ordinal(a, b));
                json!({ "framework": fw, "files": fvec })
            })
            .collect();
        if let Some(obj) = res.as_object_mut() {
            obj.insert(
                "schemaVersion".to_string(),
                Value::String("3.0.0".to_string()),
            );
            obj.insert("detectedFrameworks".to_string(), Value::Array(detected_arr));
        }
        return Ok((res, None));
    }

    let framework = framework_override
        .or_else(|| {
            if resolved_by_root_authority {
                bun_authority.as_ref().map(|r| r.framework.to_string())
            } else {
                None
            }
        })
        .or_else(|| framework_facts.iter().next().cloned());
    let Some(framework) = framework else {
        let mut det = init_empty_detections(&["FRAMEWORK_UNDETECTED"]);
        if let Some(obj) = det.as_object_mut() {
            obj.insert(
                "packageManager".to_string(),
                Value::String(package_manager.clone()),
            );
        }
        return Ok((
            init_terminal_result("CONFLICT", det, &["FRAMEWORK_UNDETECTED".to_string()]),
            None,
        ));
    };

    let mut link_assessment: Option<RepositoryLinkAssessment> = None;
    let mut link_reason_codes: Vec<String> = Vec::new();
    if !inventory.links.is_empty() {
        let closure_roots: Option<Vec<String>> = match framework.as_str() {
            "node:test" => Some(
                in_scope_files
                    .iter()
                    .filter(|f| init_node_test_source(f))
                    .cloned()
                    .collect(),
            ),
            "bun:test" => Some(
                in_scope_files
                    .iter()
                    .filter(|f| init_bun_test_source(f))
                    .cloned()
                    .collect(),
            ),
            _ => None,
        };
        let assessment = assess_repository_links(
            &root,
            &in_scope_files,
            &inventory.links,
            closure_roots.as_deref(),
            false,
        )?;
        if let Some((_, ref refused_code)) = assessment.refused {
            let mut codes = vec!["UNSUPPORTED_REPOSITORY_SYMLINK".to_string()];
            if refused_code != "TEST_CLOSURE_UNSUPPORTED" {
                codes.push(refused_code.clone());
            }
            let mut det = init_empty_detections(&[]);
            if let Some(obj) = det.as_object_mut() {
                obj.insert(
                    "packageManager".to_string(),
                    Value::String(package_manager.clone()),
                );
                obj.insert("framework".to_string(), Value::String(framework.clone()));
                obj.insert(
                    "reasonCodes".to_string(),
                    Value::Array(codes.iter().cloned().map(Value::String).collect()),
                );
            }
            return Ok((
                init_terminal_result("CONFLICT", det, &codes),
                Some(assessment),
            ));
        }
        link_reason_codes.push("REPOSITORY_LINK_OUTSIDE_TEST_CLOSURE".to_string());
        if !assessment.unbounded.is_empty() {
            link_reason_codes.push("TEST_CLOSURE_UNBOUNDED".to_string());
        }
        link_assessment = Some(assessment);
    }

    let mut test_command: Option<(String, Vec<String>)> = match &options.test_command {
        None => None,
        Some(raw_cmd) => match safe_init_command(raw_cmd) {
            Some(cmd) => Some(cmd),
            None => {
                let mut det = init_empty_detections(&["TEST_COMMAND_INVALID"]);
                if let Some(obj) = det.as_object_mut() {
                    obj.insert(
                        "packageManager".to_string(),
                        Value::String(package_manager.clone()),
                    );
                    obj.insert("framework".to_string(), Value::String(framework.clone()));
                }
                return Ok((
                    init_terminal_result("CONFLICT", det, &["TEST_COMMAND_INVALID".to_string()]),
                    link_assessment,
                ));
            }
        },
    };
    if test_command.is_none()
        && let Some(script) = test_script
    {
        match parse_init_script(script) {
            Some(parsed) => test_command = Some(parsed),
            None => {
                let mut det = init_empty_detections(&["TEST_COMMAND_UNSAFE_OR_AMBIGUOUS"]);
                if let Some(obj) = det.as_object_mut() {
                    obj.insert(
                        "packageManager".to_string(),
                        Value::String(package_manager.clone()),
                    );
                    obj.insert("framework".to_string(), Value::String(framework.clone()));
                }
                return Ok((
                    init_terminal_result(
                        "CONFLICT",
                        det,
                        &["TEST_COMMAND_UNSAFE_OR_AMBIGUOUS".to_string()],
                    ),
                    link_assessment,
                ));
            }
        }
    }
    let (tc_exec, tc_args) = test_command.unwrap_or_else(|| match framework.as_str() {
        "pytest" => match package_manager.as_str() {
            "uv" => (
                "uv".to_string(),
                vec!["run".to_string(), "pytest".to_string()],
            ),
            "poetry" => (
                "poetry".to_string(),
                vec!["run".to_string(), "pytest".to_string()],
            ),
            _ => (
                "python".to_string(),
                vec!["-m".to_string(), "pytest".to_string()],
            ),
        },
        "bun:test" => ("bun".to_string(), vec!["test".to_string()]),
        "cargo:test" => ("cargo".to_string(), vec!["test".to_string()]),
        "vitest" => ("vitest".to_string(), vec!["run".to_string()]),
        "jest" => ("jest".to_string(), Vec::new()),
        _ => ("node".to_string(), vec!["--test".to_string()]),
    });
    let test_command_json = json!({ "executable": tc_exec, "arguments": tc_args });

    let mut ci_providers: Vec<String> = in_scope_files
        .iter()
        .filter_map(|f| init_ci_provider(f).map(String::from))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    ci_providers.sort_by(|a, b| compare_ordinal(a, b));

    let mut adapter: Option<Value> = None;
    let mut adapter_recommendation = "unavailable";
    let mut adapter_evidence_path: Option<String> = None;

    if let Some(adapter_path) = &options.adapter_config_path {
        let resolved = node_realpath(&resolve_path_like_node(&root, adapter_path));
        let parsed_adapter: Result<(Value, String, Vec<u8>), &'static str> = (|| {
            let abs = resolved.map_err(|_| "ADAPTER_CONFIG_INVALID")?;
            let rel_path = abs
                .strip_prefix(&root)
                .map_err(|_| "ADAPTER_CONFIG_INVALID")?;
            let rel = rel_path.to_string_lossy().replace('\\', "/");
            if rel.is_empty() || rel.starts_with("../") {
                return Err("ADAPTER_CONFIG_INVALID");
            }
            let bytes = fs::read(&abs).map_err(|_| "ADAPTER_CONFIG_INVALID")?;
            let val: Value =
                serde_json::from_slice(&bytes).map_err(|_| "ADAPTER_CONFIG_INVALID")?;
            let obj = val.as_object().ok_or("ADAPTER_CONFIG_INVALID")?;
            let kind = obj
                .get("kind")
                .and_then(Value::as_str)
                .ok_or("ADAPTER_CONFIG_INVALID")?;
            let exec = obj
                .get("executable")
                .and_then(Value::as_str)
                .ok_or("ADAPTER_CONFIG_INVALID")?;
            let cmd_args = if kind == "testforge-command" {
                obj.get("arguments")
                    .and_then(Value::as_array)
                    .cloned()
                    .ok_or("ADAPTER_CONFIG_INVALID")?
            } else {
                Vec::new()
            };
            if safe_init_command(&json!({ "executable": exec, "arguments": cmd_args })).is_none() {
                return Err("ADAPTER_CONFIG_INVALID");
            }
            if kind == "node-test" && framework != "node:test" {
                return Err("ADAPTER_FRAMEWORK_INCOMPATIBLE");
            }
            Ok((val, rel, bytes))
        })();
        match parsed_adapter {
            Ok((val, rel, bytes)) => {
                adapter = Some(val);
                adapter_recommendation = "operator-supplied";
                adapter_evidence_path = Some(rel.clone());
                evidence_digests.insert(rel, sha256_bytes(&bytes));
            }
            Err(code) => {
                let det = json!({
                    "packageManager": package_manager,
                    "framework": framework,
                    "testCommand": test_command_json,
                    "ciProviders": ci_providers,
                    "adapterRecommendation": "unavailable",
                    "reasonCodes": [code],
                });
                return Ok((
                    init_terminal_result("CONFLICT", det, &[code.to_string()]),
                    link_assessment,
                ));
            }
        }
    } else if framework == "node:test" {
        let base_test_files: Vec<String> = in_scope_files
            .iter()
            .filter(|f| init_node_test_source(f))
            .cloned()
            .collect();
        if !base_test_files.is_empty() {
            adapter = Some(json!({
                "kind": "node-test",
                "executable": "node",
                "baseTestFiles": base_test_files,
            }));
            adapter_recommendation = "node-test";
        }
    } else if framework == "bun:test" {
        let base_test_files: Vec<String> = in_scope_files
            .iter()
            .filter(|f| {
                if !init_bun_test_source(f) {
                    return false;
                }
                test_specifiers.get(*f).is_some_and(|specs| {
                    specs
                        .iter()
                        .any(|s| matches!(s.as_str(), "bun:test" | "vitest" | "@jest/globals"))
                })
            })
            .cloned()
            .collect();
        if !base_test_files.is_empty() {
            adapter = Some(json!({
                "kind": "bun-test",
                "executable": "bun",
                "baseTestFiles": base_test_files,
            }));
            adapter_recommendation = "bun-test";
        }
    } else if framework == "vitest" {
        let base_test_files: Vec<String> = in_scope_files
            .iter()
            .filter(|f| init_bun_test_source(f))
            .cloned()
            .collect();
        if !base_test_files.is_empty() {
            adapter = Some(json!({
                "kind": "vitest",
                "executable": "vitest",
                "baseTestFiles": base_test_files,
            }));
            adapter_recommendation = "vitest";
        }
    } else if framework == "cargo:test" {
        let mut rs_candidates: Vec<&String> = in_scope_files
            .iter()
            .filter(|f| f.ends_with(".rs"))
            .collect();
        // Prefer integration test files under `tests/` before scanning `src/` files.
        rs_candidates.sort_by(|a, b| {
            let a_is_test = a.starts_with("tests/") || a.contains("/tests/");
            let b_is_test = b.starts_with("tests/") || b.contains("/tests/");
            b_is_test
                .cmp(&a_is_test)
                .then_with(|| compare_ordinal(a, b))
        });
        let mut base_tests: Vec<String> = Vec::new();
        for rel in rs_candidates.into_iter().take(64) {
            if let Ok(text) = read_bounded_utf8(&root.join(rel), 262_144) {
                for name in
                    assertledger_engine_runtime::cargo_verify::extract_rust_test_names(&text)
                {
                    if !base_tests.contains(&name) {
                        base_tests.push(name);
                    }
                    if base_tests.len() >= 16 {
                        break;
                    }
                }
            }
            if base_tests.len() >= 16 {
                break;
            }
        }
        base_tests.sort_by(|a, b| compare_ordinal(a, b));
        if !base_tests.is_empty() {
            adapter = Some(json!({
                "kind": "cargo-test",
                "executable": "cargo",
                "baseTests": base_tests,
            }));
            adapter_recommendation = "cargo-test";
        }
    }

    let mut reason_codes: Vec<String> = Vec::new();
    if resolved_by_root_authority {
        reason_codes
            .push(assertledger_engine::scan::FRAMEWORK_RESOLVED_BY_ROOT_AUTHORITY.to_string());
    }
    if adapter.is_none() {
        let code = if matches!(
            framework.as_str(),
            "node:test" | "bun:test" | "vitest" | "cargo:test"
        ) {
            "BASE_TEST_FILES_UNAVAILABLE"
        } else {
            "OFFICIAL_ADAPTER_UNAVAILABLE"
        };
        reason_codes.push(code.to_string());
    }
    reason_codes.extend(link_reason_codes);
    reason_codes.sort_by(|a, b| compare_ordinal(a, b));
    reason_codes.dedup();

    let detections = json!({
        "packageManager": package_manager,
        "framework": framework,
        "testCommand": test_command_json,
        "ciProviders": ci_providers,
        "adapterRecommendation": adapter_recommendation,
        "reasonCodes": reason_codes,
    });

    let Some(adapter_val) = adapter else {
        return Ok((
            init_terminal_result("BLOCKED", detections, &reason_codes),
            link_assessment,
        ));
    };

    let schema_ver = if matches!(
        adapter_val.get("kind").and_then(Value::as_str),
        Some("cargo-test" | "vitest")
    ) || package_manager == "cargo"
        || framework == "cargo:test"
    {
        "4.0.0"
    } else if adapter_val.get("kind").and_then(Value::as_str) == Some("bun-test") {
        "2.0.0"
    } else {
        "1.0.0"
    };
    let config_val = json!({
        "schemaVersion": schema_ver,
        "repository": { "root": ".", "exclude": repository_exclude },
        "packageManager": package_manager,
        "framework": framework,
        "testCommand": test_command_json,
        "adapter": adapter_val,
        "candidateRoots": candidate_roots,
    });
    let config_content = init_json_bytes(&config_val)?;
    let config_digest = sha256_canonical(&config_val)?;

    let mut evidence_files: Vec<String> = in_scope_files
        .iter()
        .filter(|f| init_evidence_kind(f).is_some())
        .cloned()
        .collect();
    if let Some(ref aep) = adapter_evidence_path
        && !evidence_files.contains(aep)
    {
        evidence_files.push(aep.clone());
    }
    evidence_files.sort_by(|a, b| compare_portable_paths(a, b));

    let mut evidence = Vec::with_capacity(evidence_files.len());
    for file in &evidence_files {
        let digest = evidence_digests
            .get(file)
            .ok_or_else(|| "INIT_EVIDENCE_SNAPSHOT_INCONSISTENT".to_string())?;
        let kind = if adapter_evidence_path.as_deref() == Some(file.as_str()) {
            "ADAPTER_CONFIG"
        } else {
            init_evidence_kind(file).unwrap_or("ADAPTER_CONFIG")
        };
        evidence.push(json!({
            "path": file,
            "digest": digest,
            "kind": kind,
        }));
    }

    let lock_base = json!({
        "schemaVersion": schema_ver,
        "configDigest": config_digest,
        "detector": { "name": "assertledger-init", "version": schema_ver },
        "evidence": evidence,
        "detections": detections,
    });
    let lock_digest = sha256_canonical(&lock_base)?;
    let mut lock_val = lock_base;
    if let Some(obj) = lock_val.as_object_mut() {
        obj.insert("lockDigest".to_string(), Value::String(lock_digest));
    }
    let lock_content = init_json_bytes(&lock_val)?;

    let planned_files = vec![
        json!({
            "path": INIT_CONFIG_FILE,
            "digest": sha256_str(&config_content),
            "content": config_content,
        }),
        json!({
            "path": INIT_LOCK_FILE,
            "digest": sha256_str(&lock_content),
            "content": lock_content,
        }),
    ];

    let config_state = read_managed_file(&root, INIT_CONFIG_FILE)?;
    let lock_state = read_managed_file(&root, INIT_LOCK_FILE)?;
    if matches!(config_state, ManagedFileState::Unsafe)
        || matches!(lock_state, ManagedFileState::Unsafe)
    {
        let mut det = detections;
        if let Some(obj) = det.as_object_mut() {
            obj.insert(
                "reasonCodes".to_string(),
                json!(["INIT_MANAGED_PATH_UNSAFE"]),
            );
        }
        return Ok((
            init_terminal_result("CONFLICT", det, &["INIT_MANAGED_PATH_UNSAFE".to_string()]),
            link_assessment,
        ));
    }
    let existing_config = match config_state {
        ManagedFileState::File(s) => Some(s),
        _ => None,
    };
    let existing_lock = match lock_state {
        ManagedFileState::File(s) => Some(s),
        _ => None,
    };

    if let Some(ref existing_cfg) = existing_config
        && existing_cfg != &config_content
    {
        config_diff_out.extend(summarize_config_diff(existing_cfg, &config_content));
        if !options.update {
            let mut det = detections;
            if let Some(obj) = det.as_object_mut() {
                obj.insert("reasonCodes".to_string(), json!(["CONFIG_CONFLICT"]));
            }
            return Ok((
                init_terminal_result("CONFLICT", det, &["CONFIG_CONFLICT".to_string()]),
                link_assessment,
            ));
        }
    }

    if let Some(ref lock_raw) = existing_lock {
        let parsed_lock: Result<Value, _> = serde_json::from_str(lock_raw);
        let existing_cfg_digest = parsed_lock.ok().and_then(|v| {
            v.get("configDigest")
                .and_then(Value::as_str)
                .map(String::from)
        });
        match existing_cfg_digest {
            None => {
                if config_diff_out.is_empty() {
                    config_diff_out.push(format!(
                        "{INIT_LOCK_FILE}: invalid JSON -> regenerate lockfile"
                    ));
                }
                if !options.update {
                    let mut det = detections;
                    if let Some(obj) = det.as_object_mut() {
                        obj.insert("reasonCodes".to_string(), json!(["LOCK_INVALID"]));
                    }
                    return Ok((
                        init_terminal_result("CONFLICT", det, &["LOCK_INVALID".to_string()]),
                        link_assessment,
                    ));
                }
            }
            Some(d) if d != config_digest => {
                if config_diff_out.is_empty() {
                    config_diff_out.push(format!(
                        "{INIT_LOCK_FILE}: configDigest mismatch -> regenerate lockfile"
                    ));
                }
                if !options.update {
                    let mut det = detections;
                    if let Some(obj) = det.as_object_mut() {
                        obj.insert("reasonCodes".to_string(), json!(["LOCK_CONFIG_MISMATCH"]));
                    }
                    return Ok((
                        init_terminal_result(
                            "CONFLICT",
                            det,
                            &["LOCK_CONFIG_MISMATCH".to_string()],
                        ),
                        link_assessment,
                    ));
                }
            }
            Some(_) => {}
        }
    }

    if existing_config.as_deref() == Some(config_content.as_str())
        && existing_lock.as_deref() == Some(lock_content.as_str())
    {
        return Ok((
            json!({
                "schemaVersion": schema_ver,
                "status": "UNCHANGED",
                "reasonCodes": reason_codes,
                "detections": detections,
                "actions": [],
                "files": planned_files,
                "requiredOperatorInputs": ["worlds", "candidates"],
                "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
            }),
            link_assessment,
        ));
    }

    let mut actions = Vec::new();
    if existing_config.as_deref() != Some(config_content.as_str()) {
        actions.push(json!({ "kind": "CREATE", "path": INIT_CONFIG_FILE }));
    }
    if existing_lock.is_none() {
        actions.push(json!({ "kind": "CREATE", "path": INIT_LOCK_FILE }));
    } else if existing_lock.as_deref() != Some(lock_content.as_str()) {
        actions.push(json!({ "kind": "REGENERATE", "path": INIT_LOCK_FILE }));
    }

    if !options.dry_run {
        if existing_config.is_none() {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(root.join(INIT_CONFIG_FILE))
                .map_err(|e| e.to_string())?;
            f.write_all(config_content.as_bytes())
                .map_err(|e| e.to_string())?;
        } else if existing_config.as_deref() != Some(config_content.as_str()) {
            let tmp = root.join(format!(
                ".assertledger-config-{}-{}.tmp",
                std::process::id(),
                INIT_WRITE_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::write(&tmp, config_content.as_bytes()).map_err(|e| e.to_string())?;
            if let Err(err) = fs::rename(&tmp, root.join(INIT_CONFIG_FILE)) {
                let _ = fs::remove_file(&tmp);
                return Err(err.to_string());
            }
        }
        if existing_lock.as_deref() != Some(lock_content.as_str()) {
            let tmp = root.join(format!(
                ".assertledger-lock-{}-{}.tmp",
                std::process::id(),
                INIT_WRITE_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::write(&tmp, lock_content.as_bytes()).map_err(|e| e.to_string())?;
            if let Err(err) = fs::rename(&tmp, root.join(INIT_LOCK_FILE)) {
                let _ = fs::remove_file(&tmp);
                return Err(err.to_string());
            }
        }
        sync_init_operator_marker(
            &root,
            &config_digest,
            options.test_command.is_some(),
            adapter_evidence_path.as_deref(),
        );
    }

    Ok((
        json!({
            "schemaVersion": schema_ver,
            "status": if options.dry_run { "WOULD_CREATE" } else { "CREATED" },
            "reasonCodes": reason_codes,
            "detections": detections,
            "actions": actions,
            "files": planned_files,
            "requiredOperatorInputs": ["worlds", "candidates"],
            "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
        }),
        link_assessment,
    ))
}

mod check;
mod client_setup;
mod render;
mod usage;

use check::*;
use client_setup::*;
use render::*;
use usage::*;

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
                let rank = m.shift_remove("rank");
                let files = m.shift_remove("files");
                let factual_tuple = m.shift_remove("factualTuple");
                let mut ordered = Map::new();
                if let Some(v) = path_prefix {
                    ordered.insert("pathPrefix".to_string(), v);
                }
                if let Some(v) = rank {
                    ordered.insert("rank".to_string(), v);
                }
                if let Some(v) = files {
                    ordered.insert("files".to_string(), v);
                }
                if let Some(v) = factual_tuple {
                    ordered.insert("factualTuple".to_string(), v);
                }
                *m = ordered;
            }
        }
    }
    if let Some(ae) = applied_excludes {
        obj.insert("appliedExcludes".to_string(), ae);
    }
    Value::Object(obj)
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

fn optional_flag_eq(
    argv: &[String],
    name: &str,
    missing_code: Option<&str>,
) -> Result<Option<String>, String> {
    let prefix = format!("{name}=");
    for arg in argv {
        if let Some(val) = arg.strip_prefix(&prefix) {
            if val.is_empty() {
                if let Some(code) = missing_code {
                    return Err(code.to_string());
                }
                let suffix = name
                    .trim_start_matches("--")
                    .to_ascii_uppercase()
                    .replace('-', "_");
                return Err(format!("MISSING_{suffix}"));
            }
            return Ok(Some(val.to_string()));
        }
    }
    optional_flag(argv, name, missing_code)
}

/// Repository root when `path` is the manifest the hooks discover first
/// (`<root>/.assertledger/last-manifest.json`).
fn gate_manifest_root(path: &Path) -> Option<PathBuf> {
    let directory = path.parent()?;
    // Case-insensitive file systems reach the same file through any spelling.
    let is = |name: Option<&std::ffi::OsStr>, expected: &str| {
        name.is_some_and(|name| name.eq_ignore_ascii_case(expected))
    };
    (is(path.file_name(), "last-manifest.json") && is(directory.file_name(), ".assertledger"))
        .then(|| directory.parent().map(Path::to_path_buf))?
}

fn write_utf8_no_bom_refusing_symlinks(path: &Path, content: &str) -> Result<(), String> {
    // Reject symlinks/reparse points on existing ancestor directories and target path.
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && assertledger_engine::scan::is_symlink_or_reparse_dir(&meta)
        {
            return Err(format!("OUTPUT_SYMLINK_REFUSED: {}", cur.display()));
        }
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (assertledger_engine::scan::is_symlink_or_reparse_dir(&meta)
            || meta.file_type().is_dir())
    {
        return Err(format!("OUTPUT_PATH_INVALID: {}", path.display()));
    }
    fs::write(path, content.as_bytes()).map_err(|e| e.to_string())
}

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
    if is_subcommand_help_request(argv) {
        let _ = stdout.write_all(subcommand_help_text(command).as_bytes());
        return Some(ExitCode::SUCCESS);
    }

    let has_flag = |name: &str| argv.iter().any(|a| a == name);
    let positional = positional_arguments(argv, &[]);

    match command {
        "doctor" => {
            let boolean_flags = [
                "--json",
                "--brief",
                "--runtime",
                "--container",
                "--allow-unsafe-execution",
            ];
            let override_flags = [
                "--framework",
                "--package-manager",
                "--test-command-json",
                "--adapter-config",
                "--container-runtime",
                "--container-image",
            ];
            let mut seen_flags: HashSet<&str> = HashSet::new();
            let mut root_argument: Option<&str> = None;
            let mut explicit_lang: Option<Lang> = None;
            let mut usage_error = false;
            let mut index = 1;
            while index < argv.len() && !usage_error {
                let argument = argv[index].as_str();
                if argument == "--lang" {
                    let value = argv.get(index + 1).map(String::as_str);
                    if seen_flags.contains("--lang") {
                        usage_error = true;
                    } else if let Some(v) = value
                        && !v.starts_with('-')
                        && let Ok(parsed_lang) = brief::parse_lang(v)
                    {
                        explicit_lang = Some(parsed_lang);
                        seen_flags.insert("--lang");
                        index += 2;
                    } else {
                        usage_error = true;
                    }
                } else if let Some(val) = argument.strip_prefix("--lang=") {
                    if seen_flags.contains("--lang") {
                        usage_error = true;
                    } else if let Ok(parsed_lang) = brief::parse_lang(val) {
                        explicit_lang = Some(parsed_lang);
                        seen_flags.insert("--lang");
                        index += 1;
                    } else {
                        usage_error = true;
                    }
                } else if argument == "--exclude" || override_flags.contains(&argument) {
                    let value = argv.get(index + 1).map(String::as_str);
                    let shared = argument != "--exclude";
                    usage_error = value.is_none()
                        || value.is_some_and(|v| v.starts_with(if shared { "--" } else { "-" }))
                        || (argument != "--exclude" && seen_flags.contains(argument));
                    seen_flags.insert(argument);
                    index += 2;
                } else if boolean_flags.contains(&argument) {
                    usage_error = seen_flags.contains(argument);
                    seen_flags.insert(argument);
                    index += 1;
                } else if argument.starts_with('-') || root_argument.is_some() {
                    usage_error = true;
                } else {
                    root_argument = Some(argument);
                    index += 1;
                }
            }
            let runtime = seen_flags.contains("--runtime");
            let container_probe = seen_flags.contains("--container");
            let allow_unsafe = seen_flags.contains("--allow-unsafe-execution");
            let brief_mode = seen_flags.contains("--brief");
            let json_mode = seen_flags.contains("--json");
            let saved_prefs = prefs::load_user_preferences_for_session(is_tty);
            let lang = prefs::resolve_lang_with_prefs(explicit_lang, saved_prefs.lang);
            let exclude = repeated_flag_values(argv, "--exclude");
            if usage_error || (brief_mode && json_mode) {
                let _ = stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            }
            let framework = match optional_flag(argv, "--framework", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let package_manager = match optional_flag(argv, "--package-manager", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let command_path = match optional_flag(argv, "--test-command-json", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let adapter_config_path = match optional_flag(argv, "--adapter-config", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let container_runtime_flag = match optional_flag(argv, "--container-runtime", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let container_image_flag = match optional_flag(argv, "--container-image", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let has_container_opts =
                container_runtime_flag.is_some() || container_image_flag.is_some();
            if (allow_unsafe && !runtime)
                || (container_probe && runtime)
                || (has_container_opts && !container_probe)
                || ((runtime || container_probe)
                    && (!exclude.is_empty()
                        || framework.is_some()
                        || package_manager.is_some()
                        || command_path.is_some()
                        || adapter_config_path.is_some()))
            {
                let _ = stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            }
            if container_probe {
                let effective_runtime = container_runtime_flag
                    .or_else(|| operator_env_opt("ASSERTLEDGER_CONTAINER_RUNTIME"));
                let effective_image = container_image_flag
                    .or_else(|| operator_env_opt("ASSERTLEDGER_CONTAINER_IMAGE"));
                let runtime_cmd = match effective_runtime {
                    None => DEFAULT_CONTAINER_RUNTIME_COMMAND
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect::<Vec<_>>(),
                    Some(raw) => match parse_container_runtime_command(&Value::String(raw)) {
                        Ok(cmd) => cmd,
                        Err(code) => {
                            return Some(emit_check_error(&code, json_mode, stdout, stderr));
                        }
                    },
                };
                let cwd_str = cwd.to_string_lossy().into_owned();
                let probe_res = match block_on_future(probe_container_runtime(
                    &runtime_cmd,
                    effective_image.as_deref(),
                    &cwd_str,
                )) {
                    Some(r) => r,
                    None => {
                        return Some(emit_check_error(
                            "CONTAINER_RUNTIME_UNAVAILABLE",
                            json_mode,
                            stdout,
                            stderr,
                        ));
                    }
                };
                match probe_res {
                    Ok(probe) => {
                        if json_mode {
                            let payload = json!({
                                "schemaVersion": "1.0.0",
                                "status": "READY",
                                "runtimeCommand": probe.runtime_command,
                                "runtime": probe.runtime,
                                "image": probe.image,
                            });
                            return Some(write_json_value(stdout, &payload));
                        }
                        let _ = writeln!(
                            stdout,
                            "[OK] Container runtime ready (client {}, server {}, {}/{}, cgroup v{})",
                            probe.runtime.client_version,
                            probe.runtime.server_version,
                            probe.runtime.server_os,
                            probe.runtime.server_architecture,
                            if probe.runtime.cgroup_version.is_empty() {
                                "unknown"
                            } else {
                                probe.runtime.cgroup_version.as_str()
                            }
                        );
                        if let Some(img) = &probe.image {
                            let _ = writeln!(
                                stdout,
                                "     Pinned image verified: {} ({}/{})",
                                img.reference, img.os, img.architecture
                            );
                        } else if !brief_mode {
                            let _ = writeln!(
                                stdout,
                                "     Next: pull a digest-pinned Linux image (e.g. 'docker pull node:22-slim' then inspect RepoDigests) and pass --container-image NAME@sha256:DIGEST (or set ASSERTLEDGER_CONTAINER_IMAGE)."
                            );
                        }
                        return Some(ExitCode::SUCCESS);
                    }
                    Err(code) => {
                        return Some(emit_check_error(&code, json_mode, stdout, stderr));
                    }
                }
            }
            let root = resolve_path_like_node(cwd, root_argument.unwrap_or("."));
            let root_str = root.to_string_lossy().into_owned();
            if runtime {
                let outcome = if !allow_unsafe {
                    match block_on_future(doctor_repository_runtime_with_summary(
                        &root_str,
                        false,
                        InitConfigurationSummary {
                            status: "CONFLICT".to_string(),
                            framework: None,
                            adapter_recommendation: "unavailable".to_string(),
                        },
                        None,
                    ))? {
                        Ok(res) => res,
                        Err(err) => return Some(emit_engine_error(&err, stderr)),
                    }
                } else {
                    let configured_excludes = configured_repository_excludes(&root);
                    let mut rt_opts = CliInitOptions {
                        dry_run: true,
                        update: false,
                        max_test_source_bytes: None,
                        exclude: if configured_excludes.is_empty() {
                            None
                        } else {
                            Some(configured_excludes)
                        },
                        framework: None,
                        package_manager: None,
                        adapter_config_path: None,
                        test_command: None,
                    };
                    if root.join(INIT_CONFIG_FILE).is_file() {
                        let recovered = recover_operator_init_options(&root);
                        rt_opts.adapter_config_path = recovered.adapter_config_path;
                        rt_opts.test_command = recovered.test_command;
                    }
                    let (summary, detail) = match initialize_repository_cli(
                        &root_str,
                        &rt_opts,
                        &mut Vec::new(),
                    ) {
                        Ok((static_doc, _)) => {
                            let status = static_doc
                                .get("status")
                                .and_then(Value::as_str)
                                .unwrap_or("CONFLICT")
                                .to_string();
                            let framework = static_doc
                                .get("detections")
                                .and_then(|d| d.get("framework"))
                                .and_then(Value::as_str)
                                .map(String::from);
                            let adapter_recommendation = static_doc
                                .get("detections")
                                .and_then(|d| d.get("adapterRecommendation"))
                                .and_then(Value::as_str)
                                .unwrap_or("unavailable")
                                .to_string();
                            let reasons: Vec<String> = static_doc
                                .get("reasonCodes")
                                .and_then(Value::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(Value::as_str)
                                        .map(String::from)
                                        .collect()
                                })
                                .unwrap_or_default();
                            let detail = if status != "UNCHANGED" {
                                let missing_cfg = !root.join(INIT_CONFIG_FILE).is_file();
                                let mut parts = vec![format!("static doctor status={status}")];
                                if missing_cfg {
                                    parts.push(
                                            "assertledger.config.json not materialized — run 'assertledger init' first".to_string(),
                                        );
                                }
                                if !reasons.is_empty() {
                                    parts.push(format!("reasonCodes=[{}]", reasons.join(", ")));
                                }
                                Some(parts.join("; "))
                            } else {
                                None
                            };
                            (
                                InitConfigurationSummary {
                                    status,
                                    framework,
                                    adapter_recommendation,
                                },
                                detail,
                            )
                        }
                        Err(err) => (
                            InitConfigurationSummary {
                                status: "CONFLICT".to_string(),
                                framework: None,
                                adapter_recommendation: "unavailable".to_string(),
                            },
                            Some(format!("static inspection failed: {err}")),
                        ),
                    };
                    match block_on_future(doctor_repository_runtime_with_summary(
                        &root_str, true, summary, detail,
                    ))? {
                        Ok(res) => res,
                        Err(err) => return Some(emit_engine_error(&err, stderr)),
                    }
                };
                let is_ready = outcome.status() == "READY";
                if json_mode {
                    match outcome.to_json_value() {
                        Ok(val) => {
                            let _ = write_json_value(stdout, &val);
                        }
                        Err(_) => return None,
                    }
                } else {
                    let render_res = outcome.into_render_result();
                    if brief_mode {
                        let rendered = brief::render_doctor_runtime_brief(&render_res, lang);
                        let _ = stdout.write_all(rendered.as_bytes());
                    } else {
                        render_runtime_doctor_text(&render_res, stdout, use_color);
                    }
                }
                return Some(if is_ready {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(3)
                });
            }

            let test_command = match command_path {
                None => None,
                Some(ref cp) => match read_json_input(Some(cp), cwd, stdin_cache, stderr) {
                    InputOutcome::Value(v) => Some(v),
                    InputOutcome::Exit(code) => return Some(code),
                },
            };
            let mut opts = CliInitOptions {
                dry_run: true,
                update: false,
                max_test_source_bytes: None,
                exclude: if exclude.is_empty() {
                    None
                } else {
                    Some(exclude)
                },
                framework,
                package_manager,
                adapter_config_path,
                test_command,
            };
            if !json_mode && root.join(INIT_CONFIG_FILE).is_file() {
                let recovered = recover_operator_init_options(&root);
                if opts.adapter_config_path.is_none() {
                    opts.adapter_config_path = recovered.adapter_config_path;
                }
                if opts.test_command.is_none() {
                    opts.test_command = recovered.test_command;
                }
            }
            let effective_test_cmd_path = command_path.as_deref();
            let mut config_diff = Vec::new();
            let (result, link_assessment) =
                match initialize_repository_cli(&root_str, &opts, &mut config_diff) {
                    Ok(pair) => pair,
                    Err(err) => return Some(emit_engine_error(&err, stderr)),
                };
            if let Some(detail) = render_link_assessment(link_assessment.as_ref()) {
                let _ = writeln!(stderr, "{detail}");
            }
            let updatable_reasons = result_updatable_conflict_reasons(&result);
            if config_diff.is_empty() && updatable_reasons.iter().any(|c| c == "LOCK_DRIFT") {
                config_diff.push(format!(
                    "{INIT_LOCK_FILE}: repository evidence changed -> regenerate lockfile"
                ));
            }
            let suggested_update_cmd = if !updatable_reasons.is_empty() {
                Some(format_init_update_command(
                    root_argument.unwrap_or("."),
                    &opts,
                    effective_test_cmd_path,
                ))
            } else {
                None
            };
            if json_mode {
                let _ = write_json_value(stdout, &result);
            } else if brief_mode {
                let rendered = brief::render_doctor_static_brief_with_diff(
                    &result,
                    &config_diff,
                    suggested_update_cmd.as_deref(),
                    lang,
                );
                let _ = stdout.write_all(rendered.as_bytes());
            } else {
                let init_create_cmd = format_init_command(
                    root_argument.unwrap_or("."),
                    &opts,
                    effective_test_cmd_path,
                    false,
                );
                render_static_doctor_text(
                    &root,
                    root_argument.unwrap_or("."),
                    &result,
                    &config_diff,
                    Some(&init_create_cmd),
                    suggested_update_cmd.as_deref(),
                    lang,
                    stdout,
                    use_color,
                );
            }
            let status = result.get("status").and_then(Value::as_str);
            if !json_mode
                && !brief_mode
                && is_tty
                && io::stdin().is_terminal()
                && !is_ci_or_non_interactive_env()
                && !updatable_reasons.is_empty()
            {
                let mut stdin_lock = io::stdin().lock();
                match run_interactive_config_update_prompt(
                    &root_str,
                    root_argument.unwrap_or("."),
                    &opts,
                    effective_test_cmd_path,
                    &updatable_reasons,
                    lang,
                    Style::new(use_color),
                    &mut stdin_lock,
                    stdout,
                ) {
                    Ok(true) => return Some(ExitCode::SUCCESS),
                    Ok(false) => {
                        return Some(if status == Some("CONFLICT") {
                            ExitCode::from(4)
                        } else {
                            ExitCode::SUCCESS
                        });
                    }
                    Err(err) => return Some(emit_engine_error(&err, stderr)),
                }
            }
            Some(match status {
                Some("BLOCKED") => ExitCode::from(3),
                Some("CONFLICT") => ExitCode::from(4),
                _ => ExitCode::SUCCESS,
            })
        }
        "setup" => {
            let Some(parsed) = parse_setup_arguments(argv, cwd) else {
                let failure = setup_command_failure_value(
                    "BLOCKED",
                    "SETUP_ARGUMENT_INVALID",
                    "Correct the setup arguments and rerun setup.",
                    "NOT_REQUIRED",
                    None,
                    None,
                    &[],
                );
                write_setup_report(stdout, &failure, has_flag("--json"));
                return Some(ExitCode::from(64));
            };
            let executable = match resolve_assertledger_executable() {
                Ok(exe) => exe,
                Err(expected) => {
                    let failure = setup_command_failure_value(
                        "BLOCKED",
                        "SETUP_BUILD_REQUIRED",
                        "Ensure the assertledger executable exists (or set ASSERTLEDGER_BIN), then rerun setup.",
                        "NOT_REQUIRED",
                        Some(&parsed.client),
                        Some(if parsed.write { "write" } else { "dry-run" }),
                        &[expected.to_string_lossy().into_owned()],
                    );
                    if parsed.json {
                        write_setup_report(stdout, &failure, true);
                    } else {
                        let _ = writeln!(
                            stderr,
                            "SETUP_BUILD_REQUIRED: assertledger executable not found (check ASSERTLEDGER_BIN)."
                        );
                    }
                    return Some(ExitCode::from(3));
                }
            };
            match setup_repository_cli(&parsed.root, &executable, &parsed.client, parsed.write) {
                Ok(result) => {
                    let exit = setup_exit_code(&result.status);
                    match serde_json::to_value(&result) {
                        Ok(val) => {
                            write_setup_report(stdout, &val, parsed.json);
                            Some(exit)
                        }
                        Err(_) => None,
                    }
                }
                Err(_) => {
                    let failure = setup_command_failure_value(
                        "PARTIAL_FAILURE",
                        "SETUP_UNEXPECTED_FAILURE",
                        "Inspect repository state and managed paths, then rerun setup.",
                        "UNKNOWN",
                        Some(&parsed.client),
                        Some(if parsed.write { "write" } else { "dry-run" }),
                        &[parsed.root.to_string_lossy().into_owned()],
                    );
                    write_setup_report(stdout, &failure, parsed.json);
                    Some(ExitCode::from(5))
                }
            }
        }
        "demo" => {
            let mut allow_unsafe = false;
            let mut json_mode = false;
            let mut brief_mode = false;
            let mut explicit_lang: Option<Lang> = None;
            let mut report_html_arg: Option<String> = None;
            let mut invalid_args = false;
            let mut index = 1;
            while index < argv.len() {
                match argv[index].as_str() {
                    "--allow-unsafe-execution" => {
                        if allow_unsafe {
                            invalid_args = true;
                            break;
                        }
                        allow_unsafe = true;
                        index += 1;
                    }
                    "--json" => {
                        if json_mode {
                            invalid_args = true;
                            break;
                        }
                        json_mode = true;
                        index += 1;
                    }
                    "--brief" => {
                        if brief_mode {
                            invalid_args = true;
                            break;
                        }
                        brief_mode = true;
                        index += 1;
                    }
                    "--lang" => {
                        if explicit_lang.is_some() {
                            invalid_args = true;
                            break;
                        }
                        match argv.get(index + 1).map(String::as_str) {
                            Some(val) if !val.starts_with('-') => match brief::parse_lang(val) {
                                Ok(parsed_lang) => {
                                    explicit_lang = Some(parsed_lang);
                                    index += 2;
                                }
                                Err(_) => {
                                    invalid_args = true;
                                    break;
                                }
                            },
                            _ => {
                                invalid_args = true;
                                break;
                            }
                        }
                    }
                    other if other.starts_with("--lang=") => {
                        if explicit_lang.is_some() {
                            invalid_args = true;
                            break;
                        }
                        match brief::parse_lang(&other["--lang=".len()..]) {
                            Ok(parsed_lang) => {
                                explicit_lang = Some(parsed_lang);
                                index += 1;
                            }
                            Err(_) => {
                                invalid_args = true;
                                break;
                            }
                        }
                    }
                    "--report-html" => {
                        if report_html_arg.is_some() {
                            invalid_args = true;
                            break;
                        }
                        match argv.get(index + 1) {
                            Some(val) if !val.starts_with("--") && !val.is_empty() => {
                                report_html_arg = Some(val.clone());
                                index += 2;
                            }
                            _ => {
                                invalid_args = true;
                                break;
                            }
                        }
                    }
                    _ => {
                        invalid_args = true;
                        break;
                    }
                }
            }
            if brief_mode && json_mode {
                invalid_args = true;
            }
            let saved_prefs = prefs::load_user_preferences_for_session(is_tty);
            let lang = prefs::resolve_lang_with_prefs(explicit_lang, saved_prefs.lang);
            if invalid_args {
                if has_flag("--json") {
                    let _ = write_json_value(
                        stdout,
                        &json!({
                            "schemaVersion": "1.0.0",
                            "status": "REFUSED",
                            "scope": "SHIPPED_FIXTURE_ONLY",
                            "reasonCodes": ["DEMO_ARGUMENT_INVALID"],
                            "nextActions": ["Remove unsupported or duplicate demo flags, then rerun demo."],
                            "execution": "NOT_STARTED",
                        }),
                    );
                } else {
                    let _ = stderr.write_all(USAGE.as_bytes());
                }
                return Some(ExitCode::from(64));
            }
            if !allow_unsafe {
                if json_mode {
                    let _ = write_json_value(
                        stdout,
                        &json!({
                            "schemaVersion": "1.0.0",
                            "status": "REFUSED",
                            "reasonCodes": ["UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED"],
                            "scope": "SHIPPED_FIXTURE_ONLY",
                            "requiredFlag": "--allow-unsafe-execution",
                            "execution": "UNSANDBOXED",
                        }),
                    );
                } else {
                    let _ = writeln!(
                        stderr,
                        "Refusing UNSANDBOXED fixture execution without --allow-unsafe-execution."
                    );
                }
                return Some(ExitCode::from(4));
            }
            let captured_manifest = Arc::new(Mutex::new(None::<Value>));
            let capture_ref = Arc::clone(&captured_manifest);
            let demo_res =
                block_on_future(run_fixture_demo_with(None, true, move |req| async move {
                    let manifest = verify_campaign(req, &VerifyCampaignOptions::default()).await?;
                    if let Ok(mut guard) = capture_ref.lock() {
                        *guard = Some(manifest.clone());
                    }
                    Ok(manifest)
                }))?;
            match demo_res {
                Ok(result) => {
                    let manifest_opt = captured_manifest
                        .lock()
                        .ok()
                        .and_then(|guard| guard.clone());
                    let mut resolved_report_path: Option<PathBuf> = None;
                    if let Some(ref raw_path) = report_html_arg {
                        let Some(ref manifest_val) = manifest_opt else {
                            return Some(emit_engine_error("DEMO_MANIFEST_UNAVAILABLE", stderr));
                        };
                        let manifest_json = match serialize_manifest_json(manifest_val) {
                            Ok(text) => text,
                            Err(err) => return Some(emit_engine_error(&err, stderr)),
                        };
                        let out_path = resolve_path_like_node(cwd, raw_path);
                        if let Err(err) = crate::units::view_cli::write_proof_explorer_html(
                            &manifest_json,
                            &out_path,
                        ) {
                            return Some(emit_engine_error(&err, stderr));
                        }
                        resolved_report_path = Some(out_path);
                    }
                    if json_mode {
                        match serde_json::to_value(&result) {
                            Ok(val) => {
                                let _ = write_json_value(stdout, &val);
                            }
                            Err(_) => return None,
                        }
                    } else if brief_mode {
                        let rendered =
                            brief::render_demo_brief(&result, manifest_opt.as_ref(), lang);
                        let _ = stdout.write_all(rendered.as_bytes());
                    } else {
                        let rendered = render_demo_human(
                            &result,
                            manifest_opt.as_ref(),
                            use_color,
                            resolved_report_path.as_deref(),
                        );
                        let _ = stdout.write_all(rendered.as_bytes());
                    }
                    Some(decision_status_exit_code(Some(&result.status)))
                }
                Err(_) => {
                    if json_mode {
                        let _ = write_json_value(
                            stdout,
                            &json!({
                                "schemaVersion": "1.0.0",
                                "status": "ENGINE_ERROR",
                                "scope": "SHIPPED_FIXTURE_ONLY",
                                "reasonCodes": ["DEMO_UNEXPECTED_FAILURE"],
                                "nextActions": ["Inspect the installed package and rerun the shipped fixture demo."],
                                "execution": "UNSANDBOXED",
                            }),
                        );
                    } else {
                        let _ = writeln!(
                            stderr,
                            "DEMO_UNEXPECTED_FAILURE: inspect the installed package and rerun the shipped fixture demo."
                        );
                    }
                    Some(ExitCode::from(5))
                }
            }
        }
        "connect" => {
            let Some(parsed) = parse_client_arguments(argv, cwd, false) else {
                let _ = stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            };
            let executable = match resolve_assertledger_executable() {
                Ok(exe) => exe,
                Err(_) => {
                    let _ = writeln!(
                        stderr,
                        "CONNECT_BUILD_REQUIRED: assertledger executable not found (check ASSERTLEDGER_BIN)."
                    );
                    return Some(ExitCode::from(3));
                }
            };
            let result =
                match connect_client_cli(&parsed.root, &executable, &parsed.client, parsed.write) {
                    Ok(r) => r,
                    Err(err) => return Some(emit_engine_error(&err, stderr)),
                };
            if parsed.client == "mcp" {
                if let Some(art) = result.artifacts.first() {
                    let _ = stdout.write_all(art.content.as_bytes());
                }
                return Some(ExitCode::SUCCESS);
            }
            if result.status == "CONFLICT" {
                let paths: Vec<&str> = result
                    .artifacts
                    .iter()
                    .filter_map(|a| a.path.as_deref())
                    .collect();
                let _ = writeln!(
                    stderr,
                    "CONFLICT: {} includes different operator-owned content; no files changed.",
                    paths.join(", ")
                );
                return Some(ExitCode::from(4));
            }
            for artifact in &result.artifacts {
                let p = artifact.path.as_deref().unwrap_or("");
                let _ = writeln!(stdout, "{}: {p}", result.status);
                if result.status == "EMITTED" {
                    let label = artifact.kind.to_ascii_uppercase();
                    let _ = writeln!(stdout, "--- BEGIN ASSERTLEDGER {label} ---");
                    let _ = stdout.write_all(artifact.content.as_bytes());
                    if !artifact.content.ends_with('\n') {
                        let _ = writeln!(stdout);
                    }
                    let _ = writeln!(stdout, "--- END ASSERTLEDGER {label} ---");
                }
            }
            if result.status == "EMITTED" {
                let _ = writeln!(
                    stdout,
                    "No files changed. Re-run with --write to install these artifacts."
                );
            }
            Some(ExitCode::SUCCESS)
        }
        "disconnect" => {
            let Some(parsed) = parse_client_arguments(argv, cwd, true) else {
                let _ = stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            };
            let executable = match resolve_assertledger_executable() {
                Ok(exe) => exe,
                Err(_) => {
                    let _ = writeln!(
                        stderr,
                        "CONNECT_BUILD_REQUIRED: assertledger executable not found (check ASSERTLEDGER_BIN)."
                    );
                    return Some(ExitCode::from(3));
                }
            };
            let result = match disconnect_client_cli(
                &parsed.root,
                &executable,
                &parsed.client,
                parsed.write,
            ) {
                Ok(r) => r,
                Err(err) => return Some(emit_engine_error(&err, stderr)),
            };
            if result.status == "CONFLICT" {
                let paths: Vec<&str> = result
                    .artifacts
                    .iter()
                    .filter_map(|a| a.path.as_deref())
                    .collect();
                let _ = writeln!(
                    stderr,
                    "CONFLICT: {} includes content AssertLedger does not own byte-for-byte; no files changed.",
                    paths.join(", ")
                );
                return Some(ExitCode::from(4));
            }
            for artifact in &result.artifacts {
                let p = artifact.path.as_deref().unwrap_or("");
                let _ = writeln!(stdout, "{}: {p}", result.status);
            }
            if result.status == "EMITTED" {
                let _ = writeln!(
                    stdout,
                    "No files changed. Re-run with --write to remove only byte-identical AssertLedger artifacts."
                );
            }
            Some(ExitCode::SUCCESS)
        }
        "analyze" => {
            if argv
                .get(1..)
                .unwrap_or(&[])
                .iter()
                .any(|arg| arg.starts_with('-') && arg != "--json")
            {
                let _ = stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            }
            let root = resolve_path_like_node(cwd, positional.get(1).map_or(".", String::as_str));
            if !fs::metadata(&root).map(|m| m.is_dir()).unwrap_or(false) {
                return Some(emit_engine_error("INVALID_REPOSITORY_ROOT", stderr));
            }
            let excludes = configured_repository_excludes(&root);
            let excludes_opt = if excludes.is_empty() {
                None
            } else {
                Some(excludes.as_slice())
            };
            let root_str = root.to_string_lossy().into_owned();
            match block_on_future(analyze_repository(&root_str, excludes_opt))? {
                Ok(result) => Some(write_json_value(stdout, &result)),
                Err(err) => Some(emit_engine_error(&err, stderr)),
            }
        }
        "init" => {
            let value_flags = [
                "--adapter-config",
                "--package-manager",
                "--framework",
                "--test-command-json",
                "--exclude",
            ];
            let boolean_flags = ["--dry-run", "--json", "--update"];
            let mut root_argument = ".".to_string();
            let mut root_seen = false;
            let mut index = 1;
            while index < argv.len() {
                let argument = argv[index].as_str();
                if value_flags.contains(&argument) {
                    let value = argv.get(index + 1).map(String::as_str);
                    if value.is_none() || value.is_some_and(|v| v.starts_with("--")) {
                        let _ = stderr.write_all(USAGE.as_bytes());
                        return Some(ExitCode::from(64));
                    }
                    index += 2;
                } else if !boolean_flags.contains(&argument) {
                    if !argument.starts_with("--") && !root_seen {
                        root_argument = argument.to_string();
                        root_seen = true;
                        index += 1;
                    } else {
                        let _ = stderr.write_all(USAGE.as_bytes());
                        return Some(ExitCode::from(64));
                    }
                } else {
                    index += 1;
                }
            }
            let root = resolve_path_like_node(cwd, &root_argument);
            let root_str = root.to_string_lossy().into_owned();
            let command_path = match optional_flag(argv, "--test-command-json", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let adapter_config_path = match optional_flag(argv, "--adapter-config", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let package_manager = match optional_flag(argv, "--package-manager", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let framework = match optional_flag(argv, "--framework", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let exclude = repeated_flag_values(argv, "--exclude");
            let test_command = match command_path {
                None => None,
                Some(ref cp) => match read_json_input(Some(cp), cwd, stdin_cache, stderr) {
                    InputOutcome::Value(v) => Some(v),
                    InputOutcome::Exit(code) => return Some(code),
                },
            };
            let mut opts = CliInitOptions {
                dry_run: has_flag("--dry-run"),
                update: has_flag("--update"),
                max_test_source_bytes: None,
                exclude: if exclude.is_empty() {
                    None
                } else {
                    Some(exclude)
                },
                framework,
                package_manager,
                adapter_config_path,
                test_command,
            };
            if opts.update && root.join(INIT_CONFIG_FILE).is_file() {
                let recovered = recover_operator_init_options(&root);
                if opts.adapter_config_path.is_none() {
                    opts.adapter_config_path = recovered.adapter_config_path;
                }
                if opts.test_command.is_none() {
                    opts.test_command = recovered.test_command;
                }
            }
            let (result, _) = match initialize_repository_cli(&root_str, &opts, &mut Vec::new()) {
                Ok(pair) => pair,
                Err(err) => return Some(emit_engine_error(&err, stderr)),
            };
            let _ = write_json_value(stdout, &result);
            let status = result.get("status").and_then(Value::as_str);
            Some(match status {
                Some("BLOCKED") => ExitCode::from(3),
                Some("CONFLICT") => ExitCode::from(4),
                _ => ExitCode::SUCCESS,
            })
        }
        "audit" => {
            let root_argument = argv
                .get(1)
                .filter(|a| !a.starts_with("--"))
                .map_or(".", String::as_str);
            let root = resolve_path_like_node(cwd, root_argument);
            let explicit_request = match optional_flag(
                argv,
                "--verification-request",
                Some("MISSING_VERIFICATION_REQUEST"),
            ) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let _request: Option<Value> = if let Some(ref req_path) = explicit_request {
                match read_json_input(Some(req_path), cwd, stdin_cache, stderr) {
                    InputOutcome::Value(v) => Some(v),
                    InputOutcome::Exit(code) => return Some(code),
                }
            } else {
                let default_req = root.join("assertledger.request.json");
                match fs::read_to_string(&default_req) {
                    Ok(text) => match serde_json::from_str::<Value>(&text) {
                        Ok(v) => Some(v),
                        Err(err) => {
                            if let Some(message) = format_v8_json_parse_error(&text) {
                                let _ = writeln!(stderr, "{message}");
                            } else {
                                let _ = writeln!(stderr, "{err}");
                            }
                            return Some(ExitCode::from(4));
                        }
                    },
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(err) => {
                        let _ = writeln!(stderr, "{err}");
                        return Some(ExitCode::from(5));
                    }
                }
            };
            if !fs::metadata(&root).map(|m| m.is_dir()).unwrap_or(false) {
                return Some(emit_engine_error("INVALID_REPOSITORY_ROOT", stderr));
            }
            let no_git = has_flag("--no-git");
            let excludes = configured_repository_excludes(&root);
            let opts = RepositoryAuditOptions {
                no_git,
                excludes: if excludes.is_empty() {
                    None
                } else {
                    Some(excludes)
                },
            };
            let root_str = root.to_string_lossy().into_owned();
            let raw = match block_on_future(audit_repository(&root_str, &opts))? {
                Ok(v) => v,
                Err(err) => return Some(emit_engine_error(&err, stderr)),
            };
            let result = reorder_audit_result(raw);
            if has_flag("--emit-verification-request") {
                match result.get("verificationRequest") {
                    None | Some(Value::Null) => {
                        let mut reasons: Vec<String> = result
                            .get("reasonCodes")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .map(String::from)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let init_missing = !root.join(INIT_CONFIG_FILE).is_file()
                            && explicit_request.is_none()
                            && !root.join("assertledger.request.json").is_file();
                        let reason_code = if init_missing {
                            "INIT_REQUIRED"
                        } else {
                            "AUDIT_VERIFICATION_REQUEST_UNAVAILABLE"
                        };
                        if reasons.is_empty() {
                            reasons.push(reason_code.to_string());
                        }
                        let next_action = if init_missing {
                            "Run 'assertledger init .' first (or pass --verification-request PATH) so AssertLedger can build a verification request."
                        } else {
                            "Run 'assertledger audit .' without --emit-verification-request to inspect the blocking audit diagnostics."
                        };
                        let err_payload = json!({
                            "schemaVersion": "1.0.0",
                            "status": "ERROR",
                            "reasonCode": reason_code,
                            "auditReasonCodes": reasons,
                            "explanation": "Audit could not emit a verification request for this repository.",
                            "nextAction": next_action,
                        });
                        if let Ok(line) = serde_json::to_string(&err_payload) {
                            let _ = writeln!(stderr, "{line}");
                        }
                        return Some(ExitCode::from(3));
                    }
                    Some(vr) => {
                        let _ = write_json_value(stdout, vr);
                        return Some(ExitCode::SUCCESS);
                    }
                }
            }
            Some(write_json_value(stdout, &result))
        }
        "check" => {
            let Ok((brief_mode, lang)) = extract_brief_and_lang(argv) else {
                let _ = stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            };
            let allow_unsafe = has_flag("--allow-unsafe-execution");
            let dry_run = has_flag("--dry-run");
            let json_mode = has_flag("--json");
            let env_container_image = operator_env_opt("ASSERTLEDGER_CONTAINER_IMAGE");
            let env_container_runtime = operator_env_opt("ASSERTLEDGER_CONTAINER_RUNTIME");
            let env_container_transport = operator_env_opt("ASSERTLEDGER_CONTAINER_TRANSPORT");
            if !dry_run
                && !allow_unsafe
                && !has_flag("--container-image")
                && env_container_image.is_none()
            {
                if json_mode {
                    return Some(emit_check_error(
                        "GIT_REGRESSION_UNSAFE_EXECUTION_NOT_ALLOWED",
                        true,
                        stdout,
                        stderr,
                    ));
                }
                let _ = stderr.write_all(
                    b"Refusing trusted-local execution without --allow-unsafe-execution.\n\
Pass --container-image NAME@sha256:DIGEST (or set ASSERTLEDGER_CONTAINER_IMAGE) to qualify inside an isolated container,\n\
run 'assertledger doctor --container' to check container readiness,\n\
or authorize UNSANDBOXED trusted-local execution with --allow-unsafe-execution only for reviewed code.\n",
                );
                return Some(ExitCode::from(4));
            }
            let parsed = match parse_check_arguments(argv, cwd) {
                Ok(p) => p,
                Err(code) => return Some(emit_check_error(&code, json_mode, stdout, stderr)),
            };
            if parsed.container_image.is_some() && allow_unsafe {
                return Some(emit_check_error(
                    "ISOLATION_MODE_CONFLICT",
                    json_mode,
                    stdout,
                    stderr,
                ));
            }
            if allow_unsafe
                && (parsed.container_runtime.is_some() || parsed.container_transport.is_some())
            {
                return Some(emit_check_error(
                    "ISOLATION_MODE_CONFLICT",
                    json_mode,
                    stdout,
                    stderr,
                ));
            }
            let effective_container_image = parsed.container_image.clone().or_else(|| {
                if !allow_unsafe {
                    env_container_image.clone()
                } else {
                    None
                }
            });
            if effective_container_image.is_none()
                && (parsed.container_runtime.is_some() || parsed.container_transport.is_some())
            {
                return Some(emit_check_error(
                    "ISOLATION_MODE_CONFLICT",
                    json_mode,
                    stdout,
                    stderr,
                ));
            }
            let effective_container_runtime = if effective_container_image.is_some() {
                parsed.container_runtime.clone().or(env_container_runtime)
            } else {
                None
            };
            let effective_container_transport = if effective_container_image.is_some() {
                parsed
                    .container_transport
                    .clone()
                    .or(env_container_transport)
            } else {
                None
            };
            let detected_adapter = parsed.adapter;
            if parsed.dry_run {
                if let Some(ref raw) = effective_container_runtime
                    && let Err(code) = parse_container_runtime_command(&Value::String(raw.clone()))
                {
                    return Some(emit_check_error(&code, json_mode, stdout, stderr));
                }
                if let Some(ref raw) = effective_container_transport
                    && let Err(code) = parse_container_transport(&Value::String(raw.clone()))
                {
                    return Some(emit_check_error(&code, json_mode, stdout, stderr));
                }
                let effective_after = parsed.after.as_deref().unwrap_or("HEAD");
                let execution_mode = if effective_container_image.is_some() {
                    "container"
                } else if allow_unsafe {
                    "trusted-local"
                } else {
                    "not-authorized"
                };
                let mut plan = json!({
                    "schemaVersion": "1.0.0",
                    "status": "DRY_RUN",
                    "mode": "dry-run",
                    "repository": parsed.repository,
                    "adapter": detected_adapter,
                    "before": parsed.before,
                    "after": effective_after,
                    "neutral": parsed.neutral,
                    "neutralReason": parsed.neutral_reason,
                    "test": parsed.test,
                    "tests": std::iter::once(&parsed.test).chain(parsed.extra_tests.iter()).collect::<Vec<_>>(),
                    "testAutoSelected": parsed.test_auto_selected,
                    "baseTests": parsed.base_tests,
                    "out": parsed.out,
                    "overwrite": parsed.overwrite,
                    "executionMode": execution_mode,
                });
                if let Some(total) = parsed.auto_base_tests_total
                    && let Some(obj) = plan.as_object_mut()
                {
                    obj.insert(
                        "baseTestSelectionNote".to_string(),
                        Value::String(format!(
                            "Auto-selected {} nearest base test(s) out of {} configured; pass --base-test PATH to override.",
                            parsed.base_tests.len(),
                            total
                        )),
                    );
                }
                if let Some(ref image) = effective_container_image
                    && let Some(obj) = plan.as_object_mut()
                {
                    obj.insert("containerImage".to_string(), Value::String(image.clone()));
                }
                if let Some(ms) = parsed.timeout_ms
                    && let Some(obj) = plan.as_object_mut()
                {
                    obj.insert("timeoutMs".to_string(), json!(ms));
                }
                if json_mode {
                    let _ = write_json_value(stdout, &plan);
                } else if brief_mode {
                    let rendered = brief::render_check_dry_run_brief(&plan, lang);
                    let _ = stdout.write_all(rendered.as_bytes());
                } else {
                    let mut display_plan = plan.clone();
                    display_plan["test"] = json!(brief::check_test_display(&plan));
                    let rendered = render_check_dry_run_human(&display_plan, use_color);
                    let _ = stdout.write_all(rendered.as_bytes());
                }
                return Some(ExitCode::SUCCESS);
            }
            if let Some(ref image) = effective_container_image {
                let runtime_command = match &effective_container_runtime {
                    None => None,
                    Some(raw) => match parse_container_runtime_command(&Value::String(raw.clone()))
                    {
                        Ok(cmd) => Some(cmd),
                        Err(code) => {
                            return Some(emit_check_error(&code, json_mode, stdout, stderr));
                        }
                    },
                };
                let transport = match &effective_container_transport {
                    None => None,
                    Some(raw) => match parse_container_transport(&Value::String(raw.clone())) {
                        Ok(t) => Some(t),
                        Err(code) => {
                            return Some(emit_check_error(&code, json_mode, stdout, stderr));
                        }
                    },
                };
                let options = GitRegressionOptions {
                    repository: parsed.repository,
                    before: parsed.before,
                    after: parsed.after,
                    neutral: parsed.neutral,
                    neutral_reason: parsed.neutral_reason,
                    test: parsed.test,
                    base_tests: parsed.base_tests,
                    out: parsed.out,
                    allow_unsafe_execution: false,
                    container: Some(GitRegressionContainerOptions {
                        image: image.clone(),
                        runtime_command,
                        transport,
                    }),
                };
                let exec_opts = GitRegressionExecOptions {
                    extra_tests: parsed.extra_tests,
                    overwrite: parsed.overwrite,
                    sync_last_manifest: true,
                    timeout_ms: parsed.timeout_ms,
                };
                let result = match block_on_future(qualify_git_regression_v2_with_exec(
                    &options, exec_opts,
                ))? {
                    Ok(v) => v,
                    Err(err) => return Some(emit_check_error(&err, json_mode, stdout, stderr)),
                };
                if has_flag("--json") {
                    let _ = write_json_value(stdout, &result);
                } else if brief_mode {
                    let manifest_path = format!(
                        "{}/manifest.json",
                        options.out.trim_end_matches(['/', '\\'])
                    );
                    let next = match lang {
                        Lang::Fr => format!(
                            "Action : inspectez avec 'assertledger view {manifest_path} --open'."
                        ),
                        Lang::En => {
                            format!(
                                "Next: inspect with 'assertledger view {manifest_path} --open'."
                            )
                        }
                    };
                    let rendered = brief::render_manifest_brief(&result, lang, Some(&next));
                    let _ = stdout.write_all(rendered.as_bytes());
                } else {
                    match render_git_regression_summary(&result, &options) {
                        Ok(summary) => {
                            let style = Style::new(use_color);
                            let verdict = result
                                .get("decision")
                                .and_then(|d| d.get("status"))
                                .and_then(Value::as_str)
                                .unwrap_or("UNKNOWN");
                            let _ = writeln!(
                                stdout,
                                "{}",
                                style.verdict_header("AssertLedger check", verdict)
                            );
                            let _ = stdout.write_all(summary.as_bytes());
                            let manifest_path = format!(
                                "{}/manifest.json",
                                options.out.trim_end_matches(['/', '\\'])
                            );
                            let _ = writeln!(
                                stdout,
                                "{}",
                                style.tip(&format!(
                                    "run 'assertledger view {manifest_path} --open' to inspect interactively"
                                ))
                            );
                        }
                        Err(err) => return Some(emit_engine_error(&err, stderr)),
                    }
                }
                return Some(decision_exit_code(&result));
            }

            let options = GitRegressionOptions {
                repository: parsed.repository,
                before: parsed.before,
                after: parsed.after,
                neutral: parsed.neutral,
                neutral_reason: parsed.neutral_reason,
                test: parsed.test,
                base_tests: parsed.base_tests,
                out: parsed.out,
                allow_unsafe_execution: allow_unsafe,
                container: None,
            };
            let exec_opts = GitRegressionExecOptions {
                extra_tests: parsed.extra_tests,
                overwrite: parsed.overwrite,
                sync_last_manifest: true,
                timeout_ms: parsed.timeout_ms,
            };
            let result =
                match block_on_future(qualify_git_regression_with_exec(&options, exec_opts))? {
                    Ok(v) => v,
                    Err(err) => return Some(emit_check_error(&err, json_mode, stdout, stderr)),
                };
            if has_flag("--json") {
                let _ = write_json_value(stdout, &result);
            } else if brief_mode {
                let manifest_path = format!(
                    "{}/manifest.json",
                    options.out.trim_end_matches(['/', '\\'])
                );
                let next = match lang {
                    Lang::Fr => format!(
                        "Action : inspectez avec 'assertledger view {manifest_path} --open'."
                    ),
                    Lang::En => {
                        format!("Next: inspect with 'assertledger view {manifest_path} --open'.")
                    }
                };
                let rendered = brief::render_manifest_brief(&result, lang, Some(&next));
                let _ = stdout.write_all(rendered.as_bytes());
            } else {
                match render_git_regression_summary(&result, &options) {
                    Ok(summary) => {
                        let style = Style::new(use_color);
                        let verdict = result
                            .get("decision")
                            .and_then(|d| d.get("status"))
                            .and_then(Value::as_str)
                            .unwrap_or("UNKNOWN");
                        let _ = writeln!(
                            stdout,
                            "{}",
                            style.verdict_header("AssertLedger check", verdict)
                        );
                        let _ = stdout.write_all(summary.as_bytes());
                        let manifest_path = format!(
                            "{}/manifest.json",
                            options.out.trim_end_matches(['/', '\\'])
                        );
                        let _ = writeln!(
                            stdout,
                            "{}",
                            style.tip(&format!(
                                "run 'assertledger view {manifest_path} --open' to inspect interactively"
                            ))
                        );
                    }
                    Err(err) => return Some(emit_engine_error(&err, stderr)),
                }
            }
            Some(decision_exit_code(&result))
        }
        "import-witness" => {
            let value_flags = [
                "--out",
                "--container-image",
                "--container-runtime",
                "--container-transport",
                "--env",
            ];
            let boolean_flags = [
                "--allow-unsafe-execution",
                "--allow-windows-native-execution",
                "--json",
            ];
            let mut input_arg: Option<String> = None;
            let mut index = 1;
            while index < argv.len() {
                let argument = argv[index].as_str();
                if value_flags.contains(&argument) {
                    let value = argv.get(index + 1).map(String::as_str);
                    if value.is_none() || value.is_some_and(|v| v.starts_with("--")) {
                        let _ = stderr.write_all(USAGE.as_bytes());
                        return Some(ExitCode::from(64));
                    }
                    index += 2;
                } else if !boolean_flags.contains(&argument) {
                    if argument.starts_with("--") || input_arg.is_some() {
                        let _ = stderr.write_all(USAGE.as_bytes());
                        return Some(ExitCode::from(64));
                    }
                    input_arg = Some(argument.to_string());
                    index += 1;
                } else {
                    index += 1;
                }
            }
            let out = match optional_flag(argv, "--out", None) {
                Ok(Some(v)) => v,
                Ok(None) => {
                    let _ = stderr.write_all(USAGE.as_bytes());
                    return Some(ExitCode::from(64));
                }
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let allow_unsafe = has_flag("--allow-unsafe-execution");
            let allow_windows_native = has_flag("--allow-windows-native-execution");
            let container_image = match optional_flag(argv, "--container-image", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let container_runtime = match optional_flag(argv, "--container-runtime", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let container_transport = match optional_flag(argv, "--container-transport", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let environment = repeated_flag_values(argv, "--env");
            let selected_count = usize::from(allow_unsafe)
                + usize::from(allow_windows_native)
                + usize::from(container_image.is_some());
            if selected_count > 1
                || (container_image.is_none()
                    && (container_runtime.is_some() || container_transport.is_some()))
                || (container_image.is_some() && !environment.is_empty())
            {
                return Some(emit_engine_error("ISOLATION_MODE_CONFLICT", stderr));
            }
            if selected_count == 0 {
                let _ = stderr.write_all(concat!(
                    "Refusing to replay a witness without an authorized backend: pass --container-image, ",
                    "--allow-unsafe-execution or --allow-windows-native-execution.\n",
                ).as_bytes());
                return Some(ExitCode::from(4));
            }
            let witness = match read_json_input(input_arg.as_deref(), cwd, stdin_cache, stderr) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            if let Err(err) = parse_versioned_witness_import_request(&witness) {
                match err.detail {
                    None => {
                        let _ = writeln!(stderr, "{}", err.code);
                    }
                    Some(detail) => {
                        let _ = writeln!(stderr, "{}: {detail}", err.code);
                    }
                }
                return Some(ExitCode::from(4));
            }
            let env_allowlist = if environment.is_empty() {
                DEFAULT_WITNESS_ENVIRONMENT_ALLOWLIST
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            } else {
                environment
            };
            let isolation = if let Some(image) = container_image {
                let runtime_command = match container_runtime {
                    None => None,
                    Some(raw) => match parse_container_runtime_command(&Value::String(raw)) {
                        Ok(cmd) => Some(cmd),
                        Err(code) => return Some(emit_engine_error(&code, stderr)),
                    },
                };
                let transport = match container_transport {
                    None => None,
                    Some(raw) => match parse_container_transport(&Value::String(raw)) {
                        Ok(t) => Some(t),
                        Err(code) => return Some(emit_engine_error(&code, stderr)),
                    },
                };
                WitnessImportIsolation::Container {
                    image,
                    runtime_command,
                    transport,
                }
            } else if allow_windows_native {
                WitnessImportIsolation::WindowsNative {
                    environment_allowlist: env_allowlist,
                }
            } else {
                WitnessImportIsolation::TrustedLocal {
                    environment_allowlist: env_allowlist,
                }
            };
            let out_resolved = resolve_path_like_node(cwd, &out);
            let options = WitnessImportOptions {
                out: out_resolved.to_string_lossy().into_owned(),
                isolation,
            };
            let result = match block_on_future(import_witness(&witness, &options))? {
                Ok(v) => v,
                Err(err) => return Some(emit_engine_error(&err, stderr)),
            };
            if has_flag("--json") {
                let _ = write_json_value(stdout, &result);
            } else {
                match fs::read_to_string(out_resolved.join("summary.md")) {
                    Ok(summary) => {
                        let _ = stdout.write_all(summary.as_bytes());
                    }
                    Err(e) => return Some(emit_engine_error(&e.to_string(), stderr)),
                }
            }
            Some(decision_exit_code(&result))
        }
        "verify" => {
            let Ok((brief_mode, lang)) = extract_brief_and_lang(argv) else {
                let _ = stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            };
            let verify_pos = positional_arguments(
                argv,
                &[
                    "--out",
                    "--container-runtime",
                    "--container-transport",
                    "--report-html",
                    "--lang",
                ],
            );
            let out_manifest_arg = match optional_flag_eq(argv, "--out", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let report_html_arg = match optional_flag(argv, "--report-html", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let request = match read_json_input(
                verify_pos.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            let allow_unsafe = has_flag("--allow-unsafe-execution");
            let allow_windows_native = has_flag("--allow-windows-native-execution");
            let runtime_arg = match optional_flag(argv, "--container-runtime", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let transport_arg = match optional_flag(argv, "--container-transport", None) {
                Ok(v) => v,
                Err(code) => return Some(emit_engine_error(&code, stderr)),
            };
            let isolation_kind = request
                .as_object()
                .and_then(|o| o.get("isolation"))
                .and_then(Value::as_object)
                .and_then(|iso| iso.get("kind"))
                .and_then(Value::as_str);
            let container_request = isolation_kind == Some("container");
            let windows_native_request = isolation_kind == Some("windows-native");

            if (container_request && (allow_unsafe || allow_windows_native))
                || (windows_native_request
                    && (allow_unsafe || runtime_arg.is_some() || transport_arg.is_some()))
                || (!container_request
                    && !windows_native_request
                    && (allow_windows_native || runtime_arg.is_some() || transport_arg.is_some()))
            {
                return Some(emit_engine_error("ISOLATION_MODE_CONFLICT", stderr));
            }
            if windows_native_request && !allow_windows_native {
                let _ = writeln!(
                    stderr,
                    "Refusing WINDOWS_NATIVE_UNSANDBOXED execution without --allow-windows-native-execution."
                );
                return Some(ExitCode::from(4));
            }
            if !container_request && !windows_native_request && !allow_unsafe {
                let _ = writeln!(
                    stderr,
                    "Refusing trusted-local execution without --allow-unsafe-execution."
                );
                return Some(ExitCode::from(4));
            }

            let schema_version = request.get("schemaVersion").and_then(Value::as_str);
            let effective_runtime_arg = if container_request {
                runtime_arg.or_else(|| operator_env_opt("ASSERTLEDGER_CONTAINER_RUNTIME"))
            } else {
                runtime_arg
            };
            let effective_transport_arg = if container_request {
                transport_arg.or_else(|| operator_env_opt("ASSERTLEDGER_CONTAINER_TRANSPORT"))
            } else {
                transport_arg
            };
            let container_runtime_command = match effective_runtime_arg {
                None => None,
                Some(raw) => match parse_container_runtime_command(&Value::String(raw)) {
                    Ok(cmd) => Some(cmd),
                    Err(code) => return Some(emit_engine_error(&code, stderr)),
                },
            };
            let container_transport = match effective_transport_arg {
                None => None,
                Some(raw) => match parse_container_transport(&Value::String(raw)) {
                    Ok(t) => Some(t),
                    Err(code) => return Some(emit_engine_error(&code, stderr)),
                },
            };

            let authorized = if container_request {
                request.clone()
            } else {
                authorize_trusted_local(&request)
            };

            let validation_err = match schema_version {
                Some("6.0.0") => parse_verification_request_v6(&authorized).err(),
                Some("5.0.0") => parse_verification_request_v5(&authorized).err(),
                Some("4.0.0") => parse_verification_request_v4(&authorized).err(),
                Some("3.0.0") => parse_verification_request_v3(&authorized).err(),
                Some("2.0.0") => parse_verification_request_v2(&authorized).err(),
                _ if container_request => parse_verification_request_v2(&authorized).err(),
                _ => parse_verification_request(&authorized).err(),
            };
            if let Some(err) = validation_err {
                match err.detail {
                    None => {
                        let _ = writeln!(stderr, "{}", err.code);
                    }
                    Some(detail) => {
                        let _ = writeln!(stderr, "{}: {detail}", err.code);
                    }
                }
                return Some(ExitCode::from(4));
            }

            // Only the manifest the hooks read is bound to HEAD: any other output keeps the exact
            // provenance its author declared.
            let gate_root = out_manifest_arg
                .as_deref()
                .and_then(|raw_out| gate_manifest_root(&resolve_path_like_node(cwd, raw_out)));
            let binding = match gate_root.as_deref() {
                Some(root) => block_on_future(bind_reference_to_head(root, cwd, &authorized))?,
                None => HeadBinding::NoCommit,
            };
            // `_export` holds the committed content the campaign runs on until the command returns.
            let (authorized, _export) = match binding {
                HeadBinding::Bound { request, export } => {
                    let _ = writeln!(
                        stderr,
                        "{}",
                        brief::render_bound_proof_note(&export.commit, lang)
                    );
                    (request, Some(export))
                }
                HeadBinding::Unbound { .. } if declares_reference_commit(&authorized) => {
                    return Some(emit_engine_error(
                        "VERIFY_DECLARED_COMMIT_UNVERIFIED",
                        stderr,
                    ));
                }
                HeadBinding::Unbound { reason } => {
                    let _ = writeln!(
                        stderr,
                        "{}",
                        brief::render_unbound_proof_note(&reason, lang)
                    );
                    (authorized, None)
                }
                HeadBinding::NoCommit => (authorized, None),
            };
            let runtime_options = VerifyCampaignOptions {
                container_runtime_command,
                container_transport,
                vitest_dependency_root: None,
            };
            let (result, infra_diagnostics) = match block_on_future(
                verify_campaign_with_diagnostics(authorized, &runtime_options),
            )? {
                Ok(v) => v,
                Err(err) => return Some(emit_engine_error(&err, stderr)),
            };
            if !infra_diagnostics.is_empty() {
                let mut seen: HashSet<String> = HashSet::new();
                for diag in infra_diagnostics
                    .iter()
                    .filter(|d| seen.insert((*d).clone()))
                    .take(6)
                {
                    let _ = writeln!(stderr, "[INFRA_ERROR diagnostic] {diag}");
                }
            }
            if let Some(ref raw_out) = out_manifest_arg {
                let manifest_json = match serde_json::to_string_pretty(&result) {
                    Ok(text) => format!("{text}\n"),
                    Err(err) => return Some(emit_engine_error(&err.to_string(), stderr)),
                };
                let out_path = resolve_path_like_node(cwd, raw_out);
                if let Err(err) = write_utf8_no_bom_refusing_symlinks(&out_path, &manifest_json) {
                    return Some(emit_engine_error(&err, stderr));
                }
            }
            let mut resolved_report_path: Option<PathBuf> = None;
            if let Some(ref raw_path) = report_html_arg {
                let manifest_json = match serialize_manifest_json(&result) {
                    Ok(text) => text,
                    Err(err) => return Some(emit_engine_error(&err, stderr)),
                };
                let out_path = resolve_path_like_node(cwd, raw_path);
                if let Err(err) =
                    crate::units::view_cli::write_proof_explorer_html(&manifest_json, &out_path)
                {
                    return Some(emit_engine_error(&err, stderr));
                }
                resolved_report_path = Some(out_path);
            }
            if brief_mode {
                let rendered = brief::render_manifest_brief(&result, lang, None);
                let _ = stdout.write_all(rendered.as_bytes());
            } else if has_flag("--json") || !is_tty {
                let _ = write_json_value(stdout, &result);
            } else {
                let rendered =
                    render_verify_human(&result, use_color, resolved_report_path.as_deref());
                let _ = stdout.write_all(rendered.as_bytes());
            }
            Some(decision_exit_code(&result))
        }
        "qualify" => {
            let unknown_flag = argv.get(1..).unwrap_or(&[]).iter().any(|item| {
                item.starts_with("--") && item != "--allow-unsafe-execution" && item != "--json"
            });
            if unknown_flag || positional.len() > 2 {
                let _ = stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            }
            if !has_flag("--allow-unsafe-execution") {
                let _ = writeln!(
                    stderr,
                    "Refusing UNSANDBOXED qualification without --allow-unsafe-execution."
                );
                return Some(ExitCode::from(4));
            }
            let input = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            if assertledger_engine::qualification::validate_qualification_execution_request(&input)
                .is_err()
            {
                if let Some(message) = format_zod_issues_json_object_error(
                    &input,
                    QUALIFICATION_EXECUTION_REQUEST_FIELDS,
                ) {
                    let _ = writeln!(stderr, "{message}");
                } else {
                    let _ = writeln!(stderr, "QUALIFICATION_EXECUTION_REQUEST_INVALID");
                }
                return Some(ExitCode::from(5));
            }
            let result = match block_on_future(qualify_orchestration(
                input,
                Some(json!({ "allowUnsafeExecution": true })),
            ))? {
                Ok(v) => v,
                Err(err) => return Some(emit_engine_error(&err, stderr)),
            };
            let _ = write_json_value(stdout, &result);
            let decision = result.get("decision").and_then(Value::as_str);
            Some(match decision {
                Some("QUALIFIED") => ExitCode::SUCCESS,
                Some("OPEN") => ExitCode::from(3),
                _ => ExitCode::from(2),
            })
        }
        "benchmark-acquire" => {
            let request = match read_json_input(
                positional.get(1).map(String::as_str),
                cwd,
                stdin_cache,
                stderr,
            ) {
                InputOutcome::Value(v) => v,
                InputOutcome::Exit(code) => return Some(code),
            };
            if !has_flag("--allow-unsafe-execution") {
                let _ = writeln!(
                    stderr,
                    "Refusing trusted-local execution without --allow-unsafe-execution."
                );
                return Some(ExitCode::from(4));
            }
            if parse_agentic_benchmark_acquisition_request(&request).is_err() {
                if let Some(message) = format_zod_pretty_object_error(
                    "AGENTIC_BENCHMARK_ACQUISITION_REQUEST_INVALID",
                    &request,
                    AGENTIC_BENCHMARK_ACQUISITION_REQUEST_FIELDS,
                ) {
                    let _ = writeln!(stderr, "{message}");
                } else {
                    let _ = writeln!(stderr, "AGENTIC_BENCHMARK_ACQUISITION_REQUEST_INVALID");
                }
                return Some(ExitCode::from(4));
            }
            let adapter_kind = request
                .get("verificationRequest")
                .and_then(|vr| vr.get("adapter"))
                .and_then(|a| a.get("kind"))
                .and_then(Value::as_str);
            if adapter_kind != Some("testforge-command") {
                return Some(emit_engine_error(
                    "BENCHMARK_PHASE_ACQUISITION_UNSUPPORTED_NODE_TEST",
                    stderr,
                ));
            }
            Some(emit_engine_error(
                "BENCHMARK_ACQUISITION_RUNTIME_UNAVAILABLE",
                stderr,
            ))
        }
        _ => None,
    }
}

pub fn run(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    let mut argv = Vec::new();
    if command != crate::cli::ROOT {
        argv.push(OsString::from(command));
    }
    if let Some(rest) = matches.get_many::<OsString>("args") {
        argv.extend(rest.cloned());
    }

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
    handle_command_with_tty(
        &resolved,
        &str_argv,
        &cwd,
        &mut stdin_cache,
        &mut stdout,
        &mut stderr,
        is_tty,
        use_color,
    )
}

#[cfg(test)]
mod tests;
