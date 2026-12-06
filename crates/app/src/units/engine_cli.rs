#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use clap::ArgMatches;
use contracts_rs::parsers::agentic::parse_agentic_benchmark_acquisition_request;
use contracts_rs::parsers::verification::{
    parse_verification_request, parse_verification_request_v2, parse_verification_request_v3,
    parse_verification_request_v4, parse_verification_request_v5, parse_verification_request_v6,
    parse_versioned_witness_import_request,
};
use contracts_rs::port::is_repository_exclude_name;
use diagnostics_rs::{
    quote_repository_entry_str, render_diagnostics_slice, render_repository_link_refusal,
};
use engine_rs::common::{
    canonicalize, compare_ordinal, json_stringify_string, node_realpath, portable_path_key,
    sha256_bytes, sha256_canonical, sha256_file_streaming, sha256_str,
};
use engine_rs::connection::{
    ClientConnectionArtifact, ClientConnectionArtifactState, ClientConnectionResult,
};
use engine_rs::container::{parse_container_runtime_command, parse_container_transport};
use engine_rs::demo::{FixtureDemoResult, run_fixture_demo_with};
use engine_rs::engine::{
    RepositoryAuditOptions, RepositoryLinkAssessment, analyze_repository, assess_repository_links,
    audit_repository, effective_excludes,
};
use engine_rs::git_regression::{
    GitRegressionContainerOptions, GitRegressionOptions, render_git_regression_summary,
};
use engine_rs::plug::{HarnessSelection, plug_repository_with_gate, read_plug_gate_status};
use engine_rs::runtime_doctor::{InitConfigurationSummary, RuntimeDoctorResult};
use engine_rs::setup::{RepositorySetupArtifact, RepositorySetupResult, RepositorySetupRollback};
use engine_rs::test_closure::init_javascript_module_specifiers;
use engine_rs::witness_import::{
    DEFAULT_WITNESS_ENVIRONMENT_ALLOWLIST, WitnessImportIsolation, WitnessImportOptions,
};
use engine_runtime_rs::git_regression::{qualify_git_regression, qualify_git_regression_v2};
use engine_runtime_rs::qualification::qualify_orchestration;
use engine_runtime_rs::runtime_doctor::doctor_repository_runtime_with_summary;
use engine_runtime_rs::verify::{
    VerifyCampaignOptions, verify_campaign, verify_campaign_with_diagnostics,
};
use engine_runtime_rs::witness_import::import_witness;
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
    let resilient = engine_rs::scan::walk_files_resilient(&root, &inv_excludes)?;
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
    let inventory = engine_rs::engine::RepositoryInventory {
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

            if ev_kind == Some("PACKAGE_MANIFEST")
                || file == "package.json"
                || file == "pyproject.toml"
            {
                let text = match read_bounded_utf8(&full_path, MAX_INIT_MANIFEST_BYTES) {
                    Ok(t) => t,
                    Err(_) if options.dry_run => {
                        unreadable_evidence.insert(file.clone());
                        continue;
                    }
                    Err(e) => return Err(format!("{file}: {e}")),
                };
                manifest_contents.insert(file.clone(), text);
            } else if ev_kind == Some("TEST_SOURCE") {
                let lower = file.to_ascii_lowercase();
                let is_js = matches!(
                    Path::new(&lower).extension().and_then(|e| e.to_str()),
                    Some("js" | "cjs" | "mjs" | "jsx" | "ts" | "cts" | "mts" | "tsx")
                );
                if is_js {
                    let read_res = match options.max_test_source_bytes {
                        Some(limit) => read_bounded_utf8(&full_path, limit),
                        None => {
                            fs::read(&full_path).map(|b| String::from_utf8_lossy(&b).into_owned())
                        }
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

    if (framework_facts.len() > 1 && framework_override.is_none())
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

    let framework = framework_override.or_else(|| framework_facts.iter().next().cloned());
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
                for name in engine_runtime_rs::cargo_verify::extract_rust_test_names(&text) {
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

// ---- CLIENT CONNECT / DISCONNECT / SETUP (pure-Rust executable launch) ----

fn toml_string(value: &str) -> String {
    json_stringify_string(value)
}

fn resolve_client_launch(executable: &str, root: &str) -> (String, Vec<String>) {
    (
        executable.to_string(),
        vec!["mcp".to_string(), "--root".to_string(), root.to_string()],
    )
}

fn codex_config(executable: &str, root: &str) -> String {
    let (command, args) = resolve_client_launch(executable, root);
    let args_toml = args
        .iter()
        .map(|s| toml_string(s))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "[mcp_servers.assertledger]\ncommand = {}\nargs = [{}]\ncwd = {}\n",
        toml_string(&command),
        args_toml,
        toml_string(root),
    )
}

fn mcp_descriptor(executable: &str, root: &str) -> String {
    let (command, args) = resolve_client_launch(executable, root);
    let val = json!({
        "transport": "stdio",
        "command": command,
        "args": args,
        "cwd": root,
    });
    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
    format!("{text}\n")
}

fn claude_code_config(executable: &str, root: &str) -> String {
    let (command, args) = resolve_client_launch(executable, root);
    let val = json!({
        "mcpServers": {
            "assertledger": {
                "type": "stdio",
                "command": command,
                "args": args,
            }
        }
    });
    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
    format!("{text}\n")
}

fn mcp_json_config(executable: &str, root: &str) -> String {
    let (command, args) = resolve_client_launch(executable, root);
    let val = json!({
        "mcpServers": {
            "assertledger": {
                "command": command,
                "args": args,
            }
        }
    });
    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
    format!("{text}\n")
}

fn cursor_config(executable: &str, root: &str) -> String {
    mcp_json_config(executable, root)
}

fn vscode_config(executable: &str, root: &str) -> String {
    let (command, args) = resolve_client_launch(executable, root);
    let val = json!({
        "servers": {
            "assertledger": {
                "type": "stdio",
                "command": command,
                "args": args,
            }
        }
    });
    let text = serde_json::to_string_pretty(&val).unwrap_or_default();
    format!("{text}\n")
}

fn client_requires_skill(client: &str) -> bool {
    matches!(client, "codex" | "claude-code")
}

fn packaged_skill(executable: &Path) -> Result<String, String> {
    let Some(pkg_root) = executable.parent().and_then(Path::parent) else {
        return Ok(engine_rs::assets::PACKAGED_SKILL_MD.to_string());
    };
    let skill_path = pkg_root.join("integrations").join("skill").join("SKILL.md");
    let meta = match fs::symlink_metadata(&skill_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(engine_rs::assets::PACKAGED_SKILL_MD.to_string());
        }
        Err(e) => return Err(e.to_string()),
    };
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err("CONNECT_SKILL_PATH_UNSAFE".to_string());
    }
    fs::read_to_string(&skill_path).map_err(|e| e.to_string())
}

fn build_client_artifacts(
    client: &str,
    root: &Path,
    executable: &Path,
    skill: Option<String>,
) -> Result<Vec<ClientConnectionArtifact>, String> {
    let root_str = root.to_string_lossy().into_owned();
    let exe_str = executable.to_string_lossy().into_owned();
    match client {
        "mcp" => Ok(vec![ClientConnectionArtifact {
            kind: "descriptor".to_string(),
            path: None,
            content: mcp_descriptor(&exe_str, &root_str),
        }]),
        "mcp-json" => Ok(vec![ClientConnectionArtifact {
            kind: "configuration".to_string(),
            path: Some(root.join(".mcp.json").to_string_lossy().into_owned()),
            content: mcp_json_config(&exe_str, &root_str),
        }]),
        "cursor" => Ok(vec![ClientConnectionArtifact {
            kind: "configuration".to_string(),
            path: Some(
                root.join(".cursor")
                    .join("mcp.json")
                    .to_string_lossy()
                    .into_owned(),
            ),
            content: cursor_config(&exe_str, &root_str),
        }]),
        "vscode" => Ok(vec![ClientConnectionArtifact {
            kind: "configuration".to_string(),
            path: Some(
                root.join(".vscode")
                    .join("mcp.json")
                    .to_string_lossy()
                    .into_owned(),
            ),
            content: vscode_config(&exe_str, &root_str),
        }]),
        "codex" => {
            let skill = skill.ok_or_else(|| "CONNECT_SKILL_REQUIRED".to_string())?;
            Ok(vec![
                ClientConnectionArtifact {
                    kind: "configuration".to_string(),
                    path: Some(
                        root.join(".codex")
                            .join("config.toml")
                            .to_string_lossy()
                            .into_owned(),
                    ),
                    content: codex_config(&exe_str, &root_str),
                },
                ClientConnectionArtifact {
                    kind: "skill".to_string(),
                    path: Some(
                        root.join(".agents")
                            .join("skills")
                            .join("assertledger")
                            .join("SKILL.md")
                            .to_string_lossy()
                            .into_owned(),
                    ),
                    content: skill,
                },
            ])
        }
        "claude-code" => {
            let skill = skill.ok_or_else(|| "CONNECT_SKILL_REQUIRED".to_string())?;
            Ok(vec![
                ClientConnectionArtifact {
                    kind: "configuration".to_string(),
                    path: Some(root.join(".mcp.json").to_string_lossy().into_owned()),
                    content: claude_code_config(&exe_str, &root_str),
                },
                ClientConnectionArtifact {
                    kind: "skill".to_string(),
                    path: Some(
                        root.join(".claude")
                            .join("skills")
                            .join("assertledger")
                            .join("SKILL.md")
                            .to_string_lossy()
                            .into_owned(),
                    ),
                    content: skill,
                },
            ])
        }
        _ => Err("CONNECT_CLIENT_UNSUPPORTED".to_string()),
    }
}

fn validate_client_parent(root: &Path, target_path: &Path, error_code: &str) -> Result<(), String> {
    let parent = target_path.parent().ok_or_else(|| error_code.to_string())?;
    let rel = parent
        .strip_prefix(root)
        .map_err(|_| error_code.to_string())?;
    let mut current = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                    Err(e) => return Err(e.to_string()),
                    Ok(meta) => {
                        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                            return Err(error_code.to_string());
                        }
                        let resolved = node_realpath(&current).map_err(|e| e.to_string())?;
                        if resolved != current {
                            return Err(error_code.to_string());
                        }
                    }
                }
            }
            _ => return Err(error_code.to_string()),
        }
    }
    Ok(())
}

fn inspect_client_artifact(
    artifact: &ClientConnectionArtifact,
    error_code: &str,
) -> Result<ClientConnectionArtifactState, String> {
    let Some(ref p) = artifact.path else {
        return Ok(ClientConnectionArtifactState::Absent);
    };
    let path = Path::new(p);
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(ClientConnectionArtifactState::Absent),
        Err(e) => Err(e.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Err(error_code.to_string());
            }
            let bytes = fs::read(path).map_err(|e| e.to_string())?;
            if bytes == artifact.content.as_bytes() {
                Ok(ClientConnectionArtifactState::Unchanged)
            } else {
                Ok(ClientConnectionArtifactState::Conflict)
            }
        }
    }
}

fn create_safe_client_parents(root: &Path, target_path: &Path) -> Result<(), String> {
    let parent = target_path
        .parent()
        .ok_or_else(|| "CONNECT_CONFIG_PATH_UNSAFE".to_string())?;
    let rel = parent
        .strip_prefix(root)
        .map_err(|_| "CONNECT_CONFIG_PATH_UNSAFE".to_string())?;
    let mut current = root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            return Err("CONNECT_CONFIG_PATH_UNSAFE".to_string());
        };
        current.push(part);
        match fs::create_dir(&current) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.to_string()),
        }
        let meta = fs::symlink_metadata(&current).map_err(|e| e.to_string())?;
        let resolved = node_realpath(&current).map_err(|e| e.to_string())?;
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() || resolved != current {
            return Err("CONNECT_CONFIG_PATH_UNSAFE".to_string());
        }
    }
    Ok(())
}

fn resolve_root_or_node_enoent(requested_root: &Path) -> Result<PathBuf, String> {
    let root = match node_realpath(requested_root) {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(format!(
                "ENOENT: no such file or directory, realpath '{}'",
                requested_root.display()
            ));
        }
        Err(e) => return Err(e.to_string()),
    };
    let meta = fs::metadata(&root).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }
    Ok(root)
}

struct CliConnectionPlan {
    result: ClientConnectionResult,
    states: Vec<ClientConnectionArtifactState>,
    reason_codes: Option<Vec<String>>,
    diagnostic_paths: Option<Vec<String>>,
}

fn plan_client_connection_cli(
    requested_root: &Path,
    executable: &Path,
    client: &str,
) -> Result<CliConnectionPlan, String> {
    let root = resolve_root_or_node_enoent(requested_root)?;
    if client == "mcp" {
        let artifacts = build_client_artifacts(client, &root, executable, None)?;
        return Ok(CliConnectionPlan {
            result: ClientConnectionResult {
                client: client.to_string(),
                status: "EMITTED".to_string(),
                artifacts,
                reason_codes: None,
                diagnostic_paths: None,
            },
            states: vec![ClientConnectionArtifactState::Absent],
            reason_codes: None,
            diagnostic_paths: None,
        });
    }
    let skill = if client_requires_skill(client) {
        Some(packaged_skill(executable)?)
    } else {
        None
    };
    let artifacts = build_client_artifacts(client, &root, executable, skill)?;
    let mut states = Vec::with_capacity(artifacts.len());
    let mut unsafe_paths = Vec::new();
    let mut conflict_paths = Vec::new();
    for artifact in &artifacts {
        let Some(ref path_str) = artifact.path else {
            continue;
        };
        match validate_client_parent(&root, Path::new(path_str), "CONNECT_CONFIG_PATH_UNSAFE")
            .and_then(|()| inspect_client_artifact(artifact, "CONNECT_CONFIG_PATH_UNSAFE"))
        {
            Ok(state) => {
                states.push(state);
                if state == ClientConnectionArtifactState::Conflict {
                    conflict_paths.push(path_str.clone());
                }
            }
            Err(e) if e == "CONNECT_CONFIG_PATH_UNSAFE" => {
                states.push(ClientConnectionArtifactState::Conflict);
                unsafe_paths.push(path_str.clone());
            }
            Err(e) => return Err(e),
        }
    }
    let mut reason_codes = Vec::new();
    if !unsafe_paths.is_empty() {
        reason_codes.push("CONNECTION_TARGET_PATH_UNSAFE".to_string());
    }
    if !conflict_paths.is_empty() {
        reason_codes.push("CONNECTION_CONTENT_CONFLICT".to_string());
    }
    let mut diagnostic_paths = Vec::new();
    diagnostic_paths.extend(unsafe_paths);
    diagnostic_paths.extend(conflict_paths);
    diagnostic_paths.sort();

    let has_conflict = states.contains(&ClientConnectionArtifactState::Conflict);
    let rc_opt = if reason_codes.is_empty() {
        None
    } else {
        Some(reason_codes)
    };
    let dp_opt = if rc_opt.is_none() {
        None
    } else {
        Some(diagnostic_paths)
    };
    Ok(CliConnectionPlan {
        result: ClientConnectionResult {
            client: client.to_string(),
            status: if has_conflict { "CONFLICT" } else { "EMITTED" }.to_string(),
            artifacts,
            reason_codes: rc_opt.clone(),
            diagnostic_paths: dp_opt.clone(),
        },
        states,
        reason_codes: rc_opt,
        diagnostic_paths: dp_opt,
    })
}

fn connect_client_cli(
    requested_root: &Path,
    executable: &Path,
    client: &str,
    write: bool,
) -> Result<ClientConnectionResult, String> {
    let plan = plan_client_connection_cli(requested_root, executable, client)?;
    if plan.result.status == "CONFLICT" || client == "mcp" || !write {
        return Ok(plan.result);
    }
    let root = resolve_root_or_node_enoent(requested_root)?;
    if plan
        .states
        .iter()
        .all(|&s| s == ClientConnectionArtifactState::Unchanged)
    {
        return Ok(ClientConnectionResult {
            client: client.to_string(),
            status: "UNCHANGED".to_string(),
            artifacts: plan.result.artifacts,
            reason_codes: None,
            diagnostic_paths: None,
        });
    }

    for (idx, artifact) in plan.result.artifacts.iter().enumerate() {
        if artifact.path.is_none()
            || plan.states.get(idx) == Some(&ClientConnectionArtifactState::Unchanged)
        {
            continue;
        }
        if let Some(ref p) = artifact.path {
            create_safe_client_parents(&root, Path::new(p))?;
        }
    }
    for (idx, artifact) in plan.result.artifacts.iter().enumerate() {
        if plan.states.get(idx) == Some(&ClientConnectionArtifactState::Unchanged) {
            continue;
        }
        let Some(ref p) = artifact.path else {
            continue;
        };
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(p)
            .map_err(|e| e.to_string())?;
        f.write_all(artifact.content.as_bytes())
            .map_err(|e| e.to_string())?;
    }

    Ok(ClientConnectionResult {
        client: client.to_string(),
        status: "CREATED".to_string(),
        artifacts: plan.result.artifacts,
        reason_codes: None,
        diagnostic_paths: None,
    })
}

fn disconnect_client_cli(
    requested_root: &Path,
    executable: &Path,
    client: &str,
    write: bool,
) -> Result<ClientConnectionResult, String> {
    let root = resolve_root_or_node_enoent(requested_root)?;
    let skill = if client_requires_skill(client) {
        Some(packaged_skill(executable)?)
    } else {
        None
    };
    let artifacts = build_client_artifacts(client, &root, executable, skill)?;
    let mut states = Vec::with_capacity(artifacts.len());
    for artifact in &artifacts {
        let Some(ref path_str) = artifact.path else {
            continue;
        };
        validate_client_parent(&root, Path::new(path_str), "DISCONNECT_PATH_UNSAFE")?;
        states.push(inspect_client_artifact(artifact, "DISCONNECT_PATH_UNSAFE")?);
    }
    if states.contains(&ClientConnectionArtifactState::Conflict) {
        return Ok(ClientConnectionResult {
            client: client.to_string(),
            status: "CONFLICT".to_string(),
            artifacts,
            reason_codes: None,
            diagnostic_paths: None,
        });
    }
    if !write {
        return Ok(ClientConnectionResult {
            client: client.to_string(),
            status: "EMITTED".to_string(),
            artifacts,
            reason_codes: None,
            diagnostic_paths: None,
        });
    }
    if states
        .iter()
        .all(|&s| s == ClientConnectionArtifactState::Absent)
    {
        return Ok(ClientConnectionResult {
            client: client.to_string(),
            status: "ABSENT".to_string(),
            artifacts,
            reason_codes: None,
            diagnostic_paths: None,
        });
    }

    for (idx, artifact) in artifacts.iter().enumerate() {
        if states.get(idx) == Some(&ClientConnectionArtifactState::Absent) {
            continue;
        }
        let Some(ref p) = artifact.path else {
            continue;
        };
        fs::remove_file(p).map_err(|e| e.to_string())?;
    }

    Ok(ClientConnectionResult {
        client: client.to_string(),
        status: "REMOVED".to_string(),
        artifacts,
        reason_codes: None,
        diagnostic_paths: None,
    })
}

fn setup_init_result(mut result: Value) -> Value {
    if result.get("schemaVersion").and_then(Value::as_str) == Some("3.0.0")
        && let Some(obj) = result.as_object_mut()
    {
        obj.shift_remove("detectedFrameworks");
        obj.insert(
            "schemaVersion".to_string(),
            Value::String("1.0.0".to_string()),
        );
    }
    result
}

fn setup_repository_cli(
    requested_root: &Path,
    executable: &Path,
    client: &str,
    write: bool,
) -> Result<RepositorySetupResult, String> {
    let mode = if write { "write" } else { "dry-run" }.to_string();
    let limitations: Vec<String> = SETUP_LIMITATIONS.iter().map(|s| (*s).to_string()).collect();
    let requested_root_str = requested_root.to_string_lossy().into_owned();

    let (init_plan_raw, _) = initialize_repository_cli(
        &requested_root_str,
        &CliInitOptions {
            dry_run: true,
            ..CliInitOptions::default()
        },
        &mut Vec::new(),
    )?;
    let init_plan = setup_init_result(init_plan_raw);
    let init_status = init_plan
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("CONFLICT")
        .to_string();
    let init_reason_codes: Vec<String> = init_plan
        .get("reasonCodes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    if init_status == "CONFLICT"
        && init_reason_codes
            .iter()
            .any(|c| c == "REPOSITORY_ROOT_INVALID")
    {
        return Ok(RepositorySetupResult {
            status: "CONFLICT".to_string(),
            client: client.to_string(),
            mode,
            init: init_plan,
            connection: ClientConnectionResult {
                client: client.to_string(),
                status: "CONFLICT".to_string(),
                artifacts: Vec::new(),
                reason_codes: None,
                diagnostic_paths: None,
            },
            artifacts: Vec::new(),
            rollback: RepositorySetupRollback {
                status: "NOT_REQUIRED".to_string(),
                removed: Vec::new(),
                unresolved: Vec::new(),
            },
            limitations,
            reason_codes: Some(init_reason_codes),
            next_actions: Some(vec![
                "Provide an existing readable repository directory, then rerun setup.".to_string(),
            ]),
            diagnostic_paths: Some(vec![requested_root_str]),
        });
    }

    let resolved_root = node_realpath(requested_root).map_err(|e| e.to_string())?;
    let resolved_root_str = resolved_root.to_string_lossy().into_owned();

    let action_paths: Vec<String> = init_plan
        .get("actions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|a| a.get("path").and_then(Value::as_str).map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let mut artifacts: Vec<RepositorySetupArtifact> = init_plan
        .get("files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|f| f.get("path").and_then(Value::as_str))
                .map(|rel| {
                    let state = if init_status == "CONFLICT" {
                        "CONFLICT"
                    } else if action_paths.iter().any(|a| a == rel) {
                        "WOULD_CREATE"
                    } else {
                        "UNCHANGED"
                    };
                    RepositorySetupArtifact {
                        owner: "init".to_string(),
                        path: resolved_root.join(rel).to_string_lossy().into_owned(),
                        state: state.to_string(),
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let conn_plan = plan_client_connection_cli(&resolved_root, executable, client)?;
    for (idx, art) in conn_plan.result.artifacts.iter().enumerate() {
        let Some(ref p) = art.path else {
            continue;
        };
        let state = match conn_plan.states.get(idx) {
            Some(ClientConnectionArtifactState::Absent) => "WOULD_CREATE",
            Some(ClientConnectionArtifactState::Unchanged) => "UNCHANGED",
            _ => "CONFLICT",
        };
        artifacts.push(RepositorySetupArtifact {
            owner: "connection".to_string(),
            path: p.clone(),
            state: state.to_string(),
        });
    }

    let mut combined_reasons: Vec<String> = Vec::new();
    if init_status == "CONFLICT" || init_status == "BLOCKED" {
        for r in &init_reason_codes {
            if !combined_reasons.contains(r) {
                combined_reasons.push(r.clone());
            }
        }
    }
    if let Some(ref conn_rcs) = conn_plan.reason_codes {
        for r in conn_rcs {
            if !combined_reasons.contains(r) {
                combined_reasons.push(r.clone());
            }
        }
    }

    let mut next_actions = Vec::new();
    if (init_status == "CONFLICT" || init_status == "BLOCKED") && !init_reason_codes.is_empty() {
        next_actions.push(
            "Resolve the repository initialization reason codes, then rerun setup.".to_string(),
        );
    }
    if conn_plan
        .reason_codes
        .as_ref()
        .is_some_and(|rcs| rcs.iter().any(|c| c == "CONNECTION_TARGET_PATH_UNSAFE"))
    {
        next_actions.push(
            "Replace unsafe client target paths with regular local paths, then rerun setup."
                .to_string(),
        );
    }
    if conn_plan
        .reason_codes
        .as_ref()
        .is_some_and(|rcs| rcs.iter().any(|c| c == "CONNECTION_CONTENT_CONFLICT"))
    {
        next_actions.push(
            "Inspect and resolve conflicting client artifact contents, then rerun setup."
                .to_string(),
        );
    }
    let mut diag_paths = Vec::new();
    if (init_status == "CONFLICT" || init_status == "BLOCKED") && !init_reason_codes.is_empty() {
        diag_paths.push(resolved_root_str.clone());
    }
    if let Some(ref cp) = conn_plan.diagnostic_paths {
        diag_paths.extend(cp.iter().cloned());
    }

    let (rc_opt, na_opt, dp_opt) = if combined_reasons.is_empty() {
        (None, None, None)
    } else {
        (Some(combined_reasons), Some(next_actions), Some(diag_paths))
    };

    if init_status == "CONFLICT" || conn_plan.result.status == "CONFLICT" {
        return Ok(RepositorySetupResult {
            status: "CONFLICT".to_string(),
            client: client.to_string(),
            mode,
            init: init_plan,
            connection: conn_plan.result,
            artifacts,
            rollback: RepositorySetupRollback {
                status: "NOT_REQUIRED".to_string(),
                removed: Vec::new(),
                unresolved: Vec::new(),
            },
            limitations,
            reason_codes: rc_opt,
            next_actions: na_opt,
            diagnostic_paths: dp_opt,
        });
    }
    if init_status == "BLOCKED" {
        return Ok(RepositorySetupResult {
            status: "BLOCKED".to_string(),
            client: client.to_string(),
            mode,
            init: init_plan,
            connection: conn_plan.result,
            artifacts,
            rollback: RepositorySetupRollback {
                status: "NOT_REQUIRED".to_string(),
                removed: Vec::new(),
                unresolved: Vec::new(),
            },
            limitations,
            reason_codes: rc_opt,
            next_actions: na_opt,
            diagnostic_paths: dp_opt,
        });
    }

    let unchanged = artifacts.iter().all(|a| a.state == "UNCHANGED");
    if !write {
        return Ok(RepositorySetupResult {
            status: if unchanged {
                "UNCHANGED"
            } else {
                "WOULD_CREATE"
            }
            .to_string(),
            client: client.to_string(),
            mode,
            init: init_plan,
            connection: conn_plan.result,
            artifacts,
            rollback: RepositorySetupRollback {
                status: "NOT_REQUIRED".to_string(),
                removed: Vec::new(),
                unresolved: Vec::new(),
            },
            limitations,
            reason_codes: rc_opt,
            next_actions: na_opt,
            diagnostic_paths: dp_opt,
        });
    }

    let (applied_init_raw, _) = initialize_repository_cli(
        &resolved_root_str,
        &CliInitOptions {
            dry_run: false,
            ..CliInitOptions::default()
        },
        &mut Vec::new(),
    )?;
    let applied_init = setup_init_result(applied_init_raw);
    let applied_init_status = applied_init
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("CONFLICT")
        .to_string();
    if applied_init_status == "CONFLICT" || applied_init_status == "BLOCKED" {
        return Ok(RepositorySetupResult {
            status: applied_init_status,
            client: client.to_string(),
            mode,
            init: applied_init,
            connection: conn_plan.result,
            artifacts,
            rollback: RepositorySetupRollback {
                status: "NOT_REQUIRED".to_string(),
                removed: Vec::new(),
                unresolved: Vec::new(),
            },
            limitations,
            reason_codes: rc_opt,
            next_actions: na_opt,
            diagnostic_paths: dp_opt,
        });
    }

    let applied_connection = connect_client_cli(&resolved_root, executable, client, true)?;

    let final_artifacts = artifacts
        .into_iter()
        .map(|mut a| {
            if a.state == "WOULD_CREATE" {
                a.state = "CREATED".to_string();
            } else {
                a.state = "UNCHANGED".to_string();
            }
            a
        })
        .collect();
    let final_status =
        if applied_init_status == "UNCHANGED" && applied_connection.status == "UNCHANGED" {
            "UNCHANGED"
        } else {
            "CREATED"
        }
        .to_string();

    Ok(RepositorySetupResult {
        status: final_status,
        client: client.to_string(),
        mode,
        init: applied_init,
        connection: applied_connection,
        artifacts: final_artifacts,
        rollback: RepositorySetupRollback {
            status: "NOT_REQUIRED".to_string(),
            removed: Vec::new(),
            unresolved: Vec::new(),
        },
        limitations,
        reason_codes: rc_opt,
        next_actions: na_opt,
        diagnostic_paths: dp_opt,
    })
}

fn setup_command_failure_value(
    status: &str,
    code: &str,
    next_action: &str,
    rollback_status: &str,
    client: Option<&str>,
    mode: Option<&str>,
    diagnostic_paths: &[String],
) -> Value {
    let mut map = Map::new();
    map.insert("status".to_string(), Value::String(status.to_string()));
    map.insert("code".to_string(), Value::String(code.to_string()));
    if let Some(c) = client {
        map.insert("client".to_string(), Value::String(c.to_string()));
    }
    if let Some(m) = mode {
        map.insert("mode".to_string(), Value::String(m.to_string()));
    }
    map.insert("artifacts".to_string(), json!([]));
    map.insert(
        "rollback".to_string(),
        json!({ "status": rollback_status, "removed": [], "unresolved": [] }),
    );
    map.insert("reasonCodes".to_string(), json!([code]));
    map.insert("diagnosticPaths".to_string(), json!(diagnostic_paths));
    map.insert("nextActions".to_string(), json!([next_action]));
    map.insert("limitations".to_string(), json!([]));
    Value::Object(map)
}

fn write_setup_report(stdout: &mut impl Write, report: &Value, json_mode: bool) {
    if json_mode {
        let _ = write_json_value(stdout, report);
        return;
    }
    let status = report.get("status").and_then(Value::as_str).unwrap_or("");
    let _ = writeln!(stdout, "Setup status: {status}");
    if let Some(arts) = report.get("artifacts").and_then(Value::as_array) {
        for art in arts {
            let state = art.get("state").and_then(Value::as_str).unwrap_or("");
            let path = art.get("path").and_then(Value::as_str).unwrap_or("");
            let _ = writeln!(stdout, "{state}: {path}");
        }
    }
    if let Some(rb) = report.get("rollback")
        && let Some(rb_status) = rb.get("status").and_then(Value::as_str)
        && rb_status != "NOT_REQUIRED"
    {
        let _ = writeln!(stdout, "Rollback: {rb_status}");
        if let Some(unresolved) = rb.get("unresolved").and_then(Value::as_array) {
            for u in unresolved.iter().filter_map(Value::as_str) {
                let _ = writeln!(stdout, "Unresolved managed file: {u}");
            }
        }
    }
    let reason_codes = report
        .get("reasonCodes")
        .and_then(Value::as_array)
        .or_else(|| {
            report
                .get("init")
                .and_then(|i| i.get("reasonCodes"))
                .and_then(Value::as_array)
        });
    if let Some(codes) = reason_codes {
        for code in codes.iter().filter_map(Value::as_str) {
            let _ = writeln!(stdout, "Reason code: {code}");
        }
    }
    if let Some(paths) = report.get("diagnosticPaths").and_then(Value::as_array) {
        for p in paths.iter().filter_map(Value::as_str) {
            let _ = writeln!(stdout, "Diagnostic path: {p}");
        }
    }
    if let Some(actions) = report.get("nextActions").and_then(Value::as_array) {
        for a in actions.iter().filter_map(Value::as_str) {
            let _ = writeln!(stdout, "Next action: {a}");
        }
    }
    if let Some(lims) = report.get("limitations").and_then(Value::as_array) {
        for lim in lims.iter().filter_map(Value::as_str) {
            let _ = writeln!(stdout, "Limit: {lim}");
        }
    }
    if report.get("init").is_some()
        && report.get("mode").and_then(Value::as_str) == Some("dry-run")
        && status == "WOULD_CREATE"
    {
        let _ = writeln!(
            stdout,
            "No files changed. Re-run with --write to apply this plan."
        );
    }
}

fn setup_exit_code(status: &str) -> ExitCode {
    match status {
        "BLOCKED" => ExitCode::from(3),
        "CONFLICT" => ExitCode::from(4),
        "PARTIAL_FAILURE" => ExitCode::from(5),
        _ => ExitCode::SUCCESS,
    }
}

struct SetupArgs {
    root: PathBuf,
    client: String,
    write: bool,
    json: bool,
}

fn parse_setup_arguments(argv: &[String], cwd: &Path) -> Option<SetupArgs> {
    let mut client: Option<String> = None;
    let mut root_arg = ".".to_string();
    let mut root_seen = false;
    let mut client_seen = false;
    let mut dry_run_seen = false;
    let mut write_seen = false;
    let mut json_seen = false;
    let mut index = 1;
    while index < argv.len() {
        let argument = &argv[index];
        if argument == "--client" {
            if client_seen {
                return None;
            }
            let value = argv.get(index + 1)?;
            if value.starts_with('-') {
                return None;
            }
            client = Some(value.clone());
            client_seen = true;
            index += 2;
        } else if argument == "--dry-run" {
            if dry_run_seen || write_seen {
                return None;
            }
            dry_run_seen = true;
            index += 1;
        } else if argument == "--write" {
            if write_seen || dry_run_seen {
                return None;
            }
            write_seen = true;
            index += 1;
        } else if argument == "--json" {
            if json_seen {
                return None;
            }
            json_seen = true;
            index += 1;
        } else if argument.starts_with('-') || root_seen {
            return None;
        } else {
            root_arg = argument.clone();
            root_seen = true;
            index += 1;
        }
    }
    let client = client?;
    if !matches!(
        client.as_str(),
        "codex" | "claude-code" | "mcp-json" | "cursor" | "vscode"
    ) {
        return None;
    }
    Some(SetupArgs {
        root: resolve_path_like_node(cwd, &root_arg),
        client,
        write: write_seen,
        json: json_seen,
    })
}

struct ClientArgs {
    root: PathBuf,
    client: String,
    write: bool,
}

fn parse_client_arguments(argv: &[String], cwd: &Path, is_disconnect: bool) -> Option<ClientArgs> {
    let mut client: Option<String> = None;
    let mut root_arg = ".".to_string();
    let mut root_seen = false;
    let mut client_seen = false;
    let mut write_seen = false;
    let mut index = 1;
    while index < argv.len() {
        let argument = &argv[index];
        if argument == "--client" {
            if client_seen {
                return None;
            }
            let value = argv.get(index + 1)?;
            if value.starts_with('-') {
                return None;
            }
            client = Some(value.clone());
            client_seen = true;
            index += 2;
        } else if argument == "--write" {
            if write_seen {
                return None;
            }
            write_seen = true;
            index += 1;
        } else if argument.starts_with('-') || root_seen {
            return None;
        } else {
            root_arg = argument.clone();
            root_seen = true;
            index += 1;
        }
    }
    let client = client?;
    if !matches!(
        client.as_str(),
        "codex" | "claude-code" | "mcp" | "mcp-json" | "cursor" | "vscode"
    ) {
        return None;
    }
    if is_disconnect && client == "mcp" {
        return None;
    }
    if client == "mcp" && write_seen {
        return None;
    }
    Some(ClientArgs {
        root: resolve_path_like_node(cwd, &root_arg),
        client,
        write: write_seen,
    })
}

const MAX_AUTO_BASE_TESTS: usize = 5;

struct ParsedCheckArgs {
    repository: String,
    before: String,
    after: Option<String>,
    neutral: String,
    neutral_reason: String,
    test: String,
    base_tests: Vec<String>,
    auto_base_tests_total: Option<usize>,
    out: String,
    dry_run: bool,
    container_image: Option<String>,
    container_runtime: Option<String>,
    container_transport: Option<String>,
}

fn common_dir_prefix_depth(a: &str, b: &str) -> usize {
    let a_parts: Vec<&str> = a.split('/').collect();
    let b_parts: Vec<&str> = b.split('/').collect();
    let a_dir = &a_parts[..a_parts.len().saturating_sub(1)];
    let b_dir = &b_parts[..b_parts.len().saturating_sub(1)];
    a_dir
        .iter()
        .zip(b_dir.iter())
        .take_while(|(x, y)| x == y)
        .count()
}

fn is_supported_check_test_extension(test_path: &str) -> bool {
    let norm = test_path.trim().replace('\\', "/");
    norm.ends_with(".js")
        || norm.ends_with(".jsx")
        || norm.ends_with(".mjs")
        || norm.ends_with(".cjs")
        || norm.ends_with(".ts")
        || norm.ends_with(".tsx")
        || norm.ends_with(".mts")
        || norm.ends_with(".cts")
        || norm.ends_with(".rs")
}

fn detect_check_adapter_kind(repository: &Path, test_path: &str) -> &'static str {
    if test_path.trim().ends_with(".rs") {
        return "cargo-test";
    }
    let full_test = repository.join(test_path);
    if let Ok(text) = fs::read_to_string(&full_test)
        && let Ok(specs) =
            engine_rs::test_closure::init_javascript_module_specifiers(&text, test_path)
    {
        if specs.iter().any(|spec| spec == "vitest") {
            return "vitest";
        }
        if specs.iter().any(|spec| spec == "bun:test") {
            return "bun-test";
        }
    }
    if let Ok(raw) = fs::read_to_string(repository.join(INIT_CONFIG_FILE))
        && let Ok(parsed) = serde_json::from_str::<Value>(&raw)
        && let Some(kind) = parsed
            .get("adapter")
            .and_then(|a| a.get("kind"))
            .and_then(Value::as_str)
    {
        return match kind {
            "vitest" => "vitest",
            "bun-test" => "bun-test",
            "cargo-test" => "cargo-test",
            _ => "node-test",
        };
    }
    "node-test"
}

fn emit_check_error(
    message: &str,
    json_mode: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> ExitCode {
    if !json_mode {
        return emit_engine_error(message, stderr);
    }
    let cleaned = message
        .strip_prefix("TypeError: ")
        .or_else(|| message.strip_prefix("Error: "))
        .unwrap_or(message);
    let (explanation, next_action) = match cleaned {
        "GIT_REGRESSION_TEST_TYPE_UNSUPPORTED" => (
            "Unsupported regression test file extension for 'assertledger check'. Supported extensions: .js, .mjs, .cjs, .ts, .mts, .cts, .rs.",
            "Pass a supported JS/TS/Rust test file or run a full verification campaign with 'assertledger verify --json'.",
        ),
        "GIT_REGRESSION_BUN_CONTAINER_UNSUPPORTED"
        | "GIT_REGRESSION_CARGO_CONTAINER_UNSUPPORTED"
        | "GIT_REGRESSION_VITEST_CONTAINER_UNSUPPORTED" => (
            "Container isolation is not supported directly for bun-test/cargo-test/vitest inside 'assertledger check'.",
            "Re-run with '--allow-unsafe-execution' on trusted local code, or use 'assertledger verify' with a v6 verification request.",
        ),
        "GIT_RUNTIME_DEPENDENCIES_UNSUPPORTED" => (
            "'assertledger check' requires a self-contained Git snapshot without runtime package.json dependencies.",
            "Run 'assertledger verify' with a verification-request-v3/v5 JSON (using repository.include for monorepo packages) instead.",
        ),
        "MISSING_BASE_TEST" => (
            "No --base-test file was provided and none could be detected from assertledger.config.json.",
            "Pass one or more '--base-test PATH' flags (or run 'assertledger init' first).",
        ),
        "ISOLATION_MODE_CONFLICT" => (
            "Conflicting isolation options: cannot combine --container-image with --allow-unsafe-execution.",
            "Choose either --container-image NAME@sha256:DIGEST or --allow-unsafe-execution.",
        ),
        _ => (
            "Git regression check failed with the reported reason code.",
            "Inspect the reasonCode and arguments, or use 'assertledger verify' for custom multi-package campaigns.",
        ),
    };
    let payload = json!({
        "schemaVersion": "1.0.0",
        "status": "ERROR",
        "reasonCode": cleaned,
        "explanation": explanation,
        "nextAction": next_action,
    });
    let _ = write_json_value(stdout, &payload);
    if is_validation_error_code(cleaned) {
        ExitCode::from(4)
    } else {
        ExitCode::from(5)
    }
}

fn detect_configured_base_tests(repository: &Path, regression_test: &str) -> (Vec<String>, usize) {
    let normalized_target = regression_test.replace('\\', "/");
    let target_ext = normalized_target
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .unwrap_or("");
    let candidates = [
        repository.join(INIT_CONFIG_FILE),
        repository.join(".testforge").join("config.json"),
        repository.join(".assertledger").join("config.json"),
    ];
    for config_path in candidates {
        let Ok(text) = fs::read_to_string(&config_path) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if let Some(files) = parsed
            .get("adapter")
            .and_then(|a| a.get("baseTestFiles"))
            .and_then(Value::as_array)
        {
            let mut detected: Vec<String> = files
                .iter()
                .filter_map(Value::as_str)
                .map(|entry| entry.trim().replace('\\', "/"))
                .filter(|entry| {
                    !entry.is_empty()
                        && entry != &normalized_target
                        && is_supported_check_test_extension(entry)
                })
                .collect();
            let total = detected.len();
            if total == 0 {
                continue;
            }
            if total > MAX_AUTO_BASE_TESTS {
                // Rank nearest tests (same directory / same monorepo package first) to avoid
                // pulling 500+ monorepo tests into a single check run.
                detected.sort_by(|a, b| {
                    let da = common_dir_prefix_depth(a, &normalized_target);
                    let db = common_dir_prefix_depth(b, &normalized_target);
                    let ea = a
                        .rsplit_once('.')
                        .map(|(_, e)| e == target_ext)
                        .unwrap_or(false);
                    let eb = b
                        .rsplit_once('.')
                        .map(|(_, e)| e == target_ext)
                        .unwrap_or(false);
                    db.cmp(&da)
                        .then_with(|| eb.cmp(&ea))
                        .then_with(|| a.len().cmp(&b.len()))
                        .then_with(|| a.cmp(b))
                });
                detected.truncate(MAX_AUTO_BASE_TESTS);
            }
            return (detected, total);
        }

        // Cargo init configs store Rust test function names in `adapter.baseTests`;
        // resolve their originating `.rs` files in the repository so `assertledger check`
        // auto-detects baseline Rust test files without requiring manual `--base-test`.
        if normalized_target.ends_with(".rs")
            && let Some(base_test_names) = parsed
                .get("adapter")
                .and_then(|a| a.get("baseTests"))
                .and_then(Value::as_array)
        {
            let wanted: HashSet<&str> = base_test_names.iter().filter_map(Value::as_str).collect();
            if wanted.is_empty() {
                continue;
            }
            let mut rs_files: Vec<String> = Vec::new();
            let mut stack = vec![repository.to_path_buf()];
            let mut visited = 0usize;
            while let Some(dir) = stack.pop() {
                let Ok(entries) = fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    if matches!(
                        name_str.as_ref(),
                        "target" | ".git" | "node_modules" | ".assertledger" | ".testforge"
                    ) {
                        continue;
                    }
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_symlink() {
                        continue;
                    }
                    let path = entry.path();
                    if ft.is_dir() {
                        stack.push(path);
                    } else if ft.is_file() && name_str.ends_with(".rs") {
                        visited += 1;
                        if visited > 512 {
                            break;
                        }
                        let Ok(rel_path) = path.strip_prefix(repository) else {
                            continue;
                        };
                        let rel = rel_path.to_string_lossy().replace('\\', "/");
                        if rel == normalized_target {
                            continue;
                        }
                        if let Ok(src) = read_bounded_utf8(&path, 262_144)
                            && engine_runtime_rs::cargo_verify::extract_rust_test_names(&src)
                                .iter()
                                .any(|n| wanted.contains(n.as_str()))
                        {
                            rs_files.push(rel);
                        }
                    }
                }
            }
            rs_files.sort_by(|a, b| {
                let da = common_dir_prefix_depth(a, &normalized_target);
                let db = common_dir_prefix_depth(b, &normalized_target);
                db.cmp(&da).then_with(|| a.cmp(b))
            });
            rs_files.dedup();
            let total = rs_files.len();
            if total > 0 {
                if total > MAX_AUTO_BASE_TESTS {
                    rs_files.truncate(MAX_AUTO_BASE_TESTS);
                }
                return (rs_files, total);
            }
        }
    }
    (Vec::new(), 0)
}

fn extract_brief_and_lang(argv: &[String]) -> Result<(bool, Lang), ()> {
    let mut brief = false;
    let mut json = false;
    let mut explicit_lang: Option<Lang> = None;
    let mut idx = 1;
    while idx < argv.len() {
        let arg = argv[idx].as_str();
        if arg == "--brief" {
            if brief {
                return Err(());
            }
            brief = true;
            idx += 1;
        } else if arg == "--json" {
            json = true;
            idx += 1;
        } else if arg == "--lang" {
            let Some(val) = argv.get(idx + 1).map(String::as_str) else {
                return Err(());
            };
            if val.starts_with('-') || explicit_lang.is_some() {
                return Err(());
            }
            explicit_lang = Some(brief::parse_lang(val).map_err(|_| ())?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--lang=") {
            if explicit_lang.is_some() {
                return Err(());
            }
            explicit_lang = Some(brief::parse_lang(val).map_err(|_| ())?);
            idx += 1;
        } else {
            idx += 1;
        }
    }
    if brief && json {
        return Err(());
    }
    Ok((brief, brief::resolve_lang(explicit_lang)))
}

fn parse_check_arguments(argv: &[String], cwd: &Path) -> Result<ParsedCheckArgs, String> {
    let mut values: HashMap<&str, Vec<String>> = HashMap::new();
    let mut repository = ".".to_string();
    let mut repository_seen = false;
    let value_flags: &[&str] = &[
        "--before",
        "--after",
        "--neutral",
        "--neutral-reason",
        "--test",
        "--base-test",
        "--out",
        "--container-image",
        "--container-runtime",
        "--container-transport",
        "--lang",
    ];
    let boolean_flags: &[&str] = &["--allow-unsafe-execution", "--dry-run", "--json", "--brief"];

    let mut index = 1;
    while index < argv.len() {
        let argument = argv[index].as_str();
        if argument.starts_with("--lang=") {
            index += 1;
            continue;
        }
        if let Some(&flag) = value_flags.iter().find(|&&f| f == argument) {
            let value = argv.get(index + 1);
            match value {
                Some(v) if !v.starts_with("--") => {
                    values.entry(flag).or_default().push(v.clone());
                    index += 2;
                }
                _ => {
                    let suffix = flag
                        .trim_start_matches("--")
                        .to_ascii_uppercase()
                        .replace('-', "_");
                    return Err(format!("MISSING_{suffix}"));
                }
            }
        } else if !boolean_flags.contains(&argument)
            && !argument.starts_with("--")
            && !repository_seen
        {
            repository = argument.to_string();
            repository_seen = true;
            index += 1;
        } else if !boolean_flags.contains(&argument) {
            return Err("GIT_REGRESSION_ARGUMENT_INVALID".to_string());
        } else {
            index += 1;
        }
    }

    let exactly_one = |name: &str| -> Result<String, String> {
        let found = values.get(name).map(Vec::as_slice).unwrap_or(&[]);
        if found.len() != 1 {
            if found.is_empty() {
                let suffix = name
                    .trim_start_matches("--")
                    .to_ascii_uppercase()
                    .replace('-', "_");
                return Err(format!("MISSING_{suffix}"));
            }
            return Err("GIT_REGRESSION_ARGUMENT_INVALID".to_string());
        }
        Ok(found[0].clone())
    };
    let at_most_one = |name: &str| -> Result<Option<String>, String> {
        let found = values.get(name).map(Vec::as_slice).unwrap_or(&[]);
        if found.len() > 1 {
            return Err("GIT_REGRESSION_ARGUMENT_INVALID".to_string());
        }
        Ok(found.first().cloned())
    };

    let resolved_repo = resolve_path_like_node(cwd, &repository);
    let before = at_most_one("--before")?.unwrap_or_else(|| "HEAD~1".to_string());
    let after = at_most_one("--after")?;
    let neutral = exactly_one("--neutral")?;
    let neutral_reason = exactly_one("--neutral-reason")?;
    let test = exactly_one("--test")?;
    if !is_supported_check_test_extension(&test) {
        return Err("GIT_REGRESSION_TEST_TYPE_UNSUPPORTED".to_string());
    }
    let (base_tests, auto_base_tests_total) = match values.get("--base-test") {
        Some(explicit) if !explicit.is_empty() => (explicit.clone(), None),
        _ => {
            let (detected, total) = detect_configured_base_tests(&resolved_repo, &test);
            if detected.is_empty() {
                return Err("MISSING_BASE_TEST".to_string());
            }
            let note = if total > detected.len() {
                Some(total)
            } else {
                None
            };
            (detected, note)
        }
    };
    let out = at_most_one("--out")?.unwrap_or_else(|| ".assertledger/check-evidence".to_string());
    let dry_run = argv.iter().any(|a| a == "--dry-run");
    let container_image = at_most_one("--container-image")?;
    let container_runtime = at_most_one("--container-runtime")?;
    let container_transport = at_most_one("--container-transport")?;

    Ok(ParsedCheckArgs {
        repository: resolved_repo.to_string_lossy().into_owned(),
        before,
        after,
        neutral,
        neutral_reason,
        test,
        base_tests,
        auto_base_tests_total,
        out,
        dry_run,
        container_image,
        container_runtime,
        container_transport,
    })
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

fn serialize_manifest_json(value: &Value) -> Result<String, String> {
    let mut normalized = value.clone();
    normalize_js_numbers(&mut normalized);
    serde_json::to_string(&normalized).map_err(|err| err.to_string())
}

fn manifest_candidate_rows(manifest: &Value) -> Vec<Vec<String>> {
    let selected: HashSet<&str> = manifest
        .get("decision")
        .and_then(|d| d.get("selectedCandidateIds"))
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut rows = Vec::new();
    if let Some(candidates) = manifest.get("candidates").and_then(Value::as_array) {
        for cand in candidates {
            let id = cand.get("id").and_then(Value::as_str).unwrap_or("-");
            let status = if selected.contains(id) {
                "SELECTED"
            } else {
                "REJECTED"
            };
            let files = cand
                .get("files")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|f| f.get("path").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_string());
            rows.push(vec![id.to_string(), status.to_string(), files]);
        }
    }
    rows
}

fn manifest_world_rows(manifest: &Value) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    if let Some(worlds) = manifest.get("worlds").and_then(Value::as_array) {
        for world in worlds {
            let id = world.get("id").and_then(Value::as_str).unwrap_or("-");
            let kind = world.get("kind").and_then(Value::as_str).unwrap_or("-");
            let required = world
                .get("required")
                .and_then(Value::as_bool)
                .map(|b| if b { "yes" } else { "no" })
                .unwrap_or("-");
            rows.push(vec![id.to_string(), kind.to_string(), required.to_string()]);
        }
    }
    rows
}

fn render_verify_human(manifest: &Value, use_color: bool, report_html: Option<&Path>) -> String {
    let style = Style::new(use_color);
    let status = manifest
        .get("decision")
        .and_then(|d| d.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("UNKNOWN");
    let mut lines = vec![style.verdict_header("AssertLedger verify", status)];

    let candidate_rows = manifest_candidate_rows(manifest);
    if !candidate_rows.is_empty() {
        lines.push(style.table(&["Candidate", "Decision", "Files"], &candidate_rows));
    }
    let world_rows = manifest_world_rows(manifest);
    if !world_rows.is_empty() {
        lines.push(style.table(&["World", "Kind", "Required"], &world_rows));
    }
    let reason_codes: Vec<&str> = manifest
        .get("decision")
        .and_then(|d| d.get("reasonCodes"))
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if !reason_codes.is_empty() {
        lines.push(format!("Reason codes: {}", reason_codes.join(", ")));
    }
    if let Some(decision_digest) = manifest.get("decisionDigest").and_then(Value::as_str) {
        lines.push(format!("Decision digest: {decision_digest}"));
    }
    if let Some(artifact_digest) = manifest.get("artifactDigest").and_then(Value::as_str) {
        lines.push(format!("Artifact digest: {artifact_digest}"));
    }
    if let Some(path) = report_html {
        lines.push(format!("Proof Explorer HTML: {}", path.display()));
    }
    lines.push(style.tip(
        "run 'assertledger view <manifest.json> --open' to inspect interactively (or pass '--json' to save a manifest)",
    ));
    format!("{}\n", lines.join("\n"))
}

fn render_demo_human(
    result: &FixtureDemoResult,
    manifest: Option<&Value>,
    use_color: bool,
    report_html: Option<&Path>,
) -> String {
    let style = Style::new(use_color);
    let mut lines = vec![style.verdict_header("AssertLedger demo", &result.status)];
    if let Some(manifest) = manifest {
        let candidate_rows = manifest_candidate_rows(manifest);
        if !candidate_rows.is_empty() {
            lines.push(style.table(&["Candidate", "Decision", "Files"], &candidate_rows));
        }
        let world_rows = manifest_world_rows(manifest);
        if !world_rows.is_empty() {
            lines.push(style.table(&["World", "Kind", "Required"], &world_rows));
        }
    }
    lines.push(format!("Demo status: {}", result.status));
    lines.push(format!(
        "Selected candidates: {}",
        result.selected_candidate_ids.join(", ")
    ));
    lines.push(format!("Reason codes: {}", result.reason_codes.join(", ")));
    lines.push(format!("Artifact digest: {}", result.artifact_digest));
    lines.push(format!("Limit: {}", result.limitation));
    if let Some(path) = report_html {
        lines.push(format!("Proof Explorer HTML: {}", path.display()));
    } else {
        lines.push(style.tip(
            "pass '--report-html report.html' or run 'assertledger view <manifest.json> --open' to inspect interactively",
        ));
    }
    format!("{}\n", lines.join("\n"))
}

fn render_check_dry_run_human(plan: &Value, use_color: bool) -> String {
    let style = Style::new(use_color);
    let base_tests = plan
        .get("baseTests")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let mut rows = vec![
        vec![
            "Repository".to_string(),
            plan.get("repository")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec![
            "Before".to_string(),
            plan.get("before")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec![
            "After".to_string(),
            plan.get("after")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec![
            "Neutral".to_string(),
            plan.get("neutral")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec![
            "Neutral reason".to_string(),
            plan.get("neutralReason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec![
            "Regression test".to_string(),
            plan.get("test")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec!["Base tests".to_string(), base_tests],
        vec![
            "Output dir".to_string(),
            plan.get("out")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
        vec![
            "Execution mode".to_string(),
            plan.get("executionMode")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ],
    ];
    if let Some(image) = plan.get("containerImage").and_then(Value::as_str) {
        rows.push(vec!["Container image".to_string(), image.to_string()]);
    }
    let lines = [
        style.verdict_header("AssertLedger check", "DRY_RUN"),
        style.table(&["Parameter", "Value"], &rows),
        "No tests executed. Re-run without --dry-run and pass --container-image or --allow-unsafe-execution to run."
            .to_string(),
    ];
    format!("{}\n", lines.join("\n"))
}

fn render_runtime_doctor_text(
    result: &RuntimeDoctorResult,
    stdout: &mut impl Write,
    use_color: bool,
) {
    let style = Style::new(use_color);
    let reasons = if result.reason_codes.is_empty() {
        "none".to_string()
    } else {
        result.reason_codes.join(", ")
    };
    let _ = writeln!(
        stdout,
        "{}",
        style.verdict_header("AssertLedger doctor (runtime)", &result.status)
    );
    let _ = writeln!(stdout, "Runtime status: {}", result.status);
    let _ = writeln!(stdout, "Execution mode: {}", result.execution_mode);
    let _ = writeln!(
        stdout,
        "Adapter: {}",
        result.adapter.as_deref().unwrap_or("not checked")
    );
    let _ = writeln!(
        stdout,
        "Node.js: {}",
        result.node_version.as_deref().unwrap_or("not checked")
    );
    let _ = writeln!(stdout, "Reason codes: {reasons}");
    if !result.checks.is_empty() {
        let rows: Vec<Vec<String>> = result
            .checks
            .iter()
            .map(|c| {
                let summary = match &c.next_action {
                    Some(na) if !na.is_empty() => format!("{} Next: {na}", c.summary),
                    _ => c.summary.clone(),
                };
                vec![c.status.clone(), c.id.clone(), summary]
            })
            .collect();
        let _ = writeln!(
            stdout,
            "{}",
            style.table(&["Status", "Check", "Detail"], &rows)
        );
    }
    for limitation in &result.limitations {
        let _ = writeln!(stdout, "Limit: {limitation}");
    }
}

fn extract_ready_config_summary(result: &Value) -> (Option<String>, Option<String>, Option<usize>) {
    let det = result.get("detections").and_then(Value::as_object);
    let framework = det
        .and_then(|d| d.get("framework"))
        .and_then(Value::as_str)
        .map(String::from);
    let package_manager = det
        .and_then(|d| d.get("packageManager"))
        .and_then(Value::as_str)
        .map(String::from);
    let base_test_count = result
        .get("files")
        .and_then(Value::as_array)
        .and_then(|files| {
            files
                .iter()
                .find(|f| f.get("path").and_then(Value::as_str) == Some(INIT_CONFIG_FILE))
        })
        .and_then(|f| f.get("content").and_then(Value::as_str))
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|cfg| {
            cfg.get("adapter")
                .and_then(|a| a.get("baseTestFiles"))
                .and_then(Value::as_array)
                .map(Vec::len)
        });
    (framework, package_manager, base_test_count)
}

fn render_doctor_post_ready_guidance(
    root: &Path,
    root_display: &str,
    result: &Value,
    init_create_cmd: Option<&str>,
    lang: Lang,
    style: Style,
) -> Vec<String> {
    let mut lines = Vec::new();
    let (framework, package_manager, base_test_count) = extract_ready_config_summary(result);

    if let Some(fw) = framework {
        let mut details = Vec::new();
        if let Some(pm) = package_manager {
            details.push(pm);
        }
        if let Some(count) = base_test_count {
            details.push(match lang {
                Lang::Fr => format!("{count} fichier(s) de test de reference"),
                Lang::En => format!("{count} base test file(s)"),
            });
        }
        let suffix = if details.is_empty() {
            String::new()
        } else {
            format!(" ({})", details.join(" · "))
        };
        let recap = match lang {
            Lang::Fr => format!("  Pret : {fw}{suffix}"),
            Lang::En => format!("  Ready: {fw}{suffix}"),
        };
        lines.push(style.dim(&recap));
    }

    let repo_arg = quote_cli_display_arg(root_display);
    let repo_prefix = if root_display == "." {
        String::new()
    } else {
        format!(" {repo_arg}")
    };
    let lang_flag = match lang {
        Lang::Fr => "--lang fr",
        Lang::En => "--lang en",
    };

    let config_on_disk = root.join(INIT_CONFIG_FILE).is_file();
    let gate_enabled = read_plug_gate_status(root);
    let gate_flag = if gate_enabled { " --gate" } else { "" };
    let plug_preview =
        plug_repository_with_gate(root, HarnessSelection::Auto, false, gate_enabled).ok();
    let plug_has_conflict = plug_preview
        .as_ref()
        .is_some_and(|p| p.status == "CONFLICT");
    let plug_pending = plug_preview
        .as_ref()
        .map(|p| {
            p.actions
                .iter()
                .filter(|a| {
                    a.action.eq_ignore_ascii_case("CREATE")
                        || a.action.eq_ignore_ascii_case("UPDATE")
                        || a.action.eq_ignore_ascii_case("MERGE")
                })
                .count()
        })
        .unwrap_or(0);

    lines.push(String::new());
    lines.push(style.bold(match lang {
        Lang::Fr => "Et ensuite ?",
        Lang::En => "Next steps:",
    }));

    let mut push_step = |label: &str, cmd: String, is_prompt: bool| {
        let rendered_cmd = if is_prompt {
            style.dim(&cmd)
        } else {
            style.cyan(&cmd)
        };
        lines.push(format!(
            "  {} {:<36} {}",
            style.bold_cyan("→"),
            label,
            rendered_cmd
        ));
    };

    if !config_on_disk {
        let cmd = init_create_cmd
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("assertledger init {repo_arg}"));
        match lang {
            Lang::Fr => push_step("Ecrire la configuration locale", cmd, false),
            Lang::En => push_step("Write local configuration", cmd, false),
        }
    }

    if plug_has_conflict {
        match lang {
            Lang::Fr => push_step(
                "Inspecter les conflits d'integration",
                format!("assertledger plug {repo_arg} --dry-run --brief {lang_flag}"),
                false,
            ),
            Lang::En => push_step(
                "Inspect integration conflicts",
                format!("assertledger plug {repo_arg} --dry-run --brief {lang_flag}"),
                false,
            ),
        }
    } else if plug_pending > 0 {
        match lang {
            Lang::Fr => push_step(
                "Brancher vos assistants IA",
                format!("assertledger start{repo_prefix} --write{gate_flag} {lang_flag}"),
                false,
            ),
            Lang::En => push_step(
                "Plug your AI assistants",
                format!("assertledger start{repo_prefix} --write{gate_flag} {lang_flag}"),
                false,
            ),
        }
    } else {
        match lang {
            Lang::Fr => push_step(
                "Ouvrir le tableau de bord",
                format!("assertledger start{repo_prefix} {lang_flag}"),
                false,
            ),
            Lang::En => push_step(
                "Open the project dashboard",
                format!("assertledger start{repo_prefix} {lang_flag}"),
                false,
            ),
        }
    }

    if config_on_disk {
        match lang {
            Lang::Fr => push_step(
                "Tester votre runner (UNSANDBOXED)",
                format!(
                    "assertledger doctor {repo_arg} --runtime --allow-unsafe-execution --brief {lang_flag}"
                ),
                false,
            ),
            Lang::En => push_step(
                "Verify local runner (UNSANDBOXED)",
                format!(
                    "assertledger doctor {repo_arg} --runtime --allow-unsafe-execution --brief {lang_flag}"
                ),
                false,
            ),
        }
    }

    match lang {
        Lang::Fr => push_step(
            "Dans votre assistant IA",
            "\"Prouve mes derniers correctifs avec AssertLedger\"".to_string(),
            true,
        ),
        Lang::En => push_step(
            "In your AI assistant",
            "\"Prove my latest bug fixes with AssertLedger\"".to_string(),
            true,
        ),
    }

    lines
}

#[allow(clippy::too_many_arguments)]
fn render_static_doctor_text(
    root: &Path,
    root_display: &str,
    result: &Value,
    config_diff: &[String],
    init_create_cmd: Option<&str>,
    suggested_update_cmd: Option<&str>,
    lang: Lang,
    stdout: &mut impl Write,
    use_color: bool,
) {
    let style = Style::new(use_color);
    let status = result.get("status").and_then(Value::as_str).unwrap_or("");
    let reason_codes: Vec<String> = result
        .get("reasonCodes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let reasons = if reason_codes.is_empty() {
        match lang {
            Lang::Fr => "aucun".to_string(),
            Lang::En => "none".to_string(),
        }
    } else {
        reason_codes.join(", ")
    };

    let mut lines = match lang {
        Lang::Fr => vec![
            style.verdict_header("AssertLedger doctor", status),
            format!("Statut : {status}"),
            format!("Codes : {reasons}"),
        ],
        Lang::En => vec![
            style.verdict_header("AssertLedger doctor", status),
            format!("Status: {status}"),
            format!("Reason codes: {reasons}"),
        ],
    };

    if result.get("schemaVersion").and_then(Value::as_str) == Some("3.0.0")
        && let Some(detected) = result.get("detectedFrameworks").and_then(Value::as_array)
    {
        for entry in detected {
            let fw = entry.get("framework").and_then(Value::as_str).unwrap_or("");
            let files: Vec<String> = entry
                .get("files")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(quote_repository_entry_str)
                        .collect()
                })
                .unwrap_or_default();
            let prefix = match lang {
                Lang::Fr => "Detecte",
                Lang::En => "Detected",
            };
            lines.push(format!("{prefix} {fw}: {}", files.join(", ")));
        }
    }

    if lang == Lang::En {
        let req_inputs: Vec<&str> = result
            .get("requiredOperatorInputs")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        lines.push(format!(
            "Required operator inputs: {}",
            req_inputs.join(", ")
        ));
        let rendered_diag = render_diagnostics_slice(&reason_codes).unwrap_or_default();
        if !rendered_diag.is_empty() {
            lines.push(rendered_diag);
        }
    } else if !reason_codes.is_empty() {
        let translated: Vec<String> = reason_codes
            .iter()
            .map(|code| brief::translate_reason_code(code, Lang::Fr))
            .collect();
        lines.push(format!("Cause : {}", translated.join(" ; ")));
    }

    if !config_diff.is_empty() {
        lines.push(
            match lang {
                Lang::Fr => "Differences de configuration :",
                Lang::En => "Configuration differences:",
            }
            .to_string(),
        );
        for entry in config_diff {
            lines.push(format!("  - {entry}"));
        }
    }

    let is_ready = matches!(status, "UNCHANGED" | "WOULD_CREATE" | "CREATED")
        && suggested_update_cmd.is_none();

    if let Some(update_cmd) = suggested_update_cmd {
        lines.push(match lang {
            Lang::Fr => format!("Prochaine action sure : {update_cmd}"),
            Lang::En => format!("Next safe action: {update_cmd}"),
        });
    } else if is_ready {
        lines.extend(render_doctor_post_ready_guidance(
            root,
            root_display,
            result,
            init_create_cmd,
            lang,
            style,
        ));
    } else {
        let first_cmd = result
            .get("nextCommands")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first());
        let next_exec = first_cmd
            .and_then(|c| c.get("executable"))
            .and_then(Value::as_str)
            .unwrap_or("assertledger");
        let next_args: Vec<&str> = first_cmd
            .and_then(|c| c.get("arguments"))
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        lines.push(match lang {
            Lang::Fr => format!(
                "Prochaine action sure : {next_exec} {}",
                next_args.join(" ")
            ),
            Lang::En => format!("Next safe action: {next_exec} {}", next_args.join(" ")),
        });
    }

    lines.push(String::new());
    match lang {
        Lang::Fr => {
            lines.push(
                style
                    .dim(
                        "Limite d'execution : la verification locale reste UNSANDBOXED et exige votre accord explicite.",
                    )
                    .to_string(),
            );
            lines.push(
                style
                    .dim(
                        "Ce diagnostic statique ne prouve pas encore une campagne ni la connexion MCP.",
                    )
                    .to_string(),
            );
        }
        Lang::En => {
            lines.push(
                "Execution limit: verification remains UNSANDBOXED trusted-local and requires explicit operator authorization."
                    .to_string(),
            );
            lines.push(
                "This static diagnostic does not prove campaign evidence or MCP connectivity."
                    .to_string(),
            );
        }
    }
    lines.push(String::new());
    let _ = stdout.write_all(lines.join("\n").as_bytes());
}

#[allow(clippy::too_many_arguments)]
fn run_interactive_config_update_prompt<R: BufRead, W: Write>(
    root_str: &str,
    root_display: &str,
    base_opts: &CliInitOptions,
    test_command_path: Option<&str>,
    conflict_reasons: &[String],
    lang: Lang,
    style: Style,
    reader: &mut R,
    writer: &mut W,
) -> Result<bool, String> {
    let target_file = if conflict_reasons.iter().any(|c| c == "CONFIG_CONFLICT") {
        INIT_CONFIG_FILE
    } else {
        INIT_LOCK_FILE
    };
    let update_cmd = format_init_update_command(root_display, base_opts, test_command_path);

    let (lead, question) = match lang {
        Lang::Fr => (
            format!("Je vois que {target_file} existe deja et n'est plus a jour."),
            "Voulez-vous le mettre a jour maintenant ? [o/N] ",
        ),
        Lang::En => (
            format!("An existing {target_file} is out of date."),
            "Would you like to update it now? [y/N] ",
        ),
    };
    let _ = writeln!(writer);
    let _ = writeln!(writer, "{}", style.bold_yellow(&lead));
    let _ = write!(writer, "{question}");
    let _ = writer.flush();

    let mut answer = String::new();
    let _ = reader.take(256).read_line(&mut answer);
    if !is_affirmative_answer(&answer) {
        let skipped = match lang {
            Lang::Fr => format!(
                "Mise a jour ignoree (aucun fichier modifie). Pour mettre a jour plus tard : {update_cmd}"
            ),
            Lang::En => {
                format!("Update skipped (no files modified). To update later: {update_cmd}")
            }
        };
        let _ = writeln!(writer, "{}", style.dim(&skipped));
        return Ok(false);
    }

    let recovered_opts = recover_operator_init_options(Path::new(root_str));
    let mut update_opts = CliInitOptions {
        dry_run: false,
        update: true,
        ..base_opts.clone()
    };
    if update_opts.adapter_config_path.is_none() {
        update_opts.adapter_config_path = recovered_opts.adapter_config_path;
    }
    if update_opts.test_command.is_none() {
        update_opts.test_command = recovered_opts.test_command;
    }
    let mut unused_diff = Vec::new();
    let (updated_result, _) = initialize_repository_cli(root_str, &update_opts, &mut unused_diff)?;
    let updated_status = updated_result
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("CONFLICT");
    if matches!(updated_status, "CREATED" | "UNCHANGED") {
        let msg = match lang {
            Lang::Fr => format!(
                "{} Configuration mise a jour ({INIT_CONFIG_FILE} + {INIT_LOCK_FILE}).",
                style.bold_green("[OK]")
            ),
            Lang::En => format!(
                "{} Configuration updated ({INIT_CONFIG_FILE} + {INIT_LOCK_FILE}).",
                style.bold_green("[OK]")
            ),
        };
        let _ = writeln!(writer, "{msg}");
        for line in render_doctor_post_ready_guidance(
            Path::new(root_str),
            root_display,
            &updated_result,
            None,
            lang,
            style,
        ) {
            let _ = writeln!(writer, "{line}");
        }
        Ok(true)
    } else {
        let msg = match lang {
            Lang::Fr => format!(
                "{} Impossible de mettre a jour la configuration (statut : {updated_status}).",
                style.bold_red("[NON]")
            ),
            Lang::En => format!(
                "{} Could not update configuration (status: {updated_status}).",
                style.bold_red("[FAIL]")
            ),
        };
        let _ = writeln!(writer, "{msg}");
        Ok(false)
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

const CHECK_USAGE: &str = "\
Usage: assertledger check [repository] [options]

Prove that a regression test catches a real bug across 3 Git worlds:
  1. FIXED CODE  (--after REF, default HEAD)   : your test must PASS
  2. KNOWN BUG   (--before REF, default HEAD~1): your test must CATCH the bug
  3. NEUTRAL     (--neutral REF)               : unrelated code must stay PASS

Required options:
  --test <path>                  Regression test file to qualify
  --neutral <git-ref>            Neutral Git commit/ref unrelated to the bug
  --neutral-reason <text>        Short explanation of why the neutral ref is unrelated

Execution mode (choose one):
  --dry-run                      Preview the 3-world plan without running any code
  --container-image <img@sha256> Run inside an isolated container image (recommended)
  --allow-unsafe-execution       Run locally (UNSANDBOXED) on reviewed code only

Additional options:
  --before <git-ref>             Buggy commit ref (defaults to HEAD~1)
  --after <git-ref>              Fixed commit ref (defaults to HEAD)
  --base-test <path>             Optional baseline test file (repeatable)
  --out <relative-dir>           Directory inside the repo to save proof artifacts
  --brief | --json               Compact summary or machine-readable JSON output
  --lang <fr|en>                 Output language
  -h, --help                     Show this help message

Example (safe dry-run):
  assertledger check . --before HEAD~1 --after HEAD --neutral HEAD~2 \\
    --neutral-reason \"unrelated commit\" --test tests/fix.test.js --dry-run
";

const DOCTOR_USAGE: &str = "\
Usage: assertledger doctor [repository] [options]

Inspect static repository readiness without modifying files (or run controlled
runtime probes with --runtime --allow-unsafe-execution).

Options:
  --framework <id>               Explicit test framework override
  --package-manager <id>         Explicit package manager override (bun, npm, pnpm, yarn, ...)
  --test-command-json <path>     Custom test command JSON file
  --adapter-config <path>        Custom adapter configuration path
  --exclude <name>               Additional directory/file name to exclude (repeatable)
  --runtime                      Run controlled runtime runner probes
  --allow-unsafe-execution       Authorize UNSANDBOXED local runtime probes (with --runtime)
  --brief | --json               Compact summary or machine-readable JSON output
  --lang <fr|en>                 Output language
  -h, --help                     Show this help message
";

const INIT_USAGE: &str = "\
Usage: assertledger init [repository] [options]

Detect and write (or update) portable AssertLedger initialization files
(assertledger.config.json and assertledger.lock.json).

Options:
  --dry-run                      Preview initialization without writing files
  --update                       Atomically update existing config & lockfile in place
  --framework <id>               Explicit test framework override
  --package-manager <id>         Explicit package manager override
  --test-command-json <path>     Custom test command JSON file
  --adapter-config <path>        Custom adapter configuration path
  --exclude <name>               Additional directory/file name to exclude (repeatable)
  --json                         Emit machine-readable JSON output
  -h, --help                     Show this help message
";

const DEMO_USAGE: &str = "\
Usage: assertledger demo --allow-unsafe-execution [options]

Run the built-in 3-world fixture in a disposable temporary workspace (UNSANDBOXED)
to see how AssertLedger separates a strong regression test from a weak one.

Options:
  --allow-unsafe-execution       Explicitly authorize local fixture execution
  --report-html <path>           Write an interactive Proof Explorer HTML report
  --brief | --json               Compact summary or machine-readable JSON output
  --lang <fr|en>                 Output language
  -h, --help                     Show this help message
";

const VERIFY_USAGE: &str = "\
Usage: assertledger verify [request.json|-] [options]

Execute a v2-v6 verification campaign and emit a cryptographically sealed
evidence manifest.

Options:
  --out <path>                   Write the JSON manifest directly to a UTF-8 file (no BOM)
  --container-runtime <json>     Container runtime argv JSON
  --container-transport <mode>   Container transport mode
  --allow-unsafe-execution       Authorize UNSANDBOXED trusted-local execution
  --allow-windows-native-execution
                                 Authorize declared Windows-native execution
  --report-html <path>           Write an interactive Proof Explorer HTML report
  --brief | --json               Compact summary or machine-readable JSON output
  --lang <fr|en>                 Output language
  -h, --help                     Show this help message

Adapters:
  Official: node-test, bun-test, cargo-test, vitest
  Custom:   testforge-command (protocolVersion \"1.0.0\")

testforge-command 1.0.0 contract:
  Environment variables passed to your command:
    TESTFORGE_RESULT_FILE      Absolute path where your command MUST write JSON
    TESTFORGE_CANDIDATE_FILES  JSON array of candidate relative paths ([] on control runs)

  Required JSON written to TESTFORGE_RESULT_FILE:
    {
      \"protocolVersion\": \"1.0.0\",
      \"outcome\": \"PASS\" | \"ASSERTION_FAILURE\" | \"COMPILE_FAILURE\" | \"COLLECTION_FAILURE\"
                 | \"PROCESS_CRASH\" | \"TIMEOUT\" | \"INFRA_ERROR\" | \"NO_TEST_DISCOVERED\",
      \"testsDiscovered\": <integer >= 0>,
      \"candidateTestsDiscovered\": <integer >= 0, <= testsDiscovered>,
      \"attributed\": <boolean>
    }

  Fail-closed rules:
    - Control runs (TESTFORGE_CANDIDATE_FILES == \"[]\"): attributed MUST be false,
      candidateTestsDiscovered MUST be 0.
    - PASS with candidate: exit code MUST be 0, candidateTestsDiscovered >= 1, attributed: true.
    - ASSERTION_FAILURE with candidate: exit code MUST be non-zero (never 0) and attributed: true.
    - Operational errors (COMPILE_FAILURE, PROCESS_CRASH, TIMEOUT, etc.) never count as bug detection.
";

const IMPORT_WITNESS_USAGE: &str = "\
Usage: assertledger import-witness [request.json|-] --out DIRECTORY [options]

Replay a recorded red/green witness and emit a sealed evidence bundle (manifest.json + summary.md).

Options:
  --out <dir>                    Target directory for the witness bundle (required)
  --container-image <ref>        Container image pinned by digest (NAME@sha256:DIGEST)
  --container-runtime <json>     Container runtime argv JSON
  --container-transport <mode>   Container transport mode
  --allow-unsafe-execution       Authorize UNSANDBOXED trusted-local execution
  --allow-windows-native-execution
                                 Authorize declared Windows-native execution
  --env <NAME>                   Allowlist an environment variable (repeatable)
  --json                         Emit machine-readable JSON result
  -h, --help                     Show this help message
";

const QUALIFY_USAGE: &str = "\
Usage: assertledger qualify [request.json|-] --allow-unsafe-execution [--json]

Execute a scoped UNSANDBOXED qualification orchestration and emit a sealed receipt.

Options:
  --allow-unsafe-execution       Explicitly authorize UNSANDBOXED local qualification (required)
  --json                         Emit machine-readable JSON receipt
  -h, --help                     Show this help message

Related commands:
  assertledger qualification-plan --help
  assertledger qualification-replay --help
  assertledger qualification-ci --help
";

fn is_subcommand_help_request(argv: &[String]) -> bool {
    let mut index = 1;
    while index < argv.len() {
        let arg = argv[index].as_str();
        if arg == "--" {
            break;
        }
        if matches!(arg, "-h" | "--help") {
            return true;
        }
        if matches!(
            arg,
            "--before"
                | "--after"
                | "--neutral"
                | "--neutral-reason"
                | "--test"
                | "--base-test"
                | "--out"
                | "--container-image"
                | "--container-runtime"
                | "--container-transport"
                | "--framework"
                | "--package-manager"
                | "--test-command-json"
                | "--adapter-config"
                | "--exclude"
                | "--lang"
                | "--client"
                | "--report-html"
                | "--verification-request"
                | "--env"
        ) {
            index += 2;
        } else {
            index += 1;
        }
    }
    false
}

fn subcommand_help_text(command: &str) -> &'static str {
    match command {
        "check" => CHECK_USAGE,
        "doctor" => DOCTOR_USAGE,
        "init" => INIT_USAGE,
        "demo" => DEMO_USAGE,
        "verify" => VERIFY_USAGE,
        "import-witness" => IMPORT_WITNESS_USAGE,
        "qualify" => QUALIFY_USAGE,
        _ => USAGE,
    }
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

fn write_utf8_no_bom_refusing_symlinks(path: &Path, content: &str) -> Result<(), String> {
    // Reject symlinks/reparse points on existing ancestor directories and target path.
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && engine_rs::scan::is_symlink_or_reparse_dir(&meta)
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
        && (engine_rs::scan::is_symlink_or_reparse_dir(&meta) || meta.file_type().is_dir())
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
            let boolean_flags = ["--json", "--brief", "--runtime", "--allow-unsafe-execution"];
            let override_flags = [
                "--framework",
                "--package-manager",
                "--test-command-json",
                "--adapter-config",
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
            if (allow_unsafe && !runtime)
                || (runtime
                    && (!exclude.is_empty()
                        || framework.is_some()
                        || package_manager.is_some()
                        || command_path.is_some()
                        || adapter_config_path.is_some()))
            {
                let _ = stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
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
            if !dry_run && !allow_unsafe && !has_flag("--container-image") {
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
Pass --container-image NAME@sha256:DIGEST to qualify inside an isolated container, \
or authorize UNSANDBOXED trusted-local execution only for reviewed code.\n",
                );
                return Some(ExitCode::from(4));
            }
            let parsed = match parse_check_arguments(argv, cwd) {
                Ok(p) => p,
                Err(code) => return Some(emit_check_error(&code, json_mode, stdout, stderr)),
            };
            if parsed.container_image.is_none()
                && (parsed.container_runtime.is_some() || parsed.container_transport.is_some())
            {
                return Some(emit_check_error(
                    "ISOLATION_MODE_CONFLICT",
                    json_mode,
                    stdout,
                    stderr,
                ));
            }
            if parsed.container_image.is_some() && allow_unsafe {
                return Some(emit_check_error(
                    "ISOLATION_MODE_CONFLICT",
                    json_mode,
                    stdout,
                    stderr,
                ));
            }
            let detected_adapter =
                detect_check_adapter_kind(Path::new(&parsed.repository), &parsed.test);
            if parsed.container_image.is_some() && detected_adapter == "bun-test" {
                return Some(emit_check_error(
                    "GIT_REGRESSION_BUN_CONTAINER_UNSUPPORTED",
                    json_mode,
                    stdout,
                    stderr,
                ));
            }
            if parsed.dry_run {
                if let Some(ref raw) = parsed.container_runtime
                    && let Err(code) = parse_container_runtime_command(&Value::String(raw.clone()))
                {
                    return Some(emit_check_error(&code, json_mode, stdout, stderr));
                }
                if let Some(ref raw) = parsed.container_transport
                    && let Err(code) = parse_container_transport(&Value::String(raw.clone()))
                {
                    return Some(emit_check_error(&code, json_mode, stdout, stderr));
                }
                let effective_after = parsed.after.as_deref().unwrap_or("HEAD");
                let execution_mode = if parsed.container_image.is_some() {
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
                    "baseTests": parsed.base_tests,
                    "out": parsed.out,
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
                if let Some(ref image) = parsed.container_image
                    && let Some(obj) = plan.as_object_mut()
                {
                    obj.insert("containerImage".to_string(), Value::String(image.clone()));
                }
                if json_mode {
                    let _ = write_json_value(stdout, &plan);
                } else if brief_mode {
                    let rendered = brief::render_check_dry_run_brief(&plan, lang);
                    let _ = stdout.write_all(rendered.as_bytes());
                } else {
                    let rendered = render_check_dry_run_human(&plan, use_color);
                    let _ = stdout.write_all(rendered.as_bytes());
                }
                return Some(ExitCode::SUCCESS);
            }
            if let Some(ref image) = parsed.container_image {
                let runtime_command = match &parsed.container_runtime {
                    None => None,
                    Some(raw) => match parse_container_runtime_command(&Value::String(raw.clone()))
                    {
                        Ok(cmd) => Some(cmd),
                        Err(code) => return Some(emit_engine_error(&code, stderr)),
                    },
                };
                let transport = match &parsed.container_transport {
                    None => None,
                    Some(raw) => match parse_container_transport(&Value::String(raw.clone())) {
                        Ok(t) => Some(t),
                        Err(code) => return Some(emit_engine_error(&code, stderr)),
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
                let result = match block_on_future(qualify_git_regression_v2(&options))? {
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
            let result = match block_on_future(qualify_git_regression(&options))? {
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
            let container_runtime_command = match runtime_arg {
                None => None,
                Some(raw) => match parse_container_runtime_command(&Value::String(raw)) {
                    Ok(cmd) => Some(cmd),
                    Err(code) => return Some(emit_engine_error(&code, stderr)),
                },
            };
            let container_transport = match transport_arg {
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
            if engine_rs::qualification::validate_qualification_execution_request(&input).is_err() {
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
mod tests {
    use super::*;

    fn s_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn demo_refusal_and_invalid_flag_match_src_cli() {
        let mut cache = None;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = handle_command(
            "demo",
            &s_args(&["demo"]),
            Path::new("."),
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code, Some(ExitCode::from(4)));
        assert!(out.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&err),
            "Refusing UNSANDBOXED fixture execution without --allow-unsafe-execution.\n"
        );

        let mut out_json = Vec::new();
        let mut err_json = Vec::new();
        let code_json = handle_command(
            "demo",
            &s_args(&["demo", "--json"]),
            Path::new("."),
            &mut cache,
            &mut out_json,
            &mut err_json,
        );
        assert_eq!(code_json, Some(ExitCode::from(4)));
        assert!(err_json.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out_json),
            "{\"schemaVersion\":\"1.0.0\",\"status\":\"REFUSED\",\"reasonCodes\":[\"UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED\"],\"scope\":\"SHIPPED_FIXTURE_ONLY\",\"requiredFlag\":\"--allow-unsafe-execution\",\"execution\":\"UNSANDBOXED\"}\n"
        );

        let mut out_dup = Vec::new();
        let mut err_dup = Vec::new();
        let code_dup = handle_command(
            "demo",
            &s_args(&["demo", "--json", "--json"]),
            Path::new("."),
            &mut cache,
            &mut out_dup,
            &mut err_dup,
        );
        assert_eq!(code_dup, Some(ExitCode::from(64)));
        assert!(err_dup.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out_dup),
            "{\"schemaVersion\":\"1.0.0\",\"status\":\"REFUSED\",\"scope\":\"SHIPPED_FIXTURE_ONLY\",\"reasonCodes\":[\"DEMO_ARGUMENT_INVALID\"],\"nextActions\":[\"Remove unsupported or duplicate demo flags, then rerun demo.\"],\"execution\":\"NOT_STARTED\"}\n"
        );
    }

    #[test]
    fn check_and_verify_refusals_and_isolation_conflicts_match_src_cli() {
        let mut cache = Some(b"{\"isolation\":{\"kind\":\"trusted-local\"}}".to_vec());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = handle_command(
            "verify",
            &s_args(&["verify", "-"]),
            Path::new("."),
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code, Some(ExitCode::from(4)));
        assert!(out.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&err),
            "Refusing trusted-local execution without --allow-unsafe-execution.\n"
        );

        let mut cache_iso = Some(b"{\"isolation\":{\"kind\":\"container\"}}".to_vec());
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let code2 = handle_command(
            "verify",
            &s_args(&["verify", "-", "--allow-unsafe-execution"]),
            Path::new("."),
            &mut cache_iso,
            &mut out2,
            &mut err2,
        );
        assert_eq!(code2, Some(ExitCode::from(4)));
        assert!(out2.is_empty());
        let err2_str = String::from_utf8_lossy(&err2);
        assert!(err2_str.starts_with("ISOLATION_MODE_CONFLICT\nISOLATION_MODE_CONFLICT:"));
    }

    #[test]
    fn setup_invalid_arguments_emit_structured_report() {
        let mut cache = None;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = handle_command(
            "setup",
            &s_args(&["setup", ".", "--json"]),
            Path::new("."),
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code, Some(ExitCode::from(64)));
        assert!(err.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out),
            "{\"status\":\"BLOCKED\",\"code\":\"SETUP_ARGUMENT_INVALID\",\"artifacts\":[],\"rollback\":{\"status\":\"NOT_REQUIRED\",\"removed\":[],\"unresolved\":[]},\"reasonCodes\":[\"SETUP_ARGUMENT_INVALID\"],\"diagnosticPaths\":[],\"nextActions\":[\"Correct the setup arguments and rerun setup.\"],\"limitations\":[]}\n"
        );
    }

    #[test]
    fn check_invalid_container_image_emits_diagnostic() {
        let mut cache = None;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = handle_command(
            "check",
            &s_args(&[
                "check",
                ".",
                "--before",
                "BEFORE",
                "--after",
                "AFTER",
                "--neutral",
                "NEUTRAL",
                "--neutral-reason",
                "reason",
                "--test",
                "tests/regression.test.js",
                "--base-test",
                "tests/base.test.js",
                "--out",
                ".assertledger/evidence",
                "--container-image",
                "node@sha256:DIGEST",
            ]),
            Path::new("."),
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code, Some(ExitCode::from(4)));
        assert!(out.is_empty());
        let err_text = String::from_utf8_lossy(&err);
        assert!(err_text.starts_with("CONTAINER_IMAGE_REFERENCE_INVALID\n"));
        assert!(err_text.contains("Next action:"));
    }

    #[test]
    fn connect_mcp_defaults_to_current_exe_without_node_wrapper() {
        let mut cache = None;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let cwd = std::env::current_dir().expect("cwd");
        let code = handle_command(
            "connect",
            &s_args(&["connect", ".", "--client", "mcp"]),
            &cwd,
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code, Some(ExitCode::SUCCESS));
        assert!(
            err.is_empty(),
            "unexpected stderr: {}",
            String::from_utf8_lossy(&err)
        );
        let descriptor: Value = serde_json::from_slice(&out).expect("valid mcp descriptor json");
        let expected_exe = resolve_assertledger_executable()
            .expect("current exe")
            .to_string_lossy()
            .into_owned();
        let expected_root = node_realpath(&cwd)
            .expect("realpath cwd")
            .to_string_lossy()
            .into_owned();
        assert_eq!(descriptor["transport"], "stdio");
        assert_eq!(descriptor["command"], expected_exe);
        assert_eq!(descriptor["args"], json!(["mcp", "--root", expected_root]));
        assert_eq!(descriptor["cwd"], expected_root);
    }

    fn temp_cli_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-cli-test-{label}-{}-{}",
            std::process::id(),
            INIT_WRITE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn cli_connect_setup_disconnect_support_mcp_json_cursor_and_vscode() {
        let repo = temp_cli_dir("connectors");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(repo.join("tests")).unwrap();
        fs::write(
            repo.join("package.json"),
            r#"{"name":"sample","type":"module","scripts":{"test":"node --test"}}"#,
        )
        .unwrap();
        fs::write(repo.join("package-lock.json"), "{}\n").unwrap();
        fs::write(repo.join("src/index.js"), "export const x = 1;\n").unwrap();
        fs::write(
            repo.join("tests/base.test.js"),
            "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('ok', () => { assert.equal(1, 1); });\n",
        )
        .unwrap();

        let repo_arg = repo.to_string_lossy().into_owned();
        let cases = [
            ("mcp-json", ".mcp.json", "mcpServers", false),
            ("cursor", ".cursor/mcp.json", "mcpServers", false),
            ("vscode", ".vscode/mcp.json", "servers", true),
        ];

        for (client, rel_path, top_key, has_type) in cases {
            let target = repo.join(rel_path);
            let mut cache = None;

            // Dry-run connect emits without writing.
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = handle_command(
                "connect",
                &s_args(&["connect", &repo_arg, "--client", client]),
                &repo,
                &mut cache,
                &mut out,
                &mut err,
            );
            assert_eq!(code, Some(ExitCode::SUCCESS));
            assert!(err.is_empty());
            assert!(!target.exists());
            let emitted = String::from_utf8_lossy(&out);
            assert!(emitted.contains("EMITTED:"));
            assert!(!emitted.contains("--allow-unsafe-execution"));

            // Write connect creates read-only file.
            out.clear();
            err.clear();
            let code_w = handle_command(
                "connect",
                &s_args(&["connect", &repo_arg, "--client", client, "--write"]),
                &repo,
                &mut cache,
                &mut out,
                &mut err,
            );
            assert_eq!(code_w, Some(ExitCode::SUCCESS));
            assert!(err.is_empty());
            assert!(target.is_file());
            let content = fs::read_to_string(&target).unwrap();
            assert!(!content.contains("--allow-unsafe-execution"));
            let parsed: Value = serde_json::from_str(&content).expect("valid connector json");
            let server = &parsed[top_key]["assertledger"];
            assert!(server["command"].as_str().is_some());
            assert_eq!(server["args"][0], "mcp");
            assert_eq!(server["args"][1], "--root");
            if has_type {
                assert_eq!(server["type"], "stdio");
            } else {
                assert!(server.get("type").is_none());
            }

            // Conflict protection on connect and disconnect.
            fs::write(&target, "{\"custom\":true}\n").unwrap();
            out.clear();
            err.clear();
            let code_conf = handle_command(
                "connect",
                &s_args(&["connect", &repo_arg, "--client", client, "--write"]),
                &repo,
                &mut cache,
                &mut out,
                &mut err,
            );
            assert_eq!(code_conf, Some(ExitCode::from(4)));
            assert!(String::from_utf8_lossy(&err).contains("CONFLICT:"));

            out.clear();
            err.clear();
            let code_dconf = handle_command(
                "disconnect",
                &s_args(&["disconnect", &repo_arg, "--client", client, "--write"]),
                &repo,
                &mut cache,
                &mut out,
                &mut err,
            );
            assert_eq!(code_dconf, Some(ExitCode::from(4)));
            assert_eq!(fs::read_to_string(&target).unwrap(), "{\"custom\":true}\n");

            // Restore exact content and disconnect cleanly.
            fs::write(&target, &content).unwrap();
            out.clear();
            err.clear();
            let code_disc = handle_command(
                "disconnect",
                &s_args(&["disconnect", &repo_arg, "--client", client, "--write"]),
                &repo,
                &mut cache,
                &mut out,
                &mut err,
            );
            assert_eq!(code_disc, Some(ExitCode::SUCCESS));
            assert!(!target.exists());

            // Setup dry-run & write with --json purity even on colored TTY.
            out.clear();
            err.clear();
            let code_setup = handle_command_with_tty(
                "setup",
                &s_args(&[
                    "setup",
                    &repo_arg,
                    "--client",
                    client,
                    "--dry-run",
                    "--json",
                ]),
                &repo,
                &mut cache,
                &mut out,
                &mut err,
                true,
                true,
            );
            assert_eq!(code_setup, Some(ExitCode::SUCCESS));
            assert!(err.is_empty());
            let setup_text = String::from_utf8_lossy(&out);
            assert!(!setup_text.contains('\x1b'));
            let setup_json: Value = serde_json::from_str(setup_text.trim()).expect("pure json");
            assert_eq!(setup_json["client"], client);
            assert_eq!(setup_json["status"], "WOULD_CREATE");
            assert!(!target.exists());
        }

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn check_dry_run_supports_smart_defaults_and_real_run_still_refuses_without_opt_in() {
        let repo = temp_cli_dir("check-dry-run");
        fs::write(
            repo.join(INIT_CONFIG_FILE),
            serde_json::to_string(&json!({
                "adapter": {
                    "kind": "node-test",
                    "executable": "node",
                    "baseTestFiles": ["tests/base.test.js", "tests/regression.test.js"]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let repo_arg = repo.to_string_lossy().into_owned();
        let mut cache = None;

        // 1. Real execution without --allow-unsafe-execution / --container-image MUST still refuse (exit 4).
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code_refuse = handle_command(
            "check",
            &s_args(&[
                "check",
                &repo_arg,
                "--neutral",
                "HEAD",
                "--neutral-reason",
                "unrelated refactor",
                "--test",
                "tests/regression.test.js",
            ]),
            &repo,
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code_refuse, Some(ExitCode::from(4)));
        assert!(out.is_empty());
        assert!(
            String::from_utf8_lossy(&err)
                .contains("Refusing trusted-local execution without --allow-unsafe-execution.")
        );

        // 2. --dry-run --json resolves smart defaults (--before HEAD~1, --after HEAD, --out .assertledger/check-evidence, auto base-test) and emits pure JSON (no ANSI even on colored TTY).
        out.clear();
        err.clear();
        let code_json = handle_command_with_tty(
            "check",
            &s_args(&[
                "check",
                &repo_arg,
                "--neutral",
                "NEUTRAL_REF",
                "--neutral-reason",
                "neutral control",
                "--test",
                "tests/regression.test.js",
                "--dry-run",
                "--json",
            ]),
            &repo,
            &mut cache,
            &mut out,
            &mut err,
            true,
            true,
        );
        assert_eq!(code_json, Some(ExitCode::SUCCESS));
        assert!(err.is_empty());
        let json_str = String::from_utf8_lossy(&out);
        assert!(!json_str.contains('\x1b'));
        let plan: Value = serde_json::from_str(json_str.trim()).expect("valid dry-run json");
        assert_eq!(plan["status"], "DRY_RUN");
        assert_eq!(plan["before"], "HEAD~1");
        assert_eq!(plan["after"], "HEAD");
        assert_eq!(plan["neutral"], "NEUTRAL_REF");
        assert_eq!(plan["neutralReason"], "neutral control");
        assert_eq!(plan["test"], "tests/regression.test.js");
        assert_eq!(plan["baseTests"], json!(["tests/base.test.js"]));
        assert_eq!(plan["out"], ".assertledger/check-evidence");
        assert_eq!(plan["executionMode"], "not-authorized");

        // 3. --dry-run human output has crisp header and zero ANSI when color=false.
        out.clear();
        err.clear();
        let code_human = handle_command_with_tty(
            "check",
            &s_args(&[
                "check",
                &repo_arg,
                "--neutral",
                "NEUTRAL_REF",
                "--neutral-reason",
                "neutral control",
                "--test",
                "tests/regression.test.js",
                "--dry-run",
            ]),
            &repo,
            &mut cache,
            &mut out,
            &mut err,
            false,
            false,
        );
        assert_eq!(code_human, Some(ExitCode::SUCCESS));
        let human_str = String::from_utf8_lossy(&out);
        assert!(!human_str.contains('\x1b'));
        assert!(human_str.contains("AssertLedger check  [DRY_RUN]"));
        assert!(human_str.contains("HEAD~1"));
        assert!(human_str.contains(".assertledger/check-evidence"));
        assert!(human_str.contains("No tests executed."));

        // 4. --neutral remains strictly required even with --dry-run.
        out.clear();
        err.clear();
        let code_missing_neutral = handle_command(
            "check",
            &s_args(&[
                "check",
                &repo_arg,
                "--neutral-reason",
                "reason",
                "--test",
                "tests/regression.test.js",
                "--dry-run",
            ]),
            &repo,
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code_missing_neutral, Some(ExitCode::from(4)));
        assert_eq!(String::from_utf8_lossy(&err).trim(), "MISSING_NEUTRAL");

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn verify_human_renderer_and_doctor_json_purity() {
        let sample_manifest = json!({
            "decision": {
                "status": "VERIFIED",
                "selectedCandidateIds": ["cand-1"],
                "reasonCodes": []
            },
            "candidates": [
                { "id": "cand-1", "files": [{ "path": "tests/regression.test.js" }] }
            ],
            "worlds": [
                { "id": "reference", "kind": "reference", "required": true },
                { "id": "target-1", "kind": "target", "required": true },
                { "id": "neutral-1", "kind": "neutral", "required": true }
            ],
            "decisionDigest": "sha256:aaaa",
            "artifactDigest": "sha256:bbbb"
        });
        let plain = render_verify_human(&sample_manifest, false, None);
        assert!(!plain.contains('\x1b'));
        assert!(plain.contains("AssertLedger verify  [VERIFIED]"));
        assert!(plain.contains("cand-1"));
        assert!(plain.contains("SELECTED"));
        assert!(plain.contains("sha256:bbbb"));
        assert!(plain.contains("Tip: run 'assertledger view <manifest.json> --open'"));

        let colored =
            render_verify_human(&sample_manifest, true, Some(Path::new("out/report.html")));
        assert!(colored.contains("\x1b[1;32mVERIFIED\x1b[0m"));
        assert!(colored.contains("Proof Explorer HTML:"));

        // Doctor --json stays 100% pure JSON even when is_tty=true and use_color=true.
        let repo = temp_cli_dir("doctor-json-purity");
        fs::write(
            repo.join("package.json"),
            r#"{"name":"sample","type":"module","scripts":{"test":"node --test"}}"#,
        )
        .unwrap();
        fs::write(repo.join("package-lock.json"), "{}\n").unwrap();
        fs::create_dir_all(repo.join("tests")).unwrap();
        fs::write(
            repo.join("tests/a.test.js"),
            "import test from 'node:test';\ntest('ok', () => {});\n",
        )
        .unwrap();
        let mut cache = None;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = handle_command_with_tty(
            "doctor",
            &s_args(&["doctor", &repo.to_string_lossy(), "--json"]),
            &repo,
            &mut cache,
            &mut out,
            &mut err,
            true,
            true,
        );
        assert_eq!(code, Some(ExitCode::SUCCESS));
        assert!(err.is_empty());
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains('\x1b'));
        let parsed: Value = serde_json::from_str(text.trim()).expect("pure doctor json");
        assert_eq!(parsed["status"], "WOULD_CREATE");
        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn demo_report_html_validation_and_generation_preserve_json_purity() {
        let mut cache = None;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let bad = handle_command(
            "demo",
            &s_args(&["demo", "--allow-unsafe-execution", "--report-html"]),
            Path::new("."),
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(bad, Some(ExitCode::from(64)));

        let tmp = temp_cli_dir("demo-report-html");
        let report_path = tmp.join("demo-report.html");
        out.clear();
        err.clear();
        let code = handle_command_with_tty(
            "demo",
            &s_args(&[
                "demo",
                "--allow-unsafe-execution",
                "--json",
                "--report-html",
                &report_path.to_string_lossy(),
            ]),
            &tmp,
            &mut cache,
            &mut out,
            &mut err,
            true,
            true,
        );
        assert_eq!(
            code,
            Some(ExitCode::SUCCESS),
            "demo stderr: {}",
            String::from_utf8_lossy(&err)
        );
        assert!(err.is_empty());
        let stdout_text = String::from_utf8_lossy(&out);
        assert!(!stdout_text.contains('\x1b'));
        let parsed: Value = serde_json::from_str(stdout_text.trim()).expect("pure demo json");
        assert_eq!(parsed["status"], "VERIFIED");
        assert!(report_path.is_file());
        let html = fs::read_to_string(&report_path).unwrap();
        assert!(html.contains("<!doctype html>") || html.contains("<!DOCTYPE html>"));
        assert!(
            html.contains(parsed["artifactDigest"].as_str().unwrap()),
            "report HTML should embed the verified manifest digest"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn summarize_config_diff_reports_nested_and_array_changes_and_invalid_json() {
        let old = json!({
            "schemaVersion": "1.0.0",
            "framework": "node:test",
            "adapter": {
                "kind": "node-test",
                "baseTestFiles": ["test/a.test.js"]
            }
        })
        .to_string();
        let new = json!({
            "schemaVersion": "2.0.0",
            "framework": "bun:test",
            "adapter": {
                "kind": "bun-test",
                "baseTestFiles": ["test/a.test.js", "test/b.test.ts"]
            }
        })
        .to_string();
        let diff = summarize_config_diff(&old, &new);
        assert!(
            diff.iter()
                .any(|l| l.contains("schemaVersion: \"1.0.0\" -> \"2.0.0\"")),
            "diff={diff:?}"
        );
        assert!(
            diff.iter()
                .any(|l| l
                    .contains("adapter.baseTestFiles: 1 -> 2 entries (+1 added (test/b.test.ts))")),
            "diff={diff:?}"
        );

        let bad_diff = summarize_config_diff("{ not valid json", &new);
        assert_eq!(bad_diff.len(), 1);
        assert!(bad_diff[0].contains("invalid JSON"));
    }

    #[test]
    fn interactive_config_update_prompt_respects_default_no_and_applies_on_affirmative() {
        let repo = temp_cli_dir("interactive-config-update");
        fs::write(
            repo.join("package.json"),
            r#"{"name":"demo","scripts":{"test":"bun test"}}"#,
        )
        .unwrap();
        fs::write(repo.join("bun.lock"), "").unwrap();
        fs::create_dir_all(repo.join("tests")).unwrap();
        fs::write(
            repo.join("tests/one.test.ts"),
            "import { test, expect } from 'bun:test';\ntest('1', () => expect(1).toBe(1));\n",
        )
        .unwrap();

        let root_str = repo.to_string_lossy().into_owned();
        let init_opts = CliInitOptions {
            dry_run: false,
            update: false,
            ..CliInitOptions::default()
        };
        let (created, _) =
            initialize_repository_cli(&root_str, &init_opts, &mut Vec::new()).unwrap();
        assert_eq!(created["status"], "CREATED");
        let original_cfg = fs::read_to_string(repo.join(INIT_CONFIG_FILE)).unwrap();

        // Drift the repository by adding a second test file.
        fs::write(
            repo.join("tests/two.test.ts"),
            "import { test, expect } from 'bun:test';\ntest('2', () => expect(2).toBe(2));\n",
        )
        .unwrap();

        let check_opts = CliInitOptions {
            dry_run: true,
            update: false,
            ..CliInitOptions::default()
        };
        let mut diff = Vec::new();
        let (conflict, _) = initialize_repository_cli(&root_str, &check_opts, &mut diff).unwrap();
        assert_eq!(conflict["status"], "CONFLICT");
        assert!(
            contracts_rs::parsers::repository::parse_versioned_repository_init_result(&conflict)
                .is_ok(),
            "CONFLICT result must stay schema-valid: {conflict}"
        );
        assert!(
            diff.iter().any(|line| line.contains("tests/two.test.ts")),
            "diff should mention added test file: {diff:?}"
        );
        let reasons = result_updatable_conflict_reasons(&conflict);
        assert_eq!(reasons, vec!["CONFIG_CONFLICT".to_string()]);

        // 1. Default empty answer (Enter) -> No, file stays untouched.
        let mut empty_in = io::Cursor::new(b"\n");
        let mut out_no = Vec::new();
        let applied_no = run_interactive_config_update_prompt(
            &root_str,
            ".",
            &check_opts,
            None,
            &reasons,
            Lang::Fr,
            Style::new(false),
            &mut empty_in,
            &mut out_no,
        )
        .unwrap();
        assert!(!applied_no);
        assert_eq!(
            fs::read_to_string(repo.join(INIT_CONFIG_FILE)).unwrap(),
            original_cfg
        );
        let text_no = String::from_utf8_lossy(&out_no);
        assert!(text_no.contains("Voulez-vous le mettre a jour maintenant ? [o/N]"));
        assert!(text_no.contains("assertledger init . --update"));

        // 2. Affirmative French answer ("o") -> updates config + lockfile cleanly!
        let mut yes_in = io::Cursor::new(b"o\n");
        let mut out_yes = Vec::new();
        let applied_yes = run_interactive_config_update_prompt(
            &root_str,
            ".",
            &check_opts,
            None,
            &reasons,
            Lang::Fr,
            Style::new(false),
            &mut yes_in,
            &mut out_yes,
        )
        .unwrap();
        assert!(applied_yes);
        let updated_cfg = fs::read_to_string(repo.join(INIT_CONFIG_FILE)).unwrap();
        assert_ne!(updated_cfg, original_cfg);
        assert!(updated_cfg.contains("tests/two.test.ts"));
        let text_yes = String::from_utf8_lossy(&out_yes);
        assert!(text_yes.contains("[OK] Configuration mise a jour"));
        assert!(
            text_yes.contains("Pret : bun:test (bun · 2 fichier(s) de test de reference)"),
            "post-update output must summarize ready config: {text_yes}"
        );
        assert!(
            text_yes.contains("Et ensuite ?")
                && text_yes.contains("assertledger start --write --lang fr")
                && text_yes.contains(
                    "assertledger doctor . --runtime --allow-unsafe-execution --brief --lang fr"
                )
                && text_yes.contains("Prouve mes derniers correctifs avec AssertLedger"),
            "post-update output must guide user to concrete next steps: {text_yes}"
        );

        // 3. Subsequent doctor check must be UNCHANGED!
        let mut after_diff = Vec::new();
        let (after, _) =
            initialize_repository_cli(&root_str, &check_opts, &mut after_diff).unwrap();
        assert_eq!(after["status"], "UNCHANGED");
        assert!(after_diff.is_empty());

        // 4. Lock-only drift (evidence changes while config stays identical) must be detected as Outdated
        //    in BOTH `start` and `doctor`, while fresh repos (creating config) are NOT treated as lock drift!
        fs::write(repo.join("bun.lock"), "# updated lockfile content\n").unwrap();
        let (lock_drift_res, _) =
            initialize_repository_cli(&root_str, &check_opts, &mut Vec::new()).unwrap();
        assert_eq!(lock_drift_res["status"], "WOULD_CREATE");
        assert_eq!(
            result_updatable_conflict_reasons(&lock_drift_res),
            vec!["LOCK_DRIFT".to_string()],
            "doctor must also recognize lock-only drift as updatable"
        );
        let fresh_would_create = json!({
            "status": "WOULD_CREATE",
            "actions": [
                { "kind": "CREATE", "path": "assertledger.config.json" },
                { "kind": "CREATE", "path": "assertledger.lock.json" }
            ]
        });
        assert!(
            result_updatable_conflict_reasons(&fresh_would_create).is_empty(),
            "fresh initialization must never trigger update prompt"
        );
        match check_existing_config_status(&repo, ".") {
            Some(ExistingConfigStatus::Outdated {
                reason_code, diff, ..
            }) => {
                assert_eq!(reason_code, "LOCK_DRIFT");
                assert!(
                    diff.iter().any(|l| l.contains(INIT_LOCK_FILE)),
                    "lock drift diff should reference lockfile: {diff:?}"
                );
            }
            other => panic!("expected Outdated(LOCK_DRIFT), got {other:?}"),
        }

        // 5. Operator-supplied `--test-command-json` must NOT be falsely flagged as Outdated when unchanged,
        //    and interactive update on later test drift must PRESERVE the custom test command!
        let custom_cmd = json!({ "executable": "bun", "arguments": ["test", "--bail"] });
        let custom_opts = CliInitOptions {
            dry_run: false,
            update: true,
            test_command: Some(custom_cmd),
            ..CliInitOptions::default()
        };
        let (custom_created, _) =
            initialize_repository_cli(&root_str, &custom_opts, &mut Vec::new()).unwrap();
        assert_eq!(custom_created["status"], "CREATED");
        assert_eq!(
            check_existing_config_status(&repo, "."),
            Some(ExistingConfigStatus::UpToDate),
            "unchanged repo with custom --test-command-json must be UpToDate"
        );
        // Add a third test file and run interactive update with default `check_opts` (no --test-command-json flag):
        fs::write(
            repo.join("tests/three.test.ts"),
            "import { test, expect } from 'bun:test';\ntest('3', () => expect(3).toBe(3));\n",
        )
        .unwrap();
        let mut yes_preserve = io::Cursor::new(b"y\n");
        let mut out_preserve = Vec::new();
        let preserved = run_interactive_config_update_prompt(
            &root_str,
            ".",
            &check_opts,
            None,
            &["CONFIG_CONFLICT".to_string()],
            Lang::En,
            Style::new(false),
            &mut yes_preserve,
            &mut out_preserve,
        )
        .unwrap();
        assert!(preserved);
        let preserved_cfg = fs::read_to_string(repo.join(INIT_CONFIG_FILE)).unwrap();
        assert!(
            preserved_cfg.contains("--bail") && preserved_cfg.contains("tests/three.test.ts"),
            "interactive update must keep custom testCommand AND add new test file: {preserved_cfg}"
        );

        // Explicit `init . --update` via CLI handler must also preserve recorded custom testCommand
        // even after an unrelated package.json edit (e.g., version bump)!
        fs::write(
            repo.join("package.json"),
            r#"{"name":"demo","version":"1.0.1","scripts":{"test":"bun test"}}"#,
        )
        .unwrap();
        fs::write(
            repo.join("tests/four.test.ts"),
            "import { test, expect } from 'bun:test';\ntest('4', () => expect(4).toBe(4));\n",
        )
        .unwrap();
        let mut init_cache = None;
        let mut init_out = Vec::new();
        let mut init_err = Vec::new();
        let init_code = handle_command(
            "init",
            &s_args(&["init", &root_str, "--update"]),
            &repo,
            &mut init_cache,
            &mut init_out,
            &mut init_err,
        );
        assert_eq!(init_code, Some(ExitCode::SUCCESS));
        let cli_updated_cfg = fs::read_to_string(repo.join(INIT_CONFIG_FILE)).unwrap();
        assert!(
            cli_updated_cfg.contains("--bail") && cli_updated_cfg.contains("tests/four.test.ts"),
            "CLI init --update must preserve recorded testCommand AND add new test file: {cli_updated_cfg}"
        );

        // Even if assertledger.lock.json is deleted or corrupted, marker-verified custom testCommand
        // is still preserved when repairing via `init --update`!
        fs::write(repo.join(INIT_LOCK_FILE), "{ broken lock").unwrap();
        init_out.clear();
        init_err.clear();
        let repair_code = handle_command(
            "init",
            &s_args(&["init", &root_str, "--update"]),
            &repo,
            &mut init_cache,
            &mut init_out,
            &mut init_err,
        );
        assert_eq!(repair_code, Some(ExitCode::SUCCESS));
        let repaired_cfg = fs::read_to_string(repo.join(INIT_CONFIG_FILE)).unwrap();
        assert!(
            repaired_cfg.contains("--bail"),
            "repairing invalid lock must preserve marker-verified custom testCommand: {repaired_cfg}"
        );

        // 5b. Lockfile-less repository initialized with `--package-manager npm` must NOT be reported as Absent!
        let no_lock_repo = temp_cli_dir("no-lockfile-npm");
        fs::write(
            no_lock_repo.join("package.json"),
            r#"{"name":"nolock","scripts":{"test":"node --test"}}"#,
        )
        .unwrap();
        fs::create_dir_all(no_lock_repo.join("test")).unwrap();
        fs::write(
            no_lock_repo.join("test/a.test.js"),
            "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('a', () => assert.equal(1, 1));\n",
        )
        .unwrap();
        let no_lock_str = no_lock_repo.to_string_lossy().into_owned();
        let npm_opts = CliInitOptions {
            dry_run: false,
            update: false,
            package_manager: Some("npm".to_string()),
            ..CliInitOptions::default()
        };
        let (npm_created, _) =
            initialize_repository_cli(&no_lock_str, &npm_opts, &mut Vec::new()).unwrap();
        assert_eq!(npm_created["status"], "CREATED", "{npm_created}");
        assert_eq!(
            check_existing_config_status(&no_lock_repo, "."),
            Some(ExistingConfigStatus::UpToDate),
            "lockfile-less repo with recorded packageManager must be UpToDate"
        );
        fs::write(
            no_lock_repo.join("test/b.test.js"),
            "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('b', () => assert.equal(2, 2));\n",
        )
        .unwrap();
        match check_existing_config_status(&no_lock_repo, ".") {
            Some(ExistingConfigStatus::Outdated { update_command, .. }) => {
                assert!(
                    update_command.contains("--package-manager npm"),
                    "update command should preserve --package-manager npm: {update_command}"
                );
            }
            other => panic!("expected Outdated with --package-manager npm, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&no_lock_repo);

        // 5c. Changing `scripts.test` on a default (non-override) repo MUST be detected as drift
        //     and `init --update` MUST adopt the new `scripts.test` instead of preserving the stale command!
        let script_drift_repo = temp_cli_dir("script-drift-default");
        fs::write(
            script_drift_repo.join("package.json"),
            r#"{"name":"script-drift","scripts":{"test":"node --test"}}"#,
        )
        .unwrap();
        fs::write(script_drift_repo.join("package-lock.json"), "{}").unwrap();
        fs::create_dir_all(script_drift_repo.join("test")).unwrap();
        fs::write(
            script_drift_repo.join("test/a.test.js"),
            "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('a', () => assert.equal(1, 1));\n",
        )
        .unwrap();
        let sd_str = script_drift_repo.to_string_lossy().into_owned();
        let (sd_init, _) = initialize_repository_cli(
            &sd_str,
            &CliInitOptions {
                dry_run: false,
                ..CliInitOptions::default()
            },
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(sd_init["status"], "CREATED", "{sd_init}");
        fs::write(
            script_drift_repo.join("package.json"),
            r#"{"name":"script-drift","scripts":{"test":"node --test --test-concurrency=1"}}"#,
        )
        .unwrap();
        match check_existing_config_status(&script_drift_repo, ".") {
            Some(ExistingConfigStatus::Outdated { reason_code, .. }) => {
                assert_eq!(reason_code, "CONFIG_CONFLICT");
            }
            other => {
                panic!("expected Outdated(CONFIG_CONFLICT) on scripts.test change, got {other:?}")
            }
        }
        let mut sd_cache = None;
        let mut sd_out = Vec::new();
        let mut sd_err = Vec::new();
        let sd_code = handle_command(
            "init",
            &s_args(&["init", &sd_str, "--update"]),
            &script_drift_repo,
            &mut sd_cache,
            &mut sd_out,
            &mut sd_err,
        );
        assert_eq!(sd_code, Some(ExitCode::SUCCESS));
        let sd_cfg = fs::read_to_string(script_drift_repo.join(INIT_CONFIG_FILE)).unwrap();
        assert!(
            sd_cfg.contains("--test-concurrency=1"),
            "init --update must adopt updated scripts.test on non-override repo: {sd_cfg}"
        );
        // Verify streaming SHA-256 matches in-memory sha256_bytes across multiple 16 KiB chunks.
        let chunk_file = script_drift_repo.join("multi-chunk.bin");
        let payload = vec![0x5Au8; 40 * 1024 + 17];
        fs::write(&chunk_file, &payload).unwrap();
        assert_eq!(
            sha256_file_streaming(&chunk_file).unwrap(),
            sha256_bytes(&payload)
        );
        let _ = fs::remove_dir_all(&script_drift_repo);

        // 6. Operator-supplied `--adapter-config` must NOT be falsely flagged as Outdated when unchanged,
        //    and if drifted must preserve `--adapter-config` in the suggested update command!
        let adapter_file = repo.join("custom-adapter.json");
        fs::write(
            &adapter_file,
            json!({
                "kind": "testforge-command",
                "executable": "bun",
                "arguments": ["test", "tests/one.test.ts"]
            })
            .to_string(),
        )
        .unwrap();
        let adapter_opts = CliInitOptions {
            dry_run: false,
            update: true,
            adapter_config_path: Some("custom-adapter.json".to_string()),
            ..CliInitOptions::default()
        };
        let (adapter_created, _) =
            initialize_repository_cli(&root_str, &adapter_opts, &mut Vec::new()).unwrap();
        assert_eq!(adapter_created["status"], "CREATED", "{adapter_created}");
        assert_eq!(
            check_existing_config_status(&repo, "."),
            Some(ExistingConfigStatus::UpToDate),
            "unchanged repo with --adapter-config must be UpToDate"
        );
        // Deleting the lockfile and repairing via `init --update` must preserve the custom adapter!
        let _ = fs::remove_file(repo.join(INIT_LOCK_FILE));
        let mut ad_cache = None;
        let mut ad_out = Vec::new();
        let mut ad_err = Vec::new();
        let ad_repair = handle_command(
            "init",
            &s_args(&["init", &root_str, "--update"]),
            &repo,
            &mut ad_cache,
            &mut ad_out,
            &mut ad_err,
        );
        assert_eq!(ad_repair, Some(ExitCode::SUCCESS));
        assert!(
            fs::read_to_string(repo.join(INIT_CONFIG_FILE))
                .unwrap()
                .contains("testforge-command"),
            "lock repair via init --update must preserve custom --adapter-config"
        );
        fs::write(
            &adapter_file,
            json!({
                "kind": "testforge-command",
                "executable": "bun",
                "arguments": ["test", "tests/one.test.ts", "tests/two.test.ts"]
            })
            .to_string(),
        )
        .unwrap();
        match check_existing_config_status(&repo, ".") {
            Some(ExistingConfigStatus::Outdated { update_command, .. }) => {
                assert!(
                    update_command.contains("--adapter-config custom-adapter.json"),
                    "update command should preserve --adapter-config: {update_command}"
                );
            }
            other => panic!("expected Outdated with --adapter-config preserved, got {other:?}"),
        }

        // 7. CI env detector suppresses prompts on truthy values and allows false/0/empty.
        assert!(is_ci_env_value(Some("true")));
        assert!(is_ci_env_value(Some("1")));
        assert!(is_ci_env_value(Some("YES")));
        assert!(!is_ci_env_value(None));
        assert!(!is_ci_env_value(Some("")));
        assert!(!is_ci_env_value(Some("false")));
        assert!(!is_ci_env_value(Some("0")));
        assert!(!is_ci_env_value(Some("no")));

        // When blocking gate is already active and a new assistant has a MERGE-only settings file,
        // guidance must detect the pending MERGE and preserve `--gate` in `start --write --gate`!
        fs::create_dir_all(repo.join(".git/hooks")).unwrap();
        let _ = plug_repository_with_gate(&repo, HarnessSelection::Auto, true, true).unwrap();
        assert!(read_plug_gate_status(&repo));
        fs::create_dir_all(repo.join(".claude")).unwrap();
        fs::write(
            repo.join(".claude/settings.json"),
            r#"{"permissions":{"allow":[]}}"#,
        )
        .unwrap();
        let gated_lines = render_doctor_post_ready_guidance(
            &repo,
            ".",
            &created,
            None,
            Lang::Fr,
            Style::new(false),
        );
        let gated_text = gated_lines.join("\n");
        assert!(
            gated_text.contains("assertledger start --write --gate --lang fr"),
            "guidance must count MERGE actions and preserve active --gate: {gated_text}"
        );

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn v3_11_check_dry_run_json_errors_proximity_base_tests_audit_and_subpath_excludes() {
        let repo = temp_cli_dir("v3-11-field-report");
        fs::create_dir_all(repo.join("packages/channel/src")).unwrap();
        fs::create_dir_all(repo.join("packages/arena/src")).unwrap();
        fs::create_dir_all(repo.join("rust/target")).unwrap();
        fs::write(repo.join("package.json"), r#"{"name":"mono"}"#).unwrap();
        fs::write(repo.join("rust/target/big.bin"), "ignored").unwrap();
        fs::write(
            repo.join("packages/channel/src/target.test.ts"),
            "import { test, expect } from \"bun:test\"; test(\"x\", () => expect(1).toBe(1));\n",
        )
        .unwrap();

        // 1. Subpath exclude skips rust/target cleanly
        let ex = engine_rs::engine::effective_excludes(&["rust/target".to_string()]).unwrap();
        let inv = engine_rs::engine::walk_files(&repo, &ex, false, None).unwrap();
        assert!(
            !inv.files.iter().any(|f| f.contains("rust/target")),
            "subpath exclude must skip rust/target: {:?}",
            inv.files
        );

        // 2. audit --emit-verification-request --no-git on uninitialized repo never exits silently
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut stdin = None;
        let code = handle_command(
            "audit",
            &s_args(&[
                "audit",
                &repo.to_string_lossy(),
                "--emit-verification-request",
                "--no-git",
            ]),
            &repo,
            &mut stdin,
            &mut out,
            &mut err,
        );
        assert_eq!(code, Some(ExitCode::from(3)));
        let err_text = String::from_utf8_lossy(&err);
        let err_json: Value = serde_json::from_str(err_text.trim())
            .unwrap_or_else(|e| panic!("audit stderr must be structured JSON ({e}): {err_text}"));
        assert_eq!(err_json["status"].as_str(), Some("ERROR"));
        assert_eq!(err_json["reasonCode"].as_str(), Some("INIT_REQUIRED"));

        // 3. Configure 12 base tests across two packages; check --dry-run --json must:
        //    - accept .test.ts and detect adapter="bun-test"
        //    - cap auto-selected baseTests to 5 nearest (same package first!)
        let mut base_files = Vec::new();
        for i in 0..8 {
            base_files.push(format!("packages/arena/src/a{i}.test.ts"));
        }
        for i in 0..4 {
            base_files.push(format!("packages/channel/src/c{i}.test.ts"));
        }
        fs::write(
            repo.join(INIT_CONFIG_FILE),
            json!({
                "adapter": {
                    "kind": "bun-test",
                    "executable": "bun",
                    "baseTestFiles": base_files
                }
            })
            .to_string(),
        )
        .unwrap();

        let mut dry_out = Vec::new();
        let mut dry_err = Vec::new();
        let dry_code = handle_command(
            "check",
            &s_args(&[
                "check",
                &repo.to_string_lossy(),
                "--neutral",
                "HEAD~2",
                "--neutral-reason",
                "refactor",
                "--test",
                "packages/channel/src/target.test.ts",
                "--dry-run",
                "--json",
            ]),
            &repo,
            &mut stdin,
            &mut dry_out,
            &mut dry_err,
        );
        assert_eq!(
            dry_code,
            Some(ExitCode::SUCCESS),
            "stderr={}",
            String::from_utf8_lossy(&dry_err)
        );
        let plan: Value = serde_json::from_slice(&dry_out).expect("dry-run JSON");
        assert_eq!(plan["adapter"].as_str(), Some("bun-test"));
        let selected: Vec<&str> = plan["baseTests"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(selected.len(), MAX_AUTO_BASE_TESTS);
        assert!(
            selected
                .iter()
                .take(4)
                .all(|p| p.starts_with("packages/channel/")),
            "nearest package tests must be selected first: {selected:?}"
        );
        assert!(
            plan["baseTestSelectionNote"]
                .as_str()
                .is_some_and(|s| s.contains("out of 12")),
            "plan={plan}"
        );

        // 4. Unsupported extension (.py) fails early EVEN on --dry-run, with structured JSON when --json is passed!
        let mut bad_out = Vec::new();
        let mut bad_err = Vec::new();
        let bad_code = handle_command(
            "check",
            &s_args(&[
                "check",
                &repo.to_string_lossy(),
                "--neutral",
                "HEAD~2",
                "--neutral-reason",
                "refactor",
                "--test",
                "tests/foo.py",
                "--dry-run",
                "--json",
            ]),
            &repo,
            &mut stdin,
            &mut bad_out,
            &mut bad_err,
        );
        assert_eq!(bad_code, Some(ExitCode::from(4)));
        let bad_json: Value = serde_json::from_slice(&bad_out).expect("structured error JSON");
        assert_eq!(bad_json["status"].as_str(), Some("ERROR"));
        assert_eq!(
            bad_json["reasonCode"].as_str(),
            Some("GIT_REGRESSION_TEST_TYPE_UNSUPPORTED")
        );
        assert!(bad_json["nextAction"].as_str().is_some());

        let _ = fs::remove_dir_all(&repo);
    }
}
