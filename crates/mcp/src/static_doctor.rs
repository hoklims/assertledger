//! Read-only static repository doctor and initialization planner (`src/mcp/index.ts:219-266`).
//!
//! Safety invariants (AGENTS.md / ADR-006):
//! - NEVER writes files to disk (always read-only planning).
//! - NEVER executes repository code or target tests.
//! - Delegates link assessment, JS/TS module scanning, canonicalization, and exclude validation
//!   to `assertledger-engine`, `assertledger-contracts`, and `assertledger-diagnostics`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use assertledger_contracts::port::is_repository_exclude_name;
use assertledger_diagnostics::render_repository_link_refusal;
use assertledger_engine::common::{
    canonicalize, compare_ordinal, node_realpath, portable_path_key, sha256_bytes,
    sha256_canonical, sha256_file_streaming, sha256_str,
};
use assertledger_engine::engine::{
    RepositoryInventory, RepositoryLinkAssessment, analyze_repository, assess_repository_links,
    effective_excludes, walk_files,
};
use assertledger_engine::scan::walk_files_resilient;
use assertledger_engine::test_closure::init_javascript_module_specifiers;
use serde_json::{Map, Value, json};

use crate::confinement::resolve_path_like_node;

pub const DEFAULT_EXCLUDES: &[&str] = &[".git", ".testforge", "node_modules"];
pub const INIT_CONFIG_FILE: &str = "assertledger.config.json";
pub const INIT_LOCK_FILE: &str = "assertledger.lock.json";
pub const INIT_MANAGED_FILES: &[&str] = &[INIT_CONFIG_FILE, INIT_LOCK_FILE];
pub const MAX_INIT_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;

const MCP_PACKAGE_MANAGERS: &[&str] = &["pnpm", "npm", "yarn", "bun", "uv", "poetry", "pip"];
const CLI_PACKAGE_MANAGERS: &[&str] =
    &["pnpm", "npm", "yarn", "bun", "cargo", "uv", "poetry", "pip"];
const MCP_FRAMEWORKS: &[&str] = &["node:test", "vitest", "jest", "bun:test", "pytest"];
const CLI_FRAMEWORKS: &[&str] = &[
    "node:test",
    "vitest",
    "jest",
    "bun:test",
    "cargo:test",
    "pytest",
];

#[derive(Debug, Clone, Default)]
pub struct StaticDoctorOptions {
    pub exclude: Option<Vec<String>>,
    pub framework: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnreadablePolicy {
    #[default]
    SkipQuiet,
    SkipWithStderrNote,
    Fail,
}

#[derive(Debug, Clone, Default)]
pub struct StaticInitOptions {
    pub exclude: Option<Vec<String>>,
    pub framework: Option<String>,
    pub package_manager: Option<String>,
    pub test_command: Option<Value>,
    pub adapter_config_path: Option<String>,
    pub update: bool,
    pub allow_v4_ecosystems: bool,
    pub include_links_in_closure_roots: bool,
    pub unreadable_policy: UnreadablePolicy,
    pub max_test_source_bytes: Option<u64>,
    pub collect_config_diff: bool,
}

#[derive(Debug, Clone)]
pub struct PlannedInitFiles {
    pub root: PathBuf,
    pub schema_version: &'static str,
    pub config_content: String,
    pub config_digest: String,
    pub lock_content: String,
    pub existing_config: Option<String>,
    pub existing_lock: Option<String>,
    pub adapter_evidence_path: Option<String>,
    pub reason_codes: Vec<String>,
    pub detections: Value,
    pub actions: Vec<Value>,
    pub planned_files: Vec<Value>,
}

#[derive(Debug)]
pub struct StaticInitPlan {
    pub result: Value,
    pub link_assessment: Option<RepositoryLinkAssessment>,
    pub config_diff: Vec<String>,
    pub pending_writes: Option<PlannedInitFiles>,
}

pub fn read_bounded_utf8(path: &Path, max_bytes: u64) -> io::Result<String> {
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

pub fn configured_repository_excludes(root: &Path) -> Vec<String> {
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

pub fn configured_repository_framework(root: &Path) -> Option<String> {
    let text = fs::read_to_string(root.join(INIT_CONFIG_FILE)).ok()?;
    let parsed = serde_json::from_str::<Value>(&text).ok()?;
    parsed
        .get("framework")
        .and_then(Value::as_str)
        .map(String::from)
}

/// Static repository analysis matching `AssertLedger.analyze(root)` (`src/sdk/index.ts:260`)
/// plus `src/mcp/index.ts:219-227` link refusal rendering (`UNSUPPORTED_REPOSITORY_SYMLINK\n...`).
pub async fn analyze_repository_for_mcp(root_input: &str) -> Result<Value, String> {
    let root = node_realpath(Path::new(root_input)).map_err(|err| err.to_string())?;
    if !fs::metadata(&root).map(|m| m.is_dir()).unwrap_or(false) {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }
    let configured = configured_repository_excludes(&root);
    let eff = effective_excludes(&configured)?;
    let inventory = walk_files(&root, &eff, true, None)?;
    if let Some(first_link) = inventory.links.first() {
        let code = "UNSUPPORTED_REPOSITORY_SYMLINK";
        if let Some(rendered) = render_repository_link_refusal(code, Some(first_link)) {
            return Err(format!("{code}\n{rendered}"));
        }
        return Err(code.to_string());
    }
    analyze_repository(&root.to_string_lossy(), Some(&configured)).await
}

pub fn is_init_package_manager(value: &str, allow_v4_ecosystems: bool) -> bool {
    if allow_v4_ecosystems {
        CLI_PACKAGE_MANAGERS.contains(&value)
    } else {
        MCP_PACKAGE_MANAGERS.contains(&value)
    }
}

pub fn is_init_framework(value: &str, allow_v4_ecosystems: bool) -> bool {
    if allow_v4_ecosystems {
        CLI_FRAMEWORKS.contains(&value)
    } else {
        MCP_FRAMEWORKS.contains(&value)
    }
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

fn detections_with_context(
    reason_codes: &[&str],
    package_manager: Option<&str>,
    framework: Option<&str>,
) -> Value {
    let mut det = init_empty_detections(reason_codes);
    if let Some(obj) = det.as_object_mut() {
        if let Some(pm) = package_manager {
            obj.insert("packageManager".to_string(), Value::String(pm.to_string()));
        }
        if let Some(fw) = framework {
            obj.insert("framework".to_string(), Value::String(fw.to_string()));
        }
    }
    det
}

fn init_terminal_result(
    status: &str,
    detections: Value,
    reason_codes: &[String],
    allow_v4_ecosystems: bool,
) -> Value {
    let rec = detections
        .get("adapterRecommendation")
        .and_then(Value::as_str);
    let pm = detections.get("packageManager").and_then(Value::as_str);
    let fw = detections.get("framework").and_then(Value::as_str);
    let schema_ver = if allow_v4_ecosystems
        && (matches!(rec, Some("jest" | "pytest")) || fw == Some("pytest"))
    {
        "5.0.0"
    } else if allow_v4_ecosystems
        && (matches!(rec, Some("cargo-test" | "vitest"))
            || pm == Some("cargo")
            || fw == Some("cargo:test"))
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

fn terminal_plan(
    result: Value,
    link_assessment: Option<RepositoryLinkAssessment>,
    config_diff: Vec<String>,
) -> StaticInitPlan {
    StaticInitPlan {
        result,
        link_assessment,
        config_diff,
        pending_writes: None,
    }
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
    if ext == "py" {
        return init_python_test_source(file) && !base.to_ascii_lowercase().ends_with("_test.py");
    }
    if !is_js_ts_ext(ext) {
        return false;
    }
    stem.starts_with("test") || stem.ends_with(".test") || stem.ends_with(".spec")
}

fn init_python_test_source(file: &str) -> bool {
    assertledger_engine_runtime::pytest_verify::is_python_test_filename(Path::new(file))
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

fn is_v5_jsx_test_source(file: &str) -> bool {
    let Some(stem_path) = file.strip_suffix(".jsx") else {
        return false;
    };
    stem_path.ends_with(".test") || stem_path.ends_with(".spec")
}

fn is_v5_py_test_source(file: &str) -> bool {
    init_python_test_source(file)
}

fn init_jest_test_source(file: &str) -> bool {
    if init_bun_test_source(file) {
        return true;
    }
    let base = file.rsplit('/').next().unwrap_or(file);
    let Some((stem, ext)) = base.rsplit_once('.') else {
        return false;
    };
    stem == "test" && is_js_ts_ext(ext)
}

fn init_evidence_kind_for_tier(
    file: &str,
    allow_v4_ecosystems: bool,
    allow_v5_test_sources: bool,
) -> Option<&'static str> {
    if matches!(file, "package.json" | "pyproject.toml" | "requirements.txt")
        || (allow_v4_ecosystems && file == "Cargo.toml")
    {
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
            | "uv.lock"
            | "poetry.lock"
            | "Pipfile.lock"
    ) || (allow_v4_ecosystems && file == "Cargo.lock")
    {
        return Some("LOCKFILE");
    }
    if init_ci_provider(file).is_some() {
        return Some("CI_CONFIG");
    }
    if is_js_ts_test_source(file)
        || (allow_v5_test_sources && (is_v5_jsx_test_source(file) || is_v5_py_test_source(file)))
    {
        return Some("TEST_SOURCE");
    }
    None
}

fn is_unsafe_command_token(token: &str, check_shell_chars: bool) -> bool {
    let bytes = token.as_bytes();
    let starts_drive = matches!(bytes, [first, b':', ..] if first.is_ascii_alphabetic());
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

pub fn safe_init_command(value: &Value) -> Option<(String, Vec<String>)> {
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

pub fn parse_init_script(script: &str) -> Option<(String, Vec<String>)> {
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

pub fn init_json_bytes(value: &Value) -> Result<String, String> {
    Ok(format!("{}\n", canonicalize(value)?))
}

fn compare_portable_paths(left: &str, right: &str) -> std::cmp::Ordering {
    let lk = portable_path_key(left).unwrap_or_else(|_| left.to_string());
    let rk = portable_path_key(right).unwrap_or_else(|_| right.to_string());
    compare_ordinal(&lk, &rk)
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

fn preview_items_list(items: &[&str]) -> String {
    if items.len() <= 2 {
        format!(" ({})", items.join(", "))
    } else {
        let head: Vec<&str> = items.iter().take(2).copied().collect();
        format!(" ({}, ...)", head.join(", "))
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
        parts.push(format!(
            "+{} added{}",
            added.len(),
            preview_items_list(&added)
        ));
    }
    if !removed.is_empty() {
        parts.push(format!(
            "-{} removed{}",
            removed.len(),
            preview_items_list(&removed)
        ));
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
pub fn summarize_config_diff(existing_raw: &str, proposed_raw: &str) -> Vec<String> {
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

enum ManagedFileState {
    Absent,
    File(String),
    Unsafe,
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

struct ScannedInventory {
    repository_exclude: Vec<String>,
    in_scope_files: Vec<String>,
    links: Vec<String>,
    manifest_contents: HashMap<String, String>,
    test_specifiers: HashMap<String, Vec<String>>,
    evidence_digests: HashMap<String, String>,
}

fn relevant_js_test_specifiers(content: &str, file: &str) -> Vec<String> {
    let Ok(specs) = init_javascript_module_specifiers(content, file) else {
        return Vec::new();
    };
    specs
        .into_iter()
        .filter(|s| {
            s == "node:test"
                || s == "bun:test"
                || s == "vitest"
                || s.starts_with("@vitest/")
                || s == "jest"
                || s.starts_with("@jest/")
        })
        .collect()
}

fn is_js_test_file_path(file: &str) -> bool {
    matches!(
        Path::new(&file.to_ascii_lowercase())
            .extension()
            .and_then(|e| e.to_str()),
        Some("js" | "cjs" | "mjs" | "jsx" | "ts" | "cts" | "mts" | "tsx")
    )
}

fn report_unreadable_paths(
    unreadable_paths: &[assertledger_engine::scan::SkippedEntry],
    policy: UnreadablePolicy,
) -> Result<(), String> {
    if unreadable_paths.is_empty() {
        return Ok(());
    }
    match policy {
        UnreadablePolicy::SkipQuiet => Ok(()),
        UnreadablePolicy::Fail => {
            if let Some(first) = unreadable_paths.first() {
                Err(format!("{}: {}", first.path, first.reason))
            } else {
                Ok(())
            }
        }
        UnreadablePolicy::SkipWithStderrNote => {
            let preview: Vec<String> = unreadable_paths
                .iter()
                .take(3)
                .map(|u| format!("{} ({})", u.path, u.reason))
                .collect();
            let extra = unreadable_paths.len().saturating_sub(3);
            let suffix = if extra > 0 {
                format!(" (+{extra})")
            } else {
                String::new()
            };
            let _ = writeln!(
                io::stderr(),
                "Note: skipped {} unreadable path(s) during doctor scan: {}{}",
                unreadable_paths.len(),
                preview.join(", "),
                suffix
            );
            Ok(())
        }
    }
}

fn handle_unreadable_evidence(
    file: &str,
    err: io::Error,
    policy: UnreadablePolicy,
) -> Result<(), String> {
    match policy {
        UnreadablePolicy::SkipQuiet => Ok(()),
        UnreadablePolicy::SkipWithStderrNote => {
            let _ = writeln!(
                io::stderr(),
                "Note: skipped unreadable evidence file during doctor scan: {file} ({err})"
            );
            Ok(())
        }
        UnreadablePolicy::Fail => Err(format!("{file}: {err}")),
    }
}

fn read_evidence_entry(
    root: &Path,
    file: &str,
    ev_kind: Option<&str>,
    options: &StaticInitOptions,
    manifest_contents: &mut HashMap<String, String>,
    test_specifiers: &mut HashMap<String, Vec<String>>,
    evidence_digests: &mut HashMap<String, String>,
) -> Result<bool, String> {
    let full_path = root.join(file);
    let is_manifest =
        ev_kind == Some("PACKAGE_MANIFEST") || file == "package.json" || file == "pyproject.toml";
    let is_js_test = ev_kind == Some("TEST_SOURCE") && is_js_test_file_path(file);

    if !options.allow_v4_ecosystems {
        let Ok(bytes) = fs::read(&full_path) else {
            return Ok(false);
        };
        evidence_digests.insert(file.to_string(), sha256_bytes(&bytes));
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if is_js_test {
            let relevant = relevant_js_test_specifiers(&text, file);
            if !relevant.is_empty() {
                test_specifiers.insert(file.to_string(), relevant);
            }
        }
        if is_manifest {
            manifest_contents.insert(file.to_string(), text);
        }
        return Ok(true);
    }

    if is_js_test && options.max_test_source_bytes.is_none() {
        let bytes = match fs::read(&full_path) {
            Ok(b) => b,
            Err(e) => {
                handle_unreadable_evidence(file, e, options.unreadable_policy)?;
                return Ok(false);
            }
        };
        evidence_digests.insert(file.to_string(), sha256_bytes(&bytes));
        let text = String::from_utf8_lossy(&bytes);
        let relevant = relevant_js_test_specifiers(&text, file);
        if !relevant.is_empty() {
            test_specifiers.insert(file.to_string(), relevant);
        }
        return Ok(true);
    }

    let digest = match sha256_file_streaming(&full_path) {
        Ok(d) => d,
        Err(e) => {
            handle_unreadable_evidence(file, e, options.unreadable_policy)?;
            return Ok(false);
        }
    };
    evidence_digests.insert(file.to_string(), digest);

    if is_manifest {
        let text = match read_bounded_utf8(&full_path, MAX_INIT_MANIFEST_BYTES) {
            Ok(t) => t,
            Err(_) if options.unreadable_policy != UnreadablePolicy::Fail => return Ok(false),
            Err(e) => return Err(format!("{file}: {e}")),
        };
        manifest_contents.insert(file.to_string(), text);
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
            Err(_) if options.unreadable_policy != UnreadablePolicy::Fail => return Ok(false),
            Err(e) => return Err(format!("{file}: {e}")),
        };
        let relevant = relevant_js_test_specifiers(&text, file);
        if !relevant.is_empty() {
            test_specifiers.insert(file.to_string(), relevant);
        }
    }
    Ok(true)
}

fn scan_repository_inventory(
    root: &Path,
    options: &StaticInitOptions,
    candidate_roots: &[&str],
) -> Result<Result<ScannedInventory, Value>, String> {
    let declared_excludes = match &options.exclude {
        Some(ex) => ex.clone(),
        None => configured_repository_excludes(root),
    };
    if let Some(ex) = &options.exclude
        && ex
            .iter()
            .any(|entry| !is_repository_exclude_name(entry.clone()).unwrap_or(false))
    {
        return Ok(Err(init_terminal_result(
            "CONFLICT",
            init_empty_detections(&["INVALID_REPOSITORY_EXCLUDE"]),
            &["INVALID_REPOSITORY_EXCLUDE".to_string()],
            options.allow_v4_ecosystems,
        )));
    }

    let mut repo_exclude_set: BTreeSet<String> =
        DEFAULT_EXCLUDES.iter().map(|s| (*s).to_string()).collect();
    for entry in &declared_excludes {
        repo_exclude_set.insert(entry.clone());
    }
    let mut repository_exclude: Vec<String> = repo_exclude_set.into_iter().collect();
    repository_exclude.sort_by(|a, b| compare_ordinal(a, b));
    if repository_exclude.len() > 1_000 {
        return Ok(Err(init_terminal_result(
            "CONFLICT",
            init_empty_detections(&["INVALID_REPOSITORY_EXCLUDE"]),
            &["INVALID_REPOSITORY_EXCLUDE".to_string()],
            options.allow_v4_ecosystems,
        )));
    }

    let mut inv_exclude_list: Vec<String> = INIT_MANAGED_FILES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    inv_exclude_list.extend(repository_exclude.iter().cloned());
    let inv_excludes = effective_excludes(&inv_exclude_list)?;
    let resilient = walk_files_resilient(root, &inv_excludes)?;
    report_unreadable_paths(&resilient.unreadable_paths, options.unreadable_policy)?;
    let inventory = RepositoryInventory {
        files: resilient.files,
        directories: Vec::new(),
        links: resilient.links,
        total_bytes: 0,
    };

    let mut in_scope_files: Vec<String> = inventory
        .files
        .iter()
        .filter(|file| {
            let file_key = portable_path_key(file).unwrap_or_else(|_| file.to_lowercase());
            !candidate_roots.iter().any(|cr| {
                let root_key = portable_path_key(cr).unwrap_or_else(|_| cr.to_lowercase());
                file_key == root_key || file_key.starts_with(&format!("{root_key}/"))
            })
        })
        .cloned()
        .collect();

    let mut manifest_contents = HashMap::new();
    let mut test_specifiers = HashMap::new();
    let mut evidence_digests = HashMap::new();
    let mut unreadable_evidence = BTreeSet::new();

    for file in &in_scope_files {
        let ev_kind = init_evidence_kind_for_tier(
            file,
            options.allow_v4_ecosystems,
            options.allow_v4_ecosystems,
        );
        if ev_kind.is_some() || file == "package.json" || file == "pyproject.toml" {
            let ok = read_evidence_entry(
                root,
                file,
                ev_kind,
                options,
                &mut manifest_contents,
                &mut test_specifiers,
                &mut evidence_digests,
            )?;
            if !ok {
                unreadable_evidence.insert(file.clone());
            }
        }
    }
    if !unreadable_evidence.is_empty() {
        in_scope_files.retain(|f| !unreadable_evidence.contains(f));
    }

    Ok(Ok(ScannedInventory {
        repository_exclude,
        in_scope_files,
        links: inventory.links,
        manifest_contents,
        test_specifiers,
        evidence_digests,
    }))
}

fn detect_package_manager(
    scanned: &ScannedInventory,
    package_doc: Option<&Map<String, Value>>,
    options: &StaticInitOptions,
) -> Result<String, Value> {
    let mut manager_facts: BTreeSet<String> = BTreeSet::new();
    if let Some(pm_val) = package_doc.and_then(|d| d.get("packageManager")) {
        let Some(pm_str) = pm_val.as_str() else {
            return Err(init_terminal_result(
                "CONFLICT",
                init_empty_detections(&["PACKAGE_MANAGER_INVALID"]),
                &["PACKAGE_MANAGER_INVALID".to_string()],
                options.allow_v4_ecosystems,
            ));
        };
        let id = pm_str.split('@').next().unwrap_or("");
        if !is_init_package_manager(id, options.allow_v4_ecosystems) {
            return Err(init_terminal_result(
                "CONFLICT",
                init_empty_detections(&["PACKAGE_MANAGER_INVALID"]),
                &["PACKAGE_MANAGER_INVALID".to_string()],
                options.allow_v4_ecosystems,
            ));
        }
        manager_facts.insert(id.to_string());
    }

    let lockfile_table: &[(&str, &[&str], bool)] = &[
        ("pnpm", &["pnpm-lock.yaml"], false),
        ("npm", &["package-lock.json", "npm-shrinkwrap.json"], false),
        ("yarn", &["yarn.lock"], false),
        ("bun", &["bun.lock", "bun.lockb"], false),
        ("cargo", &["Cargo.lock", "Cargo.toml"], true),
        ("uv", &["uv.lock"], false),
        ("poetry", &["poetry.lock"], false),
        ("pip", &["Pipfile.lock", "requirements.txt"], false),
    ];
    for &(manager, files, v4_only) in lockfile_table {
        if v4_only && !options.allow_v4_ecosystems {
            continue;
        }
        if files
            .iter()
            .any(|lf| scanned.in_scope_files.iter().any(|f| f == lf))
        {
            manager_facts.insert(manager.to_string());
        }
    }
    if let Some(pyproject) = scanned.manifest_contents.get("pyproject.toml") {
        if pyproject.contains("[tool.uv]") {
            manager_facts.insert("uv".to_string());
        }
        if pyproject.contains("[tool.poetry]") {
            manager_facts.insert("poetry".to_string());
        }
    }

    if let Some(override_pm) = &options.package_manager
        && !is_init_package_manager(override_pm, options.allow_v4_ecosystems)
    {
        return Err(init_terminal_result(
            "CONFLICT",
            init_empty_detections(&["PACKAGE_MANAGER_OVERRIDE_INVALID"]),
            &["PACKAGE_MANAGER_OVERRIDE_INVALID".to_string()],
            options.allow_v4_ecosystems,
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
        return Err(init_terminal_result(
            "CONFLICT",
            init_empty_detections(&["PACKAGE_MANAGER_AMBIGUOUS"]),
            &["PACKAGE_MANAGER_AMBIGUOUS".to_string()],
            options.allow_v4_ecosystems,
        ));
    }

    options
        .package_manager
        .clone()
        .or_else(|| manager_facts.iter().next().cloned())
        .ok_or_else(|| {
            init_terminal_result(
                "CONFLICT",
                init_empty_detections(&["PACKAGE_MANAGER_UNDETECTED"]),
                &["PACKAGE_MANAGER_UNDETECTED".to_string()],
                options.allow_v4_ecosystems,
            )
        })
}

fn collect_file_framework_facts(
    scanned: &ScannedInventory,
    allow_v4_ecosystems: bool,
    record_fw: &mut impl FnMut(&str, &str),
) {
    for file in &scanned.in_scope_files {
        let base = file.rsplit('/').next().unwrap_or(file);
        let base_lower = base.to_ascii_lowercase();
        if base.starts_with("jest.config.") {
            record_fw("jest", file);
            continue;
        }
        if base.starts_with("vitest.config.") {
            record_fw("vitest", file);
            continue;
        }
        if matches!(base_lower.as_str(), "pytest.ini" | "conftest.py") {
            record_fw("pytest", file);
            continue;
        }
        if init_evidence_kind_for_tier(file, allow_v4_ecosystems, allow_v4_ecosystems)
            != Some("TEST_SOURCE")
        {
            continue;
        }
        if let Some(specs) = scanned.test_specifiers.get(file) {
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
        } else if init_python_test_source(file) {
            record_fw("pytest", file);
        }
    }
}

fn collect_framework_facts(
    scanned: &ScannedInventory,
    package_doc: Option<&Map<String, Value>>,
    test_script: Option<&str>,
    allow_v4_ecosystems: bool,
) -> (BTreeSet<String>, BTreeMap<String, BTreeSet<String>>) {
    let mut framework_facts = BTreeSet::new();
    let mut framework_evidence: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut record_fw = |fw: &str, file: &str| {
        framework_facts.insert(fw.to_string());
        framework_evidence
            .entry(fw.to_string())
            .or_default()
            .insert(file.to_string());
    };

    if let Some(doc) = package_doc {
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

    collect_file_framework_facts(scanned, allow_v4_ecosystems, &mut record_fw);

    if let Some(script) = test_script {
        for (needle, fw) in [
            ("node --test", "node:test"),
            ("vitest", "vitest"),
            ("jest", "jest"),
            ("bun test", "bun:test"),
            ("pytest", "pytest"),
        ] {
            if script.contains(needle) {
                record_fw(fw, "package.json");
            }
        }
    }
    if let Some(pyproject) = scanned.manifest_contents.get("pyproject.toml")
        && (pyproject.contains("[tool.pytest.") || pyproject.contains("[tool.pytest]"))
    {
        record_fw("pytest", "pyproject.toml");
    }
    if allow_v4_ecosystems && scanned.manifest_contents.contains_key("Cargo.toml") {
        record_fw("cargo:test", "Cargo.toml");
    }

    (framework_facts, framework_evidence)
}

fn detect_framework(
    root: &Path,
    scanned: &ScannedInventory,
    package_doc: Option<&Map<String, Value>>,
    test_script: Option<&str>,
    package_manager: &str,
    options: &StaticInitOptions,
) -> Result<(String, bool), Value> {
    let (framework_facts, framework_evidence) = collect_framework_facts(
        scanned,
        package_doc,
        test_script,
        options.allow_v4_ecosystems,
    );

    let has_bun_lock_or_config = scanned
        .in_scope_files
        .iter()
        .any(|f| matches!(f.as_str(), "bun.lock" | "bun.lockb" | "bunfig.toml"));
    let bun_authority = assertledger_engine::scan::resolve_authoritative_bun_framework(
        &framework_facts,
        package_doc,
        has_bun_lock_or_config,
    );

    let framework_override = options
        .framework
        .clone()
        .or_else(|| configured_repository_framework(root));
    if let Some(fw_ov) = &framework_override
        && !is_init_framework(fw_ov, options.allow_v4_ecosystems)
    {
        let det =
            detections_with_context(&["FRAMEWORK_OVERRIDE_INVALID"], Some(package_manager), None);
        return Err(init_terminal_result(
            "CONFLICT",
            det,
            &["FRAMEWORK_OVERRIDE_INVALID".to_string()],
            options.allow_v4_ecosystems,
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
        let det = detections_with_context(&["FRAMEWORK_AMBIGUOUS"], Some(package_manager), None);
        let mut res = init_terminal_result(
            "CONFLICT",
            det,
            &["FRAMEWORK_AMBIGUOUS".to_string()],
            options.allow_v4_ecosystems,
        );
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
        return Err(res);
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
        let det = detections_with_context(&["FRAMEWORK_UNDETECTED"], Some(package_manager), None);
        return Err(init_terminal_result(
            "CONFLICT",
            det,
            &["FRAMEWORK_UNDETECTED".to_string()],
            options.allow_v4_ecosystems,
        ));
    };
    Ok((framework, resolved_by_root_authority))
}

enum LinkCheckOutcome {
    Proceed {
        assessment: Option<RepositoryLinkAssessment>,
        reason_codes: Vec<String>,
    },
    Terminal(Box<StaticInitPlan>),
}

fn assess_links_for_init(
    root: &Path,
    scanned: &ScannedInventory,
    package_manager: &str,
    framework: &str,
    options: &StaticInitOptions,
) -> Result<LinkCheckOutcome, String> {
    if scanned.links.is_empty() {
        return Ok(LinkCheckOutcome::Proceed {
            assessment: None,
            reason_codes: Vec::new(),
        });
    }
    let iter_candidates = |pred: fn(&str) -> bool| -> Vec<String> {
        let mut out: Vec<String> = scanned
            .in_scope_files
            .iter()
            .filter(|f| pred(f))
            .cloned()
            .collect();
        if options.include_links_in_closure_roots {
            out.extend(scanned.links.iter().filter(|f| pred(f)).cloned());
        }
        out
    };
    let closure_roots: Option<Vec<String>> = match framework {
        "node:test" => Some(iter_candidates(init_node_test_source)),
        "bun:test" => Some(iter_candidates(init_bun_test_source)),
        _ => None,
    };
    let assessment = assess_repository_links(
        root,
        &scanned.in_scope_files,
        &scanned.links,
        closure_roots.as_deref(),
        false,
    )?;
    if let Some((_, ref refused_code)) = assessment.refused {
        let mut codes = vec!["UNSUPPORTED_REPOSITORY_SYMLINK".to_string()];
        if refused_code != "TEST_CLOSURE_UNSUPPORTED" {
            codes.push(refused_code.clone());
        }
        let mut det = detections_with_context(&[], Some(package_manager), Some(framework));
        if let Some(obj) = det.as_object_mut() {
            obj.insert(
                "reasonCodes".to_string(),
                Value::Array(codes.iter().cloned().map(Value::String).collect()),
            );
        }
        let res = init_terminal_result("CONFLICT", det, &codes, options.allow_v4_ecosystems);
        return Ok(LinkCheckOutcome::Terminal(Box::new(terminal_plan(
            res,
            Some(assessment),
            Vec::new(),
        ))));
    }
    let mut link_reason_codes = vec!["REPOSITORY_LINK_OUTSIDE_TEST_CLOSURE".to_string()];
    if !assessment.unbounded.is_empty() {
        link_reason_codes.push("TEST_CLOSURE_UNBOUNDED".to_string());
    }
    Ok(LinkCheckOutcome::Proceed {
        assessment: Some(assessment),
        reason_codes: link_reason_codes,
    })
}

fn resolve_test_command_json(
    package_manager: &str,
    framework: &str,
    test_script: Option<&str>,
    options: &StaticInitOptions,
) -> Result<Value, Value> {
    let mut test_command: Option<(String, Vec<String>)> = match &options.test_command {
        None => None,
        Some(raw_cmd) => match safe_init_command(raw_cmd) {
            Some(cmd) => Some(cmd),
            None => {
                let det = detections_with_context(
                    &["TEST_COMMAND_INVALID"],
                    Some(package_manager),
                    Some(framework),
                );
                return Err(init_terminal_result(
                    "CONFLICT",
                    det,
                    &["TEST_COMMAND_INVALID".to_string()],
                    options.allow_v4_ecosystems,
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
                let det = detections_with_context(
                    &["TEST_COMMAND_UNSAFE_OR_AMBIGUOUS"],
                    Some(package_manager),
                    Some(framework),
                );
                return Err(init_terminal_result(
                    "CONFLICT",
                    det,
                    &["TEST_COMMAND_UNSAFE_OR_AMBIGUOUS".to_string()],
                    options.allow_v4_ecosystems,
                ));
            }
        }
    }
    let (tc_exec, tc_args) = test_command.unwrap_or_else(|| match framework {
        "pytest" => match package_manager {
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
    Ok(json!({ "executable": tc_exec, "arguments": tc_args }))
}

struct AdapterPlan {
    adapter: Option<Value>,
    recommendation: &'static str,
    adapter_evidence_path: Option<String>,
    adapter_evidence_digest: Option<String>,
}

fn load_operator_adapter(
    root: &Path,
    adapter_path: &str,
    framework: &str,
) -> Result<(Value, String, String), &'static str> {
    let abs = node_realpath(&resolve_path_like_node(root, adapter_path))
        .map_err(|_| "ADAPTER_CONFIG_INVALID")?;
    let rel_path = abs
        .strip_prefix(root)
        .map_err(|_| "ADAPTER_CONFIG_INVALID")?;
    let rel = rel_path.to_string_lossy().replace('\\', "/");
    if rel.is_empty() || rel.starts_with("../") {
        return Err("ADAPTER_CONFIG_INVALID");
    }
    let bytes = fs::read(&abs).map_err(|_| "ADAPTER_CONFIG_INVALID")?;
    let val: Value = serde_json::from_slice(&bytes).map_err(|_| "ADAPTER_CONFIG_INVALID")?;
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
    Ok((val, rel, sha256_bytes(&bytes)))
}

fn detect_cargo_base_tests(root: &Path, in_scope_files: &[String]) -> Vec<String> {
    let mut rs_candidates: Vec<&String> = in_scope_files
        .iter()
        .filter(|f| f.ends_with(".rs"))
        .collect();
    rs_candidates.sort_by(|a, b| {
        let a_is_test = a.starts_with("tests/") || a.contains("/tests/");
        let b_is_test = b.starts_with("tests/") || b.contains("/tests/");
        b_is_test
            .cmp(&a_is_test)
            .then_with(|| compare_ordinal(a, b))
    });
    let mut base_tests = Vec::new();
    for rel in rs_candidates.into_iter().take(64) {
        if let Ok(text) = read_bounded_utf8(&root.join(rel), 262_144) {
            for name in assertledger_engine_runtime::cargo_verify::extract_rust_test_names(&text) {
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
    base_tests
}

fn resolve_adapter_plan(
    root: &Path,
    scanned: &ScannedInventory,
    package_manager: &str,
    framework: &str,
    test_command_json: &Value,
    ci_providers: &[String],
    options: &StaticInitOptions,
) -> Result<AdapterPlan, Value> {
    if let Some(adapter_path) = &options.adapter_config_path {
        return match load_operator_adapter(root, adapter_path, framework) {
            Ok((val, rel, digest)) => Ok(AdapterPlan {
                adapter: Some(val),
                recommendation: "operator-supplied",
                adapter_evidence_path: Some(rel),
                adapter_evidence_digest: Some(digest),
            }),
            Err(code) => {
                let det = json!({
                    "packageManager": package_manager,
                    "framework": framework,
                    "testCommand": test_command_json,
                    "ciProviders": ci_providers,
                    "adapterRecommendation": "unavailable",
                    "reasonCodes": [code],
                });
                Err(init_terminal_result(
                    "CONFLICT",
                    det,
                    &[code.to_string()],
                    options.allow_v4_ecosystems,
                ))
            }
        };
    }

    let (adapter, recommendation) = match framework {
        "node:test" => {
            let files: Vec<String> = scanned
                .in_scope_files
                .iter()
                .filter(|f| init_node_test_source(f))
                .cloned()
                .collect();
            if files.is_empty() {
                (None, "unavailable")
            } else {
                (
                    Some(json!({
                        "kind": "node-test",
                        "executable": "node",
                        "baseTestFiles": files,
                    })),
                    "node-test",
                )
            }
        }
        "bun:test" => {
            let files: Vec<String> = scanned
                .in_scope_files
                .iter()
                .filter(|f| {
                    init_bun_test_source(f)
                        && scanned.test_specifiers.get(*f).is_some_and(|specs| {
                            specs.iter().any(|s| {
                                matches!(s.as_str(), "bun:test" | "vitest" | "@jest/globals")
                            })
                        })
                })
                .cloned()
                .collect();
            if files.is_empty() {
                (None, "unavailable")
            } else {
                (
                    Some(json!({
                        "kind": "bun-test",
                        "executable": "bun",
                        "baseTestFiles": files,
                    })),
                    "bun-test",
                )
            }
        }
        "vitest" if options.allow_v4_ecosystems => {
            let files: Vec<String> = scanned
                .in_scope_files
                .iter()
                .filter(|f| init_bun_test_source(f))
                .cloned()
                .collect();
            if files.is_empty() {
                (None, "unavailable")
            } else {
                (
                    Some(json!({
                        "kind": "vitest",
                        "executable": "vitest",
                        "baseTestFiles": files,
                    })),
                    "vitest",
                )
            }
        }
        "jest" if options.allow_v4_ecosystems => {
            let files: Vec<String> = scanned
                .in_scope_files
                .iter()
                .filter(|f| init_jest_test_source(f))
                .cloned()
                .collect();
            if files.is_empty() {
                (None, "unavailable")
            } else {
                (
                    Some(json!({
                        "kind": "jest",
                        "executable": "jest",
                        "baseTestFiles": files,
                    })),
                    "jest",
                )
            }
        }
        "cargo:test" if options.allow_v4_ecosystems => {
            let base_tests = detect_cargo_base_tests(root, &scanned.in_scope_files);
            if base_tests.is_empty() {
                (None, "unavailable")
            } else {
                (
                    Some(json!({
                        "kind": "cargo-test",
                        "executable": "cargo",
                        "baseTests": base_tests,
                    })),
                    "cargo-test",
                )
            }
        }
        "pytest" if options.allow_v4_ecosystems => {
            let files: Vec<String> = scanned
                .in_scope_files
                .iter()
                .filter(|f| init_python_test_source(f))
                .cloned()
                .collect();
            if files.is_empty() {
                (None, "unavailable")
            } else {
                (
                    Some(json!({
                        "kind": "pytest",
                        "executable": if cfg!(windows) { "python" } else { "python3" },
                        "baseTestFiles": files,
                    })),
                    "pytest",
                )
            }
        }
        _ => (None, "unavailable"),
    };

    Ok(AdapterPlan {
        adapter,
        recommendation,
        adapter_evidence_path: None,
        adapter_evidence_digest: None,
    })
}

struct GeneratedInitArtifacts {
    schema_ver: &'static str,
    config_content: String,
    config_digest: String,
    lock_content: String,
    adapter_evidence_path: Option<String>,
    reason_codes: Vec<String>,
    detections: Value,
    planned_files: Vec<Value>,
}

struct InitArtifactInputs<'a> {
    scanned: &'a ScannedInventory,
    package_manager: &'a str,
    framework: &'a str,
    test_command_json: Value,
    adapter_val: Value,
    adapter_evidence_path: Option<String>,
    reason_codes: Vec<String>,
    detections: Value,
    candidate_roots: &'a [&'a str],
    allow_v4_ecosystems: bool,
}

fn build_init_artifacts(inputs: InitArtifactInputs<'_>) -> Result<GeneratedInitArtifacts, String> {
    let schema_ver = if inputs.allow_v4_ecosystems
        && (matches!(
            inputs.adapter_val.get("kind").and_then(Value::as_str),
            Some("jest" | "pytest")
        ) || inputs.framework == "pytest")
    {
        "5.0.0"
    } else if inputs.allow_v4_ecosystems
        && (matches!(
            inputs.adapter_val.get("kind").and_then(Value::as_str),
            Some("cargo-test" | "vitest")
        ) || inputs.package_manager == "cargo"
            || inputs.framework == "cargo:test")
    {
        "4.0.0"
    } else if inputs.adapter_val.get("kind").and_then(Value::as_str) == Some("bun-test") {
        "2.0.0"
    } else {
        "1.0.0"
    };

    let config_val = json!({
        "schemaVersion": schema_ver,
        "repository": { "root": ".", "exclude": inputs.scanned.repository_exclude },
        "packageManager": inputs.package_manager,
        "framework": inputs.framework,
        "testCommand": inputs.test_command_json,
        "adapter": inputs.adapter_val,
        "candidateRoots": inputs.candidate_roots,
    });
    let config_content = init_json_bytes(&config_val)?;
    let config_digest = sha256_canonical(&config_val)?;

    let allow_v5_test_sources = schema_ver == "5.0.0";
    let mut evidence_files: Vec<String> = inputs
        .scanned
        .in_scope_files
        .iter()
        .filter(|f| {
            init_evidence_kind_for_tier(f, inputs.allow_v4_ecosystems, allow_v5_test_sources)
                .is_some()
        })
        .cloned()
        .collect();
    if let Some(ref aep) = inputs.adapter_evidence_path
        && !evidence_files.contains(aep)
    {
        evidence_files.push(aep.clone());
    }
    evidence_files.sort_by(|a, b| compare_portable_paths(a, b));

    let mut evidence = Vec::with_capacity(evidence_files.len());
    for file in &evidence_files {
        let digest = inputs
            .scanned
            .evidence_digests
            .get(file)
            .ok_or_else(|| "INIT_EVIDENCE_SNAPSHOT_INCONSISTENT".to_string())?;
        let kind = if inputs.adapter_evidence_path.as_deref() == Some(file.as_str()) {
            "ADAPTER_CONFIG"
        } else {
            init_evidence_kind_for_tier(file, inputs.allow_v4_ecosystems, allow_v5_test_sources)
                .unwrap_or("ADAPTER_CONFIG")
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
        "detections": inputs.detections,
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

    Ok(GeneratedInitArtifacts {
        schema_ver,
        config_content,
        config_digest,
        lock_content,
        adapter_evidence_path: inputs.adapter_evidence_path,
        reason_codes: inputs.reason_codes,
        detections: inputs.detections,
        planned_files,
    })
}

fn conflict_with_reason(mut detections: Value, code: &str, allow_v4_ecosystems: bool) -> Value {
    if let Some(obj) = detections.as_object_mut() {
        obj.insert("reasonCodes".to_string(), json!([code]));
    }
    init_terminal_result(
        "CONFLICT",
        detections,
        &[code.to_string()],
        allow_v4_ecosystems,
    )
}

fn check_existing_managed_conflicts(
    existing_config: Option<&str>,
    existing_lock: Option<&str>,
    artifacts: &GeneratedInitArtifacts,
    options: &StaticInitOptions,
    config_diff: &mut Vec<String>,
) -> Option<&'static str> {
    if let Some(existing_cfg) = existing_config
        && existing_cfg != artifacts.config_content
    {
        if options.collect_config_diff {
            config_diff.extend(summarize_config_diff(
                existing_cfg,
                &artifacts.config_content,
            ));
        }
        if !options.update {
            return Some("CONFIG_CONFLICT");
        }
    }

    if let Some(lock_raw) = existing_lock {
        let existing_cfg_digest = serde_json::from_str::<Value>(lock_raw).ok().and_then(|v| {
            v.get("configDigest")
                .and_then(Value::as_str)
                .map(String::from)
        });
        let lock_conflict = match existing_cfg_digest {
            None => Some((
                "LOCK_INVALID",
                format!("{INIT_LOCK_FILE}: invalid JSON -> regenerate lockfile"),
            )),
            Some(d) if d != artifacts.config_digest => Some((
                "LOCK_CONFIG_MISMATCH",
                format!("{INIT_LOCK_FILE}: configDigest mismatch -> regenerate lockfile"),
            )),
            Some(_) => None,
        };
        if let Some((code, diff_msg)) = lock_conflict {
            if options.collect_config_diff && config_diff.is_empty() {
                config_diff.push(diff_msg);
            }
            if !options.update {
                return Some(code);
            }
        }
    }
    None
}

fn evaluate_managed_files_plan(
    root: &Path,
    artifacts: GeneratedInitArtifacts,
    link_assessment: Option<RepositoryLinkAssessment>,
    options: &StaticInitOptions,
) -> Result<StaticInitPlan, String> {
    let config_state = read_managed_file(root, INIT_CONFIG_FILE)?;
    let lock_state = read_managed_file(root, INIT_LOCK_FILE)?;
    if matches!(config_state, ManagedFileState::Unsafe)
        || matches!(lock_state, ManagedFileState::Unsafe)
    {
        let res = conflict_with_reason(
            artifacts.detections,
            "INIT_MANAGED_PATH_UNSAFE",
            options.allow_v4_ecosystems,
        );
        return Ok(terminal_plan(res, link_assessment, Vec::new()));
    }

    let existing_config = match config_state {
        ManagedFileState::File(s) => Some(s),
        _ => None,
    };
    let existing_lock = match lock_state {
        ManagedFileState::File(s) => Some(s),
        _ => None,
    };

    let mut config_diff = Vec::new();
    if let Some(code) = check_existing_managed_conflicts(
        existing_config.as_deref(),
        existing_lock.as_deref(),
        &artifacts,
        options,
        &mut config_diff,
    ) {
        let res = conflict_with_reason(artifacts.detections, code, options.allow_v4_ecosystems);
        return Ok(terminal_plan(res, link_assessment, config_diff));
    }

    if existing_config.as_deref() == Some(artifacts.config_content.as_str())
        && existing_lock.as_deref() == Some(artifacts.lock_content.as_str())
    {
        let result = json!({
            "schemaVersion": artifacts.schema_ver,
            "status": "UNCHANGED",
            "reasonCodes": artifacts.reason_codes,
            "detections": artifacts.detections,
            "actions": [],
            "files": artifacts.planned_files,
            "requiredOperatorInputs": ["worlds", "candidates"],
            "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
        });
        return Ok(terminal_plan(result, link_assessment, config_diff));
    }

    let mut actions = Vec::new();
    if existing_config.as_deref() != Some(artifacts.config_content.as_str()) {
        actions.push(json!({ "kind": "CREATE", "path": INIT_CONFIG_FILE }));
    }
    if existing_lock.is_none() {
        actions.push(json!({ "kind": "CREATE", "path": INIT_LOCK_FILE }));
    } else if existing_lock.as_deref() != Some(artifacts.lock_content.as_str()) {
        actions.push(json!({ "kind": "REGENERATE", "path": INIT_LOCK_FILE }));
    }

    let result = json!({
        "schemaVersion": artifacts.schema_ver,
        "status": "WOULD_CREATE",
        "reasonCodes": artifacts.reason_codes,
        "detections": artifacts.detections,
        "actions": actions,
        "files": artifacts.planned_files,
        "requiredOperatorInputs": ["worlds", "candidates"],
        "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
    });

    Ok(StaticInitPlan {
        result,
        link_assessment,
        config_diff,
        pending_writes: Some(PlannedInitFiles {
            root: root.to_path_buf(),
            schema_version: artifacts.schema_ver,
            config_content: artifacts.config_content,
            config_digest: artifacts.config_digest,
            lock_content: artifacts.lock_content,
            existing_config,
            existing_lock,
            adapter_evidence_path: artifacts.adapter_evidence_path,
            reason_codes: artifacts.reason_codes,
            detections: artifacts.detections,
            actions,
            planned_files: artifacts.planned_files,
        }),
    })
}

fn parse_package_manifest(
    scanned: &ScannedInventory,
    allow_v4_ecosystems: bool,
) -> Result<Option<Map<String, Value>>, Value> {
    match scanned.manifest_contents.get("package.json") {
        None => Ok(None),
        Some(raw) => match serde_json::from_str::<Value>(raw) {
            Ok(Value::Object(obj)) => Ok(Some(obj)),
            _ => Err(init_terminal_result(
                "CONFLICT",
                init_empty_detections(&["PACKAGE_MANIFEST_INVALID"]),
                &["PACKAGE_MANIFEST_INVALID".to_string()],
                allow_v4_ecosystems,
            )),
        },
    }
}

fn build_init_reason_codes(
    framework: &str,
    resolved_by_root_authority: bool,
    adapter_missing: bool,
    link_reason_codes: Vec<String>,
    allow_v4_ecosystems: bool,
) -> Vec<String> {
    let mut reason_codes = Vec::new();
    if resolved_by_root_authority {
        reason_codes
            .push(assertledger_engine::scan::FRAMEWORK_RESOLVED_BY_ROOT_AUTHORITY.to_string());
    }
    if adapter_missing {
        let is_built_in = matches!(framework, "node:test" | "bun:test")
            || (allow_v4_ecosystems
                && matches!(framework, "vitest" | "jest" | "cargo:test" | "pytest"));
        let code = if is_built_in {
            "BASE_TEST_FILES_UNAVAILABLE"
        } else {
            "OFFICIAL_ADAPTER_UNAVAILABLE"
        };
        reason_codes.push(code.to_string());
    }
    reason_codes.extend(link_reason_codes);
    reason_codes.sort_by(|a, b| compare_ordinal(a, b));
    reason_codes.dedup();
    reason_codes
}

fn resolve_init_root(requested_root: &str, allow_v4_ecosystems: bool) -> Result<PathBuf, Value> {
    match node_realpath(Path::new(requested_root)) {
        Ok(p) if fs::metadata(&p).map(|m| m.is_dir()).unwrap_or(false) => Ok(p),
        _ => Err(init_terminal_result(
            "CONFLICT",
            init_empty_detections(&["REPOSITORY_ROOT_INVALID"]),
            &["REPOSITORY_ROOT_INVALID".to_string()],
            allow_v4_ecosystems,
        )),
    }
}

/// Pure read-only static repository initialization planner shared by MCP `doctor` and CLI
/// `doctor`/`init`. NEVER writes files to disk or executes repository code.
pub fn plan_repository_init(
    requested_root: &str,
    options: &StaticInitOptions,
) -> Result<StaticInitPlan, String> {
    let root = match resolve_init_root(requested_root, options.allow_v4_ecosystems) {
        Ok(p) => p,
        Err(res) => return Ok(terminal_plan(res, None, Vec::new())),
    };

    let candidate_roots = ["tests/candidates"];
    let mut scanned = match scan_repository_inventory(&root, options, &candidate_roots)? {
        Ok(s) => s,
        Err(res) => return Ok(terminal_plan(res, None, Vec::new())),
    };

    let package_doc = match parse_package_manifest(&scanned, options.allow_v4_ecosystems) {
        Ok(doc) => doc,
        Err(res) => return Ok(terminal_plan(res, None, Vec::new())),
    };

    let package_manager = match detect_package_manager(&scanned, package_doc.as_ref(), options) {
        Ok(pm) => pm,
        Err(res) => return Ok(terminal_plan(res, None, Vec::new())),
    };

    let test_script = package_doc
        .as_ref()
        .and_then(|d| d.get("scripts"))
        .and_then(Value::as_object)
        .and_then(|s| s.get("test"))
        .and_then(Value::as_str);

    let (framework, resolved_by_root_authority) = match detect_framework(
        &root,
        &scanned,
        package_doc.as_ref(),
        test_script,
        &package_manager,
        options,
    ) {
        Ok(pair) => pair,
        Err(res) => return Ok(terminal_plan(res, None, Vec::new())),
    };

    let (link_assessment, link_reason_codes) =
        match assess_links_for_init(&root, &scanned, &package_manager, &framework, options)? {
            LinkCheckOutcome::Proceed {
                assessment,
                reason_codes,
            } => (assessment, reason_codes),
            LinkCheckOutcome::Terminal(plan) => return Ok(*plan),
        };

    let test_command_json =
        match resolve_test_command_json(&package_manager, &framework, test_script, options) {
            Ok(val) => val,
            Err(res) => return Ok(terminal_plan(res, link_assessment, Vec::new())),
        };

    let mut ci_providers: Vec<String> = scanned
        .in_scope_files
        .iter()
        .filter_map(|f| init_ci_provider(f).map(String::from))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    ci_providers.sort_by(|a, b| compare_ordinal(a, b));

    let adapter_plan = match resolve_adapter_plan(
        &root,
        &scanned,
        &package_manager,
        &framework,
        &test_command_json,
        &ci_providers,
        options,
    ) {
        Ok(plan) => plan,
        Err(res) => return Ok(terminal_plan(res, link_assessment, Vec::new())),
    };
    if let (Some(rel), Some(digest)) = (
        adapter_plan.adapter_evidence_path.as_ref(),
        adapter_plan.adapter_evidence_digest.as_ref(),
    ) {
        scanned.evidence_digests.insert(rel.clone(), digest.clone());
    }

    let reason_codes = build_init_reason_codes(
        &framework,
        resolved_by_root_authority,
        adapter_plan.adapter.is_none(),
        link_reason_codes,
        options.allow_v4_ecosystems,
    );
    let detections = json!({
        "packageManager": package_manager,
        "framework": framework,
        "testCommand": test_command_json,
        "ciProviders": ci_providers,
        "adapterRecommendation": adapter_plan.recommendation,
        "reasonCodes": reason_codes,
    });

    let Some(adapter_val) = adapter_plan.adapter else {
        let res = init_terminal_result(
            "BLOCKED",
            detections,
            &reason_codes,
            options.allow_v4_ecosystems,
        );
        return Ok(terminal_plan(res, link_assessment, Vec::new()));
    };

    let artifacts = build_init_artifacts(InitArtifactInputs {
        scanned: &scanned,
        package_manager: &package_manager,
        framework: &framework,
        test_command_json,
        adapter_val,
        adapter_evidence_path: adapter_plan.adapter_evidence_path,
        reason_codes,
        detections,
        candidate_roots: &candidate_roots,
        allow_v4_ecosystems: options.allow_v4_ecosystems,
    })?;

    evaluate_managed_files_plan(&root, artifacts, link_assessment, options)
}

/// Static dry-run repository doctor matching `AssertLedger.doctor(root, options)`
/// (`src/mcp/index.ts:254-264`). Never writes files or executes repository code.
pub fn static_doctor_repository(
    requested_root: &str,
    options: &StaticDoctorOptions,
) -> Result<Value, String> {
    let plan = plan_repository_init(
        requested_root,
        &StaticInitOptions {
            exclude: options.exclude.clone(),
            framework: options.framework.clone(),
            include_links_in_closure_roots: true,
            unreadable_policy: UnreadablePolicy::SkipQuiet,
            ..StaticInitOptions::default()
        },
    )?;
    Ok(plan.result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_repo(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-mcp-static-doctor-{label}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir temp repo");
        dir
    }

    #[test]
    fn static_doctor_resolves_bun_monorepo_authority_and_preserves_conflicts() {
        let repo = temp_repo("acme-bun-monorepo");
        fs::create_dir_all(repo.join("packages/core/src")).unwrap();
        fs::create_dir_all(repo.join("packages/web/src")).unwrap();
        fs::create_dir_all(repo.join("scripts")).unwrap();
        fs::write(
            repo.join("package.json"),
            serde_json::to_string_pretty(&json!({
                "name": "acme-monorepo",
                "packageManager": "bun@1.4.4",
                "engines": { "bun": "1.4.4" },
                "devDependencies": { "vitest": "^3.0.0" },
                "scripts": { "test": "bun test" }
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(repo.join("bun.lock"), "").unwrap();
        fs::write(
            repo.join("packages/core/src/core.test.ts"),
            "import { test, expect } from 'bun:test';\ntest('core', () => expect(1).toBe(1));\n",
        )
        .unwrap();
        fs::write(
            repo.join("packages/web/src/web.test.ts"),
            "import { test, expect } from 'vitest';\ntest('web', () => expect(1).toBe(1));\n",
        )
        .unwrap();
        fs::write(
            repo.join("scripts/check.test.mjs"),
            "import test from 'node:test';\ntest('check', () => {});\n",
        )
        .unwrap();

        let res =
            static_doctor_repository(&repo.to_string_lossy(), &StaticDoctorOptions::default())
                .expect("mcp static doctor ok");
        assert_eq!(res["status"], "WOULD_CREATE", "res={res}");
        assert_eq!(res["detections"]["framework"], "bun:test");
        assert_eq!(res["detections"]["adapterRecommendation"], "bun-test");
        assert_eq!(
            res["reasonCodes"],
            json!(["FRAMEWORK_RESOLVED_BY_ROOT_AUTHORITY"])
        );
        assert!(
            assertledger_contracts::parsers::repository::parse_versioned_repository_init_result(
                &res
            )
            .is_ok(),
            "MCP static doctor result must stay strictly schema-valid: {res}"
        );

        fs::write(
            repo.join("package.json"),
            serde_json::to_string_pretty(&json!({
                "name": "acme-monorepo",
                "packageManager": "bun@1.4.4",
                "devDependencies": { "vitest": "^3.0.0" },
                "scripts": { "test": "vitest run" }
            }))
            .unwrap(),
        )
        .unwrap();
        let conflict =
            static_doctor_repository(&repo.to_string_lossy(), &StaticDoctorOptions::default())
                .expect("mcp conflict");
        assert_eq!(conflict["status"], "CONFLICT");
        assert_eq!(conflict["reasonCodes"], json!(["FRAMEWORK_AMBIGUOUS"]));

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn plan_repository_init_emits_v5_pytest_config_and_preserves_mixed_language_conflict() {
        let py_repo = temp_repo("python-uv-pytest");
        fs::create_dir_all(py_repo.join("src")).unwrap();
        fs::create_dir_all(py_repo.join("tests")).unwrap();
        fs::write(
            py_repo.join("pyproject.toml"),
            "[project]\nname = \"pydemo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
        )
        .unwrap();
        fs::write(py_repo.join("uv.lock"), "version = 1\n").unwrap();
        fs::write(
            py_repo.join("src/calc.py"),
            "def clamp(x: int) -> int:\n    return max(0, x)\n",
        )
        .unwrap();
        fs::write(
            py_repo.join("src/testimonial.py"),
            "def quote() -> str:\n    return 'not a test'\n",
        )
        .unwrap();
        fs::write(
            py_repo.join("test.py"),
            "from src.calc import clamp\ndef test_root():\n    assert clamp(0) == 0\n",
        )
        .unwrap();
        fs::write(
            py_repo.join("testCalculator.py"),
            "from src.calc import clamp\ndef test_camel():\n    assert clamp(1) == 1\n",
        )
        .unwrap();
        fs::write(
            py_repo.join("tests/test_calc.py"),
            "from src.calc import clamp\ndef test_clamp():\n    assert clamp(-5) == 0\n",
        )
        .unwrap();
        fs::write(
            py_repo.join("tests/calc_test.py"),
            "from src.calc import clamp\ndef test_clamp_positive():\n    assert clamp(5) == 5\n",
        )
        .unwrap();
        fs::write(
            py_repo.join("tests/helpers.py"),
            "def make_sample() -> int:\n    return 5\n",
        )
        .unwrap();

        let plan = plan_repository_init(
            &py_repo.to_string_lossy(),
            &StaticInitOptions {
                allow_v4_ecosystems: true,
                ..StaticInitOptions::default()
            },
        )
        .expect("plan pytest repo");
        assert_eq!(plan.result["schemaVersion"], "5.0.0", "res={}", plan.result);
        assert_eq!(plan.result["status"], "WOULD_CREATE");
        assert_eq!(plan.result["detections"]["packageManager"], "uv");
        assert_eq!(plan.result["detections"]["framework"], "pytest");
        assert_eq!(plan.result["detections"]["adapterRecommendation"], "pytest");
        assert!(
            assertledger_contracts::parsers::repository::parse_versioned_repository_init_result(
                &plan.result
            )
            .is_ok(),
            "v5 pytest init result must pass strict contracts schema: {}",
            plan.result
        );
        let pending = plan.pending_writes.expect("pending init writes");
        let cfg_val: Value = serde_json::from_str(&pending.config_content).unwrap();
        assert!(
            assertledger_contracts::parsers::repository::parse_repository_init_config_v5(&cfg_val)
                .is_ok(),
            "v5 pytest init config must pass strict contracts schema: {cfg_val}"
        );
        let lock_val: Value = serde_json::from_str(&pending.lock_content).unwrap();
        assert!(
            assertledger_contracts::parsers::repository::parse_repository_init_lock_v5(&lock_val)
                .is_ok(),
            "v5 pytest init lock must pass strict contracts schema: {lock_val}"
        );
        assert_eq!(cfg_val["adapter"]["kind"], "pytest");
        assert_eq!(
            cfg_val["adapter"]["executable"],
            if cfg!(windows) { "python" } else { "python3" }
        );
        assert_eq!(
            cfg_val["adapter"]["baseTestFiles"],
            json!([
                "test.py",
                "testCalculator.py",
                "tests/calc_test.py",
                "tests/test_calc.py"
            ])
        );

        // Mixed-language repo (bun:test + pytest) MUST stay fail-closed CONFLICT.
        let mixed = temp_repo("mixed-bun-pytest");
        fs::create_dir_all(mixed.join("tests")).unwrap();
        fs::write(
            mixed.join("package.json"),
            r#"{"name":"mixed","packageManager":"bun@1.4.4","scripts":{"test":"bun test"}}"#,
        )
        .unwrap();
        fs::write(mixed.join("bun.lock"), "").unwrap();
        fs::write(
            mixed.join("tests/app.test.ts"),
            "import { test, expect } from 'bun:test';\ntest('ok', () => expect(1).toBe(1));\n",
        )
        .unwrap();
        fs::write(
            mixed.join("tests/test_py.py"),
            "import pytest\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        let mixed_plan = plan_repository_init(
            &mixed.to_string_lossy(),
            &StaticInitOptions {
                allow_v4_ecosystems: true,
                ..StaticInitOptions::default()
            },
        )
        .expect("plan mixed repo");
        assert_eq!(mixed_plan.result["status"], "CONFLICT");
        assert_eq!(
            mixed_plan.result["reasonCodes"],
            json!(["FRAMEWORK_AMBIGUOUS"])
        );

        let _ = fs::remove_dir_all(&py_repo);
        let _ = fs::remove_dir_all(&mixed);
    }
}
