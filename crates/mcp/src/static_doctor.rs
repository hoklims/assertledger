//! Read-only static repository doctor and configured-exclude analysis helpers for MCP
//! (`src/mcp/index.ts:219-266`).
//!
//! Safety invariants (AGENTS.md / ADR-006):
//! - NEVER writes files to disk (always dry-run).
//! - NEVER executes repository code or target tests.
//! - Delegates link assessment, JS/TS module scanning, canonicalization, and exclude validation
//!   to `assertledger-engine`, `assertledger-contracts`, and `assertledger-diagnostics`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::Path;

use assertledger_contracts::port::is_repository_exclude_name;
use assertledger_diagnostics::render_repository_link_refusal;
use assertledger_engine::common::{
    canonicalize, compare_ordinal, node_realpath, portable_path_key, sha256_bytes,
    sha256_canonical, sha256_str,
};
use assertledger_engine::engine::{
    RepositoryInventory, analyze_repository, assess_repository_links, effective_excludes,
    walk_files,
};
use assertledger_engine::scan::walk_files_resilient;
use assertledger_engine::test_closure::init_javascript_module_specifiers;
use serde_json::{Map, Value, json};

const DEFAULT_EXCLUDES: &[&str] = &[".git", ".testforge", "node_modules"];
const INIT_CONFIG_FILE: &str = "assertledger.config.json";
const INIT_LOCK_FILE: &str = "assertledger.lock.json";
const INIT_MANAGED_FILES: &[&str] = &[INIT_CONFIG_FILE, INIT_LOCK_FILE];
const INIT_PACKAGE_MANAGERS: &[&str] = &["pnpm", "npm", "yarn", "bun", "uv", "poetry", "pip"];
const INIT_FRAMEWORKS: &[&str] = &["node:test", "vitest", "jest", "bun:test", "pytest"];

#[derive(Debug, Clone, Default)]
pub struct StaticDoctorOptions {
    pub exclude: Option<Vec<String>>,
    pub framework: Option<String>,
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
    let bun_built_in = detections
        .get("adapterRecommendation")
        .and_then(Value::as_str)
        == Some("bun-test");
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
        "schemaVersion": if bun_built_in { "2.0.0" } else { "1.0.0" },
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
    if matches!(file, "package.json" | "pyproject.toml" | "requirements.txt") {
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
    let args: Vec<String> = parts.map(String::from).collect();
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

fn init_json_bytes(value: &Value) -> Result<String, String> {
    Ok(format!("{}\n", canonicalize(value)?))
}

fn compare_portable_paths(left: &str, right: &str) -> std::cmp::Ordering {
    let lk = portable_path_key(left).unwrap_or_else(|_| left.to_string());
    let rk = portable_path_key(right).unwrap_or_else(|_| right.to_string());
    compare_ordinal(&lk, &rk)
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

/// Static dry-run repository doctor matching `AssertLedger.doctor(root, options)`
/// (`src/mcp/index.ts:254-264`). Never writes files or executes repository code.
pub fn static_doctor_repository(
    requested_root: &str,
    options: &StaticDoctorOptions,
) -> Result<Value, String> {
    let root = match node_realpath(Path::new(requested_root)) {
        Ok(p) if fs::metadata(&p).map(|m| m.is_dir()).unwrap_or(false) => p,
        _ => {
            return Ok(init_terminal_result(
                "CONFLICT",
                init_empty_detections(&["REPOSITORY_ROOT_INVALID"]),
                &["REPOSITORY_ROOT_INVALID".to_string()],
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
        return Ok(init_terminal_result(
            "CONFLICT",
            init_empty_detections(&["INVALID_REPOSITORY_EXCLUDE"]),
            &["INVALID_REPOSITORY_EXCLUDE".to_string()],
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
        return Ok(init_terminal_result(
            "CONFLICT",
            init_empty_detections(&["INVALID_REPOSITORY_EXCLUDE"]),
            &["INVALID_REPOSITORY_EXCLUDE".to_string()],
        ));
    }

    let mut inv_exclude_list: Vec<String> = INIT_MANAGED_FILES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    inv_exclude_list.extend(repository_exclude.iter().cloned());
    let inv_excludes = effective_excludes(&inv_exclude_list)?;
    let resilient = walk_files_resilient(&root, &inv_excludes)?;
    let inventory = RepositoryInventory {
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

    let mut contents: HashMap<String, String> = HashMap::new();
    let mut evidence_bytes: HashMap<String, Vec<u8>> = HashMap::new();
    let mut unreadable_evidence: BTreeSet<String> = BTreeSet::new();
    for file in &in_scope_files {
        if init_evidence_kind(file).is_some() || file == "package.json" || file == "pyproject.toml"
        {
            let Ok(bytes) = fs::read(root.join(file)) else {
                unreadable_evidence.insert(file.clone());
                continue;
            };
            let text = String::from_utf8_lossy(&bytes).into_owned();
            evidence_bytes.insert(file.clone(), bytes);
            contents.insert(file.clone(), text);
        }
    }
    if !unreadable_evidence.is_empty() {
        in_scope_files.retain(|f| !unreadable_evidence.contains(f));
    }

    let package_doc: Option<Map<String, Value>> = match contents.get("package.json") {
        None => None,
        Some(raw) => match serde_json::from_str::<Value>(raw) {
            Ok(Value::Object(obj)) => Some(obj),
            _ => {
                return Ok(init_terminal_result(
                    "CONFLICT",
                    init_empty_detections(&["PACKAGE_MANIFEST_INVALID"]),
                    &["PACKAGE_MANIFEST_INVALID".to_string()],
                ));
            }
        },
    };

    let mut manager_facts: BTreeSet<String> = BTreeSet::new();
    if let Some(pm_val) = package_doc.as_ref().and_then(|d| d.get("packageManager")) {
        if let Some(pm_str) = pm_val.as_str() {
            let id = pm_str.split('@').next().unwrap_or("");
            if !is_init_package_manager(id) {
                return Ok(init_terminal_result(
                    "CONFLICT",
                    init_empty_detections(&["PACKAGE_MANAGER_INVALID"]),
                    &["PACKAGE_MANAGER_INVALID".to_string()],
                ));
            }
            manager_facts.insert(id.to_string());
        } else {
            return Ok(init_terminal_result(
                "CONFLICT",
                init_empty_detections(&["PACKAGE_MANAGER_INVALID"]),
                &["PACKAGE_MANAGER_INVALID".to_string()],
            ));
        }
    }

    let lockfile_table: &[(&str, &[&str])] = &[
        ("pnpm", &["pnpm-lock.yaml"]),
        ("npm", &["package-lock.json", "npm-shrinkwrap.json"]),
        ("yarn", &["yarn.lock"]),
        ("bun", &["bun.lock", "bun.lockb"]),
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
    if let Some(pyproject) = contents.get("pyproject.toml") {
        if pyproject.contains("[tool.uv]") {
            manager_facts.insert("uv".to_string());
        }
        if pyproject.contains("[tool.poetry]") {
            manager_facts.insert("poetry".to_string());
        }
    }

    if manager_facts.len() > 1 {
        return Ok(init_terminal_result(
            "CONFLICT",
            init_empty_detections(&["PACKAGE_MANAGER_AMBIGUOUS"]),
            &["PACKAGE_MANAGER_AMBIGUOUS".to_string()],
        ));
    }

    let Some(package_manager) = manager_facts.iter().next().cloned() else {
        return Ok(init_terminal_result(
            "CONFLICT",
            init_empty_detections(&["PACKAGE_MANAGER_UNDETECTED"]),
            &["PACKAGE_MANAGER_UNDETECTED".to_string()],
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

    let mut test_specifiers: HashMap<String, Vec<String>> = HashMap::new();
    for (file, content) in &contents {
        if init_evidence_kind(file) != Some("TEST_SOURCE")
            && file != "pyproject.toml"
            && file != "requirements.txt"
        {
            continue;
        }
        let lower = file.to_ascii_lowercase();
        let is_js = matches!(
            Path::new(&lower).extension().and_then(|e| e.to_str()),
            Some("js" | "cjs" | "mjs" | "jsx" | "ts" | "cts" | "mts" | "tsx")
        );
        if is_js {
            if let Ok(specs) = init_javascript_module_specifiers(content, file) {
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
                if relevant.iter().any(|s| s == "node:test") {
                    record_fw("node:test", file);
                }
                if relevant
                    .iter()
                    .any(|s| s == "vitest" || s.starts_with("@vitest/"))
                {
                    record_fw("vitest", file);
                }
                if relevant
                    .iter()
                    .any(|s| s == "jest" || s.starts_with("@jest/"))
                {
                    record_fw("jest", file);
                }
                if relevant.iter().any(|s| s == "bun:test") {
                    record_fw("bun:test", file);
                }
                if !relevant.is_empty() {
                    test_specifiers.insert(file.clone(), relevant);
                }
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
    if let Some(pyproject) = contents.get("pyproject.toml")
        && (pyproject.contains("[tool.pytest.") || pyproject.contains("[tool.pytest]"))
    {
        record_fw("pytest", "pyproject.toml");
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
        return Ok(init_terminal_result(
            "CONFLICT",
            det,
            &["FRAMEWORK_OVERRIDE_INVALID".to_string()],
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
        return Ok(res);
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
        return Ok(init_terminal_result(
            "CONFLICT",
            det,
            &["FRAMEWORK_UNDETECTED".to_string()],
        ));
    };

    let mut link_reason_codes: Vec<String> = Vec::new();
    if !inventory.links.is_empty() {
        let closure_roots: Option<Vec<String>> = match framework.as_str() {
            "node:test" => Some(
                in_scope_files
                    .iter()
                    .chain(inventory.links.iter())
                    .filter(|f| init_node_test_source(f))
                    .cloned()
                    .collect(),
            ),
            "bun:test" => Some(
                in_scope_files
                    .iter()
                    .chain(inventory.links.iter())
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
            return Ok(init_terminal_result("CONFLICT", det, &codes));
        }
        link_reason_codes.push("REPOSITORY_LINK_OUTSIDE_TEST_CLOSURE".to_string());
        if !assessment.unbounded.is_empty() {
            link_reason_codes.push("TEST_CLOSURE_UNBOUNDED".to_string());
        }
    }

    let test_command = match test_script {
        Some(script) => match parse_init_script(script) {
            Some(parsed) => Some(parsed),
            None => {
                let mut det = init_empty_detections(&["TEST_COMMAND_UNSAFE_OR_AMBIGUOUS"]);
                if let Some(obj) = det.as_object_mut() {
                    obj.insert(
                        "packageManager".to_string(),
                        Value::String(package_manager.clone()),
                    );
                    obj.insert("framework".to_string(), Value::String(framework.clone()));
                }
                return Ok(init_terminal_result(
                    "CONFLICT",
                    det,
                    &["TEST_COMMAND_UNSAFE_OR_AMBIGUOUS".to_string()],
                ));
            }
        },
        None => None,
    };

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

    if framework == "node:test" {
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
    }

    let mut reason_codes: Vec<String> = Vec::new();
    if resolved_by_root_authority {
        reason_codes
            .push(assertledger_engine::scan::FRAMEWORK_RESOLVED_BY_ROOT_AUTHORITY.to_string());
    }
    if adapter.is_none() {
        let code = if framework == "node:test" || framework == "bun:test" {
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
        return Ok(init_terminal_result("BLOCKED", detections, &reason_codes));
    };

    let bun_built_in = adapter_val.get("kind").and_then(Value::as_str) == Some("bun-test");
    let schema_ver = if bun_built_in { "2.0.0" } else { "1.0.0" };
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
    evidence_files.sort_by(|a, b| compare_portable_paths(a, b));

    let mut evidence = Vec::with_capacity(evidence_files.len());
    for file in &evidence_files {
        let bytes = evidence_bytes
            .get(file)
            .ok_or_else(|| "INIT_EVIDENCE_SNAPSHOT_INCONSISTENT".to_string())?;
        let kind = init_evidence_kind(file).unwrap_or("ADAPTER_CONFIG");
        evidence.push(json!({
            "path": file,
            "digest": sha256_bytes(bytes),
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
        return Ok(init_terminal_result(
            "CONFLICT",
            det,
            &["INIT_MANAGED_PATH_UNSAFE".to_string()],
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

    if existing_config
        .as_deref()
        .is_some_and(|c| c != config_content.as_str())
    {
        let mut det = detections;
        if let Some(obj) = det.as_object_mut() {
            obj.insert("reasonCodes".to_string(), json!(["CONFIG_CONFLICT"]));
        }
        return Ok(init_terminal_result(
            "CONFLICT",
            det,
            &["CONFIG_CONFLICT".to_string()],
        ));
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
                let mut det = detections;
                if let Some(obj) = det.as_object_mut() {
                    obj.insert("reasonCodes".to_string(), json!(["LOCK_INVALID"]));
                }
                return Ok(init_terminal_result(
                    "CONFLICT",
                    det,
                    &["LOCK_INVALID".to_string()],
                ));
            }
            Some(d) if d != config_digest => {
                let mut det = detections;
                if let Some(obj) = det.as_object_mut() {
                    obj.insert("reasonCodes".to_string(), json!(["LOCK_CONFIG_MISMATCH"]));
                }
                return Ok(init_terminal_result(
                    "CONFLICT",
                    det,
                    &["LOCK_CONFIG_MISMATCH".to_string()],
                ));
            }
            Some(_) => {}
        }
    }

    if existing_config.as_deref() == Some(config_content.as_str())
        && existing_lock.as_deref() == Some(lock_content.as_str())
    {
        return Ok(json!({
            "schemaVersion": schema_ver,
            "status": "UNCHANGED",
            "reasonCodes": reason_codes,
            "detections": detections,
            "actions": [],
            "files": planned_files,
            "requiredOperatorInputs": ["worlds", "candidates"],
            "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
        }));
    }

    let mut actions = Vec::new();
    if existing_config.is_none() {
        actions.push(json!({ "kind": "CREATE", "path": INIT_CONFIG_FILE }));
    }
    if existing_lock.is_none() {
        actions.push(json!({ "kind": "CREATE", "path": INIT_LOCK_FILE }));
    } else if existing_lock.as_deref() != Some(lock_content.as_str()) {
        actions.push(json!({ "kind": "REGENERATE", "path": INIT_LOCK_FILE }));
    }

    Ok(json!({
        "schemaVersion": schema_ver,
        "status": "WOULD_CREATE",
        "reasonCodes": reason_codes,
        "detections": detections,
        "actions": actions,
        "files": planned_files,
        "requiredOperatorInputs": ["worlds", "candidates"],
        "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
    }))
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

        // Conflicting root scripts.test (`vitest run`) must remain CONFLICT.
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
}
