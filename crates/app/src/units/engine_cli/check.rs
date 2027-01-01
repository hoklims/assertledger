//! `assertledger check` argument parsing, auto-discovery, and error formatting.

use super::*;

pub(super) const MAX_AUTO_BASE_TESTS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CheckProofMode {
    Release,
    Dev,
}

impl CheckProofMode {
    pub(super) fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "release" => Ok(Self::Release),
            "dev" => Ok(Self::Dev),
            _ => Err("GIT_REGRESSION_MODE_INVALID".to_string()),
        }
    }

    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Dev => "dev",
        }
    }

    pub(super) const fn required_attempts(self) -> u64 {
        match self {
            Self::Release => 2,
            Self::Dev => 1,
        }
    }

    pub(super) const fn is_dev(self) -> bool {
        matches!(self, Self::Dev)
    }
}

pub(super) struct ParsedCheckArgs {
    pub(super) repository: String,
    pub(super) before: String,
    pub(super) base_source: Option<String>,
    pub(super) after: Option<String>,
    pub(super) neutral: String,
    pub(super) neutral_reason: String,
    pub(super) neutral_auto_selected: bool,
    pub(super) changed: bool,
    pub(super) proof_mode: CheckProofMode,
    pub(super) test: String,
    pub(super) extra_tests: Vec<String>,
    pub(super) adapter: &'static str,
    pub(super) test_auto_selected: bool,
    pub(super) base_tests: Vec<String>,
    pub(super) auto_base_tests_total: Option<usize>,
    pub(super) out: String,
    pub(super) overwrite: bool,
    pub(super) dry_run: bool,
    pub(super) timeout_ms: Option<u64>,
    pub(super) container_image: Option<String>,
    pub(super) container_runtime: Option<String>,
    pub(super) container_transport: Option<String>,
}

pub(super) fn common_dir_prefix_depth(a: &str, b: &str) -> usize {
    let a_parts: Vec<&str> = a.split('/').collect();
    let b_parts: Vec<&str> = b.split('/').collect();
    let a_dir = a_parts
        .get(..a_parts.len().saturating_sub(1))
        .unwrap_or(&[]);
    let b_dir = b_parts
        .get(..b_parts.len().saturating_sub(1))
        .unwrap_or(&[]);
    a_dir
        .iter()
        .zip(b_dir.iter())
        .take_while(|(x, y)| x == y)
        .count()
}

pub(super) fn is_supported_check_test_extension(test_path: &str) -> bool {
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
        || norm.ends_with(".py")
}

pub(super) fn detect_check_adapter_kind(repository: &Path, test_path: &str) -> &'static str {
    if test_path.trim().ends_with(".rs") {
        return "cargo-test";
    }
    if test_path.trim().ends_with(".py") {
        return "pytest";
    }
    let full_test = repository.join(test_path);
    if let Ok(text) = fs::read_to_string(&full_test)
        && let Ok(specs) =
            assertledger_engine::test_closure::init_javascript_module_specifiers(&text, test_path)
    {
        if specs.iter().any(|spec| spec == "vitest") {
            return "vitest";
        }
        if specs.iter().any(|spec| spec == "@jest/globals") {
            return "jest";
        }
        if specs.iter().any(|spec| spec == "bun:test") {
            return "bun-test";
        }
        if specs.iter().any(|spec| spec == "node:test") {
            return "node-test";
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
            "jest" => "jest",
            "bun-test" => "bun-test",
            "cargo-test" => "cargo-test",
            "pytest" => "pytest",
            _ => "node-test",
        };
    }
    if let Some(inferred) =
        assertledger_engine_runtime::git_regression::infer_unambiguous_jest_adapter_from_repo(
            repository,
        )
    {
        return inferred;
    }
    "node-test"
}

pub(super) fn emit_check_error(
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
            "Unsupported regression test file extension for 'assertledger check'. Supported extensions: .js, .mjs, .cjs, .ts, .mts, .cts, .rs, .py.",
            "Pass a supported JS/TS/Rust/Python test file or run a full verification campaign with 'assertledger verify --json'.",
        ),
        other if other.starts_with("GIT_REGRESSION_TEST_AMBIGUOUS") => (
            "Multiple regression test files changed between --before and --after; AssertLedger refuses to guess silently.",
            "Re-run with one or more '--test <path>' flags naming the listed candidate test files.",
        ),
        "GIT_REGRESSION_OUTPUT_EXISTS" => (
            "Output directory already exists.",
            "Pass '--overwrite' to replace a previous AssertLedger output directory, or choose a fresh '--out <dir>'.",
        ),
        "GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED" => (
            "Refused to overwrite '--out' because it is not a managed AssertLedger evidence directory (contains unexpected files, subdirectories, or symlinks).",
            "Choose a dedicated '--out <dir>' such as '.assertledger/check-evidence'.",
        ),
        "GIT_REGRESSION_OUTPUT_SYMLINK_FORBIDDEN" => (
            "Refused to write proof artifacts through a symlink or reparse point.",
            "Point '--out' to a regular directory inside the repository.",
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
        "INVALID_TIMEOUT_MS" => (
            "Invalid --timeout-ms value: expected an integer between 1000 and 600000 milliseconds.",
            "Pass e.g. '--timeout-ms 120000' (120 seconds) or '--timeout-ms 300000' (5 minutes).",
        ),
        "GIT_BASE_BEFORE_CONFLICT" => (
            "Conflicting revision options: cannot combine --before with --base.",
            "Pass either --before <REF> or --base <REF|auto>, not both.",
        ),
        "GIT_REGRESSION_MODE_INVALID" => (
            "Invalid --mode value: expected 'release' (default, 2 attempts) or 'dev' (1 attempt, not release-sealed).",
            "Pass '--mode release' or '--mode dev'.",
        ),
        "GIT_RUST_INLINE_CFG_TEST_NOT_FOUND" => (
            "No top-level inline `#[cfg(test)] mod ... { ... }` containing `#[test]` functions was found in the selected Rust source file.",
            "Pass a Rust integration test under `tests/` or a `src/*.rs` file containing an inline `#[cfg(test)] mod tests { ... }` block.",
        ),
        "GIT_RUST_INLINE_CANDIDATE_PATH_CONFLICT" => (
            "The synthetic inline candidate module path already exists in one of the Git revisions.",
            "Rename or remove any `__assertledger_inline_cand.rs` file from the repository, or place the regression test in `tests/`.",
        ),
        "GIT_PATH_TOPOLOGY_COLLISION" => (
            "A file path conflicts with another file or directory in a test world.",
            "Check that each --test path can be written in all three revisions without replacing another file or directory.",
        ),
        "GIT_WORLD_OVERLAY_UNSUPPORTED" => (
            "A file cannot be represented safely in a Git world overlay.",
            "Check overlay limits and use UTF-8 text files without NUL bytes outside excluded directories such as target and node_modules.",
        ),
        other if other.starts_with("GIT_BASE_TESTS_NOT_DISCOVERED") => (
            "One or more control worlds failed to discover and pass the baseline tests (see the diagnostic detail in reasonCode).",
            "Check the reported world/outcome (for slow Rust builds increase '--timeout-ms', or verify '--base-test' passes on all three revisions).",
        ),
        other => {
            if let Some(entry) =
                assertledger_contracts::diagnostic_catalogue::lookup_diagnostic(other)
            {
                let mut next = entry.next_action.to_string();
                if matches!(
                    other,
                    "CONTAINER_RUNTIME_NOT_FOUND" | "CONTAINER_RUNTIME_UNAVAILABLE"
                ) {
                    next.push_str(
                        " Run 'assertledger doctor --container' to inspect container readiness (on Windows with WSL2 Docker, pass --container-runtime '[\"wsl.exe\",\"-d\",\"Ubuntu\",\"--exec\",\"docker\"]' or set ASSERTLEDGER_CONTAINER_RUNTIME).",
                    );
                }
                let payload = json!({
                    "schemaVersion": "1.0.0",
                    "status": "ERROR",
                    "reasonCode": cleaned,
                    "explanation": entry.explanation,
                    "nextAction": next,
                });
                let _ = write_json_value(stdout, &payload);
                return if is_validation_error_code(cleaned) {
                    ExitCode::from(4)
                } else {
                    ExitCode::from(5)
                };
            }
            (
                "Git regression check failed with the reported reason code.",
                "Inspect the reasonCode and arguments, or use 'assertledger verify' for custom multi-package campaigns.",
            )
        }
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

fn sort_candidates_by_proximity(
    candidates: &mut [String],
    normalized_target: &str,
    target_ext: &str,
) {
    candidates.sort_by(|a, b| {
        let da = common_dir_prefix_depth(a, normalized_target);
        let db = common_dir_prefix_depth(b, normalized_target);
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
}

fn find_cargo_config_base_tests(
    repository: &Path,
    wanted: &HashSet<&str>,
    normalized_target: &str,
    is_selected: &impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut rs_files = Vec::new();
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
                if is_selected(&rel) {
                    continue;
                }
                if let Ok(src) = read_bounded_utf8(&path, 262_144)
                    && assertledger_engine_runtime::cargo_verify::extract_rust_test_names(&src)
                        .iter()
                        .any(|n| wanted.contains(n.as_str()))
                {
                    rs_files.push(rel);
                }
            }
        }
    }
    rs_files.sort_by(|a, b| {
        let da = common_dir_prefix_depth(a, normalized_target);
        let db = common_dir_prefix_depth(b, normalized_target);
        db.cmp(&da).then_with(|| a.cmp(b))
    });
    rs_files.dedup();
    rs_files
}

fn detect_base_tests_from_config(
    repository: &Path,
    normalized_target: &str,
    target_ext: &str,
    is_selected: &impl Fn(&str) -> bool,
) -> Option<(Vec<String>, usize)> {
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
                        && !is_selected(entry)
                        && is_supported_check_test_extension(entry)
                })
                .collect();
            let total = detected.len();
            if total == 0 {
                continue;
            }
            if total > MAX_AUTO_BASE_TESTS {
                sort_candidates_by_proximity(&mut detected, normalized_target, target_ext);
                detected.truncate(MAX_AUTO_BASE_TESTS);
            }
            return Some((detected, total));
        }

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
            let mut rs_files =
                find_cargo_config_base_tests(repository, &wanted, normalized_target, is_selected);
            let total = rs_files.len();
            if total > 0 {
                if total > MAX_AUTO_BASE_TESTS {
                    rs_files.truncate(MAX_AUTO_BASE_TESTS);
                }
                return Some((rs_files, total));
            }
        }
    }
    None
}

fn walk_fallback_regression_tests(
    repository: &Path,
    is_selected: &impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut candidate_rel_paths = Vec::new();
    let mut stack = vec![repository.to_path_buf()];
    let mut entries_walked = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            entries_walked += 1;
            if entries_walked > 20_000 {
                break;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if matches!(
                name_str.as_ref(),
                "target"
                    | ".git"
                    | "node_modules"
                    | ".assertledger"
                    | ".testforge"
                    | "dist"
                    | "build"
                    | ".venv"
                    | "venv"
                    | "__pycache__"
                    | ".pytest_cache"
            ) {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if assertledger_engine::scan::is_symlink_or_reparse_dir(&meta) {
                continue;
            }
            if meta.file_type().is_dir() {
                stack.push(path);
            } else if meta.file_type().is_file()
                && let Ok(rel_path) = path.strip_prefix(repository)
            {
                let rel = rel_path.to_string_lossy().replace('\\', "/");
                if !is_selected(&rel) && is_auto_discoverable_regression_test_path(&rel) {
                    candidate_rel_paths.push(rel);
                }
            }
        }
    }
    candidate_rel_paths
}

fn file_contains_rust_tests(repository: &Path, rel: &str) -> bool {
    read_bounded_utf8(&repository.join(rel), 262_144)
        .map(|src| {
            !assertledger_engine_runtime::cargo_verify::extract_rust_test_names(&src).is_empty()
        })
        .unwrap_or(false)
}

pub(super) fn detect_configured_base_tests(
    repository: &Path,
    regression_tests: &[String],
    git_refs: Option<&[&str]>,
    selected_adapter: Option<&str>,
) -> (Vec<String>, usize) {
    let Some(normalized_target) = regression_tests.first().cloned() else {
        return (Vec::new(), 0);
    };
    let selected_keys: HashSet<String> = regression_tests
        .iter()
        .filter_map(|p| portable_path_key(p).ok())
        .collect();
    let is_selected =
        |path: &str| portable_path_key(path).is_ok_and(|key| selected_keys.contains(&key));
    let target_ext = normalized_target
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .unwrap_or("");

    if let Some(found) =
        detect_base_tests_from_config(repository, &normalized_target, target_ext, &is_selected)
    {
        return found;
    }

    let common_git_files =
        git_refs.and_then(|refs| list_common_unchanged_git_files(repository, refs));
    let target_adapter = selected_adapter
        .unwrap_or_else(|| detect_check_adapter_kind(repository, &normalized_target));
    let mut candidate_rel_paths = Vec::new();
    let mut rust_src_fallback_paths = Vec::new();
    if let Some(ref allowed) = common_git_files {
        for rel in allowed {
            if !is_selected(rel) {
                if is_auto_discoverable_regression_test_path(rel) {
                    candidate_rel_paths.push(rel.clone());
                } else if target_adapter == "cargo-test"
                    && assertledger_engine_runtime::git_regression::is_rust_src_file(rel)
                {
                    rust_src_fallback_paths.push(rel.clone());
                }
            }
        }
    } else {
        candidate_rel_paths = walk_fallback_regression_tests(repository, &is_selected);
    }
    sort_candidates_by_proximity(&mut candidate_rel_paths, &normalized_target, target_ext);
    candidate_rel_paths.dedup();
    let mut fallback: Vec<String> = Vec::new();
    for rel in candidate_rel_paths.into_iter().take(512) {
        if detect_check_adapter_kind(repository, &rel) != target_adapter {
            continue;
        }
        if rel.ends_with(".rs") && !file_contains_rust_tests(repository, &rel) {
            continue;
        }
        fallback.push(rel);
    }
    let total = fallback.len();
    if total > 0 {
        if total > MAX_AUTO_BASE_TESTS {
            fallback.truncate(MAX_AUTO_BASE_TESTS);
        }
        return (fallback, total);
    }
    if target_adapter == "cargo-test" && !rust_src_fallback_paths.is_empty() {
        rust_src_fallback_paths.sort_by(|a, b| {
            let da = common_dir_prefix_depth(a, &normalized_target);
            let db = common_dir_prefix_depth(b, &normalized_target);
            db.cmp(&da)
                .then_with(|| a.len().cmp(&b.len()))
                .then_with(|| a.cmp(b))
        });
        rust_src_fallback_paths.dedup();
        let mut inline_base: Vec<String> = rust_src_fallback_paths
            .into_iter()
            .take(256)
            .filter(|rel| file_contains_rust_tests(repository, rel))
            .collect();
        let inline_total = inline_base.len();
        if inline_total > 0 {
            if inline_total > MAX_AUTO_BASE_TESTS {
                inline_base.truncate(MAX_AUTO_BASE_TESTS);
            }
            return (inline_base, inline_total);
        }
    }
    (Vec::new(), 0)
}

pub(super) fn extract_brief_and_lang(argv: &[String]) -> Result<(bool, Lang), ()> {
    let mut brief = false;
    let mut json = false;
    let mut explicit_lang: Option<Lang> = None;
    let mut idx = 1;
    while let Some(arg) = argv.get(idx).map(String::as_str) {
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

fn collect_check_flag_values(
    argv: &[String],
) -> Result<(HashMap<&'static str, Vec<String>>, String), String> {
    let mut values: HashMap<&'static str, Vec<String>> = HashMap::new();
    let mut repository = ".".to_string();
    let mut repository_seen = false;
    let value_flags: &[&'static str] = &[
        "--before",
        "--base",
        "--after",
        "--neutral",
        "--neutral-reason",
        "--mode",
        "--test",
        "--base-test",
        "--out",
        "--timeout-ms",
        "--container-image",
        "--container-runtime",
        "--container-transport",
        "--lang",
    ];
    let boolean_flags: &[&str] = &[
        "--allow-unsafe-execution",
        "--changed",
        "--dry-run",
        "--json",
        "--brief",
        "--overwrite",
    ];

    let mut index = 1;
    while let Some(argument) = argv.get(index).map(String::as_str) {
        if argument.starts_with("--lang=") {
            index += 1;
            continue;
        }
        if let Some((eq_flag, eq_val)) = argument
            .strip_prefix("--base=")
            .map(|v| ("--base", v))
            .or_else(|| argument.strip_prefix("--mode=").map(|v| ("--mode", v)))
            .or_else(|| {
                argument
                    .strip_prefix("--neutral=")
                    .map(|v| ("--neutral", v))
            })
        {
            if eq_val.is_empty() || eq_val.starts_with("--") {
                let suffix = eq_flag
                    .trim_start_matches("--")
                    .to_ascii_uppercase()
                    .replace('-', "_");
                return Err(format!("MISSING_{suffix}"));
            }
            values.entry(eq_flag).or_default().push(eq_val.to_string());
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
    Ok((values, repository))
}

fn resolve_candidate_tests(
    resolved_repo: &Path,
    before: &str,
    effective_after: &str,
    changed: bool,
    values: &HashMap<&'static str, Vec<String>>,
) -> Result<(Vec<String>, bool), String> {
    let explicit_tests = values.get("--test").cloned().unwrap_or_default();
    let (raw_tests, test_auto_selected) = if !explicit_tests.is_empty() {
        (explicit_tests, false)
    } else {
        match discover_changed_regression_tests(resolved_repo, before, effective_after) {
            Ok(cands) if cands.len() == 1 => (cands, true),
            Ok(cands) if cands.len() > 1 && changed => (cands, true),
            Ok(cands) if cands.len() > 1 => {
                return Err(format!(
                    "GIT_REGRESSION_TEST_AMBIGUOUS: {}",
                    cands.join(", ")
                ));
            }
            _ => return Err("MISSING_TEST".to_string()),
        }
    };
    let (first, rest) = raw_tests
        .split_first()
        .ok_or_else(|| "MISSING_TEST".to_string())?;
    let validated =
        assertledger_engine_runtime::git_regression::validate_git_regression_test_paths(
            first, rest,
        )?;
    Ok((validated, test_auto_selected))
}

fn resolve_base_tests_and_adapter(
    resolved_repo: &Path,
    before: &str,
    effective_after: &str,
    neutral: &str,
    tests: &[String],
    values: &HashMap<&'static str, Vec<String>>,
) -> Result<(Vec<String>, Option<usize>, &'static str), String> {
    let (test, extra_tests) = tests
        .split_first()
        .ok_or_else(|| "MISSING_TEST".to_string())?;
    let selected_adapter = if extra_tests.is_empty() {
        None
    } else {
        Some(
            block_on_future(
                assertledger_engine_runtime::git_regression::detect_git_regression_adapters_at_revision(
                    resolved_repo,
                    effective_after,
                    tests,
                    &[],
                ),
            )
            .ok_or_else(|| "GIT_DIFF_DISCOVERY_FAILED".to_string())??,
        )
    };
    let (base_tests, auto_base_tests_total) = match values.get("--base-test") {
        Some(explicit) if !explicit.is_empty() => (explicit.clone(), None),
        _ => {
            let refs = [before, effective_after, neutral];
            let (detected, total) =
                detect_configured_base_tests(resolved_repo, tests, Some(&refs), selected_adapter);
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
    let base_tests =
        assertledger_engine_runtime::git_regression::validate_git_regression_base_test_paths(
            tests,
            &base_tests,
        )?;
    let adapter = if extra_tests.is_empty() && !resolved_repo.join(".git").exists() {
        let adapter = detect_check_adapter_kind(resolved_repo, test);
        if base_tests
            .iter()
            .any(|path| detect_check_adapter_kind(resolved_repo, path) != adapter)
        {
            return Err("GIT_REGRESSION_TEST_ADAPTER_MISMATCH".to_string());
        }
        adapter
    } else {
        block_on_future(
            assertledger_engine_runtime::git_regression::detect_git_regression_adapters_at_revision(
                resolved_repo,
                effective_after,
                tests,
                &base_tests,
            ),
        )
        .ok_or_else(|| "GIT_DIFF_DISCOVERY_FAILED".to_string())??
    };
    Ok((base_tests, auto_base_tests_total, adapter))
}

fn at_most_one_flag(
    values: &HashMap<&'static str, Vec<String>>,
    name: &str,
) -> Result<Option<String>, String> {
    let found = values.get(name).map(Vec::as_slice).unwrap_or(&[]);
    if found.len() > 1 {
        return Err("GIT_REGRESSION_ARGUMENT_INVALID".to_string());
    }
    Ok(found.first().cloned())
}

fn resolve_check_before_ref(
    resolved_repo: &Path,
    explicit_before: Option<String>,
    explicit_base: Option<String>,
    changed: bool,
    effective_after: &str,
) -> Result<(String, Option<String>), String> {
    if explicit_before.is_some() && explicit_base.is_some() {
        return Err("GIT_BASE_BEFORE_CONFLICT".to_string());
    }
    if let Some(base_arg) = explicit_base {
        let resolved = assertledger_engine_runtime::git_regression::resolve_git_base(
            resolved_repo,
            &base_arg,
            effective_after,
        )?;
        return Ok((resolved.commit, Some(resolved.source)));
    }
    if let Some(before) = explicit_before {
        return Ok((before, None));
    }
    if changed {
        let resolved = assertledger_engine_runtime::git_regression::resolve_git_base(
            resolved_repo,
            "auto",
            effective_after,
        )?;
        return Ok((resolved.commit, Some(resolved.source)));
    }
    Ok(("HEAD~1".to_string(), None))
}

pub(super) fn parse_check_arguments(
    argv: &[String],
    cwd: &Path,
) -> Result<ParsedCheckArgs, String> {
    let (values, repository) = collect_check_flag_values(argv)?;
    let resolved_repo = resolve_path_like_node(cwd, &repository);
    let changed = argv.iter().any(|a| a == "--changed");
    let proof_mode = match at_most_one_flag(&values, "--mode")? {
        None => CheckProofMode::Release,
        Some(raw) => CheckProofMode::parse(&raw)?,
    };

    let after = at_most_one_flag(&values, "--after")?;
    let effective_after = after.as_deref().unwrap_or("HEAD");
    let (before, base_source) = resolve_check_before_ref(
        &resolved_repo,
        at_most_one_flag(&values, "--before")?,
        at_most_one_flag(&values, "--base")?,
        changed,
        effective_after,
    )?;

    let explicit_neutral = at_most_one_flag(&values, "--neutral")?;
    let explicit_neutral_reason = at_most_one_flag(&values, "--neutral-reason")?;
    let use_neutral_auto = match explicit_neutral.as_deref() {
        Some("auto") => true,
        Some(_) => false,
        None => changed,
    };
    if !use_neutral_auto && explicit_neutral.is_none() {
        return Err("MISSING_NEUTRAL".to_string());
    }
    if !use_neutral_auto && explicit_neutral_reason.is_none() {
        return Err("MISSING_NEUTRAL_REASON".to_string());
    }

    let (tests, test_auto_selected) =
        resolve_candidate_tests(&resolved_repo, &before, effective_after, changed, &values)?;
    let (neutral, neutral_reason, neutral_auto_selected) = if use_neutral_auto {
        let explicit_base_tests = values.get("--base-test").cloned().unwrap_or_default();
        let resolved_neutral = assertledger_engine_runtime::git_regression::resolve_neutral_auto(
            &resolved_repo,
            &before,
            effective_after,
            &explicit_base_tests,
        )?;
        let reason = explicit_neutral_reason.unwrap_or(resolved_neutral.default_reason);
        (resolved_neutral.commit, reason, true)
    } else {
        let neutral = explicit_neutral.ok_or_else(|| "MISSING_NEUTRAL".to_string())?;
        let reason = explicit_neutral_reason.ok_or_else(|| "MISSING_NEUTRAL_REASON".to_string())?;
        (neutral, reason, false)
    };

    let (base_tests, auto_base_tests_total, adapter) = resolve_base_tests_and_adapter(
        &resolved_repo,
        &before,
        effective_after,
        &neutral,
        &tests,
        &values,
    )?;
    let (test, extra_tests) = match tests.split_first() {
        Some((first, rest)) => (first.clone(), rest.to_vec()),
        None => return Err("MISSING_TEST".to_string()),
    };

    let out = at_most_one_flag(&values, "--out")?
        .unwrap_or_else(|| ".assertledger/check-evidence".to_string());
    let overwrite = argv.iter().any(|a| a == "--overwrite");
    let dry_run = argv.iter().any(|a| a == "--dry-run");
    let timeout_ms = match at_most_one_flag(&values, "--timeout-ms")? {
        None => None,
        Some(raw) => {
            let parsed = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| "INVALID_TIMEOUT_MS".to_string())?;
            if !(1_000..=600_000).contains(&parsed) {
                return Err("INVALID_TIMEOUT_MS".to_string());
            }
            Some(parsed)
        }
    };
    let container_image = at_most_one_flag(&values, "--container-image")?;
    let container_runtime = at_most_one_flag(&values, "--container-runtime")?;
    let container_transport = at_most_one_flag(&values, "--container-transport")?;

    Ok(ParsedCheckArgs {
        repository: resolved_repo.to_string_lossy().into_owned(),
        before,
        base_source,
        after,
        neutral,
        neutral_reason,
        neutral_auto_selected,
        changed,
        proof_mode,
        test,
        extra_tests,
        adapter,
        test_auto_selected,
        base_tests,
        auto_base_tests_total,
        out,
        overwrite,
        dry_run,
        timeout_ms,
        container_image,
        container_runtime,
        container_transport,
    })
}
