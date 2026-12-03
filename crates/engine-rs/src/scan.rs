//! Universal, `.gitignore`-aware, resilient repository scanner for onboarding (`start`) and
//! static diagnostics (`doctor`).
//!
//! Design goals:
//! - Powered by `ignore` (`ripgrep`'s walker) so root + nested `.gitignore`, `.git/info/exclude`,
//!   `.ignore`, and `.assertledgerignore` are respected out of the box — even outside a `.git`
//!   repository (`require_git(false)`), and deterministically across machines (`git_global(false)`).
//! - Immune to Windows NTFS directory junctions / reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`),
//!   symlinks, `PermissionDenied` (`os error 5`), and giant binary files: problematic entries are
//!   isolated and reported with their exact relative paths instead of aborting the scan.
//! - Bounded I/O: reads at most `max_inspect_bytes` (default 256 KiB) per candidate manifest/test
//!   file and skips binary files immediately.
//! - Multi-language test framework & package manager detection (JS/TS, Python, Rust, Go, Java,
//!   .NET, PHP, Ruby).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ignore::WalkBuilder;
use serde::Serialize;

use crate::common::{compare_ordinal, node_realpath};
use crate::test_closure::init_javascript_module_specifiers;

/// Default hard cap on inspected files for onboarding/diagnostics to stay fast on giant monorepos.
pub const DEFAULT_MAX_FILES: usize = 100_000;
/// Default per-file read ceiling (256 KiB) when inspecting manifests or test headers.
pub const DEFAULT_MAX_INSPECT_BYTES: u64 = 256 * 1024;
/// Maximum number of source/test code files whose content headers are sampled for framework clues.
const MAX_CONTENT_SAMPLE_FILES: usize = 400;

/// Unambiguously generated, VCS, cache, or virtual-environment directories pruned by default
/// even when a repository has no `.gitignore`.
pub const STANDARD_NOISY_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".bzr",
    ".testforge",
    ".assertledger",
    ".worktrees",
    "node_modules",
    ".pnpm-store",
    ".npm",
    ".venv",
    "venv",
    ".virtualenv",
    "virtualenv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    ".eggs",
    ".ipynb_checkpoints",
    "target",
    "dist",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    ".cache",
    ".parcel-cache",
    ".gradle",
    ".idea",
    ".vs",
    "obj",
    "coverage",
    ".nyc_output",
    "htmlcov",
    ".terraform",
    ".direnv",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanguageStat {
    pub name: String,
    pub files: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedEntry {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct RepositoryScanOptions {
    pub max_files: usize,
    pub max_inspect_bytes: u64,
    pub extra_excludes: Vec<String>,
}

impl Default for RepositoryScanOptions {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_FILES,
            max_inspect_bytes: DEFAULT_MAX_INSPECT_BYTES,
            extra_excludes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryScanReport {
    pub root: String,
    pub file_count: usize,
    pub source_file_count: usize,
    pub test_file_count: usize,
    pub files: Vec<String>,
    pub languages: Vec<LanguageStat>,
    pub detected_test_frameworks: Vec<String>,
    pub detected_package_managers: Vec<String>,
    pub has_git: bool,
    pub has_gitignore: bool,
    pub skipped_symlinks: Vec<String>,
    pub unreadable_paths: Vec<SkippedEntry>,
    pub skipped_noisy_dirs: Vec<String>,
    pub truncated: bool,
    pub elapsed_ms: u64,
}

#[cfg(windows)]
pub(crate) fn is_windows_reparse_point(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
pub(crate) fn is_windows_reparse_point(_meta: &Metadata) -> bool {
    false
}

/// Returns `true` when `meta` represents a symlink OR (on Windows) an NTFS directory junction /
/// mount-point reparse point that must never be descended into.
pub(crate) fn is_symlink_or_reparse_dir(meta: &Metadata) -> bool {
    let ft = meta.file_type();
    if ft.is_symlink() {
        return true;
    }
    ft.is_dir() && is_windows_reparse_point(meta)
}

pub fn is_standard_noisy_dir_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    STANDARD_NOISY_DIRS.iter().any(|d| *d == lower) || lower.ends_with(".egg-info")
}

fn path_contains_noisy_dir(rel: &str) -> bool {
    rel.split(['/', '\\']).any(is_standard_noisy_dir_name)
}

fn to_portable_rel(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        let s = comp.as_os_str().to_string_lossy();
        if !s.is_empty() && s != "." {
            parts.push(s.into_owned());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn extract_error_path(root: &Path, err: &ignore::Error) -> String {
    match err {
        ignore::Error::WithPath { path, .. } => {
            to_portable_rel(root, path).unwrap_or_else(|| path.to_string_lossy().into_owned())
        }
        ignore::Error::WithDepth { err: inner, .. }
        | ignore::Error::WithLineNumber { err: inner, .. } => extract_error_path(root, inner),
        ignore::Error::Partial(list) => list
            .first()
            .map(|first| extract_error_path(root, first))
            .unwrap_or_else(|| ".".to_string()),
        ignore::Error::Loop { child, .. } => {
            to_portable_rel(root, child).unwrap_or_else(|| child.to_string_lossy().into_owned())
        }
        _ => ".".to_string(),
    }
}

fn classify_io_reason(err: &std::io::Error) -> String {
    match err.kind() {
        std::io::ErrorKind::PermissionDenied => "PERMISSION_DENIED".to_string(),
        std::io::ErrorKind::NotFound => "NOT_FOUND".to_string(),
        _ => err.to_string(),
    }
}

fn read_bounded_utf8_text(path: &Path, max_bytes: u64) -> Result<Option<String>, std::io::Error> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf)?;
    let probe_len = buf.len().min(512);
    if buf[..probe_len].contains(&0) {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

pub fn language_for_file(rel: &str) -> Option<&'static str> {
    let ext = Path::new(rel)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;
    match ext.as_str() {
        "js" | "cjs" | "mjs" | "jsx" => Some("JavaScript"),
        "ts" | "cts" | "mts" | "tsx" => Some("TypeScript"),
        "py" | "pyi" => Some("Python"),
        "rs" => Some("Rust"),
        "go" => Some("Go"),
        "java" => Some("Java"),
        "kt" | "kts" => Some("Kotlin"),
        "cs" => Some("C#"),
        "php" => Some("PHP"),
        "rb" => Some("Ruby"),
        "c" | "h" => Some("C"),
        "cc" | "cpp" | "cxx" | "hpp" => Some("C++"),
        "swift" => Some("Swift"),
        "dart" => Some("Dart"),
        "lua" => Some("Lua"),
        "sh" | "bash" | "zsh" | "ps1" => Some("Shell"),
        _ => None,
    }
}

pub fn is_test_file_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    let in_test_dir = lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.starts_with("__tests__/")
        || lower.starts_with("spec/")
        || lower.contains("/test/")
        || lower.contains("/tests/")
        || lower.contains("/__tests__/")
        || lower.contains("/spec/");

    if file_name.starts_with("test_") && file_name.ends_with(".py") {
        return true;
    }
    if file_name.ends_with("_test.py")
        || file_name.ends_with("_test.go")
        || file_name.ends_with("_test.rs")
        || file_name.ends_with("_spec.rb")
        || file_name.ends_with("test.java")
        || file_name.ends_with("tests.java")
        || file_name.ends_with("test.kt")
        || file_name.ends_with("tests.cs")
        || file_name.ends_with("test.cs")
        || file_name.ends_with("test.php")
        || file_name.contains(".test.")
        || file_name.contains(".spec.")
    {
        return true;
    }
    in_test_dir && language_for_file(rel).is_some() && file_name != "__init__.py"
}

pub fn is_source_code_path(rel: &str) -> bool {
    if is_test_file_path(rel) {
        return false;
    }
    language_for_file(rel).is_some()
}

fn is_manifest_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        base,
        "package.json"
            | "pyproject.toml"
            | "pytest.ini"
            | "setup.cfg"
            | "setup.py"
            | "tox.ini"
            | "conftest.py"
            | "cargo.toml"
            | "go.mod"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "composer.json"
            | "phpunit.xml"
            | "phpunit.xml.dist"
            | "gemfile"
            | "nextest.toml"
    ) || base.starts_with("requirements") && base.ends_with(".txt")
        || base.starts_with("vitest.config.")
        || base.starts_with("jest.config.")
        || base.starts_with("playwright.config.")
        || base.starts_with("cypress.config.")
        || base.ends_with(".csproj")
        || base.ends_with(".sln")
}

fn detect_package_manager_from_path(rel: &str, managers: &mut BTreeSet<String>) {
    let lower = rel.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    match base {
        "pnpm-lock.yaml" => {
            managers.insert("pnpm".to_string());
        }
        "package-lock.json" | "npm-shrinkwrap.json" => {
            managers.insert("npm".to_string());
        }
        "yarn.lock" => {
            managers.insert("yarn".to_string());
        }
        "bun.lock" | "bun.lockb" => {
            managers.insert("bun".to_string());
        }
        "uv.lock" => {
            managers.insert("uv".to_string());
        }
        "poetry.lock" => {
            managers.insert("poetry".to_string());
        }
        "pipfile.lock" | "pipfile" => {
            managers.insert("pipenv".to_string());
        }
        "cargo.lock" | "cargo.toml" => {
            managers.insert("cargo".to_string());
        }
        "go.mod" => {
            managers.insert("go".to_string());
        }
        "composer.lock" | "composer.json" => {
            managers.insert("composer".to_string());
        }
        "gemfile.lock" | "gemfile" => {
            managers.insert("bundler".to_string());
        }
        "pom.xml" => {
            managers.insert("maven".to_string());
        }
        "build.gradle" | "build.gradle.kts" => {
            managers.insert("gradle".to_string());
        }
        _ if base.starts_with("requirements") && base.ends_with(".txt") => {
            managers.insert("pip".to_string());
        }
        _ if base.ends_with(".csproj") || base.ends_with(".sln") => {
            managers.insert("dotnet".to_string());
        }
        _ => {}
    }
}

fn detect_frameworks_from_manifest(
    rel: &str,
    text: &str,
    frameworks: &mut BTreeSet<String>,
    managers: &mut BTreeSet<String>,
) {
    let lower = rel.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);

    if base == "package.json" {
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(text)
            && let Some(obj) = parsed.as_object()
        {
            for section in [
                "dependencies",
                "devDependencies",
                "peerDependencies",
                "optionalDependencies",
            ] {
                if let Some(deps) = obj.get(section).and_then(serde_json::Value::as_object) {
                    if deps.contains_key("vitest") {
                        frameworks.insert("vitest".to_string());
                    }
                    if deps.contains_key("jest") || deps.contains_key("@jest/globals") {
                        frameworks.insert("jest".to_string());
                    }
                    if deps.contains_key("mocha") {
                        frameworks.insert("mocha".to_string());
                    }
                    if deps.contains_key("@playwright/test") || deps.contains_key("playwright") {
                        frameworks.insert("playwright".to_string());
                    }
                    if deps.contains_key("cypress") {
                        frameworks.insert("cypress".to_string());
                    }
                }
            }
            if let Some(test_script) = obj
                .get("scripts")
                .and_then(serde_json::Value::as_object)
                .and_then(|s| s.get("test"))
                .and_then(serde_json::Value::as_str)
            {
                if test_script.contains("node --test") {
                    frameworks.insert("node:test".to_string());
                }
                if test_script.contains("bun test") {
                    frameworks.insert("bun:test".to_string());
                }
                if test_script.contains("vitest") {
                    frameworks.insert("vitest".to_string());
                }
                if test_script.contains("jest") {
                    frameworks.insert("jest".to_string());
                }
                if test_script.contains("mocha") {
                    frameworks.insert("mocha".to_string());
                }
                if test_script.contains("playwright") {
                    frameworks.insert("playwright".to_string());
                }
            }
        }
        return;
    }

    if base.starts_with("vitest.config.") {
        frameworks.insert("vitest".to_string());
        return;
    }
    if base.starts_with("jest.config.") {
        frameworks.insert("jest".to_string());
        return;
    }
    if base.starts_with("playwright.config.") {
        frameworks.insert("playwright".to_string());
        return;
    }
    if base.starts_with("cypress.config.") {
        frameworks.insert("cypress".to_string());
        return;
    }

    if base == "pytest.ini" || base == "conftest.py" {
        frameworks.insert("pytest".to_string());
        return;
    }

    if base == "pyproject.toml" || base == "setup.cfg" || base == "tox.ini" || base == "setup.py" {
        let low = text.to_ascii_lowercase();
        if low.contains("[tool.pytest") || low.contains("pytest") {
            frameworks.insert("pytest".to_string());
        }
        if low.contains("[tool.uv") {
            managers.insert("uv".to_string());
        }
        if low.contains("[tool.poetry") {
            managers.insert("poetry".to_string());
        }
        return;
    }

    if base.starts_with("requirements") && base.ends_with(".txt") {
        let low = text.to_ascii_lowercase();
        if low.lines().any(|line| {
            let trimmed = line.trim();
            !trimmed.starts_with('#')
                && (trimmed == "pytest"
                    || trimmed.starts_with("pytest==")
                    || trimmed.starts_with("pytest>=")
                    || trimmed.starts_with("pytest<")
                    || trimmed.starts_with("pytest~=")
                    || trimmed.starts_with("pytest[")
                    || trimmed.starts_with("pytest-"))
        }) {
            frameworks.insert("pytest".to_string());
        }
        return;
    }

    if base == "cargo.toml" {
        frameworks.insert("cargo test".to_string());
        return;
    }
    if base == "nextest.toml" {
        frameworks.insert("cargo nextest".to_string());
        return;
    }
    if base == "go.mod" {
        frameworks.insert("go test".to_string());
        return;
    }
    if base == "phpunit.xml" || base == "phpunit.xml.dist" {
        frameworks.insert("phpunit".to_string());
        return;
    }
    if base == "composer.json" {
        let low = text.to_ascii_lowercase();
        if low.contains("pestphp/pest") {
            frameworks.insert("pest".to_string());
        }
        if low.contains("phpunit/phpunit") {
            frameworks.insert("phpunit".to_string());
        }
        return;
    }
    if base == "gemfile" {
        let low = text.to_ascii_lowercase();
        if low.contains("rspec") {
            frameworks.insert("rspec".to_string());
        }
        if low.contains("minitest") {
            frameworks.insert("minitest".to_string());
        }
        return;
    }
    if base == "pom.xml" || base == "build.gradle" || base == "build.gradle.kts" {
        let low = text.to_ascii_lowercase();
        if low.contains("junit") {
            frameworks.insert("junit".to_string());
        }
        return;
    }
    if base.ends_with(".csproj") {
        let low = text.to_ascii_lowercase();
        if low.contains("xunit") {
            frameworks.insert("xunit".to_string());
        } else if low.contains("nunit") {
            frameworks.insert("nunit".to_string());
        } else if low.contains("mstest") {
            frameworks.insert("mstest".to_string());
        } else if low.contains("microsoft.net.test.sdk") {
            frameworks.insert("dotnet test".to_string());
        }
    }
}

fn detect_frameworks_from_code_sample(
    rel: &str,
    text: &str,
    frameworks: &mut BTreeSet<String>,
    has_inline_rust_tests: &mut bool,
) {
    let lower = rel.to_ascii_lowercase();
    let ext = Path::new(&lower)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");

    if matches!(
        ext,
        "js" | "cjs" | "mjs" | "jsx" | "ts" | "cts" | "mts" | "tsx"
    ) && let Ok(specifiers) = init_javascript_module_specifiers(text, rel)
    {
        for spec in specifiers {
            match spec.as_str() {
                "node:test" => {
                    frameworks.insert("node:test".to_string());
                }
                "bun:test" => {
                    frameworks.insert("bun:test".to_string());
                }
                "vitest" => {
                    frameworks.insert("vitest".to_string());
                }
                "@jest/globals" => {
                    frameworks.insert("jest".to_string());
                }
                "@playwright/test" => {
                    frameworks.insert("playwright".to_string());
                }
                _ => {}
            }
        }
        return;
    }

    if ext == "py" {
        if text.contains("import pytest") || text.contains("from pytest") {
            frameworks.insert("pytest".to_string());
        }
        if text.contains("import unittest") || text.contains("from unittest") {
            frameworks.insert("unittest".to_string());
        }
        return;
    }

    if ext == "rs" && (text.contains("#[cfg(test)]") || text.contains("#[test]")) {
        *has_inline_rust_tests = true;
        frameworks.insert("cargo test".to_string());
        return;
    }

    if ext == "go" && lower.ends_with("_test.go") && text.contains("testing.T") {
        frameworks.insert("go test".to_string());
    }
}

fn normalize_exclude_key(name: &str) -> String {
    crate::common::portable_path_key(name).unwrap_or_else(|_| name.to_lowercase())
}

/// Inspects any repository root safely without crashing on `.venv`, `target/`, symlinks,
/// Windows NTFS junctions/reparse points, `PermissionDenied` (`os error 5`), or giant binaries.
pub fn inspect_repository_universal(
    root_input: &Path,
    options: &RepositoryScanOptions,
) -> Result<RepositoryScanReport, String> {
    let started = Instant::now();
    let root = node_realpath(root_input).map_err(|e| format!("{}: {e}", root_input.display()))?;
    if !fs::metadata(&root).map(|m| m.is_dir()).unwrap_or(false) {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }

    let has_git = root.join(".git").exists();
    let has_gitignore = root.join(".gitignore").is_file();
    let extra_excludes_lower: BTreeSet<String> = options
        .extra_excludes
        .iter()
        .map(|s| normalize_exclude_key(s))
        .collect();

    let mut files = Vec::new();
    let mut skipped_symlinks = BTreeSet::new();
    let mut skipped_noisy_dirs = BTreeSet::new();
    let mut unreadable_map: BTreeMap<String, String> = BTreeMap::new();
    let mut truncated = false;

    let mut builder = WalkBuilder::new(&root);
    builder
        .hidden(false)
        .ignore(true)
        .git_ignore(true)
        .git_exclude(true)
        .git_global(false)
        .parents(false)
        .require_git(false)
        .add_custom_ignore_filename(".assertledgerignore")
        .follow_links(false)
        .same_file_system(true)
        .sort_by_file_name(|a, b| compare_ordinal(&a.to_string_lossy(), &b.to_string_lossy()));

    let noisy_ref = Arc::new(Mutex::new(BTreeSet::<String>::new()));
    let symlink_ref = Arc::new(Mutex::new(BTreeSet::<String>::new()));
    let unreadable_ref = Arc::new(Mutex::new(BTreeMap::<String, String>::new()));
    let noisy_cb = Arc::clone(&noisy_ref);
    let symlink_cb = Arc::clone(&symlink_ref);
    let unreadable_cb = Arc::clone(&unreadable_ref);
    let root_for_filter = root.clone();

    let walker = builder.filter_entry(move |entry| {
        if entry.depth() == 0 {
            return true;
        }
        let path = entry.path();
        let rel = to_portable_rel(&root_for_filter, path)
            .unwrap_or_else(|| entry.file_name().to_string_lossy().into_owned());
        let name = entry.file_name().to_string_lossy();
        let name_key = normalize_exclude_key(&name);

        // Explicit caller exclusions apply to both files and directories (matching walk_visit).
        if extra_excludes_lower.contains(&name_key) {
            return false;
        }

        // Check symlink_metadata first so Windows NTFS junctions / reparse points are NEVER
        // descended into (preventing `os error 5` / Access Denied).
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if is_symlink_or_reparse_dir(&meta) {
                    if !is_standard_noisy_dir_name(&name)
                        && let Ok(mut guard) = symlink_cb.lock()
                    {
                        guard.insert(rel);
                    }
                    return false;
                }
                if meta.file_type().is_dir() && is_standard_noisy_dir_name(&name) {
                    if !matches!(name_key.as_str(), ".git" | ".hg" | ".svn" | ".bzr")
                        && let Ok(mut guard) = noisy_cb.lock()
                    {
                        guard.insert(rel);
                    }
                    return false;
                }
                true
            }
            Err(err) => {
                if is_standard_noisy_dir_name(&name) || path_contains_noisy_dir(&rel) {
                    if !matches!(name_key.as_str(), ".git" | ".hg" | ".svn" | ".bzr")
                        && let Ok(mut guard) = noisy_cb.lock()
                    {
                        guard.insert(rel);
                    }
                } else if let Ok(mut guard) = unreadable_cb.lock() {
                    guard.insert(rel, classify_io_reason(&err));
                }
                false
            }
        }
    });

    for result in walker.build() {
        match result {
            Ok(entry) => {
                if entry.depth() == 0 {
                    continue;
                }
                let path = entry.path();
                let Some(rel) = to_portable_rel(&root, path) else {
                    continue;
                };
                match fs::symlink_metadata(path) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            skipped_symlinks.insert(rel);
                            continue;
                        }
                        if meta.file_type().is_file() {
                            if files.len() >= options.max_files {
                                truncated = true;
                                break;
                            }
                            files.push(rel);
                        }
                    }
                    Err(err) => {
                        if path_contains_noisy_dir(&rel) {
                            skipped_noisy_dirs.insert(rel);
                        } else {
                            unreadable_map.insert(rel, classify_io_reason(&err));
                        }
                    }
                }
            }
            Err(err) => {
                let rel = extract_error_path(&root, &err);
                if path_contains_noisy_dir(&rel) {
                    skipped_noisy_dirs.insert(rel);
                } else {
                    let reason = err
                        .io_error()
                        .map(classify_io_reason)
                        .unwrap_or_else(|| err.to_string());
                    unreadable_map.insert(rel, reason);
                }
            }
        }
    }

    // Drain filter_entry collectors.
    if let Ok(guard) = noisy_ref.lock() {
        for s in guard.iter() {
            skipped_noisy_dirs.insert(s.clone());
        }
    }
    if let Ok(guard) = symlink_ref.lock() {
        for s in guard.iter() {
            skipped_symlinks.insert(s.clone());
        }
    }
    if let Ok(guard) = unreadable_ref.lock() {
        for (k, v) in guard.iter() {
            unreadable_map.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    files.sort_by(|a, b| compare_ordinal(a, b));

    let mut lang_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut frameworks: BTreeSet<String> = BTreeSet::new();
    let mut managers: BTreeSet<String> = BTreeSet::new();
    let mut source_file_count = 0usize;
    let mut test_file_count = 0usize;
    let mut sampled_code_files = 0usize;
    let mut inline_rust_test_files = 0usize;

    let mut deferred_code_samples: Vec<&str> = Vec::new();
    for rel in &files {
        detect_package_manager_from_path(rel, &mut managers);
        if let Some(lang) = language_for_file(rel) {
            *lang_counts.entry(lang).or_insert(0) += 1;
        }
        let is_test = is_test_file_path(rel);
        if is_test {
            test_file_count += 1;
        } else if is_source_code_path(rel) {
            source_file_count += 1;
        }

        if is_manifest_file(rel) {
            match read_bounded_utf8_text(&root.join(rel), options.max_inspect_bytes) {
                Ok(Some(text)) => {
                    detect_frameworks_from_manifest(rel, &text, &mut frameworks, &mut managers);
                }
                Ok(None) => {}
                Err(err) => {
                    unreadable_map.insert(rel.clone(), classify_io_reason(&err));
                }
            }
            continue;
        }

        let lower = rel.to_ascii_lowercase();
        let is_samplable_code = matches!(
            Path::new(&lower).extension().and_then(|e| e.to_str()),
            Some("js" | "cjs" | "mjs" | "jsx" | "ts" | "cts" | "mts" | "tsx" | "py" | "rs" | "go")
        );
        if is_test && sampled_code_files < MAX_CONTENT_SAMPLE_FILES {
            sampled_code_files += 1;
            let sample_cap = options.max_inspect_bytes.min(64 * 1024);
            match read_bounded_utf8_text(&root.join(rel), sample_cap) {
                Ok(Some(text)) => {
                    let mut inline_rust = false;
                    detect_frameworks_from_code_sample(
                        rel,
                        &text,
                        &mut frameworks,
                        &mut inline_rust,
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    unreadable_map.insert(rel.clone(), classify_io_reason(&err));
                }
            }
        } else if is_samplable_code {
            deferred_code_samples.push(rel.as_str());
        }
    }

    // Sample non-conventionally named code files (e.g. root `test.js`, inline Rust `#[cfg(test)]`)
    // within the remaining bounded sample budget.
    for rel in deferred_code_samples {
        if sampled_code_files >= MAX_CONTENT_SAMPLE_FILES {
            break;
        }
        sampled_code_files += 1;
        let sample_cap = options.max_inspect_bytes.min(64 * 1024);
        match read_bounded_utf8_text(&root.join(rel), sample_cap) {
            Ok(Some(text)) => {
                let mut inline_rust = false;
                detect_frameworks_from_code_sample(rel, &text, &mut frameworks, &mut inline_rust);
                if inline_rust {
                    inline_rust_test_files += 1;
                }
            }
            Ok(None) => {}
            Err(err) => {
                unreadable_map.insert(rel.to_string(), classify_io_reason(&err));
            }
        }
    }

    // Inline Rust `#[cfg(test)]` modules count as tests when no standalone test file exists.
    if inline_rust_test_files > 0 {
        test_file_count += inline_rust_test_files;
    }

    let mut languages: Vec<LanguageStat> = lang_counts
        .into_iter()
        .map(|(name, files)| LanguageStat {
            name: name.to_string(),
            files,
        })
        .collect();
    languages.sort_by(|a, b| {
        b.files
            .cmp(&a.files)
            .then_with(|| compare_ordinal(&a.name, &b.name))
    });

    let unreadable_paths: Vec<SkippedEntry> = unreadable_map
        .into_iter()
        .map(|(path, reason)| SkippedEntry { path, reason })
        .collect();

    Ok(RepositoryScanReport {
        root: root.to_string_lossy().into_owned(),
        file_count: files.len(),
        source_file_count,
        test_file_count,
        files,
        languages,
        detected_test_frameworks: frameworks.into_iter().collect(),
        detected_package_managers: managers.into_iter().collect(),
        has_git,
        has_gitignore,
        skipped_symlinks: skipped_symlinks.into_iter().collect(),
        unreadable_paths,
        skipped_noisy_dirs: skipped_noisy_dirs.into_iter().collect(),
        truncated,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Resilient inventory result for `doctor` / dry-run initialization.
#[derive(Debug, Clone)]
pub struct ResilientDoctorInventory {
    pub files: Vec<String>,
    pub links: Vec<String>,
    pub unreadable_paths: Vec<SkippedEntry>,
}

/// Walks a repository for `doctor` respecting `.gitignore`, `.assertledgerignore`, standard
/// noisy build/venv directories, and caller-provided `excludes`, while isolating symlinks,
/// Windows reparse points, and `PermissionDenied` errors instead of crashing.
pub fn walk_files_resilient(
    root: &Path,
    excludes: &std::collections::HashSet<String>,
) -> Result<ResilientDoctorInventory, String> {
    let extra_excludes_lower: BTreeSet<String> =
        excludes.iter().map(|s| normalize_exclude_key(s)).collect();

    let mut files = Vec::new();
    let mut links = BTreeSet::new();
    let mut unreadable_map: BTreeMap<String, String> = BTreeMap::new();
    let mut spellings: std::collections::HashMap<String, String> = std::collections::HashMap::new();

    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(false)
        .ignore(true)
        .git_ignore(true)
        .git_exclude(true)
        .git_global(false)
        .parents(false)
        .require_git(false)
        .add_custom_ignore_filename(".assertledgerignore")
        .follow_links(false)
        .same_file_system(true)
        .sort_by_file_name(|a, b| compare_ordinal(&a.to_string_lossy(), &b.to_string_lossy()));

    let symlink_ref = Arc::new(Mutex::new(BTreeSet::<String>::new()));
    let unreadable_ref = Arc::new(Mutex::new(BTreeMap::<String, String>::new()));
    let symlink_cb = Arc::clone(&symlink_ref);
    let unreadable_cb = Arc::clone(&unreadable_ref);
    let root_for_filter = root.to_path_buf();

    let walker = builder.filter_entry(move |entry| {
        if entry.depth() == 0 {
            return true;
        }
        let path = entry.path();
        let rel = to_portable_rel(&root_for_filter, path)
            .unwrap_or_else(|| entry.file_name().to_string_lossy().into_owned());
        let name = entry.file_name().to_string_lossy();
        let name_key = normalize_exclude_key(&name);

        // Explicit caller exclusions apply to both files and directories (matching walk_visit).
        if extra_excludes_lower.contains(&name_key) {
            return false;
        }

        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if is_symlink_or_reparse_dir(&meta) {
                    // Always collect non-explicitly-excluded symlinks for link assessment
                    // (even if named like a noisy directory), without descending into them.
                    if let Ok(mut guard) = symlink_cb.lock() {
                        guard.insert(rel);
                    }
                    return false;
                }
                !(meta.file_type().is_dir() && is_standard_noisy_dir_name(&name))
            }
            Err(err) => {
                if !is_standard_noisy_dir_name(&name)
                    && !path_contains_noisy_dir(&rel)
                    && let Ok(mut guard) = unreadable_cb.lock()
                {
                    guard.insert(rel, classify_io_reason(&err));
                }
                false
            }
        }
    });

    for result in walker.build() {
        match result {
            Ok(entry) => {
                if entry.depth() == 0 {
                    continue;
                }
                let path = entry.path();
                let Some(rel) = to_portable_rel(root, path) else {
                    continue;
                };
                let key = crate::common::portable_path_key(&rel)?;
                if let Some(existing) = spellings.get(&key)
                    && existing != &rel
                {
                    return Err("PORTABLE_PATH_COLLISION".to_string());
                }
                spellings.insert(key, rel.clone());
                match fs::symlink_metadata(path) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            links.insert(rel);
                            continue;
                        }
                        if meta.file_type().is_file() {
                            files.push(rel);
                        }
                    }
                    Err(err) => {
                        if !path_contains_noisy_dir(&rel) {
                            unreadable_map.insert(rel, classify_io_reason(&err));
                        }
                    }
                }
            }
            Err(err) => {
                let rel = extract_error_path(root, &err);
                if !path_contains_noisy_dir(&rel) {
                    let reason = err
                        .io_error()
                        .map(classify_io_reason)
                        .unwrap_or_else(|| err.to_string());
                    unreadable_map.insert(rel, reason);
                }
            }
        }
    }

    if let Ok(guard) = symlink_ref.lock() {
        for s in guard.iter() {
            links.insert(s.clone());
        }
    }
    if let Ok(guard) = unreadable_ref.lock() {
        for (k, v) in guard.iter() {
            unreadable_map.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    files.sort_by(|a, b| compare_ordinal(a, b));
    let unreadable_paths = unreadable_map
        .into_iter()
        .map(|(path, reason)| SkippedEntry { path, reason })
        .collect();

    Ok(ResilientDoctorInventory {
        files,
        links: links.into_iter().collect(),
        unreadable_paths,
    })
}
