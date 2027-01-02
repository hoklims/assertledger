//! Workspace-wide Python anti-tampering scanner.
//!
//! Scans declared candidate `.py` sources and all workspace `.py` files (including every
//! `conftest.py` at any depth), rejecting shadow modules (`pytest.py`, `builtins.py`,
//! `sitecustomize.py`, `usercustomize.py`, `_assertledger_pytest_plugin.py`, `.pth` files),
//! symlinks, scan budget overflow, and assertion/lifecycle tampering.

use super::policy::source_shadows_python_assertion_api;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

const WORKSPACE_PY_SCAN_FILE_LIMIT: usize = 4096;

const SKIPPED_ALWAYS_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    "target",
    ".assertledger",
];

const SKIPPED_ROOT_LOCAL_VENV_DIRS: &[&str] = &[".venv", "venv"];

const FORBIDDEN_CANDIDATE_VENV_SEGMENTS: &[&str] =
    &[".venv", "venv", "site-packages", "dist-packages"];

const FORBIDDEN_UNINSPECTABLE_EXTENSIONS: &[&str] = &[
    ".pth", ".pyc", ".pyo", ".pyw", ".so", ".pyd", ".dylib", ".dll", ".pyz", ".pyzw", ".egg",
    ".whl",
];

const FORBIDDEN_SHADOW_FILES: &[&str] = &[
    "pytest.py",
    "builtins.py",
    "_pytest.py",
    "_assertledger_pytest_plugin.py",
    "_assertledger_pytest_runner.py",
    "sitecustomize.py",
    "usercustomize.py",
];

const FORBIDDEN_SHADOW_PACKAGES: &[&str] = &[
    "pytest",
    "builtins",
    "_pytest",
    "_assertledger_pytest_plugin",
    "_assertledger_pytest_runner",
    "sitecustomize",
    "usercustomize",
];

const FORBIDDEN_ROOT_STDLIB_SHADOW_MODULES: &[&str] = &[
    "site",
    "_hashlib",
    "hashlib",
    "hmac",
    "_hmac",
    "_json",
    "json",
    "_signal",
    "signal",
    "_socket",
    "socket",
    "ctypes",
    "_ctypes",
    "fcntl",
    "opcode",
    "posixpath",
    "ntpath",
    "tempfile",
    "atexit",
    "pluggy",
    "unittest",
    "runpy",
    "os",
    "sys",
    "pathlib",
    "threading",
    "subprocess",
    "contextlib",
    "sysconfig",
    "types",
    "gc",
    "functools",
    "operator",
    "posix",
    "asyncio",
    "marshal",
    "importlib",
    "_frozen_importlib",
    "_frozen_importlib_external",
];

fn normalize_rel_key(raw: &str) -> String {
    let cleaned = raw.replace('\\', "/");
    let trimmed = cleaned.trim_start_matches("./");
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

fn is_forbidden_uninspectable_file(name_lower: &str) -> bool {
    FORBIDDEN_UNINSPECTABLE_EXTENSIONS
        .iter()
        .any(|ext| name_lower.ends_with(ext))
}

fn is_forbidden_root_stdlib_shadow(name_lower: &str, is_dir: bool) -> bool {
    let stem = if is_dir {
        name_lower
    } else if let Some(stripped) = name_lower.strip_suffix(".py") {
        stripped
    } else {
        return false;
    };
    FORBIDDEN_ROOT_STDLIB_SHADOW_MODULES.contains(&stem)
}

fn is_forbidden_shadow_entry(name_lower: &str, is_root: bool, is_dir: bool) -> bool {
    if is_root && is_forbidden_root_stdlib_shadow(name_lower, is_dir) {
        return true;
    }
    if is_dir {
        return FORBIDDEN_SHADOW_PACKAGES.contains(&name_lower);
    }
    FORBIDDEN_SHADOW_FILES.contains(&name_lower) || is_forbidden_uninspectable_file(name_lower)
}

fn is_conftest_name(name_lower: &str) -> bool {
    name_lower == "conftest.py"
}

fn candidate_rel_has_forbidden_segment(trimmed_rel: &str) -> bool {
    let mut segments = trimmed_rel.split('/').peekable();
    let mut seg_idx = 0usize;
    while let Some(seg) = segments.next() {
        let is_last = segments.peek().is_none();
        let seg_lower = seg.to_ascii_lowercase();
        let is_root = seg_idx == 0;
        if !is_last && FORBIDDEN_CANDIDATE_VENV_SEGMENTS.contains(&seg_lower.as_str()) {
            return true;
        }
        if is_forbidden_shadow_entry(&seg_lower, is_root, !is_last) {
            return true;
        }
        seg_idx += 1;
    }
    false
}

fn normalize_candidate_set(
    candidate_paths: &[String],
    candidate_sources: &HashMap<String, String>,
) -> HashSet<String> {
    let mut keys = HashSet::with_capacity(candidate_paths.len() + candidate_sources.len());
    for p in candidate_paths {
        keys.insert(normalize_rel_key(p));
    }
    for p in candidate_sources.keys() {
        keys.insert(normalize_rel_key(p));
    }
    keys
}

/// Scans candidate `.py` sources and all workspace `.py` files (including `conftest.py`)
/// and returns `true` (fail closed) if any shadowing, tampering, or forbidden file exists.
#[cfg(test)]
pub(crate) fn workspace_shadows_python_assertion_api(
    workspace: &Path,
    candidate_paths: &[String],
    candidate_sources: &HashMap<String, String>,
) -> bool {
    workspace_shadows_python_assertion_api_with_options(
        workspace,
        candidate_paths,
        candidate_sources,
        false,
    )
}

/// Same as [`workspace_shadows_python_assertion_api`], with explicit control over whether
/// root-level `.venv` / `venv` directories are scanned (`true` in container mode, where the
/// interpreter lives in the immutable image and workspace virtual environments are untrusted).
/// Nested `.venv` / `venv` directories (such as `tests/.venv`) are ALWAYS scanned.
pub(crate) fn workspace_shadows_python_assertion_api_with_options(
    workspace: &Path,
    candidate_paths: &[String],
    candidate_sources: &HashMap<String, String>,
    scan_root_venvs: bool,
) -> bool {
    let cand_keys = normalize_candidate_set(candidate_paths, candidate_sources);

    for rel in candidate_paths {
        let norm_rel = rel.replace('\\', "/");
        let trimmed_rel = norm_rel.trim_start_matches("./");
        if candidate_rel_has_forbidden_segment(trimmed_rel) {
            return true;
        }
    }

    for (rel, content) in candidate_sources {
        let norm_rel = rel.replace('\\', "/");
        let trimmed_rel = norm_rel.trim_start_matches("./");
        let lower_name = trimmed_rel
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if candidate_rel_has_forbidden_segment(trimmed_rel) {
            return true;
        }
        if source_shadows_python_assertion_api(content, is_conftest_name(&lower_name), true) {
            return true;
        }
    }

    if !workspace.is_dir() {
        return false;
    }

    let mut audited_rels: HashSet<String> = candidate_sources
        .keys()
        .map(|k| normalize_rel_key(k))
        .collect();
    let mut stack: Vec<PathBuf> = vec![workspace.to_path_buf()];
    let mut inspected = 0usize;

    while let Some(dir) = stack.pop() {
        let is_root = dir == workspace;
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return true;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let name_lower = name_str.to_ascii_lowercase();
            if SKIPPED_ALWAYS_DIRS.contains(&name_lower.as_str()) {
                continue;
            }
            if is_root
                && !scan_root_venvs
                && SKIPPED_ROOT_LOCAL_VENV_DIRS.contains(&name_lower.as_str())
            {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                return true;
            };
            if assertledger_engine::scan::is_symlink_or_reparse_dir(&meta) {
                return true;
            }
            let ft = meta.file_type();
            if ft.is_dir() {
                if is_forbidden_shadow_entry(&name_lower, is_root, true) {
                    return true;
                }
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            if is_forbidden_shadow_entry(&name_lower, is_root, false) {
                return true;
            }
            if !name_lower.ends_with(".py") {
                continue;
            }
            inspected += 1;
            if inspected > WORKSPACE_PY_SCAN_FILE_LIMIT {
                return true;
            }
            let rel_key = path
                .strip_prefix(workspace)
                .ok()
                .map(|r| normalize_rel_key(&r.to_string_lossy()))
                .unwrap_or_default();
            if !rel_key.is_empty() && !audited_rels.insert(rel_key.clone()) {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(&path) else {
                return true;
            };
            let is_cand = !rel_key.is_empty() && cand_keys.contains(&rel_key);
            if source_shadows_python_assertion_api(&content, is_conftest_name(&name_lower), is_cand)
            {
                return true;
            }
        }
    }
    false
}
