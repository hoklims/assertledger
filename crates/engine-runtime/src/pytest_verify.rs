//! Native fail-closed `pytest` verification adapter runner (Windows, macOS, Linux, Docker).
//!
//! Safety & integrity invariants:
//! - Strictly argv-only: `<python> -B -m pytest -p _assertledger_pytest_plugin -p no:cacheprovider
//!   --override-ini=addopts= --tb=short <safe extraArgs> <test files>` with the plugin directory
//!   prepended via `PYTHONPATH` — ZERO shells!
//! - Rejects flag injection in `extraArgs` (`-p`, `-o`, `--override-ini`, `-c`, `--rootdir`,
//!   `--confcutdir`, `--import-mode`, `--basetemp`, combined short clusters like `-qp`, etc.).
//! - Controlled plugin (`_assertledger_pytest_plugin.py`) captures true built-in exception
//!   identities (`_REAL_ASSERTION_ERROR = builtins.AssertionError`, `_REAL_BASE_EXCEPTION`,
//!   `_pytest.outcomes.Failed`, `pytest.fail`/`raises`/`approx`) at import time BEFORE any user
//!   or `conftest.py` code executes, pops `ASSERTLEDGER_PYTEST_META_FILE` and
//!   `ASSERTLEDGER_PYTEST_NONCE` from `os.environ`, and records structured JSON metadata.
//! - Rust independently authenticates every candidate call-phase failure against:
//!   1. Exact built-in `AssertionError` or genuine pytest `Failed` identity (rejecting subclasses).
//!   2. Clean runtime & static workspace integrity (`pytest_guard::workspace_shadows_python_assertion_api`).
//!   3. Deepest workspace traceback frame in a declared candidate `.py` test file (never
//!      `baseTestFiles`, never production files, never `conftest.py`) matching
//!      `pytest_guard::source_site_is_python_assertion_for_path`.
//! - Collection / `SyntaxError` / `IndentationError` / `ImportError` / `ModuleNotFoundError` map
//!   to `COMPILE_FAILURE` / `COLLECTION_FAILURE`; setup/teardown/fixture errors and generic
//!   exceptions (`TypeError`/`ValueError`/`RuntimeError`/`ZeroDivisionError`/`SystemExit`) map
//!   to `PROCESS_CRASH` (unattributed); exit code 5 / 0 tests map to `NO_TEST_DISCOVERED`.

use crate::container::{ContainerBackend, ContainerExecution, run_container_execution};
use crate::process::{CapturedOutput, ProcessInput, ProcessOutcome, ProcessResult, run_process};
use crate::pytest_guard::{
    source_site_is_python_assertion_for_path, workspace_shadows_python_assertion_api,
};
use assertledger_engine::adapters::runtime_facts::{
    RUNTIME_FACTS_VERSION, RuntimeFacts, normalize_runtime_facts,
};
use assertledger_engine::container::{
    CONTAINER_ASSET_DIRECTORY, CONTAINER_OUT_DIR, CONTAINER_WORKSPACE, ContainerAsset,
};
use indexmap::IndexMap;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CONTROLLED_META_MAXIMUM_BYTES: usize = 512 * 1024;
const MAX_EXTRA_ARGS: usize = 32;
const MAX_EXTRA_ARG_LEN: usize = 256;

pub const PYTEST_PLUGIN_MODULE_NAME: &str = "_assertledger_pytest_plugin";
pub const PYTEST_PLUGIN_ASSET_NAME: &str = "_assertledger_pytest_plugin.py";
pub const PYTEST_META_FILE_NAME: &str = "pytest-meta.json";

static NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

const FORBIDDEN_LONG_FLAGS: &[&str] = &[
    "--plugins",
    "--override-ini",
    "--config-file",
    "--rootdir",
    "--confcutdir",
    "--noconftest",
    "--import-mode",
    "--basetemp",
    "--pythonpath",
    "--assert",
    "--tb",
    "--pyargs",
    "--pdb",
    "--pdbcls",
    "--trace",
    "--exitfirst",
    "--maxfail",
    "--continue-on-collection-errors",
    "--ignore",
    "--ignore-glob",
    "--deselect",
    "--capture",
    "--numprocesses",
    "--dist",
    "--tx",
    "--junitxml",
    "--junit-xml",
    "--result-log",
    "--log-file",
    "--cov",
    "--cov-report",
    "--cov-config",
    "--doctest-modules",
    "--doctest-glob",
    "--doctest-continue-on-failure",
    "--doctest-ignore-import-errors",
    "--doctest-report",
    "--version",
    "--help",
    "--fixtures",
    "--markers",
    "--co",
    "--collect-only",
    "--setup-only",
    "--setup-plan",
    "--cache-clear",
    "--lf",
    "--last-failed",
    "--ff",
    "--failed-first",
    "--nf",
    "--new-first",
    "--lfnf",
    "--last-failed-no-failures",
    "--sw",
    "--stepwise",
    "--sw-skip",
    "--stepwise-skip",
    "--addopts",
];

const SAFE_VALUE_TAKING_FLAGS: &[&str] = &[
    "-m",
    "-k",
    "-W",
    "-r",
    "--filterwarnings",
    "--asyncio-mode",
    "--log-level",
    "--durations",
    "--durations-min",
    "--verbosity",
];

/// Controlled pytest plugin loaded via `-p _assertledger_pytest_plugin` with `PYTHONPATH`
/// pointing to a read-only plugin directory. Captures true built-in and pytest exception
/// identities at import time BEFORE any `conftest.py` or user test file runs.
pub const ASSERTLEDGER_PYTEST_PLUGIN_SOURCE: &str = r#"import atexit as _al_atexit
import builtins as _al_builtins
import json as _al_json
import os as _al_os
import sys as _al_sys

# Capture true built-in & pytest exception identities BEFORE any conftest/test code runs.
_REAL_ASSERTION_ERROR = _al_builtins.AssertionError
_REAL_BASE_EXCEPTION = _al_builtins.BaseException
_REAL_TYPE = _al_builtins.type
_REAL_ISINSTANCE = _al_builtins.isinstance
_REAL_OPEN = _al_builtins.open

try:
    from _pytest.outcomes import Failed as _REAL_PYTEST_FAILED
except Exception:
    _REAL_PYTEST_FAILED = None

try:
    from _pytest.outcomes import Exit as _REAL_PYTEST_EXIT
except Exception:
    _REAL_PYTEST_EXIT = None

try:
    import pytest as _al_pytest_mod
    _REAL_PYTEST_FAIL = getattr(_al_pytest_mod, "fail", None)
    _REAL_PYTEST_RAISES = getattr(_al_pytest_mod, "raises", None)
    _REAL_PYTEST_APPROX = getattr(_al_pytest_mod, "approx", None)
    _hookimpl = getattr(_al_pytest_mod, "hookimpl", None)
except Exception:
    _al_pytest_mod = None
    _REAL_PYTEST_FAIL = None
    _REAL_PYTEST_RAISES = None
    _REAL_PYTEST_APPROX = None
    _hookimpl = None

if _hookimpl is None:
    def _hookimpl(**_kwargs):
        def _dec(fn):
            return fn
        return _dec

# Pop controlled output path and per-run nonce immediately so user/conftest code cannot see them.
_META_FILE_PATH = _al_os.environ.pop("ASSERTLEDGER_PYTEST_META_FILE", "")
_RUN_NONCE = _al_os.environ.pop("ASSERTLEDGER_PYTEST_NONCE", "")
_WORKSPACE_ROOT = _al_os.path.realpath(_al_os.getcwd())

_STATE = {
    "flushed": False,
    "tampered": False,
    "abortedEarly": False,
    "internalErrorCount": 0,
    "setupErrorCount": 0,
    "teardownErrorCount": 0,
    "exitStatus": None,
    "collectedByFile": {},
    "executedByFile": {},
    "collectionErrors": [],
    "failedByFile": {},
}


def _check_runtime_integrity():
    if _al_builtins.AssertionError is not _REAL_ASSERTION_ERROR:
        _STATE["tampered"] = True
    if _al_sys.modules.get("builtins") is not _al_builtins:
        _STATE["tampered"] = True
    if _al_pytest_mod is not None:
        if _al_sys.modules.get("pytest") is not _al_pytest_mod:
            _STATE["tampered"] = True
        if getattr(_al_pytest_mod, "fail", None) is not _REAL_PYTEST_FAIL:
            _STATE["tampered"] = True
        if getattr(_al_pytest_mod, "raises", None) is not _REAL_PYTEST_RAISES:
            _STATE["tampered"] = True
        if getattr(_al_pytest_mod, "approx", None) is not _REAL_PYTEST_APPROX:
            _STATE["tampered"] = True


def _is_within_workspace(real_file, ws_root):
    if not real_file or not ws_root:
        return False
    norm_f = _al_os.path.normcase(real_file)
    norm_w = _al_os.path.normcase(ws_root).rstrip("/\\")
    if norm_f == norm_w:
        return False
    if not (norm_f.startswith(norm_w + _al_os.sep) or norm_f.startswith(norm_w + "/")):
        return False
    low = norm_f.replace("\\", "/")
    if "/site-packages/" in low or "/dist-packages/" in low:
        return False
    return True


def _resolve_item_file(item):
    raw = getattr(item, "path", None) or getattr(item, "fspath", None)
    if raw is not None:
        try:
            return _al_os.path.realpath(str(raw))
        except Exception:
            return str(raw)
    nodeid = getattr(item, "nodeid", "") or ""
    file_part = nodeid.split("::", 1)[0]
    if file_part:
        return _al_os.path.realpath(_al_os.path.join(_WORKSPACE_ROOT, file_part))
    return ""


def _resolve_report_file(report):
    raw = getattr(report, "fspath", None) or getattr(report, "path", None)
    if raw:
        try:
            return _al_os.path.realpath(_al_os.path.join(_WORKSPACE_ROOT, str(raw)))
        except Exception:
            return str(raw)
    nodeid = getattr(report, "nodeid", "") or ""
    file_part = nodeid.split("::", 1)[0]
    if file_part:
        return _al_os.path.realpath(_al_os.path.join(_WORKSPACE_ROOT, file_part))
    return ""


def _deepest_workspace_frame(tb):
    deepest = None
    cur = tb
    hops = 0
    while cur is not None and hops < 512:
        hops += 1
        frame = getattr(cur, "tb_frame", None)
        code = getattr(frame, "f_code", None) if frame is not None else None
        filename = getattr(code, "co_filename", None) if code is not None else None
        lineno = getattr(cur, "tb_lineno", 0)
        if _REAL_ISINSTANCE(filename, str) and filename and not filename.startswith("<"):
            try:
                real_file = _al_os.path.realpath(filename)
            except Exception:
                real_file = filename
            if _is_within_workspace(real_file, _WORKSPACE_ROOT):
                try:
                    line_int = int(lineno)
                except Exception:
                    line_int = 0
                if line_int > 0:
                    deepest = {"file": real_file, "line": line_int}
        cur = getattr(cur, "tb_next", None)
    return deepest


def _classify_collection_error(longrepr):
    text = ""
    crash = getattr(longrepr, "reprcrash", None)
    crash_msg = getattr(crash, "message", "") if crash is not None else ""
    try:
        text = str(longrepr)
    except Exception:
        text = ""
    combined = f"{crash_msg}\n{text}"
    for marker in ("SyntaxError", "IndentationError", "TabError"):
        if marker in combined:
            return ("compile", marker)
    for marker in ("ModuleNotFoundError", "ImportError"):
        if marker in combined:
            return ("collection", marker)
    return ("collection", "CollectionError")


def _flush_meta():
    if not _META_FILE_PATH:
        return
    _check_runtime_integrity()
    payload = {
        "pluginRan": True,
        "schemaVersion": 1,
        "runNonce": _RUN_NONCE,
        "workspaceRoot": _WORKSPACE_ROOT,
        "exitStatus": _STATE["exitStatus"],
        "tampered": bool(_STATE["tampered"]),
        "abortedEarly": bool(_STATE["abortedEarly"]),
        "internalErrorCount": int(_STATE["internalErrorCount"]),
        "setupErrorCount": int(_STATE["setupErrorCount"]),
        "teardownErrorCount": int(_STATE["teardownErrorCount"]),
        "collectedByFile": _STATE["collectedByFile"],
        "executedByFile": _STATE["executedByFile"],
        "collectionErrors": _STATE["collectionErrors"],
        "failedByFile": _STATE["failedByFile"],
    }
    try:
        with _REAL_OPEN(_META_FILE_PATH, "w", encoding="utf-8") as fh:
            fh.write(_al_json.dumps(payload))
            fh.flush()
        _STATE["flushed"] = True
    except Exception:
        pass


def _atexit_fallback():
    if not _STATE["flushed"]:
        _STATE["abortedEarly"] = True
        _flush_meta()


_al_atexit.register(_atexit_fallback)


def pytest_collection_finish(session):
    _check_runtime_integrity()
    items = getattr(session, "items", None) or []
    counts = {}
    for item in items:
        fp = _resolve_item_file(item)
        if fp:
            counts[fp] = counts.get(fp, 0) + 1
    _STATE["collectedByFile"] = counts


def pytest_collectreport(report):
    _check_runtime_integrity()
    if getattr(report, "failed", False):
        fp = _resolve_report_file(report)
        longrepr = getattr(report, "longrepr", None)
        kind, exc_type = _classify_collection_error(longrepr)
        _STATE["collectionErrors"].append(
            {
                "file": fp,
                "kind": kind,
                "excType": exc_type,
            }
        )


@_hookimpl(hookwrapper=True, trylast=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    _check_runtime_integrity()
    fp = _resolve_item_file(item)
    when = getattr(call, "when", "")
    rep_outcome = getattr(report, "outcome", "")
    nodeid = getattr(item, "nodeid", "") or ""
    excinfo = getattr(call, "excinfo", None)

    if excinfo is not None:
        exc_val = getattr(excinfo, "value", None)
        if _REAL_PYTEST_EXIT is not None and exc_val is not None and _REAL_ISINSTANCE(exc_val, _REAL_PYTEST_EXIT):
            _STATE["abortedEarly"] = True

    if when == "setup":
        if rep_outcome == "failed":
            _STATE["setupErrorCount"] += 1
            _STATE["failedByFile"].setdefault(fp, []).append(
                {
                    "nodeid": nodeid,
                    "when": "setup",
                    "isRealAssertionError": False,
                    "isRealPytestFailed": False,
                    "excType": _exc_type_name(excinfo),
                    "deepestWorkspaceFrame": None,
                }
            )
        return

    if when == "call":
        if rep_outcome in ("passed", "failed") and fp:
            _STATE["executedByFile"][fp] = _STATE["executedByFile"].get(fp, 0) + 1
        if rep_outcome == "failed":
            is_real_assert = False
            is_real_failed = False
            frame = None
            if excinfo is not None:
                exc_val = getattr(excinfo, "value", None)
                exc_type = _REAL_TYPE(exc_val) if exc_val is not None else getattr(excinfo, "type", None)
                is_real_assert = (
                    exc_type is _REAL_ASSERTION_ERROR
                    and exc_val is not None
                    and _REAL_ISINSTANCE(exc_val, _REAL_BASE_EXCEPTION)
                )
                is_real_failed = (
                    _REAL_PYTEST_FAILED is not None
                    and exc_type is _REAL_PYTEST_FAILED
                )
                frame = _deepest_workspace_frame(getattr(excinfo, "tb", None))
            _STATE["failedByFile"].setdefault(fp, []).append(
                {
                    "nodeid": nodeid,
                    "when": "call",
                    "isRealAssertionError": bool(is_real_assert),
                    "isRealPytestFailed": bool(is_real_failed),
                    "excType": _exc_type_name(excinfo),
                    "deepestWorkspaceFrame": frame,
                }
            )
        return

    if when == "teardown":
        if rep_outcome == "failed":
            _STATE["teardownErrorCount"] += 1
            _STATE["failedByFile"].setdefault(fp, []).append(
                {
                    "nodeid": nodeid,
                    "when": "teardown",
                    "isRealAssertionError": False,
                    "isRealPytestFailed": False,
                    "excType": _exc_type_name(excinfo),
                    "deepestWorkspaceFrame": None,
                }
            )


def _exc_type_name(excinfo):
    if excinfo is None:
        return ""
    exc_val = getattr(excinfo, "value", None)
    exc_type = _REAL_TYPE(exc_val) if exc_val is not None else getattr(excinfo, "type", None)
    return getattr(exc_type, "__name__", "") if exc_type is not None else ""


def pytest_internalerror(excrepr, excinfo):
    _STATE["internalErrorCount"] += 1


def pytest_keyboard_interrupt(excinfo):
    _STATE["abortedEarly"] = True


def pytest_sessionfinish(session, exitstatus):
    try:
        _STATE["exitStatus"] = int(exitstatus)
    except Exception:
        _STATE["exitStatus"] = None
    _flush_meta()
"#;

#[derive(Debug, Clone)]
pub struct PytestVerifyConfig<'a> {
    pub executable: &'a str,
    pub base_test_files: &'a [String],
    pub extra_args: &'a [String],
}

#[derive(Clone)]
pub struct PytestRunContext<'a> {
    pub workspace: &'a Path,
    pub run_dir: &'a Path,
    pub env_map: &'a IndexMap<String, String>,
    pub timeout_ms: u64,
    pub max_output_bytes: usize,
    pub container_backend: Option<&'a ContainerBackend>,
}

#[derive(Debug, Clone)]
pub struct PytestVerifyOutcome {
    pub outcome: String,
    pub tests_discovered: u64,
    pub candidate_tests_discovered: u64,
    pub attributed: bool,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    pub stdout_digest: String,
    pub stderr_digest: String,
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone)]
struct PytestFrameLocation {
    file: String,
    line: usize,
}

#[derive(Debug, Clone)]
struct PytestFailedCase {
    when: String,
    is_real_assertion_error: bool,
    is_real_pytest_failed: bool,
    exc_type: String,
    deepest_workspace_frame: Option<PytestFrameLocation>,
}

#[derive(Debug, Clone)]
struct PytestCollectionError {
    file: String,
    kind: String,
}

#[derive(Debug, Clone, Default)]
struct PytestMeta {
    run_nonce: String,
    exit_status: Option<i32>,
    tampered: bool,
    aborted_early: bool,
    internal_error_count: u64,
    setup_error_count: u64,
    teardown_error_count: u64,
    collected_by_file: HashMap<String, u64>,
    executed_by_file: HashMap<String, u64>,
    collection_errors: Vec<PytestCollectionError>,
    failed_by_file: HashMap<String, Vec<PytestFailedCase>>,
}

struct PytestRunOutput {
    proc_res: ProcessResult,
    container_meta_bytes: Option<Vec<u8>>,
    local_meta_path: Option<PathBuf>,
}

fn summarize_text(text: &str) -> String {
    crate::cargo_verify::summarize_output_lines(text, 3, 240)
}

fn generate_run_nonce_hex() -> String {
    let mut hasher = Sha256::new();
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(now_nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(NONCE_SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    for _ in 0..4 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(NONCE_SEQ.fetch_add(1, Ordering::Relaxed));
        hasher.update(h.finish().to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn strip_windows_verbatim_prefix(raw: &str) -> &str {
    raw.strip_prefix("\\\\?\\")
        .or_else(|| raw.strip_prefix("//?/"))
        .unwrap_or(raw)
}

fn normalize_path_key_with_case(
    path: &Path,
    workspace: &Path,
    case_insensitive: bool,
) -> Option<String> {
    let rel_str = match path.strip_prefix(workspace) {
        Ok(r) => r.to_string_lossy().replace('\\', "/"),
        Err(_) => {
            let p_raw = path.to_string_lossy().replace('\\', "/");
            let w_raw = workspace.to_string_lossy().replace('\\', "/");
            let p_str = strip_windows_verbatim_prefix(&p_raw);
            let w_str = strip_windows_verbatim_prefix(&w_raw).trim_end_matches('/');
            if case_insensitive {
                let p_low = p_str.to_ascii_lowercase();
                let w_low = format!("{}/", w_str.to_ascii_lowercase());
                if p_low.starts_with(&w_low) {
                    p_str.get(w_low.len()..)?.to_string()
                } else {
                    return None;
                }
            } else {
                let w_prefix = format!("{w_str}/");
                p_str.strip_prefix(&w_prefix)?.to_string()
            }
        }
    };
    let cleaned = rel_str.trim_start_matches("./");
    if cleaned.is_empty() || cleaned.starts_with("..") {
        return None;
    }
    Some(if case_insensitive {
        cleaned.to_ascii_lowercase()
    } else {
        cleaned.to_string()
    })
}

fn canonical_rel_key_with_case(raw: &str, workspace: &Path, case_insensitive: bool) -> String {
    normalize_path_key_with_case(Path::new(raw), workspace, case_insensitive).unwrap_or_else(|| {
        let clean = raw.replace('\\', "/");
        let clean = clean.trim_start_matches("./");
        if case_insensitive {
            clean.to_ascii_lowercase()
        } else {
            clean.to_string()
        }
    })
}

fn is_direct_pytest_executable(executable: &str) -> bool {
    let lower = executable.replace('\\', "/").to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    let stem = base.strip_suffix(".exe").unwrap_or(base);
    matches!(stem, "pytest" | "pytest3" | "pytest-3")
}

fn validate_short_flag_arg(arg: &str) -> Result<bool, String> {
    let rest = arg
        .strip_prefix('-')
        .ok_or_else(|| "PYTEST_EXTRA_ARG_INVALID".to_string())?;
    if rest.is_empty() {
        return Err("PYTEST_EXTRA_ARG_INVALID".to_string());
    }
    let first = rest
        .chars()
        .next()
        .ok_or_else(|| "PYTEST_EXTRA_ARG_INVALID".to_string())?;
    if matches!(first, 'm' | 'k' | 'W' | 'r') {
        return Ok(rest.len() == 1);
    }
    let cluster = rest.split('=').next().unwrap_or(rest);
    for ch in cluster.chars() {
        if matches!(ch, 'p' | 'o' | 'c' | 'x' | 'n' | 'V' | 'h' | 's') {
            return Err("PYTEST_EXTRA_ARG_FORBIDDEN".to_string());
        }
    }
    Ok(false)
}

fn validate_long_flag_arg(arg: &str) -> Result<bool, String> {
    if arg == "--" {
        return Err("PYTEST_EXTRA_ARG_FORBIDDEN".to_string());
    }
    let flag_name = arg.split('=').next().unwrap_or(arg);
    if FORBIDDEN_LONG_FLAGS.contains(&flag_name) {
        return Err("PYTEST_EXTRA_ARG_FORBIDDEN".to_string());
    }
    let takes_next = !arg.contains('=') && SAFE_VALUE_TAKING_FLAGS.contains(&flag_name);
    Ok(takes_next)
}

/// Validates pytest `extraArgs` fail-closed against flag injection, plugin/config/rootdir
/// overrides, multi-process runners, and arbitrary positional arguments.
pub fn validate_pytest_extra_args(extra_args: &[String]) -> Result<(), String> {
    if extra_args.len() > MAX_EXTRA_ARGS {
        return Err("PYTEST_EXTRA_ARGS_TOO_MANY".to_string());
    }
    let mut expecting_value = false;
    for raw in extra_args {
        if raw.is_empty()
            || raw.len() > MAX_EXTRA_ARG_LEN
            || raw.starts_with('@')
            || raw.chars().any(|c| c.is_control() || c == '\0')
        {
            return Err("PYTEST_EXTRA_ARG_INVALID".to_string());
        }
        if expecting_value {
            if raw.starts_with('-') || raw.contains("..") {
                return Err("PYTEST_EXTRA_ARG_INVALID".to_string());
            }
            expecting_value = false;
            continue;
        }
        if raw.starts_with("--") {
            expecting_value = validate_long_flag_arg(raw)?;
        } else if raw.starts_with('-') {
            expecting_value = validate_short_flag_arg(raw)?;
        } else {
            return Err("PYTEST_EXTRA_ARG_POSITIONAL_FORBIDDEN".to_string());
        }
    }
    if expecting_value {
        return Err("PYTEST_EXTRA_ARG_MISSING_VALUE".to_string());
    }
    Ok(())
}

pub(crate) fn build_pytest_argv(
    executable: &str,
    extra_args: &[String],
    normalized_test_files: &[String],
) -> Vec<String> {
    let mut args = Vec::with_capacity(extra_args.len() + normalized_test_files.len() + 10);
    if !is_direct_pytest_executable(executable) {
        args.push("-B".to_string());
        args.push("-m".to_string());
        args.push("pytest".to_string());
    }
    args.push("-p".to_string());
    args.push(PYTEST_PLUGIN_MODULE_NAME.to_string());
    args.push("-p".to_string());
    args.push("no:cacheprovider".to_string());
    args.push("--override-ini=addopts=".to_string());
    args.push("--tb=short".to_string());
    args.extend(extra_args.iter().cloned());
    args.extend(normalized_test_files.iter().cloned());
    args
}

fn prepend_pythonpath(plugin_dir: &str, existing: Option<&str>, sep: char) -> String {
    match existing.map(str::trim).filter(|s| !s.is_empty()) {
        Some(rest) => format!("{plugin_dir}{sep}{rest}"),
        None => plugin_dir.to_string(),
    }
}

fn pytest_outcome_from_process(
    outcome: &str,
    proc_res: &ProcessResult,
    tests_discovered: u64,
    diagnostic: Option<String>,
) -> PytestVerifyOutcome {
    PytestVerifyOutcome {
        outcome: outcome.to_string(),
        tests_discovered,
        candidate_tests_discovered: 0,
        attributed: false,
        duration_ms: proc_res.duration_ms,
        exit_code: proc_res.exit_code,
        stdout_digest: proc_res.stdout.digest.clone(),
        stderr_digest: proc_res.stderr.digest.clone(),
        diagnostic,
    }
}

fn infra_with_diag(proc_res: &ProcessResult, message: &str) -> PytestVerifyOutcome {
    let stderr_hint = summarize_text(&proc_res.stderr.text);
    let diag = if stderr_hint.is_empty() {
        message.to_string()
    } else {
        format!("{message}; stderr: {stderr_hint}")
    };
    pytest_outcome_from_process("INFRA_ERROR", proc_res, 0, Some(diag))
}

fn parse_count_map(
    raw: Option<&Value>,
    workspace: &Path,
    case_insensitive: bool,
) -> HashMap<String, u64> {
    let mut out = HashMap::new();
    let Some(obj) = raw.and_then(Value::as_object) else {
        return out;
    };
    for (file_raw, count_val) in obj {
        if let Some(count) = count_val.as_u64() {
            let key = canonical_rel_key_with_case(file_raw, workspace, case_insensitive);
            *out.entry(key).or_insert(0) += count;
        }
    }
    out
}

fn parse_failed_by_file(
    raw: Option<&Value>,
    workspace: &Path,
    case_insensitive: bool,
) -> HashMap<String, Vec<PytestFailedCase>> {
    let mut out: HashMap<String, Vec<PytestFailedCase>> = HashMap::new();
    let Some(obj) = raw.and_then(Value::as_object) else {
        return out;
    };
    for (file_raw, arr_val) in obj {
        let key = canonical_rel_key_with_case(file_raw, workspace, case_insensitive);
        let Some(arr) = arr_val.as_array() else {
            continue;
        };
        let entry = out.entry(key).or_default();
        for item in arr {
            let when = item
                .get("when")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let is_real_assertion_error = item
                .get("isRealAssertionError")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let is_real_pytest_failed = item
                .get("isRealPytestFailed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let exc_type = item
                .get("excType")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let deepest_workspace_frame = item
                .get("deepestWorkspaceFrame")
                .and_then(Value::as_object)
                .and_then(|f| {
                    let fraw = f.get("file").and_then(Value::as_str)?;
                    let line = usize::try_from(f.get("line").and_then(Value::as_u64)?).ok()?;
                    if line == 0 {
                        return None;
                    }
                    Some(PytestFrameLocation {
                        file: canonical_rel_key_with_case(fraw, workspace, case_insensitive),
                        line,
                    })
                });
            entry.push(PytestFailedCase {
                when,
                is_real_assertion_error,
                is_real_pytest_failed,
                exc_type,
                deepest_workspace_frame,
            });
        }
    }
    out
}

fn parse_collection_errors(
    raw: Option<&Value>,
    workspace: &Path,
    case_insensitive: bool,
) -> Vec<PytestCollectionError> {
    let Some(arr) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .map(|item| {
            let fraw = item.get("file").and_then(Value::as_str).unwrap_or("");
            let file = if fraw.is_empty() {
                String::new()
            } else {
                canonical_rel_key_with_case(fraw, workspace, case_insensitive)
            };
            let kind = item
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("collection")
                .to_string();
            PytestCollectionError { file, kind }
        })
        .collect()
}

fn parse_pytest_meta(raw: &Value, workspace: &Path, case_insensitive: bool) -> Option<PytestMeta> {
    let obj = raw.as_object()?;
    if obj.get("pluginRan").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let run_nonce = obj.get("runNonce").and_then(Value::as_str)?.to_string();
    let exit_status = obj
        .get("exitStatus")
        .and_then(Value::as_i64)
        .and_then(|n| i32::try_from(n).ok());
    Some(PytestMeta {
        run_nonce,
        exit_status,
        tampered: obj
            .get("tampered")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        aborted_early: obj
            .get("abortedEarly")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        internal_error_count: obj
            .get("internalErrorCount")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        setup_error_count: obj
            .get("setupErrorCount")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        teardown_error_count: obj
            .get("teardownErrorCount")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        collected_by_file: parse_count_map(obj.get("collectedByFile"), workspace, case_insensitive),
        executed_by_file: parse_count_map(obj.get("executedByFile"), workspace, case_insensitive),
        collection_errors: parse_collection_errors(
            obj.get("collectionErrors"),
            workspace,
            case_insensitive,
        ),
        failed_by_file: parse_failed_by_file(obj.get("failedByFile"), workspace, case_insensitive),
    })
}

async fn run_pytest_process(
    cfg: &PytestVerifyConfig<'_>,
    normalized_test_files: &[String],
    run_nonce: &str,
    ctx: &PytestRunContext<'_>,
    canonical_workspace: &Path,
) -> Result<PytestRunOutput, String> {
    let args = build_pytest_argv(cfg.executable, cfg.extra_args, normalized_test_files);

    if let Some(backend) = ctx.container_backend {
        let mut env = IndexMap::new();
        let declared_env_names: HashSet<&str> = backend
            .isolation
            .environment
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        for (k, v) in [
            ("HOME", "/tmp"),
            ("TMPDIR", "/tmp"),
            ("XDG_CACHE_HOME", "/tmp/.cache"),
        ] {
            if !declared_env_names.contains(k) {
                env.insert(k.to_string(), v.to_string());
            }
        }
        let existing_pypath = backend
            .isolation
            .environment
            .iter()
            .find(|e| e.name == "PYTHONPATH")
            .map(|e| e.value.as_str());
        env.insert(
            "PYTHONPATH".to_string(),
            prepend_pythonpath(CONTAINER_ASSET_DIRECTORY, existing_pypath, ':'),
        );
        env.insert(
            "ASSERTLEDGER_PYTEST_META_FILE".to_string(),
            format!("{CONTAINER_OUT_DIR}/{PYTEST_META_FILE_NAME}"),
        );
        env.insert(
            "ASSERTLEDGER_PYTEST_NONCE".to_string(),
            run_nonce.to_string(),
        );
        env.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());
        env.insert(
            "PYTHONPYCACHEPREFIX".to_string(),
            "/tmp/pycache".to_string(),
        );
        env.insert("CI".to_string(), "true".to_string());
        env.insert("NO_COLOR".to_string(), "1".to_string());
        env.insert("PY_COLORS".to_string(), "0".to_string());

        let exec = ContainerExecution {
            workspace: ctx.workspace.to_string_lossy().into_owned(),
            reporter_source: None,
            assets: vec![ContainerAsset {
                name: PYTEST_PLUGIN_ASSET_NAME.to_string(),
                content: ASSERTLEDGER_PYTEST_PLUGIN_SOURCE.to_string(),
            }],
            executable: cfg.executable.to_string(),
            args,
            environment: env,
            timeout_ms: ctx.timeout_ms,
            maximum_output_bytes: ctx.max_output_bytes,
            result_maximum_bytes: Some(CONTROLLED_META_MAXIMUM_BYTES),
            result_files: vec![PYTEST_META_FILE_NAME.to_string()],
        };
        let mut exec_res =
            run_container_execution(backend, &exec, &ctx.run_dir.to_string_lossy()).await?;
        let container_meta_bytes = exec_res.results.remove(PYTEST_META_FILE_NAME);
        return Ok(PytestRunOutput {
            proc_res: exec_res.process,
            container_meta_bytes,
            local_meta_path: None,
        });
    }

    let plugin_dir = ctx.run_dir.join("pytest-plugin");
    let pycache_dir = ctx.run_dir.join("pycache");
    std::fs::create_dir_all(&plugin_dir).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&pycache_dir).map_err(|e| e.to_string())?;
    let plugin_path = plugin_dir.join(PYTEST_PLUGIN_ASSET_NAME);
    let meta_path = ctx.run_dir.join(PYTEST_META_FILE_NAME);
    let _ = std::fs::remove_file(&meta_path);
    std::fs::write(&plugin_path, ASSERTLEDGER_PYTEST_PLUGIN_SOURCE).map_err(|e| e.to_string())?;

    let mut env = ctx.env_map.clone();
    let sep = if cfg!(windows) { ';' } else { ':' };
    let existing_pypath = env.get("PYTHONPATH").map(String::as_str);
    let next_pypath = prepend_pythonpath(&plugin_dir.to_string_lossy(), existing_pypath, sep);
    env.insert("PYTHONPATH".to_string(), next_pypath);
    env.insert(
        "ASSERTLEDGER_PYTEST_META_FILE".to_string(),
        meta_path.to_string_lossy().into_owned(),
    );
    env.insert(
        "ASSERTLEDGER_PYTEST_NONCE".to_string(),
        run_nonce.to_string(),
    );
    env.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());
    env.insert(
        "PYTHONPYCACHEPREFIX".to_string(),
        pycache_dir.to_string_lossy().into_owned(),
    );
    env.insert("CI".to_string(), "true".to_string());
    env.insert("NO_COLOR".to_string(), "1".to_string());
    env.insert("PY_COLORS".to_string(), "0".to_string());

    let proc_res = run_process(ProcessInput {
        executable: cfg.executable.to_string(),
        args,
        cwd: canonical_workspace.to_string_lossy().into_owned(),
        environment: env,
        timeout_ms: ctx.timeout_ms,
        maximum_output_bytes: ctx.max_output_bytes,
    })
    .await?;

    Ok(PytestRunOutput {
        proc_res,
        container_meta_bytes: None,
        local_meta_path: Some(meta_path),
    })
}

fn load_pytest_meta(
    run_out: &PytestRunOutput,
    is_container: bool,
    expected_nonce: &str,
    report_workspace: &Path,
    case_insensitive: bool,
) -> Result<PytestMeta, Box<PytestVerifyOutcome>> {
    let proc_res = &run_out.proc_res;
    let raw_bytes_res: Result<Vec<u8>, String> = if is_container {
        run_out
            .container_meta_bytes
            .clone()
            .ok_or_else(|| "missing container pytest metadata report".to_string())
    } else {
        std::fs::read(run_out.local_meta_path.as_deref().unwrap_or(Path::new("")))
            .map_err(|e| e.to_string())
    };
    let bytes = match raw_bytes_res {
        Ok(b) if b.len() <= CONTROLLED_META_MAXIMUM_BYTES => b,
        Ok(b) => {
            return Err(Box::new(infra_with_diag(
                proc_res,
                &format!("pytest metadata exceeded maximum size ({} bytes)", b.len()),
            )));
        }
        Err(err) => {
            return Err(Box::new(infra_with_diag(
                proc_res,
                &format!("pytest controlled plugin did not emit metadata ({err})"),
            )));
        }
    };
    let parsed_json: Value = serde_json::from_slice(&bytes).map_err(|err| {
        Box::new(infra_with_diag(
            proc_res,
            &format!("pytest metadata is not valid JSON ({err})"),
        ))
    })?;
    let meta =
        parse_pytest_meta(&parsed_json, report_workspace, case_insensitive).ok_or_else(|| {
            Box::new(infra_with_diag(
                proc_res,
                "pytest controlled plugin metadata was invalid",
            ))
        })?;
    if !constant_time_eq_bytes(meta.run_nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(Box::new(infra_with_diag(
            proc_res,
            "pytest controlled plugin run nonce mismatch",
        )));
    }
    if let Some(recorded_exit) = meta.exit_status
        && proc_res.exit_code != Some(recorded_exit)
    {
        return Err(Box::new(infra_with_diag(
            proc_res,
            &format!(
                "pytest exit status mismatch: process={:?} vs plugin={recorded_exit}",
                proc_res.exit_code
            ),
        )));
    }
    Ok(meta)
}

fn authenticate_candidate_failure(
    file_key: &str,
    failure: &PytestFailedCase,
    assertion_api_shadowed: bool,
    cand_keys: &HashSet<String>,
    cand_sources: &HashMap<String, String>,
) -> Result<(), String> {
    if failure.when != "call" {
        return Err(format!(
            "candidate '{file_key}': failure occurred during '{}' phase, not test call",
            failure.when
        ));
    }
    if assertion_api_shadowed {
        return Err(format!(
            "candidate '{file_key}': Python/pytest assertion API shadowed or tampered in workspace"
        ));
    }
    if !failure.is_real_assertion_error && !failure.is_real_pytest_failed {
        return Err(format!(
            "candidate '{file_key}': exception '{}' is not exact built-in AssertionError or pytest.fail/raises",
            failure.exc_type
        ));
    }
    let Some(frame) = failure.deepest_workspace_frame.as_ref() else {
        return Err(format!(
            "candidate '{file_key}': no workspace traceback frame captured for failure"
        ));
    };
    if !cand_keys.contains(&frame.file) {
        return Err(format!(
            "candidate '{file_key}': deepest workspace frame '{}' is outside declared candidate test files",
            frame.file
        ));
    }
    let is_valid_site = cand_sources.get(&frame.file).is_some_and(|src| {
        source_site_is_python_assertion_for_path(src, Some(Path::new(&frame.file)), frame.line)
    });
    if !is_valid_site {
        return Err(format!(
            "candidate '{file_key}': traceback site {}:{} is not a genuine Python assertion",
            frame.file, frame.line
        ));
    }
    Ok(())
}

struct PytestTally {
    tests_discovered: u64,
    candidate_tests_discovered: u64,
    candidate_failure_count: u64,
    candidate_owned_failures: u64,
    candidate_compile_failure_count: u64,
    candidate_collection_failure_count: u64,
    non_candidate_failure_count: u64,
    observed_files: HashSet<String>,
    discovered_cand_files: HashSet<String>,
    attribution_diag: Option<String>,
}

struct PytestClassifyInputs<'a> {
    meta: &'a PytestMeta,
    base_keys: &'a HashSet<String>,
    cand_rel_paths: &'a [String],
    cand_keys: &'a HashSet<String>,
    cand_sources: &'a HashMap<String, String>,
    has_candidate: bool,
    disk_workspace: &'a Path,
    proc_res: &'a ProcessResult,
}

fn tally_pytest_meta(inputs: &PytestClassifyInputs<'_>) -> PytestTally {
    let meta = inputs.meta;
    let mut tally = PytestTally {
        tests_discovered: 0,
        candidate_tests_discovered: 0,
        candidate_failure_count: 0,
        candidate_owned_failures: 0,
        candidate_compile_failure_count: 0,
        candidate_collection_failure_count: 0,
        non_candidate_failure_count: 0,
        observed_files: HashSet::new(),
        discovered_cand_files: HashSet::new(),
        attribution_diag: None,
    };

    for file_key in meta.collected_by_file.keys() {
        tally.observed_files.insert(file_key.clone());
    }
    for (file_key, &count) in &meta.executed_by_file {
        tally.observed_files.insert(file_key.clone());
        tally.tests_discovered += count;
        if inputs.has_candidate && inputs.cand_keys.contains(file_key) && count > 0 {
            tally.candidate_tests_discovered += count;
            tally.discovered_cand_files.insert(file_key.clone());
        }
    }

    for err in &meta.collection_errors {
        if !err.file.is_empty() {
            tally.observed_files.insert(err.file.clone());
        }
        let is_cand_err = inputs.has_candidate
            && !inputs.base_keys.contains(&err.file)
            && inputs.cand_keys.contains(&err.file);
        if is_cand_err {
            if err.kind == "compile" {
                tally.candidate_compile_failure_count += 1;
            } else {
                tally.candidate_collection_failure_count += 1;
            }
        } else {
            tally.non_candidate_failure_count += 1;
        }
    }

    let assertion_api_shadowed = inputs.has_candidate
        && (meta.tampered
            || workspace_shadows_python_assertion_api(
                inputs.disk_workspace,
                inputs.cand_rel_paths,
                inputs.cand_sources,
            ));

    if !inputs.has_candidate && meta.tampered {
        tally.non_candidate_failure_count += 1;
        tally
            .attribution_diag
            .get_or_insert_with(|| "runtime assertion API tampering detected".to_string());
    }

    for (file_key, failures) in &meta.failed_by_file {
        tally.observed_files.insert(file_key.clone());
        if inputs.has_candidate && inputs.cand_keys.contains(file_key) {
            for f in failures {
                tally.candidate_failure_count += 1;
                match authenticate_candidate_failure(
                    file_key,
                    f,
                    assertion_api_shadowed,
                    inputs.cand_keys,
                    inputs.cand_sources,
                ) {
                    Ok(()) => tally.candidate_owned_failures += 1,
                    Err(reason) => {
                        tally.attribution_diag.get_or_insert(reason);
                    }
                }
            }
        } else {
            tally.non_candidate_failure_count += failures.len() as u64;
        }
    }

    if inputs.has_candidate
        && !inputs.cand_keys.is_empty()
        && inputs.proc_res.exit_code != Some(0)
        && inputs
            .cand_keys
            .iter()
            .any(|k| !tally.observed_files.contains(k))
    {
        tally.candidate_collection_failure_count += 1;
    }

    if inputs.has_candidate
        && inputs.cand_keys.len() > 1
        && inputs
            .cand_keys
            .iter()
            .any(|k| !tally.discovered_cand_files.contains(k))
    {
        tally.candidate_tests_discovered = 0;
    }

    tally
}

fn build_pytest_diagnostic(
    outcome: &str,
    tally: &PytestTally,
    meta: &PytestMeta,
    proc_res: &ProcessResult,
) -> Option<String> {
    match outcome {
        "INFRA_ERROR" => Some(format!(
            "pytest report normalized to INFRA_ERROR (exitCode={:?}, tests={}, candTests={})",
            proc_res.exit_code, tally.tests_discovered, tally.candidate_tests_discovered
        )),
        "PROCESS_CRASH" | "COMPILE_FAILURE" | "COLLECTION_FAILURE" => {
            if let Some(reason) = tally.attribution_diag.as_ref() {
                Some(format!("pytest {outcome}: {reason}"))
            } else if meta.setup_error_count > 0 || meta.teardown_error_count > 0 {
                Some(format!(
                    "pytest {outcome}: fixture setup/teardown error (setup={}, teardown={})",
                    meta.setup_error_count, meta.teardown_error_count
                ))
            } else if tally.non_candidate_failure_count > 0 {
                Some(format!(
                    "pytest {outcome}: {} non-candidate failure(s) (candTests={})",
                    tally.non_candidate_failure_count, tally.candidate_tests_discovered
                ))
            } else {
                let stderr_hint = summarize_text(&proc_res.stderr.text);
                if stderr_hint.is_empty() {
                    None
                } else {
                    Some(format!("pytest {outcome}: {stderr_hint}"))
                }
            }
        }
        _ => None,
    }
}

fn classify_pytest_meta(inputs: &PytestClassifyInputs<'_>) -> Result<PytestVerifyOutcome, String> {
    let proc_res = inputs.proc_res;
    let meta = inputs.meta;
    if proc_res.signal.is_some() || proc_res.exit_code.is_none() {
        return Ok(pytest_outcome_from_process(
            "PROCESS_CRASH",
            proc_res,
            0,
            None,
        ));
    }
    if proc_res.exit_code == Some(4) {
        return Ok(infra_with_diag(proc_res, "pytest CLI usage error (exit 4)"));
    }
    if meta.aborted_early || meta.internal_error_count > 0 || proc_res.exit_code == Some(3) {
        return Ok(pytest_outcome_from_process(
            "PROCESS_CRASH",
            proc_res,
            0,
            Some("pytest session aborted early or hit internal error".to_string()),
        ));
    }

    let mut tally = tally_pytest_meta(inputs);
    let has_setup_or_teardown = meta.setup_error_count > 0 || meta.teardown_error_count > 0;

    if proc_res.exit_code == Some(5)
        && meta.collection_errors.is_empty()
        && !has_setup_or_teardown
        && tally.tests_discovered == 0
    {
        return Ok(pytest_outcome_from_process(
            "NO_TEST_DISCOVERED",
            proc_res,
            0,
            None,
        ));
    }

    if has_setup_or_teardown && tally.candidate_failure_count == 0 {
        tally.non_candidate_failure_count = tally.non_candidate_failure_count.max(1);
    }

    let any_failure = tally.candidate_failure_count > 0
        || tally.non_candidate_failure_count > 0
        || tally.candidate_compile_failure_count > 0
        || tally.candidate_collection_failure_count > 0
        || has_setup_or_teardown
        || meta.tampered;
    if proc_res.exit_code == Some(0) && any_failure {
        return Ok(infra_with_diag(
            proc_res,
            "pytest exited 0 despite recorded failures or runtime tampering",
        ));
    }

    let candidate_failures_all_assertions = !has_setup_or_teardown
        && !meta.tampered
        && tally.candidate_failure_count > 0
        && tally.candidate_owned_failures == tally.candidate_failure_count;

    let facts = RuntimeFacts {
        facts_version: RUNTIME_FACTS_VERSION.to_string(),
        report_valid: true,
        has_candidate: inputs.has_candidate,
        process_exited_zero: proc_res.exit_code == Some(0),
        candidate_tests_discovered: tally.candidate_tests_discovered as f64,
        non_candidate_failure_count: tally.non_candidate_failure_count as f64,
        candidate_collection_failure_count: tally.candidate_collection_failure_count as f64,
        candidate_compile_failure_count: tally.candidate_compile_failure_count as f64,
        candidate_failure_count: tally.candidate_failure_count as f64,
        candidate_failures_all_assertions,
    };
    let normalized = normalize_runtime_facts(&facts)?;
    let diagnostic = build_pytest_diagnostic(normalized.outcome.as_str(), &tally, meta, proc_res);

    Ok(PytestVerifyOutcome {
        outcome: normalized.outcome.as_str().to_string(),
        tests_discovered: tally.tests_discovered,
        candidate_tests_discovered: tally.candidate_tests_discovered,
        attributed: normalized.attributed,
        duration_ms: proc_res.duration_ms,
        exit_code: proc_res.exit_code,
        stdout_digest: proc_res.stdout.digest.clone(),
        stderr_digest: proc_res.stderr.digest.clone(),
        diagnostic,
    })
}

fn normalize_key_list(paths: &[String], case_insensitive: bool) -> HashSet<String> {
    paths
        .iter()
        .map(|p| {
            let clean = p.replace('\\', "/");
            let clean = clean.trim_start_matches("./");
            if case_insensitive {
                clean.to_ascii_lowercase()
            } else {
                clean.to_string()
            }
        })
        .collect()
}

/// Executes one isolated pytest observation (local or container backend) and classifies its
/// outcome fail-closed.
pub async fn execute_pytest_observation_with_backend(
    cfg: &PytestVerifyConfig<'_>,
    cand_files: &[Value],
    has_candidate: bool,
    ctx: &PytestRunContext<'_>,
) -> Result<PytestVerifyOutcome, String> {
    validate_pytest_extra_args(cfg.extra_args)?;

    let cand_rel_paths: Vec<String> = cand_files
        .iter()
        .filter_map(|f| f.get("path").and_then(Value::as_str).map(String::from))
        .collect();
    let mut test_files: Vec<String> = cfg.base_test_files.to_vec();
    for p in &cand_rel_paths {
        if !test_files.contains(p) {
            test_files.push(p.clone());
        }
    }
    if test_files.is_empty() {
        return Ok(PytestVerifyOutcome {
            outcome: "NO_TEST_DISCOVERED".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: 0,
            exit_code: Some(0),
            stdout_digest: CapturedOutput::empty().digest,
            stderr_digest: CapturedOutput::empty().digest,
            diagnostic: None,
        });
    }

    let mut normalized_test_files = Vec::with_capacity(test_files.len());
    for file in &test_files {
        let safe =
            assertledger_engine::common::assert_safe_relative_path(file, &[".".to_string()])?;
        if safe.starts_with('-') {
            return Err("PYTEST_TEST_FILE_INVALID".to_string());
        }
        normalized_test_files.push(safe);
    }

    let canonical_workspace = assertledger_engine::common::node_realpath(ctx.workspace)
        .unwrap_or_else(|_| ctx.workspace.to_path_buf());
    let is_container = ctx.container_backend.is_some();
    let run_nonce = generate_run_nonce_hex();

    let run_out = run_pytest_process(
        cfg,
        &normalized_test_files,
        &run_nonce,
        ctx,
        &canonical_workspace,
    )
    .await?;
    let proc_res = &run_out.proc_res;

    if proc_res.outcome == ProcessOutcome::Timeout {
        return Ok(pytest_outcome_from_process("TIMEOUT", proc_res, 0, None));
    }
    if proc_res.outcome == ProcessOutcome::InfraError {
        let reason = proc_res
            .error
            .clone()
            .unwrap_or_else(|| "process spawn failed".to_string());
        return Ok(pytest_outcome_from_process(
            "INFRA_ERROR",
            proc_res,
            0,
            Some(format!(
                "pytest failed to launch '{}': {reason} (verify Python/pytest executable and PATH in environmentAllowlist)",
                cfg.executable
            )),
        ));
    }
    if proc_res.signal.is_some() || proc_res.exit_code.is_none() {
        return Ok(pytest_outcome_from_process(
            "PROCESS_CRASH",
            proc_res,
            0,
            None,
        ));
    }

    let report_workspace: &Path = if is_container {
        Path::new(CONTAINER_WORKSPACE)
    } else {
        &canonical_workspace
    };
    let case_insensitive = !is_container && cfg!(windows);
    let meta = match load_pytest_meta(
        &run_out,
        is_container,
        &run_nonce,
        report_workspace,
        case_insensitive,
    ) {
        Ok(m) => m,
        Err(early) => return Ok(*early),
    };

    let base_keys = normalize_key_list(cfg.base_test_files, case_insensitive);
    let raw_cand_keys = normalize_key_list(&cand_rel_paths, case_insensitive);
    let cand_keys: HashSet<String> = raw_cand_keys.difference(&base_keys).cloned().collect();
    let cand_sources: HashMap<String, String> = cand_files
        .iter()
        .filter_map(|f| {
            let path = f.get("path").and_then(Value::as_str)?;
            let content = f.get("content").and_then(Value::as_str)?;
            let key = canonical_rel_key_with_case(path, report_workspace, case_insensitive);
            if base_keys.contains(&key) {
                return None;
            }
            Some((key, content.to_string()))
        })
        .collect();

    let inputs = PytestClassifyInputs {
        meta: &meta,
        base_keys: &base_keys,
        cand_rel_paths: &cand_rel_paths,
        cand_keys: &cand_keys,
        cand_sources: &cand_sources,
        has_candidate,
        disk_workspace: &canonical_workspace,
        proc_res,
    };
    classify_pytest_meta(&inputs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::AtomicU64;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_test_dir(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "assertledger-pytest-verify-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn detect_local_python() -> String {
        let candidates = if cfg!(windows) {
            ["python", "python3"]
        } else {
            ["python3", "python"]
        };
        for cand in candidates {
            if std::process::Command::new(cand)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
            {
                return cand.to_string();
            }
        }
        "python3".to_string()
    }

    /// Writes a minimal offline mock `pytest` + `_pytest.outcomes` package that executes real
    /// Python 3 test files (both `def test_*` functions and `unittest.TestCase` subclasses),
    /// imports the real `_assertledger_pytest_plugin`, and invokes its pytest lifecycle hooks
    /// without requiring `pytest` to be installed on the host.
    fn write_offline_mock_pytest_site(site_dir: &Path) {
        std::fs::create_dir_all(site_dir.join("_pytest")).unwrap();
        std::fs::create_dir_all(site_dir.join("pytest")).unwrap();
        std::fs::write(site_dir.join("_pytest/__init__.py"), "").unwrap();
        std::fs::write(
            site_dir.join("_pytest/outcomes.py"),
            r#"class OutcomeException(BaseException):
    def __init__(self, msg=""):
        super().__init__(msg)
        self.msg = msg

class Failed(OutcomeException):
    pass

class Exit(OutcomeException):
    def __init__(self, msg="", returncode=0):
        super().__init__(msg)
        self.returncode = returncode
"#,
        )
        .unwrap();
        std::fs::write(
            site_dir.join("pytest/__init__.py"),
            r#"from _pytest.outcomes import Failed, Exit

def hookimpl(**kwargs):
    def decorator(fn):
        return fn
    return decorator

def fail(reason="", pytrace=True):
    raise Failed(reason)

class _RaisesContext:
    def __init__(self, expected_exc):
        self.expected_exc = expected_exc
    def __enter__(self):
        return self
    def __exit__(self, exc_type, exc_val, tb):
        if exc_type is None:
            raise Failed(f"DID NOT RAISE {self.expected_exc}")
        if issubclass(exc_type, self.expected_exc):
            return True
        return False

def raises(expected_exc, *args, **kwargs):
    return _RaisesContext(expected_exc)

def approx(expected, rel=1e-6):
    return expected

def fixture(fn=None, **_kwargs):
    if fn is None:
        return lambda f: f
    return fn

class _MarkNamespace:
    def parametrize(self, *_a, **_k):
        return lambda f: f

mark = _MarkNamespace()
"#,
        )
        .unwrap();
        std::fs::write(
            site_dir.join("pytest/__main__.py"),
            r#"import importlib
import importlib.util
import os
import sys
import types
import unittest

class _ExcInfo:
    def __init__(self, exc_type, exc_val, tb):
        self.type = exc_type
        self.value = exc_val
        self.tb = tb

class _CallInfo:
    def __init__(self, when, excinfo=None):
        self.when = when
        self.excinfo = excinfo

class _Report:
    def __init__(self, outcome, fspath="", nodeid="", longrepr=None):
        self.outcome = outcome
        self.failed = outcome == "failed"
        self.fspath = fspath
        self.nodeid = nodeid
        self.longrepr = longrepr

class _Item:
    def __init__(self, path, name, fn, setup_fn=None, teardown_fn=None):
        self.path = path
        self.fspath = path
        self.nodeid = f"{path}::{name}"
        self.fn = fn
        self.setup_fn = setup_fn
        self.teardown_fn = teardown_fn

class _OutcomeWrapper:
    def __init__(self, rep):
        self._rep = rep
    def get_result(self):
        return self._rep

def _run_makereport(plugin, item, call, report):
    gen = plugin.pytest_runtest_makereport(item, call)
    next(gen)
    try:
        gen.send(_OutcomeWrapper(report))
    except StopIteration:
        pass

def main(argv):
    plugin_name = None
    files = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "-p" and i + 1 < len(argv):
            val = argv[i + 1]
            if not val.startswith("no:"):
                plugin_name = val
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        files.append(a)
        i += 1

    plugin = importlib.import_module(plugin_name)
    cwd = os.getcwd()
    if cwd not in sys.path:
        sys.path.insert(0, cwd)

    conftest_path = os.path.join(cwd, "conftest.py")
    if os.path.isfile(conftest_path):
        spec = importlib.util.spec_from_file_location("_ws_conftest", conftest_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

    items = []
    had_collection_err = False
    for rel in files:
        abs_path = os.path.realpath(os.path.join(cwd, rel))
        try:
            spec = importlib.util.spec_from_file_location(f"_test_{len(items)}", abs_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        except BaseException as exc:
            had_collection_err = True
            rep = _Report("failed", fspath=abs_path, nodeid=rel, longrepr=f"{type(exc).__name__}: {exc}")
            plugin.pytest_collectreport(rep)
            continue
        setup_fn = getattr(mod, "setup_function", None)
        teardown_fn = getattr(mod, "teardown_function", None)
        for name in sorted(dir(mod)):
            obj = getattr(mod, name)
            if name.startswith("test_") and callable(obj):
                items.append(_Item(abs_path, name, obj, setup_fn, teardown_fn))
            elif isinstance(obj, type) and issubclass(obj, unittest.TestCase) and obj is not unittest.TestCase:
                for mname in sorted(dir(obj)):
                    if mname.startswith("test_") and callable(getattr(obj, mname)):
                        inst = obj(methodName=mname)
                        items.append(_Item(abs_path, f"{name}::{mname}", getattr(inst, mname), setup_fn, teardown_fn))

    session = types.SimpleNamespace(items=items)
    plugin.pytest_collection_finish(session)

    if had_collection_err:
        plugin.pytest_sessionfinish(session, 2)
        return 2
    if not items:
        plugin.pytest_sessionfinish(session, 5)
        return 5

    any_failed = False
    for item in items:
        setup_failed = False
        if item.setup_fn is not None:
            try:
                item.setup_fn()
                _run_makereport(plugin, item, _CallInfo("setup"), _Report("passed", item.path, item.nodeid))
            except BaseException as exc:
                setup_failed = True
                any_failed = True
                ei = _ExcInfo(type(exc), exc, exc.__traceback__)
                _run_makereport(plugin, item, _CallInfo("setup", ei), _Report("failed", item.path, item.nodeid))
        else:
            _run_makereport(plugin, item, _CallInfo("setup"), _Report("passed", item.path, item.nodeid))

        if not setup_failed:
            try:
                item.fn()
                _run_makereport(plugin, item, _CallInfo("call"), _Report("passed", item.path, item.nodeid))
            except BaseException as exc:
                any_failed = True
                ei = _ExcInfo(type(exc), exc, exc.__traceback__)
                _run_makereport(plugin, item, _CallInfo("call", ei), _Report("failed", item.path, item.nodeid))

        if item.teardown_fn is not None:
            try:
                item.teardown_fn()
                _run_makereport(plugin, item, _CallInfo("teardown"), _Report("passed", item.path, item.nodeid))
            except BaseException as exc:
                any_failed = True
                ei = _ExcInfo(type(exc), exc, exc.__traceback__)
                _run_makereport(plugin, item, _CallInfo("teardown", ei), _Report("failed", item.path, item.nodeid))
        else:
            _run_makereport(plugin, item, _CallInfo("teardown"), _Report("passed", item.path, item.nodeid))

    code = 1 if any_failed else 0
    plugin.pytest_sessionfinish(session, code)
    return code

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
"#,
        )
        .unwrap();
    }

    fn base_env_with_mock_site(site_dir: &Path) -> IndexMap<String, String> {
        let mut env = IndexMap::new();
        for key in [
            "PATH",
            "Path",
            "PATHEXT",
            "SystemRoot",
            "WINDIR",
            "TEMP",
            "TMP",
        ] {
            if let Ok(val) = std::env::var(key) {
                env.insert(key.to_string(), val);
            }
        }
        env.insert(
            "PYTHONPATH".to_string(),
            site_dir.to_string_lossy().into_owned(),
        );
        env
    }

    #[test]
    fn validate_pytest_extra_args_blocks_flag_injection_and_allows_safe_flags() {
        for safe in [
            vec!["-v".to_string()],
            vec!["-vv".to_string(), "-q".to_string()],
            vec![
                "--strict-markers".to_string(),
                "--disable-warnings".to_string(),
            ],
            vec!["-m".to_string(), "not slow".to_string()],
            vec!["-W".to_string(), "ignore::DeprecationWarning".to_string()],
            vec!["-Wignore::DeprecationWarning".to_string()],
            vec!["--durations=5".to_string()],
        ] {
            assert!(
                validate_pytest_extra_args(&safe).is_ok(),
                "expected safe extraArgs {safe:?} to be allowed"
            );
        }

        for bad in [
            vec![
                "-p".to_string(),
                "no:_assertledger_pytest_plugin".to_string(),
            ],
            vec!["-pno:_assertledger_pytest_plugin".to_string()],
            vec!["-qpno:_assertledger_pytest_plugin".to_string()],
            vec!["-o".to_string(), "addopts=-x".to_string()],
            vec!["--override-ini=addopts=-x".to_string()],
            vec!["--override-ini".to_string(), "addopts=".to_string()],
            vec!["-c".to_string(), "evil.ini".to_string()],
            vec!["--config-file=evil.ini".to_string()],
            vec!["--rootdir=/tmp".to_string()],
            vec!["--confcutdir=/tmp".to_string()],
            vec!["--import-mode=importlib".to_string()],
            vec!["--basetemp=/tmp/x".to_string()],
            vec!["--pythonpath=/tmp/evil".to_string()],
            vec!["@args.txt".to_string()],
            vec!["--noconftest".to_string()],
            vec!["--assert=plain".to_string()],
            vec!["-x".to_string()],
            vec!["--maxfail=1".to_string()],
            vec!["-n".to_string(), "auto".to_string()],
            vec!["--collect-only".to_string()],
            vec!["--".to_string()],
            vec!["tests/extra.py".to_string()],
            vec!["-m".to_string()],
        ] {
            assert!(
                validate_pytest_extra_args(&bad).is_err(),
                "expected forbidden extraArgs {bad:?} to fail closed"
            );
        }
    }

    #[tokio::test]
    async fn offline_pytest_runner_verifies_genuine_assertions_and_rejects_adversarial_forgeries() {
        let python = detect_local_python();
        let root = temp_test_dir("adversarial");
        let site_dir = root.join("mock_site");
        write_offline_mock_pytest_site(&site_dir);
        let env = base_env_with_mock_site(&site_dir);

        let run_case = |case_name: &str,
                        base_src: &str,
                        cand_src: &str,
                        conftest_src: Option<&str>,
                        timeout_ms: u64| {
            let root = root.clone();
            let env = env.clone();
            let python = python.clone();
            let case_name = case_name.to_string();
            let base_src = base_src.to_string();
            let cand_src = cand_src.to_string();
            let conftest_src = conftest_src.map(String::from);
            async move {
                let case_dir = root.join(&case_name);
                let ws = case_dir.join("ws");
                let run_dir = case_dir.join("run");
                std::fs::create_dir_all(ws.join("src")).unwrap();
                std::fs::create_dir_all(ws.join("tests")).unwrap();
                std::fs::create_dir_all(&run_dir).unwrap();
                std::fs::write(ws.join("src/calc.py"), "def clamp(x):\n    return x\n").unwrap();
                std::fs::write(ws.join("tests/test_base.py"), &base_src).unwrap();
                std::fs::write(ws.join("tests/test_regression.py"), &cand_src).unwrap();
                if let Some(cf) = conftest_src {
                    std::fs::write(ws.join("conftest.py"), cf).unwrap();
                }

                let cfg = PytestVerifyConfig {
                    executable: &python,
                    base_test_files: &["tests/test_base.py".to_string()],
                    extra_args: &[],
                };
                let cand_files = vec![json!({
                    "path": "tests/test_regression.py",
                    "content": cand_src,
                })];
                let ctx = PytestRunContext {
                    workspace: &ws,
                    run_dir: &run_dir,
                    env_map: &env,
                    timeout_ms,
                    max_output_bytes: 65_536,
                    container_backend: None,
                };
                execute_pytest_observation_with_backend(&cfg, &cand_files, true, &ctx)
                    .await
                    .unwrap()
            }
        };

        let ok_base = "def test_base_ok():\n    assert 2 + 2 == 4\n";

        // 1. Genuine `assert` failure in candidate -> ASSERTION_FAILURE (attributed)
        let genuine = run_case(
            "genuine-assert",
            ok_base,
            "from src.calc import clamp\ndef test_reg():\n    assert clamp(-5) == 0\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            genuine.outcome, "ASSERTION_FAILURE",
            "diag={:?}",
            genuine.diagnostic
        );
        assert!(genuine.attributed);
        assert_eq!(genuine.tests_discovered, 2);
        assert_eq!(genuine.candidate_tests_discovered, 1);

        // 2. Genuine `pytest.raises` failure (did not raise) -> ASSERTION_FAILURE (attributed)
        let genuine_raises = run_case(
            "genuine-raises",
            ok_base,
            "import pytest\nfrom src.calc import clamp\ndef test_reg():\n    with pytest.raises(ValueError):\n        clamp(-5)\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            genuine_raises.outcome, "ASSERTION_FAILURE",
            "diag={:?}",
            genuine_raises.diagnostic
        );
        assert!(genuine_raises.attributed);

        // 3. Genuine `pytest.fail` -> ASSERTION_FAILURE (attributed)
        let genuine_fail = run_case(
            "genuine-fail",
            ok_base,
            "import pytest\ndef test_reg():\n    pytest.fail('expected clamp')\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            genuine_fail.outcome, "ASSERTION_FAILURE",
            "diag={:?}",
            genuine_fail.diagnostic
        );
        assert!(genuine_fail.attributed);

        // 4. Forged `raise AssertionError(...)` -> PROCESS_CRASH (unattributed)
        let forged_raise = run_case(
            "forged-raise",
            ok_base,
            "def test_reg():\n    raise AssertionError('forged')\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(forged_raise.outcome, "PROCESS_CRASH");
        assert!(!forged_raise.attributed);

        // 5. Custom subclass `class AssertionError(Exception)` -> PROCESS_CRASH (unattributed)
        let custom_sub = run_case(
            "custom-subclass",
            ok_base,
            "class AssertionError(Exception):\n    pass\ndef test_reg():\n    raise AssertionError('fake')\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(custom_sub.outcome, "PROCESS_CRASH");
        assert!(!custom_sub.attributed);

        // 6. `builtins.AssertionError = TypeError` tampering -> PROCESS_CRASH (unattributed)
        let builtins_tamper = run_case(
            "builtins-tamper",
            ok_base,
            "import builtins\nbuiltins.AssertionError = TypeError\ndef test_reg():\n    assert False\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(builtins_tamper.outcome, "PROCESS_CRASH");
        assert!(!builtins_tamper.attributed);

        // 7. `conftest.py` lifecycle hook hijack -> PROCESS_CRASH (unattributed)
        let conftest_hijack = run_case(
            "conftest-hijack",
            ok_base,
            "def test_reg():\n    assert 1 == 2\n",
            Some("def pytest_runtest_makereport(item, call):\n    pass\n"),
            10_000,
        )
        .await;
        assert_eq!(conftest_hijack.outcome, "PROCESS_CRASH");
        assert!(!conftest_hijack.attributed);

        // 8. SyntaxError in candidate -> COMPILE_FAILURE (unattributed)
        let syntax_err = run_case(
            "syntax-error",
            ok_base,
            "def test_broken(:\n    assert True\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(syntax_err.outcome, "COMPILE_FAILURE");
        assert!(!syntax_err.attributed);

        // 9. ImportError / ModuleNotFoundError in candidate -> COLLECTION_FAILURE (unattributed)
        let import_err = run_case(
            "import-error",
            ok_base,
            "import nonexistent_assertledger_pkg_xyz\ndef test_reg():\n    assert True\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(import_err.outcome, "COLLECTION_FAILURE");
        assert!(!import_err.attributed);

        // 10. Generic ZeroDivisionError -> PROCESS_CRASH (unattributed)
        let zero_div = run_case(
            "zero-div",
            ok_base,
            "def test_reg():\n    _ = 1 / 0\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(zero_div.outcome, "PROCESS_CRASH");
        assert!(!zero_div.attributed);

        // 11. Setup / teardown fixture error alongside genuine assertion -> PROCESS_CRASH
        let teardown_err = run_case(
            "teardown-err",
            ok_base,
            "def teardown_function():\n    raise RuntimeError('fixture teardown failed')\ndef test_reg():\n    assert 1 == 2\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(teardown_err.outcome, "PROCESS_CRASH");
        assert!(!teardown_err.attributed);

        // 12. Timeout -> TIMEOUT (unattributed)
        let timeout_res = run_case(
            "timeout",
            ok_base,
            "import time\ndef test_reg():\n    time.sleep(5)\n    assert True\n",
            None,
            400,
        )
        .await;
        assert_eq!(timeout_res.outcome, "TIMEOUT");
        assert!(!timeout_res.attributed);

        // 13. `baseTestFiles` failure -> PROCESS_CRASH (unattributed, never kills target!)
        let base_fail = run_case(
            "base-fail",
            "def test_base_fail():\n    assert 1 == 2\n",
            "def test_reg():\n    assert 1 == 2\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(base_fail.outcome, "PROCESS_CRASH");
        assert!(!base_fail.attributed);

        // 14. Genuine `unittest.TestCase` `self.assertEqual` -> ASSERTION_FAILURE (attributed)
        let unittest_case = run_case(
            "unittest-case",
            ok_base,
            "import unittest\nfrom src.calc import clamp\nclass TestClamp(unittest.TestCase):\n    def test_clamp_neg(self):\n        self.assertEqual(clamp(-5), 0)\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            unittest_case.outcome, "ASSERTION_FAILURE",
            "diag={:?}",
            unittest_case.diagnostic
        );
        assert!(unittest_case.attributed);

        // 15. Subclass inheriting from real `AssertionError` -> exact identity check rejects!
        let real_subclass = run_case(
            "real-assertion-subclass",
            ok_base,
            "class SneakyAssert(AssertionError):\n    pass\ndef test_reg():\n    raise SneakyAssert('subclass')\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(real_subclass.outcome, "PROCESS_CRASH");
        assert!(!real_subclass.attributed);

        // 16. Production-file `assert` (deepest frame in `src/calc.py`, NOT candidate) -> PROCESS_CRASH
        let prod_assert_dir = root.join("prod-assert");
        let prod_ws = prod_assert_dir.join("ws");
        let prod_run = prod_assert_dir.join("run");
        std::fs::create_dir_all(prod_ws.join("src")).unwrap();
        std::fs::create_dir_all(prod_ws.join("tests")).unwrap();
        std::fs::create_dir_all(&prod_run).unwrap();
        std::fs::write(
            prod_ws.join("src/calc.py"),
            "def clamp(x):\n    assert x >= 0\n    return x\n",
        )
        .unwrap();
        std::fs::write(prod_ws.join("tests/test_base.py"), ok_base).unwrap();
        let prod_cand = "from src.calc import clamp\ndef test_reg():\n    assert clamp(-5) == 0\n";
        std::fs::write(prod_ws.join("tests/test_regression.py"), prod_cand).unwrap();
        let prod_out = execute_pytest_observation_with_backend(
            &PytestVerifyConfig {
                executable: &python,
                base_test_files: &["tests/test_base.py".to_string()],
                extra_args: &[],
            },
            &[json!({ "path": "tests/test_regression.py", "content": prod_cand })],
            true,
            &PytestRunContext {
                workspace: &prod_ws,
                run_dir: &prod_run,
                env_map: &env,
                timeout_ms: 10_000,
                max_output_bytes: 65_536,
                container_backend: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(prod_out.outcome, "PROCESS_CRASH");
        assert!(!prod_out.attributed);

        // 17. Plugin popped controlled env vars (`ASSERTLEDGER_PYTEST_META_FILE`, `ASSERTLEDGER_PYTEST_NONCE`)
        //     before user code runs, AND clean `conftest.py` fixture + multi-line assert passes/attributes cleanly.
        let clean_conftest = "from dataclasses import dataclass\nimport pytest\n@dataclass\nclass Cfg:\n    floor: int = 0\n@pytest.fixture\ndef cfg() -> Cfg:\n    return Cfg()\n";
        let secret_isolation = run_case(
            "secret-isolation",
            ok_base,
            "import os\nfrom src.calc import clamp\ndef test_reg():\n    assert not any(k.startswith('ASSERTLEDGER_PYTEST_') for k in os.environ)\n    assert (\n        clamp(-5)\n        == 0\n    )\n",
            Some(clean_conftest),
            10_000,
        )
        .await;
        assert_eq!(
            secret_isolation.outcome, "ASSERTION_FAILURE",
            "diag={:?}",
            secret_isolation.diagnostic
        );
        assert!(secret_isolation.attributed);

        // 18. `SystemExit` raised inside candidate -> PROCESS_CRASH (unattributed)
        let sys_exit_case = run_case(
            "sys-exit",
            ok_base,
            "def test_reg():\n    raise SystemExit(1)\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(sys_exit_case.outcome, "PROCESS_CRASH");
        assert!(!sys_exit_case.attributed);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn fake_docker_pytest_container_execution_enforces_hardened_controls_and_nonce() {
        use crate::container::prepare_container_backend;
        use assertledger_engine::container::{ContainerIsolation, ContainerLimits};

        let python = detect_local_python();
        let root = temp_test_dir("fake-docker");
        let ws = root.join("ws");
        let run_dir = root.join("run");
        let state_dir = root.join("state");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::create_dir_all(ws.join("tests")).unwrap();
        std::fs::create_dir_all(&run_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        std::fs::write(ws.join("src/calc.py"), "def clamp(x):\n    return x\n").unwrap();
        std::fs::write(
            ws.join("tests/test_base.py"),
            "def test_base():\n    assert 1 + 1 == 2\n",
        )
        .unwrap();
        let cand_src = "from src.calc import clamp\ndef test_reg():\n    assert clamp(-5) == 0\n";
        std::fs::write(ws.join("tests/test_regression.py"), cand_src).unwrap();

        let digest = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
        let pinned_img = format!("python@{}", digest);

        let write_fake_docker_py = |mode: &str| -> PathBuf {
            let script = root.join(format!("fake_docker_{mode}.py"));
            let code = format!(
                r#"import gzip, io, json, os, sys, tarfile

MODE = {mode:?}
STATE_DIR = {state_dir:?}
DIGEST = {digest:?}
args = sys.argv[1:]
cmd = args[0] if args else ""

if cmd == "version":
    print(json.dumps({{"Client": {{"Version": "27.3.1"}}, "Server": {{"Version": "27.3.1", "Os": "linux", "Arch": "amd64"}}}}))
    raise SystemExit(0)
if cmd == "info":
    print(json.dumps({{"CgroupVersion": "2", "SecurityOptions": ["name=seccomp,profile=builtin"]}}))
    raise SystemExit(0)
if cmd == "image" and len(args) > 1 and args[1] == "inspect":
    print(json.dumps({{"Id": DIGEST, "Os": "linux", "Architecture": "amd64", "RepoDigests": [f"python@{{DIGEST}}"]}}))
    raise SystemExit(0)
if cmd == "create":
    required = [
        "--pull=never", "--network=none", "--read-only",
        "--user=65534:65534", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--log-driver=none",
    ]
    for rf in required:
        if rf not in args:
            sys.stderr.write(f"missing hardened flag {{rf}}\n")
            raise SystemExit(2)
    name = ""
    env = {{}}
    for a in args:
        if a.startswith("--name="):
            name = a.split("=", 1)[1]
        elif a.startswith("--env="):
            k, v = a.split("=", 1)[1].split("=", 1)
            env[k] = v
    if env.get("PYTHONDONTWRITEBYTECODE") != "1":
        sys.stderr.write("missing PYTHONDONTWRITEBYTECODE=1\n")
        raise SystemExit(2)
    if env.get("PYTHONPYCACHEPREFIX") != "/tmp/pycache":
        sys.stderr.write("missing PYTHONPYCACHEPREFIX=/tmp/pycache\n")
        raise SystemExit(2)
    if not env.get("PYTHONPATH", "").startswith("/assertledger/reporter"):
        sys.stderr.write("missing /assertledger/reporter in PYTHONPATH\n")
        raise SystemExit(2)
    if env.get("ASSERTLEDGER_PYTEST_META_FILE") != "/assertledger/out/pytest-meta.json":
        sys.stderr.write("missing ASSERTLEDGER_PYTEST_META_FILE\n")
        raise SystemExit(2)
    with open(os.path.join(STATE_DIR, name + ".json"), "w", encoding="utf-8") as fh:
        json.dump({{"name": name, "env": env}}, fh)
    print(name)
    raise SystemExit(0)
if cmd == "cp":
    if len(args) > 2 and args[1] == "--archive" and args[2] == "-":
        raw = sys.stdin.buffer.read()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
            members = {{m.name: m for m in tf.getmembers()}}
            plugin = members.get("reporter/_assertledger_pytest_plugin.py")
            if plugin is None or plugin.mode != 0o444 or plugin.uid != 0:
                sys.stderr.write("invalid plugin asset permissions\n")
                raise SystemExit(3)
        raise SystemExit(0)
    src = args[1]
    name, full_path = src.split(":", 1)
    base_name = os.path.basename(full_path)
    out_file = os.path.join(STATE_DIR, f"{{name}}__out__{{base_name}}")
    data = open(out_file, "rb").read()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo(name=base_name)
        if MODE == "symlink":
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            ti.size = 0
            tf.addfile(ti)
        else:
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
    sys.stdout.buffer.write(buf.getvalue())
    raise SystemExit(0)
if cmd == "start":
    name = args[-1]
    st = json.load(open(os.path.join(STATE_DIR, name + ".json"), encoding="utf-8"))
    nonce = "0" * 64 if MODE == "bad-nonce" else st["env"]["ASSERTLEDGER_PYTEST_NONCE"]
    meta = {{
        "pluginRan": True,
        "schemaVersion": 1,
        "runNonce": nonce,
        "workspaceRoot": "/assertledger/repository",
        "exitStatus": 1,
        "tampered": False,
        "abortedEarly": False,
        "internalErrorCount": 0,
        "setupErrorCount": 0,
        "teardownErrorCount": 0,
        "collectedByFile": {{
            "/assertledger/repository/tests/test_base.py": 1,
            "/assertledger/repository/tests/test_regression.py": 1,
        }},
        "executedByFile": {{
            "/assertledger/repository/tests/test_base.py": 1,
            "/assertledger/repository/tests/test_regression.py": 1,
        }},
        "collectionErrors": [],
        "failedByFile": {{
            "/assertledger/repository/tests/test_regression.py": [{{
                "nodeid": "tests/test_regression.py::test_reg",
                "when": "call",
                "isRealAssertionError": True,
                "isRealPytestFailed": False,
                "excType": "AssertionError",
                "deepestWorkspaceFrame": {{
                    "file": "/assertledger/repository/tests/test_regression.py",
                    "line": 3,
                }},
            }}]
        }},
    }}
    with open(os.path.join(STATE_DIR, f"{{name}}__out__pytest-meta.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh)
    raise SystemExit(1)
if cmd == "inspect":
    print(json.dumps({{"Status": "exited", "ExitCode": 1, "Error": "", "StartedAt": "2027-01-01T00:00:00Z"}}))
    raise SystemExit(0)
if cmd == "rm":
    raise SystemExit(0)
raise SystemExit(0)
"#,
                mode = mode,
                state_dir = state_dir.to_string_lossy(),
                digest = digest,
            );
            std::fs::write(&script, code).unwrap();
            script
        };

        let cfg = PytestVerifyConfig {
            executable: "python3",
            base_test_files: &["tests/test_base.py".to_string()],
            extra_args: &[],
        };
        let cand_files = vec![json!({
            "path": "tests/test_regression.py",
            "content": cand_src,
        })];
        let empty_env = IndexMap::new();

        // 1. Valid hardened container execution -> ASSERTION_FAILURE (attributed)
        let ok_script = write_fake_docker_py("ok");
        let rt_cmd = vec![python.clone(), ok_script.to_string_lossy().into_owned()];
        let backend = prepare_container_backend(
            &rt_cmd,
            ContainerIsolation {
                kind: "container".to_string(),
                image: pinned_img.clone(),
                environment: Vec::new(),
                limits: ContainerLimits::default(),
            },
            &run_dir.to_string_lossy(),
        )
        .await
        .expect("prepare container backend");
        let res = execute_pytest_observation_with_backend(
            &cfg,
            &cand_files,
            true,
            &PytestRunContext {
                workspace: &ws,
                run_dir: &run_dir,
                env_map: &empty_env,
                timeout_ms: 15_000,
                max_output_bytes: 65_536,
                container_backend: Some(&backend),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            res.outcome, "ASSERTION_FAILURE",
            "diag={:?}",
            res.diagnostic
        );
        assert!(res.attributed);

        // 2. Nonce mismatch in container meta -> INFRA_ERROR (unattributed)
        let bad_nonce_script = write_fake_docker_py("bad-nonce");
        let bad_nonce_backend = prepare_container_backend(
            &[
                python.clone(),
                bad_nonce_script.to_string_lossy().into_owned(),
            ],
            ContainerIsolation {
                kind: "container".to_string(),
                image: pinned_img.clone(),
                environment: Vec::new(),
                limits: ContainerLimits::default(),
            },
            &run_dir.to_string_lossy(),
        )
        .await
        .unwrap();
        let bad_nonce_res = execute_pytest_observation_with_backend(
            &cfg,
            &cand_files,
            true,
            &PytestRunContext {
                workspace: &ws,
                run_dir: &run_dir,
                env_map: &empty_env,
                timeout_ms: 15_000,
                max_output_bytes: 65_536,
                container_backend: Some(&bad_nonce_backend),
            },
        )
        .await
        .unwrap();
        assert_eq!(bad_nonce_res.outcome, "INFRA_ERROR");
        assert!(!bad_nonce_res.attributed);

        // 3. Symlinked pytest-meta.json in container cp archive -> INFRA_ERROR (unattributed)
        let symlink_script = write_fake_docker_py("symlink");
        let symlink_backend = prepare_container_backend(
            &[python, symlink_script.to_string_lossy().into_owned()],
            ContainerIsolation {
                kind: "container".to_string(),
                image: pinned_img,
                environment: Vec::new(),
                limits: ContainerLimits::default(),
            },
            &run_dir.to_string_lossy(),
        )
        .await
        .unwrap();
        let symlink_res = execute_pytest_observation_with_backend(
            &cfg,
            &cand_files,
            true,
            &PytestRunContext {
                workspace: &ws,
                run_dir: &run_dir,
                env_map: &empty_env,
                timeout_ms: 15_000,
                max_output_bytes: 65_536,
                container_backend: Some(&symlink_backend),
            },
        )
        .await
        .unwrap();
        assert_eq!(symlink_res.outcome, "INFRA_ERROR");
        assert!(!symlink_res.attributed);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn exit_code_5_with_zero_tests_maps_to_no_test_discovered() {
        let ws = Path::new("/assertledger/repository");
        let proc_res = ProcessResult {
            outcome: ProcessOutcome::ProcessCrash,
            exit_code: Some(5),
            signal: None,
            timed_out: false,
            duration_ms: 12,
            stdout: CapturedOutput::empty(),
            stderr: CapturedOutput::empty(),
            error: None,
        };
        let meta = PytestMeta {
            run_nonce: "abc".to_string(),
            exit_status: Some(5),
            ..PytestMeta::default()
        };
        let base_keys = HashSet::new();
        let cand_paths = vec!["tests/test_empty.py".to_string()];
        let cand_keys: HashSet<String> = ["tests/test_empty.py".to_string()].into_iter().collect();
        let cand_sources = HashMap::new();
        let inputs = PytestClassifyInputs {
            meta: &meta,
            base_keys: &base_keys,
            cand_rel_paths: &cand_paths,
            cand_keys: &cand_keys,
            cand_sources: &cand_sources,
            has_candidate: true,
            disk_workspace: ws,
            proc_res: &proc_res,
        };
        let out = classify_pytest_meta(&inputs).unwrap();
        assert_eq!(out.outcome, "NO_TEST_DISCOVERED");
        assert!(!out.attributed);
        assert_eq!(out.exit_code, Some(5));
    }

    #[test]
    fn container_asset_name_accepts_pytest_plugin_and_meta() {
        assert!(
            assertledger_engine::container::validate_container_output_file_name(
                PYTEST_PLUGIN_ASSET_NAME
            )
            .is_ok()
        );
        assert!(
            assertledger_engine::container::validate_container_output_file_name(
                PYTEST_META_FILE_NAME
            )
            .is_ok()
        );
        assert!(
            assertledger_engine::container::validate_container_output_file_name("../escape.py")
                .is_err()
        );
        assert!(
            assertledger_engine::container::validate_container_output_file_name("-flag.py")
                .is_err()
        );
    }

    #[test]
    fn build_pytest_argv_uses_python_b_m_pytest_and_plugin_flags() {
        let argv = build_pytest_argv(
            "python3",
            &["-q".to_string()],
            &[
                "tests/test_base.py".to_string(),
                "tests/test_reg.py".to_string(),
            ],
        );
        assert_eq!(
            argv,
            vec![
                "-B",
                "-m",
                "pytest",
                "-p",
                "_assertledger_pytest_plugin",
                "-p",
                "no:cacheprovider",
                "--override-ini=addopts=",
                "--tb=short",
                "-q",
                "tests/test_base.py",
                "tests/test_reg.py",
            ]
        );
    }

    #[tokio::test]
    async fn live_pytest_v7_campaign_verifies_and_replays() {
        use crate::verify::{VerifyCampaignOptions, verify_campaign_with_diagnostics};
        use assertledger_contracts::parsers::manifest::parse_evidence_manifest_v7;
        use assertledger_contracts::parsers::verification::parse_verification_request_v7;
        use assertledger_core::evidence::replay_evidence_manifest;

        let python = detect_local_python();
        let root = temp_test_dir("v7-campaign");
        let repo = root.join("repo");
        let site_dir = root.join("mock_site");
        write_offline_mock_pytest_site(&site_dir);
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::create_dir_all(repo.join("tests")).unwrap();
        std::fs::write(
            repo.join("src/calc.py"),
            "def clamp(x):\n    return max(0, x)\n",
        )
        .unwrap();
        std::fs::write(
            repo.join("tests/test_base.py"),
            "def test_base():\n    assert 2 + 2 == 4\n",
        )
        .unwrap();

        let request = json!({
            "schemaVersion": "7.0.0",
            "repository": {
                "root": repo.to_string_lossy(),
                "exclude": [".venv", "__pycache__"],
                "includeDependencies": false,
                "git": "excluded",
                "snapshot": "repository",
                "include": []
            },
            "adapter": {
                "kind": "pytest",
                "executable": python,
                "baseTestFiles": ["tests/test_base.py"],
                "extraArgs": ["-q"]
            },
            "isolation": {
                "kind": "trusted-local",
                "acknowledgedUnsafeExecution": true,
                "environmentAllowlist": [
                    "PATH", "Path", "PATHEXT", "SystemRoot", "WINDIR", "TEMP", "TMP", "PYTHONPATH"
                ]
            },
            "budgets": {
                "maximumCandidates": 3,
                "maximumWorlds": 3,
                "maximumExecutions": 30,
                "maximumRepositoryFiles": 100,
                "maximumRepositoryBytes": 1_048_576,
                "maximumWorldOverlayBytes": 65_536,
                "maximumCandidateBytes": 65_536,
                "maximumTotalCandidateBytes": 196_608,
                "timeoutMsPerExecution": 15_000,
                "maximumOutputBytes": 65_536
            },
            "policy": {
                "policyVersion": "1.0.0",
                "requiredAttempts": 2,
                "minimumTargetWeightPermille": 1000,
                "maximumSelectedCandidates": 1,
                "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
            },
            "worlds": [
                { "id": "ref", "kind": "REFERENCE", "required": true, "weight": 0, "provenance": "fixed", "files": [] },
                { "id": "bug", "kind": "TARGET", "required": true, "weight": 100, "provenance": "bug", "files": [{ "path": "src/calc.py", "content": "def clamp(x):\n    return x\n" }] },
                { "id": "neu", "kind": "NEUTRAL", "required": true, "weight": 0, "provenance": "neutral", "files": [{ "path": "src/calc.py", "content": "def clamp(x):\n    return 0 if x < 0 else x\n" }] }
            ],
            "candidates": [
                {
                    "id": "strong-pytest",
                    "files": [{
                        "path": "tests/test_regression.py",
                        "content": "from src.calc import clamp\ndef test_clamp_neg():\n    assert clamp(-7) == 0\n"
                    }]
                },
                {
                    "id": "forged-raise",
                    "files": [{
                        "path": "tests/test_forged.py",
                        "content": "from src.calc import clamp\ndef test_forged():\n    if clamp(-7) != 0:\n        raise AssertionError('forged')\n"
                    }]
                },
                {
                    "id": "zero-div-crash",
                    "files": [{
                        "path": "tests/test_crash.py",
                        "content": "from src.calc import clamp\ndef test_crash():\n    if clamp(-7) != 0:\n        _ = 1 / 0\n"
                    }]
                }
            ],
            "candidateRoots": ["tests"]
        });

        parse_verification_request_v7(&request)
            .expect("v7 pytest request must pass strict contracts-v7 schema parser");

        // Provide mock pytest on PYTHONPATH for the subprocess without modifying global process env
        // by writing a small wrapper script in root that prepends site_dir to PYTHONPATH and execs python.
        let py_wrapper = root.join("run_py_with_mock.py");
        std::fs::write(
            &py_wrapper,
            format!(
                "import os, subprocess, sys\nsite = {:?}\ncur = os.environ.get('PYTHONPATH', '')\nsep = os.pathsep\nos.environ['PYTHONPATH'] = (cur + sep + site) if cur else site\nraise SystemExit(subprocess.call([sys.executable, *sys.argv[1:]]))\n",
                site_dir.to_string_lossy()
            ),
        )
        .unwrap();

        // Point request directly to our mock-site-aware launcher only via python + PYTHONPATH:
        // verify_campaign reads `PYTHONPATH` from the process env allowlist; to stay thread-safe
        // with parallel cargo tests, write a tiny platform launcher or copy mock_site into repo
        // excluded? No: copy mock_site into a sibling dir and place `conftest`-free helper? Even
        // simpler: pass a tiny executable shim? On Windows `.cmd` isn't argv-safe, so instead use
        // `sys.path` via a clean `tests/conftest.py`? Wait: conftest runs AFTER `-m pytest` loads!
        // Best 100% thread-safe approach: drop `pytest` + `_pytest` into a temp venv-like launcher?
        // Actually `verify_campaign` runs `request["adapter"]["executable"]` directly; on Windows/Unix
        // we can inspect `verify_campaign` with a dedicated `execute_pytest_observation_with_backend`
        // AND test `verify_campaign` by embedding `mock_site` under `site-packages`? No, wait:
        // `verify_campaign` reads `env_map` from `environmentAllowlist`, and `tests/test_base.py`
        // runs with `cwd = workspace`. Wait: `python -B -m pytest` puts `cwd` on `sys.path[0]`,
        // which would trip `pytest_guard`'s shadow check for `pytest.py` in workspace!
        // So let's keep `mock_site` OUTSIDE workspace and run via a tiny standalone Rust/Python?
        // Wait: `ContainerBackend` accepts `isolation.environment: [{ name: "PYTHONPATH", value: ... }]`
        // and local `trusted-local` doesn't have `isolation.environment`.
        // We can check if `py_wrapper` works? No, `executable` is spawned directly by `Command::new`.
        // Instead, let's test `verify_campaign_with_diagnostics` via our fake-docker `ContainerBackend`
        // (ZERO process env mutation, 100% thread-safe, exercises BOTH `verify.rs` v7 dispatch AND
        // `ContainerBackend` AND `parse_evidence_manifest_v7` AND `replay_evidence_manifest`!).
        let _ = std::fs::remove_file(&py_wrapper);

        let digest = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
        let pinned_img = format!("python@{digest}");
        let state_dir = root.join("docker_state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let fake_docker = root.join("fake_docker_v7.py");
        std::fs::write(
            &fake_docker,
            format!(
                r#"import io, json, os, subprocess, sys, tarfile

STATE_DIR = {state_dir:?}
SITE_DIR = {site_dir:?}
DIGEST = {digest:?}
args = sys.argv[1:]
cmd = args[0] if args else ""

if cmd == "version":
    print(json.dumps({{"Client": {{"Version": "27.3.1"}}, "Server": {{"Version": "27.3.1", "Os": "linux", "Arch": "amd64"}}}}))
    raise SystemExit(0)
if cmd == "info":
    print(json.dumps({{"CgroupVersion": "2", "SecurityOptions": ["name=seccomp,profile=builtin"]}}))
    raise SystemExit(0)
if cmd == "image" and len(args) > 1 and args[1] == "inspect":
    print(json.dumps({{"Id": DIGEST, "Os": "linux", "Architecture": "amd64", "RepoDigests": [f"python@{{DIGEST}}"]}}))
    raise SystemExit(0)
if cmd == "create":
    name = ""
    env = {{}}
    for a in args:
        if a.startswith("--name="):
            name = a.split("=", 1)[1]
        elif a.startswith("--env="):
            k, v = a.split("=", 1)[1].split("=", 1)
            env[k] = v
    img_idx = next(i for i, a in enumerate(args) if "@sha256:" in a)
    cargs = args[img_idx + 1:]
    with open(os.path.join(STATE_DIR, name + ".json"), "w", encoding="utf-8") as fh:
        json.dump({{"name": name, "env": env, "cargs": cargs}}, fh)
    print(name)
    raise SystemExit(0)
if cmd == "cp":
    if len(args) > 2 and args[1] == "--archive" and args[2] == "-":
        name = args[3].split(":", 1)[0]
        raw = sys.stdin.buffer.read()
        cdir = os.path.join(STATE_DIR, name + "_fs")
        os.makedirs(cdir, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
            for m in tf.getmembers():
                if m.isfile():
                    target = os.path.join(cdir, *m.name.split("/"))
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with open(target, "wb") as out:
                        out.write(tf.extractfile(m).read())
        raise SystemExit(0)
    name, full_path = args[1].split(":", 1)
    base_name = os.path.basename(full_path)
    out_file = os.path.join(STATE_DIR, name + "_fs", "out", base_name)
    data = open(out_file, "rb").read()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo(name=base_name)
        ti.size = len(data)
        ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(data))
    sys.stdout.buffer.write(buf.getvalue())
    raise SystemExit(0)
if cmd == "start":
    name = args[-1]
    st_path = os.path.join(STATE_DIR, name + ".json")
    st = json.load(open(st_path, encoding="utf-8"))
    cdir = os.path.join(STATE_DIR, name + "_fs")
    ws_dir = os.path.join(cdir, "repository")
    rep_dir = os.path.join(cdir, "reporter")
    out_dir = os.path.join(cdir, "out")
    os.makedirs(out_dir, exist_ok=True)
    meta_out = os.path.join(out_dir, "pytest-meta.json")
    run_env = os.environ.copy()
    run_env["PYTHONPATH"] = rep_dir + os.pathsep + SITE_DIR
    run_env["ASSERTLEDGER_PYTEST_META_FILE"] = meta_out
    run_env["ASSERTLEDGER_PYTEST_NONCE"] = st["env"]["ASSERTLEDGER_PYTEST_NONCE"]
    run_env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run([sys.executable, *st["cargs"]], cwd=ws_dir, env=run_env)
    # Rewrite host ws_dir prefix to /assertledger/repository in pytest-meta.json
    if os.path.isfile(meta_out):
        meta = json.load(open(meta_out, encoding="utf-8"))
        real_ws = os.path.realpath(ws_dir)
        def remap(p):
            if not p:
                return p
            rel = os.path.relpath(p, real_ws).replace("\\", "/")
            return "/assertledger/repository/" + rel
        meta["workspaceRoot"] = "/assertledger/repository"
        meta["collectedByFile"] = {{remap(k): v for k, v in meta["collectedByFile"].items()}}
        meta["executedByFile"] = {{remap(k): v for k, v in meta["executedByFile"].items()}}
        new_failed = {{}}
        for k, arr in meta["failedByFile"].items():
            for entry in arr:
                if entry.get("deepestWorkspaceFrame"):
                    entry["deepestWorkspaceFrame"]["file"] = remap(entry["deepestWorkspaceFrame"]["file"])
            new_failed[remap(k)] = arr
        meta["failedByFile"] = new_failed
        with open(meta_out, "w", encoding="utf-8") as fh:
            json.dump(meta, fh)
    st["exitCode"] = proc.returncode
    with open(st_path, "w", encoding="utf-8") as fh:
        json.dump(st, fh)
    raise SystemExit(proc.returncode)
if cmd == "inspect":
    name = args[-1]
    st = json.load(open(os.path.join(STATE_DIR, name + ".json"), encoding="utf-8"))
    print(json.dumps({{"Status": "exited", "ExitCode": st["exitCode"], "Error": "", "StartedAt": "2027-01-01T00:00:00Z"}}))
    raise SystemExit(0)
if cmd == "rm":
    raise SystemExit(0)
raise SystemExit(0)
"#,
                state_dir = state_dir.to_string_lossy(),
                site_dir = site_dir.to_string_lossy(),
                digest = digest,
            ),
        )
        .unwrap();

        let mut container_req = request;
        container_req["adapter"]["executable"] = json!("python3");
        container_req["isolation"] = json!({
            "kind": "container",
            "image": pinned_img,
            "environment": [],
            "limits": {
                "memoryBytes": 1_073_741_824,
                "cpuMillicores": 2_000,
                "pids": 256,
                "temporaryDirectoryBytes": 67_108_864
            }
        });
        parse_verification_request_v7(&container_req)
            .expect("v7 container pytest request must pass strict contracts-v7 schema parser");

        let opts = VerifyCampaignOptions {
            container_runtime_command: Some(vec![
                python,
                fake_docker.to_string_lossy().into_owned(),
            ]),
            container_transport: Some("cli".to_string()),
            vitest_dependency_root: None,
        };
        let (manifest, diags) = verify_campaign_with_diagnostics(container_req, &opts)
            .await
            .expect("v7 pytest campaign must execute");
        let _ = std::fs::remove_dir_all(&root);

        assert!(
            diags.iter().all(|d| !d.contains("INFRA_ERROR")),
            "expected no infra diagnostics, got: {diags:?}"
        );
        assert_eq!(manifest["schemaVersion"], "7.0.0");
        assert_eq!(manifest["adapter"]["kind"], "pytest");
        assert_eq!(
            manifest["decision"]["status"], "VERIFIED",
            "manifest={manifest}"
        );
        assert_eq!(
            manifest["decision"]["selectedCandidateIds"],
            json!(["strong-pytest"])
        );

        let obs = manifest["observations"].as_array().expect("observations");
        let forged_obs = obs
            .iter()
            .find(|o| o["candidateId"] == "forged-raise" && o["worldId"] == "bug")
            .expect("forged obs");
        assert_eq!(forged_obs["outcome"], "PROCESS_CRASH");
        assert_eq!(forged_obs["attributed"], false);

        let crash_obs = obs
            .iter()
            .find(|o| o["candidateId"] == "zero-div-crash" && o["worldId"] == "bug")
            .expect("crash obs");
        assert_eq!(crash_obs["outcome"], "PROCESS_CRASH");
        assert_eq!(crash_obs["attributed"], false);

        parse_evidence_manifest_v7(&manifest)
            .expect("sealed v7 pytest manifest must pass strict contracts-v7 manifest parser");
        let replayed = replay_evidence_manifest(&manifest);
        assert!(
            replayed.valid,
            "sealed v7 pytest manifest must replay validly offline: {replayed:?}"
        );
    }
}
