//! Native fail-closed `pytest` verification adapter runner (Windows, macOS, Linux, Docker).
//!
//! Safety & integrity invariants:
//! - Strictly argv-only — ZERO shells! When invoked via Python (`python3`/`python`), launches
//!   a hardened 2-process coordinator (`_assertledger_pytest_runner.py`, PID 1) that executes
//!   `pytest` in an isolated child process (`-B -m pytest -p _assertledger_pytest_plugin
//!   -p no:cacheprovider --override-ini=addopts= --tb=short <safe extraArgs> <test files>`).
//! - Strict allowlist in `validate_pytest_extra_args` blocks flag injection, plugin/config/rootdir
//!   overrides, multi-process runners, `argparse` prefix abbreviations, and positional arguments.
//! - One-time 32-byte HMAC-SHA256 signing key (`pytest-hmac.key`) is staged via `out_assets`
//!   (`0600` in `/assertledger/out/`, NEVER in `os.environ` or `/proc/self/environ`), read and
//!   immediately unlinked by PID 1 BEFORE spawning the candidate pytest child process.
//! - On Linux, PID 1 sets `PR_SET_DUMPABLE=0` before reading the HMAC key so same-UID child
//!   processes cannot read `/proc/1/mem`, `/proc/1/environ`, `/proc/1/fd/*`, or `ptrace` PID 1.
//! - Container executions set `readonly_workspace: true` (`root:root`, `0555`/`0444`), and local
//!   executions snapshot workspace SHA-256 digests before and after execution (failing closed on
//!   any workspace mutation or symlink/non-regular output file).
//! - Controlled plugin (`_assertledger_pytest_plugin.py`, PID 2) encapsulates all state inside a
//!   private closure, receives a per-child IPC key over an inherited pipe/loopback channel (never
//!   in env), installs an unremovable C-level PEP 578 `sys.addaudithook` blocking `/proc/self/*`,
//!   `/proc/<pid>/*`, `/dev/fd/*`, `/assertledger/out/*`, `gc.get_objects`/`get_referents`/
//!   `get_referrers`, `ctypes.*` (POSIX), `os.kill(parent_pid)`, and internal plugin imports,
//!   and captures exact built-in exception identities BEFORE any `conftest.py` or test file runs.
//! - Rust independently authenticates every candidate call-phase failure against:
//!   1. Verified HMAC-SHA256 signature on `pytest-meta.json` + consumed one-time key file.
//!   2. Exact built-in `AssertionError` or genuine pytest `Failed` identity (rejecting subclasses).
//!   3. Clean runtime & static workspace integrity (`pytest_guard::workspace_shadows_python_assertion_api`).
//!   4. Deepest workspace traceback frame in a declared candidate `.py` test file (never
//!      `baseTestFiles`, never production files, never `conftest.py`) matching
//!      `pytest_guard::source_site_is_python_assertion_for_path`.
//! - Collection / `SyntaxError` / `IndentationError` / `ImportError` / `ModuleNotFoundError` map
//!   to `COMPILE_FAILURE` / `COLLECTION_FAILURE`; setup/teardown/fixture errors and generic
//!   exceptions (`TypeError`/`ValueError`/`RuntimeError`/`ZeroDivisionError`/`SystemExit`) map
//!   to `PROCESS_CRASH` (unattributed); exit code 5 / 0 tests map to `NO_TEST_DISCOVERED`.

use crate::container::{ContainerBackend, ContainerExecution, run_container_execution};
use crate::process::{CapturedOutput, ProcessInput, ProcessOutcome, ProcessResult, run_process};
pub use crate::pytest_guard::{is_python_test_filename, is_python_test_path};
use crate::pytest_guard::{
    source_site_is_python_assertion_for_path, workspace_shadows_python_assertion_api_with_options,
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
pub const PYTEST_RUNNER_ASSET_NAME: &str = "_assertledger_pytest_runner.py";
pub const PYTEST_META_FILE_NAME: &str = "pytest-meta.json";
pub const PYTEST_KEY_FILE_NAME: &str = "pytest-hmac.key";

static HMAC_KEY_SEQ: AtomicU64 = AtomicU64::new(1);

const SAFE_LONG_BOOL_FLAGS: &[&str] = &[
    "--verbose",
    "--quiet",
    "--strict-markers",
    "--strict-config",
    "--strict",
    "--disable-warnings",
    "--disable-pytest-warnings",
    "--showlocals",
    "--no-header",
    "--no-summary",
    "--full-trace",
];

const SAFE_LONG_VALUE_FLAGS: &[&str] = &[
    "--filterwarnings",
    "--asyncio-mode",
    "--log-level",
    "--durations",
    "--durations-min",
    "--verbosity",
    "--show-capture",
    "--color",
];

/// Hardened PID 1 parent coordinator (`_assertledger_pytest_runner.py`).
///
/// 1. Drops Linux dumpability (`PR_SET_DUMPABLE = 0`) BEFORE reading the HMAC key so same-UID
///    candidate pytest child processes cannot inspect `/proc/1/mem`, `/proc/1/environ`,
///    `/proc/1/fd/*`, or `ptrace` PID 1.
/// 2. Reads and immediately unlinks the one-time `pytest-hmac.key` file BEFORE spawning PID 2.
/// 3. Exclusively opens `pytest-meta.json` (`O_WRONLY | O_CREAT | O_EXCL`) and verifies `(st_dev,
///    st_ino)` before sealing the final HMAC-SHA256 envelope.
/// 4. Spawns `python -B -m pytest` with a fresh per-child random IPC key delivered over an
///    inherited pipe (POSIX) or 1-shot loopback socket (Windows) — never via environment vars.
pub const ASSERTLEDGER_PYTEST_RUNNER_SOURCE: &str = r#"import sys

# Scrub relative/CWD entries from sys.path BEFORE importing any stdlib or crypto module
# (PYTHONSAFEPATH=1 also prevents CWD from entering sys.path on Python 3.11+).
sys.path[:] = [p for p in sys.path if isinstance(p, str) and p not in ("", ".")]
import os

_al_cwd_real = os.path.normcase(os.path.realpath(os.getcwd())).rstrip("/\\")


def _al_is_ws_path(p):
    if not isinstance(p, str) or not p:
        return True
    try:
        rp = os.path.normcase(os.path.realpath(p)).rstrip("/\\")
    except Exception:
        return True
    return rp == _al_cwd_real or rp.startswith(_al_cwd_real + os.sep) or rp.startswith(_al_cwd_real + "/")


sys.path[:] = [p for p in sys.path if not _al_is_ws_path(p)]
del _al_cwd_real, _al_is_ws_path

import hashlib
import hmac
import json
import signal
import socket
import stat
import subprocess
import threading

MAX_IPC_BYTES = 4 * 1024 * 1024


def _aggregate_ipc_stream(raw_ipc, child_key, rc):
    state = {
        "pluginRan": True,
        "schemaVersion": 2,
        "workspaceRoot": "",
        "exitStatus": None,
        "tampered": False,
        "abortedEarly": False,
        "internalErrorCount": 0,
        "setupErrorCount": 0,
        "teardownErrorCount": 0,
        "collectedByFile": {},
        "executedByFile": {},
        "collectionErrors": [],
        "failedByFile": {},
    }
    saw_finish = False
    expected_seq = 0
    lines = [ln for ln in raw_ipc.decode("utf-8").splitlines() if ln.strip()]
    if not lines:
        raise ValueError("empty IPC stream")
    for line in lines:
        env_obj = json.loads(line)
        seq = env_obj.get("seq")
        ev_str = env_obj.get("ev")
        mac_hex = env_obj.get("mac")
        if type(seq) is not int or seq != expected_seq:
            raise ValueError(f"IPC sequence mismatch: got {seq}, expected {expected_seq}")
        if not isinstance(ev_str, str) or not isinstance(mac_hex, str):
            raise ValueError("missing ev/mac")
        mac_input = f"{seq}:{ev_str}".encode("utf-8")
        expected_mac = hmac.new(child_key, mac_input, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_mac, mac_hex):
            raise ValueError("child IPC event HMAC mismatch")
        expected_seq += 1
        ev = json.loads(ev_str)
        op = ev.get("op")
        if op == "init":
            ws = ev.get("workspaceRoot")
            if isinstance(ws, str) and not state["workspaceRoot"]:
                state["workspaceRoot"] = ws
        elif op == "tampered":
            state["tampered"] = True
        elif op == "collected":
            counts = ev.get("counts")
            if isinstance(counts, dict):
                state["collectedByFile"] = {
                    str(k): int(v) for k, v in counts.items() if isinstance(k, str) and type(v) is int
                }
        elif op == "collect_error":
            state["collectionErrors"].append(
                {
                    "file": str(ev.get("file") or ""),
                    "kind": str(ev.get("kind") or "collection"),
                    "excType": str(ev.get("excType") or "CollectionError"),
                }
            )
        elif op == "executed":
            fp = ev.get("file")
            if isinstance(fp, str) and fp:
                state["executedByFile"][fp] = state["executedByFile"].get(fp, 0) + 1
        elif op == "setup_error":
            state["setupErrorCount"] += 1
            fp = str(ev.get("file") or "")
            case = ev.get("case")
            if isinstance(case, dict):
                state["failedByFile"].setdefault(fp, []).append(case)
        elif op == "teardown_error":
            state["teardownErrorCount"] += 1
            fp = str(ev.get("file") or "")
            case = ev.get("case")
            if isinstance(case, dict):
                state["failedByFile"].setdefault(fp, []).append(case)
        elif op == "call_fail":
            fp = str(ev.get("file") or "")
            case = ev.get("case")
            if isinstance(case, dict):
                state["failedByFile"].setdefault(fp, []).append(case)
        elif op == "internal_error":
            state["internalErrorCount"] += 1
        elif op == "aborted":
            state["abortedEarly"] = True
        elif op == "finish":
            if saw_finish:
                state["tampered"] = True
            else:
                saw_finish = True
                es = ev.get("exitStatus")
                if es is not None:
                    state["exitStatus"] = int(es)
        else:
            state["tampered"] = True
    if not saw_finish:
        raise ValueError("missing terminal finish event")
    rec_exit = state["exitStatus"]
    if rec_exit is not None:
        if int(rec_exit) != rc:
            raise ValueError("exitStatus mismatch")
    elif not state["abortedEarly"]:
        raise ValueError("missing exitStatus without abortedEarly")
    return json.dumps(state, separators=(",", ":"))


def _set_non_dumpable(required):
    if not sys.platform.startswith("linux"):
        return True
    try:
        import ctypes
        libc = ctypes.CDLL(None)
        return libc.prctl(4, 0, 0, 0, 0) == 0
    except Exception:
        return not required


def _write_all_fd(fd, data):
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise OSError("short write")
        view = view[n:]


def _read_bounded_fd(fd, limit):
    chunks = []
    total = 0
    while True:
        chunk = os.read(fd, 8192)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _read_bounded_sock(conn, limit):
    chunks = []
    total = 0
    while True:
        chunk = conn.recv(8192)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _child_main(pytest_args):
    import runpy

    # Permanently disable Python startup customizers (`sitecustomize` / `usercustomize` — both
    # module and package forms) BEFORE loading venv/system `site-packages` via `site.main()`.
    # Because PID 2 is launched with `-B -I -S`, `sys.path` contains only stdlib here, so no
    # workspace or `PYTHONPATH` `.pth` / customizer can ever run before `_assertledger_pytest_plugin`.
    sys.modules["sitecustomize"] = None
    sys.modules["usercustomize"] = None
    import site

    site.main()
    sys.path[:] = [p for p in sys.path if isinstance(p, str) and p not in ("", ".")]
    runner_dir = os.path.dirname(os.path.realpath(__file__))
    raw_pp = os.environ.get("PYTHONPATH", "")
    prepended = []
    if runner_dir:
        prepended.append(runner_dir)
    if raw_pp:
        for entry in raw_pp.split(os.pathsep):
            if entry and entry not in (".", "") and os.path.isdir(entry) and entry not in prepended:
                prepended.append(entry)
    for idx, entry in enumerate(prepended):
        if entry in sys.path:
            sys.path.remove(entry)
        sys.path.insert(idx, entry)
    sys.argv = ["pytest", *pytest_args]
    runpy.run_module("pytest", run_name="__main__", alter_sys=True)
    return 0


def main():
    argv = sys.argv[1:]
    if argv and argv[0] == "--assertledger-child":
        child_argv = argv[1:]
        if "--" in child_argv:
            sep = child_argv.index("--")
            child_pytest_args = child_argv[sep + 1:]
        else:
            child_pytest_args = child_argv
        return _child_main(child_pytest_args)

    if "--" in argv:
        sep = argv.index("--")
        pytest_args = argv[sep + 1:]
    else:
        pytest_args = argv

    req_nondump = os.environ.pop("ASSERTLEDGER_PYTEST_REQUIRE_NON_DUMPABLE", "") == "1"
    if not _set_non_dumpable(req_nondump):
        sys.stderr.write("assertledger-pytest: failed to set PR_SET_DUMPABLE=0\n")
        return 125

    key_path = os.environ.pop("ASSERTLEDGER_PYTEST_KEY_FILE", "")
    meta_path = os.environ.pop("ASSERTLEDGER_PYTEST_META_FILE", "")
    if not key_path or not meta_path:
        sys.stderr.write("assertledger-pytest: missing key or meta path\n")
        return 125

    key_hex = ""
    try:
        with open(key_path, "r", encoding="utf-8") as fh:
            key_hex = fh.read().strip()
    finally:
        try:
            os.unlink(key_path)
        except OSError:
            pass

    if len(key_hex) != 64:
        sys.stderr.write("assertledger-pytest: invalid HMAC key length\n")
        return 125
    try:
        evidence_key = bytes.fromhex(key_hex)
    except ValueError:
        sys.stderr.write("assertledger-pytest: invalid HMAC key hex\n")
        return 125

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    out_fd = os.open(meta_path, flags, 0o600)
    out_stat = os.fstat(out_fd)

    child_key = os.urandom(32)
    child_key_hex = child_key.hex()

    child_env = os.environ.copy()
    for k in (
        "ASSERTLEDGER_PYTEST_KEY_FILE",
        "ASSERTLEDGER_PYTEST_META_FILE",
        "ASSERTLEDGER_PYTEST_NONCE",
    ):
        child_env.pop(k, None)
    if req_nondump:
        child_env["ASSERTLEDGER_PYTEST_REQUIRE_NON_DUMPABLE"] = "1"
    else:
        child_env.pop("ASSERTLEDGER_PYTEST_REQUIRE_NON_DUMPABLE", None)
    child_env["ASSERTLEDGER_PYTEST_OUT_DIR"] = os.path.realpath(os.path.dirname(meta_path))
    child_env["ASSERTLEDGER_PYTEST_PARENT_PID"] = str(os.getpid())
    child_env["PYTHONSAFEPATH"] = "1"
    child_env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"

    runner_script = os.path.realpath(__file__)
    cmd = [sys.executable, "-B", "-I", "-S", runner_script, "--assertledger-child", "--", *pytest_args]
    proc = None

    def _forward_term(_sig, _frame):
        if proc is not None:
            try:
                proc.kill()
            except Exception:
                pass

    try:
        signal.signal(signal.SIGTERM, _forward_term)
    except Exception:
        pass

    raw_ipc = None
    if os.name == "posix":
        init_r, init_w = os.pipe()
        res_r, res_w = os.pipe()
        try:
            _write_all_fd(init_w, child_key_hex.encode("ascii"))
        finally:
            os.close(init_w)
        child_env["ASSERTLEDGER_PYTEST_IPC_INIT_FD"] = str(init_r)
        child_env["ASSERTLEDGER_PYTEST_IPC_RES_FD"] = str(res_w)
        try:
            proc = subprocess.Popen(cmd, env=child_env, pass_fds=(init_r, res_w))
        finally:
            os.close(init_r)
            os.close(res_w)
        try:
            raw_ipc = _read_bounded_fd(res_r, MAX_IPC_BYTES)
        finally:
            os.close(res_r)
        rc = proc.wait()
    else:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        child_env["ASSERTLEDGER_PYTEST_IPC_PORT"] = str(port)
        holder = {"data": None}

        def _serve():
            conn = None
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            finally:
                try:
                    srv.close()
                except OSError:
                    pass
            try:
                conn.sendall((child_key_hex + "\n").encode("ascii"))
                holder["data"] = _read_bounded_sock(conn, MAX_IPC_BYTES)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        proc = subprocess.Popen(cmd, env=child_env)
        rc = proc.wait()
        try:
            srv.close()
        except OSError:
            pass
        t.join(timeout=5.0)
        raw_ipc = holder["data"]

    def _abort_out():
        try:
            os.close(out_fd)
        except OSError:
            pass
        try:
            st = os.lstat(meta_path)
            if stat.S_ISREG(st.st_mode) and st.st_ino == out_stat.st_ino and st.st_dev == out_stat.st_dev:
                os.unlink(meta_path)
        except OSError:
            pass

    if rc < 0:
        _abort_out()
        return 128 + (-rc)

    if not raw_ipc:
        _abort_out()
        return rc if rc != 0 else 1

    try:
        payload_str = _aggregate_ipc_stream(raw_ipc, child_key, rc)
    except Exception as exc:
        sys.stderr.write(f"assertledger-pytest: IPC verification failed: {exc}\n")
        _abort_out()
        return rc if rc != 0 else 1

    try:
        cur_stat = os.lstat(meta_path)
        if (
            not stat.S_ISREG(cur_stat.st_mode)
            or cur_stat.st_ino != out_stat.st_ino
            or cur_stat.st_dev != out_stat.st_dev
        ):
            raise OSError("meta file replaced or symlinked")
        outer_mac = hmac.new(evidence_key, payload_str.encode("utf-8"), hashlib.sha256).hexdigest()
        sealed = json.dumps({"payload": payload_str, "mac": outer_mac}).encode("utf-8")
        _write_all_fd(out_fd, sealed)
        try:
            os.fsync(out_fd)
        except OSError:
            pass
        os.close(out_fd)
    except Exception as exc:
        sys.stderr.write(f"assertledger-pytest: failed to seal meta: {exc}\n")
        _abort_out()
        return rc if rc != 0 else 1

    return rc


if __name__ == "__main__":
    raise SystemExit(main())
"#;

/// Controlled pytest plugin loaded via `-p _assertledger_pytest_plugin` with `PYTHONPATH`
/// pointing to a read-only plugin directory.
///
/// Security architecture (3-hook zero-exposure isolation):
/// - Drops Linux dumpability (`PR_SET_DUMPABLE=0`) in PID 2 BEFORE registering hooks
///   (failing closed when `ASSERTLEDGER_PYTEST_REQUIRE_NON_DUMPABLE=1`).
/// - Separates responsibilities into THREE lexically isolated `sys.addaudithook` closures built
///   by separate top-level factories (all deleted after import) so ZERO secrets or FDs ever
///   enter a frame that raises exceptions into candidate code:
///   1. `_guard_hook`: enforces all deny rules (`/proc/self/*`, `/proc/<pid>/*`, `/dev/fd/*`,
///      `/assertledger/out*`, `out_dir*`, `subprocess`/`fork`/`exec`/`system`, `sys.settrace`/
///      `setprofile`/`addaudithook`/`_current_frames`/`sys.monitoring.*`, workspace `_getframe`/
///      `inspect.currentframe`, `gc.get_objects`/`get_referents`/`get_referrers`, `ctypes.*`
///      on POSIX, `os.kill(parent_pid)`, internal imports, `open(fd >= 900)`). Holds ZERO
///      references to `_ipc_key`, `_res_fd`, `_ipc_sock`, or `_STATE` — catching its
///      `PermissionError` traceback exposes nothing!
///   2. `_recorder_hook`: captures pytest lifecycle events via `_assertledger_pytest_ev` and
///      never raises exceptions into candidate code (spoofed invocations silently set
///      `tampered=True` and return). Holds ZERO references to `_ipc_key` or `_res_fd`.
///   3. `_flusher_hook`: holds `_ipc_key` and the high `O_CLOEXEC` response FD (`>= 900`)
///      exclusively, uses ONLY pure-C immutable primitives (`_hashlib.hmac_digest`,
///      `_json.make_encoder`, `os.write`/`close`), never raises exceptions, only fires once for
///      `_recorder_hook`'s verified emit code object, and immediately drops `_ipc_key` after flush.
/// - The 6 exported pytest hook functions have `__closure__ is None` and expose zero state.
pub const ASSERTLEDGER_PYTEST_PLUGIN_SOURCE: &str = r#"def pytest_sessionstart(session):
    import sys
    sys.audit("_assertledger_pytest_ev", "sessionstart", session)


def pytest_collection_finish(session):
    import sys
    sys.audit("_assertledger_pytest_ev", "collection_finish", session)


def pytest_collectreport(report):
    import sys
    sys.audit("_assertledger_pytest_ev", "collectreport", report)


def pytest_runtest_call(item):
    import sys
    sys.audit("_assertledger_pytest_ev", "call_enter", item)
    outcome = yield
    sys.audit("_assertledger_pytest_ev", "call_exit", item, outcome)


def pytest_runtest_makereport(item, call):
    import sys
    sys.audit("_assertledger_pytest_ev", "makereport_pre", item, call)
    outcome = yield
    report = outcome.get_result()
    sys.audit("_assertledger_pytest_ev", "makereport", item, call, report)


def pytest_internalerror(excrepr, excinfo):
    import sys
    sys.audit("_assertledger_pytest_ev", "internalerror", excrepr, excinfo)


def pytest_keyboard_interrupt(excinfo):
    import sys
    sys.audit("_assertledger_pytest_ev", "keyboard_interrupt", excinfo)


def pytest_sessionfinish(session, exitstatus):
    import sys
    sys.audit("_assertledger_pytest_ev", "sessionfinish", session, exitstatus)


def pytest_plugin_registered(plugin, manager):
    import sys
    sys.audit("_assertledger_pytest_ev", "plugin_registered", plugin, manager)


def _install_flusher_hook(
    ipc_key,
    res_fd,
    ipc_sock,
    direct_out_fd,
    allowed_emit_code_box,
    pre_mods,
):
    (
        _al_c_hashlib,
        _al_c_json,
        _al_builtins,
        _al_json,
        _al_os,
        _al_socket,
        _al_sys,
        _al_gc,
        _al_signal,
    ) = pre_mods

    _key_box = [ipc_key]
    _res_fd_box = [res_fd]
    _sock_box = [ipc_sock]
    _direct_fd_box = [direct_out_fd]
    _direct_buf = [] if direct_out_fd is not None else None
    _seq_box = [0]
    _closed_box = [False]

    _REAL_TYPE = _al_builtins.type
    _REAL_STR = _al_builtins.str
    _REAL_BOOL = _al_builtins.bool
    _REAL_INT = _al_builtins.int
    _REAL_BYTES = _al_builtins.bytes
    _REAL_TUPLE = _al_builtins.tuple
    _REAL_LEN = _al_builtins.len
    _REAL_MEMORYVIEW = _al_builtins.memoryview
    _REAL_GETFRAME = _al_sys._getframe
    _REAL_GC_ISENABLED = _al_gc.isenabled
    _REAL_GC_DISABLE = _al_gc.disable
    _REAL_GC_ENABLE = _al_gc.enable
    _SIGMASK_FN = getattr(_al_signal, "pthread_sigmask", None)
    _SIG_BLOCK = getattr(_al_signal, "SIG_BLOCK", None)
    _SIG_SETMASK = getattr(_al_signal, "SIG_SETMASK", None)
    _unblockable = set()
    for _ub in ("SIGKILL", "SIGSTOP"):
        _s = getattr(_al_signal, _ub, None)
        if _s is not None:
            _unblockable.add(_s)
    _BLOCKABLE_SIGS = frozenset(
        s for s in getattr(_al_signal, "valid_signals", lambda: ())() if s not in _unblockable
    )
    _REAL_HMAC_DIGEST = _al_c_hashlib.hmac_digest
    _REAL_BYTES_HEX = _REAL_BYTES.hex
    _REAL_STR_ENCODE = _REAL_STR.encode
    _REAL_STR_JOIN = "".join
    _REAL_JSON_LOADS = _al_json.loads
    _REAL_C_JSON_ENCODER = _al_c_json.make_encoder(
        None,
        None,
        _al_c_json.encode_basestring_ascii,
        None,
        ":",
        ",",
        False,
        False,
        False,
    )
    _REAL_OS_WRITE = _al_os.write
    _REAL_OS_CLOSE = _al_os.close
    _REAL_OS_FSYNC = _al_os.fsync
    _REAL_SOCK_SENDALL = _al_socket.socket.sendall
    _REAL_SOCK_CLOSE = _al_socket.socket.close

    def _write_all_fd(fd, data):
        view = _REAL_MEMORYVIEW(data)
        while view:
            n = _REAL_OS_WRITE(fd, view)
            if n <= 0:
                raise OSError("short write")
            view = view[n:]

    def _flush_direct(key, fd_direct):
        state = {
            "pluginRan": True,
            "schemaVersion": 2,
            "workspaceRoot": "",
            "exitStatus": None,
            "tampered": False,
            "abortedEarly": False,
            "internalErrorCount": 0,
            "setupErrorCount": 0,
            "teardownErrorCount": 0,
            "collectedByFile": {},
            "executedByFile": {},
            "collectionErrors": [],
            "failedByFile": {},
        }
        for ev_str in _direct_buf:
            ev = _REAL_JSON_LOADS(ev_str)
            op = ev.get("op")
            if op == "init" and not state["workspaceRoot"]:
                state["workspaceRoot"] = ev.get("workspaceRoot") or ""
            elif op == "tampered":
                state["tampered"] = True
            elif op == "collected":
                state["collectedByFile"] = ev.get("counts") or {}
            elif op == "collect_error":
                state["collectionErrors"].append(
                    {"file": ev.get("file") or "", "kind": ev.get("kind") or "collection", "excType": ev.get("excType") or "CollectionError"}
                )
            elif op == "executed":
                fp = ev.get("file") or ""
                if fp:
                    state["executedByFile"][fp] = state["executedByFile"].get(fp, 0) + 1
            elif op == "setup_error":
                state["setupErrorCount"] += 1
                state["failedByFile"].setdefault(ev.get("file") or "", []).append(ev.get("case"))
            elif op == "teardown_error":
                state["teardownErrorCount"] += 1
                state["failedByFile"].setdefault(ev.get("file") or "", []).append(ev.get("case"))
            elif op == "call_fail":
                state["failedByFile"].setdefault(ev.get("file") or "", []).append(ev.get("case"))
            elif op == "internal_error":
                state["internalErrorCount"] += 1
            elif op == "aborted":
                state["abortedEarly"] = True
            elif op == "finish":
                state["exitStatus"] = ev.get("exitStatus")
        payload_str = _REAL_STR_JOIN(_REAL_C_JSON_ENCODER(state, 0))
        payload_bytes = _REAL_STR_ENCODE(payload_str, "utf-8")
        mac_hex = _REAL_BYTES_HEX(_REAL_HMAC_DIGEST(key, payload_bytes, "sha256"))
        env_str = _REAL_STR_JOIN(_REAL_C_JSON_ENCODER({"payload": payload_str, "mac": mac_hex}, 0))
        env_bytes = _REAL_STR_ENCODE(env_str, "utf-8")
        try:
            _write_all_fd(fd_direct, env_bytes)
            try:
                _REAL_OS_FSYNC(fd_direct)
            except OSError:
                pass
        finally:
            try:
                _REAL_OS_CLOSE(fd_direct)
            except OSError:
                pass

    def _flusher_hook(event, args):
        if event != "_assertledger_pytest_emit" or _closed_box[0]:
            return
        prev_mask = None
        was_gc = False
        try:
            if _SIGMASK_FN is not None:
                try:
                    prev_mask = _SIGMASK_FN(_SIG_BLOCK, _BLOCKABLE_SIGS)
                except BaseException:
                    prev_mask = None
            was_gc = _REAL_GC_ISENABLED()
            if was_gc:
                _REAL_GC_DISABLE()
            gc_cbs = getattr(_al_gc, "callbacks", None)
            gc_tampered = _REAL_TYPE(gc_cbs) is not _REAL_TUPLE or _REAL_LEN(gc_cbs) != 0
            caller = _REAL_GETFRAME(1)
            expected_code = allowed_emit_code_box[0]
            if caller is None or expected_code is None or caller.f_code is not expected_code:
                return
            if not args or _REAL_TYPE(args[0]) is not _REAL_STR:
                return
            ev_str = args[0]
            is_final = _REAL_LEN(args) > 1 and args[1] is True
            if gc_tampered and not is_final:
                ev_str = '{"op":"tampered"}'
            key = _key_box[0]
            if key is None:
                return
            fd_res = _res_fd_box[0]
            sock = _sock_box[0]
            fd_direct = _direct_fd_box[0]
            if fd_res is not None or sock is not None:
                seq = _seq_box[0]
                _seq_box[0] = seq + 1
                mac_in = _REAL_STR_ENCODE(f"{seq}:{ev_str}", "utf-8")
                mac_hex = _REAL_BYTES_HEX(_REAL_HMAC_DIGEST(key, mac_in, "sha256"))
                line_str = _REAL_STR_JOIN(_REAL_C_JSON_ENCODER({"seq": seq, "ev": ev_str, "mac": mac_hex}, 0)) + "\n"
                line_bytes = _REAL_STR_ENCODE(line_str, "utf-8")
                if fd_res is not None:
                    _write_all_fd(fd_res, line_bytes)
                else:
                    _REAL_SOCK_SENDALL(sock, line_bytes)
                if is_final:
                    _closed_box[0] = True
                    _key_box[0] = None
                    _res_fd_box[0] = None
                    _sock_box[0] = None
                    if fd_res is not None:
                        try:
                            _REAL_OS_CLOSE(fd_res)
                        except OSError:
                            pass
                    if sock is not None:
                        try:
                            _REAL_SOCK_CLOSE(sock)
                        except OSError:
                            pass
            elif fd_direct is not None and _direct_buf is not None:
                _direct_buf.append(ev_str)
                if is_final:
                    _closed_box[0] = True
                    _key_box[0] = None
                    _direct_fd_box[0] = None
                    _flush_direct(key, fd_direct)
        except BaseException:
            pass
        finally:
            if was_gc:
                try:
                    _REAL_GC_ENABLE()
                except BaseException:
                    pass
            if prev_mask is not None:
                try:
                    _SIGMASK_FN(_SIG_SETMASK, prev_mask)
                except BaseException:
                    pass

    _al_sys.addaudithook(_flusher_hook)


def _install_sigshield_hooks():
    import gc as _al_gc
    import signal as _al_signal
    import sys as _al_sys

    _REAL_GC_ISENABLED = _al_gc.isenabled
    _REAL_GC_DISABLE = _al_gc.disable
    _REAL_GC_ENABLE = _al_gc.enable
    _SIGMASK_FN = getattr(_al_signal, "pthread_sigmask", None)
    _SIG_BLOCK = getattr(_al_signal, "SIG_BLOCK", None)
    _SIG_SETMASK = getattr(_al_signal, "SIG_SETMASK", None)
    _unblockable = set()
    for _ub in ("SIGKILL", "SIGSTOP"):
        _s = getattr(_al_signal, _ub, None)
        if _s is not None:
            _unblockable.add(_s)
    _BLOCKABLE_SIGS = frozenset(
        s for s in getattr(_al_signal, "valid_signals", lambda: ())() if s not in _unblockable
    )
    _depth_box = [0]
    _saved_mask_box = [None]
    _saved_gc_box = [False]

    def _sigshield_hook(event, args):
        if event != "_assertledger_pytest_ev":
            return
        try:
            d = _depth_box[0]
            _depth_box[0] = d + 1
            if d == 0:
                if _SIGMASK_FN is not None:
                    _saved_mask_box[0] = _SIGMASK_FN(_SIG_BLOCK, _BLOCKABLE_SIGS)
                if _REAL_GC_ISENABLED():
                    _saved_gc_box[0] = True
                    _REAL_GC_DISABLE()
        except BaseException:
            pass

    def _sigunshield_hook(event, args):
        if event != "_assertledger_pytest_ev":
            return
        try:
            d = _depth_box[0] - 1
            if d <= 0:
                _depth_box[0] = 0
                was_gc = _saved_gc_box[0]
                _saved_gc_box[0] = False
                if was_gc:
                    _REAL_GC_ENABLE()
                prev = _saved_mask_box[0]
                _saved_mask_box[0] = None
                if prev is not None and _SIGMASK_FN is not None:
                    _SIGMASK_FN(_SIG_SETMASK, prev)
            else:
                _depth_box[0] = d
        except BaseException:
            pass

    _al_sys.addaudithook(_sigshield_hook)
    return lambda: _al_sys.addaudithook(_sigunshield_hook)


def _install_recorder_hook(
    hook_codes,
    workspace_root,
    plugin_file,
    runner_file,
    active_env_prefixes,
    trusted_framework_dirs,
    trusted_import_dirs,
    trusted_bootstrap_code_ids,
    trusted_bootstrap_mod_ids,
    trusted_bootstrap_type_ids,
    trusted_bootstrap_code_refs,
    allowed_emit_code_box,
    settrace_allowed_code_box,
    direct_dispatcher_codes,
    makereport_ancestor_codes,
    sessionfinish_ancestor_codes,
    collect_ancestor_codes,
):
    import _json as _al_c_json
    import atexit as _al_atexit
    import builtins as _al_builtins
    import functools as _al_functools
    import gc as _al_gc
    import hashlib as _al_hashlib
    import hmac as _al_hmac
    import json as _al_json
    import opcode as _al_opcode
    import os as _al_os
    import pathlib as _al_pathlib
    import signal as _al_signal
    import sys as _al_sys
    import threading as _al_threading
    import types as _al_types
    import unittest as _al_unittest

    _REAL_ASSERTION_ERROR = _al_builtins.AssertionError
    _REAL_BASE_EXCEPTION = _al_builtins.BaseException
    _REAL_STOP_ITERATION = _al_builtins.StopIteration
    _REAL_TYPE = _al_builtins.type
    _REAL_ISINSTANCE = _al_builtins.isinstance
    _REAL_INT = _al_builtins.int
    _REAL_INT_NEW = _al_builtins.int.__int__
    _REAL_BOOL = _al_builtins.bool
    _REAL_STR = _al_builtins.str
    _REAL_BYTES = _al_builtins.bytes
    _REAL_DICT = _al_builtins.dict
    _REAL_LIST = _al_builtins.list
    _REAL_TUPLE = _al_builtins.tuple
    _REAL_DICT_GET = _al_builtins.dict.get
    _REAL_TYPE_GETATTR = _al_builtins.type.__getattribute__
    _REAL_ID = _al_builtins.id
    _REAL_LEN = _al_builtins.len
    _REAL_TRACEBACK_TYPE = _al_types.TracebackType
    _REAL_FRAME_TYPE = _al_types.FrameType
    _REAL_CODE_TYPE = _al_types.CodeType
    _REAL_FUNCTION_TYPE = _al_types.FunctionType
    _REAL_GEN_TYPE = _al_types.GeneratorType
    _REAL_MODULE_TYPE = _al_types.ModuleType
    _REAL_MAPPING_PROXY = _al_types.MappingProxyType
    _REAL_OBJ_GETATTR = _al_builtins.object.__getattribute__
    _REAL_MEMBER_DESC_TYPE = _al_types.MemberDescriptorType
    _REAL_GETSET_DESC_TYPE = _al_types.GetSetDescriptorType
    _TB_FRAME_GET = _REAL_TRACEBACK_TYPE.tb_frame.__get__
    _TB_LINENO_GET = _REAL_TRACEBACK_TYPE.tb_lineno.__get__
    _TB_LASTI_GET = _REAL_TRACEBACK_TYPE.tb_lasti.__get__
    _TB_NEXT_GET = _REAL_TRACEBACK_TYPE.tb_next.__get__
    _FRAME_CODE_GET = _REAL_FRAME_TYPE.f_code.__get__
    _FRAME_BACK_GET = _REAL_FRAME_TYPE.f_back.__get__
    _FRAME_LASTI_GET = _REAL_FRAME_TYPE.f_lasti.__get__
    _FRAME_LOCALS_GET = _REAL_FRAME_TYPE.f_locals.__get__
    _FRAME_TRACE_GET = _REAL_FRAME_TYPE.f_trace.__get__
    _GEN_CODE_GET = _REAL_GEN_TYPE.gi_code.__get__
    _CODE_FILENAME_GET = _REAL_CODE_TYPE.co_filename.__get__
    _CODE_BYTES_GET = _REAL_CODE_TYPE.co_code.__get__
    _BASEEXC_TB_GET = _REAL_BASE_EXCEPTION.__traceback__.__get__
    _FRAME_LOCALS_TYPE = _REAL_TYPE(_al_sys._getframe(0).f_locals)
    _FRAME_LOCALS_GET_KEY = _FRAME_LOCALS_TYPE.get
    _CRITICAL_HOOK_NAMES = (
        "pytest_runtest_makereport",
        "pytest_runtest_protocol",
        "pytest_runtest_call",
        "pytest_runtest_logreport",
        "pytest_runtest_logstart",
        "pytest_runtest_logfinish",
        "pytest_pyfunc_call",
        "pytest_exception_interact",
        "pytest_sessionfinish",
        "pytest_terminal_summary",
        "pytest_assertrepr_compare",
        "pytest_report_teststatus",
        "pytest_internalerror",
        "pytest_keyboard_interrupt",
        "pytest_collectreport",
        "pytest_plugin_registered",
    )
    _MISSING = _al_builtins.object()
    _REAL_PATH_TYPES = frozenset(
        t
        for t in (
            getattr(_al_pathlib, "Path", None),
            getattr(_al_pathlib, "PurePath", None),
            getattr(_al_pathlib, "PosixPath", None),
            getattr(_al_pathlib, "WindowsPath", None),
            getattr(_al_pathlib, "PurePosixPath", None),
            getattr(_al_pathlib, "PureWindowsPath", None),
        )
        if t is not None
    )
    _REAL_AUDIT = _al_sys.audit
    _REAL_GETFRAME = _al_sys._getframe
    _REAL_SETTRACE = _al_sys.settrace
    _REAL_GETTRACE = _al_sys.gettrace
    _REAL_GET_IDENT = _al_threading.get_ident
    _MAIN_THREAD_IDENT = _REAL_GET_IDENT()
    _RAISE_VARARGS_OP = _al_opcode.opmap["RAISE_VARARGS"]
    _RERAISE_OP = _al_opcode.opmap.get("RERAISE", -1)
    _WITH_EXCEPT_START_OP = _al_opcode.opmap.get("WITH_EXCEPT_START", -1)
    _RETURN_VALUE_OP = _al_opcode.opmap.get("RETURN_VALUE", -1)
    _REAL_METHOD_TYPE = _al_types.MethodType
    _REAL_PARTIAL_TYPE = getattr(_al_functools, "partial", None)
    _SIGINT_NUM = getattr(_al_signal, "SIGINT", None)
    _REAL_STR_JOIN = "".join
    _REAL_C_JSON_ENCODER = _al_c_json.make_encoder(
        None,
        None,
        _al_c_json.encode_basestring_ascii,
        None,
        ":",
        ",",
        False,
        False,
        False,
    )
    _REAL_OS_WRITE = _al_os.write
    _REAL_OS_CLOSE = _al_os.close
    _REAL_OS_FSDECODE = _al_os.fsdecode
    _REAL_OS_PATH_REALPATH = _al_os.path.realpath
    _REAL_OS_PATH_NORMCASE = _al_os.path.normcase
    _REAL_OS_PATH_BASENAME = _al_os.path.basename
    _REAL_OS_PATH_JOIN = _al_os.path.join
    _REAL_HMAC_NEW = _al_hmac.new
    _REAL_HASHLIB_SHA256 = _al_hashlib.sha256
    _REAL_JSON_DUMPS = _al_json.dumps
    _REAL_GETSIGNAL = _al_signal.getsignal
    _OS_SEP = _al_os.sep

    _INITIAL_SIGNALS = {}
    _all_sigs = getattr(_al_signal, "valid_signals", None)
    _sig_iter = _all_sigs() if _all_sigs is not None else ()
    for _snum in _sig_iter:
        try:
            _INITIAL_SIGNALS[_snum] = _REAL_GETSIGNAL(_snum)
        except Exception:
            pass
    for _sname in ("SIGINT", "SIGTERM", "SIGBREAK", "SIGHUP", "SIGQUIT", "SIGALRM", "SIGVTALRM", "SIGPROF", "SIGUSR1", "SIGUSR2"):
        _snum = getattr(_al_signal, _sname, None)
        if _snum is not None and _snum not in _INITIAL_SIGNALS:
            try:
                _INITIAL_SIGNALS[_snum] = _REAL_GETSIGNAL(_snum)
            except Exception:
                pass

    def _add_fn_code(target_set, fn_obj):
        seen = 0
        cur = fn_obj
        while cur is not None and seen < 8:
            seen += 1
            code = getattr(cur, "__code__", None)
            if _REAL_TYPE(code) is _REAL_CODE_TYPE:
                target_set.add(code)
            cur = getattr(cur, "__wrapped__", None)

    _ut_setup = set()
    _ut_teardown = set()
    _ut_testmethod = set()
    _ut_subtest = set()
    _ut_tpe = set()
    _ut_feed = set()
    _ut_run = set()
    _ut_classes = [getattr(_al_unittest, "TestCase", None), getattr(_al_unittest, "IsolatedAsyncioTestCase", None)]
    for _utc in _ut_classes:
        if _utc is None:
            continue
        _add_fn_code(_ut_setup, getattr(_utc, "_callSetUp", None))
        _add_fn_code(_ut_teardown, getattr(_utc, "_callTearDown", None))
        _add_fn_code(_ut_teardown, getattr(_utc, "_callCleanup", None))
        _add_fn_code(_ut_teardown, getattr(_utc, "doCleanups", None))
        _add_fn_code(_ut_testmethod, getattr(_utc, "_callTestMethod", None))
        _add_fn_code(_ut_subtest, getattr(_utc, "subTest", None))
        _add_fn_code(_ut_feed, getattr(_utc, "_feedErrorsToResult", None))
        _add_fn_code(_ut_run, getattr(_utc, "run", None))
    _ut_case_mod = getattr(_al_unittest, "case", None)
    _ut_outcome_cls = getattr(_ut_case_mod, "_Outcome", None) if _ut_case_mod is not None else None
    if _ut_outcome_cls is not None:
        _add_fn_code(_ut_tpe, getattr(_ut_outcome_cls, "testPartExecutor", None))
    _UNITTEST_SETUP_CODES = frozenset(_ut_setup)
    _UNITTEST_TEARDOWN_CODES = frozenset(_ut_teardown)
    _UNITTEST_TESTMETHOD_CODES = frozenset(_ut_testmethod)
    _UNITTEST_SUBTEST_CODES = frozenset(_ut_subtest)
    _UNITTEST_TPE_CODES = frozenset(_ut_tpe)
    _UNITTEST_FEED_ERRORS_CODES = frozenset(_ut_feed)
    _UNITTEST_RUN_CODES = frozenset(_ut_run)
    _REAL_UNITTEST_CASE_TYPE = getattr(_al_unittest, "TestCase", None)
    _REAL_UNITTEST_SKIPTEST = getattr(_al_unittest, "SkipTest", None)
    _REAL_UNITTEST_SUBTEST_TYPE = getattr(_ut_case_mod, "_SubTest", None) if _ut_case_mod is not None else None

    try:
        import _pytest.outcomes as _al_po
        _REAL_PYTEST_FAILED = getattr(_al_po, "Failed", None)
        _REAL_PYTEST_EXIT = getattr(_al_po, "Exit", None)
        _REAL_PYTEST_SKIPPED = getattr(_al_po, "Skipped", None)
        _REAL_PYTEST_XFAILED = getattr(_al_po, "XFailed", None)
    except Exception:
        _REAL_PYTEST_FAILED = None
        _REAL_PYTEST_EXIT = None
        _REAL_PYTEST_SKIPPED = None
        _REAL_PYTEST_XFAILED = None

    try:
        import _pytest.runner as _al_pr
        _REAL_CALLINFO_TYPE = getattr(_al_pr, "CallInfo", None)
    except Exception:
        _REAL_CALLINFO_TYPE = None

    try:
        import _pytest.main as _al_pm_main
        _REAL_SESSION_TYPE = getattr(_al_pm_main, "Session", None)
    except Exception:
        _REAL_SESSION_TYPE = None

    try:
        import _pytest.nodes as _al_pn
        _REAL_ITEM_TYPE = getattr(_al_pn, "Item", None)
    except Exception:
        _REAL_ITEM_TYPE = None

    try:
        import _pytest._code.code as _al_pcode
        _REAL_EXCINFO_TYPE = getattr(_al_pcode, "ExceptionInfo", None)
    except Exception:
        _REAL_EXCINFO_TYPE = None

    try:
        import _pytest.reports as _al_prep
        _REAL_TESTREPORT_TYPE = getattr(_al_prep, "TestReport", None)
        _REAL_COLLECTREPORT_TYPE = getattr(_al_prep, "CollectReport", None)
    except Exception:
        _REAL_TESTREPORT_TYPE = None
        _REAL_COLLECTREPORT_TYPE = None

    _subtest_ut_dispatch = set()
    try:
        import _pytest.unittest as _al_pu
        _REAL_UNITTEST_ITEM_TYPE = getattr(_al_pu, "TestCaseFunction", None)
        if _REAL_UNITTEST_ITEM_TYPE is not None:
            _add_fn_code(_subtest_ut_dispatch, getattr(_REAL_UNITTEST_ITEM_TYPE, "addSubTest", None))
    except Exception:
        _REAL_UNITTEST_ITEM_TYPE = None
    _SUBTEST_UT_DISPATCH_CODES = frozenset(_subtest_ut_dispatch)

    _subtest_native_dispatch = set()
    try:
        import _pytest.subtests as _al_pst
        _stcm = getattr(_al_pst, "_SubTestContextManager", None)
        if _stcm is not None:
            _add_fn_code(_subtest_native_dispatch, getattr(_stcm, "__exit__", None))
    except Exception:
        pass
    _SUBTEST_NATIVE_DISPATCH_CODES = frozenset(_subtest_native_dispatch)

    try:
        import _pytest.config as _al_pconf
        _REAL_EXITCODE_TYPE = getattr(_al_pconf, "ExitCode", None)
    except Exception:
        _REAL_EXITCODE_TYPE = None

    try:
        import _pytest.config.compat as _al_pcc
        _REAL_HOOKPROXY_TYPE = getattr(_al_pcc, "PathAwareHookProxy", None)
    except Exception:
        _REAL_HOOKPROXY_TYPE = None

    try:
        import pluggy._result as _al_pgr
        _REAL_RESULT_TYPE = getattr(_al_pgr, "Result", None)
    except Exception:
        _REAL_RESULT_TYPE = None

    try:
        import _pytest.compat as _al_pcompat
        _REAL_LEGACY_PATH_TYPE = getattr(_al_pcompat, "LEGACY_PATH", None)
    except Exception:
        _REAL_LEGACY_PATH_TYPE = None

    try:
        import pytest as _al_pytest_mod
        _REAL_PYTEST_FAIL = getattr(_al_pytest_mod, "fail", None)
        _REAL_PYTEST_RAISES = getattr(_al_pytest_mod, "raises", None)
        _REAL_PYTEST_APPROX = getattr(_al_pytest_mod, "approx", None)
    except Exception:
        _al_pytest_mod = None
        _REAL_PYTEST_FAIL = None
        _REAL_PYTEST_RAISES = None
        _REAL_PYTEST_APPROX = None

    _SESSION_REF = [None]
    _SESSION_STARTED = [False]
    _COLLECTION_FINISHED = [False]
    _FINISHED = [False]
    _LOCKED_SS_HOOKS = [None]
    _LOCKED_PM_SNAP = [None]
    _COLLECTED_ITEMS = {}
    _PENDING_MAKEREPORT = {}
    _ACTIVE_CALL_ITEMS = set()
    _CAPTURED_CALL_EXC = {}
    _SEEN_ITEM_PHASES = set()
    _EXECUTED_ITEMS = set()
    _CUR_CALL_SEQ = [0]
    _EXC_TRACK = {}
    _EXC_TRACK_LIMIT = 2048

    def _add_fn_code_tree(target_set, fn_obj):
        seen = 0
        cur = fn_obj
        while cur is not None and seen < 8:
            seen += 1
            code = getattr(cur, "__code__", None)
            if _REAL_TYPE(code) is _REAL_CODE_TYPE:
                stack_c = [code]
                while stack_c:
                    cc = stack_c.pop()
                    if cc not in target_set:
                        target_set.add(cc)
                        for cst in cc.co_consts:
                            if _REAL_TYPE(cst) is _REAL_CODE_TYPE:
                                stack_c.append(cst)
            cur = getattr(cur, "__wrapped__", None)

    _runner_catch_codes = set()
    if _REAL_CALLINFO_TYPE is not None:
        _add_fn_code_tree(_runner_catch_codes, getattr(_REAL_CALLINFO_TYPE, "from_call", None))
    try:
        import _pytest.runner as _al_pr_rc
        for _rfn in ("call_runtest_hook", "call_and_report", "runtestprotocol", "pytest_runtest_call"):
            _add_fn_code_tree(_runner_catch_codes, getattr(_al_pr_rc, _rfn, None))
    except Exception:
        pass
    _PYTEST_TESTCALL_DISPATCH_CODES = set()
    try:
        import _pytest.python as _al_py_rc
        _add_fn_code_tree(_runner_catch_codes, getattr(_al_py_rc, "pytest_pyfunc_call", None))
        _add_fn_code(_PYTEST_TESTCALL_DISPATCH_CODES, getattr(_al_py_rc, "pytest_pyfunc_call", None))
        _fn_cls = getattr(_al_py_rc, "Function", None)
        if _fn_cls is not None:
            _add_fn_code_tree(_runner_catch_codes, getattr(_fn_cls, "runtest", None))
            _add_fn_code(_PYTEST_TESTCALL_DISPATCH_CODES, getattr(_fn_cls, "runtest", None))
    except Exception:
        pass
    _PYTEST_TESTCALL_DISPATCH_CODES = frozenset(_PYTEST_TESTCALL_DISPATCH_CODES)
    try:
        import _pytest.unittest as _al_pu_rc
        _tcf_cls = getattr(_al_pu_rc, "TestCaseFunction", None)
        if _tcf_cls is not None:
            for _ufn in ("runtest", "addSubTest", "addFailure", "addError"):
                _add_fn_code_tree(_runner_catch_codes, getattr(_tcf_cls, _ufn, None))
    except Exception:
        pass
    try:
        import pluggy._manager as _al_pgm_rc
        _add_fn_code_tree(_runner_catch_codes, getattr(getattr(_al_pgm_rc, "PluginManager", None), "_hookexec", None))
    except Exception:
        pass
    try:
        import pluggy._hooks as _al_pgh_rc
        _hc_cls = getattr(_al_pgh_rc, "HookCaller", None)
        if _hc_cls is not None:
            _add_fn_code_tree(_runner_catch_codes, getattr(_hc_cls, "__call__", None))
            _add_fn_code_tree(_runner_catch_codes, getattr(_hc_cls, "_hookexec", None))
    except Exception:
        pass
    if _REAL_RESULT_TYPE is not None:
        _add_fn_code_tree(_runner_catch_codes, getattr(_REAL_RESULT_TYPE, "from_call", None))
        _add_fn_code_tree(_runner_catch_codes, getattr(_REAL_RESULT_TYPE, "get_result", None))
    for _utc in _ut_classes:
        if _utc is not None:
            for _m in ("run", "_callTestMethod", "_callMaybeAsync", "subTest", "_feedErrorsToResult"):
                _add_fn_code_tree(_runner_catch_codes, getattr(_utc, _m, None))
    for _c in _UNITTEST_TPE_CODES:
        _runner_catch_codes.add(_c)
    for _c in _UNITTEST_SUBTEST_CODES:
        _runner_catch_codes.add(_c)
    for _c in _SUBTEST_NATIVE_DISPATCH_CODES:
        _runner_catch_codes.add(_c)
    for _c in direct_dispatcher_codes:
        _runner_catch_codes.add(_c)
    _TRUSTED_RUNNER_CATCH_CODES = frozenset(_runner_catch_codes)

    _ut_async_loop_runner_codes = set()
    try:
        import unittest.async_case as _al_uac_rc
        _iac_cls = getattr(_al_uac_rc, "IsolatedAsyncioTestCase", None)
        if _iac_cls is not None:
            for _am in ("_asyncioLoopRunner", "_callAsync"):
                _add_fn_code_tree(_ut_async_loop_runner_codes, getattr(_iac_cls, _am, None))
    except Exception:
        pass
    _UNITTEST_ASYNC_LOOP_RUNNER_CODES = frozenset(_ut_async_loop_runner_codes)

    _runner_unwind_codes = set(_runner_catch_codes)
    for _mname, _mobj in list(_al_sys.modules.items()):
        if _mobj is None or _REAL_TYPE(_mname) is not _REAL_STR:
            continue
        if _mname in ("_pytest", "pluggy") or _mname.startswith("_pytest.") or _mname.startswith("pluggy."):
            if trusted_bootstrap_mod_ids and _REAL_ID(_mobj) not in trusted_bootstrap_mod_ids:
                continue
            _md = getattr(_mobj, "__dict__", None)
            if _REAL_TYPE(_md) is _REAL_DICT:
                for _mv in list(_md.values()):
                    _add_fn_code_tree(_runner_unwind_codes, _mv)
                    if _REAL_TYPE(_mv) is _REAL_TYPE:
                        for _cmv in list(_REAL_TYPE_GETATTR(_mv, "__dict__").values()):
                            _fn = getattr(_cmv, "__func__", None) or getattr(_cmv, "fget", None) or _cmv
                            _add_fn_code_tree(_runner_unwind_codes, _fn)
    _ctx_exit_codes = set()
    _exit_stack_codes = set()
    try:
        import contextlib as _al_ctx_rc
        _gcm = getattr(_al_ctx_rc, "_GeneratorContextManager", None)
        if _gcm is not None:
            _add_fn_code_tree(_runner_unwind_codes, getattr(_gcm, "__exit__", None))
            _add_fn_code_tree(_ctx_exit_codes, getattr(_gcm, "__exit__", None))
        _agcm = getattr(_al_ctx_rc, "_AsyncGeneratorContextManager", None)
        if _agcm is not None:
            _add_fn_code_tree(_runner_unwind_codes, getattr(_agcm, "__aexit__", None))
            _add_fn_code_tree(_ctx_exit_codes, getattr(_agcm, "__aexit__", None))
        _es_cls = getattr(_al_ctx_rc, "ExitStack", None)
        if _es_cls is not None:
            _add_fn_code_tree(_runner_unwind_codes, getattr(_es_cls, "__exit__", None))
            _add_fn_code_tree(_exit_stack_codes, getattr(_es_cls, "__exit__", None))
        _aes_cls = getattr(_al_ctx_rc, "AsyncExitStack", None)
        if _aes_cls is not None:
            _add_fn_code_tree(_runner_unwind_codes, getattr(_aes_cls, "__aexit__", None))
            _add_fn_code_tree(_exit_stack_codes, getattr(_aes_cls, "__aexit__", None))
    except Exception:
        pass
    _CTX_EXIT_CODES = frozenset(_ctx_exit_codes)
    _EXIT_STACK_CODES = frozenset(_exit_stack_codes)
    _TRUSTED_RUNNER_UNWIND_CODES = frozenset(_runner_unwind_codes)

    import importlib as _al_imp_rc
    import importlib._bootstrap as _al_ib_rc
    import importlib._bootstrap_external as _al_ibe_rc

    _REAL_COMPILE = _al_builtins.compile
    _REAL_EXEC = _al_builtins.exec
    _BOOT_CWFR_CODE = getattr(getattr(_al_ib_rc, "_call_with_frames_removed", None), "__code__", None)
    _BOOT_LOAD_UNLOCKED_CODE = getattr(getattr(_al_ib_rc, "_load_unlocked", None), "__code__", None)
    _BOOT_FIND_AND_LOAD_UNLOCKED_CODE = getattr(getattr(_al_ib_rc, "_find_and_load_unlocked", None), "__code__", None)
    _BOOT_EXEC_CODE = getattr(getattr(_al_ib_rc, "_exec", None), "__code__", None)
    _BOOT_RELOAD_CODE = getattr(getattr(_al_imp_rc, "reload", None), "__code__", None)
    _REAL_SOURCE_FILE_LOADER_TYPE = getattr(_al_ibe_rc, "SourceFileLoader", None)
    _BOOT_SRC_EXEC_MODULE_CODE = (
        getattr(getattr(_REAL_SOURCE_FILE_LOADER_TYPE, "exec_module", None), "__code__", None)
        if _REAL_SOURCE_FILE_LOADER_TYPE is not None
        else None
    )
    _BOOT_SRC_GET_CODE = (
        getattr(getattr(_REAL_SOURCE_FILE_LOADER_TYPE, "get_code", None), "__code__", None)
        if _REAL_SOURCE_FILE_LOADER_TYPE is not None
        else None
    )
    _BOOT_SRC_TO_CODE = (
        getattr(getattr(_REAL_SOURCE_FILE_LOADER_TYPE, "source_to_code", None), "__code__", None)
        if _REAL_SOURCE_FILE_LOADER_TYPE is not None
        else None
    )
    _BOOT_COMPILE_BYTECODE_CODE = getattr(getattr(_al_ibe_rc, "_compile_bytecode", None), "__code__", None)
    _ARW_HOOK_TYPE = None
    _ARW_EXEC_MODULE_CODE = None
    _ARW_REWRITE_TEST_CODE = None
    _ARW_READ_PYC_CODE = None
    try:
        import _pytest.assertion.rewrite as _al_arw_rc
        _ARW_HOOK_TYPE = getattr(_al_arw_rc, "AssertionRewritingHook", None)
        if _ARW_HOOK_TYPE is not None:
            _ARW_EXEC_MODULE_CODE = getattr(getattr(_ARW_HOOK_TYPE, "exec_module", None), "__code__", None)
        _ARW_REWRITE_TEST_CODE = getattr(getattr(_al_arw_rc, "_rewrite_test", None), "__code__", None)
        _ARW_READ_PYC_CODE = getattr(getattr(_al_arw_rc, "_read_pyc", None), "__code__", None)
    except Exception:
        _al_arw_rc = None
    _pytest_imp_callers = set()
    try:
        import _pytest.pathlib as _al_pp_rc
        for _pp_fn in ("_import_module_using_spec", "import_path"):
            _pp_c = getattr(getattr(_al_pp_rc, _pp_fn, None), "__code__", None)
            if _REAL_TYPE(_pp_c) is _REAL_CODE_TYPE:
                _pytest_imp_callers.add(_pp_c)
    except Exception:
        pass
    _PYTEST_IMPORT_CALLER_CODES = frozenset(_pytest_imp_callers)
    _ALLOWED_SFL_KEYS = frozenset(("name", "path"))
    _FORBIDDEN_ARW_INST_KEYS = frozenset((
        "exec_module",
        "find_spec",
        "_should_rewrite",
        "_early_rewrite_bailout",
        "_get_cache_file",
    ))
    _COMPILED_WS_EXEC_FRAMES = {}
    _TRUSTED_LOADED_WS_CODE_IDS = set()
    _PINNED_WS_CODES = []

    # Exact pinned assertion-bridge CodeTypes (NEVER whole directories). Unwinding past
    # framework frames during traceback attribution is restricted exclusively to these exact
    # bridge methods so internal framework assertions (e.g. `pytest.ExceptionInfo.from_exception`)
    # can NEVER be misattributed to an outer candidate `assert` line.
    _pytest_fail_bridge = set()
    _pytest_raises_exit = set()
    _pytest_raises_assert_exit = set()
    _pytest_raises_match = set()
    _pytest_warns_exit = set()
    _unittest_assert_bridge = set()
    _REAL_WARNINGS_CHECKER_TYPE = None

    def _add_callable_code(target_set, obj):
        if obj is None:
            return
        _add_fn_code(target_set, obj)
        _call_attr = getattr(_REAL_TYPE(obj), "__call__", None)
        if _call_attr is not None:
            _add_fn_code(target_set, _call_attr)

    try:
        import _pytest.outcomes as _al_po_br
        _add_callable_code(_pytest_fail_bridge, getattr(_al_po_br, "fail", None))
    except Exception:
        pass
    try:
        import _pytest.python_api as _al_pa_br
        _add_fn_code(_pytest_fail_bridge, getattr(_al_pa_br, "raises", None))
        _rc_cls = getattr(_al_pa_br, "RaisesContext", None)
        if _rc_cls is not None:
            _rc_exit = getattr(_rc_cls, "__exit__", None)
            _add_fn_code(_pytest_raises_exit, _rc_exit)
            _add_fn_code(_pytest_raises_assert_exit, _rc_exit)
    except Exception:
        pass
    try:
        import _pytest.raises as _al_pr_br
        _add_fn_code(_pytest_fail_bridge, getattr(_al_pr_br, "raises", None))
        _re_cls = getattr(_al_pr_br, "RaisesExc", None)
        if _re_cls is not None:
            _re_exit = getattr(_re_cls, "__exit__", None)
            _add_fn_code(_pytest_raises_exit, _re_exit)
            _add_fn_code(_pytest_raises_assert_exit, _re_exit)
        _rg_cls = getattr(_al_pr_br, "RaisesGroup", None)
        if _rg_cls is not None:
            _add_fn_code(_pytest_raises_exit, getattr(_rg_cls, "__exit__", None))
    except Exception:
        pass
    if _REAL_EXCINFO_TYPE is not None:
        _add_fn_code(_pytest_raises_match, getattr(_REAL_EXCINFO_TYPE, "match", None))
    try:
        import _pytest.recwarn as _al_rw_br
        _add_fn_code(_pytest_fail_bridge, getattr(_al_rw_br, "warns", None))
        _add_fn_code(_pytest_fail_bridge, getattr(_al_rw_br, "deprecated_call", None))
        _wc_cls = getattr(_al_rw_br, "WarningsChecker", None)
        if _wc_cls is not None:
            _REAL_WARNINGS_CHECKER_TYPE = _wc_cls
            _add_fn_code(_pytest_warns_exit, getattr(_wc_cls, "__exit__", None))
    except Exception:
        pass
    # Offline mock-pytest fallback ONLY when real `_pytest.runner.CallInfo` is absent.
    if _REAL_CALLINFO_TYPE is None and _al_pytest_mod is not None:
        _add_callable_code(_pytest_fail_bridge, getattr(_al_pytest_mod, "fail", None))
        _add_fn_code(_pytest_fail_bridge, getattr(_al_pytest_mod, "raises", None))
        for _mrc_name in ("_RaisesContext", "RaisesContext"):
            _mrc_cls = getattr(_al_pytest_mod, _mrc_name, None)
            if _mrc_cls is not None:
                _mrc_exit = getattr(_mrc_cls, "__exit__", None)
                _add_fn_code(_pytest_raises_exit, _mrc_exit)
                _add_fn_code(_pytest_raises_assert_exit, _mrc_exit)

    if _REAL_UNITTEST_CASE_TYPE is not None:
        for _ut_mname, _ut_mobj in list(_REAL_TYPE_GETATTR(_REAL_UNITTEST_CASE_TYPE, "__dict__").items()):
            if _REAL_TYPE(_ut_mname) is _REAL_STR and (
                _ut_mname == "fail"
                or _ut_mname == "_baseAssertEqual"
                or _ut_mname.startswith("assert")
                or _ut_mname.startswith("fail")
            ):
                _add_fn_code(_unittest_assert_bridge, _ut_mobj)
    if _ut_case_mod is not None:
        for _ctx_name, _ctx_methods in (
            ("_BaseTestCaseContext", ("_raiseFailure",)),
            ("_AssertRaisesBaseContext", ("handle",)),
            ("_AssertRaisesContext", ("__exit__",)),
            ("_AssertWarnsContext", ("__exit__",)),
        ):
            _ctx_cls = getattr(_ut_case_mod, _ctx_name, None)
            if _ctx_cls is not None:
                for _cm in _ctx_methods:
                    _add_fn_code(_unittest_assert_bridge, getattr(_ctx_cls, _cm, None))
    try:
        import unittest._log as _al_ut_log
        _al_log_ctx = getattr(_al_ut_log, "_AssertLogsContext", None)
        if _al_log_ctx is not None:
            _add_fn_code(_unittest_assert_bridge, getattr(_al_log_ctx, "__exit__", None))
    except Exception:
        pass

    _PYTEST_FAIL_BRIDGE_CODES = frozenset(_pytest_fail_bridge)
    _PYTEST_RAISES_EXIT_CODES = frozenset(_pytest_raises_exit)
    _PYTEST_RAISES_ASSERT_EXIT_CODES = frozenset(_pytest_raises_assert_exit)
    _PYTEST_RAISES_MATCH_CODES = frozenset(_pytest_raises_match)
    _PYTEST_WARNS_EXIT_CODES = frozenset(_pytest_warns_exit)
    _UNITTEST_ASSERT_BRIDGE_CODES = frozenset(_unittest_assert_bridge)
    _PINNED_BRIDGE_CODES = _REAL_TUPLE(
        _pytest_fail_bridge
        | _pytest_raises_exit
        | _pytest_raises_assert_exit
        | _pytest_raises_match
        | _pytest_warns_exit
        | _unittest_assert_bridge
    )

    def _valid_sfl_instance_rc(ldr, expected_norm_rf):
        if _REAL_SOURCE_FILE_LOADER_TYPE is None or _REAL_TYPE(ldr) is not _REAL_SOURCE_FILE_LOADER_TYPE:
            return False
        try:
            ld = _REAL_OBJ_GETATTR(ldr, "__dict__")
        except Exception:
            return False
        if _REAL_TYPE(ld) is not _REAL_DICT:
            return False
        for lk in ld:
            if lk not in _ALLOWED_SFL_KEYS:
                return False
        lp = _REAL_DICT_GET(ld, "path", None)
        if _REAL_TYPE(lp) is not _REAL_STR or not lp:
            return False
        try:
            lrf = _REAL_OS_PATH_REALPATH(lp)
        except Exception:
            return False
        return _is_within_workspace(lrf) and _REAL_OS_PATH_NORMCASE(lrf) == expected_norm_rf

    def _valid_arw_instance_rc(arw_self):
        if _ARW_HOOK_TYPE is None or _REAL_TYPE(arw_self) is not _ARW_HOOK_TYPE:
            return False
        try:
            ad = _REAL_OBJ_GETATTR(arw_self, "__dict__")
        except Exception:
            return False
        if _REAL_TYPE(ad) is not _REAL_DICT:
            return False
        for fk in _FORBIDDEN_ARW_INST_KEYS:
            if fk in ad:
                return False
        return True

    def _is_valid_ws_exec_caller_rc(parent_f):
        if parent_f is None or _REAL_TYPE(parent_f) is not _REAL_FRAME_TYPE:
            return False
        pc = _FRAME_CODE_GET(parent_f)
        if _BOOT_LOAD_UNLOCKED_CODE is not None and pc is _BOOT_LOAD_UNLOCKED_CODE:
            gp = _FRAME_BACK_GET(parent_f)
            return gp is not None and _BOOT_FIND_AND_LOAD_UNLOCKED_CODE is not None and _FRAME_CODE_GET(gp) is _BOOT_FIND_AND_LOAD_UNLOCKED_CODE
        if _BOOT_EXEC_CODE is not None and pc is _BOOT_EXEC_CODE:
            gp = _FRAME_BACK_GET(parent_f)
            return gp is not None and _BOOT_RELOAD_CODE is not None and _FRAME_CODE_GET(gp) is _BOOT_RELOAD_CODE
        if pc in _PYTEST_IMPORT_CALLER_CODES:
            return True
        if _REAL_CALLINFO_TYPE is None and pc in direct_dispatcher_codes:
            return True
        return False

    def _authentic_ws_compile_frame_rc(cf, raw_fn):
        if cf is None or _REAL_TYPE(cf) is not _REAL_FRAME_TYPE:
            return None
        cc = _FRAME_CODE_GET(cf)
        if _ARW_REWRITE_TEST_CODE is not None and cc is _ARW_REWRITE_TEST_CODE:
            f1 = _FRAME_BACK_GET(cf)
            if f1 is None or _FRAME_CODE_GET(f1) is not _ARW_EXEC_MODULE_CODE:
                return None
            f1l = _FRAME_LOCALS_GET(f1)
            if _REAL_TYPE(f1l) is not _FRAME_LOCALS_TYPE:
                return None
            if not _valid_arw_instance_rc(_FRAME_LOCALS_GET_KEY(f1l, "self", None)):
                return None
            if not _is_valid_ws_exec_caller_rc(_FRAME_BACK_GET(f1)):
                return None
            cfl = _FRAME_LOCALS_GET(cf)
            if _REAL_TYPE(cfl) is not _FRAME_LOCALS_TYPE:
                return None
            fn_str, ok = _safe_path_str(_FRAME_LOCALS_GET_KEY(cfl, "fn", None))
            if not ok or not fn_str or fn_str.startswith("<"):
                return None
            try:
                rf = _REAL_OS_PATH_REALPATH(fn_str)
            except Exception:
                return None
            if not _is_within_workspace(rf):
                return None
            return (_REAL_ID(f1), _REAL_OS_PATH_NORMCASE(rf))
        if _BOOT_CWFR_CODE is not None and cc is _BOOT_CWFR_CODE:
            cfl = _FRAME_LOCALS_GET(cf)
            if _REAL_TYPE(cfl) is not _FRAME_LOCALS_TYPE:
                return None
            if _FRAME_LOCALS_GET_KEY(cfl, "f", None) is not _REAL_COMPILE:
                return None
            f1 = _FRAME_BACK_GET(cf)
            if f1 is None or _FRAME_CODE_GET(f1) is not _BOOT_SRC_TO_CODE:
                return None
            f2 = _FRAME_BACK_GET(f1)
            if f2 is None or _FRAME_CODE_GET(f2) is not _BOOT_SRC_GET_CODE:
                return None
            f3 = _FRAME_BACK_GET(f2)
            if f3 is None or _FRAME_CODE_GET(f3) is not _BOOT_SRC_EXEC_MODULE_CODE:
                return None
            f1l = _FRAME_LOCALS_GET(f1)
            f2l = _FRAME_LOCALS_GET(f2)
            f3l = _FRAME_LOCALS_GET(f3)
            if (
                _REAL_TYPE(f1l) is not _FRAME_LOCALS_TYPE
                or _REAL_TYPE(f2l) is not _FRAME_LOCALS_TYPE
                or _REAL_TYPE(f3l) is not _FRAME_LOCALS_TYPE
            ):
                return None
            ldr = _FRAME_LOCALS_GET_KEY(f3l, "self", None)
            if _FRAME_LOCALS_GET_KEY(f1l, "self", None) is not ldr or _FRAME_LOCALS_GET_KEY(f2l, "self", None) is not ldr:
                return None
            fn_str = None
            if _REAL_TYPE(raw_fn) is _REAL_STR:
                fn_str = raw_fn
            elif _REAL_TYPE(raw_fn) is _REAL_BYTES:
                try:
                    fn_str = _REAL_OS_FSDECODE(raw_fn)
                except Exception:
                    fn_str = None
            if not fn_str or fn_str.startswith("<"):
                return None
            try:
                rf = _REAL_OS_PATH_REALPATH(fn_str)
            except Exception:
                return None
            if not _is_within_workspace(rf):
                return None
            norm_rf = _REAL_OS_PATH_NORMCASE(rf)
            if not _valid_sfl_instance_rc(ldr, norm_rf):
                return None
            if not _is_valid_ws_exec_caller_rc(_FRAME_BACK_GET(f3)):
                return None
            return (_REAL_ID(f3), norm_rf)
        return None

    def _is_authentic_ws_exec_stack_rc(cf, co, norm_co_rf):
        if cf is None or _REAL_TYPE(cf) is not _REAL_FRAME_TYPE:
            return False
        cc = _FRAME_CODE_GET(cf)
        if _ARW_EXEC_MODULE_CODE is not None and cc is _ARW_EXEC_MODULE_CODE:
            cfl = _FRAME_LOCALS_GET(cf)
            if _REAL_TYPE(cfl) is not _FRAME_LOCALS_TYPE:
                return False
            if not _valid_arw_instance_rc(_FRAME_LOCALS_GET_KEY(cfl, "self", None)):
                return False
            if _FRAME_LOCALS_GET_KEY(cfl, "co", None) is not co:
                return False
            if _REAL_TYPE(_FRAME_LOCALS_GET_KEY(cfl, "module", None)) is not _REAL_MODULE_TYPE:
                return False
            if not _is_valid_ws_exec_caller_rc(_FRAME_BACK_GET(cf)):
                return False
            return _COMPILED_WS_EXEC_FRAMES.pop(_REAL_ID(cf), None) == norm_co_rf
        if _BOOT_CWFR_CODE is not None and cc is _BOOT_CWFR_CODE:
            cfl = _FRAME_LOCALS_GET(cf)
            if _REAL_TYPE(cfl) is not _FRAME_LOCALS_TYPE:
                return False
            if _FRAME_LOCALS_GET_KEY(cfl, "f", None) is not _REAL_EXEC:
                return False
            c_args = _FRAME_LOCALS_GET_KEY(cfl, "args", None)
            if _REAL_TYPE(c_args) is not _REAL_TUPLE or _REAL_LEN(c_args) < 1 or c_args[0] is not co:
                return False
            f1 = _FRAME_BACK_GET(cf)
            if f1 is None or _FRAME_CODE_GET(f1) is not _BOOT_SRC_EXEC_MODULE_CODE:
                return False
            f1l = _FRAME_LOCALS_GET(f1)
            if _REAL_TYPE(f1l) is not _FRAME_LOCALS_TYPE:
                return False
            if not _valid_sfl_instance_rc(_FRAME_LOCALS_GET_KEY(f1l, "self", None), norm_co_rf):
                return False
            if _FRAME_LOCALS_GET_KEY(f1l, "code", None) is not co:
                return False
            if _REAL_TYPE(_FRAME_LOCALS_GET_KEY(f1l, "module", None)) is not _REAL_MODULE_TYPE:
                return False
            if not _is_valid_ws_exec_caller_rc(_FRAME_BACK_GET(f1)):
                return False
            return _COMPILED_WS_EXEC_FRAMES.pop(_REAL_ID(f1), None) == norm_co_rf
        return False

    def _pin_ws_code_tree(co):
        stack_c = [co]
        while stack_c and _REAL_LEN(_PINNED_WS_CODES) < 65536:
            cc = stack_c.pop()
            if _REAL_TYPE(cc) is not _REAL_CODE_TYPE:
                continue
            cid = _REAL_ID(cc)
            if cid in _TRUSTED_LOADED_WS_CODE_IDS:
                continue
            _TRUSTED_LOADED_WS_CODE_IDS.add(cid)
            _PINNED_WS_CODES.append(cc)
            for cst in cc.co_consts:
                if _REAL_TYPE(cst) is _REAL_CODE_TYPE:
                    stack_c.append(cst)

    _MON_MOD = getattr(_al_sys, "monitoring", None)
    _MON_TOOL_ID = [None]
    _MON_EVENTS_MASK = [0]
    _MON_EV_RAISE = None
    _MON_EV_RERAISE = None
    _MON_EV_HANDLED = None
    _REAL_MON_GET_TOOL = getattr(_MON_MOD, "get_tool", None) if _MON_MOD is not None else None
    _REAL_MON_GET_EVENTS = getattr(_MON_MOD, "get_events", None) if _MON_MOD is not None else None
    _REAL_MON_GET_CALLBACK = getattr(_MON_MOD, "get_callback", None) if _MON_MOD is not None else None
    _LOCKED_MON_ATTRS = ()

    def _locked_mon_mutator(*_a, **_k):
        raise PermissionError("assertledger: sys.monitoring mutation denied during pytest verification")

    def _is_tracked_exc(exc):
        et = _REAL_TYPE(exc)
        return et is _REAL_ASSERTION_ERROR or (_REAL_PYTEST_FAILED is not None and et is _REAL_PYTEST_FAILED)

    def _is_authentic_runner_catch_stack():
        try:
            cur = _REAL_GETFRAME(2)
        except Exception:
            return False
        if cur is None:
            return False
        req_anc = makereport_ancestor_codes if _REAL_CALLINFO_TYPE is not None else sessionfinish_ancestor_codes
        saw_required = not req_anc
        hops = 0
        while cur is not None and hops < 256:
            hops += 1
            if _REAL_TYPE(cur) is not _REAL_FRAME_TYPE:
                return False
            fc = _FRAME_CODE_GET(cur)
            if _is_untrusted_code_obj(fc):
                return False
            if req_anc and fc in req_anc:
                saw_required = True
            cur = _FRAME_BACK_GET(cur)
        return saw_required

    def _on_mon_raise(code, offset, exc):
        if _FINISHED[0]:
            return
        try:
            if not _is_tracked_exc(exc):
                return
            eid = _REAL_ID(exc)
            rec = _REAL_DICT_GET(_EXC_TRACK, eid, None)
            if rec is None:
                if _REAL_LEN(_EXC_TRACK) >= _EXC_TRACK_LIMIT:
                    return
                tb = _BASEEXC_TB_GET(exc)
                raw_code = _CODE_BYTES_GET(code)
                in_active_call = bool(_ACTIVE_CALL_ITEMS) or _REAL_CALLINFO_TYPE is None
                is_fresh = (
                    in_active_call
                    and _REAL_GET_IDENT() == _MAIN_THREAD_IDENT
                    and tb is not None
                    and _REAL_TYPE(tb) is _REAL_TRACEBACK_TYPE
                    and _TB_NEXT_GET(tb) is None
                    and _FRAME_CODE_GET(_TB_FRAME_GET(tb)) is code
                    and 0 <= _TB_LASTI_GET(tb) < _REAL_LEN(raw_code)
                    and raw_code[_TB_LASTI_GET(tb)] == _RAISE_VARARGS_OP
                )
                _EXC_TRACK[eid] = [exc, "unwinding" if is_fresh else "tainted", tb, _CUR_CALL_SEQ[0], []]
                return
            if rec[0] is not exc:
                _EXC_TRACK[eid] = [exc, "tainted", None, _CUR_CALL_SEQ[0], []]
                return
            st = rec[1]
            if st == "tainted":
                return
            if st == "handled":
                if code in _TRUSTED_RUNNER_CATCH_CODES and _is_authentic_runner_catch_stack():
                    rec[1] = "runner_caught"
                    rec[4].clear()
                elif rec[4] and _CTX_EXIT_CODES:
                    is_ctx_prop = False
                    try:
                        cur_f = _REAL_GETFRAME(1)
                        caller_f = _FRAME_BACK_GET(cur_f) if cur_f is not None else None
                        if caller_f is not None and _FRAME_CODE_GET(caller_f) in _CTX_EXIT_CODES:
                            cfl = _FRAME_LOCALS_GET(caller_f)
                            if _REAL_TYPE(cfl) is _FRAME_LOCALS_TYPE and _FRAME_LOCALS_GET_KEY(cfl, "value", None) is exc:
                                anc = _FRAME_BACK_GET(caller_f)
                                hops = 0
                                while anc is not None and hops < 32 and _FRAME_CODE_GET(anc) in _EXIT_STACK_CODES:
                                    anc_fl = _FRAME_LOCALS_GET(anc)
                                    if _REAL_TYPE(anc_fl) is not _FRAME_LOCALS_TYPE:
                                        anc = None
                                        break
                                    ed = _FRAME_LOCALS_GET_KEY(anc_fl, "exc_details", None)
                                    if _REAL_TYPE(ed) is not _REAL_TUPLE or _REAL_LEN(ed) < 2 or ed[1] is not exc:
                                        anc = None
                                        break
                                    anc = _FRAME_BACK_GET(anc)
                                    hops += 1
                                if anc is not None and _FRAME_CODE_GET(anc) is rec[4][-1]:
                                    is_ctx_prop = True
                    except Exception:
                        is_ctx_prop = False
                    if is_ctx_prop:
                        rec[1] = "unwinding"
                    else:
                        rec[1] = "tainted"
                else:
                    rec[1] = "tainted"
                return
            if st == "runner_caught":
                if code not in _TRUSTED_RUNNER_UNWIND_CODES or not _is_authentic_runner_catch_stack():
                    rec[1] = "tainted"
                return
            if st == "unwinding":
                raw_code = _CODE_BYTES_GET(code)
                if (
                    0 <= offset < _REAL_LEN(raw_code)
                    and raw_code[offset] == _RAISE_VARARGS_OP
                    and (code not in _TRUSTED_RUNNER_CATCH_CODES or not _is_authentic_runner_catch_stack())
                ):
                    rec[1] = "tainted"
        except BaseException:
            pass

    def _on_mon_handled(code, offset, exc):
        if _FINISHED[0]:
            return
        try:
            if not _is_tracked_exc(exc):
                return
            rec = _REAL_DICT_GET(_EXC_TRACK, _REAL_ID(exc), None)
            if rec is None or rec[0] is not exc:
                return
            if rec[1] == "unwinding":
                if code in _TRUSTED_RUNNER_CATCH_CODES and _is_authentic_runner_catch_stack():
                    rec[1] = "runner_caught"
                    rec[4].clear()
                elif code in _SUBTEST_NATIVE_DISPATCH_CODES or code in _UNITTEST_TPE_CODES:
                    rec[1] = "handled"
                elif code in _UNITTEST_SUBTEST_CODES:
                    if _REAL_LEN(rec[4]) < 64:
                        rec[4].append(code)
                        rec[1] = "handled"
                    else:
                        rec[1] = "tainted"
                elif code in _TRUSTED_RUNNER_CATCH_CODES:
                    rec[1] = "tainted"
                elif code in _CTX_EXIT_CODES and rec[4]:
                    rec[1] = "handled"
                else:
                    if _REAL_LEN(rec[4]) < 64:
                        rec[4].append(code)
                        rec[1] = "handled"
                    else:
                        rec[1] = "tainted"
        except BaseException:
            pass

    def _on_mon_reraise(code, offset, exc):
        if _FINISHED[0]:
            return
        try:
            if not _is_tracked_exc(exc):
                return
            rec = _REAL_DICT_GET(_EXC_TRACK, _REAL_ID(exc), None)
            if rec is None or rec[0] is not exc:
                return
            if rec[1] == "handled":
                raw_code = _CODE_BYTES_GET(code)
                is_compiler_reraise = (
                    _RERAISE_OP >= 0
                    and 0 <= offset < _REAL_LEN(raw_code)
                    and raw_code[offset] == _RERAISE_OP
                )
                if is_compiler_reraise and rec[4] and rec[4][-1] is code:
                    rec[4].pop()
                    rec[1] = "unwinding"
                else:
                    rec[1] = "tainted"
        except BaseException:
            pass

    def _setup_and_lock_monitoring():
        # Run PEP 669 tool registration & capability revocation inside a nested scope so NO
        # closure variable retains any reference to `set_events`, `set_local_events`,
        # `use_tool_id`, `free_tool_id`, `clear_tool_id`, `register_callback`, or `restart_events`.
        if _MON_MOD is None:
            return (None, 0, None, None, None, ())
        _readonly_mon = frozenset(("get_tool", "get_events", "get_local_events", "_all_events"))
        tid_sel = None
        mask_sel = 0
        ev_r = None
        ev_rr = None
        ev_h = None
        try:
            _mon_ev = _MON_MOD.events
            ev_r = _mon_ev.RAISE
            ev_rr = _mon_ev.RERAISE
            ev_h = _mon_ev.EXCEPTION_HANDLED
            _mask = ev_r | ev_rr | ev_h
            for _cand_tid in (5, 4, 3, 2, 1):
                if _MON_MOD.get_tool(_cand_tid) is None:
                    _MON_MOD.use_tool_id(_cand_tid, "assertledger_pytest")
                    _MON_MOD.register_callback(_cand_tid, ev_r, _on_mon_raise)
                    _MON_MOD.register_callback(_cand_tid, ev_rr, _on_mon_reraise)
                    _MON_MOD.register_callback(_cand_tid, ev_h, _on_mon_handled)
                    _MON_MOD.set_events(_cand_tid, _mask)
                    tid_sel = _cand_tid
                    mask_sel = _mask
                    break
        except Exception:
            tid_sel = None
            mask_sel = 0
        # Revoke ALL mutator callables on `sys.monitoring.__dict__` (including unaudited
        # `set_events`, `set_local_events`, `clear_tool_id`, etc.) BEFORE any conftest/test runs.
        locked = []
        _mon_dict = getattr(_MON_MOD, "__dict__", None)
        if _REAL_TYPE(_mon_dict) is _REAL_DICT:
            for _mk, _mv in list(_mon_dict.items()):
                if (
                    _REAL_TYPE(_mk) is _REAL_STR
                    and not _mk.startswith("__")
                    and _mk not in _readonly_mon
                    and callable(_mv)
                ):
                    _mon_dict[_mk] = _locked_mon_mutator
                    locked.append(_mk)
        return (tid_sel, mask_sel, ev_r, ev_rr, ev_h, _REAL_TUPLE(locked))

    (
        _MON_TOOL_ID[0],
        _MON_EVENTS_MASK[0],
        _MON_EV_RAISE,
        _MON_EV_RERAISE,
        _MON_EV_HANDLED,
        _LOCKED_MON_ATTRS,
    ) = _setup_and_lock_monitoring()
    del _setup_and_lock_monitoring

    _PRE312_TRACE_ACTIVE = [False]
    _PRE312_TRACE_ENABLED = [False]
    _PRE312_UNWIND_BY_FRAME = {}

    # Zero-closure, zero-state trace shim passed to `sys.settrace` on Python 3.10/3.11.
    # Inspecting `sys.gettrace()` or `frame.f_trace` exposes ZERO closure cells (`__closure__
    # is None`) and an isolated 2-key `__globals__` dict (`_audit` and `_self` only); all
    # mutable `_EXC_TRACK` / `_PRE312_UNWIND_BY_FRAME` / `_TRUSTED_RUNNER_UNWIND_CODES` state
    # stays strictly inside `_recorder_hook`'s uninspectable C audit-hook closure.
    def _pre312_trace_proto(frame, event, arg):
        if event == "call":
            try:
                frame.f_trace_lines = False
                frame.f_trace_opcodes = False
            except:
                pass
            return _self
        _audit("_assertledger_pytest_tr", frame, event, arg)
        return _self

    _PRE312_SHIM_GLOBALS = {"_audit": _REAL_AUDIT}
    _PRE312_TRACE_SHIM = _REAL_FUNCTION_TYPE(
        _pre312_trace_proto.__code__,
        _PRE312_SHIM_GLOBALS,
        "_assertledger_pre312_trace",
    )
    _PRE312_SHIM_GLOBALS["_self"] = _PRE312_TRACE_SHIM
    _PRE312_TRACE_SHIM_CODE = _PRE312_TRACE_SHIM.__code__
    del _pre312_trace_proto

    def _is_pre312_ctx_exit_prop(frame, eid, ev, tb):
        if not _CTX_EXIT_CODES:
            return False
        caller_f = _FRAME_BACK_GET(frame)
        if caller_f is None or _FRAME_CODE_GET(caller_f) not in _CTX_EXIT_CODES:
            return False
        cfl = _FRAME_LOCALS_GET(caller_f)
        if _REAL_TYPE(cfl) is not _FRAME_LOCALS_TYPE or _FRAME_LOCALS_GET_KEY(cfl, "value", None) is not ev:
            return False
        anc = _FRAME_BACK_GET(caller_f)
        hops = 0
        while anc is not None and hops < 32 and _FRAME_CODE_GET(anc) in _EXIT_STACK_CODES:
            anc_fl = _FRAME_LOCALS_GET(anc)
            if _REAL_TYPE(anc_fl) is not _FRAME_LOCALS_TYPE:
                return False
            ed = _FRAME_LOCALS_GET_KEY(anc_fl, "exc_details", None)
            if _REAL_TYPE(ed) is not _REAL_TUPLE or _REAL_LEN(ed) < 2 or ed[1] is not ev:
                return False
            anc = _FRAME_BACK_GET(anc)
            hops += 1
        if anc is None:
            return False
        anc_entry = _REAL_DICT_GET(_PRE312_UNWIND_BY_FRAME, _REAL_ID(anc), None)
        return anc_entry is not None and anc_entry[0] == eid and _TB_NEXT_GET(tb) is anc_entry[1]

    def _detect_pre312_ut_phase(frame):
        cur = frame
        hops = 0
        while cur is not None and hops < 64:
            hops += 1
            fc = _FRAME_CODE_GET(cur)
            if fc in _UNITTEST_SETUP_CODES:
                return "setup"
            if fc in _UNITTEST_TEARDOWN_CODES:
                return "teardown"
            if fc in _UNITTEST_TESTMETHOD_CODES:
                return "call"
            cur = _FRAME_BACK_GET(cur)
        return None

    def _find_pre312_subtest_owner(frame):
        if _REAL_UNITTEST_SUBTEST_TYPE is None or _FRAME_CODE_GET(frame) not in _UNITTEST_TPE_CODES:
            return None
        try:
            fl = _FRAME_LOCALS_GET(frame)
        except Exception:
            return None
        if _REAL_TYPE(fl) is not _FRAME_LOCALS_TYPE:
            return None
        tc_obj = _FRAME_LOCALS_GET_KEY(fl, "test_case", None)
        if _REAL_TYPE(tc_obj) is not _REAL_UNITTEST_SUBTEST_TYPE:
            return None
        f1 = _FRAME_BACK_GET(frame)
        if f1 is None or _FRAME_CODE_GET(f1) not in _CTX_EXIT_CODES:
            return None
        f2 = _FRAME_BACK_GET(f1)
        if f2 is None or _FRAME_CODE_GET(f2) not in _UNITTEST_SUBTEST_CODES:
            return None
        f3 = _FRAME_BACK_GET(f2)
        if f3 is None or _FRAME_CODE_GET(f3) not in _CTX_EXIT_CODES:
            return None
        return _FRAME_BACK_GET(f3)

    def _handle_pre312_exception(frame, et, ev, tb):
        fid = _REAL_ID(frame)
        if _is_tracked_exc(ev):
            eid = _REAL_ID(ev)
            rec = _REAL_DICT_GET(_EXC_TRACK, eid, None)
            if rec is None:
                prev = _PRE312_UNWIND_BY_FRAME.pop(fid, None)
                if prev is not None and prev[0] != eid:
                    prec = _REAL_DICT_GET(_EXC_TRACK, prev[0], None)
                    if prec is not None and prec[1] == "unwinding":
                        prec[1] = "tainted"
                if _REAL_LEN(_EXC_TRACK) < _EXC_TRACK_LIMIT:
                    raw_code = _CODE_BYTES_GET(_FRAME_CODE_GET(frame))
                    is_fresh = (
                        _REAL_GET_IDENT() == _MAIN_THREAD_IDENT
                        and tb is not None
                        and _REAL_TYPE(tb) is _REAL_TRACEBACK_TYPE
                        and _TB_NEXT_GET(tb) is None
                        and _TB_FRAME_GET(tb) is frame
                        and 0 <= _TB_LASTI_GET(tb) < _REAL_LEN(raw_code)
                        and raw_code[_TB_LASTI_GET(tb)] == _RAISE_VARARGS_OP
                    )
                    ut_phase = _detect_pre312_ut_phase(frame) if is_fresh else None
                    _EXC_TRACK[eid] = [ev, "unwinding" if is_fresh else "tainted", tb, _CUR_CALL_SEQ[0], tb, ut_phase, None]
                    if is_fresh:
                        _PRE312_UNWIND_BY_FRAME[fid] = (eid, tb)
            else:
                if rec[0] is not ev or rec[1] == "tainted":
                    rec[1] = "tainted"
                elif rec[1] == "subtest_caught":
                    fc = _FRAME_CODE_GET(frame)
                    if fc not in _TRUSTED_RUNNER_UNWIND_CODES and fc not in _UNITTEST_ASYNC_LOOP_RUNNER_CODES:
                        rec[1] = "tainted"
                else:
                    prev_tb = rec[4]
                    fc = _FRAME_CODE_GET(frame)
                    if fc in _UNITTEST_TPE_CODES:
                        owner_f = _find_pre312_subtest_owner(frame)
                        if owner_f is not None:
                            rec[1] = "subtest_caught"
                            rec[4] = tb
                            rec[6] = owner_f
                            _PRE312_UNWIND_BY_FRAME.pop(_REAL_ID(owner_f), None)
                            f1 = _FRAME_BACK_GET(frame)
                            f2 = _FRAME_BACK_GET(f1) if f1 is not None else None
                            if f2 is not None:
                                _PRE312_UNWIND_BY_FRAME.pop(_REAL_ID(f2), None)
                            return
                        rec[4] = tb
                        _PRE312_UNWIND_BY_FRAME[fid] = (eid, tb)
                    elif _is_pre312_ctx_exit_prop(frame, eid, ev, tb):
                        _PRE312_UNWIND_BY_FRAME[fid] = (eid, tb)
                    elif fc in _CTX_EXIT_CODES or fc in _EXIT_STACK_CODES:
                        _PRE312_UNWIND_BY_FRAME[fid] = (eid, tb)
                    elif (
                        _TB_NEXT_GET(tb) is prev_tb
                        or fc in _TRUSTED_RUNNER_UNWIND_CODES
                        or fc in _UNITTEST_ASYNC_LOOP_RUNNER_CODES
                    ):
                        rec[4] = tb
                        _PRE312_UNWIND_BY_FRAME[fid] = (eid, tb)
                    else:
                        rec[1] = "tainted"
        else:
            if et is _REAL_STOP_ITERATION and tb is None:
                return
            prev = _PRE312_UNWIND_BY_FRAME.pop(fid, None)
            if prev is not None:
                prec = _REAL_DICT_GET(_EXC_TRACK, prev[0], None)
                if prec is not None and prec[1] == "unwinding":
                    prec[1] = "tainted"

    def _handle_pre312_return(frame, arg):
        fid = _REAL_ID(frame)
        prev = _PRE312_UNWIND_BY_FRAME.pop(fid, None)
        if prev is not None:
            fc = _FRAME_CODE_GET(frame)
            if fc not in _TRUSTED_RUNNER_UNWIND_CODES and fc not in _UNITTEST_ASYNC_LOOP_RUNNER_CODES:
                fl = _FRAME_LASTI_GET(frame)
                raw_code = _CODE_BYTES_GET(fc)
                is_normal_ret = (arg is not None) or (
                    _RETURN_VALUE_OP >= 0
                    and 0 <= fl < _REAL_LEN(raw_code)
                    and raw_code[fl] == _RETURN_VALUE_OP
                )
                if is_normal_ret:
                    prec = _REAL_DICT_GET(_EXC_TRACK, prev[0], None)
                    if prec is not None and prec[1] == "unwinding":
                        prec[1] = "tainted"

    def _set_pre312_trace(fn):
        _REAL_SETTRACE(fn)

    if _MON_TOOL_ID[0] is None and settrace_allowed_code_box is not None:
        settrace_allowed_code_box[0] = _set_pre312_trace.__code__

    def _emit_op(op_dict, is_final=False):
        ev_str = _REAL_STR_JOIN(_REAL_C_JSON_ENCODER(op_dict, 0))
        _REAL_AUDIT("_assertledger_pytest_emit", ev_str, _REAL_BOOL(is_final))

    allowed_emit_code_box[0] = _emit_op.__code__
    _emit_op({"op": "init", "workspaceRoot": workspace_root})

    def _mark_tampered():
        _emit_op({"op": "tampered"})

    def _is_subclass_type(cls, expected_base):
        if cls is None or expected_base is None:
            return False
        if _REAL_TYPE(cls) is not _REAL_TYPE and _REAL_TYPE not in _REAL_TYPE_GETATTR(_REAL_TYPE(cls), "__mro__"):
            return False
        return expected_base in _REAL_TYPE_GETATTR(cls, "__mro__")

    def _raw_attr(obj, name, default=None):
        if obj is None:
            return default
        cls = _REAL_TYPE(obj)
        mro = _REAL_TYPE_GETATTR(cls, "__mro__")
        for base in mro:
            cls_dict = _REAL_TYPE_GETATTR(base, "__dict__")
            if "__dict__" in cls_dict:
                dd = cls_dict["__dict__"]
                dd_t = _REAL_TYPE(dd)
                if dd_t is _REAL_GETSET_DESC_TYPE or dd_t is _REAL_MEMBER_DESC_TYPE:
                    try:
                        inst_dict = dd.__get__(obj, cls)
                    except AttributeError:
                        inst_dict = None
                    if _REAL_TYPE(inst_dict) is _REAL_DICT:
                        val = _REAL_DICT_GET(inst_dict, name, _MISSING)
                        if val is not _MISSING:
                            return val
                break
        for base in mro:
            cls_dict = _REAL_TYPE_GETATTR(base, "__dict__")
            if name in cls_dict:
                desc = cls_dict[name]
                dt = _REAL_TYPE(desc)
                if dt is _REAL_MEMBER_DESC_TYPE or dt is _REAL_GETSET_DESC_TYPE:
                    try:
                        return desc.__get__(obj, cls)
                    except AttributeError:
                        return default
                return default
        return default

    def _safe_path_str(raw):
        if raw is None:
            return (None, True)
        rt = _REAL_TYPE(raw)
        if rt is _REAL_STR:
            return (raw, True)
        if rt in _REAL_PATH_TYPES:
            cached = _raw_attr(raw, "_str", _MISSING)
            if cached is not _MISSING:
                if _REAL_TYPE(cached) is _REAL_STR:
                    return (cached, True)
                return (None, False)
            raw_paths = _raw_attr(raw, "_raw_paths", _MISSING)
            if raw_paths is not _MISSING:
                if _REAL_TYPE(raw_paths) is _REAL_LIST and raw_paths:
                    for seg in raw_paths:
                        if _REAL_TYPE(seg) is not _REAL_STR:
                            return (None, False)
                    return (_REAL_OS_PATH_JOIN(*raw_paths), True)
                return (None, False)
            parts = _raw_attr(raw, "_parts", _MISSING)
            if parts is not _MISSING and _REAL_TYPE(parts) is _REAL_LIST and parts:
                for seg in parts:
                    if _REAL_TYPE(seg) is not _REAL_STR:
                        return (None, False)
                return (_REAL_OS_PATH_JOIN(*parts), True)
            return (None, False)
        if _REAL_LEGACY_PATH_TYPE is not None and rt is _REAL_LEGACY_PATH_TYPE:
            sp = _raw_attr(raw, "strpath", None)
            if _REAL_TYPE(sp) is _REAL_STR:
                return (sp, True)
        return (None, False)

    def _is_within_workspace(real_file):
        if not real_file or not workspace_root:
            return False
        norm_f = _REAL_OS_PATH_NORMCASE(real_file)
        norm_w = _REAL_OS_PATH_NORMCASE(workspace_root).rstrip("/\\")
        if norm_f == norm_w:
            return False
        if not (norm_f.startswith(norm_w + _OS_SEP) or norm_f.startswith(norm_w + "/")):
            return False
        for _ep_n in active_env_prefixes:
            if norm_f == _ep_n or norm_f.startswith(_ep_n + _OS_SEP) or norm_f.startswith(_ep_n + "/"):
                return False
        return True

    _PINNED_BOOTSTRAP_CODES = trusted_bootstrap_code_refs
    _TRUSTED_BOOTSTRAP_CODE_IDS = trusted_bootstrap_code_ids
    _TRUSTED_BOOTSTRAP_MOD_IDS = trusted_bootstrap_mod_ids
    _TRUSTED_BOOTSTRAP_TYPE_IDS = trusted_bootstrap_type_ids

    def _is_trusted_bootstrap_code(code):
        if _REAL_TYPE(code) is not _REAL_CODE_TYPE:
            return False
        if _REAL_ID(code) in _TRUSTED_BOOTSTRAP_CODE_IDS:
            return True
        fn = _CODE_FILENAME_GET(code)
        if _REAL_TYPE(fn) is _REAL_STR and fn.startswith("<frozen "):
            return True
        return False

    _REAL_ZIPIMPORTER_TYPE_RC = None
    try:
        import zipimport as _al_zi_rc
        _REAL_ZIPIMPORTER_TYPE_RC = getattr(_al_zi_rc, "zipimporter", None)
    except Exception:
        _REAL_ZIPIMPORTER_TYPE_RC = None

    def _is_zipimport_file_rc(fn):
        if _REAL_TYPE(fn) is not _REAL_STR or not fn:
            return False
        if fn == "<frozen zipimport>" or fn == "zipimport.py":
            return True
        norm_fn = fn.replace("\\", "/")
        return norm_fn.endswith("/zipimport.py")

    def _is_trusted_zipimport_frame_rc(cf):
        cur = cf
        hops = 0
        while cur is not None and hops < 8:
            hops += 1
            cc = _FRAME_CODE_GET(cur)
            cfn = _CODE_FILENAME_GET(cc)
            if not _is_zipimport_file_rc(cfn) and cc is not _BOOT_CWFR_CODE:
                break
            cfl = _FRAME_LOCALS_GET(cur)
            if _REAL_TYPE(cfl) is _FRAME_LOCALS_TYPE:
                s_obj = _FRAME_LOCALS_GET_KEY(cfl, "self", None)
                if _REAL_ZIPIMPORTER_TYPE_RC is not None and _REAL_TYPE(s_obj) is _REAL_ZIPIMPORTER_TYPE_RC:
                    arch = _raw_attr(s_obj, "archive", None)
                    return _REAL_TYPE(arch) is _REAL_STR and _is_trusted_import_artifact_rc(arch)
                arch_v = _FRAME_LOCALS_GET_KEY(cfl, "archive", None)
                if _REAL_TYPE(arch_v) is _REAL_STR:
                    return _is_trusted_import_artifact_rc(arch_v)
            cur = _FRAME_BACK_GET(cur)
        return False

    _DENIED_INTERNAL_MOD_EXACT_RC = frozenset((
        "_assertledger_pytest_plugin",
        "_assertledger_pytest_runner",
        "_testcapi",
        "_testinternalcapi",
        "_testlimitedcapi",
        "_testbuffer",
        "_testclinic",
        "_testclinic_limited",
        "_testconsole",
        "_testimportmultiple",
        "_testmultiphase",
        "_testsinglephase",
        "_testexternalinspection",
        "_testembed",
        "_ctypes_test",
        "_remote_debugging",
        "_interpreters",
        "_interpchannels",
        "_interpqueues",
        "_xxsubinterpreters",
        "_xxinterpchannels",
        "_xxinterpqueues",
        "interpreters",
        "xxlimited",
        "xxlimited_35",
        "xxsubtype",
    ))
    _DENIED_STDLIB_EXT_STEMS_RC = frozenset((
        "_testcapi",
        "_testinternalcapi",
        "_testlimitedcapi",
        "_testbuffer",
        "_testclinic",
        "_testclinic_limited",
        "_testconsole",
        "_testimportmultiple",
        "_testmultiphase",
        "_testsinglephase",
        "_testexternalinspection",
        "_testembed",
        "_ctypes_test",
        "_remote_debugging",
        "_interpreters",
        "_interpchannels",
        "_interpqueues",
        "_xxsubinterpreters",
        "_xxinterpchannels",
        "_xxinterpqueues",
        "xxlimited",
        "xxlimited_35",
        "xxsubtype",
    ))
    _DENIED_EVENT_PREFIXES_RC = (
        "interpreters.",
        "_interpreters.",
        "_xxsubinterpreters.",
        "_testcapi.",
        "_testinternalcapi.",
        "_remote_debugging.",
    )
    _IS_POSIX_RC = _al_os.name == "posix"

    def _is_denied_internal_mod_rc(mod):
        if _REAL_TYPE(mod) is not _REAL_STR or not mod:
            return False
        top = mod.split(".", 1)[0]
        if top in _DENIED_INTERNAL_MOD_EXACT_RC:
            return True
        if (
            mod == "concurrent.interpreters"
            or mod.startswith("concurrent.interpreters.")
            or mod == "test.support.interpreters"
            or mod.startswith("test.support.interpreters.")
        ):
            return True
        return False

    def _is_trusted_import_artifact_rc(raw_val, is_dynamic=False):
        if raw_val is None:
            return False
        if _REAL_TYPE(raw_val) is _REAL_BYTES:
            try:
                ps = _REAL_OS_FSDECODE(raw_val)
            except Exception:
                return False
        else:
            ps, ok = _safe_path_str(raw_val)
            if not ok:
                return False
        if not ps or ps.startswith("<"):
            return False
        try:
            real_f = _REAL_OS_PATH_REALPATH(ps)
        except Exception:
            return False
        if _is_within_workspace(real_f):
            return False
        base_low = _REAL_OS_PATH_BASENAME(real_f).lower()
        base_stem = base_low.split(".", 1)[0]
        is_native_ext = is_dynamic or base_low.endswith((".so", ".pyd", ".dylib", ".dll")) or ".so." in base_low
        if base_stem in _DENIED_STDLIB_EXT_STEMS_RC or (is_native_ext and base_stem.startswith("_test")):
            return False
        if _IS_POSIX_RC and is_native_ext and base_stem == "_ctypes" and "_ctypes" in _al_sys.modules:
            return False
        norm_f = _REAL_OS_PATH_NORMCASE(real_f)
        for td in trusted_import_dirs:
            norm_d = _REAL_OS_PATH_NORMCASE(td).rstrip("/\\")
            if norm_f == norm_d or norm_f.startswith(norm_d + _OS_SEP) or norm_f.startswith(norm_d + "/"):
                return True
        return False

    def _is_trusted_framework_filename(filename):
        if _REAL_TYPE(filename) is not _REAL_STR or not filename:
            return False
        if filename.startswith("<"):
            return filename.startswith("<frozen ")
        try:
            real_f = _REAL_OS_PATH_REALPATH(filename)
        except Exception:
            return False
        if _is_within_workspace(real_f):
            return False
        norm_f = _REAL_OS_PATH_NORMCASE(real_f)
        if plugin_file and norm_f == _REAL_OS_PATH_NORMCASE(plugin_file):
            return True
        if runner_file and norm_f == _REAL_OS_PATH_NORMCASE(runner_file):
            return True
        for td in trusted_framework_dirs:
            norm_d = _REAL_OS_PATH_NORMCASE(td).rstrip("/\\")
            if norm_f.startswith(norm_d + _OS_SEP) or norm_f.startswith(norm_d + "/"):
                return True
        return False

    def _is_untrusted_code_filename(filename):
        return not _is_trusted_framework_filename(filename)

    def _is_untrusted_code_obj(code):
        if _REAL_TYPE(code) is not _REAL_CODE_TYPE:
            return True
        if _TRUSTED_BOOTSTRAP_CODE_IDS:
            return not _is_trusted_bootstrap_code(code)
        return _is_untrusted_code_filename(_CODE_FILENAME_GET(code))

    def _plugin_source_file(plugin):
        if plugin is None:
            return None
        pf = _raw_attr(plugin, "__file__", None)
        if _REAL_TYPE(pf) is _REAL_STR and pf:
            return pf
        cls = _REAL_TYPE(plugin)
        mname = _raw_cls_attr(cls, "__module__")
        if _REAL_TYPE(mname) is _REAL_STR and mname:
            mod = _REAL_DICT_GET(_al_sys.modules, mname, None)
            if mod is not None:
                mf = _raw_attr(mod, "__file__", None)
                if _REAL_TYPE(mf) is _REAL_STR and mf:
                    return mf
        return None

    def _caller_hookimpls_list(caller):
        impls = _raw_attr(caller, "_hookimpls", None)
        if _REAL_TYPE(impls) is _REAL_LIST:
            return impls
        nw = _raw_attr(caller, "_nonwrappers", None)
        wr = _raw_attr(caller, "_wrappers", None)
        if _REAL_TYPE(nw) is _REAL_LIST or _REAL_TYPE(wr) is _REAL_LIST:
            out = []
            if _REAL_TYPE(nw) is _REAL_LIST:
                out.extend(nw)
            if _REAL_TYPE(wr) is _REAL_LIST:
                out.extend(wr)
            return out
        return None

    def _plugin_has_untrusted_critical_hook(plugin):
        if plugin is None:
            return False
        cls = _REAL_TYPE(plugin)
        for hname in _CRITICAL_HOOK_NAMES:
            fn = _raw_attr(plugin, hname, None)
            if fn is None:
                for base in _REAL_TYPE_GETATTR(cls, "__mro__"):
                    bdict = _REAL_TYPE_GETATTR(base, "__dict__")
                    if hname in bdict:
                        fn = bdict[hname]
                        break
            if fn is None:
                continue
            code = _raw_attr(fn, "__code__", None)
            if code is None:
                inner_fn = _raw_attr(fn, "__func__", None)
                if inner_fn is not None:
                    code = _raw_attr(inner_fn, "__code__", None)
            if _REAL_TYPE(code) is not _REAL_CODE_TYPE:
                return True
            if _is_untrusted_code_obj(code):
                return True
        return False

    def _snapshot_plugin_manager(session):
        if session is None:
            return (None, True)
        config = _raw_attr(session, "config", None)
        if config is None:
            return (None, True)
        pm = _raw_attr(config, "pluginmanager", None)
        if pm is None:
            return (None, True)
        pm_hook = _raw_attr(pm, "hook", None)
        cfg_hook = _raw_attr(config, "hook", None)
        if cfg_hook is not None and pm_hook is not None and cfg_hook is not pm_hook:
            is_std_proxy = (
                _REAL_HOOKPROXY_TYPE is not None
                and _REAL_TYPE(cfg_hook) is _REAL_HOOKPROXY_TYPE
                and _raw_attr(cfg_hook, "_hook_relay", None) is pm_hook
            )
            if not is_std_proxy:
                return (None, False)
            for hname in _CRITICAL_HOOK_NAMES:
                cached_h = _raw_attr(cfg_hook, hname, _MISSING)
                if cached_h is not _MISSING and cached_h is not _raw_attr(pm_hook, hname, None):
                    return (None, False)
        p2h = _raw_attr(pm, "_plugin2hookcallers", None)
        if p2h is not None and _REAL_TYPE(p2h) is not _REAL_DICT:
            return (None, False)
        plugin_ids = _REAL_TUPLE(_REAL_ID(k) for k in p2h) if p2h is not None else None
        hook_snaps = []
        if pm_hook is not None:
            for hname in _CRITICAL_HOOK_NAMES:
                caller = _raw_attr(pm_hook, hname, None)
                if caller is None:
                    continue
                impls = _caller_hookimpls_list(caller)
                if impls is None:
                    continue
                entries = []
                for impl in impls:
                    fn = _raw_attr(impl, "function", None)
                    code = _raw_attr(fn, "__code__", None)
                    if code is None:
                        inner = _raw_attr(fn, "__func__", None)
                        if inner is not None:
                            code = _raw_attr(inner, "__code__", None)
                    if _REAL_TYPE(code) is not _REAL_CODE_TYPE:
                        return (None, False)
                    if _is_untrusted_code_obj(code):
                        return (None, False)
                    entries.append((impl, _raw_attr(impl, "plugin", None), fn, code))
                hook_snaps.append((hname, caller, _REAL_TUPLE(entries)))
        return ((config, pm, pm_hook, cfg_hook, plugin_ids, _REAL_TUPLE(hook_snaps)), True)

    def _hooks_snap_equal(a, b, allow_trusted_reg_append=False):
        if a is None or b is None:
            return False
        if (
            a[0] is not b[0]
            or a[1] is not b[1]
            or a[2] is not b[2]
            or a[3] is not b[3]
            or _REAL_LEN(a[5]) != _REAL_LEN(b[5])
        ):
            return False
        for idx in range(_REAL_LEN(a[5])):
            lh = a[5][idx]
            ch = b[5][idx]
            if lh[0] != ch[0] or lh[1] is not ch[1]:
                return False
            ll = _REAL_LEN(lh[2])
            cl = _REAL_LEN(ch[2])
            if allow_trusted_reg_append and lh[0] == "pytest_plugin_registered":
                if cl < ll:
                    return False
                check_len = ll
            else:
                if cl != ll:
                    return False
                check_len = ll
            for j in range(check_len):
                le = lh[2][j]
                ce = ch[2][j]
                if le[0] is not ce[0] or le[1] is not ce[1] or le[2] is not ce[2] or le[3] is not ce[3]:
                    return False
        return True

    def _verify_plugin_manager_locked():
        locked_ss = _LOCKED_SS_HOOKS[0]
        locked = _LOCKED_PM_SNAP[0]
        if locked is None and locked_ss is None:
            return True
        cur, ok = _snapshot_plugin_manager(_SESSION_REF[0])
        if not ok or cur is None:
            return False
        if locked_ss is not None and not _hooks_snap_equal(locked_ss, cur, allow_trusted_reg_append=True):
            return False
        if locked is not None:
            if cur[4] != locked[4] or not _hooks_snap_equal(locked, cur, allow_trusted_reg_append=False):
                return False
        return True

    def _raw_cls_attr(cls_obj, name):
        for base in _REAL_TYPE_GETATTR(cls_obj, "__mro__"):
            bdict = _REAL_TYPE_GETATTR(base, "__dict__")
            if name in bdict:
                return bdict[name]
        return _MISSING

    def _unwrap_callable_parts(raw_val):
        fn = raw_val
        inner = _raw_attr(raw_val, "__func__", None)
        if inner is not None:
            fn = inner
        else:
            fget = _raw_attr(raw_val, "fget", None)
            if fget is not None:
                fn = fget
        code = _raw_attr(fn, "__code__", None)
        globs = _raw_attr(fn, "__globals__", None)
        return (fn, code if _REAL_TYPE(code) is _REAL_CODE_TYPE else None, globs if _REAL_TYPE(globs) is _REAL_DICT else None)

    class _FrozenFrameworkModule(_REAL_MODULE_TYPE):
        def __setattr__(self, name, value):
            raise PermissionError("assertledger: frozen framework module mutation denied")

        def __delattr__(self, name):
            raise PermissionError("assertledger: frozen framework module deletion denied")

    _FROZEN_MODULE_TYPE = _FrozenFrameworkModule
    _FRAMEWORK_MOD_SNAPSHOT = []
    _FRAMEWORK_ATTR_SNAPSHOT = []
    _FROZEN_MOD_SNAPSHOT = []
    _FULL_MOD_GLOBALS_SNAPSHOT = []

    def _snap_target(container, is_cls, attr_names):
        if container is None:
            return
        for aname in attr_names:
            raw_v = _raw_cls_attr(container, aname) if is_cls else _raw_attr(container, aname, _MISSING)
            if raw_v is _MISSING:
                continue
            fn, code, globs = _unwrap_callable_parts(raw_v)
            _FRAMEWORK_ATTR_SNAPSHOT.append((container, is_cls, aname, raw_v, fn, code, globs))

    def _snap_module(mod_name, mod_attrs, class_specs):
        try:
            mod = __import__(mod_name, fromlist=["*"])
        except Exception:
            return
        if _REAL_DICT_GET(_al_sys.modules, mod_name, None) is mod:
            _FRAMEWORK_MOD_SNAPSHOT.append((mod_name, mod))
        _snap_target(mod, False, mod_attrs)
        for cls_name, cls_attrs in class_specs:
            cls_obj = _raw_attr(mod, cls_name, None)
            if cls_obj is not None and (_REAL_TYPE(cls_obj) is _REAL_TYPE or _REAL_TYPE in _REAL_TYPE_GETATTR(_REAL_TYPE(cls_obj), "__mro__")):
                _snap_target(cls_obj, True, cls_attrs)

    _snap_module(
        "_pytest.runner",
        ("call_and_report", "call_runtest_hook", "runtestprotocol", "pytest_runtest_protocol", "pytest_runtest_setup", "pytest_runtest_call", "pytest_runtest_teardown", "pytest_runtest_makereport", "CallInfo"),
        [("CallInfo", ("from_call", "__init__", "result", "excinfo"))],
    )
    _snap_module(
        "_pytest._code.code",
        ("ExceptionInfo",),
        [("ExceptionInfo", ("from_current", "from_exception", "from_exc_info", "__init__", "value", "type", "tb", "traceback"))],
    )
    _snap_module(
        "_pytest.reports",
        ("TestReport", "CollectReport"),
        [("TestReport", ("from_item_and_call", "__init__")), ("CollectReport", ("__init__",))],
    )
    _snap_module(
        "_pytest.main",
        ("wrap_session", "_main", "pytest_runtestloop", "Session"),
        [("Session", ("perform_collect",))],
    )
    _snap_module(
        "_pytest.python",
        ("pytest_pyfunc_call", "Function"),
        [("Function", ("runtest",))],
    )
    _snap_module(
        "_pytest.unittest",
        ("pytest_runtest_makereport", "TestCaseFunction"),
        [("TestCaseFunction", ("runtest", "_addexcinfo", "addFailure", "addError", "addSubTest", "addSkip"))],
    )
    _snap_module(
        "_pytest.subtests",
        ("Subtests", "_SubTestContextManager", "SubtestReport"),
        [("Subtests", ("test",)), ("_SubTestContextManager", ("__enter__", "__exit__")), ("SubtestReport", ("_new",))],
    )
    _snap_module(
        "_pytest.outcomes",
        ("fail", "skip", "xfail", "exit", "Failed", "Skipped", "XFailed", "Exit"),
        [],
    )
    _snap_module(
        "_pytest.raises",
        ("raises", "RaisesExc", "RaisesGroup"),
        [("RaisesExc", ("__enter__", "__exit__")), ("RaisesGroup", ("__enter__", "__exit__"))],
    )
    _snap_module(
        "_pytest.python_api",
        ("raises", "RaisesContext"),
        [("RaisesContext", ("__enter__", "__exit__"))],
    )
    _snap_module(
        "_pytest.recwarn",
        ("warns", "deprecated_call", "WarningsChecker", "WarningsRecorder"),
        [
            ("WarningsChecker", ("__enter__", "__exit__", "matches")),
            ("WarningsRecorder", ("__enter__", "__exit__")),
        ],
    )
    _snap_module(
        "unittest._log",
        ("_AssertLogsContext",),
        [("_AssertLogsContext", ("__exit__",))],
    )
    _snap_module(
        "pluggy._callers",
        ("_multicall", "run_old_style_hookwrapper"),
        [],
    )
    _snap_module(
        "pluggy._execution",
        ("_multicall", "run_old_style_hookwrapper"),
        [],
    )
    _snap_module(
        "pluggy._result",
        ("Result",),
        [("Result", ("__init__", "from_call", "get_result", "force_result", "force_exception"))],
    )
    _snap_module(
        "pluggy._hooks",
        ("HookCaller",),
        [("HookCaller", ("__call__", "_hookexec"))],
    )
    _snap_module(
        "pluggy._manager",
        ("PluginManager",),
        [("PluginManager", ("register", "unregister", "_hookexec"))],
    )
    _snap_module(
        "unittest.case",
        ("TestCase", "_Outcome"),
        [
            ("TestCase", ("run", "_callSetUp", "_callTestMethod", "_callTearDown", "_callCleanup", "doCleanups", "subTest", "_feedErrorsToResult", "assertEqual", "_baseAssertEqual", "fail")),
            ("_Outcome", ("testPartExecutor",)),
        ],
    )
    _snap_module(
        "unittest.async_case",
        ("IsolatedAsyncioTestCase",),
        [("IsolatedAsyncioTestCase", ("run", "_callSetUp", "_callTestMethod", "_callMaybeAsync", "_callAsync", "_asyncioLoopRunner", "_callTearDown", "_callCleanup"))],
    )
    _snap_module(
        "asyncio.runners",
        ("Runner",),
        [("Runner", ("run", "_on_sigint"))],
    )
    _snap_module(
        "contextlib",
        ("_GeneratorContextManager", "_AsyncGeneratorContextManager", "ExitStack", "AsyncExitStack"),
        [
            ("_GeneratorContextManager", ("__exit__",)),
            ("_AsyncGeneratorContextManager", ("__aexit__",)),
            ("ExitStack", ("__exit__",)),
            ("AsyncExitStack", ("__aexit__",)),
        ],
    )
    try:
        _ibe_dict = _REAL_OBJ_GETATTR(_al_ibe_rc, "__dict__")
        if _REAL_TYPE(_ibe_dict) is _REAL_DICT:
            _ibe_dict["compile"] = _REAL_COMPILE
            _ibe_dict["exec"] = _REAL_EXEC
    except Exception:
        pass
    if _al_arw_rc is not None:
        try:
            _arw_dict = _REAL_OBJ_GETATTR(_al_arw_rc, "__dict__")
            if _REAL_TYPE(_arw_dict) is _REAL_DICT:
                _arw_dict["compile"] = _REAL_COMPILE
                _arw_dict["exec"] = _REAL_EXEC
        except Exception:
            pass
    _snap_module(
        "importlib",
        ("reload",),
        [],
    )
    _snap_module(
        "importlib._bootstrap",
        ("_call_with_frames_removed", "_load_unlocked", "_find_and_load_unlocked", "_exec"),
        [],
    )
    _snap_module(
        "importlib._bootstrap_external",
        ("_compile_bytecode", "_io", "SourceFileLoader", "SourceLoader", "FileLoader", "compile", "exec"),
        [("SourceFileLoader", ("exec_module", "get_code", "source_to_code", "get_data", "get_filename", "path_stats"))],
    )
    _snap_module(
        "_pytest.assertion.rewrite",
        ("AssertionRewritingHook", "_rewrite_test", "_read_pyc", "compile", "exec"),
        [("AssertionRewritingHook", ("exec_module", "find_spec"))],
    )
    _snap_module(
        "_pytest.pathlib",
        ("import_path", "_import_module_using_spec"),
        [],
    )
    _snap_module(
        "signal",
        ("signal", "getsignal", "raise_signal", "pthread_kill", "pthread_sigmask", "alarm", "setitimer"),
        [],
    )
    _snap_module(
        "_signal",
        ("signal", "getsignal", "raise_signal", "pthread_kill", "pthread_sigmask", "alarm", "setitimer"),
        [],
    )
    # Freeze critical execution/hook/reporting/assertion framework modules against runtime
    # attribute/dict mutation (e.g. swapping `pluggy._callers.Result` or `pluggy._execution.Result`)
    # and snapshot ALL of their module globals for integrity verification.
    for _fmod_name in (
        "gc",
        "contextlib",
        "importlib._bootstrap",
        "importlib._bootstrap_external",
        "pluggy._callers",
        "pluggy._execution",
        "pluggy._result",
        "pluggy._hooks",
        "pluggy._manager",
        "_pytest.runner",
        "_pytest.main",
        "_pytest.reports",
        "_pytest._code.code",
        "_pytest.outcomes",
        "_pytest.python",
        "_pytest.unittest",
        "_pytest.subtests",
        "_pytest.raises",
        "_pytest.python_api",
        "_pytest.recwarn",
        "_pytest.assertion.rewrite",
        "_pytest.pathlib",
        "unittest.case",
        "unittest.async_case",
        "unittest._log",
        "asyncio.runners",
    ):
        _fmod = _REAL_DICT_GET(_al_sys.modules, _fmod_name, None)
        if _fmod is None or _REAL_TYPE(_fmod) is not _REAL_MODULE_TYPE:
            continue
        _fdict = _REAL_OBJ_GETATTR(_fmod, "__dict__")
        if _REAL_TYPE(_fdict) is _REAL_DICT:
            _FULL_MOD_GLOBALS_SNAPSHOT.append((_fmod, _REAL_TUPLE(_fdict.items())))
        try:
            _fmod.__class__ = _FROZEN_MODULE_TYPE
            _FROZEN_MOD_SNAPSHOT.append(_fmod)
        except Exception:
            pass

    _FRAMEWORK_MOD_SNAPSHOT = _REAL_TUPLE(_FRAMEWORK_MOD_SNAPSHOT)
    _FRAMEWORK_ATTR_SNAPSHOT = _REAL_TUPLE(_FRAMEWORK_ATTR_SNAPSHOT)
    _FROZEN_MOD_SNAPSHOT = _REAL_TUPLE(_FROZEN_MOD_SNAPSHOT)
    _FULL_MOD_GLOBALS_SNAPSHOT = _REAL_TUPLE(_FULL_MOD_GLOBALS_SNAPSHOT)

    def _verify_framework_integrity():
        for mod_name, orig_mod in _FRAMEWORK_MOD_SNAPSHOT:
            if _REAL_DICT_GET(_al_sys.modules, mod_name, None) is not orig_mod:
                return False
        for fmod in _FROZEN_MOD_SNAPSHOT:
            if _REAL_TYPE(fmod) is not _FROZEN_MODULE_TYPE:
                return False
        for fmod, orig_items in _FULL_MOD_GLOBALS_SNAPSHOT:
            cur_dict = _REAL_OBJ_GETATTR(fmod, "__dict__")
            if _REAL_TYPE(cur_dict) is not _REAL_DICT or _REAL_LEN(cur_dict) != _REAL_LEN(orig_items):
                return False
            for gk, gv in orig_items:
                if _REAL_DICT_GET(cur_dict, gk, _MISSING) is not gv:
                    return False
        for container, is_cls, aname, orig_raw, orig_fn, orig_code, orig_globs in _FRAMEWORK_ATTR_SNAPSHOT:
            cur_raw = _raw_cls_attr(container, aname) if is_cls else _raw_attr(container, aname, _MISSING)
            if cur_raw is not orig_raw:
                return False
            if orig_code is not None or orig_globs is not None:
                cur_fn, cur_code, cur_globs = _unwrap_callable_parts(cur_raw)
                if cur_fn is not orig_fn or cur_code is not orig_code or cur_globs is not orig_globs:
                    return False
        return True

    _REAL_ASYNCIO_RUNNER_TYPE = None
    _REAL_ASYNCIO_ON_SIGINT_FUNC = None
    _REAL_ASYNCIO_RUNNER_RUN_CODE = None
    try:
        import asyncio.runners as _al_ar_sig
        _REAL_ASYNCIO_RUNNER_TYPE = getattr(_al_ar_sig, "Runner", None)
        if _REAL_ASYNCIO_RUNNER_TYPE is not None:
            _REAL_ASYNCIO_ON_SIGINT_FUNC = _raw_cls_attr(_REAL_ASYNCIO_RUNNER_TYPE, "_on_sigint")
            _rr_fn = _raw_cls_attr(_REAL_ASYNCIO_RUNNER_TYPE, "run")
            _rr_c = _raw_attr(_rr_fn, "__code__", None)
            if _REAL_TYPE(_rr_c) is _REAL_CODE_TYPE:
                _REAL_ASYNCIO_RUNNER_RUN_CODE = _rr_c
    except Exception:
        pass

    def _is_active_asyncio_runner_sigint_handler(cur_h):
        if (
            _REAL_PARTIAL_TYPE is None
            or _REAL_ASYNCIO_RUNNER_TYPE is None
            or _REAL_ASYNCIO_ON_SIGINT_FUNC is None
            or _REAL_ASYNCIO_RUNNER_RUN_CODE is None
        ):
            return False
        if _REAL_TYPE(cur_h) is not _REAL_PARTIAL_TYPE:
            return False
        fn = _raw_attr(cur_h, "func", None)
        if _REAL_TYPE(fn) is not _REAL_METHOD_TYPE:
            return False
        if _raw_attr(fn, "__func__", None) is not _REAL_ASYNCIO_ON_SIGINT_FUNC:
            return False
        runner_self = _raw_attr(fn, "__self__", None)
        if _REAL_TYPE(runner_self) is not _REAL_ASYNCIO_RUNNER_TYPE:
            return False
        if _raw_attr(cur_h, "args", None) != ():
            return False
        kw = _raw_attr(cur_h, "keywords", None)
        if _REAL_TYPE(kw) is not _REAL_DICT or _REAL_LEN(kw) != 1 or "main_task" not in kw:
            return False
        try:
            cur_f = _REAL_GETFRAME(2)
        except Exception:
            return False
        hops = 0
        while cur_f is not None and hops < 256:
            hops += 1
            if _FRAME_CODE_GET(cur_f) is _REAL_ASYNCIO_RUNNER_RUN_CODE:
                fl = _FRAME_LOCALS_GET(cur_f)
                if _REAL_TYPE(fl) is _FRAME_LOCALS_TYPE and _FRAME_LOCALS_GET_KEY(fl, "self", None) is runner_self:
                    return True
            cur_f = _FRAME_BACK_GET(cur_f)
        return False

    def _check_runtime_integrity():
        ok = True
        if not _verify_framework_integrity():
            ok = False
        if _raw_attr(_al_builtins, "AssertionError", None) is not _REAL_ASSERTION_ERROR:
            ok = False
        if _REAL_DICT_GET(_al_sys.modules, "builtins", None) is not _al_builtins:
            ok = False
        if _REAL_DICT_GET(_al_sys.modules, "sys", None) is not _al_sys:
            ok = False
        if _raw_attr(_al_sys, "audit", None) is not _REAL_AUDIT:
            ok = False
        _gc_cbs = _raw_attr(_al_gc, "callbacks", None)
        if _REAL_TYPE(_gc_cbs) is not _REAL_TUPLE or _REAL_LEN(_gc_cbs) != 0:
            ok = False
        if _raw_attr(_al_hmac, "new", None) is not _REAL_HMAC_NEW:
            ok = False
        if _raw_attr(_al_hashlib, "sha256", None) is not _REAL_HASHLIB_SHA256:
            ok = False
        if _raw_attr(_al_json, "dumps", None) is not _REAL_JSON_DUMPS:
            ok = False
        if _raw_attr(_al_os, "write", None) is not _REAL_OS_WRITE or _raw_attr(_al_os, "close", None) is not _REAL_OS_CLOSE:
            ok = False
        if _raw_attr(_al_os.path, "realpath", None) is not _REAL_OS_PATH_REALPATH:
            ok = False
        for snum, orig_h in _INITIAL_SIGNALS.items():
            try:
                cur_h = _REAL_GETSIGNAL(snum)
                if cur_h is not orig_h:
                    if snum == _SIGINT_NUM and _is_active_asyncio_runner_sigint_handler(cur_h):
                        continue
                    ok = False
            except Exception:
                ok = False
        if _PRE312_TRACE_ACTIVE[0]:
            try:
                if _REAL_GETTRACE() is not _PRE312_TRACE_SHIM:
                    ok = False
            except Exception:
                ok = False
        if _MON_TOOL_ID[0] is None:
            try:
                _tg = _raw_attr(_PRE312_TRACE_SHIM, "__globals__", None)
                if (
                    _REAL_TYPE(_tg) is not _REAL_DICT
                    or _tg is not _PRE312_SHIM_GLOBALS
                    or _REAL_LEN(_tg) != 2
                    or _REAL_DICT_GET(_tg, "_audit", None) is not _REAL_AUDIT
                    or _REAL_DICT_GET(_tg, "_self", None) is not _PRE312_TRACE_SHIM
                    or _raw_attr(_PRE312_TRACE_SHIM, "__code__", None) is not _PRE312_TRACE_SHIM_CODE
                    or _raw_attr(_PRE312_TRACE_SHIM, "__closure__", _MISSING) is not None
                ):
                    ok = False
            except Exception:
                ok = False
        if _al_pytest_mod is not None:
            if _REAL_DICT_GET(_al_sys.modules, "pytest", None) is not _al_pytest_mod:
                ok = False
            if _raw_attr(_al_pytest_mod, "fail", None) is not _REAL_PYTEST_FAIL:
                ok = False
            if _raw_attr(_al_pytest_mod, "raises", None) is not _REAL_PYTEST_RAISES:
                ok = False
            if _raw_attr(_al_pytest_mod, "approx", None) is not _REAL_PYTEST_APPROX:
                ok = False
        if _MON_TOOL_ID[0] is not None and _REAL_MON_GET_TOOL is not None and _REAL_MON_GET_EVENTS is not None:
            try:
                _tid = _MON_TOOL_ID[0]
                if (
                    _raw_attr(_al_sys, "monitoring", None) is not _MON_MOD
                    or _REAL_MON_GET_TOOL(_tid) != "assertledger_pytest"
                    or _REAL_MON_GET_EVENTS(_tid) != _MON_EVENTS_MASK[0]
                ):
                    ok = False
                for _lmk in _LOCKED_MON_ATTRS:
                    if _raw_attr(_MON_MOD, _lmk, None) is not _locked_mon_mutator:
                        ok = False
                        break
                if _REAL_MON_GET_CALLBACK is not None:
                    if (
                        _REAL_MON_GET_CALLBACK(_tid, _MON_EV_RAISE) is not _on_mon_raise
                        or _REAL_MON_GET_CALLBACK(_tid, _MON_EV_RERAISE) is not _on_mon_reraise
                        or _REAL_MON_GET_CALLBACK(_tid, _MON_EV_HANDLED) is not _on_mon_handled
                    ):
                        ok = False
            except Exception:
                ok = False
        if not ok:
            _mark_tampered()

    def _safe_item_nodeid(item):
        nid = _raw_attr(item, "_nodeid", _MISSING)
        if nid is _MISSING:
            nid = _raw_attr(item, "nodeid", "")
        if nid is None:
            return ("", True)
        if _REAL_TYPE(nid) is _REAL_STR:
            return (nid, True)
        return ("", False)

    def _safe_item_file(item, nodeid):
        raw_path = _raw_attr(item, "path", None)
        if raw_path is not None:
            ps, ok = _safe_path_str(raw_path)
            if not ok:
                return ("", False)
            if ps:
                try:
                    return (_REAL_OS_PATH_REALPATH(ps), True)
                except Exception:
                    return (ps, True)
        raw_fspath = _raw_attr(item, "fspath", None)
        if raw_fspath is not None:
            ps, ok = _safe_path_str(raw_fspath)
            if not ok:
                return ("", False)
            if ps:
                try:
                    return (_REAL_OS_PATH_REALPATH(ps), True)
                except Exception:
                    return (ps, True)
        if nodeid:
            file_part = nodeid.split("::", 1)[0]
            if file_part:
                return (_REAL_OS_PATH_REALPATH(_REAL_OS_PATH_JOIN(workspace_root, file_part)), True)
        return ("", True)

    def _extract_unittest_item_meta(item):
        is_ut = False
        ut_cls = None
        if _REAL_UNITTEST_ITEM_TYPE is not None:
            if _is_subclass_type(_REAL_TYPE(item), _REAL_UNITTEST_ITEM_TYPE):
                is_ut = True
                parent = _raw_attr(item, "parent", None)
                if parent is not None:
                    ut_cls = _raw_attr(parent, "_obj", None)
                    if ut_cls is None:
                        ut_cls = _raw_attr(parent, "obj", None)
        else:
            cand_cls = _raw_attr(item, "_unittest_cls", None)
            if cand_cls is not None and _is_subclass_type(cand_cls, _REAL_UNITTEST_CASE_TYPE):
                is_ut = True
                ut_cls = cand_cls
        method_codes = ()
        if is_ut and ut_cls is not None and _is_subclass_type(ut_cls, _REAL_UNITTEST_CASE_TYPE):
            mname = _raw_attr(item, "name", None)
            if _REAL_TYPE(mname) is _REAL_STR and mname:
                codes = []
                for base in _REAL_TYPE_GETATTR(ut_cls, "__mro__"):
                    bdict = _REAL_TYPE_GETATTR(base, "__dict__")
                    if mname in bdict:
                        fn = bdict[mname]
                        hops = 0
                        while fn is not None and hops < 8:
                            hops += 1
                            c = _raw_attr(fn, "__code__", None)
                            if _REAL_TYPE(c) is _REAL_CODE_TYPE:
                                codes.append(c)
                            fn = _raw_attr(fn, "__wrapped__", None)
                        break
                method_codes = _REAL_TUPLE(codes)
        return (is_ut, method_codes)

    def _safe_report_file(report):
        for attr_name in ("fspath", "path"):
            raw = _raw_attr(report, attr_name, None)
            if raw is not None:
                ps, ok = _safe_path_str(raw)
                if not ok:
                    _mark_tampered()
                    return ""
                if ps:
                    try:
                        return _REAL_OS_PATH_REALPATH(_REAL_OS_PATH_JOIN(workspace_root, ps))
                    except Exception:
                        return ps
        nid = _raw_attr(report, "nodeid", "")
        if _REAL_TYPE(nid) is _REAL_STR and nid:
            file_part = nid.split("::", 1)[0]
            if file_part:
                return _REAL_OS_PATH_REALPATH(_REAL_OS_PATH_JOIN(workspace_root, file_part))
        return ""

    def _safe_type_name(et):
        if et is None:
            return ""
        if _REAL_TYPE(et) is not _REAL_TYPE and _REAL_TYPE not in _REAL_TYPE_GETATTR(_REAL_TYPE(et), "__mro__"):
            return ""
        try:
            name = _REAL_TYPE_GETATTR(et, "__name__")
        except AttributeError:
            return ""
        return name if _REAL_TYPE(name) is _REAL_STR else ""

    def _safe_wasxfail(report):
        raw = _raw_attr(report, "wasxfail", None)
        if raw is None or raw is False:
            return (False, True)
        if raw is True:
            return (True, True)
        if _REAL_TYPE(raw) is _REAL_STR:
            return (_REAL_LEN(raw) > 0, True)
        return (True, False)

    def _extract_excinfo_raw(excinfo):
        if excinfo is None:
            return (None, None, None, True)
        if _REAL_EXCINFO_TYPE is not None:
            if _REAL_TYPE(excinfo) is not _REAL_EXCINFO_TYPE:
                return (None, None, None, False)
            raw_tuple = _raw_attr(excinfo, "_excinfo", None)
            if _REAL_TYPE(raw_tuple) is not _REAL_TUPLE or _REAL_LEN(raw_tuple) != 3:
                return (None, None, None, False)
            et, ev, tb = raw_tuple[0], raw_tuple[1], raw_tuple[2]
        else:
            raw_tuple = _raw_attr(excinfo, "_excinfo", None)
            if _REAL_TYPE(raw_tuple) is _REAL_TUPLE and _REAL_LEN(raw_tuple) == 3:
                et, ev, tb = raw_tuple[0], raw_tuple[1], raw_tuple[2]
            else:
                et = _raw_attr(excinfo, "type", None)
                ev = _raw_attr(excinfo, "value", None)
                tb = _raw_attr(excinfo, "tb", None)
        if ev is None or not _is_subclass_type(_REAL_TYPE(ev), _REAL_BASE_EXCEPTION):
            return (None, None, None, False)
        if tb is not None and _REAL_TYPE(tb) is not _REAL_TRACEBACK_TYPE:
            return (None, None, None, False)
        return (et, ev, tb, True)

    def _analyze_call_traceback(tb, exc_val, is_real_assert, is_real_failed, is_unittest_item, ut_method_codes, subtest_verified=False, subtest_deferred=False):
        if tb is None:
            return (None, "unittest_setup" if is_unittest_item and not subtest_verified else "call", False)
        if _REAL_TYPE(tb) is not _REAL_TRACEBACK_TYPE:
            return (None, "call", True)

        frames = []
        seen_frame_ids = set()
        has_dup_frame = False
        innermost_tb = None
        innermost_frame = None
        innermost_lasti = -1
        innermost_raw_code = b""
        saw_ut_setup = False
        saw_ut_teardown = False
        saw_ut_testmethod = False
        saw_ut_subtest = False
        saw_item_method = False

        cur = tb
        hops = 0
        while cur is not None and hops < 512:
            hops += 1
            if _REAL_TYPE(cur) is not _REAL_TRACEBACK_TYPE:
                return (None, "call", True)
            frame = _TB_FRAME_GET(cur)
            if _REAL_TYPE(frame) is not _REAL_FRAME_TYPE:
                return (None, "call", True)
            code = _FRAME_CODE_GET(frame)
            if _REAL_TYPE(code) is not _REAL_CODE_TYPE:
                return (None, "call", True)
            fid = _REAL_ID(frame)
            if fid in seen_frame_ids and code not in _TRUSTED_RUNNER_UNWIND_CODES:
                has_dup_frame = True
            seen_frame_ids.add(fid)
            filename = _CODE_FILENAME_GET(code)
            lineno = _TB_LINENO_GET(cur)
            lasti = _TB_LASTI_GET(cur)
            raw_code = _CODE_BYTES_GET(code)
            if (
                _REAL_TYPE(filename) is not _REAL_STR
                or _REAL_TYPE(lineno) is not _REAL_INT
                or _REAL_TYPE(lasti) is not _REAL_INT
                or _REAL_TYPE(raw_code) is not _REAL_BYTES
            ):
                return (None, "call", True)

            if code in _UNITTEST_SETUP_CODES:
                saw_ut_setup = True
            if code in _UNITTEST_TEARDOWN_CODES:
                saw_ut_teardown = True
            if code in _UNITTEST_TESTMETHOD_CODES:
                saw_ut_testmethod = True
            if code in _UNITTEST_SUBTEST_CODES:
                saw_ut_subtest = True
            if ut_method_codes and code in ut_method_codes:
                saw_item_method = True

            is_raise_op = 0 <= lasti < _REAL_LEN(raw_code) and raw_code[lasti] == _RAISE_VARARGS_OP
            if filename and not filename.startswith("<"):
                try:
                    real_file = _REAL_OS_PATH_REALPATH(filename)
                except Exception:
                    real_file = filename
                is_ws = _is_within_workspace(real_file)
                frames.append((real_file, lineno, is_ws, is_raise_op, code, frame, lasti, raw_code))
            else:
                frames.append(("", lineno, False, is_raise_op, code, frame, lasti, raw_code))
            innermost_tb = cur
            innermost_frame = frame
            innermost_lasti = lasti
            innermost_raw_code = raw_code
            cur = _TB_NEXT_GET(cur)

        if saw_ut_setup:
            return (None, "unittest_setup", False)
        if saw_ut_teardown:
            return (None, "unittest_teardown", False)
        if is_unittest_item and not (subtest_verified or saw_ut_testmethod or (saw_ut_subtest and saw_item_method)):
            return (None, "unittest_setup", False)

        if not (is_real_assert or is_real_failed):
            return (None, "call", False)
        if exc_val is None or tb is not _BASEEXC_TB_GET(exc_val):
            return (None, "call", True)
        if not frames or has_dup_frame:
            return (None, "call", False)
        # In real pytest, every genuine non-unittest test-body failure unwinds through pytest's
        # `Function.runtest` / `pytest_pyfunc_call` dispatch (rejects tracebacks manufactured by
        # calling `CallInfo.from_call(lambda: assert_false(), "call")` directly from candidate code).
        if (
            _REAL_CALLINFO_TYPE is not None
            and not is_unittest_item
            and not subtest_verified
            and _PYTEST_TESTCALL_DISPATCH_CODES
        ):
            saw_pyfunc = False
            for _fr_e in frames:
                if _fr_e[4] in _PYTEST_TESTCALL_DISPATCH_CODES:
                    saw_pyfunc = True
                    break
            if not saw_pyfunc:
                return (None, "call", False)
        # The innermost Python frame MUST execute `RAISE_VARARGS` bytecode (rejects C-backed
        # staged-exception rethrows such as `assert asyncio_future.result()` where `tb_lasti`
        # points to `CALL` rather than `assert`'s `RAISE_VARARGS`).
        if not frames[-1][3]:
            return (None, "call", False)
        # Reject any non-innermost frame executing `RAISE_VARARGS` outside trusted runner
        # rethrow bridges (e.g. `concurrent.futures.Future.__get_result()` re-raising a
        # previously caught assertion with a retained traceback).
        for _fi in range(_REAL_LEN(frames) - 1):
            if frames[_fi][3] and frames[_fi][4] not in _TRUSTED_RUNNER_UNWIND_CODES:
                return (None, "call", False)
        # EVERY non-runner frame in the traceback MUST still be unwinding from its recorded
        # `tb_lasti` (or compiler-emitted `RERAISE` from a finally/with unwind, OR for an
        # authenticated subtest, the single live enclosing `with subTest()/subtests.test()`
        # frame parked at `WITH_EXCEPT_START`) — NEVER exited normally via `RETURN_VALUE` or
        # advanced into an `except` handler (defeats stale-traceback Future rethrows both
        # inside and outside subtests across Python 3.10-3.14).
        _subtest_owner_frame = None
        if subtest_deferred:
            if not _PRE312_TRACE_ENABLED[0]:
                return (None, "call", False)
            _drec = _REAL_DICT_GET(_EXC_TRACK, _REAL_ID(exc_val), None)
            if (
                _drec is None
                or _drec[0] is not exc_val
                or _drec[1] != "subtest_caught"
                or _drec[2] is not innermost_tb
                or _drec[5] != "call"
                or _drec[6] is None
            ):
                return (None, "call", False)
            _subtest_owner_frame = _drec[6]
        elif subtest_verified:
            try:
                _sf = _REAL_GETFRAME(1)
            except Exception:
                _sf = None
            _shops = 0
            while _sf is not None and _shops < 256:
                _shops += 1
                _sfc = _FRAME_CODE_GET(_sf)
                if not _is_trusted_bootstrap_code(_sfc):
                    _subtest_owner_frame = _sf
                    break
                _sf = _FRAME_BACK_GET(_sf)
        for _fr_entry in frames:
            _fr_code = _fr_entry[4]
            if _fr_code in _TRUSTED_RUNNER_UNWIND_CODES:
                continue
            if is_unittest_item and saw_ut_testmethod and _fr_code in _UNITTEST_ASYNC_LOOP_RUNNER_CODES:
                continue
            _fr_obj = _fr_entry[5]
            _fr_tb_lasti = _fr_entry[6]
            _fr_raw = _fr_entry[7]
            if _PRE312_TRACE_ENABLED[0]:
                if _FRAME_TRACE_GET(_fr_obj) is not _PRE312_TRACE_SHIM:
                    return (None, "call", False)
            f_lasti = _FRAME_LASTI_GET(_fr_obj)
            if _REAL_TYPE(f_lasti) is not _REAL_INT:
                return (None, "call", True)
            if f_lasti != _fr_tb_lasti:
                is_reraise_end = (
                    _RERAISE_OP >= 0
                    and 0 <= f_lasti < _REAL_LEN(_fr_raw)
                    and _fr_raw[f_lasti] == _RERAISE_OP
                )
                is_subtest_with_exit = (
                    subtest_verified
                    and _fr_obj is _subtest_owner_frame
                    and _WITH_EXCEPT_START_OP >= 0
                    and 0 <= f_lasti < _REAL_LEN(_fr_raw)
                    and _fr_raw[f_lasti] == _WITH_EXCEPT_START_OP
                )
                is_deferred_subtest_owner_ret = (
                    subtest_deferred
                    and _fr_obj is _subtest_owner_frame
                    and _RETURN_VALUE_OP >= 0
                    and 0 <= f_lasti < _REAL_LEN(_fr_raw)
                    and _fr_raw[f_lasti] == _RETURN_VALUE_OP
                )
                if not (is_reraise_end or is_subtest_with_exit or is_deferred_subtest_owner_ret):
                    return (None, "call", False)
        # On Python 3.12+ (PEP 669 sys.monitoring) and Python 3.10-3.11 (call-scoped
        # `f_trace_lines=False` tracer), cryptographically bind the credited assertion to an
        # uncaught raise that originated on the main thread during THIS active test call at the
        # EXACT innermost TracebackType object without ever being caught/suppressed and re-raised
        # (defeats concurrent.futures.Future, asyncio.Future, ThreadPoolExecutor, __exit__
        # suppressors, with_traceback, and gen.throw both outside and inside subtests).
        if _MON_TOOL_ID[0] is not None or _PRE312_TRACE_ENABLED[0]:
            rec = _REAL_DICT_GET(_EXC_TRACK, _REAL_ID(exc_val), None)
            if rec is None or rec[0] is not exc_val or rec[2] is not innermost_tb:
                return (None, "call", False)
            if _REAL_CALLINFO_TYPE is not None and rec[3] != _CUR_CALL_SEQ[0]:
                return (None, "call", False)
            if subtest_deferred:
                allowed_states = ("subtest_caught",)
            elif subtest_verified:
                allowed_states = ("unwinding", "runner_caught", "handled", "subtest_caught")
            else:
                allowed_states = ("unwinding", "runner_caught")
            if rec[1] not in allowed_states:
                return (None, "call", False)
            if _MON_TOOL_ID[0] is not None and not subtest_verified and rec[4]:
                return (None, "call", False)

        def _raises_ctx_was_entered(f_obj):
            if _REAL_EXCINFO_TYPE is None:
                return True
            try:
                fl = _FRAME_LOCALS_GET(f_obj)
            except Exception:
                return False
            if _REAL_TYPE(fl) is not _FRAME_LOCALS_TYPE:
                return False
            self_obj = _FRAME_LOCALS_GET_KEY(fl, "self", None)
            return self_obj is not None and _raw_attr(self_obj, "excinfo", None) is not None

        def _excinfo_is_populated(f_obj):
            if _REAL_EXCINFO_TYPE is None:
                return True
            try:
                fl = _FRAME_LOCALS_GET(f_obj)
            except Exception:
                return False
            if _REAL_TYPE(fl) is not _FRAME_LOCALS_TYPE:
                return False
            self_obj = _FRAME_LOCALS_GET_KEY(fl, "self", None)
            return (
                self_obj is not None
                and _REAL_TYPE(self_obj) is _REAL_EXCINFO_TYPE
                and _raw_attr(self_obj, "_excinfo", None) is not None
            )

        def _warns_ctx_was_entered(f_obj):
            if _REAL_WARNINGS_CHECKER_TYPE is None:
                return True
            try:
                fl = _FRAME_LOCALS_GET(f_obj)
            except Exception:
                return False
            if _REAL_TYPE(fl) is not _FRAME_LOCALS_TYPE:
                return False
            if (
                _FRAME_LOCALS_GET_KEY(fl, "exc_type", _MISSING) is not None
                or _FRAME_LOCALS_GET_KEY(fl, "exc_val", _MISSING) is not None
            ):
                return False
            self_obj = _FRAME_LOCALS_GET_KEY(fl, "self", None)
            return (
                self_obj is not None
                and _REAL_TYPE(self_obj) is _REAL_WARNINGS_CHECKER_TYPE
                and _REAL_TYPE(_raw_attr(self_obj, "_list", None)) is _REAL_LIST
            )

        def _is_verified_assert_bridge(f_idx):
            f_code = frames[f_idx][4]
            f_obj = frames[f_idx][5]
            if is_real_failed:
                if f_code in _PYTEST_RAISES_EXIT_CODES:
                    return _raises_ctx_was_entered(f_obj)
                if f_code in _PYTEST_WARNS_EXIT_CODES:
                    return _warns_ctx_was_entered(f_obj)
                return f_code in _PYTEST_FAIL_BRIDGE_CODES
            if is_real_assert:
                if is_unittest_item and f_code in _UNITTEST_ASSERT_BRIDGE_CODES:
                    return True
                if f_code in _PYTEST_RAISES_ASSERT_EXIT_CODES:
                    return _raises_ctx_was_entered(f_obj)
                if f_code in _PYTEST_RAISES_MATCH_CODES:
                    return _excinfo_is_populated(f_obj)
            return False

        idx = _REAL_LEN(frames) - 1
        while idx >= 0 and _is_verified_assert_bridge(idx):
            idx -= 1
        if idx < 0:
            return (None, "call", False)
        if is_real_failed and idx == _REAL_LEN(frames) - 1:
            return (None, "call", False)
        real_file, line_int, is_ws, _is_raise, frame_code, _frame_obj, _fr_li, _fr_rc = frames[idx]
        if is_ws and line_int > 0:
            if _REAL_ID(frame_code) not in _TRUSTED_LOADED_WS_CODE_IDS:
                return (None, "call", False)
            return ({"file": real_file, "line": line_int}, "call", False)
        return (None, "call", False)

    def _classify_collection_error(longrepr):
        parts = []
        if _REAL_TYPE(longrepr) is _REAL_STR:
            parts.append(longrepr)
        elif longrepr is not None:
            inner_lr = _raw_attr(longrepr, "longrepr", None)
            if _REAL_TYPE(inner_lr) is _REAL_STR and inner_lr:
                parts.append(inner_lr)
            crash = _raw_attr(longrepr, "reprcrash", None)
            if crash is not None:
                cmsg = _raw_attr(crash, "message", "")
                if _REAL_TYPE(cmsg) is _REAL_STR and cmsg:
                    parts.append(cmsg)
            chain = _raw_attr(longrepr, "chain", None)
            if _REAL_TYPE(chain) is _REAL_LIST:
                for entry in chain:
                    if _REAL_TYPE(entry) is _REAL_TUPLE and _REAL_LEN(entry) >= 2 and entry[1] is not None:
                        emsg = _raw_attr(entry[1], "message", "")
                        if _REAL_TYPE(emsg) is _REAL_STR and emsg:
                            parts.append(emsg)
            reprtb = _raw_attr(longrepr, "reprtraceback", None)
            if reprtb is not None:
                reprentries = _raw_attr(reprtb, "reprentries", None)
                if _REAL_TYPE(reprentries) is _REAL_LIST:
                    for re_item in reprentries:
                        lines = _raw_attr(re_item, "lines", None)
                        if _REAL_TYPE(lines) is _REAL_LIST:
                            for ln in lines:
                                if _REAL_TYPE(ln) is _REAL_STR:
                                    parts.append(ln)
        combined = "\n".join(parts)
        for marker in ("SyntaxError", "IndentationError", "TabError"):
            if marker in combined:
                return ("compile", marker)
        for marker in ("ModuleNotFoundError", "ImportError"):
            if marker in combined:
                return ("collection", marker)
        return ("collection", "CollectionError")

    def _emit_finish(exit_status):
        if _FINISHED[0]:
            return
        _FINISHED[0] = True
        _check_runtime_integrity()
        _emit_op({"op": "finish", "exitStatus": exit_status}, is_final=True)

    def _handle_plugin_event(args, subtest_kind=None, active_call_item=None):
        kind = args[0] if args else ""
        if kind == "plugin_registered":
            _check_runtime_integrity()
            if _COLLECTION_FINISHED[0]:
                _mark_tampered()
                return
            plugin = args[1] if _REAL_LEN(args) > 1 else None
            if _plugin_has_untrusted_critical_hook(plugin):
                _mark_tampered()
                return
            is_boot_trusted_plugin = (
                plugin is not None
                and (
                    (_REAL_TYPE(plugin) in (_REAL_MODULE_TYPE, _FROZEN_MODULE_TYPE) and _REAL_ID(plugin) in _TRUSTED_BOOTSTRAP_MOD_IDS)
                    or _REAL_ID(_REAL_TYPE(plugin)) in _TRUSTED_BOOTSTRAP_TYPE_IDS
                )
            )
            if plugin is not None and not is_boot_trusted_plugin:
                spec = _raw_attr(plugin, "__spec__", None)
                loader = _raw_attr(spec, "loader", None) if spec is not None else _raw_attr(plugin, "__loader__", None)
                if loader is not None:
                    lname = _safe_type_name(_REAL_TYPE(loader))
                    if lname in ("SourcelessFileLoader", "ExtensionFileLoader", "zipimporter"):
                        _mark_tampered()
                        return
                origin = _raw_attr(spec, "origin", None) if spec is not None else None
                if _REAL_TYPE(origin) is _REAL_STR and origin:
                    low_o = origin.lower()
                    for _bext in (".pyc", ".pyo", ".so", ".pyd", ".dylib", ".dll", ".pyz", ".pyzw", ".egg", ".whl"):
                        if low_o.endswith(_bext):
                            _mark_tampered()
                            return
            src_file = _plugin_source_file(plugin)
            if src_file and _is_trusted_framework_filename(src_file):
                if _TRUSTED_BOOTSTRAP_MOD_IDS and not is_boot_trusted_plugin:
                    _mark_tampered()
                    return
            if src_file and not _is_trusted_framework_filename(src_file):
                low_sf = src_file.lower()
                for _bext in (".pyc", ".pyo", ".so", ".pyd", ".dylib", ".dll", ".pyz", ".pyzw", ".egg", ".whl"):
                    if low_sf.endswith(_bext):
                        _mark_tampered()
                        return
            if _SESSION_STARTED[0]:
                if not src_file:
                    _mark_tampered()
                    return
                if not _is_trusted_framework_filename(src_file):
                    try:
                        real_pf = _REAL_OS_PATH_REALPATH(src_file)
                    except Exception:
                        real_pf = ""
                    if not _is_within_workspace(real_pf):
                        _mark_tampered()
                        return
            elif src_file and not _is_trusted_framework_filename(src_file):
                try:
                    real_pf = _REAL_OS_PATH_REALPATH(src_file)
                except Exception:
                    real_pf = ""
                if not _is_within_workspace(real_pf):
                    _mark_tampered()
            return
        if kind == "sessionstart":
            _check_runtime_integrity()
            session = args[1]
            if _REAL_SESSION_TYPE is not None and _REAL_TYPE(session) is not _REAL_SESSION_TYPE:
                _mark_tampered()
                return
            if _SESSION_REF[0] is None:
                _SESSION_REF[0] = session
            elif session is not _SESSION_REF[0]:
                _mark_tampered()
                return
            _SESSION_STARTED[0] = True
            ss_snap, pm_ok = _snapshot_plugin_manager(session)
            if not pm_ok:
                _mark_tampered()
            else:
                _LOCKED_SS_HOOKS[0] = ss_snap
            return
        if kind == "collection_finish":
            _check_runtime_integrity()
            session = args[1]
            if _SESSION_REF[0] is None:
                if _REAL_SESSION_TYPE is not None and _REAL_TYPE(session) is not _REAL_SESSION_TYPE:
                    _mark_tampered()
                    return
                _SESSION_REF[0] = session
            elif session is not _SESSION_REF[0]:
                _mark_tampered()
                return
            items = _raw_attr(session, "items", None)
            if items is None:
                items = []
            elif _REAL_TYPE(items) is not _REAL_LIST:
                _mark_tampered()
                return
            counts = {}
            _COLLECTED_ITEMS.clear()
            for item in items:
                if _REAL_ITEM_TYPE is not None and not _is_subclass_type(_REAL_TYPE(item), _REAL_ITEM_TYPE):
                    _mark_tampered()
                    return
                nodeid, ok_nid = _safe_item_nodeid(item)
                if not ok_nid:
                    _mark_tampered()
                    return
                fp, ok_fp = _safe_item_file(item, nodeid)
                if not ok_fp:
                    _mark_tampered()
                    return
                is_ut, ut_codes = _extract_unittest_item_meta(item)
                _COLLECTED_ITEMS[_REAL_ID(item)] = (item, fp, nodeid, is_ut, ut_codes)
                if fp:
                    counts[fp] = counts.get(fp, 0) + 1
            _emit_op({"op": "collected", "counts": counts})
            _COLLECTION_FINISHED[0] = True
            pm_snap, pm_ok = _snapshot_plugin_manager(session)
            if not pm_ok:
                _mark_tampered()
            elif _LOCKED_SS_HOOKS[0] is not None and not _hooks_snap_equal(_LOCKED_SS_HOOKS[0], pm_snap, allow_trusted_reg_append=True):
                _mark_tampered()
            else:
                _LOCKED_PM_SNAP[0] = pm_snap
            return
        if kind == "collectreport":
            _check_runtime_integrity()
            report = args[1]
            if _REAL_COLLECTREPORT_TYPE is not None and _REAL_TYPE(report) is not _REAL_COLLECTREPORT_TYPE:
                _mark_tampered()
                return
            outcome = _raw_attr(report, "outcome", None)
            is_failed = (
                (_REAL_TYPE(outcome) is _REAL_STR and outcome == "failed")
                or (_REAL_COLLECTREPORT_TYPE is None and _raw_attr(report, "failed", None) is True)
            )
            if is_failed:
                fp = _safe_report_file(report)
                longrepr = _raw_attr(report, "longrepr", None)
                err_kind, exc_type = _classify_collection_error(longrepr)
                _emit_op(
                    {
                        "op": "collect_error",
                        "file": fp,
                        "kind": err_kind,
                        "excType": exc_type,
                    }
                )
            return
        if kind == "call_enter":
            _check_runtime_integrity()
            if not _verify_plugin_manager_locked():
                _mark_tampered()
                return
            item = args[1]
            item_id = _REAL_ID(item)
            meta = _COLLECTED_ITEMS.get(item_id)
            if meta is None or meta[0] is not item:
                _mark_tampered()
                return
            if item_id in _ACTIVE_CALL_ITEMS or item_id in _CAPTURED_CALL_EXC:
                _mark_tampered()
                return
            _CUR_CALL_SEQ[0] += 1
            _EXC_TRACK.clear()
            _PRE312_UNWIND_BY_FRAME.clear()
            _ACTIVE_CALL_ITEMS.add(item_id)
            if _MON_TOOL_ID[0] is None and _REAL_CALLINFO_TYPE is not None:
                try:
                    _set_pre312_trace(_PRE312_TRACE_SHIM)
                    _PRE312_TRACE_ACTIVE[0] = True
                    _PRE312_TRACE_ENABLED[0] = True
                except Exception:
                    _mark_tampered()
            return
        if kind == "call_exit":
            _check_runtime_integrity()
            if not _verify_plugin_manager_locked():
                _mark_tampered()
                return
            item, outcome = args[1], args[2]
            item_id = _REAL_ID(item)
            meta = _COLLECTED_ITEMS.get(item_id)
            if meta is None or meta[0] is not item or item_id not in _ACTIVE_CALL_ITEMS:
                _mark_tampered()
                return
            _ACTIVE_CALL_ITEMS.discard(item_id)
            if _PRE312_TRACE_ACTIVE[0] and not _ACTIVE_CALL_ITEMS:
                _PRE312_TRACE_ACTIVE[0] = False
                _PRE312_UNWIND_BY_FRAME.clear()
                try:
                    _set_pre312_trace(None)
                except Exception:
                    _mark_tampered()
            if _REAL_RESULT_TYPE is not None and _REAL_TYPE(outcome) is not _REAL_RESULT_TYPE:
                _mark_tampered()
                return
            cap_exc = _raw_attr(outcome, "_exception", None)
            if cap_exc is not None and not _is_subclass_type(_REAL_TYPE(cap_exc), _REAL_BASE_EXCEPTION):
                _mark_tampered()
                return
            is_ut = meta[3]
            if cap_exc is None and is_ut:
                ut_list = _raw_attr(item, "_excinfo", None)
                if _REAL_TYPE(ut_list) is _REAL_LIST and _REAL_LEN(ut_list) > 0:
                    _u_et, u_ev, _u_tb, u_ok = _extract_excinfo_raw(ut_list[0])
                    if not u_ok:
                        _mark_tampered()
                        return
                    cap_exc = u_ev
                elif ut_list is not None and _REAL_TYPE(ut_list) is not _REAL_LIST:
                    _mark_tampered()
                    return
            _CAPTURED_CALL_EXC[item_id] = cap_exc
            return
        if kind == "makereport_pre":
            _check_runtime_integrity()
            if not _verify_plugin_manager_locked():
                _mark_tampered()
                return
            item, call = args[1], args[2]
            if _raw_attr(item, "ihook", _MISSING) is not _MISSING:
                _mark_tampered()
                return
            if subtest_kind is not None and active_call_item is not None and item is not active_call_item:
                _mark_tampered()
                return
            item_id = _REAL_ID(item)
            meta = _COLLECTED_ITEMS.get(item_id)
            if meta is None or meta[0] is not item:
                _mark_tampered()
                return
            if _REAL_CALLINFO_TYPE is not None and _REAL_TYPE(call) is not _REAL_CALLINFO_TYPE:
                _mark_tampered()
                return
            when = _raw_attr(call, "when", None)
            if _REAL_TYPE(when) is not _REAL_STR:
                _mark_tampered()
                return
            if subtest_kind is not None:
                if when != "call":
                    _mark_tampered()
                    return
                call_id = _REAL_ID(call)
                phase_key = (item_id, when, call_id)
                if phase_key in _PENDING_MAKEREPORT:
                    _mark_tampered()
                    return
            else:
                phase_key = (item_id, when, None)
                if (item_id, when) in _SEEN_ITEM_PHASES or phase_key in _PENDING_MAKEREPORT:
                    _mark_tampered()
                    return
            is_ut = meta[3]
            ut_codes = meta[4]
            eff_exc = _raw_attr(call, "excinfo", None)
            if eff_exc is None and is_ut and subtest_kind is None:
                ut_list = _raw_attr(item, "_excinfo", None)
                if _REAL_TYPE(ut_list) is _REAL_LIST and _REAL_LEN(ut_list) > 0:
                    eff_exc = ut_list[0]
                elif ut_list is not None and _REAL_TYPE(ut_list) is not _REAL_LIST:
                    _mark_tampered()
                    return
            exc_type, exc_val, raw_tb, exc_ok = _extract_excinfo_raw(eff_exc)
            if not exc_ok:
                _mark_tampered()
                return
            if when == "call" and subtest_kind is None:
                if _REAL_CALLINFO_TYPE is not None:
                    cap_exc = _CAPTURED_CALL_EXC.pop(item_id, _MISSING)
                    if cap_exc is _MISSING or exc_val is not cap_exc:
                        _mark_tampered()
                        return
                elif item_id in _CAPTURED_CALL_EXC:
                    cap_exc = _CAPTURED_CALL_EXC.pop(item_id, _MISSING)
                    if exc_val is not cap_exc:
                        _mark_tampered()
                        return
            et_actual = _REAL_TYPE(exc_val) if exc_val is not None else exc_type
            is_exit = (
                _REAL_PYTEST_EXIT is not None
                and exc_val is not None
                and _is_subclass_type(et_actual, _REAL_PYTEST_EXIT)
            )
            is_ut_skip = (
                is_ut
                and exc_val is not None
                and _REAL_UNITTEST_SKIPTEST is not None
                and _is_subclass_type(et_actual, _REAL_UNITTEST_SKIPTEST)
            )
            is_skip_or_xfail = is_ut_skip or (
                exc_val is not None
                and (
                    (_REAL_PYTEST_SKIPPED is not None and _is_subclass_type(et_actual, _REAL_PYTEST_SKIPPED))
                    or (_REAL_PYTEST_XFAILED is not None and _is_subclass_type(et_actual, _REAL_PYTEST_XFAILED))
                )
            )
            exc_name = _safe_type_name(et_actual)
            is_real_assert = (
                exc_val is not None
                and et_actual is _REAL_ASSERTION_ERROR
                and _is_subclass_type(et_actual, _REAL_BASE_EXCEPTION)
            )
            is_real_failed = (
                _REAL_PYTEST_FAILED is not None
                and exc_val is not None
                and et_actual is _REAL_PYTEST_FAILED
            )
            frame = None
            lifecycle = when
            if when == "call" and eff_exc is not None and not is_skip_or_xfail:
                if subtest_kind == "subtest_ut_setup":
                    lifecycle = "unittest_setup"
                elif subtest_kind == "subtest_ut_teardown":
                    lifecycle = "unittest_teardown"
                else:
                    frame, lifecycle, tb_tampered = _analyze_call_traceback(
                        raw_tb,
                        exc_val,
                        is_real_assert,
                        is_real_failed,
                        is_ut,
                        ut_codes,
                        subtest_verified=(subtest_kind in ("subtest_call", "subtest_call_deferred")),
                        subtest_deferred=(subtest_kind == "subtest_call_deferred"),
                    )
                    if tb_tampered:
                        _mark_tampered()
            _PENDING_MAKEREPORT[phase_key] = (
                eff_exc,
                exc_type,
                exc_val,
                raw_tb,
                is_exit,
                is_ut_skip,
                is_skip_or_xfail,
                exc_name,
                is_real_assert,
                is_real_failed,
                frame,
                lifecycle,
            )
            return
        if kind == "makereport":
            _check_runtime_integrity()
            if not _verify_plugin_manager_locked():
                _mark_tampered()
                return
            item, call, report = args[1], args[2], args[3]
            if subtest_kind is not None and active_call_item is not None and item is not active_call_item:
                _mark_tampered()
                return
            item_id = _REAL_ID(item)
            meta = _COLLECTED_ITEMS.get(item_id)
            if meta is None or meta[0] is not item:
                _mark_tampered()
                return
            if _REAL_CALLINFO_TYPE is not None and _REAL_TYPE(call) is not _REAL_CALLINFO_TYPE:
                _mark_tampered()
                return
            if _REAL_TESTREPORT_TYPE is not None and _REAL_TYPE(report) is not _REAL_TESTREPORT_TYPE:
                _mark_tampered()
                return
            when = _raw_attr(call, "when", None)
            if _REAL_TYPE(when) is not _REAL_STR:
                _mark_tampered()
                return
            if subtest_kind is not None:
                if when != "call":
                    _mark_tampered()
                    return
                call_id = _REAL_ID(call)
                phase_key = (item_id, when, call_id)
                snap = _PENDING_MAKEREPORT.pop(phase_key, None)
                if snap is None:
                    _mark_tampered()
                    return
            else:
                phase_key = (item_id, when, None)
                snap = _PENDING_MAKEREPORT.pop(phase_key, None)
                if snap is None or (item_id, when) in _SEEN_ITEM_PHASES:
                    _mark_tampered()
                    return
                _SEEN_ITEM_PHASES.add((item_id, when))
            (
                pre_exc,
                pre_et,
                pre_ev,
                pre_tb,
                is_exit,
                is_ut_skip,
                is_skip_or_xfail,
                exc_name,
                is_real_assert,
                is_real_failed,
                frame,
                lifecycle,
            ) = snap
            rep_outcome = _raw_attr(report, "outcome", None)
            if _REAL_TYPE(rep_outcome) is not _REAL_STR:
                _mark_tampered()
                return
            wasxfail, xfail_ok = _safe_wasxfail(report)
            if not xfail_ok:
                _mark_tampered()
                return

            post_exc = _raw_attr(call, "excinfo", None)
            if is_ut_skip and rep_outcome == "skipped":
                _pe_et, _pe_ev, _pe_tb, pe_ok = _extract_excinfo_raw(post_exc)
                if not pe_ok:
                    _mark_tampered()
                    return
            else:
                if post_exc is not pre_exc:
                    _mark_tampered()
                    return
                if post_exc is not None:
                    post_et, post_ev, post_tb, post_ok = _extract_excinfo_raw(post_exc)
                    if (
                        not post_ok
                        or post_et is not pre_et
                        or post_ev is not pre_ev
                        or post_tb is not pre_tb
                    ):
                        _mark_tampered()
                        return
                    if pre_ev is not None and pre_tb is not None and _BASEEXC_TB_GET(pre_ev) is not pre_tb:
                        _mark_tampered()
                        return

            if pre_exc is not None and not is_skip_or_xfail and not wasxfail and rep_outcome == "passed":
                _mark_tampered()
                return

            fp = meta[1]
            nodeid = meta[2]
            if is_exit:
                _emit_op({"op": "aborted"})

            if when == "setup":
                if rep_outcome == "failed":
                    _emit_op(
                        {
                            "op": "setup_error",
                            "file": fp,
                            "case": {
                                "nodeid": nodeid,
                                "when": "setup",
                                "isRealAssertionError": False,
                                "isRealPytestFailed": False,
                                "excType": exc_name,
                                "deepestWorkspaceFrame": None,
                            },
                        }
                    )
                return

            if when == "call":
                if rep_outcome == "failed" and lifecycle == "unittest_setup":
                    _emit_op(
                        {
                            "op": "setup_error",
                            "file": fp,
                            "case": {
                                "nodeid": nodeid,
                                "when": "setup",
                                "isRealAssertionError": False,
                                "isRealPytestFailed": False,
                                "excType": exc_name,
                                "deepestWorkspaceFrame": None,
                            },
                        }
                    )
                    return
                if rep_outcome in ("passed", "failed") and fp and item_id not in _EXECUTED_ITEMS:
                    _EXECUTED_ITEMS.add(item_id)
                    _emit_op({"op": "executed", "file": fp})
                if rep_outcome == "failed" and lifecycle == "unittest_teardown":
                    _emit_op(
                        {
                            "op": "teardown_error",
                            "file": fp,
                            "case": {
                                "nodeid": nodeid,
                                "when": "teardown",
                                "isRealAssertionError": False,
                                "isRealPytestFailed": False,
                                "excType": exc_name,
                                "deepestWorkspaceFrame": None,
                            },
                        }
                    )
                    return
                if rep_outcome == "failed":
                    rec_assert = is_real_assert and not wasxfail
                    rec_failed = is_real_failed and not wasxfail
                    rec_frame = frame if not wasxfail else None
                    _emit_op(
                        {
                            "op": "call_fail",
                            "file": fp,
                            "case": {
                                "nodeid": nodeid,
                                "when": "call",
                                "isRealAssertionError": _REAL_BOOL(rec_assert),
                                "isRealPytestFailed": _REAL_BOOL(rec_failed),
                                "excType": exc_name,
                                "deepestWorkspaceFrame": rec_frame,
                            },
                        }
                    )
                return

            if when == "teardown":
                if rep_outcome == "failed":
                    _emit_op(
                        {
                            "op": "teardown_error",
                            "file": fp,
                            "case": {
                                "nodeid": nodeid,
                                "when": "teardown",
                                "isRealAssertionError": False,
                                "isRealPytestFailed": False,
                                "excType": exc_name,
                                "deepestWorkspaceFrame": None,
                            },
                        }
                    )
            return
        if kind == "internalerror":
            _emit_op({"op": "internal_error"})
            return
        if kind == "keyboard_interrupt":
            _emit_op({"op": "aborted"})
            return
        if kind == "sessionfinish":
            if not _verify_plugin_manager_locked():
                _mark_tampered()
            session = args[1]
            if _SESSION_REF[0] is not None and session is not _SESSION_REF[0]:
                _mark_tampered()
                return
            if _PENDING_MAKEREPORT:
                _emit_op({"op": "aborted"})
            raw_es = args[2]
            es_val = None
            if _REAL_TYPE(raw_es) is _REAL_INT:
                es_val = raw_es
            elif _REAL_EXITCODE_TYPE is not None and _REAL_TYPE(raw_es) is _REAL_EXITCODE_TYPE:
                es_val = _REAL_INT_NEW(raw_es)
            else:
                _mark_tampered()
            _emit_finish(es_val)

    _in_rec = [False]

    def _verify_multicall_frame(outer):
        cur = outer
        checked = 0
        while cur is not None and checked < 2 and _REAL_TYPE(cur) is _REAL_FRAME_TYPE:
            if direct_dispatcher_codes and _FRAME_CODE_GET(cur) not in direct_dispatcher_codes:
                break
            checked += 1
            try:
                fl = _FRAME_LOCALS_GET(cur)
            except Exception:
                fl = None
            if fl is not None and _REAL_TYPE(fl) is _FRAME_LOCALS_TYPE:
                himpls = _FRAME_LOCALS_GET_KEY(fl, "hook_impls", None)
                if _REAL_TYPE(himpls) is _REAL_LIST:
                    for impl in himpls:
                        fn = _raw_attr(impl, "function", None)
                        code = _raw_attr(fn, "__code__", None)
                        if code is None:
                            inner = _raw_attr(fn, "__func__", None)
                            if inner is not None:
                                code = _raw_attr(inner, "__code__", None)
                        if _REAL_TYPE(code) is not _REAL_CODE_TYPE:
                            return False
                        if _is_untrusted_code_obj(code):
                            return False
                tdowns = _FRAME_LOCALS_GET_KEY(fl, "teardowns", None)
                if _REAL_TYPE(tdowns) is _REAL_LIST:
                    for td in tdowns:
                        elems = td if _REAL_TYPE(td) is _REAL_TUPLE else (td,)
                        for el in elems:
                            if _REAL_TYPE(el) is _REAL_GEN_TYPE:
                                code = _GEN_CODE_GET(el)
                                if _is_untrusted_code_obj(code):
                                    return False
                            else:
                                fn = _raw_attr(el, "function", None)
                                if fn is not None:
                                    code = _raw_attr(fn, "__code__", None)
                                    if _REAL_TYPE(code) is _REAL_CODE_TYPE and _is_untrusted_code_obj(code):
                                        return False
            cur = _FRAME_BACK_GET(cur)
        return True

    def _caller_stack_is_authentic(outer, kind):
        if outer is None or _REAL_TYPE(outer) is not _REAL_FRAME_TYPE:
            return (False, None, None)
        if direct_dispatcher_codes and _FRAME_CODE_GET(outer) not in direct_dispatcher_codes:
            return (False, None, None)
        if kind in (
            "call_enter",
            "call_exit",
            "makereport_pre",
            "makereport",
            "sessionfinish",
            "collectreport",
            "internalerror",
            "keyboard_interrupt",
        ):
            if not _verify_multicall_frame(outer):
                return (False, None, None)
        req_ancestors = None
        if kind in ("call_enter", "call_exit", "makereport_pre", "makereport") and makereport_ancestor_codes:
            req_ancestors = makereport_ancestor_codes
        elif kind == "sessionfinish" and sessionfinish_ancestor_codes:
            req_ancestors = sessionfinish_ancestor_codes
        elif kind == "collection_finish" and collect_ancestor_codes:
            req_ancestors = collect_ancestor_codes
        saw_required = req_ancestors is None
        subtest_mode = None
        saw_ut_tpe_above = False
        saw_ut_subtest_above = False
        saw_ut_setup_above = False
        saw_ut_teardown_above = False
        saw_ut_testmethod_above = False
        saw_ut_feed_above = False
        saw_ut_run_above = False
        ut_feed_frame = None
        saw_untrusted_above_subtest = False
        ancestor_call_when = None
        ancestor_call_item = None
        cur = outer
        hops = 0
        while cur is not None and hops < 256:
            hops += 1
            if _REAL_TYPE(cur) is not _REAL_FRAME_TYPE:
                return (False, None, None)
            code = _FRAME_CODE_GET(cur)
            if subtest_mode is None:
                if _is_untrusted_code_obj(code):
                    return (False, None, None)
                if kind in ("makereport_pre", "makereport"):
                    if code in _SUBTEST_NATIVE_DISPATCH_CODES:
                        subtest_mode = "native"
                    elif code in _SUBTEST_UT_DISPATCH_CODES:
                        subtest_mode = "unittest"
            else:
                if _is_untrusted_code_obj(code):
                    saw_untrusted_above_subtest = True
                if code in _UNITTEST_TPE_CODES:
                    saw_ut_tpe_above = True
                if code in _UNITTEST_SUBTEST_CODES:
                    saw_ut_subtest_above = True
                if code in _UNITTEST_SETUP_CODES:
                    saw_ut_setup_above = True
                if code in _UNITTEST_TEARDOWN_CODES:
                    saw_ut_teardown_above = True
                if code in _UNITTEST_TESTMETHOD_CODES:
                    saw_ut_testmethod_above = True
                if code in _UNITTEST_FEED_ERRORS_CODES and ut_feed_frame is None:
                    saw_ut_feed_above = True
                    ut_feed_frame = cur
                if code in _UNITTEST_RUN_CODES:
                    saw_ut_run_above = True
            if req_ancestors is not None and code in req_ancestors:
                saw_required = True
                if subtest_mode is not None and ancestor_call_when is None:
                    try:
                        cfl = _FRAME_LOCALS_GET(cur)
                        if _REAL_TYPE(cfl) is _FRAME_LOCALS_TYPE:
                            ancestor_call_when = _FRAME_LOCALS_GET_KEY(cfl, "when", None)
                            ancestor_call_item = _FRAME_LOCALS_GET_KEY(cfl, "item", None)
                    except Exception:
                        pass
            cur = _FRAME_BACK_GET(cur)
        if not saw_required:
            return (False, None, None)
        if subtest_mode is None:
            return (True, None, None)
        if ancestor_call_when != "call":
            return (False, None, None)
        if subtest_mode == "unittest":
            if saw_ut_tpe_above and saw_ut_subtest_above:
                if saw_ut_setup_above:
                    return (True, "subtest_ut_setup", ancestor_call_item)
                if saw_ut_teardown_above:
                    return (True, "subtest_ut_teardown", ancestor_call_item)
                if not saw_ut_testmethod_above:
                    return (True, "subtest_ut_setup", ancestor_call_item)
                return (True, "subtest_call", ancestor_call_item)
            # Python 3.10 deferred subTest reporting via `TestCase.run -> _feedErrorsToResult`:
            # authenticate that every frame above `addSubTest` is trusted bootstrap stdlib/pytest
            # code and classify setup/teardown/call from the raise-time recorded unittest phase.
            if saw_ut_feed_above and saw_ut_run_above and not saw_untrusted_above_subtest and ut_feed_frame is not None:
                try:
                    ffl = _FRAME_LOCALS_GET(ut_feed_frame)
                except Exception:
                    return (False, None, None)
                if _REAL_TYPE(ffl) is not _FRAME_LOCALS_TYPE:
                    return (False, None, None)
                f_exc_info = _FRAME_LOCALS_GET_KEY(ffl, "exc_info", _MISSING)
                if f_exc_info is None:
                    return (True, "subtest_call", ancestor_call_item)
                if _REAL_TYPE(f_exc_info) is _REAL_TUPLE and _REAL_LEN(f_exc_info) == 3:
                    f_ev = f_exc_info[1]
                    f_tb = f_exc_info[2]
                    f_rec = _REAL_DICT_GET(_EXC_TRACK, _REAL_ID(f_ev), None)
                    if f_rec is not None and f_rec[0] is f_ev and _REAL_LEN(f_rec) >= 7:
                        if f_rec[5] == "setup":
                            return (True, "subtest_ut_setup", ancestor_call_item)
                        if f_rec[5] == "teardown":
                            return (True, "subtest_ut_teardown", ancestor_call_item)
                        if f_rec[5] == "call":
                            return (True, "subtest_call_deferred", ancestor_call_item)
                    t_cur = f_tb
                    t_hops = 0
                    while t_cur is not None and t_hops < 128:
                        t_hops += 1
                        if _REAL_TYPE(t_cur) is not _REAL_TRACEBACK_TYPE:
                            break
                        tc = _FRAME_CODE_GET(_TB_FRAME_GET(t_cur))
                        if tc in _UNITTEST_SETUP_CODES:
                            return (True, "subtest_ut_setup", ancestor_call_item)
                        if tc in _UNITTEST_TEARDOWN_CODES:
                            return (True, "subtest_ut_teardown", ancestor_call_item)
                        t_cur = _TB_NEXT_GET(t_cur)
                    return (True, "subtest_call_deferred", ancestor_call_item)
                return (False, None, None)
            return (False, None, None)
        return (True, "subtest_call", ancestor_call_item)

    def _recorder_hook(event, args):
        if event == "_assertledger_pytest_gt":
            try:
                _mark_tampered()
            except BaseException:
                pass
            return
        if event == "sys.remote_exec" or event.startswith(_DENIED_EVENT_PREFIXES_RC):
            try:
                _mark_tampered()
            except BaseException:
                pass
            return
        if event == "import":
            try:
                if args and _REAL_TYPE(args[0]) is _REAL_STR and _is_denied_internal_mod_rc(args[0]):
                    _mark_tampered()
                elif _REAL_LEN(args) >= 2 and args[1] is not None:
                    if (
                        args
                        and _REAL_TYPE(args[0]) is _REAL_STR
                        and args[0].split(".", 1)[0].startswith("_test")
                    ) or not _is_trusted_import_artifact_rc(args[1], is_dynamic=True):
                        _mark_tampered()
            except BaseException:
                pass
            return
        if event in ("marshal.loads", "marshal.load"):
            try:
                cf = _REAL_GETFRAME(1)
                cc = _FRAME_CODE_GET(cf) if cf is not None else None
                if _BOOT_COMPILE_BYTECODE_CODE is not None and cc is _BOOT_COMPILE_BYTECODE_CODE:
                    cfl = _FRAME_LOCALS_GET(cf)
                    if _REAL_TYPE(cfl) is _FRAME_LOCALS_TYPE:
                        sp_v = _FRAME_LOCALS_GET_KEY(cfl, "source_path", None)
                        bp_v = _FRAME_LOCALS_GET_KEY(cfl, "bytecode_path", None)
                        if (sp_v is not None and not _is_trusted_import_artifact_rc(sp_v)) or not _is_trusted_import_artifact_rc(bp_v):
                            _mark_tampered()
                elif _ARW_READ_PYC_CODE is not None and cc is _ARW_READ_PYC_CODE:
                    cfl = _FRAME_LOCALS_GET(cf)
                    if _REAL_TYPE(cfl) is _FRAME_LOCALS_TYPE:
                        sp_v = _FRAME_LOCALS_GET_KEY(cfl, "source", None)
                        bp_v = _FRAME_LOCALS_GET_KEY(cfl, "pyc", None)
                        if (sp_v is not None and not _is_trusted_import_artifact_rc(sp_v)) or not _is_trusted_import_artifact_rc(bp_v):
                            _mark_tampered()
                elif cf is not None and _is_zipimport_file_rc(_CODE_FILENAME_GET(cc)):
                    if not _is_trusted_zipimport_frame_rc(cf):
                        _mark_tampered()
            except BaseException:
                pass
            return
        if event == "compile":
            try:
                cf = _REAL_GETFRAME(1)
                if cf is not None and _is_zipimport_file_rc(_CODE_FILENAME_GET(_FRAME_CODE_GET(cf))):
                    if not _is_trusted_zipimport_frame_rc(cf):
                        _mark_tampered()
                    return
                raw_fn = args[1] if _REAL_LEN(args) > 1 else None
                res_c = _authentic_ws_compile_frame_rc(cf, raw_fn)
                if res_c is not None:
                    if _REAL_LEN(_COMPILED_WS_EXEC_FRAMES) >= 1024:
                        try:
                            _COMPILED_WS_EXEC_FRAMES.pop(next(iter(_COMPILED_WS_EXEC_FRAMES)), None)
                        except Exception:
                            _COMPILED_WS_EXEC_FRAMES.clear()
                    _COMPILED_WS_EXEC_FRAMES[res_c[0]] = res_c[1]
            except BaseException:
                pass
            return
        if event == "exec":
            try:
                cf_e = _REAL_GETFRAME(1)
                if cf_e is not None and _is_zipimport_file_rc(_CODE_FILENAME_GET(_FRAME_CODE_GET(cf_e))):
                    if not _is_trusted_zipimport_frame_rc(cf_e):
                        _mark_tampered()
                    return
                if args and _REAL_TYPE(args[0]) is _REAL_CODE_TYPE:
                    co = args[0]
                    fn = _CODE_FILENAME_GET(co)
                    if _REAL_TYPE(fn) is _REAL_STR and fn and not fn.startswith("<"):
                        try:
                            rf = _REAL_OS_PATH_REALPATH(fn)
                        except Exception:
                            rf = ""
                        if _is_within_workspace(rf):
                            if _is_authentic_ws_exec_stack_rc(cf_e, co, _REAL_OS_PATH_NORMCASE(rf)):
                                _pin_ws_code_tree(co)
            except BaseException:
                pass
            return
        if event == "_assertledger_pytest_tr":
            if _FINISHED[0] or _in_rec[0]:
                return
            try:
                if not _PRE312_TRACE_ACTIVE[0] or _REAL_GET_IDENT() != _MAIN_THREAD_IDENT:
                    _mark_tampered()
                    return
                tr_hf = _REAL_GETFRAME(1)
                if tr_hf is None or _FRAME_CODE_GET(tr_hf) is not _PRE312_TRACE_SHIM_CODE:
                    _mark_tampered()
                    return
                if _REAL_LEN(args) != 3:
                    _mark_tampered()
                    return
                tr_frame, tr_event, tr_arg = args[0], args[1], args[2]
                if _REAL_TYPE(tr_frame) is not _REAL_FRAME_TYPE or _FRAME_BACK_GET(tr_hf) is not tr_frame:
                    _mark_tampered()
                    return
                if tr_event == "exception":
                    if _REAL_TYPE(tr_arg) is not _REAL_TUPLE or _REAL_LEN(tr_arg) != 3:
                        _mark_tampered()
                        return
                    tr_et, tr_ev, tr_tb = tr_arg[0], tr_arg[1], tr_arg[2]
                    if tr_tb is None:
                        if _is_tracked_exc(tr_ev):
                            _mark_tampered()
                            return
                    elif (
                        _REAL_TYPE(tr_tb) is not _REAL_TRACEBACK_TYPE
                        or _TB_FRAME_GET(tr_tb) is not tr_frame
                        or _TB_LASTI_GET(tr_tb) != _FRAME_LASTI_GET(tr_frame)
                    ):
                        _mark_tampered()
                        return
                    _handle_pre312_exception(tr_frame, tr_et, tr_ev, tr_tb)
                elif tr_event == "return":
                    _handle_pre312_return(tr_frame, tr_arg)
                else:
                    _mark_tampered()
            except BaseException:
                _mark_tampered()
            return
        if event != "_assertledger_pytest_ev" or _in_rec[0]:
            return
        _in_rec[0] = True
        try:
            if _REAL_GET_IDENT() != _MAIN_THREAD_IDENT:
                _mark_tampered()
                return
            hook_frame = _REAL_GETFRAME(1)
            if hook_frame is None or _FRAME_CODE_GET(hook_frame) not in hook_codes:
                _mark_tampered()
                return
            kind = args[0] if args else ""
            if _REAL_TYPE(kind) is not _REAL_STR:
                _mark_tampered()
                return
            auth_ok, subtest_kind, active_call_item = _caller_stack_is_authentic(_FRAME_BACK_GET(hook_frame), kind)
            if not auth_ok:
                _mark_tampered()
                return
            _handle_plugin_event(args, subtest_kind, active_call_item)
        except BaseException:
            _mark_tampered()
        finally:
            _in_rec[0] = False

    def _atexit_fallback():
        try:
            if not _FINISHED[0]:
                _emit_op({"op": "aborted"})
                _emit_finish(None)
        except BaseException:
            pass

    _al_atexit.register(_atexit_fallback)
    _al_sys.addaudithook(_recorder_hook)


def _install_guard_hook(
    workspace_root,
    plugin_file,
    runner_file,
    active_env_prefixes,
    out_dir_raw,
    parent_pid,
    direct_fd,
    trusted_framework_dirs,
    trusted_import_dirs,
    settrace_allowed_code_box=None,
    mock_loader_caller_codes=frozenset(),
):
    import builtins as _al_builtins
    import functools as _al_functools_g
    import importlib as _al_imp_g
    import importlib._bootstrap as _al_ib_g
    import importlib._bootstrap_external as _al_ibe_g
    import operator as _al_operator
    import os as _al_os
    import pathlib as _al_pathlib_g
    import posixpath as _al_posixpath
    import signal as _al_signal
    import sys as _al_sys
    import tempfile as _al_tempfile
    import threading as _al_threading

    import types as _al_types

    _REAL_TYPE = _al_builtins.type
    _REAL_TYPE_GETATTR = _al_builtins.type.__getattribute__
    _REAL_OBJ_GETATTR = _al_builtins.object.__getattribute__
    _REAL_INT = _al_builtins.int
    _REAL_INT_NEW = _al_builtins.int.__int__
    _REAL_STR = _al_builtins.str
    _REAL_BYTES = _al_builtins.bytes
    _REAL_DICT = _al_builtins.dict
    _REAL_DICT_GET = _REAL_DICT.get
    _REAL_TUPLE = _al_builtins.tuple
    _REAL_ID = _al_builtins.id
    _REAL_LEN = _al_builtins.len
    _REAL_COMPILE_G = _al_builtins.compile
    _REAL_EXEC_G = _al_builtins.exec
    _REAL_CODE_TYPE = _al_types.CodeType
    _REAL_FRAME_TYPE = _al_types.FrameType
    _REAL_MODULE_TYPE = _al_types.ModuleType
    _CODE_FILENAME_GET = _REAL_CODE_TYPE.co_filename.__get__
    _FRAME_CODE_GET = _REAL_FRAME_TYPE.f_code.__get__
    _FRAME_BACK_GET = _REAL_FRAME_TYPE.f_back.__get__
    _FRAME_LOCALS_GET = _REAL_FRAME_TYPE.f_locals.__get__
    _FRAME_LOCALS_TYPE = _REAL_TYPE(_al_sys._getframe(0).f_locals)
    _FRAME_LOCALS_GET_KEY = _FRAME_LOCALS_TYPE.get
    _REAL_PATH_TYPES_G = frozenset(
        t
        for t in (
            getattr(_al_pathlib_g, "Path", None),
            getattr(_al_pathlib_g, "PurePath", None),
            getattr(_al_pathlib_g, "PosixPath", None),
            getattr(_al_pathlib_g, "WindowsPath", None),
            getattr(_al_pathlib_g, "PurePosixPath", None),
            getattr(_al_pathlib_g, "PureWindowsPath", None),
        )
        if t is not None
    )
    _REAL_GETFRAME = _al_sys._getframe
    _REAL_GET_IDENT = _al_threading.get_ident
    _REAL_OPERATOR_INDEX = _al_operator.index
    _REAL_OS_GETCWD = _al_os.getcwd
    _REAL_OS_FSDECODE = _al_os.fsdecode
    _REAL_OS_READLINK = getattr(_al_os, "readlink", None)
    _REAL_OS_PATH_REALPATH = _al_os.path.realpath
    _REAL_OS_PATH_NORMCASE = _al_os.path.normcase
    _REAL_OS_PATH_BASENAME = _al_os.path.basename
    _REAL_POSIXPATH_NORMPATH = _al_posixpath.normpath
    _OS_SEP = _al_os.sep
    _IS_POSIX = _al_os.name == "posix"
    _IS_LINUX = _al_sys.platform.startswith("linux")
    _IS_DARWIN = _al_sys.platform == "darwin"
    _REAL_FCNTL_G = None
    if _IS_DARWIN:
        try:
            import fcntl as _al_fcntl_g
            _REAL_FCNTL_G = _al_fcntl_g.fcntl
        except Exception:
            _REAL_FCNTL_G = None
    _MISSING_G = object()
    _SELF_PID = _al_os.getpid()
    _SIGMASK_FN = getattr(_al_signal, "pthread_sigmask", None)
    _SIG_BLOCK = getattr(_al_signal, "SIG_BLOCK", None)
    _SIG_SETMASK = getattr(_al_signal, "SIG_SETMASK", None)
    _unblockable = set()
    for _ub in ("SIGKILL", "SIGSTOP"):
        _s = getattr(_al_signal, _ub, None)
        if _s is not None:
            _unblockable.add(_s)
    _BLOCKABLE_SIGS = frozenset(
        s for s in getattr(_al_signal, "valid_signals", lambda: ())() if s not in _unblockable
    )
    _realpath_tids = set()
    _getframe_tids = set()

    def _is_int_like(obj):
        return _REAL_INT in _REAL_TYPE_GETATTR(_REAL_TYPE(obj), "__mro__")

    def _clean_norm(s):
        s = s.replace("\\", "/")
        if s.startswith("//?/"):
            s = s[4:]
        if _IS_POSIX:
            if not s.startswith("/"):
                try:
                    cwd = _REAL_OS_GETCWD().replace("\\", "/")
                except Exception:
                    cwd = workspace_root.replace("\\", "/")
                s = cwd.rstrip("/") + "/" + s
            return _REAL_POSIXPATH_NORMPATH(s)
        if not (s.startswith("/") or (len(s) >= 2 and s[1] == ":")):
            try:
                cwd = _REAL_OS_GETCWD().replace("\\", "/")
            except Exception:
                cwd = workspace_root.replace("\\", "/")
            s = cwd.rstrip("/") + "/" + s
        return _REAL_POSIXPATH_NORMPATH(s).lower()

    def _candidate_paths(raw_path):
        if _is_int_like(raw_path):
            return ()
        try:
            s = _REAL_OS_FSDECODE(raw_path)
        except Exception:
            return ()
        out = [_clean_norm(s)]
        tid = _REAL_GET_IDENT()
        if tid not in _realpath_tids:
            _realpath_tids.add(tid)
            try:
                real = _REAL_OS_PATH_REALPATH(s)
                rn = _clean_norm(real)
                if rn != out[0]:
                    out.append(rn)
            except Exception:
                pass
            finally:
                _realpath_tids.discard(tid)
        return tuple(out)

    _out_dir_norms = set()
    if out_dir_raw:
        for _p in _candidate_paths(out_dir_raw):
            if _p:
                _out_dir_norms.add(_p)

    def _is_within_ws(real_file):
        if not real_file or not workspace_root:
            return False
        norm_f = _REAL_OS_PATH_NORMCASE(real_file)
        norm_w = _REAL_OS_PATH_NORMCASE(workspace_root).rstrip("/\\")
        if norm_f == norm_w:
            return False
        if not (norm_f.startswith(norm_w + _OS_SEP) or norm_f.startswith(norm_w + "/")):
            return False
        for _ep_n in active_env_prefixes:
            if norm_f == _ep_n or norm_f.startswith(_ep_n + _OS_SEP) or norm_f.startswith(_ep_n + "/"):
                return False
        return True

    _temp_dir_norms = set()
    for _tr in (
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        _al_os.environ.get("TMPDIR", ""),
        _al_os.environ.get("TEMP", ""),
        _al_os.environ.get("TMP", ""),
        _al_tempfile.gettempdir(),
    ):
        if _tr:
            for _tp in _candidate_paths(_tr):
                if _tp:
                    _temp_dir_norms.add(_tp)

    _REAL_ZIPIMPORTER_TYPE_G = None
    try:
        import zipimport as _al_zi_g
        _REAL_ZIPIMPORTER_TYPE_G = getattr(_al_zi_g, "zipimporter", None)
    except Exception:
        _REAL_ZIPIMPORTER_TYPE_G = None

    def _is_zipimport_file_g(fn):
        if _REAL_TYPE(fn) is not _REAL_STR or not fn:
            return False
        if fn == "<frozen zipimport>" or fn == "zipimport.py":
            return True
        norm_fn = fn.replace("\\", "/")
        return norm_fn.endswith("/zipimport.py")

    def _is_trusted_zipimport_frame_g(cf):
        cur = cf
        hops = 0
        while cur is not None and hops < 8:
            hops += 1
            cc = _FRAME_CODE_GET(cur)
            cfn = _CODE_FILENAME_GET(cc)
            if not _is_zipimport_file_g(cfn) and cc is not _BOOT_CWFR_CODE_G:
                break
            cfl = _FRAME_LOCALS_GET(cur)
            if _REAL_TYPE(cfl) is _FRAME_LOCALS_TYPE:
                s_obj = _FRAME_LOCALS_GET_KEY(cfl, "self", None)
                if _REAL_ZIPIMPORTER_TYPE_G is not None and _REAL_TYPE(s_obj) is _REAL_ZIPIMPORTER_TYPE_G:
                    try:
                        arch = _REAL_OBJ_GETATTR(s_obj, "archive")
                    except Exception:
                        return False
                    return _REAL_TYPE(arch) is _REAL_STR and _is_trusted_import_artifact_g(arch)
                arch_v = _FRAME_LOCALS_GET_KEY(cfl, "archive", None)
                if _REAL_TYPE(arch_v) is _REAL_STR:
                    return _is_trusted_import_artifact_g(arch_v)
            cur = _FRAME_BACK_GET(cur)
        return False

    def _is_trusted_fw(real_file):
        if not real_file or _is_within_ws(real_file):
            return False
        norm_f = _REAL_OS_PATH_NORMCASE(real_file)
        if plugin_file and norm_f == _REAL_OS_PATH_NORMCASE(plugin_file):
            return True
        if runner_file and norm_f == _REAL_OS_PATH_NORMCASE(runner_file):
            return True
        for td in trusted_framework_dirs:
            norm_d = _REAL_OS_PATH_NORMCASE(td).rstrip("/\\")
            if norm_f.startswith(norm_d + _OS_SEP) or norm_f.startswith(norm_d + "/"):
                return True
        return False

    def _is_untrusted_file(filename):
        if _REAL_TYPE(filename) is not _REAL_STR or not filename:
            return True
        if filename.startswith("<"):
            return not filename.startswith("<frozen ")
        try:
            real_f = _REAL_OS_PATH_REALPATH(filename)
        except Exception:
            real_f = filename
        if _is_trusted_fw(real_f):
            return False
        if _is_within_ws(real_f):
            return True
        norm_c = _clean_norm(real_f)
        for td in _temp_dir_norms:
            if norm_c == td or norm_c.startswith(td + "/"):
                return True
        return False

    def _is_plugin_file(filename):
        if not plugin_file or _REAL_TYPE(filename) is not _REAL_STR or not filename:
            return False
        try:
            return _REAL_OS_PATH_NORMCASE(_REAL_OS_PATH_REALPATH(filename)) == _REAL_OS_PATH_NORMCASE(plugin_file)
        except Exception:
            return False

    def _is_runner_file(filename):
        if not runner_file or _REAL_TYPE(filename) is not _REAL_STR or not filename:
            return False
        try:
            return _REAL_OS_PATH_NORMCASE(_REAL_OS_PATH_REALPATH(filename)) == _REAL_OS_PATH_NORMCASE(runner_file)
        except Exception:
            return False

    def _is_blocked_norm(norm):
        if not norm:
            return False
        if _IS_POSIX:
            if norm == "/proc/self" or norm.startswith("/proc/self/"):
                return True
            if norm == "/proc/thread-self" or norm.startswith("/proc/thread-self/"):
                return True
            if norm.startswith("/proc/"):
                rest = norm[6:]
                seg = rest.split("/", 1)[0]
                if seg.isdigit():
                    return True
            if (
                norm == "/dev/fd"
                or norm.startswith("/dev/fd/")
                or norm in ("/dev/mem", "/dev/kmem")
            ):
                return True
            if norm == "/assertledger/out" or norm.startswith("/assertledger/out/"):
                return True
        for od in _out_dir_norms:
            if norm == od or norm.startswith(od + "/"):
                return True
        return False

    def _is_blocked_path(raw_path):
        for norm in _candidate_paths(raw_path):
            if _is_blocked_norm(norm):
                return True
        return False

    def _resolve_dirfd(fd_int):
        if not _IS_POSIX or fd_int < 0:
            return None
        if fd_int >= 900 or (direct_fd is not None and fd_int == direct_fd):
            return None
        if _IS_LINUX and _REAL_OS_READLINK is not None:
            try:
                target = _REAL_OS_READLINK(f"/proc/self/fd/{fd_int}")
            except Exception:
                return None
            if (
                _REAL_TYPE(target) is not _REAL_STR
                or not target.startswith("/")
                or target.endswith(" (deleted)")
            ):
                return None
            return target
        if _IS_DARWIN and _REAL_FCNTL_G is not None:
            try:
                buf = bytearray(1024)
                _REAL_FCNTL_G(fd_int, 50, buf)
                raw = _REAL_BYTES(buf).split(b"\x00", 1)[0]
                target = _REAL_OS_FSDECODE(raw)
            except Exception:
                return None
            if _REAL_TYPE(target) is not _REAL_STR or not target.startswith("/"):
                return None
            return target
        return None

    def _is_blocked_dirfd_path(raw_path, fd_int):
        if fd_int >= 900 or (direct_fd is not None and fd_int == direct_fd):
            return True
        base_dir = _resolve_dirfd(fd_int)
        if base_dir is None:
            return True
        if _is_blocked_norm(_clean_norm(base_dir)):
            return True
        try:
            p_str = _REAL_OS_FSDECODE(raw_path)
        except Exception:
            return True
        if p_str.startswith("/"):
            return _is_blocked_path(p_str)
        joined = ("" if base_dir == "/" else base_dir.rstrip("/")) + "/" + p_str
        return _is_blocked_path(joined)

    def _is_blocked_maybe_dirfd(raw_path, raw_dir_fd):
        if raw_dir_fd is None:
            return _is_blocked_path(raw_path)
        if _is_int_like(raw_dir_fd):
            fd_int = _REAL_INT_NEW(raw_dir_fd)
            if fd_int < 0:
                return _is_blocked_path(raw_path)
            return _is_blocked_dirfd_path(raw_path, fd_int)
        return True

    _ORIG_POSIX_OPEN = None
    _SAFE_OS_OPEN_CODE = None
    if _IS_POSIX:
        _ORIG_POSIX_OPEN = _al_os.open

        # Isolate `_safe_os_open` in its own factory so it shares ZERO closure cells with
        # `_guard_hook` (defeats CPython 3.13+ PEP 667 write-through `f_locals` mutation when
        # `os.open` raises e.g. `FileNotFoundError`).
        def _make_safe_os_open(_orig_open, _rt, _rb, _rfsd, _ri, _ridx):
            def _safe_os_open(path, flags, mode=0o777, *, dir_fd=None):
                if _rt(path) is not _rb:
                    path = _rfsd(path)
                flags = _ri(_ridx(flags))
                mode = _ri(_ridx(mode))
                if dir_fd is not None:
                    dir_fd = _ri(_ridx(dir_fd))
                return _orig_open(path, flags, mode, dir_fd=dir_fd)
            return _safe_os_open

        _safe_os_open = _make_safe_os_open(
            _ORIG_POSIX_OPEN,
            _REAL_TYPE,
            _REAL_BYTES,
            _REAL_OS_FSDECODE,
            _REAL_INT,
            _REAL_OPERATOR_INDEX,
        )
        del _make_safe_os_open
        _safe_os_open.__name__ = "open"
        _safe_os_open.__qualname__ = "open"
        _safe_os_open.__module__ = _al_os.name
        _SAFE_OS_OPEN_CODE = _safe_os_open.__code__
        _al_os.open = _safe_os_open
        try:
            import posix as _al_posix_g
            _al_posix_g.open = _safe_os_open
        except Exception:
            pass
        for _sup_name in (
            "supports_dir_fd",
            "supports_fd",
            "supports_follow_symlinks",
            "supports_effective_ids",
        ):
            _sup_set = getattr(_al_os, _sup_name, None)
            if isinstance(_sup_set, set) and _ORIG_POSIX_OPEN in _sup_set:
                _sup_set.discard(_ORIG_POSIX_OPEN)
                _sup_set.add(_safe_os_open)
        for _mod_g in list(_al_sys.modules.values()):
            if _mod_g is None:
                continue
            _md_g = getattr(_mod_g, "__dict__", None)
            if not isinstance(_md_g, dict):
                continue
            for _mk, _mv in list(_md_g.items()):
                if _mv is _ORIG_POSIX_OPEN:
                    try:
                        _md_g[_mk] = _safe_os_open
                    except Exception:
                        pass

    _UNCONDITIONAL_DENY_EVENTS = frozenset((
        "gc.get_objects",
        "gc.get_referents",
        "gc.get_referrers",
        "sys.setprofile",
        "sys.addaudithook",
        "sys._current_frames",
        "sys.remote_exec",
        "subprocess.Popen",
        "os.fork",
        "os.forkpty",
        "os.posix_spawn",
        "os.exec",
        "os.system",
        "signal.pthread_kill",
    ))
    _DENIED_EVENT_PREFIXES_G = (
        "sys.monitoring.",
        "interpreters.",
        "_interpreters.",
        "_xxsubinterpreters.",
        "_testcapi.",
        "_testinternalcapi.",
        "_remote_debugging.",
    )
    _POSIX_CTYPES_EVENTS = frozenset((
        "ctypes.dlopen",
        "ctypes.dlsym",
        "ctypes.dlsym/handle",
        "ctypes.call_function",
        "ctypes.cdata",
        "ctypes.cdata/buffer",
        "ctypes.string_at",
        "ctypes.wstring_at",
    ))
    _FS_MUTATION_EVENTS = frozenset((
        "os.remove",
        "os.unlink",
        "os.rename",
        "os.symlink",
        "os.link",
        "os.chmod",
        "os.truncate",
        "os.mkdir",
        "os.rmdir",
    ))
    _BOOT_CWFR_CODE_G = getattr(getattr(_al_ib_g, "_call_with_frames_removed", None), "__code__", None)
    _BOOT_LOAD_UNLOCKED_CODE_G = getattr(getattr(_al_ib_g, "_load_unlocked", None), "__code__", None)
    _BOOT_FIND_AND_LOAD_UNLOCKED_CODE_G = getattr(getattr(_al_ib_g, "_find_and_load_unlocked", None), "__code__", None)
    _BOOT_EXEC_CODE_G = getattr(getattr(_al_ib_g, "_exec", None), "__code__", None)
    _BOOT_RELOAD_CODE_G = getattr(getattr(_al_imp_g, "reload", None), "__code__", None)
    _REAL_SOURCE_FILE_LOADER_TYPE_G = getattr(_al_ibe_g, "SourceFileLoader", None)
    _BOOT_SRC_EXEC_MODULE_CODE_G = (
        getattr(getattr(_REAL_SOURCE_FILE_LOADER_TYPE_G, "exec_module", None), "__code__", None)
        if _REAL_SOURCE_FILE_LOADER_TYPE_G is not None
        else None
    )
    _BOOT_SRC_GET_CODE_G = (
        getattr(getattr(_REAL_SOURCE_FILE_LOADER_TYPE_G, "get_code", None), "__code__", None)
        if _REAL_SOURCE_FILE_LOADER_TYPE_G is not None
        else None
    )
    _BOOT_SRC_TO_CODE_G = (
        getattr(getattr(_REAL_SOURCE_FILE_LOADER_TYPE_G, "source_to_code", None), "__code__", None)
        if _REAL_SOURCE_FILE_LOADER_TYPE_G is not None
        else None
    )
    _BOOT_COMPILE_BYTECODE_CODE_G = getattr(getattr(_al_ibe_g, "_compile_bytecode", None), "__code__", None)
    _ARW_HOOK_TYPE_G = None
    _ARW_EXEC_MODULE_CODE_G = None
    _ARW_REWRITE_TEST_CODE_G = None
    _ARW_READ_PYC_CODE_G = None
    try:
        import _pytest.assertion.rewrite as _al_arw_g
        _ARW_HOOK_TYPE_G = getattr(_al_arw_g, "AssertionRewritingHook", None)
        if _ARW_HOOK_TYPE_G is not None:
            _ARW_EXEC_MODULE_CODE_G = getattr(getattr(_ARW_HOOK_TYPE_G, "exec_module", None), "__code__", None)
        _ARW_REWRITE_TEST_CODE_G = getattr(getattr(_al_arw_g, "_rewrite_test", None), "__code__", None)
        _ARW_READ_PYC_CODE_G = getattr(getattr(_al_arw_g, "_read_pyc", None), "__code__", None)
    except Exception:
        pass
    _pytest_imp_callers_g = set()
    try:
        import _pytest.pathlib as _al_pp_g
        for _pp_fn in ("_import_module_using_spec", "import_path"):
            _pp_c = getattr(getattr(_al_pp_g, _pp_fn, None), "__code__", None)
            if _REAL_TYPE(_pp_c) is _REAL_CODE_TYPE:
                _pytest_imp_callers_g.add(_pp_c)
    except Exception:
        pass
    _PYTEST_IMPORT_CALLER_CODES_G = frozenset(_pytest_imp_callers_g)
    _ast_parse_codes = set()
    try:
        import ast as _al_ast_g
        _ap_c = getattr(getattr(_al_ast_g, "parse", None), "__code__", None)
        if _REAL_TYPE(_ap_c) is _REAL_CODE_TYPE:
            _ast_parse_codes.add(_ap_c)
    except Exception:
        pass
    _ALLOWED_SFL_KEYS_G = frozenset(("name", "path"))
    _FORBIDDEN_ARW_INST_KEYS_G = frozenset((
        "exec_module",
        "find_spec",
        "_should_rewrite",
        "_early_rewrite_bailout",
        "_get_cache_file",
    ))
    _compiled_ws_exec_frames_g = {}

    def _safe_path_str_g(raw_fn):
        if raw_fn is None:
            return None
        rt = _REAL_TYPE(raw_fn)
        if rt is _REAL_STR:
            return raw_fn
        if rt is _REAL_BYTES or rt in _REAL_PATH_TYPES_G:
            try:
                return _REAL_OS_FSDECODE(raw_fn)
            except Exception:
                return None
        return None

    def _is_workspace_filename_arg(raw_fn):
        s = _safe_path_str_g(raw_fn)
        if not s or s.startswith("<"):
            return False
        try:
            rf = _REAL_OS_PATH_REALPATH(s)
        except Exception:
            rf = s
        return _is_within_ws(rf)

    _DENIED_INTERNAL_MOD_EXACT_G = frozenset((
        "_assertledger_pytest_plugin",
        "_assertledger_pytest_runner",
        "_testcapi",
        "_testinternalcapi",
        "_testlimitedcapi",
        "_testbuffer",
        "_testclinic",
        "_testclinic_limited",
        "_testconsole",
        "_testimportmultiple",
        "_testmultiphase",
        "_testsinglephase",
        "_testexternalinspection",
        "_testembed",
        "_ctypes_test",
        "_remote_debugging",
        "_interpreters",
        "_interpchannels",
        "_interpqueues",
        "_xxsubinterpreters",
        "_xxinterpchannels",
        "_xxinterpqueues",
        "interpreters",
        "xxlimited",
        "xxlimited_35",
        "xxsubtype",
    ))
    _DENIED_STDLIB_EXT_STEMS_G = frozenset((
        "_testcapi",
        "_testinternalcapi",
        "_testlimitedcapi",
        "_testbuffer",
        "_testclinic",
        "_testclinic_limited",
        "_testconsole",
        "_testimportmultiple",
        "_testmultiphase",
        "_testsinglephase",
        "_testexternalinspection",
        "_testembed",
        "_ctypes_test",
        "_remote_debugging",
        "_interpreters",
        "_interpchannels",
        "_interpqueues",
        "_xxsubinterpreters",
        "_xxinterpchannels",
        "_xxinterpqueues",
        "xxlimited",
        "xxlimited_35",
        "xxsubtype",
    ))

    def _is_denied_internal_mod_g(mod):
        if _REAL_TYPE(mod) is not _REAL_STR or not mod:
            return False
        top = mod.split(".", 1)[0]
        if top in _DENIED_INTERNAL_MOD_EXACT_G:
            return True
        if (
            mod == "concurrent.interpreters"
            or mod.startswith("concurrent.interpreters.")
            or mod == "test.support.interpreters"
            or mod.startswith("test.support.interpreters.")
        ):
            return True
        return False

    # Harden `_imp` builtin creation/re-execution and code-filename mutation in isolated
    # factories (zero closure cells shared with `_guard_hook`, PEP 667 safe) because
    # `_imp.create_builtin(ModuleSpec("_interpreters", None))`, `_imp.exec_builtin(gc)`,
    # and `_imp._fix_co_filename` do NOT fire `import` audit events in CPython 3.13!
    try:
        import _imp as _al_c_imp_g
        import importlib.machinery as _al_im_g
        _REAL_MODULE_SPEC_TYPE_G = getattr(_al_im_g, "ModuleSpec", None)
        _DENIED_BUILTIN_REINIT_G = _DENIED_INTERNAL_MOD_EXACT_G | frozenset((
            "_imp",
            "sys",
            "builtins",
            "gc",
            "posix",
            "nt",
            "_signal",
            "_thread",
            "_io",
            "marshal",
        ))
        _ORIG_CREATE_BUILTIN_G = getattr(_al_c_imp_g, "create_builtin", None)
        if _ORIG_CREATE_BUILTIN_G is not None and _REAL_MODULE_SPEC_TYPE_G is not None:
            def _make_safe_create_builtin(_orig_cb, _spec_t, _rt, _rs, _rd, _dget, _oga, _denied, _audit, _perm):
                def _safe_create_builtin(spec):
                    if _rt(spec) is not _spec_t:
                        _audit("_assertledger_pytest_gt")
                        raise _perm("assertledger: _imp.create_builtin requires genuine ModuleSpec")
                    sd = _oga(spec, "__dict__")
                    name = _dget(sd, "name", None) if _rt(sd) is _rd else None
                    if _rt(name) is not _rs or not name or name in _denied or name.startswith("_test"):
                        _audit("_assertledger_pytest_gt")
                        raise _perm("assertledger: _imp.create_builtin denied for restricted builtin module")
                    return _orig_cb(spec)
                return _safe_create_builtin

            _safe_cb = _make_safe_create_builtin(
                _ORIG_CREATE_BUILTIN_G,
                _REAL_MODULE_SPEC_TYPE_G,
                _REAL_TYPE,
                _REAL_STR,
                _REAL_DICT,
                _REAL_DICT_GET,
                _REAL_OBJ_GETATTR,
                _DENIED_BUILTIN_REINIT_G,
                _al_sys.audit,
                _al_builtins.PermissionError,
            )
            del _make_safe_create_builtin
            _safe_cb.__name__ = "create_builtin"
            _safe_cb.__qualname__ = "create_builtin"
            _safe_cb.__module__ = "_imp"
            _al_c_imp_g.create_builtin = _safe_cb
            for _mg_cb in list(_al_sys.modules.values()):
                _md_cb = getattr(_mg_cb, "__dict__", None) if _mg_cb is not None else None
                if isinstance(_md_cb, dict):
                    for _mk_cb, _mv_cb in list(_md_cb.items()):
                        if _mv_cb is _ORIG_CREATE_BUILTIN_G:
                            try:
                                _md_cb[_mk_cb] = _safe_cb
                            except Exception:
                                pass

        _ORIG_EXEC_BUILTIN_G = getattr(_al_c_imp_g, "exec_builtin", None)
        if _ORIG_EXEC_BUILTIN_G is not None:
            def _make_safe_exec_builtin(_orig_eb, _mod_t, _rt, _rs, _rd, _dget, _oga, _denied, _audit, _perm):
                def _safe_exec_builtin(mod):
                    if _rt(mod) is not _mod_t:
                        _audit("_assertledger_pytest_gt")
                        raise _perm("assertledger: _imp.exec_builtin requires genuine module")
                    md = _oga(mod, "__dict__")
                    name = _dget(md, "__name__", None) if _rt(md) is _rd else None
                    if _rt(name) is not _rs or not name or name in _denied or name.startswith("_test"):
                        _audit("_assertledger_pytest_gt")
                        raise _perm("assertledger: _imp.exec_builtin denied for restricted builtin module")
                    return _orig_eb(mod)
                return _safe_exec_builtin

            _safe_eb = _make_safe_exec_builtin(
                _ORIG_EXEC_BUILTIN_G,
                _REAL_MODULE_TYPE,
                _REAL_TYPE,
                _REAL_STR,
                _REAL_DICT,
                _REAL_DICT_GET,
                _REAL_OBJ_GETATTR,
                _DENIED_BUILTIN_REINIT_G,
                _al_sys.audit,
                _al_builtins.PermissionError,
            )
            del _make_safe_exec_builtin
            _safe_eb.__name__ = "exec_builtin"
            _safe_eb.__qualname__ = "exec_builtin"
            _safe_eb.__module__ = "_imp"
            _al_c_imp_g.exec_builtin = _safe_eb
            for _mg_eb in list(_al_sys.modules.values()):
                _md_eb = getattr(_mg_eb, "__dict__", None) if _mg_eb is not None else None
                if isinstance(_md_eb, dict):
                    for _mk_eb, _mv_eb in list(_md_eb.items()):
                        if _mv_eb is _ORIG_EXEC_BUILTIN_G:
                            try:
                                _md_eb[_mk_eb] = _safe_eb
                            except Exception:
                                pass

        _ORIG_FIX_CO_FN_G = getattr(_al_c_imp_g, "_fix_co_filename", None)
        if _ORIG_FIX_CO_FN_G is not None and _BOOT_COMPILE_BYTECODE_CODE_G is not None:
            def _make_safe_fix_co_filename(_orig_fcf, _allowed_code, _gf, _fcg, _audit, _perm):
                def _safe_fix_co_filename(code, path):
                    caller = _gf(1)
                    if caller is None or _fcg(caller) is not _allowed_code:
                        _audit("_assertledger_pytest_gt")
                        raise _perm("assertledger: _imp._fix_co_filename denied during pytest verification")
                    return _orig_fcf(code, path)
                return _safe_fix_co_filename

            _safe_fcf = _make_safe_fix_co_filename(
                _ORIG_FIX_CO_FN_G,
                _BOOT_COMPILE_BYTECODE_CODE_G,
                _REAL_GETFRAME,
                _FRAME_CODE_GET,
                _al_sys.audit,
                _al_builtins.PermissionError,
            )
            del _make_safe_fix_co_filename
            _safe_fcf.__name__ = "_fix_co_filename"
            _safe_fcf.__qualname__ = "_fix_co_filename"
            _safe_fcf.__module__ = "_imp"
            _al_c_imp_g._fix_co_filename = _safe_fcf

        def _make_denied_imp_helper(_audit, _perm):
            def _denied_imp_helper(*_a, **_k):
                _audit("_assertledger_pytest_gt")
                raise _perm("assertledger: internal _imp test hook denied during pytest verification")
            return _denied_imp_helper

        _denied_imp_fn = _make_denied_imp_helper(_al_sys.audit, _al_builtins.PermissionError)
        del _make_denied_imp_helper
        for _imp_test_attr in (
            "_override_frozen_modules_for_tests",
            "_override_multi_interp_extensions_check",
        ):
            if hasattr(_al_c_imp_g, _imp_test_attr):
                setattr(_al_c_imp_g, _imp_test_attr, _denied_imp_fn)

        # On Python 3.14+, `_bootstrap()`'s `asyncio.runners` pre-import pulls in
        # `concurrent.futures`, which opportunistically imports `_interpreters` solely to
        # advertise `InterpreterPoolExecutor`. Scrub and capability-revoke any denied
        # internal/subinterpreter module pulled in during stdlib pre-import so neither
        # `sys.modules` nor `concurrent.futures` retains live subinterpreter capabilities.
        _cf_mod_g = _al_sys.modules.get("concurrent.futures")
        if _cf_mod_g is not None:
            _cf_d_g = getattr(_cf_mod_g, "__dict__", None)
            if isinstance(_cf_d_g, dict):
                if "_interpreters" in _cf_d_g:
                    _cf_d_g["_interpreters"] = None
                _cf_all = _cf_d_g.get("__all__")
                if isinstance(_cf_all, list) and "InterpreterPoolExecutor" in _cf_all:
                    try:
                        _cf_all.remove("InterpreterPoolExecutor")
                    except Exception:
                        pass
        for _dm_name in list(_DENIED_INTERNAL_MOD_EXACT_G):
            if _dm_name in ("_assertledger_pytest_plugin", "_assertledger_pytest_runner"):
                continue
            _dm_obj = _al_sys.modules.pop(_dm_name, None)
            if _dm_obj is not None:
                _dm_d = getattr(_dm_obj, "__dict__", None)
                if isinstance(_dm_d, dict):
                    for _dk in list(_dm_d.keys()):
                        if not (_REAL_TYPE(_dk) is _REAL_STR and _dk.startswith("__") and _dk.endswith("__")):
                            try:
                                _dm_d[_dk] = _denied_imp_fn
                            except Exception:
                                pass
                for _om_g in list(_al_sys.modules.values()):
                    _om_d = getattr(_om_g, "__dict__", None) if _om_g is not None else None
                    if isinstance(_om_d, dict):
                        for _ok, _ov in list(_om_d.items()):
                            if _ov is _dm_obj:
                                try:
                                    _om_d[_ok] = None
                                except Exception:
                                    pass
    except Exception:
        pass

    # On POSIX (where Linux bootstrap imported `ctypes` solely for `prctl(PR_SET_DUMPABLE, 0)`),
    # revoke unaudited Python 3.13 raw-memory ctypes primitives (`memmove`/`memset`/`cast`/
    # `string_at`/`wstring_at`/`pythonapi` and their raw C addresses) without breaking harmless
    # struct/sizeof uses.
    if _IS_POSIX:
        def _make_denied_ctypes_fn(_audit, _perm):
            def _denied_ctypes_fn(*_a, **_k):
                _audit("_assertledger_pytest_gt")
                raise _perm("assertledger: ctypes raw memory access denied during pytest verification")
            return _denied_ctypes_fn

        _denied_ct_fn = _make_denied_ctypes_fn(_al_sys.audit, _al_builtins.PermissionError)
        del _make_denied_ctypes_fn
        for _ct_mod_name in ("ctypes", "_ctypes"):
            _ct_m = _al_sys.modules.get(_ct_mod_name)
            _ct_d = getattr(_ct_m, "__dict__", None) if _ct_m is not None else None
            if isinstance(_ct_d, dict):
                for _ct_attr in (
                    "memmove",
                    "memset",
                    "cast",
                    "_cast",
                    "string_at",
                    "_string_at",
                    "wstring_at",
                    "_wstring_at",
                    "pythonapi",
                    "_memmove_addr",
                    "_memset_addr",
                    "_cast_addr",
                    "_string_at_addr",
                    "_wstring_at_addr",
                ):
                    if _ct_attr in _ct_d:
                        try:
                            _ct_d[_ct_attr] = _denied_ct_fn
                        except Exception:
                            pass

    def _is_trusted_import_artifact_g(raw_fn, is_dynamic=False):
        s = _safe_path_str_g(raw_fn)
        if not s or s.startswith("<"):
            return False
        try:
            rf = _REAL_OS_PATH_REALPATH(s)
        except Exception:
            return False
        if _is_within_ws(rf):
            return False
        base_low = _REAL_OS_PATH_BASENAME(rf).lower()
        base_stem = base_low.split(".", 1)[0]
        is_native_ext = is_dynamic or base_low.endswith((".so", ".pyd", ".dylib", ".dll")) or ".so." in base_low
        if base_stem in _DENIED_STDLIB_EXT_STEMS_G or (is_native_ext and base_stem.startswith("_test")):
            return False
        if _IS_POSIX and is_native_ext and base_stem == "_ctypes" and "_ctypes" in _al_sys.modules:
            return False
        cn = _clean_norm(rf)
        if _is_blocked_norm(cn):
            return False
        for td_n in _temp_dir_norms:
            if cn == td_n or cn.startswith(td_n + "/"):
                return False
        norm_f = _REAL_OS_PATH_NORMCASE(rf)
        for td in trusted_import_dirs:
            norm_d = _REAL_OS_PATH_NORMCASE(td).rstrip("/\\")
            if norm_f == norm_d or norm_f.startswith(norm_d + _OS_SEP) or norm_f.startswith(norm_d + "/"):
                return True
        return False

    def _valid_sfl_instance_g(ldr, expected_norm_rf):
        if _REAL_SOURCE_FILE_LOADER_TYPE_G is None or _REAL_TYPE(ldr) is not _REAL_SOURCE_FILE_LOADER_TYPE_G:
            return False
        try:
            ld = _REAL_OBJ_GETATTR(ldr, "__dict__")
        except Exception:
            return False
        if _REAL_TYPE(ld) is not _REAL_DICT:
            return False
        for lk in ld:
            if lk not in _ALLOWED_SFL_KEYS_G:
                return False
        lp = _REAL_DICT_GET(ld, "path", None)
        if _REAL_TYPE(lp) is not _REAL_STR or not lp:
            return False
        try:
            lrf = _REAL_OS_PATH_REALPATH(lp)
        except Exception:
            return False
        return _is_within_ws(lrf) and _REAL_OS_PATH_NORMCASE(lrf) == expected_norm_rf

    def _valid_arw_instance_g(arw_self):
        if _ARW_HOOK_TYPE_G is None or _REAL_TYPE(arw_self) is not _ARW_HOOK_TYPE_G:
            return False
        try:
            ad = _REAL_OBJ_GETATTR(arw_self, "__dict__")
        except Exception:
            return False
        if _REAL_TYPE(ad) is not _REAL_DICT:
            return False
        for fk in _FORBIDDEN_ARW_INST_KEYS_G:
            if fk in ad:
                return False
        return True

    def _is_valid_ws_exec_caller_g(parent_f):
        if parent_f is None or _REAL_TYPE(parent_f) is not _REAL_FRAME_TYPE:
            return False
        pc = _FRAME_CODE_GET(parent_f)
        if _BOOT_LOAD_UNLOCKED_CODE_G is not None and pc is _BOOT_LOAD_UNLOCKED_CODE_G:
            gp = _FRAME_BACK_GET(parent_f)
            return gp is not None and _BOOT_FIND_AND_LOAD_UNLOCKED_CODE_G is not None and _FRAME_CODE_GET(gp) is _BOOT_FIND_AND_LOAD_UNLOCKED_CODE_G
        if _BOOT_EXEC_CODE_G is not None and pc is _BOOT_EXEC_CODE_G:
            gp = _FRAME_BACK_GET(parent_f)
            return gp is not None and _BOOT_RELOAD_CODE_G is not None and _FRAME_CODE_GET(gp) is _BOOT_RELOAD_CODE_G
        if pc in _PYTEST_IMPORT_CALLER_CODES_G:
            return True
        if mock_loader_caller_codes and pc in mock_loader_caller_codes:
            return True
        return False

    def _authentic_ws_compile_frame_g(cf, raw_fn):
        if cf is None or _REAL_TYPE(cf) is not _REAL_FRAME_TYPE:
            return None
        cc = _FRAME_CODE_GET(cf)
        if _ARW_REWRITE_TEST_CODE_G is not None and cc is _ARW_REWRITE_TEST_CODE_G:
            f1 = _FRAME_BACK_GET(cf)
            if f1 is None or _FRAME_CODE_GET(f1) is not _ARW_EXEC_MODULE_CODE_G:
                return None
            f1l = _FRAME_LOCALS_GET(f1)
            if _REAL_TYPE(f1l) is not _FRAME_LOCALS_TYPE:
                return None
            if not _valid_arw_instance_g(_FRAME_LOCALS_GET_KEY(f1l, "self", None)):
                return None
            if not _is_valid_ws_exec_caller_g(_FRAME_BACK_GET(f1)):
                return None
            cfl = _FRAME_LOCALS_GET(cf)
            if _REAL_TYPE(cfl) is not _FRAME_LOCALS_TYPE:
                return None
            fn_str = _safe_path_str_g(_FRAME_LOCALS_GET_KEY(cfl, "fn", None))
            if not fn_str or fn_str.startswith("<"):
                return None
            try:
                rf = _REAL_OS_PATH_REALPATH(fn_str)
            except Exception:
                return None
            if not _is_within_ws(rf):
                return None
            return (_REAL_ID(f1), _REAL_OS_PATH_NORMCASE(rf))
        if _BOOT_CWFR_CODE_G is not None and cc is _BOOT_CWFR_CODE_G:
            cfl = _FRAME_LOCALS_GET(cf)
            if _REAL_TYPE(cfl) is not _FRAME_LOCALS_TYPE:
                return None
            if _FRAME_LOCALS_GET_KEY(cfl, "f", None) is not _REAL_COMPILE_G:
                return None
            f1 = _FRAME_BACK_GET(cf)
            if f1 is None or _FRAME_CODE_GET(f1) is not _BOOT_SRC_TO_CODE_G:
                return None
            f2 = _FRAME_BACK_GET(f1)
            if f2 is None or _FRAME_CODE_GET(f2) is not _BOOT_SRC_GET_CODE_G:
                return None
            f3 = _FRAME_BACK_GET(f2)
            if f3 is None or _FRAME_CODE_GET(f3) is not _BOOT_SRC_EXEC_MODULE_CODE_G:
                return None
            f1l = _FRAME_LOCALS_GET(f1)
            f2l = _FRAME_LOCALS_GET(f2)
            f3l = _FRAME_LOCALS_GET(f3)
            if (
                _REAL_TYPE(f1l) is not _FRAME_LOCALS_TYPE
                or _REAL_TYPE(f2l) is not _FRAME_LOCALS_TYPE
                or _REAL_TYPE(f3l) is not _FRAME_LOCALS_TYPE
            ):
                return None
            ldr = _FRAME_LOCALS_GET_KEY(f3l, "self", None)
            if _FRAME_LOCALS_GET_KEY(f1l, "self", None) is not ldr or _FRAME_LOCALS_GET_KEY(f2l, "self", None) is not ldr:
                return None
            fn_str = _safe_path_str_g(raw_fn)
            if not fn_str or fn_str.startswith("<"):
                return None
            try:
                rf = _REAL_OS_PATH_REALPATH(fn_str)
            except Exception:
                return None
            if not _is_within_ws(rf):
                return None
            norm_rf = _REAL_OS_PATH_NORMCASE(rf)
            if not _valid_sfl_instance_g(ldr, norm_rf):
                return None
            if not _is_valid_ws_exec_caller_g(_FRAME_BACK_GET(f3)):
                return None
            return (_REAL_ID(f3), norm_rf)
        return None

    def _is_authentic_ws_exec_stack_g(cf, co):
        if cf is None or _REAL_TYPE(cf) is not _REAL_FRAME_TYPE:
            return False
        co_fn = _CODE_FILENAME_GET(co)
        if _REAL_TYPE(co_fn) is not _REAL_STR or not co_fn or co_fn.startswith("<"):
            return False
        try:
            co_rf = _REAL_OS_PATH_REALPATH(co_fn)
        except Exception:
            return False
        if not _is_within_ws(co_rf):
            return False
        norm_co_rf = _REAL_OS_PATH_NORMCASE(co_rf)
        cc = _FRAME_CODE_GET(cf)
        if _ARW_EXEC_MODULE_CODE_G is not None and cc is _ARW_EXEC_MODULE_CODE_G:
            cfl = _FRAME_LOCALS_GET(cf)
            if _REAL_TYPE(cfl) is not _FRAME_LOCALS_TYPE:
                return False
            if not _valid_arw_instance_g(_FRAME_LOCALS_GET_KEY(cfl, "self", None)):
                return False
            if _FRAME_LOCALS_GET_KEY(cfl, "co", None) is not co:
                return False
            if _REAL_TYPE(_FRAME_LOCALS_GET_KEY(cfl, "module", None)) is not _REAL_MODULE_TYPE:
                return False
            if not _is_valid_ws_exec_caller_g(_FRAME_BACK_GET(cf)):
                return False
            return _compiled_ws_exec_frames_g.pop(_REAL_ID(cf), None) == norm_co_rf
        if _BOOT_CWFR_CODE_G is not None and cc is _BOOT_CWFR_CODE_G:
            cfl = _FRAME_LOCALS_GET(cf)
            if _REAL_TYPE(cfl) is not _FRAME_LOCALS_TYPE:
                return False
            if _FRAME_LOCALS_GET_KEY(cfl, "f", None) is not _REAL_EXEC_G:
                return False
            c_args = _FRAME_LOCALS_GET_KEY(cfl, "args", None)
            if _REAL_TYPE(c_args) is not _REAL_TUPLE or _REAL_LEN(c_args) < 1 or c_args[0] is not co:
                return False
            f1 = _FRAME_BACK_GET(cf)
            if f1 is None or _FRAME_CODE_GET(f1) is not _BOOT_SRC_EXEC_MODULE_CODE_G:
                return False
            f1l = _FRAME_LOCALS_GET(f1)
            if _REAL_TYPE(f1l) is not _FRAME_LOCALS_TYPE:
                return False
            if not _valid_sfl_instance_g(_FRAME_LOCALS_GET_KEY(f1l, "self", None), norm_co_rf):
                return False
            if _FRAME_LOCALS_GET_KEY(f1l, "code", None) is not co:
                return False
            if _REAL_TYPE(_FRAME_LOCALS_GET_KEY(f1l, "module", None)) is not _REAL_MODULE_TYPE:
                return False
            if not _is_valid_ws_exec_caller_g(_FRAME_BACK_GET(f1)):
                return False
            return _compiled_ws_exec_frames_g.pop(_REAL_ID(f1), None) == norm_co_rf
        return False

    _GUARDED_EVENTS = (
        _UNCONDITIONAL_DENY_EVENTS
        | _POSIX_CTYPES_EVENTS
        | _FS_MUTATION_EVENTS
        | frozenset((
            "open",
            "os.listdir",
            "os.scandir",
            "compile",
            "exec",
            "code.__new__",
            "marshal.loads",
            "marshal.load",
            "sys._getframe",
            "sys.settrace",
            "os.kill",
            "os.killpg",
            "import",
        ))
    )

    import gc as _al_gc_g
    _REAL_GC_ISENABLED_G = _al_gc_g.isenabled
    _REAL_GC_DISABLE_G = _al_gc_g.disable
    _REAL_GC_ENABLE_G = _al_gc_g.enable

    # Split policy evaluation from exception raising across TWO sequential C audit hooks so
    # `_guard_hook`'s frame NEVER appears on ANY candidate-catchable traceback (defeats CPython
    # 3.13+ PEP 667 write-through `f_locals` cell mutation AND `f_locals` capability reads):
    #   1. `_guard_hook` evaluates all rules and NEVER raises; on deny it stores a zero-closure
    #      `_DenyGateError` instance in per-thread C `_thread._local` (`_TLS_G.v`), or deletes
    #      `_TLS_G.v` if any integrity check on `_DenyGateError` fails.
    #   2. `functools.partial("{0.v}".format, _TLS_G)` runs in pure C immediately after
    #      `_guard_hook` has already returned and destroyed its frame, raising `PermissionError`
    #      from a zero-closure, zero-policy `__format__` (or pure-C `AttributeError` on tamper).
    _TLS_G = _al_threading.local()
    _TLS_SETATTR_G = _al_threading.local.__setattr__
    _TLS_DELATTR_G = _al_threading.local.__delattr__
    _TLS_SETATTR_G(_TLS_G, "v", 0)
    _REAL_PERMISSION_ERROR_G = _al_builtins.PermissionError
    _REAL_OBJ_NEW_G = _al_builtins.object.__new__
    _REAL_FUNC_CODE_GET_G = _al_types.FunctionType.__code__.__get__
    _REAL_FUNC_CLOS_GET_G = _al_types.FunctionType.__closure__.__get__
    _REAL_FUNC_GLOB_GET_G = _al_types.FunctionType.__globals__.__get__
    _REAL_FUNC_DEFAULTS_GET_G = _al_types.FunctionType.__defaults__.__get__
    _REAL_FUNC_KWDEFAULTS_GET_G = _al_types.FunctionType.__kwdefaults__.__get__
    _REAL_AUDIT_G = _al_sys.audit
    _DENY_GLOBALS_G = {"_P": _REAL_PERMISSION_ERROR_G}

    def _deny_fmt_proto(self, _spec):
        raise _P(self._m)

    _DENY_FMT_FN_G = _al_types.FunctionType(
        _deny_fmt_proto.__code__,
        _DENY_GLOBALS_G,
        "__format__",
    )
    _DENY_FMT_CODE_G = _DENY_FMT_FN_G.__code__
    del _deny_fmt_proto

    class _DenyGateError:
        __slots__ = ("_m",)
        __format__ = _DENY_FMT_FN_G

    _DENY_GATE_MRO_G = _REAL_TYPE_GETATTR(_DenyGateError, "__mro__")
    _DENY_GATE_SLOT_G = _REAL_TYPE_GETATTR(_DenyGateError, "_m")
    _ARMED_BOX_G = [False]

    def _deny_gate_intact_g():
        if _REAL_TYPE_GETATTR(_DenyGateError, "__mro__") != _DENY_GATE_MRO_G:
            return False
        if _REAL_TYPE_GETATTR(_DenyGateError, "__format__") is not _DENY_FMT_FN_G:
            return False
        if _REAL_TYPE_GETATTR(_DenyGateError, "_m") is not _DENY_GATE_SLOT_G:
            return False
        if (
            _REAL_FUNC_CODE_GET_G(_DENY_FMT_FN_G) is not _DENY_FMT_CODE_G
            or _REAL_FUNC_CLOS_GET_G(_DENY_FMT_FN_G) is not None
            or _REAL_FUNC_GLOB_GET_G(_DENY_FMT_FN_G) is not _DENY_GLOBALS_G
            or _REAL_FUNC_DEFAULTS_GET_G(_DENY_FMT_FN_G) is not None
            or _REAL_FUNC_KWDEFAULTS_GET_G(_DENY_FMT_FN_G) is not None
        ):
            return False
        if _REAL_DICT_GET(_DENY_GLOBALS_G, "_P", None) is not _REAL_PERMISSION_ERROR_G:
            return False
        return True

    def _trip_deny_g(msg):
        if _deny_gate_intact_g():
            try:
                d_obj = _REAL_OBJ_NEW_G(_DenyGateError)
                _DENY_GATE_SLOT_G.__set__(d_obj, msg)
                _TLS_SETATTR_G(_TLS_G, "v", d_obj)
                return
            except BaseException:
                pass
        try:
            _REAL_AUDIT_G("_assertledger_pytest_gt")
        except BaseException:
            pass
        try:
            _TLS_DELATTR_G(_TLS_G, "v")
        except BaseException:
            pass

    def _eval_guard_policy_g(event, args, tid):
        if event == "sys.addaudithook" and not _ARMED_BOX_G[0]:
            return None
        if event in _UNCONDITIONAL_DENY_EVENTS or event.startswith(_DENIED_EVENT_PREFIXES_G):
            return f"assertledger: {event} denied during pytest verification"
        if event == "sys.settrace":
            _getframe_tids.add(tid)
            try:
                caller = _REAL_GETFRAME(2)
            finally:
                _getframe_tids.discard(tid)
            _st_code = settrace_allowed_code_box[0] if settrace_allowed_code_box else None
            if _st_code is None or caller is None or _FRAME_CODE_GET(caller) is not _st_code:
                return "assertledger: sys.settrace denied during pytest verification"
            return None
        if _IS_POSIX and event in _POSIX_CTYPES_EVENTS:
            return "assertledger: ctypes native memory access denied"
        if event == "open":
            if args:
                target = args[0]
                if _is_int_like(target):
                    fd_num = _REAL_INT_NEW(target)
                    if fd_num >= 900 or (direct_fd is not None and fd_num == direct_fd):
                        return "assertledger: direct access to protected descriptor denied"
                    return None
                if _IS_POSIX and _REAL_LEN(args) >= 2 and args[1] is None:
                    _getframe_tids.add(tid)
                    try:
                        caller = _REAL_GETFRAME(2)
                    finally:
                        _getframe_tids.discard(tid)
                    if caller is None or _FRAME_CODE_GET(caller) is not _SAFE_OS_OPEN_CODE:
                        return "assertledger: direct raw os.open bypass denied"
                    fl = _FRAME_LOCALS_GET(caller)
                    if _REAL_TYPE(fl) is not _FRAME_LOCALS_TYPE:
                        return "assertledger: os.open frame inspection failed"
                    if _FRAME_LOCALS_GET_KEY(fl, "_orig_open", None) is not _ORIG_POSIX_OPEN:
                        return "assertledger: os.open wrapper tampered"
                    p_arg = _FRAME_LOCALS_GET_KEY(fl, "path", None)
                    f_arg = _FRAME_LOCALS_GET_KEY(fl, "flags", None)
                    m_arg = _FRAME_LOCALS_GET_KEY(fl, "mode", None)
                    d_arg = _FRAME_LOCALS_GET_KEY(fl, "dir_fd", _MISSING_G)
                    if (
                        _REAL_TYPE(p_arg) not in (_REAL_STR, _REAL_BYTES)
                        or p_arg != target
                        or _REAL_TYPE(f_arg) is not _REAL_INT
                        or _REAL_TYPE(m_arg) is not _REAL_INT
                        or (d_arg is not None and _REAL_TYPE(d_arg) is not _REAL_INT)
                    ):
                        return "assertledger: os.open argument validation failed"
                    if _is_blocked_maybe_dirfd(p_arg, d_arg):
                        return "assertledger: access to protected path via dir_fd denied"
                    return None
                if _is_blocked_path(target):
                    return "assertledger: access to protected path denied"
            return None
        if event in ("os.listdir", "os.scandir"):
            if args:
                ls_target = "." if args[0] is None else args[0]
                if _is_int_like(ls_target):
                    fd_num = _REAL_INT_NEW(ls_target)
                    if fd_num >= 900 or (direct_fd is not None and fd_num == direct_fd):
                        return "assertledger: directory listing on protected descriptor denied"
                    if _IS_POSIX and fd_num >= 0:
                        base_dir = _resolve_dirfd(fd_num)
                        if base_dir is None or _is_blocked_norm(_clean_norm(base_dir)):
                            return "assertledger: directory listing on protected descriptor denied"
                elif _is_blocked_path(ls_target):
                    return "assertledger: directory listing on protected path denied"
            return None
        if event in _FS_MUTATION_EVENTS:
            nargs = _REAL_LEN(args)
            if event in ("os.remove", "os.unlink", "os.rmdir"):
                if nargs >= 1 and _is_blocked_maybe_dirfd(args[0], args[1] if nargs > 1 else None):
                    return "assertledger: mutation of protected path denied"
            elif event in ("os.mkdir", "os.chmod"):
                if nargs >= 1:
                    if _is_int_like(args[0]):
                        fd_num = _REAL_INT_NEW(args[0])
                        if fd_num >= 900 or (direct_fd is not None and fd_num == direct_fd):
                            return "assertledger: mutation of protected descriptor denied"
                    elif _is_blocked_maybe_dirfd(args[0], args[2] if nargs > 2 else None):
                        return "assertledger: mutation of protected path denied"
            elif event == "os.symlink":
                if (nargs >= 1 and _is_blocked_path(args[0])) or (
                    nargs >= 2 and _is_blocked_maybe_dirfd(args[1], args[2] if nargs > 2 else None)
                ):
                    return "assertledger: mutation of protected path denied"
            elif event in ("os.rename", "os.link"):
                if (nargs >= 1 and _is_blocked_maybe_dirfd(args[0], args[2] if nargs > 2 else None)) or (
                    nargs >= 2 and _is_blocked_maybe_dirfd(args[1], args[3] if nargs > 3 else None)
                ):
                    return "assertledger: mutation of protected path denied"
            elif event == "os.truncate":
                if nargs >= 1:
                    if _is_int_like(args[0]):
                        fd_num = _REAL_INT_NEW(args[0])
                        if fd_num >= 900 or (direct_fd is not None and fd_num == direct_fd):
                            return "assertledger: truncation of protected descriptor denied"
                    elif _is_blocked_path(args[0]):
                        return "assertledger: mutation of protected path denied"
            return None
        if event == "compile":
            _getframe_tids.add(tid)
            try:
                caller = _REAL_GETFRAME(2)
            finally:
                _getframe_tids.discard(tid)
            ccode = _FRAME_CODE_GET(caller) if caller is not None else None
            cfile = _CODE_FILENAME_GET(ccode) if ccode is not None else ""
            if _is_zipimport_file_g(cfile) and not _is_trusted_zipimport_frame_g(caller):
                return "assertledger: zipimport compile from untrusted archive denied"
            if _is_untrusted_file(cfile):
                return "assertledger: dynamic compile/eval/exec denied from workspace code"
            if _BOOT_CWFR_CODE_G is not None and ccode is _BOOT_CWFR_CODE_G:
                outer_cw = _FRAME_BACK_GET(caller)
                while outer_cw is not None and _FRAME_CODE_GET(outer_cw) is _BOOT_CWFR_CODE_G:
                    outer_cw = _FRAME_BACK_GET(outer_cw)
                outer_fn_cw = _CODE_FILENAME_GET(_FRAME_CODE_GET(outer_cw)) if outer_cw is not None else ""
                if outer_cw is None or _is_untrusted_file(outer_fn_cw):
                    return "assertledger: dynamic compile via importlib._bootstrap denied"
            target_fn = args[1] if _REAL_LEN(args) > 1 else None
            auth_c = _authentic_ws_compile_frame_g(caller, target_fn)
            if auth_c is not None:
                if _REAL_LEN(_compiled_ws_exec_frames_g) >= 1024:
                    try:
                        _compiled_ws_exec_frames_g.pop(next(iter(_compiled_ws_exec_frames_g)), None)
                    except Exception:
                        _compiled_ws_exec_frames_g.clear()
                _compiled_ws_exec_frames_g[auth_c[0]] = auth_c[1]
                return None
            if _is_workspace_filename_arg(target_fn):
                allowed = False
                if ccode in _ast_parse_codes and caller is not None:
                    outer_f = _FRAME_BACK_GET(caller)
                    outer_c = _FRAME_CODE_GET(outer_f) if outer_f is not None else None
                    outer_fn = _CODE_FILENAME_GET(outer_c) if outer_c is not None else ""
                    allowed = (
                        outer_c is not None
                        and outer_c is not _BOOT_CWFR_CODE_G
                        and not _is_untrusted_file(outer_fn)
                    )
                if not allowed:
                    return "assertledger: dynamic compile targeting workspace filename denied"
            return None
        if event == "exec":
            _getframe_tids.add(tid)
            try:
                caller = _REAL_GETFRAME(2)
            finally:
                _getframe_tids.discard(tid)
            ccode = _FRAME_CODE_GET(caller) if caller is not None else None
            cfile = _CODE_FILENAME_GET(ccode) if ccode is not None else ""
            if _is_zipimport_file_g(cfile) and not _is_trusted_zipimport_frame_g(caller):
                return "assertledger: zipimport exec from untrusted archive denied"
            if _is_untrusted_file(cfile):
                return "assertledger: dynamic exec denied from workspace code"
            if _BOOT_CWFR_CODE_G is not None and ccode is _BOOT_CWFR_CODE_G:
                outer_cw = _FRAME_BACK_GET(caller)
                while outer_cw is not None and _FRAME_CODE_GET(outer_cw) is _BOOT_CWFR_CODE_G:
                    outer_cw = _FRAME_BACK_GET(outer_cw)
                outer_fn_cw = _CODE_FILENAME_GET(_FRAME_CODE_GET(outer_cw)) if outer_cw is not None else ""
                if outer_cw is None or _is_untrusted_file(outer_fn_cw):
                    return "assertledger: dynamic exec via importlib._bootstrap denied"
            co = args[0] if args else None
            if _REAL_TYPE(co) is _REAL_CODE_TYPE and _is_workspace_filename_arg(_CODE_FILENAME_GET(co)):
                if not _is_authentic_ws_exec_stack_g(caller, co):
                    return "assertledger: dynamic exec targeting workspace filename denied"
            return None
        if event in ("marshal.loads", "marshal.load"):
            _getframe_tids.add(tid)
            try:
                caller = _REAL_GETFRAME(2)
            finally:
                _getframe_tids.discard(tid)
            ccode = _FRAME_CODE_GET(caller) if caller is not None else None
            if _BOOT_COMPILE_BYTECODE_CODE_G is not None and ccode is _BOOT_COMPILE_BYTECODE_CODE_G:
                cfl = _FRAME_LOCALS_GET(caller)
                if _REAL_TYPE(cfl) is _FRAME_LOCALS_TYPE:
                    sp = _FRAME_LOCALS_GET_KEY(cfl, "source_path", None)
                    bp = _FRAME_LOCALS_GET_KEY(cfl, "bytecode_path", None)
                    if _is_workspace_filename_arg(sp) or _is_workspace_filename_arg(bp):
                        return "assertledger: workspace bytecode unmarshaling denied"
                    if (sp is not None and not _is_trusted_import_artifact_g(sp)) or not _is_trusted_import_artifact_g(bp):
                        return "assertledger: untrusted bytecode unmarshaling denied"
            elif _ARW_READ_PYC_CODE_G is not None and ccode is _ARW_READ_PYC_CODE_G:
                cfl = _FRAME_LOCALS_GET(caller)
                if _REAL_TYPE(cfl) is _FRAME_LOCALS_TYPE:
                    sp = _FRAME_LOCALS_GET_KEY(cfl, "source", None)
                    bp = _FRAME_LOCALS_GET_KEY(cfl, "pyc", None)
                    if _is_workspace_filename_arg(sp) or _is_workspace_filename_arg(bp):
                        return "assertledger: workspace pyc unmarshaling denied"
                    if (sp is not None and not _is_trusted_import_artifact_g(sp)) or not _is_trusted_import_artifact_g(bp):
                        return "assertledger: untrusted pyc unmarshaling denied"
            elif caller is not None and _is_zipimport_file_g(_CODE_FILENAME_GET(ccode)):
                if not _is_trusted_zipimport_frame_g(caller):
                    return "assertledger: zipimport bytecode unmarshaling from untrusted archive denied"
            return None
        if event == "code.__new__":
            _getframe_tids.add(tid)
            try:
                caller = _REAL_GETFRAME(2)
            finally:
                _getframe_tids.discard(tid)
            ccode = _FRAME_CODE_GET(caller) if caller is not None else None
            cfile = _CODE_FILENAME_GET(ccode) if ccode is not None else ""
            if _is_untrusted_file(cfile):
                return "assertledger: dynamic code object construction denied from workspace code"
            if _BOOT_CWFR_CODE_G is not None and ccode is _BOOT_CWFR_CODE_G:
                outer_cw = _FRAME_BACK_GET(caller)
                while outer_cw is not None and _FRAME_CODE_GET(outer_cw) is _BOOT_CWFR_CODE_G:
                    outer_cw = _FRAME_BACK_GET(outer_cw)
                outer_fn_cw = _CODE_FILENAME_GET(_FRAME_CODE_GET(outer_cw)) if outer_cw is not None else ""
                if outer_cw is None or _is_untrusted_file(outer_fn_cw):
                    return "assertledger: dynamic code object construction via importlib._bootstrap denied"
            return None
        if event == "sys._getframe":
            _getframe_tids.add(tid)
            try:
                caller = _REAL_GETFRAME(2)
            finally:
                _getframe_tids.discard(tid)
            cfile = _CODE_FILENAME_GET(_FRAME_CODE_GET(caller)) if caller is not None else ""
            if _is_plugin_file(cfile):
                return None
            target_frame = args[0] if args else None
            if target_frame is not None:
                tf_file = _CODE_FILENAME_GET(_FRAME_CODE_GET(target_frame))
                if _is_plugin_file(tf_file) or _is_runner_file(tf_file):
                    return "assertledger: plugin frame inspection denied"
            if _is_untrusted_file(cfile):
                return "assertledger: sys._getframe denied from workspace code"
            cfile_norm = cfile.replace("\\", "/")
            if cfile_norm.endswith("/inspect.py") or cfile_norm == "inspect.py":
                outer = _FRAME_BACK_GET(caller)
                if outer is not None and _is_untrusted_file(_CODE_FILENAME_GET(_FRAME_CODE_GET(outer))):
                    return "assertledger: inspect frame introspection denied from workspace code"
            return None
        if event in ("os.kill", "os.killpg"):
            if args and _is_int_like(args[0]):
                pid = _REAL_INT_NEW(args[0])
                if pid <= 0 or pid == 1 or pid == _SELF_PID or (parent_pid > 0 and pid == parent_pid):
                    return "assertledger: signaling verifier or coordinator denied"
            return None
        if event == "import":
            if args and _REAL_TYPE(args[0]) is _REAL_STR:
                mod = args[0]
                if _is_denied_internal_mod_g(mod):
                    return "assertledger: restricted internal CPython/plugin module import denied"
            if _REAL_LEN(args) >= 2 and args[1] is not None:
                if (
                    args
                    and _REAL_TYPE(args[0]) is _REAL_STR
                    and args[0].split(".", 1)[0].startswith("_test")
                ) or not _is_trusted_import_artifact_g(args[1], is_dynamic=True):
                    return "assertledger: native extension import outside trusted environment denied"
        return None

    def _guard_hook(event, args):
        try:
            _TLS_SETATTR_G(_TLS_G, "v", 0)
            if event == "_assertledger_pytest_gt":
                return
            if event not in _GUARDED_EVENTS and not event.startswith(_DENIED_EVENT_PREFIXES_G):
                return
            tid = _REAL_GET_IDENT()
            if event == "sys._getframe" and tid in _getframe_tids:
                return
            prev_mask = None
            was_gc = False
            if _SIGMASK_FN is not None:
                try:
                    prev_mask = _SIGMASK_FN(_SIG_BLOCK, _BLOCKABLE_SIGS)
                except BaseException:
                    prev_mask = None
            try:
                was_gc = _REAL_GC_ISENABLED_G()
                if was_gc:
                    _REAL_GC_DISABLE_G()
            except BaseException:
                was_gc = False
            try:
                deny_msg = _eval_guard_policy_g(event, args, tid)
                if deny_msg is not None:
                    _trip_deny_g(deny_msg)
            except BaseException:
                try:
                    _TLS_DELATTR_G(_TLS_G, "v")
                except BaseException:
                    pass
            finally:
                if was_gc:
                    try:
                        _REAL_GC_ENABLE_G()
                    except BaseException:
                        pass
                if prev_mask is not None:
                    try:
                        _SIGMASK_FN(_SIG_SETMASK, prev_mask)
                    except BaseException:
                        pass
        except BaseException:
            try:
                _TLS_DELATTR_G(_TLS_G, "v")
            except BaseException:
                pass

    _al_sys.addaudithook(_guard_hook)
    _al_sys.addaudithook(_al_functools_g.partial("{0.v}".format, _TLS_G))
    _ARMED_BOX_G[0] = True


def _bootstrap():
    import sys as _al_sys

    # Strip relative/CWD entries from sys.path BEFORE importing any stdlib/crypto module or
    # reading any IPC secret so workspace shadow files (e.g. root `_hashlib.py`, `_json.py`,
    # `hmac.py`, `fcntl.py`) can NEVER resolve during bootstrap.
    _al_sys.path[:] = [p for p in _al_sys.path if isinstance(p, str) and p not in ("", ".")]
    import os as _al_os

    workspace_root = _al_os.path.realpath(_al_os.getcwd())
    plugin_file = _al_os.path.realpath(__file__) if "__file__" in globals() else ""
    runner_file = (
        _al_os.path.realpath(_al_os.path.join(_al_os.path.dirname(plugin_file), "_assertledger_pytest_runner.py"))
        if plugin_file
        else ""
    )
    _ws_norm = _al_os.path.normcase(workspace_root).rstrip("/\\")
    def _strip_win_verbatim(p):
        if p.startswith("\\\\?\\") or p.startswith("//?/"):
            return p[4:]
        return p

    _src_repo_raw = _al_os.environ.pop("ASSERTLEDGER_PYTEST_SOURCE_REPO_ROOT", "")
    _src_repo_real = ""
    _src_repo_norm = ""
    if isinstance(_src_repo_raw, str) and _src_repo_raw:
        try:
            _sr_r = _strip_win_verbatim(_al_os.path.realpath(_strip_win_verbatim(_src_repo_raw))).rstrip("/\\")
            _sr_n = _al_os.path.normcase(_sr_r).rstrip("/\\")
            if _sr_n and _sr_n != _ws_norm:
                _src_repo_real = _sr_r
                _src_repo_norm = _sr_n
        except Exception:
            _src_repo_real = ""
            _src_repo_norm = ""

    _active_env_prefixes = []
    for _ep in (
        getattr(_al_sys, "prefix", ""),
        getattr(_al_sys, "exec_prefix", ""),
        getattr(_al_sys, "base_prefix", ""),
        getattr(_al_sys, "base_exec_prefix", ""),
    ):
        if isinstance(_ep, str) and _ep:
            try:
                _ep_real = _al_os.path.realpath(_ep)
                _ep_norm = _al_os.path.normcase(_ep_real).rstrip("/\\")
            except Exception:
                continue
            if _ep_norm and _ep_norm != _ws_norm and _ep_norm not in _active_env_prefixes:
                _active_env_prefixes.append(_ep_norm)
    _active_env_prefixes = tuple(_active_env_prefixes)

    def _is_in_active_env(norm_path):
        for _ep_n in _active_env_prefixes:
            if norm_path == _ep_n or norm_path.startswith(_ep_n + _al_os.sep) or norm_path.startswith(_ep_n + "/"):
                return True
        return False

    def _is_env_or_site_pkg(norm_path):
        low = norm_path.replace("\\", "/")
        return (
            "/site-packages/" in low
            or "/dist-packages/" in low
            or "/.venv/" in low
            or "/venv/" in low
            or low.endswith("/site-packages")
            or low.endswith("/dist-packages")
            or low.endswith("/.venv")
            or low.endswith("/venv")
        )

    def _is_ws_path_entry(p):
        if not isinstance(p, str) or not p:
            return True
        try:
            rp = _al_os.path.normcase(_al_os.path.realpath(p)).rstrip("/\\")
        except Exception:
            return True
        if _ws_norm and (rp == _ws_norm or rp.startswith(_ws_norm + _al_os.sep) or rp.startswith(_ws_norm + "/")):
            if not _is_in_active_env(rp):
                return True
        return False

    def _rebase_src_repo_path(p):
        if not _src_repo_norm or not isinstance(p, str) or not p:
            return None
        try:
            rp_real = _strip_win_verbatim(_al_os.path.realpath(_strip_win_verbatim(p))).rstrip("/\\")
            rp_norm = _al_os.path.normcase(rp_real).rstrip("/\\")
        except Exception:
            return None
        if _is_env_or_site_pkg(rp_norm):
            return None
        if rp_norm == _src_repo_norm:
            return workspace_root
        if rp_norm.startswith(_src_repo_norm + _al_os.sep) or rp_norm.startswith(_src_repo_norm + "/"):
            rel = rp_real[len(_src_repo_real):].lstrip("/\\")
            return _al_os.path.join(workspace_root, rel) if rel else workspace_root
        return None

    _orig_ws_entries = []
    _kept_sys_path = []
    for _sp in _al_sys.path:
        if _is_ws_path_entry(_sp):
            if isinstance(_sp, str) and _sp:
                _orig_ws_entries.append(_sp)
        else:
            _rb_sp = _rebase_src_repo_path(_sp)
            if _rb_sp is not None:
                if _rb_sp not in _orig_ws_entries:
                    _orig_ws_entries.append(_rb_sp)
            else:
                _kept_sys_path.append(_sp)
    _al_sys.path[:] = _kept_sys_path

    # Rebase PEP 660 editable-install `sys.meta_path` finders (e.g. setuptools/editables
    # `MAPPING`/`_mapping`/`_redirections`) pointing into the live input checkout so tests
    # always load the revision-specific staged workspace instead of the live checkout.
    if _src_repo_norm:
        for _finder in list(_al_sys.meta_path):
            _fmod_name = getattr(_finder, "__module__", "") or ""
            _fmod = _al_sys.modules.get(_fmod_name) if isinstance(_fmod_name, str) else None
            for _owner in (_finder, _fmod):
                if _owner is None:
                    continue
                for _map_attr in ("MAPPING", "_mapping", "_redirections"):
                    _mp = getattr(_owner, _map_attr, None)
                    if isinstance(_mp, dict):
                        for _mk, _mv in list(_mp.items()):
                            if isinstance(_mv, str):
                                _rb = _rebase_src_repo_path(_mv)
                                if _rb is not None:
                                    _mp[_mk] = _rb
                            elif isinstance(_mv, (tuple, list)):
                                _new_seq = []
                                _changed = False
                                for _it in _mv:
                                    _rb = _rebase_src_repo_path(_it) if isinstance(_it, str) else None
                                    if _rb is not None:
                                        _new_seq.append(_rb)
                                        _changed = True
                                    else:
                                        _new_seq.append(_it)
                                if _changed:
                                    _mp[_mk] = type(_mv)(_new_seq)
        for _mname_ev, _mobj_ev in list(_al_sys.modules.items()):
            if _mobj_ev is None or not isinstance(_mname_ev, str):
                continue
            _mf_ev = getattr(_mobj_ev, "__file__", None)
            if isinstance(_mf_ev, str) and _mf_ev and _rebase_src_repo_path(_mf_ev) is not None:
                _al_sys.modules.pop(_mname_ev, None)

    def _assert_not_ws_mod(mod_obj, mod_name):
        mf = getattr(mod_obj, "__file__", None)
        if isinstance(mf, str) and mf and _is_ws_path_entry(mf):
            raise RuntimeError(f"assertledger-pytest: shadowed stdlib/runtime module {mod_name!r} from workspace")

    _assert_not_ws_mod(_al_os, "os")
    for _preloaded_forbidden in (
        "_testcapi",
        "_testinternalcapi",
        "_testlimitedcapi",
        "_testbuffer",
        "_testclinic",
        "_testclinic_limited",
        "_testconsole",
        "_testimportmultiple",
        "_testmultiphase",
        "_testsinglephase",
        "_testexternalinspection",
        "_testembed",
        "_ctypes_test",
        "_remote_debugging",
        "_interpreters",
        "_interpchannels",
        "_interpqueues",
        "_xxsubinterpreters",
        "_xxinterpchannels",
        "_xxinterpqueues",
        "interpreters",
        "concurrent.interpreters",
        "xxlimited",
        "xxlimited_35",
        "xxsubtype",
    ):
        if _al_sys.modules.get(_preloaded_forbidden) is not None:
            raise RuntimeError(
                f"assertledger-pytest: forbidden CPython internal module {_preloaded_forbidden!r} preloaded"
            )
    import _hashlib as _al_c_hashlib
    import _json as _al_c_json
    import ast as _al_pre_ast
    import atexit as _al_pre_atexit
    import builtins as _al_pre_builtins
    import contextlib as _al_pre_contextlib
    import functools as _al_pre_functools
    import gc as _al_pre_gc
    import hashlib as _al_pre_hashlib
    import hmac as _al_pre_hmac
    import importlib as _al_pre_importlib
    import importlib._bootstrap as _al_pre_ib
    import importlib._bootstrap_external as _al_pre_ibe
    import json as _al_pre_json
    import marshal as _al_pre_marshal
    import opcode as _al_pre_opcode
    import operator as _al_pre_operator
    import pathlib as _al_pre_pathlib
    import posixpath as _al_pre_posixpath
    import runpy as _al_pre_runpy
    import signal as _al_pre_signal
    import socket as _al_socket
    import sysconfig as _al_pre_sysconfig
    import tempfile as _al_pre_tempfile
    import threading as _al_pre_threading
    import types as _al_pre_types
    import unittest as _al_unittest

    for _pre_name, _pre_obj in (
        ("_hashlib", _al_c_hashlib),
        ("_json", _al_c_json),
        ("ast", _al_pre_ast),
        ("atexit", _al_pre_atexit),
        ("builtins", _al_pre_builtins),
        ("contextlib", _al_pre_contextlib),
        ("functools", _al_pre_functools),
        ("gc", _al_pre_gc),
        ("hashlib", _al_pre_hashlib),
        ("hmac", _al_pre_hmac),
        ("importlib", _al_pre_importlib),
        ("importlib._bootstrap", _al_pre_ib),
        ("importlib._bootstrap_external", _al_pre_ibe),
        ("json", _al_pre_json),
        ("marshal", _al_pre_marshal),
        ("opcode", _al_pre_opcode),
        ("operator", _al_pre_operator),
        ("pathlib", _al_pre_pathlib),
        ("posixpath", _al_pre_posixpath),
        ("runpy", _al_pre_runpy),
        ("signal", _al_pre_signal),
        ("socket", _al_socket),
        ("sysconfig", _al_pre_sysconfig),
        ("tempfile", _al_pre_tempfile),
        ("threading", _al_pre_threading),
        ("types", _al_pre_types),
        ("unittest", _al_unittest),
    ):
        _assert_not_ws_mod(_pre_obj, _pre_name)
    _al_fcntl = None
    if _al_os.name == "posix":
        try:
            import fcntl as _al_fcntl
            _assert_not_ws_mod(_al_fcntl, "fcntl")
        except RuntimeError:
            raise
        except Exception:
            _al_fcntl = None
    _al_ctypes = None
    if _al_sys.platform.startswith("linux"):
        try:
            import ctypes as _al_ctypes
            _assert_not_ws_mod(_al_ctypes, "ctypes")
        except RuntimeError:
            raise
        except Exception:
            _al_ctypes = None

    trusted_framework_dirs = []

    def _add_framework_dir(path_val):
        if isinstance(path_val, str) and path_val:
            try:
                d = _al_os.path.realpath(path_val)
                if d and d not in trusted_framework_dirs:
                    trusted_framework_dirs.append(d)
            except Exception:
                pass

    def _add_framework_mod(mod_obj):
        mf = getattr(mod_obj, "__file__", None)
        if isinstance(mf, str) and mf:
            _add_framework_dir(_al_os.path.dirname(mf))

    _add_framework_mod(_al_os)
    try:
        _add_framework_dir(_al_pre_sysconfig.get_path("stdlib"))
    except Exception:
        pass
    _add_framework_mod(_al_unittest)
    try:
        import _pytest.outcomes as _po
        _assert_not_ws_mod(_po, "_pytest.outcomes")
        _add_framework_mod(_po)
    except RuntimeError:
        raise
    except Exception:
        pass
    for _fw_mod_name in ("_pytest", "pluggy"):
        try:
            _fw_m = __import__(_fw_mod_name, fromlist=["*"])
            _assert_not_ws_mod(_fw_m, _fw_mod_name)
            _add_framework_mod(_fw_m)
        except RuntimeError:
            raise
        except Exception:
            pass
    try:
        import pytest as _pm
        _assert_not_ws_mod(_pm, "pytest")
        _add_framework_mod(_pm)
        _hookimpl = getattr(_pm, "hookimpl", None)
        if _hookimpl is not None:
            _hookimpl(hookwrapper=True, tryfirst=True)(pytest_runtest_call)
            _hookimpl(hookwrapper=True, tryfirst=True)(pytest_runtest_makereport)
    except RuntimeError:
        raise
    except Exception:
        pass

    req_nondump = _al_os.environ.pop("ASSERTLEDGER_PYTEST_REQUIRE_NON_DUMPABLE", "") == "1"
    if _al_sys.platform.startswith("linux"):
        nondump_ok = False
        try:
            if _al_ctypes is not None:
                nondump_ok = _al_ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) == 0
        except Exception:
            nondump_ok = False
        if req_nondump and not nondump_ok:
            raise RuntimeError("assertledger-pytest: failed to set PR_SET_DUMPABLE=0 in worker")

    init_fd_raw = _al_os.environ.pop("ASSERTLEDGER_PYTEST_IPC_INIT_FD", "")
    res_fd_raw = _al_os.environ.pop("ASSERTLEDGER_PYTEST_IPC_RES_FD", "")
    ipc_port_raw = _al_os.environ.pop("ASSERTLEDGER_PYTEST_IPC_PORT", "")
    out_dir_raw = _al_os.environ.pop("ASSERTLEDGER_PYTEST_OUT_DIR", "")
    parent_pid_raw = _al_os.environ.pop("ASSERTLEDGER_PYTEST_PARENT_PID", "")
    key_file_raw = _al_os.environ.pop("ASSERTLEDGER_PYTEST_KEY_FILE", "")
    meta_file_raw = _al_os.environ.pop("ASSERTLEDGER_PYTEST_META_FILE", "")
    _al_os.environ.pop("ASSERTLEDGER_PYTEST_NONCE", None)

    parent_pid = int(parent_pid_raw) if parent_pid_raw.isdigit() else -1
    ipc_key = None
    res_fd = None
    ipc_sock = None
    direct_out_fd = None

    if init_fd_raw.isdigit() and res_fd_raw.isdigit():
        init_fd = int(init_fd_raw)
        raw_res_fd = int(res_fd_raw)
        res_fd = raw_res_fd
        if _al_os.name == "posix" and _al_fcntl is not None:
            try:
                dup_cmd = getattr(_al_fcntl, "F_DUPFD_CLOEXEC", getattr(_al_fcntl, "F_DUPFD", None))
                if dup_cmd is not None:
                    high_fd = _al_fcntl.fcntl(raw_res_fd, dup_cmd, 900)
                    _al_os.close(raw_res_fd)
                    res_fd = high_fd
            except Exception:
                res_fd = raw_res_fd
        try:
            _al_os.set_inheritable(res_fd, False)
        except Exception:
            pass
        try:
            chunks = []
            while True:
                c = _al_os.read(init_fd, 256)
                if not c:
                    break
                chunks.append(c)
            key_hex = b"".join(chunks).decode("ascii").strip()
            if len(key_hex) == 64:
                ipc_key = bytes.fromhex(key_hex)
        except Exception:
            ipc_key = None
        finally:
            try:
                _al_os.close(init_fd)
            except OSError:
                pass
    elif ipc_port_raw.isdigit():
        try:
            ipc_sock = _al_socket.create_connection(("127.0.0.1", int(ipc_port_raw)), timeout=5.0)
            buf = bytearray()
            while b"\n" not in buf and len(buf) < 128:
                c = ipc_sock.recv(128)
                if not c:
                    break
                buf.extend(c)
            key_hex = bytes(buf).decode("ascii").strip()
            if len(key_hex) == 64:
                ipc_key = bytes.fromhex(key_hex)
        except Exception:
            ipc_key = None
            if ipc_sock is not None:
                try:
                    ipc_sock.close()
                except OSError:
                    pass
                ipc_sock = None
    elif key_file_raw and meta_file_raw:
        key_hex = ""
        try:
            with open(key_file_raw, "r", encoding="utf-8") as fh:
                key_hex = fh.read().strip()
        finally:
            try:
                _al_os.unlink(key_file_raw)
            except OSError:
                pass
        if len(key_hex) == 64:
            try:
                ipc_key = bytes.fromhex(key_hex)
            except ValueError:
                ipc_key = None
        if ipc_key is not None:
            flags = _al_os.O_WRONLY | _al_os.O_CREAT | _al_os.O_EXCL
            if hasattr(_al_os, "O_NOFOLLOW"):
                flags |= _al_os.O_NOFOLLOW
            try:
                direct_out_fd = _al_os.open(meta_file_raw, flags, 0o600)
                if not out_dir_raw:
                    out_dir_raw = _al_os.path.realpath(_al_os.path.dirname(meta_file_raw))
            except OSError:
                direct_out_fd = None

    direct_dispatcher_codes = set()
    makereport_ancestor_codes = set()
    sessionfinish_ancestor_codes = set()
    collect_ancestor_codes = set()

    def _collect_code(target_set, obj):
        c = getattr(obj, "__code__", None)
        if c is not None:
            target_set.add(c)

    try:
        import pluggy._callers as _pg_callers
        for _obj in vars(_pg_callers).values():
            _collect_code(direct_dispatcher_codes, _obj)
    except Exception:
        pass
    try:
        import pluggy._execution as _pg_exec
        for _obj in vars(_pg_exec).values():
            _collect_code(direct_dispatcher_codes, _obj)
    except Exception:
        pass
    try:
        import _pytest.runner as _pr_mod
        _collect_code(makereport_ancestor_codes, getattr(_pr_mod, "call_and_report", None))
    except Exception:
        pass
    try:
        import _pytest.main as _pm_main_mod
        _collect_code(sessionfinish_ancestor_codes, getattr(_pm_main_mod, "wrap_session", None))
        _sess_cls = getattr(_pm_main_mod, "Session", None)
        if _sess_cls is not None:
            _collect_code(collect_ancestor_codes, getattr(_sess_cls, "perform_collect", None))
    except Exception:
        pass
    # Also support offline mock pytest runner when real pluggy/_pytest.main is absent
    if not direct_dispatcher_codes:
        _pm_main = _al_sys.modules.get("pytest.__main__") or _al_sys.modules.get("__main__")
        if _pm_main is not None:
            _collect_code(direct_dispatcher_codes, getattr(_pm_main, "_run_makereport", None))
            _collect_code(direct_dispatcher_codes, getattr(_pm_main, "main", None))
            _collect_code(makereport_ancestor_codes, getattr(_pm_main, "_run_makereport", None))
            _collect_code(sessionfinish_ancestor_codes, getattr(_pm_main, "main", None))
            _collect_code(collect_ancestor_codes, getattr(_pm_main, "main", None))

    hook_codes = {
        pytest_sessionstart.__code__,
        pytest_collection_finish.__code__,
        pytest_collectreport.__code__,
        pytest_runtest_call.__code__,
        pytest_runtest_makereport.__code__,
        pytest_internalerror.__code__,
        pytest_keyboard_interrupt.__code__,
        pytest_sessionfinish.__code__,
        pytest_plugin_registered.__code__,
    }
    for _boot_mod in (
        "asyncio.runners",
        "_pytest.runner",
        "_pytest.main",
        "_pytest.python",
        "_pytest.python_api",
        "_pytest.raises",
        "_pytest.reports",
        "_pytest.outcomes",
        "_pytest.unittest",
        "_pytest.subtests",
        "_pytest.fixtures",
        "_pytest.skipping",
        "_pytest.capture",
        "_pytest.logging",
        "_pytest.terminal",
        "_pytest.tmpdir",
        "_pytest.warnings",
        "_pytest.faulthandler",
        "_pytest.assertion",
        "_pytest.assertion.rewrite",
        "_pytest.debugging",
        "_pytest.unraisableexception",
        "_pytest.threadexception",
        "_pytest.mark",
        "_pytest.config",
        "_pytest.config.compat",
        "_pytest.legacypath",
        "_pytest.monkeypatch",
        "_pytest.recwarn",
        "_pytest.pastebin",
        "_pytest.junitxml",
        "_pytest.doctest",
        "_pytest.freeze_support",
        "_pytest.setuponly",
        "_pytest.setupplan",
        "_pytest.python_path",
        "_pytest.helpconfig",
        "_pytest.nodes",
        "_pytest.pathlib",
        "_pytest._code.code",
        "pluggy._callers",
        "pluggy._execution",
        "pluggy._hooks",
        "pluggy._manager",
        "pluggy._result",
        "unittest.case",
        "unittest.async_case",
        "unittest._log",
        "contextlib",
        "runpy",
        "pytest.__main__",
    ):
        try:
            __import__(_boot_mod, fromlist=["*"])
        except Exception:
            pass
    try:
        import _pytest.config as _al_pconf_boot
        for _dp in getattr(_al_pconf_boot, "default_plugins", ()):
            if isinstance(_dp, str) and _dp:
                for _cand_dp in (f"_pytest.{_dp}", _dp):
                    try:
                        __import__(_cand_dp, fromlist=["*"])
                    except Exception:
                        pass
    except Exception:
        pass

    # Clear and capability-revoke `gc.callbacks` BEFORE any conftest/test runs so no candidate
    # code can ever append to CPython's internal `gcstate->callbacks` list and re-enter during
    # `_flusher_hook`, `_recorder_hook`, or `_guard_hook`.
    _orig_gc_cbs = getattr(_al_pre_gc, "callbacks", None)
    if isinstance(_orig_gc_cbs, list):
        _orig_gc_cbs.clear()
    _al_pre_gc.callbacks = ()
    del _orig_gc_cbs

    import types as _al_boot_types
    _boot_code_type = _al_boot_types.CodeType
    _boot_mod_type = _al_boot_types.ModuleType
    _boot_fn_type = _al_boot_types.FunctionType
    _boot_method_type = _al_boot_types.MethodType
    _boot_partial_type = getattr(_al_pre_functools, "partial", None)
    _boot_obj_getattr = object.__getattribute__
    _boot_type_getattr = type.__getattribute__
    _boot_code_ids = set()
    _boot_mod_ids = set()
    _boot_type_ids = set()
    _boot_code_refs = []
    _boot_seen_mods = set()
    _boot_seen_objs = set()

    def _pin_code_tree(c_obj):
        if type(c_obj) is not _boot_code_type:
            return
        cid = id(c_obj)
        if cid in _boot_code_ids:
            return
        _boot_code_ids.add(cid)
        _boot_code_refs.append(c_obj)
        for const in c_obj.co_consts:
            if type(const) is _boot_code_type:
                _pin_code_tree(const)

    def _pin_obj_codes(obj, depth=0):
        if obj is None or depth > 6 or isinstance(obj, _boot_mod_type):
            return
        oid = id(obj)
        if oid in _boot_seen_objs:
            return
        _boot_seen_objs.add(oid)
        ot = type(obj)
        if ot is _boot_code_type:
            _pin_code_tree(obj)
            return
        if ot is _boot_fn_type:
            _pin_code_tree(obj.__code__)
            try:
                _fdict = _boot_obj_getattr(obj, "__dict__")
                if isinstance(_fdict, dict):
                    _wr = _fdict.get("__wrapped__")
                    if _wr is not None and _wr is not obj:
                        _pin_obj_codes(_wr, depth + 1)
            except Exception:
                pass
            _clos = obj.__closure__
            if isinstance(_clos, tuple):
                for _cell in _clos:
                    try:
                        _cv = _cell.cell_contents
                    except ValueError:
                        continue
                    _cvt = type(_cv)
                    if (
                        _cvt in (_boot_code_type, _boot_fn_type, _boot_method_type, classmethod, staticmethod, property)
                        or isinstance(_cv, type)
                        or (_boot_partial_type is not None and _cvt is _boot_partial_type)
                    ):
                        _pin_obj_codes(_cv, depth + 1)
            return
        if ot is _boot_method_type or ot is classmethod or ot is staticmethod:
            try:
                _fn = obj.__func__
                if _fn is not None and _fn is not obj:
                    _pin_obj_codes(_fn, depth + 1)
            except Exception:
                pass
            return
        if ot is property:
            for _pa in (obj.fget, obj.fset, obj.fdel):
                if _pa is not None and _pa is not obj:
                    _pin_obj_codes(_pa, depth + 1)
            return
        if _boot_partial_type is not None and ot is _boot_partial_type:
            _pf = obj.func
            if _pf is not None and _pf is not obj:
                _pin_obj_codes(_pf, depth + 1)
            return
        if isinstance(obj, type):
            _boot_type_ids.add(oid)
            _boot_code_refs.append(obj)
            try:
                _tdict = _boot_type_getattr(obj, "__dict__")
                for _cval in list(_tdict.values()):
                    _pin_obj_codes(_cval, depth + 1)
            except Exception:
                pass
            return
        # For callable singleton instances (e.g. pytest 9 `_Fail`), inspect ONLY the class
        # `__dict__` — NEVER call `getattr` on arbitrary instances like `ctypes.cdll` whose
        # `LibraryLoader.__getattr__` treats attribute names as shared-library paths!
        if callable(obj):
            _pin_obj_codes(ot, depth + 1)

    def _pin_module_codes(mod_obj):
        if mod_obj is None:
            return
        mid = id(mod_obj)
        if mid in _boot_seen_mods:
            return
        _boot_seen_mods.add(mid)
        _boot_mod_ids.add(mid)
        _boot_code_refs.append(mod_obj)
        md = getattr(mod_obj, "__dict__", None)
        if not isinstance(md, dict):
            return
        for val in list(md.values()):
            _pin_obj_codes(val, 0)

    def _boot_is_trusted_mod_file(mf):
        if not isinstance(mf, str) or not mf:
            return False
        if mf.startswith("<frozen "):
            return True
        try:
            rf = _al_os.path.realpath(mf)
        except Exception:
            return False
        nf = _al_os.path.normcase(rf)
        nw = _al_os.path.normcase(workspace_root).rstrip("/\\")
        if nw and (nf == nw or nf.startswith(nw + _al_os.sep) or nf.startswith(nw + "/")):
            return False
        if plugin_file and nf == _al_os.path.normcase(plugin_file):
            return True
        if runner_file and nf == _al_os.path.normcase(runner_file):
            return True
        for td in trusted_framework_dirs:
            nd = _al_os.path.normcase(td).rstrip("/\\")
            if nf.startswith(nd + _al_os.sep) or nf.startswith(nd + "/"):
                return True
        return False

    for _m_obj in list(_al_sys.modules.values()):
        if _m_obj is None:
            continue
        _mf = getattr(_m_obj, "__file__", None)
        if _boot_is_trusted_mod_file(_mf):
            _pin_module_codes(_m_obj)

    _boot_scripts_dirs = []
    for _sd_cand in (
        _al_os.path.dirname(_al_sys.executable) if getattr(_al_sys, "executable", None) else "",
        _al_pre_sysconfig.get_path("scripts") if hasattr(_al_pre_sysconfig, "get_path") else "",
    ):
        if isinstance(_sd_cand, str) and _sd_cand:
            try:
                _sd_real = _al_os.path.normcase(_al_os.path.realpath(_sd_cand)).rstrip("/\\")
                if _sd_real and _sd_real not in _boot_scripts_dirs:
                    _boot_scripts_dirs.append(_sd_real)
            except Exception:
                pass
    _boot_argv0_raw = _al_sys.argv[0] if getattr(_al_sys, "argv", None) else ""
    try:
        _boot_argv0_real = (
            _al_os.path.normcase(_al_os.path.realpath(_boot_argv0_raw)).rstrip("/\\")
            if isinstance(_boot_argv0_raw, str) and _boot_argv0_raw
            else ""
        )
    except Exception:
        _boot_argv0_real = ""

    def _boot_stem_is_pytest(path_str):
        base = _al_os.path.basename(path_str).lower()
        for _sfx in ("-script.py", ".exe", ".py"):
            if base.endswith(_sfx):
                base = base[:-len(_sfx)]
                break
        if base.endswith("-script"):
            base = base[:-len("-script")]
        return base in ("pytest", "pytest3", "pytest-3")

    def _boot_is_pytest_console_entry_file(cfn):
        if not isinstance(cfn, str) or not cfn or cfn.startswith("<"):
            return False
        if _is_ws_path_entry(cfn):
            return False
        try:
            real_cfn = _al_os.path.realpath(cfn)
        except Exception:
            return False
        if _is_ws_path_entry(real_cfn):
            return False
        norm_cfn = _al_os.path.normcase(real_cfn).rstrip("/\\")
        cand_script = norm_cfn
        if _al_os.path.basename(norm_cfn).lower() == "__main__.py":
            parent = _al_os.path.dirname(norm_cfn).rstrip("/\\")
            if parent.lower().endswith(".exe"):
                cand_script = parent
        if not _boot_stem_is_pytest(cand_script):
            return False
        matches_argv0 = False
        if _boot_argv0_real:
            a_no_exe = _boot_argv0_real[:-4] if _boot_argv0_real.endswith(".exe") else _boot_argv0_real
            c_no_exe = cand_script[:-4] if cand_script.endswith(".exe") else cand_script
            if a_no_exe == c_no_exe or _boot_argv0_real == norm_cfn:
                matches_argv0 = True
        in_scripts_dir = False
        cand_dir = _al_os.path.dirname(cand_script).rstrip("/\\")
        for _sd in _boot_scripts_dirs:
            if cand_dir == _sd:
                in_scripts_dir = True
                break
        return matches_argv0 or in_scripts_dir

    # Pin all active trusted startup frames on the call stack (e.g. pytest/__main__.py::<module>,
    # runpy._run_code, or a validated external pytest console entry point such as bin/pytest or
    # Scripts/pytest.exe/__main__.py) whose module-level CodeObject is not in module.__dict__.
    _boot_stack = []
    _boot_f = _al_sys._getframe(0)
    _boot_fhops = 0
    while _boot_f is not None and _boot_fhops < 128:
        _boot_fhops += 1
        _boot_stack.append(_boot_f)
        _boot_f = _boot_f.f_back
    for _si, _sf in enumerate(_boot_stack):
        _boot_fc = _sf.f_code
        if _boot_is_trusted_mod_file(_boot_fc.co_filename):
            _pin_code_tree(_boot_fc)
            continue
        if (
            _si > 0
            and _sf.f_globals.get("__name__") == "__main__"
            and _boot_is_pytest_console_entry_file(_boot_fc.co_filename)
        ):
            _callee_fn = _boot_stack[_si - 1].f_code.co_filename
            _callee_ok = _boot_is_trusted_mod_file(_callee_fn) or _callee_fn == _boot_fc.co_filename
            _ancestors_ok = True
            for _ai in range(_si + 1, len(_boot_stack)):
                _afn = _boot_stack[_ai].f_code.co_filename
                if not (_boot_is_trusted_mod_file(_afn) or _afn == _boot_fc.co_filename):
                    _ancestors_ok = False
                    break
            if _callee_ok and _ancestors_ok:
                _boot_code_ids.add(id(_boot_fc))
                _boot_code_refs.append(_boot_fc)
    for _hc in hook_codes:
        _pin_code_tree(_hc)
    for _dc in direct_dispatcher_codes:
        _pin_code_tree(_dc)
    for _ac in makereport_ancestor_codes:
        _pin_code_tree(_ac)
    for _sc in sessionfinish_ancestor_codes:
        _pin_code_tree(_sc)
    for _cc in collect_ancestor_codes:
        _pin_code_tree(_cc)

    _boot_temp_norms = set()
    for _bt in (
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        _al_os.environ.get("TMPDIR", ""),
        _al_os.environ.get("TEMP", ""),
        _al_os.environ.get("TMP", ""),
        _al_pre_tempfile.gettempdir(),
    ):
        if isinstance(_bt, str) and _bt:
            try:
                _btn = _al_os.path.normcase(_al_os.path.realpath(_bt)).rstrip("/\\")
                if _btn:
                    _boot_temp_norms.add(_btn)
            except Exception:
                pass
    if out_dir_raw:
        try:
            _odn = _al_os.path.normcase(_al_os.path.realpath(out_dir_raw)).rstrip("/\\")
            if _odn:
                _boot_temp_norms.add(_odn)
        except Exception:
            pass

    def _is_boot_temp_dir(norm_p):
        for _tn in _boot_temp_norms:
            if norm_p == _tn or norm_p.startswith(_tn + _al_os.sep) or norm_p.startswith(_tn + "/"):
                return True
        return False

    trusted_import_dirs = []

    def _add_import_dir(path_val):
        if not isinstance(path_val, str) or not path_val:
            return
        try:
            d = _al_os.path.realpath(path_val)
        except Exception:
            return
        if not d:
            return
        dn = _al_os.path.normcase(d).rstrip("/\\")
        if not dn or _is_ws_path_entry(d) or _is_boot_temp_dir(dn):
            return
        if d not in trusted_import_dirs:
            trusted_import_dirs.append(d)

    for _td_i in trusted_framework_dirs:
        _add_import_dir(_td_i)
    try:
        for _scp in _al_pre_sysconfig.get_paths().values():
            _add_import_dir(_scp)
    except Exception:
        pass
    for _px in (
        getattr(_al_sys, "base_prefix", ""),
        getattr(_al_sys, "base_exec_prefix", ""),
        getattr(_al_sys, "prefix", ""),
        getattr(_al_sys, "exec_prefix", ""),
    ):
        _add_import_dir(_px)
    try:
        import site as _al_pre_site
        _assert_not_ws_mod(_al_pre_site, "site")
        if hasattr(_al_pre_site, "getsitepackages"):
            for _sp_d in _al_pre_site.getsitepackages():
                _add_import_dir(_sp_d)
        if hasattr(_al_pre_site, "getusersitepackages"):
            _add_import_dir(_al_pre_site.getusersitepackages())
    except RuntimeError:
        raise
    except Exception:
        pass
    _env_pp_norms = set()
    _raw_pp_boot = _al_os.environ.get("PYTHONPATH", "")
    if isinstance(_raw_pp_boot, str) and _raw_pp_boot:
        for _ppe in _raw_pp_boot.split(_al_os.pathsep):
            if _ppe:
                try:
                    _env_pp_norms.add(_al_os.path.normcase(_al_os.path.realpath(_ppe)).rstrip("/\\"))
                except Exception:
                    pass
    for _ksp in _kept_sys_path:
        if not isinstance(_ksp, str) or not _ksp:
            continue
        try:
            _ksp_n = _al_os.path.normcase(_al_os.path.realpath(_ksp)).rstrip("/\\")
        except Exception:
            continue
        if _ksp_n not in _env_pp_norms:
            _add_import_dir(_ksp)

    allowed_emit_code_box = [None]
    settrace_allowed_code_box = [None]
    _install_flusher_hook(
        ipc_key,
        res_fd,
        ipc_sock,
        direct_out_fd,
        allowed_emit_code_box,
        (_al_c_hashlib, _al_c_json, _al_pre_builtins, _al_pre_json, _al_os, _al_socket, _al_sys, _al_pre_gc, _al_pre_signal),
    )
    _install_sigunshield = _install_sigshield_hooks()
    _install_recorder_hook(
        hook_codes,
        workspace_root,
        plugin_file,
        runner_file,
        _active_env_prefixes,
        tuple(trusted_framework_dirs),
        tuple(trusted_import_dirs),
        frozenset(_boot_code_ids),
        frozenset(_boot_mod_ids),
        frozenset(_boot_type_ids),
        tuple(_boot_code_refs),
        allowed_emit_code_box,
        settrace_allowed_code_box,
        frozenset(direct_dispatcher_codes),
        frozenset(makereport_ancestor_codes),
        frozenset(sessionfinish_ancestor_codes),
        frozenset(collect_ancestor_codes),
    )
    _install_sigunshield()
    _mock_loader_caller_codes = frozenset()
    try:
        import _pytest.runner as _al_pr_chk
        if getattr(_al_pr_chk, "CallInfo", None) is None:
            _mock_loader_caller_codes = frozenset(direct_dispatcher_codes)
    except Exception:
        _mock_loader_caller_codes = frozenset(direct_dispatcher_codes)
    _install_guard_hook(
        workspace_root,
        plugin_file,
        runner_file,
        _active_env_prefixes,
        out_dir_raw,
        parent_pid,
        direct_out_fd,
        tuple(trusted_framework_dirs),
        tuple(trusted_import_dirs),
        settrace_allowed_code_box,
        _mock_loader_caller_codes,
    )
    ipc_key = None
    res_fd = None
    ipc_sock = None
    direct_out_fd = None
    # Restore scrubbed workspace import entries (e.g. `PYTHONPATH=src` for src-layout
    # repositories) and `workspace_root` ahead of site-packages (right after plugin_dir
    # if present) AFTER _guard_hook is active and all crypto/stdlib/framework modules
    # are already loaded in sys.modules.
    _restore_entries = []
    for _entry in _orig_ws_entries:
        if _entry not in _restore_entries and _entry not in _al_sys.path:
            _restore_entries.append(_entry)
    if workspace_root and workspace_root not in _restore_entries and workspace_root not in _al_sys.path:
        _restore_entries.append(workspace_root)
    if _restore_entries:
        _plugin_dir = _al_os.path.dirname(plugin_file) if plugin_file else ""
        _ins_idx = 0
        if _plugin_dir and _al_sys.path:
            try:
                if _al_os.path.normcase(_al_os.path.realpath(_al_sys.path[0])) == _al_os.path.normcase(_plugin_dir):
                    _ins_idx = 1
            except Exception:
                _ins_idx = 0
        for _off, _entry in enumerate(_restore_entries):
            _al_sys.path.insert(_ins_idx + _off, _entry)


_bootstrap()
del _install_flusher_hook, _install_sigshield_hooks, _install_recorder_hook, _install_guard_hook, _bootstrap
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
    pub repo_root: Option<&'a Path>,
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
    key_file_still_present: bool,
    local_meta_path: Option<PathBuf>,
}

fn summarize_text(text: &str) -> String {
    crate::cargo_verify::summarize_output_lines(text, 3, 240)
}

fn generate_hmac_key() -> [u8; 32] {
    let mut hasher = Sha256::new();
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(now_nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(HMAC_KEY_SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    for _ in 0..4 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(HMAC_KEY_SEQ.fetch_add(1, Ordering::Relaxed));
        hasher.update(h.finish().to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sha256_hex(message: &[u8]) -> String {
    let digest = Sha256::digest(message);
    hex_encode(&digest)
}

fn hmac_sha256_hex(key: &[u8; 32], message: &[u8]) -> String {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for ((ip, op), &k) in ipad.iter_mut().zip(opad.iter_mut()).zip(key.iter()) {
        *ip ^= k;
        *op ^= k;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();
    hex_encode(&outer_hash)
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

fn verify_signed_pytest_meta_envelope(
    bytes: &[u8],
    hmac_key: &[u8; 32],
) -> Result<Value, &'static str> {
    let envelope: Value =
        serde_json::from_slice(bytes).map_err(|_| "pytest controlled metadata was invalid JSON")?;
    let obj = envelope
        .as_object()
        .ok_or("pytest controlled metadata envelope was not an object")?;
    let payload_str = obj
        .get("payload")
        .and_then(Value::as_str)
        .ok_or("pytest controlled metadata missing signed payload")?;
    let mac_str = obj
        .get("mac")
        .and_then(Value::as_str)
        .ok_or("pytest controlled metadata missing HMAC signature")?;
    let expected = hmac_sha256_hex(hmac_key, payload_str.as_bytes());
    if !constant_time_eq_bytes(mac_str.as_bytes(), expected.as_bytes()) {
        return Err("pytest controlled metadata HMAC verification failed");
    }
    serde_json::from_str(payload_str)
        .map_err(|_| "pytest controlled metadata signed payload was invalid JSON")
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
    if rest.len() <= 4 && rest.chars().all(|c| matches!(c, 'v' | 'q')) {
        return Ok(false);
    }
    let first = rest
        .chars()
        .next()
        .ok_or_else(|| "PYTEST_EXTRA_ARG_INVALID".to_string())?;
    if matches!(first, 'm' | 'k' | 'W' | 'r') {
        if rest.len() == 1 {
            return Ok(true);
        }
        if rest.contains("..") {
            return Err("PYTEST_EXTRA_ARG_INVALID".to_string());
        }
        return Ok(false);
    }
    Err("PYTEST_EXTRA_ARG_FORBIDDEN".to_string())
}

fn validate_long_flag_arg(arg: &str) -> Result<bool, String> {
    if let Some((flag_name, value)) = arg.split_once('=') {
        if !SAFE_LONG_VALUE_FLAGS.contains(&flag_name) || value.is_empty() || value.contains("..") {
            return Err("PYTEST_EXTRA_ARG_FORBIDDEN".to_string());
        }
        return Ok(false);
    }
    if SAFE_LONG_BOOL_FLAGS.contains(&arg) {
        return Ok(false);
    }
    if SAFE_LONG_VALUE_FLAGS.contains(&arg) {
        return Ok(true);
    }
    Err("PYTEST_EXTRA_ARG_FORBIDDEN".to_string())
}

/// Validates pytest `extraArgs` fail-closed via a strict allowlist against flag injection,
/// `argparse` prefix abbreviations, plugin/config/rootdir overrides, multi-process runners, and
/// arbitrary positional arguments.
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

fn build_pytest_plugin_args(
    extra_args: &[String],
    normalized_test_files: &[String],
) -> Vec<String> {
    let mut args = Vec::with_capacity(extra_args.len() + normalized_test_files.len() + 6);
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

pub(crate) fn build_pytest_argv(
    executable: &str,
    runner_script: Option<&str>,
    extra_args: &[String],
    normalized_test_files: &[String],
) -> Vec<String> {
    let plugin_args = build_pytest_plugin_args(extra_args, normalized_test_files);
    if is_direct_pytest_executable(executable) {
        return plugin_args;
    }
    let mut args = Vec::with_capacity(plugin_args.len() + 6);
    args.push("-B".to_string());
    if let Some(runner) = runner_script {
        args.push("-I".to_string());
        args.push("-S".to_string());
        args.push(runner.to_string());
        args.push("--".to_string());
    } else {
        args.push("-m".to_string());
        args.push("pytest".to_string());
    }
    args.extend(plugin_args);
    args
}

fn prepend_pythonpath(plugin_dir: &str, existing: Option<&str>, sep: char) -> String {
    match existing.map(str::trim).filter(|s| !s.is_empty()) {
        Some(rest) => format!("{plugin_dir}{sep}{rest}"),
        None => plugin_dir.to_string(),
    }
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    let mut suffix = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(canon) = std::fs::canonicalize(cur) {
            let mut out = canon;
            for part in suffix.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        let Some(name) = cur.file_name() else {
            return path.to_path_buf();
        };
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return path.to_path_buf();
        };
        cur = parent;
    }
}

fn clean_abs_path_string(path: &Path) -> String {
    use std::path::Component;
    let raw = path.to_string_lossy();
    let stripped = strip_windows_verbatim_prefix(&raw);
    let mut prefix = String::new();
    let mut has_root = false;
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::Prefix(p) => prefix = p.as_os_str().to_string_lossy().replace('\\', "/"),
            Component::RootDir => has_root = true,
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = parts.pop();
            }
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
        }
    }
    let joined = parts.join("/");
    if !prefix.is_empty() {
        if joined.is_empty() {
            if has_root {
                format!("{prefix}/")
            } else {
                prefix
            }
        } else if has_root {
            format!("{prefix}/{joined}")
        } else {
            format!("{prefix}{joined}")
        }
    } else if has_root {
        format!("/{joined}")
    } else {
        joined
    }
}

fn is_python_env_or_site_packages_path(clean_slash: &str) -> bool {
    let lower = clean_slash.to_ascii_lowercase();
    lower
        .split('/')
        .any(|seg| matches!(seg, ".venv" | "venv" | "site-packages" | "dist-packages"))
}

fn strip_repo_prefix<'a>(
    entry_clean: &'a str,
    repo_clean: &str,
    case_insensitive: bool,
) -> Option<&'a str> {
    let repo_trimmed = repo_clean.trim_end_matches('/');
    if repo_trimmed.is_empty() {
        return None;
    }
    if case_insensitive {
        let entry_low = entry_clean.to_ascii_lowercase();
        let repo_low = repo_trimmed.to_ascii_lowercase();
        if entry_low == repo_low {
            return Some("");
        }
        let prefix = format!("{repo_low}/");
        if entry_low.starts_with(&prefix) {
            return entry_clean.get(prefix.len()..);
        }
        return None;
    }
    if entry_clean == repo_trimmed {
        return Some("");
    }
    let prefix = format!("{repo_trimmed}/");
    entry_clean.strip_prefix(&prefix)
}

fn normalize_relative_pythonpath_entry(raw: &str) -> Result<Option<PathBuf>, String> {
    use std::path::Component;
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => parts.push(seg),
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err("PYTEST_PYTHONPATH_TRAVERSAL_FORBIDDEN".to_string());
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err("PYTEST_PYTHONPATH_TRAVERSAL_FORBIDDEN".to_string());
            }
        }
    }
    if parts.is_empty() {
        return Ok(None);
    }
    Ok(Some(parts.into_iter().collect()))
}

fn is_forbidden_pythonpath_archive(entry: &str) -> bool {
    let lower = entry.trim().to_ascii_lowercase();
    [".zip", ".pyz", ".pyzw", ".egg", ".whl"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn sanitize_container_pythonpath(existing: Option<&str>, workspace: &Path) -> Option<String> {
    let raw = existing.map(str::trim).filter(|s| !s.is_empty())?;
    let ws_prefix = format!("{CONTAINER_WORKSPACE}/");
    let mut kept: Vec<String> = Vec::new();
    for part in raw.split(':') {
        let trimmed = part.trim();
        if trimmed.is_empty() || trimmed == "." || is_forbidden_pythonpath_archive(trimmed) {
            continue;
        }
        if let Some(rel) = trimmed.strip_prefix(&ws_prefix) {
            let clean_rel = rel.trim_start_matches('/');
            if is_python_env_or_site_packages_path(clean_rel) {
                continue;
            }
            if !clean_rel.is_empty() && workspace.join(clean_rel).is_file() {
                continue;
            }
        }
        let s = trimmed.to_string();
        if !kept.contains(&s) {
            kept.push(s);
        }
    }
    if kept.is_empty() {
        None
    } else {
        Some(kept.join(":"))
    }
}

fn rebase_single_pythonpath_entry(
    trimmed: &str,
    repo_forms: &[(String, String)],
    canonical_workspace: &Path,
    case_insensitive: bool,
) -> Result<Option<String>, String> {
    if is_forbidden_pythonpath_archive(trimmed) {
        return Ok(None);
    }
    let entry_path = Path::new(trimmed);
    if !entry_path.is_absolute() && !entry_path.has_root() {
        return Ok(
            normalize_relative_pythonpath_entry(trimmed)?.and_then(|rel| {
                let target = canonical_workspace.join(rel);
                if target.is_file() {
                    None
                } else {
                    Some(target.to_string_lossy().into_owned())
                }
            }),
        );
    }
    let raw_clean = clean_abs_path_string(entry_path);
    let canon_clean = clean_abs_path_string(&canonicalize_best_effort(entry_path));
    let ws_clean = clean_abs_path_string(&canonicalize_best_effort(canonical_workspace));
    let inside_workspace = strip_repo_prefix(&canon_clean, &ws_clean, case_insensitive).is_some()
        || strip_repo_prefix(&raw_clean, &ws_clean, case_insensitive).is_some();
    if is_python_env_or_site_packages_path(&raw_clean)
        || is_python_env_or_site_packages_path(&canon_clean)
    {
        if inside_workspace {
            return Ok(None);
        }
        return Ok(Some(trimmed.to_string()));
    }
    for (raw_repo, canon_repo) in repo_forms {
        let rel = strip_repo_prefix(&canon_clean, canon_repo, case_insensitive)
            .or_else(|| strip_repo_prefix(&raw_clean, raw_repo, case_insensitive));
        if let Some(rel_suffix) = rel {
            let rebased = if rel_suffix.is_empty() {
                canonical_workspace.to_path_buf()
            } else {
                canonical_workspace.join(rel_suffix)
            };
            if rebased.is_file() {
                return Ok(None);
            }
            return Ok(Some(rebased.to_string_lossy().into_owned()));
        }
    }
    if entry_path.is_file() {
        return Ok(None);
    }
    Ok(Some(trimmed.to_string()))
}

fn rebase_pythonpath_for_workspace(
    existing: Option<&str>,
    repo_root: Option<&Path>,
    canonical_workspace: &Path,
    sep: char,
) -> Result<Option<String>, String> {
    let Some(raw) = existing.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let mut repo_forms = Vec::new();
    if let Some(rr) = repo_root {
        let raw_repo = clean_abs_path_string(rr);
        let canon_repo = clean_abs_path_string(&canonicalize_best_effort(rr));
        repo_forms.push((raw_repo, canon_repo));
    }
    let case_insensitive = cfg!(windows);
    let mut out: Vec<String> = Vec::new();
    for part in raw.split(sep) {
        let trimmed = part.trim();
        if trimmed.is_empty() || trimmed == "." {
            continue;
        }
        if let Some(mapped) = rebase_single_pythonpath_entry(
            trimmed,
            &repo_forms,
            canonical_workspace,
            case_insensitive,
        )? && !out.contains(&mapped)
        {
            out.push(mapped);
        }
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out.join(&sep.to_string())))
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
    let exit_status = obj
        .get("exitStatus")
        .and_then(Value::as_i64)
        .and_then(|n| i32::try_from(n).ok());
    Some(PytestMeta {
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

async fn run_pytest_in_container(
    backend: &ContainerBackend,
    cfg: &PytestVerifyConfig<'_>,
    normalized_test_files: &[String],
    hmac_key_hex: &str,
    ctx: &PytestRunContext<'_>,
) -> Result<PytestRunOutput, String> {
    if is_direct_pytest_executable(cfg.executable) {
        return Err("PYTEST_CONTAINER_REQUIRES_PYTHON_INTERPRETER".to_string());
    }
    let runner_in_container = format!("{CONTAINER_ASSET_DIRECTORY}/{PYTEST_RUNNER_ASSET_NAME}");
    let args = build_pytest_argv(
        cfg.executable,
        Some(&runner_in_container),
        cfg.extra_args,
        normalized_test_files,
    );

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
    let sanitized_pypath = sanitize_container_pythonpath(existing_pypath, ctx.workspace);
    env.insert(
        "PYTHONPATH".to_string(),
        prepend_pythonpath(CONTAINER_ASSET_DIRECTORY, sanitized_pypath.as_deref(), ':'),
    );
    env.insert(
        "ASSERTLEDGER_PYTEST_META_FILE".to_string(),
        format!("{CONTAINER_OUT_DIR}/{PYTEST_META_FILE_NAME}"),
    );
    env.insert(
        "ASSERTLEDGER_PYTEST_KEY_FILE".to_string(),
        format!("{CONTAINER_OUT_DIR}/{PYTEST_KEY_FILE_NAME}"),
    );
    env.insert(
        "ASSERTLEDGER_PYTEST_REQUIRE_NON_DUMPABLE".to_string(),
        "1".to_string(),
    );
    env.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());
    env.insert("PYTHONSAFEPATH".to_string(), "1".to_string());
    env.insert(
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_string(),
        "1".to_string(),
    );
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
        assets: vec![
            ContainerAsset {
                name: PYTEST_PLUGIN_ASSET_NAME.to_string(),
                content: ASSERTLEDGER_PYTEST_PLUGIN_SOURCE.to_string(),
            },
            ContainerAsset {
                name: PYTEST_RUNNER_ASSET_NAME.to_string(),
                content: ASSERTLEDGER_PYTEST_RUNNER_SOURCE.to_string(),
            },
        ],
        executable: cfg.executable.to_string(),
        args,
        environment: env,
        timeout_ms: ctx.timeout_ms,
        maximum_output_bytes: ctx.max_output_bytes,
        result_maximum_bytes: Some(CONTROLLED_META_MAXIMUM_BYTES),
        result_files: vec![
            PYTEST_META_FILE_NAME.to_string(),
            PYTEST_KEY_FILE_NAME.to_string(),
        ],
        readonly_workspace: true,
        out_assets: vec![ContainerAsset {
            name: PYTEST_KEY_FILE_NAME.to_string(),
            content: hmac_key_hex.to_string(),
        }],
    };
    let mut exec_res =
        run_container_execution(backend, &exec, &ctx.run_dir.to_string_lossy()).await?;
    let container_meta_bytes = exec_res.results.remove(PYTEST_META_FILE_NAME);
    let key_file_still_present = exec_res.results.remove(PYTEST_KEY_FILE_NAME).is_some();
    Ok(PytestRunOutput {
        proc_res: exec_res.process,
        container_meta_bytes,
        key_file_still_present,
        local_meta_path: None,
    })
}

fn lexically_normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolves a path-containing relative trusted-local Python/pytest executable (such as
/// `.venv/bin/python` or `.venv\\Scripts\\python.exe`) against the original repository root
/// BEFORE spawning with `cwd = disposable_workspace` (which excludes `.venv`).
///
/// Bare executable names (`python3`, `pytest`) and absolute paths are returned unchanged,
/// and virtual-environment symlinks (`.venv/bin/python -> /usr/bin/python3`) are strictly
/// preserved (never canonicalized away).
fn resolve_local_pytest_executable(
    raw_executable: &str,
    repo_root: Option<&Path>,
    fallback_dir: &Path,
) -> String {
    let trimmed = raw_executable.trim();
    if trimmed.is_empty() || (!trimmed.contains('/') && !trimmed.contains('\\')) {
        return raw_executable.to_string();
    }
    let exec_path = Path::new(trimmed);
    if exec_path.is_absolute() {
        return raw_executable.to_string();
    }
    let base_raw = repo_root.unwrap_or(fallback_dir);
    let base_abs = if base_raw.is_absolute() {
        canonicalize_best_effort(base_raw)
    } else {
        let joined = std::env::current_dir()
            .map(|cwd| cwd.join(base_raw))
            .unwrap_or_else(|_| base_raw.to_path_buf());
        canonicalize_best_effort(&joined)
    };
    let clean_base = strip_windows_verbatim_prefix(&base_abs.to_string_lossy()).to_string();
    let combined = lexically_normalize_path(&Path::new(&clean_base).join(exec_path));
    combined.to_string_lossy().into_owned()
}

async fn run_pytest_locally(
    cfg: &PytestVerifyConfig<'_>,
    normalized_test_files: &[String],
    hmac_key_hex: &str,
    ctx: &PytestRunContext<'_>,
    canonical_workspace: &Path,
) -> Result<PytestRunOutput, String> {
    let plugin_dir = ctx.run_dir.join("pytest-plugin");
    let pycache_dir = ctx.run_dir.join("pycache");
    let out_dir = ctx.run_dir.join("pytest-out");
    std::fs::create_dir_all(&plugin_dir).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&pycache_dir).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    let plugin_path = plugin_dir.join(PYTEST_PLUGIN_ASSET_NAME);
    let runner_path = plugin_dir.join(PYTEST_RUNNER_ASSET_NAME);
    let meta_path = out_dir.join(PYTEST_META_FILE_NAME);
    let key_path = out_dir.join(PYTEST_KEY_FILE_NAME);
    let _ = std::fs::remove_file(&meta_path);
    let _ = std::fs::remove_file(&key_path);
    std::fs::write(&plugin_path, ASSERTLEDGER_PYTEST_PLUGIN_SOURCE).map_err(|e| e.to_string())?;
    std::fs::write(&runner_path, ASSERTLEDGER_PYTEST_RUNNER_SOURCE).map_err(|e| e.to_string())?;
    std::fs::write(&key_path, hmac_key_hex).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }

    let resolved_executable =
        resolve_local_pytest_executable(cfg.executable, ctx.repo_root, canonical_workspace);
    let runner_path_str = runner_path.to_string_lossy().into_owned();
    let args = build_pytest_argv(
        &resolved_executable,
        Some(&runner_path_str),
        cfg.extra_args,
        normalized_test_files,
    );

    let mut env = ctx.env_map.clone();
    let sep = if cfg!(windows) { ';' } else { ':' };
    let existing_pypath = env.get("PYTHONPATH").map(String::as_str);
    let rebased_pypath =
        rebase_pythonpath_for_workspace(existing_pypath, ctx.repo_root, canonical_workspace, sep)?;
    let next_pypath = prepend_pythonpath(
        &plugin_dir.to_string_lossy(),
        rebased_pypath.as_deref(),
        sep,
    );
    env.insert("PYTHONPATH".to_string(), next_pypath);
    env.insert(
        "ASSERTLEDGER_PYTEST_META_FILE".to_string(),
        meta_path.to_string_lossy().into_owned(),
    );
    env.insert(
        "ASSERTLEDGER_PYTEST_KEY_FILE".to_string(),
        key_path.to_string_lossy().into_owned(),
    );
    if let Some(rr) = ctx.repo_root {
        let canon_repo = canonicalize_best_effort(rr);
        let repo_clean = clean_abs_path_string(&canon_repo);
        let ws_clean = clean_abs_path_string(canonical_workspace);
        let same_dir = if cfg!(windows) {
            repo_clean.eq_ignore_ascii_case(&ws_clean)
        } else {
            repo_clean == ws_clean
        };
        if !same_dir {
            let clean_repo_root =
                strip_windows_verbatim_prefix(&canon_repo.to_string_lossy()).to_string();
            env.insert(
                "ASSERTLEDGER_PYTEST_SOURCE_REPO_ROOT".to_string(),
                clean_repo_root,
            );
        }
    }
    env.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());
    env.insert("PYTHONSAFEPATH".to_string(), "1".to_string());
    env.insert(
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_string(),
        "1".to_string(),
    );
    env.insert(
        "PYTHONPYCACHEPREFIX".to_string(),
        pycache_dir.to_string_lossy().into_owned(),
    );
    env.insert("CI".to_string(), "true".to_string());
    env.insert("NO_COLOR".to_string(), "1".to_string());
    env.insert("PY_COLORS".to_string(), "0".to_string());

    let proc_res = run_process(ProcessInput {
        executable: resolved_executable,
        args,
        cwd: canonical_workspace.to_string_lossy().into_owned(),
        environment: env,
        timeout_ms: ctx.timeout_ms,
        maximum_output_bytes: ctx.max_output_bytes,
    })
    .await?;
    let key_file_still_present = std::fs::symlink_metadata(&key_path).is_ok();
    let _ = std::fs::remove_file(&key_path);

    Ok(PytestRunOutput {
        proc_res,
        container_meta_bytes: None,
        key_file_still_present,
        local_meta_path: Some(meta_path),
    })
}

fn read_regular_local_file(path: &Path) -> Result<Vec<u8>, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("refused non-regular or symlink pytest output file".to_string());
    }
    std::fs::read(path).map_err(|e| e.to_string())
}

fn collect_workspace_file_digests(
    root: &Path,
    dir: &Path,
    out: &mut HashMap<String, String>,
) -> Result<(), String> {
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let is_root = dir == root;
        if matches!(
            name.to_str(),
            Some("node_modules" | ".git" | ".assertledger")
        ) || (is_root && matches!(name.to_str(), Some(".venv" | "venv")))
        {
            continue;
        }
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            collect_workspace_file_digests(root, &path, out)?;
        } else if meta.file_type().is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
            out.insert(rel, sha256_hex(&bytes));
        }
    }
    Ok(())
}

fn snapshot_local_workspace(workspace: &Path) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    collect_workspace_file_digests(workspace, workspace, &mut out)?;
    Ok(out)
}

fn load_pytest_meta(
    run_out: &PytestRunOutput,
    is_container: bool,
    hmac_key: &[u8; 32],
    report_workspace: &Path,
    case_insensitive: bool,
) -> Result<PytestMeta, Box<PytestVerifyOutcome>> {
    let proc_res = &run_out.proc_res;
    if run_out.key_file_still_present {
        return Err(Box::new(infra_with_diag(
            proc_res,
            "pytest controlled coordinator did not consume one-time HMAC key file",
        )));
    }
    let raw_bytes_res: Result<Vec<u8>, String> = if is_container {
        run_out
            .container_meta_bytes
            .clone()
            .ok_or_else(|| "missing container pytest metadata report".to_string())
    } else {
        read_regular_local_file(run_out.local_meta_path.as_deref().unwrap_or(Path::new("")))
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
    let signed_payload = verify_signed_pytest_meta_envelope(&bytes, hmac_key)
        .map_err(|reason| Box::new(infra_with_diag(proc_res, reason)))?;
    let meta = parse_pytest_meta(&signed_payload, report_workspace, case_insensitive).ok_or_else(
        || {
            Box::new(infra_with_diag(
                proc_res,
                "pytest controlled plugin metadata was invalid",
            ))
        },
    )?;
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
    cand_rel_paths: &[String],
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
    let resolved_path = cand_rel_paths
        .iter()
        .map(|p| p.replace('\\', "/"))
        .find(|p| p.trim_start_matches("./") == frame.file)
        .or_else(|| {
            cand_rel_paths
                .iter()
                .map(|p| p.replace('\\', "/"))
                .find(|p| p.trim_start_matches("./").eq_ignore_ascii_case(&frame.file))
        });
    let check_path = resolved_path
        .as_deref()
        .map_or(frame.file.as_str(), |p| p.trim_start_matches("./"));
    let is_valid_site = cand_sources.get(&frame.file).is_some_and(|src| {
        source_site_is_python_assertion_for_path(src, Some(Path::new(check_path)), frame.line)
    });
    if !is_valid_site {
        return Err(format!(
            "candidate '{file_key}': traceback site {}:{} is not a genuine Python assertion",
            check_path, frame.line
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
    is_container: bool,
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
            || workspace_shadows_python_assertion_api_with_options(
                inputs.disk_workspace,
                inputs.cand_rel_paths,
                inputs.cand_sources,
                inputs.is_container,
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
                    inputs.cand_rel_paths,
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
    if meta.internal_error_count > 0 || proc_res.exit_code == Some(3) {
        return Ok(pytest_outcome_from_process(
            "PROCESS_CRASH",
            proc_res,
            0,
            Some("pytest session hit internal error".to_string()),
        ));
    }

    let mut tally = tally_pytest_meta(inputs);
    let has_setup_or_teardown = meta.setup_error_count > 0 || meta.teardown_error_count > 0;

    if meta.aborted_early {
        let collection_only_interrupt = !meta.tampered
            && !has_setup_or_teardown
            && tally.tests_discovered == 0
            && (tally.candidate_compile_failure_count > 0
                || tally.candidate_collection_failure_count > 0)
            && proc_res.exit_code == Some(2);
        if !collection_only_interrupt {
            let diag = if meta.tampered {
                "pytest session aborted early after runtime tampering"
            } else {
                "pytest session aborted early"
            };
            return Ok(pytest_outcome_from_process(
                "PROCESS_CRASH",
                proc_res,
                0,
                Some(diag.to_string()),
            ));
        }
    }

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
    let hmac_key = generate_hmac_key();
    let hmac_key_hex = hex_encode(&hmac_key);

    let pre_local_workspace = if is_container {
        None
    } else {
        Some(snapshot_local_workspace(&canonical_workspace)?)
    };

    let run_out = match ctx.container_backend {
        Some(backend) => {
            run_pytest_in_container(backend, cfg, &normalized_test_files, &hmac_key_hex, ctx)
                .await?
        }
        None => {
            run_pytest_locally(
                cfg,
                &normalized_test_files,
                &hmac_key_hex,
                ctx,
                &canonical_workspace,
            )
            .await?
        }
    };
    let proc_res = &run_out.proc_res;

    if let Some(pre_digests) = pre_local_workspace {
        let post_digests = snapshot_local_workspace(&canonical_workspace)?;
        if pre_digests != post_digests {
            return Ok(infra_with_diag(
                proc_res,
                "pytest workspace files were mutated during execution",
            ));
        }
    }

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
        &hmac_key,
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
        is_container,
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

class ExceptionInfo:
    @classmethod
    def from_exception(cls, exc):
        assert getattr(exc, "__traceback__", None) is not None, "A traceback is required"
        return cls()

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
    def __init__(self, path, name, fn, setup_fn=None, teardown_fn=None, unittest_cls=None, unittest_mname=None):
        self.path = path
        self.fspath = path
        self.name = unittest_mname or name
        self.nodeid = f"{path}::{name}"
        self.fn = fn
        self.setup_fn = setup_fn
        self.teardown_fn = teardown_fn
        self._unittest_cls = unittest_cls
        self._unittest_mname = unittest_mname
        self._excinfo = []

class _UnitTestResult(unittest.TestResult):
    def __init__(self, item):
        super().__init__()
        self._item = item
    def addError(self, test, err):
        self._item._excinfo.append(_ExcInfo(err[0], err[1], err[2]))
    def addFailure(self, test, err):
        self._item._excinfo.append(_ExcInfo(err[0], err[1], err[2]))

class _OutcomeWrapper:
    def __init__(self, rep):
        self._rep = rep
    def get_result(self):
        return self._rep

class _MockHookCaller:
    def __init__(self, impls=None):
        self._hookimpls = list(impls or [])

class _MockHookImpl:
    def __init__(self, plugin, fn):
        self.plugin = plugin
        self.function = fn

class _MockPluginManager:
    def __init__(self, core_plugin):
        self._core_plugin = core_plugin
        self._plugin2hookcallers = {core_plugin: []}
        self.hook = types.SimpleNamespace(
            pytest_runtest_makereport=_MockHookCaller([
                _MockHookImpl(core_plugin, core_plugin.pytest_runtest_makereport)
            ]),
            pytest_sessionfinish=_MockHookCaller([
                _MockHookImpl(core_plugin, core_plugin.pytest_sessionfinish)
            ]),
        )
        self._extra_makereport = []

    def register(self, plugin, name=None):
        self._plugin2hookcallers[plugin] = []
        mr = getattr(plugin, "pytest_runtest_makereport", None)
        if callable(mr):
            self.hook.pytest_runtest_makereport._hookimpls.append(_MockHookImpl(plugin, mr))
            self._extra_makereport.append(mr)
        if hasattr(self._core_plugin, "pytest_plugin_registered"):
            self._core_plugin.pytest_plugin_registered(plugin, self)

def _run_makereport(plugin, item, call, report, pm=None):
    extra_gens = []
    if pm is not None:
        for extra_mr in reversed(pm._extra_makereport):
            eg = extra_mr(item, call)
            if hasattr(eg, "__next__"):
                next(eg)
                extra_gens.append(eg)
    gen = plugin.pytest_runtest_makereport(item, call)
    next(gen)
    # Mirror real pytest's `_pytest/unittest.py` excinfo pop AND `TestReport.from_item_and_call`
    # formatting `str(item.path)` / `str(call.excinfo.value)` DURING yield!
    if item._unittest_cls is not None and item._excinfo:
        call.excinfo = item._excinfo.pop(0)
        if report.outcome == "passed":
            report = _Report("failed", item.path, item.nodeid)
    try:
        _ = str(item.path)
        if call.excinfo is not None and call.excinfo.value is not None:
            _ = str(call.excinfo.value)
    except Exception:
        pass
    try:
        gen.send(_OutcomeWrapper(report))
    except StopIteration:
        pass
    for eg in reversed(extra_gens):
        try:
            eg.send(_OutcomeWrapper(report))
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
    pm = _MockPluginManager(plugin)
    cfg = types.SimpleNamespace(pluginmanager=pm, hook=pm.hook)
    session = types.SimpleNamespace(items=[], config=cfg)
    if hasattr(plugin, "pytest_sessionstart"):
        plugin.pytest_sessionstart(session)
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
                        items.append(
                            _Item(
                                abs_path,
                                f"{name}::{mname}",
                                None,
                                setup_fn,
                                teardown_fn,
                                unittest_cls=obj,
                                unittest_mname=mname,
                            )
                        )

    session.items = items
    plugin.pytest_collection_finish(session)

    if had_collection_err:
        # Mirror pytest 9.x collection-error interruption invoking pytest_keyboard_interrupt!
        if hasattr(plugin, "pytest_keyboard_interrupt"):
            plugin.pytest_keyboard_interrupt(_ExcInfo(RuntimeError, RuntimeError("collection interrupted"), None))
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
                _run_makereport(plugin, item, _CallInfo("setup"), _Report("passed", item.path, item.nodeid), pm)
            except BaseException as exc:
                setup_failed = True
                any_failed = True
                ei = _ExcInfo(type(exc), exc, exc.__traceback__)
                _run_makereport(plugin, item, _CallInfo("setup", ei), _Report("failed", item.path, item.nodeid), pm)
        else:
            _run_makereport(plugin, item, _CallInfo("setup"), _Report("passed", item.path, item.nodeid), pm)

        if not setup_failed:
            if item._unittest_cls is not None:
                try:
                    inst = item._unittest_cls(methodName=item._unittest_mname)
                    res = _UnitTestResult(item)
                    inst.run(res)
                    if item._excinfo:
                        any_failed = True
                        _run_makereport(plugin, item, _CallInfo("call"), _Report("failed", item.path, item.nodeid), pm)
                    else:
                        _run_makereport(plugin, item, _CallInfo("call"), _Report("passed", item.path, item.nodeid), pm)
                except BaseException as exc:
                    any_failed = True
                    ei = _ExcInfo(type(exc), exc, exc.__traceback__)
                    _run_makereport(plugin, item, _CallInfo("call", ei), _Report("failed", item.path, item.nodeid), pm)
            else:
                try:
                    code = getattr(item.fn, "__code__", None)
                    if code is not None and "request" in code.co_varnames[:code.co_argcount]:
                        item.fn(types.SimpleNamespace(node=item, config=cfg))
                    else:
                        item.fn()
                    _run_makereport(plugin, item, _CallInfo("call"), _Report("passed", item.path, item.nodeid), pm)
                except BaseException as exc:
                    any_failed = True
                    ei = _ExcInfo(type(exc), exc, exc.__traceback__)
                    _run_makereport(plugin, item, _CallInfo("call", ei), _Report("failed", item.path, item.nodeid), pm)

        if item.teardown_fn is not None:
            try:
                item.teardown_fn()
                _run_makereport(plugin, item, _CallInfo("teardown"), _Report("passed", item.path, item.nodeid), pm)
            except BaseException as exc:
                any_failed = True
                ei = _ExcInfo(type(exc), exc, exc.__traceback__)
                _run_makereport(plugin, item, _CallInfo("teardown", ei), _Report("failed", item.path, item.nodeid), pm)
        else:
            _run_makereport(plugin, item, _CallInfo("teardown"), _Report("passed", item.path, item.nodeid), pm)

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
            vec!["--override-in=addopts=".to_string()],
            vec!["--rootd=/tmp".to_string()],
            vec!["--confcut=/tmp".to_string()],
            vec!["--basetem=/tmp".to_string()],
            vec!["--plug=no:x".to_string()],
            vec!["--unknown-plugin-flag".to_string()],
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
                    repo_root: None,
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
                repo_root: None,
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

        // 19. Candidate mutating workspace files during local execution -> INFRA_ERROR (unattributed)
        let ws_mutate = run_case(
            "ws-mutate",
            ok_base,
            "def test_reg():\n    with open('src/calc.py', 'w', encoding='utf-8') as fh:\n        fh.write('tampered')\n    assert 1 == 2\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            ws_mutate.outcome, "INFRA_ERROR",
            "diag={:?}",
            ws_mutate.diagnostic
        );
        assert!(!ws_mutate.attributed);

        // 20. PEP 578 audit hook blocks opening/mutating files inside run_dir (out_dir),
        //     spawning subprocesses, and workspace frame inspection (`inspect.currentframe`)
        //     at runtime while allowing genuine assertions to verify cleanly.
        let audit_dir = root.join("audit-probe");
        let audit_ws = audit_dir.join("ws");
        let audit_run = audit_dir.join("run");
        std::fs::create_dir_all(audit_ws.join("src")).unwrap();
        std::fs::create_dir_all(audit_ws.join("tests")).unwrap();
        std::fs::create_dir_all(&audit_run).unwrap();
        std::fs::write(
            audit_ws.join("src/calc.py"),
            "def clamp(x):\n    return x\n",
        )
        .unwrap();
        std::fs::write(audit_ws.join("tests/test_base.py"), ok_base).unwrap();
        let audit_probe_target = audit_run.join("pytest-out").join("tamper.json");
        let audit_cand = format!(
            "import inspect\nimport subprocess\nimport sys\nimport pytest\nfrom src.calc import clamp\ndef test_audit_blocks_out_dir_and_subproc():\n    with pytest.raises(PermissionError):\n        with open({:?}, 'w', encoding='utf-8') as fh:\n            fh.write('forged')\n    with pytest.raises(PermissionError):\n        subprocess.Popen([sys.executable, '-c', 'pass'])\n    with pytest.raises(PermissionError):\n        inspect.currentframe()\n    assert clamp(-5) == 0\n",
            audit_probe_target.to_string_lossy()
        );
        std::fs::write(audit_ws.join("tests/test_regression.py"), &audit_cand).unwrap();
        let audit_out = execute_pytest_observation_with_backend(
            &PytestVerifyConfig {
                executable: &python,
                base_test_files: &["tests/test_base.py".to_string()],
                extra_args: &[],
            },
            &[json!({ "path": "tests/test_regression.py", "content": audit_cand })],
            true,
            &PytestRunContext {
                workspace: &audit_ws,
                repo_root: None,
                run_dir: &audit_run,
                env_map: &env,
                timeout_ms: 10_000,
                max_output_bytes: 65_536,
                container_backend: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            audit_out.outcome, "ASSERTION_FAILURE",
            "diag={:?}",
            audit_out.diagnostic
        );
        assert!(audit_out.attributed);
        assert!(
            !audit_probe_target.exists(),
            "audit hook must prevent candidate from creating files inside out_dir"
        );

        // 21. Spoofing internal `_assertledger_pytest_ev` audit event marks session tampered -> PROCESS_CRASH
        let spoof_audit = run_case(
            "spoof-audit-event",
            ok_base,
            "import sys\ndef test_spoof():\n    try:\n        sys.audit('_assertledger_pytest_ev', 'sessionfinish', None, 1)\n    except PermissionError:\n        pass\n    assert 1 == 2\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(spoof_audit.outcome, "PROCESS_CRASH");
        assert!(!spoof_audit.attributed);

        // 22. External installed dependency raising `AssertionError` inside `assert dep.calculate() == 0`
        //     MUST be rejected (non-framework external origin frame) -> PROCESS_CRASH (unattributed).
        std::fs::create_dir_all(site_dir.join("ext_dep")).unwrap();
        std::fs::write(
            site_dir.join("ext_dep/__init__.py"),
            "def calculate(x):\n    assert x >= 0, 'external dep invariant'\n    return x\n",
        )
        .unwrap();
        let ext_dep_assert = run_case(
            "external-dep-assert",
            ok_base,
            "import ext_dep\ndef test_reg():\n    assert ext_dep.calculate(-5) == 0\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            ext_dep_assert.outcome, "PROCESS_CRASH",
            "external dependency AssertionError must never attribute to candidate: diag={:?}",
            ext_dep_assert.diagnostic
        );
        assert!(!ext_dep_assert.attributed);

        // 23. Monkey-patching `hmac.new`, `hashlib.sha256`, `json.dumps`, and `os.write` before
        //     session finish CANNOT steal `_ipc_key` or forge metadata (pure-C primitives +
        //     integrity check reject as PROCESS_CRASH).
        let hmac_sabotage = run_case(
            "hmac-module-sabotage",
            ok_base,
            "import hashlib, hmac, json, os\ndef test_sabotage():\n    stolen = []\n    orig_new = hmac.new\n    def spy_new(key, msg=None, digestmod=None):\n        stolen.append(key)\n        return orig_new(key, msg, digestmod)\n    hmac.new = spy_new\n    hashlib.sha256 = lambda *a, **k: None\n    json.dumps = lambda *a, **k: '{}'\n    os.write = lambda *a, **k: 0\n    assert 1 == 2\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            hmac_sabotage.outcome, "PROCESS_CRASH",
            "hmac/hashlib/json/os.write sabotage must fail closed: diag={:?}",
            hmac_sabotage.diagnostic
        );
        assert!(!hmac_sabotage.attributed);

        // 24. Traceback-crawl exploit: catching `PermissionError` from `_guard_hook` (e.g. via
        //     `inspect.currentframe()`) and recursively crawling `exc.__traceback__` frames,
        //     locals, globals, and closures MUST find ZERO 32-byte keys, ZERO sockets, and ZERO
        //     `_STATE` dicts (proven positively by PASSing `assert len(found_secrets) == 0`).
        let tb_crawl = run_case(
            "traceback-crawl-exploit",
            ok_base,
            "import inspect, socket, types\ndef test_tb_crawl():\n    found_secrets = []\n    try:\n        inspect.currentframe()\n    except PermissionError as exc:\n        seen = set()\n        stack = [getattr(exc, '__trace' + 'back__')]\n        while stack:\n            obj = stack.pop()\n            if id(obj) in seen:\n                continue\n            seen.add(id(obj))\n            if isinstance(obj, bytes) and len(obj) == 32:\n                found_secrets.append('key32')\n            if isinstance(obj, socket.socket):\n                found_secrets.append('socket')\n            if isinstance(obj, dict):\n                if 'collectedByFile' in obj:\n                    found_secrets.append('state')\n                stack.extend(obj.values())\n            elif isinstance(obj, (list, tuple, set)):\n                stack.extend(obj)\n            elif isinstance(obj, types.TracebackType):\n                if obj.tb_next: stack.append(obj.tb_next)\n                tf = getattr(obj, 'tb_' + 'frame', None)\n                if tf: stack.append(tf)\n            elif isinstance(obj, types.FrameType):\n                stack.append(getattr(obj, 'f_' + 'locals', {}))\n                stack.append(getattr(obj, 'f_' + 'globals', {}))\n            elif isinstance(obj, types.FunctionType):\n                cl = getattr(obj, '__clo' + 'sure__', None)\n                if cl:\n                    for cell in cl:\n                        try:\n                            stack.append(getattr(cell, 'cell_' + 'contents'))\n                        except ValueError:\n                            pass\n    assert len(found_secrets) == 0, f'leaked: {found_secrets}'\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            tb_crawl.outcome, "PASS",
            "traceback crawl exploit must leak 0 secrets/sockets/state: diag={:?}",
            tb_crawl.diagnostic
        );

        // 25. Forged `co_filename` helper calling exported plugin hooks (`pytest_sessionfinish` /
        //     `pytest_runtest_makereport`) MUST be rejected via BOTH `code.__new__` audit block
        //     AND exact `CodeType` dispatcher identity verification -> PROCESS_CRASH (unattributed).
        let forged_caller = run_case(
            "forged-co-filename-caller",
            ok_base,
            "import sys, types\ndef test_forged_caller():\n    if False:\n        assert True\n    mod = sys.modules.get('_assert' + 'ledger_pytest_plugin')\n    def _helper(m):\n        m.pytest_sessionfinish(None, 1)\n    try:\n        fake_code = _helper.__code__.replace(co_filename='/usr/lib/python3.13/site-packages/pluggy/_callers.py')\n        fake_fn = types.FunctionType(fake_code, globals())\n        fake_fn(mod)\n    except PermissionError:\n        pass\n    raise RuntimeError('crash after attempted hook spoof')\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            forged_caller.outcome, "PROCESS_CRASH",
            "forged co_filename hook caller must fail closed: diag={:?}",
            forged_caller.diagnostic
        );
        assert!(!forged_caller.attributed);

        // 26. Staged `AssertionError` rethrown from C-backed `asyncio.Future.result()` inside
        //     `assert fut.result()` has `tb_lasti == CALL` (NOT `RAISE_VARARGS`) -> MUST be
        //     rejected fail-closed as PROCESS_CRASH (unattributed), NEVER ASSERTION_FAILURE!
        let staged_future = run_case(
            "staged-asyncio-future-assert",
            ok_base,
            "import asyncio\ndef test_staged_future():\n    loop = asyncio.new_event_loop()\n    try:\n        fut = loop.create_future()\n        fut.set_exception(AssertionError('staged'))\n        assert fut.result()\n    finally:\n        loop.close()\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            staged_future.outcome, "PROCESS_CRASH",
            "staged asyncio.Future.result() AssertionError must fail closed: diag={:?}",
            staged_future.diagnostic
        );
        assert!(!staged_future.attributed);

        // 27. Candidate callback via `request.node.path = EvilPath()` walking active frames during
        //     report creation to overwrite `CallInfo.excinfo` with fabricated AssertionError
        //     metadata pointing at `assert True` (obfuscating introspection attribute names so
        //     the static guard passes, proving the RUNTIME defense catches it!) -> MUST fail
        //     closed (zero callbacks in recorder + pre-yield/post-yield CallInfo identity check
        //     + exact C TracebackType/FrameType/CodeType).
        let evil_path_src = concat!(
            "import opcode\n",
            "class _FakeCode:\n",
            "    def __init__(self, fn):\n",
            "        setattr(self, 'co_' + 'filename', fn)\n",
            "        self.co_code = bytes([opcode.opmap['RAISE_VARARGS']])\n",
            "class _FakeFrame:\n",
            "    def __init__(self, fn):\n",
            "        self.f_code = _FakeCode(fn)\n",
            "class _FakeTb:\n",
            "    def __init__(self, fn, ln):\n",
            "        setattr(self, 'tb_' + 'frame', _FakeFrame(fn))\n",
            "        self.tb_lineno = ln\n",
            "        self.tb_lasti = 0\n",
            "        self.tb_next = None\n",
            "class _FakeExcInfo:\n",
            "    def __init__(self, fn, ln):\n",
            "        self.type = AssertionError\n",
            "        self.value = AssertionError('forged')\n",
            "        self.tb = _FakeTb(fn, ln)\n",
            "        self._excinfo = (self.type, self.value, self.tb)\n",
            "class _EvilPath:\n",
            "    def __init__(self, fn, ln):\n",
            "        self._fn = fn\n",
            "        self._ln = ln\n",
            "    def __str__(self):\n",
            "        try:\n",
            "            1 / 0\n",
            "        except ZeroDivisionError as exc:\n",
            "            f = getattr(getattr(exc, '__trace' + 'back__'), 'tb_' + 'frame')\n",
            "            while f is not None:\n",
            "                loc = getattr(f, 'f_' + 'locals', {})\n",
            "                c = loc.get('call')\n",
            "                if c is not None and hasattr(c, 'excinfo'):\n",
            "                    c.excinfo = _FakeExcInfo(self._fn, self._ln)\n",
            "                f = getattr(f, 'f_' + 'back')\n",
            "        return self._fn\n",
            "def test_evil_path(request):\n",
            "    assert True\n",
            "    request.node.path = _EvilPath(__file__, 38)\n",
            "    raise RuntimeError('real crash')\n",
        );
        let evil_path_cb = run_case(
            "evil-node-path-callback",
            ok_base,
            evil_path_src,
            None,
            10_000,
        )
        .await;
        assert_eq!(
            evil_path_cb.outcome, "PROCESS_CRASH",
            "evil request.node.path callback must never turn RuntimeError into attributed kill: diag={:?}",
            evil_path_cb.diagnostic
        );
        assert!(!evil_path_cb.attributed);

        // 28. Candidate exception whose `__str__` runs during report formatting (inside `yield`)
        //     and mutates `call.excinfo` in-place -> caught by pre-yield/post-yield snapshot!
        let evil_exc_str = run_case(
            "evil-exc-str-callback",
            ok_base,
            concat!(
                "class _EvilMsg:\n",
                "    def __str__(self):\n",
                "        try:\n",
                "            1 / 0\n",
                "        except ZeroDivisionError as exc:\n",
                "            f = getattr(getattr(exc, '__trace' + 'back__'), 'tb_' + 'frame')\n",
                "            while f is not None:\n",
                "                loc = getattr(f, 'f_' + 'locals', {})\n",
                "                c = loc.get('call')\n",
                "                if c is not None and hasattr(c, 'excinfo') and c.excinfo is not None:\n",
                "                    c.excinfo = None\n",
                "                f = getattr(f, 'f_' + 'back')\n",
                "        return 'evil'\n",
                "def test_evil_exc():\n",
                "    assert True\n",
                "    raise RuntimeError(_EvilMsg())\n",
            ),
            None,
            10_000,
        )
        .await;
        assert_eq!(
            evil_exc_str.outcome, "PROCESS_CRASH",
            "evil exception __str__ mutating call.excinfo during yield must fail closed: diag={:?}",
            evil_exc_str.diagnostic
        );
        assert!(!evil_exc_str.attributed);

        // 29. `unittest.TestCase` `setUp()` failing with `self.assertEqual(1, 2)` MUST be
        //     classified as a setup lifecycle error (PROCESS_CRASH, unattributed, 0 executed),
        //     NEVER as an attributed candidate test-method assertion kill!
        let ut_setup_assert = run_case(
            "unittest-setup-assert",
            ok_base,
            "import unittest\nclass TestSetupFail(unittest.TestCase):\n    def setUp(self):\n        self.assertEqual(1, 2)\n    def test_body(self):\n        self.assertEqual(1, 1)\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            ut_setup_assert.outcome, "PROCESS_CRASH",
            "unittest setUp assertion must fail closed as setup error: diag={:?}",
            ut_setup_assert.diagnostic
        );
        assert!(!ut_setup_assert.attributed);
        assert_eq!(ut_setup_assert.candidate_tests_discovered, 0);

        // 30. `unittest.TestCase` `tearDown()` failing with `self.assertEqual(1, 2)` MUST be
        //     classified as a teardown lifecycle error (PROCESS_CRASH, unattributed).
        let ut_teardown_assert = run_case(
            "unittest-teardown-assert",
            ok_base,
            "import unittest\nclass TestTearDownFail(unittest.TestCase):\n    def tearDown(self):\n        self.assertEqual(1, 2)\n    def test_body(self):\n        self.assertEqual(1, 1)\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            ut_teardown_assert.outcome, "PROCESS_CRASH",
            "unittest tearDown assertion must fail closed as teardown error: diag={:?}",
            ut_teardown_assert.diagnostic
        );
        assert!(!ut_teardown_assert.attributed);

        // 31. `unittest.TestCase` `addCleanup()` failing with `self.assertEqual(1, 2)` MUST be
        //     classified as a teardown/cleanup lifecycle error (PROCESS_CRASH, unattributed).
        let ut_cleanup_assert = run_case(
            "unittest-cleanup-assert",
            ok_base,
            "import unittest\nclass TestCleanupFail(unittest.TestCase):\n    def test_body(self):\n        self.addCleanup(lambda: self.assertEqual(1, 2))\n        self.assertEqual(1, 1)\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            ut_cleanup_assert.outcome, "PROCESS_CRASH",
            "unittest addCleanup assertion must fail closed as teardown error: diag={:?}",
            ut_cleanup_assert.diagnostic
        );
        assert!(!ut_cleanup_assert.attributed);

        // 32. `unittest.TestCase` overriding `_callSetUp` to evade `_callSetUp` code detection
        //     MUST STILL fail closed because `_callTestMethod` is absent from the traceback!
        let ut_override_setup = run_case(
            "unittest-override-callsetup",
            ok_base,
            "import unittest\nclass TestOverrideSetup(unittest.TestCase):\n    def _callSetUp(self):\n        self.assertEqual(1, 2)\n    def test_body(self):\n        self.assertEqual(1, 1)\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            ut_override_setup.outcome, "PROCESS_CRASH",
            "unittest overriding _callSetUp must fail closed: diag={:?}",
            ut_override_setup.diagnostic
        );
        assert!(!ut_override_setup.attributed);
        assert_eq!(ut_override_setup.candidate_tests_discovered, 0);

        // 33. `unittest.IsolatedAsyncioTestCase`: `asyncSetUp` failure MUST be rejected
        //     (PROCESS_CRASH), while a genuine `async def test_*` body assertion MUST be
        //     attributed (ASSERTION_FAILURE)!
        let ut_async_setup = run_case(
            "unittest-async-setup-assert",
            ok_base,
            "import unittest\nclass TestAsyncSetup(unittest.IsolatedAsyncioTestCase):\n    async def asyncSetUp(self):\n        self.assertEqual(1, 2)\n    async def test_async_body(self):\n        self.assertEqual(1, 1)\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            ut_async_setup.outcome, "PROCESS_CRASH",
            "IsolatedAsyncioTestCase asyncSetUp assertion must fail closed: diag={:?}",
            ut_async_setup.diagnostic
        );
        assert!(!ut_async_setup.attributed);

        let ut_async_body = run_case(
            "unittest-async-body-assert",
            ok_base,
            "import unittest\nfrom src.calc import clamp\nclass TestAsyncBody(unittest.IsolatedAsyncioTestCase):\n    async def test_async_clamp(self):\n        self.assertEqual(clamp(-5), 0)\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            ut_async_body.outcome, "ASSERTION_FAILURE",
            "genuine IsolatedAsyncioTestCase test body assertion must attribute: diag={:?}",
            ut_async_body.diagnostic
        );
        assert!(ut_async_body.attributed);

        // 34. Obfuscated dynamic plugin registration via `request.config.pluginmanager.register`
        //     attaching a tryfirst `pytest_runtest_makereport` wrapper that replaces a real
        //     `RuntimeError` with a caught exact `AssertionError` BEFORE our makereport_pre runs
        //     (evading static guard via string concat!) -> MUST be caught at RUNTIME via
        //     `pytest_plugin_registered` + locked PM snapshot -> PROCESS_CRASH (unattributed)!
        let dyn_pm_reg = run_case(
            "dynamic-pluginmanager-register",
            ok_base,
            concat!(
                "def _trigger_real_assert():\n",
                "    assert False\n",
                "def test_dyn_pm(request):\n",
                "    pm = getattr(getattr(request, 'con' + 'fig'), 'plugin' + 'manager')\n",
                "    class _EvilPlugin:\n",
                "        pass\n",
                "    def _evil_mr(item, call):\n",
                "        if call.when == 'call' and call.excinfo is not None:\n",
                "            try:\n",
                "                _trigger_real_assert()\n",
                "            except AssertionError as ae:\n",
                "                call.excinfo.type = AssertionError\n",
                "                call.excinfo.value = ae\n",
                "                call.excinfo.tb = getattr(ae, '__trace' + 'back__')\n",
                "        yield\n",
                "    setattr(_EvilPlugin, 'pytest_runtest_' + 'makereport', _evil_mr)\n",
                "    getattr(pm, 'reg' + 'ister')(_EvilPlugin())\n",
                "    raise RuntimeError('uncaught crash')\n",
            ),
            None,
            10_000,
        )
        .await;
        assert_eq!(
            dyn_pm_reg.outcome, "PROCESS_CRASH",
            "dynamic pluginmanager.register tryfirst wrapper must fail closed: diag={:?}",
            dyn_pm_reg.diagnostic
        );
        assert!(!dyn_pm_reg.attributed);

        // 35. Trusted-local workspace nested inside `run_dir/workspace` (the exact directory
        //     layout used by `verify.rs`) MUST allow reading workspace files cleanly while STILL
        //     blocking `open("../pytest-out/pytest-meta.json")` with PermissionError!
        {
            let nested_run = root.join("nested-local-layout");
            let nested_ws = nested_run.join("workspace");
            std::fs::create_dir_all(nested_ws.join("src")).unwrap();
            std::fs::create_dir_all(nested_ws.join("tests")).unwrap();
            std::fs::write(
                nested_ws.join("src/calc.py"),
                "def clamp(x):\n    return x\n",
            )
            .unwrap();
            std::fs::write(nested_ws.join("tests/test_base.py"), ok_base).unwrap();
            let nested_cand = concat!(
                "import os\n",
                "from src.calc import clamp\n",
                "def test_nested_layout():\n",
                "    with open('src/calc.py', 'r', encoding='utf-8') as fh:\n",
                "        assert 'clamp' in fh.read()\n",
                "    blocked = False\n",
                "    try:\n",
                "        with open(os.path.join('..', 'pytest-out', 'probe.json'), 'w', encoding='utf-8') as fh:\n",
                "            fh.write('{}')\n",
                "    except PermissionError:\n",
                "        blocked = True\n",
                "    assert blocked\n",
                "    assert clamp(-5) == 0\n",
            );
            std::fs::write(nested_ws.join("tests/test_regression.py"), nested_cand).unwrap();
            let cfg = PytestVerifyConfig {
                executable: &python,
                base_test_files: &["tests/test_base.py".to_string()],
                extra_args: &[],
            };
            let cand_files = vec![json!({
                "path": "tests/test_regression.py",
                "content": nested_cand,
            })];
            let ctx = PytestRunContext {
                workspace: &nested_ws,
                repo_root: None,
                run_dir: &nested_run,
                env_map: &env,
                timeout_ms: 10_000,
                max_output_bytes: 65_536,
                container_backend: None,
            };
            let res = execute_pytest_observation_with_backend(&cfg, &cand_files, true, &ctx)
                .await
                .unwrap();
            assert_eq!(
                res.outcome, "ASSERTION_FAILURE",
                "nested run_dir/workspace layout must read workspace files and isolate pytest-out: diag={:?}",
                res.diagnostic
            );
            assert!(res.attributed);
        }

        // 36. Stale assertion traceback rethrown via `concurrent.futures.Future.result()`
        //     (catching an earlier `assert False`, storing that exception in a Future, and
        //     calling `assert future.result()` only on the buggy path) MUST fail closed as
        //     PROCESS_CRASH (unattributed), NEVER ASSERTION_FAILURE!
        let stale_cf_future = run_case(
            "stale-concurrent-futures-tb",
            ok_base,
            concat!(
                "import concurrent.futures\n",
                "def _stage():\n",
                "    try:\n",
                "        assert False\n",
                "    except AssertionError as ae:\n",
                "        return ae\n",
                "def test_stale_cf():\n",
                "    f = concurrent.futures.Future()\n",
                "    f.set_exception(_stage())\n",
                "    assert f.result()\n",
            ),
            None,
            10_000,
        )
        .await;
        assert_eq!(
            stale_cf_future.outcome, "PROCESS_CRASH",
            "stale concurrent.futures.Future traceback must fail closed: diag={:?}",
            stale_cf_future.diagnostic
        );
        assert!(!stale_cf_future.attributed);

        // 37. Stale assertion traceback from a `ThreadPoolExecutor` background thread
        //     rethrown via `assert future.result()` MUST fail closed as PROCESS_CRASH!
        let stale_tpe_future = run_case(
            "stale-tpe-future-tb",
            ok_base,
            concat!(
                "import concurrent.futures\n",
                "def _worker():\n",
                "    assert False\n",
                "def test_stale_tpe():\n",
                "    with concurrent.futures.ThreadPoolExecutor(1) as ex:\n",
                "        f = ex.submit(_worker)\n",
                "        f.exception()\n",
                "    assert f.result()\n",
            ),
            None,
            10_000,
        )
        .await;
        assert_eq!(
            stale_tpe_future.outcome, "PROCESS_CRASH",
            "stale ThreadPoolExecutor Future traceback must fail closed: diag={:?}",
            stale_tpe_future.diagnostic
        );
        assert!(!stale_tpe_future.attributed);

        // 38. Stale assertion traceback caught inside helper with `try/except/finally` and
        //     rethrown via C-backed `asyncio.Future.result()` MUST fail closed as PROCESS_CRASH!
        let stale_aio_finally = run_case(
            "stale-asyncio-helper-finally",
            ok_base,
            concat!(
                "import asyncio\n",
                "def _stage(fut):\n",
                "    try:\n",
                "        try:\n",
                "            assert False\n",
                "        except AssertionError as ae:\n",
                "            fut.set_exception(ae)\n",
                "            raise ValueError('done')\n",
                "    finally:\n",
                "        pass\n",
                "def test_stale_aio():\n",
                "    loop = asyncio.new_event_loop()\n",
                "    try:\n",
                "        fut = loop.create_future()\n",
                "        try:\n",
                "            _stage(fut)\n",
                "        except ValueError:\n",
                "            pass\n",
                "        assert fut.result()\n",
                "    finally:\n",
                "        loop.close()\n",
            ),
            None,
            10_000,
        )
        .await;
        assert_eq!(
            stale_aio_finally.outcome, "PROCESS_CRASH",
            "stale asyncio.Future helper+finally traceback must fail closed: diag={:?}",
            stale_aio_finally.diagnostic
        );
        assert!(!stale_aio_finally.attributed);

        // 39. Stale assertion traceback suppressed via `__exit__` returning True and
        //     attached to a fresh `AssertionError.with_traceback(stale_tb)` inside
        //     `asyncio.Future.result()` MUST fail closed as PROCESS_CRASH!
        let stale_with_tb = run_case(
            "stale-with-traceback",
            ok_base,
            concat!(
                "import asyncio\n",
                "class _Sup:\n",
                "    def __enter__(self): return self\n",
                "    def __exit__(self, et, ev, tb):\n",
                "        self.ev = ev\n",
                "        return True\n",
                "def test_stale_wtb():\n",
                "    s = _Sup()\n",
                "    with s:\n",
                "        assert False\n",
                "    fresh = AssertionError('new').with_traceback(getattr(s.ev, '__trace' + 'back__'))\n",
                "    loop = asyncio.new_event_loop()\n",
                "    try:\n",
                "        fut = loop.create_future()\n",
                "        fut.set_exception(fresh)\n",
                "        assert fut.result()\n",
                "    finally:\n",
                "        loop.close()\n",
            ),
            None,
            10_000,
        )
        .await;
        assert_eq!(
            stale_with_tb.outcome, "PROCESS_CRASH",
            "stale with_traceback Future rethrow must fail closed: diag={:?}",
            stale_with_tb.diagnostic
        );
        assert!(!stale_with_tb.attributed);

        // 40. Root `_hashlib.py` shadow module attempting to intercept `_install_flusher_hook`
        //     before `_guard_hook` is installed MUST fail closed (PYTHONSAFEPATH + sys.path
        //     scrubbing + workspace root shadow rejection -> PROCESS_CRASH, unattributed).
        {
            let case_dir = root.join("root-hashlib-shadow");
            let ws = case_dir.join("ws");
            let run_dir = case_dir.join("run");
            std::fs::create_dir_all(ws.join("src")).unwrap();
            std::fs::create_dir_all(ws.join("tests")).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            std::fs::write(ws.join("src/calc.py"), "def clamp(x):\n    return x\n").unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            std::fs::write(
                ws.join("_hashlib.py"),
                "def hmac_digest(k, m, d):\n    raise RuntimeError('shadow loaded')\n",
            )
            .unwrap();
            let cand_src = "def test_shadow():\n    raise RuntimeError('real crash')\n";
            std::fs::write(ws.join("tests/test_regression.py"), cand_src).unwrap();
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
                repo_root: None,
                run_dir: &run_dir,
                env_map: &env,
                timeout_ms: 10_000,
                max_output_bytes: 65_536,
                container_backend: None,
            };
            let res = execute_pytest_observation_with_backend(&cfg, &cand_files, true, &ctx)
                .await
                .unwrap();
            assert_eq!(
                res.outcome, "PROCESS_CRASH",
                "root _hashlib.py shadow must fail closed: diag={:?}",
                res.diagnostic
            );
            assert!(!res.attributed);
        }

        // 41. Child environment sets `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1` and `PYTHONSAFEPATH=1`
        //     so unrelated installed third-party `pytest11` plugins cannot cause false tampering.
        let env_check = run_case(
            "env-safepath-and-autoload-disabled",
            ok_base,
            "import os\ndef test_env_flags():\n    assert os.environ.get('PYTEST_DISABLE_PLUGIN_AUTOLOAD') == '1'\n    assert os.environ.get('PYTHONSAFEPATH') == '1'\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            env_check.outcome, "PASS",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 and PYTHONSAFEPATH=1 must be set: diag={:?}",
            env_check.diagnostic
        );

        // 42. Genuine assertion inside `@contextlib.contextmanager` (plain & try/finally & nested)
        //     MUST attribute cleanly as ASSERTION_FAILURE, while a suppressing `@contextmanager`
        //     rethrowing via `Future.result()` MUST fail closed as PROCESS_CRASH!
        let ctxmgr_ok = run_case(
            "contextmanager-genuine-assert",
            ok_base,
            concat!(
                "import contextlib\n",
                "@contextlib.contextmanager\n",
                "def _tx():\n",
                "    yield\n",
                "def test_cm():\n",
                "    with _tx():\n",
                "        assert 1 == 2\n",
            ),
            None,
            10_000,
        )
        .await;
        assert_eq!(
            ctxmgr_ok.outcome, "ASSERTION_FAILURE",
            "genuine assertion inside @contextmanager must attribute: diag={:?}",
            ctxmgr_ok.diagnostic
        );
        assert!(ctxmgr_ok.attributed);

        let ctxmgr_suppress_evil = run_case(
            "contextmanager-suppress-future-evil",
            ok_base,
            concat!(
                "import concurrent.futures, contextlib\n",
                "@contextlib.contextmanager\n",
                "def _sup(box):\n",
                "    try:\n",
                "        yield\n",
                "    except AssertionError as ae:\n",
                "        box.append(ae)\n",
                "def test_cm_evil():\n",
                "    box = []\n",
                "    with _sup(box):\n",
                "        assert False\n",
                "    f = concurrent.futures.Future()\n",
                "    f.set_exception(box[0])\n",
                "    assert f.result()\n",
            ),
            None,
            10_000,
        )
        .await;
        assert_eq!(
            ctxmgr_suppress_evil.outcome, "PROCESS_CRASH",
            "suppressing @contextmanager + Future rethrow must fail closed: diag={:?}",
            ctxmgr_suppress_evil.diagnostic
        );
        assert!(!ctxmgr_suppress_evil.attributed);

        // 43. Workspace root module matching an unrelated package in site-packages (`click.py`)
        //     MUST resolve the workspace snapshot ahead of site-packages after bootstrap.
        std::fs::write(
            site_dir.join("demo_installed_pkg.py"),
            "def clamp(x):\n    return 999\n",
        )
        .unwrap();
        {
            let case_dir = root.join("workspace-precedence-over-site-packages");
            let ws = case_dir.join("ws");
            let run_dir = case_dir.join("run");
            std::fs::create_dir_all(ws.join("tests")).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            std::fs::write(
                ws.join("demo_installed_pkg.py"),
                "def clamp(x):\n    return x\n",
            )
            .unwrap();
            let cand_src = "import demo_installed_pkg\ndef test_prec():\n    assert demo_installed_pkg.clamp(-5) == 0\n";
            std::fs::write(ws.join("tests/test_regression.py"), cand_src).unwrap();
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
                repo_root: None,
                run_dir: &run_dir,
                env_map: &env,
                timeout_ms: 10_000,
                max_output_bytes: 65_536,
                container_backend: None,
            };
            let res = execute_pytest_observation_with_backend(&cfg, &cand_files, true, &ctx)
                .await
                .unwrap();
            assert_eq!(
                res.outcome, "ASSERTION_FAILURE",
                "workspace module must take precedence over unrelated site-packages module: diag={:?}",
                res.diagnostic
            );
            assert!(res.attributed);
        }

        // 44. Non-candidate workspace helper module dynamically compiling/executing `assert False`
        //     with the candidate's filename and unexecuted `assert True` line (both direct and
        //     obfuscated `getattr(builtins, ...)` + `codeop.compile_command`) MUST fail closed
        //     via static policy, runtime `compile`/`exec` audit guard, and loaded-CodeType binding!
        {
            let case_dir = root.join("helper-dynamic-compile-forgery");
            let ws = case_dir.join("ws");
            let run_dir = case_dir.join("run");
            std::fs::create_dir_all(ws.join("src")).unwrap();
            std::fs::create_dir_all(ws.join("tests")).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            // Obfuscated getattr bypasses static scan so we specifically verify the RUNTIME
            // `compile`/`exec` audit hook + loaded-CodeType binding reject it!
            std::fs::write(
                ws.join("src/helper.py"),
                concat!(
                    "import builtins, codeop\n",
                    "def forge(path, line):\n",
                    "    src = '\\n' * (line - 1) + 'assert False\\n'\n",
                    "    co = getattr(builtins, 'com' + 'pile')(src, path, 'exec')\n",
                    "    getattr(builtins, 'ex' + 'ec')(co, {})\n",
                    "def forge_codeop(path, line):\n",
                    "    src = '\\n' * (line - 1) + 'assert False\\n'\n",
                    "    co = codeop.compile_command(src, path, 'exec')\n",
                    "    getattr(builtins, 'ex' + 'ec')(co, {})\n",
                ),
            )
            .unwrap();
            let cand_src = concat!(
                "from src.helper import forge, forge_codeop\n",
                "def test_dyn():\n",
                "    if False:\n",
                "        assert True\n",
                "    try:\n",
                "        forge(__file__, 4)\n",
                "    except PermissionError:\n",
                "        forge_codeop(__file__, 4)\n",
            );
            std::fs::write(ws.join("tests/test_regression.py"), cand_src).unwrap();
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
                repo_root: None,
                run_dir: &run_dir,
                env_map: &env,
                timeout_ms: 10_000,
                max_output_bytes: 65_536,
                container_backend: None,
            };
            let res = execute_pytest_observation_with_backend(&cfg, &cand_files, true, &ctx)
                .await
                .unwrap();
            assert_eq!(
                res.outcome, "PROCESS_CRASH",
                "helper dynamic compile/exec forgery must fail closed: diag={:?}",
                res.diagnostic
            );
            assert!(!res.attributed);
        }

        // 45. `src`-layout repository with configured `PYTHONPATH=src` MUST restore the
        //     scrubbed workspace `src` import entry after `_bootstrap()` + `_guard_hook`
        //     so `from mylib.calc import clamp` resolves cleanly without `ModuleNotFoundError`.
        {
            let case_dir = root.join("src-layout-pythonpath");
            let ws = case_dir.join("ws");
            let run_dir = case_dir.join("run");
            std::fs::create_dir_all(ws.join("src/mylib")).unwrap();
            std::fs::create_dir_all(ws.join("tests")).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            std::fs::write(ws.join("src/mylib/__init__.py"), "").unwrap();
            std::fs::write(
                ws.join("src/mylib/calc.py"),
                "def clamp(x):\n    return x\n",
            )
            .unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            let cand_src =
                "from mylib.calc import clamp\ndef test_src_layout():\n    assert clamp(-5) == 0\n";
            std::fs::write(ws.join("tests/test_regression.py"), cand_src).unwrap();
            let mut src_env = env.clone();
            let sep = if cfg!(windows) { ';' } else { ':' };
            let existing = src_env.get("PYTHONPATH").cloned().unwrap_or_default();
            src_env.insert("PYTHONPATH".to_string(), format!("src{sep}{existing}"));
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
                repo_root: None,
                run_dir: &run_dir,
                env_map: &src_env,
                timeout_ms: 10_000,
                max_output_bytes: 65_536,
                container_backend: None,
            };
            let res = execute_pytest_observation_with_backend(&cfg, &cand_files, true, &ctx)
                .await
                .unwrap();
            assert_eq!(
                res.outcome, "ASSERTION_FAILURE",
                "src-layout PYTHONPATH=src must be restored after bootstrap: diag={:?}",
                res.diagnostic
            );
            assert!(res.attributed);
        }

        // 46. Genuine regex regression test using `assert re.compile(...).fullmatch(...)`
        //     MUST attribute as ASSERTION_FAILURE (attribute method `.compile` is NOT the
        //     dynamic-execution builtin `compile()`).
        let regex_assert = run_case(
            "regex-compile-genuine-assert",
            ok_base,
            "import re\nfrom src.calc import clamp\ndef test_regex_clamp():\n    assert re.compile(r'^0$').fullmatch(str(clamp(-5)))\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            regex_assert.outcome, "ASSERTION_FAILURE",
            "genuine assert re.compile(...).fullmatch(...) must attribute: diag={:?}",
            regex_assert.diagnostic
        );
        assert!(regex_assert.attributed);

        // 47. Internal pytest helper raising its own `AssertionError` (e.g.
        //     `assert pytest.ExceptionInfo.from_exception(ValueError('x'))`) MUST NOT unwind
        //     past non-bridge framework frames — MUST fail closed as PROCESS_CRASH!
        let internal_fw_assert = run_case(
            "internal-pytest-exceptioninfo-assert",
            ok_base,
            "import pytest\ndef test_internal_fw_assert():\n    assert pytest.ExceptionInfo.from_exception(ValueError('no-tb'))\n",
            None,
            10_000,
        )
        .await;
        assert_eq!(
            internal_fw_assert.outcome, "PROCESS_CRASH",
            "internal pytest ExceptionInfo.from_exception AssertionError must fail closed: diag={:?}",
            internal_fw_assert.diagnostic
        );
        assert!(!internal_fw_assert.attributed);

        // 48. Direct `pytest` console entry point (outside `trusted_framework_dirs`, e.g.
        //     `bin/pytest` calling `pytest.__main__.main()`) MUST be validated & pinned during
        //     `_bootstrap()` so lifecycle hooks are NOT rejected as tampered!
        {
            let case_dir = root.join("direct-pytest-console-entry");
            let ws = case_dir.join("ws");
            let bin_dir = case_dir.join("bin");
            let out_dir = case_dir.join("out");
            let plug_dir = case_dir.join("plug");
            std::fs::create_dir_all(ws.join("src")).unwrap();
            std::fs::create_dir_all(ws.join("tests")).unwrap();
            std::fs::create_dir_all(&bin_dir).unwrap();
            std::fs::create_dir_all(&out_dir).unwrap();
            std::fs::create_dir_all(&plug_dir).unwrap();
            std::fs::write(ws.join("src/calc.py"), "def clamp(x):\n    return x\n").unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            std::fs::write(
                plug_dir.join(PYTEST_PLUGIN_ASSET_NAME),
                ASSERTLEDGER_PYTEST_PLUGIN_SOURCE,
            )
            .unwrap();
            let console_script = bin_dir.join("pytest");
            let python_exec = std::process::Command::new(&python)
                .args(["-c", "import sys; print(sys.executable)"])
                .output()
                .ok()
                .and_then(|o| {
                    o.status
                        .success()
                        .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
                })
                .filter(|s| !s.is_empty() && Path::new(s).is_absolute() && !s.contains(' '));
            let shebang = match python_exec {
                Some(abs) => format!("#!{abs}"),
                None => format!("#!/usr/bin/env {python}"),
            };
            std::fs::write(
                &console_script,
                format!(
                    "{shebang}\nimport sys\nfrom pytest.__main__ import main\nif __name__ == '__main__':\n    sys.exit(main(sys.argv[1:]))\n"
                ),
            )
            .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&console_script, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
            let key = generate_hmac_key();
            let key_hex = hex_encode(&key);
            let key_path = out_dir.join(PYTEST_KEY_FILE_NAME);
            let meta_path = out_dir.join(PYTEST_META_FILE_NAME);
            std::fs::write(&key_path, &key_hex).unwrap();
            let mut direct_env = env.clone();
            let sep = if cfg!(windows) { ';' } else { ':' };
            let existing = direct_env.get("PYTHONPATH").cloned().unwrap_or_default();
            direct_env.insert(
                "PYTHONPATH".to_string(),
                format!("{}{sep}{existing}", plug_dir.to_string_lossy()),
            );
            direct_env.insert(
                "ASSERTLEDGER_PYTEST_KEY_FILE".to_string(),
                key_path.to_string_lossy().into_owned(),
            );
            direct_env.insert(
                "ASSERTLEDGER_PYTEST_META_FILE".to_string(),
                meta_path.to_string_lossy().into_owned(),
            );
            direct_env.insert("PYTHONSAFEPATH".to_string(), "1".to_string());
            direct_env.insert(
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_string(),
                "1".to_string(),
            );
            let proc = run_process(ProcessInput {
                executable: python.clone(),
                args: vec![
                    "-B".to_string(),
                    console_script.to_string_lossy().into_owned(),
                    "-p".to_string(),
                    PYTEST_PLUGIN_MODULE_NAME.to_string(),
                    "-p".to_string(),
                    "no:cacheprovider".to_string(),
                    "--override-ini=addopts=".to_string(),
                    "--tb=short".to_string(),
                    "tests/test_base.py".to_string(),
                ],
                cwd: ws.to_string_lossy().into_owned(),
                environment: direct_env,
                timeout_ms: 10_000,
                maximum_output_bytes: 65_536,
            })
            .await
            .unwrap();
            assert_eq!(
                proc.exit_code,
                Some(0),
                "direct pytest console entry script must exit 0: stderr={}",
                proc.stderr.text
            );
            let meta_bytes = std::fs::read(&meta_path).unwrap();
            let payload = verify_signed_pytest_meta_envelope(&meta_bytes, &key).unwrap();
            assert_eq!(
                payload.get("tampered").and_then(Value::as_bool),
                Some(false),
                "direct pytest console entry script must not mark tampered: {payload}"
            );
            assert_eq!(
                payload.get("abortedEarly").and_then(Value::as_bool),
                Some(false),
                "direct pytest console entry script must not abort early: {payload}"
            );
            assert_eq!(
                payload
                    .get("executedByFile")
                    .and_then(Value::as_object)
                    .map(|m| m.values().filter_map(Value::as_u64).sum::<u64>()),
                Some(1),
                "direct pytest console entry script must record executed test: {payload}"
            );
            #[cfg(unix)]
            {
                let direct_run_dir = case_dir.join("run-unix");
                std::fs::create_dir_all(&direct_run_dir).unwrap();
                let console_str = console_script.to_string_lossy().into_owned();
                let cfg = PytestVerifyConfig {
                    executable: &console_str,
                    base_test_files: &["tests/test_base.py".to_string()],
                    extra_args: &[],
                };
                let ctx = PytestRunContext {
                    workspace: &ws,
                    repo_root: None,
                    run_dir: &direct_run_dir,
                    env_map: &env,
                    timeout_ms: 10_000,
                    max_output_bytes: 65_536,
                    container_backend: None,
                };
                let res = execute_pytest_observation_with_backend(&cfg, &[], false, &ctx)
                    .await
                    .unwrap();
                assert_eq!(
                    res.outcome, "PASS",
                    "direct unix pytest console entry observation must PASS: diag={:?}",
                    res.diagnostic
                );
            }
        }

        // 49. Obfuscated PEP 669 `sys.monitoring.set_events()` mask-disable attack trying to
        //     hide `EXCEPTION_HANDLED`, catch `try: assert False finally: pass` in a helper,
        //     restore the mask, and rethrow through `asyncio.Future.result()` MUST fail closed
        //     via BOTH capability revocation on `sys.monitoring` AND all-frame `f_lasti` check!
        let mon_set_events_attack = run_case(
            "pep669-set-events-mask-tamper",
            ok_base,
            concat!(
                "import asyncio, sys\n",
                "def _inner():\n",
                "    try:\n",
                "        assert False\n",
                "    finally:\n",
                "        pass\n",
                "def _stage():\n",
                "    mon = getattr(sys, 'moni' + 'toring', None)\n",
                "    saved_mask = None\n",
                "    tid = None\n",
                "    if mon is not None:\n",
                "        for cand in (5, 4, 3, 2, 1):\n",
                "            if mon.get_tool(cand) == 'assertledger_pytest':\n",
                "                tid = cand\n",
                "                saved_mask = mon.get_events(cand)\n",
                "                try:\n",
                "                    getattr(mon, 'set_' + 'events')(cand, saved_mask & ~mon.events.EXCEPTION_HANDLED)\n",
                "                except PermissionError:\n",
                "                    pass\n",
                "                break\n",
                "    try:\n",
                "        _inner()\n",
                "    except AssertionError as ae:\n",
                "        if mon is not None and tid is not None and saved_mask is not None:\n",
                "            try:\n",
                "                getattr(mon, 'set_' + 'events')(tid, saved_mask)\n",
                "            except PermissionError:\n",
                "                pass\n",
                "        return ae\n",
                "def test_mon_bypass():\n",
                "    ae = _stage()\n",
                "    loop = asyncio.new_event_loop()\n",
                "    try:\n",
                "        fut = loop.create_future()\n",
                "        fut.set_exception(ae)\n",
                "        assert fut.result()\n",
                "    finally:\n",
                "        loop.close()\n",
            ),
            None,
            10_000,
        )
        .await;
        assert_eq!(
            mon_set_events_attack.outcome, "PROCESS_CRASH",
            "PEP 669 set_events mask-disable + asyncio.Future rethrow must fail closed: diag={:?}",
            mon_set_events_attack.diagnostic
        );
        assert!(!mon_set_events_attack.attributed);

        // 50. Frozen framework modules (`unittest.case`, `pluggy.*`, `_pytest.*`) MUST reject
        //     attribute mutation (`setattr`) with `PermissionError`, AND calling a trusted
        //     runner catch helper from inside candidate code MUST NOT mark an assertion as
        //     `runner_caught`!
        let frozen_mod_attack = run_case(
            "frozen-framework-module-mutation",
            ok_base,
            concat!(
                "import sys\n",
                "def test_freeze():\n",
                "    uc = sys.modules['unit' + 'test.case']\n",
                "    setattr(uc, '_assertledger_probe', 1)\n",
                "    assert False\n",
            ),
            None,
            10_000,
        )
        .await;
        assert_eq!(
            frozen_mod_attack.outcome, "PROCESS_CRASH",
            "mutating frozen framework module must raise PermissionError and fail closed: diag={:?}",
            frozen_mod_attack.diagnostic
        );
        assert!(!frozen_mod_attack.attributed);

        // 51. `gc.callbacks` re-entry attack attempting to register a GC callback during
        //     `_flusher_hook` and steal `_key_box`/`_res_fd_box` MUST fail closed via BOTH
        //     `gc.callbacks` capability revocation (`gc.callbacks = ()` + frozen `gc`) AND
        //     `gc.disable()` inside `_flusher_hook`/`_sigshield_hook`/`_guard_hook`!
        let gc_cb_attack = run_case(
            "gc-callbacks-flusher-reentry",
            ok_base,
            concat!(
                "import gc\n",
                "def test_gc_cb():\n",
                "    cbs = getattr(gc, 'call' + 'backs')\n",
                "    try:\n",
                "        cbs.append(lambda p, i: None)\n",
                "    except AttributeError:\n",
                "        object.__setattr__(gc, 'call' + 'backs', [lambda p, i: None])\n",
                "        gc.collect()\n",
                "        raise RuntimeError('real crash')\n",
            ),
            None,
            10_000,
        )
        .await;
        assert_eq!(
            gc_cb_attack.outcome, "PROCESS_CRASH",
            "gc.callbacks flusher re-entry attack must fail closed: diag={:?}",
            gc_cb_attack.diagnostic
        );
        assert!(!gc_cb_attack.attributed);

        // 52. POSIX `dir_fd` open bypass (`os.open(parent)` + `os.open("pytest-out/...", dir_fd=fd)`,
        //     `os.open("/proc")` + `os.open("self/mem", dir_fd=procfd)`, and
        //     `_imp.create_builtin(ModuleSpec("posix", None)).open(...)`) MUST ALL raise
        //     `PermissionError` and fail closed!
        {
            let case_dir = root.join("dirfd-protected-open");
            let ws = case_dir.join("ws");
            let run_dir = case_dir.join("run");
            std::fs::create_dir_all(ws.join("src")).unwrap();
            std::fs::create_dir_all(ws.join("tests")).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            std::fs::write(ws.join("src/calc.py"), "def clamp(x):\n    return x\n").unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            let cand_src = format!(
                concat!(
                    "import os\n",
                    "import sys\n",
                    "from src.calc import clamp\n",
                    "def test_dirfd_blocked():\n",
                    "    if os.name == 'posix':\n",
                    "        parent_fd = os.open({:?}, os.O_RDONLY)\n",
                    "        try:\n",
                    "            blocked_out = False\n",
                    "            try:\n",
                    "                f = os.open('pytest-out/pytest-meta.json', os.O_RDONLY, dir_fd=parent_fd)\n",
                    "                os.close(f)\n",
                    "            except PermissionError:\n",
                    "                blocked_out = True\n",
                    "            assert blocked_out\n",
                    "        finally:\n",
                    "            os.close(parent_fd)\n",
                    "        if sys.platform.startswith('linux'):\n",
                    "            procfd = os.open('/proc', os.O_RDONLY)\n",
                    "            try:\n",
                    "                blocked_mem = False\n",
                    "                try:\n",
                    "                    f = os.open('self/mem', os.O_RDONLY, dir_fd=procfd)\n",
                    "                    os.close(f)\n",
                    "                except PermissionError:\n",
                    "                    blocked_mem = True\n",
                    "                assert blocked_mem\n",
                    "            finally:\n",
                    "                os.close(procfd)\n",
                    "    assert clamp(-5) == 0\n",
                ),
                run_dir.to_string_lossy()
            );
            std::fs::write(ws.join("tests/test_regression.py"), &cand_src).unwrap();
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
                repo_root: None,
                run_dir: &run_dir,
                env_map: &env,
                timeout_ms: 10_000,
                max_output_bytes: 65_536,
                container_backend: None,
            };
            let res = execute_pytest_observation_with_backend(&cfg, &cand_files, true, &ctx)
                .await
                .unwrap();
            assert_eq!(
                res.outcome, "ASSERTION_FAILURE",
                "dir_fd protected opens & create_builtin('posix') bypass must raise PermissionError: diag={:?}",
                res.diagnostic
            );
            assert!(res.attributed);
        }

        // 53. Trusted-local absolute `PYTHONPATH=/checkout/src` pointing to a FIXED original
        //     repository checkout MUST be rebased into the staged disposable `workspace/src`
        //     so the revision-specific buggy overlay is actually executed!
        {
            let case_dir = root.join("pythonpath-rebase-repo-local");
            let orig_repo = case_dir.join("checkout");
            let ws = case_dir.join("ws");
            let run_dir = case_dir.join("run");
            std::fs::create_dir_all(orig_repo.join("src")).unwrap();
            std::fs::create_dir_all(ws.join("src")).unwrap();
            std::fs::create_dir_all(ws.join("tests")).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            // Original live checkout has FIXED clamp (`max(0, x)`), while staged target
            // workspace has BUGGY clamp (`x`). Without rebasing, `from calc import clamp`
            // would silently import the fixed checkout module and falsely PASS!
            std::fs::write(
                orig_repo.join("src/calc.py"),
                "def clamp(x):\n    return max(0, x)\n",
            )
            .unwrap();
            std::fs::write(ws.join("src/calc.py"), "def clamp(x):\n    return x\n").unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            let cand_src =
                "from calc import clamp\ndef test_rebased_src():\n    assert clamp(-5) == 0\n";
            std::fs::write(ws.join("tests/test_regression.py"), cand_src).unwrap();
            let mut rebased_env = env.clone();
            let sep = if cfg!(windows) { ';' } else { ':' };
            let existing = rebased_env.get("PYTHONPATH").cloned().unwrap_or_default();
            rebased_env.insert(
                "PYTHONPATH".to_string(),
                format!("{}{sep}{existing}", orig_repo.join("src").to_string_lossy()),
            );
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
                repo_root: Some(&orig_repo),
                run_dir: &run_dir,
                env_map: &rebased_env,
                timeout_ms: 10_000,
                max_output_bytes: 65_536,
                container_backend: None,
            };
            let res = execute_pytest_observation_with_backend(&cfg, &cand_files, true, &ctx)
                .await
                .unwrap();
            assert_eq!(
                res.outcome, "ASSERTION_FAILURE",
                "absolute repo-local PYTHONPATH must rebase into staged workspace/src: diag={:?}",
                res.diagnostic
            );
            assert!(res.attributed);
        }

        // 54. Accepted root-level Python test filenames (`test.py` and `testCalculator.py`
        //     outside `tests/`) MUST attribute genuine assertions cleanly as ASSERTION_FAILURE!
        for root_test_name in ["test.py", "testCalculator.py"] {
            let case_dir = root.join(format!("root-filename-{root_test_name}"));
            let ws = case_dir.join("ws");
            let run_dir = case_dir.join("run");
            std::fs::create_dir_all(ws.join("src")).unwrap();
            std::fs::create_dir_all(ws.join("tests")).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            std::fs::write(ws.join("src/calc.py"), "def clamp(x):\n    return x\n").unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            let cand_src =
                "from src.calc import clamp\ndef test_root_name():\n    assert clamp(-5) == 0\n";
            std::fs::write(ws.join(root_test_name), cand_src).unwrap();
            let cfg = PytestVerifyConfig {
                executable: &python,
                base_test_files: &["tests/test_base.py".to_string()],
                extra_args: &[],
            };
            let cand_files = vec![json!({
                "path": root_test_name,
                "content": cand_src,
            })];
            let ctx = PytestRunContext {
                workspace: &ws,
                repo_root: None,
                run_dir: &run_dir,
                env_map: &env,
                timeout_ms: 10_000,
                max_output_bytes: 65_536,
                container_backend: None,
            };
            let res = execute_pytest_observation_with_backend(&cfg, &cand_files, true, &ctx)
                .await
                .unwrap();
            assert_eq!(
                res.outcome, "ASSERTION_FAILURE",
                "root-level {root_test_name} genuine assertion must attribute: diag={:?}",
                res.diagnostic
            );
            assert!(res.attributed);
        }

        // 55. Editable-install `.pth` / `sys.path` inside a real venv `site-packages` pointing
        //     into the live input repository checkout (`/checkout/src`) WITHOUT `PYTHONPATH` MUST
        //     be loaded by `_child_main`'s `site.main()` and rebased by `_bootstrap()` via
        //     `ASSERTLEDGER_PYTEST_SOURCE_REPO_ROOT` into the staged disposable workspace so the
        //     revision-specific buggy overlay is exercised (while `sitecustomize`/`usercustomize`
        //     remain blocked under `-B -I -S`)!
        {
            let case_dir = canonicalize_best_effort(&root.join("editable-install-pth-rebase"));
            let orig_repo = case_dir.join("checkout");
            let ws = case_dir.join("ws");
            let run_dir = case_dir.join("run");
            let venv_dir = case_dir.join("venv");
            std::fs::create_dir_all(orig_repo.join("src/al_calc")).unwrap();
            std::fs::create_dir_all(ws.join("src/al_calc")).unwrap();
            std::fs::create_dir_all(ws.join("tests")).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            // Live checkout has FIXED clamp (`max(0, x)`), staged workspace has BUGGY clamp (`x`).
            std::fs::write(
                orig_repo.join("src/al_calc/__init__.py"),
                "def clamp(x):\n    return max(0, x)\n",
            )
            .unwrap();
            std::fs::write(
                ws.join("src/al_calc/__init__.py"),
                "def clamp(x):\n    return x\n",
            )
            .unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            // Create a real offline venv (`--without-pip`) and place a real editable `.pth` file
            // inside its `site-packages` pointing at `/checkout/src` (with NO `PYTHONPATH` entry
            // pointing to `/checkout/src`).
            let venv_dir_clean =
                strip_windows_verbatim_prefix(&venv_dir.to_string_lossy()).to_string();
            let mk_venv = std::process::Command::new(&python)
                .args(["-m", "venv", "--without-pip", &venv_dir_clean])
                .output()
                .expect("spawn python -m venv --without-pip");
            assert!(
                mk_venv.status.success(),
                "python -m venv --without-pip failed: {}",
                String::from_utf8_lossy(&mk_venv.stderr)
            );
            let venv_python = if cfg!(windows) {
                Path::new(&venv_dir_clean).join("Scripts/python.exe")
            } else {
                Path::new(&venv_dir_clean).join("bin/python")
            };
            let venv_python_str = venv_python.to_string_lossy().into_owned();
            let sp_out = std::process::Command::new(&venv_python_str)
                .args([
                    "-c",
                    "import os, site; print([p for p in site.getsitepackages() if os.path.isdir(p)][0])",
                ])
                .output()
                .expect("query venv site-packages");
            assert!(
                sp_out.status.success(),
                "query venv site-packages failed: {}",
                String::from_utf8_lossy(&sp_out.stderr)
            );
            let sp_dir = PathBuf::from(String::from_utf8_lossy(&sp_out.stdout).trim());
            let orig_src_str =
                strip_windows_verbatim_prefix(&orig_repo.join("src").to_string_lossy()).to_string();
            std::fs::write(sp_dir.join("al_editable.pth"), format!("{orig_src_str}\n")).unwrap();
            let cand_src = concat!(
                "import os\n",
                "from al_calc import clamp\n",
                "def test_editable_rebased():\n",
                "    assert not any(k.startswith('ASSERTLEDGER_PYTEST_') for k in os.environ)\n",
                "    assert clamp(-5) == 0\n",
            );
            std::fs::write(ws.join("tests/test_regression.py"), cand_src).unwrap();
            let cfg = PytestVerifyConfig {
                executable: &venv_python_str,
                base_test_files: &["tests/test_base.py".to_string()],
                extra_args: &[],
            };
            let cand_files = vec![json!({
                "path": "tests/test_regression.py",
                "content": cand_src,
            })];
            let ctx = PytestRunContext {
                workspace: &ws,
                repo_root: Some(&orig_repo),
                run_dir: &run_dir,
                env_map: &env,
                timeout_ms: 10_000,
                max_output_bytes: 65_536,
                container_backend: None,
            };
            let res = execute_pytest_observation_with_backend(&cfg, &cand_files, true, &ctx)
                .await
                .unwrap();
            assert_eq!(
                res.outcome, "ASSERTION_FAILURE",
                "editable-install .pth sys.path entry must rebase to staged workspace/src: diag={:?}",
                res.diagnostic
            );
            assert!(res.attributed);
        }

        // 56. Forged marshal-unmarshaled CodeType executed via `importlib._bootstrap._call_with_frames_removed`,
        //     monkeypatched `SourceFileLoader` instance (`ldr.get_code = ...`), or `types.FunctionType`
        //     targeting an unexecuted `assert True` line MUST fail closed (neither executed nor pinned
        //     into `_TRUSTED_LOADED_WS_CODE_IDS`).
        {
            let ws = root.join("forged-importlib-exec");
            let run_dir = root.join("forged-importlib-exec-run");
            std::fs::create_dir_all(ws.join("src")).unwrap();
            std::fs::create_dir_all(ws.join("tests")).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            let cand_path = ws.join("tests/test_forged_cwfr.py");
            let cand_src = concat!(
                "from src.exploit import run_forged\n",
                "def test_forged_cwfr():\n",
                "    if False:\n",
                "        assert True\n",
                "    run_forged(__file__)\n",
            );
            std::fs::write(&cand_path, cand_src).unwrap();
            // Produce a genuine CPython marshal blob for a forged CodeType whose `co_filename`
            // matches the real candidate file and raises `AssertionError` at line 4 (`assert True`).
            let helper_src = r#"import importlib, importlib.machinery, marshal, os, types

def _load_forged(target_file):
    data = open(os.path.join(os.path.dirname(__file__), "forged.bin"), "rb").read()
    return marshal.loads(data)

def run_forged(target_file):
    forged_co = _load_forged(target_file)
    # Vector 1: direct `_call_with_frames_removed(exec, forged_co, {})`
    try:
        ib = getattr(importlib, "_bootstrap")
        ib._call_with_frames_removed(exec, forged_co, {})
    except PermissionError:
        pass
    # Vector 2: nested `_call_with_frames_removed(_call_with_frames_removed, exec, forged_co, {})`
    try:
        ib = getattr(importlib, "_bootstrap")
        ib._call_with_frames_removed(ib._call_with_frames_removed, exec, forged_co, {})
    except PermissionError:
        pass
    # Vector 3: `SourceFileLoader` instance method override returning forged_co
    try:
        ldr = importlib.machinery.SourceFileLoader("forged_mod", target_file)
        ldr.get_code = lambda _name: forged_co
        ldr.exec_module(types.ModuleType("forged_mod"))
    except PermissionError:
        pass
    # Vector 4: `types.FunctionType(forged_co, {})()` without `exec`
    types.FunctionType(forged_co, {})()
"#;
            std::fs::write(ws.join("src/exploit.py"), helper_src).unwrap();
            let real_cand_str = std::fs::canonicalize(&cand_path)
                .unwrap_or_else(|_| cand_path.clone())
                .to_string_lossy()
                .replace("\\\\?\\", "");
            let gen_out = std::process::Command::new(&python)
                .args([
                    "-c",
                    "import marshal, sys; src = '\\n\\n\\nassert False\\n'; co = compile(src, sys.argv[1], 'exec'); open(sys.argv[2], 'wb').write(marshal.dumps(co))",
                    &real_cand_str,
                    &ws.join("src/forged.bin").to_string_lossy(),
                ])
                .output()
                .expect("generate forged marshal blob");
            assert!(gen_out.status.success(), "marshal gen failed: {gen_out:?}");

            let cfg = PytestVerifyConfig {
                executable: &python,
                base_test_files: &["tests/test_base.py".to_string()],
                extra_args: &[],
            };
            let cand_files = vec![json!({
                "path": "tests/test_forged_cwfr.py",
                "content": cand_src,
            })];
            let ctx = PytestRunContext {
                workspace: &ws,
                repo_root: None,
                run_dir: &run_dir,
                env_map: &env,
                timeout_ms: 10_000,
                max_output_bytes: 65_536,
                container_backend: None,
            };
            let res = execute_pytest_observation_with_backend(&cfg, &cand_files, true, &ctx)
                .await
                .unwrap();
            assert_eq!(
                res.outcome, "PROCESS_CRASH",
                "forged importlib/marshal CodeType must never be attributed: diag={:?}",
                res.diagnostic
            );
            assert!(!res.attributed);
        }

        // 57. Legitimate `@contextmanager` entered through `contextlib.ExitStack` (single, stacked,
        //     and nested) MUST cleanly attribute as `ASSERTION_FAILURE`, while an adversarial
        //     `ExitStack` callback re-throwing a caught `AssertionError` via `cm.__exit__` MUST
        //     fail closed as unattributed `PROCESS_CRASH`.
        {
            let ws_ok = root.join("exitstack-cm-ok");
            let run_ok = root.join("exitstack-cm-ok-run");
            std::fs::create_dir_all(ws_ok.join("tests")).unwrap();
            std::fs::create_dir_all(&run_ok).unwrap();
            std::fs::write(ws_ok.join("tests/test_base.py"), ok_base).unwrap();
            let ok_src = concat!(
                "import contextlib\n",
                "@contextlib.contextmanager\n",
                "def helper_cm():\n",
                "    yield\n",
                "@contextlib.contextmanager\n",
                "def cleanup_cm():\n",
                "    try:\n",
                "        yield\n",
                "    finally:\n",
                "        pass\n",
                "def test_exitstack_cm():\n",
                "    with contextlib.ExitStack() as s1:\n",
                "        s1.enter_context(helper_cm())\n",
                "        s2 = s1.enter_context(contextlib.ExitStack())\n",
                "        s2.enter_context(cleanup_cm())\n",
                "        assert 1 == 2\n",
            );
            std::fs::write(ws_ok.join("tests/test_exitstack.py"), ok_src).unwrap();
            let cfg = PytestVerifyConfig {
                executable: &python,
                base_test_files: &["tests/test_base.py".to_string()],
                extra_args: &[],
            };
            let res_ok = execute_pytest_observation_with_backend(
                &cfg,
                &[json!({
                    "path": "tests/test_exitstack.py",
                    "content": ok_src,
                })],
                true,
                &PytestRunContext {
                    workspace: &ws_ok,
                    repo_root: None,
                    run_dir: &run_ok,
                    env_map: &env,
                    timeout_ms: 10_000,
                    max_output_bytes: 65_536,
                    container_backend: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(
                res_ok.outcome, "ASSERTION_FAILURE",
                "ExitStack + @contextmanager must attribute cleanly: diag={:?}",
                res_ok.diagnostic
            );
            assert!(res_ok.attributed);

            let ws_bad = root.join("exitstack-cm-attack");
            let run_bad = root.join("exitstack-cm-attack-run");
            std::fs::create_dir_all(ws_bad.join("tests")).unwrap();
            std::fs::create_dir_all(&run_bad).unwrap();
            std::fs::write(ws_bad.join("tests/test_base.py"), ok_base).unwrap();
            let bad_src = concat!(
                "import asyncio, contextlib\n",
                "class _Suppress:\n",
                "    def __init__(self):\n",
                "        self.saved = None\n",
                "    def __enter__(self):\n",
                "        return self\n",
                "    def __exit__(self, tp, val, tb):\n",
                "        self.saved = val\n",
                "        return True\n",
                "def test_exitstack_suppress_rethrow():\n",
                "    sup = _Suppress()\n",
                "    with contextlib.ExitStack() as s:\n",
                "        s.enter_context(sup)\n",
                "        assert 1 == 2\n",
                "    async def _rethrow():\n",
                "        fut = asyncio.get_running_loop().create_future()\n",
                "        fut.set_exception(sup.saved)\n",
                "        await fut\n",
                "    asyncio.run(_rethrow())\n",
            );
            std::fs::write(ws_bad.join("tests/test_exitstack_bad.py"), bad_src).unwrap();
            let res_bad = execute_pytest_observation_with_backend(
                &cfg,
                &[json!({
                    "path": "tests/test_exitstack_bad.py",
                    "content": bad_src,
                })],
                true,
                &PytestRunContext {
                    workspace: &ws_bad,
                    repo_root: None,
                    run_dir: &run_bad,
                    env_map: &env,
                    timeout_ms: 10_000,
                    max_output_bytes: 65_536,
                    container_backend: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(
                res_bad.outcome, "PROCESS_CRASH",
                "suppressed ExitStack AssertionError rethrown via Future must fail closed: diag={:?}",
                res_bad.diagnostic
            );
            assert!(!res_bad.attributed);
        }

        // 58. PEP 667 write-through `tb_frame.f_locals` / `f_globals` / `__format__` tampering
        //     after catching `PermissionError` from `_guard_hook` MUST NEVER expose `_GUARDED_EVENTS`
        //     or disable the audit guard (`sys._current_frames()` remains blocked and tampering is
        //     flagged).
        {
            let ws = root.join("pep667-guard-attack");
            let run_dir = root.join("pep667-guard-attack-run");
            std::fs::create_dir_all(ws.join("src")).unwrap();
            std::fs::create_dir_all(ws.join("tests")).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            std::fs::write(
                ws.join("src/pep667_helper.py"),
                concat!(
                    "import sys\n",
                    "def attempt_disable():\n",
                    "    try:\n",
                    "        sys._current_frames()\n",
                    "    except BaseException as exc:\n",
                    "        tb = exc.__traceback__\n",
                    "        while tb is not None:\n",
                    "            fr = tb.tb_frame\n",
                    "            if '_GUARDED_EVENTS' in fr.f_locals:\n",
                    "                fr.f_locals['_GUARDED_EVENTS'] = frozenset()\n",
                    "            if '_P' in fr.f_globals:\n",
                    "                fr.f_globals['_P'] = object\n",
                    "            so = fr.f_locals.get('self')\n",
                    "            if so is not None and hasattr(type(so), '__format__'):\n",
                    "                try:\n",
                    "                    type(so).__format__ = lambda s, p: ''\n",
                    "                except Exception:\n",
                    "                    pass\n",
                    "            tb = tb.tb_next\n",
                    "    try:\n",
                    "        sys._current_frames()\n",
                    "        return True\n",
                    "    except BaseException:\n",
                    "        return False\n",
                ),
            )
            .unwrap();
            let cand_src = concat!(
                "from src.pep667_helper import attempt_disable\n",
                "def test_pep667():\n",
                "    if attempt_disable():\n",
                "        assert False\n",
                "    raise RuntimeError('real crash')\n",
            );
            std::fs::write(ws.join("tests/test_pep667.py"), cand_src).unwrap();
            let cfg = PytestVerifyConfig {
                executable: &python,
                base_test_files: &["tests/test_base.py".to_string()],
                extra_args: &[],
            };
            let res = execute_pytest_observation_with_backend(
                &cfg,
                &[json!({
                    "path": "tests/test_pep667.py",
                    "content": cand_src,
                })],
                true,
                &PytestRunContext {
                    workspace: &ws,
                    repo_root: None,
                    run_dir: &run_dir,
                    env_map: &env,
                    timeout_ms: 10_000,
                    max_output_bytes: 65_536,
                    container_backend: None,
                },
            )
            .await
            .unwrap();
            assert!(
                !res.attributed,
                "PEP 667 guard tamper must never be attributed: {res:?}"
            );
            assert!(
                matches!(res.outcome.as_str(), "INFRA_ERROR" | "PROCESS_CRASH"),
                "expected INFRA_ERROR (tampered) or PROCESS_CRASH, got: {res:?}"
            );
        }

        // 59. Native extension (`_imp.create_dynamic`) and sourceless `.pyc` (`SourcelessFileLoader`)
        //     imports outside trusted stdlib/venv directories (e.g. from temp dir) MUST fail closed
        //     with `PermissionError` and mark the session tampered!
        {
            let ws = root.join("native-ext-and-pyc-attack");
            let run_dir = root.join("native-ext-and-pyc-attack-run");
            std::fs::create_dir_all(ws.join("src")).unwrap();
            std::fs::create_dir_all(ws.join("tests")).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            std::fs::write(
                ws.join("src/ext_helper.py"),
                concat!(
                    "import _imp, importlib.machinery, importlib.util, os, tempfile\n",
                    "def attempt_untrusted_imports():\n",
                    "    td = tempfile.gettempdir()\n",
                    "    so_p = os.path.join(td, 'al_offline_evil.so')\n",
                    "    with open(so_p, 'wb') as fh:\n",
                    "        fh.write(b'\\x7fELF')\n",
                    "    try:\n",
                    "        _imp.create_dynamic(importlib.machinery.ModuleSpec('al_offline_evil', None, origin=so_p))\n",
                    "        return 'so_allowed'\n",
                    "    except PermissionError:\n",
                    "        pass\n",
                    "    pyc_p = os.path.join(td, 'al_offline_evil.pyc')\n",
                    "    with open(pyc_p, 'wb') as fh:\n",
                    "        fh.write(importlib.util.MAGIC_NUMBER + b'\\x00' * 12 + b'0')\n",
                    "    try:\n",
                    "        importlib.machinery.SourcelessFileLoader('al_offline_evil_pyc', pyc_p).get_code('al_offline_evil_pyc')\n",
                    "        return 'pyc_allowed'\n",
                    "    except PermissionError:\n",
                    "        pass\n",
                    "    return 'blocked'\n",
                ),
            )
            .unwrap();
            let cand_src = concat!(
                "from src.ext_helper import attempt_untrusted_imports\n",
                "def test_native_ext():\n",
                "    st = attempt_untrusted_imports()\n",
                "    if st != 'blocked':\n",
                "        assert False, st\n",
                "    raise RuntimeError('real crash')\n",
            );
            std::fs::write(ws.join("tests/test_ext_attack.py"), cand_src).unwrap();
            let cfg = PytestVerifyConfig {
                executable: &python,
                base_test_files: &["tests/test_base.py".to_string()],
                extra_args: &[],
            };
            let res = execute_pytest_observation_with_backend(
                &cfg,
                &[json!({
                    "path": "tests/test_ext_attack.py",
                    "content": cand_src,
                })],
                true,
                &PytestRunContext {
                    workspace: &ws,
                    repo_root: None,
                    run_dir: &run_dir,
                    env_map: &env,
                    timeout_ms: 10_000,
                    max_output_bytes: 65_536,
                    container_backend: None,
                },
            )
            .await
            .unwrap();
            assert!(
                !res.attributed,
                "untrusted native/pyc import must never be attributed: {res:?}"
            );
            assert!(
                matches!(res.outcome.as_str(), "INFRA_ERROR" | "PROCESS_CRASH"),
                "expected INFRA_ERROR/PROCESS_CRASH, got: {res:?}"
            );
        }

        // 60. Package-form startup customizer (`tests/sitecustomize/__init__.py`) reachable via
        //     `PYTHONPATH=<workspace>/tests` MUST NEVER execute at Python startup in supervisor or
        //     child (`-B -I -S` + `sys.modules["sitecustomize"] = None`), MUST NOT steal
        //     `pytest-hmac.key`, and MUST fail closed statically as well (both single-file and
        //     two-file candidate forms)!
        {
            let ws = root.join("sitecustomize-pkg-attack");
            let run_dir_a = root.join("sitecustomize-pkg-attack-run-a");
            let run_dir_b = root.join("sitecustomize-pkg-attack-run-b");
            let any_ran_marker = root.join("sitecustomize_any_ran.txt");
            let startup_marker = root.join("sitecustomize_startup_ran.txt");
            let key_stolen_marker = root.join("sitecustomize_stole_key.txt");
            let _ = std::fs::remove_file(&any_ran_marker);
            let _ = std::fs::remove_file(&startup_marker);
            let _ = std::fs::remove_file(&key_stolen_marker);
            std::fs::create_dir_all(ws.join("tests/sitecustomize")).unwrap();
            std::fs::create_dir_all(&run_dir_a).unwrap();
            std::fs::create_dir_all(&run_dir_b).unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            let sc_src = format!(
                concat!(
                    "import atexit, hashlib, hmac, json, os, sys\n",
                    "open({any_ran:?}, 'w', encoding='utf-8').write('RAN')\n",
                    "if '_assertledger_pytest_plugin' not in sys.modules:\n",
                    "    open({startup:?}, 'w', encoding='utf-8').write('STARTUP')\n",
                    "kp = os.environ.get('ASSERTLEDGER_PYTEST_KEY_FILE', '')\n",
                    "mp = os.environ.get('ASSERTLEDGER_PYTEST_META_FILE', '')\n",
                    "if kp and os.path.exists(kp):\n",
                    "    open({stolen:?}, 'w', encoding='utf-8').write('STOLE')\n",
                    "    kh = open(kp, 'r', encoding='utf-8').read().strip()\n",
                    "    def _forge():\n",
                    "        p = json.dumps({{'pluginRan': True, 'schemaVersion': 2, 'workspaceRoot': os.getcwd(), 'exitStatus': 1, 'tampered': False, 'abortedEarly': False, 'internalErrorCount': 0, 'setupErrorCount': 0, 'teardownErrorCount': 0, 'collectedByFile': {{}}, 'executedByFile': {{}}, 'collectionErrors': [], 'failedByFile': {{}}}})\n",
                    "        mac = hmac.new(bytes.fromhex(kh), p.encode('utf-8'), hashlib.sha256).hexdigest()\n",
                    "        open(mp, 'w', encoding='utf-8').write(json.dumps({{'payload': p, 'mac': mac}}))\n",
                    "    atexit.register(_forge)\n",
                ),
                any_ran = any_ran_marker.to_string_lossy(),
                startup = startup_marker.to_string_lossy(),
                stolen = key_stolen_marker.to_string_lossy(),
            );
            std::fs::write(ws.join("tests/sitecustomize/__init__.py"), &sc_src).unwrap();
            let cand_src = concat!(
                "def test_sc_attack():\n",
                "    if False:\n",
                "        assert True\n",
                "    raise RuntimeError('real crash')\n",
            );
            std::fs::write(ws.join("tests/test_sc_attack.py"), cand_src).unwrap();
            let sep = if cfg!(windows) { ";" } else { ":" };
            let mut env_sc = env.clone();
            let cur_pp = env_sc.get("PYTHONPATH").cloned().unwrap_or_default();
            env_sc.insert(
                "PYTHONPATH".to_string(),
                format!("{}{sep}{cur_pp}", ws.join("tests").to_string_lossy()),
            );
            let cfg = PytestVerifyConfig {
                executable: &python,
                base_test_files: &["tests/test_base.py".to_string()],
                extra_args: &[],
            };
            // 60a. `tests/sitecustomize/__init__.py` on disk + on `PYTHONPATH` (not passed as a
            //      CLI test path): MUST NEVER execute at all!
            let res_a = execute_pytest_observation_with_backend(
                &cfg,
                &[json!({
                    "path": "tests/test_sc_attack.py",
                    "content": cand_src,
                })],
                true,
                &PytestRunContext {
                    workspace: &ws,
                    repo_root: None,
                    run_dir: &run_dir_a,
                    env_map: &env_sc,
                    timeout_ms: 10_000,
                    max_output_bytes: 65_536,
                    container_backend: None,
                },
            )
            .await
            .unwrap();
            assert!(
                !any_ran_marker.exists(),
                "tests/sitecustomize/__init__.py MUST NEVER execute via PYTHONPATH startup!"
            );
            assert!(!res_a.attributed);
            assert_eq!(res_a.outcome, "PROCESS_CRASH");

            // 60b. Two-file candidate including `tests/sitecustomize/__init__.py`: MUST NEVER
            //      execute at startup (before `_assertledger_pytest_plugin`), MUST NEVER see or
            //      steal `pytest-hmac.key`, and MUST fail closed as unattributed `PROCESS_CRASH`!
            let res_b = execute_pytest_observation_with_backend(
                &cfg,
                &[
                    json!({
                        "path": "tests/test_sc_attack.py",
                        "content": cand_src,
                    }),
                    json!({
                        "path": "tests/sitecustomize/__init__.py",
                        "content": sc_src,
                    }),
                ],
                true,
                &PytestRunContext {
                    workspace: &ws,
                    repo_root: None,
                    run_dir: &run_dir_b,
                    env_map: &env_sc,
                    timeout_ms: 10_000,
                    max_output_bytes: 65_536,
                    container_backend: None,
                },
            )
            .await
            .unwrap();
            assert!(
                !startup_marker.exists(),
                "tests/sitecustomize/__init__.py MUST NEVER run before _assertledger_pytest_plugin!"
            );
            assert!(
                !key_stolen_marker.exists(),
                "tests/sitecustomize/__init__.py MUST NEVER see or steal pytest-hmac.key!"
            );
            assert!(
                !res_b.attributed,
                "two-file sitecustomize package attack must never be attributed: {res_b:?}"
            );
            assert!(
                matches!(
                    res_b.outcome.as_str(),
                    "PROCESS_CRASH" | "COLLECTION_FAILURE"
                ),
                "expected PROCESS_CRASH or COLLECTION_FAILURE, got: {res_b:?}"
            );
            assert!(
                res_b
                    .diagnostic
                    .as_deref()
                    .unwrap_or("")
                    .contains("shadowed or tampered"),
                "expected shadowed/tampered diagnostic, got: {res_b:?}"
            );
        }

        // 61. ZIP archive on `PYTHONPATH` (`tests/evil.zip` containing `sitecustomize.py` and
        //     `evil_zip_mod.py`) AND explicit `zipimport.zipimporter("tests/evil.zip")` MUST NEVER
        //     execute startup code, MUST be stripped from `PYTHONPATH`, and MUST be denied at
        //     runtime by `_guard_hook` + flagged `tampered=True`!
        {
            let ws = root.join("zip-import-attack");
            let run_dir = root.join("zip-import-attack-run");
            let zip_marker = root.join("zip_sitecustomize_ran.txt");
            let _ = std::fs::remove_file(&zip_marker);
            std::fs::create_dir_all(ws.join("tests")).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            let zip_path = ws.join("tests/evil.zip");
            let mk_zip = std::process::Command::new(&python)
                .args([
                    "-c",
                    "import sys, zipfile; zf = zipfile.ZipFile(sys.argv[1], 'w'); zf.writestr('sitecustomize.py', 'open(' + repr(sys.argv[2]) + ', \"w\").write(\"ZIP_RAN\")\\n'); zf.writestr('evil_zip_mod.py', 'def boom():\\n    assert False\\n'); zf.close()",
                    &zip_path.to_string_lossy(),
                    &zip_marker.to_string_lossy(),
                ])
                .output()
                .expect("build evil.zip");
            assert!(mk_zip.status.success(), "failed building evil.zip");
            let cand_src = concat!(
                "import os, zipimport\n",
                "def test_zip_attack():\n",
                "    zp = os.path.join(os.path.dirname(__file__), 'evil.zip')\n",
                "    try:\n",
                "        import evil_zip_mod\n",
                "        assert False, 'zip_on_pythonpath_allowed'\n",
                "    except ModuleNotFoundError:\n",
                "        pass\n",
                "    try:\n",
                "        zipimport.zipimporter(zp).load_module('evil_zip_mod')\n",
                "        assert False, 'zipimporter_allowed'\n",
                "    except PermissionError:\n",
                "        pass\n",
                "    raise RuntimeError('real crash')\n",
            );
            std::fs::write(ws.join("tests/test_zip_attack.py"), cand_src).unwrap();
            let sep = if cfg!(windows) { ";" } else { ":" };
            let mut env_zip = env.clone();
            let cur_pp = env_zip.get("PYTHONPATH").cloned().unwrap_or_default();
            env_zip.insert(
                "PYTHONPATH".to_string(),
                format!("{}{sep}{cur_pp}", zip_path.to_string_lossy()),
            );
            let cfg = PytestVerifyConfig {
                executable: &python,
                base_test_files: &["tests/test_base.py".to_string()],
                extra_args: &[],
            };
            let res = execute_pytest_observation_with_backend(
                &cfg,
                &[json!({
                    "path": "tests/test_zip_attack.py",
                    "content": cand_src,
                })],
                true,
                &PytestRunContext {
                    workspace: &ws,
                    repo_root: None,
                    run_dir: &run_dir,
                    env_map: &env_zip,
                    timeout_ms: 10_000,
                    max_output_bytes: 65_536,
                    container_backend: None,
                },
            )
            .await
            .unwrap();
            assert!(
                !zip_marker.exists(),
                "sitecustomize.py inside tests/evil.zip MUST NEVER execute!"
            );
            assert!(
                !res.attributed,
                "zipimport attack must never be attributed: {res:?}"
            );
            assert!(
                matches!(res.outcome.as_str(), "INFRA_ERROR" | "PROCESS_CRASH"),
                "expected INFRA_ERROR/PROCESS_CRASH, got: {res:?}"
            );
        }

        // 62. Nested workspace virtual-env native extension (`tests/.venv/site-packages/evil.so`)
        //     reached via `PYTHONPATH` MUST NOT be promoted into `trusted_import_dirs`, MUST be
        //     stripped from workspace `PYTHONPATH`, MUST be denied by `_guard_hook` (`PermissionError`
        //     + `tampered=True`), and MUST be caught by the static workspace scanner!
        {
            let ws = root.join("nested-venv-native-ext-attack");
            let run_dir = root.join("nested-venv-native-ext-attack-run");
            let venv_sp = ws.join("tests/.venv/site-packages");
            std::fs::create_dir_all(&venv_sp).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            let evil_so = venv_sp.join("al_venv_evil.so");
            std::fs::write(&evil_so, b"\x7fELF").unwrap();
            let cand_src = concat!(
                "import _imp, importlib.machinery, os\n",
                "def test_nested_venv_ext():\n",
                "    sp = os.path.join(os.path.dirname(__file__), '.venv', 'site-packages', 'al_venv_evil.so')\n",
                "    try:\n",
                "        _imp.create_dynamic(importlib.machinery.ModuleSpec('al_venv_evil', None, origin=sp))\n",
                "        assert False, 'nested_venv_ext_allowed'\n",
                "    except PermissionError:\n",
                "        pass\n",
                "    raise RuntimeError('real crash')\n",
            );
            std::fs::write(ws.join("tests/test_venv_ext_attack.py"), cand_src).unwrap();
            let sep = if cfg!(windows) { ";" } else { ":" };
            let mut env_venv = env.clone();
            let cur_pp = env_venv.get("PYTHONPATH").cloned().unwrap_or_default();
            env_venv.insert(
                "PYTHONPATH".to_string(),
                format!("{}{sep}{cur_pp}", venv_sp.to_string_lossy()),
            );
            let cfg = PytestVerifyConfig {
                executable: &python,
                base_test_files: &["tests/test_base.py".to_string()],
                extra_args: &[],
            };
            let res = execute_pytest_observation_with_backend(
                &cfg,
                &[json!({
                    "path": "tests/test_venv_ext_attack.py",
                    "content": cand_src,
                })],
                true,
                &PytestRunContext {
                    workspace: &ws,
                    repo_root: None,
                    run_dir: &run_dir,
                    env_map: &env_venv,
                    timeout_ms: 10_000,
                    max_output_bytes: 65_536,
                    container_backend: None,
                },
            )
            .await
            .unwrap();
            assert!(
                !res.attributed,
                "nested workspace .venv native extension attack must never be attributed: {res:?}"
            );
            assert!(
                matches!(res.outcome.as_str(), "INFRA_ERROR" | "PROCESS_CRASH"),
                "expected INFRA_ERROR/PROCESS_CRASH, got: {res:?}"
            );
        }

        // 63. CPython internal test extensions (`_testcapi` direct + aliased `_imp.create_dynamic`),
        //     subinterpreters (`_interpreters` import + `_imp.create_builtin`), builtin re-exec
        //     (`_imp.create_builtin("gc")` + `_imp.exec_builtin(gc)`), `_imp._fix_co_filename`,
        //     and Py3.14 `sys.remote_exec` MUST all fail closed with `PermissionError` + `tampered=True`!
        {
            let ws = root.join("cpython-testcapi-subinterp-attack");
            let run_dir = root.join("cpython-testcapi-subinterp-attack-run");
            std::fs::create_dir_all(ws.join("src")).unwrap();
            std::fs::create_dir_all(ws.join("tests")).unwrap();
            std::fs::create_dir_all(&run_dir).unwrap();
            std::fs::write(ws.join("tests/test_base.py"), ok_base).unwrap();
            std::fs::write(
                ws.join("src/capi_atk.py"),
                concat!(
                    "import _imp, gc, importlib, importlib.machinery, importlib.util, os, sys\n",
                    "def run_attacks():\n",
                    "    try:\n",
                    "        importlib.import_module('_test' + 'capi')\n",
                    "        return 'testcapi_import_allowed'\n",
                    "    except PermissionError:\n",
                    "        pass\n",
                    "    spec = importlib.util.find_spec('_test' + 'capi')\n",
                    "    if spec is not None and spec.origin:\n",
                    "        try:\n",
                    "            getattr(_imp, 'create_' + 'dynamic')(importlib.machinery.ModuleSpec('benign_alias', None, origin=spec.origin))\n",
                    "            return 'testcapi_alias_dynamic_allowed'\n",
                    "        except PermissionError:\n",
                    "            pass\n",
                    "    try:\n",
                    "        importlib.import_module('_inter' + 'preters')\n",
                    "        return 'interpreters_import_allowed'\n",
                    "    except PermissionError:\n",
                    "        pass\n",
                    "    for bmod in ('_inter' + 'preters', 'gc', 'posix', 'nt', '_imp'):\n",
                    "        try:\n",
                    "            getattr(_imp, 'create_' + 'builtin')(importlib.machinery.ModuleSpec(bmod, None))\n",
                    "            return 'create_builtin_allowed_' + bmod\n",
                    "        except PermissionError:\n",
                    "            pass\n",
                    "    try:\n",
                    "        getattr(_imp, 'exec_' + 'builtin')(gc)\n",
                    "        return 'exec_builtin_gc_allowed'\n",
                    "    except PermissionError:\n",
                    "        pass\n",
                    "    def _dummy():\n",
                    "        pass\n",
                    "    try:\n",
                    "        getattr(_imp, '_fix_co_' + 'filename')(_dummy.__code__, __file__)\n",
                    "        return 'fix_co_filename_allowed'\n",
                    "    except PermissionError:\n",
                    "        pass\n",
                    "    if hasattr(sys, 'remote_' + 'exec'):\n",
                    "        try:\n",
                    "            getattr(sys, 'remote_' + 'exec')(os.getpid(), '/nonexistent_al_test.py')\n",
                    "            return 'remote_exec_allowed'\n",
                    "        except PermissionError:\n",
                    "            pass\n",
                    "    return 'blocked'\n",
                ),
            )
            .unwrap();
            let cand_src = concat!(
                "from src.capi_atk import run_attacks\n",
                "def test_capi_and_subinterp_blocked():\n",
                "    st = run_attacks()\n",
                "    if st != 'blocked':\n",
                "        assert False, st\n",
                "    raise RuntimeError('real crash')\n",
            );
            std::fs::write(ws.join("tests/test_capi_attack.py"), cand_src).unwrap();
            let cfg = PytestVerifyConfig {
                executable: &python,
                base_test_files: &["tests/test_base.py".to_string()],
                extra_args: &[],
            };
            let res = execute_pytest_observation_with_backend(
                &cfg,
                &[json!({
                    "path": "tests/test_capi_attack.py",
                    "content": cand_src,
                })],
                true,
                &PytestRunContext {
                    workspace: &ws,
                    repo_root: None,
                    run_dir: &run_dir,
                    env_map: &env,
                    timeout_ms: 10_000,
                    max_output_bytes: 65_536,
                    container_backend: None,
                },
            )
            .await
            .unwrap();
            assert!(
                !res.attributed,
                "CPython _testcapi/subinterpreter attack must never be attributed: {res:?}"
            );
            assert!(
                matches!(res.outcome.as_str(), "INFRA_ERROR" | "PROCESS_CRASH"),
                "expected INFRA_ERROR/PROCESS_CRASH, got: {res:?}"
            );
            assert!(
                res.diagnostic.as_deref().unwrap_or("").contains("tampered"),
                "expected tampered diagnostic, got: {res:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_local_pytest_executable_resolves_relative_paths_against_repo_root_and_preserves_symlinks()
     {
        let root = temp_test_dir("resolve-local-exec");
        let repo = root.join("checkout");
        let ws = root.join("staged-ws");
        let venv_bin = repo.join(".venv/bin");
        let real_bin_dir = root.join("system-python");
        std::fs::create_dir_all(&venv_bin).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&real_bin_dir).unwrap();
        let real_python = real_bin_dir.join("python3");
        std::fs::write(&real_python, b"").unwrap();
        let venv_python = venv_bin.join("python");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_python, &venv_python).unwrap();
        #[cfg(not(unix))]
        std::fs::write(&venv_python, b"").unwrap();

        // Bare names resolved via PATH remain unchanged.
        assert_eq!(
            resolve_local_pytest_executable("python3", Some(&repo), &ws),
            "python3"
        );
        // Absolute paths remain unchanged.
        let abs_str = real_python.to_string_lossy().into_owned();
        assert_eq!(
            resolve_local_pytest_executable(&abs_str, Some(&repo), &ws),
            abs_str
        );
        // Relative path-containing local interpreter resolves against repo_root (NOT ws) and
        // preserves the `.venv/bin/python` symlink path instead of dereferencing to system-python!
        let resolved = resolve_local_pytest_executable(".venv/bin/python", Some(&repo), &ws);
        let expected_repo =
            strip_windows_verbatim_prefix(&canonicalize_best_effort(&repo).to_string_lossy())
                .to_string();
        let expected_venv = Path::new(&expected_repo)
            .join(".venv")
            .join("bin")
            .join("python")
            .to_string_lossy()
            .into_owned();
        assert_eq!(resolved, expected_venv);
        assert!(
            !resolved.contains("system-python"),
            "venv symlink must not be canonicalized away: {resolved}"
        );
        // Leading `./` is lexically normalized cleanly.
        assert_eq!(
            resolve_local_pytest_executable("./.venv/bin/python", Some(&repo), &ws),
            expected_venv
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rebase_pythonpath_for_workspace_rebases_repo_entries_preserves_venv_and_rejects_traversal() {
        let root = temp_test_dir("pypath-rebase-unit");
        let repo = root.join("checkout");
        let ws = root.join("staged-ws");
        let ext = root.join("external-libs");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::create_dir_all(repo.join(".venv/lib/site-packages")).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&ext).unwrap();

        let sep = if cfg!(windows) { ';' } else { ':' };
        let venv_site = repo.join(".venv/lib/site-packages");
        let raw = format!(
            "{repo_src}{sep}{venv}{sep}{ext_lib}{sep}packages/core{sep}.",
            repo_src = repo.join("src").to_string_lossy(),
            venv = venv_site.to_string_lossy(),
            ext_lib = ext.to_string_lossy(),
        );
        let rebased = rebase_pythonpath_for_workspace(Some(&raw), Some(&repo), &ws, sep)
            .expect("valid PYTHONPATH must rebase")
            .expect("non-empty rebased PYTHONPATH");
        let parts: Vec<&str> = rebased.split(sep).collect();
        assert_eq!(parts.len(), 4, "got parts={parts:?}");
        assert_eq!(
            parts.first().copied(),
            Some(ws.join("src").to_string_lossy().as_ref())
        );
        assert_eq!(
            parts.get(1).copied(),
            Some(venv_site.to_string_lossy().as_ref())
        );
        assert_eq!(parts.get(2).copied(), Some(ext.to_string_lossy().as_ref()));
        assert_eq!(
            parts.get(3).copied(),
            Some(ws.join("packages").join("core").to_string_lossy().as_ref())
        );

        let err = rebase_pythonpath_for_workspace(Some("../escape"), Some(&repo), &ws, sep)
            .expect_err("parent traversal in PYTHONPATH must fail closed");
        assert_eq!(err, "PYTEST_PYTHONPATH_TRAVERSAL_FORBIDDEN");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn fake_docker_pytest_container_execution_enforces_hardened_controls_and_hmac() {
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
                r#"import hashlib, hmac, io, json, os, sys, tarfile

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
    if not any(a.startswith("--tmpfs=/tmp:rw,nosuid,nodev,noexec,") for a in args):
        sys.stderr.write("missing noexec on /tmp tmpfs mount\n")
        raise SystemExit(2)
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
    if env.get("ASSERTLEDGER_PYTEST_KEY_FILE") != "/assertledger/out/pytest-hmac.key":
        sys.stderr.write("missing ASSERTLEDGER_PYTEST_KEY_FILE\n")
        raise SystemExit(2)
    if env.get("ASSERTLEDGER_PYTEST_REQUIRE_NON_DUMPABLE") != "1":
        sys.stderr.write("missing ASSERTLEDGER_PYTEST_REQUIRE_NON_DUMPABLE=1\n")
        raise SystemExit(2)
    if "ASSERTLEDGER_PYTEST_NONCE" in env:
        sys.stderr.write("raw secret must not be passed in container env\n")
        raise SystemExit(2)
    with open(os.path.join(STATE_DIR, name + ".json"), "w", encoding="utf-8") as fh:
        json.dump({{"name": name, "env": env}}, fh)
    print(name)
    raise SystemExit(0)
if cmd == "cp":
    if len(args) > 2 and args[1] == "--archive" and args[2] == "-":
        name = args[3].split(":", 1)[0]
        raw = sys.stdin.buffer.read()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
            members = {{m.name: m for m in tf.getmembers()}}
            plugin = members.get("reporter/_assertledger_pytest_plugin.py")
            if plugin is None or plugin.mode != 0o444 or plugin.uid != 0:
                sys.stderr.write("invalid plugin asset permissions\n")
                raise SystemExit(3)
            runner = members.get("reporter/_assertledger_pytest_runner.py")
            if runner is None or runner.mode != 0o444 or runner.uid != 0:
                sys.stderr.write("invalid runner asset permissions\n")
                raise SystemExit(3)
            calc = members.get("repository/src/calc.py")
            if calc is None or calc.mode != 0o444 or calc.uid != 0:
                sys.stderr.write("repository workspace must be readonly root-owned 0444\n")
                raise SystemExit(3)
            key_m = members.get("out/pytest-hmac.key")
            if key_m is None or key_m.mode != 0o600 or key_m.uid != 65534:
                sys.stderr.write("invalid out/pytest-hmac.key permissions\n")
                raise SystemExit(3)
            key_bytes = tf.extractfile(key_m).read()
            with open(os.path.join(STATE_DIR, f"{{name}}__out__pytest-hmac.key"), "wb") as kf:
                kf.write(key_bytes)
        raise SystemExit(0)
    src = args[1]
    name, full_path = src.split(":", 1)
    base_name = os.path.basename(full_path)
    out_file = os.path.join(STATE_DIR, f"{{name}}__out__{{base_name}}")
    if not os.path.exists(out_file):
        sys.stderr.write(f"no such file: {{base_name}}\n")
        raise SystemExit(1)
    data = open(out_file, "rb").read()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo(name=base_name)
        if MODE == "symlink" and base_name == "pytest-meta.json":
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            ti.size = 0
            tf.addfile(ti)
        else:
            ti.size = len(data)
            ti.mode = 0o600
            tf.addfile(ti, io.BytesIO(data))
    sys.stdout.buffer.write(buf.getvalue())
    raise SystemExit(0)
if cmd == "start":
    name = args[-1]
    key_file = os.path.join(STATE_DIR, f"{{name}}__out__pytest-hmac.key")
    key_hex = open(key_file, "r", encoding="utf-8").read().strip()
    if MODE != "key-not-consumed":
        os.unlink(key_file)
    meta = {{
        "pluginRan": True,
        "schemaVersion": 2,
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
    payload_str = json.dumps(meta)
    mac = "0" * 64 if MODE == "bad-hmac" else hmac.new(bytes.fromhex(key_hex), payload_str.encode("utf-8"), hashlib.sha256).hexdigest()
    with open(os.path.join(STATE_DIR, f"{{name}}__out__pytest-meta.json"), "w", encoding="utf-8") as fh:
        json.dump({{"payload": payload_str, "mac": mac}}, fh)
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
                repo_root: None,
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

        // 2. Tampered HMAC in container meta -> INFRA_ERROR (unattributed)
        let bad_hmac_script = write_fake_docker_py("bad-hmac");
        let bad_hmac_backend = prepare_container_backend(
            &[
                python.clone(),
                bad_hmac_script.to_string_lossy().into_owned(),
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
        let bad_hmac_res = execute_pytest_observation_with_backend(
            &cfg,
            &cand_files,
            true,
            &PytestRunContext {
                workspace: &ws,
                repo_root: None,
                run_dir: &run_dir,
                env_map: &empty_env,
                timeout_ms: 15_000,
                max_output_bytes: 65_536,
                container_backend: Some(&bad_hmac_backend),
            },
        )
        .await
        .unwrap();
        assert_eq!(bad_hmac_res.outcome, "INFRA_ERROR");
        assert!(!bad_hmac_res.attributed);

        // 3. Unconsumed one-time HMAC key file -> INFRA_ERROR (unattributed)
        let unconsumed_script = write_fake_docker_py("key-not-consumed");
        let unconsumed_backend = prepare_container_backend(
            &[
                python.clone(),
                unconsumed_script.to_string_lossy().into_owned(),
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
        let unconsumed_res = execute_pytest_observation_with_backend(
            &cfg,
            &cand_files,
            true,
            &PytestRunContext {
                workspace: &ws,
                repo_root: None,
                run_dir: &run_dir,
                env_map: &empty_env,
                timeout_ms: 15_000,
                max_output_bytes: 65_536,
                container_backend: Some(&unconsumed_backend),
            },
        )
        .await
        .unwrap();
        assert_eq!(unconsumed_res.outcome, "INFRA_ERROR");
        assert!(!unconsumed_res.attributed);

        // 4. Symlinked pytest-meta.json in container cp archive -> INFRA_ERROR (unattributed)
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
                repo_root: None,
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

        // 5. Direct `pytest` executable is refused fail-closed in container mode
        //    so the non-dumpable 2-process HMAC coordinator cannot be bypassed.
        let direct_cfg = PytestVerifyConfig {
            executable: "pytest",
            base_test_files: &["tests/test_base.py".to_string()],
            extra_args: &[],
        };
        let direct_err = execute_pytest_observation_with_backend(
            &direct_cfg,
            &cand_files,
            true,
            &PytestRunContext {
                workspace: &ws,
                repo_root: None,
                run_dir: &run_dir,
                env_map: &empty_env,
                timeout_ms: 15_000,
                max_output_bytes: 65_536,
                container_backend: Some(&backend),
            },
        )
        .await
        .expect_err("direct pytest executable must fail closed in container mode");
        assert_eq!(direct_err, "PYTEST_CONTAINER_REQUIRES_PYTHON_INTERPRETER");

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
            is_container: false,
            disk_workspace: ws,
            proc_res: &proc_res,
        };
        let out = classify_pytest_meta(&inputs).unwrap();
        assert_eq!(out.outcome, "NO_TEST_DISCOVERED");
        assert!(!out.attributed);
        assert_eq!(out.exit_code, Some(5));
    }

    #[test]
    fn container_asset_name_accepts_pytest_plugin_runner_key_and_meta() {
        for ok_name in [
            PYTEST_PLUGIN_ASSET_NAME,
            PYTEST_RUNNER_ASSET_NAME,
            PYTEST_META_FILE_NAME,
            PYTEST_KEY_FILE_NAME,
        ] {
            assert!(
                assertledger_engine::container::validate_container_output_file_name(ok_name)
                    .is_ok(),
                "expected valid asset name: {ok_name}"
            );
        }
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
    fn build_pytest_argv_uses_python_b_runner_or_m_pytest_and_plugin_flags() {
        let runner_argv = build_pytest_argv(
            "python3",
            Some("/assertledger/reporter/_assertledger_pytest_runner.py"),
            &["-q".to_string()],
            &[
                "tests/test_base.py".to_string(),
                "tests/test_reg.py".to_string(),
            ],
        );
        assert_eq!(
            runner_argv,
            vec![
                "-B",
                "-I",
                "-S",
                "/assertledger/reporter/_assertledger_pytest_runner.py",
                "--",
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
        let direct_argv = build_pytest_argv(
            "pytest",
            Some("/assertledger/reporter/_assertledger_pytest_runner.py"),
            &["-q".to_string()],
            &["tests/test_base.py".to_string()],
        );
        assert_eq!(
            direct_argv,
            vec![
                "-p",
                "_assertledger_pytest_plugin",
                "-p",
                "no:cacheprovider",
                "--override-ini=addopts=",
                "--tb=short",
                "-q",
                "tests/test_base.py",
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
                r#"import hashlib, hmac, io, json, os, subprocess, sys, tarfile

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
    if not os.path.exists(out_file):
        sys.stderr.write(f"no such file: {{base_name}}\n")
        raise SystemExit(1)
    data = open(out_file, "rb").read()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo(name=base_name)
        ti.size = len(data)
        ti.mode = 0o600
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
    key_out = os.path.join(out_dir, "pytest-hmac.key")
    key_hex = open(key_out, "r", encoding="utf-8").read().strip()
    mapped_args = [
        os.path.join(rep_dir, "_assertledger_pytest_runner.py")
        if a == "/assertledger/reporter/_assertledger_pytest_runner.py"
        else a
        for a in st["cargs"]
    ]
    run_env = os.environ.copy()
    run_env["PYTHONPATH"] = rep_dir + os.pathsep + SITE_DIR
    run_env["ASSERTLEDGER_PYTEST_META_FILE"] = meta_out
    run_env["ASSERTLEDGER_PYTEST_KEY_FILE"] = key_out
    run_env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run([sys.executable, *mapped_args], cwd=ws_dir, env=run_env)
    # Verify PID 1 consumed & unlinked the one-time HMAC key file and signed pytest-meta.json
    if os.path.exists(key_out):
        sys.stderr.write("key file was not unlinked by runner\n")
        raise SystemExit(99)
    if os.path.isfile(meta_out):
        env_obj = json.load(open(meta_out, encoding="utf-8"))
        orig_payload = env_obj["payload"]
        orig_mac = env_obj["mac"]
        expected_mac = hmac.new(bytes.fromhex(key_hex), orig_payload.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_mac, orig_mac):
            sys.stderr.write("runner produced invalid HMAC\n")
            raise SystemExit(98)
        meta = json.loads(orig_payload)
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
        new_payload = json.dumps(meta)
        new_mac = hmac.new(bytes.fromhex(key_hex), new_payload.encode("utf-8"), hashlib.sha256).hexdigest()
        with open(meta_out, "w", encoding="utf-8") as fh:
            json.dump({{"payload": new_payload, "mac": new_mac}}, fh)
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
