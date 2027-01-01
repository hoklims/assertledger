//! Native fail-closed `jest` verification adapter runner (Windows, macOS, Linux).
//!
//! Safety & integrity invariants:
//! - Strictly argv-only: resolves `<repo>/node_modules/jest/bin/jest.js` (or
//!   `jest-cli/bin/jest.js` / `NODE_PATH`) and invokes `node` directly — ZERO shells,
//!   ZERO `.cmd`/`.bat` shims.
//! - Preloads a controlled CommonJS freeze script (`assertledger-jest-freeze.cjs`) via
//!   `node --require` (or `NODE_OPTIONS=--require=...` in container mode) to freeze
//!   `node:assert` / `node:assert/strict` before Jest or user/test code runs.
//! - Attaches a run-scoped controlled CommonJS Jest reporter (`assertledger-jest-reporter.cjs`)
//!   in the parent Jest coordinator process (PID 1), while executing candidate tests in an
//!   isolated child worker process (`--maxWorkers=1 --workerThreads=false`, forcing
//!   `shouldRunInBand = () => false`) sandboxed with Node `--permission` (denying `/proc` and
//!   `/assertledger/out` in C++ before syscalls). The `evidenceKey` signing key exists ONLY in
//!   PID 1 (never in candidate worker memory), and worker `TestResult` payloads are
//!   authenticated across JSON IPC via a per-worker HMAC token BEFORE `deepCyclicCopy` strips
//!   `JestAssertionError` prototypes:
//!   1. Captures `testExecError`, `leaks`, `openHandles`, `wasInterrupted`, and
//!      `numRuntimeErrorTestSuites`.
//!   2. Inspects `failureDetails` proxy-safely and getter-safely for genuine Jest
//!      `matcherResult` or Node/Chai structured `AssertionError` / `ERR_ASSERTION`
//!      (as a secondary guard, NEVER sole authentication).
//!   3. Extracts exact `(file, line, column)` top user-code V8 stack frame coordinates
//!      strictly after `err.message` (NEVER matching forged frames inside error messages),
//!      which Rust independently authenticates against the declared candidate file's exact
//!      AST call site (`js_guard::source_site_is_js_assertion_call_for_path`) plus full
//!      candidate and workspace anti-shadowing checks (`JsGuardProfile::Jest`).
//! - `testExecError` / syntax / transform failures map to `COMPILE_FAILURE` /
//!   `COLLECTION_FAILURE` (unattributed).
//! - Generic `Error` / `TypeError` / hook crashes (`beforeAll`/`afterAll`/`beforeEach`/`afterEach`)
//!   and `baseTestFiles` failures map to `PROCESS_CRASH` (unattributed) — NEVER `ASSERTION_FAILURE`.

use crate::container::{ContainerBackend, ContainerExecution, run_container_execution};
use crate::js_guard::{
    JsGuardProfile, source_site_is_js_assertion_call_for_path,
    source_site_is_js_promise_assertion_call_for_path,
    workspace_shadows_js_assertion_api_with_profile,
};
use crate::process::{CapturedOutput, ProcessInput, ProcessOutcome, ProcessResult, run_process};
use crate::vitest_verify::{
    canonical_rel_key_with_case, find_vitest_node_modules, mount_vitest_node_modules,
    stderr_indicates_unhandled_error,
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

const CONTROLLED_REPORT_MAXIMUM_BYTES: usize = 8 * 1024 * 1024;
const CONTROLLED_META_MAXIMUM_BYTES: usize = 512 * 1024;
static JEST_HMAC_KEY_SEQ: AtomicU64 = AtomicU64::new(1);

const JEST_REPORT_NAME: &str = "jest-report.json";
const JEST_META_NAME: &str = "jest-meta.json";
const JEST_KEY_NAME: &str = "jest-hmac.key";
const JEST_REPORTER_ASSET: &str = "assertledger-jest-reporter.cjs";
const JEST_FREEZE_ASSET: &str = "assertledger-jest-freeze.cjs";

/// Controlled CommonJS preload loaded via `node --require` before `jest.js`.
/// 1. Freezes Node's built-in `node:assert` / `node:assert/strict` namespaces before any
///    workspace or candidate code runs so mutating `assert.equal` fails immediately.
/// 2. In PID 1 (Jest parent coordinator): forces `jest-core`'s `shouldRunInBand` to `false`
///    so candidate tests NEVER execute in the address space holding `evidenceKey`, and wraps
///    `child_process.fork` to launch Jest workers under Node's C++ `--permission` sandbox
///    (denying `/proc` and `/assertledger/out`, read-only repository, `/tmp`-only writes, no
///    child processes/workers/addons/symlinks) with an ephemeral per-worker HMAC token.
/// 3. In PID 2 (sandboxed Jest child worker): hooks `jest-util`'s `deepCyclicCopy` BEFORE
///    prototype stripping to authenticate genuine unstripped `JestAssertionError` / `AssertionError`
///    instances and V8 user frames, and locks `process.send` (`writable: false, configurable: false`)
///    so only genuine `deepCyclicCopy`-produced `TestResult` objects signed with the worker token
///    can be sent to PID 1 over IPC.
const JEST_FREEZE_PRELOAD_SOURCE: &str = r#""use strict";
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const Module = require("node:module");
const childProcess = require("node:child_process");
const { createHmac, createHash, randomBytes, timingSafeEqual } = require("node:crypto");
const { types: utilTypes } = require("node:util");
const nodeAssert = require("node:assert");
const nodeAssertStrict = require("node:assert/strict");
try { Object.freeze(nodeAssertStrict); } catch {}
try { Object.freeze(nodeAssert); } catch {}
try { if (nodeAssert && nodeAssert.strict) Object.freeze(nodeAssert.strict); } catch {}

const getOwnPropDesc = Object.getOwnPropertyDescriptor;
const getProto = Object.getPrototypeOf;
const hasOwn = Object.prototype.hasOwnProperty;
const stringifyJson = JSON.stringify;
const bufferFrom = Buffer.from.bind(Buffer);

const isWorkerMode = process.env.ASSERTLEDGER_JEST_WORKER_MODE === "1";
delete process.env.ASSERTLEDGER_JEST_WORKER_MODE;
const requireSandboxedWorker = process.env.ASSERTLEDGER_JEST_REQUIRE_SANDBOX_WORKER === "1";
delete process.env.ASSERTLEDGER_JEST_REQUIRE_SANDBOX_WORKER;
let workerAuthKey = null;

const authenticatedJestAssertionCopies = new WeakSet();
const authenticatedWorkerResults = new WeakMap();
const wrappedDeepCyclicFns = new WeakSet();
const issuedWorkerKeys = [];

function hasProxyInChain(obj) {
  let cur = obj;
  let hops = 0;
  while (cur && (typeof cur === "object" || typeof cur === "function") && hops < 32) {
    if (utilTypes.isProxy(cur)) return true;
    try {
      cur = getProto(cur);
    } catch {
      return true;
    }
    hops++;
  }
  return false;
}

function getOwnDataProperty(obj, key) {
  if (!obj || (typeof obj !== "object" && typeof obj !== "function")) return undefined;
  let cur = obj;
  let hops = 0;
  while (cur && (typeof cur === "object" || typeof cur === "function") && hops < 32) {
    if (utilTypes.isProxy(cur)) return undefined;
    let desc;
    try {
      desc = getOwnPropDesc(cur, key);
    } catch {
      return undefined;
    }
    if (desc) {
      if ("get" in desc || "set" in desc) return undefined;
      return desc.value;
    }
    try {
      cur = getProto(cur);
    } catch {
      return undefined;
    }
    hops++;
  }
  return undefined;
}

function unwrapFailureError(detail) {
  if (!detail || typeof detail !== "object" || hasProxyInChain(detail)) return null;
  const inner = getOwnDataProperty(detail, "error");
  if (inner && typeof inner === "object" && !hasProxyInChain(inner)) {
    return { err: inner, outer: detail };
  }
  return { err: detail, outer: detail };
}

function hasValidMatcherResult(obj) {
  const mr = getOwnDataProperty(obj, "matcherResult");
  if (!mr || typeof mr !== "object" || hasProxyInChain(mr)) return false;
  const pass = getOwnDataProperty(mr, "pass");
  const message = getOwnDataProperty(mr, "message");
  return (
    typeof pass === "boolean" &&
    (typeof message === "function" || typeof message === "string")
  );
}

function stripAnsi(text) {
  return text.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "");
}

function isGenuineUnstrippedJestAssertionError(err) {
  if (!err || typeof err !== "object" || hasProxyInChain(err)) return false;
  if (hasOwn.call(err, "constructor")) return false;
  let proto;
  try {
    proto = getProto(err);
  } catch {
    return false;
  }
  if (!proto || proto === Object.prototype || typeof proto !== "object" || hasProxyInChain(proto)) {
    return false;
  }
  const ctor = getOwnDataProperty(proto, "constructor");
  if (typeof ctor !== "function" || hasProxyInChain(ctor)) return false;
  if (getOwnDataProperty(ctor, "name") !== "JestAssertionError") return false;
  let parentProto;
  try {
    parentProto = getProto(proto);
  } catch {
    return false;
  }
  if (!parentProto || typeof parentProto !== "object" || hasProxyInChain(parentProto)) {
    return false;
  }
  const parentCtor = getOwnDataProperty(parentProto, "constructor");
  if (typeof parentCtor !== "function" || hasProxyInChain(parentCtor)) return false;
  return getOwnDataProperty(parentCtor, "name") === "Error";
}

function isPromiseStateMessageMatch(err) {
  const ownName = getOwnDataProperty(err, "name");
  if (ownName !== undefined && ownName !== "Error" && ownName !== "JestAssertionError") {
    return false;
  }
  const rawMsg = getOwnDataProperty(err, "message");
  if (typeof rawMsg !== "string" || rawMsg.length === 0) return false;
  const cleanMsg = stripAnsi(rawMsg);
  const firstLine = cleanMsg
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => l.length > 0);
  if (
    !firstLine ||
    !/^expect\(.*\)\.(?:resolves|rejects)(?:\.not)?\.[A-Za-z0-9_$]+\(/.test(firstLine)
  ) {
    return false;
  }
  return (
    cleanMsg.includes("Received promise rejected instead of resolved") ||
    cleanMsg.includes("Received promise resolved instead of rejected") ||
    cleanMsg.includes("value must be a promise")
  );
}

function classifyUnstrippedAssertion(detail) {
  const pair = unwrapFailureError(detail);
  if (!pair) return "none";
  const { err, outer } = pair;
  if (hasValidMatcherResult(err) || (outer !== err && hasValidMatcherResult(outer))) {
    return "matcher";
  }
  const name = getOwnDataProperty(err, "name");
  if (name === "AssertionError" || name === "ChaiAssertionError") {
    if (getOwnDataProperty(err, "code") === "ERR_ASSERTION") return "matcher";
    if (typeof getOwnDataProperty(err, "showDiff") === "boolean") return "matcher";
    if (hasOwn.call(err, "actual") && hasOwn.call(err, "expected")) return "matcher";
    const op = getOwnDataProperty(err, "operator");
    if (typeof op === "string" && op.length > 0) return "matcher";
  }
  if (
    (isGenuineUnstrippedJestAssertionError(err) && isPromiseStateMessageMatch(err)) ||
    (outer !== err &&
      isGenuineUnstrippedJestAssertionError(outer) &&
      isPromiseStateMessageMatch(outer))
  ) {
    return "promise_state";
  }
  return "none";
}

function parseFrameLine(trimmed) {
  if (!trimmed.startsWith("at ")) return null;
  let loc = trimmed.slice(3).trim();
  if (loc.startsWith("async ")) {
    loc = loc.slice("async ".length).trim();
  }
  if (loc.endsWith(")")) {
    let depth = 0;
    let openIdx = -1;
    for (let i = loc.length - 1; i >= 0; i--) {
      const ch = loc[i];
      if (ch === ")") {
        depth++;
      } else if (ch === "(") {
        depth--;
        if (depth === 0) {
          openIdx = i;
          break;
        }
      }
    }
    if (openIdx > 0 && loc[openIdx - 1] === " ") {
      loc = loc.slice(openIdx + 1, -1).trim();
    } else {
      const fallbackSep = loc.indexOf(" (");
      if (fallbackSep > 0) {
        loc = loc.slice(fallbackSep + 2, -1).trim();
      } else {
        return null;
      }
    }
  }
  const m = loc.match(/^(.*):(\d+):(\d+)$/);
  if (!m) return null;
  let file = m[1].trim();
  const line = Number(m[2]);
  const column = Number(m[3]);
  if (!file || !Number.isFinite(line) || !Number.isFinite(column) || line <= 0 || column <= 0) {
    return null;
  }
  if (file.startsWith("file:///")) {
    try {
      file = decodeURIComponent(file.slice("file:///".length));
    } catch {
      file = file.slice("file:///".length);
    }
    if (!/^[A-Za-z]:/.test(file)) {
      file = "/" + file;
    }
  }
  if (
    file === "<anonymous>" ||
    file.startsWith("node:") ||
    file.startsWith("internal/") ||
    file.includes("node_modules/") ||
    file.includes("node_modules\\") ||
    file.endsWith("assertledger-jest-reporter.cjs") ||
    file.endsWith("assertledger-jest-freeze.cjs")
  ) {
    return null;
  }
  return { file, line, column };
}

function safeReadStack(obj) {
  if (!obj || typeof obj !== "object" || hasProxyInChain(obj)) return "";
  try {
    const desc = getOwnPropDesc(obj, "stack");
    if (desc && typeof desc.value === "string") return desc.value;
    const s = obj.stack;
    return typeof s === "string" ? s : "";
  } catch {
    return "";
  }
}

function extractUserFrameFromV8Stack(detail, fallbackStack) {
  const pair = unwrapFailureError(detail);
  if (!pair) return null;
  const { err, outer } = pair;
  const errStack = safeReadStack(err);
  const outerStack = outer !== err ? safeReadStack(outer) : "";
  const rawStack =
    errStack.length > 0
      ? errStack
      : outerStack.length > 0
        ? outerStack
        : typeof fallbackStack === "string"
          ? fallbackStack
          : "";
  if (!rawStack) return null;
  const errMsg = getOwnDataProperty(err, "message");
  const outerMsg = outer !== err ? getOwnDataProperty(outer, "message") : undefined;
  const msg =
    typeof errMsg === "string" && errMsg.length > 0
      ? errMsg
      : typeof outerMsg === "string" && outerMsg.length > 0
        ? outerMsg
        : "";
  let body = rawStack;
  if (msg.length > 0) {
    const idx = body.indexOf(msg);
    if (idx >= 0) {
      body = body.slice(idx + msg.length);
    } else {
      const cleanBody = stripAnsi(body);
      const cleanMsg = stripAnsi(msg);
      const cleanIdx = cleanBody.indexOf(cleanMsg);
      if (cleanIdx >= 0) {
        body = cleanBody.slice(cleanIdx + cleanMsg.length);
      } else {
        const nl = body.indexOf("\n");
        if (nl >= 0) body = body.slice(nl + 1);
      }
    }
  } else {
    const nl = body.indexOf("\n");
    if (nl >= 0) body = body.slice(nl + 1);
  }
  for (const rawLine of body.split(/\r?\n/)) {
    const parsed = parseFrameLine(rawLine.trim());
    if (parsed) return parsed;
  }
  return null;
}

function computeFailureMessagesDigest(messages) {
  const safeMsgs = Array.isArray(messages)
    ? messages.map((m) => (typeof m === "string" ? m : ""))
    : [];
  return createHash("sha256").update(safeMsgs.join("\x1f"), "utf8").digest("hex");
}

function buildWorkerSuiteMeta(value) {
  if (!value || typeof value !== "object" || hasProxyInChain(value)) return null;
  const filePath = getOwnDataProperty(value, "testFilePath");
  if (typeof filePath !== "string" || filePath.length === 0) return null;
  const assertions = getOwnDataProperty(value, "testResults");
  if (!Array.isArray(assertions)) return null;
  const execErr = getOwnDataProperty(value, "testExecError");
  const hasTestExecError = Boolean(execErr);
  let testExecErrorMessage = "";
  if (execErr && typeof execErr === "object") {
    const m = getOwnDataProperty(execErr, "message");
    const s = safeReadStack(execErr);
    if (typeof m === "string") testExecErrorMessage = m;
    else if (typeof s === "string") testExecErrorMessage = s;
  } else if (typeof execErr === "string") {
    testExecErrorMessage = execErr;
  }
  const leaks = Boolean(getOwnDataProperty(value, "leaks"));
  const openHandles = getOwnDataProperty(value, "openHandles");
  const openHandleCount = Array.isArray(openHandles) ? openHandles.length : 0;
  const failedTests = [];
  let passedTests = 0;
  for (const tc of assertions) {
    if (!tc || typeof tc !== "object") continue;
    const status = getOwnDataProperty(tc, "status");
    if (status === "passed") {
      passedTests++;
      continue;
    }
    if (status !== "failed") continue;
    const details = Array.isArray(getOwnDataProperty(tc, "failureDetails"))
      ? getOwnDataProperty(tc, "failureDetails")
      : [];
    const messages = Array.isArray(getOwnDataProperty(tc, "failureMessages"))
      ? getOwnDataProperty(tc, "failureMessages")
      : [];
    const failureMessagesDigest = computeFailureMessagesDigest(messages);
    const kinds = details.map((d) => classifyUnstrippedAssertion(d));
    const allStructured = details.length > 0 && kinds.every((k) => k !== "none");
    const frameLocations = [];
    let allHaveFrames = details.length > 0;
    for (let i = 0; i < details.length; i++) {
      const d = details[i];
      const fallbackStack =
        messages.length === details.length && typeof messages[i] === "string" ? messages[i] : "";
      const frame = extractUserFrameFromV8Stack(d, fallbackStack);
      if (!frame || frame.column <= 0) {
        allHaveFrames = false;
      } else {
        frameLocations.push({
          file: frame.file,
          line: frame.line,
          column: frame.column,
          promiseStateOnly: kinds[i] === "promise_state",
        });
      }
    }
    failedTests.push({
      allStructuredAssertions: allStructured,
      allHaveUserFrames: allHaveFrames,
      frameLocations,
      failureMessagesDigest,
    });
  }
  return {
    testFilePath: filePath,
    hasTestExecError,
    testExecErrorMessage,
    leaks,
    openHandleCount,
    passedTests,
    totalTests: assertions.length,
    failedTests,
  };
}

function liveResultMatchesSuiteMeta(resultObj, meta) {
  if (!resultObj || typeof resultObj !== "object" || !meta) return false;
  if (resultObj.testFilePath !== meta.testFilePath) return false;
  const assertions = Array.isArray(resultObj.testResults) ? resultObj.testResults : null;
  if (!assertions || assertions.length !== meta.totalTests) return false;
  let passed = 0;
  let failedIdx = 0;
  for (const tc of assertions) {
    if (!tc || typeof tc !== "object") continue;
    if (tc.status === "passed") {
      passed++;
    } else if (tc.status === "failed") {
      const expected = meta.failedTests[failedIdx++];
      if (!expected) return false;
      const digest = computeFailureMessagesDigest(tc.failureMessages);
      if (digest !== expected.failureMessagesDigest) return false;
    }
  }
  return passed === meta.passedTests && failedIdx === meta.failedTests.length;
}

function collectGenuineJestAssertionCoords(value) {
  const coords = [];
  if (!value || typeof value !== "object" || hasProxyInChain(value)) return coords;
  if (typeof getOwnDataProperty(value, "testFilePath") !== "string") return coords;
  const testResults = getOwnDataProperty(value, "testResults");
  if (!Array.isArray(testResults)) return coords;
  for (let tcIdx = 0; tcIdx < testResults.length; tcIdx++) {
    const tc = testResults[tcIdx];
    if (!tc || typeof tc !== "object" || hasProxyInChain(tc)) continue;
    const details = getOwnDataProperty(tc, "failureDetails");
    if (!Array.isArray(details)) continue;
    for (let detailIdx = 0; detailIdx < details.length; detailIdx++) {
      const detail = details[detailIdx];
      if (!detail || typeof detail !== "object" || hasProxyInChain(detail)) continue;
      const inner = getOwnDataProperty(detail, "error");
      const detailOk = isGenuineUnstrippedJestAssertionError(detail);
      const innerOk = Boolean(
        inner && typeof inner === "object" && isGenuineUnstrippedJestAssertionError(inner)
      );
      if (detailOk || innerOk) {
        coords.push({ tcIdx, detailIdx, markDetail: detailOk, markInner: innerOk });
      }
    }
  }
  return coords;
}

function wrapDeepCyclicCopyFn(origFn) {
  if (typeof origFn !== "function") return origFn;
  if (wrappedDeepCyclicFns.has(origFn)) return origFn;
  const wrapped = function assertledgerDeepCyclicCopy(value) {
    const authCoords = collectGenuineJestAssertionCoords(value);
    const workerMeta = isWorkerMode ? buildWorkerSuiteMeta(value) : null;
    const copied = origFn.apply(this, arguments);
    if (workerMeta && copied && typeof copied === "object") {
      authenticatedWorkerResults.set(copied, workerMeta);
    }
    if (authCoords.length > 0 && copied && typeof copied === "object") {
      const copiedResults = getOwnDataProperty(copied, "testResults");
      if (Array.isArray(copiedResults)) {
        for (const coord of authCoords) {
          const copiedTc = copiedResults[coord.tcIdx];
          if (!copiedTc || typeof copiedTc !== "object") continue;
          const copiedDetails = getOwnDataProperty(copiedTc, "failureDetails");
          if (!Array.isArray(copiedDetails)) continue;
          const copiedDetail = copiedDetails[coord.detailIdx];
          if (!copiedDetail || typeof copiedDetail !== "object") continue;
          if (coord.markDetail) {
            authenticatedJestAssertionCopies.add(copiedDetail);
          }
          if (coord.markInner) {
            const copiedInner = getOwnDataProperty(copiedDetail, "error");
            if (copiedInner && typeof copiedInner === "object") {
              authenticatedJestAssertionCopies.add(copiedInner);
            }
          }
        }
      }
    }
    return copied;
  };
  wrappedDeepCyclicFns.add(wrapped);
  return wrapped;
}

function detectPermissionFlag() {
  if (process.allowedNodeEnvironmentFlags) {
    if (process.allowedNodeEnvironmentFlags.has("--permission")) return "--permission";
    if (process.allowedNodeEnvironmentFlags.has("--experimental-permission")) {
      return "--experimental-permission";
    }
  }
  return null;
}

function collectMinimalUnixReadAllows(modulePath, childEnv, isContainer) {
  const allowed = new Set();
  const addIfSafe = (p) => {
    if (typeof p !== "string" || p.length === 0) return;
    const norm = path.resolve(p);
    if (
      norm === "/" ||
      norm === "/proc" ||
      norm.startsWith("/proc/") ||
      norm === "/dev" ||
      norm.startsWith("/dev/") ||
      norm === "/sys" ||
      norm.startsWith("/sys/") ||
      norm === "/assertledger" ||
      norm === "/assertledger/out" ||
      norm.startsWith("/assertledger/out/")
    ) {
      return;
    }
    allowed.add(norm);
    try {
      const real = fs.realpathSync(norm);
      if (
        real !== "/" &&
        real !== "/proc" &&
        !real.startsWith("/proc/") &&
        real !== "/dev" &&
        !real.startsWith("/dev/") &&
        real !== "/sys" &&
        !real.startsWith("/sys/") &&
        real !== "/assertledger" &&
        real !== "/assertledger/out" &&
        !real.startsWith("/assertledger/out/")
      ) {
        allowed.add(real);
      }
    } catch {}
  };

  for (const baseDir of ["/usr", "/lib", "/lib64", "/bin", "/etc", "/tmp"]) {
    if (fs.existsSync(baseDir)) addIfSafe(baseDir);
  }
  addIfSafe(path.dirname(path.dirname(process.execPath)));
  addIfSafe(path.dirname(__filename));
  if (typeof modulePath === "string" && modulePath.length > 0) {
    let cur = path.dirname(path.resolve(modulePath));
    addIfSafe(cur);
    const nmIdx = cur.indexOf("/node_modules");
    if (nmIdx > 0) {
      addIfSafe(cur.slice(0, nmIdx + "/node_modules".length));
    }
  }
  const nodePathEnv = (childEnv && childEnv.NODE_PATH) || process.env.NODE_PATH || "";
  for (const entry of String(nodePathEnv).split(":")) {
    if (entry.trim().length > 0) addIfSafe(entry.trim());
  }
  if (isContainer) {
    addIfSafe("/assertledger/repository");
    addIfSafe("/assertledger/reporter");
  } else {
    addIfSafe(process.cwd());
    addIfSafe(os.tmpdir());
    if (process.platform === "darwin") {
      for (const macDir of ["/var", "/private/var", "/private/tmp", "/opt"]) {
        if (fs.existsSync(macDir)) addIfSafe(macDir);
      }
    }
  }
  const flags = [];
  for (const dir of allowed) {
    flags.push(`--allow-fs-read=${dir}`);
  }
  if (isContainer) {
    flags.push("--allow-fs-read=/assertledger/node_modules");
    flags.push("--allow-fs-read=/assertledger/node_modules/*");
    flags.push("--allow-fs-read=/assertledger/package.json");
    flags.push("--allow-fs-read=/assertledger/.pnp.cjs");
    flags.push("--allow-fs-read=/assertledger/.pnp.js");
  }
  flags.push("--allow-fs-read=/node_modules");
  flags.push("--allow-fs-read=/node_modules/*");
  flags.push("--allow-fs-read=/package.json");
  flags.push("--allow-fs-read=/.pnp.cjs");
  flags.push("--allow-fs-read=/.pnp.js");
  return flags;
}

function buildWorkerSandboxExecArgv(modulePath, existingExecArgv, childEnv) {
  const cleaned = Array.isArray(existingExecArgv)
    ? existingExecArgv.filter(
        (arg) =>
          typeof arg === "string" &&
          arg !== "--permission" &&
          arg !== "--experimental-permission" &&
          !arg.startsWith("--allow-")
      )
    : [];
  const hasFreezeReq =
    cleaned.some((a) => a.includes("assertledger-jest-freeze.cjs")) ||
    String((childEnv && childEnv.NODE_OPTIONS) || "").includes("assertledger-jest-freeze.cjs");
  const reqArgs = hasFreezeReq ? [] : ["--require", __filename];
  const hasSigusr1Flag = Boolean(
    process.allowedNodeEnvironmentFlags &&
      process.allowedNodeEnvironmentFlags.has("--disable-sigusr1")
  );
  const sigusr1Args = hasSigusr1Flag ? ["--disable-sigusr1"] : [];
  const permFlag = detectPermissionFlag();
  if (requireSandboxedWorker) {
    if (!permFlag || !hasSigusr1Flag || process.platform === "win32") {
      throw new Error(
        "assertledger: Node --permission and --disable-sigusr1 are required for isolated Jest workers"
      );
    }
    const readArgs = collectMinimalUnixReadAllows(modulePath, childEnv, true);
    return [
      permFlag,
      ...readArgs,
      "--allow-fs-write=/tmp",
      "--no-enable-source-maps",
      "--disable-sigusr1",
      ...reqArgs,
      ...cleaned,
    ];
  }
  if (permFlag && process.platform !== "win32") {
    const readArgs = collectMinimalUnixReadAllows(modulePath, childEnv, false);
    const tmp = os.tmpdir();
    const writeArgs = [`--allow-fs-write=${tmp}`];
    try {
      const realTmp = fs.realpathSync(tmp);
      if (realTmp !== tmp) writeArgs.push(`--allow-fs-write=${realTmp}`);
    } catch {}
    return [
      permFlag,
      ...readArgs,
      ...writeArgs,
      "--no-enable-source-maps",
      ...sigusr1Args,
      ...reqArgs,
      ...cleaned,
    ];
  }
  return ["--no-enable-source-maps", ...sigusr1Args, ...reqArgs, ...cleaned];
}

if (isWorkerMode) {
  // Receive ephemeral worker HMAC key over FIFO IPC init message (NEVER in process.env or argv)
  // and swallow the init frame before `jest-worker`'s `processChild.js` listener sees it.
  const wrappedMessageListeners = new WeakMap();
  const wrapMsgListener = (fn) => {
    if (typeof fn !== "function") return fn;
    const existing = wrappedMessageListeners.get(fn);
    if (existing) return existing;
    const wrapped = function assertledgerFilterInitMessage(msg) {
      if (
        Array.isArray(msg) &&
        msg.length === 2 &&
        msg[0] === "__assertledger_worker_init"
      ) {
        if (
          workerAuthKey === null &&
          typeof msg[1] === "string" &&
          /^[0-9a-f]{64}$/u.test(msg[1])
        ) {
          workerAuthKey = bufferFrom(msg[1], "hex");
        }
        return;
      }
      return fn.apply(this, arguments);
    };
    wrappedMessageListeners.set(fn, wrapped);
    return wrapped;
  };
  const rawProcessOnce = typeof process.once === "function" ? process.once.bind(process) : null;
  for (const regMethod of ["on", "addListener", "once", "prependListener", "prependOnceListener"]) {
    const origReg = process[regMethod];
    if (typeof origReg === "function") {
      process[regMethod] = function assertledgerWrapMsgReg(eventName, listener) {
        if (eventName === "message" && typeof listener === "function") {
          return origReg.call(this, eventName, wrapMsgListener(listener));
        }
        return origReg.apply(this, arguments);
      };
    }
  }
  for (const remMethod of ["removeListener", "off"]) {
    const origRem = process[remMethod];
    if (typeof origRem === "function") {
      process[remMethod] = function assertledgerWrapMsgRem(eventName, listener) {
        if (eventName === "message" && typeof listener === "function") {
          return origRem.call(this, eventName, wrappedMessageListeners.get(listener) || listener);
        }
        return origRem.apply(this, arguments);
      };
    }
  }
  if (rawProcessOnce) {
    rawProcessOnce("message", function assertledgerCaptureInit(msg) {
      if (
        workerAuthKey === null &&
        Array.isArray(msg) &&
        msg.length === 2 &&
        msg[0] === "__assertledger_worker_init" &&
        typeof msg[1] === "string" &&
        /^[0-9a-f]{64}$/u.test(msg[1])
      ) {
        workerAuthKey = bufferFrom(msg[1], "hex");
      }
    });
  }

  // Lock down PID 2's IPC channel so untrusted candidate code cannot forge Jest `TestResult`s.
  if (typeof process.send === "function") {
    const origSend = process.send.bind(process);
    const guardedSend = function assertledgerGuardedWorkerSend(msg) {
      if (!Array.isArray(msg) || typeof msg[0] !== "number") {
        throw new TypeError("assertledger: unauthorized Jest worker IPC message");
      }
      const msgType = msg[0];
      if (msgType === 0) {
        const resultObj = msg[1];
        if (resultObj !== undefined) {
          if (workerAuthKey === null) {
            throw new TypeError("assertledger: Jest worker auth key not initialized");
          }
          if (
            !resultObj ||
            typeof resultObj !== "object" ||
            !authenticatedWorkerResults.has(resultObj)
          ) {
            throw new TypeError("assertledger: unauthorized Jest worker IPC result");
          }
          const suiteMeta = authenticatedWorkerResults.get(resultObj);
          authenticatedWorkerResults.delete(resultObj);
          if (!liveResultMatchesSuiteMeta(resultObj, suiteMeta)) {
            throw new TypeError("assertledger: Jest worker TestResult mutated after deepCyclicCopy");
          }
          suiteMeta.leaks = Boolean(resultObj.leaks);
          suiteMeta.openHandleCount = Array.isArray(resultObj.openHandles)
            ? resultObj.openHandles.length
            : 0;
          const payload = stringifyJson(suiteMeta);
          const mac = createHmac("sha256", workerAuthKey).update(payload, "utf8").digest("hex");
          resultObj.__assertledgerWorkerMeta = { payload, mac };
        }
      } else if (msgType !== 1 && msgType !== 2 && msgType !== 3 && msgType !== 4) {
        throw new TypeError("assertledger: unauthorized Jest worker IPC message type");
      }
      return origSend.apply(process, arguments);
    };
    const cloneSendOverrides = new WeakMap();
    try {
      Object.defineProperty(process, "send", {
        get() {
          return this === process ? guardedSend : cloneSendOverrides.get(this);
        },
        set(v) {
          if (this !== process) {
            cloneSendOverrides.set(this, v);
          }
        },
        enumerable: true,
        configurable: false,
      });
    } catch {}
  }
  if (process.channel && typeof process.channel === "object") {
    const realChannel = process.channel;
    const cloneFdOverrides = new WeakMap();
    try {
      Object.defineProperty(realChannel, "fd", {
        get() {
          return this === realChannel ? undefined : cloneFdOverrides.get(this);
        },
        set(v) {
          if (this !== realChannel) {
            cloneFdOverrides.set(this, v);
          }
        },
        enumerable: true,
        configurable: false,
      });
    } catch {}
  }
  // Neutralize private Node debug/signal/source-map/env-loader helpers inside PID 2 so
  // candidate code cannot signal PID 1 (e.g. `process._debugProcess(1)` / `process.kill`).
  for (const blockedProp of [
    "_debugProcess",
    "_debugEnd",
    "_debugPause",
    "_kill",
    "kill",
    "setSourceMapsEnabled",
    "loadEnvFile",
    "dlopen",
  ]) {
    if (blockedProp in process) {
      const clonePropOverrides = new WeakMap();
      try {
        Object.defineProperty(process, blockedProp, {
          get() {
            return this === process ? undefined : clonePropOverrides.get(this);
          },
          set(v) {
            if (this !== process) {
              clonePropOverrides.set(this, v);
            }
          },
          enumerable: false,
          configurable: false,
        });
      } catch {}
    }
  }
} else {
  // PID 1 (Jest coordinator): sandbox every forked worker process and bind a per-worker HMAC key.
  const origFork = childProcess.fork;
  if (typeof origFork === "function") {
    const guardedFork = function assertledgerSandboxedFork(modulePath, second, third) {
      let args = [];
      let opts = {};
      if (Array.isArray(second)) {
        args = second;
        opts = third && typeof third === "object" ? { ...third } : {};
      } else if (second && typeof second === "object") {
        opts = { ...second };
      }
      const tokenBuf = randomBytes(32);
      issuedWorkerKeys.push(tokenBuf);
      const childEnv = { ...(opts.env || process.env) };
      delete childEnv.ASSERTLEDGER_JEST_META_FILE;
      delete childEnv.ASSERTLEDGER_JEST_KEY_FILE;
      delete childEnv.ASSERTLEDGER_JEST_REQUIRE_SANDBOX_WORKER;
      delete childEnv.ASSERTLEDGER_JEST_WORKER_TOKEN;
      childEnv.ASSERTLEDGER_JEST_WORKER_MODE = "1";
      opts.env = childEnv;
      opts.execArgv = buildWorkerSandboxExecArgv(
        modulePath,
        Array.isArray(opts.execArgv) ? opts.execArgv : process.execArgv,
        childEnv
      );
      const child = origFork.call(this, modulePath, args, opts);
      try {
        if (child && typeof child.send === "function") {
          child.send(["__assertledger_worker_init", tokenBuf.toString("hex")]);
        }
      } catch {}
      return child;
    };
    try {
      childProcess.fork = guardedFork;
    } catch {}
  }
}

const origModuleLoad = Module._load;
if (typeof origModuleLoad === "function") {
  Module._load = function assertledgerModuleLoad(request, parent, isMain) {
    const loaded = origModuleLoad.apply(this, arguments);
    if (
      typeof request === "string" &&
      (request === "jest-util" ||
        request.includes("jest-util") ||
        request.includes("deepCyclicCopy") ||
        request.includes("testSchedulerHelper"))
    ) {
      let resolved = "";
      try {
        resolved = Module._resolveFilename(request, parent, isMain);
      } catch {}
      const norm = typeof resolved === "string" ? resolved.replace(/\\/g, "/") : "";
      const isDeepCyclicCopyFile =
        norm.endsWith("/jest-util/build/deepCyclicCopy.js") ||
        norm.endsWith("/jest-util/build/deepCyclicCopy.cjs");
      const isJestUtilIndex =
        request === "jest-util" ||
        norm.endsWith("/jest-util/build/index.js") ||
        norm.endsWith("/jest-util/build/index.cjs");
      const isSchedulerHelper =
        !isWorkerMode &&
        (norm.endsWith("/@jest/core/build/testSchedulerHelper.js") ||
          norm.endsWith("/@jest/core/build/testSchedulerHelper.cjs") ||
          norm.endsWith("/jest-core/build/testSchedulerHelper.js") ||
          norm.endsWith("/jest-core/build/testSchedulerHelper.cjs"));
      if (isDeepCyclicCopyFile) {
        if (typeof loaded === "function") {
          return wrapDeepCyclicCopyFn(loaded);
        }
        if (loaded && typeof loaded === "object") {
          const desc = getOwnPropDesc(loaded, "default");
          if (
            desc &&
            "value" in desc &&
            typeof desc.value === "function" &&
            (desc.writable || desc.configurable)
          ) {
            try {
              loaded.default = wrapDeepCyclicCopyFn(desc.value);
            } catch {}
          }
        }
      } else if (isJestUtilIndex && loaded && typeof loaded === "object") {
        const desc = getOwnPropDesc(loaded, "deepCyclicCopy");
        if (
          desc &&
          "value" in desc &&
          typeof desc.value === "function" &&
          (desc.writable || desc.configurable)
        ) {
          try {
            loaded.deepCyclicCopy = wrapDeepCyclicCopyFn(desc.value);
          } catch {}
        }
      } else if (isSchedulerHelper && loaded && typeof loaded === "object") {
        const desc = getOwnPropDesc(loaded, "shouldRunInBand");
        if (
          desc &&
          "value" in desc &&
          typeof desc.value === "function" &&
          (desc.writable || desc.configurable)
        ) {
          try {
            loaded.shouldRunInBand = function assertledgerForceOutOfBand() {
              return false;
            };
          } catch {}
        }
      }
    }
    return loaded;
  };
}

module.exports = Object.freeze({
  isAuthenticatedJestAssertionCopy(obj) {
    return Boolean(obj && typeof obj === "object" && authenticatedJestAssertionCopies.has(obj));
  },
  requireSandboxedWorker() {
    return requireSandboxedWorker;
  },
  hasForkedWorkers() {
    return issuedWorkerKeys.length > 0;
  },
  verifyWorkerMeta(payloadStr, macHex) {
    if (
      typeof payloadStr !== "string" ||
      typeof macHex !== "string" ||
      !/^[0-9a-f]{64}$/u.test(macHex)
    ) {
      return false;
    }
    const provided = bufferFrom(macHex, "hex");
    for (const keyBuf of issuedWorkerKeys) {
      const expected = createHmac("sha256", keyBuf).update(payloadStr, "utf8").digest();
      if (expected.length === provided.length && timingSafeEqual(expected, provided)) {
        return true;
      }
    }
    return false;
  },
});
"#;

/// Controlled CommonJS Jest reporter attached via `--reporters=default --reporters=<path>`.
const JEST_META_REPORTER_SOURCE: &str = r#""use strict";
const { openSync, ftruncateSync, writeSync, closeSync, readFileSync, unlinkSync } = require("node:fs");
const { createHmac, createHash } = require("node:crypto");
const { types: utilTypes } = require("node:util");
const stringifyJson = JSON.stringify;
const bufferFrom = Buffer.from.bind(Buffer);
const outPath = process.env.ASSERTLEDGER_JEST_META_FILE;
const keyPath = process.env.ASSERTLEDGER_JEST_KEY_FILE;
delete process.env.ASSERTLEDGER_JEST_META_FILE;
delete process.env.ASSERTLEDGER_JEST_KEY_FILE;
let hmacKeyHex = "";
if (typeof keyPath === "string" && keyPath.length > 0) {
  try {
    hmacKeyHex = readFileSync(keyPath, "utf8").trim();
  } finally {
    try { unlinkSync(keyPath); } catch {}
  }
}
const evidenceKey =
  typeof hmacKeyHex === "string" && /^[0-9a-f]{64}$/u.test(hmacKeyHex)
    ? bufferFrom(hmacKeyHex, "hex")
    : null;
const freezeBridge = (() => {
  try {
    return require("./assertledger-jest-freeze.cjs");
  } catch {
    return null;
  }
})();
const isAuthenticatedJestAssertionCopy =
  freezeBridge && typeof freezeBridge.isAuthenticatedJestAssertionCopy === "function"
    ? freezeBridge.isAuthenticatedJestAssertionCopy
    : () => false;
const requireSandboxedWorker =
  freezeBridge && typeof freezeBridge.requireSandboxedWorker === "function"
    ? freezeBridge.requireSandboxedWorker
    : () => false;
const hasForkedWorkers =
  freezeBridge && typeof freezeBridge.hasForkedWorkers === "function"
    ? freezeBridge.hasForkedWorkers
    : () => false;
const verifyWorkerMeta =
  freezeBridge && typeof freezeBridge.verifyWorkerMeta === "function"
    ? freezeBridge.verifyWorkerMeta
    : () => false;
let outFd = outPath && evidenceKey ? openSync(outPath, "wx", 0o600) : null;

function hasProxyInChain(obj) {
  let cur = obj;
  let hops = 0;
  while (cur && (typeof cur === "object" || typeof cur === "function") && hops < 32) {
    if (utilTypes.isProxy(cur)) return true;
    try {
      cur = Object.getPrototypeOf(cur);
    } catch {
      return true;
    }
    hops++;
  }
  return false;
}

function getOwnDataProperty(obj, key) {
  if (!obj || (typeof obj !== "object" && typeof obj !== "function")) return undefined;
  let cur = obj;
  let hops = 0;
  while (cur && (typeof cur === "object" || typeof cur === "function") && hops < 32) {
    if (utilTypes.isProxy(cur)) return undefined;
    let desc;
    try {
      desc = Object.getOwnPropertyDescriptor(cur, key);
    } catch {
      return undefined;
    }
    if (desc) {
      if ("get" in desc || "set" in desc) return undefined;
      return desc.value;
    }
    try {
      cur = Object.getPrototypeOf(cur);
    } catch {
      return undefined;
    }
    hops++;
  }
  return undefined;
}

function unwrapFailureError(detail) {
  if (!detail || typeof detail !== "object" || hasProxyInChain(detail)) return null;
  const inner = getOwnDataProperty(detail, "error");
  if (inner && typeof inner === "object" && !hasProxyInChain(inner)) {
    return { err: inner, outer: detail };
  }
  return { err: detail, outer: detail };
}

function hasValidMatcherResult(obj) {
  const mr = getOwnDataProperty(obj, "matcherResult");
  if (!mr || typeof mr !== "object" || hasProxyInChain(mr)) return false;
  const pass = getOwnDataProperty(mr, "pass");
  const message = getOwnDataProperty(mr, "message");
  return (
    typeof pass === "boolean" &&
    (typeof message === "function" || typeof message === "string")
  );
}

function stripAnsi(text) {
  return text.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "");
}

function isJestPromiseStateAssertionError(err) {
  if (!err || typeof err !== "object" || hasProxyInChain(err)) return false;
  if (Object.prototype.hasOwnProperty.call(err, "constructor")) return false;
  let proto;
  try {
    proto = Object.getPrototypeOf(err);
  } catch {
    return false;
  }
  if (!proto || typeof proto !== "object" || hasProxyInChain(proto)) return false;
  if (proto === Object.prototype) {
    if (!isAuthenticatedJestAssertionCopy(err)) return false;
  } else {
    const ctor = getOwnDataProperty(proto, "constructor");
    if (typeof ctor !== "function" || hasProxyInChain(ctor)) return false;
    if (getOwnDataProperty(ctor, "name") !== "JestAssertionError") return false;
    let parentProto;
    try {
      parentProto = Object.getPrototypeOf(proto);
    } catch {
      return false;
    }
    if (!parentProto || typeof parentProto !== "object" || hasProxyInChain(parentProto)) {
      return false;
    }
    const parentCtor = getOwnDataProperty(parentProto, "constructor");
    if (typeof parentCtor !== "function" || hasProxyInChain(parentCtor)) return false;
    if (getOwnDataProperty(parentCtor, "name") !== "Error") return false;
  }
  const ownName = getOwnDataProperty(err, "name");
  if (ownName !== undefined && ownName !== "Error" && ownName !== "JestAssertionError") {
    return false;
  }
  const rawMsg = getOwnDataProperty(err, "message");
  if (typeof rawMsg !== "string" || rawMsg.length === 0) return false;
  const cleanMsg = stripAnsi(rawMsg);
  const firstLine = cleanMsg
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => l.length > 0);
  if (
    !firstLine ||
    !/^expect\(.*\)\.(?:resolves|rejects)(?:\.not)?\.[A-Za-z0-9_$]+\(/.test(firstLine)
  ) {
    return false;
  }
  return (
    cleanMsg.includes("Received promise rejected instead of resolved") ||
    cleanMsg.includes("Received promise resolved instead of rejected") ||
    cleanMsg.includes("value must be a promise")
  );
}

function classifyStructuredAssertion(detail) {
  const pair = unwrapFailureError(detail);
  if (!pair) return "none";
  const { err, outer } = pair;
  if (hasValidMatcherResult(err) || (outer !== err && hasValidMatcherResult(outer))) {
    return "matcher";
  }
  const name = getOwnDataProperty(err, "name");
  if (name === "AssertionError" || name === "ChaiAssertionError") {
    if (getOwnDataProperty(err, "code") === "ERR_ASSERTION") return "matcher";
    if (typeof getOwnDataProperty(err, "showDiff") === "boolean") return "matcher";
    if (
      Object.prototype.hasOwnProperty.call(err, "actual") &&
      Object.prototype.hasOwnProperty.call(err, "expected")
    ) {
      return "matcher";
    }
    const op = getOwnDataProperty(err, "operator");
    if (typeof op === "string" && op.length > 0) return "matcher";
  }
  if (
    isJestPromiseStateAssertionError(err) ||
    (outer !== err && isJestPromiseStateAssertionError(outer))
  ) {
    return "promise_state";
  }
  return "none";
}

function parseFrameLine(trimmed) {
  if (!trimmed.startsWith("at ")) return null;
  let loc = trimmed.slice(3).trim();
  if (loc.startsWith("async ")) {
    loc = loc.slice("async ".length).trim();
  }
  if (loc.endsWith(")")) {
    let depth = 0;
    let openIdx = -1;
    for (let i = loc.length - 1; i >= 0; i--) {
      const ch = loc[i];
      if (ch === ")") {
        depth++;
      } else if (ch === "(") {
        depth--;
        if (depth === 0) {
          openIdx = i;
          break;
        }
      }
    }
    if (openIdx > 0 && loc[openIdx - 1] === " ") {
      loc = loc.slice(openIdx + 1, -1).trim();
    } else {
      const fallbackSep = loc.indexOf(" (");
      if (fallbackSep > 0) {
        loc = loc.slice(fallbackSep + 2, -1).trim();
      } else {
        return null;
      }
    }
  }
  const m = loc.match(/^(.*):(\d+):(\d+)$/);
  if (!m) return null;
  let file = m[1].trim();
  const line = Number(m[2]);
  const column = Number(m[3]);
  if (!file || !Number.isFinite(line) || !Number.isFinite(column) || line <= 0 || column <= 0) {
    return null;
  }
  if (file.startsWith("file:///")) {
    try {
      file = decodeURIComponent(file.slice("file:///".length));
    } catch {
      file = file.slice("file:///".length);
    }
    if (!/^[A-Za-z]:/.test(file)) {
      file = "/" + file;
    }
  }
  if (
    file === "<anonymous>" ||
    file.startsWith("node:") ||
    file.startsWith("internal/") ||
    file.includes("node_modules/") ||
    file.includes("node_modules\\") ||
    file.endsWith("assertledger-jest-reporter.cjs") ||
    file.endsWith("assertledger-jest-freeze.cjs")
  ) {
    return null;
  }
  return { file, line, column };
}

function safeReadStack(obj) {
  if (!obj || typeof obj !== "object" || hasProxyInChain(obj)) return "";
  try {
    const desc = Object.getOwnPropertyDescriptor(obj, "stack");
    if (desc && typeof desc.value === "string") return desc.value;
    const s = obj.stack;
    return typeof s === "string" ? s : "";
  } catch {
    return "";
  }
}

function extractUserFrameFromV8Stack(detail, fallbackStack) {
  const pair = unwrapFailureError(detail);
  if (!pair) return null;
  const { err, outer } = pair;
  const errStack = safeReadStack(err);
  const outerStack = outer !== err ? safeReadStack(outer) : "";
  const rawStack =
    errStack.length > 0
      ? errStack
      : outerStack.length > 0
        ? outerStack
        : typeof fallbackStack === "string"
          ? fallbackStack
          : "";
  if (!rawStack) return null;
  const errMsg = getOwnDataProperty(err, "message");
  const outerMsg = outer !== err ? getOwnDataProperty(outer, "message") : undefined;
  const msg =
    typeof errMsg === "string" && errMsg.length > 0
      ? errMsg
      : typeof outerMsg === "string" && outerMsg.length > 0
        ? outerMsg
        : "";
  let body = rawStack;
  if (msg.length > 0) {
    const idx = body.indexOf(msg);
    if (idx >= 0) {
      body = body.slice(idx + msg.length);
    } else {
      const cleanBody = stripAnsi(body);
      const cleanMsg = stripAnsi(msg);
      const cleanIdx = cleanBody.indexOf(cleanMsg);
      if (cleanIdx >= 0) {
        body = cleanBody.slice(cleanIdx + cleanMsg.length);
      } else {
        const nl = body.indexOf("\n");
        if (nl >= 0) {
          body = body.slice(nl + 1);
        }
      }
    }
  } else {
    const nl = body.indexOf("\n");
    if (nl >= 0) {
      body = body.slice(nl + 1);
    }
  }
  for (const rawLine of body.split(/\r?\n/)) {
    const parsed = parseFrameLine(rawLine.trim());
    if (parsed) return parsed;
  }
  return null;
}

class AssertLedgerJestReporter {
  constructor() {
    this.suitesByFile = {};
    this.verifiedWorkerSuites = new Set();
    this.workerAuthFailed = false;
    this.workerAuthReason = "";
    this.wasInterrupted = false;
    this.numRuntimeErrorTestSuites = 0;
    this.openHandleCount = 0;
  }

  _recordSuite(testResult) {
    if (!testResult || typeof testResult !== "object") return;
    const filePath = typeof testResult.testFilePath === "string" ? testResult.testFilePath : "";
    if (!filePath) return;
    const workerMetaEnv = testResult.__assertledgerWorkerMeta;
    if (Object.prototype.hasOwnProperty.call(testResult, "__assertledgerWorkerMeta")) {
      try { delete testResult.__assertledgerWorkerMeta; } catch {}
    }
    if (this.verifiedWorkerSuites.has(filePath)) {
      return;
    }
    const hasTestExecError = Boolean(testResult.testExecError);
    let testExecErrorMessage = "";
    if (testResult.testExecError && typeof testResult.testExecError === "object") {
      if (typeof testResult.testExecError.message === "string") {
        testExecErrorMessage = testResult.testExecError.message;
      } else if (typeof testResult.testExecError.stack === "string") {
        testExecErrorMessage = testResult.testExecError.stack;
      }
    } else if (typeof testResult.testExecError === "string") {
      testExecErrorMessage = testResult.testExecError;
    }
    const leaks = Boolean(testResult.leaks);
    const suiteOpenHandles = Array.isArray(testResult.openHandles)
      ? testResult.openHandles.length
      : 0;
    const assertions = Array.isArray(testResult.testResults) ? testResult.testResults : [];
    const mustAuthenticateWorker = requireSandboxedWorker() || hasForkedWorkers();
    if (mustAuthenticateWorker) {
      if (assertions.length === 0) {
        this.suitesByFile[filePath] = {
          hasTestExecError,
          testExecErrorMessage,
          leaks,
          openHandleCount: suiteOpenHandles,
          passedTests: 0,
          totalTests: 0,
          failedTests: [],
        };
        return;
      }
      if (
        !workerMetaEnv ||
        typeof workerMetaEnv !== "object" ||
        !verifyWorkerMeta(workerMetaEnv.payload, workerMetaEnv.mac)
      ) {
        this.workerAuthFailed = true;
        this.workerAuthReason = workerMetaEnv
          ? "invalid-worker-hmac"
          : `missing-worker-meta(forked=${hasForkedWorkers()})`;
        return;
      }
      let verifiedMeta;
      try {
        verifiedMeta = JSON.parse(workerMetaEnv.payload);
      } catch {
        this.workerAuthFailed = true;
        this.workerAuthReason = "invalid-worker-json";
        return;
      }
      if (
        !verifiedMeta ||
        typeof verifiedMeta !== "object" ||
        verifiedMeta.testFilePath !== filePath ||
        verifiedMeta.totalTests !== assertions.length ||
        !Array.isArray(verifiedMeta.failedTests)
      ) {
        this.workerAuthFailed = true;
        this.workerAuthReason = "worker-meta-header-mismatch";
        return;
      }
      let passedTests = 0;
      let failedIdx = 0;
      for (const tc of assertions) {
        if (!tc) continue;
        if (tc.status === "passed") {
          passedTests++;
        } else if (tc.status === "failed") {
          const wmFailed = verifiedMeta.failedTests[failedIdx++];
          if (!wmFailed || typeof wmFailed !== "object") {
            this.workerAuthFailed = true;
            this.workerAuthReason = "worker-meta-failed-count-mismatch";
            return;
          }
          const messages = Array.isArray(tc.failureMessages) ? tc.failureMessages : [];
          const safeMsgs = messages.map((m) => (typeof m === "string" ? m : ""));
          const digest = createHash("sha256")
            .update(safeMsgs.join("\x1f"), "utf8")
            .digest("hex");
          if (wmFailed.failureMessagesDigest !== digest) {
            this.workerAuthFailed = true;
            this.workerAuthReason = "worker-meta-digest-mismatch";
            return;
          }
        }
      }
      if (passedTests !== verifiedMeta.passedTests || failedIdx !== verifiedMeta.failedTests.length) {
        this.workerAuthFailed = true;
        this.workerAuthReason = "worker-meta-totals-mismatch";
        return;
      }
      this.suitesByFile[filePath] = {
        hasTestExecError: Boolean(hasTestExecError || verifiedMeta.hasTestExecError),
        testExecErrorMessage: testExecErrorMessage || verifiedMeta.testExecErrorMessage || "",
        leaks: Boolean(leaks || verifiedMeta.leaks),
        openHandleCount: Math.max(suiteOpenHandles, Number(verifiedMeta.openHandleCount) || 0),
        passedTests: verifiedMeta.passedTests,
        totalTests: verifiedMeta.totalTests,
        failedTests: verifiedMeta.failedTests,
      };
      this.verifiedWorkerSuites.add(filePath);
      return;
    }

    const failedTests = [];
    let passedTests = 0;
    for (const tc of assertions) {
      if (!tc) continue;
      if (tc.status === "passed") {
        passedTests++;
        continue;
      }
      if (tc.status !== "failed") continue;
      const details = Array.isArray(tc.failureDetails) ? tc.failureDetails : [];
      const messages = Array.isArray(tc.failureMessages) ? tc.failureMessages : [];
      const safeMsgs = messages.map((m) => (typeof m === "string" ? m : ""));
      const failureMessagesDigest = createHash("sha256")
        .update(safeMsgs.join("\x1f"), "utf8")
        .digest("hex");
      const kinds = details.map((d) => classifyStructuredAssertion(d));
      const allStructured = details.length > 0 && kinds.every((k) => k !== "none");
      const frameLocations = [];
      let allHaveFrames = details.length > 0;
      for (let i = 0; i < details.length; i++) {
        const d = details[i];
        const fallbackStack =
          messages.length === details.length && typeof messages[i] === "string"
            ? messages[i]
            : "";
        const frame = extractUserFrameFromV8Stack(d, fallbackStack);
        if (!frame || frame.column <= 0) {
          allHaveFrames = false;
        } else {
          frameLocations.push({
            file: frame.file,
            line: frame.line,
            column: frame.column,
            promiseStateOnly: kinds[i] === "promise_state",
          });
        }
      }
      failedTests.push({
        allStructuredAssertions: allStructured,
        allHaveUserFrames: allHaveFrames,
        frameLocations,
        failureMessagesDigest,
      });
    }
    this.suitesByFile[filePath] = {
      hasTestExecError,
      testExecErrorMessage,
      leaks,
      openHandleCount: suiteOpenHandles,
      passedTests,
      totalTests: assertions.length,
      failedTests,
    };
  }

  onTestResult(_test, testResult) {
    this._recordSuite(testResult);
  }

  onRunComplete(_contexts, results) {
    if (results && typeof results === "object") {
      this.reportSuccess = Boolean(results.success);
      this.wasInterrupted = Boolean(results.wasInterrupted);
      if (typeof results.numRuntimeErrorTestSuites === "number") {
        this.numRuntimeErrorTestSuites = results.numRuntimeErrorTestSuites;
      }
      if (Array.isArray(results.openHandles)) {
        this.openHandleCount = results.openHandles.length;
      }
      if (Array.isArray(results.testResults)) {
        for (const tr of results.testResults) {
          this._recordSuite(tr);
        }
      }
    }
    this._flush();
  }

  _flush() {
    if (outFd !== null && evidenceKey) {
      if (this.workerAuthFailed) {
        try {
          process.stderr.write(`assertledger-jest: worker auth failed (${this.workerAuthReason})\n`);
        } catch {}
        closeSync(outFd);
        outFd = null;
        return;
      }
      const payload = stringifyJson({
        reporterRan: true,
        reportSuccess: Boolean(this.reportSuccess),
        wasInterrupted: this.wasInterrupted,
        numRuntimeErrorTestSuites: this.numRuntimeErrorTestSuites,
        openHandleCount: this.openHandleCount,
        suitesByFile: this.suitesByFile,
      });
      const mac = createHmac("sha256", evidenceKey)
        .update(payload, "utf8")
        .digest("hex");
      const envelope = stringifyJson({ payload, mac });
      ftruncateSync(outFd, 0);
      writeSync(outFd, envelope, 0, "utf8");
      closeSync(outFd);
      outFd = null;
    }
  }
}

module.exports = AssertLedgerJestReporter;
"#;

#[derive(Debug, Clone)]
pub struct JestVerifyOutcome {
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

pub struct JestVerifyRequest<'a> {
    pub adapter_exec: &'a str,
    pub base_test_files: &'a [String],
    pub config_path: Option<&'a str>,
    pub cand_files: &'a [Value],
    pub has_candidate: bool,
    pub repo_root: &'a Path,
    pub workspace: &'a Path,
    pub run_dir: &'a Path,
    pub env_map: &'a IndexMap<String, String>,
    pub timeout_ms: u64,
    pub max_output_bytes: usize,
    pub container_backend: Option<&'a ContainerBackend>,
}

#[derive(Debug, Clone)]
struct ReporterFrameLocation {
    file: String,
    line: usize,
    column: usize,
    promise_state_only: bool,
}

#[derive(Debug, Clone)]
struct ReporterFailedTest {
    all_structured_assertions: bool,
    all_have_user_frames: bool,
    frame_locations: Vec<ReporterFrameLocation>,
    failure_messages_digest: String,
}

#[derive(Debug, Clone, Default)]
struct ReporterSuiteMeta {
    has_test_exec_error: bool,
    test_exec_error_message: String,
    leaks: bool,
    open_handle_count: u64,
    passed_tests: u64,
    total_tests: u64,
    failed_tests: Vec<ReporterFailedTest>,
}

#[derive(Debug, Clone, Default)]
struct JestReporterMeta {
    was_interrupted: bool,
    num_runtime_error_test_suites: u64,
    open_handle_count: u64,
    suites_by_file: HashMap<String, ReporterSuiteMeta>,
}

struct JestRunOutput {
    resolved_exec: String,
    proc_res: ProcessResult,
    container_report_bytes: Option<Vec<u8>>,
    container_meta_bytes: Option<Vec<u8>>,
    key_file_still_present: bool,
    local_report_path: Option<PathBuf>,
    local_meta_path: Option<PathBuf>,
}

struct JestClassifyInput<'a> {
    report: &'a Value,
    meta: &'a JestReporterMeta,
    cand_rel_paths: &'a [String],
    cand_sources: &'a HashMap<String, String>,
    has_candidate: bool,
    disk_workspace: &'a Path,
    report_workspace: &'a Path,
    case_insensitive: bool,
    proc_res: &'a ProcessResult,
}

struct SuiteAuthContext<'a> {
    meta: &'a JestReporterMeta,
    cand_keys: &'a HashSet<String>,
    cand_sources: &'a HashMap<String, String>,
    has_candidate: bool,
    assertion_api_shadowed: bool,
    report_workspace: &'a Path,
    case_insensitive: bool,
}

struct SuiteTally {
    tests_discovered: u64,
    candidate_tests_discovered: u64,
    candidate_failure_count: u64,
    candidate_owned_failures: u64,
    candidate_compile_failure_count: u64,
    candidate_collection_failure_count: f64,
    non_candidate_failure_count: u64,
    suite_exec_errors_recorded: u64,
    observed_files: HashSet<String>,
    discovered_cand_files: HashSet<String>,
    attribution_diag: Option<String>,
}

fn summarize_text(text: &str) -> String {
    crate::cargo_verify::summarize_output_lines(text, 3, 240)
}

fn jest_outcome_from_process(
    outcome: &str,
    proc_res: &ProcessResult,
    diagnostic: Option<String>,
) -> JestVerifyOutcome {
    JestVerifyOutcome {
        outcome: outcome.to_string(),
        tests_discovered: 0,
        candidate_tests_discovered: 0,
        attributed: false,
        duration_ms: proc_res.duration_ms,
        exit_code: proc_res.exit_code,
        stdout_digest: proc_res.stdout.digest.clone(),
        stderr_digest: proc_res.stderr.digest.clone(),
        diagnostic,
    }
}

fn infra_with_diag(proc_res: &ProcessResult, message: &str) -> JestVerifyOutcome {
    let stderr_hint = summarize_text(&proc_res.stderr.text);
    let diag = if stderr_hint.is_empty() {
        message.to_string()
    } else {
        format!("{message}; stderr: {stderr_hint}")
    };
    jest_outcome_from_process("INFRA_ERROR", proc_res, Some(diag))
}

fn strip_ansi_sequences(input: &str) -> String {
    if !input.contains('\u{1b}') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            if chars.next() == Some('[') {
                for esc_ch in chars.by_ref() {
                    if ('@'..='~').contains(&esc_ch) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn is_jest_compile_error(message: &str) -> bool {
    message.contains("SyntaxError")
        || message.contains("Transform failed")
        || message.contains("Unexpected token")
        || message.contains("Parse error")
        || message.contains("Jest encountered an unexpected token")
        || message.contains("Cannot use import statement outside a module")
        || message.contains("TS2")
        || message.contains("TSError")
}

fn stderr_indicates_jest_unhandled_error(stderr: &str) -> bool {
    stderr_indicates_unhandled_error(stderr)
        || stderr.contains("UnhandledPromiseRejection")
        || stderr.contains("ERR_UNHANDLED_REJECTION")
}

fn jest_failure_message_headers_are_assertions(failure_messages: &[String]) -> bool {
    if failure_messages.is_empty() {
        return false;
    }
    let crash_prefixes = [
        "TypeError:",
        "ReferenceError:",
        "RangeError:",
        "SyntaxError:",
        "URIError:",
        "EvalError:",
        "Exceeded timeout of",
        "Test timed out",
        "Unhandled Error",
        "thrown:",
    ];
    for msg in failure_messages {
        let clean = strip_ansi_sequences(msg);
        let Some(first_line) = clean.lines().map(str::trim).find(|l| !l.is_empty()) else {
            return false;
        };
        if crash_prefixes.iter().any(|p| first_line.starts_with(p)) {
            return false;
        }
        let is_assertion = first_line.starts_with("AssertionError")
            || first_line.starts_with("ChaiAssertionError")
            || first_line.starts_with("JestAssertionError")
            || first_line.contains("AssertionError [ERR_ASSERTION]")
            || first_line.starts_with("Error: expect(")
            || first_line.starts_with("expect(")
            || first_line.starts_with("Error: expect.")
            || first_line.starts_with("expect.");
        if !is_assertion {
            return false;
        }
    }
    true
}

fn parse_frame_locations(
    arr: &[Value],
    workspace: &Path,
    case_insensitive: bool,
) -> Vec<ReporterFrameLocation> {
    arr.iter()
        .filter_map(|loc| {
            let file = loc.get("file").and_then(Value::as_str)?;
            let line = usize::try_from(loc.get("line").and_then(Value::as_u64)?).ok()?;
            let column = usize::try_from(loc.get("column").and_then(Value::as_u64)?).ok()?;
            if line == 0 || column == 0 {
                return None;
            }
            let promise_state_only = loc
                .get("promiseStateOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Some(ReporterFrameLocation {
                file: canonical_rel_key_with_case(file, workspace, case_insensitive),
                line,
                column,
                promise_state_only,
            })
        })
        .collect()
}

fn generate_hmac_key() -> [u8; 32] {
    let mut hasher = Sha256::new();
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(now_nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(
        JEST_HMAC_KEY_SEQ
            .fetch_add(1, Ordering::Relaxed)
            .to_le_bytes(),
    );
    for _ in 0..4 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(JEST_HMAC_KEY_SEQ.fetch_add(1, Ordering::Relaxed));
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

fn verify_signed_jest_meta_envelope(
    bytes: &[u8],
    hmac_key: &[u8; 32],
) -> Result<Value, &'static str> {
    let envelope: Value = serde_json::from_slice(bytes)
        .map_err(|_| "jest controlled reporter metadata was invalid")?;
    let obj = envelope
        .as_object()
        .ok_or("jest controlled reporter metadata envelope was not an object")?;
    let payload_str = obj
        .get("payload")
        .and_then(Value::as_str)
        .ok_or("jest controlled reporter metadata missing signed payload")?;
    let mac_str = obj
        .get("mac")
        .and_then(Value::as_str)
        .ok_or("jest controlled reporter metadata missing HMAC signature")?;
    let expected = hmac_sha256_hex(hmac_key, payload_str.as_bytes());
    if !constant_time_eq_bytes(mac_str.as_bytes(), expected.as_bytes()) {
        return Err("jest controlled reporter HMAC verification failed");
    }
    serde_json::from_str(payload_str)
        .map_err(|_| "jest controlled reporter signed payload was invalid JSON")
}

fn verify_suite_assertions_match_meta(
    assertions: &[Value],
    suite_meta: &ReporterSuiteMeta,
) -> bool {
    if u64::try_from(assertions.len()).ok() != Some(suite_meta.total_tests) {
        return false;
    }
    let mut passed_count = 0u64;
    let mut failed_idx = 0usize;
    for tc in assertions {
        let status = tc.get("status").and_then(Value::as_str).unwrap_or("");
        if status == "passed" {
            passed_count += 1;
        } else if status == "failed" {
            let Some(meta_failed) = suite_meta.failed_tests.get(failed_idx) else {
                return false;
            };
            failed_idx += 1;
            let msgs: Vec<&str> = tc
                .get("failureMessages")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|v| v.as_str().unwrap_or(""))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let digest = sha256_hex(msgs.join("\x1f").as_bytes());
            if !constant_time_eq_bytes(
                digest.as_bytes(),
                meta_failed.failure_messages_digest.as_bytes(),
            ) {
                return false;
            }
        }
    }
    passed_count == suite_meta.passed_tests && failed_idx == suite_meta.failed_tests.len()
}

fn verify_report_matches_sealed_meta(
    report: &Value,
    meta: &JestReporterMeta,
    workspace: &Path,
    case_insensitive: bool,
) -> Result<(), &'static str> {
    // Jest 29's `TestScheduler` invokes `onRunComplete` before `runJest` finalizes
    // `aggregatedResults.success`, so derive expected success from the sealed per-suite results.
    let expected_success = !meta.was_interrupted
        && meta.num_runtime_error_test_suites == 0
        && !meta.suites_by_file.is_empty()
        && meta
            .suites_by_file
            .values()
            .all(|s| !s.has_test_exec_error && s.failed_tests.is_empty());
    if report.get("success").and_then(Value::as_bool) != Some(expected_success) {
        return Err(
            "jest JSON report diverged from HMAC-authenticated reporter metadata (success)",
        );
    }
    let report_runtime_errs = report
        .get("numRuntimeErrorTestSuites")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if report_runtime_errs != meta.num_runtime_error_test_suites {
        return Err(
            "jest JSON report diverged from HMAC-authenticated reporter metadata (runtime errors)",
        );
    }
    let suites = report
        .get("testResults")
        .and_then(Value::as_array)
        .ok_or("jest JSON report missing testResults array")?;
    if suites.len() != meta.suites_by_file.len() {
        return Err(
            "jest JSON report diverged from HMAC-authenticated reporter metadata (suite count)",
        );
    }
    let mut seen = HashSet::with_capacity(suites.len());
    for suite in suites {
        let name = suite
            .get("name")
            .and_then(Value::as_str)
            .ok_or("jest JSON report suite missing name")?;
        let key = canonical_rel_key_with_case(name, workspace, case_insensitive);
        if !seen.insert(key.clone()) {
            return Err("jest JSON report contained duplicate suite entries");
        }
        let Some(suite_meta) = meta.suites_by_file.get(&key) else {
            return Err("jest JSON report suite missing from HMAC-authenticated reporter metadata");
        };
        let assertions = suite
            .get("assertionResults")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if !verify_suite_assertions_match_meta(assertions, suite_meta) {
            return Err(
                "jest JSON report diverged from HMAC-authenticated reporter metadata (assertions)",
            );
        }
    }
    Ok(())
}

fn parse_suite_meta(
    val: &Value,
    workspace: &Path,
    case_insensitive: bool,
) -> Option<ReporterSuiteMeta> {
    let obj = val.as_object()?;
    let has_test_exec_error = obj
        .get("hasTestExecError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let test_exec_error_message = obj
        .get("testExecErrorMessage")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let leaks = obj.get("leaks").and_then(Value::as_bool).unwrap_or(false);
    let open_handle_count = obj
        .get("openHandleCount")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let passed_tests = obj.get("passedTests").and_then(Value::as_u64).unwrap_or(0);
    let total_tests = obj.get("totalTests").and_then(Value::as_u64).unwrap_or(0);
    let failed_tests = obj
        .get("failedTests")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|item| {
                    let all_structured = item
                        .get("allStructuredAssertions")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let all_frames = item
                        .get("allHaveUserFrames")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let frame_locations = item
                        .get("frameLocations")
                        .and_then(Value::as_array)
                        .map(|farr| parse_frame_locations(farr, workspace, case_insensitive))
                        .unwrap_or_default();
                    let failure_messages_digest = item
                        .get("failureMessagesDigest")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    ReporterFailedTest {
                        all_structured_assertions: all_structured,
                        all_have_user_frames: all_frames,
                        frame_locations,
                        failure_messages_digest,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    Some(ReporterSuiteMeta {
        has_test_exec_error,
        test_exec_error_message,
        leaks,
        open_handle_count,
        passed_tests,
        total_tests,
        failed_tests,
    })
}

fn parse_jest_reporter_meta_with_case(
    raw: &Value,
    workspace: &Path,
    case_insensitive: bool,
) -> Option<JestReporterMeta> {
    let obj = raw.as_object()?;
    if obj.get("reporterRan").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let was_interrupted = obj
        .get("wasInterrupted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let num_runtime_error_test_suites = obj
        .get("numRuntimeErrorTestSuites")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let open_handle_count = obj
        .get("openHandleCount")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut suites_by_file = HashMap::new();
    if let Some(map) = obj.get("suitesByFile").and_then(Value::as_object) {
        for (raw_file, suite_val) in map {
            if let Some(suite_meta) = parse_suite_meta(suite_val, workspace, case_insensitive) {
                let key = canonical_rel_key_with_case(raw_file, workspace, case_insensitive);
                suites_by_file.insert(key, suite_meta);
            }
        }
    }
    Some(JestReporterMeta {
        was_interrupted,
        num_runtime_error_test_suites,
        open_handle_count,
        suites_by_file,
    })
}

fn is_shell_shim_executable(exec: &str) -> bool {
    let lower = exec.to_ascii_lowercase();
    lower.ends_with(".cmd") || lower.ends_with(".bat")
}

fn is_js_entry_script(exec: &str) -> bool {
    let lower = exec.to_ascii_lowercase();
    lower.ends_with(".js") || lower.ends_with(".cjs") || lower.ends_with(".mjs")
}

fn find_jest_script_in_dir(base_nm: &Path) -> Option<PathBuf> {
    for rel in [
        Path::new("jest").join("bin").join("jest.js"),
        Path::new("jest-cli").join("bin").join("jest.js"),
    ] {
        let candidate = base_nm.join(rel);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn resolve_jest_entry_script(
    adapter_exec: &str,
    repo_node_modules: Option<&Path>,
    env_map: &IndexMap<String, String>,
) -> Option<PathBuf> {
    if is_js_entry_script(adapter_exec) {
        let direct = Path::new(adapter_exec);
        if direct.is_file() {
            return Some(direct.to_path_buf());
        }
    }
    if adapter_exec != "jest" {
        return None;
    }
    if let Some(nm) = repo_node_modules
        && let Some(found) = find_jest_script_in_dir(nm)
    {
        return Some(found);
    }
    let sep = if cfg!(windows) { ';' } else { ':' };
    if let Some(node_path) = env_map.get("NODE_PATH") {
        for entry in node_path.split(sep) {
            let trimmed = entry.trim();
            if !trimmed.is_empty()
                && let Some(found) = find_jest_script_in_dir(Path::new(trimmed))
            {
                return Some(found);
            }
        }
    }
    None
}

fn format_node_options_require(
    existing: Option<&str>,
    preload_path: &str,
    disable_sigusr1: bool,
) -> String {
    let req_flag = if preload_path.contains(' ') {
        format!("--require=\"{preload_path}\"")
    } else {
        format!("--require={preload_path}")
    };
    let flags = if disable_sigusr1 {
        format!("--no-enable-source-maps --disable-sigusr1 {req_flag}")
    } else {
        format!("--no-enable-source-maps {req_flag}")
    };
    match existing.map(str::trim) {
        Some(prev) if !prev.is_empty() => format!("{prev} {flags}"),
        _ => flags,
    }
}

fn build_jest_cli_args(
    report_path: &str,
    reporter_path: &str,
    safe_cfg: Option<&str>,
    normalized_test_files: &[String],
) -> Vec<String> {
    // Place `--reporters` (a yargs `array` option in Jest CLI) BEFORE non-array flags so
    // positional test file paths are never swallowed as custom reporter module names. Use
    // `--maxWorkers=1 --workerThreads=false` (paired with `assertledger-jest-freeze.cjs` forcing
    // `shouldRunInBand = () => false`) so candidate tests ALWAYS run in an isolated child worker
    // process without access to PID 1's `evidenceKey` memory, and pass `--forceExit` so PID 1
    // terminates immediately after writing sealed evidence.
    let mut args = vec![
        "--reporters=default".to_string(),
        format!("--reporters={reporter_path}"),
        "--maxWorkers=1".to_string(),
        "--workerThreads=false".to_string(),
        "--forceExit".to_string(),
        "--no-cache".to_string(),
        "--watchman=false".to_string(),
        "--watchAll=false".to_string(),
        "--runTestsByPath".to_string(),
        "--json".to_string(),
        format!("--outputFile={report_path}"),
    ];
    if let Some(cfg) = safe_cfg {
        args.push(format!("--config={cfg}"));
    }
    args.extend(normalized_test_files.iter().cloned());
    args
}

async fn run_jest_in_container(
    backend: &ContainerBackend,
    req: &JestVerifyRequest<'_>,
    safe_cfg: Option<&str>,
    normalized_test_files: &[String],
    hmac_key_hex: &str,
) -> Result<JestRunOutput, String> {
    let report_in_container = format!("{CONTAINER_OUT_DIR}/{JEST_REPORT_NAME}");
    let reporter_in_container = format!("{CONTAINER_ASSET_DIRECTORY}/{JEST_REPORTER_ASSET}");
    let preload_in_container = format!("{CONTAINER_ASSET_DIRECTORY}/{JEST_FREEZE_ASSET}");
    let args = build_jest_cli_args(
        &report_in_container,
        &reporter_in_container,
        safe_cfg,
        normalized_test_files,
    );

    let mut env = IndexMap::new();
    let declared_env: HashMap<&str, &str> = backend
        .isolation
        .environment
        .iter()
        .map(|e| (e.name.as_str(), e.value.as_str()))
        .collect();
    for (k, v) in [
        ("HOME", "/tmp"),
        ("TMPDIR", "/tmp"),
        ("XDG_CACHE_HOME", "/tmp/.cache"),
    ] {
        if !declared_env.contains_key(k) {
            env.insert(k.to_string(), v.to_string());
        }
    }
    env.insert(
        "ASSERTLEDGER_JEST_META_FILE".to_string(),
        format!("{CONTAINER_OUT_DIR}/{JEST_META_NAME}"),
    );
    env.insert(
        "ASSERTLEDGER_JEST_KEY_FILE".to_string(),
        format!("{CONTAINER_OUT_DIR}/{JEST_KEY_NAME}"),
    );
    env.insert(
        "ASSERTLEDGER_JEST_REQUIRE_SANDBOX_WORKER".to_string(),
        "1".to_string(),
    );
    let node_opts = format_node_options_require(
        declared_env.get("NODE_OPTIONS").copied(),
        &preload_in_container,
        true,
    );
    env.insert("NODE_OPTIONS".to_string(), node_opts);
    env.insert("CI".to_string(), "true".to_string());
    env.insert("NO_COLOR".to_string(), "1".to_string());
    env.insert("FORCE_COLOR".to_string(), "0".to_string());

    let exec = ContainerExecution {
        workspace: req.workspace.to_string_lossy().into_owned(),
        reporter_source: None,
        assets: vec![
            ContainerAsset {
                name: JEST_REPORTER_ASSET.to_string(),
                content: JEST_META_REPORTER_SOURCE.to_string(),
            },
            ContainerAsset {
                name: JEST_FREEZE_ASSET.to_string(),
                content: JEST_FREEZE_PRELOAD_SOURCE.to_string(),
            },
        ],
        executable: req.adapter_exec.to_string(),
        args,
        environment: env,
        timeout_ms: req.timeout_ms,
        maximum_output_bytes: req.max_output_bytes,
        result_maximum_bytes: Some(CONTROLLED_REPORT_MAXIMUM_BYTES),
        result_files: vec![
            JEST_REPORT_NAME.to_string(),
            JEST_META_NAME.to_string(),
            JEST_KEY_NAME.to_string(),
        ],
        readonly_workspace: true,
        out_assets: vec![ContainerAsset {
            name: JEST_KEY_NAME.to_string(),
            content: hmac_key_hex.to_string(),
        }],
    };
    let mut exec_res =
        run_container_execution(backend, &exec, &req.run_dir.to_string_lossy()).await?;
    let container_report_bytes = exec_res.results.remove(JEST_REPORT_NAME);
    let container_meta_bytes = exec_res.results.remove(JEST_META_NAME);
    let key_file_still_present = exec_res.results.remove(JEST_KEY_NAME).is_some();
    Ok(JestRunOutput {
        resolved_exec: req.adapter_exec.to_string(),
        proc_res: exec_res.process,
        container_report_bytes,
        container_meta_bytes,
        key_file_still_present,
        local_report_path: None,
        local_meta_path: None,
    })
}

async fn run_jest_locally(
    req: &JestVerifyRequest<'_>,
    safe_cfg: Option<&str>,
    normalized_test_files: &[String],
    canonical_workspace: &Path,
    hmac_key_hex: &str,
) -> Result<JestRunOutput, String> {
    let report_path = req.run_dir.join(JEST_REPORT_NAME);
    let meta_path = req.run_dir.join(JEST_META_NAME);
    let key_path = req.run_dir.join(JEST_KEY_NAME);
    let reporter_path = req.run_dir.join(JEST_REPORTER_ASSET);
    let preload_path = req.run_dir.join(JEST_FREEZE_ASSET);
    let _ = std::fs::remove_file(&report_path);
    let _ = std::fs::remove_file(&meta_path);
    let _ = std::fs::remove_file(&key_path);
    std::fs::write(&reporter_path, JEST_META_REPORTER_SOURCE).map_err(|e| e.to_string())?;
    std::fs::write(&preload_path, JEST_FREEZE_PRELOAD_SOURCE).map_err(|e| e.to_string())?;
    std::fs::write(&key_path, hmac_key_hex).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }

    let repo_node_modules = find_vitest_node_modules(req.repo_root);
    let _mounted_node_modules = repo_node_modules
        .as_deref()
        .map(|nm| mount_vitest_node_modules(req.repo_root, nm, canonical_workspace));

    let entry_script =
        resolve_jest_entry_script(req.adapter_exec, repo_node_modules.as_deref(), req.env_map);
    let (resolved_exec, mut args) = if let Some(jest_js) = entry_script {
        (
            "node".to_string(),
            vec![
                "--no-enable-source-maps".to_string(),
                "--require".to_string(),
                preload_path.to_string_lossy().into_owned(),
                jest_js.to_string_lossy().into_owned(),
            ],
        )
    } else {
        (req.adapter_exec.to_string(), Vec::new())
    };

    args.extend(build_jest_cli_args(
        &report_path.to_string_lossy(),
        &reporter_path.to_string_lossy(),
        safe_cfg,
        normalized_test_files,
    ));

    let mut env = req.env_map.clone();
    if let Some(ref nm) = repo_node_modules
        && !env.contains_key("NODE_PATH")
    {
        env.insert("NODE_PATH".to_string(), nm.to_string_lossy().into_owned());
    }
    env.insert(
        "ASSERTLEDGER_JEST_META_FILE".to_string(),
        meta_path.to_string_lossy().into_owned(),
    );
    env.insert(
        "ASSERTLEDGER_JEST_KEY_FILE".to_string(),
        key_path.to_string_lossy().into_owned(),
    );
    if resolved_exec != "node" {
        let preload_str = preload_path.to_string_lossy();
        let next_opts = format_node_options_require(
            env.get("NODE_OPTIONS").map(String::as_str),
            &preload_str,
            false,
        );
        env.insert("NODE_OPTIONS".to_string(), next_opts);
    }
    env.insert("CI".to_string(), "true".to_string());
    env.insert("NO_COLOR".to_string(), "1".to_string());
    env.insert("FORCE_COLOR".to_string(), "0".to_string());

    let proc_res = run_process(ProcessInput {
        executable: resolved_exec.clone(),
        args,
        cwd: canonical_workspace.to_string_lossy().into_owned(),
        environment: env,
        timeout_ms: req.timeout_ms,
        maximum_output_bytes: req.max_output_bytes,
    })
    .await?;
    let key_file_still_present = std::fs::symlink_metadata(&key_path).is_ok();
    let _ = std::fs::remove_file(&key_path);

    Ok(JestRunOutput {
        resolved_exec,
        proc_res,
        container_report_bytes: None,
        container_meta_bytes: None,
        key_file_still_present,
        local_report_path: Some(report_path),
        local_meta_path: Some(meta_path),
    })
}

fn read_regular_local_file(path: &Path) -> Result<Vec<u8>, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("refused non-regular or symlink Jest output file".to_string());
    }
    std::fs::read(path).map_err(|e| e.to_string())
}

fn load_jest_report_and_meta(
    run_out: &JestRunOutput,
    is_container: bool,
    has_candidate: bool,
    report_workspace: &Path,
    case_insensitive: bool,
    hmac_key: &[u8; 32],
) -> Result<(Value, JestReporterMeta), Box<JestVerifyOutcome>> {
    let proc_res = &run_out.proc_res;
    if run_out.key_file_still_present {
        return Err(Box::new(infra_with_diag(
            proc_res,
            "jest controlled reporter did not consume one-time HMAC key file",
        )));
    }
    let report_read_res: Result<Vec<u8>, String> = if is_container {
        run_out
            .container_report_bytes
            .clone()
            .ok_or_else(|| "missing container Jest JSON report".to_string())
    } else {
        read_regular_local_file(
            run_out
                .local_report_path
                .as_deref()
                .unwrap_or(Path::new("")),
        )
    };
    let report_bytes = match report_read_res {
        Ok(b) if b.len() <= CONTROLLED_REPORT_MAXIMUM_BYTES => b,
        Ok(b) => {
            return Err(Box::new(infra_with_diag(
                proc_res,
                &format!("jest JSON report exceeded maximum size ({} bytes)", b.len()),
            )));
        }
        Err(err) => {
            if has_candidate
                && proc_res.exit_code != Some(0)
                && is_jest_compile_error(&proc_res.stderr.text)
            {
                return Err(Box::new(jest_outcome_from_process(
                    "COMPILE_FAILURE",
                    proc_res,
                    None,
                )));
            }
            return Err(Box::new(infra_with_diag(
                proc_res,
                &format!("jest did not produce JSON report ({err})"),
            )));
        }
    };
    let report: Value = serde_json::from_slice(&report_bytes).map_err(|err| {
        Box::new(infra_with_diag(
            proc_res,
            &format!("jest JSON report is not valid JSON ({err})"),
        ))
    })?;

    let meta_read_res: Result<Vec<u8>, String> = if is_container {
        run_out
            .container_meta_bytes
            .clone()
            .ok_or_else(|| "missing container Jest meta report".to_string())
    } else {
        read_regular_local_file(run_out.local_meta_path.as_deref().unwrap_or(Path::new("")))
    };
    let meta = match meta_read_res {
        Ok(b) if b.len() <= CONTROLLED_META_MAXIMUM_BYTES => {
            let signed_payload = verify_signed_jest_meta_envelope(&b, hmac_key)
                .map_err(|reason| Box::new(infra_with_diag(proc_res, reason)))?;
            parse_jest_reporter_meta_with_case(&signed_payload, report_workspace, case_insensitive)
                .ok_or_else(|| {
                    Box::new(infra_with_diag(
                        proc_res,
                        "jest controlled reporter metadata was invalid",
                    ))
                })?
        }
        _ => {
            return Err(Box::new(infra_with_diag(
                proc_res,
                "jest controlled reporter did not emit metadata (runner-level errors cannot be audited)",
            )));
        }
    };
    verify_report_matches_sealed_meta(&report, &meta, report_workspace, case_insensitive)
        .map_err(|reason| Box::new(infra_with_diag(proc_res, reason)))?;
    Ok((report, meta))
}

fn validate_jest_inputs(
    req: &JestVerifyRequest<'_>,
    test_files: &[String],
) -> Result<(Option<String>, Vec<String>), String> {
    if is_shell_shim_executable(req.adapter_exec) {
        return Err("JEST_SHELL_SHIM_FORBIDDEN".to_string());
    }
    let safe_cfg = match req.config_path {
        Some(cfg) => {
            let safe =
                assertledger_engine::common::assert_safe_relative_path(cfg, &[".".to_string()])?;
            if safe.starts_with('-') {
                return Err("JEST_CONFIG_PATH_INVALID".to_string());
            }
            Some(safe)
        }
        None => None,
    };
    let mut normalized_test_files = Vec::with_capacity(test_files.len());
    for file in test_files {
        let safe =
            assertledger_engine::common::assert_safe_relative_path(file, &[".".to_string()])?;
        if safe.starts_with('-') {
            return Err("JEST_TEST_FILE_INVALID".to_string());
        }
        normalized_test_files.push(safe);
    }
    Ok((safe_cfg, normalized_test_files))
}

fn collect_workspace_file_digests(
    root: &Path,
    dir: &Path,
    out: &mut HashMap<String, String>,
) -> Result<(), String> {
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        if matches!(
            name.to_str(),
            Some("node_modules" | ".git" | ".assertledger")
        ) {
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

pub async fn execute_jest_observation(
    req: &JestVerifyRequest<'_>,
) -> Result<JestVerifyOutcome, String> {
    let cand_rel_paths: Vec<String> = req
        .cand_files
        .iter()
        .filter_map(|f| f.get("path").and_then(Value::as_str).map(String::from))
        .collect();
    let mut test_files: Vec<String> = req.base_test_files.to_vec();
    for p in &cand_rel_paths {
        if !test_files.contains(p) {
            test_files.push(p.clone());
        }
    }
    if test_files.is_empty() {
        return Ok(JestVerifyOutcome {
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

    let (safe_cfg, normalized_test_files) = validate_jest_inputs(req, &test_files)?;
    let canonical_workspace = assertledger_engine::common::node_realpath(req.workspace)
        .unwrap_or_else(|_| req.workspace.to_path_buf());
    let is_container = req.container_backend.is_some();
    let hmac_key = generate_hmac_key();
    let hmac_key_hex = hex_encode(&hmac_key);

    let pre_local_workspace = if is_container {
        None
    } else {
        Some(snapshot_local_workspace(&canonical_workspace)?)
    };

    let run_out = match req.container_backend {
        Some(backend) => {
            run_jest_in_container(
                backend,
                req,
                safe_cfg.as_deref(),
                &normalized_test_files,
                &hmac_key_hex,
            )
            .await?
        }
        None => {
            run_jest_locally(
                req,
                safe_cfg.as_deref(),
                &normalized_test_files,
                &canonical_workspace,
                &hmac_key_hex,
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
                "jest workspace files were mutated during execution",
            ));
        }
    }

    if proc_res.outcome == ProcessOutcome::Timeout {
        return Ok(jest_outcome_from_process("TIMEOUT", proc_res, None));
    }
    if proc_res.outcome == ProcessOutcome::InfraError {
        let reason = proc_res
            .error
            .clone()
            .unwrap_or_else(|| "process spawn failed".to_string());
        return Ok(jest_outcome_from_process(
            "INFRA_ERROR",
            proc_res,
            Some(format!(
                "jest failed to launch '{}': {reason} (verify jest/node executable and PATH in environmentAllowlist)",
                run_out.resolved_exec
            )),
        ));
    }
    if proc_res.signal.is_some() || proc_res.exit_code.is_none() {
        return Ok(jest_outcome_from_process("PROCESS_CRASH", proc_res, None));
    }

    let report_workspace: &Path = if is_container {
        Path::new(CONTAINER_WORKSPACE)
    } else {
        &canonical_workspace
    };
    let case_insensitive = !is_container && cfg!(windows);
    let (report, meta) = match load_jest_report_and_meta(
        &run_out,
        is_container,
        req.has_candidate,
        report_workspace,
        case_insensitive,
        &hmac_key,
    ) {
        Ok(loaded) => loaded,
        Err(early) => return Ok(*early),
    };

    let cand_sources: HashMap<String, String> = req
        .cand_files
        .iter()
        .filter_map(|f| {
            let path = f.get("path").and_then(Value::as_str)?;
            let content = f.get("content").and_then(Value::as_str)?;
            Some((
                canonical_rel_key_with_case(path, report_workspace, case_insensitive),
                content.to_string(),
            ))
        })
        .collect();

    classify_jest_report(&JestClassifyInput {
        report: &report,
        meta: &meta,
        cand_rel_paths: &cand_rel_paths,
        cand_sources: &cand_sources,
        has_candidate: req.has_candidate,
        disk_workspace: &canonical_workspace,
        report_workspace,
        case_insensitive,
        proc_res,
    })
}

fn authenticate_frame_locations(
    suite_key: &str,
    locs: &[ReporterFrameLocation],
    cand_keys: &HashSet<String>,
    cand_sources: &HashMap<String, String>,
) -> Result<(), String> {
    for loc in locs {
        if !cand_keys.contains(&loc.file) {
            return Err(format!(
                "candidate '{suite_key}': top stack frame '{}' is outside declared candidate files",
                loc.file
            ));
        }
        let is_assertion_site = cand_sources.get(&loc.file).is_some_and(|src| {
            if loc.promise_state_only {
                source_site_is_js_promise_assertion_call_for_path(
                    src,
                    Some(Path::new(&loc.file)),
                    loc.line,
                    loc.column,
                )
            } else {
                source_site_is_js_assertion_call_for_path(
                    src,
                    Some(Path::new(&loc.file)),
                    loc.line,
                    loc.column,
                )
            }
        });
        if !is_assertion_site {
            let kind_label = if loc.promise_state_only {
                "an expect(...).resolves/rejects promise assertion"
            } else {
                "an expect/assert assertion"
            };
            return Err(format!(
                "candidate '{suite_key}': call site {}:{}:{} is not {kind_label}",
                loc.file, loc.line, loc.column
            ));
        }
    }
    Ok(())
}

fn authenticate_suite_candidate_failures(
    suite_key: &str,
    suite_cand_failures: usize,
    suite_cand_header_ok: bool,
    ctx: &SuiteAuthContext<'_>,
) -> Result<(), String> {
    if ctx.assertion_api_shadowed {
        return Err(format!(
            "candidate '{suite_key}': assertion API shadowed or patched in workspace/candidate"
        ));
    }
    if !suite_cand_header_ok {
        return Err(format!(
            "candidate '{suite_key}': failure header is not a structured Jest/Node assertion"
        ));
    }
    let Some(suite_meta) = ctx.meta.suites_by_file.get(suite_key) else {
        return Err(format!(
            "candidate '{suite_key}': missing entry in controlled Jest reporter metadata"
        ));
    };
    if suite_meta.has_test_exec_error || suite_meta.leaks || suite_meta.open_handle_count > 0 {
        return Err(format!(
            "candidate '{suite_key}': suite reported execution error, leaks, or open handles"
        ));
    }
    if suite_meta.failed_tests.len() != suite_cand_failures {
        return Err(format!(
            "candidate '{suite_key}': reporter recorded {} failed test(s) vs {} in JSON report",
            suite_meta.failed_tests.len(),
            suite_cand_failures
        ));
    }
    for r in &suite_meta.failed_tests {
        if !r.all_structured_assertions {
            return Err(format!(
                "candidate '{suite_key}': reporter error is not a structured Jest/Node assertion"
            ));
        }
        if !r.all_have_user_frames || r.frame_locations.is_empty() {
            return Err(format!(
                "candidate '{suite_key}': no user stack frame extracted from error stack"
            ));
        }
        authenticate_frame_locations(
            suite_key,
            &r.frame_locations,
            ctx.cand_keys,
            ctx.cand_sources,
        )?;
    }
    Ok(())
}

fn record_empty_suite_failure(is_cand: bool, combined_msg: &str, tally: &mut SuiteTally) {
    if is_cand {
        if is_jest_compile_error(combined_msg) {
            tally.candidate_compile_failure_count += 1;
        } else {
            tally.candidate_collection_failure_count += 1.0;
        }
    } else {
        tally.non_candidate_failure_count += 1;
    }
}

fn record_suite_hook_or_exec_failure(
    suite_key: &str,
    is_cand: bool,
    combined_msg: &str,
    tally: &mut SuiteTally,
) {
    if is_cand {
        if is_jest_compile_error(combined_msg) {
            tally.candidate_compile_failure_count += 1;
        } else {
            tally.candidate_failure_count += 1;
            tally.attribution_diag.get_or_insert_with(|| {
                format!(
                    "candidate '{suite_key}': suite-level execution or hook failure (unattributed)"
                )
            });
        }
    } else {
        tally.non_candidate_failure_count += 1;
    }
}

fn tally_jest_suite(suite: &Value, ctx: &SuiteAuthContext<'_>, tally: &mut SuiteTally) {
    let raw_name = suite.get("name").and_then(Value::as_str).unwrap_or("");
    let suite_key =
        canonical_rel_key_with_case(raw_name, ctx.report_workspace, ctx.case_insensitive);
    if !suite_key.is_empty() {
        tally.observed_files.insert(suite_key.clone());
    }
    let is_cand = ctx.has_candidate && ctx.cand_keys.contains(&suite_key);
    let suite_status = suite.get("status").and_then(Value::as_str).unwrap_or("");
    let suite_msg = suite.get("message").and_then(Value::as_str).unwrap_or("");
    let assertions = suite
        .get("assertionResults")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let suite_meta = ctx.meta.suites_by_file.get(&suite_key);
    let has_exec_err = suite_meta.is_some_and(|m| m.has_test_exec_error)
        || suite_msg.contains("Test suite failed to run");
    let has_leaks_or_handles = suite_meta.is_some_and(|m| m.leaks || m.open_handle_count > 0);
    let combined_msg = match suite_meta {
        Some(m) if !m.test_exec_error_message.is_empty() => {
            format!("{}\n{}", m.test_exec_error_message, suite_msg)
        }
        _ => suite_msg.to_string(),
    };
    if has_exec_err {
        tally.suite_exec_errors_recorded += 1;
    }

    if (suite_status == "failed" || has_exec_err) && assertions.is_empty() {
        record_empty_suite_failure(is_cand, &combined_msg, tally);
        return;
    }

    let mut suite_cand_failures = 0usize;
    let mut suite_non_cand_failures = 0usize;
    let mut suite_cand_header_ok = true;
    for test_case in assertions {
        let status = test_case
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("");
        if matches!(status, "pending" | "skipped" | "todo") {
            continue;
        }
        tally.tests_discovered += 1;
        if is_cand {
            tally.candidate_tests_discovered += 1;
            tally.discovered_cand_files.insert(suite_key.clone());
        }
        if status == "failed" {
            let messages: Vec<String> = test_case
                .get("failureMessages")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            if is_cand {
                tally.candidate_failure_count += 1;
                suite_cand_failures += 1;
                if !jest_failure_message_headers_are_assertions(&messages) {
                    suite_cand_header_ok = false;
                }
            } else {
                tally.non_candidate_failure_count += 1;
                suite_non_cand_failures += 1;
            }
        }
    }

    let has_suite_level_crash = has_exec_err
        || has_leaks_or_handles
        || (suite_status == "failed" && suite_cand_failures == 0 && suite_non_cand_failures == 0);
    if has_suite_level_crash {
        record_suite_hook_or_exec_failure(&suite_key, is_cand, &combined_msg, tally);
        return;
    }

    if is_cand && suite_cand_failures > 0 {
        match authenticate_suite_candidate_failures(
            &suite_key,
            suite_cand_failures,
            suite_cand_header_ok,
            ctx,
        ) {
            Ok(()) => tally.candidate_owned_failures += suite_cand_failures as u64,
            Err(reason) => {
                tally.attribution_diag.get_or_insert(reason);
            }
        }
    }
}

fn format_jest_diagnostic(
    outcome: &str,
    proc_res: &ProcessResult,
    tally: &SuiteTally,
    has_unhandled: bool,
) -> Option<String> {
    match outcome {
        "INFRA_ERROR" => Some(format!(
            "jest report normalized to INFRA_ERROR (exitCode={:?}, tests={}, candTests={})",
            proc_res.exit_code, tally.tests_discovered, tally.candidate_tests_discovered
        )),
        "PROCESS_CRASH" | "COMPILE_FAILURE" | "COLLECTION_FAILURE" => {
            if let Some(reason) = &tally.attribution_diag {
                Some(format!("jest {outcome}: {reason}"))
            } else if has_unhandled {
                Some(format!("jest {outcome}: unhandled runner error detected"))
            } else if tally.non_candidate_failure_count > 0 {
                let stderr_hint = summarize_text(&proc_res.stderr.text);
                if stderr_hint.is_empty() {
                    Some(format!(
                        "jest {outcome}: {} non-candidate test failure(s) (candTests={})",
                        tally.non_candidate_failure_count, tally.candidate_tests_discovered
                    ))
                } else {
                    Some(format!(
                        "jest {outcome}: {} non-candidate test failure(s) (candTests={}); stderr: {stderr_hint}",
                        tally.non_candidate_failure_count, tally.candidate_tests_discovered
                    ))
                }
            } else {
                let stderr_hint = summarize_text(&proc_res.stderr.text);
                if stderr_hint.is_empty() {
                    None
                } else {
                    Some(format!("jest {outcome}: {stderr_hint}"))
                }
            }
        }
        _ => None,
    }
}

fn classify_jest_report(input: &JestClassifyInput<'_>) -> Result<JestVerifyOutcome, String> {
    let proc_res = input.proc_res;
    if proc_res.signal.is_some() || proc_res.exit_code.is_none() {
        return Ok(jest_outcome_from_process("PROCESS_CRASH", proc_res, None));
    }

    let Some(obj) = input.report.as_object() else {
        return Ok(infra_with_diag(proc_res, "jest JSON root is not an object"));
    };
    let Some(success) = obj.get("success").and_then(Value::as_bool) else {
        return Ok(infra_with_diag(
            proc_res,
            "jest JSON report missing boolean 'success'",
        ));
    };
    let Some(test_results) = obj.get("testResults").and_then(Value::as_array) else {
        return Ok(infra_with_diag(
            proc_res,
            "jest JSON report missing 'testResults' array",
        ));
    };

    let has_global_runner_error = input.meta.was_interrupted
        || input.meta.open_handle_count > 0
        || obj.get("wasInterrupted").and_then(Value::as_bool) == Some(true)
        || stderr_indicates_jest_unhandled_error(&proc_res.stderr.text);

    let cand_keys: HashSet<String> = input
        .cand_rel_paths
        .iter()
        .map(|p| {
            let clean = p.replace('\\', "/");
            let clean = clean.trim_start_matches("./");
            if input.case_insensitive {
                clean.to_ascii_lowercase()
            } else {
                clean.to_string()
            }
        })
        .collect();

    let assertion_api_shadowed = input.has_candidate
        && workspace_shadows_js_assertion_api_with_profile(
            input.disk_workspace,
            input.cand_sources,
            JsGuardProfile::Jest,
        );

    let auth_ctx = SuiteAuthContext {
        meta: input.meta,
        cand_keys: &cand_keys,
        cand_sources: input.cand_sources,
        has_candidate: input.has_candidate,
        assertion_api_shadowed,
        report_workspace: input.report_workspace,
        case_insensitive: input.case_insensitive,
    };

    let mut tally = SuiteTally {
        tests_discovered: 0,
        candidate_tests_discovered: 0,
        candidate_failure_count: 0,
        candidate_owned_failures: 0,
        candidate_compile_failure_count: 0,
        candidate_collection_failure_count: if has_global_runner_error { 1.0 } else { 0.0 },
        non_candidate_failure_count: 0,
        suite_exec_errors_recorded: 0,
        observed_files: HashSet::new(),
        discovered_cand_files: HashSet::new(),
        attribution_diag: None,
    };

    for suite in test_results {
        tally_jest_suite(suite, &auth_ctx, &mut tally);
    }

    let report_runtime_err_suites = obj
        .get("numRuntimeErrorTestSuites")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .max(input.meta.num_runtime_error_test_suites);
    let unaccounted_runtime_err = report_runtime_err_suites > tally.suite_exec_errors_recorded;
    if unaccounted_runtime_err {
        tally.candidate_collection_failure_count += 1.0;
    }

    if input.has_candidate
        && !cand_keys.is_empty()
        && proc_res.exit_code != Some(0)
        && cand_keys.iter().any(|k| !tally.observed_files.contains(k))
    {
        tally.candidate_collection_failure_count += 1.0;
    }

    if (proc_res.exit_code == Some(0)) != success {
        return Ok(infra_with_diag(
            proc_res,
            &format!(
                "jest report success={success} disagrees with exitCode={:?}",
                proc_res.exit_code
            ),
        ));
    }

    if input.has_candidate
        && cand_keys.len() > 1
        && cand_keys
            .iter()
            .any(|k| !tally.discovered_cand_files.contains(k))
    {
        tally.candidate_tests_discovered = 0;
    }

    let candidate_failures_all_assertions = tally.candidate_failure_count > 0
        && tally.candidate_owned_failures == tally.candidate_failure_count;

    let facts = RuntimeFacts {
        facts_version: RUNTIME_FACTS_VERSION.to_string(),
        report_valid: true,
        has_candidate: input.has_candidate,
        process_exited_zero: proc_res.exit_code == Some(0),
        candidate_tests_discovered: tally.candidate_tests_discovered as f64,
        non_candidate_failure_count: tally.non_candidate_failure_count as f64,
        candidate_collection_failure_count: tally.candidate_collection_failure_count,
        candidate_compile_failure_count: tally.candidate_compile_failure_count as f64,
        candidate_failure_count: tally.candidate_failure_count as f64,
        candidate_failures_all_assertions,
    };
    let normalized = normalize_runtime_facts(&facts)?;
    let diagnostic = format_jest_diagnostic(
        normalized.outcome.as_str(),
        proc_res,
        &tally,
        has_global_runner_error || unaccounted_runtime_err,
    );

    Ok(JestVerifyOutcome {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dummy_proc(exit_code: i32) -> ProcessResult {
        ProcessResult {
            outcome: if exit_code == 0 {
                ProcessOutcome::Pass
            } else {
                ProcessOutcome::ProcessCrash
            },
            exit_code: Some(exit_code),
            signal: None,
            timed_out: false,
            duration_ms: 42,
            stdout: CapturedOutput::empty(),
            stderr: CapturedOutput::empty(),
            error: None,
        }
    }

    fn meta_for_cand(
        suite_file: &str,
        structured: bool,
        frame_file: &str,
        line: usize,
        column: usize,
        has_exec_err: bool,
        ws: &Path,
    ) -> JestReporterMeta {
        let raw = json!({
            "reporterRan": true,
            "wasInterrupted": false,
            "numRuntimeErrorTestSuites": if has_exec_err { 1 } else { 0 },
            "openHandleCount": 0,
            "suitesByFile": {
                suite_file: {
                    "hasTestExecError": has_exec_err,
                    "testExecErrorMessage": if has_exec_err { "afterAll teardown failed" } else { "" },
                    "leaks": false,
                    "openHandleCount": 0,
                    "failedTests": if frame_file.is_empty() && !structured {
                        json!([])
                    } else {
                        json!([{
                            "allStructuredAssertions": structured,
                            "allHaveUserFrames": !frame_file.is_empty(),
                            "frameLocations": if frame_file.is_empty() {
                                json!([])
                            } else {
                                json!([{ "file": frame_file, "line": line, "column": column }])
                            }
                        }])
                    }
                }
            }
        });
        parse_jest_reporter_meta_with_case(&raw, ws, cfg!(windows)).unwrap()
    }

    #[test]
    fn jest_classifier_attributes_real_assertions_and_rejects_forgery_hooks_and_base_failures() {
        let ws = Path::new("/repo/ws");
        let cands = vec!["tests/regression.test.js".to_string()];
        let mut cand_sources = HashMap::new();
        cand_sources.insert(
            "tests/regression.test.js".to_string(),
            concat!(
                "const { test, expect } = require('@jest/globals');\n",
                "test('reg', () => expect(-1).toBe(5));\n",
            )
            .to_string(),
        );
        let mut forged_sources = HashMap::new();
        forged_sources.insert(
            "tests/regression.test.js".to_string(),
            concat!(
                "const { test } = require('@jest/globals');\n",
                "test('forged', () => { throw Object.assign(new Error('fake'), { matcherResult: { pass: false, message: () => 'fake' } }); });\n",
            )
            .to_string(),
        );
        let mut spy_expect_sources = HashMap::new();
        spy_expect_sources.insert(
            "tests/regression.test.js".to_string(),
            concat!(
                "const { test, expect, jest } = require('@jest/globals');\n",
                "jest.spyOn(expect, 'any');\n",
                "test('reg', () => expect(-1).toBe(5));\n",
            )
            .to_string(),
        );

        // 1. Genuine Jest expect().toBe() failure (including ANSI escapes in failureMessages) -> ASSERTION_FAILURE
        let jest_assertion_report = json!({
            "success": false,
            "numRuntimeErrorTestSuites": 0,
            "testResults": [
                {
                    "name": "/repo/ws/tests/base.test.js",
                    "status": "passed",
                    "message": "",
                    "assertionResults": [{ "status": "passed", "failureMessages": [] }]
                },
                {
                    "name": "/repo/ws/tests/regression.test.js",
                    "status": "failed",
                    "message": "FAIL tests/regression.test.js\n  ● reg\n    expect(received).toBe(expected)",
                    "assertionResults": [{
                        "status": "failed",
                        "failureMessages": ["\u{001b}[2mError: \u{001b}[22mexpect(received).toBe(expected) // Object.is equality\n\nExpected: 5\nReceived: -1"]
                    }]
                }
            ]
        });
        // Line 2 col 30 = `toBe` in `test('reg', () => expect(-1).toBe(5));`
        let good_meta = meta_for_cand(
            "/repo/ws/tests/regression.test.js",
            true,
            "/repo/ws/tests/regression.test.js",
            2,
            30,
            false,
            ws,
        );
        let ok_res = classify_jest_report(&JestClassifyInput {
            report: &jest_assertion_report,
            meta: &good_meta,
            cand_rel_paths: &cands,
            cand_sources: &cand_sources,
            has_candidate: true,
            disk_workspace: ws,
            report_workspace: ws,
            case_insensitive: cfg!(windows),
            proc_res: &dummy_proc(1),
        })
        .unwrap();
        assert_eq!(ok_res.outcome, "ASSERTION_FAILURE");
        assert!(ok_res.attributed);
        assert_eq!(ok_res.tests_discovered, 2);
        assert_eq!(ok_res.candidate_tests_discovered, 1);

        // 2. Forged `matcherResult` -> PROCESS_CRASH (unattributed)
        let forged_meta = meta_for_cand(
            "/repo/ws/tests/regression.test.js",
            true,
            "/repo/ws/tests/regression.test.js",
            2,
            45,
            false,
            ws,
        );
        let forged_res = classify_jest_report(&JestClassifyInput {
            report: &jest_assertion_report,
            meta: &forged_meta,
            cand_rel_paths: &cands,
            cand_sources: &forged_sources,
            has_candidate: true,
            disk_workspace: ws,
            report_workspace: ws,
            case_insensitive: cfg!(windows),
            proc_res: &dummy_proc(1),
        })
        .unwrap();
        assert_eq!(forged_res.outcome, "PROCESS_CRASH");
        assert!(!forged_res.attributed);

        // 3. `jest.spyOn(expect, ...)` tampering -> PROCESS_CRASH (unattributed)
        let spy_meta = meta_for_cand(
            "/repo/ws/tests/regression.test.js",
            true,
            "/repo/ws/tests/regression.test.js",
            3,
            30,
            false,
            ws,
        );
        let spy_res = classify_jest_report(&JestClassifyInput {
            report: &jest_assertion_report,
            meta: &spy_meta,
            cand_rel_paths: &cands,
            cand_sources: &spy_expect_sources,
            has_candidate: true,
            disk_workspace: ws,
            report_workspace: ws,
            case_insensitive: cfg!(windows),
            proc_res: &dummy_proc(1),
        })
        .unwrap();
        assert_eq!(spy_res.outcome, "PROCESS_CRASH");
        assert!(!spy_res.attributed);

        // 4. Generic `throw new Error("boom")` -> PROCESS_CRASH (unattributed)
        let generic_err_report = json!({
            "success": false,
            "testResults": [{
                "name": "/repo/ws/tests/regression.test.js",
                "status": "failed",
                "message": "FAIL tests/regression.test.js",
                "assertionResults": [{
                    "status": "failed",
                    "failureMessages": ["Error: boom"]
                }]
            }]
        });
        let generic_meta = meta_for_cand(
            "/repo/ws/tests/regression.test.js",
            false,
            "/repo/ws/tests/regression.test.js",
            2,
            30,
            false,
            ws,
        );
        let generic_res = classify_jest_report(&JestClassifyInput {
            report: &generic_err_report,
            meta: &generic_meta,
            cand_rel_paths: &cands,
            cand_sources: &cand_sources,
            has_candidate: true,
            disk_workspace: ws,
            report_workspace: ws,
            case_insensitive: cfg!(windows),
            proc_res: &dummy_proc(1),
        })
        .unwrap();
        assert_eq!(generic_res.outcome, "PROCESS_CRASH");
        assert!(!generic_res.attributed);

        // 5. Production-code assertion frame (`src/calc.js`) -> PROCESS_CRASH (unattributed)
        let prod_meta = meta_for_cand(
            "/repo/ws/tests/regression.test.js",
            true,
            "/repo/ws/src/calc.js",
            4,
            10,
            false,
            ws,
        );
        let prod_res = classify_jest_report(&JestClassifyInput {
            report: &jest_assertion_report,
            meta: &prod_meta,
            cand_rel_paths: &cands,
            cand_sources: &cand_sources,
            has_candidate: true,
            disk_workspace: ws,
            report_workspace: ws,
            case_insensitive: cfg!(windows),
            proc_res: &dummy_proc(1),
        })
        .unwrap();
        assert_eq!(prod_res.outcome, "PROCESS_CRASH");
        assert!(!prod_res.attributed);

        // 6. Syntax / transform failure (`testExecError` + empty assertionResults) -> COMPILE_FAILURE
        let compile_report = json!({
            "success": false,
            "numRuntimeErrorTestSuites": 1,
            "testResults": [{
                "name": "/repo/ws/tests/regression.test.js",
                "status": "failed",
                "message": "Test suite failed to run\n\nSyntaxError: Unexpected token",
                "assertionResults": []
            }]
        });
        let compile_meta = parse_jest_reporter_meta_with_case(
            &json!({
                "reporterRan": true,
                "wasInterrupted": false,
                "numRuntimeErrorTestSuites": 1,
                "openHandleCount": 0,
                "suitesByFile": {
                    "/repo/ws/tests/regression.test.js": {
                        "hasTestExecError": true,
                        "testExecErrorMessage": "SyntaxError: Unexpected token",
                        "leaks": false,
                        "openHandleCount": 0,
                        "failedTests": []
                    }
                }
            }),
            ws,
            cfg!(windows),
        )
        .unwrap();
        let compile_res = classify_jest_report(&JestClassifyInput {
            report: &compile_report,
            meta: &compile_meta,
            cand_rel_paths: &cands,
            cand_sources: &cand_sources,
            has_candidate: true,
            disk_workspace: ws,
            report_workspace: ws,
            case_insensitive: cfg!(windows),
            proc_res: &dummy_proc(1),
        })
        .unwrap();
        assert_eq!(compile_res.outcome, "COMPILE_FAILURE");
        assert!(!compile_res.attributed);

        // 7. `afterAll` crash alongside candidate assertion failure -> PROCESS_CRASH (unattributed)
        let afterall_meta = meta_for_cand(
            "/repo/ws/tests/regression.test.js",
            true,
            "/repo/ws/tests/regression.test.js",
            2,
            30,
            true,
            ws,
        );
        let afterall_res = classify_jest_report(&JestClassifyInput {
            report: &jest_assertion_report,
            meta: &afterall_meta,
            cand_rel_paths: &cands,
            cand_sources: &cand_sources,
            has_candidate: true,
            disk_workspace: ws,
            report_workspace: ws,
            case_insensitive: cfg!(windows),
            proc_res: &dummy_proc(1),
        })
        .unwrap();
        assert_eq!(afterall_res.outcome, "PROCESS_CRASH");
        assert!(!afterall_res.attributed);

        // 8. `baseTestFiles` failure MUST NEVER be attributed to candidate -> PROCESS_CRASH
        let base_fail_report = json!({
            "success": false,
            "testResults": [
                {
                    "name": "/repo/ws/tests/base.test.js",
                    "status": "failed",
                    "message": "FAIL tests/base.test.js",
                    "assertionResults": [{
                        "status": "failed",
                        "failureMessages": ["Error: expect(received).toBe(expected)"]
                    }]
                },
                {
                    "name": "/repo/ws/tests/regression.test.js",
                    "status": "passed",
                    "message": "",
                    "assertionResults": [{ "status": "passed", "failureMessages": [] }]
                }
            ]
        });
        let base_fail_meta = parse_jest_reporter_meta_with_case(
            &json!({
                "reporterRan": true,
                "wasInterrupted": false,
                "numRuntimeErrorTestSuites": 0,
                "openHandleCount": 0,
                "suitesByFile": {
                    "/repo/ws/tests/base.test.js": {
                        "hasTestExecError": false,
                        "testExecErrorMessage": "",
                        "leaks": false,
                        "openHandleCount": 0,
                        "failedTests": [{
                            "allStructuredAssertions": true,
                            "allHaveUserFrames": true,
                            "frameLocations": [{ "file": "/repo/ws/tests/base.test.js", "line": 2, "column": 25 }]
                        }]
                    }
                }
            }),
            ws,
            cfg!(windows),
        )
        .unwrap();
        let base_fail_res = classify_jest_report(&JestClassifyInput {
            report: &base_fail_report,
            meta: &base_fail_meta,
            cand_rel_paths: &cands,
            cand_sources: &cand_sources,
            has_candidate: true,
            disk_workspace: ws,
            report_workspace: ws,
            case_insensitive: cfg!(windows),
            proc_res: &dummy_proc(1),
        })
        .unwrap();
        assert_eq!(base_fail_res.outcome, "PROCESS_CRASH");
        assert!(!base_fail_res.attributed);

        // 9. Signal kill (`exit_code: None`, `signal: Some("SIGKILL")`) -> PROCESS_CRASH
        let mut sig_proc = dummy_proc(1);
        sig_proc.exit_code = None;
        sig_proc.signal = Some("SIGKILL".to_string());
        let sig_res = classify_jest_report(&JestClassifyInput {
            report: &jest_assertion_report,
            meta: &good_meta,
            cand_rel_paths: &cands,
            cand_sources: &cand_sources,
            has_candidate: true,
            disk_workspace: ws,
            report_workspace: ws,
            case_insensitive: cfg!(windows),
            proc_res: &sig_proc,
        })
        .unwrap();
        assert_eq!(sig_res.outcome, "PROCESS_CRASH");
        assert!(!sig_res.attributed);
    }

    #[test]
    fn jest_meta_reporter_validates_matcher_result_assert_proxies_getters_and_v8_stacks() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-jest-reporter-unit-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let reporter_path = dir.join(JEST_REPORTER_ASSET);
        let out_path = dir.join(JEST_META_NAME);
        std::fs::write(&reporter_path, JEST_META_REPORTER_SOURCE).expect("write reporter");

        let harness = r#"
"use strict";
const assert = require("node:assert/strict");
const Reporter = require("./assertledger-jest-reporter.cjs");
const ws = process.argv[1];
const realFile = `${ws}/tests/regression.test.js`;
const parenFile = `${ws}/project (copy)/tests/regression.test.js`;

const realJestErr = new Error("expect(received).toBe(expected)\n\nExpected: 5\nReceived: -1");
realJestErr.matcherResult = { pass: false, message: () => "expect(received).toBe(expected)", name: "toBe" };
realJestErr.stack = `Error: expect(received).toBe(expected)\n\nExpected: 5\nReceived: -1\n    at Object.toBe (${realFile}:2:30)\n    at Promise.then (/node_modules/jest-circus/build/utils.js:10:1)`;

let realNodeAssertErr;
try {
  assert.strictEqual(1, 2);
} catch (e) {
  realNodeAssertErr = e;
  realNodeAssertErr.stack = `AssertionError [ERR_ASSERTION]: ${e.message}\n    at Object.<anonymous> (${parenFile}:11:10)`;
}

const proxyMatcherErr = new Error("proxy forged");
proxyMatcherErr.matcherResult = new Proxy({ pass: false, message: "fake" }, {});
proxyMatcherErr.stack = `Error: proxy forged\n    at ${realFile}:2:30`;

const getterForgedErr = new Error("getter forged");
Object.defineProperty(getterForgedErr, "matcherResult", {
  get() { return { pass: false, message: "fake" }; },
  configurable: true,
});
getterForgedErr.stack = `Error: getter forged\n    at ${realFile}:2:30`;

const genericErr = new Error("boom");
genericErr.stack = `Error: boom\n    at ${realFile}:2:30`;

const msgSpoofErr = new Error(`expect(1).toBe(2)\n    at ${realFile}:2:30`);
msgSpoofErr.matcherResult = { pass: false, message: () => "spoof" };
msgSpoofErr.stack = `Error: ${msgSpoofErr.message}\n    at ${ws}/src/calc.js:9:3`;

const asyncFileUrlErr = new Error("expect(1).toBe(2)");
asyncFileUrlErr.matcherResult = { pass: false, message: "async fail" };
asyncFileUrlErr.stack = `Error: expect(1).toBe(2)\n    at async file:///${realFile.replace(/\\/g, "/")}:22:8`;

const rep = new Reporter();
rep.onRunComplete(new Set(), {
  wasInterrupted: false,
  numRuntimeErrorTestSuites: 1,
  openHandles: [],
  testResults: [
    {
      testFilePath: realFile,
      testExecError: null,
      leaks: false,
      openHandles: [],
      testResults: [
        { status: "failed", failureDetails: [realJestErr] },
        { status: "failed", failureDetails: [realNodeAssertErr] },
        { status: "failed", failureDetails: [proxyMatcherErr] },
        { status: "failed", failureDetails: [getterForgedErr] },
        { status: "failed", failureDetails: [genericErr] },
        { status: "failed", failureDetails: [msgSpoofErr] },
        { status: "failed", failureDetails: [asyncFileUrlErr] },
      ],
    },
    {
      testFilePath: `${ws}/tests/syntax.test.js`,
      testExecError: new SyntaxError("Unexpected token }"),
      leaks: false,
      openHandles: [],
      testResults: [],
    },
  ],
});
"#;
        let harness_path = dir.join("harness.cjs");
        std::fs::write(&harness_path, harness).expect("write harness");

        let test_key = generate_hmac_key();
        let test_key_hex = hex_encode(&test_key);
        let key_path = dir.join(JEST_KEY_NAME);
        std::fs::write(&key_path, &test_key_hex).expect("write key file");
        let output = std::process::Command::new("node")
            .arg(&harness_path)
            .arg(&dir)
            .env("ASSERTLEDGER_JEST_META_FILE", &out_path)
            .env("ASSERTLEDGER_JEST_KEY_FILE", &key_path)
            .current_dir(&dir)
            .output()
            .expect("run node harness");
        assert!(
            output.status.success(),
            "node harness failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !key_path.exists(),
            "reporter must unlink one-time HMAC key file immediately on load"
        );
        let raw = std::fs::read(&out_path).expect("read jest-meta.json");
        let parsed =
            verify_signed_jest_meta_envelope(&raw, &test_key).expect("verify jest-meta.json HMAC");
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(parsed["reporterRan"], json!(true));
        assert_eq!(parsed["numRuntimeErrorTestSuites"], json!(1));
        let suites = parsed["suitesByFile"].as_object().expect("suitesByFile");
        let real_suite = suites
            .iter()
            .find(|(k, _)| k.ends_with("tests/regression.test.js"))
            .map(|(_, v)| v)
            .expect("real suite");
        let failed = real_suite["failedTests"].as_array().expect("failedTests");
        assert_eq!(failed.len(), 7);

        // 0: real Jest matcherResult
        assert_eq!(failed[0]["allStructuredAssertions"], json!(true));
        assert_eq!(failed[0]["allHaveUserFrames"], json!(true));
        assert_eq!(failed[0]["frameLocations"][0]["line"], json!(2));
        assert_eq!(failed[0]["frameLocations"][0]["column"], json!(30));

        // 1: real Node AssertionError with parentheses in path
        assert_eq!(failed[1]["allStructuredAssertions"], json!(true));
        assert_eq!(failed[1]["allHaveUserFrames"], json!(true));
        assert_eq!(failed[1]["frameLocations"][0]["line"], json!(11));
        assert_eq!(failed[1]["frameLocations"][0]["column"], json!(10));
        assert!(
            failed[1]["frameLocations"][0]["file"]
                .as_str()
                .is_some_and(|s| s.ends_with("project (copy)/tests/regression.test.js"))
        );

        // 2: Proxy matcherResult -> rejected
        assert_eq!(failed[2]["allStructuredAssertions"], json!(false));

        // 3: Getter matcherResult -> rejected
        assert_eq!(failed[3]["allStructuredAssertions"], json!(false));

        // 4: Generic Error -> rejected
        assert_eq!(failed[4]["allStructuredAssertions"], json!(false));

        // 5: Message-spoofed stack line stripped -> real src/calc.js frame captured
        assert_eq!(failed[5]["frameLocations"][0]["line"], json!(9));
        assert!(
            failed[5]["frameLocations"][0]["file"]
                .as_str()
                .is_some_and(|s| s.ends_with("src/calc.js"))
        );

        // 6: async file:/// frame decoded cleanly
        assert_eq!(failed[6]["allHaveUserFrames"], json!(true));
        assert_eq!(failed[6]["frameLocations"][0]["line"], json!(22));
        assert_eq!(failed[6]["frameLocations"][0]["column"], json!(8));

        // Syntax suite recorded testExecError
        let syntax_suite = suites
            .iter()
            .find(|(k, _)| k.ends_with("tests/syntax.test.js"))
            .map(|(_, v)| v)
            .expect("syntax suite");
        assert_eq!(syntax_suite["hasTestExecError"], json!(true));
        assert!(
            syntax_suite["testExecErrorMessage"]
                .as_str()
                .is_some_and(|s| s.contains("Unexpected token"))
        );
    }

    #[test]
    fn jest_meta_reporter_handles_deep_cyclic_copy_and_promise_state_errors() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-jest-reporter-dcc-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("node_modules/jest-util/build")).expect("mkdir jest-util");
        let reporter_path = dir.join(JEST_REPORTER_ASSET);
        let preload_path = dir.join(JEST_FREEZE_ASSET);
        let out_path = dir.join(JEST_META_NAME);
        std::fs::write(&reporter_path, JEST_META_REPORTER_SOURCE).expect("write reporter");
        std::fs::write(&preload_path, JEST_FREEZE_PRELOAD_SOURCE).expect("write preload");

        // Mirror Jest 29's Babel-compiled `jest-util/build/deepCyclicCopy.js` + non-configurable
        // lazy getter re-export in `jest-util/build/index.js`.
        std::fs::write(
            dir.join("node_modules/jest-util/build/deepCyclicCopy.js"),
            r#""use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.default = deepCyclicCopy;
function deepCyclicCopy(value, options = { keepPrototype: false }, cycles = new WeakMap()) {
  if (typeof value !== "object" || value === null || Buffer.isBuffer(value)) return value;
  if (cycles.has(value)) return cycles.get(value);
  if (Array.isArray(value)) {
    const arr = [];
    cycles.set(value, arr);
    for (let i = 0; i < value.length; i++) arr[i] = deepCyclicCopy(value[i], options, cycles);
    return arr;
  }
  const obj = options && options.keepPrototype ? Object.create(Object.getPrototypeOf(value)) : {};
  const descriptors = Object.getOwnPropertyDescriptors(value);
  cycles.set(value, obj);
  for (const key of Object.keys(descriptors)) {
    const desc = descriptors[key];
    if (typeof desc.value !== "undefined") {
      desc.value = deepCyclicCopy(desc.value, options, cycles);
    }
    desc.configurable = true;
  }
  return Object.defineProperties(obj, descriptors);
}
"#,
        )
        .expect("write mock jest-util deepCyclicCopy.js");
        std::fs::write(
            dir.join("node_modules/jest-util/build/index.js"),
            r#""use strict";
Object.defineProperty(exports, "__esModule", { value: true });
Object.defineProperty(exports, "deepCyclicCopy", {
  enumerable: true,
  get: function () { return _deepCyclicCopy().default; },
});
function _deepCyclicCopy() {
  const data = require("./deepCyclicCopy");
  _deepCyclicCopy = function () { return data; };
  return data;
}
"#,
        )
        .expect("write mock jest-util index.js");
        std::fs::write(
            dir.join("node_modules/jest-util/package.json"),
            r#"{"name":"jest-util","main":"build/index.js"}"#,
        )
        .expect("write mock jest-util package.json");

        let harness = r#"
"use strict";
const assert = require("node:assert/strict");
const { deepCyclicCopy } = require("jest-util");
const Reporter = require("./assertledger-jest-reporter.cjs");
const ws = process.argv[2];
const realFile = `${ws}/tests/promise.test.js`;

class JestAssertionError extends Error {}

const matcherErr = new JestAssertionError("expect(received).toBe(expected)\n\nExpected: 42\nReceived: 13");
matcherErr.matcherResult = { pass: false, message: "Expected 42", name: "toBe" };
const matcherStack = `Error: ${matcherErr.message}\n    at Object.toBe (${realFile}:5:24)`;

const rejectsErr = new JestAssertionError(
  "\x1b[2mexpect(\x1b[22m\x1b[31mreceived\x1b[39m\x1b[2m).\x1b[22mrejects\x1b[2m.\x1b[22mtoThrow\x1b[2m()\x1b[22m\n\nReceived promise resolved instead of rejected\nResolved to value: -1"
);
const rejectsStack = `Error: ${rejectsErr.message}\n    at Object.expect (${realFile}:2:9)`;

const resolvesErr = new JestAssertionError(
  "expect(received).resolves.toBe()\n\nReceived promise rejected instead of resolved\nRejected to value: [Error: boom]"
);
const resolvesStack = `Error: ${resolvesErr.message}\n    at Object.expect (${realFile}:3:9)`;

let nodeAssertErr;
let nodeAssertStack = "";
try {
  assert.equal(1, 2);
} catch (e) {
  nodeAssertStack = `AssertionError [ERR_ASSERTION]: ${e.message}\n    at Object.equal (${realFile}:4:10)`;
  nodeAssertErr = e;
}

const spoofMsgErr = new JestAssertionError(`expect(1).toBe(2)\n    at Object.toBe (${realFile}:2:9)`);
spoofMsgErr.matcherResult = { pass: false, message: "spoof" };
const spoofMsgStack = `Error: ${spoofMsgErr.message}\n    at ${ws}/src/calc.js:9:3`;

const plainPromiseSpoof = new Error(
  "expect(received).rejects.toThrow()\n\nReceived promise resolved instead of rejected\nResolved to value: -1"
);
const plainPromiseSpoofStack = `Error: ${plainPromiseSpoof.message}\n    at Object.expect (${realFile}:2:9)`;

const ownCtorSpoof = Object.assign(
  new Error("expect(received).rejects.toThrow()\n\nReceived promise resolved instead of rejected"),
  { constructor: { name: "JestAssertionError" } }
);

const genericJestErr = new JestAssertionError("generic boom");

// Simulate jest-circus `jestAdapter`: deepCyclicCopy(results, { keepPrototype: false })
const copiedSuite = deepCyclicCopy(
  {
    testFilePath: realFile,
    testExecError: null,
    leaks: false,
    openHandles: [],
    testResults: [
      { status: "failed", failureDetails: [matcherErr], failureMessages: [matcherStack] },
      { status: "failed", failureDetails: [rejectsErr], failureMessages: [rejectsStack] },
      { status: "failed", failureDetails: [resolvesErr], failureMessages: [resolvesStack] },
      { status: "failed", failureDetails: [nodeAssertErr], failureMessages: [nodeAssertStack] },
      { status: "failed", failureDetails: [spoofMsgErr], failureMessages: [spoofMsgStack] },
      { status: "failed", failureDetails: [plainPromiseSpoof], failureMessages: [plainPromiseSpoofStack] },
      { status: "failed", failureDetails: [ownCtorSpoof], failureMessages: [plainPromiseSpoofStack] },
      { status: "failed", failureDetails: [genericJestErr], failureMessages: [`Error: generic boom\n    at Object.expect (${realFile}:2:9)`] },
    ],
  },
  { keepPrototype: false }
);
// Also append a synthetic prototype-stripped object that never came from a genuine JestAssertionError
copiedSuite.testResults.push({
  status: "failed",
  failureDetails: [{ message: plainPromiseSpoof.message }],
  failureMessages: [plainPromiseSpoofStack],
});

const rep = new Reporter();
rep.onRunComplete(new Set(), {
  wasInterrupted: false,
  numRuntimeErrorTestSuites: 0,
  openHandles: [],
  testResults: [copiedSuite],
});
"#;
        let harness_path = dir.join("harness-dcc.cjs");
        std::fs::write(&harness_path, harness).expect("write harness");
        let test_key = generate_hmac_key();
        let test_key_hex = hex_encode(&test_key);
        let key_path = dir.join(JEST_KEY_NAME);
        std::fs::write(&key_path, &test_key_hex).expect("write dcc key file");
        let output = std::process::Command::new("node")
            .arg("--require")
            .arg(&preload_path)
            .arg(&harness_path)
            .arg(&dir)
            .env("ASSERTLEDGER_JEST_META_FILE", &out_path)
            .env("ASSERTLEDGER_JEST_KEY_FILE", &key_path)
            .current_dir(&dir)
            .output()
            .expect("run node harness");
        assert!(
            output.status.success(),
            "node dcc harness failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !key_path.exists(),
            "reporter must unlink one-time HMAC key file immediately on load"
        );
        let raw = std::fs::read(&out_path).expect("read jest-meta.json");
        let parsed = verify_signed_jest_meta_envelope(&raw, &test_key).expect("verify dcc HMAC");
        let _ = std::fs::remove_dir_all(&dir);

        let suite = parsed["suitesByFile"]
            .as_object()
            .expect("suitesByFile")
            .values()
            .next()
            .expect("suite");
        let failed = suite["failedTests"].as_array().expect("failedTests");
        assert_eq!(failed.len(), 9);

        // 0..3: deepCyclicCopy matcherResult, .rejects, .resolves, and node:assert -> authenticated with frames
        for (idx, exp_line, exp_col, exp_promise_only) in [
            (0, 5, 24, false),
            (1, 2, 9, true),
            (2, 3, 9, true),
            (3, 4, 10, false),
        ] {
            assert_eq!(
                failed[idx]["allStructuredAssertions"],
                json!(true),
                "idx={idx}"
            );
            assert_eq!(failed[idx]["allHaveUserFrames"], json!(true), "idx={idx}");
            assert_eq!(
                failed[idx]["frameLocations"][0]["line"],
                json!(exp_line),
                "idx={idx}"
            );
            assert_eq!(
                failed[idx]["frameLocations"][0]["column"],
                json!(exp_col),
                "idx={idx}"
            );
            assert_eq!(
                failed[idx]["frameLocations"][0]["promiseStateOnly"],
                json!(exp_promise_only),
                "idx={idx}"
            );
        }

        // 4: message-embedded spoofed frame stripped even when stack comes from failureMessages
        assert_eq!(failed[4]["frameLocations"][0]["line"], json!(9));
        assert!(
            failed[4]["frameLocations"][0]["file"]
                .as_str()
                .is_some_and(|s| s.ends_with("src/calc.js"))
        );

        // 5..8: prototype-stripped plain Error spoof, own-constructor spoof, non-promise
        // JestAssertionError, and direct plain-object spoof -> ALL rejected!
        for idx in [5, 6, 7, 8] {
            assert_eq!(
                failed[idx]["allStructuredAssertions"],
                json!(false),
                "idx={idx}"
            );
        }
    }

    #[test]
    fn jest_promise_state_callsite_rejects_dormant_sync_expect() {
        let src = concat!(
            "test('p', async () => {\n",
            "  await expect(op(-1)).rejects.toThrow('invalid');\n",
            "  await expect(op(21)).resolves.toBe(42);\n",
            "  expect(1).toBe(2);\n",
            "});\n",
        );
        let path = Path::new("tests/promise.test.js");
        for (line, col) in [(2, 9), (2, 32), (3, 9), (3, 33)] {
            assert!(
                source_site_is_js_promise_assertion_call_for_path(src, Some(path), line, col),
                "expected promise callsite ({line}, {col}) to authenticate"
            );
        }
        // Dormant sync `expect(1).toBe(2)` MUST be accepted for normal matcherResult,
        // but REJECTED for `promiseStateOnly` failures!
        assert!(source_site_is_js_assertion_call_for_path(
            src,
            Some(path),
            4,
            3
        ));
        assert!(!source_site_is_js_promise_assertion_call_for_path(
            src,
            Some(path),
            4,
            3
        ));
        assert!(!source_site_is_js_promise_assertion_call_for_path(
            src,
            Some(path),
            4,
            13
        ));

        // End-to-end classifier check: promiseStateOnly frame on sync expect -> PROCESS_CRASH!
        let ws = Path::new("/repo");
        let cand_file = "tests/promise.test.js";
        let cand_sources = HashMap::from([(cand_file.to_string(), src.to_string())]);
        let proc_res = dummy_proc(1);
        let report = json!({
            "success": false,
            "numRuntimeErrorTestSuites": 0,
            "testResults": [{
                "name": "/repo/tests/promise.test.js",
                "status": "failed",
                "assertionResults": [{
                    "status": "failed",
                    "failureMessages": ["Error: expect(received).rejects.toThrow()\n\nReceived promise resolved instead of rejected"]
                }]
            }]
        });
        let meta = JestReporterMeta {
            suites_by_file: HashMap::from([(
                cand_file.to_string(),
                ReporterSuiteMeta {
                    total_tests: 1,
                    failed_tests: vec![ReporterFailedTest {
                        all_structured_assertions: true,
                        all_have_user_frames: true,
                        frame_locations: vec![ReporterFrameLocation {
                            file: cand_file.to_string(),
                            line: 4,
                            column: 3,
                            promise_state_only: true,
                        }],
                        failure_messages_digest: String::new(),
                    }],
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        let res = classify_jest_report(&JestClassifyInput {
            report: &report,
            meta: &meta,
            cand_rel_paths: &[cand_file.to_string()],
            cand_sources: &cand_sources,
            has_candidate: true,
            disk_workspace: ws,
            report_workspace: ws,
            case_insensitive: false,
            proc_res: &proc_res,
        })
        .expect("classify");
        assert_eq!(res.outcome, "PROCESS_CRASH");
        assert!(!res.attributed);
        assert!(
            res.diagnostic
                .as_deref()
                .is_some_and(|d| d.contains("promise assertion")),
            "diag={:?}",
            res.diagnostic
        );
    }

    #[test]
    fn jest_freeze_preload_blocks_node_assert_mutation() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-jest-freeze-unit-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let preload_path = dir.join(JEST_FREEZE_ASSET);
        std::fs::write(&preload_path, JEST_FREEZE_PRELOAD_SOURCE).expect("write preload");

        let probe = r#"
"use strict";
const assert = require("node:assert");
const strictAssert = require("node:assert/strict");
let blocked = 0;
try { assert.equal = () => {}; } catch (e) { if (e instanceof TypeError) blocked++; }
try { strictAssert.strictEqual = () => {}; } catch (e) { if (e instanceof TypeError) blocked++; }
if (blocked !== 2) process.exit(1);
"#;
        let out = std::process::Command::new("node")
            .arg("--require")
            .arg(&preload_path)
            .arg("-e")
            .arg(probe)
            .output()
            .expect("run node with freeze preload");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            out.status.success(),
            "freeze preload failed to block mutation: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn jest_validate_inputs_rejects_flag_injection_traversal_and_cmd_shims() {
        let dir = Path::new("/repo");
        let env = IndexMap::new();
        let make_req = |exec: &'static str, cfg: Option<&'static str>| JestVerifyRequest {
            adapter_exec: exec,
            base_test_files: &[],
            config_path: cfg,
            cand_files: &[],
            has_candidate: false,
            repo_root: dir,
            workspace: dir,
            run_dir: dir,
            env_map: &env,
            timeout_ms: 5_000,
            max_output_bytes: 65_536,
            container_backend: None,
        };

        assert!(
            validate_jest_inputs(&make_req("jest.cmd", None), &["tests/a.test.js".into()]).is_err()
        );
        assert!(
            validate_jest_inputs(&make_req("jest.BAT", None), &["tests/a.test.js".into()]).is_err()
        );
        assert!(
            validate_jest_inputs(
                &make_req("jest", Some("--inject")),
                &["tests/a.test.js".into()]
            )
            .is_err()
        );
        assert!(
            validate_jest_inputs(
                &make_req("jest", Some("../outside.js")),
                &["tests/a.test.js".into()]
            )
            .is_err()
        );
        assert!(validate_jest_inputs(&make_req("jest", None), &["--runInBand".into()]).is_err());
        assert!(
            validate_jest_inputs(&make_req("jest", None), &["../escape.test.js".into()]).is_err()
        );
        let ok = validate_jest_inputs(
            &make_req("jest", Some("jest.config.cjs")),
            &["tests/base.test.js".into()],
        )
        .expect("valid jest inputs");
        assert_eq!(ok.0.as_deref(), Some("jest.config.cjs"));
        assert_eq!(ok.1, vec!["tests/base.test.js".to_string()]);
    }

    #[tokio::test]
    async fn jest_fake_runner_e2e_covers_pass_kill_forgery_syntax_timeout_afterall_and_base_fail() {
        let dir =
            std::env::temp_dir().join(format!("assertledger-jest-fake-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let repo = dir.join("repo");
        let ws = dir.join("ws");
        let run_dir = dir.join("run");
        std::fs::create_dir_all(repo.join("node_modules/jest/bin")).expect("mkdir jest");
        std::fs::create_dir_all(ws.join("tests")).expect("mkdir ws/tests");
        std::fs::create_dir_all(&run_dir).expect("mkdir run");

        // Shell-free mock `node_modules/jest/bin/jest.js` invoking the real controlled
        // CommonJS reporter (`--reporters=<path>`) and verifying preload froze `node:assert`.
        let fake_jest_js = r#""use strict";
const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert");

// Confirm freeze preload actually ran before jest.js!
let frozen = false;
try { assert.equal = () => {}; } catch (e) { frozen = e instanceof TypeError; }
if (!frozen) {
  process.stderr.write("assert preload did not freeze node:assert\n");
  process.exit(2);
}

const args = process.argv.slice(2);
const outArg = args.find((a) => a.startsWith("--outputFile="));
const outFile = outArg.slice("--outputFile=".length);
const repArgs = args.filter((a) => a.startsWith("--reporters=") && a !== "--reporters=default");
const customReporterPath = repArgs[0].slice("--reporters=".length);
const files = args.filter((a, i) => !a.startsWith("-") && args[i - 1] !== "--config");

const testResults = [];
const reporterSuites = [];
let anyFail = false;
let numRuntimeErr = 0;

for (const f of files) {
  const full = path.resolve(process.cwd(), f);
  const src = fs.readFileSync(full, "utf8");
  if (src.includes("SLEEP_TIMEOUT")) {
    setTimeout(() => {}, 10_000);
    return;
  }
  if (src.includes("SYNTAX_ERROR_MARKER")) {
    anyFail = true;
    numRuntimeErr++;
    testResults.push({
      name: full,
      status: "failed",
      message: "Test suite failed to run\n\nSyntaxError: Unexpected token",
      assertionResults: [],
    });
    reporterSuites.push({
      testFilePath: full,
      testExecError: new SyntaxError("Unexpected token"),
      leaks: false,
      openHandles: [],
      testResults: [],
    });
    continue;
  }
  if (src.includes("BASE_FAIL_MARKER")) {
    anyFail = true;
    const err = new Error("expect(received).toBe(expected)");
    err.matcherResult = { pass: false, message: () => "base failed", name: "toBe" };
    err.stack = `Error: expect(received).toBe(expected)\n    at Object.toBe (${full}:2:25)`;
    testResults.push({
      name: full,
      status: "failed",
      message: "FAIL base",
      assertionResults: [{ status: "failed", failureMessages: ["Error: expect(received).toBe(expected)"] }],
    });
    reporterSuites.push({
      testFilePath: full,
      testExecError: null,
      leaks: false,
      openHandles: [],
      testResults: [{ status: "failed", failureDetails: [err], failureMessages: ["Error: expect(received).toBe(expected)"] }],
    });
    continue;
  }
  if (src.includes("REAL_KILL_MARKER")) {
    anyFail = true;
    const err = new Error("expect(received).toBe(expected)");
    err.matcherResult = { pass: false, message: () => "expected 0", name: "toBe" };
    err.stack = `Error: expect(received).toBe(expected)\n    at Object.toBe (${full}:2:30)`;
    testResults.push({
      name: full,
      status: "failed",
      message: "FAIL reg",
      assertionResults: [{ status: "failed", failureMessages: ["Error: expect(received).toBe(expected)"] }],
    });
    reporterSuites.push({
      testFilePath: full,
      testExecError: null,
      leaks: false,
      openHandles: [],
      testResults: [{ status: "failed", failureDetails: [err], failureMessages: ["Error: expect(received).toBe(expected)"] }],
    });
    continue;
  }
  if (src.includes("FORGED_MATCHER_MARKER")) {
    anyFail = true;
    const err = Object.assign(new Error("expect(received).toBe(expected)"), {
      matcherResult: { pass: false, message: () => "forged", name: "toBe" },
    });
    err.stack = `Error: expect(received).toBe(expected)\n    at Object.<anonymous> (${full}:2:45)`;
    testResults.push({
      name: full,
      status: "failed",
      message: "FAIL forged",
      assertionResults: [{ status: "failed", failureMessages: ["Error: expect(received).toBe(expected)"] }],
    });
    reporterSuites.push({
      testFilePath: full,
      testExecError: null,
      leaks: false,
      openHandles: [],
      testResults: [{ status: "failed", failureDetails: [err], failureMessages: ["Error: expect(received).toBe(expected)"] }],
    });
    continue;
  }
  if (src.includes("GENERIC_ERROR_MARKER")) {
    anyFail = true;
    const err = new Error("boom");
    err.stack = `Error: boom\n    at Object.<anonymous> (${full}:2:24)`;
    testResults.push({
      name: full,
      status: "failed",
      message: "FAIL boom",
      assertionResults: [{ status: "failed", failureMessages: ["Error: boom"] }],
    });
    reporterSuites.push({
      testFilePath: full,
      testExecError: null,
      leaks: false,
      openHandles: [],
      testResults: [{ status: "failed", failureDetails: [err], failureMessages: ["Error: boom"] }],
    });
    continue;
  }
  if (src.includes("AFTERALL_CRASH_MARKER")) {
    anyFail = true;
    numRuntimeErr++;
    testResults.push({
      name: full,
      status: "failed",
      message: "FAIL afterAll",
      assertionResults: [{ status: "passed", failureMessages: [] }],
    });
    reporterSuites.push({
      testFilePath: full,
      testExecError: new Error("afterAll hook exploded"),
      leaks: false,
      openHandles: [],
      testResults: [{ status: "passed", failureDetails: [] }],
    });
    continue;
  }
  testResults.push({
    name: full,
    status: "passed",
    message: "",
    assertionResults: [{ status: "passed", failureMessages: [] }],
  });
  reporterSuites.push({
    testFilePath: full,
    testExecError: null,
    leaks: false,
    openHandles: [],
    testResults: [{ status: "passed", failureDetails: [] }],
  });
}

const Reporter = require(customReporterPath);
if (process.env.ASSERTLEDGER_JEST_META_FILE !== undefined || process.env.ASSERTLEDGER_JEST_KEY_FILE !== undefined || process.env.ASSERTLEDGER_JEST_HMAC_KEY !== undefined) {
  process.stderr.write("ASSERTLEDGER_JEST_* env leaked to process.env after reporter load\n");
  process.exit(2);
}
const rep = new Reporter();
rep.onRunComplete(new Set(), {
  success: !anyFail,
  wasInterrupted: false,
  numRuntimeErrorTestSuites: numRuntimeErr,
  openHandles: [],
  testResults: reporterSuites,
});
fs.writeFileSync(outFile, JSON.stringify({
  success: !anyFail,
  numRuntimeErrorTestSuites: numRuntimeErr,
  testResults,
}));
process.exit(anyFail ? 1 : 0);
"#;
        std::fs::write(repo.join("node_modules/jest/bin/jest.js"), fake_jest_js)
            .expect("write fake jest.js");
        std::fs::write(ws.join("jest.config.cjs"), "module.exports = {};\n")
            .expect("write jest.config.cjs");

        let mut env_map = IndexMap::new();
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
                env_map.insert(key.to_string(), val);
            }
        }
        let base_files = vec!["tests/base.test.js".to_string()];

        // Helper closure to run a single observation scenario
        let run_case = |base_src: &str, cand_src: Option<&str>, timeout_ms: u64| {
            let repo = repo.clone();
            let ws = ws.clone();
            let run_dir = run_dir.clone();
            let env_map = env_map.clone();
            let base_files = base_files.clone();
            let base_src = base_src.to_string();
            let cand_src = cand_src.map(String::from);
            async move {
                std::fs::write(ws.join("tests/base.test.js"), &base_src).expect("write base");
                let mut cand_files = Vec::new();
                if let Some(cs) = cand_src {
                    std::fs::write(ws.join("tests/reg.test.js"), &cs).expect("write reg");
                    cand_files.push(json!({ "path": "tests/reg.test.js", "content": cs }));
                }
                let req = JestVerifyRequest {
                    adapter_exec: "jest",
                    base_test_files: &base_files,
                    config_path: Some("jest.config.cjs"),
                    cand_files: &cand_files,
                    has_candidate: !cand_files.is_empty(),
                    repo_root: &repo,
                    workspace: &ws,
                    run_dir: &run_dir,
                    env_map: &env_map,
                    timeout_ms,
                    max_output_bytes: 65_536,
                    container_backend: None,
                };
                execute_jest_observation(&req).await.expect("run jest")
            }
        };

        let ok_base = "test('base', () => expect(1).toBe(1));\n";

        // 1. Control pass
        let ctrl = run_case(ok_base, None, 10_000).await;
        assert_eq!(ctrl.outcome, "PASS", "ctrl={ctrl:?}");
        assert!(!ctrl.attributed);

        // 2. Genuine candidate kill
        let real_kill = run_case(
            ok_base,
            Some("// REAL_KILL_MARKER\ntest('reg', () => expect(-7).toBe(0));\n"),
            10_000,
        )
        .await;
        assert_eq!(real_kill.outcome, "ASSERTION_FAILURE", "real={real_kill:?}");
        assert!(real_kill.attributed);

        // 3. Forged matcherResult -> PROCESS_CRASH
        let forged = run_case(
            ok_base,
            Some("// FORGED_MATCHER_MARKER\ntest('f', () => { throw Object.assign(new Error('x'), { matcherResult: { pass: false, message: () => 'x' } }); });\n"),
            10_000,
        )
        .await;
        assert_eq!(forged.outcome, "PROCESS_CRASH", "forged={forged:?}");
        assert!(!forged.attributed);

        // 4. Generic Error -> PROCESS_CRASH
        let generic = run_case(
            ok_base,
            Some("// GENERIC_ERROR_MARKER\ntest('g', () => { throw new Error('boom'); });\n"),
            10_000,
        )
        .await;
        assert_eq!(generic.outcome, "PROCESS_CRASH", "generic={generic:?}");
        assert!(!generic.attributed);

        // 5. `jest.spyOn(expect, ...)` tampering -> PROCESS_CRASH
        let spy_tamper = run_case(
            ok_base,
            Some("// REAL_KILL_MARKER\ntest('reg', () => expect(-7).toBe(0));\njest.spyOn(expect, 'any');\n"),
            10_000,
        )
        .await;
        assert_eq!(spy_tamper.outcome, "PROCESS_CRASH", "spy={spy_tamper:?}");
        assert!(!spy_tamper.attributed);

        // 6. Syntax error -> COMPILE_FAILURE
        let syntax = run_case(
            ok_base,
            Some("// SYNTAX_ERROR_MARKER\nconst x = ;\n"),
            10_000,
        )
        .await;
        assert_eq!(syntax.outcome, "COMPILE_FAILURE", "syntax={syntax:?}");
        assert!(!syntax.attributed);

        // 7. Timeout -> TIMEOUT
        let timeout = run_case(
            ok_base,
            Some("// SLEEP_TIMEOUT\ntest('slow', () => {});\n"),
            400,
        )
        .await;
        assert_eq!(timeout.outcome, "TIMEOUT", "timeout={timeout:?}");
        assert!(!timeout.attributed);

        // 8. afterAll crash -> PROCESS_CRASH
        let afterall = run_case(
            ok_base,
            Some("// AFTERALL_CRASH_MARKER\ntest('ok', () => expect(1).toBe(1));\n"),
            10_000,
        )
        .await;
        assert_eq!(afterall.outcome, "PROCESS_CRASH", "afterall={afterall:?}");
        assert!(!afterall.attributed);

        // 9. baseTestFiles failure -> PROCESS_CRASH (unattributed)
        let base_fail = run_case(
            "// BASE_FAIL_MARKER\ntest('base', () => expect(1).toBe(2));\n",
            Some("test('reg', () => expect(1).toBe(1));\n"),
            10_000,
        )
        .await;
        assert_eq!(
            base_fail.outcome, "PROCESS_CRASH",
            "base_fail={base_fail:?}"
        );
        assert!(!base_fail.attributed);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jest_entry_resolution_node_options_and_edge_classifications() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-jest-resolve-unit-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cli_nm = dir.join("cli_nm");
        let global_nm = dir.join("global_nm");
        std::fs::create_dir_all(cli_nm.join("jest-cli/bin")).expect("mkdir jest-cli");
        std::fs::create_dir_all(global_nm.join("jest/bin")).expect("mkdir global jest");
        let jest_cli_bin = cli_nm.join("jest-cli/bin/jest.js");
        let global_jest_bin = global_nm.join("jest/bin/jest.js");
        std::fs::write(&jest_cli_bin, "// jest-cli").expect("write jest-cli");
        std::fs::write(&global_jest_bin, "// jest").expect("write global jest");

        let empty_env = IndexMap::new();
        assert_eq!(
            resolve_jest_entry_script("jest", Some(&cli_nm), &empty_env),
            Some(jest_cli_bin)
        );
        let mut node_path_env = IndexMap::new();
        node_path_env.insert(
            "NODE_PATH".to_string(),
            global_nm.to_string_lossy().into_owned(),
        );
        assert_eq!(
            resolve_jest_entry_script("jest", None, &node_path_env),
            Some(global_jest_bin)
        );
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            format_node_options_require(
                None,
                "/assertledger/reporter/assertledger-jest-freeze.cjs",
                true,
            ),
            "--no-enable-source-maps --disable-sigusr1 --require=/assertledger/reporter/assertledger-jest-freeze.cjs"
        );
        assert_eq!(
            format_node_options_require(
                Some("--experimental-vm-modules"),
                "/tmp/dir with spaces/freeze.cjs",
                false,
            ),
            "--experimental-vm-modules --no-enable-source-maps --require=\"/tmp/dir with spaces/freeze.cjs\""
        );

        let ws = Path::new("/repo/ws");
        let cands = vec!["tests/reg.test.js".to_string()];
        let mut cand_sources = HashMap::new();
        cand_sources.insert(
            "tests/reg.test.js".to_string(),
            "test.skip('s', () => expect(1).toBe(2));\n".to_string(),
        );

        // All candidate tests skipped -> NO_TEST_DISCOVERED
        let skipped_report = json!({
            "success": true,
            "testResults": [{
                "name": "/repo/ws/tests/reg.test.js",
                "status": "passed",
                "message": "",
                "assertionResults": [{ "status": "pending", "failureMessages": [] }]
            }]
        });
        let clean_meta = parse_jest_reporter_meta_with_case(
            &json!({ "reporterRan": true, "suitesByFile": {} }),
            ws,
            cfg!(windows),
        )
        .unwrap();
        let skipped_res = classify_jest_report(&JestClassifyInput {
            report: &skipped_report,
            meta: &clean_meta,
            cand_rel_paths: &cands,
            cand_sources: &cand_sources,
            has_candidate: true,
            disk_workspace: ws,
            report_workspace: ws,
            case_insensitive: cfg!(windows),
            proc_res: &dummy_proc(0),
        })
        .unwrap();
        assert_eq!(skipped_res.outcome, "NO_TEST_DISCOVERED");
        assert!(!skipped_res.attributed);

        // Missing module (`testExecError`, empty assertionResults, non-syntax) -> COLLECTION_FAILURE
        let coll_report = json!({
            "success": false,
            "numRuntimeErrorTestSuites": 1,
            "testResults": [{
                "name": "/repo/ws/tests/reg.test.js",
                "status": "failed",
                "message": "Test suite failed to run\n\nCannot find module './missing'",
                "assertionResults": []
            }]
        });
        let coll_meta = parse_jest_reporter_meta_with_case(
            &json!({
                "reporterRan": true,
                "numRuntimeErrorTestSuites": 1,
                "suitesByFile": {
                    "/repo/ws/tests/reg.test.js": {
                        "hasTestExecError": true,
                        "testExecErrorMessage": "Cannot find module './missing'",
                        "leaks": false,
                        "openHandleCount": 0,
                        "failedTests": []
                    }
                }
            }),
            ws,
            cfg!(windows),
        )
        .unwrap();
        let coll_res = classify_jest_report(&JestClassifyInput {
            report: &coll_report,
            meta: &coll_meta,
            cand_rel_paths: &cands,
            cand_sources: &cand_sources,
            has_candidate: true,
            disk_workspace: ws,
            report_workspace: ws,
            case_insensitive: cfg!(windows),
            proc_res: &dummy_proc(1),
        })
        .unwrap();
        assert_eq!(coll_res.outcome, "COLLECTION_FAILURE");
        assert!(!coll_res.attributed);

        // Report success=true contradicting exit_code=1 -> INFRA_ERROR
        let mismatch_res = classify_jest_report(&JestClassifyInput {
            report: &skipped_report,
            meta: &clean_meta,
            cand_rel_paths: &cands,
            cand_sources: &cand_sources,
            has_candidate: true,
            disk_workspace: ws,
            report_workspace: ws,
            case_insensitive: cfg!(windows),
            proc_res: &dummy_proc(1),
        })
        .unwrap();
        assert_eq!(mismatch_res.outcome, "INFRA_ERROR");
        assert!(!mismatch_res.attributed);
    }

    #[tokio::test]
    async fn live_jest_v7_campaign_verifies_via_local_jest_js_and_replays() {
        use crate::verify::{VerifyCampaignOptions, verify_campaign_with_diagnostics};
        use assertledger_core::evidence::replay_evidence_manifest;

        let dir =
            std::env::temp_dir().join(format!("assertledger-jest-v7-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("create src");
        std::fs::create_dir_all(dir.join("tests")).expect("create tests");
        std::fs::create_dir_all(dir.join("node_modules/jest/bin")).expect("create mock jest");

        std::fs::write(
            dir.join("node_modules/jest/bin/jest.js"),
            r#""use strict";
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const outArg = args.find((a) => a.startsWith("--outputFile="));
const outFile = outArg.slice("--outputFile=".length);
const repArgs = args.filter((a) => a.startsWith("--reporters=") && a !== "--reporters=default");
const customReporterPath = repArgs[0].slice("--reporters=".length);
const files = args.filter((a, i) => !a.startsWith("-") && args[i - 1] !== "--config");
const libSrc = fs.readFileSync(path.resolve(process.cwd(), "src/calc.js"), "utf8");
const isBuggy = libSrc.includes("BUG_MARKER");
const testResults = [];
const reporterSuites = [];
let anyFail = false;
let numRuntimeErr = 0;

for (const f of files) {
  const full = path.resolve(process.cwd(), f);
  const src = fs.readFileSync(full, "utf8");
  if (f.includes("regression") && isBuggy) {
    anyFail = true;
    if (src.includes("FORGED_MATCHER")) {
      const err = Object.assign(new Error("expect(received).toBe(expected)"), {
        matcherResult: { pass: false, message: () => "forged", name: "toBe" },
      });
      err.stack = `Error: expect(received).toBe(expected)\n    at Object.<anonymous> (${full}:2:45)`;
      testResults.push({
        name: full,
        status: "failed",
        message: "FAIL forged",
        assertionResults: [{ status: "failed", failureMessages: ["Error: expect(received).toBe(expected)"] }],
      });
      reporterSuites.push({
        testFilePath: full,
        testExecError: null,
        leaks: false,
        openHandles: [],
        testResults: [{ status: "failed", failureDetails: [err], failureMessages: ["Error: expect(received).toBe(expected)"] }],
      });
    } else if (src.includes("AFTERALL_CRASH")) {
      numRuntimeErr++;
      const err = new Error("expect(received).toBe(expected)");
      err.matcherResult = { pass: false, message: () => "expected 0", name: "toBe" };
      err.stack = `Error: expect(received).toBe(expected)\n    at Object.toBe (${full}:2:30)`;
      testResults.push({
        name: full,
        status: "failed",
        message: "FAIL afterAll",
        assertionResults: [{ status: "failed", failureMessages: ["Error: expect(received).toBe(expected)"] }],
      });
      reporterSuites.push({
        testFilePath: full,
        testExecError: new Error("afterAll failed"),
        leaks: false,
        openHandles: [],
        testResults: [{ status: "failed", failureDetails: [err], failureMessages: ["Error: expect(received).toBe(expected)"] }],
      });
    } else {
      const err = new Error("expect(received).toBe(expected)");
      err.matcherResult = { pass: false, message: () => "expected 0", name: "toBe" };
      err.stack = `Error: expect(received).toBe(expected)\n    at Object.toBe (${full}:2:30)`;
      testResults.push({
        name: full,
        status: "failed",
        message: "FAIL reg",
        assertionResults: [{ status: "failed", failureMessages: ["Error: expect(received).toBe(expected)"] }],
      });
      reporterSuites.push({
        testFilePath: full,
        testExecError: null,
        leaks: false,
        openHandles: [],
        testResults: [{ status: "failed", failureDetails: [err], failureMessages: ["Error: expect(received).toBe(expected)"] }],
      });
    }
  } else {
    testResults.push({
      name: full,
      status: "passed",
      message: "",
      assertionResults: [{ status: "passed", failureMessages: [] }],
    });
    reporterSuites.push({
      testFilePath: full,
      testExecError: null,
      leaks: false,
      openHandles: [],
      testResults: [{ status: "passed", failureDetails: [] }],
    });
  }
}

const Reporter = require(customReporterPath);
if (process.env.ASSERTLEDGER_JEST_META_FILE !== undefined || process.env.ASSERTLEDGER_JEST_KEY_FILE !== undefined || process.env.ASSERTLEDGER_JEST_HMAC_KEY !== undefined) {
  process.stderr.write("ASSERTLEDGER_JEST_* env leaked to process.env after reporter load\n");
  process.exit(2);
}
const rep = new Reporter();
rep.onRunComplete(new Set(), {
  success: !anyFail,
  wasInterrupted: false,
  numRuntimeErrorTestSuites: numRuntimeErr,
  openHandles: [],
  testResults: reporterSuites,
});
fs.writeFileSync(outFile, JSON.stringify({
  success: !anyFail,
  numRuntimeErrorTestSuites: numRuntimeErr,
  testResults,
}));
process.exit(anyFail ? 1 : 0);
"#,
        )
        .expect("write mock jest.js");
        std::fs::write(
            dir.join("src/calc.js"),
            "module.exports.clamp = (v) => Math.max(0, v);\n",
        )
        .expect("write calc.js");
        std::fs::write(
            dir.join("tests/base.test.js"),
            "test('base', () => expect(5).toBe(5));\n",
        )
        .expect("write base.test.js");

        let request = json!({
            "schemaVersion": "7.0.0",
            "repository": {
                "root": dir.to_string_lossy(),
                "exclude": ["node_modules"],
                "includeDependencies": false,
                "git": "excluded",
                "snapshot": "repository",
                "include": []
            },
            "adapter": {
                "kind": "jest",
                "executable": "jest",
                "baseTestFiles": ["tests/base.test.js"]
            },
            "isolation": {
                "kind": "trusted-local",
                "acknowledgedUnsafeExecution": true,
                "environmentAllowlist": ["PATH", "Path", "PATHEXT", "SystemRoot", "WINDIR", "TEMP", "TMP"]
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
                { "id": "bug", "kind": "TARGET", "required": true, "weight": 100, "provenance": "bug", "files": [{ "path": "src/calc.js", "content": "// BUG_MARKER\nmodule.exports.clamp = (v) => v;\n" }] },
                { "id": "neu", "kind": "NEUTRAL", "required": true, "weight": 0, "provenance": "neutral", "files": [{ "path": "src/calc.js", "content": "module.exports.clamp = (v) => v < 0 ? 0 : v;\n" }] }
            ],
            "candidates": [
                { "id": "strong-jest", "files": [{ "path": "tests/regression.test.js", "content": "const { test, expect } = require('@jest/globals');\ntest('reg', () => expect(-7).toBe(0));\n" }] },
                { "id": "forged-matcher", "files": [{ "path": "tests/forged-regression.test.js", "content": "// FORGED_MATCHER\ntest('f', () => { throw Object.assign(new Error('x'), { matcherResult: { pass: false, message: () => 'x' } }); });\n" }] },
                { "id": "afterall-crash", "files": [{ "path": "tests/afterall-regression.test.js", "content": "// AFTERALL_CRASH\ntest('reg', () => expect(-7).toBe(0));\n" }] }
            ],
            "candidateRoots": ["tests"]
        });

        assertledger_contracts::parsers::verification::parse_verification_request_v7(&request)
            .expect("v7 jest request must validate");

        let (manifest, diags) =
            verify_campaign_with_diagnostics(request, &VerifyCampaignOptions::default())
                .await
                .expect("jest v7 campaign should run");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            diags.iter().all(|d| !d.contains("INFRA_ERROR")),
            "expected no infra diagnostics, got: {diags:?}"
        );
        assert_eq!(manifest["schemaVersion"], "7.0.0");
        assert_eq!(manifest["adapter"]["kind"], "jest");
        assert_eq!(
            manifest["decision"]["status"], "VERIFIED",
            "manifest={manifest}"
        );
        assert_eq!(
            manifest["decision"]["selectedCandidateIds"],
            json!(["strong-jest"])
        );
        let obs = manifest["observations"].as_array().expect("observations");
        let forged_obs = obs
            .iter()
            .find(|o| o["candidateId"] == "forged-matcher" && o["worldId"] == "bug")
            .expect("forged obs");
        assert_eq!(forged_obs["outcome"], "PROCESS_CRASH");
        assert_eq!(forged_obs["attributed"], false);

        let afterall_obs = obs
            .iter()
            .find(|o| o["candidateId"] == "afterall-crash" && o["worldId"] == "bug")
            .expect("afterall obs");
        assert_eq!(afterall_obs["outcome"], "PROCESS_CRASH");
        assert_eq!(afterall_obs["attributed"], false);

        assertledger_contracts::parsers::manifest::parse_evidence_manifest_v7(&manifest)
            .expect("v7 jest manifest must satisfy schema");
        let replayed = replay_evidence_manifest(&manifest);
        assert!(
            replayed.valid,
            "v7 jest manifest must replay cleanly: {replayed:?}"
        );
    }

    #[tokio::test]
    async fn git_regression_jest_v7_qualifies_and_replays_offline() {
        use assertledger_core::evidence::replay_evidence_manifest;

        let dir = std::env::temp_dir().join(format!(
            "assertledger-jest-git-regression-v7-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let run_git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .status()
                .expect("run git");
            assert!(status.success(), "git {args:?} failed");
        };

        std::fs::create_dir_all(dir.join("src")).expect("mkdir src");
        std::fs::create_dir_all(dir.join("tests")).expect("mkdir tests");
        std::fs::create_dir_all(dir.join("node_modules/jest/bin")).expect("mkdir jest bin");

        run_git(&["init", "-q"]);
        run_git(&["config", "user.name", "Test"]);
        run_git(&["config", "user.email", "test@assertledger.local"]);
        run_git(&["config", "commit.gpgsign", "false"]);

        // Untracked local jest binary mounted via `vitest_dependency_root` into snapshots.
        std::fs::write(
            dir.join("node_modules/jest/bin/jest.js"),
            r#""use strict";
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const outArg = args.find((a) => a.startsWith("--outputFile="));
const outFile = outArg.slice("--outputFile=".length);
const repArgs = args.filter((a) => a.startsWith("--reporters=") && a !== "--reporters=default");
const customReporterPath = repArgs[0].slice("--reporters=".length);
const files = args.filter((a, i) => !a.startsWith("-") && args[i - 1] !== "--config");
const libSrc = fs.readFileSync(path.resolve(process.cwd(), "src/calc.js"), "utf8");
const isBuggy = libSrc.includes("return a + b");
const testResults = [];
const reporterSuites = [];
let anyFail = false;

for (const f of files) {
  const full = path.resolve(process.cwd(), f);
  if (f.includes("regression") && isBuggy) {
    anyFail = true;
    const err = new Error("expect(received).toBe(expected)");
    err.matcherResult = { pass: false, message: () => "expected 42", name: "toBe" };
    err.stack = `Error: expect(received).toBe(expected)\n    at Object.toBe (${full}:2:42)`;
    testResults.push({
      name: full,
      status: "failed",
      message: "FAIL reg",
      assertionResults: [{ status: "failed", failureMessages: ["Error: expect(received).toBe(expected)"] }],
    });
    reporterSuites.push({
      testFilePath: full,
      testExecError: null,
      leaks: false,
      openHandles: [],
      testResults: [{ status: "failed", failureDetails: [err], failureMessages: ["Error: expect(received).toBe(expected)"] }],
    });
  } else {
    testResults.push({
      name: full,
      status: "passed",
      message: "",
      assertionResults: [{ status: "passed", failureMessages: [] }],
    });
    reporterSuites.push({
      testFilePath: full,
      testExecError: null,
      leaks: false,
      openHandles: [],
      testResults: [{ status: "passed", failureDetails: [] }],
    });
  }
}

const Reporter = require(customReporterPath);
if (process.env.ASSERTLEDGER_JEST_META_FILE !== undefined || process.env.ASSERTLEDGER_JEST_KEY_FILE !== undefined || process.env.ASSERTLEDGER_JEST_HMAC_KEY !== undefined) {
  process.stderr.write("ASSERTLEDGER_JEST_* env leaked to process.env after reporter load\n");
  process.exit(2);
}
const rep = new Reporter();
rep.onRunComplete(new Set(), {
  success: !anyFail,
  wasInterrupted: false,
  numRuntimeErrorTestSuites: 0,
  openHandles: [],
  testResults: reporterSuites,
});
fs.writeFileSync(outFile, JSON.stringify({
  success: !anyFail,
  numRuntimeErrorTestSuites: 0,
  testResults,
}));
process.exit(anyFail ? 1 : 0);
"#,
        )
        .expect("write local jest.js");

        std::fs::write(dir.join(".gitignore"), "node_modules/\n.assertledger/\n")
            .expect("write .gitignore");
        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"jest-git-demo","devDependencies":{"jest":"^29.7.0"}}"#,
        )
        .expect("write package.json");
        std::fs::write(
            dir.join("src/calc.js"),
            "module.exports.multiply = (a, b) => { return a + b; };\n",
        )
        .expect("write buggy calc.js");
        std::fs::write(
            dir.join("tests/base.test.js"),
            "test('base', () => expect(2 + 2).toBe(4));\n",
        )
        .expect("write base.test.js");
        run_git(&["add", "-A"]);
        run_git(&["commit", "-q", "-m", "bug"]);
        let before = String::from_utf8(
            std::process::Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(&dir)
                .output()
                .expect("rev-parse before")
                .stdout,
        )
        .expect("utf8 before")
        .trim()
        .to_string();

        std::fs::write(
            dir.join("src/calc.js"),
            "module.exports.multiply = (a, b) => { return a * b; };\n",
        )
        .expect("write fixed calc.js");
        std::fs::write(
            dir.join("tests/regression.test.js"),
            "const { multiply } = require('../src/calc.js');\ntest('mul', () => expect(multiply(6, 7)).toBe(42));\n",
        )
        .expect("write regression.test.js");
        run_git(&["add", "-A"]);
        run_git(&["commit", "-q", "-m", "fix"]);
        let after = String::from_utf8(
            std::process::Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(&dir)
                .output()
                .expect("rev-parse after")
                .stdout,
        )
        .expect("utf8 after")
        .trim()
        .to_string();

        let opts = assertledger_engine::git_regression::GitRegressionOptions {
            repository: dir.to_string_lossy().into_owned(),
            before,
            after: Some(after.clone()),
            neutral: after,
            neutral_reason: "fixed head".to_string(),
            test: "tests/regression.test.js".to_string(),
            base_tests: vec!["tests/base.test.js".to_string()],
            out: ".assertledger/out".to_string(),
            allow_unsafe_execution: true,
            container: None,
        };

        let manifest = crate::git_regression::qualify_git_regression(&opts)
            .await
            .expect("git regression jest v7 should qualify");

        let req_raw = std::fs::read_to_string(dir.join(".assertledger/out/executed-request.json"))
            .expect("read executed-request.json");
        let req_val: Value = serde_json::from_str(&req_raw).expect("parse executed-request.json");
        let _ = std::fs::remove_dir_all(&dir);

        assertledger_contracts::parsers::verification::parse_verification_request_v7(&req_val)
            .expect("executed-request.json must satisfy strict v7 schema");
        assert_eq!(manifest["schemaVersion"], "7.0.0");
        assert_eq!(manifest["adapter"]["kind"], "jest");
        assert_eq!(
            manifest["decision"]["status"], "VERIFIED",
            "manifest={manifest}"
        );
        assert!(
            manifest["limitations"]
                .as_array()
                .expect("limitations")
                .iter()
                .any(|v| v
                    .as_str()
                    .is_some_and(|s| s.contains("native Jest adapter"))),
            "expected Jest limitation entry, got: {:?}",
            manifest["limitations"]
        );
        assertledger_contracts::parsers::manifest::parse_evidence_manifest_v7(&manifest)
            .expect("v7 jest git manifest must satisfy schema");
        let replayed = replay_evidence_manifest(&manifest);
        assert!(
            replayed.valid,
            "v7 jest git manifest must replay cleanly: {replayed:?}"
        );
    }

    #[test]
    fn build_jest_cli_args_keeps_reporters_before_non_array_flags() {
        let files = vec![
            "tests/base.test.js".to_string(),
            "tests/regression.test.js".to_string(),
        ];
        let args = build_jest_cli_args(
            "/assertledger/out/jest-report.json",
            "/assertledger/reporter/assertledger-jest-reporter.cjs",
            None,
            &files,
        );
        let last_reporter_idx = args
            .iter()
            .rposition(|a| a.starts_with("--reporters="))
            .expect("reporters arg present");
        let max_workers_idx = args
            .iter()
            .position(|a| a == "--maxWorkers=1")
            .expect("--maxWorkers=1 present");
        let worker_threads_idx = args
            .iter()
            .position(|a| a == "--workerThreads=false")
            .expect("--workerThreads=false present");
        assert!(
            !args.iter().any(|a| a == "--runInBand"),
            "candidate tests must run in isolated child worker process, not --runInBand: {args:?}"
        );
        let first_test_idx = args
            .iter()
            .position(|a| a == "tests/base.test.js")
            .expect("first test present");
        assert!(
            last_reporter_idx < max_workers_idx
                && max_workers_idx < worker_threads_idx
                && worker_threads_idx < first_test_idx,
            "yargs array option `--reporters` must terminate before positional test paths: {args:?}"
        );
        assert_eq!(
            args.get(first_test_idx - 1).map(String::as_str),
            Some("--outputFile=/assertledger/out/jest-report.json")
        );

        let args_cfg = build_jest_cli_args(
            "/assertledger/out/jest-report.json",
            "/assertledger/reporter/assertledger-jest-reporter.cjs",
            Some("jest.config.cjs"),
            &files,
        );
        let cfg_test_idx = args_cfg
            .iter()
            .position(|a| a == "tests/base.test.js")
            .expect("first test present with config");
        assert_eq!(
            args_cfg.get(cfg_test_idx - 1).map(String::as_str),
            Some("--config=jest.config.cjs")
        );
    }

    #[test]
    fn read_regular_local_file_rejects_directories_and_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-jest-local-symlink-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let regular = dir.join("report.json");
        std::fs::write(&regular, br#"{"ok":true}"#).expect("write regular");

        assert_eq!(
            read_regular_local_file(&regular).expect("regular file readable"),
            br#"{"ok":true}"#
        );
        let dir_err = read_regular_local_file(&dir).expect_err("directory must be refused");
        assert!(dir_err.contains("non-regular or symlink"), "err={dir_err}");

        let link = dir.join("link.json");
        #[cfg(unix)]
        let link_created = std::os::unix::fs::symlink(&regular, &link).is_ok();
        #[cfg(windows)]
        let link_created = std::os::windows::fs::symlink_file(&regular, &link).is_ok();
        #[cfg(not(any(unix, windows)))]
        let link_created = false;
        if link_created {
            let link_err = read_regular_local_file(&link).expect_err("symlink must be refused");
            assert!(
                link_err.contains("non-regular or symlink"),
                "err={link_err}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jest_hmac_and_report_crosscheck_reject_forged_evidence() {
        let ws = Path::new("/assertledger/repository");
        let hmac_key = generate_hmac_key();
        let other_key = generate_hmac_key();
        let fail_msg = "Error: expect(received).toBe(expected)";
        let fail_digest = sha256_hex(fail_msg.as_bytes());
        let payload = serde_json::to_string(&json!({
            "reporterRan": true,
            "reportSuccess": false,
            "wasInterrupted": false,
            "numRuntimeErrorTestSuites": 0,
            "openHandleCount": 0,
            "suitesByFile": {
                "/assertledger/repository/tests/regression.test.js": {
                    "hasTestExecError": false,
                    "testExecErrorMessage": "",
                    "leaks": false,
                    "openHandleCount": 0,
                    "passedTests": 0,
                    "totalTests": 1,
                    "failedTests": [{
                        "allStructuredAssertions": true,
                        "allHaveUserFrames": true,
                        "frameLocations": [{ "file": "/assertledger/repository/tests/regression.test.js", "line": 2, "column": 25 }],
                        "failureMessagesDigest": fail_digest
                    }]
                }
            }
        }))
        .expect("serialize payload");
        let valid_mac = hmac_sha256_hex(&hmac_key, payload.as_bytes());
        let signed_bytes = serde_json::to_vec(&json!({ "payload": payload, "mac": valid_mac }))
            .expect("serialize envelope");

        // 1. Valid HMAC verifies cleanly; unsigned / wrong-key / tampered envelopes fail closed.
        let verified_val =
            verify_signed_jest_meta_envelope(&signed_bytes, &hmac_key).expect("valid HMAC");
        assert!(verify_signed_jest_meta_envelope(&signed_bytes, &other_key).is_err());
        assert!(verify_signed_jest_meta_envelope(payload.as_bytes(), &hmac_key).is_err());
        let forged_bytes =
            serde_json::to_vec(&json!({ "payload": payload, "mac": "0".repeat(64) }))
                .expect("serialize forged");
        assert!(verify_signed_jest_meta_envelope(&forged_bytes, &hmac_key).is_err());

        // 2. Matching report passes cross-check; forged failureMessages or flipped success fails closed!
        let meta = parse_jest_reporter_meta_with_case(&verified_val, ws, false)
            .expect("parse verified meta");
        let genuine_report = json!({
            "success": false,
            "numRuntimeErrorTestSuites": 0,
            "testResults": [{
                "name": "/assertledger/repository/tests/regression.test.js",
                "status": "failed",
                "assertionResults": [{ "status": "failed", "failureMessages": [fail_msg] }]
            }]
        });
        assert!(verify_report_matches_sealed_meta(&genuine_report, &meta, ws, false).is_ok());

        let tampered_msg_report = json!({
            "success": false,
            "numRuntimeErrorTestSuites": 0,
            "testResults": [{
                "name": "/assertledger/repository/tests/regression.test.js",
                "status": "failed",
                "assertionResults": [{ "status": "failed", "failureMessages": ["Error: expect(forged).toBe(1)"] }]
            }]
        });
        assert!(verify_report_matches_sealed_meta(&tampered_msg_report, &meta, ws, false).is_err());

        let tampered_status_report = json!({
            "success": true,
            "numRuntimeErrorTestSuites": 0,
            "testResults": [{
                "name": "/assertledger/repository/tests/regression.test.js",
                "status": "passed",
                "assertionResults": [{ "status": "passed", "failureMessages": [] }]
            }]
        });
        assert!(
            verify_report_matches_sealed_meta(&tampered_status_report, &meta, ws, false).is_err()
        );

        // 3. Passing suite where Jest 29's `onRunComplete` still had `reportSuccess: false`
        //    must verify against the final `report.success: true`, and reject a flipped `false`.
        let pass_payload = serde_json::to_string(&json!({
            "reporterRan": true,
            "reportSuccess": false,
            "wasInterrupted": false,
            "numRuntimeErrorTestSuites": 0,
            "openHandleCount": 0,
            "suitesByFile": {
                "/assertledger/repository/tests/base.test.js": {
                    "hasTestExecError": false,
                    "testExecErrorMessage": "",
                    "leaks": false,
                    "openHandleCount": 0,
                    "passedTests": 1,
                    "totalTests": 1,
                    "failedTests": []
                }
            }
        }))
        .expect("serialize pass payload");
        let pass_mac = hmac_sha256_hex(&hmac_key, pass_payload.as_bytes());
        let pass_signed = serde_json::to_vec(&json!({ "payload": pass_payload, "mac": pass_mac }))
            .expect("serialize pass envelope");
        let pass_val =
            verify_signed_jest_meta_envelope(&pass_signed, &hmac_key).expect("verify pass HMAC");
        let pass_meta =
            parse_jest_reporter_meta_with_case(&pass_val, ws, false).expect("parse pass meta");
        let pass_report = json!({
            "success": true,
            "numRuntimeErrorTestSuites": 0,
            "testResults": [{
                "name": "/assertledger/repository/tests/base.test.js",
                "status": "passed",
                "assertionResults": [{ "status": "passed", "failureMessages": [] }]
            }]
        });
        assert!(verify_report_matches_sealed_meta(&pass_report, &pass_meta, ws, false).is_ok());

        let flipped_pass_report = json!({
            "success": false,
            "numRuntimeErrorTestSuites": 0,
            "testResults": [{
                "name": "/assertledger/repository/tests/base.test.js",
                "status": "passed",
                "assertionResults": [{ "status": "passed", "failureMessages": [] }]
            }]
        });
        assert!(
            verify_report_matches_sealed_meta(&flipped_pass_report, &pass_meta, ws, false).is_err()
        );
    }

    #[test]
    fn snapshot_local_workspace_detects_module_mutation() {
        let dir =
            std::env::temp_dir().join(format!("assertledger-jest-ws-snap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("mkdir src");
        std::fs::write(dir.join("src/calc.js"), "module.exports = 1;\n").expect("write calc");
        let pre = snapshot_local_workspace(&dir).expect("pre snapshot");
        assert_eq!(pre, snapshot_local_workspace(&dir).expect("unchanged"));
        std::fs::write(dir.join("src/calc.js"), "module.exports = 2;\n").expect("mutate calc");
        let post = snapshot_local_workspace(&dir).expect("post snapshot");
        assert_ne!(pre, post, "workspace module mutation must be detected");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jest_forked_worker_isolates_signing_key_and_authenticates_ipc() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-jest-forked-worker-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("node_modules/jest-util/build")).expect("mkdir jest-util");
        std::fs::create_dir_all(dir.join("node_modules/@jest/core/build"))
            .expect("mkdir @jest/core");
        let reporter_path = dir.join(JEST_REPORTER_ASSET);
        let preload_path = dir.join(JEST_FREEZE_ASSET);
        let out_path = dir.join(JEST_META_NAME);
        let key_path = dir.join(JEST_KEY_NAME);
        std::fs::write(&reporter_path, JEST_META_REPORTER_SOURCE).expect("write reporter");
        std::fs::write(&preload_path, JEST_FREEZE_PRELOAD_SOURCE).expect("write preload");
        std::fs::write(
            dir.join("node_modules/@jest/core/build/testSchedulerHelper.js"),
            r#""use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.shouldRunInBand = function shouldRunInBand() { return true; };
"#,
        )
        .expect("write testSchedulerHelper");
        std::fs::write(
            dir.join("node_modules/jest-util/build/deepCyclicCopy.js"),
            r#""use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.default = function deepCyclicCopy(value, options = { keepPrototype: false }) {
  if (typeof value !== "object" || value === null) return value;
  if (Array.isArray(value)) return value.map((v) => exports.default(v, options));
  const out = {};
  const descs = Object.getOwnPropertyDescriptors(value);
  for (const k of Object.keys(descs)) {
    if (typeof descs[k].value !== "undefined") descs[k].value = exports.default(descs[k].value, options);
    descs[k].configurable = true;
  }
  return Object.defineProperties(out, descs);
};
"#,
        )
        .expect("write deepCyclicCopy");
        std::fs::write(
            dir.join("node_modules/jest-util/build/index.js"),
            r#""use strict";
Object.defineProperty(exports, "__esModule", { value: true });
Object.defineProperty(exports, "deepCyclicCopy", {
  enumerable: true,
  get: () => require("./deepCyclicCopy").default,
});
"#,
        )
        .expect("write jest-util index");
        std::fs::write(
            dir.join("node_modules/jest-util/package.json"),
            r#"{"name":"jest-util","main":"build/index.js"}"#,
        )
        .expect("write jest-util pkg");

        let worker_script = r#""use strict";
const fs = require("node:fs");
const assert = require("node:assert/strict");
const { deepCyclicCopy } = require("jest-util");
const ws = process.argv[2];
const realFile = `${ws}/tests/worker.test.js`;

if (process.env.ASSERTLEDGER_JEST_KEY_FILE !== undefined) process.exit(10);
if (process.env.ASSERTLEDGER_JEST_META_FILE !== undefined) process.exit(11);
if (process.env.ASSERTLEDGER_JEST_WORKER_TOKEN !== undefined) process.exit(12);
if (process.env.ASSERTLEDGER_JEST_WORKER_MODE !== undefined) process.exit(24);
if (process.channel && process.channel.fd !== undefined) process.exit(13);
if (process._debugProcess !== undefined) process.exit(17);
if (process._debugEnd !== undefined) process.exit(18);
if (process._kill !== undefined || process.kill !== undefined) process.exit(19);
if (
  process.allowedNodeEnvironmentFlags &&
  process.allowedNodeEnvironmentFlags.has("--disable-sigusr1") &&
  !process.execArgv.includes("--disable-sigusr1")
) {
  process.exit(23);
}

// Mirror `jest-util`'s `createProcessObject()` copying `process` descriptors and assigning `.send = () => true`
const fakeProc = Object.defineProperties({}, Object.getOwnPropertyDescriptors(process));
fakeProc.send = () => true;
if (typeof fakeProc.send !== "function" || fakeProc.send() !== true) process.exit(16);
// Direct overwrite on real `process.send` must remain blocked
process.send = () => true;

// Unauthorized forged IPC result MUST throw TypeError!
let forgedIpcBlocked = false;
try {
  process.send([0, { testFilePath: realFile, testResults: [] }]);
} catch (e) {
  forgedIpcBlocked = e instanceof TypeError;
}
if (!forgedIpcBlocked) process.exit(14);

if (process.platform === "linux") {
  let procBlocked = false;
  try {
    fs.openSync("/proc/self/mem", "r");
  } catch (e) {
    procBlocked = e.code === "ERR_ACCESS_DENIED";
  }
  if (!procBlocked) process.exit(15);
  let devFdBlocked = false;
  try {
    fs.openSync("/dev/fd/../environ", "r");
  } catch (e) {
    devFdBlocked = e.code === "ERR_ACCESS_DENIED";
  }
  if (!devFdBlocked) process.exit(25);
}

class JestAssertionError extends Error {}
const rejectsErr = new JestAssertionError(
  "expect(received).rejects.toThrow()\n\nReceived promise resolved instead of rejected"
);
const rejectsStack = `Error: ${rejectsErr.message}\n    at Object.expect (${realFile}:2:9)`;
const plainSpoof = new Error(
  "expect(received).rejects.toThrow()\n\nReceived promise resolved instead of rejected"
);
const plainSpoofStack = `Error: ${plainSpoof.message}\n    at Object.expect (${realFile}:2:9)`;
let nodeAssertErr;
let nodeAssertStack = "";
try { assert.equal(1, 2); } catch (e) {
  nodeAssertErr = e;
  nodeAssertStack = `AssertionError [ERR_ASSERTION]: ${e.message}\n    at Object.equal (${realFile}:3:5)`;
}

const copiedSuite = deepCyclicCopy(
  {
    testFilePath: realFile,
    testExecError: null,
    leaks: false,
    openHandles: [],
    testResults: [
      { status: "failed", failureDetails: [rejectsErr], failureMessages: [rejectsStack] },
      { status: "failed", failureDetails: [nodeAssertErr], failureMessages: [nodeAssertStack] },
      { status: "failed", failureDetails: [plainSpoof], failureMessages: [plainSpoofStack] },
    ],
  },
  { keepPrototype: false }
);
// Wait for parent's FIFO init message + command message (just like jest-worker processChild.js)
process.on("message", (msg) => {
  if (Array.isArray(msg) && msg[0] === "run") {
    process.send([0, copiedSuite]);
    process.disconnect();
  }
});
"#;
        let parent_script = r#""use strict";
const cp = require("node:child_process");
const path = require("node:path");
const { shouldRunInBand } = require("./node_modules/@jest/core/build/testSchedulerHelper.js");
const Reporter = require("./assertledger-jest-reporter.cjs");
const ws = process.argv[2];

if (shouldRunInBand() !== false) {
  process.stderr.write("shouldRunInBand was not forced to false\n");
  process.exit(20);
}

const rep = new Reporter();
const child = cp.fork(path.join(ws, "worker-child.cjs"), [ws], {
  serialization: "json",
});
child.send(["run"]);
let suiteResult = null;
child.on("message", (msg) => {
  if (Array.isArray(msg) && msg[0] === 0 && msg[1]) {
    suiteResult = msg[1];
  }
});
child.on("exit", (code) => {
  if (code !== 0 || !suiteResult) {
    process.stderr.write(`worker exited with code=${code}\n`);
    process.exit(code || 21);
  }
  rep.onTestResult({}, suiteResult);
  if (Object.prototype.hasOwnProperty.call(suiteResult, "__assertledgerWorkerMeta")) {
    process.stderr.write("reporter did not strip __assertledgerWorkerMeta\n");
    process.exit(22);
  }
  rep.onRunComplete(new Set(), {
    wasInterrupted: false,
    numRuntimeErrorTestSuites: 0,
    openHandles: [],
    testResults: [suiteResult],
  });
});
"#;
        std::fs::write(dir.join("worker-child.cjs"), worker_script).expect("write worker");
        std::fs::write(dir.join("parent-coord.cjs"), parent_script).expect("write parent");
        let test_key = generate_hmac_key();
        std::fs::write(&key_path, hex_encode(&test_key)).expect("write key");

        let out = std::process::Command::new("node")
            .arg("--require")
            .arg(&preload_path)
            .arg(dir.join("parent-coord.cjs"))
            .arg(&dir)
            .env("ASSERTLEDGER_JEST_META_FILE", &out_path)
            .env("ASSERTLEDGER_JEST_KEY_FILE", &key_path)
            .current_dir(&dir)
            .output()
            .expect("run forked worker harness");
        assert!(
            out.status.success(),
            "forked worker harness failed: status={:?}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!key_path.exists(), "PID 1 must unlink key file on load");
        let raw = std::fs::read(&out_path).expect("read jest-meta.json");
        let parsed = verify_signed_jest_meta_envelope(&raw, &test_key).expect("verify PID 1 HMAC");
        let _ = std::fs::remove_dir_all(&dir);

        let suite = parsed["suitesByFile"]
            .as_object()
            .expect("suitesByFile")
            .values()
            .next()
            .expect("suite");
        let failed = suite["failedTests"].as_array().expect("failedTests");
        assert_eq!(failed.len(), 3);
        // 0: genuine .rejects JestAssertionError across JSON IPC -> authenticated + promiseStateOnly
        assert_eq!(failed[0]["allStructuredAssertions"], json!(true));
        assert_eq!(
            failed[0]["frameLocations"][0]["promiseStateOnly"],
            json!(true)
        );
        // 1: genuine node:assert AssertionError across JSON IPC -> authenticated
        assert_eq!(failed[1]["allStructuredAssertions"], json!(true));
        assert_eq!(
            failed[1]["frameLocations"][0]["promiseStateOnly"],
            json!(false)
        );
        // 2: plain Error with promise-state message across JSON IPC -> REJECTED!
        assert_eq!(failed[2]["allStructuredAssertions"], json!(false));
    }
}
