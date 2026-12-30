//! Cross-platform `bun-test` verification adapter runner (Windows, macOS, Linux).
//!
//! Safety & integrity invariants:
//! - Strictly argv-only (`bun test ...`), never spawns a shell.
//! - Uses a run-scoped controlled preload + HMAC-SHA256 signed event file + Bun native JUnit XML
//!   inside the isolated `run_dir` outside the repository (no Unix-only fd 3/4 pipes).
//! - Deletes the HMAC secret and events path from `process.env` at preload initialization before
//!   any repository or test code runs, and holds the output file descriptor privately in closure scope.
//! - Only failures thrown by Bun's snapshotted built-in `expect` matchers (or `node:assert`)
//!   inside the active candidate test are attributed as `ASSERTION_FAILURE`.
//! - Cross-checks event counts and failure counts against Bun's native JUnit XML fail-closed,
//!   and emits an actionable diagnostic string on any `INFRA_ERROR`.

use crate::container::{ContainerBackend, ContainerExecution, run_container_execution};
use crate::process::{ProcessInput, ProcessOutcome, ProcessResult, run_process};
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
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CONTROLLED_REPORT_MAXIMUM_BYTES: usize = 8 * 1024 * 1024;
static HMAC_KEY_SEQ: AtomicU64 = AtomicU64::new(1);

pub const BUN_VERIFY_PRELOAD_MJS: &str = r#"import * as bunTest from "bun:test";
import nodeAssert from "node:assert/strict";
import { AsyncLocalStorage } from "node:async_hooks";
import { createHmac, randomUUID } from "node:crypto";
import { openSync, writeSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { types } from "node:util";
import * as assertionHelper from "./bun-assertions.mjs";

const root = process.env.ASSERTLEDGER_BUN_ROOT;
const eventsFile = process.env.ASSERTLEDGER_BUN_EVENTS_FILE;
const hmacKeyHex = process.env.ASSERTLEDGER_BUN_HMAC_KEY;
delete process.env.ASSERTLEDGER_BUN_EVENTS_FILE;
delete process.env.ASSERTLEDGER_BUN_HMAC_KEY;

if (!root || !path.isAbsolute(root) || !eventsFile || !hmacKeyHex || !/^[0-9a-f]{64}$/u.test(hmacKeyHex)) {
  throw new Error("ASSERTLEDGER_BUN_PRELOAD_CONFIGURATION_INVALID");
}

const evidenceKey = Buffer.from(hmacKeyHex, "hex");
const eventsFd = openSync(eventsFile, "a", 0o600);
const preloadPath = fileURLToPath(import.meta.url);
const safeApply = Reflect.apply.bind(Reflect);
const safeGet = Reflect.get.bind(Reflect);
const ownDescriptor = Reflect.getOwnPropertyDescriptor.bind(Reflect);
const ownDescriptors = Object.getOwnPropertyDescriptors.bind(Object);
const prototypeOf = Reflect.getPrototypeOf.bind(Reflect);
const isErrorInstance = Object.prototype.isPrototypeOf.bind(Error.prototype);
const isProxy = types.isProxy.bind(types);
const stringify = JSON.stringify.bind(JSON);
const ANSI_SGR = new RegExp(`${String.fromCharCode(27)}\\[[0-9;]*m`, "gu");

function record(event) {
  const payload = stringify(event);
  const mac = createHmac("sha256", evidenceKey).update(payload).digest("hex");
  writeSync(eventsFd, `${stringify({ payload, mac })}\n`);
}

const activeTestExecution = new AsyncLocalStorage();
const currentTestId = AsyncLocalStorage.prototype.getStore.bind(activeTestExecution);
const runInTest = AsyncLocalStorage.prototype.run.bind(activeTestExecution);
const issuedDuringTest = new WeakMap();
const markIssuingTest = WeakMap.prototype.set.bind(issuedDuringTest);
const issuingTest = WeakMap.prototype.get.bind(issuedDuringTest);

// Provide documented `assertledger/bun` (and `testforge/bun`) `assertSame` helper.
const rawAssertSame = assertionHelper.assertSame;
const isAssertSameFailure = assertionHelper.isAssertSameFailure;
function controlledAssertSame(...args) {
  try {
    return safeApply(rawAssertSame, undefined, args);
  } catch (error) {
    const id = currentTestId();
    if (id !== undefined && isAssertSameFailure(error)) {
      markIssuingTest(error, id);
    }
    throw error;
  }
}
const bunAssertionsModule = () => ({
  assertSame: controlledAssertSame,
  isAssertSameFailure,
});
bunTest.mock.module("assertledger/bun", bunAssertionsModule);
bunTest.mock.module("testforge/bun", bunAssertionsModule);

// Snapshot Bun's built-in expect matchers at preload time before any repository code executes.
const nativeExpect = bunTest.expect;
const builtInMatchers = new Map();
const matcherProto = prototypeOf(nativeExpect(undefined));
if (matcherProto !== null) {
  for (const name of Reflect.ownKeys(matcherProto)) {
    if (typeof name !== "string" || name === "constructor") continue;
    const desc = ownDescriptor(matcherProto, name);
    if (typeof desc?.value === "function") {
      builtInMatchers.set(name, desc.value);
    }
  }
}

const matcherChains = new Set(["not", "resolves", "rejects"]);

function hasActiveGetterOrProxy(value, seen = new WeakSet(), depth = 0) {
  if (value === null || typeof value !== "object") return false;
  if (depth > 32 || isProxy(value)) return true;
  if (seen.has(value)) return false;
  seen.add(value);
  const descs = ownDescriptors(value);
  for (const key of Reflect.ownKeys(descs)) {
    const d = descs[key];
    if (!("value" in d)) return true;
    if (hasActiveGetterOrProxy(d.value, seen, depth + 1)) return true;
  }
  return false;
}

function failureFirstLine(error) {
  const desc = ownDescriptor(error, "message");
  const msg = typeof desc?.value === "string" ? desc.value : "";
  const plain = msg.replace(ANSI_SGR, "");
  return (plain.split(/\r?\n/u)[0] ?? "").trim();
}

function isOwnedMatcherError(error, matcherName, activeInput) {
  if (activeInput) return false;
  if (!isErrorInstance(error)) return false;
  if (
    error instanceof TypeError ||
    error instanceof ReferenceError ||
    error instanceof RangeError ||
    error instanceof SyntaxError
  ) {
    return false;
  }
  const firstLine = failureFirstLine(error);
  return firstLine.startsWith("expect(") || matcherName === "fail";
}

function wrapExpectation(expectation, actualActive) {
  return new Proxy(expectation, {
    get(target, property) {
      const value = safeGet(target, property, target);
      if (typeof property === "string" && matcherChains.has(property)) {
        return value && typeof value === "object" ? wrapExpectation(value, actualActive) : value;
      }
      if (typeof property === "string" && typeof value === "function") {
        const expectedFn = builtInMatchers.get(property);
        if (expectedFn !== undefined && value === expectedFn) {
          return function (...args) {
            const id = currentTestId();
            const isThrowMatcher = property === "toThrow" || property === "toThrowError";
            const inputHasActiveCode =
              !isThrowMatcher &&
              (actualActive || args.some((arg) => hasActiveGetterOrProxy(arg)));
            const onFailure = (error) => {
              if (id !== undefined && isOwnedMatcherError(error, property, inputHasActiveCode)) {
                markIssuingTest(error, id);
              }
              throw error;
            };
            try {
              const result = safeApply(value, target, args);
              if (result && typeof result.then === "function") {
                return Promise.resolve(result).catch(onFailure);
              }
              return result;
            } catch (error) {
              return onFailure(error);
            }
          };
        }
      }
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

const controlledExpect = new Proxy(nativeExpect, {
  apply(target, thisArg, args) {
    const actualActive = args.length > 0 && hasActiveGetterOrProxy(args[0]);
    return wrapExpectation(safeApply(target, thisArg, args), actualActive);
  },
  get(target, property, receiver) {
    return safeGet(target, property, receiver);
  },
});

const AssertionError = nodeAssert.AssertionError;
const assertCache = new WeakMap();
function wrapNodeAssert(nativeFn) {
  if (assertCache.has(nativeFn)) return assertCache.get(nativeFn);
  const wrapper = new Proxy(nativeFn, {
    apply(target, thisArg, args) {
      const id = currentTestId();
      const onFail = (error) => {
        if (id !== undefined && error instanceof AssertionError) {
          markIssuingTest(error, id);
        }
        throw error;
      };
      try {
        const result = safeApply(target, thisArg, args);
        if (result && typeof result.then === "function") {
          return Promise.resolve(result).catch(onFail);
        }
        return result;
      } catch (error) {
        return onFail(error);
      }
    },
    get(target, property, receiver) {
      const value = safeGet(target, property, receiver);
      return typeof value === "function" &&
        property !== "AssertionError" &&
        property !== "constructor"
        ? wrapNodeAssert(value)
        : value;
    },
  });
  assertCache.set(nativeFn, wrapper);
  return wrapper;
}

function registrationFile() {
  const lines = new Error().stack?.split(/\r?\n/u).slice(1) ?? [];
  for (const line of lines) {
    let location = line.trim().replace(/^at\s+/u, "");
    if (location.endsWith(")") && location.includes("(")) {
      location = location.slice(location.lastIndexOf("(") + 1, -1);
    }
    const match = location.match(/^(.+?):\d+(?::\d+)?$/u);
    if (match === null) continue;
    let file = match[1];
    if (file.startsWith("file:")) {
      try {
        file = fileURLToPath(file);
      } catch {
        continue;
      }
    }
    if (!path.isAbsolute(file)) continue;
    const absolute = path.resolve(file);
    if (absolute === preloadPath) continue;
    return absolute;
  }
  return "";
}

function wrapRegistration(nativeFn, cache, isTemplated = false) {
  const cacheKey = isTemplated ? "templated" : "plain";
  let bucket = cache.get(nativeFn);
  if (bucket && bucket[cacheKey]) return bucket[cacheKey];
  const wrapper = new Proxy(nativeFn, {
    apply(target, thisArg, args) {
      const callbackIndex = args.findIndex(
        (value, index) => typeof value === "function" && (index > 0 || args.length === 1),
      );
      if (callbackIndex < 0) {
        const result = safeApply(target, thisArg, args);
        return typeof result === "function"
          ? wrapRegistration(result, cache, isTemplated)
          : result;
      }
      const callback = args[callbackIndex];
      const file = registrationFile();
      const wrappedArgs = [...args];
      wrappedArgs[callbackIndex] =
        !isTemplated && callback.length > 0
          ? function (done) {
              const id = randomUUID();
              record({ kind: "found", id, file });
              let settled = false;
              const wrappedDone = (error) => {
                if (!settled) {
                  settled = true;
                  if (error !== undefined && error !== null) {
                    record({
                      kind: "end",
                      id,
                      status: "fail",
                      owned: issuingTest(error) === id,
                    });
                  } else {
                    record({ kind: "end", id, status: "pass" });
                  }
                }
                return typeof done === "function" ? done(error) : undefined;
              };
              return runInTest(id, () => {
                try {
                  const result = safeApply(callback, this, [wrappedDone]);
                  if (result && typeof result.then === "function") {
                    return Promise.resolve(result).catch((error) => {
                      if (!settled) {
                        settled = true;
                        record({
                          kind: "end",
                          id,
                          status: "fail",
                          owned: issuingTest(error) === id,
                        });
                      }
                      throw error;
                    });
                  }
                  return result;
                } catch (error) {
                  if (!settled) {
                    settled = true;
                    record({
                      kind: "end",
                      id,
                      status: "fail",
                      owned: issuingTest(error) === id,
                    });
                  }
                  throw error;
                }
              });
            }
          : function (...cbArgs) {
              const id = randomUUID();
              record({ kind: "found", id, file });
              return runInTest(id, () => {
                const passed = (value) => {
                  record({ kind: "end", id, status: "pass" });
                  return value;
                };
                const failed = (error) => {
                  record({
                    kind: "end",
                    id,
                    status: "fail",
                    owned: issuingTest(error) === id,
                  });
                  throw error;
                };
                try {
                  const result = safeApply(callback, this, cbArgs);
                  return result && typeof result.then === "function"
                    ? Promise.resolve(result).then(passed, failed)
                    : passed(result);
                } catch (error) {
                  return failed(error);
                }
              });
            };
      return safeApply(target, thisArg, wrappedArgs);
    },
    get(target, property) {
      const value = safeGet(target, property, target);
      if (property === "skip" || property === "todo") {
        return typeof value === "function" ? value.bind(target) : value;
      }
      const nextTemplated = isTemplated || property === "each";
      return typeof value === "function" && property !== "constructor"
        ? wrapRegistration(value.bind(target), cache, nextTemplated)
        : value;
    },
  });
  if (!bucket) {
    bucket = {};
    cache.set(nativeFn, bucket);
  }
  bucket[cacheKey] = wrapper;
  return wrapper;
}

function wrapHook(nativeHook) {
  return (callback, ...options) => {
    if (typeof callback !== "function") {
      return safeApply(nativeHook, bunTest, [callback, ...options]);
    }
    const wrappedCallback =
      callback.length > 0
        ? function (done) {
            let settled = false;
            const wrappedDone = (error) => {
              if (!settled) {
                settled = true;
                if (error !== undefined && error !== null) {
                  record({ kind: "hook-error" });
                }
              }
              return typeof done === "function" ? done(error) : undefined;
            };
            try {
              const result = safeApply(callback, this, [wrappedDone]);
              if (result && typeof result.then === "function") {
                return Promise.resolve(result).catch((error) => {
                  if (!settled) {
                    settled = true;
                    record({ kind: "hook-error" });
                  }
                  throw error;
                });
              }
              return result;
            } catch (error) {
              if (!settled) {
                settled = true;
                record({ kind: "hook-error" });
              }
              throw error;
            }
          }
        : function () {
            const failed = (error) => {
              record({ kind: "hook-error" });
              throw error;
            };
            try {
              const result = safeApply(callback, this, []);
              return result && typeof result.then === "function"
                ? Promise.resolve(result).catch(failed)
                : result;
            } catch (error) {
              return failed(error);
            }
          };
    return safeApply(nativeHook, bunTest, [wrappedCallback, ...options]);
  };
}

process.on("uncaughtExceptionMonitor", () => {
  if (currentTestId() === undefined) {
    record({ kind: "hook-error" });
  }
});
process.on("unhandledRejection", () => {
  if (currentTestId() === undefined) {
    record({ kind: "hook-error" });
  }
});

const regCache = new WeakMap();
const wrappedTest = wrapRegistration(bunTest.test, regCache);
const wrappedIt = wrapRegistration(bunTest.it, regCache);

bunTest.mock.module("bun:test", () => ({
  ...bunTest,
  expect: controlledExpect,
  test: wrappedTest,
  it: wrappedIt,
  beforeAll: wrapHook(bunTest.beforeAll),
  afterAll: wrapHook(bunTest.afterAll),
  beforeEach: wrapHook(bunTest.beforeEach),
  afterEach: wrapHook(bunTest.afterEach),
}));

const controlledNodeAssert = wrapNodeAssert(nodeAssert);
bunTest.mock.module("node:assert/strict", () => ({
  ...nodeAssert,
  ...Object.fromEntries(
    Object.entries(nodeAssert).map(([name, value]) => [
      name,
      typeof value === "function" && name !== "AssertionError"
        ? wrapNodeAssert(value)
        : value,
    ]),
  ),
  default: controlledNodeAssert,
}));

record({ kind: "ready" });
"#;

#[derive(Debug, Clone)]
pub struct BunVerifyOutcome {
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
struct JunitSummary {
    tests: u64,
    failures: u64,
    skipped: u64,
    timeouts: u64,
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

fn hmac_sha256_hex(key: &[u8; 32], message: &[u8]) -> String {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, &k) in key.iter().enumerate() {
        ipad[i] ^= k;
        opad[i] ^= k;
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

fn normalize_path_key(path: &Path, workspace: &Path) -> Option<String> {
    let rel_str = match path.strip_prefix(workspace) {
        Ok(r) => r.to_string_lossy().replace('\\', "/"),
        Err(_) if cfg!(windows) => {
            let p_str = path.to_string_lossy().replace('\\', "/");
            let w_str = workspace
                .to_string_lossy()
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_string();
            let p_low = p_str.to_ascii_lowercase();
            let w_low = format!("{}/", w_str.to_ascii_lowercase());
            if p_low.starts_with(&w_low) {
                p_str[w_low.len()..].to_string()
            } else {
                return None;
            }
        }
        Err(_) => return None,
    };
    let cleaned = rel_str.trim_start_matches("./");
    if cleaned.is_empty() || cleaned.starts_with("..") {
        return None;
    }
    Some(if cfg!(windows) {
        cleaned.to_ascii_lowercase()
    } else {
        cleaned.to_string()
    })
}

fn parse_junit_summary(xml: &str) -> Result<JunitSummary, String> {
    if !xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
        || !xml.trim_end().ends_with("</testsuites>")
        || xml.contains("<!DOCTYPE")
    {
        return Err("JUNIT_XML_MALFORMED".to_string());
    }
    let tag_start = xml
        .find("<testsuites")
        .ok_or_else(|| "JUNIT_TESTSUITES_MISSING".to_string())?;
    let rest = &xml[tag_start..];
    let tag_end = rest
        .find('>')
        .ok_or_else(|| "JUNIT_TESTSUITES_UNTERMINATED".to_string())?;
    let attrs_raw = &rest["<testsuites".len()..tag_end];

    let attr_re = regex::Regex::new(r#"([A-Za-z][A-Za-z0-9-]*)="([^"]*)""#)
        .map_err(|e| format!("REGEX_ERROR:{e}"))?;
    let mut attrs: HashMap<String, String> = HashMap::new();
    for cap in attr_re.captures_iter(attrs_raw) {
        let k = cap[1].to_string();
        let v = cap[2].to_string();
        if attrs.insert(k, v).is_some() {
            return Err("JUNIT_DUPLICATE_ATTR".to_string());
        }
    }
    let parse_u64 = |key: &str| -> Result<u64, String> {
        attrs
            .get(key)
            .ok_or_else(|| format!("JUNIT_MISSING_ATTR:{key}"))?
            .parse::<u64>()
            .map_err(|_| format!("JUNIT_INVALID_INT:{key}"))
    };
    let tests = parse_u64("tests")?;
    let failures = parse_u64("failures")?;
    let skipped = attrs
        .get("skipped")
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_| "JUNIT_INVALID_INT:skipped".to_string())
        })
        .transpose()?
        .unwrap_or(0);
    if failures > tests || skipped > tests {
        return Err("JUNIT_COUNTS_INCONSISTENT".to_string());
    }
    let timeout_re = regex::Regex::new(r#"<failure\b[^>]*\btype="TimeoutError""#)
        .map_err(|e| format!("REGEX_ERROR:{e}"))?;
    let timeouts = timeout_re.find_iter(xml).count() as u64;
    Ok(JunitSummary {
        tests,
        failures,
        skipped,
        timeouts,
    })
}

fn summarize_stderr(stderr: &str) -> String {
    let trimmed = stderr.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let first_lines: Vec<&str> = trimmed.lines().take(3).map(str::trim).collect();
    let joined = first_lines.join(" | ");
    let mut truncated = String::new();
    let mut chars = joined.chars();
    for ch in chars.by_ref().take(240) {
        truncated.push(ch);
    }
    if chars.next().is_some() {
        truncated.push_str("...");
    }
    truncated
}

fn detect_bun_syntax_or_compile_error(stderr: &str) -> bool {
    stderr.contains("SyntaxError:")
        || stderr.contains("ParseError:")
        || stderr.contains("error: Expected ")
        || stderr.contains("error: Unexpected ")
}

fn strip_ansi_sgr(text: &str) -> String {
    let re = regex::Regex::new("\x1b\\[[0-9;]*m");
    match re {
        Ok(r) => r.replace_all(text, "").into_owned(),
        Err(_) => text.to_string(),
    }
}

fn detect_bun_operational_or_collection_error(stderr: &str) -> bool {
    let plain = strip_ansi_sgr(stderr);
    if plain.contains("Unhandled error between tests") {
        return true;
    }
    regex::Regex::new(r"(?m)^\s*[1-9][0-9]*\s+errors?\s*$")
        .map(|re| re.is_match(&plain))
        .unwrap_or(false)
}

/// Normalizes a POSIX path reported inside a Linux container against `container_root`
/// (e.g. `/assertledger/repository/tests/reg.test.ts` -> `tests/reg.test.ts`), preserving
/// Linux case sensitivity regardless of the host OS and rejecting paths escaping the root.
fn normalize_container_path_key(raw_file: &str, container_root: &str) -> Option<String> {
    if !raw_file.starts_with('/') {
        return None;
    }
    let mut stack: Vec<&str> = Vec::new();
    for segment in raw_file.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            part => stack.push(part),
        }
    }
    let root_segs: Vec<&str> = container_root
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if root_segs.is_empty() || stack.len() <= root_segs.len() {
        return None;
    }
    if stack[..root_segs.len()] != root_segs[..] {
        return None;
    }
    Some(stack[root_segs.len()..].join("/"))
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_bun_test_observation(
    adapter_exec: &str,
    base_test_files: &[String],
    cand_rel_paths: &[String],
    has_candidate: bool,
    workspace: &Path,
    run_dir: &Path,
    env_map: &IndexMap<String, String>,
    timeout_ms: u64,
    max_output_bytes: usize,
) -> Result<BunVerifyOutcome, String> {
    execute_bun_test_observation_with_backend(
        adapter_exec,
        base_test_files,
        cand_rel_paths,
        has_candidate,
        workspace,
        run_dir,
        env_map,
        timeout_ms,
        max_output_bytes,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_bun_test_observation_with_backend(
    adapter_exec: &str,
    base_test_files: &[String],
    cand_rel_paths: &[String],
    has_candidate: bool,
    workspace: &Path,
    run_dir: &Path,
    env_map: &IndexMap<String, String>,
    timeout_ms: u64,
    max_output_bytes: usize,
    container_backend: Option<&ContainerBackend>,
) -> Result<BunVerifyOutcome, String> {
    let mut test_files: Vec<String> = base_test_files.to_vec();
    for p in cand_rel_paths {
        if !test_files.contains(p) {
            test_files.push(p.clone());
        }
    }
    if test_files.is_empty() {
        return Ok(BunVerifyOutcome {
            outcome: "NO_TEST_DISCOVERED".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: 0,
            exit_code: Some(0),
            stdout_digest: crate::process::CapturedOutput::empty().digest,
            stderr_digest: crate::process::CapturedOutput::empty().digest,
            diagnostic: None,
        });
    }

    let hmac_key = generate_hmac_key();
    let hmac_key_hex = hex_encode(&hmac_key);

    let canonical_workspace = assertledger_engine::common::node_realpath(workspace)
        .unwrap_or_else(|_| workspace.to_path_buf());

    let is_container = container_backend.is_some();
    let (
        proc_res,
        container_junit_bytes,
        container_events_bytes,
        local_junit_path,
        local_events_path,
    ) = if let Some(backend) = container_backend {
        const BUN_JUNIT_NAME: &str = "bun-junit.xml";
        const BUN_EVENTS_NAME: &str = "bun-events.jsonl";
        let mut env = IndexMap::new();
        let declared_env_names: HashSet<&str> = backend
            .isolation
            .environment
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        for (k, v) in [("HOME", "/tmp"), ("TMPDIR", "/tmp"), ("BUN_TMPDIR", "/tmp")] {
            if !declared_env_names.contains(k) {
                env.insert(k.to_string(), v.to_string());
            }
        }
        env.insert(
            "ASSERTLEDGER_BUN_ROOT".to_string(),
            CONTAINER_WORKSPACE.to_string(),
        );
        env.insert(
            "ASSERTLEDGER_BUN_EVENTS_FILE".to_string(),
            format!("{CONTAINER_OUT_DIR}/{BUN_EVENTS_NAME}"),
        );
        env.insert("ASSERTLEDGER_BUN_HMAC_KEY".to_string(), hmac_key_hex);

        let mut args = vec![
            "test".to_string(),
            "--max-concurrency=1".to_string(),
            "--retry=0".to_string(),
            "--preload".to_string(),
            format!("{CONTAINER_ASSET_DIRECTORY}/bun-preload.mjs"),
            "--reporter=junit".to_string(),
            format!("--reporter-outfile={CONTAINER_OUT_DIR}/{BUN_JUNIT_NAME}"),
        ];
        for file in &test_files {
            let normalized = file.replace('\\', "/");
            if normalized.starts_with("./") {
                args.push(normalized);
            } else {
                args.push(format!("./{normalized}"));
            }
        }

        let exec = ContainerExecution {
            workspace: workspace.to_string_lossy().into_owned(),
            reporter_source: None,
            assets: vec![
                ContainerAsset {
                    name: "bun-preload.mjs".to_string(),
                    content: BUN_VERIFY_PRELOAD_MJS.to_string(),
                },
                ContainerAsset {
                    name: "bun-assertions.mjs".to_string(),
                    content: assertledger_engine::assets::BUN_ASSERTIONS_MJS.to_string(),
                },
            ],
            executable: adapter_exec.to_string(),
            args,
            environment: env,
            timeout_ms,
            maximum_output_bytes: max_output_bytes,
            result_maximum_bytes: Some(CONTROLLED_REPORT_MAXIMUM_BYTES),
            result_files: vec![BUN_JUNIT_NAME.to_string(), BUN_EVENTS_NAME.to_string()],
        };
        let mut exec_res =
            run_container_execution(backend, &exec, &run_dir.to_string_lossy()).await?;
        let junit_opt = exec_res.results.remove(BUN_JUNIT_NAME);
        let events_opt = exec_res.results.remove(BUN_EVENTS_NAME);
        (exec_res.process, junit_opt, events_opt, None, None)
    } else {
        let preload_path = run_dir.join("bun-preload.mjs");
        let assertions_path = run_dir.join("bun-assertions.mjs");
        let events_path = run_dir.join("bun-events.jsonl");
        let junit_path = run_dir.join("bun-junit.xml");
        std::fs::write(
            &assertions_path,
            assertledger_engine::assets::BUN_ASSERTIONS_MJS,
        )
        .map_err(|e| format!("BUN_ASSERTIONS_WRITE_FAILED: {e}"))?;
        std::fs::write(&preload_path, BUN_VERIFY_PRELOAD_MJS)
            .map_err(|e| format!("BUN_PRELOAD_WRITE_FAILED: {e}"))?;
        let _ = std::fs::remove_file(&events_path);
        let _ = std::fs::remove_file(&junit_path);

        let mut env = env_map.clone();
        env.insert(
            "ASSERTLEDGER_BUN_ROOT".to_string(),
            canonical_workspace.to_string_lossy().into_owned(),
        );
        env.insert(
            "ASSERTLEDGER_BUN_EVENTS_FILE".to_string(),
            events_path.to_string_lossy().into_owned(),
        );
        env.insert("ASSERTLEDGER_BUN_HMAC_KEY".to_string(), hmac_key_hex);

        let mut args = vec![
            "test".to_string(),
            "--max-concurrency=1".to_string(),
            "--retry=0".to_string(),
            "--preload".to_string(),
            preload_path.to_string_lossy().into_owned(),
            "--reporter=junit".to_string(),
            format!("--reporter-outfile={}", junit_path.display()),
        ];
        for file in &test_files {
            let normalized = file.replace('\\', "/");
            if normalized.starts_with("./") {
                args.push(normalized);
            } else {
                args.push(format!("./{normalized}"));
            }
        }

        let proc_res: ProcessResult = run_process(ProcessInput {
            executable: adapter_exec.to_string(),
            args,
            cwd: canonical_workspace.to_string_lossy().into_owned(),
            environment: env,
            timeout_ms,
            maximum_output_bytes: max_output_bytes,
        })
        .await?;
        (proc_res, None, None, Some(junit_path), Some(events_path))
    };

    if proc_res.outcome == ProcessOutcome::Timeout {
        return Ok(BunVerifyOutcome {
            outcome: "TIMEOUT".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: proc_res.duration_ms,
            exit_code: proc_res.exit_code,
            stdout_digest: proc_res.stdout.digest,
            stderr_digest: proc_res.stderr.digest,
            diagnostic: None,
        });
    }

    if proc_res.outcome == ProcessOutcome::InfraError {
        let reason = proc_res
            .error
            .clone()
            .unwrap_or_else(|| "process spawn failed".to_string());
        let diag = format!(
            "bun-test failed to launch '{adapter_exec}': {reason} (verify executable path and include PATH/SystemRoot in environmentAllowlist on Windows)"
        );
        return Ok(BunVerifyOutcome {
            outcome: "INFRA_ERROR".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: proc_res.duration_ms,
            exit_code: proc_res.exit_code,
            stdout_digest: proc_res.stdout.digest,
            stderr_digest: proc_res.stderr.digest,
            diagnostic: Some(diag),
        });
    }

    // Read JUnit XML report
    let junit_read_res: Result<Vec<u8>, String> = if is_container {
        container_junit_bytes.ok_or_else(|| "missing container JUnit archive".to_string())
    } else {
        std::fs::read(local_junit_path.as_deref().unwrap_or(Path::new("")))
            .map_err(|e| e.to_string())
    };
    let junit_bytes = match junit_read_res {
        Ok(b) if b.len() <= CONTROLLED_REPORT_MAXIMUM_BYTES => b,
        Ok(b) => {
            return Ok(BunVerifyOutcome {
                outcome: "INFRA_ERROR".to_string(),
                tests_discovered: 0,
                candidate_tests_discovered: 0,
                attributed: false,
                duration_ms: proc_res.duration_ms,
                exit_code: proc_res.exit_code,
                stdout_digest: proc_res.stdout.digest,
                stderr_digest: proc_res.stderr.digest,
                diagnostic: Some(format!(
                    "bun-test junit report exceeded maximum size ({} bytes)",
                    b.len()
                )),
            });
        }
        Err(err) => {
            // If a candidate file has a syntax/compile error, Bun exits non-zero before writing JUnit.
            if has_candidate
                && proc_res.exit_code != Some(0)
                && detect_bun_syntax_or_compile_error(&proc_res.stderr.text)
            {
                return Ok(BunVerifyOutcome {
                    outcome: "COMPILE_FAILURE".to_string(),
                    tests_discovered: 0,
                    candidate_tests_discovered: 0,
                    attributed: false,
                    duration_ms: proc_res.duration_ms,
                    exit_code: proc_res.exit_code,
                    stdout_digest: proc_res.stdout.digest,
                    stderr_digest: proc_res.stderr.digest,
                    diagnostic: None,
                });
            }
            let stderr_hint = summarize_stderr(&proc_res.stderr.text);
            let diag = if stderr_hint.is_empty() {
                format!("bun-test did not produce JUnit report ({err})")
            } else {
                format!("bun-test did not produce JUnit report ({err}); stderr: {stderr_hint}")
            };
            return Ok(BunVerifyOutcome {
                outcome: "INFRA_ERROR".to_string(),
                tests_discovered: 0,
                candidate_tests_discovered: 0,
                attributed: false,
                duration_ms: proc_res.duration_ms,
                exit_code: proc_res.exit_code,
                stdout_digest: proc_res.stdout.digest,
                stderr_digest: proc_res.stderr.digest,
                diagnostic: Some(diag),
            });
        }
    };

    let junit_text = String::from_utf8_lossy(&junit_bytes);
    let junit = match parse_junit_summary(&junit_text) {
        Ok(j) => j,
        Err(code) => {
            return Ok(BunVerifyOutcome {
                outcome: "INFRA_ERROR".to_string(),
                tests_discovered: 0,
                candidate_tests_discovered: 0,
                attributed: false,
                duration_ms: proc_res.duration_ms,
                exit_code: proc_res.exit_code,
                stdout_digest: proc_res.stdout.digest,
                stderr_digest: proc_res.stderr.digest,
                diagnostic: Some(format!("bun-test JUnit report invalid ({code})")),
            });
        }
    };

    if junit.timeouts > 0 {
        return Ok(BunVerifyOutcome {
            outcome: "TIMEOUT".to_string(),
            tests_discovered: junit.tests,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: proc_res.duration_ms,
            exit_code: proc_res.exit_code,
            stdout_digest: proc_res.stdout.digest,
            stderr_digest: proc_res.stderr.digest,
            diagnostic: None,
        });
    }

    // Read & verify HMAC-signed preload events
    let events_read_res: Result<Vec<u8>, String> = if is_container {
        container_events_bytes.ok_or_else(|| "missing container preload events archive".to_string())
    } else {
        std::fs::read(local_events_path.as_deref().unwrap_or(Path::new("")))
            .map_err(|e| e.to_string())
    };
    let events_bytes = match events_read_res {
        Ok(b) if b.len() <= CONTROLLED_REPORT_MAXIMUM_BYTES => b,
        Ok(b) => {
            return Ok(BunVerifyOutcome {
                outcome: "INFRA_ERROR".to_string(),
                tests_discovered: 0,
                candidate_tests_discovered: 0,
                attributed: false,
                duration_ms: proc_res.duration_ms,
                exit_code: proc_res.exit_code,
                stdout_digest: proc_res.stdout.digest,
                stderr_digest: proc_res.stderr.digest,
                diagnostic: Some(format!(
                    "bun-test events log exceeded maximum size ({} bytes)",
                    b.len()
                )),
            });
        }
        Err(err) => {
            let stderr_hint = summarize_stderr(&proc_res.stderr.text);
            let diag = if stderr_hint.is_empty() {
                format!("bun-test preload events missing ({err})")
            } else {
                format!("bun-test preload events missing ({err}); stderr: {stderr_hint}")
            };
            return Ok(BunVerifyOutcome {
                outcome: "INFRA_ERROR".to_string(),
                tests_discovered: 0,
                candidate_tests_discovered: 0,
                attributed: false,
                duration_ms: proc_res.duration_ms,
                exit_code: proc_res.exit_code,
                stdout_digest: proc_res.stdout.digest,
                stderr_digest: proc_res.stderr.digest,
                diagnostic: Some(diag),
            });
        }
    };

    let events_text = String::from_utf8_lossy(&events_bytes);
    let mut ready_count = 0u64;
    let mut hook_error = false;
    let mut found_files: HashMap<String, String> = HashMap::new();
    let mut ended_results: HashMap<String, (bool, bool)> = HashMap::new(); // id -> (passed, owned)

    for line in events_text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let envelope: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                return Ok(infra_with_diag(
                    &proc_res,
                    "bun-test preload events contained invalid JSON",
                ));
            }
        };
        let Some(payload_str) = envelope.get("payload").and_then(Value::as_str) else {
            return Ok(infra_with_diag(
                &proc_res,
                "bun-test preload event envelope missing payload field",
            ));
        };
        let Some(mac_str) = envelope.get("mac").and_then(Value::as_str) else {
            return Ok(infra_with_diag(
                &proc_res,
                "bun-test preload event envelope missing mac field",
            ));
        };
        let expected_mac = hmac_sha256_hex(&hmac_key, payload_str.as_bytes());
        if !constant_time_eq_bytes(mac_str.as_bytes(), expected_mac.as_bytes()) {
            return Ok(infra_with_diag(
                &proc_res,
                "bun-test preload event HMAC verification failed",
            ));
        }
        let event_val: Value = match serde_json::from_str(payload_str) {
            Ok(v) => v,
            Err(_) => {
                return Ok(infra_with_diag(
                    &proc_res,
                    "bun-test preload event payload contained invalid JSON",
                ));
            }
        };

        match event_val.get("kind").and_then(Value::as_str) {
            Some("ready") => {
                ready_count += 1;
            }
            Some("hook-error") => {
                hook_error = true;
            }
            Some("found") => {
                let Some(id) = event_val.get("id").and_then(Value::as_str) else {
                    return Ok(infra_with_diag(
                        &proc_res,
                        "bun-test found event missing id",
                    ));
                };
                let raw_file = event_val.get("file").and_then(Value::as_str).unwrap_or("");
                let rel_key = if raw_file.is_empty() {
                    String::new()
                } else if is_container {
                    normalize_container_path_key(raw_file, CONTAINER_WORKSPACE).unwrap_or_default()
                } else {
                    normalize_path_key(Path::new(raw_file), &canonical_workspace)
                        .unwrap_or_default()
                };
                if found_files.insert(id.to_string(), rel_key).is_some() {
                    return Ok(infra_with_diag(&proc_res, "bun-test duplicate test id"));
                }
            }
            Some("end") => {
                let Some(id) = event_val.get("id").and_then(Value::as_str) else {
                    return Ok(infra_with_diag(&proc_res, "bun-test end event missing id"));
                };
                let status = event_val.get("status").and_then(Value::as_str);
                let passed = match status {
                    Some("pass") => true,
                    Some("fail") => false,
                    _ => {
                        return Ok(infra_with_diag(
                            &proc_res,
                            "bun-test end event invalid status",
                        ));
                    }
                };
                let owned = event_val
                    .get("owned")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if ended_results
                    .insert(id.to_string(), (passed, owned))
                    .is_some()
                {
                    return Ok(infra_with_diag(&proc_res, "bun-test duplicate end event"));
                }
            }
            _ => {
                return Ok(infra_with_diag(&proc_res, "bun-test unknown event kind"));
            }
        }
    }

    if ready_count == 0 {
        return Ok(infra_with_diag(
            &proc_res,
            "bun-test preload did not emit ready event",
        ));
    }
    if hook_error {
        return Ok(BunVerifyOutcome {
            outcome: "PROCESS_CRASH".to_string(),
            tests_discovered: junit.tests,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: proc_res.duration_ms,
            exit_code: proc_res.exit_code,
            stdout_digest: proc_res.stdout.digest,
            stderr_digest: proc_res.stderr.digest,
            diagnostic: None,
        });
    }

    let expected_executed = junit.tests.saturating_sub(junit.skipped);
    if found_files.len() != ended_results.len() || (ended_results.len() as u64) != expected_executed
    {
        return Ok(infra_with_diag(
            &proc_res,
            &format!(
                "bun-test event count mismatch (found={}, ended={}, junit_executed={expected_executed}, junit_skipped={})",
                found_files.len(),
                ended_results.len(),
                junit.skipped
            ),
        ));
    }

    let cand_keys: HashSet<String> = cand_rel_paths
        .iter()
        .map(|p| {
            let clean = p.replace('\\', "/");
            let clean = clean.trim_start_matches("./");
            if !is_container && cfg!(windows) {
                clean.to_ascii_lowercase()
            } else {
                clean.to_string()
            }
        })
        .collect();

    let mut candidate_tests_discovered = 0u64;
    let mut candidate_failure_count = 0u64;
    let mut candidate_owned_failures = 0u64;
    let mut non_candidate_failure_count = 0u64;
    let mut total_failures = 0u64;
    let mut observed_files: HashSet<String> = HashSet::new();

    for (id, (passed, owned)) in &ended_results {
        let file_key = found_files.get(id).map(String::as_str).unwrap_or("");
        if !file_key.is_empty() {
            observed_files.insert(file_key.to_string());
        }
        let is_cand = has_candidate && cand_keys.contains(file_key);
        if is_cand {
            candidate_tests_discovered += 1;
        }
        if !passed {
            total_failures += 1;
            if is_cand {
                candidate_failure_count += 1;
                if *owned {
                    candidate_owned_failures += 1;
                }
            } else {
                non_candidate_failure_count += 1;
            }
        }
    }

    if total_failures != junit.failures {
        return Ok(infra_with_diag(
            &proc_res,
            &format!(
                "bun-test failure count mismatch (events={total_failures}, junit={})",
                junit.failures
            ),
        ));
    }

    let missing_candidate_file = has_candidate
        && !cand_keys.is_empty()
        && cand_keys.iter().any(|k| !observed_files.contains(k));
    if missing_candidate_file && cand_keys.len() > 1 {
        candidate_tests_discovered = 0;
    }
    let operational_collection_error =
        detect_bun_operational_or_collection_error(&proc_res.stderr.text)
            || (missing_candidate_file && proc_res.exit_code != Some(0));
    let candidate_collection_failure_count = if operational_collection_error {
        1.0
    } else {
        0.0
    };

    let candidate_failures_all_assertions =
        candidate_failure_count > 0 && candidate_owned_failures == candidate_failure_count;

    let facts = RuntimeFacts {
        facts_version: RUNTIME_FACTS_VERSION.to_string(),
        report_valid: true,
        has_candidate,
        process_exited_zero: proc_res.exit_code == Some(0),
        candidate_tests_discovered: candidate_tests_discovered as f64,
        non_candidate_failure_count: non_candidate_failure_count as f64,
        candidate_collection_failure_count,
        candidate_compile_failure_count: 0.0,
        candidate_failure_count: candidate_failure_count as f64,
        candidate_failures_all_assertions,
    };
    let normalized = normalize_runtime_facts(&facts)?;
    let diagnostic = if normalized.outcome.as_str() == "INFRA_ERROR" {
        let stderr_hint = summarize_stderr(&proc_res.stderr.text);
        Some(if stderr_hint.is_empty() {
            format!(
                "bun-test normalized to INFRA_ERROR (exitCode={:?}, tests={}, candTests={}, failures={})",
                proc_res.exit_code, expected_executed, candidate_tests_discovered, total_failures
            )
        } else {
            format!(
                "bun-test normalized to INFRA_ERROR (exitCode={:?}); stderr: {stderr_hint}",
                proc_res.exit_code
            )
        })
    } else {
        None
    };

    Ok(BunVerifyOutcome {
        outcome: normalized.outcome.as_str().to_string(),
        tests_discovered: expected_executed,
        candidate_tests_discovered,
        attributed: normalized.attributed,
        duration_ms: proc_res.duration_ms,
        exit_code: proc_res.exit_code,
        stdout_digest: proc_res.stdout.digest.clone(),
        stderr_digest: proc_res.stderr.digest.clone(),
        diagnostic,
    })
}

fn infra_with_diag(proc_res: &ProcessResult, message: &str) -> BunVerifyOutcome {
    let stderr_hint = summarize_stderr(&proc_res.stderr.text);
    let diag = if stderr_hint.is_empty() {
        message.to_string()
    } else {
        format!("{message}; stderr: {stderr_hint}")
    };
    BunVerifyOutcome {
        outcome: "INFRA_ERROR".to_string(),
        tests_discovered: 0,
        candidate_tests_discovered: 0,
        attributed: false,
        duration_ms: proc_res.duration_ms,
        exit_code: proc_res.exit_code,
        stdout_digest: proc_res.stdout.digest.clone(),
        stderr_digest: proc_res.stderr.digest.clone(),
        diagnostic: Some(diag),
    }
}

#[cfg(test)]
mod tests {
    use crate::verify::{VerifyCampaignOptions, verify_campaign_with_diagnostics};
    use assertledger_core::evidence::replay_evidence_manifest;
    use serde_json::json;

    fn bun_available() -> bool {
        std::process::Command::new("bun")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    #[tokio::test]
    async fn bun_test_verify_campaign_end_to_end_verifies_and_replays_cleanly() {
        if !bun_available() {
            return;
        }
        let base = std::env::temp_dir().join(format!(
            "assertledger-bun-verify-e2e-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("src")).expect("mkdir src");
        std::fs::create_dir_all(base.join("tests")).expect("mkdir tests");
        std::fs::write(
            base.join("package.json"),
            r#"{"name":"bun-fixture","type":"module"}"#,
        )
        .expect("write package.json");
        std::fs::write(
            base.join("src/math.ts"),
            "export function add(a: number, b: number): number { return a + b; }\n",
        )
        .expect("write math.ts");
        std::fs::write(
            base.join("tests/base.test.ts"),
            "import { test, expect } from \"bun:test\";\nimport { add } from \"../src/math.ts\";\ntest(\"base smoke\", () => { expect(add(0, 0)).toBe(0); });\n",
        )
        .expect("write base.test.ts");

        let allowlist: Vec<String> = [
            "PATH",
            "Path",
            "PATHEXT",
            "SystemRoot",
            "WINDIR",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "HOME",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let request = json!({
            "schemaVersion": "3.0.0",
            "repository": {
                "root": base.to_string_lossy(),
                "exclude": [".git", "node_modules"]
            },
            "adapter": {
                "kind": "bun-test",
                "executable": "bun",
                "baseTestFiles": ["tests/base.test.ts"]
            },
            "isolation": {
                "kind": "trusted-local",
                "acknowledgedUnsafeExecution": true,
                "environmentAllowlist": allowlist
            },
            "budgets": {
                "timeoutMsPerExecution": 15000,
                "maximumOutputBytes": 65536
            },
            "policy": {
                "policyVersion": "1.0.0",
                "requiredAttempts": 1,
                "minimumTargetWeightPermille": 1000,
                "maximumSelectedCandidates": 1,
                "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
            },
            "candidateRoots": ["tests"],
            "worlds": [
                {
                    "id": "baseline",
                    "kind": "REFERENCE",
                    "required": true,
                    "weight": 0,
                    "provenance": "repository",
                    "files": []
                },
                {
                    "id": "bug-wrong-sum",
                    "kind": "TARGET",
                    "required": true,
                    "weight": 1000,
                    "provenance": "regression",
                    "files": [
                        {
                            "path": "src/math.ts",
                            "content": "export function add(a: number, b: number): number { return a - b; }\n"
                        }
                    ]
                },
                {
                    "id": "neutral-comment",
                    "kind": "NEUTRAL",
                    "required": true,
                    "weight": 0,
                    "provenance": "refactor",
                    "files": [
                        {
                            "path": "src/math.ts",
                            "content": "// comment\nexport function add(a: number, b: number): number { return a + b; }\n"
                        }
                    ]
                }
            ],
            "candidates": [
                {
                    "id": "cand-regression",
                    "files": [
                        {
                            "path": "tests/regression.test.ts",
                            "content": "import { test, expect } from \"bun:test\";\nimport { add } from \"../src/math.ts\";\ntest(\"adds positive numbers\", () => { expect(add(2, 3)).toBe(5); });\n"
                        }
                    ]
                }
            ]
        });

        let (manifest, diagnostics) =
            verify_campaign_with_diagnostics(request, &VerifyCampaignOptions::default())
                .await
                .expect("verify bun-test campaign");
        assert!(
            diagnostics.is_empty(),
            "unexpected infra diagnostics: {diagnostics:?}"
        );
        assert_eq!(
            manifest["decision"]["status"].as_str(),
            Some("VERIFIED"),
            "manifest={}",
            serde_json::to_string_pretty(&manifest).unwrap()
        );
        assert_eq!(manifest["adapter"]["kind"].as_str(), Some("bun-test"));
        let replay = replay_evidence_manifest(&manifest);
        assert!(replay.valid, "replay={replay:?}");

        // Now verify crashing candidate is rejected (NEVER attributed as ASSERTION_FAILURE)
        let crash_req = json!({
            "schemaVersion": "3.0.0",
            "repository": { "root": base.to_string_lossy(), "exclude": [".git", "node_modules"] },
            "adapter": { "kind": "bun-test", "executable": "bun", "baseTestFiles": ["tests/base.test.ts"] },
            "isolation": {
                "kind": "trusted-local",
                "acknowledgedUnsafeExecution": true,
                "environmentAllowlist": ["PATH", "Path", "SystemRoot", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE"]
            },
            "budgets": { "timeoutMsPerExecution": 15000, "maximumOutputBytes": 65536 },
            "policy": {
                "policyVersion": "1.0.0",
                "requiredAttempts": 1,
                "minimumTargetWeightPermille": 1000,
                "maximumSelectedCandidates": 1,
                "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
            },
            "candidateRoots": ["tests"],
            "worlds": [
                { "id": "baseline", "kind": "REFERENCE", "required": true, "weight": 0, "provenance": "repository", "files": [] },
                { "id": "bug", "kind": "TARGET", "required": true, "weight": 1000, "provenance": "regression", "files": [{ "path": "src/math.ts", "content": "export function add(a: number, b: number): number { return a - b; }\n" }] },
                { "id": "neutral", "kind": "NEUTRAL", "required": true, "weight": 0, "provenance": "refactor", "files": [] }
            ],
            "candidates": [
                {
                    "id": "cand-crash",
                    "files": [
                        {
                            "path": "tests/crash.test.ts",
                            "content": "import { test, expect } from \"bun:test\";\nimport { add } from \"../src/math.ts\";\ntest(\"throws generic error on bug\", () => { if (add(2, 3) !== 5) throw new TypeError(\"boom\"); expect(1).toBe(1); });\n"
                        }
                    ]
                }
            ]
        });
        let (crash_manifest, _) =
            verify_campaign_with_diagnostics(crash_req, &VerifyCampaignOptions::default())
                .await
                .expect("verify crash campaign");
        assert_ne!(
            crash_manifest["decision"]["status"].as_str(),
            Some("VERIFIED")
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn bun_test_missing_executable_emits_actionable_infra_diagnostic() {
        let base = std::env::temp_dir().join(format!(
            "assertledger-bun-missing-exec-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("tests")).expect("mkdir tests");
        std::fs::write(
            base.join("tests/base.test.ts"),
            "import { test, expect } from \"bun:test\"; test(\"x\", () => expect(1).toBe(1));\n",
        )
        .expect("write test");

        let req = json!({
            "schemaVersion": "3.0.0",
            "repository": { "root": base.to_string_lossy(), "exclude": [".git"] },
            "adapter": {
                "kind": "bun-test",
                "executable": "definitely-nonexistent-bun-binary-xyz",
                "baseTestFiles": ["tests/base.test.ts"]
            },
            "isolation": {
                "kind": "trusted-local",
                "acknowledgedUnsafeExecution": true,
                "environmentAllowlist": ["PATH"]
            },
            "budgets": { "timeoutMsPerExecution": 5000, "maximumOutputBytes": 65536 },
            "policy": {
                "policyVersion": "1.0.0",
                "requiredAttempts": 1,
                "minimumTargetWeightPermille": 1000,
                "maximumSelectedCandidates": 1,
                "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
            },
            "candidateRoots": ["tests"],
            "worlds": [
                { "id": "baseline", "kind": "REFERENCE", "required": true, "weight": 0, "provenance": "repository", "files": [] },
                { "id": "bug", "kind": "TARGET", "required": true, "weight": 1000, "provenance": "regression", "files": [] },
                { "id": "neutral", "kind": "NEUTRAL", "required": true, "weight": 0, "provenance": "refactor", "files": [] }
            ],
            "candidates": [
                {
                    "id": "cand-missing",
                    "files": [
                        {
                            "path": "tests/missing.test.ts",
                            "content": "import { test, expect } from \"bun:test\"; test(\"m\", () => expect(1).toBe(1));\n"
                        }
                    ]
                }
            ]
        });

        let (manifest, diagnostics) =
            verify_campaign_with_diagnostics(req, &VerifyCampaignOptions::default())
                .await
                .expect("run with missing executable");
        assert_eq!(
            manifest["decision"]["status"].as_str(),
            Some("INCONCLUSIVE")
        );
        assert!(
            !diagnostics.is_empty(),
            "INFRA_ERROR must produce explicit diagnostic"
        );
        assert!(
            diagnostics[0].contains("definitely-nonexistent-bun-binary-xyz"),
            "diagnostic should name executable: {:?}",
            diagnostics
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn bun_test_rejects_getter_crash_preserves_done_callbacks_and_supports_assert_same_and_async_node_assert()
     {
        // UTF-8 safe truncation must never panic on multibyte characters around byte 240.
        let multibyte = "é".repeat(300);
        let summary = super::summarize_stderr(&multibyte);
        assert!(summary.ends_with("..."));

        if !bun_available() {
            return;
        }
        let base = std::env::temp_dir().join(format!(
            "assertledger-bun-review-fixes-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let run_dir = base.join("run");
        std::fs::create_dir_all(base.join("tests")).expect("mkdir tests");
        std::fs::create_dir_all(&run_dir).expect("mkdir run");

        let mut env = indexmap::IndexMap::new();
        for key in [
            "PATH",
            "Path",
            "PATHEXT",
            "SystemRoot",
            "WINDIR",
            "TEMP",
            "TMP",
            "HOME",
            "USERPROFILE",
        ] {
            if let Ok(v) = std::env::var(key) {
                env.insert(key.to_string(), v);
            }
        }

        std::fs::write(
            base.join("tests/base.test.ts"),
            "import { test, expect } from \"bun:test\";\ntest(\"ok\", () => { expect(1).toBe(1); });\n",
        )
        .unwrap();

        // 1. Throwing getter inside expect(...).toEqual(...) MUST NOT be attributed as ASSERTION_FAILURE!
        std::fs::write(
            base.join("tests/getter-crash.test.ts"),
            "import { test, expect } from \"bun:test\";\ntest(\"getter crash\", () => { expect({ get x() { throw new Error(\"expect(fake)\"); } }).toEqual({ x: 1 }); });\n",
        )
        .unwrap();
        let getter_res = super::execute_bun_test_observation(
            "bun",
            &["tests/base.test.ts".to_string()],
            &["tests/getter-crash.test.ts".to_string()],
            true,
            &base,
            &run_dir,
            &env,
            15_000,
            65_536,
        )
        .await
        .expect("run getter crash");
        assert_eq!(
            getter_res.outcome, "PROCESS_CRASH",
            "getter crash must be PROCESS_CRASH: {getter_res:?}"
        );
        assert!(!getter_res.attributed);

        // 2. Callback-style done(err) test MUST NOT be recorded as PASS!
        std::fs::write(
            base.join("tests/done-fail.test.ts"),
            "import { test } from \"bun:test\";\ntest(\"done fail\", (done) => { setTimeout(() => done(new Error(\"late\")), 10); });\n",
        )
        .unwrap();
        let done_res = super::execute_bun_test_observation(
            "bun",
            &["tests/done-fail.test.ts".to_string()],
            &[],
            false,
            &base,
            &run_dir,
            &env,
            15_000,
            65_536,
        )
        .await
        .expect("run done-fail");
        assert_ne!(
            done_res.outcome, "PASS",
            "failing done(err) test must never PASS: {done_res:?}"
        );

        // 3. Documented `assertledger/bun` assertSame helper is available and attributed!
        std::fs::write(
            base.join("tests/assert-same.test.ts"),
            "import { test } from \"bun:test\";\nimport { assertSame } from \"assertledger/bun\";\ntest(\"assertSame\", () => { assertSame(1, 2); });\n",
        )
        .unwrap();
        let same_res = super::execute_bun_test_observation(
            "bun",
            &["tests/base.test.ts".to_string()],
            &["tests/assert-same.test.ts".to_string()],
            true,
            &base,
            &run_dir,
            &env,
            15_000,
            65_536,
        )
        .await
        .expect("run assertSame");
        assert_eq!(same_res.outcome, "ASSERTION_FAILURE", "{same_res:?}");
        assert!(same_res.attributed);

        // 4. Async node:assert/strict assert.rejects failure is attributed as ASSERTION_FAILURE!
        std::fs::write(
            base.join("tests/async-assert.test.ts"),
            "import { test } from \"bun:test\";\nimport assert from \"node:assert/strict\";\ntest(\"async rejects\", async () => { await assert.rejects(Promise.resolve(42)); });\n",
        )
        .unwrap();
        let async_res = super::execute_bun_test_observation(
            "bun",
            &["tests/base.test.ts".to_string()],
            &["tests/async-assert.test.ts".to_string()],
            true,
            &base,
            &run_dir,
            &env,
            15_000,
            65_536,
        )
        .await
        .expect("run async assert.rejects");
        assert_eq!(async_res.outcome, "ASSERTION_FAILURE", "{async_res:?}");
        assert!(async_res.attributed);

        // 5. Parameterized test.each preserves table arguments and passes cleanly!
        std::fs::write(
            base.join("tests/each.test.ts"),
            "import { test, expect } from \"bun:test\";\ntest.each([1, 2])(\"num %i\", (v) => { expect(typeof v).toBe(\"number\"); });\n",
        )
        .unwrap();
        let each_res = super::execute_bun_test_observation(
            "bun",
            &["tests/each.test.ts".to_string()],
            &[],
            false,
            &base,
            &run_dir,
            &env,
            15_000,
            65_536,
        )
        .await
        .expect("run test.each");
        assert_eq!(
            each_res.outcome, "PASS",
            "test.each must pass: {each_res:?}"
        );
        assert_eq!(each_res.tests_discovered, 2);

        // 6. Callback-style beforeEach(done => ...) failure is NOT masked as PASS!
        std::fs::write(
            base.join("tests/hook-done-fail.test.ts"),
            "import { test, beforeEach, expect } from \"bun:test\";\nbeforeEach((done) => { setTimeout(() => done(new Error(\"setup failed\")), 10); });\ntest(\"body\", () => { expect(1).toBe(1); });\n",
        )
        .unwrap();
        let hook_res = super::execute_bun_test_observation(
            "bun",
            &["tests/hook-done-fail.test.ts".to_string()],
            &[],
            false,
            &base,
            &run_dir,
            &env,
            15_000,
            65_536,
        )
        .await
        .expect("run beforeEach done fail");
        assert_ne!(
            hook_res.outcome, "PASS",
            "failing beforeEach(done) must never PASS: {hook_res:?}"
        );

        // 7. Mixed candidate: one file has assertion failure AND second file has collection error
        //    MUST be rejected as COLLECTION_FAILURE (never attributed ASSERTION_FAILURE)!
        std::fs::write(
            base.join("tests/cand-assert.test.ts"),
            "import { test, expect } from \"bun:test\";\ntest(\"fails\", () => { expect(1).toBe(2); });\n",
        )
        .unwrap();
        std::fs::write(
            base.join("tests/cand-broken-import.test.ts"),
            "import { missing } from \"./does-not-exist-xyz\";\nexport const x = missing;\n",
        )
        .unwrap();
        let mixed_res = super::execute_bun_test_observation(
            "bun",
            &["tests/base.test.ts".to_string()],
            &[
                "tests/cand-assert.test.ts".to_string(),
                "tests/cand-broken-import.test.ts".to_string(),
            ],
            true,
            &base,
            &run_dir,
            &env,
            15_000,
            65_536,
        )
        .await
        .expect("run mixed assertion + collection error");
        assert_eq!(
            mixed_res.outcome, "COLLECTION_FAILURE",
            "mixed assertion + collection error must be COLLECTION_FAILURE: {mixed_res:?}"
        );
        assert!(!mixed_res.attributed);

        let _ = std::fs::remove_dir_all(&base);
    }
}
