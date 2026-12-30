//! Native fail-closed `vitest` verification adapter runner (Windows, macOS, Linux).
//!
//! Safety & integrity invariants:
//! - Strictly argv-only (`vitest run --reporter=json --reporter=<controlled-meta-reporter> --outputFile=...`
//!   or `node <vitest.mjs> ...`), never spawns a shell or `.cmd` shim.
//! - Attaches a run-scoped controlled Vitest reporter (`assertledger-vitest-reporter.mjs`) that
//!   inspects Vitest's structured `TestError` objects directly (in both `onFinished(files, errors)`
//!   for Vitest v1-v3 and `onTestRunEnd(testModules, unhandledErrors)` for Vitest v3-v4):
//!   1. Captures runner-level `unhandledErrors` (which Vitest's built-in JSON reporter drops).
//!   2. Records descriptive structured `TestError` metadata (`name === "AssertionError"` and
//!      Chai/Vitest/Node assertion fields) as a secondary guard (NEVER sole authentication).
//!   3. Extracts exact `(file, line, column)` top user-code stack frame coordinates strictly from
//!      Vitest's runner-parsed `err.stacks` array (NEVER by regex-scanning `error.message`),
//!      which Rust then independently authenticates against the declared candidate file's exact
//!      source call site (`expect(...)` / `assert(...)` / `assert.<fn>(...)`) plus candidate and
//!      workspace anti-shadowing checks — rejecting forged `Object.assign(new TypeError(...),
//!      { name: "AssertionError", showDiff: false })` throws, production-code assertions, and
//!      shadowed `expect`/`assert` bindings.
//! - Inspects suite-level `message` errors unconditionally (even when `assertionResults` is
//!   non-empty, e.g. failing `afterAll` hooks alongside an assertion failure) and fails closed.
//! - Module load / transform / syntax failures map to `COMPILE_FAILURE` / `COLLECTION_FAILURE`
//!   (unattributed).
//! - Runtime crashes map to `PROCESS_CRASH` (unattributed) — NEVER `ASSERTION_FAILURE`.

use crate::container::{ContainerBackend, ContainerExecution, run_container_execution};
#[cfg(test)]
use crate::js_guard::source_patches_global_js_assertion_api;
use crate::js_guard::{
    source_site_is_js_assertion_call_for_path, workspace_shadows_js_assertion_api,
};
use crate::process::{CapturedOutput, ProcessInput, ProcessOutcome, ProcessResult, run_process};
use assertledger_engine::adapters::runtime_facts::{
    RUNTIME_FACTS_VERSION, RuntimeFacts, normalize_runtime_facts,
};
use assertledger_engine::container::{
    CONTAINER_ASSET_DIRECTORY, CONTAINER_OUT_DIR, CONTAINER_WORKSPACE, ContainerAsset,
};
use indexmap::IndexMap;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;

const CONTROLLED_REPORT_MAXIMUM_BYTES: usize = 8 * 1024 * 1024;
const CONTROLLED_META_MAXIMUM_BYTES: usize = 512 * 1024;

/// Controlled Node ESM preload loaded via `node --import <file-url>` before `vitest.mjs`
/// (and inherited automatically by Node worker threads and forked child processes).
/// Freezes Node's built-in `node:assert` / `node:assert/strict` namespaces before any
/// workspace or candidate code runs so mutating `assert.equal` or `check.equal` via any
/// alias or re-export fails immediately with `TypeError`.
const VITEST_FREEZE_PRELOAD_SOURCE: &str = r#"import nodeAssert from "node:assert";
import nodeAssertStrict from "node:assert/strict";
try { Object.freeze(nodeAssertStrict); } catch {}
try { Object.freeze(nodeAssert); } catch {}
try { if (nodeAssert && nodeAssert.strict) Object.freeze(nodeAssert.strict); } catch {}
"#;

const VITEST_META_REPORTER_SOURCE: &str = r#"import { writeFileSync } from "node:fs";
import { types as utilTypes } from "node:util";
const outPath = process.env.ASSERTLEDGER_VITEST_META_FILE;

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

function isStructuredAssertionError(err) {
  if (!err || typeof err !== "object") return false;
  if (hasProxyInChain(err)) return false;
  if (err.name !== "AssertionError" && err.name !== "ChaiAssertionError") return false;
  if (err.code === "ERR_ASSERTION") return true;
  if (typeof err.showDiff === "boolean") return true;
  if (
    Object.prototype.hasOwnProperty.call(err, "actual") &&
    Object.prototype.hasOwnProperty.call(err, "expected")
  ) {
    return true;
  }
  if (typeof err.operator === "string" && err.operator.length > 0) return true;
  return false;
}

function extractUserFrameFromV8Stack(err) {
  if (typeof err?.stack !== "string" || err.stack.length === 0) return null;
  let body = err.stack;
  if (typeof err.message === "string" && err.message.length > 0) {
    const idx = body.indexOf(err.message);
    if (idx >= 0) {
      body = body.slice(idx + err.message.length);
    }
  } else {
    const nl = body.indexOf("\n");
    if (nl >= 0) {
      body = body.slice(nl + 1);
    }
  }
  for (const rawLine of body.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed.startsWith("at ")) continue;
    if (
      trimmed.includes("node:") ||
      trimmed.includes("node_modules/") ||
      trimmed.includes("node_modules\\")
    ) {
      continue;
    }
    let loc = trimmed.slice(3).trim();
    if (loc.startsWith("async ")) {
      loc = loc.slice("async ".length).trim();
    }
    if (loc.endsWith(")")) {
      // Named V8 frame: `at <fnName> (<file>:<line>:<col>)`.
      // Balance parentheses from the end so paths containing parentheses like
      // `/tmp/project (copy)/tests/a.test.ts:5:25` are preserved intact.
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
          continue;
        }
      }
    }
    const m = loc.match(/^(.*):(\d+):(\d+)$/);
    if (!m) continue;
    let file = m[1].trim();
    const line = Number(m[2]);
    const column = Number(m[3]);
    if (!file || !Number.isFinite(line) || !Number.isFinite(column) || line <= 0 || column <= 0) {
      continue;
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
    return { file, line, column };
  }
  return null;
}

function topUserFrameFromStacks(err) {
  if (!err || typeof err !== "object" || hasProxyInChain(err)) return null;
  if (typeof err?.stack !== "string" || err.stack.length === 0) return null;
  if (err.stacks !== undefined && hasProxyInChain(err.stacks)) return null;
  const stacks = Array.isArray(err?.stacks) ? err.stacks : [];
  for (const frame of stacks) {
    if (hasProxyInChain(frame)) return null;
    const file = typeof frame?.file === "string" ? frame.file : "";
    if (!file) continue;
    if (file.startsWith("node:") || file.includes("node_modules/") || file.includes("node_modules\\")) {
      continue;
    }
    const line = typeof frame?.line === "number" ? frame.line : 0;
    const column = typeof frame?.column === "number" ? frame.column : 0;
    if (line > 0) {
      // Cross-check `err.stacks` against `err.stack` so an injected `err.stacks` array alone
      // without a matching stack trace line cannot authenticate a forged frame.
      const v8Frame = extractUserFrameFromV8Stack(err);
      if (v8Frame !== null && v8Frame.line !== line) {
        return null;
      }
      return { file, line, column };
    }
  }
  // Vitest v3+ `TestCase.result().errors` omits `err.stacks` and provides source-mapped V8 frames
  // directly in `err.stack`. Parse only frames strictly after `err.message` so message text cannot
  // forge a stack line.
  if (stacks.length === 0) {
    return extractUserFrameFromV8Stack(err);
  }
  return null;
}

function recordFailedTest(byFile, filePath, errors) {
  if (!filePath) return;
  const errList = Array.isArray(errors) ? errors : [];
  const allStructured =
    errList.length > 0 && errList.every((e) => isStructuredAssertionError(e));
  const frameLocations = [];
  let allHaveFrames = errList.length > 0;
  for (const e of errList) {
    const frame = topUserFrameFromStacks(e);
    if (!frame || frame.column <= 0) {
      allHaveFrames = false;
    } else {
      frameLocations.push({
        file: frame.file,
        line: frame.line,
        column: frame.column,
      });
    }
  }
  if (!byFile[filePath]) byFile[filePath] = [];
  byFile[filePath].push({
    allStructuredAssertions: allStructured,
    allHaveUserFrames: allHaveFrames,
    frameLocations,
  });
}

function walkLegacyTasks(tasks, filePath, byFile) {
  if (!Array.isArray(tasks)) return;
  for (const task of tasks) {
    if (!task || typeof task !== "object") continue;
    if (task.type === "test" && task.result?.state === "fail") {
      recordFailedTest(byFile, filePath, task.result.errors);
    }
    if (Array.isArray(task.tasks)) {
      walkLegacyTasks(task.tasks, filePath, byFile);
    }
  }
}

export default class AssertLedgerVitestReporter {
  constructor() {
    this.unhandledCount = 0;
    this.failedByFile = {};
  }
  onFinished(files, errors) {
    if (Array.isArray(errors) && errors.length > 0) {
      this.unhandledCount = Math.max(this.unhandledCount, errors.length);
    }
    if (Array.isArray(files)) {
      const next = {};
      for (const f of files) {
        const fp = f?.filepath || f?.name || "";
        walkLegacyTasks(f?.tasks, fp, next);
      }
      if (Object.keys(next).length > 0) {
        this.failedByFile = next;
      }
    }
    this._flush();
  }
  onTestRunEnd(testModules, unhandledErrors) {
    if (Array.isArray(unhandledErrors) && unhandledErrors.length > 0) {
      this.unhandledCount = Math.max(this.unhandledCount, unhandledErrors.length);
    }
    if (Array.isArray(testModules)) {
      const next = {};
      for (const mod of testModules) {
        const fp = mod?.moduleId || mod?.filepath || mod?.name || "";
        const children =
          typeof mod?.children?.allTests === "function"
            ? Array.from(mod.children.allTests())
            : Array.isArray(mod?.failedTests)
              ? mod.failedTests
              : [];
        for (const tc of children) {
          const res = typeof tc?.result === "function" ? tc.result() : tc?.result;
          if (res?.state === "failed" || res?.state === "fail") {
            recordFailedTest(next, fp, res.errors);
          }
        }
      }
      if (Object.keys(next).length > 0) {
        this.failedByFile = next;
      }
    }
    this._flush();
  }
  _flush() {
    if (outPath) {
      writeFileSync(
        outPath,
        JSON.stringify({
          reporterRan: true,
          unhandledErrorCount: this.unhandledCount,
          failedByFile: this.failedByFile,
        })
      );
    }
  }
}
"#;

#[derive(Debug, Clone)]
pub struct VitestVerifyOutcome {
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
struct ReporterFrameLocation {
    file: String,
    line: usize,
    column: usize,
}

#[derive(Debug, Clone)]
struct ReporterFailedTest {
    all_structured_assertions: bool,
    all_have_user_frames: bool,
    frame_locations: Vec<ReporterFrameLocation>,
}

#[derive(Debug, Clone, Default)]
struct ReporterMeta {
    unhandled_error_count: u64,
    failed_by_file: HashMap<String, Vec<ReporterFailedTest>>,
}

fn summarize_text(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let joined = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(3)
        .collect::<Vec<_>>()
        .join(" | ");
    let mut out = String::new();
    let mut chars = joined.chars();
    for ch in chars.by_ref().take(240) {
        out.push(ch);
    }
    if chars.next().is_some() {
        out.push_str("...");
    }
    out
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
                if p_low.starts_with(&w_low) && p_str.is_char_boundary(w_low.len()) {
                    p_str[w_low.len()..].to_string()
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

#[cfg(test)]
fn normalize_path_key(path: &Path, workspace: &Path) -> Option<String> {
    normalize_path_key_with_case(path, workspace, cfg!(windows))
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

fn is_vitest_compile_error(message: &str) -> bool {
    message.contains("SyntaxError")
        || message.contains("Transform failed")
        || message.contains("Unexpected token")
        || message.contains("Parse error")
}

fn stderr_indicates_unhandled_error(stderr: &str) -> bool {
    stderr.contains("Unhandled Rejection")
        || stderr.contains("Unhandled Error")
        || stderr.contains("Unhandled Errors")
}

/// Checks the thrown error header line in Vitest JSON `failureMessages` as a secondary
/// consistency guard (independent assertion provenance comes from Vitest's runner-parsed
/// `err.stacks` `(file, line, column)` verified against the candidate source call site plus
/// candidate/workspace anti-shadowing checks).
fn failure_message_headers_are_assertions(failure_messages: &[String]) -> bool {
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
        "Error:",
        "Unhandled Error",
        "Test timed out",
    ];
    for msg in failure_messages {
        let Some(first_line) = msg.lines().map(str::trim).find(|l| !l.is_empty()) else {
            return false;
        };
        if crash_prefixes.iter().any(|p| first_line.starts_with(p)) {
            return false;
        }
        let is_assertion = first_line.starts_with("AssertionError")
            || first_line.starts_with("ChaiAssertionError")
            || first_line.contains("AssertionError [ERR_ASSERTION]");
        if !is_assertion {
            return false;
        }
    }
    true
}

#[cfg(test)]
fn parse_reporter_meta(raw: &Value, workspace: &Path) -> Option<ReporterMeta> {
    parse_reporter_meta_with_case(raw, workspace, cfg!(windows))
}

fn parse_reporter_meta_with_case(
    raw: &Value,
    workspace: &Path,
    case_insensitive: bool,
) -> Option<ReporterMeta> {
    let obj = raw.as_object()?;
    if obj.get("reporterRan").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let unhandled_error_count = obj.get("unhandledErrorCount").and_then(Value::as_u64)?;
    let mut failed_by_file: HashMap<String, Vec<ReporterFailedTest>> = HashMap::new();
    if let Some(map) = obj.get("failedByFile").and_then(Value::as_object) {
        for (raw_file, arr_val) in map {
            let key = canonical_rel_key_with_case(raw_file, workspace, case_insensitive);
            let mut items = Vec::new();
            if let Some(arr) = arr_val.as_array() {
                for item in arr {
                    let all_structured = item
                        .get("allStructuredAssertions")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let all_frames = item
                        .get("allHaveUserFrames")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let frame_locations: Vec<ReporterFrameLocation> = item
                        .get("frameLocations")
                        .and_then(Value::as_array)
                        .map(|farr| {
                            farr.iter()
                                .filter_map(|loc| {
                                    let file = loc.get("file").and_then(Value::as_str)?;
                                    let line =
                                        usize::try_from(loc.get("line").and_then(Value::as_u64)?)
                                            .ok()?;
                                    let column =
                                        usize::try_from(loc.get("column").and_then(Value::as_u64)?)
                                            .ok()?;
                                    if line == 0 || column == 0 {
                                        return None;
                                    }
                                    Some(ReporterFrameLocation {
                                        file: canonical_rel_key_with_case(
                                            file,
                                            workspace,
                                            case_insensitive,
                                        ),
                                        line,
                                        column,
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    items.push(ReporterFailedTest {
                        all_structured_assertions: all_structured,
                        all_have_user_frames: all_frames,
                        frame_locations,
                    });
                }
            }
            failed_by_file.insert(key, items);
        }
    }
    Some(ReporterMeta {
        unhandled_error_count,
        failed_by_file,
    })
}

fn path_to_file_url(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let encoded: String = raw
        .chars()
        .map(|c| match c {
            '%' => "%25".to_string(),
            ' ' => "%20".to_string(),
            '#' => "%23".to_string(),
            '?' => "%3F".to_string(),
            other => other.to_string(),
        })
        .collect();
    if encoded.starts_with('/') {
        format!("file://{encoded}")
    } else {
        format!("file:///{encoded}")
    }
}

/// RAII guard that removes ONLY the synthetic links and real directories created by
/// `mount_vitest_node_modules` inside the temporary execution workspace (NEVER calling
/// `remove_dir_all` on any symlink or NTFS junction, so the host repository's `node_modules`
/// can never be traversed or modified).
struct MountedNodeModulesGuard {
    created_links: Vec<std::path::PathBuf>,
    created_dirs: Vec<std::path::PathBuf>,
}

impl Drop for MountedNodeModulesGuard {
    fn drop(&mut self) {
        for link in self.created_links.iter().rev() {
            if std::fs::symlink_metadata(link).is_ok() {
                #[cfg(windows)]
                {
                    if std::fs::remove_dir(link).is_err() {
                        let _ = std::fs::remove_file(link);
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = std::fs::remove_file(link);
                }
            }
        }
        for dir in self.created_dirs.iter().rev() {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

fn create_dir_link(target: &Path, link_path: &Path) -> bool {
    if std::fs::symlink_metadata(link_path).is_ok() {
        return false;
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link_path).is_ok()
    }
    #[cfg(windows)]
    {
        let is_file = std::fs::metadata(target).is_ok_and(|m| m.is_file());
        if is_file {
            if std::os::windows::fs::symlink_file(target, link_path).is_ok() {
                return true;
            }
            return std::fs::hard_link(target, link_path).is_ok();
        }
        if std::os::windows::fs::symlink_dir(target, link_path).is_ok() {
            return true;
        }
        // On Windows without Admin/Developer Mode, NTFS directory junctions work unprivileged via
        // Node's built-in `fs.symlinkSync(target, path, 'junction')` (argv-only, zero shell).
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ok = std::process::Command::new("node")
            .args([
                "-e",
                "require('node:fs').symlinkSync(process.argv[1], process.argv[2], 'junction')",
            ])
            .arg(target)
            .arg(link_path)
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .is_ok_and(|s| s.success());
        ok && std::fs::symlink_metadata(link_path).is_ok()
    }
}

/// If `entry_path` is a symlink/junction pointing to a local workspace package inside
/// `canonical_repo_root` (outside `node_modules`) whose corresponding path exists in
/// `canonical_workspace`, returns that redirected snapshot path so monorepo imports
/// (e.g. `@demo/lib`) always resolve against the overlaid execution snapshot instead of
/// leaking back into the live checkout.
fn resolve_redirected_workspace_package(
    entry_path: &Path,
    canonical_repo_root: &Path,
    canonical_workspace: &Path,
) -> Option<std::path::PathBuf> {
    let meta = std::fs::symlink_metadata(entry_path).ok()?;
    if !assertledger_engine::scan::is_symlink_or_reparse_dir(&meta) {
        return None;
    }
    let resolved = assertledger_engine::common::node_realpath(entry_path).ok()?;
    let rel = resolved.strip_prefix(canonical_repo_root).ok()?;
    if rel
        .components()
        .any(|c| c.as_os_str().eq_ignore_ascii_case("node_modules"))
    {
        return None;
    }
    let redirected = canonical_workspace.join(rel);
    if redirected.exists() {
        Some(redirected)
    } else {
        None
    }
}

fn dir_contains_redirectable_workspace_pkg(
    dir: &Path,
    canonical_repo_root: &Path,
    canonical_workspace: &Path,
    check_scopes: bool,
) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if resolve_redirected_workspace_package(&path, canonical_repo_root, canonical_workspace)
            .is_some()
        {
            return true;
        }
        if check_scopes
            && name_str.starts_with('@')
            && std::fs::symlink_metadata(&path).is_ok_and(|m| {
                m.is_dir() && !assertledger_engine::scan::is_symlink_or_reparse_dir(&m)
            })
            && dir_contains_redirectable_workspace_pkg(
                &path,
                canonical_repo_root,
                canonical_workspace,
                false,
            )
        {
            return true;
        }
    }
    false
}

fn mount_node_modules_view(
    src_node_modules: &Path,
    dst_node_modules: &Path,
    canonical_repo_root: &Path,
    canonical_workspace: &Path,
    guard: &mut MountedNodeModulesGuard,
) {
    if std::fs::symlink_metadata(dst_node_modules).is_ok() {
        return;
    }
    // Fast path: when no local workspace-package symlinks need redirection into the snapshot,
    // a single directory link avoids recreating per-entry links.
    if !dir_contains_redirectable_workspace_pkg(
        src_node_modules,
        canonical_repo_root,
        canonical_workspace,
        true,
    ) {
        if create_dir_link(src_node_modules, dst_node_modules) {
            guard.created_links.push(dst_node_modules.to_path_buf());
        }
        return;
    }

    if std::fs::create_dir(dst_node_modules).is_err() {
        return;
    }
    guard.created_dirs.push(dst_node_modules.to_path_buf());
    let Ok(entries) = std::fs::read_dir(src_node_modules) else {
        return;
    };
    for entry in entries.flatten() {
        let src_entry = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let dst_entry = dst_node_modules.join(&name);
        if name_str.starts_with('@')
            && std::fs::symlink_metadata(&src_entry).is_ok_and(|m| {
                m.is_dir() && !assertledger_engine::scan::is_symlink_or_reparse_dir(&m)
            })
            && dir_contains_redirectable_workspace_pkg(
                &src_entry,
                canonical_repo_root,
                canonical_workspace,
                false,
            )
        {
            if std::fs::create_dir(&dst_entry).is_err() {
                continue;
            }
            guard.created_dirs.push(dst_entry.clone());
            if let Ok(scoped_entries) = std::fs::read_dir(&src_entry) {
                for scoped in scoped_entries.flatten() {
                    let s_src = scoped.path();
                    let s_dst = dst_entry.join(scoped.file_name());
                    let target = resolve_redirected_workspace_package(
                        &s_src,
                        canonical_repo_root,
                        canonical_workspace,
                    )
                    .unwrap_or(s_src);
                    if create_dir_link(&target, &s_dst) {
                        guard.created_links.push(s_dst);
                    }
                }
            }
            continue;
        }
        let target = resolve_redirected_workspace_package(
            &src_entry,
            canonical_repo_root,
            canonical_workspace,
        )
        .unwrap_or(src_entry);
        if create_dir_link(&target, &dst_entry) {
            guard.created_links.push(dst_entry);
        }
    }
}

fn find_vitest_node_modules(repo_root: &Path) -> Option<std::path::PathBuf> {
    let direct = repo_root.join("node_modules");
    if direct.is_dir() {
        return Some(direct);
    }
    // Support pnpm/npm monorepo subpackages: walk up to 4 ancestors only when a workspace root
    // marker is present alongside `node_modules`.
    let mut cur = repo_root.parent();
    for _ in 0..4 {
        let Some(parent) = cur else {
            break;
        };
        let nm = parent.join("node_modules");
        if nm.is_dir()
            && (parent.join("pnpm-workspace.yaml").is_file()
                || parent.join("package.json").is_file())
        {
            return Some(nm);
        }
        cur = parent.parent();
    }
    None
}

fn mount_vitest_node_modules(
    repo_root: &Path,
    repo_node_modules: &Path,
    workspace: &Path,
) -> MountedNodeModulesGuard {
    let mut guard = MountedNodeModulesGuard {
        created_links: Vec::new(),
        created_dirs: Vec::new(),
    };
    let canonical_repo_root = assertledger_engine::common::node_realpath(repo_root)
        .unwrap_or_else(|_| repo_root.to_path_buf());
    let canonical_workspace = assertledger_engine::common::node_realpath(workspace)
        .unwrap_or_else(|_| workspace.to_path_buf());
    let root_dst = canonical_workspace.join("node_modules");
    mount_node_modules_view(
        repo_node_modules,
        &root_dst,
        &canonical_repo_root,
        &canonical_workspace,
        &mut guard,
    );
    // Also mount subpackage `node_modules` directories (e.g. pnpm `packages/app/node_modules`)
    // for workspace packages copied into `canonical_workspace`, redirecting any local workspace
    // package links into the snapshot.
    let mut stack = vec![canonical_workspace.clone()];
    let mut mounted_subpackages = 0usize;
    while let Some(dir) = stack.pop() {
        if mounted_subpackages >= 32 {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if matches!(
                name_str.as_ref(),
                "node_modules" | ".git" | "target" | "dist" | "build" | ".assertledger"
            ) {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if assertledger_engine::scan::is_symlink_or_reparse_dir(&meta) || !meta.is_dir() {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(&canonical_workspace)
                && !rel.as_os_str().is_empty()
            {
                let sub_repo_nm = canonical_repo_root.join(rel).join("node_modules");
                if path.join("package.json").is_file() && sub_repo_nm.is_dir() {
                    let sub_dst_nm = path.join("node_modules");
                    mount_node_modules_view(
                        &sub_repo_nm,
                        &sub_dst_nm,
                        &canonical_repo_root,
                        &canonical_workspace,
                        &mut guard,
                    );
                    mounted_subpackages += 1;
                }
                if rel.components().count() < 3 {
                    stack.push(path);
                }
            }
        }
    }
    guard
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_vitest_observation(
    adapter_exec: &str,
    base_test_files: &[String],
    config_path: Option<&str>,
    cand_files: &[Value],
    has_candidate: bool,
    repo_root: &Path,
    workspace: &Path,
    run_dir: &Path,
    env_map: &IndexMap<String, String>,
    timeout_ms: u64,
    max_output_bytes: usize,
) -> Result<VitestVerifyOutcome, String> {
    execute_vitest_observation_with_backend(
        adapter_exec,
        base_test_files,
        config_path,
        cand_files,
        has_candidate,
        repo_root,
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
pub async fn execute_vitest_observation_with_backend(
    adapter_exec: &str,
    base_test_files: &[String],
    config_path: Option<&str>,
    cand_files: &[Value],
    has_candidate: bool,
    repo_root: &Path,
    workspace: &Path,
    run_dir: &Path,
    env_map: &IndexMap<String, String>,
    timeout_ms: u64,
    max_output_bytes: usize,
    container_backend: Option<&ContainerBackend>,
) -> Result<VitestVerifyOutcome, String> {
    let cand_rel_paths: Vec<String> = cand_files
        .iter()
        .filter_map(|f| f.get("path").and_then(Value::as_str).map(String::from))
        .collect();
    let mut test_files: Vec<String> = base_test_files.to_vec();
    for p in &cand_rel_paths {
        if !test_files.contains(p) {
            test_files.push(p.clone());
        }
    }
    if test_files.is_empty() {
        return Ok(VitestVerifyOutcome {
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

    let safe_cfg = match config_path {
        Some(cfg) => {
            let safe =
                assertledger_engine::common::assert_safe_relative_path(cfg, &[".".to_string()])?;
            if safe.starts_with('-') {
                return Err("VITEST_CONFIG_PATH_INVALID".to_string());
            }
            Some(safe)
        }
        None => None,
    };
    let mut normalized_test_files = Vec::with_capacity(test_files.len());
    for file in &test_files {
        let norm = file.replace('\\', "/");
        if norm.starts_with('-') {
            return Err("VITEST_TEST_FILE_INVALID".to_string());
        }
        normalized_test_files.push(norm);
    }

    let canonical_workspace = assertledger_engine::common::node_realpath(workspace)
        .unwrap_or_else(|_| workspace.to_path_buf());
    let is_container = container_backend.is_some();

    let (
        resolved_exec,
        proc_res,
        container_report_bytes,
        container_meta_bytes,
        local_report_path,
        local_meta_path,
    ) = if let Some(backend) = container_backend {
        const VITEST_REPORT_NAME: &str = "vitest-report.json";
        const VITEST_META_NAME: &str = "vitest-meta.json";
        const VITEST_REPORTER_ASSET: &str = "assertledger-vitest-reporter.mjs";
        const VITEST_PRELOAD_ASSET: &str = "assertledger-vitest-preload.mjs";

        let mut args = vec![
            "run".to_string(),
            "--reporter=json".to_string(),
            format!("--reporter={CONTAINER_ASSET_DIRECTORY}/{VITEST_REPORTER_ASSET}"),
            format!("--outputFile={CONTAINER_OUT_DIR}/{VITEST_REPORT_NAME}"),
        ];
        if let Some(ref cfg) = safe_cfg {
            args.push("--config".to_string());
            args.push(cfg.clone());
        }
        args.extend(normalized_test_files.iter().cloned());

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
        env.insert(
            "ASSERTLEDGER_VITEST_META_FILE".to_string(),
            format!("{CONTAINER_OUT_DIR}/{VITEST_META_NAME}"),
        );
        env.insert(
            "NODE_OPTIONS".to_string(),
            format!("--import=file://{CONTAINER_ASSET_DIRECTORY}/{VITEST_PRELOAD_ASSET}"),
        );
        env.insert("CI".to_string(), "true".to_string());
        env.insert("NO_COLOR".to_string(), "1".to_string());

        let exec = ContainerExecution {
            workspace: workspace.to_string_lossy().into_owned(),
            reporter_source: None,
            assets: vec![
                ContainerAsset {
                    name: VITEST_REPORTER_ASSET.to_string(),
                    content: VITEST_META_REPORTER_SOURCE.to_string(),
                },
                ContainerAsset {
                    name: VITEST_PRELOAD_ASSET.to_string(),
                    content: VITEST_FREEZE_PRELOAD_SOURCE.to_string(),
                },
            ],
            executable: adapter_exec.to_string(),
            args,
            environment: env,
            timeout_ms,
            maximum_output_bytes: max_output_bytes,
            result_maximum_bytes: Some(CONTROLLED_REPORT_MAXIMUM_BYTES),
            result_files: vec![VITEST_REPORT_NAME.to_string(), VITEST_META_NAME.to_string()],
        };
        let mut exec_res =
            run_container_execution(backend, &exec, &run_dir.to_string_lossy()).await?;
        let report_opt = exec_res.results.remove(VITEST_REPORT_NAME);
        let meta_opt = exec_res.results.remove(VITEST_META_NAME);
        (
            adapter_exec.to_string(),
            exec_res.process,
            report_opt,
            meta_opt,
            None,
            None,
        )
    } else {
        let report_path = run_dir.join("vitest-report.json");
        let meta_path = run_dir.join("vitest-meta.json");
        let reporter_path = run_dir.join("assertledger-vitest-reporter.mjs");
        let preload_path = run_dir.join("assertledger-vitest-preload.mjs");
        let _ = std::fs::remove_file(&report_path);
        let _ = std::fs::remove_file(&meta_path);
        std::fs::write(&reporter_path, VITEST_META_REPORTER_SOURCE).map_err(|e| e.to_string())?;
        std::fs::write(&preload_path, VITEST_FREEZE_PRELOAD_SOURCE).map_err(|e| e.to_string())?;

        let preload_url = path_to_file_url(&preload_path);

        // Shell-free local Vitest resolution on Windows/macOS/Linux:
        // Locate `node_modules` (direct repo or monorepo workspace root) and link it into the isolated
        // campaign workspace for the duration of the run so ESM `vitest.config.ts`, Vite/esbuild, and
        // pnpm's `.pnpm` symlink graph resolve cleanly without needing `includeDependencies: true`.
        let repo_node_modules = find_vitest_node_modules(repo_root);
        let _mounted_node_modules = repo_node_modules
            .as_deref()
            .map(|nm| mount_vitest_node_modules(repo_root, nm, &canonical_workspace));
        let local_vitest_mjs = repo_node_modules
            .as_deref()
            .map(|nm| nm.join("vitest").join("vitest.mjs"));
        let (resolved_exec, mut args) =
            if adapter_exec == "vitest" && local_vitest_mjs.as_deref().is_some_and(Path::is_file) {
                let vitest_mjs = local_vitest_mjs.as_deref().unwrap_or_else(|| Path::new(""));
                (
                    "node".to_string(),
                    vec![
                        "--import".to_string(),
                        preload_url.clone(),
                        vitest_mjs.to_string_lossy().into_owned(),
                    ],
                )
            } else {
                (adapter_exec.to_string(), Vec::new())
            };

        args.push("run".to_string());
        args.push("--reporter=json".to_string());
        args.push(format!("--reporter={}", reporter_path.display()));
        args.push(format!("--outputFile={}", report_path.display()));
        if let Some(ref cfg) = safe_cfg {
            args.push("--config".to_string());
            args.push(cfg.clone());
        }
        args.extend(normalized_test_files.iter().cloned());

        let mut env = env_map.clone();
        if let Some(ref nm) = repo_node_modules
            && !env.contains_key("NODE_PATH")
        {
            env.insert("NODE_PATH".to_string(), nm.to_string_lossy().into_owned());
        }
        env.insert(
            "ASSERTLEDGER_VITEST_META_FILE".to_string(),
            meta_path.to_string_lossy().into_owned(),
        );
        if resolved_exec != "node" {
            let import_flag = format!("--import={preload_url}");
            let next_opts = match env.get("NODE_OPTIONS") {
                Some(existing) if !existing.trim().is_empty() => {
                    format!("{existing} {import_flag}")
                }
                _ => import_flag,
            };
            env.insert("NODE_OPTIONS".to_string(), next_opts);
        }
        env.insert("CI".to_string(), "true".to_string());
        env.insert("NO_COLOR".to_string(), "1".to_string());

        let proc_res: ProcessResult = run_process(ProcessInput {
            executable: resolved_exec.clone(),
            args,
            cwd: canonical_workspace.to_string_lossy().into_owned(),
            environment: env,
            timeout_ms,
            maximum_output_bytes: max_output_bytes,
        })
        .await?;
        (
            resolved_exec,
            proc_res,
            None,
            None,
            Some(report_path),
            Some(meta_path),
        )
    };

    if proc_res.outcome == ProcessOutcome::Timeout {
        return Ok(VitestVerifyOutcome {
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
        return Ok(VitestVerifyOutcome {
            outcome: "INFRA_ERROR".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: proc_res.duration_ms,
            exit_code: proc_res.exit_code,
            stdout_digest: proc_res.stdout.digest,
            stderr_digest: proc_res.stderr.digest,
            diagnostic: Some(format!(
                "vitest failed to launch '{resolved_exec}': {reason} (verify vitest/node executable and PATH in environmentAllowlist)"
            )),
        });
    }

    if proc_res.signal.is_some() || proc_res.exit_code.is_none() {
        return Ok(VitestVerifyOutcome {
            outcome: "PROCESS_CRASH".to_string(),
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

    let report_read_res: Result<Vec<u8>, String> = if is_container {
        container_report_bytes.ok_or_else(|| "missing container Vitest JSON report".to_string())
    } else {
        std::fs::read(local_report_path.as_deref().unwrap_or(Path::new("")))
            .map_err(|e| e.to_string())
    };
    let report_bytes = match report_read_res {
        Ok(b) if b.len() <= CONTROLLED_REPORT_MAXIMUM_BYTES => b,
        Ok(b) => {
            return Ok(infra_with_diag(
                &proc_res,
                &format!(
                    "vitest JSON report exceeded maximum size ({} bytes)",
                    b.len()
                ),
            ));
        }
        Err(err) => {
            if has_candidate
                && proc_res.exit_code != Some(0)
                && is_vitest_compile_error(&proc_res.stderr.text)
            {
                return Ok(VitestVerifyOutcome {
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
            return Ok(infra_with_diag(
                &proc_res,
                &format!("vitest did not produce JSON report ({err})"),
            ));
        }
    };

    let report: Value = match serde_json::from_slice(&report_bytes) {
        Ok(v) => v,
        Err(err) => {
            return Ok(infra_with_diag(
                &proc_res,
                &format!("vitest JSON report is not valid JSON ({err})"),
            ));
        }
    };

    let report_workspace: &Path = if is_container {
        Path::new(CONTAINER_WORKSPACE)
    } else {
        &canonical_workspace
    };
    let case_insensitive = !is_container && cfg!(windows);

    // Fail-closed: require our controlled custom reporter to have executed and recorded
    // structured runner-level error and stack-frame provenance.
    let meta_read_res: Result<Vec<u8>, String> = if is_container {
        container_meta_bytes.ok_or_else(|| "missing container Vitest meta report".to_string())
    } else {
        std::fs::read(local_meta_path.as_deref().unwrap_or(Path::new("")))
            .map_err(|e| e.to_string())
    };
    let meta = match meta_read_res {
        Ok(b) if b.len() <= CONTROLLED_META_MAXIMUM_BYTES => {
            match serde_json::from_slice::<Value>(&b)
                .ok()
                .and_then(|v| parse_reporter_meta_with_case(&v, report_workspace, case_insensitive))
            {
                Some(m) => m,
                None => {
                    return Ok(infra_with_diag(
                        &proc_res,
                        "vitest controlled reporter metadata was invalid",
                    ));
                }
            }
        }
        _ => {
            return Ok(infra_with_diag(
                &proc_res,
                "vitest controlled reporter did not emit metadata (runner-level errors cannot be audited)",
            ));
        }
    };

    let cand_sources: HashMap<String, String> = cand_files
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

    classify_vitest_report_with_case(
        &report,
        &meta,
        &cand_rel_paths,
        &cand_sources,
        has_candidate,
        &canonical_workspace,
        report_workspace,
        case_insensitive,
        &proc_res,
    )
}

#[cfg(test)]
fn classify_vitest_report(
    report: &Value,
    meta: &ReporterMeta,
    cand_rel_paths: &[String],
    cand_sources: &HashMap<String, String>,
    has_candidate: bool,
    workspace: &Path,
    proc_res: &ProcessResult,
) -> Result<VitestVerifyOutcome, String> {
    classify_vitest_report_with_case(
        report,
        meta,
        cand_rel_paths,
        cand_sources,
        has_candidate,
        workspace,
        workspace,
        cfg!(windows),
        proc_res,
    )
}

#[allow(clippy::too_many_arguments)]
fn classify_vitest_report_with_case(
    report: &Value,
    meta: &ReporterMeta,
    cand_rel_paths: &[String],
    cand_sources: &HashMap<String, String>,
    has_candidate: bool,
    disk_workspace: &Path,
    report_workspace: &Path,
    case_insensitive: bool,
    proc_res: &ProcessResult,
) -> Result<VitestVerifyOutcome, String> {
    // Fail-closed: signal termination or missing exit code is ALWAYS a process crash,
    // NEVER an attributed assertion failure — even if Vitest already wrote report/meta files.
    if proc_res.signal.is_some() || proc_res.exit_code.is_none() {
        return Ok(VitestVerifyOutcome {
            outcome: "PROCESS_CRASH".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: proc_res.duration_ms,
            exit_code: proc_res.exit_code,
            stdout_digest: proc_res.stdout.digest.clone(),
            stderr_digest: proc_res.stderr.digest.clone(),
            diagnostic: None,
        });
    }

    let Some(obj) = report.as_object() else {
        return Ok(infra_with_diag(
            proc_res,
            "vitest JSON root is not an object",
        ));
    };
    let Some(success) = obj.get("success").and_then(Value::as_bool) else {
        return Ok(infra_with_diag(
            proc_res,
            "vitest JSON report missing boolean 'success'",
        ));
    };
    let Some(test_results) = obj.get("testResults").and_then(Value::as_array) else {
        return Ok(infra_with_diag(
            proc_res,
            "vitest JSON report missing 'testResults' array",
        ));
    };

    let has_unhandled = meta.unhandled_error_count > 0
        || obj
            .get("unhandledErrors")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
        || stderr_indicates_unhandled_error(&proc_res.stderr.text);

    let cand_keys: HashSet<String> = cand_rel_paths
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
        .collect();

    let assertion_api_shadowed =
        has_candidate && workspace_shadows_js_assertion_api(disk_workspace, cand_sources);

    let mut tests_discovered = 0u64;
    let mut candidate_tests_discovered = 0u64;
    let mut candidate_failure_count = 0u64;
    let mut candidate_owned_failures = 0u64;
    let mut candidate_compile_failure_count = 0u64;
    let mut candidate_collection_failure_count = if has_unhandled { 1.0 } else { 0.0 };
    let mut non_candidate_failure_count = 0u64;
    let mut observed_files: HashSet<String> = HashSet::new();
    let mut discovered_cand_files: HashSet<String> = HashSet::new();
    let mut attribution_diag: Option<String> = None;

    for suite in test_results {
        let raw_name = suite.get("name").and_then(Value::as_str).unwrap_or("");
        let suite_key = canonical_rel_key_with_case(raw_name, report_workspace, case_insensitive);
        if !suite_key.is_empty() {
            observed_files.insert(suite_key.clone());
        }
        let is_cand = has_candidate && cand_keys.contains(&suite_key);
        let suite_status = suite.get("status").and_then(Value::as_str).unwrap_or("");
        let suite_msg = suite.get("message").and_then(Value::as_str).unwrap_or("");
        let assertions = suite
            .get("assertionResults")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        // Inspect suite-level errors unconditionally, EVEN when `assertionResults` is populated
        // (e.g. a top-level `afterAll` / `beforeAll` hook failure alongside an assertion failure).
        if suite_status == "failed" && !suite_msg.trim().is_empty() {
            if is_cand {
                if is_vitest_compile_error(suite_msg) {
                    candidate_compile_failure_count += 1;
                } else {
                    candidate_collection_failure_count += 1.0;
                }
            } else {
                non_candidate_failure_count += 1;
            }
            if assertions.is_empty() {
                continue;
            }
        } else if suite_status == "failed" && assertions.is_empty() {
            if is_cand {
                candidate_collection_failure_count += 1.0;
            } else {
                non_candidate_failure_count += 1;
            }
            continue;
        }

        let mut suite_cand_failures = 0usize;
        let mut suite_cand_header_ok = true;
        for test_case in assertions {
            let status = test_case
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("");
            if matches!(status, "pending" | "skipped" | "todo") {
                continue;
            }
            tests_discovered += 1;
            if is_cand {
                candidate_tests_discovered += 1;
                discovered_cand_files.insert(suite_key.clone());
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
                    candidate_failure_count += 1;
                    suite_cand_failures += 1;
                    if !failure_message_headers_are_assertions(&messages) {
                        suite_cand_header_ok = false;
                    }
                } else {
                    non_candidate_failure_count += 1;
                }
            }
        }

        // Authenticate every candidate failure in this suite independently of writable error fields:
        // 1. Candidate & workspace must not shadow/patch `expect`, `assert`, or `Error.captureStackTrace`.
        // 2. Descriptive structured `TestError` metadata + header consistency must agree.
        // 3. Every runner-parsed `err.stacks` top user frame `(file, line, column)` must lie inside
        //    a declared candidate file AND its exact source site must invoke a genuine assertion
        //    (`expect(...).<matcher>(...)`, `expect.fail(...)`, `assert(...)`, `assert.<fn>(...)`).
        if is_cand && suite_cand_failures > 0 {
            if assertion_api_shadowed {
                attribution_diag.get_or_insert_with(|| {
                    format!("candidate '{suite_key}': assertion API shadowed or patched in workspace/candidate")
                });
            } else if !suite_cand_header_ok {
                attribution_diag.get_or_insert_with(|| {
                    format!(
                        "candidate '{suite_key}': failure header is not a structured AssertionError"
                    )
                });
            } else if let Some(reported) = meta.failed_by_file.get(&suite_key) {
                if reported.len() != suite_cand_failures {
                    attribution_diag.get_or_insert_with(|| {
                        format!(
                            "candidate '{suite_key}': reporter recorded {} failed test(s) vs {} in JSON report",
                            reported.len(),
                            suite_cand_failures
                        )
                    });
                } else {
                    let mut bad_reason: Option<String> = None;
                    for r in reported {
                        if !r.all_structured_assertions {
                            bad_reason = Some(format!(
                                "candidate '{suite_key}': reporter error is not a structured AssertionError"
                            ));
                            break;
                        }
                        if !r.all_have_user_frames || r.frame_locations.is_empty() {
                            bad_reason = Some(format!(
                                "candidate '{suite_key}': no user stack frame extracted from error stack"
                            ));
                            break;
                        }
                        for loc in &r.frame_locations {
                            if !cand_keys.contains(&loc.file) {
                                bad_reason = Some(format!(
                                    "candidate '{suite_key}': top stack frame '{}' is outside declared candidate files",
                                    loc.file
                                ));
                                break;
                            }
                            if !cand_sources.get(&loc.file).is_some_and(|src| {
                                source_site_is_js_assertion_call_for_path(
                                    src,
                                    Some(Path::new(&loc.file)),
                                    loc.line,
                                    loc.column,
                                )
                            }) {
                                bad_reason = Some(format!(
                                    "candidate '{suite_key}': call site {}:{}:{} is not an expect/assert assertion",
                                    loc.file, loc.line, loc.column
                                ));
                                break;
                            }
                        }
                        if bad_reason.is_some() {
                            break;
                        }
                    }
                    if let Some(reason) = bad_reason {
                        attribution_diag.get_or_insert(reason);
                    } else {
                        candidate_owned_failures += suite_cand_failures as u64;
                    }
                }
            } else {
                attribution_diag.get_or_insert_with(|| {
                    format!("candidate '{suite_key}': missing entry in controlled Vitest reporter metadata")
                });
            }
        }
    }

    // Fail-closed: if a declared candidate file never appeared in Vitest's report on non-zero exit,
    // treat as a collection failure rather than masking it.
    if has_candidate
        && !cand_keys.is_empty()
        && proc_res.exit_code != Some(0)
        && cand_keys.iter().any(|k| !observed_files.contains(k))
    {
        candidate_collection_failure_count += 1.0;
    }

    if (proc_res.exit_code == Some(0)) != success {
        return Ok(infra_with_diag(
            proc_res,
            &format!(
                "vitest report success={success} disagrees with exitCode={:?}",
                proc_res.exit_code
            ),
        ));
    }

    if has_candidate
        && cand_keys.len() > 1
        && cand_keys.iter().any(|k| !discovered_cand_files.contains(k))
    {
        candidate_tests_discovered = 0;
    }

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
        candidate_compile_failure_count: candidate_compile_failure_count as f64,
        candidate_failure_count: candidate_failure_count as f64,
        candidate_failures_all_assertions,
    };
    let normalized = normalize_runtime_facts(&facts)?;

    let diagnostic = match normalized.outcome.as_str() {
        "INFRA_ERROR" => Some(format!(
            "vitest report normalized to INFRA_ERROR (exitCode={:?}, tests={tests_discovered}, candTests={candidate_tests_discovered})",
            proc_res.exit_code
        )),
        "PROCESS_CRASH" | "COMPILE_FAILURE" | "COLLECTION_FAILURE" => {
            if let Some(reason) = attribution_diag {
                Some(format!("vitest {}: {reason}", normalized.outcome.as_str()))
            } else if has_unhandled {
                Some(format!(
                    "vitest {}: unhandled runner error detected",
                    normalized.outcome.as_str()
                ))
            } else if non_candidate_failure_count > 0 {
                Some(format!(
                    "vitest {}: {non_candidate_failure_count} non-candidate test failure(s) (candTests={candidate_tests_discovered})",
                    normalized.outcome.as_str()
                ))
            } else {
                let stderr_hint = summarize_text(&proc_res.stderr.text);
                if stderr_hint.is_empty() {
                    None
                } else {
                    Some(format!(
                        "vitest {}: {stderr_hint}",
                        normalized.outcome.as_str()
                    ))
                }
            }
        }
        _ => None,
    };

    Ok(VitestVerifyOutcome {
        outcome: normalized.outcome.as_str().to_string(),
        tests_discovered,
        candidate_tests_discovered,
        attributed: normalized.attributed,
        duration_ms: proc_res.duration_ms,
        exit_code: proc_res.exit_code,
        stdout_digest: proc_res.stdout.digest.clone(),
        stderr_digest: proc_res.stderr.digest.clone(),
        diagnostic,
    })
}

fn infra_with_diag(proc_res: &ProcessResult, message: &str) -> VitestVerifyOutcome {
    let stderr_hint = summarize_text(&proc_res.stderr.text);
    let diag = if stderr_hint.is_empty() {
        message.to_string()
    } else {
        format!("{message}; stderr: {stderr_hint}")
    };
    VitestVerifyOutcome {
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

    fn meta_with_cand(
        unhandled: u64,
        structured: bool,
        frame_file: &str,
        line: usize,
        column: usize,
        ws: &Path,
    ) -> ReporterMeta {
        let raw = json!({
            "reporterRan": true,
            "unhandledErrorCount": unhandled,
            "failedByFile": {
                "/repo/ws/tests/regression.test.ts": [{
                    "allStructuredAssertions": structured,
                    "allHaveUserFrames": !frame_file.is_empty(),
                    "frameLocations": if frame_file.is_empty() {
                        json!([])
                    } else {
                        json!([{ "file": frame_file, "line": line, "column": column }])
                    }
                }]
            }
        });
        parse_reporter_meta(&raw, ws).unwrap()
    }

    #[test]
    fn vitest_classifier_attributes_structured_assertions_and_rejects_spoofing_and_hooks() {
        let ws = Path::new("/repo/ws");
        let cands = vec!["tests/regression.test.ts".to_string()];
        let mut cand_sources = HashMap::new();
        cand_sources.insert(
            "tests/regression.test.ts".to_string(),
            concat!(
                "import { test, expect } from 'vitest';\n",
                "test('reg', () => expect(-1).toBe(5));\n",
            )
            .to_string(),
        );
        let mut forged_cand_sources = HashMap::new();
        forged_cand_sources.insert(
            "tests/regression.test.ts".to_string(),
            concat!(
                "import { test, expect } from 'vitest';\n",
                "test('reg', () => expect(-1).toBe(5));\n",
                "test('forged', () => { throw Object.assign(new TypeError('backend unavailable'), { name: 'AssertionError', showDiff: false }); });\n",
            )
            .to_string(),
        );

        // 1. Genuine structured Vitest assertion with candidate-file exact call site -> ASSERTION_FAILURE (attributed)
        let assertion_report = json!({
            "success": false,
            "testResults": [
                {
                    "name": "/repo/ws/tests/base.test.ts",
                    "status": "passed",
                    "message": "",
                    "assertionResults": [{ "status": "passed", "failureMessages": [] }]
                },
                {
                    "name": "/repo/ws/tests/regression.test.ts",
                    "status": "failed",
                    "message": "",
                    "assertionResults": [{
                        "status": "failed",
                        "failureMessages": ["AssertionError: expected -1 to be 5 // Object.is equality"]
                    }]
                }
            ]
        });
        // Line 2 col 30 = `toBe` in `test('reg', () => expect(-1).toBe(5));`
        let good_meta = meta_with_cand(0, true, "/repo/ws/tests/regression.test.ts", 2, 30, ws);
        let res = classify_vitest_report(
            &assertion_report,
            &good_meta,
            &cands,
            &cand_sources,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(res.outcome, "ASSERTION_FAILURE");
        assert!(res.attributed);
        assert_eq!(res.tests_discovered, 2);
        assert_eq!(res.candidate_tests_discovered, 1);

        // 1a. Forged `Object.assign(new TypeError(...), { name: "AssertionError", showDiff: false })`
        //     EVEN with `allStructuredAssertions: true` and candidate-file stack frame -> PROCESS_CRASH!
        //     Line 3 col 48 = `TypeError`
        let forged_meta = meta_with_cand(0, true, "/repo/ws/tests/regression.test.ts", 3, 48, ws);
        let forged_res = classify_vitest_report(
            &assertion_report,
            &forged_meta,
            &cands,
            &forged_cand_sources,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(forged_res.outcome, "PROCESS_CRASH");
        assert!(!forged_res.attributed);

        // 1b. Forged renamed `Error` (`e.name = "AssertionError"` lacks structured Chai/Node fields) -> PROCESS_CRASH
        let spoof_meta = meta_with_cand(0, false, "/repo/ws/tests/regression.test.ts", 2, 30, ws);
        let spoof_res = classify_vitest_report(
            &assertion_report,
            &spoof_meta,
            &cands,
            &cand_sources,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(spoof_res.outcome, "PROCESS_CRASH");
        assert!(!spoof_res.attributed);

        // 1c. Assertion thrown inside production code (`src/calc.ts`), NOT in candidate file -> PROCESS_CRASH
        let prod_meta = meta_with_cand(0, true, "/repo/ws/src/calc.ts", 2, 10, ws);
        let prod_res = classify_vitest_report(
            &assertion_report,
            &prod_meta,
            &cands,
            &cand_sources,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(prod_res.outcome, "PROCESS_CRASH");
        assert!(!prod_res.attributed);

        // 2. Runtime TypeError crash in candidate -> PROCESS_CRASH
        let crash_report = json!({
            "success": false,
            "testResults": [
                {
                    "name": "/repo/ws/tests/base.test.ts",
                    "status": "passed",
                    "assertionResults": [{ "status": "passed", "failureMessages": [] }]
                },
                {
                    "name": "/repo/ws/tests/regression.test.ts",
                    "status": "failed",
                    "assertionResults": [{
                        "status": "failed",
                        "failureMessages": ["TypeError: Cannot read properties of undefined"]
                    }]
                }
            ]
        });
        let crash_res = classify_vitest_report(
            &crash_report,
            &spoof_meta,
            &cands,
            &cand_sources,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(crash_res.outcome, "PROCESS_CRASH");
        assert!(!crash_res.attributed);

        // 3. Syntax / transform failure (empty assertionResults) -> COMPILE_FAILURE
        let compile_report = json!({
            "success": false,
            "testResults": [
                {
                    "name": "/repo/ws/tests/base.test.ts",
                    "status": "passed",
                    "assertionResults": [{ "status": "passed", "failureMessages": [] }]
                },
                {
                    "name": "/repo/ws/tests/regression.test.ts",
                    "status": "failed",
                    "message": "Transform failed with 1 error: SyntaxError: Unexpected token",
                    "assertionResults": []
                }
            ]
        });
        let empty_meta = ReporterMeta::default();
        let compile_res = classify_vitest_report(
            &compile_report,
            &empty_meta,
            &cands,
            &cand_sources,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(compile_res.outcome, "COMPILE_FAILURE");
        assert!(!compile_res.attributed);

        // 4. Runner-level unhandled error captured by controlled reporter hook -> COLLECTION_FAILURE
        let unhandled_meta =
            meta_with_cand(1, true, "/repo/ws/tests/regression.test.ts", 2, 30, ws);
        let unhandled_res = classify_vitest_report(
            &assertion_report,
            &unhandled_meta,
            &cands,
            &cand_sources,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(unhandled_res.outcome, "COLLECTION_FAILURE");
        assert!(!unhandled_res.attributed);

        // 5. Suite-level `afterAll` hook failure alongside populated assertionResults -> COLLECTION_FAILURE
        let mut hook_fail = assertion_report.clone();
        hook_fail["testResults"][1]["message"] = json!("Error: afterAll teardown failed");
        let hook_res = classify_vitest_report(
            &hook_fail,
            &good_meta,
            &cands,
            &cand_sources,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(hook_res.outcome, "COLLECTION_FAILURE");
        assert!(!hook_res.attributed);

        // 6. Genuine AssertionError whose compared diff values contain `'TypeError: ...'` MUST be attributed!
        let diff_with_typeerror_value = json!({
            "success": false,
            "testResults": [
                {
                    "name": "/repo/ws/tests/base.test.ts",
                    "status": "passed",
                    "assertionResults": [{ "status": "passed", "failureMessages": [] }]
                },
                {
                    "name": "/repo/ws/tests/regression.test.ts",
                    "status": "failed",
                    "assertionResults": [{
                        "status": "failed",
                        "failureMessages": [
                            "AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:\n+ actual - expected\n\n+ 'TypeError: backend unavailable'\n- 'success'"
                        ]
                    }]
                }
            ]
        });
        let diff_res = classify_vitest_report(
            &diff_with_typeerror_value,
            &good_meta,
            &cands,
            &cand_sources,
            true,
            ws,
            &dummy_proc(1),
        )
        .unwrap();
        assert_eq!(diff_res.outcome, "ASSERTION_FAILURE");
        assert!(diff_res.attributed);

        // 7. Signal termination (exit_code: None, signal: Some("SIGKILL")) MUST fail closed
        //    as PROCESS_CRASH (unattributed) even when complete report & meta files exist!
        let mut signaled_proc = dummy_proc(1);
        signaled_proc.exit_code = None;
        signaled_proc.signal = Some("SIGKILL".to_string());
        let signaled_res = classify_vitest_report(
            &assertion_report,
            &good_meta,
            &cands,
            &cand_sources,
            true,
            ws,
            &signaled_proc,
        )
        .unwrap();
        assert_eq!(signaled_res.outcome, "PROCESS_CRASH");
        assert!(!signaled_res.attributed);
    }

    #[tokio::test]
    async fn live_vitest_v6_campaign_verifies_via_local_vitest_mjs_and_replays() {
        use crate::verify::{VerifyCampaignOptions, verify_campaign_with_diagnostics};
        use assertledger_core::evidence::replay_evidence_manifest;

        let dir =
            std::env::temp_dir().join(format!("assertledger-vitest-v6-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("create src");
        std::fs::create_dir_all(dir.join("tests")).expect("create tests");
        std::fs::create_dir_all(dir.join("node_modules/vitest")).expect("create mock vitest");

        // Shell-free mock `node_modules/vitest/vitest.mjs` that loads and invokes the real
        // controlled custom reporter (`--reporter=<path>`) with structured Vitest `TestError` objects.
        std::fs::write(
            dir.join("node_modules/vitest/vitest.mjs"),
            r#"import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
const args = process.argv.slice(2);
const outArg = args.find((a) => a.startsWith("--outputFile="));
const outFile = outArg.slice("--outputFile=".length);
const customReporterArg = args.find((a) => a.startsWith("--reporter=") && a !== "--reporter=json");
const customReporterPath = customReporterArg.slice("--reporter=".length);
const files = args.filter((a) => !a.startsWith("-") && a !== "run");
const libSrc = readFileSync(resolve(process.cwd(), "src/calc.js"), "utf8");
const isBuggy = libSrc.includes("BUG_MARKER");
const testResults = [];
const testModules = [];
const unhandledErrors = [];
let anyFail = false;
for (const f of files) {
  const full = resolve(process.cwd(), f);
  const src = readFileSync(full, "utf8");
  const failedTests = [];
  if (f.includes("regression") && isBuggy) {
    if (src.includes("SPOOF_WRITABLE_FIELDS")) {
      anyFail = true;
      // Forged `Object.assign(new TypeError(...), { name: "AssertionError", showDiff: false })`
      // whose genuine stack frame points to `new TypeError(...)` on line 2 col 45.
      const forged = { name: "AssertionError", showDiff: false, message: "backend unavailable", stack: `AssertionError: backend unavailable\n    at ${full}:2:45`, stacks: [{ file: full, line: 2, column: 45 }] };
      failedTests.push({ result: { state: "failed", errors: [forged] } });
      testResults.push({
        name: full,
        status: "failed",
        message: "",
        assertionResults: [{ status: "failed", failureMessages: ["AssertionError: backend unavailable"] }]
      });
    } else if (src.includes("UNHANDLED_REJECTION_CANDIDATE")) {
      anyFail = true;
      unhandledErrors.push(new Error("unhandled rejection"));
      const realAssert = { name: "AssertionError", actual: -7, expected: 0, showDiff: true, stack: `AssertionError: expected -7 to be 0\n    at ${full}:2:30`, stacks: [{ file: full, line: 2, column: 30 }] };
      failedTests.push({ result: { state: "failed", errors: [realAssert] } });
      testResults.push({
        name: full,
        status: "failed",
        message: "",
        assertionResults: [{ status: "failed", failureMessages: ["AssertionError: expected -7 to be 0"] }]
      });
    } else {
      anyFail = true;
      // Line 2 col 30 = `toBe` in `test('reg', () => expect(-7).toBe(0));`
      const realAssert = { name: "AssertionError", actual: -7, expected: 0, showDiff: true, stack: `AssertionError: expected -7 to be 0\n    at ${full}:2:30`, stacks: [{ file: full, line: 2, column: 30 }] };
      failedTests.push({ result: { state: "failed", errors: [realAssert] } });
      testResults.push({
        name: full,
        status: "failed",
        message: "",
        assertionResults: [{ status: "failed", failureMessages: ["AssertionError: expected -7 to be 0 // Object.is equality"] }]
      });
    }
  } else {
    testResults.push({
      name: full,
      status: "passed",
      message: "",
      assertionResults: [{ status: "passed", failureMessages: [] }]
    });
  }
  testModules.push({ moduleId: full, failedTests });
}
const mod = await import(pathToFileURL(customReporterPath).href);
const reporter = new mod.default();
reporter.onTestRunEnd(testModules, unhandledErrors);
writeFileSync(outFile, JSON.stringify({ success: !anyFail, testResults }));
process.exit(anyFail ? 1 : 0);
"#,
        )
        .expect("write mock vitest.mjs");
        std::fs::write(
            dir.join("src/calc.js"),
            "export const clamp = (v) => Math.max(0, v);\n",
        )
        .expect("write calc.js");
        std::fs::write(
            dir.join("tests/base.test.ts"),
            "import { test, expect } from 'vitest';\ntest('base', () => expect(5).toBe(5));\n",
        )
        .expect("write base.test.ts");

        let request = json!({
            "schemaVersion": "6.0.0",
            "repository": { "root": dir.to_string_lossy(), "exclude": ["node_modules"] },
            "adapter": {
                "kind": "vitest",
                "executable": "vitest",
                "baseTestFiles": ["tests/base.test.ts"]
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
                { "id": "bug", "kind": "TARGET", "required": true, "weight": 100, "provenance": "bug", "files": [{ "path": "src/calc.js", "content": "// BUG_MARKER\nexport const clamp = (v) => v;\n" }] },
                { "id": "neu", "kind": "NEUTRAL", "required": true, "weight": 0, "provenance": "neutral", "files": [{ "path": "src/calc.js", "content": "export const clamp = (v) => v < 0 ? 0 : v;\n" }] }
            ],
            "candidates": [
                { "id": "strong-vitest", "files": [{ "path": "tests/regression.test.ts", "content": "import { test, expect } from 'vitest';\ntest('reg', () => expect(-7).toBe(0));\n" }] },
                { "id": "spoof-writable-error", "files": [{ "path": "tests/spoof-regression.test.ts", "content": "// SPOOF_WRITABLE_FIELDS\ntest('s', () => { throw Object.assign(new TypeError('backend unavailable'), { name: 'AssertionError', showDiff: false }); });\n" }] },
                { "id": "unhandled-vitest", "files": [{ "path": "tests/unhandled-regression.test.ts", "content": "// UNHANDLED_REJECTION_CANDIDATE\ntest('reg', () => expect(-7).toBe(0));\n" }] }
            ],
            "candidateRoots": ["tests"]
        });

        let (manifest, diags) =
            verify_campaign_with_diagnostics(request, &VerifyCampaignOptions::default())
                .await
                .expect("vitest campaign should run");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            diags.iter().all(|d| !d.contains("INFRA_ERROR")),
            "expected no infra diagnostics, got: {diags:?}"
        );
        assert!(
            diags
                .iter()
                .any(|d| d.contains("spoof-writable-error") && d.contains("PROCESS_CRASH")),
            "expected actionable PROCESS_CRASH diagnostic for spoofed candidate, got: {diags:?}"
        );
        assert_eq!(
            manifest["decision"]["status"], "VERIFIED",
            "manifest={manifest}"
        );
        assert_eq!(
            manifest["decision"]["selectedCandidateIds"],
            json!(["strong-vitest"])
        );
        let obs = manifest["observations"].as_array().expect("observations");
        let spoof_obs = obs
            .iter()
            .find(|o| o["candidateId"] == "spoof-writable-error" && o["worldId"] == "bug")
            .expect("spoof obs");
        assert_eq!(spoof_obs["outcome"], "PROCESS_CRASH");
        assert_eq!(spoof_obs["attributed"], false);

        // Candidate with BOTH an assertion failure AND an unhandled rejection MUST be rejected!
        let unhandled_obs = obs
            .iter()
            .find(|o| o["candidateId"] == "unhandled-vitest" && o["worldId"] == "bug")
            .expect("unhandled obs");
        assert_eq!(unhandled_obs["outcome"], "COLLECTION_FAILURE");
        assert_eq!(unhandled_obs["attributed"], false);

        let replayed = replay_evidence_manifest(&manifest);
        assert!(
            replayed.valid,
            "v6 vitest manifest must replay cleanly: {replayed:?}"
        );
    }

    #[test]
    fn vitest_normalize_path_key_strips_windows_verbatim_prefix() {
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\Users\Dev\repo\tests\a.test.ts"),
            r"C:\Users\Dev\repo\tests\a.test.ts"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"//?/D:/proj/tests/b.test.ts"),
            r"D:/proj/tests/b.test.ts"
        );
        let ws = Path::new(r"C:\Users\Dev\repo");
        assert_eq!(
            normalize_path_key(Path::new(r"\\?\C:\Users\Dev\repo\tests\a.test.ts"), ws),
            normalize_path_key(Path::new(r"C:\Users\Dev\repo\tests\a.test.ts"), ws)
        );
    }

    #[test]
    fn vitest_meta_reporter_falls_back_to_v8_stack_and_blocks_message_spoofing() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-vitest-v8stack-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let reporter_path = dir.join("reporter.mjs");
        let out_path = dir.join("out.json");
        std::fs::write(&reporter_path, VITEST_META_REPORTER_SOURCE).expect("write reporter");

        let harness = r#"
import AssertLedgerVitestReporter from './reporter.mjs';
const rep = new AssertLedgerVitestReporter();
const ws = process.argv[1];
const realFile = `${ws}/tests/regression.test.ts`;
const parenFile = `${ws}/project (copy)/tests/regression.test.ts`;
rep.onTestRunEnd([
  {
    moduleId: realFile,
    children: {
      allTests: () => [
        {
          result: () => ({
            state: 'failed',
            errors: [{
              name: 'AssertionError',
              message: 'expected 1 to be 2',
              showDiff: true,
              actual: 1,
              expected: 2,
              stack: `AssertionError: expected 1 to be 2\n    at ${realFile}:5:25\n    at file:///node_modules/vitest/dist/runner.js:10:1`
            }]
          })
        },
        {
          result: () => ({
            state: 'failed',
            errors: [{
              name: 'AssertionError',
              message: `forged\n    at ${realFile}:5:25`,
              showDiff: true,
              actual: 1,
              expected: 2,
              stack: `AssertionError: forged\n    at ${realFile}:5:25\n    at ${ws}/src/app.ts:9:3`
            }]
          })
        },
        {
          result: () => ({
            state: 'failed',
            errors: [{
              name: 'AssertionError',
              message: 'unnamed paren path',
              showDiff: true,
              actual: 1,
              expected: 2,
              stack: `AssertionError: unnamed paren path\n    at ${parenFile}:11:19\n    at file:///node_modules/vitest/dist/runner.js:10:1`
            }]
          })
        },
        {
          result: () => ({
            state: 'failed',
            errors: [{
              name: 'AssertionError',
              message: 'named paren path',
              showDiff: true,
              actual: 1,
              expected: 2,
              stack: `AssertionError: named paren path\n    at Object.runCheck (${parenFile}:14:7)\n    at file:///node_modules/vitest/dist/runner.js:10:1`
            }]
          })
        },
        {
          result: () => ({
            state: 'failed',
            errors: [{
              name: 'AssertionError',
              message: 'unnamed async file url frame',
              showDiff: true,
              actual: 1,
              expected: 2,
              stack: `AssertionError: unnamed async file url frame\n    at async file:///${realFile.replace(/\\/g, '/')}:22:8\n    at file:///node_modules/vitest/dist/runner.js:10:1`
            }]
          })
        }
      ]
    }
  }
], []);
"#;
        let harness_path = dir.join("harness.mjs");
        std::fs::write(&harness_path, harness).expect("write harness");

        let output = std::process::Command::new("node")
            .arg(&harness_path)
            .arg(&dir)
            .env("ASSERTLEDGER_VITEST_META_FILE", &out_path)
            .current_dir(&dir)
            .output()
            .expect("run node harness");
        assert!(
            output.status.success(),
            "node harness failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let raw = std::fs::read_to_string(&out_path).expect("read out.json");
        let parsed: Value = serde_json::from_str(&raw).expect("parse out.json");
        let _ = std::fs::remove_dir_all(&dir);

        let by_file = parsed["failedByFile"].as_object().expect("failedByFile");
        let entries = by_file
            .values()
            .next()
            .and_then(Value::as_array)
            .expect("entries array");
        assert_eq!(entries.len(), 5);
        // Test 1: Vitest 3.x error with only `err.stack` (no `err.stacks`) resolves user frame!
        assert_eq!(entries[0]["allStructuredAssertions"], json!(true));
        assert_eq!(entries[0]["allHaveUserFrames"], json!(true));
        assert_eq!(entries[0]["frameLocations"][0]["line"], json!(5));
        assert_eq!(entries[0]["frameLocations"][0]["column"], json!(25));
        assert!(
            entries[0]["frameLocations"][0]["file"]
                .as_str()
                .is_some_and(|s| s.ends_with("tests/regression.test.ts"))
        );
        // Test 2: Forged `at tests/regression.test.ts:5:25` inside `err.message` MUST be stripped
        // so the real top frame (`src/app.ts:9:3`) is recorded instead!
        assert_eq!(entries[1]["frameLocations"][0]["line"], json!(9));
        assert!(
            entries[1]["frameLocations"][0]["file"]
                .as_str()
                .is_some_and(|s| s.ends_with("src/app.ts"))
        );
        // Test 3: Unnamed frame whose directory path contains parentheses (`project (copy)`)
        assert_eq!(entries[2]["allHaveUserFrames"], json!(true));
        assert_eq!(entries[2]["frameLocations"][0]["line"], json!(11));
        assert_eq!(entries[2]["frameLocations"][0]["column"], json!(19));
        assert!(
            entries[2]["frameLocations"][0]["file"]
                .as_str()
                .is_some_and(|s| s.ends_with("project (copy)/tests/regression.test.ts"))
        );
        // Test 4: Named frame `at Object.runCheck (<path with (copy)>:14:7)`
        assert_eq!(entries[3]["allHaveUserFrames"], json!(true));
        assert_eq!(entries[3]["frameLocations"][0]["line"], json!(14));
        assert_eq!(entries[3]["frameLocations"][0]["column"], json!(7));
        assert!(
            entries[3]["frameLocations"][0]["file"]
                .as_str()
                .is_some_and(|s| s.ends_with("project (copy)/tests/regression.test.ts"))
        );
        // Test 5: Unnamed async file:// frame `at async file:///.../tests/regression.test.ts:22:8`
        assert_eq!(entries[4]["allHaveUserFrames"], json!(true));
        assert_eq!(entries[4]["frameLocations"][0]["line"], json!(22));
        assert_eq!(entries[4]["frameLocations"][0]["column"], json!(8));
        assert!(
            entries[4]["frameLocations"][0]["file"]
                .as_str()
                .is_some_and(
                    |s| !s.starts_with("async ") && s.ends_with("tests/regression.test.ts")
                )
        );
    }

    #[test]
    fn workspace_helper_forged_stack_literal_and_assertion_error_are_rejected() {
        let forged_helper = r#"
export function probe() {
    throw {
        name: 'AssertionError',
        code: 'ERR_ASSERTION',
        stack: 'AssertionError: forged\n    at tests/regression.test.ts:2:1',
    };
}
"#;
        assert!(
            source_patches_global_js_assertion_api(forged_helper),
            "helper throwing forged AssertionError object with stack literal MUST be rejected"
        );
        let computed_forged_helper = r#"
export function probe(n, c, s) {
    const err = { name: n, code: c, stack: s };
    throw err;
}
"#;
        assert!(
            source_patches_global_js_assertion_api(computed_forged_helper),
            "helper building object with name + stack literal MUST be rejected even with dynamic values"
        );
        let legit_data_structure = r#"
export function makeState() {
    return { stack: [], cursor: 0 };
}
"#;
        assert!(
            !source_patches_global_js_assertion_api(legit_data_structure),
            "legitimate data structure `{{ stack: [] }}` must not be flagged"
        );
        let legit_error_check = r#"
export const ASSERTION_ERROR_CODE = 'ERR_ASSERTION';
export function isAssertion(err) {
    return err.code === ASSERTION_ERROR_CODE || err.name == 'AssertionError' || err.name !== 'ChaiAssertionError';
}
"#;
        assert!(
            !source_patches_global_js_assertion_api(legit_error_check),
            "read-only comparisons and constant declarations for ERR_ASSERTION / AssertionError must not be flagged"
        );
        let prop_mutation_helper = r#"
export function forge(err) {
    err.code = 'ERR_ASSERTION';
    throw err;
}
"#;
        assert!(
            source_patches_global_js_assertion_api(prop_mutation_helper),
            "property mutation setting err.code = 'ERR_ASSERTION' MUST still be rejected"
        );
    }

    #[test]
    fn mount_vitest_node_modules_redirects_local_monorepo_workspace_packages_into_snapshot() {
        let base = std::env::temp_dir().join(format!(
            "assertledger-vitest-monorepo-link-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let ws = base.join("ws");
        std::fs::create_dir_all(repo.join("packages/lib")).expect("mkdir repo lib");
        std::fs::create_dir_all(repo.join("node_modules/@demo")).expect("mkdir repo scope");
        std::fs::create_dir_all(repo.join("node_modules/vitest")).expect("mkdir repo vitest");
        std::fs::create_dir_all(ws.join("packages/lib")).expect("mkdir ws lib");

        std::fs::write(
            repo.join("packages/lib/index.js"),
            "export const v = 'FIXED';\n",
        )
        .expect("write fixed lib");
        std::fs::write(
            ws.join("packages/lib/index.js"),
            "export const v = 'BUGGY';\n",
        )
        .expect("write buggy lib");
        std::fs::write(repo.join("node_modules/vitest/vitest.mjs"), "// vitest\n")
            .expect("write vitest");
        assert!(
            create_dir_link(
                &repo.join("packages/lib"),
                &repo.join("node_modules/@demo/lib")
            ),
            "should create test workspace symlink/junction"
        );

        {
            let _guard = mount_vitest_node_modules(&repo, &repo.join("node_modules"), &ws);
            let loaded = std::fs::read_to_string(ws.join("node_modules/@demo/lib/index.js"))
                .expect("read redirected workspace package");
            assert!(
                loaded.contains("BUGGY"),
                "monorepo workspace package link MUST resolve into execution snapshot, got: {loaded}"
            );
            assert!(
                ws.join("node_modules/vitest/vitest.mjs").is_file(),
                "external dependency must remain accessible"
            );
        }

        // Guard drop must clean up snapshot view without touching host repository files!
        assert!(!ws.join("node_modules").exists());
        assert!(repo.join("packages/lib/index.js").is_file());
        assert!(repo.join("node_modules/vitest/vitest.mjs").is_file());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn ast_guard_blocks_destructuring_and_tagged_template_bypasses() {
        assert!(
            source_patches_global_js_assertion_api("const { defaultView } = window.document;\n"),
            "destructuring defaultView off window.document MUST be rejected"
        );
        assert!(
            source_patches_global_js_assertion_api("const g = Function`return this`();\n"),
            "tagged-template Function invocation MUST be rejected"
        );
    }
}
