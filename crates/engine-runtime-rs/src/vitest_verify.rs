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

#![forbid(unsafe_code)]

use crate::process::{CapturedOutput, ProcessInput, ProcessOutcome, ProcessResult, run_process};
use engine_rs::adapters::runtime_facts::{
    RUNTIME_FACTS_VERSION, RuntimeFacts, normalize_runtime_facts,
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
const outPath = process.env.ASSERTLEDGER_VITEST_META_FILE;

function isStructuredAssertionError(err) {
  if (!err || typeof err !== "object") return false;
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
  if (typeof err?.stack !== "string" || err.stack.length === 0) return null;
  const stacks = Array.isArray(err?.stacks) ? err.stacks : [];
  for (const frame of stacks) {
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

fn normalize_path_key(path: &Path, workspace: &Path) -> Option<String> {
    let rel_str = match path.strip_prefix(workspace) {
        Ok(r) => r.to_string_lossy().replace('\\', "/"),
        Err(_) => {
            let p_raw = path.to_string_lossy().replace('\\', "/");
            let w_raw = workspace.to_string_lossy().replace('\\', "/");
            let p_str = strip_windows_verbatim_prefix(&p_raw);
            let w_str = strip_windows_verbatim_prefix(&w_raw).trim_end_matches('/');
            if cfg!(windows) {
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
    Some(if cfg!(windows) {
        cleaned.to_ascii_lowercase()
    } else {
        cleaned.to_string()
    })
}

fn canonical_rel_key(raw: &str, workspace: &Path) -> String {
    normalize_path_key(Path::new(raw), workspace).unwrap_or_else(|| {
        let clean = raw.replace('\\', "/");
        let clean = clean.trim_start_matches("./");
        if cfg!(windows) {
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

const TRUSTED_JS_ASSERTION_MODULES: &[&str] = &[
    "vitest",
    "@vitest/expect",
    "chai",
    "node:assert",
    "node:assert/strict",
    "assert",
    "assert/strict",
];

fn is_js_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == '$'
}

fn is_js_ident_continue(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

fn is_js_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

/// Replaces JS/TS comments and string/template text with same-length ASCII spaces while
/// preserving every ECMAScript LineTerminator so 1-based `(line, column)` offsets remain exact.
fn strip_js_comments_and_strings_preserving_coords(source: &str) -> Vec<char> {
    let chars: Vec<char> = source.chars().collect();
    let len = chars.len();
    let mut out = chars.clone();
    let mut i = 0usize;
    let mut template_expr_depths: Vec<usize> = Vec::new();

    while i < len {
        let c = chars[i];
        // Closing `}` of `${...}` inside a template literal resumes template text scanning.
        if c == '}' && template_expr_depths.last().copied() == Some(0) {
            template_expr_depths.pop();
            i += 1;
            // Continue scanning template literal interior
            while i < len {
                let tc = chars[i];
                if tc == '\\' && i + 1 < len {
                    out[i] = ' ';
                    if !is_js_line_terminator(chars[i + 1]) {
                        out[i + 1] = ' ';
                    }
                    i += 2;
                    continue;
                }
                if tc == '$' && i + 1 < len && chars[i + 1] == '{' {
                    out[i] = ' ';
                    out[i + 1] = ' ';
                    template_expr_depths.push(0);
                    i += 2;
                    break;
                }
                if tc == '`' {
                    out[i] = ' ';
                    i += 1;
                    break;
                }
                if !is_js_line_terminator(tc) {
                    out[i] = ' ';
                }
                i += 1;
            }
            continue;
        }
        if c == '{' && !template_expr_depths.is_empty() {
            if let Some(top) = template_expr_depths.last_mut() {
                *top += 1;
            }
            i += 1;
            continue;
        }
        if c == '}' && !template_expr_depths.is_empty() {
            if let Some(top) = template_expr_depths.last_mut() {
                *top = top.saturating_sub(1);
            }
            i += 1;
            continue;
        }
        // Line comment `// ...` (terminates on any ECMAScript LineTerminator: LF, CR, U+2028, U+2029)
        if c == '/' && i + 1 < len && chars[i + 1] == '/' {
            out[i] = ' ';
            out[i + 1] = ' ';
            i += 2;
            while i < len && !is_js_line_terminator(chars[i]) {
                out[i] = ' ';
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if c == '/' && i + 1 < len && chars[i + 1] == '*' {
            out[i] = ' ';
            out[i + 1] = ' ';
            i += 2;
            while i < len {
                if chars[i] == '*' && i + 1 < len && chars[i + 1] == '/' {
                    out[i] = ' ';
                    out[i + 1] = ' ';
                    i += 2;
                    break;
                }
                if !is_js_line_terminator(chars[i]) {
                    out[i] = ' ';
                }
                i += 1;
            }
            continue;
        }
        // Single- or double-quoted string literal
        if c == '\'' || c == '"' {
            let quote = c;
            out[i] = ' ';
            i += 1;
            while i < len {
                let sc = chars[i];
                if sc == '\\' && i + 1 < len {
                    out[i] = ' ';
                    if !is_js_line_terminator(chars[i + 1]) {
                        out[i + 1] = ' ';
                    }
                    i += 2;
                    continue;
                }
                if sc == quote {
                    out[i] = ' ';
                    i += 1;
                    break;
                }
                if !is_js_line_terminator(sc) {
                    out[i] = ' ';
                }
                i += 1;
            }
            continue;
        }
        // Template literal `` `...` ``
        if c == '`' {
            out[i] = ' ';
            i += 1;
            while i < len {
                let tc = chars[i];
                if tc == '\\' && i + 1 < len {
                    out[i] = ' ';
                    if !is_js_line_terminator(chars[i + 1]) {
                        out[i + 1] = ' ';
                    }
                    i += 2;
                    continue;
                }
                if tc == '$' && i + 1 < len && chars[i + 1] == '{' {
                    out[i] = ' ';
                    out[i + 1] = ' ';
                    template_expr_depths.push(0);
                    i += 2;
                    break;
                }
                if tc == '`' {
                    out[i] = ' ';
                    i += 1;
                    break;
                }
                if !is_js_line_terminator(tc) {
                    out[i] = ' ';
                }
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    out
}

fn line_col_to_char_index(chars: &[char], line: usize, column: usize) -> Option<usize> {
    if line == 0 || column == 0 {
        return None;
    }
    let mut cur_line = 1usize;
    let mut idx = 0usize;
    while cur_line < line {
        if idx >= chars.len() {
            return None;
        }
        if chars[idx] == '\r' && chars.get(idx + 1) == Some(&'\n') {
            cur_line += 1;
            idx += 2;
            continue;
        }
        if is_js_line_terminator(chars[idx]) {
            cur_line += 1;
        }
        idx += 1;
    }
    // JavaScript / V8 stack columns are 1-based UTF-16 code unit offsets (non-BMP characters
    // like emoji have `len_utf16() == 2`). Translate UTF-16 column to scalar `Vec<char>` index.
    let mut utf16_col = 1usize;
    while idx < chars.len() && !is_js_line_terminator(chars[idx]) {
        if utf16_col == column {
            return Some(idx);
        }
        utf16_col += chars[idx].len_utf16();
        if utf16_col > column {
            // Column fell on the trailing surrogate of a non-BMP character.
            return None;
        }
        idx += 1;
    }
    None
}

fn prev_non_ws_index(chars: &[char], mut idx: usize) -> Option<usize> {
    while idx > 0 {
        idx -= 1;
        if !chars[idx].is_whitespace() {
            return Some(idx);
        }
    }
    None
}

fn next_non_ws_index(chars: &[char], mut idx: usize) -> Option<usize> {
    while idx < chars.len() {
        if !chars[idx].is_whitespace() {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

fn read_ident_backward(chars: &[char], end_inclusive: usize) -> Option<(usize, String)> {
    if !is_js_ident_continue(chars[end_inclusive]) {
        return None;
    }
    let mut start = end_inclusive;
    while start > 0 && is_js_ident_continue(chars[start - 1]) {
        start -= 1;
    }
    if !is_js_ident_start(chars[start]) {
        return None;
    }
    let ident: String = chars[start..=end_inclusive].iter().collect();
    Some((start, ident))
}

/// Checks that the root `expect` or `assert` identifier at `root_start` is NOT preceded by
/// `new`, `throw`, a declaration keyword, or an unrelated object property access (only bare
/// `expect`/`assert` or `chai.expect`/`chai.assert` is accepted).
fn root_assertion_receiver_is_clean(chars: &[char], root_start: usize) -> bool {
    let Some(prev) = prev_non_ws_index(chars, root_start) else {
        return true;
    };
    if chars[prev] == '.' {
        let Some(obj_end) = prev_non_ws_index(chars, prev) else {
            return false;
        };
        let Some((obj_start, obj_ident)) = read_ident_backward(chars, obj_end) else {
            return false;
        };
        if obj_ident != "chai" {
            return false;
        }
        return root_assertion_receiver_is_clean(chars, obj_start);
    }
    if let Some((_, prev_ident)) = read_ident_backward(chars, prev)
        && matches!(
            prev_ident.as_str(),
            "new" | "function" | "class" | "const" | "let" | "var" | "throw"
        )
    {
        return false;
    }
    true
}

/// Independently verifies that the exact `(line, column)` throw site reported by Vitest's
/// runner-parsed `err.stacks` inside a declared candidate file invokes a genuine assertion call
/// (`expect(...).<matcher>(...)`, `expect.soft(...).<matcher>(...)`, `expect.fail(...)`,
/// `assert(...)`, `assert.<method>(...)`, or `chai.expect`/`chai.assert`).
///
/// Rejects forged throws such as `throw Object.assign(new TypeError(...), { name: "AssertionError",
/// showDiff: false })`, even on the same line after an unrelated `expect(...)` statement, as well
/// as commented assertions and inline expressions that throw forged errors inside `expect(...)`.
fn source_site_is_js_assertion_call(source: &str, line: usize, column: usize) -> bool {
    const CHAIN_MODIFIERS: &[&str] = &[
        "not", "resolves", "rejects", "to", "be", "been", "is", "that", "which", "and", "has",
        "have", "with", "at", "of", "same", "but", "does", "still", "also", "deep", "nested",
        "own", "ordered", "any", "all", "a", "an", "soft", "poll", "strict",
    ];

    let cleaned = strip_js_comments_and_strings_preserving_coords(source);
    let Some(mut pos) = line_col_to_char_index(&cleaned, line, column) else {
        return false;
    };
    // Allow column anchored on `.` directly preceding a matcher (e.g. `.toBe(...)`).
    if cleaned[pos] == '.' {
        let Some(next) = next_non_ws_index(&cleaned, pos + 1) else {
            return false;
        };
        pos = next;
    }
    if !is_js_ident_continue(cleaned[pos]) {
        return false;
    }
    // Snap only within the same contiguous identifier (never across whitespace or punctuation).
    let mut ident_start = pos;
    while ident_start > 0 && is_js_ident_continue(cleaned[ident_start - 1]) {
        ident_start -= 1;
    }
    if !is_js_ident_start(cleaned[ident_start]) {
        return false;
    }
    let mut ident_end = pos + 1;
    while ident_end < cleaned.len() && is_js_ident_continue(cleaned[ident_end]) {
        ident_end += 1;
    }
    let ident: String = cleaned[ident_start..ident_end].iter().collect();

    // Branch A: throw site is anchored directly on `expect` or `assert`
    if ident == "expect" || ident == "assert" {
        if !root_assertion_receiver_is_clean(&cleaned, ident_start) {
            return false;
        }
        let Some(after) = next_non_ws_index(&cleaned, ident_end) else {
            return false;
        };
        if cleaned[after] == '(' {
            return true;
        }
        if cleaned[after] == '.' {
            let Some(prop_start) = next_non_ws_index(&cleaned, after + 1) else {
                return false;
            };
            if !is_js_ident_start(cleaned[prop_start]) {
                return false;
            }
            let mut prop_end = prop_start + 1;
            while prop_end < cleaned.len() && is_js_ident_continue(cleaned[prop_end]) {
                prop_end += 1;
            }
            let prop: String = cleaned[prop_start..prop_end].iter().collect();
            return prop != "extend" && prop != "AssertionError";
        }
        return false;
    }

    // Branch B: throw site is anchored on a matcher or assertion method (e.g. `.toBe(...)`,
    // `.strictEqual(...)`, `.fail(...)`) — must be invoked with `(` and rooted at `expect`/`assert`.
    if ident == "extend" || ident == "AssertionError" {
        return false;
    }
    let Some(after) = next_non_ws_index(&cleaned, ident_end) else {
        return false;
    };
    if cleaned[after] != '(' {
        return false;
    }
    let Some(mut dot_idx) = prev_non_ws_index(&cleaned, ident_start) else {
        return false;
    };
    if cleaned[dot_idx] != '.' {
        return false;
    }

    // Walk backward across `.chain` modifiers and balanced `expect(...)` call arguments.
    let mut steps = 0usize;
    while steps < 16 {
        steps += 1;
        let Some(recv_end) = prev_non_ws_index(&cleaned, dot_idx) else {
            return false;
        };
        if cleaned[recv_end] == ')' {
            // Balance backward across `(...)`, `[...]`, `{...}` to matching `(`.
            let mut paren_depth = 1usize;
            let mut bracket_depth = 0usize;
            let mut brace_depth = 0usize;
            let mut cur = recv_end;
            let mut open_paren = None;
            while cur > 0 {
                cur -= 1;
                match cleaned[cur] {
                    ')' => paren_depth += 1,
                    '(' => {
                        paren_depth -= 1;
                        if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 {
                            open_paren = Some(cur);
                            break;
                        }
                    }
                    ']' => bracket_depth += 1,
                    '[' => {
                        if bracket_depth == 0 {
                            return false;
                        }
                        bracket_depth -= 1;
                    }
                    '}' => brace_depth += 1,
                    '{' => {
                        if brace_depth == 0 {
                            return false;
                        }
                        brace_depth -= 1;
                    }
                    _ => {}
                }
            }
            let Some(open_idx) = open_paren else {
                return false;
            };
            let Some(callee_end) = prev_non_ws_index(&cleaned, open_idx) else {
                return false;
            };
            let Some((callee_start, callee)) = read_ident_backward(&cleaned, callee_end) else {
                return false;
            };
            if callee == "expect" {
                return root_assertion_receiver_is_clean(&cleaned, callee_start);
            }
            if matches!(callee.as_str(), "soft" | "poll") {
                let Some(prev_dot) = prev_non_ws_index(&cleaned, callee_start) else {
                    return false;
                };
                if cleaned[prev_dot] != '.' {
                    return false;
                }
                dot_idx = prev_dot;
                continue;
            }
            return false;
        }

        let Some((recv_start, recv_ident)) = read_ident_backward(&cleaned, recv_end) else {
            return false;
        };
        if recv_ident == "assert" || recv_ident == "expect" {
            return root_assertion_receiver_is_clean(&cleaned, recv_start);
        }
        if CHAIN_MODIFIERS.contains(&recv_ident.as_str()) {
            let Some(prev_dot) = prev_non_ws_index(&cleaned, recv_start) else {
                return false;
            };
            if cleaned[prev_dot] != '.' {
                return false;
            }
            dot_idx = prev_dot;
            continue;
        }
        return false;
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsTok {
    Ident(String),
    Str(String),
    /// String literal containing at least one backslash escape (e.g. `'node:\u0061ssert/strict'`).
    EscapedStr,
    /// JavaScript numeric literal (e.g. `1`, `0xff`, `3.14e-2`, `1_000n`).
    Num,
    /// JavaScript regular expression literal (e.g. `/\w+/gi`).
    Regex,
    Punct(char),
    /// Any `\` outside strings/comments/template-text (e.g. Unicode identifier escape `\u0061ssert`).
    EscapedIdent,
}

fn prev_token_allows_regex_literal(tokens: &[JsTok]) -> bool {
    let Some(prev) = tokens.last() else {
        return true;
    };
    match prev {
        // Explicit positive allowlist of punctuation that can immediately precede a JS regex literal
        // (excludes `)`, `]`, `}`, `.`, and postfix `++`/`--` where `/` is division).
        JsTok::Punct(ch) => {
            if (*ch == '+' || *ch == '-')
                && tokens.len() >= 2
                && tokens[tokens.len() - 2] == JsTok::Punct(*ch)
            {
                return false;
            }
            matches!(
                ch,
                '(' | '['
                    | '{'
                    | ','
                    | ';'
                    | ':'
                    | '='
                    | '?'
                    | '!'
                    | '&'
                    | '|'
                    | '^'
                    | '~'
                    | '+'
                    | '-'
                    | '*'
                    | '%'
                    | '<'
                    | '>'
                    | '/'
            )
        }
        JsTok::Ident(kw) => matches!(
            kw.as_str(),
            "return"
                | "throw"
                | "case"
                | "in"
                | "instanceof"
                | "typeof"
                | "void"
                | "delete"
                | "new"
                | "else"
                | "do"
                | "of"
                | "await"
                | "yield"
        ),
        _ => false,
    }
}

fn tokenize_js_for_shadow_scan(source: &str) -> Vec<JsTok> {
    let chars: Vec<char> = source.chars().collect();
    let len = chars.len();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut template_expr_depths: Vec<usize> = Vec::new();

    let scan_template_chunk =
        |chars: &[char],
         i: &mut usize,
         tokens: &mut Vec<JsTok>,
         template_expr_depths: &mut Vec<usize>| {
            let mut val = String::new();
            let mut has_escape = false;
            while *i < chars.len() {
                if chars[*i] == '\\' && *i + 1 < chars.len() {
                    has_escape = true;
                    val.push(chars[*i + 1]);
                    *i += 2;
                    continue;
                }
                if chars[*i] == '$' && *i + 1 < chars.len() && chars[*i + 1] == '{' {
                    if has_escape {
                        tokens.push(JsTok::EscapedStr);
                    } else {
                        tokens.push(JsTok::Str(val));
                    }
                    template_expr_depths.push(0);
                    *i += 2;
                    return;
                }
                if chars[*i] == '`' {
                    if has_escape {
                        tokens.push(JsTok::EscapedStr);
                    } else {
                        tokens.push(JsTok::Str(val));
                    }
                    *i += 1;
                    return;
                }
                val.push(chars[*i]);
                *i += 1;
            }
            if has_escape {
                tokens.push(JsTok::EscapedStr);
            } else {
                tokens.push(JsTok::Str(val));
            }
        };

    while i < len {
        let c = chars[i];
        // Closing `}` of `${...}` inside a template literal resumes template text scanning.
        if c == '}' && template_expr_depths.last().copied() == Some(0) {
            template_expr_depths.pop();
            i += 1;
            scan_template_chunk(&chars, &mut i, &mut tokens, &mut template_expr_depths);
            continue;
        }
        if c == '{' && !template_expr_depths.is_empty() {
            if let Some(top) = template_expr_depths.last_mut() {
                *top += 1;
            }
            tokens.push(JsTok::Punct('{'));
            i += 1;
            continue;
        }
        if c == '}' && !template_expr_depths.is_empty() {
            if let Some(top) = template_expr_depths.last_mut() {
                *top = top.saturating_sub(1);
            }
            tokens.push(JsTok::Punct('}'));
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '/' && i + 1 < len && chars[i + 1] == '/' {
            i += 2;
            while i < len && !is_js_line_terminator(chars[i]) {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < len && chars[i + 1] == '*' {
            i += 2;
            while i < len {
                if chars[i] == '*' && i + 1 < len && chars[i + 1] == '/' {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if c == '/' && prev_token_allows_regex_literal(&tokens) {
            // Scan JS regex literal `/pattern/flags` so regex escapes like `/\w+/` or `/\d+/`
            // are tokenized as `JsTok::Regex` rather than `JsTok::EscapedIdent`.
            let start_i = i;
            i += 1;
            let mut in_char_class = false;
            let mut closed = false;
            while i < len && !is_js_line_terminator(chars[i]) {
                if chars[i] == '\\' && i + 1 < len && !is_js_line_terminator(chars[i + 1]) {
                    i += 2;
                    continue;
                }
                if chars[i] == '[' {
                    in_char_class = true;
                } else if chars[i] == ']' {
                    in_char_class = false;
                } else if chars[i] == '/' && !in_char_class {
                    i += 1;
                    while i < len && chars[i].is_ascii_alphabetic() {
                        i += 1;
                    }
                    closed = true;
                    break;
                }
                i += 1;
            }
            if closed {
                tokens.push(JsTok::Regex);
                continue;
            }
            i = start_i + 1;
            tokens.push(JsTok::Punct('/'));
            continue;
        }
        if c == '\'' || c == '"' {
            let quote = c;
            i += 1;
            let mut val = String::new();
            let mut has_escape = false;
            while i < len {
                if chars[i] == '\\' && i + 1 < len {
                    has_escape = true;
                    val.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if chars[i] == quote {
                    i += 1;
                    break;
                }
                val.push(chars[i]);
                i += 1;
            }
            if has_escape {
                tokens.push(JsTok::EscapedStr);
            } else {
                tokens.push(JsTok::Str(val));
            }
            continue;
        }
        if c == '`' {
            i += 1;
            scan_template_chunk(&chars, &mut i, &mut tokens, &mut template_expr_depths);
            continue;
        }
        if c == '\\' {
            // Unicode escape in an identifier (e.g. `const \u0061ssert = ...`)
            tokens.push(JsTok::EscapedIdent);
            i += 1;
            continue;
        }
        if c.is_ascii_digit() {
            i += 1;
            while i < len
                && (chars[i].is_ascii_alphanumeric()
                    || chars[i] == '_'
                    || chars[i] == '.'
                    || ((chars[i] == '+' || chars[i] == '-')
                        && i > 0
                        && matches!(chars[i - 1], 'e' | 'E')))
            {
                i += 1;
            }
            tokens.push(JsTok::Num);
            continue;
        }
        if is_js_ident_start(c) {
            let start = i;
            i += 1;
            while i < len && is_js_ident_continue(chars[i]) {
                i += 1;
            }
            tokens.push(JsTok::Ident(chars[start..i].iter().collect()));
            continue;
        }
        tokens.push(JsTok::Punct(c));
        i += 1;
    }
    tokens
}

fn tok_is_ident(tok: Option<&JsTok>, name: &str) -> bool {
    matches!(tok, Some(JsTok::Ident(s)) if s == name)
}

fn tok_is_punct(tok: Option<&JsTok>, ch: char) -> bool {
    matches!(tok, Some(JsTok::Punct(c)) if *c == ch)
}

fn is_reserved_js_assertion_name(name: &str) -> bool {
    matches!(name, "expect" | "assert" | "chai")
}

fn is_non_shadowable_js_loader_or_builtin(name: &str) -> bool {
    matches!(
        name,
        "require" | "Object" | "Reflect" | "Error" | "Function"
    )
}

fn is_protected_js_binding_name(name: &str) -> bool {
    is_reserved_js_assertion_name(name) || is_non_shadowable_js_loader_or_builtin(name)
}

fn tok_is_reserved_js_assertion(tok: Option<&JsTok>) -> bool {
    matches!(tok, Some(JsTok::Ident(s)) if is_reserved_js_assertion_name(s))
}

fn tok_is_protected_js_binding(tok: Option<&JsTok>) -> bool {
    matches!(tok, Some(JsTok::Ident(s)) if is_protected_js_binding_name(s))
}

/// Walks forward across a JS member-access chain starting at `start_idx` (e.g. `assert.strict.equal`,
/// `window?.document?.defaultView`, or `assert["strict"]?.["equal"]`), returning the index of the
/// first token AFTER the chain and whether at least one member step was consumed.
fn walk_js_member_chain_end(tokens: &[JsTok], start_idx: usize) -> (usize, bool) {
    let mut cur = start_idx + 1;
    let mut has_member = false;
    while cur < tokens.len() {
        if tok_is_punct(tokens.get(cur), '.')
            && matches!(tokens.get(cur + 1), Some(JsTok::Ident(_)))
        {
            has_member = true;
            cur += 2;
            continue;
        }
        if tok_is_punct(tokens.get(cur), '?')
            && tok_is_punct(tokens.get(cur + 1), '.')
            && matches!(tokens.get(cur + 2), Some(JsTok::Ident(_)))
        {
            has_member = true;
            cur += 3;
            continue;
        }
        let bracket_open = if tok_is_punct(tokens.get(cur), '[') {
            Some(cur)
        } else if tok_is_punct(tokens.get(cur), '?')
            && tok_is_punct(tokens.get(cur + 1), '.')
            && tok_is_punct(tokens.get(cur + 2), '[')
        {
            Some(cur + 2)
        } else {
            None
        };
        if let Some(open_idx) = bracket_open {
            let mut depth = 1usize;
            let mut j = open_idx + 1;
            while j < tokens.len() && depth > 0 {
                match &tokens[j] {
                    JsTok::Punct('[') => depth += 1,
                    JsTok::Punct(']') => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            if depth == 0 {
                has_member = true;
                cur = j;
                continue;
            }
            break;
        }
        break;
    }
    (cur, has_member)
}

fn is_dangerous_global_chain_member(name: &str) -> bool {
    matches!(
        name,
        "globalThis"
            | "global"
            | "window"
            | "self"
            | "frames"
            | "top"
            | "parent"
            | "valueOf"
            | "constructor"
            | "__proto__"
            | "prototype"
            | "defaultView"
            | "contentWindow"
            | "ownerDocument"
            | "opener"
            | "frameElement"
            | "expect"
            | "assert"
            | "chai"
            | "vi"
            | "process"
            | "Object"
            | "Function"
            | "Reflect"
            | "Proxy"
            | "eval"
            | "mockReturnThis"
            | "mockImplementation"
            | "mockImplementationOnce"
    )
}

/// Returns `true` when the `}` at `close_brace_idx` closes an expression (such as an object
/// literal `const o = {}`, function expression `const f = function() {}`, or class expression
/// `const C = class {}`) rather than a statement block or declaration (`function f() {}`,
/// `if (c) {}`, `try {} catch {}`, `class C {}`, `{ stmt; }`).
fn closing_brace_ends_expression(tokens: &[JsTok], close_brace_idx: usize) -> bool {
    let mut depth = 1usize;
    let mut j = close_brace_idx;
    let mut open_brace = None;
    while j > 0 {
        j -= 1;
        match &tokens[j] {
            JsTok::Punct('}') => depth += 1,
            JsTok::Punct('{') => {
                depth -= 1;
                if depth == 0 {
                    open_brace = Some(j);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(open_b) = open_brace else {
        return false;
    };
    if open_b == 0 {
        return false;
    }
    let expr_prefix_at = |idx: usize| -> bool {
        if idx == 0 {
            return false;
        }
        match &tokens[idx - 1] {
            JsTok::Punct('>') => {
                // `=>` introduces an arrow function body (not an object literal receiver).
                !(idx >= 2 && tok_is_punct(tokens.get(idx - 2), '='))
            }
            JsTok::Punct(
                '=' | '(' | '[' | ',' | ':' | '?' | '+' | '-' | '!' | '~' | '&' | '|' | '^' | '*'
                | '/' | '%' | '<',
            ) => true,
            JsTok::Ident(kw) => matches!(
                kw.as_str(),
                "return"
                    | "yield"
                    | "await"
                    | "throw"
                    | "case"
                    | "default"
                    | "typeof"
                    | "void"
                    | "delete"
                    | "in"
                    | "of"
                    | "new"
            ),
            _ => false,
        }
    };
    // Object literal expression (`const x = {}`, `return {}`, `fn({})`, `a ? {} : {}`)
    if expr_prefix_at(open_b) {
        return true;
    }
    // Function expression (`const f = function() {}`, `const f = async function g() {}`)
    if tok_is_punct(tokens.get(open_b - 1), ')') {
        let mut pdepth = 1usize;
        let mut k = open_b - 1;
        let mut open_p = None;
        while k > 0 {
            k -= 1;
            match &tokens[k] {
                JsTok::Punct(')') => pdepth += 1,
                JsTok::Punct('(') => {
                    pdepth -= 1;
                    if pdepth == 0 {
                        open_p = Some(k);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(op) = open_p {
            // Walk back past optional function name, optional `*`, `function`, and optional `async`.
            let mut fn_kw = None;
            if op >= 1 && tok_is_ident(tokens.get(op - 1), "function") {
                fn_kw = Some(op - 1);
            } else if op >= 2
                && (matches!(
                    tokens.get(op - 1),
                    Some(JsTok::Ident(_) | JsTok::Punct('*'))
                ))
                && tok_is_ident(tokens.get(op - 2), "function")
            {
                fn_kw = Some(op - 2);
            } else if op >= 3
                && matches!(tokens.get(op - 1), Some(JsTok::Ident(_)))
                && tok_is_punct(tokens.get(op - 2), '*')
                && tok_is_ident(tokens.get(op - 3), "function")
            {
                fn_kw = Some(op - 3);
            }
            if let Some(mut start_kw) = fn_kw {
                if start_kw >= 1 && tok_is_ident(tokens.get(start_kw - 1), "async") {
                    start_kw -= 1;
                }
                return expr_prefix_at(start_kw);
            }
        }
        return false;
    }
    // Class expression (`const C = class {}`, `const C = class Foo {}`)
    if tok_is_ident(tokens.get(open_b - 1), "class") {
        return expr_prefix_at(open_b - 1);
    }
    if open_b >= 2
        && matches!(tokens.get(open_b - 1), Some(JsTok::Ident(_)))
        && tok_is_ident(tokens.get(open_b - 2), "class")
    {
        return expr_prefix_at(open_b - 2);
    }
    false
}

/// Returns `true` when the `)` at `close_paren_idx` closes a control-flow statement header
/// (`if (...)`, `while (...)`, `for (...)`, `with (...)`) rather than a value expression, so an
/// immediately following `[...]` (e.g. `if (ready) ['a' + 'b'].forEach(log);`) is an array literal.
fn closing_paren_ends_control_flow_header(tokens: &[JsTok], close_paren_idx: usize) -> bool {
    let mut depth = 1usize;
    let mut j = close_paren_idx;
    while j > 0 {
        j -= 1;
        match &tokens[j] {
            JsTok::Punct(')') => depth += 1,
            JsTok::Punct('(') => {
                depth -= 1;
                if depth == 0 {
                    return j > 0
                        && !tok_is_punct(tokens.get(j.saturating_sub(2)), '.')
                        && matches!(
                            tokens.get(j - 1),
                            Some(JsTok::Ident(kw))
                                if matches!(kw.as_str(), "if" | "while" | "for" | "with")
                        );
                }
            }
            _ => {}
        }
    }
    false
}

/// Returns `true` when `[` at `bracket_idx` opens a computed member access (`obj[k]`,
/// `fn()[k]`, `obj?.[k]`, `obj![k]`) rather than an array literal (`const a = ['a' + 'b']`),
/// destructuring pattern (`const [a] = ...`), or TypeScript tuple type.
fn is_computed_member_open_bracket(tokens: &[JsTok], bracket_idx: usize) -> bool {
    if bracket_idx == 0 {
        return false;
    }
    match &tokens[bracket_idx - 1] {
        JsTok::Punct(']') | JsTok::Str(_) | JsTok::EscapedStr | JsTok::Num => true,
        JsTok::Punct(')') => !closing_paren_ends_control_flow_header(tokens, bracket_idx - 1),
        JsTok::Punct('}') => closing_brace_ends_expression(tokens, bracket_idx - 1),
        JsTok::Punct('.') => bracket_idx >= 2 && tok_is_punct(tokens.get(bracket_idx - 2), '?'),
        JsTok::Punct('!') => {
            bracket_idx >= 2
                && match tokens.get(bracket_idx - 2) {
                    Some(
                        JsTok::Ident(_)
                        | JsTok::EscapedIdent
                        | JsTok::Punct(']' | ')')
                        | JsTok::Str(_)
                        | JsTok::EscapedStr
                        | JsTok::Num,
                    ) => true,
                    Some(JsTok::Punct('}')) => {
                        closing_brace_ends_expression(tokens, bracket_idx - 2)
                    }
                    _ => false,
                }
        }
        JsTok::Ident(prev) => !matches!(
            prev.as_str(),
            "return"
                | "yield"
                | "await"
                | "case"
                | "typeof"
                | "void"
                | "delete"
                | "in"
                | "of"
                | "new"
                | "throw"
                | "else"
                | "do"
                | "export"
                | "default"
                | "extends"
                | "instanceof"
                | "const"
                | "let"
                | "var"
                | "as"
                | "satisfies"
        ),
        JsTok::EscapedIdent => true,
        _ => false,
    }
}

/// Returns `true` if `tokens` accesses prototype/constructor escape properties (`.constructor`,
/// `?.constructor`, `{ constructor }`, `.__proto__`, `getPrototypeOf`, `setPrototypeOf`) while
/// preserving ordinary TypeScript/JavaScript class `constructor(...)` declarations.
fn tokens_access_prototype_escape(tokens: &[JsTok]) -> bool {
    for (i, t) in tokens.iter().enumerate() {
        match t {
            JsTok::EscapedIdent => return true,
            JsTok::Ident(s)
                if matches!(
                    s.as_str(),
                    "__proto__" | "getPrototypeOf" | "setPrototypeOf"
                ) =>
            {
                return true;
            }
            JsTok::Ident(s) if s == "constructor" => {
                // Allow class/object method declaration `constructor(...)` when NOT preceded by `.`
                // and NOT inside a destructuring pattern (`{ constructor }` / `{ constructor: F }`).
                let is_member_prop = i > 0 && tok_is_punct(tokens.get(i - 1), '.');
                let is_class_ctor_decl = !is_member_prop
                    && tok_is_punct(tokens.get(i + 1), '(')
                    && (i == 0
                        || matches!(
                            tokens.get(i - 1),
                            Some(JsTok::Punct('{' | ';' | '}')) | Some(JsTok::Ident(_))
                        ));
                if is_member_prop || !is_class_ctor_decl {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn global_chain_has_dangerous_continuation(tokens: &[JsTok], start_idx: usize) -> bool {
    global_chain_has_dangerous_continuation_inner(tokens, start_idx, false, false)
}

fn vi_safe_call_has_dangerous_continuation(
    tokens: &[JsTok],
    close_paren: usize,
    is_vi_fn: bool,
) -> bool {
    global_chain_has_dangerous_continuation_inner(tokens, close_paren, true, is_vi_fn)
}

/// Checks every chained continuation after `start_idx` on a global-object or `vi` access
/// (`.prop`, `?.prop`, `[...]`, `?.[...]`, `(...)`, `?.(...)`, and TypeScript non-null `!`)
/// and returns `true` if any step uses computed brackets, reaches a prototype/DOM-window/assertion
/// escape property, or has malformed delimiters.
fn global_chain_has_dangerous_continuation_inner(
    tokens: &[JsTok],
    start_idx: usize,
    allow_local_mock_impl: bool,
    is_vi_fn: bool,
) -> bool {
    let is_dangerous = |s: &str, prop_idx: usize, prev_prop: Option<&str>| {
        if s == "top"
            && matches!(
                prev_prop,
                Some("getBoundingClientRect" | "getComputedStyle" | "style")
            )
        {
            return false;
        }
        if allow_local_mock_impl
            && matches!(
                s,
                "mockImplementation" | "mockImplementationOnce" | "mockReturnThis"
            )
        {
            return false;
        }
        if allow_local_mock_impl {
            if s == "mock" {
                // On `vi.fn()`, read-only `.mock` (e.g. `vi.fn().mock.calls`) is the Mock state
                // inspection object (not `vi.mock(...)`), whereas `.mock(...)`, assignment, or
                // `.mock` on any non-`vi.fn` fluent `vi` call remains blocked.
                let next_is_call = tok_is_punct(tokens.get(prop_idx + 1), '(')
                    || (tok_is_punct(tokens.get(prop_idx + 1), '?')
                        && tok_is_punct(tokens.get(prop_idx + 2), '.')
                        && tok_is_punct(tokens.get(prop_idx + 3), '('));
                if is_vi_fn && !next_is_call && !is_js_assignment_op_at(tokens, prop_idx + 1) {
                    return false;
                }
                return true;
            }
            if matches!(
                s,
                "doMock"
                    | "unmock"
                    | "doUnmock"
                    | "stubGlobal"
                    | "stubEnv"
                    | "unstubAllGlobals"
                    | "unstubAllEnvs"
                    | "spyOn"
                    | "hoisted"
                    | "importActual"
                    | "importMock"
                    | "mockObject"
            ) {
                return true;
            }
        }
        is_dangerous_global_chain_member(s)
    };
    let mut cur = start_idx + 1;
    let mut last_prop: Option<&str> = match tokens.get(start_idx) {
        Some(JsTok::Ident(s)) => Some(s.as_str()),
        _ => None,
    };
    while cur < tokens.len() {
        // Step over TypeScript non-null assertions (e.g. `window.document!.defaultView`).
        if tok_is_punct(tokens.get(cur), '!')
            && (tok_is_punct(tokens.get(cur + 1), '.')
                || tok_is_punct(tokens.get(cur + 1), '?')
                || tok_is_punct(tokens.get(cur + 1), '[')
                || tok_is_punct(tokens.get(cur + 1), '('))
        {
            cur += 1;
            continue;
        }
        if tok_is_punct(tokens.get(cur), '.') {
            match tokens.get(cur + 1) {
                Some(JsTok::Ident(s)) => {
                    if is_dangerous(s, cur + 1, last_prop) {
                        return true;
                    }
                    last_prop = Some(s.as_str());
                    cur += 2;
                    continue;
                }
                _ => return true,
            }
        }
        if tok_is_punct(tokens.get(cur), '?') && tok_is_punct(tokens.get(cur + 1), '.') {
            match tokens.get(cur + 2) {
                Some(JsTok::Ident(s)) => {
                    if is_dangerous(s, cur + 2, last_prop) {
                        return true;
                    }
                    last_prop = Some(s.as_str());
                    cur += 3;
                    continue;
                }
                Some(JsTok::Punct('(')) => {
                    let Some(close) = find_matching_paren(tokens, cur + 2) else {
                        return true;
                    };
                    cur = close + 1;
                    continue;
                }
                Some(JsTok::Punct('[')) => {
                    if let Some(JsTok::Str(s)) = tokens.get(cur + 3)
                        && tok_is_punct(tokens.get(cur + 4), ']')
                        && !is_protected_js_binding_name(s)
                        && !is_dangerous(s, cur + 3, last_prop)
                        && !matches!(s.as_str(), "document" | "mock")
                        && !is_js_assignment_op_at(tokens, cur + 5)
                    {
                        last_prop = Some(s.as_str());
                        cur += 5;
                        continue;
                    }
                    // Also allow harmless optional numeric indexing (e.g.
                    // `window.location.pathname.match(/[a-z]+/)?.[0]`) directly after pure
                    // string/array methods that cannot return a DOM Window/Element.
                    if matches!(tokens.get(cur + 3), Some(JsTok::Num))
                        && tok_is_punct(tokens.get(cur + 4), ']')
                        && matches!(
                            last_prop,
                            Some(
                                "split"
                                    | "match"
                                    | "slice"
                                    | "exec"
                                    | "entries"
                                    | "keys"
                                    | "values"
                                    | "toString"
                                    | "trim"
                            )
                        )
                    {
                        last_prop = None;
                        cur += 5;
                        continue;
                    }
                    return true;
                }
                _ => return true,
            }
        }
        if tok_is_punct(tokens.get(cur), '[') {
            // Allow read-only plain string-literal property reads (e.g. `window.location['pathname']`)
            // while continuing to validate every subsequent chained access for dangerous properties.
            if let Some(JsTok::Str(s)) = tokens.get(cur + 1)
                && tok_is_punct(tokens.get(cur + 2), ']')
                && !is_protected_js_binding_name(s)
                && !is_dangerous(s, cur + 1, last_prop)
                && !matches!(s.as_str(), "document" | "mock")
                && !is_js_assignment_op_at(tokens, cur + 3)
            {
                last_prop = Some(s.as_str());
                cur += 3;
                continue;
            }
            // Allow harmless numeric indexing (e.g. `window.location.pathname.split('/')[0]`)
            // ONLY directly after pure string/array methods that cannot return a DOM Window/Element,
            // while still continuing to validate any chained property after `]`.
            if matches!(tokens.get(cur + 1), Some(JsTok::Num))
                && tok_is_punct(tokens.get(cur + 2), ']')
                && matches!(
                    last_prop,
                    Some(
                        "split"
                            | "match"
                            | "slice"
                            | "exec"
                            | "entries"
                            | "keys"
                            | "values"
                            | "toString"
                            | "trim"
                    )
                )
            {
                last_prop = None;
                cur += 3;
                continue;
            }
            return true;
        }
        if tok_is_punct(tokens.get(cur), '(') {
            let Some(close) = find_matching_paren(tokens, cur) else {
                return true;
            };
            cur = close + 1;
            continue;
        }
        break;
    }
    false
}

fn tok_is_global_object(tok: Option<&JsTok>) -> bool {
    matches!(
        tok,
        Some(JsTok::Ident(s)) if matches!(s.as_str(), "globalThis" | "global" | "window" | "self")
    )
}

fn tok_is_dom_window_alias(tok: Option<&JsTok>) -> bool {
    matches!(
        tok,
        Some(JsTok::Ident(s)) if matches!(s.as_str(), "frames" | "top" | "parent")
    )
}

fn is_js_assignment_op_at(tokens: &[JsTok], idx: usize) -> bool {
    // Plain `=` (excluding `==`, `===`, `=>`)
    if tok_is_punct(tokens.get(idx), '=')
        && !tok_is_punct(tokens.get(idx + 1), '=')
        && !tok_is_punct(tokens.get(idx + 1), '>')
    {
        return true;
    }
    // Compound logical assignment `??=`, `||=`, `&&=`
    let is_double_op = |ch: char| {
        tok_is_punct(tokens.get(idx), ch)
            && tok_is_punct(tokens.get(idx + 1), ch)
            && tok_is_punct(tokens.get(idx + 2), '=')
            && !tok_is_punct(tokens.get(idx + 3), '=')
    };
    is_double_op('?') || is_double_op('|') || is_double_op('&')
}

const ALLOWED_VI_SAFE_METHODS: &[&str] = &[
    "fn",
    "useFakeTimers",
    "useRealTimers",
    "advanceTimersByTime",
    "advanceTimersByTimeAsync",
    "advanceTimersToNextTimer",
    "advanceTimersToNextTimerAsync",
    "runAllTimers",
    "runAllTimersAsync",
    "runOnlyPendingTimers",
    "runOnlyPendingTimersAsync",
    "setSystemTime",
    "getMockedSystemTime",
    "getRealSystemTime",
    "clearAllTimers",
    "getTimerCount",
    "clearAllMocks",
    "resetAllMocks",
    "restoreAllMocks",
    "waitFor",
    "waitUntil",
];

fn is_protected_js_global_stub_target(name: &str) -> bool {
    is_protected_js_binding_name(name)
        || matches!(
            name,
            "vi" | "process"
                | "globalThis"
                | "global"
                | "window"
                | "self"
                | "frames"
                | "top"
                | "parent"
                | "AssertionError"
                | "ChaiAssertionError"
                | "TypeError"
                | "RangeError"
                | "ReferenceError"
                | "SyntaxError"
                | "URIError"
                | "EvalError"
                | "AggregateError"
                | "Proxy"
                | "Symbol"
                | "String"
                | "Array"
                | "Promise"
                | "eval"
                | "module"
                | "exports"
        )
}

fn vi_call_result_is_unescaped_statement(
    tokens: &[JsTok],
    vi_root_idx: usize,
    paren_idx: usize,
) -> bool {
    let Some(mut close_paren) = find_matching_paren(tokens, paren_idx) else {
        return false;
    };
    // Unwrap balanced grouping parentheses (`(vi.clearAllMocks())`, `((vi.clearAllMocks()))`)
    // and leading `await` (`await vi.resetAllMocks()`, `await (vi.resetAllMocks())`) while never
    // unwrapping call arguments (`sink(vi.clearAllMocks())`) or assignments (`const v = (vi.clearAllMocks())`).
    let mut root_idx = vi_root_idx;
    loop {
        if root_idx > 0
            && tok_is_ident(tokens.get(root_idx - 1), "await")
            && !tok_is_punct(tokens.get(root_idx.saturating_sub(2)), '.')
        {
            root_idx -= 1;
            continue;
        }
        if root_idx > 0
            && tok_is_punct(tokens.get(root_idx - 1), '(')
            && tok_is_punct(tokens.get(close_paren + 1), ')')
        {
            let is_grouping_paren = root_idx == 1
                || matches!(
                    tokens.get(root_idx - 2),
                    Some(JsTok::Punct(';' | '{' | '}' | '('))
                )
                || matches!(
                    tokens.get(root_idx - 2),
                    Some(JsTok::Ident(kw)) if matches!(kw.as_str(), "void" | "await")
                );
            if is_grouping_paren {
                root_idx -= 1;
                close_paren += 1;
                continue;
            }
        }
        break;
    }
    // Explicitly discarded `void vi.<method>(...)` or `void await vi.<method>(...)`
    // always evaluates to `undefined`, so the returned `vi` receiver cannot escape as long as no
    // property/call continuation is chained onto the call itself.
    if root_idx > 0
        && tok_is_ident(tokens.get(root_idx - 1), "void")
        && !tok_is_punct(tokens.get(root_idx.saturating_sub(2)), '.')
    {
        return match tokens.get(close_paren + 1) {
            None | Some(JsTok::Punct(';' | '}' | ')' | ',')) => true,
            Some(JsTok::Ident(next)) => {
                !matches!(next.as_str(), "in" | "instanceof" | "as" | "satisfies")
            }
            _ => false,
        };
    }
    // Strictly positive allowlist of tokens that may immediately precede a standalone
    // `vi.stubGlobal(...)` / `vi.mock(...)` expression statement (blocks `=`, `=>` (`>`),
    // `(`, `[`, `,`, `:`, `?`, unary/binary operators, `return`, `throw`, `yield`, `await`,
    // `export default`, etc.).
    if root_idx > 0 {
        let allowed_pred = match tokens.get(root_idx - 1) {
            Some(JsTok::Punct(';'))
            | Some(JsTok::Punct('}'))
            | Some(JsTok::Punct(')'))
            | Some(JsTok::Punct(']'))
            | Some(JsTok::Str(_) | JsTok::Num) => true,
            // Distinguish JS statement blocks (`() => { ... }`, `if (x) { ... }`, `try { ... }`,
            // `else { ... }`) from JSX expression containers (`<div value={...} />`, `<div>{...}</div>`).
            Some(JsTok::Punct('{')) => {
                root_idx == 1
                    || matches!(
                        tokens.get(root_idx - 2),
                        Some(JsTok::Punct(')' | ';' | '{' | '}'))
                    )
                    || (root_idx >= 3
                        && tok_is_punct(tokens.get(root_idx - 3), '=')
                        && tok_is_punct(tokens.get(root_idx - 2), '>'))
                    || matches!(
                        tokens.get(root_idx - 2),
                        Some(JsTok::Ident(kw))
                            if matches!(kw.as_str(), "try" | "else" | "finally" | "do")
                    )
            }
            Some(JsTok::Ident(kw)) => !matches!(
                kw.as_str(),
                "return"
                    | "throw"
                    | "yield"
                    | "await"
                    | "export"
                    | "default"
                    | "case"
                    | "in"
                    | "of"
                    | "instanceof"
                    | "typeof"
                    | "void"
                    | "delete"
                    | "new"
            ),
            _ => false,
        };
        if !allowed_pred {
            return false;
        }
    }
    // Strictly positive allowlist of tokens that may immediately follow the call's closing `)`:
    // EOF, `;`, `}`, or a new ASI statement identifier (blocks `[...]`, `.prop`, `(`, `)`, `]`,
    // `,`, operators, `as`/`satisfies`, and template tail `Str` from tagged templates like
    // `` capture`${vi.stubGlobal('fetch', fn)}` ``).
    match tokens.get(close_paren + 1) {
        None | Some(JsTok::Punct(';' | '}')) => true,
        Some(JsTok::Ident(next)) => {
            !matches!(next.as_str(), "in" | "instanceof" | "as" | "satisfies")
        }
        _ => false,
    }
}

/// Returns `true` only when `expect` in `tokens` cannot be locally shadowed, re-bound,
/// or imported from a non-`'vitest'` module (and no `with` statement is present).
fn expect_binding_is_trusted_in_file(tokens: &[JsTok]) -> bool {
    let mut i = 0usize;
    while i < tokens.len() {
        if tok_is_ident(tokens.get(i), "with") {
            return false;
        }
        // Allow `import { ..., expect, ... } from 'vitest'` (rejecting `foo as expect` or other modules).
        if tok_is_ident(tokens.get(i), "import")
            && tok_is_punct(tokens.get(i + 1), '{')
            && let Some(close_b) = ((i + 2)..tokens.len())
                .find(|&k| tok_is_punct(tokens.get(k), '}') || tok_is_punct(tokens.get(k), '{'))
            && tok_is_punct(tokens.get(close_b), '}')
            && tok_is_ident(tokens.get(close_b + 1), "from")
            && matches!(tokens.get(close_b + 2), Some(JsTok::Str(m)) if m == "vitest")
        {
            let mut valid_import = true;
            for j in (i + 2)..close_b {
                if tok_is_ident(tokens.get(j), "expect") && tok_is_ident(tokens.get(j - 1), "as") {
                    valid_import = false;
                    break;
                }
            }
            if valid_import {
                i = close_b + 3;
                continue;
            }
        }
        if tok_is_ident(tokens.get(i), "expect") {
            // Property accesses (`obj.expect`) do not bind the free identifier `expect`.
            if tok_is_punct(tokens.get(i.saturating_sub(1)), '.') {
                i += 1;
                continue;
            }
            // Reject any keyword that can declare or re-bind `expect`.
            if i > 0
                && matches!(
                    tokens.get(i - 1),
                    Some(JsTok::Ident(kw))
                        if matches!(
                            kw.as_str(),
                            "function"
                                | "class"
                                | "const"
                                | "let"
                                | "var"
                                | "import"
                                | "export"
                                | "as"
                                | "get"
                                | "set"
                                | "static"
                                | "public"
                                | "private"
                                | "protected"
                                | "override"
                                | "readonly"
                                | "abstract"
                                | "declare"
                                | "async"
                        )
                )
            {
                return false;
            }
            if i > 0 && tok_is_punct(tokens.get(i - 1), '*') {
                return false;
            }
            if tok_is_punct(tokens.get(i + 1), '(') {
                let Some(close_p) = find_matching_paren(tokens, i + 1) else {
                    return false;
                };
                // Reject method/function declarations (`expect(x) { ... }` or `expect(x): T { ... }`).
                if matches!(
                    tokens.get(close_p + 1),
                    Some(JsTok::Punct('{')) | Some(JsTok::Punct(':'))
                ) {
                    return false;
                }
                i += 1;
                continue;
            }
            if tok_is_punct(tokens.get(i + 1), '.')
                && matches!(tokens.get(i + 2), Some(JsTok::Ident(_)))
            {
                let (chain_end, _) = walk_js_member_chain_end(tokens, i);
                if is_js_assignment_op_at(tokens, chain_end) {
                    return false;
                }
                i += 1;
                continue;
            }
            // Any other bare occurrence (`(expect) =>`, `(a, expect: any) =>`, `const { expect } =`,
            // `expect = ...`, `import { expect } from './fake'`) fails closed.
            return false;
        }
        i += 1;
    }
    true
}

/// Validates that `expect(...)` ending at `expect_close_paren` (starting at `expect_idx`)
/// is a standalone, unescaped Vitest matcher assertion
/// (`[await] expect(...)[.not|.resolves|.rejects].to*(...)`) whose `expect` binding is
/// unshadowed in the file.
fn vi_mocked_expect_wrapper_is_safe(
    tokens: &[JsTok],
    expect_idx: usize,
    expect_close_paren: usize,
) -> bool {
    if !tok_is_ident(tokens.get(expect_idx), "expect")
        || tok_is_punct(tokens.get(expect_idx.saturating_sub(1)), '.')
        || !tok_is_punct(tokens.get(expect_close_paren), ')')
        || !expect_binding_is_trusted_in_file(tokens)
    {
        return false;
    }
    let mut cur = expect_close_paren + 1;
    let mut mods = 0usize;
    while mods < 2
        && tok_is_punct(tokens.get(cur), '.')
        && matches!(
            tokens.get(cur + 1),
            Some(JsTok::Ident(m)) if matches!(m.as_str(), "not" | "resolves" | "rejects")
        )
    {
        cur += 2;
        mods += 1;
    }
    if !tok_is_punct(tokens.get(cur), '.') {
        return false;
    }
    let Some(JsTok::Ident(matcher)) = tokens.get(cur + 1) else {
        return false;
    };
    if !matcher.starts_with("to") || !tok_is_punct(tokens.get(cur + 2), '(') {
        return false;
    }
    let stmt_root = if expect_idx > 0 && tok_is_ident(tokens.get(expect_idx - 1), "await") {
        expect_idx - 1
    } else {
        expect_idx
    };
    vi_call_result_is_unescaped_statement(tokens, stmt_root, cur + 2)
}

fn stub_global_value_slice_has_forbidden_tokens(slice: &[JsTok]) -> bool {
    for (idx, t) in slice.iter().enumerate() {
        match t {
            JsTok::EscapedIdent | JsTok::EscapedStr => return true,
            // Reject any computed member access (`[]['filter']`, `obj['constructor']`, `fn()[k]`,
            // `a?.['b']`) inside stub/spy values while preserving plain array literals (`return []`,
            // `{ items: [1, 2] }`, `() => []`).
            JsTok::Punct('[') => {
                if idx > 0 {
                    let is_computed_member = match &slice[idx - 1] {
                        JsTok::Punct(']' | ')' | '}') | JsTok::Str(_) | JsTok::Num => true,
                        JsTok::Punct('.') if idx >= 2 && tok_is_punct(slice.get(idx - 2), '?') => {
                            true
                        }
                        JsTok::Ident(prev) => !matches!(
                            prev.as_str(),
                            "return"
                                | "yield"
                                | "await"
                                | "case"
                                | "typeof"
                                | "void"
                                | "delete"
                                | "in"
                                | "of"
                                | "new"
                                | "throw"
                        ),
                        _ => false,
                    };
                    if is_computed_member {
                        return true;
                    }
                }
            }
            JsTok::Str(s) => {
                if matches!(
                    s.as_str(),
                    "constructor"
                        | "__proto__"
                        | "prototype"
                        | "defaultView"
                        | "contentWindow"
                        | "ownerDocument"
                        | "opener"
                        | "valueOf"
                        | "globalThis"
                        | "global"
                        | "window"
                        | "self"
                        | "frames"
                        | "top"
                        | "parent"
                        | "expect"
                        | "assert"
                        | "chai"
                        | "vi"
                        | "process"
                ) || s.contains("return this")
                {
                    return true;
                }
            }
            JsTok::Ident(s) => {
                // Allow `vi.fn(...)` inside a stub value, while rejecting all other `vi` accesses.
                if s == "vi"
                    && tok_is_punct(slice.get(idx + 1), '.')
                    && tok_is_ident(slice.get(idx + 2), "fn")
                    && tok_is_punct(slice.get(idx + 3), '(')
                {
                    continue;
                }
                if is_protected_js_global_stub_target(s)
                    || matches!(
                        s.as_str(),
                        "this"
                            | "function"
                            | "arguments"
                            | "new"
                            | "class"
                            | "Function"
                            | "Object"
                            | "Reflect"
                            | "require"
                            | "import"
                            | "defaultView"
                            | "contentWindow"
                            | "ownerDocument"
                            | "opener"
                            | "valueOf"
                            | "constructor"
                            | "__proto__"
                            | "mockReturnThis"
                            | "mockImplementation"
                            | "mockImplementationOnce"
                    )
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Validates a mock configuration method chained onto `vi.spyOn(...)` or `vi.mocked(...)`.
/// Rejects `mockReturnThis`, unknown/custom mock methods, non-arrow `mockImplementation`
/// arguments (e.g. `function(){return this}` or imported helpers), and computed-bracket /
/// global-escape payloads inside return values.
fn vi_mock_config_method_is_safe(tokens: &[JsTok], method: &str, paren_idx: usize) -> bool {
    let Some(close_p) = find_matching_paren(tokens, paren_idx) else {
        return false;
    };
    match method {
        "mockImplementation" | "mockImplementationOnce" => {
            stub_global_inline_value_is_safe(tokens, paren_idx + 1, close_p, false)
        }
        "mockReturnValue"
        | "mockReturnValueOnce"
        | "mockResolvedValue"
        | "mockResolvedValueOnce"
        | "mockRejectedValue"
        | "mockRejectedValueOnce" => {
            close_p == paren_idx + 1
                || stub_global_const_expr_is_safe(tokens, paren_idx + 1, close_p, 0)
        }
        "mockClear" | "mockReset" | "mockRestore" => close_p == paren_idx + 1,
        "mockName" => {
            close_p == paren_idx + 2
                && matches!(tokens.get(paren_idx + 1), Some(JsTok::Str(_)))
                && !stub_global_value_slice_has_forbidden_tokens(&tokens[paren_idx + 1..close_p])
        }
        _ => false,
    }
}

/// Strictly returns `true` ONLY when token index `idx` is provably a binding target — never an
/// ordinary call argument such as `sink(d)\n{}`, `cond ? sink(d) : 0`, `for (sink(d);;)`,
/// or a default-value expression `function g(x = d) {}`.
fn token_index_is_proven_binding_target(tokens: &[JsTok], idx: usize) -> bool {
    // Direct arrow single-parameter `d => ...`
    if tok_is_punct(tokens.get(idx + 1), '=') && tok_is_punct(tokens.get(idx + 2), '>') {
        return true;
    }
    if idx == 0 {
        return false;
    }
    // In any parameter/destructuring binding target, the bound identifier is immediately preceded
    // by `(`, `,`, `{`, `[`, `:` (renamed property `{ a: d }`), or `...`, NEVER `=` (default value).
    let prev_is_binding_sep = matches!(
        tokens.get(idx - 1),
        Some(JsTok::Punct('(' | ',' | '{' | '[' | ':'))
    ) || (idx >= 3
        && tok_is_punct(tokens.get(idx - 1), '.')
        && tok_is_punct(tokens.get(idx - 2), '.')
        && tok_is_punct(tokens.get(idx - 3), '.'));
    let next_is_binding_end = matches!(
        tokens.get(idx + 1),
        Some(JsTok::Punct(')' | ',' | ':' | '=' | '}' | ']' | '?'))
    );
    if !prev_is_binding_sep || !next_is_binding_end {
        return false;
    }
    let mut p_depth = 0usize;
    let mut b_depth = 0usize;
    let mut k_depth = 0usize;
    let mut j = idx;
    while j > 0 {
        j -= 1;
        match &tokens[j] {
            JsTok::Punct(';') if p_depth == 0 && b_depth == 0 && k_depth == 0 => break,
            JsTok::Punct(')') => p_depth += 1,
            JsTok::Punct('(') => {
                if p_depth == 0 {
                    // Stop at the innermost enclosing `(...)` so `((x = sink(d)) => {})` never
                    // climbs out of `sink(d)` into the outer arrow parameter list.
                    return find_matching_paren(tokens, j).is_some_and(|close_p| {
                        classify_param_list_continuation(tokens, j, close_p).is_some()
                    });
                }
                p_depth -= 1;
            }
            JsTok::Punct('}') => b_depth += 1,
            JsTok::Punct('{') => {
                if b_depth == 0 {
                    let mut d = 1usize;
                    let mut m = j + 1;
                    while m < tokens.len() && d > 0 {
                        match &tokens[m] {
                            JsTok::Punct('{') => d += 1,
                            JsTok::Punct('}') => d -= 1,
                            _ => {}
                        }
                        m += 1;
                    }
                    if d == 0
                        && (is_js_assignment_op_at(tokens, m)
                            || tok_is_ident(tokens.get(m), "of")
                            || tok_is_ident(tokens.get(m), "in"))
                    {
                        return true;
                    }
                } else {
                    b_depth -= 1;
                }
            }
            JsTok::Punct(']') => k_depth += 1,
            JsTok::Punct('[') => {
                if k_depth == 0 {
                    let mut d = 1usize;
                    let mut m = j + 1;
                    while m < tokens.len() && d > 0 {
                        match &tokens[m] {
                            JsTok::Punct('[') => d += 1,
                            JsTok::Punct(']') => d -= 1,
                            _ => {}
                        }
                        m += 1;
                    }
                    if d == 0
                        && (is_js_assignment_op_at(tokens, m)
                            || tok_is_ident(tokens.get(m), "of")
                            || tok_is_ident(tokens.get(m), "in"))
                    {
                        return true;
                    }
                } else {
                    k_depth -= 1;
                }
            }
            _ => {}
        }
    }
    false
}

/// Returns `true` if token index `idx` sits inside an enclosing `(...)` parameter/catch header
/// (whose matching `)` is followed by `{`, `=>`, or `:`) or an enclosing `{...}` / `[...]`
/// destructuring target (whose closing bracket is followed by `=`, `in`, or `of`), preventing
/// same-name local bindings from shadowing a validated `const` stub initializer.
fn token_index_is_in_shadowing_binding_context(tokens: &[JsTok], idx: usize) -> bool {
    // Direct arrow single-parameter `f => ...`
    if tok_is_punct(tokens.get(idx + 1), '=') && tok_is_punct(tokens.get(idx + 2), '>') {
        return true;
    }
    // Walk backward to find enclosing `(`, `{`, or `[` frames around `idx`.
    let mut p_depth = 0usize;
    let mut b_depth = 0usize;
    let mut k_depth = 0usize;
    let mut j = idx;
    while j > 0 {
        j -= 1;
        match &tokens[j] {
            JsTok::Punct(')') => p_depth += 1,
            JsTok::Punct('(') => {
                if p_depth == 0 {
                    if let Some(close_p) = find_matching_paren(tokens, j)
                        && (matches!(
                            tokens.get(close_p + 1),
                            Some(JsTok::Punct('{')) | Some(JsTok::Punct(':'))
                        ) || (tok_is_punct(tokens.get(close_p + 1), '=')
                            && tok_is_punct(tokens.get(close_p + 2), '>')))
                    {
                        return true;
                    }
                    // Also reject default parameter `function g(f = x)` where `(` closes before `{`/`=>`
                    // (handled above) AND `for (const ...)` where `(` closes before `{` or statement.
                    if j > 0 && tok_is_ident(tokens.get(j - 1), "for") {
                        return true;
                    }
                } else {
                    p_depth -= 1;
                }
            }
            JsTok::Punct('}') => b_depth += 1,
            JsTok::Punct('{') => {
                if b_depth == 0 {
                    // Find matching `}` to check destructuring `{ f } = ...` / `{ f } of ...` / `{ f } in ...`
                    let mut d = 1usize;
                    let mut m = j + 1;
                    while m < tokens.len() && d > 0 {
                        match &tokens[m] {
                            JsTok::Punct('{') => d += 1,
                            JsTok::Punct('}') => d -= 1,
                            _ => {}
                        }
                        m += 1;
                    }
                    if d == 0
                        && (is_js_assignment_op_at(tokens, m)
                            || tok_is_ident(tokens.get(m), "of")
                            || tok_is_ident(tokens.get(m), "in"))
                    {
                        return true;
                    }
                } else {
                    b_depth -= 1;
                }
            }
            JsTok::Punct(']') => k_depth += 1,
            JsTok::Punct('[') => {
                if k_depth == 0 {
                    let mut d = 1usize;
                    let mut m = j + 1;
                    while m < tokens.len() && d > 0 {
                        match &tokens[m] {
                            JsTok::Punct('[') => d += 1,
                            JsTok::Punct(']') => d -= 1,
                            _ => {}
                        }
                        m += 1;
                    }
                    if d == 0
                        && (is_js_assignment_op_at(tokens, m)
                            || tok_is_ident(tokens.get(m), "of")
                            || tok_is_ident(tokens.get(m), "in"))
                    {
                        return true;
                    }
                } else {
                    k_depth -= 1;
                }
            }
            _ => {}
        }
    }
    false
}

fn stub_global_tokens_forbid_unsafe_mock_mutation(tokens: &[JsTok]) -> bool {
    for (idx, t) in tokens.iter().enumerate() {
        if let JsTok::Ident(s) = t {
            if s == "mockReturnThis" {
                return false;
            }
            if matches!(s.as_str(), "mockImplementation" | "mockImplementationOnce") {
                if !tok_is_punct(tokens.get(idx + 1), '(') {
                    return false;
                }
                let Some(close_p) = find_matching_paren(tokens, idx + 1) else {
                    return false;
                };
                if !stub_global_inline_value_is_safe(tokens, idx + 2, close_p, false) {
                    return false;
                }
            }
            if matches!(
                s.as_str(),
                "mockReturnValue"
                    | "mockReturnValueOnce"
                    | "mockResolvedValue"
                    | "mockResolvedValueOnce"
                    | "mockRejectedValue"
                    | "mockRejectedValueOnce"
            ) {
                if !tok_is_punct(tokens.get(idx + 1), '(') {
                    return false;
                }
                let Some(close_p) = find_matching_paren(tokens, idx + 1) else {
                    return false;
                };
                if close_p > idx + 2 && !stub_global_const_expr_is_safe(tokens, idx + 2, close_p, 0)
                {
                    return false;
                }
            }
            if s == "mockName" {
                if !tok_is_punct(tokens.get(idx + 1), '(') {
                    return false;
                }
                let Some(close_p) = find_matching_paren(tokens, idx + 1) else {
                    return false;
                };
                if !(close_p == idx + 3
                    && matches!(tokens.get(idx + 2), Some(JsTok::Str(_)))
                    && !stub_global_value_slice_has_forbidden_tokens(&tokens[idx + 2..close_p]))
                {
                    return false;
                }
            }
            if matches!(s.as_str(), "mockClear" | "mockReset" | "mockRestore")
                && (!tok_is_punct(tokens.get(idx + 1), '(')
                    || !tok_is_punct(tokens.get(idx + 2), ')'))
            {
                return false;
            }
            if s == "withImplementation" {
                return false;
            }
        }
    }
    true
}

/// Validates that an arrow function's parenthesized parameter list `tokens[start..end]`
/// contains ONLY non-evaluative identifier parameters (optional `...` rest, optional `?`,
/// optional simple TS type annotations like `: string` / `: RequestInit[]`), rejecting
/// default initializers (`y = box.push(x)`), destructuring patterns (`{ a = ... }`), and calls.
fn arrow_params_are_non_evaluative(tokens: &[JsTok], start: usize, end: usize) -> bool {
    let mut cur = start;
    while cur < end {
        // Optional `...` rest parameter prefix
        if cur + 2 < end
            && tok_is_punct(tokens.get(cur), '.')
            && tok_is_punct(tokens.get(cur + 1), '.')
            && tok_is_punct(tokens.get(cur + 2), '.')
        {
            cur += 3;
        }
        let Some(JsTok::Ident(_)) = tokens.get(cur) else {
            return false;
        };
        cur += 1;
        if cur < end && tok_is_punct(tokens.get(cur), '?') {
            cur += 1;
        }
        if cur < end && tok_is_punct(tokens.get(cur), ':') {
            cur += 1;
            let mut saw_type = false;
            let mut angle_depth = 0usize;
            while cur < end {
                match tokens.get(cur) {
                    Some(JsTok::Punct(',')) if angle_depth == 0 => break,
                    Some(JsTok::Ident(_)) => {
                        saw_type = true;
                        cur += 1;
                    }
                    Some(JsTok::Punct('|' | '&')) => {
                        cur += 1;
                    }
                    Some(JsTok::Punct('<')) => {
                        angle_depth += 1;
                        cur += 1;
                    }
                    Some(JsTok::Punct('>')) if angle_depth > 0 => {
                        angle_depth -= 1;
                        cur += 1;
                    }
                    Some(JsTok::Punct('[')) if tok_is_punct(tokens.get(cur + 1), ']') => {
                        cur += 2;
                    }
                    _ => return false,
                }
            }
            if !saw_type || angle_depth != 0 {
                return false;
            }
        }
        if cur < end {
            if tok_is_punct(tokens.get(cur), ',') {
                cur += 1;
            } else {
                return false;
            }
        }
    }
    true
}

/// Validates that an optional TypeScript return type annotation `tokens[start..end]` contains
/// only non-evaluative type tokens (no `=`, `(`, `{`, calls, or expressions).
fn arrow_return_type_is_simple(tokens: &[JsTok], start: usize, end: usize) -> bool {
    if start >= end {
        return false;
    }
    let mut cur = start;
    let mut saw_type = false;
    let mut angle_depth = 0usize;
    while cur < end {
        match tokens.get(cur) {
            Some(JsTok::Ident(_)) => {
                saw_type = true;
                cur += 1;
            }
            Some(JsTok::Punct('|' | '&' | ',')) => {
                cur += 1;
            }
            Some(JsTok::Punct('<')) => {
                angle_depth += 1;
                cur += 1;
            }
            Some(JsTok::Punct('>')) if angle_depth > 0 => {
                angle_depth -= 1;
                cur += 1;
            }
            Some(JsTok::Punct('[')) if tok_is_punct(tokens.get(cur + 1), ']') => {
                cur += 2;
            }
            _ => return false,
        }
    }
    saw_type && angle_depth == 0
}

/// Strips trailing simple TypeScript `as <Type>` assertions (e.g. `{ matches: false } as MediaQueryList`
/// or `x as unknown as Foo`) from `tokens[start..end]`.
fn strip_trailing_simple_ts_as(tokens: &[JsTok], start: usize, mut end: usize) -> usize {
    while end >= start + 2
        && tok_is_ident(tokens.get(end - 2), "as")
        && matches!(tokens.get(end - 1), Some(JsTok::Ident(_)))
    {
        end -= 2;
    }
    end
}

/// Strictly validates that `tokens[start..end]` belongs to a pure, side-effect-free constant
/// AST grammar (primitives, arrays/plain objects of constant values, `vi.fn(...)` with constant
/// return values, and constant-body arrow functions `() => {}` / `() => <const>` /
/// `() => { return <const>; }`).
///
/// Because bare identifier expressions, arbitrary function calls, and member accesses are
/// outside this grammar, no accepted value can reflect parameters (`x => x`), capture closures,
/// bind `this` to `globalThis`, or invoke computed constructors (`[]['filter']['constructor']`).
fn stub_global_const_expr_is_safe(
    tokens: &[JsTok],
    mut start: usize,
    mut end: usize,
    depth: usize,
) -> bool {
    if depth > 8 || start >= end || end > tokens.len() {
        return false;
    }
    end = strip_trailing_simple_ts_as(tokens, start, end);
    // Unwrap matching outer parentheses `( ... )` (e.g. `({ ok: true })`).
    while start + 1 < end
        && tok_is_punct(tokens.get(start), '(')
        && find_matching_paren(tokens, start) == Some(end - 1)
    {
        start += 1;
        end -= 1;
        end = strip_trailing_simple_ts_as(tokens, start, end);
    }
    if start >= end {
        return false;
    }
    let slice = &tokens[start..end];
    if stub_global_value_slice_has_forbidden_tokens(slice) {
        return false;
    }
    // 1. Primitive literal (`"..."`, number, `-num`, `true`, `false`, `null`).
    //    NOTE: `undefined` is intentionally excluded because it is a shadowable JS identifier
    //    (e.g. `function install(undefined) { vi.stubGlobal('g', () => undefined); }`); use `() => {}`.
    if slice.len() == 1 {
        return match &slice[0] {
            JsTok::Str(_) | JsTok::Num => true,
            JsTok::Ident(s) => matches!(s.as_str(), "true" | "false" | "null"),
            _ => false,
        };
    }
    if slice.len() == 2 && matches!((&slice[0], &slice[1]), (JsTok::Punct('-'), JsTok::Num)) {
        return true;
    }
    // 2. Inline constant arrow function (`[async] (...) [: Ret] => <empty-block | return const | const>`
    //    or `[async] x => <empty-block | return const | const>`), with strictly non-evaluative
    //    parameters (no default initializers `y = expr`, no destructuring, no calls).
    let arrow_base = if tok_is_ident(tokens.get(start), "async") {
        start + 1
    } else {
        start
    };
    let arrow_body_start = if arrow_base < end && tok_is_punct(tokens.get(arrow_base), '(') {
        if let Some(close_p) = find_matching_paren(tokens, arrow_base)
            && close_p < end
            && arrow_params_are_non_evaluative(tokens, arrow_base + 1, close_p)
        {
            let mut arrow_pos = close_p + 1;
            let mut ret_type_ok = true;
            if tok_is_punct(tokens.get(arrow_pos), ':') {
                let ret_start = arrow_pos + 1;
                while arrow_pos + 1 < end {
                    if tok_is_punct(tokens.get(arrow_pos), '=')
                        && tok_is_punct(tokens.get(arrow_pos + 1), '>')
                    {
                        break;
                    }
                    arrow_pos += 1;
                }
                ret_type_ok = arrow_return_type_is_simple(tokens, ret_start, arrow_pos);
            }
            if ret_type_ok
                && arrow_pos + 1 < end
                && tok_is_punct(tokens.get(arrow_pos), '=')
                && tok_is_punct(tokens.get(arrow_pos + 1), '>')
            {
                Some(arrow_pos + 2)
            } else {
                None
            }
        } else {
            None
        }
    } else if arrow_base + 2 < end
        && matches!(tokens.get(arrow_base), Some(JsTok::Ident(_)))
        && tok_is_punct(tokens.get(arrow_base + 1), '=')
        && tok_is_punct(tokens.get(arrow_base + 2), '>')
    {
        Some(arrow_base + 3)
    } else {
        None
    };
    if let Some(body_s) = arrow_body_start {
        if body_s >= end {
            return false;
        }
        if tok_is_punct(tokens.get(body_s), '{') && tok_is_punct(tokens.get(end - 1), '}') {
            // Empty block `() => {}`
            if end == body_s + 2 {
                return true;
            }
            // Single-return block `() => { return <const_expr>; }`
            if tok_is_ident(tokens.get(body_s + 1), "return") {
                let mut ret_end = end - 1;
                if ret_end > body_s + 2 && tok_is_punct(tokens.get(ret_end - 1), ';') {
                    ret_end -= 1;
                }
                return ret_end == body_s + 2
                    || stub_global_const_expr_is_safe(tokens, body_s + 2, ret_end, depth + 1);
            }
            return false;
        }
        return stub_global_const_expr_is_safe(tokens, body_s, end, depth + 1);
    }
    // 3. Inline `vi.fn([constArrow])[.mockResolvedValue(<const>)|.mockReturnValue(<const>)|...]`
    if tok_is_ident(tokens.get(start), "vi")
        && tok_is_punct(tokens.get(start + 1), '.')
        && tok_is_ident(tokens.get(start + 2), "fn")
        && tok_is_punct(tokens.get(start + 3), '(')
        && let Some(fn_close) = find_matching_paren(tokens, start + 3)
        && fn_close < end
    {
        if !stub_global_tokens_forbid_unsafe_mock_mutation(tokens) {
            return false;
        }
        if fn_close > start + 4
            && !stub_global_const_expr_is_safe(tokens, start + 4, fn_close, depth + 1)
        {
            return false;
        }
        let mut cur = fn_close + 1;
        while cur < end {
            if tok_is_punct(tokens.get(cur), '.')
                && let Some(JsTok::Ident(m)) = tokens.get(cur + 1)
                && matches!(
                    m.as_str(),
                    "mockResolvedValue"
                        | "mockRejectedValue"
                        | "mockReturnValue"
                        | "mockResolvedValueOnce"
                        | "mockRejectedValueOnce"
                        | "mockReturnValueOnce"
                        | "mockName"
                )
                && tok_is_punct(tokens.get(cur + 2), '(')
                && let Some(m_close) = find_matching_paren(tokens, cur + 2)
                && m_close < end
            {
                if m_close > cur + 3
                    && !stub_global_const_expr_is_safe(tokens, cur + 3, m_close, depth + 1)
                {
                    return false;
                }
                cur = m_close + 1;
                continue;
            }
            return false;
        }
        return true;
    }
    // 4. Plain array literal `[ <const_expr>, ... ]` (no spread).
    if tok_is_punct(tokens.get(start), '[') && tok_is_punct(tokens.get(end - 1), ']') {
        let mut cur = start + 1;
        let inner_end = end - 1;
        while cur < inner_end {
            let mut item_e = cur;
            let mut p_depth = 0usize;
            let mut b_depth = 0usize;
            let mut k_depth = 0usize;
            while item_e < inner_end {
                match &tokens[item_e] {
                    JsTok::Punct('(') => p_depth += 1,
                    JsTok::Punct(')') => p_depth = p_depth.saturating_sub(1),
                    JsTok::Punct('{') => b_depth += 1,
                    JsTok::Punct('}') => b_depth = b_depth.saturating_sub(1),
                    JsTok::Punct('[') => k_depth += 1,
                    JsTok::Punct(']') => k_depth = k_depth.saturating_sub(1),
                    JsTok::Punct(',') if p_depth == 0 && b_depth == 0 && k_depth == 0 => break,
                    _ => {}
                }
                item_e += 1;
            }
            if !stub_global_const_expr_is_safe(tokens, cur, item_e, depth + 1) {
                return false;
            }
            cur = if item_e < inner_end && tok_is_punct(tokens.get(item_e), ',') {
                item_e + 1
            } else {
                item_e
            };
        }
        return true;
    }
    // 5. Plain object literal `{ key: <const_expr>, ... }` (no shorthand, getters, computed keys, or spread).
    if tok_is_punct(tokens.get(start), '{') && tok_is_punct(tokens.get(end - 1), '}') {
        let mut cur = start + 1;
        let inner_end = end - 1;
        while cur < inner_end {
            let valid_key = matches!(tokens.get(cur), Some(JsTok::Ident(_)) | Some(JsTok::Str(_)));
            if !valid_key || !tok_is_punct(tokens.get(cur + 1), ':') {
                return false;
            }
            let val_s = cur + 2;
            let mut val_e = val_s;
            let mut p_depth = 0usize;
            let mut b_depth = 0usize;
            let mut k_depth = 0usize;
            while val_e < inner_end {
                match &tokens[val_e] {
                    JsTok::Punct('(') => p_depth += 1,
                    JsTok::Punct(')') => p_depth = p_depth.saturating_sub(1),
                    JsTok::Punct('{') => b_depth += 1,
                    JsTok::Punct('}') => b_depth = b_depth.saturating_sub(1),
                    JsTok::Punct('[') => k_depth += 1,
                    JsTok::Punct(']') => k_depth = k_depth.saturating_sub(1),
                    JsTok::Punct(',') if p_depth == 0 && b_depth == 0 && k_depth == 0 => break,
                    _ => {}
                }
                val_e += 1;
            }
            if !stub_global_const_expr_is_safe(tokens, val_s, val_e, depth + 1) {
                return false;
            }
            cur = if val_e < inner_end && tok_is_punct(tokens.get(val_e), ',') {
                val_e + 1
            } else {
                val_e
            };
        }
        return true;
    }
    false
}

/// Checks whether `tokens[start..end]` is a safe inline primitive, constant arrow function,
/// `vi.fn(...)`, or (when `allow_object_literal`) plain object literal.
fn stub_global_inline_value_is_safe(
    tokens: &[JsTok],
    start: usize,
    end: usize,
    allow_object_literal: bool,
) -> bool {
    if !allow_object_literal && start < end && tok_is_punct(tokens.get(start), '{') {
        return false;
    }
    stub_global_const_expr_is_safe(tokens, start, end, 0)
}

/// Validates the 2nd argument of `vi.stubGlobal('<safe-name>', <value>)`:
/// accepts ONLY inline primitives, inline arrow functions (no `this`/`function`),
/// inline `vi.fn(...)` with safe data matchers, inline plain object literals of those,
/// or a single same-file `const <id> = <inline primitive | arrow | vi.fn(...)>` binding.
fn vi_stub_global_value_is_safe(tokens: &[JsTok], val_start: usize, val_end: usize) -> bool {
    if val_start >= val_end || val_end > tokens.len() {
        return false;
    }
    if stub_global_inline_value_is_safe(tokens, val_start, val_end, true) {
        return true;
    }
    // Form 5: Single same-file `const <var_name> = <Form 1 | Form 2 | Form 3>` declaration
    // occurring BEFORE `val_start` with zero shadowing bindings (parameters, destructuring,
    // catch, `for`, `let`/`var`/`function`/`class`/`import`, `with`) anywhere in the file.
    if val_end == val_start + 1
        && let Some(JsTok::Ident(var_name)) = tokens.get(val_start)
        && !is_protected_js_global_stub_target(var_name)
    {
        if tokens.iter().any(|t| tok_is_ident(Some(t), "with")) {
            return false;
        }
        let mut decl_inits: Vec<(usize, usize, usize)> = Vec::new();
        let mut i = 0usize;
        while i < tokens.len() {
            if tok_is_ident(tokens.get(i), var_name)
                && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
            {
                if i > 0 && tok_is_ident(tokens.get(i - 1), "const") {
                    // Reject exported stub bindings (`export const f = vi.fn()`) so an untrusted
                    // candidate cannot import `f` and call `f.mockReturnValue(frames)` without
                    // referencing the stubbed global name.
                    if i >= 2 && tok_is_ident(tokens.get(i - 2), "export") {
                        return false;
                    }
                    // Locate `=` (skipping optional TS type annotation `const x: Type = ...`).
                    let mut eq_idx = i + 1;
                    while eq_idx < tokens.len()
                        && !tok_is_punct(tokens.get(eq_idx), '=')
                        && !tok_is_punct(tokens.get(eq_idx), ';')
                    {
                        eq_idx += 1;
                    }
                    if !tok_is_punct(tokens.get(eq_idx), '=')
                        || tok_is_punct(tokens.get(eq_idx + 1), '=')
                        || tok_is_punct(tokens.get(eq_idx + 1), '>')
                    {
                        return false;
                    }
                    let init_start = eq_idx + 1;
                    let init_end = if tok_is_ident(tokens.get(init_start), "vi")
                        && tok_is_punct(tokens.get(init_start + 1), '.')
                        && tok_is_ident(tokens.get(init_start + 2), "fn")
                        && tok_is_punct(tokens.get(init_start + 3), '(')
                        && let Some(fn_close) = find_matching_paren(tokens, init_start + 3)
                    {
                        let mut cur = fn_close + 1;
                        while tok_is_punct(tokens.get(cur), '.')
                            && matches!(tokens.get(cur + 1), Some(JsTok::Ident(_)))
                            && tok_is_punct(tokens.get(cur + 2), '(')
                            && let Some(m_close) = find_matching_paren(tokens, cur + 2)
                        {
                            cur = m_close + 1;
                        }
                        cur
                    } else {
                        let mut cur = init_start;
                        let mut p_depth = 0usize;
                        let mut b_depth = 0usize;
                        let mut k_depth = 0usize;
                        while cur < tokens.len() {
                            match &tokens[cur] {
                                JsTok::Punct('(') => p_depth += 1,
                                JsTok::Punct(')') => {
                                    if p_depth == 0 {
                                        break;
                                    }
                                    p_depth -= 1;
                                }
                                JsTok::Punct('{') => b_depth += 1,
                                JsTok::Punct('}') => {
                                    if b_depth == 0 {
                                        break;
                                    }
                                    b_depth -= 1;
                                }
                                JsTok::Punct('[') => k_depth += 1,
                                JsTok::Punct(']') => {
                                    if k_depth == 0 {
                                        break;
                                    }
                                    k_depth -= 1;
                                }
                                JsTok::Punct(';' | ',')
                                    if p_depth == 0 && b_depth == 0 && k_depth == 0 =>
                                {
                                    break;
                                }
                                _ => {}
                            }
                            cur += 1;
                        }
                        cur
                    };
                    decl_inits.push((i, init_start, init_end));
                } else {
                    // Reject any shadowing binding, reassignment, bracket mutation, aliasing
                    // (`const a = f`), or unknown helper call (`helper(f)`): a `const` stub
                    // variable may ONLY be used at `vi.stubGlobal('...', f)`, `expect(f)`,
                    // `vi.mocked(f)`, or direct safe mock methods (`f.mockResolvedValue(...)`,
                    // `f.mockClear()`, `f.mock.<prop>`).
                    if (i > 0
                        && matches!(
                            tokens.get(i - 1),
                            Some(JsTok::Ident(kw))
                                if matches!(
                                    kw.as_str(),
                                    "let" | "var" | "function" | "class" | "import" | "as"
                                )
                        ))
                        || is_js_assignment_op_at(tokens, i + 1)
                        || tok_is_punct(tokens.get(i + 1), '[')
                        || token_index_is_in_shadowing_binding_context(tokens, i)
                    {
                        return false;
                    }
                    let is_stub_arg = i == val_start;
                    let is_expect_arg = i >= 2
                        && tok_is_ident(tokens.get(i - 2), "expect")
                        && tok_is_punct(tokens.get(i - 1), '(')
                        && tok_is_punct(tokens.get(i + 1), ')')
                        && vi_mocked_expect_wrapper_is_safe(tokens, i - 2, i + 1);
                    let is_vi_mocked_arg = i >= 4
                        && tok_is_ident(tokens.get(i - 4), "vi")
                        && tok_is_punct(tokens.get(i - 3), '.')
                        && tok_is_ident(tokens.get(i - 2), "mocked")
                        && tok_is_punct(tokens.get(i - 1), '(')
                        && tok_is_punct(tokens.get(i + 1), ')');
                    let is_safe_mock_config_stmt = tok_is_punct(tokens.get(i + 1), '.')
                        && matches!(
                            tokens.get(i + 2),
                            Some(JsTok::Ident(m))
                                if tok_is_punct(tokens.get(i + 3), '(')
                                    && vi_mock_config_method_is_safe(tokens, m, i + 3)
                                    && vi_call_result_is_unescaped_statement(tokens, i, i + 3)
                        );
                    let is_safe_mock_expect_read = tok_is_punct(tokens.get(i + 1), '.')
                        && tok_is_ident(tokens.get(i + 2), "mock")
                        && tok_is_punct(tokens.get(i + 3), '.')
                        && matches!(
                            tokens.get(i + 4),
                            Some(JsTok::Ident(p))
                                if matches!(p.as_str(), "calls" | "results" | "instances" | "lastCall")
                        )
                        && i >= 2
                        && tok_is_ident(tokens.get(i - 2), "expect")
                        && tok_is_punct(tokens.get(i - 1), '(')
                        && ((tok_is_punct(tokens.get(i + 5), ')')
                            && vi_mocked_expect_wrapper_is_safe(tokens, i - 2, i + 5))
                            || (tok_is_punct(tokens.get(i + 5), '.')
                                && tok_is_ident(tokens.get(i + 6), "length")
                                && tok_is_punct(tokens.get(i + 7), ')')
                                && vi_mocked_expect_wrapper_is_safe(tokens, i - 2, i + 7)));
                    if !(is_stub_arg
                        || is_expect_arg
                        || is_vi_mocked_arg
                        || is_safe_mock_config_stmt
                        || is_safe_mock_expect_read)
                    {
                        return false;
                    }
                }
            }
            i += 1;
        }
        if decl_inits.len() == 1 {
            let (decl_idx, init_s, init_e) = decl_inits[0];
            if decl_idx < val_start {
                return stub_global_inline_value_is_safe(tokens, init_s, init_e, false);
            }
        }
    }
    false
}

/// Extracts all literal global property names spied via `vi.spyOn(<globalThis|global|window|self>, '<prop>')`
/// so cross-file workspace taint checking can block candidate/helper escapes through `.mock.contexts` /
/// `.mock.instances` (where Vitest records `globalThis` as the `this` context of a global spy).
fn extract_vi_global_spy_names(tokens: &[JsTok]) -> Vec<String> {
    let mut names = Vec::new();
    for i in 0..tokens.len() {
        if i >= 2
            && tok_is_ident(tokens.get(i - 2), "vi")
            && tok_is_punct(tokens.get(i - 1), '.')
            && tok_is_ident(tokens.get(i), "spyOn")
            && tok_is_punct(tokens.get(i + 1), '(')
            && tok_is_global_object(tokens.get(i + 2))
            && tok_is_punct(tokens.get(i + 3), ',')
            && let Some(JsTok::Str(name)) = tokens.get(i + 4)
            && !name.is_empty()
        {
            names.push(name.clone());
        }
    }
    names
}

/// Returns `true` if `tokens` accesses, aliases, destructures, indexes, or passes a global
/// property `<prop>` spied via `vi.spyOn(globalThis|window, '<prop>')` in any way that could
/// expose its `.mock` state (e.g. `const { mock: m } = structuredClone`, `const s = setTimeout`,
/// `fn(structuredClone)`, `setTimeout.mock`, `globalThis['structuredClone']`), while permitting
/// ONLY property/type keys, non-global object members (`other.<prop>`), `typeof <prop>` /
/// `typeof globalObj.<prop>`, direct calls (`<prop>(...)`, `globalObj.<prop>(...)`,
/// `globalObj?.<prop>(...)`) without dangerous continuations, and trusted standalone
/// `expect(<prop>).to*(...)` / `expect(globalObj.<prop>).to*(...)` assertions.
fn tokens_leak_global_spy_mock_state(tokens: &[JsTok], prop_name: &str) -> bool {
    if tokens.iter().any(|t| matches!(t, JsTok::EscapedIdent)) {
        return true;
    }
    let has_member_access_after = |idx: usize| -> bool {
        tok_is_punct(tokens.get(idx + 1), '.')
            || tok_is_punct(tokens.get(idx + 1), '[')
            || (tok_is_punct(tokens.get(idx + 1), '?') && tok_is_punct(tokens.get(idx + 2), '.'))
    };
    let is_safe_direct_call_at = |idx: usize| -> bool {
        if tok_is_punct(tokens.get(idx + 1), '(') {
            find_matching_paren(tokens, idx + 1)
                .is_some_and(|close_p| !global_chain_has_dangerous_continuation(tokens, close_p))
        } else if tok_is_punct(tokens.get(idx + 1), '?')
            && tok_is_punct(tokens.get(idx + 2), '.')
            && tok_is_punct(tokens.get(idx + 3), '(')
        {
            find_matching_paren(tokens, idx + 3)
                .is_some_and(|close_p| !global_chain_has_dangerous_continuation(tokens, close_p))
        } else {
            false
        }
    };
    for (idx, tok) in tokens.iter().enumerate() {
        match tok {
            JsTok::Str(s) if s == prop_name => {
                // Reject bracketed string lookups off a global object:
                // `globalThis['<prop>']`, `window?.['<prop>']`.
                let direct_global_index = idx >= 2
                    && tok_is_punct(tokens.get(idx - 1), '[')
                    && tok_is_global_object(tokens.get(idx - 2));
                let optional_global_index = idx >= 4
                    && tok_is_punct(tokens.get(idx - 1), '[')
                    && tok_is_punct(tokens.get(idx - 2), '.')
                    && tok_is_punct(tokens.get(idx - 3), '?')
                    && tok_is_global_object(tokens.get(idx - 4));
                if direct_global_index || optional_global_index {
                    return true;
                }
            }
            JsTok::Ident(s) if s == prop_name => {
                if is_obj_or_type_property_key(tokens, idx) {
                    continue;
                }
                if idx > 0 && tok_is_punct(tokens.get(idx - 1), '.') {
                    let expr_start = if idx >= 2 && tok_is_global_object(tokens.get(idx - 2)) {
                        Some(idx - 2)
                    } else if idx >= 3
                        && tok_is_punct(tokens.get(idx - 2), '?')
                        && tok_is_global_object(tokens.get(idx - 3))
                    {
                        Some(idx - 3)
                    } else {
                        None
                    };
                    let Some(start) = expr_start else {
                        // Non-global receiver (`other.<prop>`) is unrelated to the global spy.
                        continue;
                    };
                    let is_typeof = start > 0
                        && tok_is_ident(tokens.get(start - 1), "typeof")
                        && !has_member_access_after(idx);
                    let is_direct_call = is_safe_direct_call_at(idx);
                    let is_trusted_expect = start >= 2
                        && tok_is_ident(tokens.get(start - 2), "expect")
                        && tok_is_punct(tokens.get(start - 1), '(')
                        && tok_is_punct(tokens.get(idx + 1), ')')
                        && vi_mocked_expect_wrapper_is_safe(tokens, start - 2, idx + 1);
                    if !(is_typeof || is_direct_call || is_trusted_expect) {
                        return true;
                    }
                } else {
                    let is_typeof = idx > 0
                        && tok_is_ident(tokens.get(idx - 1), "typeof")
                        && !has_member_access_after(idx);
                    let is_direct_call = is_safe_direct_call_at(idx);
                    let is_trusted_expect = idx >= 2
                        && tok_is_ident(tokens.get(idx - 2), "expect")
                        && tok_is_punct(tokens.get(idx - 1), '(')
                        && tok_is_punct(tokens.get(idx + 1), ')')
                        && vi_mocked_expect_wrapper_is_safe(tokens, idx - 2, idx + 1);
                    if !(is_typeof || is_direct_call || is_trusted_expect) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Extracts all literal global names installed by `vi.stubGlobal('<name>', ...)` calls in `tokens`.
fn extract_vi_stub_global_names(tokens: &[JsTok]) -> Vec<String> {
    let mut names = Vec::new();
    for i in 0..tokens.len() {
        if i >= 2
            && tok_is_ident(tokens.get(i - 2), "vi")
            && tok_is_punct(tokens.get(i - 1), '.')
            && tok_is_ident(tokens.get(i), "stubGlobal")
            && tok_is_punct(tokens.get(i + 1), '(')
            && let Some(JsTok::Str(name)) = tokens.get(i + 2)
            && !name.is_empty()
        {
            names.push(name.clone());
        }
    }
    names
}

/// Checks whether a file reads a stubbed global `<stub_name>` off `globalThis`/`window`/`self`/`global`
/// or aliases/indexes/extracts bare `<stub_name>` (allowing ONLY `typeof <stub_name>`, direct calls
/// `<stub_name>(...)` without dangerous continuations, or direct safe method calls `<stub_name>.prop(...)`
/// without dangerous continuations).
fn stub_global_name_is_not_aliased_or_read_in_tokens(
    tokens: &[JsTok],
    stub_name: &str,
    is_candidate: bool,
    in_stubbing_file: bool,
) -> bool {
    if tokens.iter().any(|t| matches!(t, JsTok::EscapedIdent)) {
        return false;
    }
    let mut references_stub = false;
    for (idx, t) in tokens.iter().enumerate() {
        if let JsTok::Ident(s) = t {
            if s == stub_name {
                references_stub = true;
                // Reject `globalThis.<stub_name>`, `window.<stub_name>`, `self.<stub_name>`, `global.<stub_name>`
                if idx >= 2
                    && tok_is_punct(tokens.get(idx - 1), '.')
                    && (tok_is_global_object(tokens.get(idx - 2))
                        || (idx >= 3
                            && tok_is_punct(tokens.get(idx - 2), '?')
                            && tok_is_global_object(tokens.get(idx - 3))))
                {
                    return false;
                }
                // For bare references to `<stub_name>` (not `obj.<stub_name>` and not `{ <stub_name>: ... }`),
                // allow ONLY `typeof <stub_name>`, direct call `<stub_name>(...)`, or direct safe method
                // call `<stub_name>.prop(...)` without dangerous continuations or unsafe mock mutations.
                // Inside the file that calls `vi.stubGlobal`, additionally require any call on `<stub_name>`
                // to be an unescaped standalone statement (blocking `const box = safeText.split('')`).
                if !tok_is_punct(tokens.get(idx.saturating_sub(1)), '.')
                    && !is_obj_or_type_property_key(tokens, idx)
                {
                    let is_typeof = idx > 0 && tok_is_ident(tokens.get(idx - 1), "typeof");
                    let is_direct_call = tok_is_punct(tokens.get(idx + 1), '(')
                        && (!in_stubbing_file
                            || vi_call_result_is_unescaped_statement(tokens, idx, idx + 1))
                        && find_matching_paren(tokens, idx + 1).is_some_and(|close_p| {
                            !global_chain_has_dangerous_continuation(tokens, close_p)
                        });
                    let is_direct_method_call = tok_is_punct(tokens.get(idx + 1), '.')
                        && matches!(tokens.get(idx + 3), Some(JsTok::Punct('(')))
                        && (!in_stubbing_file
                            || vi_call_result_is_unescaped_statement(tokens, idx, idx + 3))
                        && matches!(
                            tokens.get(idx + 2),
                            Some(JsTok::Ident(prop))
                                if !is_dangerous_global_chain_member(prop)
                                    && !matches!(
                                        prop.as_str(),
                                        "bind"
                                            | "call"
                                            | "apply"
                                            | "toString"
                                            | "hasOwnProperty"
                                            | "getMockName"
                                            | "getMockImplementation"
                                            | "withImplementation"
                                            | "__defineGetter__"
                                            | "__defineSetter__"
                                            | "__lookupGetter__"
                                            | "__lookupSetter__"
                                    )
                                    && (!prop.starts_with("mock")
                                        || (!is_candidate
                                            && vi_mock_config_method_is_safe(
                                                tokens,
                                                prop,
                                                idx + 3,
                                            )))
                        )
                        && find_matching_paren(tokens, idx + 3).is_some_and(|close_p| {
                            !global_chain_has_dangerous_continuation(tokens, close_p)
                        });
                    if !(is_typeof || is_direct_call || is_direct_method_call) {
                        return false;
                    }
                }
            }
        } else if let JsTok::Str(s) = t
            && s == stub_name
            && idx >= 2
            && tok_is_punct(tokens.get(idx - 1), '[')
            && tok_is_global_object(tokens.get(idx - 2))
        {
            return false;
        }
    }
    !(references_stub && tokens_access_prototype_escape(tokens))
}

/// Ensures a global stub name installed by `vi.stubGlobal('<stub_name>', ...)` is NOT
/// read back off `globalThis`/`window`/`self`/`global` or aliased/indexed in the same file
/// (defeating `vi.stubGlobal('box', []); const b = globalThis.box; b.constructor.constructor(...)`),
/// and that `.constructor` / `.__proto__` are absent from any `stubGlobal`-bearing file.
fn stub_global_installed_name_is_not_aliased_or_read(tokens: &[JsTok], stub_name: &str) -> bool {
    if tokens
        .iter()
        .any(|t| matches!(t, JsTok::Ident(s) if matches!(s.as_str(), "constructor" | "__proto__")))
    {
        return false;
    }
    stub_global_name_is_not_aliased_or_read_in_tokens(tokens, stub_name, false, true)
}

/// Validates argument-constrained Vitest `vi` helper calls (`stubGlobal`, `mock`, `doMock`,
/// `unmock`, `doUnmock`, `spyOn`) so ordinary workspace mocks such as `vi.stubGlobal('fetch', ...)`,
/// `vi.mock('./api', ...)`, `vi.spyOn(console, 'error')`, and `vi.spyOn(window, 'matchMedia')`
/// are permitted while any attempt to stub/mock/spy assertion APIs, error constructors, loaders,
/// computed/escaped names, or escape the returned `vi` receiver remains fail-closed.
///
/// Returns `Some(opt_safe_global_target_idx)` when the call is safe, where the inner `Option<usize>`
/// carries the token index of a validated bare global target in `vi.spyOn(window, '<safe-prop>')`.
fn is_safe_vi_helper_call(
    tokens: &[JsTok],
    vi_root_idx: Option<usize>,
    method: &str,
    paren_idx: usize,
) -> Option<Option<usize>> {
    if !tok_is_punct(tokens.get(paren_idx), '(') {
        return None;
    }
    // Always require a proven direct `vi.` receiver so chained calls like
    // `const v = vi.clearAllMocks().stubGlobal('fetch', () => {})` never skip containment checks.
    let root_idx = vi_root_idx?;
    match method {
        "stubGlobal" => {
            if !vi_call_result_is_unescaped_statement(tokens, root_idx, paren_idx) {
                return None;
            }
            let close_p = find_matching_paren(tokens, paren_idx)?;
            match (tokens.get(paren_idx + 1), tokens.get(paren_idx + 2)) {
                (Some(JsTok::Str(name)), Some(JsTok::Punct(',')))
                    if !is_protected_js_global_stub_target(name) =>
                {
                    let mut val_end = close_p;
                    if val_end > paren_idx + 3 && tok_is_punct(tokens.get(val_end - 1), ',') {
                        val_end -= 1;
                    }
                    // Reject top-level bare array containers (`vi.stubGlobal('box', [])`) and
                    // taint/block reads or aliases of the installed global name in the file.
                    if tok_is_punct(tokens.get(paren_idx + 3), '[')
                        || !stub_global_installed_name_is_not_aliased_or_read(tokens, name)
                    {
                        return None;
                    }
                    vi_stub_global_value_is_safe(tokens, paren_idx + 3, val_end).then_some(None)
                }
                _ => None,
            }
        }
        "mock" | "doMock" | "unmock" | "doUnmock" => {
            if !vi_call_result_is_unescaped_statement(tokens, root_idx, paren_idx) {
                return None;
            }
            let close_p = find_matching_paren(tokens, paren_idx)?;
            let Some(JsTok::Str(spec)) = tokens.get(paren_idx + 1) else {
                return None;
            };
            if TRUSTED_JS_ASSERTION_MODULES.contains(&spec.as_str())
                || is_assertion_module_subpath_or_query(spec)
                || is_dangerous_js_loader_module(spec)
            {
                return None;
            }
            match tokens.get(paren_idx + 2) {
                Some(JsTok::Punct(')')) => Some(None),
                Some(JsTok::Punct(',')) if matches!(method, "mock" | "doMock") => {
                    let mut val_end = close_p;
                    if val_end > paren_idx + 3 && tok_is_punct(tokens.get(val_end - 1), ',') {
                        val_end -= 1;
                    }
                    // Validate factory body (e.g. `() => ({ fetchUser: vi.fn() })`), rejecting
                    // `frames['ex'+'pect']`, `function(){return this}`, computed brackets, and globals.
                    stub_global_inline_value_is_safe(tokens, paren_idx + 3, val_end, false)
                        .then_some(None)
                }
                _ => None,
            }
        }
        "mocked" => {
            // `vi.mocked(fn[, options])` is a TypeScript identity helper returning its first
            // argument at runtime. Allow ONLY:
            //   1. Standalone statement `vi.mocked(fn).mock*(...);` (return value unescaped & unchained),
            //   2. Read-only mock inspection `vi.mocked(fn).mock.<calls|results|instances|lastCall>`,
            //   3. Direct assertion subject `expect(vi.mocked(fn))`.
            // All other uses (`const g = vi.mocked(f)`, `vi.mocked(f).constructor(...)`,
            // `vi.mocked(f).mockReturnThis().constructor(...)`, `vi.mocked(x)['ex'+'pect']`) fail closed.
            let close_p = find_matching_paren(tokens, paren_idx)?;
            let Some(JsTok::Ident(root)) = tokens.get(paren_idx + 1) else {
                return None;
            };
            if is_protected_js_global_stub_target(root) || root == "document" {
                return None;
            }
            let mut cur = paren_idx + 2;
            while cur < close_p && tok_is_punct(tokens.get(cur), '.') {
                let Some(JsTok::Ident(prop)) = tokens.get(cur + 1) else {
                    return None;
                };
                if is_protected_js_global_stub_target(prop)
                    || matches!(
                        prop.as_str(),
                        "document"
                            | "defaultView"
                            | "contentWindow"
                            | "ownerDocument"
                            | "opener"
                            | "constructor"
                            | "__proto__"
                            | "valueOf"
                    )
                {
                    return None;
                }
                cur += 2;
            }
            if cur < close_p {
                if !tok_is_punct(tokens.get(cur), ',') {
                    return None;
                }
                let mut opt_end = close_p;
                if opt_end > cur + 1 && tok_is_punct(tokens.get(opt_end - 1), ',') {
                    opt_end -= 1;
                }
                // Validate optional 2nd `vi.mocked(fn, options)` argument (`true` / `{ deep: true }`),
                // rejecting IIFEs or arbitrary expressions.
                if opt_end > cur + 1 && !stub_global_const_expr_is_safe(tokens, cur + 1, opt_end, 0)
                {
                    return None;
                }
            }
            let expect_root_idx = (root_idx >= 2
                && tok_is_ident(tokens.get(root_idx - 2), "expect")
                && tok_is_punct(tokens.get(root_idx - 1), '('))
            .then_some(root_idx - 2);
            match tokens.get(close_p + 1) {
                Some(JsTok::Punct('.')) => {
                    let Some(JsTok::Ident(m)) = tokens.get(close_p + 2) else {
                        return None;
                    };
                    if m == "mock"
                        && tok_is_punct(tokens.get(close_p + 3), '.')
                        && matches!(
                            tokens.get(close_p + 4),
                            Some(JsTok::Ident(p))
                                if matches!(p.as_str(), "calls" | "results" | "instances" | "lastCall")
                        )
                        && let Some(expect_idx) = expect_root_idx
                    {
                        let expect_close = if tok_is_punct(tokens.get(close_p + 5), ')') {
                            Some(close_p + 5)
                        } else if tok_is_punct(tokens.get(close_p + 5), '.')
                            && tok_is_ident(tokens.get(close_p + 6), "length")
                            && tok_is_punct(tokens.get(close_p + 7), ')')
                        {
                            Some(close_p + 7)
                        } else {
                            None
                        };
                        expect_close
                            .filter(|&c| vi_mocked_expect_wrapper_is_safe(tokens, expect_idx, c))
                            .map(|_| None)
                    } else if tok_is_punct(tokens.get(close_p + 3), '(')
                        && vi_mock_config_method_is_safe(tokens, m, close_p + 3)
                        && vi_call_result_is_unescaped_statement(tokens, root_idx, close_p + 3)
                    {
                        Some(None)
                    } else {
                        None
                    }
                }
                Some(JsTok::Punct(')')) => expect_root_idx
                    .filter(|&expect_idx| {
                        vi_mocked_expect_wrapper_is_safe(tokens, expect_idx, close_p + 1)
                    })
                    .map(|_| None),
                _ => None,
            }
        }
        "stubEnv" => {
            if !vi_call_result_is_unescaped_statement(tokens, root_idx, paren_idx) {
                return None;
            }
            let close_p = find_matching_paren(tokens, paren_idx)?;
            match (tokens.get(paren_idx + 1), tokens.get(paren_idx + 2)) {
                (Some(JsTok::Str(_)), Some(JsTok::Punct(','))) => {
                    let mut val_end = close_p;
                    if val_end > paren_idx + 3 && tok_is_punct(tokens.get(val_end - 1), ',') {
                        val_end -= 1;
                    }
                    // Accept ONLY a single side-effect-free string literal value (e.g. `'http://localhost'`),
                    // rejecting IIFEs or arbitrary expressions like `vi.stubEnv('X', (() => ...)())`.
                    (val_end == paren_idx + 4
                        && matches!(tokens.get(paren_idx + 3), Some(JsTok::Str(_)))
                        && !stub_global_value_slice_has_forbidden_tokens(
                            &tokens[paren_idx + 3..val_end],
                        ))
                    .then_some(None)
                }
                _ => None,
            }
        }
        "unstubAllGlobals" | "unstubAllEnvs" => {
            if !vi_call_result_is_unescaped_statement(tokens, root_idx, paren_idx) {
                return None;
            }
            tok_is_punct(tokens.get(paren_idx + 1), ')').then_some(None)
        }
        "spyOn" => {
            let target_idx = paren_idx + 1;
            let Some(JsTok::Ident(root)) = tokens.get(target_idx) else {
                return None;
            };
            if is_protected_js_binding_name(root)
                || tok_is_dom_window_alias(tokens.get(target_idx))
                || root == "vi"
                || root == "process"
            {
                return None;
            }
            let mut cur = target_idx + 1;
            let mut has_member = false;
            while tok_is_punct(tokens.get(cur), '.') {
                let Some(JsTok::Ident(prop)) = tokens.get(cur + 1) else {
                    return None;
                };
                if is_protected_js_global_stub_target(prop) {
                    return None;
                }
                has_member = true;
                cur += 2;
            }
            if !tok_is_punct(tokens.get(cur), ',') {
                return None;
            }
            match (tokens.get(cur + 1), tokens.get(cur + 2)) {
                (Some(JsTok::Str(prop)), Some(JsTok::Punct(',' | ')')))
                    if !is_protected_js_global_stub_target(prop) =>
                {
                    let close_p = find_matching_paren(tokens, paren_idx)?;
                    // Validate optional 3rd `vi.spyOn(obj, 'prop', 'get' | 'set')` argument
                    // strictly, rejecting IIFEs or arbitrary expressions after `,`.
                    if tok_is_punct(tokens.get(cur + 2), ',') {
                        let mut third_end = close_p;
                        if third_end > cur + 3 && tok_is_punct(tokens.get(third_end - 1), ',') {
                            third_end -= 1;
                        }
                        let valid_access_type = third_end == cur + 3
                            || (third_end == cur + 4
                                && matches!(
                                    tokens.get(cur + 3),
                                    Some(JsTok::Str(a)) if matches!(a.as_str(), "get" | "set")
                                ));
                        if !valid_access_type {
                            return None;
                        }
                    }
                    let is_global_target =
                        !has_member && tok_is_global_object(tokens.get(target_idx));
                    // Always enforce safe mock mutation rules for ANY `vi.spyOn(target, ...)`
                    // (not just direct `globalThis`/`window` targets) so an aliased global such as
                    // `const t = frames; vi.spyOn(t, 'setTimeout'); t.setTimeout.mockReturnThis()`
                    // can never leak `globalThis` via `mockReturnThis()` or unsafe implementations.
                    if !stub_global_tokens_forbid_unsafe_mock_mutation(tokens) {
                        return None;
                    }
                    // Allow ONLY an unescaped standalone `vi.spyOn(t, 'p');` or
                    // `vi.spyOn(t, 'p').<safeMockMethod>(...);` statement so neither the returned
                    // spy function nor any installed implementation (e.g. `.mockReturnThis()`,
                    // `.mockImplementation(function(){return this})`) can expose `globalThis`.
                    let unescaped =
                        if vi_call_result_is_unescaped_statement(tokens, root_idx, paren_idx) {
                            true
                        } else if tok_is_punct(tokens.get(close_p + 1), '.')
                            && let Some(JsTok::Ident(m)) = tokens.get(close_p + 2)
                            && tok_is_punct(tokens.get(close_p + 3), '(')
                            && vi_mock_config_method_is_safe(tokens, m, close_p + 3)
                        {
                            vi_call_result_is_unescaped_statement(tokens, root_idx, close_p + 3)
                        } else {
                            false
                        };
                    if !unescaped
                        || (is_global_target && tokens_leak_global_spy_mock_state(tokens, prop))
                    {
                        return None;
                    }
                    let bare_global_idx = is_global_target.then_some(target_idx);
                    Some(bare_global_idx)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn is_shadowable_dom_global_name(name: &str) -> bool {
    matches!(name, "window" | "self")
}

/// Positively proves that a `const window = <RHS>` / `const self = <RHS>` initializer produces a
/// syntax-level non-global literal (plain object/array literal without spread, or primitive literal)
/// that cannot be shadowed by a user constructor or alias any DOM Window reference.
fn rhs_has_proven_non_global_provenance(
    tokens: &[JsTok],
    start: usize,
    end: usize,
    scopes: &[HashSet<String>],
) -> bool {
    if start >= end || expr_tokens_reference_unshadowed_global(tokens, start, end, scopes) {
        return false;
    }
    // Single primitive literal: `42`, `'x'`, `true`, `false`, `null` (or signed `-1`).
    // NOTE: `undefined` is excluded because it is a shadowable JS identifier
    // (`const undefined = frames; const window = undefined;`).
    if end == start + 1 {
        return matches!(&tokens[start], JsTok::Num | JsTok::Str(_) | JsTok::Regex)
            || matches!(
                &tokens[start],
                JsTok::Ident(s) if matches!(s.as_str(), "true" | "false" | "null")
            );
    }
    if end == start + 2
        && matches!(tokens.get(start), Some(JsTok::Punct('+' | '-')))
        && matches!(tokens.get(start + 1), Some(JsTok::Num))
    {
        return true;
    }
    // Plain flat primitive-only object literal `{ start: 9, end: 17 }` (NO nested objects `{`,
    // NO nested arrays `[`, NO value identifiers, NO `.`, NO `(`, NO spread `...`). Because every
    // property is an immutable primitive, nested container mutations like `window.x?.push(frames)`
    // are structurally impossible.
    if tok_is_punct(tokens.get(start), '{') && tok_is_punct(tokens.get(end - 1), '}') {
        for k in (start + 1)..(end - 1) {
            match &tokens[k] {
                JsTok::Num | JsTok::Str(_) | JsTok::Regex | JsTok::Punct(':' | ',' | '+' | '-') => {
                }
                JsTok::Ident(s) if matches!(s.as_str(), "true" | "false" | "null") => {}
                // Allow plain unquoted object property keys (`{ start: 9, end: 17 }`), NEVER value identifiers.
                JsTok::Ident(_)
                    if tok_is_punct(tokens.get(k + 1), ':')
                        && matches!(tokens.get(k - 1), Some(JsTok::Punct('{' | ','))) => {}
                _ => return false,
            }
        }
        return true;
    }
    false
}

/// Checks whether a token slice (an initializer RHS, iterable expression, or default parameter
/// value) references any unshadowed global object or bare `this` that could alias `globalThis`.
fn expr_tokens_reference_unshadowed_global(
    tokens: &[JsTok],
    start: usize,
    end: usize,
    scopes: &[HashSet<String>],
) -> bool {
    let is_shadowed = |name: &str| scopes.iter().any(|s| s.contains(name));
    let mut k = start;
    while k < end {
        if let Some(JsTok::Ident(name)) = tokens.get(k)
            && !tok_is_punct(tokens.get(k.saturating_sub(1)), '.')
        {
            let is_prop_key = k > start
                && (tok_is_punct(tokens.get(k - 1), '{') || tok_is_punct(tokens.get(k - 1), ','))
                && tok_is_punct(tokens.get(k + 1), ':');
            if !is_prop_key {
                if matches!(
                    name.as_str(),
                    "globalThis" | "global" | "frames" | "top" | "parent"
                ) {
                    return true;
                }
                if is_shadowable_dom_global_name(name) && !is_shadowed(name) {
                    return true;
                }
                if name == "this"
                    && !tok_is_punct(tokens.get(k + 1), '.')
                    && !(tok_is_punct(tokens.get(k + 1), '?')
                        && tok_is_punct(tokens.get(k + 2), '.'))
                {
                    return true;
                }
            }
        }
        k += 1;
    }
    false
}

/// Finds the matching `)` for `(` at `open_paren`, or `None` if unbalanced.
fn find_matching_paren(tokens: &[JsTok], open_paren: usize) -> Option<usize> {
    if !tok_is_punct(tokens.get(open_paren), '(') {
        return None;
    }
    let mut depth = 1usize;
    let mut j = open_paren + 1;
    while j < tokens.len() {
        match tokens[j] {
            JsTok::Punct('(') => depth += 1,
            JsTok::Punct(')') => {
                depth -= 1;
                if depth == 0 {
                    return Some(j);
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// Checks whether `tokens[open_paren..=close_paren]` is positively in a `function` / `catch`
/// parameter declaration or carries an unambiguous top-level TypeScript parameter type annotation
/// `(window: DayWindow)`. Contextual modifiers (`async`, `public`, `get`, `constructor`, etc.) are
/// intentionally NOT trusted on their own so `const async = 0; async\nnoop(window)\n{}` cannot
/// masquerade as a method declaration across ASI boundaries.
fn has_explicit_block_param_header(
    tokens: &[JsTok],
    open_paren: usize,
    close_paren: usize,
) -> bool {
    if open_paren == 0 {
        return false;
    }
    if tok_is_ident(tokens.get(open_paren - 1), "catch") {
        return true;
    }
    // Walk backward from `open_paren`: skip optional TS generic `<...>`, optional function
    // identifier, optional generator `*`, and verify the hard JS reserved keyword `function`.
    let mut back = open_paren;
    if back > 0 && tok_is_punct(tokens.get(back - 1), '>') {
        let mut angle = 1usize;
        back -= 1;
        while back > 0 && angle > 0 {
            back -= 1;
            match tokens[back] {
                JsTok::Punct('>') => angle += 1,
                JsTok::Punct('<') => angle -= 1,
                _ => {}
            }
        }
        if angle != 0 {
            return false;
        }
    }
    if back > 0 && matches!(tokens.get(back - 1), Some(JsTok::Ident(id)) if id != "function") {
        back -= 1;
    }
    if back > 0 && tok_is_punct(tokens.get(back - 1), '*') {
        back -= 1;
    }
    if back > 0 && tok_is_ident(tokens.get(back - 1), "function") {
        return true;
    }
    // Otherwise require an unambiguous TypeScript parameter type annotation at top level inside
    // `(...)` (e.g. `freeSlots(window: DayWindow) {` or `freeSlots(a, window?: DayWindow) {`),
    // which is syntactically impossible in a JS/TS call expression `noop(window)` or ternary
    // `noop(cond ? a : window)`.
    let mut depth = 0usize;
    let mut k = open_paren + 1;
    while k < close_paren {
        match &tokens[k] {
            JsTok::Punct('(' | '[' | '{') => depth += 1,
            JsTok::Punct(')' | ']' | '}') => depth = depth.saturating_sub(1),
            JsTok::Punct(':') if depth == 0 => {
                let param_ident_idx = if k >= open_paren + 2 && tok_is_punct(tokens.get(k - 1), '?')
                {
                    k - 2
                } else {
                    k - 1
                };
                if matches!(tokens.get(param_ident_idx), Some(JsTok::Ident(_))) {
                    let before_ident = param_ident_idx.saturating_sub(1);
                    let preceded_by_param_sep = before_ident == open_paren
                        || tok_is_punct(tokens.get(before_ident), ',')
                        || (before_ident >= open_paren + 3
                            && tok_is_punct(tokens.get(before_ident), '.')
                            && tok_is_punct(tokens.get(before_ident - 1), '.')
                            && tok_is_punct(tokens.get(before_ident - 2), '.'));
                    if preceded_by_param_sep {
                        return true;
                    }
                }
            }
            _ => {}
        }
        k += 1;
    }
    false
}

/// Inspects what follows a closing `)` of a candidate parameter list, skipping an optional
/// TypeScript return type annotation (`: ReturnType`). Returns:
/// - `Some((true, arrow_gt_idx))` for an arrow function `(...) [: T] =>`
/// - `Some((false, brace_idx))` for a function/method/catch block `(...) [: T] {`
/// - `None` if this `(...)` is an ordinary call/grouping expression.
fn classify_param_list_continuation(
    tokens: &[JsTok],
    open_paren: usize,
    close_paren: usize,
) -> Option<(bool, usize)> {
    // Never treat `if (...) {`, `while (...) {`, `for (...) {`, `switch (...) {`, `with (...) {`
    // as parameter lists.
    if open_paren > 0
        && matches!(
            tokens.get(open_paren - 1),
            Some(JsTok::Ident(kw)) if matches!(kw.as_str(), "if" | "while" | "for" | "switch" | "with")
        )
    {
        return None;
    }
    let next = close_paren + 1;
    if tok_is_punct(tokens.get(next), '=') && tok_is_punct(tokens.get(next + 1), '>') {
        return Some((true, next + 1));
    }
    if tok_is_punct(tokens.get(next), '{') {
        if has_explicit_block_param_header(tokens, open_paren, close_paren) {
            return Some((false, next));
        }
        return None;
    }
    // Optional TypeScript return type `: ReturnType` before `=>` or `{`.
    if tok_is_punct(tokens.get(next), ':') {
        let mut j = next + 1;
        let mut angle = 0usize;
        let mut paren = 0usize;
        let mut bracket = 0usize;
        let mut brace = 0usize;
        while j < tokens.len() {
            match &tokens[j] {
                JsTok::Punct('<') => angle += 1,
                JsTok::Punct('>') if angle > 0 => angle -= 1,
                JsTok::Punct('(') => paren += 1,
                JsTok::Punct(')') => paren = paren.saturating_sub(1),
                JsTok::Punct('[') => bracket += 1,
                JsTok::Punct(']') => bracket = bracket.saturating_sub(1),
                JsTok::Punct('{') if angle == 0 && paren == 0 && bracket == 0 && brace == 0 => {
                    // Distinguish `{ ... }` return type literal (followed by `=>` or `{`) from function body `{`
                    // Look ahead to matching `}`: if followed by `=>` or `{`, this was a return type object!
                    let mut bd = 1usize;
                    let mut m = j + 1;
                    while m < tokens.len() && bd > 0 {
                        match tokens[m] {
                            JsTok::Punct('{') => bd += 1,
                            JsTok::Punct('}') => bd -= 1,
                            _ => {}
                        }
                        m += 1;
                    }
                    if bd == 0
                        && ((tok_is_punct(tokens.get(m), '=')
                            && tok_is_punct(tokens.get(m + 1), '>'))
                            || matches!(tokens.get(m), Some(JsTok::Punct('{' | '[' | '|' | '&'))))
                    {
                        j = m;
                        continue;
                    }
                    if j > next + 1
                        && (has_explicit_block_param_header(tokens, open_paren, close_paren)
                            || (open_paren >= 1
                                && matches!(tokens.get(open_paren - 1), Some(JsTok::Ident(_)))
                                && (open_paren == 1
                                    || matches!(
                                        tokens.get(open_paren - 2),
                                        Some(JsTok::Punct('{' | '}' | ';'))
                                    ))))
                    {
                        return Some((false, j));
                    }
                    return None;
                }
                JsTok::Punct('{') => brace += 1,
                JsTok::Punct('}') => brace = brace.saturating_sub(1),
                JsTok::Punct('=')
                    if angle == 0
                        && paren == 0
                        && bracket == 0
                        && brace == 0
                        && tok_is_punct(tokens.get(j + 1), '>') =>
                {
                    return Some((true, j + 1));
                }
                JsTok::Punct(';') if angle == 0 && paren == 0 && bracket == 0 && brace == 0 => {
                    return None;
                }
                _ => {}
            }
            j += 1;
        }
    }
    None
}

/// Extracts lexically bound `"window"` / `"self"` identifiers from a binding pattern slice
/// (parameter list or `const`/`let`/`var` LHS) along with their token indices, verifying that
/// no default initializer inside the pattern references an unshadowed global object and failing
/// closed on computed object destructuring keys (`{ [window]: x }`).
fn extract_safe_shadowable_bindings(
    tokens: &[JsTok],
    start: usize,
    end: usize,
    scopes: &[HashSet<String>],
) -> Vec<(usize, String)> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BindingContainer {
        Object,
        Array,
    }

    let mut out = Vec::new();
    let mut k = start;
    let mut containers: Vec<BindingContainer> = Vec::new();
    let mut nested_depth = 0usize;
    let mut in_type_ann = false;
    let mut default_start: Option<usize> = None;
    let mut pending_for_item: Vec<(usize, String)> = Vec::new();

    let flush_item = |out: &mut Vec<(usize, String)>,
                      pending: &mut Vec<(usize, String)>,
                      def_start: &mut Option<usize>,
                      item_end: usize| {
        let safe = match *def_start {
            Some(ds) => rhs_has_proven_non_global_provenance(tokens, ds, item_end, scopes),
            None => true,
        };
        if safe {
            out.append(pending);
        } else {
            pending.clear();
        }
        *def_start = None;
    };

    while k < end {
        match &tokens[k] {
            JsTok::Punct('(') => nested_depth += 1,
            JsTok::Punct(')') => nested_depth = nested_depth.saturating_sub(1),
            JsTok::Punct('<') if in_type_ann => nested_depth += 1,
            JsTok::Punct('>') if in_type_ann && nested_depth > 0 => nested_depth -= 1,
            JsTok::Punct('{') => {
                if in_type_ann || default_start.is_some() {
                    nested_depth += 1;
                } else {
                    containers.push(BindingContainer::Object);
                }
            }
            JsTok::Punct('[') => {
                if in_type_ann || default_start.is_some() {
                    nested_depth += 1;
                } else if containers.last() == Some(&BindingContainer::Object)
                    && !(k > start && tok_is_punct(tokens.get(k - 1), ':'))
                {
                    // Computed property key inside object destructuring (`{ [expr]: target }`)
                    // evaluates `expr` in expression position rather than binding it: fail closed.
                    return Vec::new();
                } else {
                    containers.push(BindingContainer::Array);
                }
            }
            JsTok::Punct('}') | JsTok::Punct(']') => {
                if (in_type_ann || default_start.is_some()) && nested_depth > 0 {
                    nested_depth -= 1;
                } else {
                    if nested_depth == 0 {
                        flush_item(&mut out, &mut pending_for_item, &mut default_start, k);
                    }
                    containers.pop();
                }
            }
            JsTok::Punct(':') if nested_depth == 0 && default_start.is_none() => {
                if containers.is_empty() {
                    in_type_ann = true;
                }
            }
            JsTok::Punct('=')
                if nested_depth == 0
                    && !tok_is_punct(tokens.get(k + 1), '=')
                    && !tok_is_punct(tokens.get(k + 1), '>') =>
            {
                in_type_ann = false;
                if default_start.is_none() {
                    default_start = Some(k + 1);
                }
            }
            JsTok::Punct(',') if nested_depth == 0 => {
                flush_item(&mut out, &mut pending_for_item, &mut default_start, k);
                if containers.is_empty() {
                    in_type_ann = false;
                }
            }
            JsTok::Ident(name)
                if !in_type_ann
                    && default_start.is_none()
                    && nested_depth == 0
                    && is_shadowable_dom_global_name(name) =>
            {
                // Ignore object destructuring property key (`{ window: localWin }`);
                // bind `{ window }`, `{ a: window }`, `(window: DayWindow)`, `(a, window = x)`.
                let is_destructure_key = containers.last() == Some(&BindingContainer::Object)
                    && tok_is_punct(tokens.get(k + 1), ':');
                let is_call_or_member =
                    tok_is_punct(tokens.get(k + 1), '(') || tok_is_punct(tokens.get(k + 1), '.');
                if !is_destructure_key && !is_call_or_member {
                    pending_for_item.push((k, name.clone()));
                }
            }
            _ => {}
        }
        k += 1;
    }
    flush_item(&mut out, &mut pending_for_item, &mut default_start, end);
    out
}

/// Collects token indices of `window` / `self` that appear strictly as **local binding declaration
/// targets** (e.g. `(window: DayWindow) => ...`, `function freeSlots(window: DayWindow) { ... }`,
/// `const window = { start: 9, end: 17 }`, `for (const window of windows) { ... }`) with proven
/// non-global initializers.
///
/// By exempting ONLY declaration binding targets — and NEVER value-position reads/escapes such as
/// `const g = window`, `return window`, `fn(window)`, or `{ window }` — ordinary property reads
/// (`window.start`, `window?.end`) and nullish checks (`!window`, `window === undefined`) work
/// seamlessly while making it structurally impossible for a shadowed parameter or local variable
/// to leak or alias a global Window reference (regardless of what argument a caller passes).
fn collect_local_window_self_decl_indices(tokens: &[JsTok]) -> HashSet<usize> {
    let mut decl_indices: HashSet<usize> = HashSet::new();
    let empty_scopes: [HashSet<String>; 0] = [];
    // Detect if the file ever mutates, calls a method on, or optional-chains deeply on `window` /
    // `self` (`window.x = ...`, `window.push(...)`, `window.x?.push(...)`, `delete window.x`), so
    // `const window = { ... }` is ONLY exempted for pure read-only flat primitive property access.
    let mut mutated_names: HashSet<&str> = HashSet::new();
    for i in 0..tokens.len() {
        if let Some(JsTok::Ident(name)) = tokens.get(i)
            && is_shadowable_dom_global_name(name)
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
        {
            let is_delete = i > 0 && tok_is_ident(tokens.get(i - 1), "delete");
            if tok_is_punct(tokens.get(i + 1), '.') {
                let (chain_end, has_member) = walk_js_member_chain_end(tokens, i);
                if has_member
                    && (is_delete
                        || is_js_assignment_op_at(tokens, chain_end)
                        || tok_is_punct(tokens.get(chain_end), '(')
                        || (tok_is_punct(tokens.get(chain_end), '?')
                            && tok_is_punct(tokens.get(chain_end + 1), '.')))
                {
                    mutated_names.insert(if name == "window" { "window" } else { "self" });
                }
            } else if tok_is_punct(tokens.get(i + 1), '?') && tok_is_punct(tokens.get(i + 2), '.') {
                mutated_names.insert(if name == "window" { "window" } else { "self" });
            }
        }
    }

    for i in 0..tokens.len() {
        // 1. Single-parameter arrow declaration: `window => ...` or `self => ...`
        if let JsTok::Ident(name) = &tokens[i]
            && is_shadowable_dom_global_name(name)
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
            && tok_is_punct(tokens.get(i + 1), '=')
            && tok_is_punct(tokens.get(i + 2), '>')
        {
            decl_indices.insert(i);
        }

        // 2. Parenthesized parameter list: `(window: DayWindow) => ...`, `function f(window) { ... }`,
        //    `method(window: DayWindow): Ret { ... }`, `catch (window) { ... }`
        if tok_is_punct(tokens.get(i), '(')
            && let Some(close_p) = find_matching_paren(tokens, i)
            && classify_param_list_continuation(tokens, i, close_p).is_some()
        {
            for (pk, name) in
                extract_safe_shadowable_bindings(tokens, i + 1, close_p, &empty_scopes)
            {
                if is_shadowable_dom_global_name(&name) {
                    decl_indices.insert(pk);
                }
            }
        }

        // 3. Immutable `const` variable declarations (`const window = <literal>` and
        //    `for (const window of/in <iter>) { ... }`)
        if tok_is_ident(tokens.get(i), "const") {
            let mut j = i + 1;
            let mut d = 0usize;
            let mut sep_idx = None;
            let mut is_for_iter = false;
            while j < tokens.len() {
                match &tokens[j] {
                    JsTok::Punct('{') | JsTok::Punct('[') | JsTok::Punct('(') => d += 1,
                    JsTok::Punct('}') | JsTok::Punct(']') | JsTok::Punct(')') => {
                        if d == 0 {
                            break;
                        }
                        d -= 1;
                    }
                    JsTok::Punct('=')
                        if d == 0
                            && !tok_is_punct(tokens.get(j + 1), '=')
                            && !tok_is_punct(tokens.get(j + 1), '>') =>
                    {
                        sep_idx = Some(j);
                        break;
                    }
                    JsTok::Ident(kw) if d == 0 && (kw == "of" || kw == "in") => {
                        sep_idx = Some(j);
                        is_for_iter = true;
                        break;
                    }
                    JsTok::Punct(';') if d == 0 => break,
                    _ => {}
                }
                j += 1;
            }
            if let Some(sep) = sep_idx {
                let bindings: Vec<(usize, String)> =
                    extract_safe_shadowable_bindings(tokens, i + 1, sep, &empty_scopes)
                        .into_iter()
                        .filter(|(_, n)| is_shadowable_dom_global_name(n))
                        .collect();
                if !bindings.is_empty() {
                    let mut rhs_end = sep + 1;
                    let mut rd = 0usize;
                    while rhs_end < tokens.len() {
                        match &tokens[rhs_end] {
                            JsTok::Punct('(') | JsTok::Punct('[') | JsTok::Punct('{') => rd += 1,
                            JsTok::Punct(')') | JsTok::Punct(']') | JsTok::Punct('}') => {
                                if rd == 0 {
                                    break;
                                }
                                rd -= 1;
                            }
                            JsTok::Punct(';') | JsTok::Punct(',') if rd == 0 => break,
                            _ => {}
                        }
                        rhs_end += 1;
                    }
                    let is_destructured_lhs =
                        matches!(tokens.get(i + 1), Some(JsTok::Punct('{' | '[')));
                    let is_for_header = i >= 2
                        && tok_is_ident(tokens.get(i - 2), "for")
                        && tok_is_punct(tokens.get(i - 1), '(');
                    if is_for_iter || is_for_header {
                        let for_close = if is_for_header {
                            find_matching_paren(tokens, i - 1)
                        } else if tok_is_punct(tokens.get(rhs_end), ')') {
                            Some(rhs_end)
                        } else {
                            None
                        };
                        if let Some(close_idx) = for_close
                            && tok_is_punct(tokens.get(close_idx + 1), '{')
                            && !expr_tokens_reference_unshadowed_global(
                                tokens,
                                sep + 1,
                                rhs_end,
                                &empty_scopes,
                            )
                        {
                            for (pk, _) in bindings {
                                decl_indices.insert(pk);
                            }
                        }
                    } else if !is_destructured_lhs
                        && rhs_has_proven_non_global_provenance(
                            tokens,
                            sep + 1,
                            rhs_end,
                            &empty_scopes,
                        )
                    {
                        for (pk, name) in bindings {
                            if !mutated_names.contains(name.as_str()) {
                                decl_indices.insert(pk);
                            }
                        }
                    }
                }
            }
        }
    }

    decl_indices
}

/// Tracks transitive variable aliases derived from member reads on exempted local `window` / `self`
/// bindings (e.g. `function f(window) { const d = window.x; const g = d.y; g.expect = fake; }`)
/// and rejects any derived alias that reads dangerous DOM/global/prototype properties, mutates a
/// property, performs non-numeric bracket indexing, invokes `new`, or flows into `Object`/`Reflect`
/// mutation/introspection APIs. Ordinary domain uses like `const start = window.start; return start.getTime();`
/// remain permitted.
fn local_window_derived_aliases_are_unsafe(
    tokens: &[JsTok],
    local_window_decl_indices: &HashSet<usize>,
) -> bool {
    let mut tainted: HashSet<String> = HashSet::new();
    for &idx in local_window_decl_indices {
        if let Some(JsTok::Ident(name)) = tokens.get(idx) {
            tainted.insert(name.clone());
        }
    }
    if tainted.is_empty() {
        return false;
    }
    // Reject prototype/constructor escapes anywhere in a file that relies on a local `window`/`self`
    // binding exemption (blocks `a1 -> ... -> aN -> aN.constructor('return this')()` regardless of
    // indirection while preserving ordinary class `constructor(...)` declarations).
    if tokens_access_prototype_escape(tokens) {
        return true;
    }
    let rhs_reads_tainted = |rhs_start: usize, rhs_end: usize, tainted: &HashSet<String>| -> bool {
        let mut k = rhs_start;
        while k < rhs_end {
            if let Some(JsTok::Ident(id)) = tokens.get(k)
                && tainted.contains(id)
                && !tok_is_punct(tokens.get(k.saturating_sub(1)), '.')
                && !is_obj_or_type_property_key(tokens, k)
            {
                return true;
            }
            k += 1;
        }
        false
    };
    let collect_lhs_targets = |lhs_start: usize, lhs_end: usize, out: &mut Vec<String>| {
        let mut k = lhs_start;
        let mut in_type = false;
        while k < lhs_end {
            match &tokens[k] {
                JsTok::Punct(':') if k > lhs_start => {
                    // Distinguish `{ prop: local }` destructuring from TS `x: Type`
                    let is_destruct_rename = matches!(
                        tokens.get(k.saturating_sub(2)),
                        Some(JsTok::Punct('{' | ','))
                    );
                    if !is_destruct_rename {
                        in_type = true;
                    }
                }
                JsTok::Punct(',' | '}' | ']') => in_type = false,
                JsTok::Ident(id)
                    if !in_type && !matches!(id.as_str(), "const" | "let" | "var" | "export") =>
                {
                    let is_obj_key = tok_is_punct(tokens.get(k + 1), ':')
                        && matches!(
                            tokens.get(k.saturating_sub(1)),
                            Some(JsTok::Punct('{' | ','))
                        );
                    if !is_obj_key {
                        out.push(id.clone());
                    }
                }
                _ => {}
            }
            k += 1;
        }
    };

    // Collect locally declared `const`/`let`/`var` variable names so class-field initializers
    // (`class Box { value = d }`, `class Box { static value = d }`) are distinguished from
    // genuine local variable declarations/reassignments and rejected fail-closed.
    let mut declared_local_vars: HashSet<String> = HashSet::new();
    for (k, tok) in tokens.iter().enumerate() {
        if let JsTok::Ident(kw) = tok
            && matches!(kw.as_str(), "const" | "let" | "var")
        {
            let mut m = k + 1;
            let mut d = 0usize;
            while m < tokens.len() {
                match &tokens[m] {
                    JsTok::Punct('{' | '[' | '(') => d += 1,
                    JsTok::Punct('}' | ']' | ')') => {
                        if d == 0 {
                            break;
                        }
                        d -= 1;
                    }
                    JsTok::Punct('=')
                        if d == 0
                            && !tok_is_punct(tokens.get(m + 1), '=')
                            && !tok_is_punct(tokens.get(m + 1), '>') =>
                    {
                        break;
                    }
                    JsTok::Punct(';') if d == 0 => break,
                    JsTok::Ident(id)
                        if !tok_is_punct(tokens.get(m + 1), ':')
                            || matches!(tokens.get(m.saturating_sub(1)), Some(JsTok::Ident(k2)) if matches!(k2.as_str(), "const" | "let" | "var")) =>
                    {
                        declared_local_vars.insert(id.clone());
                    }
                    _ => {}
                }
                m += 1;
            }
        }
    }

    let is_direct_class_body_member = |pos: usize| -> bool {
        let mut bdepth = 0usize;
        let mut p = pos;
        let mut enclosing_brace = None;
        while p > 0 {
            p -= 1;
            match &tokens[p] {
                JsTok::Punct('}') => bdepth += 1,
                JsTok::Punct('{') => {
                    if bdepth == 0 {
                        enclosing_brace = Some(p);
                        break;
                    }
                    bdepth -= 1;
                }
                _ => {}
            }
        }
        let Some(ob) = enclosing_brace else {
            return false;
        };
        // Walk back from `ob` across `class [Name] [extends Base] [implements ...]` without crossing `;`/`}`/`{`/`)`.
        let mut q = ob;
        while q > 0 {
            q -= 1;
            match &tokens[q] {
                JsTok::Ident(kw) if kw == "class" => return true,
                JsTok::Punct(';' | '{' | '}' | ')' | '=') => return false,
                _ => {}
            }
        }
        false
    };

    // Helper: returns `Some(close_gt)` if `<` at `lt_idx` opens a TypeScript angle-bracket
    // type assertion (`<any>d`, `<Record<string, any>>d`) or generic call type argument list
    // (`fn<any>(d)`), so `<` / `>` in those constructs are NEVER mistaken for comparison ops.
    let ts_angle_group_end = |lt_idx: usize, limit: usize| -> Option<usize> {
        if !tok_is_punct(tokens.get(lt_idx), '<') {
            return None;
        }
        let mut depth = 1usize;
        let mut k = lt_idx + 1;
        let mut close_gt = None;
        while k < limit && depth > 0 {
            match &tokens[k] {
                JsTok::Punct('<') => depth += 1,
                JsTok::Punct('>') if !tok_is_punct(tokens.get(k.saturating_sub(1)), '=') => {
                    depth -= 1;
                    if depth == 0 {
                        close_gt = Some(k);
                        break;
                    }
                }
                JsTok::Punct(';' | '{' | '}') => return None,
                JsTok::Punct('&') if tok_is_punct(tokens.get(k + 1), '&') => return None,
                JsTok::Punct('|') if tok_is_punct(tokens.get(k + 1), '|') => return None,
                JsTok::Punct('=' | '!') if tok_is_punct(tokens.get(k + 1), '=') => return None,
                _ => {}
            }
            k += 1;
        }
        let cg = close_gt?;
        let starts_type_assertion = lt_idx == 0
            || match tokens.get(lt_idx - 1) {
                Some(JsTok::Punct(')' | ']')) | Some(JsTok::Num | JsTok::Str(_)) => false,
                Some(JsTok::Punct(_)) => true,
                Some(JsTok::Ident(kw)) => matches!(
                    kw.as_str(),
                    "return"
                        | "yield"
                        | "await"
                        | "throw"
                        | "export"
                        | "default"
                        | "case"
                        | "typeof"
                        | "void"
                        | "delete"
                        | "in"
                        | "of"
                        | "new"
                ),
                _ => false,
            };
        let is_generic_call = tok_is_punct(tokens.get(cg + 1), '(')
            || matches!(tokens.get(cg + 1), Some(JsTok::Str(_)));
        (starts_type_assertion || is_generic_call).then_some(cg)
    };
    let gt_closes_ts_angle_assertion = |gt_idx: usize| -> bool {
        if !tok_is_punct(tokens.get(gt_idx), '>')
            || (gt_idx > 0 && tok_is_punct(tokens.get(gt_idx - 1), '='))
        {
            return false;
        }
        let mut depth = 1usize;
        let mut k = gt_idx;
        while k > 0 && depth > 0 {
            k -= 1;
            match &tokens[k] {
                JsTok::Punct('>') if !tok_is_punct(tokens.get(k.saturating_sub(1)), '=') => {
                    depth += 1;
                }
                JsTok::Punct('<') => depth -= 1,
                JsTok::Punct(';' | '{' | '}') => return false,
                JsTok::Punct('&') if tok_is_punct(tokens.get(k + 1), '&') => return false,
                JsTok::Punct('|') if tok_is_punct(tokens.get(k + 1), '|') => return false,
                JsTok::Punct('=' | '!') if tok_is_punct(tokens.get(k + 1), '=') => return false,
                _ => {}
            }
        }
        depth == 0 && ts_angle_group_end(k, gt_idx + 1) == Some(gt_idx)
    };

    // Fixed-point propagation of derived aliases to full convergence (each round adds at least one
    // distinct identifier present in `tokens`, so termination is guaranteed in <= |idents| rounds).
    loop {
        let mut newly_tainted: Vec<String> = Vec::new();
        for i in 0..tokens.len() {
            if tok_is_punct(tokens.get(i), '=')
                && !tok_is_punct(tokens.get(i + 1), '=')
                && !tok_is_punct(tokens.get(i + 1), '>')
                && !matches!(
                    tokens.get(i.saturating_sub(1)),
                    Some(JsTok::Punct(
                        '=' | '!' | '<' | '>' | '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^'
                    ))
                )
            {
                // Find start of LHS statement/declarator
                let mut lhs_start = i;
                let mut depth = 0usize;
                while lhs_start > 0 {
                    match &tokens[lhs_start - 1] {
                        JsTok::Punct('}' | ']' | ')') => depth += 1,
                        JsTok::Punct('{' | '[' | '(') => {
                            if depth == 0 {
                                break;
                            }
                            depth -= 1;
                        }
                        JsTok::Punct(';' | ',') if depth == 0 => break,
                        _ => {}
                    }
                    lhs_start -= 1;
                }
                // Find end of RHS initializer/expression
                let mut rhs_end = i + 1;
                let mut rdepth = 0usize;
                while rhs_end < tokens.len() {
                    match &tokens[rhs_end] {
                        JsTok::Punct('(' | '[' | '{') => rdepth += 1,
                        JsTok::Punct(')' | ']' | '}') => {
                            if rdepth == 0 {
                                break;
                            }
                            rdepth -= 1;
                        }
                        JsTok::Punct(';' | ',') if rdepth == 0 => break,
                        _ => {}
                    }
                    rhs_end += 1;
                }
                // Suppress taint ONLY when the ENTIRE top-level RHS evaluates to a primitive
                // number/boolean via a top-level arithmetic or comparison operator with ZERO
                // lower-precedence object-returning operators at depth 0 (`?`, `:`, `&&`, `||`,
                // `??`, `,`, `=>`, or assignment `=`). This defeats `const x = d === null ? g : g`
                // and `const x = d !== null && g`.
                let rhs_is_primitive_math_or_cmp = {
                    let mut md = 0usize;
                    let mut has_prim_op = false;
                    let mut has_object_returning_op = false;
                    let mut m = i + 1;
                    while m < rhs_end {
                        match &tokens[m] {
                            JsTok::Punct('(' | '[' | '{') => md += 1,
                            JsTok::Punct(')' | ']' | '}') => md = md.saturating_sub(1),
                            JsTok::Punct('?') if md == 0 => {
                                // `?` (ternary) or `??` (nullish coalescing) can return an object;
                                // only optional chaining `?.` is higher precedence.
                                if !tok_is_punct(tokens.get(m + 1), '.') {
                                    has_object_returning_op = true;
                                    break;
                                }
                            }
                            JsTok::Punct(':' | ',') if md == 0 => {
                                has_object_returning_op = true;
                                break;
                            }
                            JsTok::Punct('&')
                                if md == 0 && tok_is_punct(tokens.get(m + 1), '&') =>
                            {
                                has_object_returning_op = true;
                                break;
                            }
                            JsTok::Punct('|')
                                if md == 0 && tok_is_punct(tokens.get(m + 1), '|') =>
                            {
                                has_object_returning_op = true;
                                break;
                            }
                            JsTok::Punct('=')
                                if md == 0
                                    && (tok_is_punct(tokens.get(m + 1), '>')
                                        || (!tok_is_punct(tokens.get(m + 1), '=')
                                            && !(m > i + 1
                                                && matches!(
                                                    tokens.get(m - 1),
                                                    Some(JsTok::Punct('=' | '!' | '<' | '>'))
                                                )))) =>
                            {
                                has_object_returning_op = true;
                                break;
                            }
                            JsTok::Punct('<') if md == 0 => {
                                if let Some(cg) = ts_angle_group_end(m, rhs_end) {
                                    // Skip TS angle-bracket assertion `<any>d` or generic call
                                    // `fn<any>(d)` without treating `<` / `>` as comparison ops.
                                    m = cg + 1;
                                    continue;
                                }
                                if m > i + 1 {
                                    has_prim_op = true;
                                }
                            }
                            JsTok::Punct('-' | '*' | '/' | '%') if md == 0 && m > i + 1 => {
                                has_prim_op = true;
                            }
                            JsTok::Punct('>')
                                if md == 0
                                    && m > i + 1
                                    && !tok_is_punct(tokens.get(m - 1), '=')
                                    && !gt_closes_ts_angle_assertion(m) =>
                            {
                                has_prim_op = true;
                            }
                            JsTok::Punct('=' | '!')
                                if md == 0 && tok_is_punct(tokens.get(m + 1), '=') =>
                            {
                                has_prim_op = true;
                            }
                            _ => {}
                        }
                        m += 1;
                    }
                    has_prim_op && !has_object_returning_op
                };
                if !rhs_is_primitive_math_or_cmp && rhs_reads_tainted(i + 1, rhs_end, &tainted) {
                    // Reject storing a tainted alias into an object/array property (`out.x = d`,
                    // `out[0] = d`) OR into a class/static field (`class Box { value = d }`,
                    // `static value = d`): the LHS MUST be a genuine `const`/`let`/`var`
                    // declaration or reassignment to a declared local variable.
                    if i >= 2
                        && (tok_is_punct(tokens.get(i - 1), ']')
                            || tok_is_punct(tokens.get(i - 2), '.'))
                    {
                        return true;
                    }
                    let lhs_starts_with_var_decl = matches!(
                        tokens.get(lhs_start),
                        Some(JsTok::Ident(kw)) if matches!(kw.as_str(), "const" | "let" | "var" | "export")
                    );
                    let mut lhs_targets = Vec::new();
                    collect_lhs_targets(lhs_start, i, &mut lhs_targets);
                    if is_direct_class_body_member(lhs_start)
                        || lhs_targets.is_empty()
                        || (!lhs_starts_with_var_decl
                            && !lhs_targets.iter().all(|t| declared_local_vars.contains(t)))
                    {
                        return true;
                    }
                    newly_tainted.extend(lhs_targets);
                }
            }
        }
        let mut added = false;
        for name in newly_tainted {
            if tainted.insert(name) {
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    // Strictly positive allowlist on every non-property occurrence of any derived alias
    // (excluding `window`/`self`, which are guarded directly in Pass 1). Any unallowed use —
    // including `sink(d)`, `` sink`${d}` ``, `return d`, `yield d`, `() => d`, `[d]`, `{ d }`,
    // `new d()`, `d()`, or `Object.defineProperty(d, ...)` — fails closed!
    let builtin_is_unshadowed = |root_name: &str| -> bool {
        if root_name == "expect" {
            return expect_binding_is_trusted_in_file(tokens);
        }
        if tokens.iter().any(
            |t| matches!(t, JsTok::Ident(s) if matches!(s.as_str(), "with" | "eval" | "Function")),
        ) {
            return false;
        }
        for (idx, tok) in tokens.iter().enumerate() {
            if tok_is_ident(Some(tok), "import") && !tok_is_punct(tokens.get(idx + 1), '(') {
                let mut j = idx + 1;
                while j < tokens.len() && !tok_is_punct(tokens.get(j), ';') {
                    if tok_is_ident(tokens.get(j), "from") {
                        break;
                    }
                    if tok_is_ident(tokens.get(j), root_name) {
                        return false;
                    }
                    j += 1;
                }
            }
            if let JsTok::Ident(s) = tok
                && s == root_name
                && !tok_is_punct(tokens.get(idx.saturating_sub(1)), '.')
            {
                if (idx > 0
                    && matches!(
                        tokens.get(idx - 1),
                        Some(JsTok::Ident(kw))
                            if matches!(
                                kw.as_str(),
                                "function"
                                    | "class"
                                    | "const"
                                    | "let"
                                    | "var"
                                    | "import"
                                    | "as"
                                    | "catch"
                            )
                    ))
                    || token_index_is_in_shadowing_binding_context(tokens, idx)
                    || is_js_assignment_op_at(tokens, idx + 1)
                {
                    return false;
                }
                let (chain_end, has_member) = walk_js_member_chain_end(tokens, idx);
                if has_member
                    && (is_js_assignment_op_at(tokens, chain_end)
                        || (idx > 0 && tok_is_ident(tokens.get(idx - 1), "delete")))
                {
                    return false;
                }
            }
        }
        true
    };

    let is_window_callback_or_receiver_exposing_method = |name: &str| -> bool {
        is_dangerous_global_chain_member(name)
            || is_protected_js_binding_name(name)
            || name == "document"
            || (name.starts_with("on") && name.len() > 2)
            || matches!(
                name,
                "addEventListener"
                    | "removeEventListener"
                    | "dispatchEvent"
                    | "postMessage"
                    | "setTimeout"
                    | "setInterval"
                    | "setImmediate"
                    | "queueMicrotask"
                    | "requestAnimationFrame"
                    | "requestIdleCallback"
                    | "reportError"
                    | "open"
                    | "close"
                    | "bind"
                    | "call"
                    | "apply"
                    | "then"
                    | "catch"
                    | "finally"
                    | "forEach"
                    | "map"
                    | "filter"
                    | "some"
                    | "every"
                    | "find"
                    | "findIndex"
                    | "findLast"
                    | "findLastIndex"
                    | "flatMap"
                    | "reduce"
                    | "reduceRight"
                    | "sort"
                    | "toSorted"
                    | "replace"
                    | "replaceAll"
                    | "addListener"
                    | "removeListener"
                    | "on"
                    | "once"
                    | "off"
                    | "emit"
                    | "prependListener"
                    | "prependOnceListener"
                    | "defineProperty"
                    | "defineProperties"
                    | "assign"
                    | "setPrototypeOf"
                    | "getOwnPropertyDescriptor"
                    | "getOwnPropertyDescriptors"
                    | "__defineGetter__"
                    | "__defineSetter__"
                    | "__lookupGetter__"
                    | "__lookupSetter__"
            )
    };
    let is_proven_non_callback_value_method = |name: &str| -> bool {
        matches!(
            name,
            "getTime"
                | "toISOString"
                | "toJSON"
                | "toString"
                | "toDateString"
                | "toTimeString"
                | "toUTCString"
                | "toLocaleString"
                | "toLocaleDateString"
                | "toLocaleTimeString"
                | "getFullYear"
                | "getMonth"
                | "getDate"
                | "getDay"
                | "getHours"
                | "getMinutes"
                | "getSeconds"
                | "getMilliseconds"
                | "trim"
                | "trimStart"
                | "trimEnd"
                | "toLowerCase"
                | "toUpperCase"
                | "startsWith"
                | "endsWith"
                | "includes"
                | "indexOf"
                | "lastIndexOf"
                | "slice"
                | "substring"
                | "substr"
                | "split"
                | "charAt"
                | "charCodeAt"
                | "codePointAt"
                | "at"
                | "padStart"
                | "padEnd"
                | "repeat"
                | "normalize"
                | "localeCompare"
                | "toFixed"
                | "toPrecision"
                | "toExponential"
                | "get"
                | "has"
                | "join"
                | "concat"
                | "match"
                | "search"
                | "matchMedia"
                | "getBoundingClientRect"
                | "getClientRects"
                | "getComputedStyle"
                | "getAttribute"
                | "hasAttribute"
                | "querySelector"
                | "querySelectorAll"
                | "closest"
                | "contains"
        )
    };
    // Walk a member/call chain starting at the property identifier `first_prop_idx` and reject
    // any method call that can expose its receiver (`this === d` or `event.currentTarget === d`,
    // such as `d.addEventListener(..., function() { ... })`, `d.addEventListener(..., handler)`,
    // `d.forEach(cb)`, or arbitrary non-allowlisted calls passing callbacks/objects/identifiers).
    let member_chain_has_unsafe_call = |first_prop_idx: usize| -> bool {
        let mut p_idx = first_prop_idx;
        loop {
            let Some(JsTok::Ident(method_name)) = tokens.get(p_idx) else {
                return true;
            };
            let mut next = p_idx + 1;
            if tok_is_punct(tokens.get(next), '!') {
                next += 1;
            }
            let open_p = if tok_is_punct(tokens.get(next), '(') {
                Some(next)
            } else if tok_is_punct(tokens.get(next), '?')
                && tok_is_punct(tokens.get(next + 1), '.')
                && tok_is_punct(tokens.get(next + 2), '(')
            {
                Some(next + 2)
            } else {
                None
            };
            let after_step = if let Some(op) = open_p {
                if is_window_callback_or_receiver_exposing_method(method_name) {
                    return true;
                }
                let Some(close_p) = find_matching_paren(tokens, op) else {
                    return true;
                };
                let args = &tokens[op + 1..close_p];
                if !args.is_empty() {
                    let has_callback_or_obj = args.iter().enumerate().any(|(ak, at)| match at {
                        JsTok::EscapedIdent | JsTok::EscapedStr => true,
                        JsTok::Punct('{') => true,
                        JsTok::Punct('=') => tok_is_punct(args.get(ak + 1), '>'),
                        JsTok::Ident(id) => matches!(
                            id.as_str(),
                            "function"
                                | "class"
                                | "new"
                                | "this"
                                | "eval"
                                | "Function"
                                | "Reflect"
                                | "Proxy"
                        ),
                        _ => false,
                    });
                    if has_callback_or_obj {
                        return true;
                    }
                    let args_are_pure_literals = args.iter().all(|at| match at {
                        JsTok::Str(_) | JsTok::Num => true,
                        JsTok::Ident(id) => {
                            matches!(id.as_str(), "true" | "false" | "null" | "undefined")
                        }
                        JsTok::Punct(',' | '-' | '+' | '!' | '(' | ')') => true,
                        _ => false,
                    });
                    if !args_are_pure_literals && !is_proven_non_callback_value_method(method_name)
                    {
                        return true;
                    }
                }
                close_p + 1
            } else {
                next
            };
            let mut cont = after_step;
            if tok_is_punct(tokens.get(cont), '!') {
                cont += 1;
            }
            if tok_is_punct(tokens.get(cont), '.') {
                p_idx = cont + 1;
            } else if tok_is_punct(tokens.get(cont), '?') && tok_is_punct(tokens.get(cont + 1), '.')
            {
                p_idx = cont + 2;
            } else {
                break;
            }
        }
        false
    };

    for i in 0..tokens.len() {
        let Some(JsTok::Ident(name)) = tokens.get(i) else {
            continue;
        };
        if !tainted.contains(name) {
            continue;
        }
        if tok_is_punct(tokens.get(i.saturating_sub(1)), '.') {
            continue;
        }
        // 1. Declaration / binding targets (`const d = ...`, `let d = ...`, `{ d } = ...`,
        //    validated local `window`/`self` declarations, standalone plain `d = ...` statements,
        //    and proven `function`/`catch`/arrow parameter bindings — NEVER `sink(d)\n{}`,
        //    `return (d ||= null)`, `return (d &&= d)`, or `return (d = d)`!)
        let is_plain_standalone_assign_lhs = tok_is_punct(tokens.get(i + 1), '=')
            && !tok_is_punct(tokens.get(i + 2), '=')
            && !tok_is_punct(tokens.get(i + 2), '>')
            && (i == 0 || matches!(tokens.get(i - 1), Some(JsTok::Punct(';' | '{' | '}'))));
        let is_var_decl_target = local_window_decl_indices.contains(&i)
            || (i > 0
                && matches!(
                    tokens.get(i - 1),
                    Some(JsTok::Ident(kw)) if matches!(kw.as_str(), "const" | "let" | "var")
                ))
            || is_plain_standalone_assign_lhs
            || token_index_is_proven_binding_target(tokens, i);
        if is_var_decl_target {
            continue;
        }
        // 2. Explicit object/type property key (`{ d: val }`, `window?: DayWindow`, NOT shorthand `{ d }`!)
        let is_explicit_prop_key = (tok_is_punct(tokens.get(i + 1), ':')
            || (tok_is_punct(tokens.get(i + 1), '?') && tok_is_punct(tokens.get(i + 2), ':')))
            && i > 0
            && matches!(tokens.get(i - 1), Some(JsTok::Punct('{' | ',' | ';')));
        if is_explicit_prop_key {
            continue;
        }
        // Reject `new alias(...)` unconditionally
        if i > 0 && tok_is_ident(tokens.get(i - 1), "new") {
            return true;
        }
        // 3. Walk any read-only member / call / numeric-index chain starting at `i`
        //    (`d.getTime()`, `d?.length`, `d[0]`, `d.pathname.startsWith(prefix)`) and compute
        //    its inclusive end token `expr_end`, rejecting mutations, dangerous continuations,
        //    unsafe callbacks, and non-numeric bracket keys. Then UNIFORMLY require the entire
        //    expression `tokens[i..=expr_end]` to stay in a non-escaping scalar/local/builtin
        //    context (blocking `return d[0]`, `return d.safe`, `sink(d[0])`, `sink(d.safe)`, etc.)!
        let is_delete = i > 0 && tok_is_ident(tokens.get(i - 1), "delete");
        let mut expr_end = i;
        loop {
            let mut cur = expr_end + 1;
            if tok_is_punct(tokens.get(cur), '!') {
                expr_end = cur;
                cur += 1;
            }
            let dot_prop_idx = if tok_is_punct(tokens.get(cur), '.') {
                Some(cur + 1)
            } else if tok_is_punct(tokens.get(cur), '?') && tok_is_punct(tokens.get(cur + 1), '.') {
                Some(cur + 2)
            } else {
                None
            };
            if let Some(prop_idx) = dot_prop_idx {
                let Some(JsTok::Ident(prop)) = tokens.get(prop_idx) else {
                    return true;
                };
                if is_dangerous_global_chain_member(prop)
                    || is_protected_js_binding_name(prop)
                    || prop == "document"
                {
                    return true;
                }
                if global_chain_has_dangerous_continuation(tokens, prop_idx)
                    || member_chain_has_unsafe_call(prop_idx)
                {
                    return true;
                }
                let mut step_end = prop_idx;
                let mut call_check = prop_idx + 1;
                if tok_is_punct(tokens.get(call_check), '!') {
                    step_end = call_check;
                    call_check += 1;
                }
                let open_p = if tok_is_punct(tokens.get(call_check), '(') {
                    Some(call_check)
                } else if tok_is_punct(tokens.get(call_check), '?')
                    && tok_is_punct(tokens.get(call_check + 1), '.')
                    && tok_is_punct(tokens.get(call_check + 2), '(')
                {
                    Some(call_check + 2)
                } else {
                    None
                };
                if let Some(op) = open_p {
                    let Some(close_p) = find_matching_paren(tokens, op) else {
                        return true;
                    };
                    step_end = close_p;
                }
                expr_end = step_end;
                continue;
            }
            if tok_is_punct(tokens.get(cur), '[') {
                let is_safe_num = matches!(tokens.get(cur + 1), Some(JsTok::Num))
                    && tok_is_punct(tokens.get(cur + 2), ']')
                    && !global_chain_has_dangerous_continuation(tokens, cur + 2);
                if !is_safe_num {
                    return true;
                }
                expr_end = cur + 2;
                continue;
            }
            break;
        }
        if expr_end > i && (is_delete || is_js_assignment_op_at(tokens, expr_end + 1)) {
            return true;
        }
        // 4. Pure scalar / unary boolean / arithmetic / comparison / ternary-condition operand
        //    (never adjacent to a template `Str`, blocking `` sink`${d}` `` and `` sink`${d[0]}` ``)
        let adjacent_template_str = matches!(
            tokens.get(i.saturating_sub(1)),
            Some(JsTok::Str(_) | JsTok::EscapedStr)
        ) || matches!(
            tokens.get(expr_end + 1),
            Some(JsTok::Str(_) | JsTok::EscapedStr)
        );
        if adjacent_template_str {
            return true;
        }
        let is_typeof_or_not = i > 0
            && (tok_is_ident(tokens.get(i - 1), "typeof") || tok_is_punct(tokens.get(i - 1), '!'));
        let prev_is_scalar_op = i > 0
            && match &tokens[i - 1] {
                JsTok::Punct('+' | '-' | '*' | '/' | '%' | '<') => true,
                JsTok::Punct('>') => {
                    !(i >= 2 && tok_is_punct(tokens.get(i - 2), '='))
                        && !gt_closes_ts_angle_assertion(i - 1)
                }
                JsTok::Punct('=') => {
                    i >= 2 && matches!(tokens.get(i - 2), Some(JsTok::Punct('=' | '!' | '<' | '>')))
                }
                _ => false,
            };
        let next_is_scalar_op = match tokens.get(expr_end + 1) {
            Some(JsTok::Punct('+' | '-' | '*' | '/' | '%')) => true,
            Some(JsTok::Punct('<')) => ts_angle_group_end(expr_end + 1, tokens.len()).is_none(),
            Some(JsTok::Punct('>')) => !tok_is_punct(tokens.get(expr_end + 2), '('),
            Some(JsTok::Punct('=' | '!')) => tok_is_punct(tokens.get(expr_end + 2), '='),
            Some(JsTok::Punct('?')) => {
                !tok_is_punct(tokens.get(expr_end + 2), '.')
                    && !tok_is_punct(tokens.get(expr_end + 2), '?')
            }
            _ => false,
        };
        let is_if_or_while_cond = i >= 2
            && matches!(
                tokens.get(i - 2),
                Some(JsTok::Ident(kw)) if matches!(kw.as_str(), "if" | "while")
            )
            && tok_is_punct(tokens.get(i - 1), '(')
            && tok_is_punct(tokens.get(expr_end + 1), ')');
        if is_typeof_or_not || prev_is_scalar_op || next_is_scalar_op || is_if_or_while_cond {
            continue;
        }
        // 5. Simple RHS of a tracked local variable copy (`const a2 = d[0];` / `a2 = d.prop;` where
        //    `a2` is a genuine local `const`/`let`/`var` binding in `declared_local_vars` — NEVER a
        //    class/static field `value = d` — so `a2` itself is tainted by the fixed-point loop)
        let is_tracked_var_copy = i >= 2
            && !is_direct_class_body_member(i - 2)
            && tok_is_punct(tokens.get(i - 1), '=')
            && !tok_is_punct(tokens.get(i - 2), '=')
            && matches!(
                tokens.get(i - 2),
                Some(JsTok::Ident(lhs_id)) if declared_local_vars.contains(lhs_id)
            )
            && matches!(
                tokens.get(expr_end + 1),
                None | Some(JsTok::Punct(';' | ',' | '}'))
            );
        if is_tracked_var_copy {
            continue;
        }
        // 6. Discarded standalone read-only chain statement (`d.trim();`)
        let is_discarded_chain_stmt = expr_end > i
            && (i == 0 || matches!(tokens.get(i - 1), Some(JsTok::Punct(';' | '{' | '}'))))
            && matches!(
                tokens.get(expr_end + 1),
                None | Some(JsTok::Punct(';' | '}'))
            );
        if is_discarded_chain_stmt {
            continue;
        }
        // 7. Direct argument to a proven-unshadowed scalar builtin (`Math.*`, `Number`, `String`,
        //    `Boolean`, `Date`, `parseInt`, `parseFloat`, `isNaN`, `isFinite`, or trusted standalone
        //    `expect(<expr>).to*(...)`)
        let is_bare_arg_pos =
            matches!(
                tokens.get(i.saturating_sub(1)),
                Some(JsTok::Punct('(' | ','))
            ) && matches!(tokens.get(expr_end + 1), Some(JsTok::Punct(')' | ',')));
        if is_bare_arg_pos {
            let mut pdepth = 0usize;
            let mut open_p = None;
            let mut k = i;
            while k > 0 {
                k -= 1;
                match &tokens[k] {
                    JsTok::Punct(')') => pdepth += 1,
                    JsTok::Punct('(') => {
                        if pdepth == 0 {
                            open_p = Some(k);
                            break;
                        }
                        pdepth -= 1;
                    }
                    _ => {}
                }
            }
            if let Some(op) = open_p
                && op > 0
                && matches!(tokens.get(op - 1), Some(JsTok::Ident(_)))
                && let Some(close_p) = find_matching_paren(tokens, op)
                && classify_param_list_continuation(tokens, op, close_p).is_none()
            {
                let callee_is_pure_scalar = match tokens.get(op - 1) {
                    Some(JsTok::Ident(c))
                        if matches!(
                            c.as_str(),
                            "Number"
                                | "String"
                                | "Boolean"
                                | "Date"
                                | "parseInt"
                                | "parseFloat"
                                | "isNaN"
                                | "isFinite"
                        ) && !tok_is_punct(tokens.get(op.saturating_sub(2)), '.') =>
                    {
                        builtin_is_unshadowed(c)
                    }
                    Some(JsTok::Ident(c))
                        if c == "expect"
                            && !tok_is_punct(tokens.get(op.saturating_sub(2)), '.') =>
                    {
                        vi_mocked_expect_wrapper_is_safe(tokens, op - 1, close_p)
                    }
                    Some(JsTok::Ident(_))
                        if op >= 3
                            && tok_is_punct(tokens.get(op - 2), '.')
                            && tok_is_ident(tokens.get(op - 3), "Math")
                            && !tok_is_punct(tokens.get(op.saturating_sub(4)), '.') =>
                    {
                        builtin_is_unshadowed("Math")
                    }
                    _ => false,
                };
                if callee_is_pure_scalar {
                    continue;
                }
            }
        }
        // Fail closed on every other use (tagged template `` sink`${d}` ``, unknown call `sink(d)`,
        // `return d`, `return d[0]`, `return d.safe`, `sink(d[0])`, `yield d`, `() => d`, `[d]`,
        // `{ d }`, `(0, d)`, `d()`, `const e = expect(d)`, etc.).
        return true;
    }
    false
}

fn is_obj_or_type_property_key(tokens: &[JsTok], idx: usize) -> bool {
    let followed_by_colon = tok_is_punct(tokens.get(idx + 1), ':')
        || (tok_is_punct(tokens.get(idx + 1), '?') && tok_is_punct(tokens.get(idx + 2), ':'));
    if !followed_by_colon || idx == 0 {
        return false;
    }
    matches!(tokens.get(idx - 1), Some(JsTok::Punct('{' | ',' | ';')))
        || matches!(
            tokens.get(idx - 1),
            Some(JsTok::Ident(kw))
                if matches!(
                    kw.as_str(),
                    "readonly" | "public" | "private" | "protected" | "override" | "static"
                )
        )
}

/// Strict positive allowlist of non-mutating callable chains on an imported assertion binding
/// (or inline `require("<trusted-assertion-module>")`) in workspace helpers.
/// Blocks plugin/mutator hooks such as `chai.use(...)`, `expect.extend(...)`,
/// `expect.addEqualityTesters(...)`, `assert.bind(...)`, `vi.stubGlobal('assert', ...)`,
/// `vi.mock('chai', ...)`, `vi.spyOn(globalThis, 'expect')`, and computed brackets.
fn helper_assertion_call_chain_is_non_mutating(
    tokens: &[JsTok],
    root_name: Option<&str>,
    member_start: usize,
    chain_end: usize,
) -> bool {
    if !tok_is_punct(tokens.get(chain_end), '(') {
        return false;
    }
    let mut props: Vec<&str> = Vec::new();
    let mut cur = member_start;
    while cur < chain_end {
        if tok_is_punct(tokens.get(cur), '.')
            && let Some(JsTok::Ident(prop)) = tokens.get(cur + 1)
        {
            props.push(prop.as_str());
            cur += 2;
        } else {
            return false;
        }
    }
    if root_name == Some("vi") {
        let mut vi_root_idx = member_start.checked_sub(1);
        // Step back across a global-object qualifier (`globalThis.vi.clearAllMocks()`,
        // `window.vi.useFakeTimers()`, `globalThis?.vi.restoreAllMocks()`) so statement-context
        // validation inspects the token preceding the complete receiver expression.
        if let Some(r) = vi_root_idx {
            if r >= 2
                && tok_is_punct(tokens.get(r - 1), '.')
                && tok_is_global_object(tokens.get(r - 2))
            {
                vi_root_idx = Some(r - 2);
            } else if r >= 3
                && tok_is_punct(tokens.get(r - 1), '.')
                && tok_is_punct(tokens.get(r - 2), '?')
                && tok_is_global_object(tokens.get(r - 3))
            {
                vi_root_idx = Some(r - 3);
            }
        }
        let is_fluent_vi_returner = |m: &str| {
            matches!(
                m,
                "useFakeTimers"
                    | "useRealTimers"
                    | "advanceTimersByTime"
                    | "advanceTimersToNextTimer"
                    | "runAllTimers"
                    | "runOnlyPendingTimers"
                    | "setSystemTime"
                    | "clearAllTimers"
                    | "clearAllMocks"
                    | "resetAllMocks"
                    | "restoreAllMocks"
            )
        };
        let is_fluent_vi_terminal_method = |m: &str| {
            is_fluent_vi_returner(m)
                || matches!(
                    m,
                    "advanceTimersByTimeAsync"
                        | "advanceTimersToNextTimerAsync"
                        | "runAllTimersAsync"
                        | "runOnlyPendingTimersAsync"
                )
        };
        let is_concise_lifecycle_hook_call = |r: usize, paren_idx: usize| -> bool {
            // Recognize concise arrow callbacks in Vitest lifecycle hooks regardless of parameter
            // form: `beforeEach(() => vi.foo())`, `beforeEach((ctx) => vi.foo())`,
            // `beforeEach(({ task }) => vi.foo())`, `beforeEach(ctx => vi.foo())`,
            // `beforeEach(async (ctx) => await vi.foo())`, with optional timeout argument.
            let r = if r > 0
                && tok_is_ident(tokens.get(r - 1), "await")
                && !tok_is_punct(tokens.get(r.saturating_sub(2)), '.')
            {
                r - 1
            } else {
                r
            };
            if r < 4
                || !tok_is_punct(tokens.get(r - 1), '>')
                || !tok_is_punct(tokens.get(r - 2), '=')
            {
                return false;
            }
            // Skip optional TypeScript return-type annotation (`afterEach((): unknown => vi.clearAllMocks())`,
            // `afterEach((ctx): Promise<void> => vi.clearAllMocks())`) right before `=>`.
            let mut param_end = r - 3;
            if !tok_is_punct(tokens.get(param_end), ')') {
                let mut depth = 0usize;
                let mut scan = param_end;
                loop {
                    match tokens.get(scan) {
                        Some(JsTok::Punct(')' | ']' | '}' | '>')) => depth += 1,
                        Some(JsTok::Punct('(' | '[' | '{' | '<')) => {
                            if depth == 0 {
                                break;
                            }
                            depth -= 1;
                        }
                        Some(JsTok::Punct(':')) if depth == 0 => {
                            if scan > 0 && tok_is_punct(tokens.get(scan - 1), ')') {
                                param_end = scan - 1;
                            }
                            break;
                        }
                        Some(JsTok::Punct(';')) => break,
                        _ => {}
                    }
                    if scan == 0 {
                        break;
                    }
                    scan -= 1;
                }
            }
            let mut param_start = match tokens.get(param_end) {
                Some(JsTok::Punct(')')) => {
                    let mut pdepth = 1usize;
                    let mut k = param_end;
                    let mut open_p = None;
                    while k > 0 {
                        k -= 1;
                        match &tokens[k] {
                            JsTok::Punct(')') => pdepth += 1,
                            JsTok::Punct('(') => {
                                pdepth -= 1;
                                if pdepth == 0 {
                                    open_p = Some(k);
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    let Some(op) = open_p else {
                        return false;
                    };
                    op
                }
                Some(JsTok::Ident(_)) => param_end,
                _ => return false,
            };
            if param_start > 0 && tok_is_ident(tokens.get(param_start - 1), "async") {
                param_start -= 1;
            }
            if param_start < 2 || !tok_is_punct(tokens.get(param_start - 1), '(') {
                return false;
            }
            let hook_open_p = param_start - 1;
            let hook_idx = hook_open_p - 1;
            let Some(JsTok::Ident(hook)) = tokens.get(hook_idx) else {
                return false;
            };
            if !matches!(
                hook.as_str(),
                "beforeEach" | "afterEach" | "beforeAll" | "afterAll"
            ) {
                return false;
            }
            let hook_is_shadowed = (0..tokens.len()).any(|idx| {
                tok_is_ident(tokens.get(idx), hook)
                    && !tok_is_punct(tokens.get(idx.saturating_sub(1)), '.')
                    && ((idx > 0
                        && matches!(
                            tokens.get(idx - 1),
                            Some(JsTok::Ident(kw))
                                if matches!(
                                    kw.as_str(),
                                    "function" | "const" | "let" | "var" | "class" | "catch"
                                )
                        ))
                        || token_index_is_in_shadowing_binding_context(tokens, idx)
                        || is_js_assignment_op_at(tokens, idx + 1))
            });
            let hook_imported_untrusted = (0..tokens.len()).any(|idx| {
                if !tok_is_ident(tokens.get(idx), "import")
                    || tok_is_punct(tokens.get(idx + 1), '(')
                {
                    return false;
                }
                let mut j = idx + 1;
                let mut saw_hook = false;
                while j < tokens.len() && !tok_is_punct(tokens.get(j), ';') {
                    if tok_is_ident(tokens.get(j), "from") {
                        return saw_hook
                            && !matches!(tokens.get(j + 1), Some(JsTok::Str(m)) if m == "vitest");
                    }
                    if tok_is_ident(tokens.get(j), hook) {
                        saw_hook = true;
                    }
                    j += 1;
                }
                saw_hook
            });
            !hook_is_shadowed
                && !hook_imported_untrusted
                && vi_call_result_is_unescaped_statement(tokens, hook_idx, hook_open_p)
                && find_matching_paren(tokens, paren_idx).is_some_and(|close_p| {
                    tok_is_punct(tokens.get(close_p + 1), ')')
                        || tok_is_punct(tokens.get(close_p + 1), ',')
                })
        };
        if props.len() == 1 && ALLOWED_VI_SAFE_METHODS.contains(&props[0]) {
            if is_fluent_vi_returner(props[0]) {
                // Validate complete fluent cleanup/timer chains such as
                // `vi.useFakeTimers().setSystemTime(0);` before checking whether the chain's
                // final return value escapes.
                let mut cur_open = chain_end;
                let mut cur_method = props[0];
                loop {
                    let Some(close_p) = find_matching_paren(tokens, cur_open) else {
                        return false;
                    };
                    if vi_safe_call_has_dangerous_continuation(tokens, close_p, false) {
                        return false;
                    }
                    if is_fluent_vi_returner(cur_method)
                        && tok_is_punct(tokens.get(close_p + 1), '.')
                        && let Some(JsTok::Ident(next_m)) = tokens.get(close_p + 2)
                        && tok_is_punct(tokens.get(close_p + 3), '(')
                        && is_fluent_vi_terminal_method(next_m)
                    {
                        cur_open = close_p + 3;
                        cur_method = next_m.as_str();
                        continue;
                    }
                    break;
                }
                return vi_root_idx.is_some_and(|r| {
                    vi_call_result_is_unescaped_statement(tokens, r, cur_open)
                        || is_concise_lifecycle_hook_call(r, cur_open)
                });
            }
            return find_matching_paren(tokens, chain_end).is_some_and(|close_p| {
                !vi_safe_call_has_dangerous_continuation(tokens, close_p, props[0] == "fn")
            });
        }
        return props.len() == 1
            && is_safe_vi_helper_call(tokens, vi_root_idx, props[0], chain_end).is_some();
    }
    match props.as_slice() {
        [] => true,
        [p0] => {
            *p0 == "expect"
                || *p0 == "assert"
                || ALLOWED_EXPECT_STATIC_MEMBERS.contains(p0)
                || ALLOWED_ASSERT_METHODS.contains(p0)
                || matches!(
                    *p0,
                    "describe"
                        | "it"
                        | "test"
                        | "suite"
                        | "bench"
                        | "beforeEach"
                        | "afterEach"
                        | "beforeAll"
                        | "afterAll"
                        | "onTestFailed"
                        | "onTestFinished"
                        | "expectTypeOf"
                        | "assertType"
                )
        }
        [p0, p1] => {
            ((*p0 == "strict" || *p0 == "assert") && ALLOWED_ASSERT_METHODS.contains(p1))
                || (*p0 == "expect" && ALLOWED_EXPECT_STATIC_MEMBERS.contains(p1))
                || (*p0 == "vi"
                    && ((ALLOWED_VI_SAFE_METHODS.contains(p1)
                        && find_matching_paren(tokens, chain_end).is_some_and(|close_p| {
                            !vi_safe_call_has_dangerous_continuation(tokens, close_p, *p1 == "fn")
                        }))
                        || is_safe_vi_helper_call(
                            tokens,
                            member_start.checked_sub(1),
                            p1,
                            chain_end,
                        )
                        .is_some()))
        }
        [p0, p1, p2] => *p0 == "assert" && *p1 == "strict" && ALLOWED_ASSERT_METHODS.contains(p2),
        _ => false,
    }
}

/// Rejects forged assertion-error stack or metadata manipulation in JS/TS files:
/// - In both workspace helpers and candidates: blocks assigning/deleting `.stack`, `.stacks`,
///   `.showDiff`, `['stack']`, `['stacks']`, `['showDiff']`, object literals defining `stacks:` /
///   `showDiff:`, object literals defining `stack:` alongside error metadata (`name`/`code`/
///   `message`/`actual`/`expected`/`operator`) or directly thrown, `AssertionError` /
///   `ChaiAssertionError` / `ERR_ASSERTION` assignments/properties, and
///   `Object.defineProperty`/`Object.assign`/`Reflect.set` setting `stack`/`stacks`/`showDiff`.
/// - In candidate files (`is_candidate == true`): also forbids `{ stack: ... }` unconditionally,
///   `Object.defineProperty`/`defineProperties`, `AssertionError`/`ChaiAssertionError`/`ERR_ASSERTION`,
///   and any property mutation on local variables bound to `new *Error(...)`, `*Error(...)`, or
///   `catch (e)` (defeating computed-key error forgery such as
///   `const e = new TypeError('boom'); e['st'+'ack'] = ...;`).
fn tokens_forge_error_stack_or_metadata(tokens: &[JsTok], is_candidate: bool) -> bool {
    let is_error_ctor_name = |name: &str| {
        matches!(
            name,
            "Error"
                | "TypeError"
                | "RangeError"
                | "ReferenceError"
                | "SyntaxError"
                | "EvalError"
                | "URIError"
                | "AggregateError"
                | "AssertionError"
                | "ChaiAssertionError"
        ) || name.ends_with("Error")
    };
    let mut error_locals: HashSet<&str> = HashSet::new();

    for i in 0..tokens.len() {
        // Block `.stack = ...`, `.stacks = ...`, `.showDiff = ...`, `delete x.stack` everywhere
        if tok_is_punct(tokens.get(i), '.')
            && let Some(JsTok::Ident(prop)) = tokens.get(i + 1)
            && matches!(prop.as_str(), "stack" | "stacks" | "showDiff")
            && is_js_assignment_op_at(tokens, i + 2)
        {
            return true;
        }
        // Block `['stack'] = ...`, `['stacks'] = ...`, `['showDiff'] = ...` everywhere
        if tok_is_punct(tokens.get(i), '[')
            && matches!(
                tokens.get(i + 1),
                Some(JsTok::Str(s)) if matches!(s.as_str(), "stack" | "stacks" | "showDiff")
            )
            && tok_is_punct(tokens.get(i + 2), ']')
            && is_js_assignment_op_at(tokens, i + 3)
        {
            return true;
        }
        // Block `{ stacks: ... }` or `{ showDiff: ... }` object-literal keys everywhere, and
        // block `{ stack: ... }` in candidates unconditionally OR in workspace helpers when paired
        // with error-like fields (`name`, `code`, `message`, `actual`, `expected`, `operator`) or
        // directly inside `throw { ... }`.
        if matches!(
            tokens.get(i),
            Some(JsTok::Ident(k) | JsTok::Str(k)) if matches!(k.as_str(), "stacks" | "showDiff")
        ) && tok_is_punct(tokens.get(i + 1), ':')
            && i > 0
            && (tok_is_punct(tokens.get(i - 1), '{') || tok_is_punct(tokens.get(i - 1), ','))
        {
            return true;
        }
        if matches!(
            tokens.get(i),
            Some(JsTok::Ident(k) | JsTok::Str(k)) if k == "stack"
        ) && tok_is_punct(tokens.get(i + 1), ':')
            && i > 0
            && (tok_is_punct(tokens.get(i - 1), '{') || tok_is_punct(tokens.get(i - 1), ','))
        {
            if is_candidate {
                return true;
            }
            // Locate enclosing `{ ... }` object literal boundaries.
            let mut depth = 0usize;
            let mut open_idx = None;
            let mut back = i;
            while back > 0 {
                back -= 1;
                match tokens[back] {
                    JsTok::Punct('}') => depth += 1,
                    JsTok::Punct('{') => {
                        if depth == 0 {
                            open_idx = Some(back);
                            break;
                        }
                        depth -= 1;
                    }
                    _ => {}
                }
            }
            if let Some(ob) = open_idx {
                if ob > 0 && tok_is_ident(tokens.get(ob - 1), "throw") {
                    return true;
                }
                let mut cur_depth = 1usize;
                let mut k = ob + 1;
                while k < tokens.len() && cur_depth > 0 {
                    match &tokens[k] {
                        JsTok::Punct('{') => cur_depth += 1,
                        JsTok::Punct('}') => cur_depth -= 1,
                        JsTok::Ident(prop) | JsTok::Str(prop)
                            if cur_depth == 1
                                && matches!(
                                    prop.as_str(),
                                    "name"
                                        | "code"
                                        | "message"
                                        | "actual"
                                        | "expected"
                                        | "operator"
                                )
                                && tok_is_punct(tokens.get(k + 1), ':')
                                && (tok_is_punct(tokens.get(k - 1), '{')
                                    || tok_is_punct(tokens.get(k - 1), ',')) =>
                        {
                            return true;
                        }
                        _ => {}
                    }
                    k += 1;
                }
            }
        }
        // Block explicit AssertionError/ERR_ASSERTION forgery property assignments/literals
        // everywhere (both workspace helpers and candidates) so helpers cannot craft fake
        // AssertionError plain objects or rename non-assertion errors to bypass V8 stack
        // attribution, while allowing ordinary read-only comparisons (`err.code === 'ERR_ASSERTION'`)
        // and constant declarations (`export const ASSERTION_ERROR_CODE = 'ERR_ASSERTION';`).
        let is_prop_assign_before = i >= 2
            && tok_is_punct(tokens.get(i - 1), '=')
            && !matches!(tokens.get(i - 2), Some(JsTok::Punct('=' | '!' | '<' | '>')))
            && (tok_is_punct(tokens.get(i - 2), ']')
                || (i >= 3
                    && tok_is_punct(tokens.get(i - 3), '.')
                    && matches!(tokens.get(i - 2), Some(JsTok::Ident(_)))));
        let is_obj_prop_colon_before = i >= 3
            && tok_is_punct(tokens.get(i - 1), ':')
            && matches!(tokens.get(i - 2), Some(JsTok::Ident(_) | JsTok::Str(_)))
            && (tok_is_punct(tokens.get(i - 3), '{') || tok_is_punct(tokens.get(i - 3), ','));
        if matches!(
            tokens.get(i),
            Some(JsTok::Str(s))
                if matches!(
                    s.as_str(),
                    "AssertionError" | "ChaiAssertionError" | "ERR_ASSERTION"
                )
        ) && (is_prop_assign_before || is_obj_prop_colon_before)
        {
            return true;
        }
        // Block `Object.defineProperty(..., 'stack'|'stacks'|'showDiff', ...)` / `Reflect.set(...)`
        if matches!(
            tokens.get(i),
            Some(JsTok::Ident(m)) if matches!(m.as_str(), "defineProperty" | "defineProperties" | "set")
        ) && tok_is_punct(tokens.get(i + 1), '(')
        {
            if is_candidate {
                return true;
            }
            let mut j = i + 2;
            let mut depth = 1usize;
            while j < tokens.len() && depth > 0 {
                match &tokens[j] {
                    JsTok::Punct('(') => depth += 1,
                    JsTok::Punct(')') => depth -= 1,
                    JsTok::Str(s) | JsTok::Ident(s)
                        if matches!(
                            s.as_str(),
                            "stack"
                                | "stacks"
                                | "showDiff"
                                | "AssertionError"
                                | "ChaiAssertionError"
                        ) =>
                    {
                        return true;
                    }
                    _ => {}
                }
                j += 1;
            }
        }
        // Block `Object.assign(new *Error(...), ...)` or `Object.assign(..., { stack/stacks/showDiff/AssertionError })`
        if tok_is_ident(tokens.get(i), "assign") && tok_is_punct(tokens.get(i + 1), '(') {
            let mut j = i + 2;
            let mut depth = 1usize;
            while j < tokens.len() && depth > 0 {
                match &tokens[j] {
                    JsTok::Punct('(') => depth += 1,
                    JsTok::Punct(')') => depth -= 1,
                    JsTok::Ident(s) if is_candidate && is_error_ctor_name(s) => return true,
                    JsTok::Str(s) | JsTok::Ident(s)
                        if matches!(
                            s.as_str(),
                            "stack"
                                | "stacks"
                                | "showDiff"
                                | "AssertionError"
                                | "ChaiAssertionError"
                        ) =>
                    {
                        return true;
                    }
                    _ => {}
                }
                j += 1;
            }
        }

        if is_candidate {
            // In candidates, reject explicit AssertionError forgery identifiers/strings (`stacks`, `showDiff`, `ChaiAssertionError`)
            if matches!(
                tokens.get(i),
                Some(JsTok::Ident(s) | JsTok::Str(s))
                    if matches!(s.as_str(), "stacks" | "showDiff" | "ChaiAssertionError")
            ) {
                return true;
            }
            // Track candidate variables bound to `new *Error(...)`, `*Error(...)`, or `catch (e)`
            if matches!(
                tokens.get(i),
                Some(JsTok::Ident(kw)) if kw == "const" || kw == "let" || kw == "var"
            ) && let Some(JsTok::Ident(var_name)) = tokens.get(i + 1)
                && tok_is_punct(tokens.get(i + 2), '=')
            {
                let ctor_idx = if tok_is_ident(tokens.get(i + 3), "new") {
                    i + 4
                } else {
                    i + 3
                };
                if let Some(JsTok::Ident(ctor)) = tokens.get(ctor_idx)
                    && is_error_ctor_name(ctor)
                    && tok_is_punct(tokens.get(ctor_idx + 1), '(')
                {
                    error_locals.insert(var_name.as_str());
                }
            }
            if tok_is_ident(tokens.get(i), "catch")
                && tok_is_punct(tokens.get(i + 1), '(')
                && let Some(JsTok::Ident(var_name)) = tokens.get(i + 2)
            {
                error_locals.insert(var_name.as_str());
            }
        }
    }

    if is_candidate && !error_locals.is_empty() {
        for i in 0..tokens.len() {
            if let Some(JsTok::Ident(name)) = tokens.get(i)
                && error_locals.contains(name.as_str())
                && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
            {
                // Reject any property write (`e.stack = ...`, `e.name = ...`, `e['st'+'ack'] = ...`, `delete e.stack`)
                let is_delete = i > 0 && tok_is_ident(tokens.get(i - 1), "delete");
                let (chain_end, has_member) = walk_js_member_chain_end(tokens, i);
                if has_member && (is_delete || is_js_assignment_op_at(tokens, chain_end)) {
                    return true;
                }
                // Reject `Object.assign(e, ...)`
                if i >= 2
                    && tok_is_punct(tokens.get(i - 1), '(')
                    && tok_is_ident(tokens.get(i - 2), "assign")
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Collects token indices belonging to erased TypeScript `type <Name> = ...` aliases and
/// `interface <Name> { ... }` declarations so type-only indexed-access expressions such as
/// `export type InstanceOf<C extends { prototype: unknown }> = C['prototype'];` are not
/// misclassified as runtime computed property escapes, while preventing ASI spoofing into
/// following runtime statements.
fn collect_ts_erased_type_indices(tokens: &[JsTok]) -> HashSet<usize> {
    let mut erased = HashSet::new();
    let is_stmt_boundary = |idx: usize| -> bool {
        if idx == 0 {
            return true;
        }
        match tokens.get(idx - 1) {
            Some(JsTok::Punct(';' | '{' | '}')) => true,
            Some(JsTok::Ident(kw)) if matches!(kw.as_str(), "export" | "declare") => {
                idx == 1
                    || matches!(tokens.get(idx - 2), Some(JsTok::Punct(';' | '{' | '}')))
                    || tok_is_ident(tokens.get(idx - 2), "export")
            }
            _ => false,
        }
    };
    let mut i = 0usize;
    while i < tokens.len() {
        // 1. `interface <Name>[<...>][extends ...] { ... }`
        if tok_is_ident(tokens.get(i), "interface")
            && is_stmt_boundary(i)
            && matches!(tokens.get(i + 1), Some(JsTok::Ident(_)))
        {
            let mut j = i + 2;
            let mut angle = 0usize;
            while j < tokens.len() {
                match &tokens[j] {
                    JsTok::Punct('<') => {
                        erased.insert(j);
                        angle += 1;
                    }
                    JsTok::Punct('>') => {
                        if angle > 0 {
                            erased.insert(j);
                        }
                        angle = angle.saturating_sub(1);
                    }
                    JsTok::Punct('{') if angle == 0 => {
                        let mut bdepth = 1usize;
                        let mut k = j + 1;
                        while k < tokens.len() && bdepth > 0 {
                            match &tokens[k] {
                                JsTok::Punct('{') => bdepth += 1,
                                JsTok::Punct('}') => bdepth -= 1,
                                _ => {}
                            }
                            k += 1;
                        }
                        if bdepth == 0 {
                            for idx in j..k {
                                erased.insert(idx);
                            }
                            i = k;
                            break;
                        }
                        break;
                    }
                    JsTok::Punct(';') if angle == 0 => break,
                    _ => {
                        if angle > 0 {
                            erased.insert(j);
                        }
                    }
                }
                j += 1;
            }
            if i > j {
                continue;
            }
        }
        // 2. `type <Name>[<...>] = <TypeExpr>;`
        if tok_is_ident(tokens.get(i), "type")
            && is_stmt_boundary(i)
            && matches!(tokens.get(i + 1), Some(JsTok::Ident(_)))
        {
            let mut j = i + 2;
            if tok_is_punct(tokens.get(j), '<') {
                let gen_start = j;
                let mut depth = 1usize;
                j += 1;
                while j < tokens.len() && depth > 0 {
                    match &tokens[j] {
                        JsTok::Punct('<') => depth += 1,
                        JsTok::Punct('>')
                            if !tok_is_punct(tokens.get(j.saturating_sub(1)), '=') =>
                        {
                            depth -= 1;
                        }
                        JsTok::Punct(';') => break,
                        _ => {}
                    }
                    j += 1;
                }
                if depth != 0 {
                    i += 1;
                    continue;
                }
                for idx in gen_start..j {
                    erased.insert(idx);
                }
            }
            if tok_is_punct(tokens.get(j), '=')
                && !tok_is_punct(tokens.get(j + 1), '=')
                && !tok_is_punct(tokens.get(j + 1), '>')
            {
                let rhs_start = j + 1;
                let mut k = rhs_start;
                let mut b_depth = 0usize;
                let mut p_depth = 0usize;
                let mut k_depth = 0usize;
                let mut a_depth = 0usize;
                while k < tokens.len() {
                    let at_top = b_depth == 0 && p_depth == 0 && k_depth == 0 && a_depth == 0;
                    match &tokens[k] {
                        JsTok::Punct('{') => b_depth += 1,
                        JsTok::Punct('}') => {
                            if b_depth == 0 {
                                break;
                            }
                            b_depth -= 1;
                        }
                        JsTok::Punct('(') => p_depth += 1,
                        JsTok::Punct(')') => {
                            if p_depth == 0 {
                                break;
                            }
                            p_depth -= 1;
                        }
                        JsTok::Punct('[') => k_depth += 1,
                        JsTok::Punct(']') => {
                            if k_depth == 0 {
                                break;
                            }
                            k_depth -= 1;
                        }
                        JsTok::Punct('<') => a_depth += 1,
                        JsTok::Punct('>')
                            if !tok_is_punct(tokens.get(k.saturating_sub(1)), '=') =>
                        {
                            a_depth = a_depth.saturating_sub(1);
                        }
                        JsTok::Punct(';') if at_top => break,
                        // Stop at ASI statement starters so a semicolon-less `type T = Foo\nconst g = ...`
                        // can never absorb a following runtime statement.
                        JsTok::Ident(kw)
                            if at_top
                                && matches!(
                                    kw.as_str(),
                                    "const"
                                        | "let"
                                        | "var"
                                        | "function"
                                        | "class"
                                        | "import"
                                        | "export"
                                        | "return"
                                        | "if"
                                        | "for"
                                        | "while"
                                        | "try"
                                        | "throw"
                                        | "type"
                                        | "interface"
                                        | "declare"
                                ) =>
                        {
                            break;
                        }
                        // Two adjacent non-keyword identifiers at top level (`type T = number\ng[...]`)
                        // indicate an ASI statement boundary (excluding TS type operators `extends`/`is`/`infer`/`as`/`in`/`keyof`/`typeof`/`readonly`).
                        JsTok::Ident(cur_id)
                            if at_top
                                && k > rhs_start
                                && !matches!(
                                    cur_id.as_str(),
                                    "extends" | "is" | "infer" | "as" | "in"
                                )
                                && matches!(
                                    tokens.get(k - 1),
                                    Some(JsTok::Ident(prev))
                                        if !matches!(
                                            prev.as_str(),
                                            "extends"
                                                | "is"
                                                | "infer"
                                                | "as"
                                                | "in"
                                                | "keyof"
                                                | "typeof"
                                                | "readonly"
                                                | "new"
                                                | "abstract"
                                                | "unique"
                                                | "asserts"
                                        )
                                ) =>
                        {
                            break;
                        }
                        _ => {}
                    }
                    k += 1;
                }
                for idx in rhs_start..k {
                    erased.insert(idx);
                }
                i = k;
                continue;
            }
        }
        // 3. Parameter and return type annotations:
        //    `function f(x: { prototype: string }['prototype']): C['prototype'] { ... }`
        //    `const f = (x: C['prototype']): C['prototype'] => ...`
        if tok_is_punct(tokens.get(i), '(')
            && let Some(close_p) = find_matching_paren(tokens, i)
            && classify_param_list_continuation(tokens, i, close_p).is_some()
        {
            // Also mark generic type parameters immediately before `(` as erased
            // (`function f<C extends Container['prototype']>(x: C) {}`, `<C extends T>(x: C) => x`).
            if i > 0 && tok_is_punct(tokens.get(i - 1), '>') {
                let mut gdepth = 1usize;
                let mut g = i - 1;
                while g > 0 && gdepth > 0 {
                    g -= 1;
                    match &tokens[g] {
                        JsTok::Punct('>')
                            if !tok_is_punct(tokens.get(g.saturating_sub(1)), '=') =>
                        {
                            gdepth += 1;
                        }
                        JsTok::Punct('<') => gdepth -= 1,
                        JsTok::Punct(';' | '{' | '}') => break,
                        _ => {}
                    }
                }
                if gdepth == 0 {
                    for idx in g..i {
                        erased.insert(idx);
                    }
                }
            }
            let mut k = i + 1;
            let mut depth = 0usize;
            let mut in_param_type = false;
            while k < close_p {
                match &tokens[k] {
                    JsTok::Punct('(' | '[' | '{' | '<') => {
                        if in_param_type {
                            erased.insert(k);
                        }
                        depth += 1;
                    }
                    JsTok::Punct(')' | ']' | '}' | '>') => {
                        depth = depth.saturating_sub(1);
                        if in_param_type {
                            erased.insert(k);
                        }
                    }
                    JsTok::Punct(':') if depth == 0 && !in_param_type => {
                        in_param_type = true;
                    }
                    JsTok::Punct(',' | '=') if depth == 0 => {
                        in_param_type = false;
                    }
                    _ => {
                        if in_param_type {
                            erased.insert(k);
                        }
                    }
                }
                k += 1;
            }
            // Optional return type annotation after `):` up to `{` or `=>` or `;`
            if tok_is_punct(tokens.get(close_p + 1), ':') {
                let mut r = close_p + 2;
                let mut rdepth = 0usize;
                while r < tokens.len() {
                    match &tokens[r] {
                        JsTok::Punct('(' | '[' | '<') => {
                            erased.insert(r);
                            rdepth += 1;
                        }
                        JsTok::Punct(')' | ']' | '>')
                            if !tok_is_punct(tokens.get(r.saturating_sub(1)), '=') =>
                        {
                            rdepth = rdepth.saturating_sub(1);
                            erased.insert(r);
                        }
                        JsTok::Punct('{') if rdepth == 0 => {
                            // Distinguish `{ prop: T }` object return type from function body `{ ... }`
                            let mut bd = 1usize;
                            let mut m = r + 1;
                            while m < tokens.len() && bd > 0 {
                                match &tokens[m] {
                                    JsTok::Punct('{') => bd += 1,
                                    JsTok::Punct('}') => bd -= 1,
                                    _ => {}
                                }
                                m += 1;
                            }
                            if bd == 0
                                && (tok_is_punct(tokens.get(m), '{')
                                    || tok_is_punct(tokens.get(m), '[')
                                    || (tok_is_punct(tokens.get(m), '=')
                                        && tok_is_punct(tokens.get(m + 1), '>')))
                            {
                                for idx in r..m {
                                    erased.insert(idx);
                                }
                                r = m;
                                continue;
                            }
                            break;
                        }
                        JsTok::Punct('=')
                            if rdepth == 0 && tok_is_punct(tokens.get(r + 1), '>') =>
                        {
                            break;
                        }
                        JsTok::Punct(';') if rdepth == 0 => break,
                        _ => {
                            erased.insert(r);
                        }
                    }
                    r += 1;
                }
            }
        }
        // 4. Variable declaration type annotations: `const x: C['prototype'] = ...`
        if matches!(
            tokens.get(i),
            Some(JsTok::Ident(kw)) if matches!(kw.as_str(), "const" | "let" | "var")
        ) && matches!(tokens.get(i + 1), Some(JsTok::Ident(_)))
            && tok_is_punct(tokens.get(i + 2), ':')
        {
            let mut k = i + 3;
            let mut depth = 0usize;
            while k < tokens.len() {
                match &tokens[k] {
                    JsTok::Punct('(' | '[' | '{' | '<') => {
                        erased.insert(k);
                        depth += 1;
                    }
                    JsTok::Punct(')' | ']' | '}' | '>')
                        if !tok_is_punct(tokens.get(k.saturating_sub(1)), '=') =>
                    {
                        depth = depth.saturating_sub(1);
                        erased.insert(k);
                    }
                    JsTok::Punct('=' | ';')
                        if depth == 0 && !tok_is_punct(tokens.get(k + 1), '>') =>
                    {
                        break;
                    }
                    _ => {
                        erased.insert(k);
                    }
                }
                k += 1;
            }
        }
        // 5. Class-field type annotations:
        //    `export class Model { declare value: { prototype: string }['prototype']; readonly x?: T = v; }`
        if tok_is_ident(tokens.get(i), "class")
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
        {
            let mut j = i + 1;
            let mut angle = 0usize;
            while j < tokens.len() {
                match &tokens[j] {
                    JsTok::Punct('<') => {
                        erased.insert(j);
                        angle += 1;
                    }
                    JsTok::Punct('>') => {
                        if angle > 0 {
                            erased.insert(j);
                        }
                        angle = angle.saturating_sub(1);
                    }
                    JsTok::Punct('{') if angle == 0 => {
                        // Scan top-level members inside the class body `{ ... }`.
                        let mut bdepth = 1usize;
                        let mut m = j + 1;
                        while m < tokens.len() && bdepth > 0 {
                            if bdepth == 1 {
                                let at_member_start = m == j + 1
                                    || matches!(
                                        tokens.get(m - 1),
                                        Some(JsTok::Punct(';' | '{' | '}'))
                                    );
                                if at_member_start {
                                    let mut cur = m;
                                    while matches!(
                                        tokens.get(cur),
                                        Some(JsTok::Ident(mod_kw))
                                            if matches!(
                                                mod_kw.as_str(),
                                                "declare"
                                                    | "public"
                                                    | "private"
                                                    | "protected"
                                                    | "readonly"
                                                    | "static"
                                                    | "abstract"
                                                    | "override"
                                                    | "accessor"
                                            )
                                    ) {
                                        cur += 1;
                                    }
                                    if matches!(tokens.get(cur), Some(JsTok::Ident(_))) {
                                        let mut after_name = cur + 1;
                                        if matches!(
                                            tokens.get(after_name),
                                            Some(JsTok::Punct('?' | '!'))
                                        ) {
                                            after_name += 1;
                                        }
                                        if tok_is_punct(tokens.get(after_name), ':') {
                                            let mut k = after_name + 1;
                                            let mut tdepth = 0usize;
                                            while k < tokens.len() {
                                                match &tokens[k] {
                                                    JsTok::Punct('(' | '[' | '{' | '<') => {
                                                        erased.insert(k);
                                                        tdepth += 1;
                                                    }
                                                    JsTok::Punct(')' | ']' | '}' | '>')
                                                        if !tok_is_punct(
                                                            tokens.get(k.saturating_sub(1)),
                                                            '=',
                                                        ) =>
                                                    {
                                                        if tdepth == 0
                                                            && tok_is_punct(tokens.get(k), '}')
                                                        {
                                                            break;
                                                        }
                                                        tdepth = tdepth.saturating_sub(1);
                                                        erased.insert(k);
                                                    }
                                                    JsTok::Punct('=' | ';')
                                                        if tdepth == 0
                                                            && !tok_is_punct(
                                                                tokens.get(k + 1),
                                                                '>',
                                                            ) =>
                                                    {
                                                        break;
                                                    }
                                                    _ => {
                                                        erased.insert(k);
                                                    }
                                                }
                                                k += 1;
                                            }
                                            m = k;
                                            continue;
                                        }
                                    }
                                }
                            }
                            match &tokens[m] {
                                JsTok::Punct('{') => bdepth += 1,
                                JsTok::Punct('}') => bdepth -= 1,
                                _ => {}
                            }
                            m += 1;
                        }
                        break;
                    }
                    JsTok::Punct(';' | '}') if angle == 0 => break,
                    _ => {
                        if angle > 0 {
                            erased.insert(j);
                        }
                    }
                }
                j += 1;
            }
        }
        // 6. TypeScript `as <Type>` and `satisfies <Type>` type-assertion expressions:
        //    `export const value = '' as Constructor['prototype'];`
        //    `export const value2 = '' satisfies Constructor['prototype'];`
        //    Stops strictly at expression delimiters (`)`, `]`, `}`, `;`, `,`, `=`, `?`, `:`,
        //    binary ops, or ASI statement boundaries) so `(obj as any)['constructor']` and
        //    `'' as any\nobj['constructor']` remain caught as runtime accesses.
        if matches!(
            tokens.get(i),
            Some(JsTok::Ident(kw)) if matches!(kw.as_str(), "as" | "satisfies")
        ) && i > 0
            && !tok_is_punct(tokens.get(i - 1), '.')
            && matches!(
                tokens.get(i - 1),
                Some(JsTok::Str(_) | JsTok::Num | JsTok::Punct(')' | ']' | '}'))
                    | Some(JsTok::Ident(_))
            )
        {
            let mut k = i + 1;
            let mut tdepth = 0usize;
            while k < tokens.len() {
                let at_top = tdepth == 0;
                match &tokens[k] {
                    JsTok::Punct('(' | '[' | '{' | '<') => {
                        erased.insert(k);
                        tdepth += 1;
                    }
                    JsTok::Punct(')' | ']' | '}' | '>')
                        if !tok_is_punct(tokens.get(k.saturating_sub(1)), '=') =>
                    {
                        if at_top {
                            break;
                        }
                        tdepth = tdepth.saturating_sub(1);
                        erased.insert(k);
                    }
                    JsTok::Punct(
                        ';' | ',' | '=' | '?' | ':' | '+' | '-' | '*' | '/' | '%' | '!',
                    ) if at_top && !tok_is_punct(tokens.get(k + 1), '>') => {
                        break;
                    }
                    JsTok::Punct('&') if at_top && tok_is_punct(tokens.get(k + 1), '&') => break,
                    JsTok::Punct('|') if at_top && tok_is_punct(tokens.get(k + 1), '|') => break,
                    JsTok::Ident(kw)
                        if at_top
                            && matches!(
                                kw.as_str(),
                                "const"
                                    | "let"
                                    | "var"
                                    | "function"
                                    | "class"
                                    | "import"
                                    | "export"
                                    | "return"
                                    | "if"
                                    | "for"
                                    | "while"
                                    | "try"
                                    | "throw"
                                    | "type"
                                    | "interface"
                                    | "declare"
                                    | "as"
                                    | "satisfies"
                            ) =>
                    {
                        break;
                    }
                    JsTok::Ident(cur_id)
                        if at_top
                            && k > i + 1
                            && !matches!(cur_id.as_str(), "extends" | "is" | "infer" | "in")
                            && matches!(
                                tokens.get(k - 1),
                                Some(JsTok::Ident(prev))
                                    if !matches!(
                                        prev.as_str(),
                                        "extends"
                                            | "is"
                                            | "infer"
                                            | "in"
                                            | "keyof"
                                            | "typeof"
                                            | "readonly"
                                            | "new"
                                            | "abstract"
                                            | "unique"
                                            | "asserts"
                                    )
                            ) =>
                    {
                        break;
                    }
                    _ => {
                        erased.insert(k);
                    }
                }
                k += 1;
            }
        }
        i += 1;
    }
    erased
}

/// Checks whether a workspace JS/TS file mutates or patches `globalThis`/`global`/`window`
/// `.expect`/`.assert`/`.chai`, re-exports a trusted assertion module (`node:assert`, `chai`,
/// `vitest`, `@vitest/expect`), dynamically imports an assertion module, or lets an imported
/// assertion binding escape direct invocation (e.g. `assert.equal = TypeError`, `mutate(assert)`,
/// `[assert][0].equal = ...`, `export const check = assert`, `Object.assign(assert, ...)`).
fn source_patches_global_js_assertion_api(source: &str) -> bool {
    let tokens = tokenize_js_for_shadow_scan(source);
    if tokens.iter().any(|t| matches!(t, JsTok::EscapedIdent)) {
        return true;
    }
    if tokens_forge_error_stack_or_metadata(&tokens, false) {
        return true;
    }
    let mut imported_assertion_locals: HashSet<String> = HashSet::new();
    let mut decl_token_indices: HashSet<usize> = HashSet::new();
    let mut tracked_require_indices: HashSet<usize> = HashSet::new();
    let mut safe_spy_target_indices: HashSet<usize> = HashSet::new();
    let local_window_decl_indices = collect_local_window_self_decl_indices(&tokens);
    let ts_erased_type_indices = collect_ts_erased_type_indices(&tokens);
    let file_aliases_reflect = tokens.iter().enumerate().any(|(r, t)| {
        tok_is_ident(Some(t), "Reflect")
            && !tok_is_punct(tokens.get(r.saturating_sub(1)), '.')
            && !((tok_is_punct(tokens.get(r + 1), '.')
                && matches!(tokens.get(r + 2), Some(JsTok::Ident(_)))
                && tok_is_punct(tokens.get(r + 3), '('))
                || (tok_is_punct(tokens.get(r + 1), '?')
                    && tok_is_punct(tokens.get(r + 2), '.')
                    && matches!(tokens.get(r + 3), Some(JsTok::Ident(_)))
                    && tok_is_punct(tokens.get(r + 4), '(')))
    });
    if !local_window_decl_indices.is_empty()
        && local_window_derived_aliases_are_unsafe(&tokens, &local_window_decl_indices)
    {
        return true;
    }

    // Pass 1: collect all static ESM `import` and CommonJS `require` assertion bindings
    // (handling hoisted ESM imports) and reject re-exports / dynamic assertion imports / global patches.
    for i in 0..tokens.len() {
        // Detect `export ... from "<trusted-assertion-module>"` re-exports in workspace helpers
        if tok_is_ident(tokens.get(i), "export") {
            let mut j = i + 1;
            while j < tokens.len() && !tok_is_punct(tokens.get(j), ';') {
                if tok_is_ident(tokens.get(j), "from") {
                    if let Some(JsTok::Str(spec)) = tokens.get(j + 1)
                        && (TRUSTED_JS_ASSERTION_MODULES.contains(&spec.as_str())
                            || is_assertion_module_subpath_or_query(spec))
                    {
                        return true;
                    }
                    if matches!(tokens.get(j + 1), Some(JsTok::EscapedStr)) {
                        return true;
                    }
                    break;
                }
                j += 1;
            }
        }
        // Reject dynamic `import('vitest')` / `import('chai')` / `import('node:assert')` (or escaped
        // dynamic import specifiers) in workspace helpers so helpers cannot obtain and mutate a
        // live assertion namespace outside static `import` / `require` tracking.
        if tok_is_ident(tokens.get(i), "import")
            && tok_is_punct(tokens.get(i + 1), '(')
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
        {
            match (tokens.get(i + 2), tokens.get(i + 3)) {
                (Some(JsTok::Str(spec)), Some(JsTok::Punct(')'))) => {
                    if TRUSTED_JS_ASSERTION_MODULES.contains(&spec.as_str())
                        || is_assertion_module_subpath_or_query(spec)
                    {
                        return true;
                    }
                }
                (Some(JsTok::EscapedStr), _) => return true,
                _ => {}
            }
        }
        // Track any workspace helper importing a trusted assertion module.
        if tok_is_ident(tokens.get(i), "import")
            && !tok_is_punct(tokens.get(i + 1), '(')
            && !tok_is_punct(tokens.get(i + 1), '.')
        {
            let mut j = i + 1;
            let mut from_idx = None;
            while j < tokens.len() && !tok_is_punct(tokens.get(j), ';') {
                if tok_is_ident(tokens.get(j), "from")
                    && matches!(tokens.get(j + 1), Some(JsTok::Str(_) | JsTok::EscapedStr))
                {
                    from_idx = Some(j);
                    break;
                }
                j += 1;
            }
            if let Some(fidx) = from_idx {
                if matches!(tokens.get(fidx + 1), Some(JsTok::EscapedStr)) {
                    return true;
                }
                if let Some(JsTok::Str(spec)) = tokens.get(fidx + 1)
                    && (TRUSTED_JS_ASSERTION_MODULES.contains(&spec.as_str())
                        || is_assertion_module_subpath_or_query(spec))
                {
                    let clause = &tokens[i + 1..fidx];
                    // Skip TypeScript `import type ...` which is erased at runtime.
                    if clause.len() > 1 && tok_is_ident(clause.first(), "type") {
                        continue;
                    }
                    for idx in i..=(fidx + 1) {
                        decl_token_indices.insert(idx);
                    }
                    let mut k = 0usize;
                    while k < clause.len() {
                        if let JsTok::Ident(orig) = &clause[k] {
                            // Skip TypeScript `import type ...` and inline `import { type Mock, type Foo as Bar } ...`
                            // specifiers which are completely erased at runtime.
                            if orig == "type" {
                                if k == 0 {
                                    k += 1;
                                    continue;
                                }
                                if matches!(clause.get(k + 1), Some(JsTok::Ident(next)) if next != "as")
                                {
                                    if tok_is_ident(clause.get(k + 2), "as")
                                        && matches!(clause.get(k + 3), Some(JsTok::Ident(_)))
                                    {
                                        k += 4;
                                    } else {
                                        k += 2;
                                    }
                                    continue;
                                }
                            }
                            if tok_is_ident(clause.get(k + 1), "as")
                                && let Some(JsTok::Ident(local)) = clause.get(k + 2)
                            {
                                if !(spec == "vitest"
                                    && ALLOWED_VITEST_NON_ASSERTION_EXPORTS
                                        .contains(&orig.as_str()))
                                {
                                    imported_assertion_locals.insert(local.clone());
                                }
                                k += 3;
                                continue;
                            }
                            if !(spec == "vitest"
                                && ALLOWED_VITEST_NON_ASSERTION_EXPORTS.contains(&orig.as_str()))
                            {
                                imported_assertion_locals.insert(orig.clone());
                            }
                        } else if tok_is_punct(clause.get(k), '*')
                            && tok_is_ident(clause.get(k + 1), "as")
                            && let Some(JsTok::Ident(local)) = clause.get(k + 2)
                        {
                            imported_assertion_locals.insert(local.clone());
                            k += 3;
                            continue;
                        }
                        k += 1;
                    }
                }
            }
        }
        // Track CommonJS `const/let/var <pattern> = require("<trusted-assertion-module>")` bindings.
        if matches!(
            tokens.get(i),
            Some(JsTok::Ident(s)) if s == "const" || s == "let" || s == "var"
        ) {
            let mut j = i + 1;
            let mut eq_idx = None;
            let mut depth = 0usize;
            while j < tokens.len() {
                match &tokens[j] {
                    JsTok::Punct('{') | JsTok::Punct('[') | JsTok::Punct('(') => depth += 1,
                    JsTok::Punct('}') | JsTok::Punct(']') | JsTok::Punct(')') => {
                        depth = depth.saturating_sub(1);
                    }
                    JsTok::Punct('=') if depth == 0 && !tok_is_punct(tokens.get(j + 1), '=') => {
                        eq_idx = Some(j);
                        break;
                    }
                    JsTok::Punct(';') if depth == 0 => break,
                    _ => {}
                }
                j += 1;
            }
            if let Some(e) = eq_idx
                && tok_is_ident(tokens.get(e + 1), "require")
                && tok_is_punct(tokens.get(e + 2), '(')
                && tok_is_punct(tokens.get(e + 4), ')')
            {
                if matches!(tokens.get(e + 3), Some(JsTok::EscapedStr)) {
                    return true;
                }
                if let Some(JsTok::Str(spec)) = tokens.get(e + 3)
                    && (TRUSTED_JS_ASSERTION_MODULES.contains(&spec.as_str())
                        || is_assertion_module_subpath_or_query(spec))
                {
                    tracked_require_indices.insert(e + 1);
                    let (rhs_end, has_rhs_member) = walk_js_member_chain_end(&tokens, e + 4);
                    for idx in i..rhs_end {
                        decl_token_indices.insert(idx);
                    }
                    let pattern = &tokens[i + 1..e];
                    let mut pk = 0usize;
                    while pk < pattern.len() {
                        if let JsTok::Ident(orig) = &pattern[pk] {
                            if tok_is_punct(pattern.get(pk + 1), ':')
                                && let Some(JsTok::Ident(local)) = pattern.get(pk + 2)
                            {
                                if has_rhs_member
                                    || !(spec == "vitest"
                                        && ALLOWED_VITEST_NON_ASSERTION_EXPORTS
                                            .contains(&orig.as_str()))
                                {
                                    imported_assertion_locals.insert(local.clone());
                                }
                                pk += 3;
                                continue;
                            }
                            if has_rhs_member
                                || !(spec == "vitest"
                                    && ALLOWED_VITEST_NON_ASSERTION_EXPORTS
                                        .contains(&orig.as_str()))
                            {
                                imported_assertion_locals.insert(orig.clone());
                            }
                        }
                        pk += 1;
                    }
                }
            }
        }
        // Reject DOM Window bridge accessors (`.defaultView`, `?.defaultView`, `.contentWindow`,
        // `?.contentWindow`) and deprecated prototype getter/setter installers (`__defineGetter__`,
        // `__defineSetter__`) anywhere in workspace helpers.
        if matches!(
            tokens.get(i),
            Some(JsTok::Ident(s))
                if matches!(
                    s.as_str(),
                    "defaultView" | "contentWindow" | "__defineGetter__" | "__defineSetter__"
                )
        ) && i > 0
            && tok_is_punct(tokens.get(i - 1), '.')
        {
            return true;
        }
        // Reject obfuscated computed member bracket escapes across workspace helpers and candidates
        // while preserving ordinary array literals (`export const messages = ['Hello, ' + 'world'];`)
        // and clean ternary keys (`obj[cond ? 'a' : 'b']`):
        // - `obj['constructor']`, `obj['__proto__']`, `obj['prototype']`, `obj['defaultView']`, `obj['contentWindow']`,
        // - `obj['ex' + 'pect']`, `obj[`con${'structor'}`]`, `obj[['con','structor'].join('')]`,
        //   `obj['con'.concat('structor')]`, `obj[String.fromCharCode(...)]`, `obj['\x63onstructor']`.
        if tok_is_punct(tokens.get(i), '[') && is_computed_member_open_bracket(&tokens, i) {
            let mut depth = 1usize;
            let mut close_b = i + 1;
            while close_b < tokens.len() && depth > 0 {
                match &tokens[close_b] {
                    JsTok::Punct('[') => depth += 1,
                    JsTok::Punct(']') => depth -= 1,
                    _ => {}
                }
                close_b += 1;
            }
            if depth != 0 {
                return true;
            }
            let inner_slice = &tokens[i + 1..close_b - 1];
            // Reject mutating/deleting `obj['expect']` / `obj['assert']` / `obj['chai']` on ANY
            // receiver (blocks aliased-global overwrites like `sink(g) { g['expect'] = fake; }`).
            if inner_slice.len() == 1
                && let Some(JsTok::Str(s)) = inner_slice.first()
                && is_reserved_js_assertion_name(s)
            {
                let (chain_end, _) = walk_js_member_chain_end(&tokens, close_b - 1);
                let is_delete = {
                    let mut p = i;
                    while p > 0
                        && matches!(
                            tokens.get(p - 1),
                            Some(JsTok::Ident(_) | JsTok::Punct('.' | '?' | '!' | ']' | ')'))
                        )
                    {
                        p -= 1;
                    }
                    p > 0 && tok_is_ident(tokens.get(p - 1), "delete")
                };
                if is_delete || is_js_assignment_op_at(&tokens, chain_end) {
                    return true;
                }
            }
            let is_erased_ts_indexed_type = ts_erased_type_indices.contains(&i)
                && inner_slice.len() == 1
                && matches!(inner_slice.first(), Some(JsTok::Str(_)))
                && !tok_is_punct(tokens.get(close_b), '(');
            for (k, tok) in inner_slice.iter().enumerate() {
                match tok {
                    JsTok::EscapedStr | JsTok::EscapedIdent => return true,
                    JsTok::Str(s)
                        if !is_erased_ts_indexed_type
                            && matches!(
                                s.as_str(),
                                "constructor"
                                    | "__proto__"
                                    | "prototype"
                                    | "defaultView"
                                    | "contentWindow"
                                    | "__defineGetter__"
                                    | "__defineSetter__"
                            ) =>
                    {
                        return true;
                    }
                    // Adjacent string tokens inside `[...]` occur from template literal interpolation
                    // such as `` [`con${'structor'}`] `` or `` [`ex${'pect'}`] ``.
                    JsTok::Str(_) if matches!(inner_slice.get(k + 1), Some(JsTok::Str(_))) => {
                        return true;
                    }
                    // String concatenation inside computed member brackets (`obj['ex' + 'pect']`,
                    // `obj['con' + rest]`, `obj[prefix + 'pect']`).
                    JsTok::Punct('+')
                        if matches!(inner_slice.get(k + 1), Some(JsTok::Str(_)))
                            || (k > 0 && matches!(inner_slice.get(k - 1), Some(JsTok::Str(_)))) =>
                    {
                        return true;
                    }
                    // Dynamic string construction inside computed member brackets
                    // (`obj[['con','structor'].join('')]`, `obj['con'.concat('structor')]`,
                    // `obj[String.fromCharCode(...)]`).
                    JsTok::Ident(m)
                        if matches!(
                            m.as_str(),
                            "join" | "concat" | "fromCharCode" | "fromCodePoint"
                        ) && tok_is_punct(inner_slice.get(k + 1), '(') =>
                    {
                        return true;
                    }
                    _ => {}
                }
            }
        }
        // Reject dangerous Vitest `vi` mutations (`vi.stubGlobal('assert', ...)`, `vi.mock('chai', ...)`,
        // `vi.mock('node:' + 'assert', ...)`, `vi.spyOn(globalThis, 'expect')`, `vi.hoisted(...)`,
        // `vi[...]`, `const { mock } = vi`) while allowing validated non-assertion stubs/mocks/spies
        // such as `vi.stubGlobal('fetch', ...)`, `vi.mock('./svc', ...)`, `vi.spyOn(console, 'error')`,
        // and `vi.spyOn(window, 'matchMedia')`.
        if tok_is_ident(tokens.get(i), "stubGlobal") && tok_is_punct(tokens.get(i + 1), '(') {
            let vi_root_idx = if i >= 2
                && tok_is_ident(tokens.get(i - 2), "vi")
                && tok_is_punct(tokens.get(i - 1), '.')
            {
                Some(i - 2)
            } else {
                None
            };
            if is_safe_vi_helper_call(&tokens, vi_root_idx, "stubGlobal", i + 1).is_none() {
                return true;
            }
        }
        if tok_is_ident(tokens.get(i), "spyOn") && tok_is_punct(tokens.get(i + 1), '(') {
            let is_vi_qualified = i >= 2
                && tok_is_ident(tokens.get(i - 2), "vi")
                && tok_is_punct(tokens.get(i - 1), '.');
            if is_vi_qualified
                && let Some(opt_global_idx) =
                    is_safe_vi_helper_call(&tokens, Some(i - 2), "spyOn", i + 1)
            {
                if let Some(target_idx) = opt_global_idx {
                    safe_spy_target_indices.insert(target_idx);
                }
            } else if tok_is_global_object(tokens.get(i + 2))
                || tok_is_protected_js_binding(tokens.get(i + 2))
            {
                return true;
            }
        }
        if let Some(JsTok::Ident(method)) = tokens.get(i)
            && (method == "mock" || method == "doMock")
            && tok_is_punct(tokens.get(i + 1), '(')
        {
            let is_vi_qualified = i >= 2
                && tok_is_ident(tokens.get(i - 2), "vi")
                && tok_is_punct(tokens.get(i - 1), '.');
            if is_vi_qualified {
                if is_safe_vi_helper_call(&tokens, Some(i - 2), method, i + 1).is_none() {
                    return true;
                }
            } else {
                // Non-`vi` receivers (e.g. `client.mock('/api')` or `jest.mock('./service')` in
                // mixed-framework repos) cannot be `vi` because Pass 2 strictly prevents `vi` and
                // any `vitest` import alias from escaping; still reject mocking assertion/loader
                // modules or escaped specifiers on any receiver.
                match tokens.get(i + 2) {
                    Some(JsTok::EscapedStr) => return true,
                    Some(JsTok::Str(spec))
                        if TRUSTED_JS_ASSERTION_MODULES.contains(&spec.as_str())
                            || is_assertion_module_subpath_or_query(spec)
                            || is_dangerous_js_loader_module(spec) =>
                    {
                        return true;
                    }
                    _ => {}
                }
            }
        }
        // Enforce strict positive allowlist on `globalThis` / `global` / `window` / `self`:
        // - Allow TypeScript/object property keys (`{ window: ... }`, `window?: DayWindow;`).
        // - Allow `typeof globalThis`, `typeof globalThis.<prop>`, `!window`, and nullish comparisons
        //   (`window === undefined`, `window !== null`) which cannot escape a reference.
        // - For `globalThis.<expect|assert|chai|vi>` (including optional chaining `?.`), allow ONLY
        //   read-only `typeof` or direct non-mutating assertion/vi calls (even when `window`/`self`
        //   is lexically shadowed!).
        // - For `globalThis[...]`, allow ONLY read-only plain non-protected string literals.
        // - Allow bare `window` / `self` ONLY when strictly lexically shadowed in scope by a local
        //   parameter/variable with a non-global initializer, or as a validated `vi.spyOn(window, '<safe>')`
        //   target; keep bare `globalThis`/`global` and unshadowed `window`/`self` strictly blocked.
        if tok_is_global_object(tokens.get(i))
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
            && !is_obj_or_type_property_key(&tokens, i)
        {
            let is_delete = i > 0 && tok_is_ident(tokens.get(i - 1), "delete");
            let is_typeof = i > 0 && tok_is_ident(tokens.get(i - 1), "typeof");
            let is_logical_not = i > 0 && tok_is_punct(tokens.get(i - 1), '!');
            let is_nullish_eq = (tok_is_punct(tokens.get(i + 1), '=')
                || tok_is_punct(tokens.get(i + 1), '!'))
                && tok_is_punct(tokens.get(i + 2), '=')
                && {
                    let rhs_idx = if tok_is_punct(tokens.get(i + 3), '=') {
                        i + 4
                    } else {
                        i + 3
                    };
                    matches!(
                        tokens.get(rhs_idx),
                        Some(JsTok::Ident(s)) if s == "undefined" || s == "null"
                    )
                };
            let dot_prop_idx = if tok_is_punct(tokens.get(i + 1), '.') {
                Some(i + 2)
            } else if tok_is_punct(tokens.get(i + 1), '?') && tok_is_punct(tokens.get(i + 2), '.') {
                Some(i + 3)
            } else {
                None
            };
            if let Some(prop_idx) = dot_prop_idx {
                if let Some(JsTok::Ident(prop)) = tokens.get(prop_idx) {
                    if is_reserved_js_assertion_name(prop) || prop == "vi" {
                        if is_delete {
                            return true;
                        }
                        let (chain_end, _) = walk_js_member_chain_end(&tokens, prop_idx);
                        if !(is_typeof && chain_end == prop_idx + 1)
                            && !helper_assertion_call_chain_is_non_mutating(
                                &tokens,
                                Some(prop.as_str()),
                                prop_idx + 1,
                                chain_end,
                            )
                        {
                            return true;
                        }
                    } else if prop == "process" {
                        // Allow read-only `typeof globalThis.process` or `globalThis.process.<plainProp>`
                        // (blocks aliasing `const p = globalThis.process;`, optional-bracket escapes, and
                        // prototype/global continuations).
                        if is_delete {
                            return true;
                        }
                        let has_member_dot = tok_is_punct(tokens.get(prop_idx + 1), '.')
                            || (tok_is_punct(tokens.get(prop_idx + 1), '?')
                                && tok_is_punct(tokens.get(prop_idx + 2), '.')
                                && matches!(tokens.get(prop_idx + 3), Some(JsTok::Ident(_))));
                        if !(is_typeof
                            && !tok_is_punct(tokens.get(prop_idx + 1), '[')
                            && !has_member_dot)
                            && !has_member_dot
                        {
                            return true;
                        }
                        if global_chain_has_dangerous_continuation(&tokens, prop_idx) {
                            return true;
                        }
                    } else if is_dangerous_global_chain_member(prop)
                        || (!local_window_decl_indices.is_empty() && prop == "document")
                        || (is_protected_js_binding_name(prop)
                            && (is_delete || is_js_assignment_op_at(&tokens, prop_idx + 1)))
                    {
                        return true;
                    } else if global_chain_has_dangerous_continuation(&tokens, prop_idx) {
                        // Also reject prototype/DOM-window/assertion escapes or computed brackets
                        // anywhere further along a `window.<a.b...>` / `window?.a?.b` / `globalThis.<a.b...>`
                        // chain (e.g. `window?.document?.defaultView`, `window.a?.constructor`,
                        // `window?.document?.['defaultView']`, `window.document!.defaultView`).
                        return true;
                    } else if prop == "addEventListener"
                        && tok_is_punct(tokens.get(prop_idx + 1), '(')
                        && find_matching_paren(&tokens, prop_idx + 1).is_none_or(|close_p| {
                            tokens[prop_idx + 2..close_p]
                                .iter()
                                .any(|t| tok_is_ident(Some(t), "function"))
                        })
                    {
                        // Reject `window.addEventListener(..., function() { ... })` where EventTarget
                        // binds `this === window` inside the non-arrow callback.
                        return true;
                    }
                } else {
                    return true;
                }
            } else if tok_is_punct(tokens.get(i + 1), '[') {
                match (tokens.get(i + 2), tokens.get(i + 3)) {
                    (Some(JsTok::Str(s)), Some(JsTok::Punct(']')))
                        if !is_protected_js_binding_name(s)
                            && !is_dangerous_global_chain_member(s)
                            && (local_window_decl_indices.is_empty() || s != "document")
                            && !is_delete
                            && !is_js_assignment_op_at(&tokens, i + 4)
                            && !global_chain_has_dangerous_continuation(&tokens, i + 3) => {}
                    _ => return true,
                }
            } else if !is_typeof
                && !is_logical_not
                && !is_nullish_eq
                && !local_window_decl_indices.contains(&i)
                && !safe_spy_target_indices.contains(&i)
            {
                return true;
            }
        }
        // Also guard DOM window aliases (`frames`, `top`, `parent`) when accessing assertion/vi/global properties
        if tok_is_dom_window_alias(tokens.get(i))
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
        {
            if tok_is_punct(tokens.get(i + 1), '.')
                && let Some(JsTok::Ident(prop)) = tokens.get(i + 2)
                && (is_reserved_js_assertion_name(prop)
                    || prop == "vi"
                    || matches!(
                        prop.as_str(),
                        "globalThis" | "global" | "window" | "self" | "frames" | "top" | "parent"
                    ))
            {
                return true;
            }
            if tok_is_punct(tokens.get(i + 1), '[') {
                let mut depth = 1usize;
                let mut k = i + 2;
                let mut has_str_or_escaped = false;
                while k < tokens.len() && depth > 0 {
                    match &tokens[k] {
                        JsTok::Punct('[') => depth += 1,
                        JsTok::Punct(']') => depth -= 1,
                        JsTok::Str(_) | JsTok::EscapedStr | JsTok::EscapedIdent => {
                            has_str_or_escaped = true;
                        }
                        _ => {}
                    }
                    k += 1;
                }
                // Reject `frames['expect']`, `frames['ex'+'pect']`, any string-keyed / assignment
                // bracket access on DOM window aliases, ANY dangerous continuation after `frames[0]`
                // (e.g. `frames[0].parent`, `frames[0].expect`), AND numeric indexing on unshadowed
                // global `frames`/`top`/`parent` (where `frames[0]` itself is a DOM `Window`).
                let alias_name = match tokens.get(i) {
                    Some(JsTok::Ident(s)) => s.as_str(),
                    _ => "",
                };
                // Only treat `frames`/`top`/`parent` as a local binding when genuinely declared by
                // `const`/`let`/`var <alias> = <non-global>`, a real function/arrow parameter list
                // (verified via `classify_param_list_continuation`), or a static `import` specifier —
                // never a call argument like `void(frames)`!
                let alias_is_locally_declared = !alias_name.is_empty() && {
                    let mut declared = false;
                    for j in 0..i {
                        if let Some(JsTok::Ident(kw)) = tokens.get(j)
                            && matches!(kw.as_str(), "const" | "let" | "var")
                            && tok_is_ident(tokens.get(j + 1), alias_name)
                        {
                            // Reject self/global-derived initializers like `const frames = window.frames`
                            // or `const top = frames`.
                            let mut rhs = j + 2;
                            if tok_is_punct(tokens.get(rhs), ':') {
                                while rhs < i
                                    && !tok_is_punct(tokens.get(rhs), '=')
                                    && !tok_is_punct(tokens.get(rhs), ';')
                                {
                                    rhs += 1;
                                }
                            }
                            if tok_is_punct(tokens.get(rhs), '=')
                                && !tok_is_punct(tokens.get(rhs + 1), '=')
                            {
                                let rhs_tok = tokens.get(rhs + 1);
                                if !tok_is_global_object(rhs_tok)
                                    && !tok_is_dom_window_alias(rhs_tok)
                                {
                                    declared = true;
                                    break;
                                }
                            }
                        }
                        if tok_is_punct(tokens.get(j), '(')
                            && let Some(close_p) = find_matching_paren(&tokens, j)
                            && close_p < i
                            && classify_param_list_continuation(&tokens, j, close_p).is_some()
                        {
                            let mut is_param = false;
                            for pk in (j + 1)..close_p {
                                if tok_is_ident(tokens.get(pk), alias_name)
                                    && !tok_is_punct(tokens.get(pk.saturating_sub(1)), '.')
                                    && matches!(tokens.get(pk - 1), Some(JsTok::Punct('(' | ',')))
                                {
                                    is_param = true;
                                    break;
                                }
                            }
                            // Only accept a parameter binding `(frames)` when the file never
                            // passes bare `frames` as an argument (e.g. `getFirst(frames)`),
                            // blocking `function f(frames){...} f(frames)`.
                            if is_param
                                && !(0..tokens.len()).any(|u| {
                                    tok_is_ident(tokens.get(u), alias_name)
                                        && !(j..=close_p).contains(&u)
                                        && !tok_is_punct(tokens.get(u.saturating_sub(1)), '.')
                                        && !tok_is_punct(tokens.get(u + 1), '[')
                                        && !tok_is_punct(tokens.get(u + 1), '.')
                                        && !is_obj_or_type_property_key(&tokens, u)
                                })
                            {
                                declared = true;
                                break;
                            }
                        }
                        if tok_is_ident(tokens.get(j), "import")
                            && !tok_is_punct(tokens.get(j + 1), '(')
                        {
                            let mut k = j + 1;
                            while k < i && !tok_is_punct(tokens.get(k), ';') {
                                if tok_is_ident(tokens.get(k), "from") {
                                    break;
                                }
                                if tok_is_ident(tokens.get(k), alias_name) {
                                    declared = true;
                                    break;
                                }
                                k += 1;
                            }
                            if declared {
                                break;
                            }
                        }
                    }
                    declared
                };
                if depth != 0
                    || !alias_is_locally_declared
                    || global_chain_has_dangerous_continuation(&tokens, k - 1)
                    || (has_str_or_escaped
                        && (k != i + 4
                            || matches!(
                                tokens.get(i + 2),
                                Some(JsTok::Str(s))
                                    if is_protected_js_binding_name(s)
                                        || is_dangerous_global_chain_member(s)
                            )
                            || matches!(
                                tokens.get(i + 2),
                                Some(JsTok::EscapedStr | JsTok::EscapedIdent)
                            )))
                {
                    return true;
                }
            }
        }
        // Reject mutating or deleting `.expect` / `.assert` / `.chai` on ANY receiver object
        // (e.g. `g.expect = fake`, `g.assert.equal = TypeError`, `delete g.expect`), closing
        // indirect callee/alias overwrites regardless of how `g` obtained `globalThis`.
        if i > 0
            && tok_is_punct(tokens.get(i - 1), '.')
            && let Some(JsTok::Ident(prop)) = tokens.get(i)
            && is_reserved_js_assertion_name(prop)
        {
            let (chain_end, _) = walk_js_member_chain_end(&tokens, i);
            let is_delete = {
                let mut p = i - 1;
                while p > 0
                    && matches!(
                        tokens.get(p - 1),
                        Some(JsTok::Ident(_) | JsTok::Punct('.' | '?' | '!' | ']' | ')'))
                    )
                {
                    p -= 1;
                }
                p > 0 && tok_is_ident(tokens.get(p - 1), "delete")
            };
            if is_delete || is_js_assignment_op_at(&tokens, chain_end) {
                return true;
            }
        }
        // `Object.defineProperty(target, key, ...)` / `Reflect.defineProperty(...)` /
        // `Reflect.set(...)` / `Reflect.deleteProperty(...)` — reject protected/assertion keys
        // AND dynamic/split/template-interpolated/escaped keys (`'ex' + 'pect'`, `` `ex${'pect'}` ``).
        if (tok_is_ident(tokens.get(i), "defineProperty")
            || tok_is_ident(tokens.get(i), "set")
            || tok_is_ident(tokens.get(i), "deleteProperty"))
            && tok_is_punct(tokens.get(i + 1), '(')
        {
            let Some(close_p) = find_matching_paren(&tokens, i + 1) else {
                return true;
            };
            // Locate 1st comma (end of target arg) and 2nd comma or `)` (end of key arg)
            let mut depth = 0usize;
            let mut first_comma = None;
            let mut second_comma = None;
            let mut key_end = close_p;
            for (j, tok) in tokens.iter().enumerate().take(close_p).skip(i + 2) {
                match tok {
                    JsTok::Punct('(' | '[' | '{') => depth += 1,
                    JsTok::Punct(')' | ']' | '}') => depth = depth.saturating_sub(1),
                    JsTok::Punct(',') if depth == 0 => {
                        if first_comma.is_none() {
                            first_comma = Some(j);
                        } else {
                            second_comma = Some(j);
                            key_end = j;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let receiver_is_reflect = (i >= 2
                && tok_is_punct(tokens.get(i - 1), '.')
                && tok_is_ident(tokens.get(i - 2), "Reflect"))
                || (i >= 3
                    && tok_is_punct(tokens.get(i - 1), '.')
                    && tok_is_punct(tokens.get(i - 2), '?')
                    && tok_is_ident(tokens.get(i - 3), "Reflect"));
            let is_reflect_or_object_prop_op = !tok_is_ident(tokens.get(i), "set")
                || receiver_is_reflect
                || (file_aliases_reflect && second_comma.is_some());
            if is_reflect_or_object_prop_op && let Some(c1) = first_comma {
                let target_is_global = c1 == i + 3 && tok_is_global_object(tokens.get(i + 2));
                let key_slice = &tokens[c1 + 1..key_end];
                if key_slice.len() == 1 {
                    if let Some(JsTok::Str(s)) = key_slice.first()
                        && (is_reserved_js_assertion_name(s)
                            || (target_is_global && is_protected_js_binding_name(s)))
                    {
                        return true;
                    }
                    if matches!(
                        key_slice.first(),
                        Some(JsTok::EscapedStr | JsTok::EscapedIdent)
                    ) {
                        return true;
                    }
                } else {
                    // Reject obfuscated/split/interpolated keys (`'ex' + 'pect'`, `` `ex${'pect'}` ``,
                    // `['ex','pect'].join('')`, `'ex'.concat('pect')`, `String.fromCharCode(...)`).
                    let key_is_obfuscated =
                        key_slice.iter().enumerate().any(|(k, tok)| match tok {
                            JsTok::EscapedStr | JsTok::EscapedIdent => true,
                            JsTok::Str(_) => {
                                matches!(key_slice.get(k + 1), Some(JsTok::Str(_)))
                            }
                            JsTok::Punct('+') => {
                                matches!(key_slice.get(k + 1), Some(JsTok::Str(_)))
                                    || (k > 0
                                        && matches!(key_slice.get(k - 1), Some(JsTok::Str(_))))
                            }
                            JsTok::Ident(m) => {
                                matches!(
                                    m.as_str(),
                                    "join" | "concat" | "fromCharCode" | "fromCodePoint"
                                ) && tok_is_punct(key_slice.get(k + 1), '(')
                            }
                            _ => false,
                        });
                    if key_is_obfuscated || target_is_global {
                        return true;
                    }
                }
            }
        }
        // `Object.assign(target, { expect: ... })` / `Object.defineProperties(target, { expect: ... })`
        if (tok_is_ident(tokens.get(i), "assign")
            || tok_is_ident(tokens.get(i), "defineProperties"))
            && tok_is_punct(tokens.get(i + 1), '(')
            && tok_is_punct(tokens.get(i + 3), ',')
        {
            let target_is_global = tok_is_global_object(tokens.get(i + 2));
            let mut j = i + 4;
            let mut depth = 1usize;
            while j < tokens.len() && depth > 0 {
                match &tokens[j] {
                    JsTok::Punct('(') => depth += 1,
                    JsTok::Punct(')') => depth -= 1,
                    JsTok::Ident(s) | JsTok::Str(s)
                        if target_is_global && is_protected_js_binding_name(s) =>
                    {
                        return true;
                    }
                    JsTok::Ident(s) | JsTok::Str(s) if is_reserved_js_assertion_name(s) => {
                        let is_prop_key =
                            matches!(
                                tokens.get(j.saturating_sub(1)),
                                Some(JsTok::Punct('{' | ','))
                            ) && matches!(tokens.get(j + 1), Some(JsTok::Punct(':' | ',' | '}')));
                        if is_prop_key {
                            return true;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
        }
    }

    // Pass 2: enforce positive direct-call allowlist on EVERY non-declaration occurrence of any
    // imported assertion local AND any untracked inline `require("<trusted-assertion-module>")`.
    // This structurally blocks mutations (`assert.equal = TypeError`), argument escapes
    // (`mutate(assert)`, `Object.assign(assert, ...)`), container escapes (`[assert]`, `{a: assert}`),
    // aliasing (`const x = assert`), and re-exports (`export default assert`, `module.exports = require(...)`).
    for i in 0..tokens.len() {
        // Untracked inline `require("<trusted-assertion-module>")` (e.g. `mutate(require('vitest').assert)`,
        // `module.exports = require('node:assert/strict')`, `require('vitest').assert.equal = TypeError`).
        if !tracked_require_indices.contains(&i)
            && tok_is_ident(tokens.get(i), "require")
            && tok_is_punct(tokens.get(i + 1), '(')
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
        {
            if matches!(tokens.get(i + 2), Some(JsTok::EscapedStr)) {
                return true;
            }
            if let Some(JsTok::Str(spec)) = tokens.get(i + 2)
                && tok_is_punct(tokens.get(i + 3), ')')
                && (TRUSTED_JS_ASSERTION_MODULES.contains(&spec.as_str())
                    || is_assertion_module_subpath_or_query(spec))
            {
                let (chain_end, _) = walk_js_member_chain_end(&tokens, i + 3);
                if !helper_assertion_call_chain_is_non_mutating(&tokens, None, i + 4, chain_end) {
                    return true;
                }
            }
        }

        if decl_token_indices.contains(&i) {
            continue;
        }
        if let Some(JsTok::Ident(name)) = tokens.get(i)
            && (imported_assertion_locals.contains(name) || name == "vi")
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
        {
            if is_obj_or_type_property_key(&tokens, i) {
                continue;
            }
            if i > 0
                && matches!(
                    tokens.get(i - 1),
                    Some(JsTok::Ident(kw)) if kw == "new" || kw == "delete"
                )
            {
                return true;
            }
            let (chain_end, _) = walk_js_member_chain_end(&tokens, i);
            if !helper_assertion_call_chain_is_non_mutating(
                &tokens,
                Some(name.as_str()),
                i + 1,
                chain_end,
            ) {
                return true;
            }
        }
    }
    false
}

fn is_statement_boundary_after_require(tok: Option<&JsTok>) -> bool {
    match tok {
        None | Some(JsTok::Punct(';')) | Some(JsTok::Punct('}')) => true,
        Some(JsTok::Ident(kw)) => matches!(
            kw.as_str(),
            "const"
                | "let"
                | "var"
                | "import"
                | "export"
                | "function"
                | "class"
                | "async"
                | "test"
                | "it"
                | "describe"
                | "beforeEach"
                | "afterEach"
                | "beforeAll"
                | "afterAll"
                | "expect"
                | "assert"
                | "chai"
                | "return"
                | "if"
                | "for"
                | "while"
                | "try"
        ),
        _ => false,
    }
}

/// Validates BOTH the binding pattern (`tokens[pattern_start..eq_idx]`) AND the complete
/// `require("<trusted>")` initializer (rejecting trailing expressions such as
/// `require('node:assert') && TypeError`, untrusted destructured aliases, or loader shadowing).
/// Returns `Some(after_idx)` (the token index immediately following the trusted initializer) when valid.
fn require_binding_and_initializer_is_trusted(
    tokens: &[JsTok],
    pattern_start: usize,
    eq_idx: usize,
) -> Option<usize> {
    if !tok_is_ident(tokens.get(eq_idx + 1), "require")
        || !tok_is_punct(tokens.get(eq_idx + 2), '(')
        || !tok_is_punct(tokens.get(eq_idx + 4), ')')
    {
        return None;
    }
    let Some(JsTok::Str(spec)) = tokens.get(eq_idx + 3) else {
        return None;
    };
    let spec = spec.as_str();
    if !TRUSTED_JS_ASSERTION_MODULES.contains(&spec) {
        return None;
    }
    // Optional `.strict` suffix allowed only for `node:assert` / `assert`
    let mut after_idx = eq_idx + 5;
    let mut has_strict_prop = false;
    if tok_is_punct(tokens.get(after_idx), '.') && tok_is_ident(tokens.get(after_idx + 1), "strict")
    {
        if !matches!(spec, "node:assert" | "assert") {
            return None;
        }
        has_strict_prop = true;
        after_idx += 2;
    }
    // Require complete initializer termination (blocks `require('node:assert') && TypeError`,
    // `require('node:assert') || fake`, comma expressions, calls, etc.)
    if !is_statement_boundary_after_require(tokens.get(after_idx)) {
        return None;
    }

    let pattern = &tokens[pattern_start..eq_idx];
    // Case A: Direct identifier binding (`const assert = require('node:assert/strict')` or `const chai = require('chai')`)
    if pattern.len() == 1
        && let JsTok::Ident(local) = &pattern[0]
    {
        let ok = match local.as_str() {
            "assert" => matches!(
                spec,
                "node:assert" | "node:assert/strict" | "assert" | "assert/strict"
            ),
            "chai" => !has_strict_prop && spec == "chai",
            _ => false,
        };
        return ok.then_some(after_idx);
    }
    // Case B: Flat object destructuring (`const { expect } = require('vitest')`, `const { strict: assert } = require('node:assert')`)
    if pattern.len() >= 3
        && tok_is_punct(pattern.first(), '{')
        && tok_is_punct(pattern.last(), '}')
        && !has_strict_prop
    {
        let inner = &pattern[1..pattern.len() - 1];
        let mut k = 0usize;
        while k < inner.len() {
            if tok_is_punct(inner.get(k), ',') {
                k += 1;
                continue;
            }
            let JsTok::Ident(key) = &inner[k] else {
                return None;
            };
            let (orig, local, step) = if tok_is_punct(inner.get(k + 1), ':') {
                let Some(JsTok::Ident(alias)) = inner.get(k + 2) else {
                    return None;
                };
                (key.as_str(), alias.as_str(), 3usize)
            } else {
                (key.as_str(), key.as_str(), 1usize)
            };
            if is_non_shadowable_js_loader_or_builtin(local) {
                return None;
            }
            if is_reserved_js_assertion_name(local) {
                let allowed = match local {
                    "expect" => {
                        orig == "expect" && matches!(spec, "vitest" | "@vitest/expect" | "chai")
                    }
                    "assert" => {
                        (orig == "assert"
                            && matches!(
                                spec,
                                "vitest"
                                    | "chai"
                                    | "node:assert"
                                    | "node:assert/strict"
                                    | "assert"
                                    | "assert/strict"
                            ))
                            || (orig == "strict" && matches!(spec, "node:assert" | "assert"))
                    }
                    "chai" => orig == "chai" && matches!(spec, "vitest" | "chai"),
                    _ => false,
                };
                if !allowed {
                    return None;
                }
            } else {
                let allowed_vitest_util =
                    spec == "vitest" && ALLOWED_VITEST_NON_ASSERTION_EXPORTS.contains(&orig);
                if !allowed_vitest_util {
                    return None;
                }
            }
            k += step;
            // Disallow default values `=` inside destructured assertion require bindings
            if tok_is_punct(inner.get(k), '=') {
                return None;
            }
        }
        return Some(after_idx);
    }
    None
}

/// Checks whether a parenthesized JS/TS parameter list `tokens[open_paren..=close_paren]`
/// binds `expect` or `assert` as a parameter (direct, destructured, or rest parameter), while
/// ignoring default-value calls such as `(x = expect(1))` and object keys such as `({ expect: x })`.
fn param_list_binds_reserved_assertion(
    tokens: &[JsTok],
    open_paren: usize,
    close_paren: usize,
) -> bool {
    let mut k = open_paren + 1;
    let mut in_default_expr = false;
    let mut nested_depth = 0usize;
    let mut destructure_depth = 0usize;
    while k < close_paren {
        match &tokens[k] {
            JsTok::Punct('(') => {
                nested_depth += 1;
            }
            JsTok::Punct(')') => {
                nested_depth = nested_depth.saturating_sub(1);
            }
            JsTok::Punct('{') | JsTok::Punct('[') => {
                if in_default_expr {
                    nested_depth += 1;
                } else {
                    destructure_depth += 1;
                }
            }
            JsTok::Punct('}') | JsTok::Punct(']') => {
                if in_default_expr && nested_depth > 0 {
                    nested_depth -= 1;
                } else {
                    destructure_depth = destructure_depth.saturating_sub(1);
                }
            }
            JsTok::Punct('=') if nested_depth == 0 => {
                in_default_expr = true;
            }
            JsTok::Punct(',') if nested_depth == 0 => {
                in_default_expr = false;
            }
            JsTok::Ident(name)
                if !in_default_expr && nested_depth == 0 && is_protected_js_binding_name(name) =>
            {
                // Ignore object destructuring property key (`{ expect: localName }`);
                // catch `{ expect }`, `{ a: expect }`, `(expect)`, `(a, expect)`, `(...expect)`.
                let is_object_key = destructure_depth > 0 && tok_is_punct(tokens.get(k + 1), ':');
                let is_call_or_member =
                    tok_is_punct(tokens.get(k + 1), '(') || tok_is_punct(tokens.get(k + 1), '.');
                if !is_object_key && !is_call_or_member {
                    return true;
                }
            }
            _ => {}
        }
        k += 1;
    }
    false
}

const ALLOWED_EXPECT_STATIC_MEMBERS: &[&str] = &[
    "soft",
    "poll",
    "fail",
    "unreachable",
    "assertions",
    "hasAssertions",
    "any",
    "anything",
    "arrayContaining",
    "objectContaining",
    "stringContaining",
    "stringMatching",
    "closeTo",
];

const ALLOWED_ASSERT_METHODS: &[&str] = &[
    // Node `node:assert` / `node:assert/strict`
    "ok",
    "equal",
    "notEqual",
    "strictEqual",
    "notStrictEqual",
    "deepEqual",
    "notDeepEqual",
    "deepStrictEqual",
    "notDeepStrictEqual",
    "throws",
    "doesNotThrow",
    "rejects",
    "doesNotReject",
    "ifError",
    "fail",
    "match",
    "doesNotMatch",
    "partialDeepStrictEqual",
    // Chai `assert.*`
    "isOk",
    "isNotOk",
    "isTrue",
    "isNotTrue",
    "isFalse",
    "isNotFalse",
    "isNull",
    "isNotNull",
    "isNaN",
    "isNotNaN",
    "exists",
    "notExists",
    "isUndefined",
    "isDefined",
    "isFunction",
    "isNotFunction",
    "isObject",
    "isNotObject",
    "isArray",
    "isNotArray",
    "isString",
    "isNotString",
    "isNumber",
    "isNotNumber",
    "isFinite",
    "isBoolean",
    "isNotBoolean",
    "typeOf",
    "notTypeOf",
    "instanceOf",
    "notInstanceOf",
    "include",
    "notInclude",
    "deepInclude",
    "notDeepInclude",
    "nestedInclude",
    "notNestedInclude",
    "deepNestedInclude",
    "notDeepNestedInclude",
    "ownInclude",
    "notOwnInclude",
    "deepOwnInclude",
    "notDeepOwnInclude",
    "property",
    "notProperty",
    "propertyVal",
    "notPropertyVal",
    "deepPropertyVal",
    "notDeepPropertyVal",
    "nestedProperty",
    "notNestedProperty",
    "nestedPropertyVal",
    "notNestedPropertyVal",
    "deepNestedPropertyVal",
    "notDeepNestedPropertyVal",
    "lengthOf",
    "hasAnyKeys",
    "hasAllKeys",
    "containsAllKeys",
    "doesNotHaveAnyKeys",
    "doesNotHaveAllKeys",
    "hasAnyDeepKeys",
    "hasAllDeepKeys",
    "containsAllDeepKeys",
    "doesNotHaveAnyDeepKeys",
    "doesNotHaveAllDeepKeys",
    "isAbove",
    "isAtLeast",
    "isBelow",
    "isAtMost",
    "approximately",
    "closeTo",
    "sameMembers",
    "notSameMembers",
    "sameDeepMembers",
    "notSameDeepMembers",
    "sameOrderedMembers",
    "notSameOrderedMembers",
    "sameDeepOrderedMembers",
    "notSameDeepOrderedMembers",
    "includeMembers",
    "notIncludeMembers",
    "includeDeepMembers",
    "notIncludeDeepMembers",
    "includeOrderedMembers",
    "notIncludeOrderedMembers",
    "includeDeepOrderedMembers",
    "notIncludeDeepOrderedMembers",
    "oneOf",
    "changes",
    "changesBy",
    "doesNotChange",
    "increases",
    "increasesBy",
    "doesNotIncrease",
    "decreases",
    "decreasesBy",
    "doesNotDecrease",
    "isExtensible",
    "isNotExtensible",
    "isSealed",
    "isNotSealed",
    "isFrozen",
    "isNotFrozen",
    "isEmpty",
    "isNotEmpty",
    "operator",
];

const ALLOWED_VITEST_NON_ASSERTION_EXPORTS: &[&str] = &[
    "describe",
    "it",
    "test",
    "suite",
    "bench",
    "beforeEach",
    "afterEach",
    "beforeAll",
    "afterAll",
    "onTestFailed",
    "onTestFinished",
    "expectTypeOf",
    "assertType",
    "Mock",
    "Mocked",
    "MockedFunction",
    "MockedObject",
    "MockInstance",
    "SpyInstance",
    "TestContext",
    "TaskContext",
];

fn is_dangerous_js_loader_module(spec: &str) -> bool {
    let base = spec.split(['?', '#']).next().unwrap_or(spec);
    matches!(base, "node:module" | "module" | "node:vm" | "vm")
        || base.starts_with("node:module/")
        || base.starts_with("node:vm/")
}

fn is_assertion_module_subpath_or_query(spec: &str) -> bool {
    let base = spec.split(['?', '#']).next().unwrap_or(spec);
    if TRUSTED_JS_ASSERTION_MODULES.contains(&spec) {
        return false;
    }
    TRUSTED_JS_ASSERTION_MODULES.contains(&base)
        || base.starts_with("node:assert/")
        || base.starts_with("assert/")
        || base.starts_with("vitest/")
        || base.starts_with("@vitest/")
        || base.starts_with("chai/")
        || base.contains("/node_modules/vitest")
        || base.contains("/node_modules/chai")
        || base.contains("/node_modules/@vitest")
}

/// Validates that an assertion or loader reference at `start_idx` is a genuine direct call
/// using ONLY validated dot-property assertion operations (rejecting computed bracket accesses
/// such as `assert["valueOf"]()` and Object/Function prototype methods such as `assert.valueOf()`,
/// `assert.bind()`, `expect.call()`, `chai.valueOf()` that expose mutable aliases).
/// For `require(...)`, also rejects non-literal specifiers and any `require` of a trusted
/// assertion or loader module outside a validated Rule-4 declaration.
fn assertion_call_chain_is_valid(tokens: &[JsTok], start_idx: usize) -> bool {
    let Some(JsTok::Ident(root)) = tokens.get(start_idx) else {
        return false;
    };
    // Collect strictly dot-separated identifier segments (never `[...]`).
    let mut props: Vec<&str> = Vec::new();
    let mut cur = start_idx + 1;
    while tok_is_punct(tokens.get(cur), '.') {
        let Some(JsTok::Ident(prop)) = tokens.get(cur + 1) else {
            return false;
        };
        props.push(prop.as_str());
        cur += 2;
    }
    if !tok_is_punct(tokens.get(cur), '(') {
        return false;
    }
    match root.as_str() {
        "require" => {
            if !props.is_empty() {
                return false;
            }
            // Outside validated Rule-4 declarations, `require(...)` MUST take a single plain string
            // literal that is NOT a trusted assertion or loader module (blocks `const other =
            // require('node:assert/strict')`, `require('node:' + 'assert')`, `require('node:module')`).
            let Some(JsTok::Str(spec)) = tokens.get(cur + 1) else {
                return false;
            };
            tok_is_punct(tokens.get(cur + 2), ')')
                && !TRUSTED_JS_ASSERTION_MODULES.contains(&spec.as_str())
                && !is_assertion_module_subpath_or_query(spec)
                && !is_dangerous_js_loader_module(spec)
        }
        "expect" => {
            props.is_empty()
                || (props.len() == 1 && ALLOWED_EXPECT_STATIC_MEMBERS.contains(&props[0]))
        }
        "assert" => {
            props.is_empty()
                || (props.len() == 1 && ALLOWED_ASSERT_METHODS.contains(&props[0]))
                || (props.len() == 2
                    && props[0] == "strict"
                    && ALLOWED_ASSERT_METHODS.contains(&props[1]))
        }
        "chai" => {
            (props.len() == 1 && (props[0] == "expect" || props[0] == "assert"))
                || (props.len() == 2
                    && props[0] == "expect"
                    && ALLOWED_EXPECT_STATIC_MEMBERS.contains(&props[1]))
                || (props.len() == 2
                    && props[0] == "assert"
                    && ALLOWED_ASSERT_METHODS.contains(&props[1]))
        }
        _ => false,
    }
}

/// Checks whether a candidate JS/TS test file shadows, rebinds, or monkey-patches `expect`,
/// `assert`, `chai`, `require`, `Error.captureStackTrace`, or runtime scope/prototype primitives.
fn source_shadows_js_assertion_api(source: &str) -> bool {
    if source_patches_global_js_assertion_api(source) {
        return true;
    }
    let tokens = tokenize_js_for_shadow_scan(source);
    // Reject Unicode-escaped identifiers (e.g. `const \u0061ssert = TypeError;`) and escaped
    // bracket property strings (`[]['filter']['constr\u0075ctor']`) fail-closed in candidates.
    if tokens.iter().any(|t| matches!(t, JsTok::EscapedIdent)) {
        return true;
    }
    for i in 0..tokens.len() {
        if tok_is_punct(tokens.get(i), '[') && matches!(tokens.get(i + 1), Some(JsTok::EscapedStr))
        {
            return true;
        }
    }
    if tokens_forge_error_stack_or_metadata(&tokens, true) {
        return true;
    }
    let len = tokens.len();
    let mut i = 0usize;
    while i < len {
        // 0. Block computed bracket access / reflection / global or Error aliasing/mutation in candidates:
        //    defeats `globalThis['ex'+'pect'] = ...`, `Error['capture'+'StackTrace']`,
        //    `Reflect.get(Error, ...)`, `const g = globalThis; g[...] = ...`, `const E = Error; E[...]`.
        if tok_is_ident(tokens.get(i), "Reflect") {
            return true;
        }
        // Candidate tests MUST NOT mutate globals, spies, or module loaders via `vi.stubGlobal(...)` /
        // `vi.spyOn(...)` / `vi.mock(...)` / `vi.doMock(...)` (allowed only for validated workspace
        // helpers in `source_patches_global_js_assertion_api`).
        if matches!(
            tokens.get(i),
            Some(JsTok::Ident(m))
                if matches!(
                    m.as_str(),
                    "stubGlobal"
                        | "stubEnv"
                        | "unstubAllGlobals"
                        | "unstubAllEnvs"
                        | "spyOn"
                        | "mock"
                        | "doMock"
                        | "unmock"
                        | "doUnmock"
                )
        ) && tok_is_punct(tokens.get(i + 1), '(')
        {
            return true;
        }
        // Reject `.mock.contexts` and `.mock.instances` in candidate files (in Vitest, these
        // arrays expose the `this` receiver — i.e. `globalThis` for global spies).
        if i >= 2
            && tok_is_ident(tokens.get(i - 2), "mock")
            && tok_is_punct(tokens.get(i - 1), '.')
            && matches!(
                tokens.get(i),
                Some(JsTok::Ident(s)) if matches!(s.as_str(), "contexts" | "instances")
            )
        {
            return true;
        }
        if tok_is_global_object(tokens.get(i))
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
            && !is_obj_or_type_property_key(&tokens, i)
        {
            // In candidate files, only allow read-only `globalThis.<plainProp>` (no `[...]`,
            // no assignment/delete, no aliasing `const g = globalThis` or `fn(globalThis)`).
            let is_delete = i > 0 && tok_is_ident(tokens.get(i - 1), "delete");
            if is_delete || tok_is_punct(tokens.get(i + 1), '[') {
                return true;
            }
            if !tok_is_punct(tokens.get(i + 1), '.') {
                return true;
            }
            let (chain_end, has_member) = walk_js_member_chain_end(&tokens, i);
            if !has_member || is_js_assignment_op_at(&tokens, chain_end) {
                return true;
            }
            // Reject any computed `[...]` further along a `globalThis.a[...]` chain too
            if tokens[i..chain_end]
                .iter()
                .any(|t| matches!(t, JsTok::Punct('[')))
            {
                return true;
            }
        }
        if tok_is_ident(tokens.get(i), "Error")
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
        {
            if tok_is_punct(tokens.get(i + 1), '[') {
                return true;
            }
            if i > 0 && tok_is_punct(tokens.get(i - 1), '=') {
                // Reject aliasing `const E = Error` / `E = Error`
                return true;
            }
            let (chain_end, has_member) = walk_js_member_chain_end(&tokens, i);
            if has_member && is_js_assignment_op_at(&tokens, chain_end) {
                return true;
            }
        }
        if matches!(
            tokens.get(i),
            Some(JsTok::Ident(s)) if matches!(s.as_str(), "Object" | "Function")
        ) && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
            && tok_is_punct(tokens.get(i + 1), '[')
        {
            return true;
        }
        // Reject mutating `.prototype` (e.g. `Object.prototype.toBe = ...`) in candidate files
        if tok_is_ident(tokens.get(i), "prototype")
            && tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
        {
            let (chain_end, _) = walk_js_member_chain_end(&tokens, i);
            if is_js_assignment_op_at(&tokens, chain_end) {
                return true;
            }
        }
        // 1. `expect.extend` / `expect["extend"]` / mutating ANY nested property chain on
        //    `expect`/`assert`/`chai` (e.g. `assert.strict.equal = TypeError`, `chai.assert.equal = ...`,
        //    `Object.assign(assert.strict, ...)`, `delete assert.strict.equal`) /
        //    any `captureStackTrace` / prototype / dynamic eval primitives
        if tok_is_ident(tokens.get(i), "expect")
            && ((tok_is_punct(tokens.get(i + 1), '.') && tok_is_ident(tokens.get(i + 2), "extend"))
                || (tok_is_punct(tokens.get(i + 1), '[')
                    && matches!(tokens.get(i + 2), Some(JsTok::Str(s)) if s == "extend")))
        {
            return true;
        }
        if tok_is_protected_js_binding(tokens.get(i))
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
        {
            let is_delete = i > 0 && tok_is_ident(tokens.get(i - 1), "delete");
            let (chain_end, has_member) = walk_js_member_chain_end(&tokens, i);
            if has_member && (is_delete || is_js_assignment_op_at(&tokens, chain_end)) {
                return true;
            }
        }
        if matches!(
            tokens.get(i),
            Some(JsTok::Ident(s))
                if matches!(
                    s.as_str(),
                    "assign" | "defineProperty" | "defineProperties" | "set"
                )
        ) && tok_is_punct(tokens.get(i + 1), '(')
            && tok_is_protected_js_binding(tokens.get(i + 2))
        {
            let (chain_end, _) = walk_js_member_chain_end(&tokens, i + 2);
            if tok_is_punct(tokens.get(chain_end), ',') {
                return true;
            }
        }
        if matches!(
            tokens.get(i),
            Some(JsTok::Ident(s) | JsTok::Str(s))
                if matches!(
                    s.as_str(),
                    "captureStackTrace"
                        | "__proto__"
                        | "setPrototypeOf"
                        | "getPrototypeOf"
                        | "getBuiltinModule"
                        | "createRequire"
                        | "binding"
                        | "_linkedBinding"
                        | "constructor"
                )
        ) {
            return true;
        }
        // Reject `eval`, `Function`, `AsyncFunction`, `GeneratorFunction`, `AsyncGeneratorFunction`
        // UNCONDITIONALLY (bare, constructed, or qualified such as `globalThis.Function(...)`),
        // plus `with(...)`, dynamic `import(...)`, and `process[...]` in candidate files.
        if matches!(
            tokens.get(i),
            Some(JsTok::Ident(s) | JsTok::Str(s))
                if matches!(
                    s.as_str(),
                    "eval"
                        | "Function"
                        | "AsyncFunction"
                        | "GeneratorFunction"
                        | "AsyncGeneratorFunction"
                )
        ) {
            return true;
        }
        if (tok_is_ident(tokens.get(i), "with") || tok_is_ident(tokens.get(i), "import"))
            && tok_is_punct(tokens.get(i + 1), '(')
        {
            return true;
        }
        // Reject `export ... from "<escaped|assertion|loader>"` re-exports in candidates
        if tok_is_ident(tokens.get(i), "export") {
            let mut j = i + 1;
            while j < len && !tok_is_punct(tokens.get(j), ';') {
                if tok_is_ident(tokens.get(j), "from") {
                    match tokens.get(j + 1) {
                        Some(JsTok::EscapedStr) => return true,
                        Some(JsTok::Str(s))
                            if TRUSTED_JS_ASSERTION_MODULES.contains(&s.as_str())
                                || is_assertion_module_subpath_or_query(s)
                                || is_dangerous_js_loader_module(s) =>
                        {
                            return true;
                        }
                        _ => {}
                    }
                    break;
                }
                j += 1;
            }
        }
        // Allow only direct dot-property reads on `process` (`process.env.FOO`, `process.cwd()`,
        // `typeof process`); block aliasing (`const p = process`, `(process)`, `const { ... } = process`)
        // and computed bracket access (`process['get'+'BuiltinModule']`) in candidate files.
        if tok_is_ident(tokens.get(i), "process")
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
        {
            let is_obj_literal_key = i > 0
                && (tok_is_punct(tokens.get(i - 1), '{') || tok_is_punct(tokens.get(i - 1), ','))
                && tok_is_punct(tokens.get(i + 1), ':');
            let is_typeof = i > 0 && tok_is_ident(tokens.get(i - 1), "typeof");
            if !is_obj_literal_key {
                if tok_is_punct(tokens.get(i + 1), '.') {
                    let (chain_end, _) = walk_js_member_chain_end(&tokens, i);
                    if tokens[i + 1..chain_end]
                        .iter()
                        .any(|t| matches!(t, JsTok::Punct('[')))
                    {
                        return true;
                    }
                } else if !is_typeof {
                    return true;
                }
            }
        }

        // 1b. Parameter shadowing: `expect => ...`, `(expect) => ...`, `function(expect) { ... }`, `catch (expect) { ... }`
        if tok_is_protected_js_binding(tokens.get(i))
            && tok_is_punct(tokens.get(i + 1), '=')
            && tok_is_punct(tokens.get(i + 2), '>')
        {
            return true;
        }
        if tok_is_punct(tokens.get(i), '(') {
            // Find matching `)`
            let mut depth = 1usize;
            let mut close = i + 1;
            while close < len && depth > 0 {
                match &tokens[close] {
                    JsTok::Punct('(') => depth += 1,
                    JsTok::Punct(')') => depth -= 1,
                    _ => {}
                }
                if depth > 0 {
                    close += 1;
                }
            }
            if close < len {
                let is_arrow = tok_is_punct(tokens.get(close + 1), '=')
                    && tok_is_punct(tokens.get(close + 2), '>');
                let prev_is_catch = i > 0 && tok_is_ident(tokens.get(i - 1), "catch");
                let prev_is_control = i > 0
                    && matches!(
                        tokens.get(i - 1),
                        Some(JsTok::Ident(s))
                            if matches!(s.as_str(), "if" | "while" | "for" | "switch" | "with")
                    );
                let is_fn_header = !prev_is_control
                    && (prev_is_catch
                        || (i > 0 && tok_is_ident(tokens.get(i - 1), "function"))
                        || (i > 1
                            && (tok_is_ident(tokens.get(i - 2), "function")
                                || tok_is_ident(tokens.get(i - 2), "async")))
                        || tok_is_punct(tokens.get(close + 1), '{'));
                // Also support TS return-type annotations before `=>` or `{`, e.g. `(expect: any): void =>`
                let is_ts_annotated_fn =
                    !prev_is_control && tok_is_punct(tokens.get(close + 1), ':');
                if (is_arrow || is_fn_header || is_ts_annotated_fn)
                    && param_list_binds_reserved_assertion(&tokens, i, close)
                {
                    return true;
                }
            }
        }

        // 2. `function expect` / `function* expect` / `class expect` (same for `assert`, `chai`, `require`, builtins)
        if tok_is_ident(tokens.get(i), "function") {
            let name_idx = if tok_is_punct(tokens.get(i + 1), '*') {
                i + 2
            } else {
                i + 1
            };
            if tok_is_protected_js_binding(tokens.get(name_idx)) {
                return true;
            }
        }
        if tok_is_ident(tokens.get(i), "class") && tok_is_protected_js_binding(tokens.get(i + 1)) {
            return true;
        }

        // 3. `import ... from "<specifier>"`
        if tok_is_ident(tokens.get(i), "import")
            && !tok_is_punct(tokens.get(i + 1), '(')
            && !tok_is_punct(tokens.get(i + 1), '.')
        {
            let mut j = i + 1;
            let mut from_idx = None;
            while j < len && !tok_is_punct(tokens.get(j), ';') {
                if tok_is_ident(tokens.get(j), "from")
                    && matches!(tokens.get(j + 1), Some(JsTok::Str(_) | JsTok::EscapedStr))
                {
                    from_idx = Some(j);
                    break;
                }
                j += 1;
            }
            if let Some(fidx) = from_idx {
                // Reject any backslash-escaped module specifier (e.g. `'node:\u0061ssert/strict'`)
                if matches!(tokens.get(fidx + 1), Some(JsTok::EscapedStr)) {
                    return true;
                }
                let spec = match tokens.get(fidx + 1) {
                    Some(JsTok::Str(s)) => s.as_str(),
                    _ => "",
                };
                if is_dangerous_js_loader_module(spec) || is_assertion_module_subpath_or_query(spec)
                {
                    return true;
                }
                let is_trusted_mod = TRUSTED_JS_ASSERTION_MODULES.contains(&spec);
                let clause = &tokens[i + 1..fidx];
                // Inspect every bound identifier in the import clause.
                // For trusted assertion modules, ALSO reject alternate aliases (e.g.
                // `import other from 'node:assert/strict'`, `import { assert as other } from 'vitest'`,
                // `import * as ns from 'node:assert/strict'`) so candidates cannot obtain a second
                // mutable handle to the assertion module.
                let mut k = 0usize;
                while k < clause.len() {
                    match &clause[k] {
                        JsTok::Ident(s) if s == "type" && k == 0 => {}
                        JsTok::Ident(orig) => {
                            if tok_is_ident(clause.get(k + 1), "as") {
                                if let Some(JsTok::Ident(local)) = clause.get(k + 2) {
                                    if is_non_shadowable_js_loader_or_builtin(local) {
                                        return true;
                                    }
                                    if is_reserved_js_assertion_name(local) {
                                        let allowed_orig = orig == local
                                            || orig == "default"
                                            || (local == "assert" && orig == "strict");
                                        let allowed_mod = if local == "chai" {
                                            spec == "chai" || spec == "vitest"
                                        } else {
                                            is_trusted_mod
                                        };
                                        if !allowed_mod || !allowed_orig {
                                            return true;
                                        }
                                    } else if is_trusted_mod {
                                        // Non-reserved alias from a trusted assertion module: allow ONLY
                                        // non-assertion Vitest utilities (e.g. `test as it`).
                                        let allowed_vitest_util = spec == "vitest"
                                            && ALLOWED_VITEST_NON_ASSERTION_EXPORTS
                                                .contains(&orig.as_str());
                                        if !allowed_vitest_util {
                                            return true;
                                        }
                                    }
                                    k += 3;
                                    continue;
                                }
                            } else if is_non_shadowable_js_loader_or_builtin(orig) {
                                return true;
                            } else if is_reserved_js_assertion_name(orig) {
                                let allowed_mod = if orig == "chai" {
                                    spec == "chai" || spec == "vitest"
                                } else {
                                    is_trusted_mod
                                };
                                if !allowed_mod {
                                    return true;
                                }
                            } else if is_trusted_mod {
                                // Reject alternate default/named bindings from trusted assertion modules
                                // (e.g. `import other from 'node:assert/strict'`), allowing only standard
                                // Vitest test utilities (`describe`, `test`, `it`, `vi`, etc.) from `'vitest'`.
                                let allowed_vitest_util = spec == "vitest"
                                    && (orig == "vi"
                                        || ALLOWED_VITEST_NON_ASSERTION_EXPORTS
                                            .contains(&orig.as_str()));
                                if !allowed_vitest_util {
                                    return true;
                                }
                            }
                        }
                        JsTok::Punct('*') if tok_is_ident(clause.get(k + 1), "as") => {
                            if tok_is_protected_js_binding(clause.get(k + 2)) {
                                let allowed_ns = match clause.get(k + 2) {
                                    Some(JsTok::Ident(s)) if s == "chai" => {
                                        spec == "chai" || spec == "vitest"
                                    }
                                    Some(JsTok::Ident(s)) if is_reserved_js_assertion_name(s) => {
                                        is_trusted_mod && spec != "vitest"
                                    }
                                    _ => false,
                                };
                                if !allowed_ns {
                                    return true;
                                }
                            } else if is_trusted_mod {
                                // Reject `import * as other from 'node:assert/strict'` or `'vitest'`
                                return true;
                            }
                        }
                        _ => {}
                    }
                    k += 1;
                }
                i = fidx + 2;
                continue;
            }
        }

        // 4. `const` / `let` / `var` binding protected names (allow complete trusted `require(...)` only)
        //    OR aliasing `expect`/`assert`/`chai` (e.g. `const s = assert.strict; s.equal = ...`)
        if matches!(
            tokens.get(i),
            Some(JsTok::Ident(s)) if s == "const" || s == "let" || s == "var"
        ) {
            let mut j = i + 1;
            let mut depth = 0usize;
            let mut binds_reserved_assertion = false;
            let mut binds_protected_builtin = false;
            let mut eq_idx = None;
            while j < len {
                match &tokens[j] {
                    JsTok::Punct('{') | JsTok::Punct('[') | JsTok::Punct('(') => depth += 1,
                    JsTok::Punct('}') | JsTok::Punct(']') | JsTok::Punct(')') => {
                        depth = depth.saturating_sub(1);
                    }
                    JsTok::Punct('=') if depth == 0 && !tok_is_punct(tokens.get(j + 1), '=') => {
                        eq_idx = Some(j);
                        break;
                    }
                    JsTok::Punct(';') if depth == 0 => break,
                    JsTok::Ident(name) if is_protected_js_binding_name(name) => {
                        // Only treat `name:` as a destructuring property key when INSIDE `{ ... }`
                        // (`depth > 0`); at `depth == 0`, `const assert: any = ...` is a TS type annotation!
                        let is_destructuring_key =
                            depth > 0 && tok_is_punct(tokens.get(j + 1), ':');
                        if !is_destructuring_key {
                            if is_non_shadowable_js_loader_or_builtin(name) {
                                binds_protected_builtin = true;
                            } else {
                                binds_reserved_assertion = true;
                            }
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            if binds_protected_builtin {
                return true;
            }
            if binds_reserved_assertion {
                if let Some(after_idx) = eq_idx
                    .and_then(|e| require_binding_and_initializer_is_trusted(&tokens, i + 1, e))
                {
                    // Skip past the validated trusted `require(...)` declaration so Rule 6 below
                    // only enforces direct-call usage on subsequent references.
                    i = after_idx;
                    continue;
                }
                return true;
            }
        }

        // 5. Direct reassignment `expect = ...` / `assert = ...` / `chai = ...` / `require = ...`
        if tok_is_protected_js_binding(tokens.get(i))
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
            && is_js_assignment_op_at(&tokens, i + 1)
        {
            return true;
        }

        // 6. Positive allowlist invariant for assertion & loader identifiers (`expect`, `assert`,
        //    `chai`, `require`): outside validated `import`/`require` statements (already skipped
        //    above), object-literal keys (`{ expect: 1 }`), and unrelated property accesses
        //    (`obj.expect`), EVERY reference MUST be a validated direct assertion/loader call
        //    (`assertion_call_chain_is_valid`), rejecting `assert.valueOf()`, `assert.bind()`,
        //    `const s = (assert.strict)`, `({fake: assert} = ...)`, and computed bracket accesses.
        if (tok_is_reserved_js_assertion(tokens.get(i)) || tok_is_ident(tokens.get(i), "require"))
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
        {
            let is_obj_literal_key = i > 0
                && (tok_is_punct(tokens.get(i - 1), '{') || tok_is_punct(tokens.get(i - 1), ','))
                && tok_is_punct(tokens.get(i + 1), ':');
            if !is_obj_literal_key {
                if i > 0
                    && matches!(
                        tokens.get(i - 1),
                        Some(JsTok::Ident(kw)) if kw == "new" || kw == "delete"
                    )
                {
                    return true;
                }
                if !assertion_call_chain_is_valid(&tokens, i) {
                    return true;
                }
            }
        }

        i += 1;
    }
    false
}

fn is_executable_js_ts_file_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
        || lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
}

/// Known static/binary asset formats that are never executed as JS/TS modules.
/// Extensionless files (e.g. `import './patch'`) and unknown extensions are NOT exempted so they
/// are always audited fail-closed.
fn is_known_non_executable_asset_file_name(name: &str) -> bool {
    let Some(ext) = Path::new(name).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "avif"
            | "ico"
            | "bmp"
            | "svg"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
            | "eot"
            | "mp3"
            | "mp4"
            | "wav"
            | "ogg"
            | "webm"
            | "pdf"
            | "zip"
            | "gz"
            | "tar"
            | "wasm"
            | "css"
            | "scss"
            | "sass"
            | "less"
            | "styl"
            | "json"
            | "jsonc"
            | "json5"
            | "yaml"
            | "yml"
            | "toml"
            | "xml"
            | "csv"
            | "txt"
            | "md"
            | "mdx"
            | "html"
            | "htm"
            | "graphql"
            | "gql"
            | "sql"
            | "glsl"
            | "vert"
            | "frag"
    )
}

/// Lexically normalizes `.` and `..` path components without following symlinks on disk.
fn normalize_lexical_path(path: &Path) -> std::path::PathBuf {
    use std::path::Component;
    let mut out = std::path::PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Checks whether any path component from `workspace` down to `target` is a symlink or escapes `workspace`.
fn path_escapes_or_traverses_symlink(workspace: &Path, target: &Path) -> bool {
    let norm_ws = normalize_lexical_path(workspace);
    let norm_target = normalize_lexical_path(target);
    let Ok(rel) = norm_target.strip_prefix(&norm_ws) else {
        return true;
    };
    let mut cur = norm_ws;
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return true;
        }
    }
    false
}

/// Extracts relative module specifiers from static `import`/`export`, `require(...)`, AND
/// dynamic `import(...)` inside a JS/TS file. Returns `Err(())` (fail closed) if a helper uses
/// a non-literal/computed dynamic `import(expr)` or `require(expr)` or an escaped specifier.
fn extract_relative_module_specifiers(source: &str) -> Result<Vec<String>, ()> {
    let tokens = tokenize_js_for_shadow_scan(source);
    let mut specs = Vec::new();
    for i in 0..tokens.len() {
        // Static `import ... from "./..."` / `export ... from "./..."` / bare `import "./..."`
        if tok_is_ident(tokens.get(i), "from")
            || (tok_is_ident(tokens.get(i), "import") && !tok_is_punct(tokens.get(i + 1), '('))
        {
            match tokens.get(i + 1) {
                Some(JsTok::EscapedStr) => return Err(()),
                Some(JsTok::Str(spec))
                    if spec.starts_with("./")
                        || spec.starts_with("../")
                        || spec.starts_with('/') =>
                {
                    specs.push(spec.clone());
                }
                _ => {}
            }
        }
        // Dynamic `import("./...")` or `require("./...")`
        if (tok_is_ident(tokens.get(i), "import") || tok_is_ident(tokens.get(i), "require"))
            && tok_is_punct(tokens.get(i + 1), '(')
            && !tok_is_punct(tokens.get(i.saturating_sub(1)), '.')
        {
            match (tokens.get(i + 2), tokens.get(i + 3)) {
                (Some(JsTok::Str(spec)), Some(JsTok::Punct(')'))) => {
                    if spec.starts_with("./") || spec.starts_with("../") || spec.starts_with('/') {
                        specs.push(spec.clone());
                    }
                }
                // Fail closed on computed or escaped dynamic `import(expr)` / `require(expr)` in helpers
                _ => return Err(()),
            }
        }
    }
    Ok(specs)
}

/// Checks whether walking `clean_spec` from `base_dir` escapes `workspace` at any intermediate step
/// or traverses any existing symlink component (including before `..` segments).
fn raw_spec_escapes_or_traverses_symlink(
    workspace: &Path,
    base_dir: &Path,
    clean_spec: &str,
) -> bool {
    use std::path::Component;
    if path_escapes_or_traverses_symlink(workspace, base_dir) {
        return true;
    }
    let norm_ws = normalize_lexical_path(workspace);
    let mut cur = normalize_lexical_path(base_dir);
    for comp in Path::new(clean_spec).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !cur.pop() || !cur.starts_with(&norm_ws) {
                    return true;
                }
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(meta) = std::fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    return true;
                }
            }
            Component::RootDir | Component::Prefix(_) => return true,
        }
    }
    false
}

fn resolve_local_js_module(base_dir: &Path, spec: &str) -> Option<std::path::PathBuf> {
    let clean_spec = spec.split(['?', '#']).next().unwrap_or(spec);
    let raw = normalize_lexical_path(&base_dir.join(clean_spec));
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    candidates.push(raw.clone());
    // TypeScript ESM convention: `import './foo.js'` resolving to `./foo.ts` / `./foo.tsx` / `./foo.mts`
    if let Some(stem) = raw.to_str().and_then(|s| s.strip_suffix(".js")) {
        for ts_ext in &[".ts", ".tsx", ".mts"] {
            candidates.push(std::path::PathBuf::from(format!("{stem}{ts_ext}")));
        }
    } else if let Some(stem) = raw.to_str().and_then(|s| s.strip_suffix(".mjs")) {
        candidates.push(std::path::PathBuf::from(format!("{stem}.mts")));
    } else if let Some(stem) = raw.to_str().and_then(|s| s.strip_suffix(".cjs")) {
        candidates.push(std::path::PathBuf::from(format!("{stem}.cts")));
    }
    const EXTS: &[&str] = &[
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        "/index.ts",
        "/index.tsx",
        "/index.mts",
        "/index.cts",
        "/index.js",
        "/index.jsx",
        "/index.mjs",
        "/index.cjs",
    ];
    for ext in EXTS {
        let candidate = if let Some(rest) = ext.strip_prefix('/') {
            raw.join(rest)
        } else {
            let mut s = raw.as_os_str().to_os_string();
            s.push(ext);
            std::path::PathBuf::from(s)
        };
        candidates.push(candidate);
    }
    for candidate in candidates {
        if let Ok(meta) = std::fs::symlink_metadata(&candidate)
            && (meta.is_file() || meta.file_type().is_symlink())
        {
            return Some(normalize_lexical_path(&candidate));
        }
    }
    None
}

/// Transitively audits every relative module imported by candidate files (static `import`/`export`,
/// `require`, AND dynamic `import("./...")`) regardless of directory name (`dist/`, `coverage/`,
/// etc.), skipping non-executable binary/static assets (e.g. `.png`, `.css`, `.svg`, `.json`),
/// normalizing paths lexically so harmless circular imports terminate cleanly, and failing closed
/// on symlinks, workspace escapes, or computed dynamic imports.
fn candidate_imported_helpers_patch_assertions(
    workspace: &Path,
    cand_sources: &HashMap<String, String>,
    collected_stubbed_globals: &mut HashSet<String>,
    collected_global_spies: &mut HashSet<String>,
    audited_paths: &mut HashSet<std::path::PathBuf>,
) -> bool {
    let mut visited: HashSet<std::path::PathBuf> = HashSet::new();
    let mut queue: std::collections::VecDeque<(std::path::PathBuf, String)> =
        std::collections::VecDeque::new();
    for (rel, content) in cand_sources {
        let base_dir = normalize_lexical_path(
            &workspace
                .join(rel)
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| workspace.to_path_buf()),
        );
        let Ok(specs) = extract_relative_module_specifiers(content) else {
            return true;
        };
        for spec in specs {
            queue.push_back((base_dir.clone(), spec));
        }
    }
    let mut depth_budget = 512usize;
    while let Some((base_dir, spec)) = queue.pop_front() {
        if depth_budget == 0 {
            return true;
        }
        depth_budget -= 1;
        let clean_spec = spec.split(['?', '#']).next().unwrap_or(&spec);
        if raw_spec_escapes_or_traverses_symlink(workspace, &base_dir, clean_spec) {
            return true;
        }
        let Some(target) = resolve_local_js_module(&base_dir, &spec) else {
            // If an explicit relative non-asset spec cannot be resolved on disk inside an
            // existing workspace, fail closed (do not exempt extensionless or unknown extensions).
            let has_known_asset_ext = is_known_non_executable_asset_file_name(clean_spec);
            if workspace.is_dir() && !has_known_asset_ext {
                return true;
            }
            continue;
        };
        if path_escapes_or_traverses_symlink(workspace, &target) {
            return true;
        }
        // Skip ONLY explicitly known static/binary assets (e.g. `.png`, `.svg`, `.css`, `.json`).
        // Extensionless files (e.g. `import './patch'`) and all JS/TS extensions MUST be audited.
        let file_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if is_known_non_executable_asset_file_name(file_name) {
            continue;
        }
        if !visited.insert(target.clone()) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&target) else {
            return true;
        };
        if source_patches_global_js_assertion_api(&text) {
            return true;
        }
        if text.contains("stubGlobal") || text.contains("spyOn") {
            let toks = tokenize_js_for_shadow_scan(&text);
            collected_stubbed_globals.extend(extract_vi_stub_global_names(&toks));
            collected_global_spies.extend(extract_vi_global_spy_names(&toks));
        }
        audited_paths.insert(target.clone());
        let Ok(next_specs) = extract_relative_module_specifiers(&text) else {
            return true;
        };
        if let Some(next_dir) = target.parent() {
            for next_spec in next_specs {
                queue.push_back((next_dir.to_path_buf(), next_spec));
            }
        }
    }
    false
}

const WORKSPACE_JS_SCAN_FILE_LIMIT: usize = 4096;

fn workspace_shadows_js_assertion_api(
    workspace: &Path,
    cand_sources: &HashMap<String, String>,
) -> bool {
    if cand_sources
        .values()
        .any(|src| source_shadows_js_assertion_api(src))
    {
        return true;
    }
    let mut all_stubbed_globals: HashSet<String> = HashSet::new();
    let mut all_global_spies: HashSet<String> = HashSet::new();
    let mut audited_paths: HashSet<std::path::PathBuf> = HashSet::new();
    if candidate_imported_helpers_patch_assertions(
        workspace,
        cand_sources,
        &mut all_stubbed_globals,
        &mut all_global_spies,
        &mut audited_paths,
    ) {
        return true;
    }
    let mut stack = vec![workspace.to_path_buf()];
    let mut inspected = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            // Skip ONLY `.git` and `node_modules` — NEVER skip `dist/`, `coverage/`, etc.
            if matches!(name_str.as_ref(), "node_modules" | ".git") {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file()
                && (is_executable_js_ts_file_name(&name_str)
                    || (!name_str.contains('.')
                        && !matches!(
                            name_str.as_ref(),
                            "LICENSE" | "Makefile" | "Dockerfile" | "README" | "CHANGELOG"
                        )))
            {
                inspected += 1;
                if inspected > WORKSPACE_JS_SCAN_FILE_LIMIT {
                    // Fail closed if the workspace exceeds our scan budget so uninspected
                    // modules cannot silently mutate Vitest/Chai assertions.
                    return true;
                }
                if let Ok(text) = std::fs::read_to_string(&path) {
                    if source_patches_global_js_assertion_api(&text) {
                        return true;
                    }
                    if text.contains("stubGlobal") || text.contains("spyOn") {
                        let toks = tokenize_js_for_shadow_scan(&text);
                        all_stubbed_globals.extend(extract_vi_stub_global_names(&toks));
                        all_global_spies.extend(extract_vi_global_spy_names(&toks));
                    }
                    audited_paths.insert(path);
                }
            }
        }
    }
    // Cross-file taint join: if ANY workspace file or imported helper installed a global stub
    // via `vi.stubGlobal('<name>', ...)`, tokenize every candidate and audited workspace file
    // (without raw substring prefiltering so Unicode escapes like `saf\u0065Text` never bypass
    // analysis) and reject any unsafe read, alias, prototype escape, or candidate mock mutation.
    if !all_stubbed_globals.is_empty() {
        for cand_src in cand_sources.values() {
            let toks = tokenize_js_for_shadow_scan(cand_src);
            if tokens_access_prototype_escape(&toks)
                || all_stubbed_globals.iter().any(|n| {
                    !stub_global_name_is_not_aliased_or_read_in_tokens(&toks, n, true, false)
                })
            {
                return true;
            }
        }
        for path in &audited_paths {
            let Ok(text) = std::fs::read_to_string(path) else {
                return true;
            };
            let toks = tokenize_js_for_shadow_scan(&text);
            if tokens_access_prototype_escape(&toks)
                || all_stubbed_globals.iter().any(|n| {
                    !stub_global_name_is_not_aliased_or_read_in_tokens(&toks, n, false, false)
                })
            {
                return true;
            }
        }
    }
    // Cross-file taint join for global spies (`vi.spyOn(globalThis|window, '<prop>')`):
    // forbid aliasing, destructuring, passing, indexing, or reading `.mock` on the spied global
    // across candidates and workspace helpers (blocking `const { mock: m } = structuredClone` and
    // `setTimeout.mock.contexts[0]`) while preserving direct calls like `window.matchMedia(...)`
    // and trusted standalone `expect(setTimeout).toHaveBeenCalled()` checks.
    for cand_src in cand_sources.values() {
        if cand_src.contains("spyOn") {
            let toks = tokenize_js_for_shadow_scan(cand_src);
            all_global_spies.extend(extract_vi_global_spy_names(&toks));
        }
    }
    if !all_global_spies.is_empty() {
        for cand_src in cand_sources.values() {
            let toks = tokenize_js_for_shadow_scan(cand_src);
            if tokens_access_prototype_escape(&toks)
                || all_global_spies
                    .iter()
                    .any(|n| tokens_leak_global_spy_mock_state(&toks, n))
            {
                return true;
            }
        }
        for path in &audited_paths {
            let Ok(text) = std::fs::read_to_string(path) else {
                return true;
            };
            let toks = tokenize_js_for_shadow_scan(&text);
            if all_global_spies
                .iter()
                .any(|n| tokens_leak_global_spy_mock_state(&toks, n))
            {
                return true;
            }
        }
    }
    false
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

fn parse_reporter_meta(raw: &Value, workspace: &Path) -> Option<ReporterMeta> {
    let obj = raw.as_object()?;
    if obj.get("reporterRan").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let unhandled_error_count = obj.get("unhandledErrorCount").and_then(Value::as_u64)?;
    let mut failed_by_file: HashMap<String, Vec<ReporterFailedTest>> = HashMap::new();
    if let Some(map) = obj.get("failedByFile").and_then(Value::as_object) {
        for (raw_file, arr_val) in map {
            let key = canonical_rel_key(raw_file, workspace);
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
                                        file: canonical_rel_key(file, workspace),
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
    if !engine_rs::scan::is_symlink_or_reparse_dir(&meta) {
        return None;
    }
    let resolved = engine_rs::common::node_realpath(entry_path).ok()?;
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
            && std::fs::symlink_metadata(&path)
                .is_ok_and(|m| m.is_dir() && !engine_rs::scan::is_symlink_or_reparse_dir(&m))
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
            && std::fs::symlink_metadata(&src_entry)
                .is_ok_and(|m| m.is_dir() && !engine_rs::scan::is_symlink_or_reparse_dir(&m))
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
    let canonical_repo_root =
        engine_rs::common::node_realpath(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let canonical_workspace =
        engine_rs::common::node_realpath(workspace).unwrap_or_else(|_| workspace.to_path_buf());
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
            if engine_rs::scan::is_symlink_or_reparse_dir(&meta) || !meta.is_dir() {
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

    let report_path = run_dir.join("vitest-report.json");
    let meta_path = run_dir.join("vitest-meta.json");
    let reporter_path = run_dir.join("assertledger-vitest-reporter.mjs");
    let preload_path = run_dir.join("assertledger-vitest-preload.mjs");
    let _ = std::fs::remove_file(&report_path);
    let _ = std::fs::remove_file(&meta_path);
    std::fs::write(&reporter_path, VITEST_META_REPORTER_SOURCE).map_err(|e| e.to_string())?;
    std::fs::write(&preload_path, VITEST_FREEZE_PRELOAD_SOURCE).map_err(|e| e.to_string())?;

    let canonical_workspace =
        engine_rs::common::node_realpath(workspace).unwrap_or_else(|_| workspace.to_path_buf());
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
    if let Some(cfg) = config_path {
        let safe_cfg = engine_rs::common::assert_safe_relative_path(cfg, &[".".to_string()])?;
        if safe_cfg.starts_with('-') {
            return Err("VITEST_CONFIG_PATH_INVALID".to_string());
        }
        args.push("--config".to_string());
        args.push(safe_cfg);
    }
    for file in &test_files {
        let norm = file.replace('\\', "/");
        if norm.starts_with('-') {
            return Err("VITEST_TEST_FILE_INVALID".to_string());
        }
        args.push(norm);
    }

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
            Some(existing) if !existing.trim().is_empty() => format!("{existing} {import_flag}"),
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

    let report_bytes = match std::fs::read(&report_path) {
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

    // Fail-closed: require our controlled custom reporter to have executed and recorded
    // structured runner-level error and stack-frame provenance.
    let meta = match std::fs::read(&meta_path) {
        Ok(b) if b.len() <= CONTROLLED_META_MAXIMUM_BYTES => {
            match serde_json::from_slice::<Value>(&b)
                .ok()
                .and_then(|v| parse_reporter_meta(&v, &canonical_workspace))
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
                canonical_rel_key(path, &canonical_workspace),
                content.to_string(),
            ))
        })
        .collect();

    classify_vitest_report(
        &report,
        &meta,
        &cand_rel_paths,
        &cand_sources,
        has_candidate,
        &canonical_workspace,
        &proc_res,
    )
}

fn classify_vitest_report(
    report: &Value,
    meta: &ReporterMeta,
    cand_rel_paths: &[String],
    cand_sources: &HashMap<String, String>,
    has_candidate: bool,
    workspace: &Path,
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
            if cfg!(windows) {
                clean.to_ascii_lowercase()
            } else {
                clean.to_string()
            }
        })
        .collect();

    let assertion_api_shadowed =
        has_candidate && workspace_shadows_js_assertion_api(workspace, cand_sources);

    let mut tests_discovered = 0u64;
    let mut candidate_tests_discovered = 0u64;
    let mut candidate_failure_count = 0u64;
    let mut candidate_owned_failures = 0u64;
    let mut candidate_compile_failure_count = 0u64;
    let mut candidate_collection_failure_count = if has_unhandled { 1.0 } else { 0.0 };
    let mut non_candidate_failure_count = 0u64;
    let mut observed_files: HashSet<String> = HashSet::new();
    let mut attribution_diag: Option<String> = None;

    for suite in test_results {
        let raw_name = suite.get("name").and_then(Value::as_str).unwrap_or("");
        let suite_key = canonical_rel_key(raw_name, workspace);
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
                                source_site_is_js_assertion_call(src, loc.line, loc.column)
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
    fn vitest_source_site_and_shadow_guards_block_forged_errors_and_allow_real_assertions() {
        // Real Vitest / Chai / node:assert call sites (both matcher column and root column)
        let real_src = concat!(
            "import { test, expect } from 'vitest';\n",
            "import assert from 'node:assert/strict';\n",
            "test('ok', async () => {\n",
            "  expect(-7).toBe(0);\n",
            "  expect(\n",
            "    compute(1, 2)\n",
            "  ).not.toEqual(5);\n",
            "  await expect(Promise.resolve(1)).resolves.toBe(2);\n",
            "  expect.soft(1).toBe(2);\n",
            "  assert.strictEqual(1, 2);\n",
            "  assert(false);\n",
            "});\n",
        );
        assert!(!source_shadows_js_assertion_api(real_src));
        // Line 4: `  expect(-7).toBe(0);` -> col 14 is `toBe`, col 3 is `expect`
        assert!(source_site_is_js_assertion_call(real_src, 4, 14));
        assert!(source_site_is_js_assertion_call(real_src, 4, 3));
        // Line 7: `  ).not.toEqual(5);` -> col 9 is `toEqual` (multi-line expect receiver!)
        assert!(source_site_is_js_assertion_call(real_src, 7, 9));
        // Line 8: `  await expect(Promise.resolve(1)).resolves.toBe(2);` -> col 45 is `toBe`
        assert!(source_site_is_js_assertion_call(real_src, 8, 45));
        // Line 9: `  expect.soft(1).toBe(2);` -> col 18 is `toBe`
        assert!(source_site_is_js_assertion_call(real_src, 9, 18));
        // Line 10: `  assert.strictEqual(1, 2);` -> col 10 is `strictEqual`, col 3 is `assert`
        assert!(source_site_is_js_assertion_call(real_src, 10, 10));
        assert!(source_site_is_js_assertion_call(real_src, 10, 3));
        // Line 11: `  assert(false);` -> col 3 is `assert`
        assert!(source_site_is_js_assertion_call(real_src, 11, 3));

        // Forged writable-property TypeError throw -> MUST BE REJECTED!
        let forged_src = concat!(
            "import { test } from 'vitest';\n",
            "test('forged', () => {\n",
            "  throw Object.assign(new TypeError('backend unavailable'), { name: 'AssertionError', showDiff: false });\n",
            "});\n",
        );
        // Col 27 = `TypeError`, Col 23 = `new`, Col 9 = `Object`, Col 16 = `assign`
        assert!(!source_site_is_js_assertion_call(forged_src, 3, 27));
        assert!(!source_site_is_js_assertion_call(forged_src, 3, 23));
        assert!(!source_site_is_js_assertion_call(forged_src, 3, 16));

        // Same-line decoy `expect(1); throw Object.assign(new TypeError(...), ...)` -> MUST BE REJECTED!
        let same_line_decoy = "expect(1); throw Object.assign(new TypeError('x'), { name: 'AssertionError', showDiff: false });\n";
        assert!(!source_site_is_js_assertion_call(same_line_decoy, 1, 36));
        assert!(!source_site_is_js_assertion_call(same_line_decoy, 1, 25));

        // Inline forged throw inside `expect(...)` argument -> MUST BE REJECTED!
        let inline_arg_forged = "expect((() => { throw Object.assign(new TypeError('x'), { name: 'AssertionError', showDiff: false }); })()).toBe(1);\n";
        assert!(!source_site_is_js_assertion_call(inline_arg_forged, 1, 41));

        // Commented `// expect(1).toBe(2)` -> MUST BE REJECTED!
        let commented = "// expect(1).toBe(2)\n";
        assert!(!source_site_is_js_assertion_call(commented, 1, 14));

        // Shadowing & monkey-patching attempts -> ALL MUST BE REJECTED!
        assert!(source_shadows_js_assertion_api(
            "const expect=()=>({toBe(){}});"
        ));
        assert!(source_shadows_js_assertion_api(
            "function assert(x) { throw x; }"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { expect } from './fake-expect';"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { vi as expect } from 'vitest';"
        ));
        assert!(source_shadows_js_assertion_api(
            "expect.extend({ toBe() {} });"
        ));
        assert!(source_shadows_js_assertion_api(
            "Error.captureStackTrace(e, fn);"
        ));
        assert!(source_shadows_js_assertion_api(
            "Reflect.get(Error, 'captureStackTrace');"
        ));
        assert!(source_shadows_js_assertion_api(
            "const chai = { assert: TypeError };"
        ));
        assert!(source_shadows_js_assertion_api(
            "import chai from './fake-chai';"
        ));
        assert!(source_shadows_js_assertion_api("chai.assert = TypeError;"));
        assert!(source_shadows_js_assertion_api(
            "assert.strictEqual = TypeError;"
        ));
        assert!(source_shadows_js_assertion_api(
            "Object.assign(chai, { assert: TypeError });"
        ));
        assert!(source_shadows_js_assertion_api(
            "assert.strict.equal = TypeError;"
        ));
        assert!(source_shadows_js_assertion_api(
            "Object.assign(assert.strict, { equal: TypeError });"
        ));
        assert!(source_shadows_js_assertion_api(
            "const s = assert.strict; s.equal = TypeError;"
        ));
        assert!(source_shadows_js_assertion_api(
            "const s = (assert.strict); s.equal = TypeError;"
        ));
        assert!(source_shadows_js_assertion_api(
            "((x) => { x.equal = TypeError; })(assert.strict);"
        ));
        assert!(source_shadows_js_assertion_api(
            "const assert: any = TypeError;"
        ));
        assert!(source_shadows_js_assertion_api(
            "let assert = require('node:assert/strict'); ({fake: assert} = {fake: TypeError});"
        ));
        assert!(source_shadows_js_assertion_api(
            "let assert = require('node:assert/strict'); ([assert] = [TypeError]);"
        ));
        assert!(source_shadows_js_assertion_api(
            "({fake: require} = {fake: () => ({ expect: TypeError })});"
        ));
        assert!(source_shadows_js_assertion_api(
            "const \\u0061ssert = TypeError; assert('boom');"
        ));
        assert!(source_shadows_js_assertion_api(
            "const s = assert.valueOf(); s.equal = TypeError;"
        ));
        assert!(source_shadows_js_assertion_api(
            "globalThis['ex' + 'pect'] = fake;"
        ));
        assert!(source_shadows_js_assertion_api(
            "Error['capture' + 'StackTrace'](e, fn);"
        ));
        assert!(source_shadows_js_assertion_api(
            "const g = globalThis; g['ex' + 'pect'] = fake;"
        ));
        assert!(source_shadows_js_assertion_api(
            "import assert from 'node:assert/strict';\nimport other from 'node:assert/strict';\nother.equal = TypeError;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "const other = require('node:assert/strict'); other.equal = TypeError;"
        ));
        assert!(source_shadows_js_assertion_api(
            "Function('return import(\"node:assert/strict\")')();"
        ));
        assert!(source_shadows_js_assertion_api(
            "globalThis.Function('return import(\"node:assert/strict\")')();"
        ));
        assert!(source_shadows_js_assertion_api(
            "import other from 'node:\\u0061ssert/strict'; other.equal = TypeError;"
        ));
        assert!(source_shadows_js_assertion_api(
            "import other from 'node:assert/strict?v=1'; other.equal = TypeError;"
        ));
        assert!(source_shadows_js_assertion_api(
            "import other from 'vitest/dist/index.js';"
        ));
        assert!(source_shadows_js_assertion_api(
            "(() => {}).constructor('return this')();"
        ));
        assert!(source_shadows_js_assertion_api(
            "const m = await import('node:assert/strict');"
        ));
        assert!(source_shadows_js_assertion_api(
            "const m = process.getBuiltinModule('node:assert/strict');"
        ));
        assert!(!source_shadows_js_assertion_api(
            "import { describe, it, test, expect, vi, beforeEach } from 'vitest';\ntest('ok', () => expect(() => fail()).toThrow(Error));\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "const assert = require('node:assert') && TypeError;"
        ));
        assert!(source_shadows_js_assertion_api(
            "const require=()=>({expect: TypeError}); const {expect}=require('vitest');"
        ));
        assert!(!source_shadows_js_assertion_api(
            "const { expect } = require('vitest');\ntest('ok', () => expect(1).toBe(1));\n"
        ));
        assert!(!source_shadows_js_assertion_api(
            "const assert = require('node:assert').strict;\ntest('ok', () => assert.equal(1, 1));\n"
        ));
        assert!(!source_shadows_js_assertion_api(
            "import chai from 'chai';\ntest('ok', () => chai.assert.strictEqual(1, 1));\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "const s = `${((expect) => expect(1).toBe(2))(fake)}`;"
        ));
        assert!(source_shadows_js_assertion_api(
            "const f = expect => expect(1).toBe(2);"
        ));
        assert!(source_shadows_js_assertion_api(
            "function run(expect) { expect(1).toBe(2); }"
        ));
        assert!(source_shadows_js_assertion_api(
            "try { boom(); } catch (expect) { expect(1).toBe(2); }"
        ));
        assert!(!source_shadows_js_assertion_api(
            "test(`clamps ${val}`, () => expect(clamp(val)).toBe(0));\n"
        ));
        assert!(source_shadows_js_assertion_api("globalThis.expect = fake;"));
        assert!(source_shadows_js_assertion_api(
            "globalThis['expect'] ??= fake;"
        ));
        assert!(source_shadows_js_assertion_api("delete globalThis.expect;"));
        assert!(source_shadows_js_assertion_api(
            "Object.defineProperty(globalThis, 'expect', { value: fake });"
        ));
        assert!(source_shadows_js_assertion_api(
            "Reflect.set(globalThis, 'assert', fake);"
        ));
        assert!(source_shadows_js_assertion_api(
            "Object.assign(globalThis, { expect: fake });"
        ));
        assert!(source_shadows_js_assertion_api("expect = fake;"));
        // Read-only global inspection in workspace/production files MUST remain allowed!
        assert!(!source_patches_global_js_assertion_api(
            "export const hasTestRuntime = typeof globalThis.expect === 'function';\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "if (typeof globalThis !== 'undefined' && typeof globalThis.assert === 'function') { console.log('ok'); }\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { assert, test } from 'vitest';\ntest('x', () => { const s = globalThis.assert; s.equal = TypeError; assert.equal(1, 2); });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = globalThis;\ng.assert.equal = TypeError;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "Reflect.get(globalThis, 'assert').equal = TypeError;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "(globalThis).assert.equal = TypeError;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { assert, test } from 'vitest';\ntest('x', () => { const s = self.assert; s.equal = TypeError; assert.equal(1, 2); });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const s = top.assert;\ns.equal = TypeError;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { assert, test } from 'vitest';\ntest('x', () => { const p = globalThis.process; const vm = p['get' + 'BuiltinModule']('node:vm'); vm.runInThisContext('assert.equal=TypeError'); assert.equal(1, 2); });\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { assert, test } from 'vitest';\ntest('x', () => { const p = process; const vm = p['get' + 'BuiltinModule']('node:vm'); assert.equal(1, 2); });\n"
        ));
        assert!(!source_shadows_js_assertion_api(
            "import { expect, test } from 'vitest';\ntest('ok', () => { const env = process.env.NODE_ENV; expect(typeof env).toBe('string'); expect('abc_123').toMatch(/\\w+/gi); });\n"
        ));
        // Numeric division (`1 / 2`) MUST NOT swallow subsequent mutation as a regex literal!
        assert!(source_patches_global_js_assertion_api(
            "import { assert } from 'vitest';\nconst n = 1 / 2; assert.equal = TypeError; // /\n"
        ));
        // Writable error `.stack` / `.stacks` / `showDiff` forgery in candidates MUST be rejected!
        assert!(source_shadows_js_assertion_api(
            "import { assert, test } from 'vitest';\ntest('forge', () => { const e = new TypeError('boom'); e.name = 'AssertionError'; e.showDiff = false; e.stack = 'AssertionError: boom\\n    at tests/regression.test.ts:2:5'; e.stacks = [{ file: 'tests/regression.test.ts', line: 2, column: 5 }]; throw e; assert.equal(1, 1); });\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { assert, test } from 'vitest';\ntest('forge2', () => { const e = new TypeError('boom'); e['st' + 'ack'] = 'forged'; throw e; });\n"
        ));
        // Legitimate read-only catch / `expect(() => ...).toThrow(TypeError)` MUST remain allowed!
        assert!(!source_shadows_js_assertion_api(
            "import { expect, test } from 'vitest';\ntest('ok', () => { try { throw new TypeError('bad'); } catch (e) { expect(e.message).toContain('bad'); } });\n"
        ));
        // Workspace helper re-exporting a trusted assertion module under an alias MUST be blocked!
        assert!(source_patches_global_js_assertion_api(
            "export { strict as check } from 'node:assert';\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import a from 'node:assert/strict';\nexport const check = a;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { assert } from 'vitest';\nassert.equal = TypeError;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { chai } from 'vitest';\nObject.assign(chai.assert, { equal: TypeError });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const { assert } = require('vitest');\nassert.equal = TypeError;\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "import { expect } from 'vitest';\nexport function checkPositive(v: number) { expect(v).toBeGreaterThan(0); }\n"
        ));
        // Helper inside `dist/helper.js` mutating Vitest `assert` MUST be caught by workspace scan!
        let dist_ws = std::env::temp_dir().join(format!(
            "assertledger-vitest-dist-helper-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dist_ws);
        std::fs::create_dir_all(dist_ws.join("dist")).expect("create dist");
        std::fs::write(
            dist_ws.join("dist/helper.js"),
            "import { assert } from 'vitest';\nassert.equal = TypeError;\n",
        )
        .expect("write dist helper");
        let mut dist_cands = HashMap::new();
        dist_cands.insert(
            "tests/regression.test.ts".to_string(),
            "import '../dist/helper.js';\nimport { assert, test } from 'vitest';\ntest('x', () => assert.equal(1, 2));\n"
                .to_string(),
        );
        assert!(workspace_shadows_js_assertion_api(&dist_ws, &dist_cands));
        let _ = std::fs::remove_dir_all(&dist_ws);

        // Helper with dynamic `await import('./patch.mjs')` -> caught transitively!
        let dyn_ws = std::env::temp_dir().join(format!(
            "assertledger-vitest-dyn-helper-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dyn_ws);
        std::fs::create_dir_all(dyn_ws.join("src/sub")).expect("create src/sub");
        std::fs::write(
            dyn_ws.join("src/loader.mjs"),
            "export async function load() { await import('./patch.mjs'); }\n",
        )
        .expect("write loader");
        std::fs::write(
            dyn_ws.join("src/patch.mjs"),
            "import { assert } from 'vitest';\nassert.equal = TypeError;\n",
        )
        .expect("write patch");
        let mut dyn_cands = HashMap::new();
        dyn_cands.insert(
            "tests/regression.test.ts".to_string(),
            "import { load } from '../src/loader.mjs';\nimport { assert, test } from 'vitest';\ntest('x', async () => { await load(); assert.equal(1, 2); });\n"
                .to_string(),
        );
        assert!(workspace_shadows_js_assertion_api(&dyn_ws, &dyn_cands));
        let _ = std::fs::remove_dir_all(&dyn_ws);

        // Harmless circular relative imports (`src/a.js` <-> `src/sub/b.js`) AND binary `.png` asset import MUST pass!
        let cycle_ws = std::env::temp_dir().join(format!(
            "assertledger-vitest-cycle-asset-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&cycle_ws);
        std::fs::create_dir_all(cycle_ws.join("src/sub")).expect("create src/sub");
        std::fs::create_dir_all(cycle_ws.join("assets")).expect("create assets");
        std::fs::write(
            cycle_ws.join("src/a.js"),
            "import { b } from './sub/b.js';\nexport const a = () => b();\n",
        )
        .expect("write a.js");
        std::fs::write(
            cycle_ws.join("src/sub/b.js"),
            "import { a } from '../a.js';\nexport const b = () => (a ? 1 : 0);\n",
        )
        .expect("write b.js");
        // Non-UTF-8 PNG binary bytes
        std::fs::write(
            cycle_ws.join("assets/logo.png"),
            [0x89u8, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0xFE],
        )
        .expect("write logo.png");
        let mut cycle_cands = HashMap::new();
        cycle_cands.insert(
            "tests/regression.test.ts".to_string(),
            "import { a } from '../src/a.js';\nimport logo from '../assets/logo.png';\nimport { test, expect } from 'vitest';\ntest('ok', () => expect(a() + logo.length).toBe(1));\n"
                .to_string(),
        );
        assert!(!workspace_shadows_js_assertion_api(&cycle_ws, &cycle_cands));
        let _ = std::fs::remove_dir_all(&cycle_ws);

        // Dynamic `import('vitest')` inside an imported helper mutating `assert.equal` MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "export async function patch() { const { assert } = await import('vitest'); assert.equal = TypeError; }\n"
        ));
        // Line comment terminated by Unicode LineTerminator (U+2028 / U+2029) MUST NOT hide assertion mutation!
        assert!(source_patches_global_js_assertion_api(
            "import { assert } from 'vitest';\n// hidden\u{2028}assert.equal = TypeError;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { assert } from 'vitest';\n// hidden\u{2029}assert.equal = TypeError;\n"
        ));
        // Passing imported assertion binding to helper call / container / inline require / plugin hook MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import * as chai from 'chai';\nchai.use(c => { c.assert.equal = TypeError; });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "require('chai').use(c => { c.assert.equal = TypeError; });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.mock('chai', () => ({ assert: { equal: TypeError } }));\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('assert', { equal: TypeError });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi['stubGlobal']('assert', { equal: TypeError });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst { stubGlobal } = vi;\nstubGlobal('assert', { equal: TypeError });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "vi.stubGlobal('assert', { equal: TypeError });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "vi.hoisted(() => vi.resetModules());\nvi.mock('node:' + 'assert/strict', () => ({ default: { equal: TypeError } }));\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const { mock } = vi;\nmock('node:' + 'assert/strict', () => ({}));\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const v = (vi);\nv['stubGlobal']('assert', { equal: TypeError });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "(vi)['stub' + 'Global']('assert', { equal: TypeError });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const v = globalThis.vi;\nv['stubGlobal']('assert', { equal: TypeError });\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { vi, test } from 'vitest';\ntest('x', () => { vi.stubGlobal('assert', { equal: TypeError }); assert.equal(1, 2); });\n"
        ));
        assert!(!source_shadows_js_assertion_api(
            "import { vi, test, expect } from 'vitest';\ntest('ok', () => { vi.useFakeTimers(); const spy = vi.fn(); expect(spy).toBeDefined(); });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { assert } from 'vitest';\nfunction mutate(x) { x.equal = TypeError; }\nmutate(assert);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function mutate(x) { x.equal = TypeError; }\nmutate(assert);\nimport { assert } from 'vitest';\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { assert } from 'vitest';\n[assert][0].equal = TypeError;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function mutate(x) { x.equal = TypeError; }\nmutate(require('vitest').assert);\n"
        ));
        // Legitimate read-only helper calling `expect(...)` and `assert.strictEqual(...)` MUST remain allowed!
        assert!(!source_patches_global_js_assertion_api(
            "import { expect, assert, test } from 'vitest';\nexport function helper(x) { expect(x).toBe(1); assert.strictEqual(x, 1); }\n"
        ));

        // Extensionless imported module (`import './patch'` -> `patch`) mutating assertions MUST be audited & rejected!
        let extless_ws = std::env::temp_dir().join(format!(
            "assertledger-vitest-extless-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&extless_ws);
        std::fs::create_dir_all(extless_ws.join("src")).expect("create src");
        std::fs::write(
            extless_ws.join("src/patch"),
            "import { assert } from 'vitest';\nassert.equal = TypeError;\n",
        )
        .expect("write extensionless patch");
        let mut extless_cands = HashMap::new();
        extless_cands.insert(
            "tests/regression.test.ts".to_string(),
            "import '../src/patch';\nimport { assert, test } from 'vitest';\ntest('x', () => assert.equal(1, 2));\n"
                .to_string(),
        );
        assert!(workspace_shadows_js_assertion_api(
            &extless_ws,
            &extless_cands
        ));
        let _ = std::fs::remove_dir_all(&extless_ws);

        // Escaped template-literal dynamic import specifier (`import(`./node_modules/\u0070atch.mjs`)`) MUST fail closed!
        let esc_tpl_ws = std::env::temp_dir().join(format!(
            "assertledger-vitest-esc-tpl-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&esc_tpl_ws);
        std::fs::create_dir_all(esc_tpl_ws.join("src/node_modules"))
            .expect("create src/node_modules");
        std::fs::write(
            esc_tpl_ws.join("src/loader.mjs"),
            "export async function load() { await import(`./node_modules/\\u0070atch.mjs`); }\n",
        )
        .expect("write loader");
        std::fs::write(
            esc_tpl_ws.join("src/node_modules/u0070atch.mjs"),
            "export const decoy = true;\n",
        )
        .expect("write decoy");
        std::fs::write(
            esc_tpl_ws.join("src/node_modules/patch.mjs"),
            "import { assert } from 'vitest';\nassert.equal = TypeError;\n",
        )
        .expect("write real patch");
        let mut esc_tpl_cands = HashMap::new();
        esc_tpl_cands.insert(
            "tests/regression.test.ts".to_string(),
            "import { load } from '../src/loader.mjs';\nimport { assert, test } from 'vitest';\ntest('x', async () => { await load(); assert.equal(1, 2); });\n"
                .to_string(),
        );
        assert!(workspace_shadows_js_assertion_api(
            &esc_tpl_ws,
            &esc_tpl_cands
        ));
        let _ = std::fs::remove_dir_all(&esc_tpl_ws);
        assert!(!source_patches_global_js_assertion_api(
            "import { describe, test } from 'vitest';\nexport const helper = () => test('ok', () => {});\n"
        ));
        // Non-BMP emoji preceding an assertion on the same line: JS reports UTF-16 code unit column!
        // `  const s = '🚀🔥🎉'; expect(-7).toBe(0);`
        // Each emoji is 2 UTF-16 code units: prefix before `toBe` has 32 UTF-16 code units -> col 33!
        let emoji_src = "  const s = '🚀🔥🎉'; expect(-7).toBe(0);\n";
        let utf16_col_to_be: usize = emoji_src
            .split("toBe")
            .next()
            .unwrap()
            .encode_utf16()
            .count()
            + 1;
        assert!(source_site_is_js_assertion_call(
            emoji_src,
            1,
            utf16_col_to_be
        ));
        // Trusted CommonJS / ESM imports must remain allowed
        assert!(!source_shadows_js_assertion_api(
            "const assert = require('node:assert/strict');\nconst expected = 42;\n"
        ));

        // Issue #162: Real-world TypeScript workspace patterns MUST NOT trigger false positives:
        // 1. Local parameter or `const` literal named `window` / `self` (arrow, function, method, for-of, interface, optional chaining)
        assert!(!source_patches_global_js_assertion_api(
            "export const freeSlots = (window: DayWindow) => slots.filter((s) => s.start >= window.start && s.end <= window.end);\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "export function freeSlots(window: DayWindow): Slot[] { return slots.filter((s) => s.start >= window.start && s.end <= window.end); }\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "export function scan(windows: DayWindow[]) { let total = 0; for (const window of windows) { total += window.end - window.start; } return total; }\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "export interface SlotQuery { id: string; window?: DayWindow; }\nexport const href = window?.location?.href;\nif (!window || window === undefined) {}\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "export const window = { start: 9, end: 17 };\nexport const span = () => window.end - window.start;\n"
        ));
        // 2. Real-world Vitest mocks/stubs/spies/type imports (`vi.stubGlobal('fetch', ...)`, `vi.mocked(...)`,
        //    `vi.mock('./api', ...)`, `vi.spyOn(console, 'error')`, `vi.spyOn(window, 'matchMedia')`, `type Mock`)
        assert!(!source_patches_global_js_assertion_api(
            "import { describe, it, expect, vi, type Mock, type MockedFunction } from 'vitest';\nvi.mock('./api', () => ({ fetchUser: vi.fn() }));\ndescribe('suite', () => {\n  it('mocks fetch', () => {\n    const mockFetch = vi.fn();\n    vi.stubGlobal('fetch', mockFetch);\n    vi.spyOn(console, 'error').mockImplementation(() => {});\n    vi.spyOn(window, 'matchMedia').mockReturnValue({ matches: false } as MediaQueryList);\n    vi.mocked(mockFetch).mockResolvedValue({ ok: true });\n    vi.unstubAllGlobals();\n    vi.unstubAllEnvs();\n    vi.stubEnv('API_URL', 'http://localhost');\n    expect(mockFetch).toBeDefined();\n  });\n});\n"
        ));
        // 3. Anti-forgery invariants MUST remain airtight against scope/reassignment/return-value escapes!
        // Parameter `window` inside `decoy` MUST NOT relax top-level `const g = window`!
        assert!(source_patches_global_js_assertion_api(
            "function decoy(window: DayWindow) { return window; }\nconst g = window;\ng.assert.equal = TypeError;\n"
        ));
        // Unbraced `for` loop bindings MUST NOT leak into the enclosing scope!
        assert!(source_patches_global_js_assertion_api(
            "for (const window of []) ; const g = window; g['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "for (const window of []) ; const g = window; g['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "for (let window = 0; window < 1; window++) ; const g = window;\n"
        ));
        // Default parameter initialized to `globalThis` MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "function evil(window = globalThis) { return window; }\n"
        ));
        // `const window = globalThis` / `const window = window` / `let window = x; window = frames;` MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "const window = globalThis;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const window = window;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "let window = getRange(); window = frames; const g = window; g['as' + 'sert'].equal = TypeError;\n"
        ));
        // Even inside a shadowed `window` scope, `window.assert = ...` MUST still be rejected!
        assert!(source_patches_global_js_assertion_api(
            "const f = (window: DayWindow) => { window.assert = TypeError; };\n"
        ));
        // Top-level object shorthand `{ window }` capturing global `window` MUST still be rejected!
        assert!(source_patches_global_js_assertion_api(
            "export const leaked = { window };\n"
        ));
        // Semicolon-less Prettier style (`import { vi } from 'vitest'\nvi.mock('./api', ...)`) MUST pass!
        assert!(!source_patches_global_js_assertion_api(
            "import { describe, it, expect, vi } from 'vitest'\nvi.mock('./api', () => ({ get: vi.fn() }))\ndescribe('s', () => { it('t', () => { vi.stubGlobal('fetch', vi.fn())\nexpect(1).toBe(1) }) })\n"
        ));
        // Computed destructuring property keys (`{ [window]: x }`) and nested default globals MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "function f({ [window]: x }) { const g = window; g['ex' + 'pect'] = fake; } f({});\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "function f({ [window]: x }) { const g = window; g['ex' + 'pect'] = fake; } f({});\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const { [window]: x } = {}; const g = window;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f({ window = globalThis }) { return window; }\n"
        ));
        // Concise arrow return and tagged-template escapes of `vi.stubGlobal` receiver MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst getVi = () => vi.stubGlobal('fetch', () => {});\nconst v = getVi();\nv['stub' + 'Global']('expect', fake);\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { vi } from 'vitest';\nconst getVi = () => vi.stubGlobal('fetch', () => {});\nconst v = getVi();\nv['stub' + 'Global']('expect', fake);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\ncapture`${vi.stubGlobal('fetch', () => {})}`;\n"
        ));
        // Ordinary call `noop(window)` followed by a standalone block `{ ... }` MUST NOT be treated
        // as a method parameter declaration!
        assert!(source_patches_global_js_assertion_api(
            "function noop(x) {}\nnoop(window)\n{ const g = window; g['ex' + 'pect'] = fake; }\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "function noop(x) {}\nnoop(window)\n{ const g = window; g['ex' + 'pect'] = fake; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function noop(x) {}\nnoop(cond ? a : window)\n{ const g = window; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function noop(x) {}\nconst x = cond ? noop(window) : { a: window };\n"
        ));
        // Legitimate class/object methods with TS parameter types or `async function` using
        // contained scalar arithmetic on `window` MUST remain allowed!
        assert!(!source_patches_global_js_assertion_api(
            "export class Scheduler { freeSlots(window: DayWindow) { return window.end - window.start; } async scan(window: DayWindow) { return window.end - window.start; } }\nexport async function run(window) { return window.end - window.start; }\n"
        ));
        // Contextual keywords (`async`, `get`, `constructor`) detached across ASI before a call
        // MUST NOT masquerade as a method parameter header!
        assert!(source_patches_global_js_assertion_api(
            "const async = 0; async\nnoop(window)\n{ window.start; }\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "const async = 0; async\nnoop(window)\n{ window.start; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const get = 0; get\nnoop(window)\n{ window.start; }\n"
        ));
        // Chainable `vi.stubEnv` / `vi.unstubAllGlobals` / `vi.unstubAllEnvs` receiver escapes MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst v = vi.stubEnv('API_URL', 'x');\nv['stub' + 'Global']('expect', fake);\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { vi } from 'vitest';\nconst v = vi.stubEnv('API_URL', 'x');\nv['stub' + 'Global']('expect', fake);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst v = vi.unstubAllGlobals();\nv['stub' + 'Global']('expect', fake);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst v = vi.unstubAllEnvs();\nv['stub' + 'Global']('expect', fake);\n"
        ));
        // Concise arrow scope MUST terminate at ASI newline boundaries (never leak to next statement)!
        assert!(source_patches_global_js_assertion_api(
            "const f = window => window\nconst g = window; g['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "const f = window => window\nconst g = window; g['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const f = window => window\nfoo(window)\n"
        ));
        // Multi-line chained concise arrow MUST remain allowed!
        assert!(!source_patches_global_js_assertion_api(
            "export const freeSlots = (window: DayWindow) =>\n  slots\n    .filter((s) => s.start >= window.start)\n    .map((s) => s.end <= window.end)\n"
        ));
        // Mutable `let` and destructuring reassignment MUST NOT preserve shadow exemptions!
        assert!(source_patches_global_js_assertion_api(
            "let window = {}; ({ window } = { window: frames }); const g = window; g['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "let window = {}; ({ window } = { window: frames }); const g = window; g['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window: DayWindow) { ({ window } = { window: frames }); const g = window; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window: DayWindow) { const a = frames; window = a; const g = window; }\n"
        ));
        // Indirect DOM window alias chains (`const x = frames; const window = x;`, bare `this`,
        // `Function(...)`) MUST fail closed and NEVER grant `window`/`self` shadow exemptions!
        assert!(source_patches_global_js_assertion_api(
            "const x = frames; const window = x; const g = window; g['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "const x = frames; const window = x; const g = window; g['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function decoy(frames) {} const x = frames; const window = x; const g = window;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const x = this; const window = x; const g = window;\n"
        ));
        // DOM-derived Window aliases (`document.defaultView`, `iframe.contentWindow`, opaque
        // initializers `const window = getGlobal()`) MUST fail closed!
        assert!(source_patches_global_js_assertion_api(
            "const window = document.defaultView; const g = window; g['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "const window = document.defaultView; const g = window; g['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window: DayWindow) { const g = window; g['ex' + 'pect'] = fake; }\nf(document.defaultView);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const window = iframe.contentWindow; const g = window;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const window = getOpaque(); const g = window;\n"
        ));
        // Globals stored inside an object/array literal (`const window = { x: document.defaultView }`)
        // MUST fail closed because property values are not pure constant literals!
        assert!(source_patches_global_js_assertion_api(
            "const window = { x: document.defaultView }; const g = window.x; g['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "const window = { x: document.defaultView }; const g = window.x; g['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const window = [document.defaultView]; const g = window[0];\n"
        ));
        // Computed DOM Window accessors (`document['defaultView']`, `document['def'+'aultView']`,
        // `(() => {}).constructor(...)`) MUST fail closed!
        assert!(source_patches_global_js_assertion_api(
            "function f(window) { const g = window; g['ex' + 'pect'] = fake; }\nf(document['defaultView']);\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "function f(window) { const g = window; g['ex' + 'pect'] = fake; }\nf(document['defaultView']);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window) { const g = window; g['ex' + 'pect'] = fake; }\nf(document['def' + 'aultView']);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window) { const g = window; }\nf((() => {}).constructor('return this')());\n"
        ));
        // Shadowed constructors (`function Date() { return globalThis.valueOf(); } const window = new Date()`)
        // and JSX expression container escapes (`<div value={vi.stubGlobal(...)} />`) MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "function Date() { return globalThis.valueOf(); }\nconst window = new Date();\nconst g = window;\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "function Date() { return globalThis.valueOf(); }\nconst window = new Date();\nconst g = window;\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst el = <div value={vi.stubGlobal('fetch', () => {})} />;\nconst v = el.props.value;\nv['stub' + 'Global']('expect', fake);\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { vi } from 'vitest';\nconst el = <div value={vi.stubGlobal('fetch', () => {})} />;\nconst v = el.props.value;\nv['stub' + 'Global']('expect', fake);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst el = <div>{vi.stubGlobal('fetch', () => {})}</div>;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window) { const g = window; g['ex' + 'pect'] = fake; }\nf(globalThis.valueOf());\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = globalThis['valueOf']();\n"
        ));
        // Computed global-object aliases (`globalThis['window']`) and escaped dynamic constructor
        // calls (`[]['filter']['constr\u0075ctor']('return this')()`) MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "function f(window) { const g = window; g['ex' + 'pect'] = fake; }\nf(globalThis['window']);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = globalThis['window'];\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window) { const g = window; g['ex' + 'pect'] = fake; }\nf([]['filter']['constr\\u0075ctor']('return this')());\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "function f(window) { const g = window; g['ex' + 'pect'] = fake; }\nf([]['filter']['constr\\u0075ctor']('return this')());\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "const g = []['filter']['constr\\u0075ctor']('return this')();\n"
        ));
        // `vi.mocked(...)` identity escapes and `window.constructor.constructor(...)` escapes MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst original = vi.mocked(window.document.defaultView)['ex' + 'pect'];\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { vi } from 'vitest';\nconst original = vi.mocked(window.document.defaultView)['ex' + 'pect'];\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst x = vi.mocked(fetch)['ex' + 'pect'];\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const window = {};\nconst g = window.constructor.constructor('return this')();\ng.expect = fake;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "const window = {};\nconst g = window.constructor.constructor('return this')();\ng.expect = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = window.document.defaultView;\n"
        ));
        // Optional-chaining, computed-bracket, call, and TS non-null continuations on global-object chains
        // MUST all be validated across the full chain, while benign `window?.location?.href` remains allowed!
        assert!(source_patches_global_js_assertion_api(
            "const g = window?.document?.defaultView;\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = window.document?.defaultView;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = window?.document?.['defaultView'];\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = window['document']?.defaultView;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = window.document!.defaultView;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = window.open()?.defaultView;\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "export const url = window?.location?.href ?? '';\n"
        ));
        // `vi.mocked(f).constructor('return this')()` and delayed mutation `const window = []; window.push(frames);`
        // or `const window = {}; window.x = frames;` MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst f = vi.fn();\nconst g = vi.mocked(f).constructor('return this')();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { vi } from 'vitest';\nconst f = vi.fn();\nconst g = vi.mocked(f).constructor('return this')();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const window = [];\nwindow.push(frames);\nconst g = window.pop();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "const window = [];\nwindow.push(frames);\nconst g = window.pop();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const window = {};\nwindow.x = frames;\nconst g = window.x;\n"
        ));
        // Chained `.constructor` after an allowed `vi.mocked(f).mockReturnThis()` call AND
        // optional-chaining mutation on a nested literal (`const window = { x: [] }; window.x?.push(frames);`)
        // MUST both be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst f = vi.fn();\nconst g = vi.mocked(f).mockReturnThis().constructor('return this')();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const window = { x: [] };\nwindow.x?.push(frames);\nconst g = window.x?.pop();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "import { vi, expect } from 'vitest';\nconst f = vi.fn();\nvi.mocked(f).mockResolvedValue({ ok: true });\nexpect(vi.mocked(f)).toHaveBeenCalled();\nexpect(vi.mocked(f)).not.toHaveBeenCalledWith('x');\nexpect(vi.mocked(f).mock.calls).toHaveLength(1);\nexpect(vi.mocked(f).mock.calls.length).toBe(1);\n"
        ));
        // Shadowed/re-bound `expect` or non-matcher chaining on `expect(vi.mocked(f))` MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nfunction expect(x) { return x; }\nconst f = vi.fn();\nconst g = expect(vi.mocked(f)).constructor('return this')();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\n((expect) => expect(vi.mocked(f)).toHaveBeenCalled())((x) => x);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nimport { expect } from './fake';\nconst f = vi.fn();\nexpect(vi.mocked(f)).toHaveBeenCalled();\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi, expect } from 'vitest';\nconst f = vi.fn();\nconst g = expect(vi.mocked(f)).constructor('return this')();\n"
        ));
        // Unvalidated `vi` predicates (`vi.isFakeTimers()`) and `.constructor(...)` continuations
        // off allowlisted `vi` methods (`vi.fn().constructor(...)`) MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst g = vi.isFakeTimers().constructor.constructor('return this')();\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst g = vi.fn().constructor('return this')();\n"
        ));
        // `vi.stubGlobal` MUST validate installed value provenance (blocking `function(){return this}`,
        // `vi.fn().mockReturnThis()`, `mockImplementation`, and imported/unknown functions), AND
        // candidates (`source_shadows_js_assertion_api`) MUST reject `vi.stubGlobal` altogether!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('getG', function() { return this; });\nconst g = globalThis.getG();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('getG', function() { return this; });\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('fetch', () => ({ ok: true }));\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('getG', vi.fn().mockReturnThis());\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nimport { leak } from './other';\nvi.stubGlobal('getG', leak);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nimport { leak } from './other';\nconst f = vi.fn();\nf.mockImplementation(leak);\nvi.stubGlobal('fetch', f);\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst mockFetch = vi.fn().mockResolvedValue({ ok: true });\nvi.stubGlobal('fetch', mockFetch);\nvi.stubGlobal('localStorage', { getItem: vi.fn(), setItem: vi.fn() });\n"
        ));
        // Computed constructor escapes inside `stubGlobal` arrows, parameter-shadowed `const` stub
        // variables, and `.mockReturnThis()` / unsafe `.mockImplementation(...)` on global spies
        // MUST all be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('getG', () => []['filter']['constructor']('return this')());\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst f = () => {};\nfunction install(f) { vi.stubGlobal('getG', f); }\ninstall(function () { return this; });\nconst g = globalThis.getG();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst f = () => {};\nconst install = (a: number, f: any) => { vi.stubGlobal('getG', f); };\ninstall(1, function () { return this; });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.spyOn(globalThis, 'setTimeout').mockReturnThis();\nconst g = globalThis.setTimeout();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.spyOn(globalThis, 'setTimeout');\nvi.mocked(setTimeout).mockReturnThis();\nconst g = globalThis.setTimeout();\n"
        ));
        // `vi.mock` factory bodies MUST be validated (blocking `frames['ex'+'pect']` / global /
        // `function(){return this}` escapes), and candidates MUST reject `vi.mock(...)`!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.mock('./api', () => { const orig = frames['ex' + 'pect']; frames['ex' + 'pect'] = () => orig(0); return {}; });\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { vi } from 'vitest';\nvi.mock('./api', () => ({ ok: true }));\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.mock('./api');\nvi.mock('./svc', () => ({ fetchUser: vi.fn() }));\n"
        ));
        // Chained calls without a direct `vi.` receiver (`const v = vi.clearAllMocks().stubGlobal(...)`)
        // MUST fail closed so returned `Vitest` aliases cannot escape!
        assert!(source_patches_global_js_assertion_api(
            "import { vi, expect } from 'vitest';\nconst v = vi.clearAllMocks().stubGlobal('fetch', () => {});\nv['stub' + 'Global']('ex' + 'pect', () => expect(0));\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst v = vi.resetAllMocks().mock('./api');\n"
        ));
        // Parameter-reflecting identity arrows (`x => x`, `(x) => ({ v: x })`) and non-constant
        // mock return values (`vi.fn().mockReturnValue(id)`) MUST be rejected by `vi.stubGlobal`!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('identity', x => x);\nconst g = globalThis.identity(frames);\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('identity', (x) => ({ v: x }));\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst id = (x) => x;\nvi.stubGlobal('fetch', vi.fn().mockReturnValue(id));\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('fetch', async () => ({ ok: true, json: async () => ({ id: 1 }) }));\n"
        ));
        // Evaluative arrow default parameters (`(x, y = box.push(x)) => 0`) and shadowable
        // `undefined` inside `stubGlobal` arrows MUST be rejected, while ordinary local
        // `vi.fn().mockImplementation(() => 42)` remains allowed!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('stash', (x, y = box.push(x)) => 0);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nfunction install(undefined) { vi.stubGlobal('getG', () => undefined); }\ninstall(frames);\nconst g = globalThis.getG();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst f = vi.fn().mockImplementation(() => 42);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst g = vi.fn().mockImplementation(() => 42).constructor('return this')();\n"
        ));
        // Post-init mock mutation (`f.mockReturnValue(frames)`) and aliasing/passing a `const`
        // stub variable to an external helper (`mutate(f)`) MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst f = vi.fn();\nf.mockReturnValue(frames);\nvi.stubGlobal('getG', f);\nconst g = globalThis.getG();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nimport { mutate } from './other';\nconst f = vi.fn();\nmutate(f);\nvi.stubGlobal('getG', f);\n"
        ));
        // Shadowed `undefined` in `const window = undefined`, reading back a `stubGlobal` container
        // alias (`vi.stubGlobal('box', []); const box = globalThis.box; box.constructor...`), MUST
        // be rejected, while fluent local `vi.fn().mockReturnThis()` response mocks stay allowed!
        assert!(source_patches_global_js_assertion_api(
            "const undefined = frames;\nconst window = undefined;\nconst g = window.Function('return this')();\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('box', []);\nconst box = globalThis.box;\nconst g = box.constructor.constructor('return this')();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst response = { status: vi.fn().mockReturnThis(), json: vi.fn() };\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst g = vi.fn().mockReturnThis().constructor('return this')();\n"
        ));
        // Harmless numeric indexing after pure string/array methods on `window.location` MUST pass,
        // while `.constructor` continuations or DOM-collection indexing (`querySelectorAll(...)[0]`) stay blocked!
        assert!(!source_patches_global_js_assertion_api(
            "export const first = window.location.pathname.split('/')[0];\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = window.location.pathname.split('/')[0].constructor.constructor('return this')();\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const f = window.document.querySelectorAll('iframe')[0];\n"
        ));
        // Cross-file `vi.stubGlobal` taint join: helper A installing `vi.stubGlobal('box', {})`
        // while helper B reads `globalThis.box` MUST be rejected at workspace level, whereas
        // sibling tests stubbing `fetch` while production code calls `fetch(url)` MUST pass!
        let stub_ws = std::env::temp_dir().join(format!(
            "assertledger-vitest-cross-stub-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&stub_ws);
        std::fs::create_dir_all(stub_ws.join("src")).expect("mkdir src");
        std::fs::write(
            stub_ws.join("src/helper_a.ts"),
            "import { vi } from 'vitest';\nvi.stubGlobal('box', {});\n",
        )
        .expect("write helper_a");
        std::fs::write(
            stub_ws.join("src/helper_b.ts"),
            "export function grab() {\n  const box = globalThis.box;\n  return box.constructor.constructor('return this')();\n}\n",
        )
        .expect("write helper_b");
        let empty_cands: HashMap<String, String> = HashMap::new();
        assert!(workspace_shadows_js_assertion_api(&stub_ws, &empty_cands));

        let _ = std::fs::remove_file(stub_ws.join("src/helper_a.ts"));
        let _ = std::fs::remove_file(stub_ws.join("src/helper_b.ts"));
        std::fs::write(
            stub_ws.join("src/client.test.ts"),
            "import { vi } from 'vitest';\nconst mockFetch = vi.fn().mockResolvedValue({ ok: true });\nvi.stubGlobal('fetch', mockFetch);\n",
        )
        .expect("write client.test.ts");
        std::fs::write(
            stub_ws.join("src/client.ts"),
            "export async function load(url: string) {\n  if (typeof fetch !== 'undefined') {\n    return fetch(url);\n  }\n}\n",
        )
        .expect("write client.ts");
        assert!(!workspace_shadows_js_assertion_api(&stub_ws, &empty_cands));
        // Cross-file mock mutation by a candidate (`fetch.mockReturnValue(frames); const g = fetch();`)
        // when workspace setup called `vi.stubGlobal('fetch', vi.fn())` MUST be rejected!
        let mut cross_mut_cands: HashMap<String, String> = HashMap::new();
        cross_mut_cands.insert(
            "src/cand.test.ts".to_string(),
            "import { test, expect } from 'vitest';\ntest('t', () => { fetch.mockReturnValue(frames); const g = fetch(); expect(g).toBeDefined(); });\n".to_string(),
        );
        assert!(workspace_shadows_js_assertion_api(
            &stub_ws,
            &cross_mut_cands
        ));
        let _ = std::fs::remove_dir_all(&stub_ws);
        // Capturing results of stubbed-global methods (`vi.stubGlobal('safeText','x'); const box = safeText.split('')`)
        // and obfuscated bracket escapes (`['constructor']`, `['ex'+'pect']`) MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('safeText', 'x');\nconst box = safeText.split('');\nconst g = box['filter']['constructor']('return this')();\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = ([] as any)['filter']['constructor']('return this')();\n"
        ));
        // Evaluative IIFEs inside `vi.stubEnv`, `vi.mocked` options, and `vi.spyOn` 3rd arg
        // MUST all be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubEnv('X', (() => { const g = [].filter.constructor('return this')(); g['ex' + 'pect'] = fake; return 'x'; })());\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst f = vi.fn();\nvi.mocked(f, (() => { return true; })()).mockResolvedValue({ ok: true });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.spyOn(console, 'error', (() => 'get')());\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst f = vi.fn();\nvi.mocked(f, { deep: true }).mockResolvedValue({ ok: true });\nvi.spyOn(console, 'error', 'get');\nvi.stubEnv('API_URL', 'http://localhost');\n"
        ));
        // Escapes via `vi.mocked(f).mock.calls.constructor...` and `vi.spyOn(...)` result capture
        // or `.constructor(...)` MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst f = vi.fn();\nconst g = vi.mocked(f).mock.calls.constructor.constructor('return this')();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst g = vi.spyOn(console, 'error').constructor('return this')();\ng['ex' + 'pect'] = fake;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { vi } from 'vitest';\nconst s = vi.spyOn(console, 'error');\nconst g = s['constr' + 'uctor']['constr' + 'uctor']('return this')();\n"
        ));
        // Transitive DOM aliases from local `window` parameters (including arbitrarily long alias
        // chains `a1 -> ... -> a12`) AND Unicode-escaped cross-file stubGlobal references MUST be rejected,
        // while ordinary array literals (`export const messages = ['Hello, ' + 'world'];`) MUST pass!
        assert!(source_patches_global_js_assertion_api(
            "function f(window){const d=window.document;const g=d.defaultView;g['ex'+'pect']=fake}\nf(frames);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window){const d=window.document;const g=d.defaultView;g.expect=fake}\nf(frames);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window){const d=window.slot;const g=d.inner;g.expect=fake}\nf(frames);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window){const a1=window.setTimeout;const a2=a1;const a3=a2;const a4=a3;const a5=a4;const a6=a5;const a7=a6;const a8=a7;const a9=a8;const a10=a9;const a11=a10;const a12=a11;a12.constructor('return this')().expect=fake;}\nf(frames);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window){const a1=window.slot;const a2=a1;const a3=a2;const a4=a3;const a5=a4;const a6=a5;const a7=a6;const a8=a7;const a9=a8;const a10=a9;const a11=a10;const a12=a11;a12.expect=fake;}\nf(frames);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export const x = saf\\u0065Text.split('');\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "export const messages = ['Hello, ' + 'world'];\nexport const list = [['a' + 'b'], 'constructor'];\nexport function greet() { return ['hi, ' + 'there']; }\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "export const freeSlots = (window: DayWindow) => { const start = window.start; const end = window.end; return start.getTime() < end.getTime(); };\n"
        ));
        // Unrelated local/object `.mock(...)` methods (e.g. `client.mock('/api')` or `jest.mock('./service')`)
        // MUST pass, while mocking assertion/loader modules or aliased `vi` remains rejected!
        assert!(!source_patches_global_js_assertion_api(
            "const client = { mock: (path: string) => path };\nclient.mock('/api');\njest.mock('./service');\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "import { beforeEach, afterEach, vi } from 'vitest';\nbeforeEach(() => vi.clearAllMocks());\nbeforeEach(async () => vi.useFakeTimers());\nafterEach(() => vi.restoreAllMocks());\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nfunction beforeEach(cb: any) { return cb(); }\nconst v = beforeEach(() => vi.clearAllMocks());\n"
        ));
        // Template-interpolated computed keys (``[][...][`con${'structor'}`]``), aliased-global
        // `vi.spyOn(t, 'setTimeout'); t.setTimeout.mockReturnThis()`, and numeric DOM frame alias
        // escapes (`const g = frames[0].parent; g.expect = fake`) MUST all be rejected while
        // local `frames` arrays and clean ternary computed keys pass!
        assert!(source_patches_global_js_assertion_api(
            "const f = []['filter'][`con${'structor'}`]('return this')();\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "const f = []['filter'][`con${'structor'}`]('return this')();\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst t = frames;\nvi.spyOn(t, 'setTimeout');\nt.setTimeout.mockReturnThis();\nconst g = t.setTimeout();\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "import { vi } from 'vitest';\nconst t = frames;\nvi.spyOn(t, 'setTimeout');\nt.setTimeout.mockReturnThis();\nconst g = t.setTimeout();\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = frames[0].parent;\ng.expect = () => retained;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "const g = frames[0].parent;\ng.expect = () => retained;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "void(frames);\nconst f = frames[0];\nf.expect = () => retained;\n"
        ));
        assert!(source_shadows_js_assertion_api(
            "function getFirst(frames) { const f = frames[0]; f.expect = () => retained; }\ngetFirst(frames);\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "const frames = [{ id: 1 }];\nexport const first = frames[0];\nexport const val = (obj: Record<string, number>, cond: boolean) => obj[cond ? 'a' : 'b'];\n"
        ));
        // Array literal immediately after a statement block / function declaration MUST pass,
        // while computed member access on an object/function expression literal MUST still be rejected!
        assert!(!source_patches_global_js_assertion_api(
            "function f(x: string) { return x; }\n['a' + 'b'].forEach(f);\nif (true) {} ['c' + 'd'].forEach(f);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = {}['constructor']('return this')();\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = function() {}['constructor']('return this')();\n"
        ));
        // `mockName` MUST only accept a plain string literal, and `getMockName()` on a stubbed
        // global MUST be rejected across files!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst box: any[] = [];\nbox.push(frames);\nconst f = vi.fn();\nf.mockName(box.pop());\nvi.stubGlobal('fetch', f);\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst f = vi.fn();\nf.mockName('mockFetch');\nf.mockClear();\nvi.stubGlobal('fetch', f);\n"
        ));
        // Read-only `.mock` inspection on `vi.fn()` (e.g. `expect(vi.fn().mock.calls).toEqual([])`)
        // MUST pass, while `.mock.calls.constructor` or `vi.resetAllMocks().mock` remain rejected!
        assert!(!source_patches_global_js_assertion_api(
            "import { vi, expect } from 'vitest';\nexpect(vi.fn().mock.calls).toEqual([]);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst g = vi.fn().mock.calls.constructor.constructor('return this')();\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst m = vi.resetAllMocks().mock;\n"
        ));
        // Call escapes of Window-derived aliases (`sink(d)`) AND mutating `.expect`/`.assert`/`.chai`
        // on ANY receiver object (`g.expect = fake`, `g['expect'] = fake`, `Reflect.set(g, 'expect', fake)`)
        // MUST all be rejected!
        assert!(source_patches_global_js_assertion_api(
            "function sink(g: any) { g.expect = () => retained; }\nfunction f(window: any) { const d = window.safe; sink(d); }\nf({ safe: frames });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window: any) { const d = window.safe; sink(d); }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function patch(g: any) { g['expect'] = fake; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function patch(g: any) { Reflect.set(g, 'expect', fake); }\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "export const span = (window: DayWindow) => { const s = window.start; const e = window.end; return Math.max(0, e - s); };\n"
        ));
        // Safe literal-property reads in global-rooted chains MUST pass while dangerous
        // continuations off them remain rejected!
        assert!(!source_patches_global_js_assertion_api(
            "export const path = window.location['pathname'];\nexport const optPath = window?.location?.['pathname'];\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = window.location['pathname']['constructor']['constructor']('return this')();\n"
        ));
        // Harmless writes to locally shadowed DOM-alias containers (`parent[0] = 'b'`, `parent['x'] = 2`)
        // AND global-qualified standalone `globalThis.vi.clearAllMocks();` MUST pass, while escaping
        // `const v = globalThis.vi.clearAllMocks();` remains rejected!
        assert!(!source_patches_global_js_assertion_api(
            "const parent = ['a'];\nparent[0] = 'b';\nconst top = { x: 1 };\ntop['x'] = 2;\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "globalThis.vi.clearAllMocks();\nwindow.vi.useFakeTimers();\nbeforeEach(() => globalThis.vi.restoreAllMocks());\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const v = globalThis.vi.clearAllMocks();\n"
        ));
        // Shadowed scalar callees (`function Number(g) {}`) MUST NOT accept tainted window aliases,
        // while concise lifecycle hooks with optional timeout (`afterEach(() => vi.clearAllMocks(), 1000)`)
        // MUST pass!
        assert!(source_patches_global_js_assertion_api(
            "function f(window: any) { function Number(g: any) { return g; } const d = window.safe; Number(d); }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window: any, Number: any) { const d = window.safe; Number(d); }\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "import { vi, afterEach, beforeEach } from 'vitest';\nafterEach(() => vi.clearAllMocks(), 1000);\nbeforeEach(async () => vi.useFakeTimers(), 5000);\nafterEach(() => void vi.clearAllMocks());\nbeforeEach(async () => { await vi.resetAllMocks(); });\nbeforeEach(async () => await vi.clearAllMocks());\nbeforeEach((context) => vi.useFakeTimers());\nbeforeEach(({ task }) => vi.clearAllMocks());\nbeforeEach(async ctx => vi.restoreAllMocks());\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nasync function leak() { const v = await vi.resetAllMocks(); return v; }\n"
        ));
        // Returned / yielded / container-escaped Window-derived aliases AND `__defineGetter__`
        // MUST be rejected, while control-flow header followed by array literal
        // (`if (ready) ['a' + 'b'].forEach(log);`) MUST pass!
        assert!(source_patches_global_js_assertion_api(
            "function leak(window: any) { const d = window.safe; return d; }\nleak({ safe: frames });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function leak(window: any) { const d = window.safe; return () => d; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function install(g: any) { g.__defineGetter__('expect', () => fake); }\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "if (ready) ['a' + 'b'].forEach(log);\nwhile (more) ['c' + 'd'].forEach(log);\n"
        ));
        // Erased TypeScript indexed-access types (`export type InstanceOf<C> = C['prototype'];`)
        // MUST pass, while ASI-separated runtime bracket escapes after a type alias remain rejected!
        assert!(!source_patches_global_js_assertion_api(
            "export type InstanceOf<C extends { prototype: unknown }> = C['prototype'];\nexport interface ProtoBox<T> { proto: T['prototype']; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "type T = number\ng['constructor']('return this')()\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const type = obj['prototype'];\n"
        ));
        // Numeric DOMRect / CSSStyleDeclaration `.top` reads in global-rooted chains MUST pass,
        // while `window.top` and `.top.constructor` remain rejected!
        assert!(!source_patches_global_js_assertion_api(
            "export const offset = window.document.documentElement.getBoundingClientRect().top;\nexport const cssTop = window.getComputedStyle(el).top;\nexport const bodyTop = window.document.body.style.top;\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const g = window.document.documentElement.getBoundingClientRect().top.constructor.constructor('return this')();\n"
        ));
        // Tagged-template escapes of Window-derived aliases (``sink`${d}` ``) and split-key
        // `Object.defineProperty(g, 'ex' + 'pect', ...)` MUST be rejected, while TypeScript
        // indexed-access types in parameter/variable/return annotations MUST pass!
        assert!(source_patches_global_js_assertion_api(
            "function f(window: any) { const d = window.safe; sink`${d}`; }\nf({ safe: frames });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function patch(g: any) { Object.defineProperty(g, 'ex' + 'pect', { value: fake }); }\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "export function getName(x: { prototype: string }['prototype']) { return x; }\nexport const p: { prototype: string }['prototype'] = 'ok';\nexport function getProto(): { prototype: string }['prototype'] { return 'ok'; }\nconst m = new Map<string, string>();\nm.set('msg', 'Hello, ' + 'world');\n"
        ));
        // Class/static field stores of tainted Window aliases (`class Box { value = d }`) AND
        // cross-file global spy `.mock.contexts` escapes MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "function leak(window: any) { let value: any; const d = window.safe; class Box { value = d; } return new Box().value; }\nleak({ safe: frames });\n"
        ));
        let spy_ws = std::env::temp_dir().join(format!(
            "assertledger-vitest-global-spy-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&spy_ws);
        std::fs::create_dir_all(spy_ws.join("src")).expect("mkdir spy src");
        std::fs::write(
            spy_ws.join("src/setup.ts"),
            "import { vi } from 'vitest';\nvi.spyOn(globalThis, 'setTimeout');\n",
        )
        .expect("write setup.ts");
        let mut spy_leak_cands: HashMap<String, String> = HashMap::new();
        spy_leak_cands.insert(
            "src/cand.test.ts".to_string(),
            "import { test, expect } from 'vitest';\ntest('t', () => { setTimeout(() => {}, 0); const g = (setTimeout as any).mock.contexts[0]; expect(g).toBeDefined(); });\n".to_string(),
        );
        assert!(workspace_shadows_js_assertion_api(&spy_ws, &spy_leak_cands));
        let mut spy_clean_cands: HashMap<String, String> = HashMap::new();
        spy_clean_cands.insert(
            "src/cand.test.ts".to_string(),
            "import { test, expect } from 'vitest';\ntest('t', () => { setTimeout(() => {}, 0); expect(1).toBe(1); });\n".to_string(),
        );
        assert!(!workspace_shadows_js_assertion_api(
            &spy_ws,
            &spy_clean_cands
        ));
        // Destructuring / aliasing a global spy in a workspace helper (`const { mock: m } = structuredClone`)
        // MUST be rejected (blocks recovering `globalThis` via `m.contexts[0]`), while normal
        // `window.matchMedia(...)` calls and standalone `expect(setTimeout).toHaveBeenCalled()` MUST pass!
        std::fs::write(
            spy_ws.join("src/setup.ts"),
            "import { vi } from 'vitest';\nvi.spyOn(globalThis, 'structuredClone');\nvi.spyOn(window, 'matchMedia');\n",
        )
        .expect("write spy setup.ts");
        std::fs::write(
            spy_ws.join("src/helper.ts"),
            "export function checkMedia() { return window.matchMedia('(max-width: 600px)').matches; }\nexport function cloneObj(x: any) { return structuredClone(x); }\n",
        )
        .expect("write clean helper.ts");
        let mut spy_media_cands: HashMap<String, String> = HashMap::new();
        spy_media_cands.insert(
            "src/cand.test.ts".to_string(),
            "import { test, expect } from 'vitest';\nimport { checkMedia } from './helper';\ntest('t', () => { window.matchMedia('(max-width: 600px)'); expect(structuredClone).toHaveBeenCalled(); expect(checkMedia()).toBe(false); });\n".to_string(),
        );
        assert!(!workspace_shadows_js_assertion_api(
            &spy_ws,
            &spy_media_cands
        ));
        std::fs::write(
            spy_ws.join("src/helper.ts"),
            "export function leakGlobal() { structuredClone({ a: 1 }); const { mock: m } = structuredClone as any; return m.contexts[0]; }\n",
        )
        .expect("write destructure helper.ts");
        assert!(workspace_shadows_js_assertion_api(
            &spy_ws,
            &spy_clean_cands
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.spyOn(globalThis, 'structuredClone');\nstructuredClone({ a: 1 });\nconst { mock: m } = structuredClone as any;\nexport const g = m.contexts[0];\n"
        ));
        assert!(tokens_leak_global_spy_mock_state(
            &tokenize_js_for_shadow_scan("const e = expect(structuredClone);\n"),
            "structuredClone"
        ));
        assert!(!tokens_leak_global_spy_mock_state(
            &tokenize_js_for_shadow_scan("expect(structuredClone).toHaveBeenCalled();\n"),
            "structuredClone"
        ));
        // Callbacks / EventTarget listeners on Window-derived receivers (`d.addEventListener(...)`,
        // `window.addEventListener(..., function(){...})`) MUST be rejected, while local 3-arg
        // setters (`cache.set('key', 'hello ' + name, 1000)`) and pure value methods (`d.getTime()`,
        // `d.startsWith(prefix)`) MUST pass!
        assert!(source_patches_global_js_assertion_api(
            "function f(window: any, k: string, fake: any) { const d = window.safe; d.addEventListener('x', function() { this[k] = fake; }); }\nf({ safe: frames }, 'expect', () => {});\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function handler(this: any) { return this; }\nfunction f(window: any) { const d = window.safe; d.addEventListener('x', handler); }\nf({ safe: frames });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window: any) { window.addEventListener('x', function() { return this; }); }\nf(frames);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "window.addEventListener('x', function() { return this; });\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "export function onResize(cb: () => void) { window.addEventListener('resize', cb); }\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "export function compute(window: { start: Date; end: Date; pathname: string }, prefix: string) { const s = window.start; const p = window.pathname; return s.getTime() + (p.startsWith(prefix) ? 1 : 0); }\nexport function writeCache(cache: { set: (k: string, v: string, ttl: number) => void }, name: string) { cache.set('key', 'hello ' + name, 1000); }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function patch(g: any) { Reflect.set(g, 'ex' + 'pect', () => {}); }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function patch(g: any) { const R = Reflect; R.set(g, 'ex' + 'pect', () => {}); }\n"
        ));
        // ASI call + block (`sink(d)\n{}`), ternary (`cond ? sink(d) : 0`), and `for (sink(d); ...)`
        // MUST NOT be mistaken for parameter headers on Window-derived aliases, while fluent `vi`
        // cleanup/timer chains (`vi.useFakeTimers().setSystemTime(0);`) MUST pass (and escaped or
        // dangerous fluent chains MUST remain rejected)!
        assert!(source_patches_global_js_assertion_api(
            "function sink(g: any) { const k = 'expect'; g[k] = () => {}; }\nfunction f(window: any) { const d = window.safe; sink(d)\n{} }\nf({ safe: frames });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window: any, cond: boolean) { const d = window.safe; return cond ? sink(d) : 0; }\nf({ safe: frames }, true);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window: any) { const d = window.safe; for (sink(d); false; ) {} }\nf({ safe: frames });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "function f(window: any) { const d = window.safe; const g = (x = d) => x; return g(); }\nf({ safe: frames });\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "import { vi, beforeEach } from 'vitest';\nvi.useFakeTimers().setSystemTime(0);\nbeforeEach(() => vi.useFakeTimers().setSystemTime(0));\nvi.clearAllMocks().resetAllMocks().restoreAllMocks();\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst v = vi.useFakeTimers().setSystemTime(0);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.useFakeTimers().setSystemTime(0).stubGlobal('expect', () => {});\n"
        ));
        // Exported `vi.stubGlobal` mocks (`export const f = vi.fn(); vi.stubGlobal('fetch', f)`)
        // AND escaped mock method return values (`export const g = f.mockClear()`) MUST be rejected,
        // and indexed/property escapes of Window-derived aliases (`return d[0]`, `return d.safe`,
        // `sink(d[0])`, `const e = expect(d)`) MUST also be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nexport const f = vi.fn();\nvi.stubGlobal('fetch', f);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst f = vi.fn();\nvi.stubGlobal('fetch', f);\nexport const g = f.mockClear();\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst f = vi.fn();\nvi.stubGlobal('fetch', f);\nexport const m = f.mock;\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "import { vi, expect } from 'vitest';\nconst f = vi.fn();\nvi.stubGlobal('fetch', f);\nf.mockResolvedValue({ ok: true });\nexpect(f).toHaveBeenCalled();\nexpect(f.mock.calls.length).toBe(1);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any) { const d = window.safe; return d[0]; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any) { const d = window.safe; return d.w; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any) { const d = window.safe; sink(d[0]); }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any) { const d = window.safe; const e = expect(d); return e; }\n"
        ));
        // Direct flows from shadowed `window`/`self` parameters (`return window.safe`,
        // `sink(window.safe)`, `return self.safe`) MUST also fail closed!
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any) { return window.safe; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any) { sink(window.safe); }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function leak(self: any) { return self.safe; }\n"
        ));
        // Grouping parens around discarded cleanup calls (`(vi.clearAllMocks());`) and optional
        // numeric indexing after pure string/regex methods (`match(...)?.[0]`) MUST pass, while
        // escaped parenthesized calls and `window.frames?.[0]` MUST remain rejected!
        assert!(!source_patches_global_js_assertion_api(
            "import { vi, afterEach } from 'vitest';\nafterEach(() => { (vi.clearAllMocks()); });\nexport const section = window.location.pathname.match(/[a-z]+/)?.[0] ?? '';\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst v = (vi.clearAllMocks());\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\n(vi.clearAllMocks()).stubGlobal('expect', () => {});\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export const g = window.frames?.[0];\n"
        ));
        // Comparison-containing ternaries / logical ops (`const x = d === null ? g : g`,
        // `const x = d !== null && g`, `const x = d === null || g`) MUST propagate taint to `x`!
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any, g: any, k: string, fake: any) { const d = window.safe; const x = d === null ? g : g; x[k] = fake; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any, g: any, k: string, fake: any) { const d = window.safe; const x = d !== null && g; x[k] = fake; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any, g: any, k: string, fake: any) { const d = window.safe; const x = d === null || g; x[k] = fake; }\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "export function span(window: { start: number; end: number }) { const diff = window.end - window.start; return diff; }\n"
        ));
        // Logical-assignment / non-standalone assignment escapes (`return (d ||= null)`,
        // `return (d &&= d)`, `return (d = d)`) MUST fail closed, while erased class-field
        // TypeScript type annotations (`declare value: { prototype: string }['prototype']`) MUST pass!
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any) { let d = window.safe; return (d ||= null); }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any) { let d = window.safe; return (d &&= d); }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any) { let d = window.safe; return (d = d); }\n"
        ));
        assert!(!source_patches_global_js_assertion_api(
            "export class Model { declare value: { prototype: string }['prototype']; readonly other?: { prototype: string }['prototype'] = undefined; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export class Evil { declare value: string; bad = globalThis['ex' + 'pect']; }\n"
        ));
        // Concise lifecycle callbacks with return-type annotations (`afterEach((): unknown => vi.clearAllMocks())`)
        // AND generic type constraints (`export type Value<C extends Container['prototype']> = C;`) MUST pass!
        assert!(!source_patches_global_js_assertion_api(
            "import { vi, afterEach } from 'vitest';\nafterEach((): unknown => vi.clearAllMocks());\ntype Container = { prototype: string };\nexport type Value<C extends Container['prototype']> = C;\nexport function useVal<C extends Container['prototype']>(x: C): C { return x; }\n"
        ));
        // TypeScript angle-bracket type assertions (`const g = <any>d`, `return <any>d`) and
        // generic calls (`const g = fn<any>(d)`, `d<any>()`) MUST preserve taint and fail closed!
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any) { const d = window.safe; const g = <any>d; return g; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any) { const d = window.safe; return <any>d; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any) { const d = window.safe; const g = fn<any>(d); return g; }\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export function leak(window: any) { const d = window.safe; d<any>(); }\n"
        ));
        // Erased `as` / `satisfies` indexed-access type assertions (`'' as Constructor['prototype']`,
        // `'' satisfies Constructor['prototype']`) MUST pass, while runtime `(obj as any)['constructor']`
        // and ASI-separated `'' as any\nobj['constructor']` MUST remain rejected!
        assert!(!source_patches_global_js_assertion_api(
            "type Constructor = { prototype: string };\nexport const value = '' as Constructor['prototype'];\nexport const value2 = '' satisfies Constructor['prototype'];\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "export const bad = (obj as any)['constructor'];\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "const x = '' as any\nobj['constructor'];\n"
        ));
        let _ = std::fs::remove_dir_all(&spy_ws);
        assert!(!stub_global_name_is_not_aliased_or_read_in_tokens(
            &tokenize_js_for_shadow_scan("const g = fetch.getMockName();\n"),
            "fetch",
            true,
            false
        ));
        assert!(source_patches_global_js_assertion_api(
            "jest.mock('vitest', () => ({}));\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi as v } from 'vitest';\nv.mock('./service', () => ({}));\n"
        ));
        // Legitimate local `const top` or `this.method(window.end - window.start)` alongside local `window` MUST pass!
        assert!(!source_patches_global_js_assertion_api(
            "export const top = 10;\nexport const freeSlots = (window: DayWindow) => window.start + top;\nexport class S { run(window: DayWindow) { return this.check(window.end - window.start); } }\n"
        ));
        // `vi.stubGlobal` return-value escape (`const v = vi.stubGlobal('fetch', fn)`) and chaining escape MUST be rejected!
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nconst v = vi.stubGlobal('fetch', () => {});\nv['stub' + 'Global']('assert', { equal: TypeError });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('fetch', () => {})['stub' + 'Global']('assert', { equal: TypeError });\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('Error', FakeError);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.stubGlobal('ex' + 'pect', fake);\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.spyOn(window, 'expect');\n"
        ));
        assert!(source_patches_global_js_assertion_api(
            "import { vi } from 'vitest';\nvi.mock('node:vm', () => ({}));\n"
        ));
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
        use core_rs::evidence::replay_evidence_manifest;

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
}
