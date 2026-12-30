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
const MAX_CONTENT_SAMPLE_FILES: usize = 800;
/// Maximum sampled code files per extension so a large TS/JS monorepo never starves `.py`/`.rs`/`.go`.
const MAX_CONTENT_SAMPLE_PER_EXT: usize = 120;
/// Maximum number of test files scanned for read-only static test-hygiene findings.
const MAX_HYGIENE_TEST_FILES: usize = 2_000;
/// Per-file read ceiling (64 KiB) for static test-hygiene inspection.
const MAX_HYGIENE_FILE_BYTES: u64 = 64 * 1024;
/// Total read budget (8 MiB) across all test files during static hygiene inspection.
const MAX_HYGIENE_TOTAL_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of concrete `path:line` example findings returned in the summary.
const MAX_HYGIENE_SAMPLE_FINDINGS: usize = 5;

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestHygieneFinding {
    pub kind: String,
    pub path: String,
    pub line: usize,
    pub snippet: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestHygieneSummary {
    pub scanned_test_files: usize,
    pub skipped_tests: usize,
    pub trivial_assertions: usize,
    pub empty_test_files: usize,
    pub sample_findings: Vec<TestHygieneFinding>,
    pub budget_reached: bool,
}

impl TestHygieneSummary {
    pub fn total_findings(&self) -> usize {
        self.skipped_tests + self.trivial_assertions + self.empty_test_files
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
    pub test_hygiene: TestHygieneSummary,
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
pub fn is_symlink_or_reparse_dir(meta: &Metadata) -> bool {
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

pub(crate) fn to_portable_rel(root: &Path, path: &Path) -> Option<String> {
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

fn read_bounded_utf8_text_with_truncation(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<(String, bool)>, std::io::Error> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    let was_truncated = (buf.len() as u64) > max_bytes;
    if was_truncated {
        buf.truncate(max_bytes as usize);
    }
    if buf.iter().take(512).any(|&b| b == 0) {
        return Ok(None);
    }
    Ok(Some((
        String::from_utf8_lossy(&buf).into_owned(),
        was_truncated,
    )))
}

fn read_bounded_utf8_text(path: &Path, max_bytes: u64) -> Result<Option<String>, std::io::Error> {
    Ok(read_bounded_utf8_text_with_truncation(path, max_bytes)?.map(|(text, _)| text))
}

fn contains_word_prefixed_token(haystack: &str, token: &str) -> bool {
    let mut rest = haystack;
    let mut prev_char: Option<char> = None;
    while let Some((before, after)) = rest.split_once(token) {
        let immediate_prev = before.chars().next_back().or(prev_char);
        let prev_ok =
            !immediate_prev.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
        if prev_ok {
            return true;
        }
        prev_char = token.chars().next_back();
        rest = after;
    }
    false
}

fn matches_python_decorator_exact(line: &str, decorator: &str) -> bool {
    let Some(rest) = line.strip_prefix(decorator) else {
        return false;
    };
    rest.is_empty()
        || rest.starts_with('(')
        || rest.starts_with('#')
        || rest.starts_with(|c: char| c.is_ascii_whitespace())
}

fn is_unconditional_python_skip(trimmed: &str) -> bool {
    matches_python_decorator_exact(trimmed, "@pytest.mark.skip")
        || matches_python_decorator_exact(trimmed, "@unittest.skip")
        || contains_word_prefixed_token(trimmed, "pytest.skip(")
}

fn truncate_snippet(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn push_hygiene_sample(
    summary: &mut TestHygieneSummary,
    kind: &str,
    path: &str,
    line: usize,
    snippet: &str,
) {
    if summary.sample_findings.len() < MAX_HYGIENE_SAMPLE_FINDINGS {
        summary.sample_findings.push(TestHygieneFinding {
            kind: kind.to_string(),
            path: path.to_string(),
            line,
            snippet: truncate_snippet(snippet, 72),
        });
    }
}

#[derive(Debug, Default)]
enum MultiLineState {
    #[default]
    Code,
    BlockComment,
    RustRawString(usize),
    PythonTripleQuote(u8),
    JsTemplateString,
}

fn advance_multiline_state(
    bytes: &[u8],
    i: usize,
    out: &mut String,
    state: &mut MultiLineState,
) -> usize {
    match *state {
        MultiLineState::BlockComment => {
            if bytes.get(i) == Some(&b'*') && bytes.get(i + 1) == Some(&b'/') {
                *state = MultiLineState::Code;
                i + 2
            } else {
                i + 1
            }
        }
        MultiLineState::RustRawString(hashes) => {
            if bytes.get(i) == Some(&b'"') {
                let mut h = 0;
                while h < hashes && bytes.get(i + 1 + h) == Some(&b'#') {
                    h += 1;
                }
                if h == hashes {
                    out.push('"');
                    *state = MultiLineState::Code;
                    return i + 1 + hashes;
                }
            }
            i + 1
        }
        MultiLineState::PythonTripleQuote(quote) => {
            if bytes.get(i) == Some(&quote)
                && bytes.get(i + 1) == Some(&quote)
                && bytes.get(i + 2) == Some(&quote)
            {
                out.push(quote as char);
                *state = MultiLineState::Code;
                i + 3
            } else if bytes.get(i) == Some(&b'\\') && i + 1 < bytes.len() {
                i + 2
            } else {
                i + 1
            }
        }
        MultiLineState::JsTemplateString => {
            if bytes.get(i) == Some(&b'\\') && i + 1 < bytes.len() {
                i + 2
            } else if bytes.get(i) == Some(&b'`') {
                out.push('`');
                *state = MultiLineState::Code;
                i + 1
            } else {
                i + 1
            }
        }
        MultiLineState::Code => i + 1,
    }
}

fn try_start_rust_raw_string(bytes: &[u8], i: usize, b: u8) -> Option<(usize, usize)> {
    let starts_raw = b == b'r' || (b == b'b' && bytes.get(i + 1) == Some(&b'r'));
    if !starts_raw {
        return None;
    }
    let prev_is_ident = i
        .checked_sub(1)
        .and_then(|p| bytes.get(p))
        .is_some_and(|prev| prev.is_ascii_alphanumeric() || *prev == b'_');
    if prev_is_ident {
        return None;
    }
    let r_pos = if b == b'b' { i + 1 } else { i };
    let mut j = r_pos + 1;
    let mut hashes = 0;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    (bytes.get(j) == Some(&b'"')).then_some((hashes, j + 1))
}

fn skip_quoted_string_literal(bytes: &[u8], mut i: usize, quote: u8, out: &mut String) -> usize {
    out.push(quote as char);
    i += 1;
    while let Some(&cur) = bytes.get(i) {
        if cur == b'\\' && i + 1 < bytes.len() {
            i += 2;
        } else if cur == quote {
            out.push(quote as char);
            return i + 1;
        } else {
            i += 1;
        }
    }
    i
}

/// Strips string literal bodies and comments from a single source line while tracking multi-line
/// block comments, Rust raw strings (`r#"..."#`), Python triple-quoted strings, and JS/TS template
/// literals. String delimiters are preserved as empty quotes so call shapes like `test.skip("")`
/// stay intact while string contents never trigger false-positive skip/tautology findings.
fn strip_strings_and_comments_line(
    line: &str,
    is_py: bool,
    is_rs: bool,
    is_js_ts: bool,
    state: &mut MultiLineState,
) -> String {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while let Some(&b) = bytes.get(i) {
        if !matches!(*state, MultiLineState::Code) {
            i = advance_multiline_state(bytes, i, &mut out, state);
            continue;
        }
        if is_py && b == b'#' {
            break;
        }
        if !is_py && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        if !is_py && b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            *state = MultiLineState::BlockComment;
            i += 2;
            continue;
        }
        if is_rs && let Some((hashes, next_i)) = try_start_rust_raw_string(bytes, i, b) {
            out.push('"');
            *state = MultiLineState::RustRawString(hashes);
            i = next_i;
            continue;
        }
        if is_py
            && (b == b'"' || b == b'\'')
            && bytes.get(i + 1) == Some(&b)
            && bytes.get(i + 2) == Some(&b)
        {
            out.push(b as char);
            *state = MultiLineState::PythonTripleQuote(b);
            i += 3;
            continue;
        }
        if is_js_ts && b == b'`' {
            out.push('`');
            *state = MultiLineState::JsTemplateString;
            i += 1;
            continue;
        }
        if b == b'"' || (!is_rs && b == b'\'') {
            i = skip_quoted_string_literal(bytes, i, b, &mut out);
            continue;
        }
        if let Some(ch) = line.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn line_declares_test(
    trimmed: &str,
    is_js_ts: bool,
    is_py: bool,
    is_rs: bool,
    is_go: bool,
) -> bool {
    (is_js_ts
        && (contains_word_prefixed_token(trimmed, "test(")
            || contains_word_prefixed_token(trimmed, "it(")
            || contains_word_prefixed_token(trimmed, "test.each(")
            || contains_word_prefixed_token(trimmed, "it.each(")))
        || (is_py && trimmed.starts_with("def test_"))
        || (is_rs && (trimmed.contains("#[test]") || trimmed.contains("::test]")))
        || (is_go && trimmed.starts_with("func Test"))
}

fn line_has_assertion_token(lower: &str) -> bool {
    lower.contains("expect(")
        || lower.contains("assert")
        || lower.contains("should")
        || lower.contains(".tobe")
        || lower.contains(".toequal")
        || lower.contains(".tomatch")
        || lower.contains(".tothrow")
        || lower.contains("rejects")
        || lower.contains("resolves")
        || lower.contains("panic!(")
        || lower.contains("should_panic")
        || lower.contains("t.error")
        || lower.contains("t.fatal")
        || lower.contains("t.fail")
        || lower.contains("require.")
        || lower.contains("pytest.raises")
        || lower.contains("pytest.warns")
        || lower.contains("pytest.fail")
        || lower.contains("pytest.deprecated_call")
        || lower.contains("fail(")
}

fn is_skipped_test_line(
    trimmed: &str,
    is_js_ts: bool,
    is_py: bool,
    is_rs: bool,
    is_go: bool,
) -> bool {
    if is_js_ts {
        trimmed.contains("test.skip(")
            || trimmed.contains("it.skip(")
            || trimmed.contains("describe.skip(")
            || trimmed.contains("test.todo(")
            || trimmed.contains("it.todo(")
            || contains_word_prefixed_token(trimmed, "xit(")
            || contains_word_prefixed_token(trimmed, "xtest(")
            || contains_word_prefixed_token(trimmed, "xdescribe(")
    } else if is_py {
        is_unconditional_python_skip(trimmed)
    } else if is_rs {
        trimmed.starts_with("#[ignore")
    } else if is_go {
        trimmed.contains("t.Skip(")
            || trimmed.contains("t.Skipf(")
            || trimmed.contains("t.SkipNow(")
    } else {
        false
    }
}

fn is_trivial_assertion_line(
    trimmed: &str,
    compact: &str,
    is_js_ts: bool,
    is_py: bool,
    is_rs: bool,
) -> bool {
    if is_js_ts {
        compact.contains("expect(true).tobe(true)")
            || compact.contains("expect(false).tobe(false)")
            || compact.contains("expect(1).tobe(1)")
            || compact.contains("expect(true).toequal(true)")
            || compact.contains("expect(true).tobetruthy()")
            || compact.contains("assert.ok(true)")
            || compact.contains("assert.strictequal(true,true)")
            || compact.contains("assert.strictequal(1,1)")
    } else if is_py {
        trimmed == "assert True"
            || trimmed.starts_with("assert True,")
            || trimmed == "assert 1 == 1"
            || compact.contains("self.asserttrue(true)")
            || compact.contains("self.assertequal(1,1)")
    } else if is_rs {
        compact.contains("assert!(true)")
            || compact.contains("assert_eq!(true,true)")
            || compact.contains("assert_eq!(1,1)")
            || compact.contains("assert_eq!(0,0)")
    } else {
        false
    }
}

/// Read-only static test-hygiene analyzer across JS/TS, Python, Rust, and Go test files.
/// Never executes code and intentionally uses conservative patterns to avoid false positives.
fn analyze_test_file_hygiene(
    rel: &str,
    text: &str,
    file_truncated: bool,
    summary: &mut TestHygieneSummary,
) {
    let ext = Path::new(rel)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let is_js_ts = matches!(
        ext.as_str(),
        "js" | "cjs" | "mjs" | "jsx" | "ts" | "cts" | "mts" | "tsx"
    );
    let is_py = ext == "py";
    let is_rs = ext == "rs";
    let is_go = ext == "go";
    if !(is_js_ts || is_py || is_rs || is_go) {
        return;
    }

    summary.scanned_test_files += 1;
    let mut has_test_decl = false;
    let mut has_assertion_token = false;
    let mut lexer_state = MultiLineState::Code;

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let raw_trimmed = line.trim();
        let stripped =
            strip_strings_and_comments_line(line, is_py, is_rs, is_js_ts, &mut lexer_state);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }

        let compact: String = trimmed
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        let lower = trimmed.to_ascii_lowercase();

        if !has_test_decl && line_declares_test(trimmed, is_js_ts, is_py, is_rs, is_go) {
            has_test_decl = true;
        }
        if !has_assertion_token && line_has_assertion_token(&lower) {
            has_assertion_token = true;
        }
        if is_skipped_test_line(trimmed, is_js_ts, is_py, is_rs, is_go) {
            summary.skipped_tests += 1;
            push_hygiene_sample(summary, "SKIPPED_TEST", rel, line_no, raw_trimmed);
            continue;
        }
        if is_trivial_assertion_line(trimmed, &compact, is_js_ts, is_py, is_rs) {
            summary.trivial_assertions += 1;
            push_hygiene_sample(summary, "TRIVIAL_ASSERTION", rel, line_no, raw_trimmed);
        }
    }

    if has_test_decl && !has_assertion_token && !file_truncated {
        summary.empty_test_files += 1;
        push_hygiene_sample(
            summary,
            "EMPTY_TEST_FILE",
            rel,
            1,
            "test declarations without recognizable assertions",
        );
    }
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

pub(crate) fn detect_package_json_frameworks(
    text: &str,
    frameworks: &mut BTreeSet<String>,
    include_extended: bool,
) {
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(text) else {
        return;
    };
    let Some(obj) = parsed.as_object() else {
        return;
    };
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
            if include_extended {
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
        if include_extended {
            if test_script.contains("mocha") {
                frameworks.insert("mocha".to_string());
            }
            if test_script.contains("playwright") {
                frameworks.insert("playwright".to_string());
            }
        }
    }
}

fn has_jvm_junit_dependency(text: &str) -> bool {
    text.lines().any(|raw| {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('*')
            || trimmed.starts_with("<!--")
        {
            return false;
        }
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        trimmed.contains("org.junit")
            || trimmed.contains("junit:junit")
            || trimmed.contains("junit-jupiter")
            || trimmed.contains("junit-vintage")
            || trimmed.contains("junit-platform")
            || trimmed.contains("<artifactid>junit")
            || trimmed.contains("usejunit")
            || compact.contains("group:'junit'")
            || compact.contains("group:\"junit\"")
            || compact.contains("group='junit'")
            || compact.contains("group=\"junit\"")
            || compact.contains("name:'junit'")
            || compact.contains("name:\"junit\"")
            || compact.contains("name='junit'")
            || compact.contains("name=\"junit\"")
    })
}

fn detect_frameworks_from_manifest(
    rel: &str,
    text: &str,
    frameworks: &mut BTreeSet<String>,
    managers: &mut BTreeSet<String>,
) {
    let lower = rel.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);

    match base {
        "package.json" => detect_package_json_frameworks(text, frameworks, true),
        "pytest.ini" | "conftest.py" => {
            frameworks.insert("pytest".to_string());
        }
        "pyproject.toml" | "setup.cfg" | "tox.ini" | "setup.py" => {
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
        }
        "cargo.toml" => {
            frameworks.insert("cargo test".to_string());
        }
        "nextest.toml" => {
            frameworks.insert("cargo nextest".to_string());
        }
        "go.mod" => {
            frameworks.insert("go test".to_string());
        }
        "phpunit.xml" | "phpunit.xml.dist" => {
            frameworks.insert("phpunit".to_string());
        }
        "composer.json" => {
            let low = text.to_ascii_lowercase();
            if low.contains("pestphp/pest") {
                frameworks.insert("pest".to_string());
            }
            if low.contains("phpunit/phpunit") {
                frameworks.insert("phpunit".to_string());
            }
        }
        "gemfile" => {
            let low = text.to_ascii_lowercase();
            if low.contains("rspec") {
                frameworks.insert("rspec".to_string());
            }
            if low.contains("minitest") {
                frameworks.insert("minitest".to_string());
            }
        }
        "pom.xml" | "build.gradle" | "build.gradle.kts" => {
            if has_jvm_junit_dependency(text) {
                frameworks.insert("junit".to_string());
            }
        }
        _ if base.starts_with("vitest.config.") => {
            frameworks.insert("vitest".to_string());
        }
        _ if base.starts_with("jest.config.") => {
            frameworks.insert("jest".to_string());
        }
        _ if base.starts_with("playwright.config.") => {
            frameworks.insert("playwright".to_string());
        }
        _ if base.starts_with("cypress.config.") => {
            frameworks.insert("cypress".to_string());
        }
        _ if base.starts_with("requirements") && base.ends_with(".txt") => {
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
        }
        _ if base.ends_with(".csproj") => {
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
        _ => {}
    }
}

pub(crate) fn detect_js_test_frameworks(
    text: &str,
    rel: &str,
    frameworks: &mut BTreeSet<String>,
    include_playwright: bool,
) {
    let Ok(specifiers) = init_javascript_module_specifiers(text, rel) else {
        return;
    };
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
            "@playwright/test" if include_playwright => {
                frameworks.insert("playwright".to_string());
            }
            _ => {}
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
    ) {
        detect_js_test_frameworks(text, rel, frameworks, true);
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

fn build_resilient_walk_builder(root: &Path) -> WalkBuilder {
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
    builder
}

struct ResilientWalkCollectors {
    noisy: Option<Arc<Mutex<BTreeSet<String>>>>,
    symlinks: Arc<Mutex<BTreeSet<String>>>,
    unreadable: Arc<Mutex<BTreeMap<String, String>>>,
    skip_noisy_symlinks: bool,
}

fn attach_resilient_filter(
    builder: &mut WalkBuilder,
    root: &Path,
    extra_excludes_lower: BTreeSet<String>,
    collectors: &ResilientWalkCollectors,
) {
    let noisy_cb = collectors.noisy.as_ref().map(Arc::clone);
    let symlink_cb = Arc::clone(&collectors.symlinks);
    let unreadable_cb = Arc::clone(&collectors.unreadable);
    let skip_noisy_symlinks = collectors.skip_noisy_symlinks;
    let root_for_filter = root.to_path_buf();

    builder.filter_entry(move |entry| {
        if entry.depth() == 0 {
            return true;
        }
        let path = entry.path();
        let rel = to_portable_rel(&root_for_filter, path)
            .unwrap_or_else(|| entry.file_name().to_string_lossy().into_owned());
        let name = entry.file_name().to_string_lossy();
        let name_key = normalize_exclude_key(&name);

        if extra_excludes_lower.contains(&name_key) {
            return false;
        }
        if let Some(ft) = entry.file_type()
            && ft.is_file()
            && !ft.is_symlink()
        {
            return true;
        }
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if is_symlink_or_reparse_dir(&meta) {
                    if (!skip_noisy_symlinks || !is_standard_noisy_dir_name(&name))
                        && let Ok(mut guard) = symlink_cb.lock()
                    {
                        guard.insert(rel);
                    }
                    return false;
                }
                if meta.file_type().is_dir() && is_standard_noisy_dir_name(&name) {
                    if let Some(ref noisy) = noisy_cb
                        && !matches!(name_key.as_str(), ".git" | ".hg" | ".svn" | ".bzr")
                        && let Ok(mut guard) = noisy.lock()
                    {
                        guard.insert(rel);
                    }
                    return false;
                }
                true
            }
            Err(err) => {
                if is_standard_noisy_dir_name(&name) || path_contains_noisy_dir(&rel) {
                    if let Some(ref noisy) = noisy_cb
                        && !matches!(name_key.as_str(), ".git" | ".hg" | ".svn" | ".bzr")
                        && let Ok(mut guard) = noisy.lock()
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
}

fn build_resilient_walk(
    root: &Path,
    extra_excludes_lower: BTreeSet<String>,
    collectors: &ResilientWalkCollectors,
) -> ignore::Walk {
    let mut builder = build_resilient_walk_builder(root);
    attach_resilient_filter(&mut builder, root, extra_excludes_lower, collectors);
    builder.build()
}

fn resilient_entry_rel(root: &Path, entry: &ignore::DirEntry) -> Option<String> {
    if entry.depth() == 0 {
        return None;
    }
    to_portable_rel(root, entry.path())
}

struct UniversalWalkOutput {
    files: Vec<String>,
    skipped_symlinks: BTreeSet<String>,
    skipped_noisy_dirs: BTreeSet<String>,
    unreadable_map: BTreeMap<String, String>,
    truncated: bool,
}

fn walk_universal_repository_files(
    root: &Path,
    options: &RepositoryScanOptions,
) -> UniversalWalkOutput {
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

    let noisy_ref = Arc::new(Mutex::new(BTreeSet::<String>::new()));
    let symlink_ref = Arc::new(Mutex::new(BTreeSet::<String>::new()));
    let unreadable_ref = Arc::new(Mutex::new(BTreeMap::<String, String>::new()));
    let collectors = ResilientWalkCollectors {
        noisy: Some(Arc::clone(&noisy_ref)),
        symlinks: Arc::clone(&symlink_ref),
        unreadable: Arc::clone(&unreadable_ref),
        skip_noisy_symlinks: true,
    };

    for result in build_resilient_walk(root, extra_excludes_lower, &collectors) {
        match result {
            Ok(entry) => {
                let Some(rel) = resilient_entry_rel(root, &entry) else {
                    continue;
                };
                let path = entry.path();
                if let Some(ft) = entry.file_type()
                    && ft.is_file()
                    && !ft.is_symlink()
                {
                    if files.len() >= options.max_files {
                        truncated = true;
                        break;
                    }
                    files.push(rel);
                    continue;
                }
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
                let rel = extract_error_path(root, &err);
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

    if let Ok(guard) = noisy_ref.lock() {
        skipped_noisy_dirs.extend(guard.iter().cloned());
    }
    if let Ok(guard) = symlink_ref.lock() {
        skipped_symlinks.extend(guard.iter().cloned());
    }
    if let Ok(guard) = unreadable_ref.lock() {
        for (k, v) in guard.iter() {
            unreadable_map.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    files.sort_by(|a, b| compare_ordinal(a, b));
    UniversalWalkOutput {
        files,
        skipped_symlinks,
        skipped_noisy_dirs,
        unreadable_map,
        truncated,
    }
}

struct UniversalContentAnalysis {
    lang_counts: BTreeMap<&'static str, usize>,
    frameworks: BTreeSet<String>,
    managers: BTreeSet<String>,
    source_file_count: usize,
    test_file_count: usize,
    test_hygiene: TestHygieneSummary,
}

struct ContentSampleState<'a> {
    sampled_code_files: usize,
    sampled_by_ext: BTreeMap<String, usize>,
    hygiene_bytes_read: usize,
    frameworks: BTreeSet<String>,
    test_hygiene: TestHygieneSummary,
    deferred_code_samples: Vec<&'a str>,
}

fn sample_test_or_deferred_file<'a>(
    root: &Path,
    rel: &'a str,
    is_test: bool,
    max_inspect_bytes: u64,
    state: &mut ContentSampleState<'a>,
    unreadable_map: &mut BTreeMap<String, String>,
) {
    let lower = rel.to_ascii_lowercase();
    let file_ext = Path::new(&lower)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    let is_samplable_code = matches!(
        file_ext,
        "js" | "cjs" | "mjs" | "jsx" | "ts" | "cts" | "mts" | "tsx" | "py" | "rs" | "go"
    );
    if is_test && is_samplable_code {
        let ext_count = state.sampled_by_ext.get(file_ext).copied().unwrap_or(0);
        let need_framework_sample = state.sampled_code_files < MAX_CONTENT_SAMPLE_FILES
            && ext_count < MAX_CONTENT_SAMPLE_PER_EXT;
        let can_hygiene_scan = state.test_hygiene.scanned_test_files < MAX_HYGIENE_TEST_FILES
            && state.hygiene_bytes_read < MAX_HYGIENE_TOTAL_BYTES;
        if !(need_framework_sample || can_hygiene_scan) {
            state.test_hygiene.budget_reached = true;
            return;
        }
        if need_framework_sample {
            state.sampled_code_files += 1;
            *state
                .sampled_by_ext
                .entry(file_ext.to_string())
                .or_insert(0) += 1;
        }
        let sample_cap = max_inspect_bytes.min(MAX_HYGIENE_FILE_BYTES);
        match read_bounded_utf8_text_with_truncation(&root.join(rel), sample_cap) {
            Ok(Some((text, file_truncated))) => {
                if need_framework_sample {
                    let mut inline_rust = false;
                    detect_frameworks_from_code_sample(
                        rel,
                        &text,
                        &mut state.frameworks,
                        &mut inline_rust,
                    );
                }
                if can_hygiene_scan {
                    state.hygiene_bytes_read = state.hygiene_bytes_read.saturating_add(text.len());
                    analyze_test_file_hygiene(rel, &text, file_truncated, &mut state.test_hygiene);
                }
            }
            Ok(None) => {}
            Err(err) => {
                unreadable_map.insert(rel.to_string(), classify_io_reason(&err));
            }
        }
    } else if is_test && state.sampled_code_files < MAX_CONTENT_SAMPLE_FILES {
        state.sampled_code_files += 1;
        let sample_cap = max_inspect_bytes.min(64 * 1024);
        match read_bounded_utf8_text(&root.join(rel), sample_cap) {
            Ok(Some(text)) => {
                let mut inline_rust = false;
                detect_frameworks_from_code_sample(
                    rel,
                    &text,
                    &mut state.frameworks,
                    &mut inline_rust,
                );
            }
            Ok(None) => {}
            Err(err) => {
                unreadable_map.insert(rel.to_string(), classify_io_reason(&err));
            }
        }
    } else if is_samplable_code {
        state.deferred_code_samples.push(rel);
    }
}

fn analyze_universal_repository_files(
    root: &Path,
    files: &[String],
    max_inspect_bytes: u64,
    unreadable_map: &mut BTreeMap<String, String>,
) -> UniversalContentAnalysis {
    let mut lang_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut managers: BTreeSet<String> = BTreeSet::new();
    let mut source_file_count = 0usize;
    let mut test_file_count = 0usize;
    let mut inline_rust_test_files = 0usize;
    let mut state = ContentSampleState {
        sampled_code_files: 0,
        sampled_by_ext: BTreeMap::new(),
        hygiene_bytes_read: 0,
        frameworks: BTreeSet::new(),
        test_hygiene: TestHygieneSummary::default(),
        deferred_code_samples: Vec::new(),
    };

    for rel in files {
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
            match read_bounded_utf8_text(&root.join(rel), max_inspect_bytes) {
                Ok(Some(text)) => {
                    detect_frameworks_from_manifest(
                        rel,
                        &text,
                        &mut state.frameworks,
                        &mut managers,
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    unreadable_map.insert(rel.clone(), classify_io_reason(&err));
                }
            }
            continue;
        }
        sample_test_or_deferred_file(
            root,
            rel,
            is_test,
            max_inspect_bytes,
            &mut state,
            unreadable_map,
        );
    }

    for rel in state.deferred_code_samples {
        if state.sampled_code_files >= MAX_CONTENT_SAMPLE_FILES {
            break;
        }
        state.sampled_code_files += 1;
        let sample_cap = max_inspect_bytes.min(MAX_HYGIENE_FILE_BYTES);
        match read_bounded_utf8_text_with_truncation(&root.join(rel), sample_cap) {
            Ok(Some((text, file_truncated))) => {
                let mut inline_rust = false;
                detect_frameworks_from_code_sample(
                    rel,
                    &text,
                    &mut state.frameworks,
                    &mut inline_rust,
                );
                if inline_rust {
                    inline_rust_test_files += 1;
                    let can_hygiene_scan = state.test_hygiene.scanned_test_files
                        < MAX_HYGIENE_TEST_FILES
                        && state.hygiene_bytes_read < MAX_HYGIENE_TOTAL_BYTES;
                    if can_hygiene_scan {
                        state.hygiene_bytes_read =
                            state.hygiene_bytes_read.saturating_add(text.len());
                        analyze_test_file_hygiene(
                            rel,
                            &text,
                            file_truncated,
                            &mut state.test_hygiene,
                        );
                    } else {
                        state.test_hygiene.budget_reached = true;
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                unreadable_map.insert(rel.to_string(), classify_io_reason(&err));
            }
        }
    }
    if inline_rust_test_files > 0 {
        test_file_count += inline_rust_test_files;
    }

    UniversalContentAnalysis {
        lang_counts,
        frameworks: state.frameworks,
        managers,
        source_file_count,
        test_file_count,
        test_hygiene: state.test_hygiene,
    }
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
    let UniversalWalkOutput {
        files,
        skipped_symlinks,
        skipped_noisy_dirs,
        mut unreadable_map,
        truncated,
    } = walk_universal_repository_files(&root, options);

    let UniversalContentAnalysis {
        lang_counts,
        frameworks,
        managers,
        source_file_count,
        test_file_count,
        test_hygiene,
    } = analyze_universal_repository_files(
        &root,
        &files,
        options.max_inspect_bytes,
        &mut unreadable_map,
    );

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
        test_hygiene,
    })
}

/// Informational reason code emitted when multiple JS/TS frameworks are detected and
/// root `package.json` Bun authority unambiguously resolves the primary framework to `bun:test`.
pub const FRAMEWORK_RESOLVED_BY_ROOT_AUTHORITY: &str = "FRAMEWORK_RESOLVED_BY_ROOT_AUTHORITY";

/// Result of resolving a primary test framework via authoritative root manifest evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoritativeFrameworkResolution {
    pub framework: &'static str,
    pub secondary_frameworks: Vec<String>,
}

fn split_shell_command_segments(script: &str) -> Vec<Vec<String>> {
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut current_tokens: Vec<String> = Vec::new();
    let mut current_word = String::new();
    let mut in_word = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = script.chars().peekable();

    let flush_word = |tokens: &mut Vec<String>, word: &mut String, active: &mut bool| {
        if *active {
            tokens.push(std::mem::take(word));
            *active = false;
        }
    };
    let flush_segment = |segments: &mut Vec<Vec<String>>, tokens: &mut Vec<String>| {
        if !tokens.is_empty() {
            segments.push(std::mem::take(tokens));
        }
    };

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current_word.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\'
                && let Some(&next) = chars.peek()
                && matches!(next, '"' | '\\' | '$' | '`')
            {
                current_word.push(chars.next().unwrap_or(ch));
            } else {
                current_word.push(ch);
            }
            continue;
        }

        match ch {
            '\'' => {
                in_single = true;
                in_word = true;
            }
            '"' => {
                in_double = true;
                in_word = true;
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    current_word.push(next);
                    in_word = true;
                }
            }
            ';' | '\n' | '\r' => {
                flush_word(&mut current_tokens, &mut current_word, &mut in_word);
                flush_segment(&mut segments, &mut current_tokens);
            }
            '&' | '|' => {
                flush_word(&mut current_tokens, &mut current_word, &mut in_word);
                if chars.peek() == Some(&ch) {
                    let _ = chars.next();
                }
                flush_segment(&mut segments, &mut current_tokens);
            }
            c if c.is_whitespace() => {
                flush_word(&mut current_tokens, &mut current_word, &mut in_word);
            }
            other => {
                current_word.push(other);
                in_word = true;
            }
        }
    }
    flush_word(&mut current_tokens, &mut current_word, &mut in_word);
    flush_segment(&mut segments, &mut current_tokens);
    segments
}

fn is_shell_env_assignment(token: &str) -> bool {
    let Some((key, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn normalized_command_name(token: &str) -> String {
    let lower = token.to_ascii_lowercase();
    let base = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    base.strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .or_else(|| base.strip_suffix(".bat"))
        .unwrap_or(base)
        .to_string()
}

fn skip_wrapper_flags(tokens: &[String], mut idx: usize, value_flags: &[&str]) -> usize {
    while let Some(tok) = tokens.get(idx).map(String::as_str) {
        if tok == "--" {
            return idx + 1;
        }
        if !tok.starts_with('-') || tok == "-" {
            break;
        }
        if !tok.contains('=') && value_flags.contains(&tok) {
            idx += 2;
        } else {
            idx += 1;
        }
    }
    idx
}

fn segment_invokes_competing_test_runner(tokens: &[String]) -> bool {
    let mut idx = 0;
    loop {
        while tokens.get(idx).is_some_and(|t| is_shell_env_assignment(t)) {
            idx += 1;
        }
        let Some(cmd_tok) = tokens.get(idx) else {
            return false;
        };

        let cmd = normalized_command_name(cmd_tok);
        match cmd.as_str() {
            "env" | "cross-env" => {
                idx = skip_wrapper_flags(tokens, idx + 1, &["-u", "--unset", "-C", "--chdir"]);
                continue;
            }
            "npx" | "bunx" | "pnpx" => {
                idx = skip_wrapper_flags(tokens, idx + 1, &["-p", "--package", "-c", "--call"]);
                continue;
            }
            "bun" => {
                let next_idx = skip_wrapper_flags(
                    tokens,
                    idx + 1,
                    &["--cwd", "--env-file", "-c", "--config", "-r", "--preload"],
                );
                let Some(sub) = tokens.get(next_idx) else {
                    return false;
                };
                match normalized_command_name(sub).as_str() {
                    "x" => {
                        idx = skip_wrapper_flags(tokens, next_idx + 1, &["-p", "--package"]);
                        continue;
                    }
                    "run" => {
                        idx = skip_wrapper_flags(
                            tokens,
                            next_idx + 1,
                            &["--cwd", "--filter", "--env-file", "-c", "--config"],
                        );
                        continue;
                    }
                    "vitest" | "jest" | "pytest" | "py.test" => return true,
                    _ => return false,
                }
            }
            "npm" | "pnpm" | "yarn" => {
                let next_idx = skip_wrapper_flags(
                    tokens,
                    idx + 1,
                    &["--cwd", "-C", "--dir", "--filter", "--prefix"],
                );
                let Some(sub) = tokens.get(next_idx) else {
                    return false;
                };
                match normalized_command_name(sub).as_str() {
                    "exec" | "dlx" | "run" => {
                        idx = skip_wrapper_flags(
                            tokens,
                            next_idx + 1,
                            &["--cwd", "-C", "--dir", "--filter", "--prefix"],
                        );
                        continue;
                    }
                    "vitest" | "jest" | "pytest" | "py.test" => return true,
                    _ => return false,
                }
            }
            "uv" | "poetry" => {
                let next_idx = skip_wrapper_flags(tokens, idx + 1, &["--directory", "-C"]);
                if tokens
                    .get(next_idx)
                    .is_some_and(|s| s.eq_ignore_ascii_case("run"))
                {
                    idx = skip_wrapper_flags(tokens, next_idx + 1, &["--with", "--python", "-p"]);
                    continue;
                }
                return false;
            }
            "vitest" | "jest" | "pytest" | "py.test" => return true,
            "node" => {
                return tokens
                    .get(idx + 1..)
                    .unwrap_or(&[])
                    .iter()
                    .take_while(|t| t.as_str() != "--")
                    .any(|t| {
                        let low = t.to_ascii_lowercase();
                        low == "--test" || low.starts_with("--test=")
                    });
            }
            "python" | "python3" | "py" => {
                let rest = tokens.get(idx + 1..).unwrap_or(&[]);
                return rest.windows(2).any(|w| {
                    matches!(
                        w,
                        [flag, mod_name]
                            if flag == "-m"
                                && matches!(
                                    mod_name.to_ascii_lowercase().as_str(),
                                    "pytest" | "unittest"
                                )
                    )
                });
            }
            _ => return false,
        }
    }
}

fn script_invokes_competing_test_runner(script: &str) -> bool {
    split_shell_command_segments(script)
        .iter()
        .any(|seg| segment_invokes_competing_test_runner(seg))
}

/// Resolves the primary JS/TS test framework to `bun:test` when multiple JS/TS frameworks
/// are detected across a monorepo and the root `package.json` establishes unambiguous Bun
/// runner authority:
/// - All detected frameworks are JS/TS (`bun:test`, `node:test`, `vitest`, `jest`),
///   and `bun:test` is among them.
/// - Root `package.json` declares `"packageManager": "bun@..."` (or `"bun"`), OR declares
///   `"engines": { "bun": "..." }` alongside root `bun.lock`, `bun.lockb`, or `bunfig.toml`.
/// - Root `scripts.test` (if present) does NOT explicitly invoke a competing primary runner
///   (`vitest`, `jest`, `node ... --test`, or `pytest`).
///
/// Returns `None` (preserving strict fail-closed `CONFLICT`) whenever any condition is unmet,
/// such as mixed non-JS frameworks (`pytest` + `bun:test`), non-Bun package managers, or a
/// conflicting root test script.
pub fn resolve_authoritative_bun_framework(
    detected_frameworks: &BTreeSet<String>,
    root_package_json: Option<&serde_json::Map<String, serde_json::Value>>,
    has_bun_lock_or_config: bool,
) -> Option<AuthoritativeFrameworkResolution> {
    if detected_frameworks.len() <= 1 || !detected_frameworks.contains("bun:test") {
        return None;
    }
    if !detected_frameworks
        .iter()
        .all(|fw| matches!(fw.as_str(), "bun:test" | "node:test" | "vitest" | "jest"))
    {
        return None;
    }
    let doc = root_package_json?;

    let pm_is_bun = doc
        .get("packageManager")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|raw| {
            let trimmed = raw.trim();
            trimmed == "bun" || trimmed.starts_with("bun@")
        });
    let engines_bun = doc
        .get("engines")
        .and_then(serde_json::Value::as_object)
        .and_then(|engines| engines.get("bun"))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|v| !v.trim().is_empty());

    if !(pm_is_bun || (engines_bun && has_bun_lock_or_config)) {
        return None;
    }

    if let Some(script) = doc
        .get("scripts")
        .and_then(serde_json::Value::as_object)
        .and_then(|scripts| scripts.get("test"))
        .and_then(serde_json::Value::as_str)
        && script_invokes_competing_test_runner(script)
    {
        return None;
    }

    let secondary_frameworks: Vec<String> = detected_frameworks
        .iter()
        .filter(|fw| fw.as_str() != "bun:test")
        .cloned()
        .collect();
    Some(AuthoritativeFrameworkResolution {
        framework: "bun:test",
        secondary_frameworks,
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

    let symlink_ref = Arc::new(Mutex::new(BTreeSet::<String>::new()));
    let unreadable_ref = Arc::new(Mutex::new(BTreeMap::<String, String>::new()));
    let collectors = ResilientWalkCollectors {
        noisy: None,
        symlinks: Arc::clone(&symlink_ref),
        unreadable: Arc::clone(&unreadable_ref),
        skip_noisy_symlinks: false,
    };

    for result in build_resilient_walk(root, extra_excludes_lower, &collectors) {
        match result {
            Ok(entry) => {
                let Some(rel) = resilient_entry_rel(root, &entry) else {
                    continue;
                };
                let path = entry.path();
                let key = crate::common::portable_path_key(&rel)?;
                if let Some(existing) = spellings.get(&key)
                    && existing != &rel
                {
                    return Err("PORTABLE_PATH_COLLISION".to_string());
                }
                spellings.insert(key, rel.clone());
                if let Some(ft) = entry.file_type()
                    && ft.is_file()
                    && !ft.is_symlink()
                {
                    files.push(rel);
                    continue;
                }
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
        links.extend(guard.iter().cloned());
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

#[cfg(test)]
mod hygiene_tests {
    use super::*;

    #[test]
    fn test_hygiene_detects_skipped_trivial_and_empty_tests_without_false_positives() {
        let mut summary = TestHygieneSummary::default();

        // JS/TS: skipped, trivial, comment ignored, and `exit()` must NOT match `xit()`
        analyze_test_file_hygiene(
            "tests/auth.test.ts",
            r#"
import { test, expect } from "bun:test";
// test.skip("commented out")
test.skip("temporarily disabled", () => {
  expect(1).toBe(2);
});
test("weak check", () => {
  process.exit(0);
  expect(true).toBe(true);
});
"#,
            false,
            &mut summary,
        );
        assert_eq!(summary.scanned_test_files, 1);
        assert_eq!(summary.skipped_tests, 1);
        assert_eq!(summary.trivial_assertions, 1);
        assert_eq!(summary.empty_test_files, 0);

        // Python: unconditional @pytest.mark.skip + @unittest.skip + assert True,
        // while conditional decorators (@pytest.mark.skipif, @unittest.skipIf, @unittest.skipUnless)
        // must NOT be counted as skipped tests.
        analyze_test_file_hygiene(
            "tests/test_bot.py",
            r#"
import pytest
import unittest
# assert True
@pytest.mark.skip(reason="todo")
def test_skip_me():
    assert 2 + 2 == 4

@pytest.mark.skipif(False, reason="conditional")
def test_conditional_pytest():
    assert 2 + 2 == 4

@unittest.skipIf(False, "conditional")
def test_conditional_unittest_if():
    assert 2 + 2 == 4

@unittest.skipUnless(True, "enabled")
def test_conditional_unittest_unless():
    assert 2 + 2 == 4

def test_tautology():
    assert True
"#,
            false,
            &mut summary,
        );
        assert_eq!(summary.scanned_test_files, 2);
        assert_eq!(summary.skipped_tests, 2);
        assert_eq!(summary.trivial_assertions, 2);
        assert_eq!(summary.empty_test_files, 0);

        // Rust: #[ignore] + assert!(true)
        analyze_test_file_hygiene(
            "tests/engine_test.rs",
            r#"
#[test]
#[ignore]
fn ignored_case() {
    assert_eq!(2 + 2, 4);
}

#[test]
fn weak_case() {
    assert!(true);
}
"#,
            false,
            &mut summary,
        );
        assert_eq!(summary.scanned_test_files, 3);
        assert_eq!(summary.skipped_tests, 3);
        assert_eq!(summary.trivial_assertions, 3);
        assert_eq!(summary.empty_test_files, 0);

        // Empty test file (test decl, zero assertions)
        analyze_test_file_hygiene(
            "tests/empty.test.js",
            r#"
import { test } from "node:test";
test("does nothing", () => {
  const x = 1 + 1;
});
"#,
            false,
            &mut summary,
        );
        assert_eq!(summary.empty_test_files, 1);
        assert_eq!(summary.sample_findings.len(), MAX_HYGIENE_SAMPLE_FINDINGS);

        // Truncated test file must NOT false-positive as empty_test_files
        let mut trunc_summary = TestHygieneSummary::default();
        analyze_test_file_hygiene(
            "tests/huge.test.js",
            "test('big', () => { const a = 1; });",
            true,
            &mut trunc_summary,
        );
        assert_eq!(trunc_summary.empty_test_files, 0);

        // Python tests using pytest.raises / pytest.warns must NOT false-positive as empty_test_files
        let mut py_raises_summary = TestHygieneSummary::default();
        analyze_test_file_hygiene(
            "tests/test_errors.py",
            r#"
import pytest

def test_invalid_integer():
    with pytest.raises(ValueError):
        int("not an integer")

def test_warning():
    with pytest.warns(UserWarning):
        import warnings
        warnings.warn("careful", UserWarning)
"#,
            false,
            &mut py_raises_summary,
        );
        assert_eq!(py_raises_summary.empty_test_files, 0);
        assert_eq!(py_raises_summary.total_findings(), 0);

        // String literals, template literals, and Rust raw strings must NOT trigger false positives
        let mut string_literal_summary = TestHygieneSummary::default();
        analyze_test_file_hygiene(
            "tests/renderer.test.ts",
            r#"
import { test, expect } from "bun:test";
test("renders code example", () => {
  expect(render()).toBe('expect(true).toBe(true)');
  expect(renderSkip()).toContain("test.skip('ignored')");
  expect(renderTpl()).toBe(`expect(1).toBe(1)`);
});
"#,
            false,
            &mut string_literal_summary,
        );
        analyze_test_file_hygiene(
            "tests/rust_strings_test.rs",
            r##"
#[test]
fn checks_rendered_rust_example() {
    let fixture = r#"
#[ignore]
assert!(true);
"#;
    assert!(fixture.contains("assert!(true)"));
}
"##,
            false,
            &mut string_literal_summary,
        );
        assert_eq!(string_literal_summary.skipped_tests, 0);
        assert_eq!(string_literal_summary.trivial_assertions, 0);
        assert_eq!(string_literal_summary.empty_test_files, 0);
    }

    #[test]
    fn universal_scan_includes_inline_rust_tests_in_hygiene_summary() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-inline-rust-hygiene-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).expect("mkdir src");
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"inline-demo\"\nversion = \"0.1.0\"\n",
        )
        .expect("write Cargo.toml");
        fs::write(
            dir.join("src/lib.rs"),
            r#"
pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
mod tests {
    #[test]
    #[ignore]
    fn skipped_unit() {
        assert_eq!(super::add(1, 2), 3);
    }

    #[test]
    fn weak_unit() {
        assert!(true);
    }
}
"#,
        )
        .expect("write src/lib.rs");

        let report =
            inspect_repository_universal(&dir, &RepositoryScanOptions::default()).expect("scan");
        assert_eq!(report.test_hygiene.scanned_test_files, 1);
        assert_eq!(report.test_hygiene.skipped_tests, 1);
        assert_eq!(report.test_hygiene.trivial_assertions, 1);
        assert_eq!(report.test_hygiene.empty_test_files, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn universal_scan_detects_nested_pytest_in_large_ts_monorepo_and_avoids_junit_false_positive() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-monorepo-pytest-junit-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("packages/app/__tests__")).expect("mkdir ts tests");
        fs::create_dir_all(dir.join("tools/checks")).expect("mkdir py tests");
        // Create 160 TS tests before `tools/` alphabetically to verify per-extension sampling
        for idx in 0..160 {
            fs::write(
                dir.join(format!("packages/app/__tests__/case_{idx:03}.test.ts")),
                "import { describe, it, expect } from 'vitest';\ndescribe('x', () => { it('ok', () => expect(1).toBe(1)); });\n",
            )
            .expect("write ts test");
        }
        fs::write(
            dir.join("tools/checks/test_pipeline.py"),
            "import pytest\n\ndef test_ok():\n    assert 1 + 1 == 2\n",
        )
        .expect("write py test");
        // Gradle file with only a commented mention of junit must NOT trigger junit detection
        fs::write(
            dir.join("build.gradle"),
            "// placeholder comment mentioning junit reporter\nplugins { id 'base' }\n",
        )
        .expect("write build.gradle");

        let report =
            inspect_repository_universal(&dir, &RepositoryScanOptions::default()).expect("scan");
        assert!(
            report
                .detected_test_frameworks
                .iter()
                .any(|f| f == "vitest"),
            "expected vitest in {:?}",
            report.detected_test_frameworks
        );
        assert!(
            report
                .detected_test_frameworks
                .iter()
                .any(|f| f == "pytest"),
            "expected nested pytest in {:?}",
            report.detected_test_frameworks
        );
        assert!(
            !report.detected_test_frameworks.iter().any(|f| f == "junit"),
            "commented junit must not trigger false positive: {:?}",
            report.detected_test_frameworks
        );

        // Gradle map-style JUnit dependency MUST still be detected
        fs::write(
            dir.join("build.gradle"),
            "dependencies {\n    testImplementation group: 'junit', name: 'junit', version: '4.13.2'\n}\n",
        )
        .expect("write gradle junit");
        let report_junit =
            inspect_repository_universal(&dir, &RepositoryScanOptions::default()).expect("scan 2");
        assert!(
            report_junit
                .detected_test_frameworks
                .iter()
                .any(|f| f == "junit"),
            "expected Gradle map-style junit in {:?}",
            report_junit.detected_test_frameworks
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn authoritative_bun_framework_resolution_handles_monorepo_and_stays_fail_closed() {
        let parse_obj = |raw: &str| {
            serde_json::from_str::<serde_json::Value>(raw)
                .unwrap()
                .as_object()
                .unwrap()
                .clone()
        };
        let fw_set = |items: &[&str]| -> BTreeSet<String> {
            items.iter().map(|s| (*s).to_string()).collect()
        };

        // 1. Root `packageManager: "bun@1.4.4"` + `scripts.test: "bun test"` resolves bun:test cleanly.
        let pkg_bun_pm = parse_obj(
            r#"{
                "name": "acme-monorepo",
                "packageManager": "bun@1.4.4",
                "engines": { "bun": "1.4.4" },
                "scripts": { "test": "bun test" }
            }"#,
        );
        let resolved = resolve_authoritative_bun_framework(
            &fw_set(&["bun:test", "node:test", "vitest"]),
            Some(&pkg_bun_pm),
            true,
        )
        .expect("should resolve bun:test via root packageManager");
        assert_eq!(resolved.framework, "bun:test");
        assert_eq!(
            resolved.secondary_frameworks,
            vec!["node:test".to_string(), "vitest".to_string()]
        );

        // 2. Root `engines.bun` + `bun.lock`/`bunfig.toml` resolves bun:test even without packageManager.
        let pkg_engines_only = parse_obj(
            r#"{
                "name": "acme-monorepo",
                "engines": { "bun": ">=1.2.0" }
            }"#,
        );
        assert!(
            resolve_authoritative_bun_framework(
                &fw_set(&["bun:test", "vitest"]),
                Some(&pkg_engines_only),
                true,
            )
            .is_some()
        );
        // Without bun.lock/bunfig.toml, engines.bun alone is NOT sufficient (fail-closed).
        assert!(
            resolve_authoritative_bun_framework(
                &fw_set(&["bun:test", "vitest"]),
                Some(&pkg_engines_only),
                false,
            )
            .is_none()
        );

        // 3. Conflicting root scripts.test (regardless of flag ordering, whitespace, env prefixes,
        //    or shell chains) MUST stay fail-closed.
        for conflicting_script in [
            "vitest run",
            "bunx vitest run",
            "bun run --bun vitest",
            "jest --ci",
            "node --test",
            "node --no-warnings --test",
            "node   --test",
            "NODE_ENV=test node --no-warnings --import tsx --test tests/",
            "cross-env NODE_ENV=test node --no-warnings --test",
            "bun test && node --no-warnings --test",
            "bun test; vitest run",
            "python -m pytest",
        ] {
            let pkg_conflict = parse_obj(&format!(
                r#"{{
                    "name": "acme-monorepo",
                    "packageManager": "bun@1.4.4",
                    "scripts": {{ "test": "{conflicting_script}" }}
                }}"#
            ));
            assert!(
                resolve_authoritative_bun_framework(
                    &fw_set(&["bun:test", "node:test", "vitest"]),
                    Some(&pkg_conflict),
                    true,
                )
                .is_none(),
                "expected fail-closed CONFLICT for competing root script: {conflicting_script}"
            );
        }

        // Non-competing Bun scripts (including env prefixes, `bun run`, or test-name filters)
        // MUST still resolve cleanly to `bun:test`.
        for bun_script in [
            "bun test",
            "NODE_ENV=test bun test --bail",
            "bun run test:unit",
            "bun run --cwd packages/core test",
            "bun test --test-name-pattern vitest",
        ] {
            let pkg_bun = parse_obj(&format!(
                r#"{{
                    "name": "acme-monorepo",
                    "packageManager": "bun@1.4.4",
                    "scripts": {{ "test": "{bun_script}" }}
                }}"#
            ));
            assert!(
                resolve_authoritative_bun_framework(
                    &fw_set(&["bun:test", "node:test", "vitest"]),
                    Some(&pkg_bun),
                    true,
                )
                .is_some(),
                "expected bun:test authority for Bun root script: {bun_script}"
            );
        }

        // 4. Non-Bun package managers and mixed-language repos (pytest + bun:test) MUST stay fail-closed.
        let pkg_pnpm = parse_obj(r#"{"name":"acme","packageManager":"pnpm@9.0.0"}"#);
        assert!(
            resolve_authoritative_bun_framework(
                &fw_set(&["vitest", "jest"]),
                Some(&pkg_pnpm),
                false,
            )
            .is_none()
        );
        assert!(
            resolve_authoritative_bun_framework(
                &fw_set(&["bun:test", "pytest"]),
                Some(&pkg_bun_pm),
                true,
            )
            .is_none()
        );
        // 5. Bun packageManager without `bun:test` in detected frameworks stays fail-closed.
        assert!(
            resolve_authoritative_bun_framework(
                &fw_set(&["vitest", "jest"]),
                Some(&pkg_bun_pm),
                true,
            )
            .is_none()
        );
    }
}
