//! Safe, idempotent, reversible harness integration (`assertledger plug` / `assertledger unplug`).
//!
//! Security & safety invariants:
//! - `#![forbid(unsafe_code)]`
//! - Never spawns a shell or external command.
//! - Generated MCP entries are ALWAYS strictly read-only (never `--allow-unsafe-execution`).
//! - Generated hooks are ALWAYS non-blocking by default (never `--strict`).
//! - Atomic conflict pre-flight: if any target conflicts, zero files are modified.
//! - Ownership lock (`.assertledger/plug.lock.json`) records SHA-256 digests so `unplug --write`
//!   only touches unmodified AssertLedger-managed artifacts and never overwrites user edits.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::common::{node_realpath, sha256_bytes};

pub const PLUG_LOCK_REL_PATH: &str = ".assertledger/plug.lock.json";
pub const SKILL_REL_PATH: &str = ".agents/skills/assertledger/SKILL.md";
pub const CLAUDE_SKILL_REL_PATH: &str = ".claude/skills/assertledger/SKILL.md";
pub const CURSOR_SKILL_REL_PATH: &str = ".cursor/skills/assertledger/SKILL.md";
pub const VSCODE_PROMPT_REL_PATH: &str = ".github/prompts/assertledger.prompt.md";
pub const SKILL_MARKER: &str = "<!-- assertledger-managed-skill -->";
pub const GIT_HOOK_REL_PATH: &str = ".git/hooks/pre-push";
pub const GIT_HOOK_MARKER: &str = "# assertledger-managed-hook";

const CLAUDE_HOOK_COMMAND: &str = "assertledger hook claude-code";
const CLAUDE_HOOK_GATE_COMMAND: &str = "assertledger hook claude-code --strict";
const CURSOR_HOOK_COMMAND: &str = "assertledger hook cursor";
const CURSOR_HOOK_GATE_COMMAND: &str = "assertledger hook cursor --strict";

fn is_assertledger_claude_hook(cmd: &str) -> bool {
    cmd == CLAUDE_HOOK_COMMAND || cmd == CLAUDE_HOOK_GATE_COMMAND
}

fn is_assertledger_cursor_hook(cmd: &str) -> bool {
    cmd == CURSOR_HOOK_COMMAND || cmd == CURSOR_HOOK_GATE_COMMAND
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Harness {
    ClaudeCode,
    Cursor,
    Codex,
    Vscode,
    Antigravity,
    Git,
}

impl Harness {
    pub fn as_str(self) -> &'static str {
        match self {
            Harness::ClaudeCode => "claude-code",
            Harness::Cursor => "cursor",
            Harness::Codex => "codex",
            Harness::Vscode => "vscode",
            Harness::Antigravity => "antigravity",
            Harness::Git => "git",
        }
    }

    pub fn all() -> &'static [Harness] {
        &[
            Harness::ClaudeCode,
            Harness::Cursor,
            Harness::Codex,
            Harness::Vscode,
            Harness::Antigravity,
            Harness::Git,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarnessSelection {
    Auto,
    All,
    Single(Harness),
}

impl HarnessSelection {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(HarnessSelection::Auto),
            "all" => Ok(HarnessSelection::All),
            "claude-code" => Ok(HarnessSelection::Single(Harness::ClaudeCode)),
            "cursor" => Ok(HarnessSelection::Single(Harness::Cursor)),
            "codex" => Ok(HarnessSelection::Single(Harness::Codex)),
            "vscode" => Ok(HarnessSelection::Single(Harness::Vscode)),
            "antigravity" => Ok(HarnessSelection::Single(Harness::Antigravity)),
            "git" => Ok(HarnessSelection::Single(Harness::Git)),
            _ => Err(format!(
                "Invalid --harness value '{raw}': expected auto|all|claude-code|cursor|codex|vscode|antigravity|git"
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlugActionItem {
    pub path: String,
    pub kind: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlugResult {
    pub schema_version: String,
    pub operation: String,
    pub mode: String,
    pub status: String,
    #[serde(default)]
    pub gate: bool,
    pub repository: String,
    pub harnesses: Vec<String>,
    pub actions: Vec<PlugActionItem>,
    pub conflicts: Vec<String>,
    pub lock_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlugLockEntry {
    pub path: String,
    pub kind: String,
    pub sha256: String,
    pub created_by_assertledger: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlugLockFile {
    pub schema_version: String,
    #[serde(default)]
    pub gate: bool,
    pub harnesses: Vec<String>,
    pub entries: Vec<PlugLockEntry>,
}

fn is_blocking_hook_path(rel_path: &str) -> bool {
    matches!(
        rel_path,
        GIT_HOOK_REL_PATH | ".claude/settings.json" | ".cursor/hooks.json"
    )
}

fn blocking_hook_strict_marker(rel_path: &str) -> Option<&'static str> {
    match rel_path {
        GIT_HOOK_REL_PATH => Some("assertledger hook git --strict"),
        ".claude/settings.json" => Some("assertledger hook claude-code --strict"),
        ".cursor/hooks.json" => Some("assertledger hook cursor --strict"),
        _ => None,
    }
}

fn has_active_blocking_hook_on_disk<'a>(
    root: &Path,
    paths: impl IntoIterator<Item = &'a str>,
) -> bool {
    paths.into_iter().any(|rel_path| {
        let Some(marker) = blocking_hook_strict_marker(rel_path) else {
            return false;
        };
        fs::read_to_string(root.join(rel_path))
            .map(|content| content.contains(marker))
            .unwrap_or(false)
    })
}

const MAX_GIT_META_BYTES: u64 = 256 * 1024;
const MAX_PACKED_REFS_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct GitDirInfo {
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
    pub is_worktree: bool,
}

fn read_text_no_symlink(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if crate::scan::is_symlink_or_reparse_dir(&meta)
        || !meta.file_type().is_file()
        || meta.len() > max_bytes
    {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn normalize_lexical_path(base: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolves `.git` both for standard repositories (`.git/` directory) and Git worktrees
/// (`.git` file containing `gitdir: ...`), strictly refusing symlinks/reparse points.
pub fn resolve_git_dirs(root: &Path) -> Option<GitDirInfo> {
    let dot_git = root.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if crate::scan::is_symlink_or_reparse_dir(&meta) {
        return None;
    }
    if meta.file_type().is_dir() {
        return Some(GitDirInfo {
            git_dir: dot_git.clone(),
            common_dir: dot_git,
            is_worktree: false,
        });
    }
    if meta.file_type().is_file() {
        let content = read_text_no_symlink(&dot_git, 4096)?;
        let line = content.lines().next()?.trim();
        let raw_gitdir = line
            .strip_prefix("gitdir:")
            .or_else(|| line.strip_prefix("GITDIR:"))?
            .trim();
        if raw_gitdir.is_empty() {
            return None;
        }
        let git_dir = normalize_lexical_path(root, raw_gitdir);
        let gd_meta = fs::symlink_metadata(&git_dir).ok()?;
        if crate::scan::is_symlink_or_reparse_dir(&gd_meta) || !gd_meta.file_type().is_dir() {
            return None;
        }
        let common_dir =
            if let Some(common_raw) = read_text_no_symlink(&git_dir.join("commondir"), 4096) {
                let trimmed = common_raw.lines().next().unwrap_or("").trim();
                if trimmed.is_empty() {
                    git_dir.clone()
                } else {
                    normalize_lexical_path(&git_dir, trimmed)
                }
            } else {
                git_dir.clone()
            };
        return Some(GitDirInfo {
            git_dir,
            common_dir,
            is_worktree: true,
        });
    }
    None
}

const MAX_GIT_CONFIG_INCLUDE_DEPTH: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectiveGitHooksPath {
    Default,
    Custom(String),
    Indeterminate(String),
}

fn resolve_git_pathname(base: &Path, raw: &str) -> Option<PathBuf> {
    if raw == "~" {
        let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
        return Some(PathBuf::from(home));
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
        return Some(normalize_lexical_path(&PathBuf::from(home), rest));
    }
    if raw.starts_with('~') {
        // `~username/...` expansion cannot be resolved portably without OS passwd lookups; fail closed.
        return None;
    }
    Some(normalize_lexical_path(base, raw))
}

/// Parses a simple single-line Git config value, failing closed (`None`) on any backslash
/// escape sequence or mixed/internal quotes so AssertLedger never diverges from Git's escape decoder.
fn parse_simple_git_config_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.contains('\\') {
        return None;
    }
    if trimmed.starts_with('"') {
        if !trimmed.ends_with('"') || trimmed.len() < 2 {
            return None;
        }
        let inner = &trimmed[1..trimmed.len() - 1];
        if inner.contains('"') {
            return None;
        }
        return Some(inner.to_string());
    }
    if trimmed.contains('"') {
        return None;
    }
    Some(trimmed.to_string())
}

fn strip_git_config_comment(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            out.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            out.push(ch);
            continue;
        }
        if !in_quotes && (ch == '#' || ch == ';') {
            break;
        }
        out.push(ch);
    }
    out
}

/// Parses Git's full boolean syntax (`true|yes|on`, `false|no|off|""`, and signed integer where
/// `0` is false and any non-zero integer is true). Returns `None` on unrecognized values so
/// callers fail closed.
fn parse_git_config_bool(val: &str) -> Option<bool> {
    match val.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" => Some(true),
        "false" | "no" | "off" | "" => Some(false),
        other => {
            if let Some(hex) = other.strip_prefix("0x") {
                i64::from_str_radix(hex, 16).ok().map(|n| n != 0)
            } else {
                other.parse::<i64>().ok().map(|n| n != 0)
            }
        }
    }
}

fn is_null_device_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        raw.eq_ignore_ascii_case("nul")
            || raw.eq_ignore_ascii_case("\\\\.\\nul")
            || raw == "/dev/null"
    }
    #[cfg(not(windows))]
    {
        raw == "/dev/null"
    }
}

fn discover_platform_git_system_configs() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !paths.contains(&p) {
            paths.push(p);
        }
    };

    #[cfg(windows)]
    {
        if let Some(pd) = std::env::var_os("PROGRAMDATA") {
            push_unique(PathBuf::from(pd).join("Git").join("config"));
        }
        for env_key in ["PROGRAMFILES", "PROGRAMFILES(X86)"] {
            if let Some(pf) = std::env::var_os(env_key) {
                push_unique(PathBuf::from(pf).join("Git").join("etc").join("gitconfig"));
            }
        }
    }
    #[cfg(not(windows))]
    {
        push_unique(PathBuf::from("/etc/gitconfig"));
        push_unique(PathBuf::from("/usr/local/etc/gitconfig"));
        push_unique(PathBuf::from("/opt/homebrew/etc/gitconfig"));
    }

    // Also locate `git` on PATH in pure Rust (zero process spawning) and inspect its prefix's
    // `etc/gitconfig` (covers custom prefixes, portable Git for Windows, Homebrew, Nix, etc.).
    if let Some(path_var) = std::env::var_os("PATH") {
        let exe_name = if cfg!(windows) { "git.exe" } else { "git" };
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(exe_name);
            if candidate.is_file() {
                let resolved = node_realpath(&candidate).unwrap_or(candidate);
                if let Some(bin_dir) = resolved.parent()
                    && let Some(prefix) = bin_dir.parent()
                {
                    push_unique(prefix.join("etc").join("gitconfig"));
                    // Git for Windows often places `git.exe` in `<Git>/cmd/git.exe` or `<Git>/mingw64/bin/git.exe`
                    if let Some(grand) = prefix.parent() {
                        push_unique(grand.join("etc").join("gitconfig"));
                    }
                }
                break;
            }
        }
    }

    paths
}

fn scan_git_config_file_for_hooks_path(
    path: &Path,
    depth: usize,
    conditional: bool,
    current: &mut EffectiveGitHooksPath,
    worktree_config_enabled: Option<&mut bool>,
) {
    if matches!(current, EffectiveGitHooksPath::Indeterminate(_)) {
        return;
    }
    // Git explicitly documents setting `GIT_CONFIG_GLOBAL=/dev/null` or `GIT_CONFIG_SYSTEM=/dev/null`
    // to skip reading that configuration scope.
    if is_null_device_path(path) {
        return;
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            *current = EffectiveGitHooksPath::Indeterminate(format!(
                "unreadable Git config '{}'; cannot verify effective core.hooksPath",
                path.display()
            ));
            return;
        }
    };
    if crate::scan::is_symlink_or_reparse_dir(&meta)
        || !meta.file_type().is_file()
        || meta.len() > MAX_GIT_META_BYTES
    {
        *current = EffectiveGitHooksPath::Indeterminate(format!(
            "refusing symlink or oversized Git config '{}'; cannot verify effective core.hooksPath",
            path.display()
        ));
        return;
    }
    let Ok(text) = fs::read_to_string(path) else {
        *current = EffectiveGitHooksPath::Indeterminate(format!(
            "failed to read Git config '{}'; cannot verify effective core.hooksPath",
            path.display()
        ));
        return;
    };

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Other,
        Core,
        Extensions,
        Include,
        IncludeIf,
    }
    let mut section = Section::Other;
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut wt_flag = worktree_config_enabled;

    for raw_line in text.lines() {
        let trimmed_raw = raw_line.trim_end_matches('\r');
        let stripped = strip_git_config_comment(trimmed_raw);
        let line = stripped.trim();
        if line.is_empty() {
            continue;
        }
        // Fail closed on Git line continuations (`\` at end of line) or unclosed quotes
        // spanning multiple lines so continued `core.hooksPath` values can never be misparsed.
        let unclosed_quotes = {
            let mut in_q = false;
            let mut esc = false;
            for ch in line.chars() {
                if esc {
                    esc = false;
                } else if ch == '\\' && in_q {
                    esc = true;
                } else if ch == '"' {
                    in_q = !in_q;
                }
            }
            in_q
        };
        if trimmed_raw.trim_end().ends_with('\\') || unclosed_quotes {
            *current = EffectiveGitHooksPath::Indeterminate(format!(
                "multi-line or backslash-continued Git config syntax in '{}'; cannot statically verify effective core.hooksPath",
                path.display()
            ));
            return;
        }
        if line.starts_with('[') {
            if let Some(close_idx) = line.find(']') {
                let header = line[1..close_idx].trim();
                let header_low = header.to_ascii_lowercase();
                section = if header_low == "core" {
                    Section::Core
                } else if header_low == "extensions" {
                    Section::Extensions
                } else if header_low == "include" {
                    Section::Include
                } else if header_low == "includeif"
                    || header_low.starts_with("includeif ")
                    || header_low.starts_with("includeif\t")
                {
                    Section::IncludeIf
                } else {
                    Section::Other
                };
                let rest = line[close_idx + 1..].trim();
                if rest.is_empty() {
                    continue;
                }
                // Inline key=value on the same line as a `[section]` header: fail closed if
                // it belongs to a sensitive section (`core`, `extensions`, `include*`).
                if section != Section::Other {
                    *current = EffectiveGitHooksPath::Indeterminate(format!(
                        "unsupported inline Git config syntax in '{}'; cannot verify effective core.hooksPath",
                        path.display()
                    ));
                    return;
                }
                continue;
            }
            *current = EffectiveGitHooksPath::Indeterminate(format!(
                "malformed Git config section header in '{}'; cannot verify effective core.hooksPath",
                path.display()
            ));
            return;
        }
        let Some((key, val)) = line.split_once('=') else {
            // In Git config, a bare key without `=` is an implicit boolean `true`.
            if section == Section::Extensions && line.eq_ignore_ascii_case("worktreeconfig") {
                if let Some(flag_ref) = wt_flag.as_deref_mut() {
                    if conditional {
                        *current = EffectiveGitHooksPath::Indeterminate(format!(
                            "conditional Git [includeIf] in '{}' sets extensions.worktreeConfig; cannot statically prove effective hooksPath",
                            path.display()
                        ));
                        return;
                    }
                    *flag_ref = true;
                }
            } else if section == Section::Core && line.eq_ignore_ascii_case("hookspath") {
                *current = EffectiveGitHooksPath::Indeterminate(format!(
                    "Git config '{}' defines bare core.hooksPath without a value",
                    path.display()
                ));
                return;
            }
            continue;
        };
        let key_trimmed = key.trim();
        let Some(cleaned) = parse_simple_git_config_value(val) else {
            if matches!(
                section,
                Section::Core | Section::Extensions | Section::Include | Section::IncludeIf
            ) && (key_trimmed.eq_ignore_ascii_case("hookspath")
                || key_trimmed.eq_ignore_ascii_case("worktreeconfig")
                || key_trimmed.eq_ignore_ascii_case("path"))
            {
                *current = EffectiveGitHooksPath::Indeterminate(format!(
                    "Git config '{}' uses backslash escapes or complex quoting for '{key_trimmed}'; cannot statically verify effective core.hooksPath",
                    path.display()
                ));
                return;
            }
            continue;
        };
        if section == Section::Core && key_trimmed.eq_ignore_ascii_case("hookspath") {
            if cleaned.is_empty() {
                *current = EffectiveGitHooksPath::Indeterminate(format!(
                    "Git config '{}' sets an empty core.hooksPath; default .git/hooks is disabled",
                    path.display()
                ));
                return;
            }
            if conditional {
                *current = EffectiveGitHooksPath::Indeterminate(format!(
                    "conditional Git [includeIf] in '{}' sets core.hooksPath ('{cleaned}'); cannot statically prove effective hooksPath",
                    path.display()
                ));
                return;
            }
            *current = EffectiveGitHooksPath::Custom(cleaned);
            continue;
        }
        if section == Section::Extensions && key_trimmed.eq_ignore_ascii_case("worktreeconfig") {
            if let Some(flag_ref) = wt_flag.as_deref_mut() {
                if conditional {
                    *current = EffectiveGitHooksPath::Indeterminate(format!(
                        "conditional Git [includeIf] in '{}' sets extensions.worktreeConfig; cannot statically prove effective hooksPath",
                        path.display()
                    ));
                    return;
                }
                if let Some(b) = parse_git_config_bool(&cleaned) {
                    *flag_ref = b;
                } else {
                    *current = EffectiveGitHooksPath::Indeterminate(format!(
                        "invalid extensions.worktreeConfig value '{cleaned}' in '{}'",
                        path.display()
                    ));
                    return;
                }
            }
            continue;
        }
        if cleaned.is_empty() {
            continue;
        }
        if matches!(section, Section::Include | Section::IncludeIf)
            && key_trimmed.eq_ignore_ascii_case("path")
        {
            let inc_conditional = conditional || section == Section::IncludeIf;
            if depth >= MAX_GIT_CONFIG_INCLUDE_DEPTH {
                *current = EffectiveGitHooksPath::Indeterminate(format!(
                    "Git config include depth limit exceeded at '{}'",
                    path.display()
                ));
                return;
            }
            let Some(target) = resolve_git_pathname(base_dir, &cleaned) else {
                *current = EffectiveGitHooksPath::Indeterminate(format!(
                    "unsupported tilde pathname '{cleaned}' in Git config '{}'; cannot verify effective core.hooksPath",
                    path.display()
                ));
                return;
            };
            scan_git_config_file_for_hooks_path(
                &target,
                depth + 1,
                inc_conditional,
                current,
                wt_flag.as_deref_mut(),
            );
            if matches!(current, EffectiveGitHooksPath::Indeterminate(_)) {
                return;
            }
        }
    }
}

/// Resolves Git's effective `core.hooksPath` in pure Rust across system, global, `[include]` /
/// `[includeIf]`, repository common config, worktree config (only when `extensions.worktreeConfig`
/// is enabled), and `GIT_CONFIG_*` environment vars. Fails closed (`Indeterminate`) on ambiguity.
pub fn resolve_effective_git_hooks_path(info: &GitDirInfo) -> EffectiveGitHooksPath {
    let mut state = EffectiveGitHooksPath::Default;

    // 1. System config (unless GIT_CONFIG_NOSYSTEM evaluates to Git boolean true; fail closed on invalid values)
    let nosystem = match std::env::var("GIT_CONFIG_NOSYSTEM") {
        Ok(raw) => match parse_git_config_bool(&raw) {
            Some(flag) => flag,
            None => {
                return EffectiveGitHooksPath::Indeterminate(format!(
                    "invalid GIT_CONFIG_NOSYSTEM boolean value '{raw}'; cannot verify effective core.hooksPath"
                ));
            }
        },
        Err(_) => false,
    };
    if !nosystem {
        if let Ok(sys_path) = std::env::var("GIT_CONFIG_SYSTEM") {
            let trimmed = sys_path.trim();
            if !trimmed.is_empty() {
                scan_git_config_file_for_hooks_path(Path::new(trimmed), 0, false, &mut state, None);
            }
        } else {
            // Without an explicit `GIT_CONFIG_SYSTEM`, we cannot statically know which platform
            // system config path the active `git` binary was compiled to read. Scan every
            // candidate independently and fail closed if ANY candidate defines `core.hooksPath`
            // (or is indeterminate), so an inactive stale system config can never inject a
            // contributor-controlled decoy `hooksPath`.
            for sys_cfg in discover_platform_git_system_configs() {
                let mut candidate_state = EffectiveGitHooksPath::Default;
                scan_git_config_file_for_hooks_path(&sys_cfg, 0, false, &mut candidate_state, None);
                match candidate_state {
                    EffectiveGitHooksPath::Default => {}
                    EffectiveGitHooksPath::Custom(hp) => {
                        state = EffectiveGitHooksPath::Indeterminate(format!(
                            "system Git config candidate '{}' sets core.hooksPath ('{hp}') without explicit GIT_CONFIG_SYSTEM; cannot statically verify which system config the active git binary reads",
                            sys_cfg.display()
                        ));
                        break;
                    }
                    EffectiveGitHooksPath::Indeterminate(reason) => {
                        state = EffectiveGitHooksPath::Indeterminate(reason);
                        break;
                    }
                }
            }
        }
    }

    // 2. Global user config (`GIT_CONFIG_GLOBAL`, or XDG + `~/.gitconfig`)
    if let Ok(global_path) = std::env::var("GIT_CONFIG_GLOBAL") {
        let trimmed = global_path.trim();
        if !trimmed.is_empty() {
            scan_git_config_file_for_hooks_path(Path::new(trimmed), 0, false, &mut state, None);
        }
    } else {
        let xdg_cfg = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(|v| PathBuf::from(v).join("git/config"))
            .or_else(|| {
                std::env::var_os("HOME")
                    .or_else(|| std::env::var_os("USERPROFILE"))
                    .map(|h| PathBuf::from(h).join(".config/git/config"))
            });
        if let Some(p) = xdg_cfg {
            scan_git_config_file_for_hooks_path(&p, 0, false, &mut state, None);
        }
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            scan_git_config_file_for_hooks_path(
                &PathBuf::from(home).join(".gitconfig"),
                0,
                false,
                &mut state,
                None,
            );
        }
    }

    // 3. Repository common config (also resolves `extensions.worktreeConfig`)
    let mut worktree_config_enabled = false;
    scan_git_config_file_for_hooks_path(
        &info.common_dir.join("config"),
        0,
        false,
        &mut state,
        Some(&mut worktree_config_enabled),
    );

    // 4. Worktree-local config (Git ONLY reads `config.worktree` when `extensions.worktreeConfig` is enabled)
    if worktree_config_enabled {
        scan_git_config_file_for_hooks_path(
            &info.git_dir.join("config.worktree"),
            0,
            false,
            &mut state,
            None,
        );
    }

    // 5. Environment overrides (`GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_*` / `GIT_CONFIG_PARAMETERS`)
    if let Ok(count_raw) = std::env::var("GIT_CONFIG_COUNT") {
        match count_raw.trim().parse::<usize>() {
            Ok(count) if count <= 256 => {
                for idx in 0..count {
                    let Ok(k) = std::env::var(format!("GIT_CONFIG_KEY_{idx}")) else {
                        return EffectiveGitHooksPath::Indeterminate(format!(
                            "GIT_CONFIG_COUNT={count} but GIT_CONFIG_KEY_{idx} is missing; cannot verify effective core.hooksPath"
                        ));
                    };
                    let key_lc = k.trim().to_ascii_lowercase();
                    if key_lc == "core.hookspath" {
                        match std::env::var(format!("GIT_CONFIG_VALUE_{idx}")) {
                            Ok(v) if !v.is_empty() => {
                                state = EffectiveGitHooksPath::Custom(v);
                            }
                            _ => {
                                state = EffectiveGitHooksPath::Indeterminate(
                                    "GIT_CONFIG_KEY specifies core.hooksPath with empty/missing value"
                                        .to_string(),
                                );
                            }
                        }
                    } else if key_lc == "include.path"
                        || key_lc.starts_with("includeif.")
                        || key_lc == "extensions.worktreeconfig"
                    {
                        return EffectiveGitHooksPath::Indeterminate(format!(
                            "GIT_CONFIG_KEY_{idx} sets '{k}'; cannot statically verify effective core.hooksPath"
                        ));
                    }
                }
            }
            _ => {
                return EffectiveGitHooksPath::Indeterminate(format!(
                    "invalid or excessive GIT_CONFIG_COUNT '{count_raw}'; cannot verify effective core.hooksPath"
                ));
            }
        }
    }
    if let Ok(params) = std::env::var("GIT_CONFIG_PARAMETERS") {
        let params_lc = params.to_ascii_lowercase();
        if params_lc.contains("hookspath")
            || params_lc.contains("include.")
            || params_lc.contains("includeif.")
            || params_lc.contains("worktreeconfig")
        {
            state = EffectiveGitHooksPath::Indeterminate(
                "GIT_CONFIG_PARAMETERS overrides hooksPath, include, or worktreeConfig; cannot statically verify effective hooksPath"
                    .to_string(),
            );
        }
    }

    state
}

/// Reads `[core] hooksPath` across Git's effective configuration scopes in pure Rust (no shell).
pub fn read_git_core_hooks_path(info: &GitDirInfo) -> Option<String> {
    match resolve_effective_git_hooks_path(info) {
        EffectiveGitHooksPath::Custom(hp) => Some(hp),
        _ => None,
    }
}

fn is_hex_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

const MAX_GIT_SYMREF_DEPTH: usize = 8;

/// Returns true when `root` has a Git `HEAD` entry OR a present/uninspectable `.git` entry
/// (such as a symlinked `.git` directory or malformed worktree pointer refused by
/// `resolve_git_dirs`), so callers fail closed instead of misclassifying the checkout as `no-git`.
pub fn has_git_head_file(root: &Path) -> bool {
    if let Some(info) = resolve_git_dirs(root) {
        return fs::symlink_metadata(info.git_dir.join("HEAD")).is_ok();
    }
    !matches!(
        fs::symlink_metadata(root.join(".git")),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

fn is_safe_git_ref_name(ref_name: &str) -> bool {
    !ref_name.is_empty()
        && !ref_name.starts_with('/')
        && !ref_name.contains('\\')
        && !ref_name
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

/// Resolves the current Git `HEAD` commit OID in pure Rust (supports standard repos, worktrees,
/// detached HEAD, bounded symbolic-ref chains, loose refs, and `packed-refs`).
pub fn read_git_head_oid(root: &Path) -> Option<String> {
    let info = resolve_git_dirs(root)?;
    let head_raw = read_text_no_symlink(&info.git_dir.join("HEAD"), 4096)?;
    let mut current_line = head_raw.lines().next()?.trim().to_string();

    for _ in 0..=MAX_GIT_SYMREF_DEPTH {
        if is_hex_oid(&current_line) {
            return Some(current_line.to_ascii_lowercase());
        }
        let ref_name = current_line.strip_prefix("ref:").map(str::trim)?;
        if !is_safe_git_ref_name(ref_name) {
            return None;
        }
        let mut next_line: Option<String> = None;
        for base in [&info.git_dir, &info.common_dir] {
            if let Some(ref_text) = read_text_no_symlink(&base.join(ref_name), 4096) {
                next_line = Some(ref_text.lines().next().unwrap_or("").trim().to_string());
                break;
            }
        }
        if let Some(next) = next_line {
            current_line = next;
            continue;
        }
        if let Some(packed) =
            read_text_no_symlink(&info.common_dir.join("packed-refs"), MAX_PACKED_REFS_BYTES)
        {
            for pline in packed.lines() {
                let trimmed = pline.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
                    continue;
                }
                let mut parts = trimmed.split_whitespace();
                if let (Some(oid), Some(name)) = (parts.next(), parts.next())
                    && name == ref_name
                    && is_hex_oid(oid)
                {
                    return Some(oid.to_ascii_lowercase());
                }
            }
        }
        return None;
    }
    None
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlugGateDetails {
    /// True when `.assertledger/plug.lock.json` enables `--gate` and at least one blocking hook is active.
    pub effective_gate_active: bool,
    /// True when the full expected protection gate is active (in a Git repo, requires active Git pre-push gate).
    pub full_gate_active: bool,
    pub git_repo_detected: bool,
    pub git_worktree: bool,
    pub git_gate_active: bool,
    pub ai_gate_active: bool,
    pub custom_git_hooks_path: Option<String>,
    pub gate_warning: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
enum StrictGitHookState {
    Active,
    NotExecutable,
    MissingOrUnchained,
}

fn strip_inline_shell_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'#' && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) {
            return &line[..idx];
        }
    }
    line
}

fn is_allowlisted_strict_git_hook_command(code: &str) -> bool {
    // Strictly allow ONLY bare `assertledger` / `testforge` (no directory path like `./attacker/assertledger`,
    // no quotes/expansions, no shell chaining/redirections) invoking `hook git --strict`.
    if code.contains([
        '/', '\\', '"', '\'', '$', '`', '|', '&', ';', '>', '<', '(', ')', '{', '}',
    ]) {
        return false;
    }
    let tokens: Vec<&str> = code.split_whitespace().collect();
    let cmd = if tokens.first() == Some(&"exec") {
        &tokens[1..]
    } else {
        &tokens[..]
    };
    if cmd.len() < 4 {
        return false;
    }
    let valid_prog = matches!(cmd[0], "assertledger" | "testforge");
    if !valid_prog || cmd[1] != "hook" || cmd[2] != "git" {
        return false;
    }
    // Every remaining argument must be an allowlisted hook flag (`--strict`, `--lang`, `fr`, `en`).
    let rest = &cmd[3..];
    rest.contains(&"--strict")
        && rest.iter().all(|tok| {
            matches!(
                *tok,
                "--strict" | "--lang" | "--lang=fr" | "--lang=en" | "fr" | "en"
            )
        })
}

fn is_allowlisted_errexit_only_set_line(code: &str) -> bool {
    matches!(
        code,
        "set -e" | "set -eu" | "set -euo pipefail" | "set -o errexit"
    )
}

fn is_allowlisted_hook_shebang(first_line: &str) -> bool {
    let trimmed = first_line.trim_end_matches('\r').trim();
    matches!(
        trimmed,
        "#!/bin/sh"
            | "#!/bin/sh -e"
            | "#!/usr/bin/env sh"
            | "#!/bin/bash"
            | "#!/bin/bash -e"
            | "#!/usr/bin/env bash"
    )
}

/// Strictly allowlist-validates that a Git `pre-push` hook unconditionally executes
/// `assertledger hook git --strict` without any arbitrary shell prelude, path override,
/// conditional branching, command prefix, dangerous shebang flags (`#!/bin/sh -n`), or
/// trailing exit-status masking.
fn script_invokes_strict_git_hook_unconditionally(content: &str) -> bool {
    // Fast path: exact byte-for-byte match with AssertLedger's managed strict pre-push wrapper.
    if content == git_pre_push_hook_content(true) {
        return true;
    }
    let mut lines = content.lines();
    let Some(first_line) = lines.next() else {
        return false;
    };
    if !is_allowlisted_hook_shebang(first_line) {
        return false;
    }
    let mut found_invocation = false;
    for raw_line in lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let code = strip_inline_shell_comment(trimmed).trim();
        if code.is_empty() {
            continue;
        }
        if !found_invocation && is_allowlisted_errexit_only_set_line(code) {
            continue;
        }
        if !found_invocation && is_allowlisted_strict_git_hook_command(code) {
            found_invocation = true;
            continue;
        }
        // Fail closed on ANY other shell line (arbitrary commands, `command exit 0`, `builtin`,
        // `source`, `if`, `set +e`, `PATH=...`, trailing commands, etc.).
        return false;
    }
    found_invocation
}

fn check_strict_git_hook(path: &Path) -> StrictGitHookState {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return StrictGitHookState::MissingOrUnchained;
    };
    if crate::scan::is_symlink_or_reparse_dir(&meta)
        || !meta.file_type().is_file()
        || meta.len() > MAX_GIT_META_BYTES
    {
        return StrictGitHookState::MissingOrUnchained;
    }
    let Ok(content) = fs::read_to_string(path) else {
        return StrictGitHookState::MissingOrUnchained;
    };
    if !script_invokes_strict_git_hook_unconditionally(&content) {
        return StrictGitHookState::MissingOrUnchained;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return StrictGitHookState::NotExecutable;
        }
    }
    StrictGitHookState::Active
}

/// Inspects the real blocking gate state on disk, including Git worktrees and custom `core.hooksPath`.
pub fn read_plug_gate_details(root: &Path) -> PlugGateDetails {
    let git_info = resolve_git_dirs(root);
    let git_repo_detected = git_info.is_some();
    let git_worktree = git_info.as_ref().is_some_and(|g| g.is_worktree);
    let effective_hooks_path = git_info
        .as_ref()
        .map(resolve_effective_git_hooks_path)
        .unwrap_or(EffectiveGitHooksPath::Default);
    let custom_git_hooks_path = match &effective_hooks_path {
        EffectiveGitHooksPath::Custom(hp) => Some(hp.clone()),
        _ => None,
    };

    let mut details = PlugGateDetails {
        git_repo_detected,
        git_worktree,
        custom_git_hooks_path: custom_git_hooks_path.clone(),
        ..PlugGateDetails::default()
    };

    let lock_gate = read_existing_lock(root)
        .ok()
        .flatten()
        .is_some_and(|lock| lock.gate);

    let ai_gate_active = if let Ok(Some(lock)) = read_existing_lock(root)
        && lock.gate
    {
        lock.entries.iter().any(|entry| {
            if entry.path == GIT_HOOK_REL_PATH {
                return false;
            }
            let Some(marker) = blocking_hook_strict_marker(&entry.path) else {
                return false;
            };
            read_text_no_symlink(&root.join(&entry.path), MAX_GIT_META_BYTES)
                .is_some_and(|content| content.contains(marker))
        })
    } else {
        false
    };

    // Inspect the effective Git pre-push hook independently of `lock.gate`: in repos with a
    // custom `core.hooksPath`, a Git worktree, or a user-owned pre-push hook (without Claude/Cursor
    // hooks), AssertLedger does not manage `.git/hooks/pre-push` so `lock.gate` may be `false`,
    // yet the user can still activate the Git gate externally by chaining `assertledger hook git --strict`.
    let git_gate_active = if let Some(ref info) = git_info {
        match &effective_hooks_path {
            EffectiveGitHooksPath::Indeterminate(reason) => {
                details.gate_warning = Some(reason.clone());
                false
            }
            EffectiveGitHooksPath::Custom(hp) => {
                if let Some(hooks_dir) = resolve_git_pathname(root, hp) {
                    match check_strict_git_hook(&hooks_dir.join("pre-push")) {
                        StrictGitHookState::Active => true,
                        StrictGitHookState::NotExecutable => {
                            details.gate_warning = Some(format!(
                                "Git hook {hp}/pre-push invokes 'assertledger hook git --strict' but is not executable (run chmod +x {hp}/pre-push)"
                            ));
                            false
                        }
                        StrictGitHookState::MissingOrUnchained => {
                            if lock_gate {
                                details.gate_warning = Some(format!(
                                    "Git core.hooksPath is set to '{hp}'; add 'assertledger hook git --strict' to {hp}/pre-push to activate Git push gating"
                                ));
                            }
                            false
                        }
                    }
                } else {
                    details.gate_warning = Some(format!(
                        "Git core.hooksPath '{hp}' uses unsupported tilde expansion or unset HOME; cannot verify Git push gating"
                    ));
                    false
                }
            }
            EffectiveGitHooksPath::Default if info.is_worktree => {
                match check_strict_git_hook(&info.common_dir.join("hooks").join("pre-push")) {
                    StrictGitHookState::Active => true,
                    StrictGitHookState::NotExecutable => {
                        details.gate_warning = Some(
                            "Main repository's .git/hooks/pre-push invokes 'assertledger hook git --strict' but is not executable (run chmod +x .git/hooks/pre-push)"
                                .to_string(),
                        );
                        false
                    }
                    StrictGitHookState::MissingOrUnchained => {
                        if lock_gate {
                            details.gate_warning = Some(
                                "Git worktree detected: add 'assertledger hook git --strict' to the main repository's .git/hooks/pre-push to activate Git push gating"
                                    .to_string(),
                            );
                        }
                        false
                    }
                }
            }
            EffectiveGitHooksPath::Default => {
                match check_strict_git_hook(&root.join(GIT_HOOK_REL_PATH)) {
                    StrictGitHookState::Active => true,
                    StrictGitHookState::NotExecutable => {
                        details.gate_warning = Some(
                            "Git hook .git/hooks/pre-push invokes 'assertledger hook git --strict' but is not executable (run chmod +x .git/hooks/pre-push)"
                                .to_string(),
                        );
                        false
                    }
                    StrictGitHookState::MissingOrUnchained => {
                        if lock_gate {
                            details.gate_warning = Some(
                                "Git pre-push hook does not invoke 'assertledger hook git --strict' (custom hook preserved or missing)"
                                    .to_string(),
                            );
                        }
                        false
                    }
                }
            }
        }
    } else {
        false
    };

    details.ai_gate_active = ai_gate_active;
    details.git_gate_active = git_gate_active;
    details.effective_gate_active = git_gate_active || ai_gate_active;
    details.full_gate_active = if git_repo_detected {
        git_gate_active
    } else {
        ai_gate_active
    };
    details
}

/// Returns `true` when `.assertledger/plug.lock.json` records `gate: true` AND at least one
/// tracked blocking hook file on disk is actually configured in `--strict` mode.
pub fn read_plug_gate_status(root: &Path) -> bool {
    read_plug_gate_details(root).effective_gate_active
}

/// Auto-detects present AI harnesses and Git in `root`.
pub fn detect_harnesses(root: &Path) -> Vec<Harness> {
    let mut detected = Vec::new();
    if root.join(".claude").exists() || root.join("CLAUDE.md").exists() {
        detected.push(Harness::ClaudeCode);
    }
    if root.join(".cursor").exists() {
        detected.push(Harness::Cursor);
    }
    if root.join(".codex").exists() || root.join("AGENTS.md").exists() {
        detected.push(Harness::Codex);
    }
    if root.join(".vscode").exists() {
        detected.push(Harness::Vscode);
    }
    if root.join(".gemini").exists()
        || root.join(".antigravity").exists()
        || root.join(".agent").exists()
    {
        detected.push(Harness::Antigravity);
    }
    if resolve_git_dirs(root).is_some() {
        detected.push(Harness::Git);
    }
    detected
}

fn skill_runbook_body() -> &'static str {
    "\
# AssertLedger — Guided Label Workflow (`/assertledger`)

Run the subcommand requested in `$ARGUMENTS` (default to **`start`** when no argument is given). Always reply in the user's language in plain, human-friendly terms.

## `/assertledger start` (default)
Guide the user cleanly to a **5/5 AssertLedger Label** with minimal friction:

1. **Check current status (read-only)**
   - Run `assertledger status --json`.
   - Summarize the current Label score (`X/5`) and what is missing in 2–3 plain lines.
   - If the repository is already `5/5`, celebrate the active AssertLedger Label and offer to prove a recent fix or open the visual report (`assertledger view .assertledger/last-manifest.json --open`).

2. **Produce ONE fast, real cryptographic proof** (when `proofVerified` is `false`)
   - Stay **strictly surgical**: target **ONE** fast, concrete regression fix or unit test.
   - **DO NOT** run slow monorepo-wide CI/lint gates or rewrite intentionally skipped legacy tests.
   - If an eligible recent Git fix exists, run `assertledger check` and copy `.assertledger/check-evidence/manifest.json` to `.assertledger/last-manifest.json`; otherwise build a minimal targeted `assertledger verify` campaign and save the JSON manifest with `--out .assertledger/last-manifest.json`.
   - Verify the manifest offline with `assertledger replay .assertledger/last-manifest.json --brief`.
   - Present the 3-world result clearly (fixed code passes, real bug caught by assertion, neutral change stays green).

3. **Offer to lock in continuous protection (5/5)** (once `proofVerified` is `true` and `blockingGateActive` is `false`)
   - Ask the user ONE simple confirmation question:
     *\"Your proof is verified (4/5)! Shall I enable the continuous protection gate (`assertledger install --gate`) so your project gets the ★ 5/5 AssertLedger Label?\"*
   - On confirmation, run `assertledger install --gate` and re-check `assertledger status`.
   - If a user-owned `.git/hooks/pre-push` was preserved untouched, do NOT overwrite it; show the single line (`assertledger hook git --strict`) they can optionally add.

## `/assertledger status`
- Run `assertledger status` and explain the result in plain language.

## `/assertledger gate`
- Check `assertledger status --json` first: only enable the blocking gate once `proofVerified` is `true`, then run `assertledger install --gate`.

## Hard Integrity Rules
- Operational errors (`PROCESS_CRASH`, `TIMEOUT`, `COMPILE_ERROR`, `COLLECTION_ERROR`, `EXECUTION_ERROR`) **NEVER** count as bug detection.
- Never edit or fabricate a proof manifest by hand.
- Keep MCP strictly read-only (`assertledger mcp --root .`).
"
}

fn portable_skill_content() -> String {
    format!(
        "\
---
name: assertledger
description: >-
  Guide the repository to a 5/5 AssertLedger Label: inspect tests, produce ONE fast
  cryptographically verified proof manifest, and enable continuous protection hooks.
  Supports `/assertledger start`, `/assertledger status`, and `/assertledger gate`.
argument-hint: \"[start|status|gate]\"
---
{SKILL_MARKER}

{}",
        skill_runbook_body()
    )
}

fn vscode_prompt_content() -> String {
    format!(
        "\
---
name: assertledger
description: \"Guide this repository to a 5/5 AssertLedger Label (status, ONE fast cryptographic proof, continuous gate).\"
argument-hint: \"[start|status|gate]\"
agent: \"agent\"
---
{SKILL_MARKER}

{}",
        skill_runbook_body()
    )
}

fn git_pre_push_hook_content(gate: bool) -> String {
    if gate {
        format!(
            "\
#!/bin/sh
{GIT_HOOK_MARKER}
# Blocking AssertLedger proof gate on push (opt-in via --gate).
if command -v assertledger >/dev/null 2>&1; then
  assertledger hook git --strict
  exit $?
fi
echo \"[assertledger] Blocking gate failed: 'assertledger' binary not found on PATH. Install AssertLedger or disable the gate with 'assertledger plug . --write'.\" >&2
exit 1
"
        )
    } else {
        format!(
            "\
#!/bin/sh
{GIT_HOOK_MARKER}
# Non-blocking advisory AssertLedger proof summary on push.
if command -v assertledger >/dev/null 2>&1; then
  assertledger hook git || true
fi
exit 0
"
        )
    }
}

fn read_only_mcp_entry() -> Value {
    json!({
        "command": "assertledger",
        "args": ["mcp", "--root", "."]
    })
}

fn vscode_read_only_mcp_entry() -> Value {
    json!({
        "type": "stdio",
        "command": "assertledger",
        "args": ["mcp", "--root", "."]
    })
}

fn claude_stop_hook_entry(gate: bool) -> Value {
    let command = if gate {
        CLAUDE_HOOK_GATE_COMMAND
    } else {
        CLAUDE_HOOK_COMMAND
    };
    json!({
        "hooks": [
            {
                "type": "command",
                "command": command
            }
        ]
    })
}

fn cursor_stop_hook_entry(gate: bool) -> Value {
    let command = if gate {
        CURSOR_HOOK_GATE_COMMAND
    } else {
        CURSOR_HOOK_COMMAND
    };
    json!({
        "command": command
    })
}

fn format_pretty_json(value: &Value) -> Result<String, String> {
    let serialized = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    Ok(format!("{serialized}\n"))
}

fn is_allowed_managed_path(rel_path: &str) -> bool {
    matches!(
        rel_path,
        SKILL_REL_PATH
            | CLAUDE_SKILL_REL_PATH
            | CURSOR_SKILL_REL_PATH
            | VSCODE_PROMPT_REL_PATH
            | ".mcp.json"
            | ".cursor/mcp.json"
            | ".vscode/mcp.json"
            | ".claude/settings.json"
            | ".cursor/hooks.json"
            | GIT_HOOK_REL_PATH
    )
}

fn check_no_symlink_components(root: &Path, rel_path: &str) -> Result<(), String> {
    if rel_path.is_empty()
        || rel_path.contains('\\')
        || rel_path.contains('\0')
        || rel_path.contains(':')
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
    {
        return Err(format!("PLUG_PATH_UNSAFE: {rel_path}"));
    }
    let parsed_rel = Path::new(rel_path);
    let mut cur = root.to_path_buf();
    let mut component_count = 0usize;
    for comp in parsed_rel.components() {
        let Component::Normal(segment) = comp else {
            return Err(format!("PLUG_PATH_UNSAFE: {rel_path}"));
        };
        let seg_str = segment.to_string_lossy();
        if seg_str.is_empty() || seg_str == "." || seg_str == ".." {
            return Err(format!("PLUG_PATH_UNSAFE: {rel_path}"));
        }
        component_count += 1;
        cur.push(segment);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if crate::scan::is_symlink_or_reparse_dir(&meta) {
                    return Err(format!("PLUG_SYMLINK_REFUSED: {rel_path}"));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(err.to_string()),
        }
    }
    if component_count == 0 {
        return Err(format!("PLUG_PATH_UNSAFE: {rel_path}"));
    }
    Ok(())
}

fn read_existing_lock(root: &Path) -> Result<Option<PlugLockFile>, String> {
    check_no_symlink_components(root, PLUG_LOCK_REL_PATH)?;
    let lock_path = root.join(PLUG_LOCK_REL_PATH);
    match fs::symlink_metadata(&lock_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Err("PLUG_LOCK_PATH_UNSAFE".to_string());
            }
        }
    }
    let raw = fs::read_to_string(&lock_path).map_err(|e| e.to_string())?;
    let parsed: PlugLockFile =
        serde_json::from_str(&raw).map_err(|e| format!("PLUG_LOCK_INVALID: {e}"))?;
    Ok(Some(parsed))
}

#[derive(Debug, Clone)]
enum PlannedWrite {
    Unchanged {
        rel_path: String,
        kind: String,
        current_bytes: Vec<u8>,
        created_by_assertledger: bool,
    },
    AlreadyInstalledExternal {
        rel_path: String,
        kind: String,
    },
    Write {
        rel_path: String,
        kind: String,
        action: String,
        content: Vec<u8>,
        executable: bool,
        created_by_assertledger: bool,
    },
    SkipExisting {
        rel_path: String,
        kind: String,
        detail: String,
    },
    Conflict {
        rel_path: String,
        kind: String,
        detail: String,
    },
}

fn is_existing_assertledger_skill(content: &str) -> bool {
    let normalized = content.replace("\r\n", "\n");
    normalized.starts_with("---\n")
        && normalized
            .lines()
            .skip(1)
            .take_while(|line| *line != "---")
            .any(|line| line.trim() == "name: assertledger")
}

fn plan_managed_text_file(
    root: &Path,
    rel_path: &str,
    kind: &str,
    marker: &str,
    desired_content: &str,
    executable: bool,
    prev_lock: &BTreeMap<String, PlugLockEntry>,
) -> Result<PlannedWrite, String> {
    check_no_symlink_components(root, rel_path)?;
    let full = root.join(rel_path);
    match fs::symlink_metadata(&full) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(PlannedWrite::Write {
            rel_path: rel_path.to_string(),
            kind: kind.to_string(),
            action: "CREATE".to_string(),
            content: desired_content.as_bytes().to_vec(),
            executable,
            created_by_assertledger: true,
        }),
        Err(err) => Err(err.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "target exists and is not a regular file".to_string(),
                });
            }
            let existing = fs::read(&full).map_err(|e| e.to_string())?;
            if existing == desired_content.as_bytes() {
                let created = prev_lock
                    .get(rel_path)
                    .map(|e| e.created_by_assertledger)
                    .unwrap_or(true);
                return Ok(PlannedWrite::Unchanged {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    current_bytes: existing,
                    created_by_assertledger: created,
                });
            }
            let existing_text = String::from_utf8_lossy(&existing);
            if existing_text.contains(marker) {
                let created = prev_lock
                    .get(rel_path)
                    .map(|e| e.created_by_assertledger)
                    .unwrap_or(true);
                Ok(PlannedWrite::Write {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    action: "UPDATE".to_string(),
                    content: desired_content.as_bytes().to_vec(),
                    executable,
                    created_by_assertledger: created,
                })
            } else if matches!(
                kind,
                "skill" | "claude-skill" | "cursor-skill" | "vscode-prompt"
            ) && is_existing_assertledger_skill(&existing_text)
            {
                Ok(PlannedWrite::AlreadyInstalledExternal {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                })
            } else {
                Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "existing user-owned file without AssertLedger marker".to_string(),
                })
            }
        }
    }
}

/// Plans a harness-specific skill/prompt mirror (`.claude/skills/assertledger/SKILL.md`,
/// `.cursor/skills/assertledger/SKILL.md`, `.github/prompts/assertledger.prompt.md`).
///
/// Security invariant: NEVER writes through a symlink or Windows NTFS directory junction.
/// In multi-agent repositories where `.claude/skills` or `.cursor/skills` is symlinked/junctioned
/// (commonly to `.agents/skills` or a shared user-managed skills directory), gracefully preserves
/// the link via `SkipExisting` instead of aborting the entire `install`/`plug` operation.
fn plan_optional_skill_mirror(
    root: &Path,
    rel_path: &str,
    kind: &str,
    desired_content: &str,
    prev_lock: &BTreeMap<String, PlugLockEntry>,
) -> Result<PlannedWrite, String> {
    match plan_managed_text_file(
        root,
        rel_path,
        kind,
        SKILL_MARKER,
        desired_content,
        false,
        prev_lock,
    ) {
        Ok(PlannedWrite::Conflict {
            rel_path,
            kind,
            detail,
        }) if detail == "target exists and is not a regular file" => {
            Ok(PlannedWrite::SkipExisting {
                rel_path,
                kind,
                detail: "symlink/junction preserved untouched; portable skill managed at .agents/skills/assertledger/SKILL.md".to_string(),
            })
        }
        Err(err) if err.starts_with("PLUG_SYMLINK_REFUSED:") => Ok(PlannedWrite::SkipExisting {
            rel_path: rel_path.to_string(),
            kind: kind.to_string(),
            detail: "symlink/junction preserved untouched; portable skill managed at .agents/skills/assertledger/SKILL.md".to_string(),
        }),
        other => other,
    }
}

fn plan_mcp_json_merge(
    root: &Path,
    rel_path: &str,
    kind: &str,
    container_key: &str,
    desired_entry: Value,
    prev_lock: &BTreeMap<String, PlugLockEntry>,
) -> Result<PlannedWrite, String> {
    check_no_symlink_components(root, rel_path)?;
    let full = root.join(rel_path);
    match fs::symlink_metadata(&full) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut servers = Map::new();
            servers.insert("assertledger".to_string(), desired_entry);
            let mut doc = Map::new();
            doc.insert(container_key.to_string(), Value::Object(servers));
            let formatted = format_pretty_json(&Value::Object(doc))?;
            Ok(PlannedWrite::Write {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                action: "CREATE".to_string(),
                content: formatted.into_bytes(),
                executable: false,
                created_by_assertledger: true,
            })
        }
        Err(err) => Err(err.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "target exists and is not a regular file".to_string(),
                });
            }
            let existing_bytes = fs::read(&full).map_err(|e| e.to_string())?;
            let Ok(mut parsed) = serde_json::from_slice::<Value>(&existing_bytes) else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "existing file contains invalid JSON".to_string(),
                });
            };
            let Some(root_obj) = parsed.as_object_mut() else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "existing JSON root is not an object".to_string(),
                });
            };
            if !root_obj.contains_key(container_key) {
                root_obj.insert(container_key.to_string(), Value::Object(Map::new()));
            }
            let Some(servers_obj) = root_obj
                .get_mut(container_key)
                .and_then(Value::as_object_mut)
            else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: format!("'{container_key}' is not a JSON object"),
                });
            };

            if let Some(current_entry) = servers_obj.get("assertledger") {
                if *current_entry == desired_entry {
                    let created = prev_lock
                        .get(rel_path)
                        .map(|e| e.created_by_assertledger)
                        .unwrap_or(false);
                    return Ok(PlannedWrite::Unchanged {
                        rel_path: rel_path.to_string(),
                        kind: kind.to_string(),
                        current_bytes: existing_bytes,
                        created_by_assertledger: created,
                    });
                }
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "foreign 'assertledger' MCP entry already exists".to_string(),
                });
            }

            servers_obj.insert("assertledger".to_string(), desired_entry);
            let formatted = format_pretty_json(&parsed)?;
            let created = prev_lock
                .get(rel_path)
                .map(|e| e.created_by_assertledger)
                .unwrap_or(false);
            Ok(PlannedWrite::Write {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                action: "MERGE".to_string(),
                content: formatted.into_bytes(),
                executable: false,
                created_by_assertledger: created,
            })
        }
    }
}

fn claude_stop_has_exact_command(entries: &[Value], expected: &str) -> bool {
    entries.iter().any(|item| {
        item.get("hooks")
            .and_then(Value::as_array)
            .is_some_and(|inner| {
                inner.iter().any(|h| {
                    h.get("command")
                        .and_then(Value::as_str)
                        .is_some_and(|c| c == expected)
                })
            })
    })
}

fn plan_claude_settings_merge(
    root: &Path,
    gate: bool,
    prev_lock: &BTreeMap<String, PlugLockEntry>,
) -> Result<PlannedWrite, String> {
    let rel_path = ".claude/settings.json";
    let kind = "claude-stop-hook";
    let expected_cmd = if gate {
        CLAUDE_HOOK_GATE_COMMAND
    } else {
        CLAUDE_HOOK_COMMAND
    };
    check_no_symlink_components(root, rel_path)?;
    let full = root.join(rel_path);

    match fs::symlink_metadata(&full) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let doc = json!({
                "hooks": {
                    "Stop": [claude_stop_hook_entry(gate)]
                }
            });
            let formatted = format_pretty_json(&doc)?;
            Ok(PlannedWrite::Write {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                action: "CREATE".to_string(),
                content: formatted.into_bytes(),
                executable: false,
                created_by_assertledger: true,
            })
        }
        Err(err) => Err(err.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "target exists and is not a regular file".to_string(),
                });
            }
            let existing_bytes = fs::read(&full).map_err(|e| e.to_string())?;
            let Ok(mut parsed) = serde_json::from_slice::<Value>(&existing_bytes) else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "existing .claude/settings.json contains invalid JSON".to_string(),
                });
            };
            let Some(root_obj) = parsed.as_object_mut() else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: ".claude/settings.json root is not a JSON object".to_string(),
                });
            };
            if !root_obj.contains_key("hooks") {
                root_obj.insert("hooks".to_string(), Value::Object(Map::new()));
            }
            let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "'hooks' in .claude/settings.json is not an object".to_string(),
                });
            };
            if !hooks_obj.contains_key("Stop") {
                hooks_obj.insert("Stop".to_string(), Value::Array(Vec::new()));
            }
            let Some(stop_arr) = hooks_obj.get_mut("Stop").and_then(Value::as_array_mut) else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "'hooks.Stop' in .claude/settings.json is not an array".to_string(),
                });
            };

            if claude_stop_has_exact_command(stop_arr, expected_cmd) {
                let created = prev_lock
                    .get(rel_path)
                    .map(|e| e.created_by_assertledger)
                    .unwrap_or(false);
                return Ok(PlannedWrite::Unchanged {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    current_bytes: existing_bytes,
                    created_by_assertledger: created,
                });
            }

            // Update any existing AssertLedger command in place (e.g. switching advisory <-> gate)
            // without deleting unrelated user hooks grouped in the same Stop entry.
            let mut updated_in_place = false;
            for item in stop_arr.iter_mut() {
                if let Some(inner) = item.get_mut("hooks").and_then(Value::as_array_mut) {
                    for hook in inner.iter_mut() {
                        if let Some(obj) = hook.as_object_mut()
                            && obj
                                .get("command")
                                .and_then(Value::as_str)
                                .is_some_and(is_assertledger_claude_hook)
                        {
                            obj.insert(
                                "command".to_string(),
                                Value::String(expected_cmd.to_string()),
                            );
                            updated_in_place = true;
                        }
                    }
                }
            }
            if !updated_in_place {
                stop_arr.push(claude_stop_hook_entry(gate));
            }
            let formatted = format_pretty_json(&parsed)?;
            let created = prev_lock
                .get(rel_path)
                .map(|e| e.created_by_assertledger)
                .unwrap_or(false);
            Ok(PlannedWrite::Write {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                action: if updated_in_place { "UPDATE" } else { "MERGE" }.to_string(),
                content: formatted.into_bytes(),
                executable: false,
                created_by_assertledger: created,
            })
        }
    }
}

fn cursor_stop_has_exact_command(entries: &[Value], expected: &str) -> bool {
    entries.iter().any(|item| {
        item.get("command")
            .and_then(Value::as_str)
            .is_some_and(|c| c == expected)
    })
}

fn plan_cursor_hooks_merge(
    root: &Path,
    gate: bool,
    prev_lock: &BTreeMap<String, PlugLockEntry>,
) -> Result<PlannedWrite, String> {
    let rel_path = ".cursor/hooks.json";
    let kind = "cursor-stop-hook";
    let expected_cmd = if gate {
        CURSOR_HOOK_GATE_COMMAND
    } else {
        CURSOR_HOOK_COMMAND
    };
    check_no_symlink_components(root, rel_path)?;
    let full = root.join(rel_path);

    match fs::symlink_metadata(&full) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let doc = json!({
                "version": 1,
                "hooks": {
                    "stop": [cursor_stop_hook_entry(gate)]
                }
            });
            let formatted = format_pretty_json(&doc)?;
            Ok(PlannedWrite::Write {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                action: "CREATE".to_string(),
                content: formatted.into_bytes(),
                executable: false,
                created_by_assertledger: true,
            })
        }
        Err(err) => Err(err.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "target exists and is not a regular file".to_string(),
                });
            }
            let existing_bytes = fs::read(&full).map_err(|e| e.to_string())?;
            let Ok(mut parsed) = serde_json::from_slice::<Value>(&existing_bytes) else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "existing .cursor/hooks.json contains invalid JSON".to_string(),
                });
            };
            let Some(root_obj) = parsed.as_object_mut() else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: ".cursor/hooks.json root is not a JSON object".to_string(),
                });
            };
            if !root_obj.contains_key("hooks") {
                root_obj.insert("hooks".to_string(), Value::Object(Map::new()));
            }
            let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "'hooks' in .cursor/hooks.json is not an object".to_string(),
                });
            };
            if !hooks_obj.contains_key("stop") {
                hooks_obj.insert("stop".to_string(), Value::Array(Vec::new()));
            }
            let Some(stop_arr) = hooks_obj.get_mut("stop").and_then(Value::as_array_mut) else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "'hooks.stop' in .cursor/hooks.json is not an array".to_string(),
                });
            };

            if cursor_stop_has_exact_command(stop_arr, expected_cmd) {
                let created = prev_lock
                    .get(rel_path)
                    .map(|e| e.created_by_assertledger)
                    .unwrap_or(false);
                return Ok(PlannedWrite::Unchanged {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    current_bytes: existing_bytes,
                    created_by_assertledger: created,
                });
            }

            let had_prev = stop_arr.iter().any(|item| {
                item.get("command")
                    .and_then(Value::as_str)
                    .is_some_and(is_assertledger_cursor_hook)
            });
            stop_arr.retain(|item| {
                item.get("command")
                    .and_then(Value::as_str)
                    .is_none_or(|c| !is_assertledger_cursor_hook(c))
            });
            stop_arr.push(cursor_stop_hook_entry(gate));
            let formatted = format_pretty_json(&parsed)?;
            let created = prev_lock
                .get(rel_path)
                .map(|e| e.created_by_assertledger)
                .unwrap_or(false);
            Ok(PlannedWrite::Write {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                action: if had_prev { "UPDATE" } else { "MERGE" }.to_string(),
                content: formatted.into_bytes(),
                executable: false,
                created_by_assertledger: created,
            })
        }
    }
}

fn write_file_safe(
    root: &Path,
    rel_path: &str,
    bytes: &[u8],
    executable: bool,
) -> Result<(), String> {
    check_no_symlink_components(root, rel_path)?;
    let full = root.join(rel_path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&full, bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&full)
            .map_err(|e| e.to_string())?
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&full, perms).map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    let _ = executable;
    Ok(())
}

fn cleanup_empty_ancestors(root: &Path, rel_path: &str) {
    let mut current = root.join(rel_path);
    while let Some(parent) = current.parent() {
        if parent == root || !parent.starts_with(root) {
            break;
        }
        // Never remove top-level `.git` or `.git/hooks`.
        if let Ok(rel) = parent.strip_prefix(root) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if rel_str == ".git" || rel_str == ".git/hooks" {
                break;
            }
        }
        match fs::read_dir(parent) {
            Ok(mut entries) => {
                if entries.next().is_none() {
                    let _ = fs::remove_dir(parent);
                    current = parent.to_path_buf();
                } else {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

/// Executes `assertledger plug` (advisory non-blocking hooks, dry-run by default).
pub fn plug_repository(
    requested_root: &Path,
    selection: HarnessSelection,
    write: bool,
) -> Result<PlugResult, String> {
    plug_repository_with_gate(requested_root, selection, write, false)
}

/// Executes `assertledger plug` with explicit `gate` mode (`false` = advisory default;
/// `true` = opt-in `--strict` blocking hooks).
pub fn plug_repository_with_gate(
    requested_root: &Path,
    selection: HarnessSelection,
    write: bool,
    gate: bool,
) -> Result<PlugResult, String> {
    let root = node_realpath(requested_root).map_err(|e| e.to_string())?;
    let meta = fs::metadata(&root).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }

    let harnesses: Vec<Harness> = match selection {
        HarnessSelection::Auto => detect_harnesses(&root),
        HarnessSelection::All => Harness::all().to_vec(),
        HarnessSelection::Single(h) => vec![h],
    };
    let include_root_mcp_always =
        matches!(selection, HarnessSelection::Auto | HarnessSelection::All);
    let preserve_existing_git_hook =
        matches!(selection, HarnessSelection::Auto | HarnessSelection::All);
    let require_git_dir = matches!(selection, HarnessSelection::Single(Harness::Git));

    plug_repository_internal(
        &root,
        &harnesses,
        include_root_mcp_always,
        preserve_existing_git_hook,
        require_git_dir,
        write,
        gate,
    )
}

/// Executes `assertledger plug` for an explicit list of selected harnesses (e.g. from the
/// interactive `start` wizard). Preserves an existing user-owned `.git/hooks/pre-push` hook
/// (`SKIP_EXISTING`) unless `Git` is the sole selected harness.
pub fn plug_repository_for_harnesses(
    requested_root: &Path,
    selected_harnesses: &[Harness],
    write: bool,
    gate: bool,
) -> Result<PlugResult, String> {
    let root = node_realpath(requested_root).map_err(|e| e.to_string())?;
    let meta = fs::metadata(&root).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }

    let unique: BTreeSet<Harness> = selected_harnesses.iter().copied().collect();
    let harnesses: Vec<Harness> = unique.into_iter().collect();
    let git_only = harnesses.len() == 1 && harnesses[0] == Harness::Git;
    plug_repository_internal(
        &root,
        &harnesses,
        harnesses.is_empty(),
        !git_only,
        git_only,
        write,
        gate,
    )
}

fn plug_repository_internal(
    root: &Path,
    harnesses: &[Harness],
    include_root_mcp_always: bool,
    preserve_existing_git_hook: bool,
    require_git_dir: bool,
    write: bool,
    gate: bool,
) -> Result<PlugResult, String> {
    let harness_set: BTreeSet<Harness> = harnesses.iter().copied().collect();
    let harness_names: Vec<String> = harnesses.iter().map(|h| h.as_str().to_string()).collect();

    let prev_lock_map: BTreeMap<String, PlugLockEntry> = read_existing_lock(root)?
        .map(|lock| {
            lock.entries
                .into_iter()
                .map(|e| (e.path.clone(), e))
                .collect()
        })
        .unwrap_or_default();

    let mut planned: Vec<PlannedWrite> = Vec::new();

    // 1. Always manage portable skill `.agents/skills/assertledger/SKILL.md`.
    planned.push(plan_managed_text_file(
        root,
        SKILL_REL_PATH,
        "skill",
        SKILL_MARKER,
        &portable_skill_content(),
        false,
        &prev_lock_map,
    )?);

    // 2. Project-level read-only `.mcp.json` when applicable.
    let include_root_mcp = include_root_mcp_always
        || harness_set.contains(&Harness::ClaudeCode)
        || harness_set.contains(&Harness::Codex)
        || harness_set.contains(&Harness::Antigravity);
    if include_root_mcp {
        planned.push(plan_mcp_json_merge(
            root,
            ".mcp.json",
            "mcp-server",
            "mcpServers",
            read_only_mcp_entry(),
            &prev_lock_map,
        )?);
    }

    // 3. Cursor MCP, unified `/assertledger` skill (Cursor 2.4+), & stop hook.
    if harness_set.contains(&Harness::Cursor) {
        planned.push(plan_mcp_json_merge(
            root,
            ".cursor/mcp.json",
            "cursor-mcp-server",
            "mcpServers",
            read_only_mcp_entry(),
            &prev_lock_map,
        )?);
        planned.push(plan_optional_skill_mirror(
            root,
            CURSOR_SKILL_REL_PATH,
            "cursor-skill",
            &portable_skill_content(),
            &prev_lock_map,
        )?);
        planned.push(plan_cursor_hooks_merge(root, gate, &prev_lock_map)?);
    }

    // 4. VS Code read-only MCP config & Copilot Chat `/assertledger` prompt file.
    if harness_set.contains(&Harness::Vscode) {
        planned.push(plan_mcp_json_merge(
            root,
            ".vscode/mcp.json",
            "vscode-mcp-server",
            "servers",
            vscode_read_only_mcp_entry(),
            &prev_lock_map,
        )?);
        planned.push(plan_optional_skill_mirror(
            root,
            VSCODE_PROMPT_REL_PATH,
            "vscode-prompt",
            &vscode_prompt_content(),
            &prev_lock_map,
        )?);
    }

    // 5. Claude Code unified `/assertledger` skill & Stop hook (advisory by default; --strict when gate == true).
    if harness_set.contains(&Harness::ClaudeCode) {
        planned.push(plan_optional_skill_mirror(
            root,
            CLAUDE_SKILL_REL_PATH,
            "claude-skill",
            &portable_skill_content(),
            &prev_lock_map,
        )?);
        planned.push(plan_claude_settings_merge(root, gate, &prev_lock_map)?);
    }

    // 6. Git pre-push hook (handles standard `.git/` directories, Git worktrees, and custom `core.hooksPath`).
    // When `core.hooksPath` is set (e.g. Husky / `.vite-hooks/_`) or the repo is a Git worktree,
    // never write a dead `.git/hooks/pre-push` that Git would ignore; emit an explicit notice instead.
    if harness_set.contains(&Harness::Git) {
        let chain_cmd = if gate {
            "assertledger hook git --strict"
        } else {
            "assertledger hook git"
        };
        if let Some(git_info) = resolve_git_dirs(root) {
            match resolve_effective_git_hooks_path(&git_info) {
                EffectiveGitHooksPath::Indeterminate(reason) => {
                    let detail = format!(
                        "{reason}; refusing to install .git/hooks/pre-push blindly — chain '{chain_cmd}' in your active Git pre-push hook"
                    );
                    if preserve_existing_git_hook {
                        planned.push(PlannedWrite::SkipExisting {
                            rel_path: GIT_HOOK_REL_PATH.to_string(),
                            kind: "git-pre-push-hook".to_string(),
                            detail,
                        });
                    } else {
                        planned.push(PlannedWrite::Conflict {
                            rel_path: GIT_HOOK_REL_PATH.to_string(),
                            kind: "git-pre-push-hook".to_string(),
                            detail,
                        });
                    }
                }
                EffectiveGitHooksPath::Custom(custom_hp) => {
                    let detail = format!(
                        "custom Git core.hooksPath detected ('{custom_hp}'); .git/hooks/pre-push would be ignored — chain '{chain_cmd}' in {custom_hp}/pre-push"
                    );
                    if preserve_existing_git_hook {
                        planned.push(PlannedWrite::SkipExisting {
                            rel_path: GIT_HOOK_REL_PATH.to_string(),
                            kind: "git-pre-push-hook".to_string(),
                            detail,
                        });
                    } else {
                        planned.push(PlannedWrite::Conflict {
                            rel_path: GIT_HOOK_REL_PATH.to_string(),
                            kind: "git-pre-push-hook".to_string(),
                            detail,
                        });
                    }
                }
                EffectiveGitHooksPath::Default if git_info.is_worktree => {
                    let detail = format!(
                        "Git worktree detected (.git is a file); configure '{chain_cmd}' in the main repository's .git/hooks/pre-push"
                    );
                    if preserve_existing_git_hook {
                        planned.push(PlannedWrite::SkipExisting {
                            rel_path: GIT_HOOK_REL_PATH.to_string(),
                            kind: "git-pre-push-hook".to_string(),
                            detail,
                        });
                    } else {
                        planned.push(PlannedWrite::Conflict {
                            rel_path: GIT_HOOK_REL_PATH.to_string(),
                            kind: "git-pre-push-hook".to_string(),
                            detail,
                        });
                    }
                }
                EffectiveGitHooksPath::Default => {
                    let planned_git = plan_managed_text_file(
                        root,
                        GIT_HOOK_REL_PATH,
                        "git-pre-push-hook",
                        GIT_HOOK_MARKER,
                        &git_pre_push_hook_content(gate),
                        true,
                        &prev_lock_map,
                    )?;
                    let planned_git = match planned_git {
                        PlannedWrite::Conflict {
                            rel_path,
                            kind,
                            detail,
                        } if preserve_existing_git_hook
                            && detail == "existing user-owned file without AssertLedger marker" =>
                        {
                            PlannedWrite::SkipExisting {
                                rel_path,
                                kind,
                                detail: format!(
                                    "existing user-owned pre-push hook preserved; add '{chain_cmd}' to chain it"
                                ),
                            }
                        }
                        other => other,
                    };
                    planned.push(planned_git);
                }
            }
        } else if require_git_dir {
            planned.push(PlannedWrite::Conflict {
                rel_path: GIT_HOOK_REL_PATH.to_string(),
                kind: "git-pre-push-hook".to_string(),
                detail: ".git directory not found".to_string(),
            });
        }
    }

    let mut actions = Vec::with_capacity(planned.len());
    let mut conflicts = Vec::new();
    let mut any_change = false;

    for item in &planned {
        match item {
            PlannedWrite::Unchanged { rel_path, kind, .. }
            | PlannedWrite::AlreadyInstalledExternal { rel_path, kind } => {
                actions.push(PlugActionItem {
                    path: rel_path.clone(),
                    kind: kind.clone(),
                    action: "UNCHANGED".to_string(),
                    detail: None,
                });
            }
            PlannedWrite::Write {
                rel_path,
                kind,
                action,
                ..
            } => {
                any_change = true;
                actions.push(PlugActionItem {
                    path: rel_path.clone(),
                    kind: kind.clone(),
                    action: action.clone(),
                    detail: None,
                });
            }
            PlannedWrite::SkipExisting {
                rel_path,
                kind,
                detail,
            } => {
                actions.push(PlugActionItem {
                    path: rel_path.clone(),
                    kind: kind.clone(),
                    action: "SKIP_EXISTING".to_string(),
                    detail: Some(detail.clone()),
                });
            }
            PlannedWrite::Conflict {
                rel_path,
                kind,
                detail,
            } => {
                conflicts.push(rel_path.clone());
                actions.push(PlugActionItem {
                    path: rel_path.clone(),
                    kind: kind.clone(),
                    action: "CONFLICT".to_string(),
                    detail: Some(detail.clone()),
                });
            }
        }
    }

    let mode = if write { "write" } else { "dry-run" }.to_string();
    let lock_full = root.join(PLUG_LOCK_REL_PATH).to_string_lossy().into_owned();
    let has_blocking_hook = actions.iter().any(|a| {
        is_blocking_hook_path(&a.path) && !matches!(a.action.as_str(), "CONFLICT" | "SKIP_EXISTING")
    });
    let effective_gate = gate && has_blocking_hook;

    if !conflicts.is_empty() {
        return Ok(PlugResult {
            schema_version: "1.0.0".to_string(),
            operation: "plug".to_string(),
            mode,
            status: "CONFLICT".to_string(),
            gate: effective_gate,
            repository: root.to_string_lossy().into_owned(),
            harnesses: harness_names,
            actions,
            conflicts,
            lock_path: lock_full,
        });
    }

    if !write {
        return Ok(PlugResult {
            schema_version: "1.0.0".to_string(),
            operation: "plug".to_string(),
            mode,
            status: if any_change { "DRY_RUN" } else { "UNCHANGED" }.to_string(),
            gate: effective_gate,
            repository: root.to_string_lossy().into_owned(),
            harnesses: harness_names,
            actions,
            conflicts,
            lock_path: lock_full,
        });
    }

    // Apply all writes and build updated ownership lockfile.
    let mut merged_entries: BTreeMap<String, PlugLockEntry> = prev_lock_map;
    let mut lock_harnesses: BTreeSet<String> = read_existing_lock(root)?
        .map(|l| l.harnesses.into_iter().collect())
        .unwrap_or_default();
    for h in &harness_names {
        lock_harnesses.insert(h.clone());
    }

    for item in &planned {
        match item {
            PlannedWrite::Write {
                rel_path,
                kind,
                content,
                executable,
                created_by_assertledger,
                ..
            } => {
                write_file_safe(root, rel_path, content, *executable)?;
                merged_entries.insert(
                    rel_path.clone(),
                    PlugLockEntry {
                        path: rel_path.clone(),
                        kind: kind.clone(),
                        sha256: sha256_bytes(content),
                        created_by_assertledger: *created_by_assertledger,
                    },
                );
            }
            PlannedWrite::Unchanged {
                rel_path,
                kind,
                current_bytes,
                created_by_assertledger,
            } => {
                merged_entries.insert(
                    rel_path.clone(),
                    PlugLockEntry {
                        path: rel_path.clone(),
                        kind: kind.clone(),
                        sha256: sha256_bytes(current_bytes),
                        created_by_assertledger: *created_by_assertledger,
                    },
                );
            }
            PlannedWrite::AlreadyInstalledExternal { .. }
            | PlannedWrite::SkipExisting { .. }
            | PlannedWrite::Conflict { .. } => {}
        }
    }

    let final_gate =
        has_active_blocking_hook_on_disk(root, merged_entries.keys().map(String::as_str));

    let lock_file = PlugLockFile {
        schema_version: "1.0.0".to_string(),
        gate: final_gate,
        harnesses: lock_harnesses.into_iter().collect(),
        entries: merged_entries.into_values().collect(),
    };
    let lock_json =
        format_pretty_json(&serde_json::to_value(&lock_file).map_err(|e| e.to_string())?)?;
    write_file_safe(root, PLUG_LOCK_REL_PATH, lock_json.as_bytes(), false)?;

    Ok(PlugResult {
        schema_version: "1.0.0".to_string(),
        operation: "plug".to_string(),
        mode,
        status: if any_change { "WRITTEN" } else { "UNCHANGED" }.to_string(),
        gate: final_gate,
        repository: root.to_string_lossy().into_owned(),
        harnesses: harness_names,
        actions,
        conflicts,
        lock_path: lock_full,
    })
}

fn entry_matches_selection(entry: &PlugLockEntry, selection: HarnessSelection) -> bool {
    match selection {
        HarnessSelection::Auto | HarnessSelection::All => true,
        HarnessSelection::Single(harness) => match harness {
            Harness::ClaudeCode => {
                matches!(
                    entry.kind.as_str(),
                    "claude-stop-hook" | "claude-skill" | "mcp-server"
                )
            }
            Harness::Cursor => {
                matches!(
                    entry.kind.as_str(),
                    "cursor-stop-hook" | "cursor-skill" | "cursor-mcp-server"
                )
            }
            Harness::Vscode => {
                matches!(entry.kind.as_str(), "vscode-mcp-server" | "vscode-prompt")
            }
            Harness::Codex | Harness::Antigravity => {
                matches!(entry.kind.as_str(), "mcp-server" | "skill")
            }
            Harness::Git => entry.kind == "git-pre-push-hook",
        },
    }
}

fn remove_managed_json_entry(kind: &str, bytes: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut parsed: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let Some(root_obj) = parsed.as_object_mut() else {
        return Err("JSON root is not an object".to_string());
    };

    match kind {
        "mcp-server" | "cursor-mcp-server" => {
            if let Some(servers) = root_obj
                .get_mut("mcpServers")
                .and_then(Value::as_object_mut)
            {
                servers.remove("assertledger");
                if servers.is_empty() {
                    root_obj.remove("mcpServers");
                }
            }
        }
        "vscode-mcp-server" => {
            if let Some(servers) = root_obj.get_mut("servers").and_then(Value::as_object_mut) {
                servers.remove("assertledger");
                if servers.is_empty() {
                    root_obj.remove("servers");
                }
            }
        }
        "claude-stop-hook" => {
            if let Some(hooks) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) {
                if let Some(stop) = hooks.get_mut("Stop").and_then(Value::as_array_mut) {
                    stop.retain(|item| {
                        !item
                            .get("hooks")
                            .and_then(Value::as_array)
                            .is_some_and(|inner| {
                                inner.iter().any(|h| {
                                    h.get("command")
                                        .and_then(Value::as_str)
                                        .is_some_and(is_assertledger_claude_hook)
                                })
                            })
                    });
                    if stop.is_empty() {
                        hooks.remove("Stop");
                    }
                }
                if hooks.is_empty() {
                    root_obj.remove("hooks");
                }
            }
        }
        "cursor-stop-hook" => {
            if let Some(hooks) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) {
                if let Some(stop) = hooks.get_mut("stop").and_then(Value::as_array_mut) {
                    stop.retain(|item| {
                        item.get("command")
                            .and_then(Value::as_str)
                            .is_none_or(|c| !is_assertledger_cursor_hook(c))
                    });
                    if stop.is_empty() {
                        hooks.remove("stop");
                    }
                }
                if hooks.is_empty() {
                    root_obj.remove("hooks");
                }
            }
        }
        _ => return Ok(None),
    }

    if root_obj.is_empty() {
        return Ok(None);
    }
    let formatted = format_pretty_json(&parsed)?;
    Ok(Some(formatted.into_bytes()))
}

enum PlannedUnplug {
    DeleteFile {
        entry: PlugLockEntry,
    },
    StripJsonEntry {
        entry: PlugLockEntry,
        new_bytes: Vec<u8>,
    },
    AlreadyAbsent {
        entry: PlugLockEntry,
    },
    PreservedUserModified {
        entry: PlugLockEntry,
        detail: String,
    },
}

/// Executes `assertledger unplug` (dry-run by default; modifies only when `write == true`).
///
/// Only removes files/entries recorded in `.assertledger/plug.lock.json` whose SHA-256 still
/// matches what AssertLedger wrote, guaranteeing user-modified files are NEVER touched.
pub fn unplug_repository(
    requested_root: &Path,
    selection: HarnessSelection,
    write: bool,
) -> Result<PlugResult, String> {
    let root = node_realpath(requested_root).map_err(|e| e.to_string())?;
    let meta = fs::metadata(&root).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }

    let mode = if write { "write" } else { "dry-run" }.to_string();
    let lock_full = root.join(PLUG_LOCK_REL_PATH).to_string_lossy().into_owned();

    let Some(lock) = read_existing_lock(&root)? else {
        return Ok(PlugResult {
            schema_version: "1.0.0".to_string(),
            operation: "unplug".to_string(),
            mode,
            status: "UNCHANGED".to_string(),
            gate: false,
            repository: root.to_string_lossy().into_owned(),
            harnesses: Vec::new(),
            actions: Vec::new(),
            conflicts: Vec::new(),
            lock_path: lock_full,
        });
    };

    let mut targeted: Vec<PlugLockEntry> = Vec::new();
    let mut kept_in_lock: Vec<PlugLockEntry> = Vec::new();
    for entry in lock.entries {
        if entry_matches_selection(&entry, selection) {
            targeted.push(entry);
        } else {
            kept_in_lock.push(entry);
        }
    }

    let mut plans: Vec<PlannedUnplug> = Vec::with_capacity(targeted.len());
    for entry in targeted {
        if !is_allowed_managed_path(&entry.path) {
            return Err(format!("PLUG_LOCK_PATH_UNSAFE: {}", entry.path));
        }
        check_no_symlink_components(&root, &entry.path)?;
        let full = root.join(&entry.path);
        match fs::symlink_metadata(&full) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                plans.push(PlannedUnplug::AlreadyAbsent { entry });
            }
            Err(err) => return Err(err.to_string()),
            Ok(m) => {
                if !m.file_type().is_file() || m.file_type().is_symlink() {
                    plans.push(PlannedUnplug::PreservedUserModified {
                        entry,
                        detail: "target is no longer a regular file".to_string(),
                    });
                    continue;
                }
                let current_bytes = fs::read(&full).map_err(|e| e.to_string())?;
                let current_hash = sha256_bytes(&current_bytes);
                if current_hash != entry.sha256 {
                    plans.push(PlannedUnplug::PreservedUserModified {
                        entry,
                        detail: "file modified by user (SHA-256 differs from plug.lock.json)"
                            .to_string(),
                    });
                    continue;
                }
                if entry.created_by_assertledger {
                    plans.push(PlannedUnplug::DeleteFile { entry });
                } else {
                    match remove_managed_json_entry(&entry.kind, &current_bytes) {
                        Ok(Some(new_bytes)) => {
                            plans.push(PlannedUnplug::StripJsonEntry { entry, new_bytes });
                        }
                        Ok(None) => {
                            plans.push(PlannedUnplug::DeleteFile { entry });
                        }
                        Err(detail) => {
                            plans.push(PlannedUnplug::PreservedUserModified { entry, detail });
                        }
                    }
                }
            }
        }
    }

    let mut actions = Vec::with_capacity(plans.len());
    let mut conflicts = Vec::new();
    let mut any_change = false;

    for plan in &plans {
        match plan {
            PlannedUnplug::DeleteFile { entry } => {
                any_change = true;
                actions.push(PlugActionItem {
                    path: entry.path.clone(),
                    kind: entry.kind.clone(),
                    action: "DELETE".to_string(),
                    detail: None,
                });
            }
            PlannedUnplug::StripJsonEntry { entry, .. } => {
                any_change = true;
                actions.push(PlugActionItem {
                    path: entry.path.clone(),
                    kind: entry.kind.clone(),
                    action: "REMOVE_ENTRY".to_string(),
                    detail: None,
                });
            }
            PlannedUnplug::AlreadyAbsent { entry } => {
                actions.push(PlugActionItem {
                    path: entry.path.clone(),
                    kind: entry.kind.clone(),
                    action: "ABSENT".to_string(),
                    detail: None,
                });
            }
            PlannedUnplug::PreservedUserModified { entry, detail } => {
                conflicts.push(entry.path.clone());
                actions.push(PlugActionItem {
                    path: entry.path.clone(),
                    kind: entry.kind.clone(),
                    action: "PRESERVED".to_string(),
                    detail: Some(detail.clone()),
                });
            }
        }
    }

    if !write {
        let status = if !conflicts.is_empty() {
            "CONFLICT"
        } else if any_change {
            "DRY_RUN"
        } else {
            "UNCHANGED"
        };
        return Ok(PlugResult {
            schema_version: "1.0.0".to_string(),
            operation: "unplug".to_string(),
            mode,
            status: status.to_string(),
            gate: lock.gate,
            repository: root.to_string_lossy().into_owned(),
            harnesses: lock.harnesses,
            actions,
            conflicts,
            lock_path: lock_full,
        });
    }

    for plan in &plans {
        match plan {
            PlannedUnplug::DeleteFile { entry } => {
                let full = root.join(&entry.path);
                if full.exists() {
                    fs::remove_file(&full).map_err(|e| e.to_string())?;
                }
                cleanup_empty_ancestors(&root, &entry.path);
            }
            PlannedUnplug::StripJsonEntry { entry, new_bytes } => {
                write_file_safe(&root, &entry.path, new_bytes, false)?;
            }
            PlannedUnplug::AlreadyAbsent { .. } => {}
            PlannedUnplug::PreservedUserModified { entry, .. } => {
                // Keep untouched; retain record or drop ownership? Drop from lock since user owns it now.
                let _ = entry;
            }
        }
    }

    if kept_in_lock.is_empty() {
        let lock_file_path = root.join(PLUG_LOCK_REL_PATH);
        if lock_file_path.exists() {
            fs::remove_file(&lock_file_path).map_err(|e| e.to_string())?;
        }
        cleanup_empty_ancestors(&root, PLUG_LOCK_REL_PATH);
    } else {
        let updated = PlugLockFile {
            schema_version: "1.0.0".to_string(),
            gate: lock.gate,
            harnesses: lock.harnesses.clone(),
            entries: kept_in_lock,
        };
        let lock_json =
            format_pretty_json(&serde_json::to_value(&updated).map_err(|e| e.to_string())?)?;
        write_file_safe(&root, PLUG_LOCK_REL_PATH, lock_json.as_bytes(), false)?;
    }

    let status = if !conflicts.is_empty() {
        "CONFLICT"
    } else if any_change {
        "REMOVED"
    } else {
        "UNCHANGED"
    };

    Ok(PlugResult {
        schema_version: "1.0.0".to_string(),
        operation: "unplug".to_string(),
        mode,
        status: status.to_string(),
        gate: false,
        repository: root.to_string_lossy().into_owned(),
        harnesses: lock.harnesses,
        actions,
        conflicts,
        lock_path: lock_full,
    })
}
