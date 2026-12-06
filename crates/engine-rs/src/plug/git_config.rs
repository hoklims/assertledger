//! Pure-Rust Git metadata, HEAD OID, and effective `core.hooksPath` resolution (zero shells).

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use crate::common::node_realpath;

pub(super) const MAX_GIT_META_BYTES: u64 = 256 * 1024;
const MAX_PACKED_REFS_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct GitDirInfo {
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
    pub is_worktree: bool,
}

pub(super) fn read_text_no_symlink(path: &Path, max_bytes: u64) -> Option<String> {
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

pub(super) fn resolve_git_pathname(base: &Path, raw: &str) -> Option<PathBuf> {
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
