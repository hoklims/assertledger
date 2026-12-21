//! Core static AssertLedger engine (`src/engine/index.ts`):
//! repository analysis, static `doctor`/`init`/`audit`, and benchmark cache keys.
//!
//! Live process-spawning runners (`verify_campaign`, `doctor_repository_runtime`) live in
//! `engine-runtime-rs` per ADR-009.
//!
//! Safety invariants (AGENTS.md / ADR-006):
//! - Static `analyze`, `audit`, `doctor`, and `init` (dry-run) NEVER execute target tests
//!   or write files.

#![forbid(unsafe_code)]

use crate::common::{
    compare_ordinal, node_realpath, portable_path_key, sha256_canonical, sha256_str,
};
use crate::js;
use crate::js_tokens::{SyntaxKind, scan_javascript_tokens};
use crate::test_closure::{
    TestClosureInput, UnboundedClosureEdge, compute_test_closure, init_javascript_module_specifiers,
};
use ignore::WalkBuilder;
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

const DEFAULT_EXCLUDES: &[&str] = &[".git", ".testforge", "node_modules"];
const INIT_CONFIG_FILE: &str = "assertledger.config.json";
const INIT_LOCK_FILE: &str = "assertledger.lock.json";
static ENGINE_SEQ: AtomicU64 = AtomicU64::new(1);

// ---- BENCHMARK CACHE KEY (bridged export) ----

fn pad_start_utf16(value: &str, target_len: usize, pad_char: char) -> String {
    let current_len = value.encode_utf16().count();
    if current_len >= target_len {
        return value.to_string();
    }
    let missing = target_len - current_len;
    let mut out = String::with_capacity(value.len() + missing);
    for _ in 0..missing {
        out.push(pad_char);
    }
    out.push_str(value);
    out
}

/// Port of `benchmarkCacheDirectoryKey(_candidateId, candidateOrdinal, regime, runOrdinal)`
/// (`src/engine/index.ts:7680`).
pub fn benchmark_cache_directory_key(
    _candidate_id: &str,
    candidate_ordinal: f64,
    regime: &str,
    run_ordinal: f64,
) -> String {
    let cand_str = js::number_to_string(candidate_ordinal);
    let subject = format!("subject-{}", pad_start_utf16(&cand_str, 6, '0'));
    if regime == "COLD" {
        let run_str = js::number_to_string(run_ordinal);
        format!("{subject}-cold-{}", pad_start_utf16(&run_str, 6, '0'))
    } else {
        format!("{subject}-warm")
    }
}

// ---- REPOSITORY INVENTORY & LINK ASSESSMENT ----

#[derive(Debug, Clone)]
pub struct RepositoryInventory {
    pub files: Vec<String>,
    pub directories: Vec<String>,
    pub links: Vec<String>,
    pub total_bytes: u64,
}

pub fn effective_excludes(request_excludes: &[String]) -> Result<HashSet<String>, String> {
    let mut out = HashSet::new();
    for item in DEFAULT_EXCLUDES {
        out.insert(portable_path_key(item)?);
    }
    for item in request_excludes {
        let normalized = item
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_string();
        if !normalized.is_empty() {
            out.insert(portable_path_key(&normalized)?);
        }
    }
    Ok(out)
}

fn compare_portable_paths(left: &str, right: &str) -> std::cmp::Ordering {
    let lk = portable_path_key(left).unwrap_or_else(|_| left.to_string());
    let rk = portable_path_key(right).unwrap_or_else(|_| right.to_string());
    compare_ordinal(&lk, &rk)
}

pub fn walk_files(
    root: &Path,
    excludes: &HashSet<String>,
    collect_links: bool,
    filter: Option<&dyn Fn(&str) -> bool>,
) -> Result<RepositoryInventory, String> {
    let mut files = Vec::new();
    let mut directories = Vec::new();
    let mut links = Vec::new();
    let mut spellings: HashMap<String, String> = HashMap::new();
    let mut total_bytes = 0u64;

    walk_visit(
        root,
        "",
        excludes,
        collect_links,
        filter,
        &mut files,
        &mut directories,
        &mut links,
        &mut spellings,
        &mut total_bytes,
    )?;

    files.sort_by(|a, b| compare_portable_paths(a, b));
    directories.sort_by(|a, b| compare_portable_paths(a, b));
    links.sort_by(|a, b| compare_portable_paths(a, b));
    Ok(RepositoryInventory {
        files,
        directories,
        links,
        total_bytes,
    })
}

fn portable_rel_from_root(root: &Path, path: &Path) -> Option<String> {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirIgnoreFilesStatus {
    Ok,
    Symlink,
    NonRegular,
}

fn inspect_dir_ignore_files(dir: &Path) -> DirIgnoreFilesStatus {
    let mut saw_non_regular = false;
    for ignore_name in [".gitignore", ".assertledgerignore"] {
        let candidate = dir.join(ignore_name);
        if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
            if crate::scan::is_symlink_or_reparse_dir(&meta) {
                return DirIgnoreFilesStatus::Symlink;
            }
            if !meta.file_type().is_file() {
                saw_non_regular = true;
            }
        }
    }
    if saw_non_regular {
        DirIgnoreFilesStatus::NonRegular
    } else {
        DirIgnoreFilesStatus::Ok
    }
}

fn git_info_exclude_is_safe_real_tree(root: &Path) -> bool {
    let git_dir = root.join(".git");
    let Ok(git_meta) = std::fs::symlink_metadata(&git_dir) else {
        return false;
    };
    if crate::scan::is_symlink_or_reparse_dir(&git_meta) || !git_meta.file_type().is_dir() {
        return false;
    }
    let info_dir = git_dir.join("info");
    if let Ok(info_meta) = std::fs::symlink_metadata(&info_dir) {
        if crate::scan::is_symlink_or_reparse_dir(&info_meta) || !info_meta.file_type().is_dir() {
            return false;
        }
        let exclude_file = info_dir.join("exclude");
        if let Ok(exc_meta) = std::fs::symlink_metadata(&exclude_file)
            && (crate::scan::is_symlink_or_reparse_dir(&exc_meta)
                || !exc_meta.file_type().is_file())
        {
            return false;
        }
    }
    true
}

fn path_matches_excludes(relative: &str, excludes: &HashSet<String>) -> bool {
    let mut prefix = String::new();
    for segment in relative.split('/') {
        if segment.is_empty() {
            continue;
        }
        if let Ok(seg_key) = portable_path_key(segment)
            && excludes.contains(&seg_key)
        {
            return true;
        }
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(segment);
        if prefix.contains('/')
            && let Ok(prefix_key) = portable_path_key(&prefix)
            && excludes.contains(&prefix_key)
        {
            return true;
        }
    }
    false
}

/// Reads Git-tracked paths directly from `.git/index` (Git index format v2/v3/v4, `DIRC` binary
/// header) in pure safe Rust with zero subprocess execution so `engine-rs` stays strictly
/// static/pure per `AGENTS.md` and tracked files matching `.gitignore` / `.git/info/exclude`
/// remain included in the repository inventory (per `docs/repository-audit.md`).
fn read_git_index_tracked_files(root: &Path) -> Option<Vec<String>> {
    const MAX_GIT_INDEX_BYTES: u64 = 64 * 1024 * 1024;
    let index_path = root.join(".git").join("index");
    let meta = std::fs::symlink_metadata(&index_path).ok()?;
    if crate::scan::is_symlink_or_reparse_dir(&meta)
        || !meta.file_type().is_file()
        || meta.len() > MAX_GIT_INDEX_BYTES
    {
        return None;
    }
    let bytes = std::fs::read(&index_path).ok()?;
    parse_git_index_bytes(&bytes)
}

fn parse_git_index_bytes(bytes: &[u8]) -> Option<Vec<String>> {
    if bytes.len() < 12 || &bytes[0..4] != b"DIRC" {
        return None;
    }
    let version = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if !matches!(version, 2..=4) {
        return None;
    }
    let entry_count = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    // Support standard 20-byte SHA-1 object IDs and 32-byte SHA-256 object IDs.
    // Even when `entry_count == 0`, we MUST still validate trailing extensions and checksum
    // so split indexes (`link` extension) fail closed instead of looking empty.
    for oid_len in [20usize, 32usize] {
        if let Some(paths) = parse_git_index_entries(bytes, version, entry_count, oid_len) {
            return Some(paths);
        }
    }
    None
}

fn parse_git_index_entries(
    bytes: &[u8],
    version: u32,
    entry_count: usize,
    oid_len: usize,
) -> Option<Vec<String>> {
    let checksum_start = bytes.len().checked_sub(oid_len)?;
    if checksum_start < 12 {
        return None;
    }
    // Fixed prefix per entry: 40 bytes stat fields + `oid_len` bytes OID + 2 bytes flags.
    let fixed_len = 40usize.checked_add(oid_len)?.checked_add(2)?;
    let mut pos = 12usize;
    let mut tracked = Vec::with_capacity(entry_count.min(4096));
    let mut prev_path: Vec<u8> = Vec::new();

    for _ in 0..entry_count {
        let entry_start = pos;
        let flags_offset = entry_start.checked_add(40 + oid_len)?;
        if flags_offset.checked_add(2)? > checksum_start {
            return None;
        }
        let flags = u16::from_be_bytes([bytes[flags_offset], bytes[flags_offset + 1]]);
        pos = entry_start.checked_add(fixed_len)?;
        if version >= 3 && (flags & 0x4000) != 0 {
            if pos.checked_add(2)? > checksum_start {
                return None;
            }
            pos += 2;
        }

        let name_len_hint = (flags & 0x0fff) as usize;
        let path_bytes: Vec<u8> = if version == 4 {
            let mut b = *bytes.get(pos)?;
            pos += 1;
            let mut strip_len = (b & 0x7f) as usize;
            while (b & 0x80) != 0 {
                b = *bytes.get(pos)?;
                pos += 1;
                strip_len = strip_len
                    .checked_add(1)?
                    .checked_shl(7)?
                    .checked_add((b & 0x7f) as usize)?;
            }
            let nul_rel = bytes
                .get(pos..checksum_start)?
                .iter()
                .position(|&c| c == 0)?;
            let suffix = &bytes[pos..pos + nul_rel];
            pos = pos.checked_add(nul_rel)?.checked_add(1)?;
            let prefix_len = prev_path.len().checked_sub(strip_len)?;
            // Reconstruct the full v4 pathname as raw bytes BEFORE UTF-8 decoding because Git's
            // byte-level prefix compression can split a multi-byte UTF-8 character across entries
            // (e.g. `src/é.js` followed by `src/ê.js`).
            let mut full = Vec::with_capacity(prefix_len.checked_add(suffix.len())?);
            full.extend_from_slice(&prev_path[..prefix_len]);
            full.extend_from_slice(suffix);
            if name_len_hint < 0x0fff && full.len() != name_len_hint {
                return None;
            }
            prev_path = full.clone();
            full
        } else {
            let nul_rel = bytes
                .get(pos..checksum_start)?
                .iter()
                .position(|&c| c == 0)?;
            if name_len_hint < 0x0fff && nul_rel != name_len_hint {
                return None;
            }
            let raw = bytes[pos..pos + nul_rel].to_vec();
            pos = pos.checked_add(nul_rel)?.checked_add(1)?;
            let entry_len = pos - entry_start;
            let rem = entry_len % 8;
            if rem != 0 {
                pos = pos.checked_add(8 - rem)?;
            }
            if pos > checksum_start {
                return None;
            }
            raw
        };

        // Split-index replacement entries carry an empty path, and non-UTF-8 index paths
        // cannot be losslessly reconstructed as Rust strings; fail closed to disk fallback.
        if path_bytes.is_empty() {
            return None;
        }
        let path = std::str::from_utf8(&path_bytes).ok()?.to_string();
        // Git index paths always use `/` as the directory separator; preserve literal backslashes
        // in Unix filenames instead of rewriting them to `/`.
        let rel = path;
        if rel.starts_with('/')
            || (cfg!(windows) && rel.contains('\\'))
            || rel
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return None;
        }
        tracked.push(rel);
    }

    // Walk trailing Git index extensions up to the checksum boundary and fail closed on
    // split-index (`link`) or sparse-directory (`sdir`) extensions whose full tracked file set
    // is not self-contained in `.git/index`.
    while pos < checksum_start {
        if pos.checked_add(8)? > checksum_start {
            return None;
        }
        let sig = &bytes[pos..pos + 4];
        if !sig.iter().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        if sig == b"link" || sig == b"sdir" {
            return None;
        }
        let ext_size = u32::from_be_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        pos = pos.checked_add(8)?.checked_add(ext_size)?;
        if pos > checksum_start {
            return None;
        }
    }
    if pos != checksum_start {
        return None;
    }
    Some(tracked)
}

/// Walks a repository respecting root + nested `.gitignore`, `.git/info/exclude`, and
/// `.assertledgerignore` ONLY when `use_git_ignores` is enabled AND `root` is a verified Git
/// repository with a safe non-symlink `.git` tree and readable `.git/index`.
///
/// Outside a verified Git worktree or when `use_git_ignores` is `false` (e.g. `audit --no-git`),
/// strictly preserves the complete disk inventory (`walk_files`) so `.gitignore` rules can never
/// hide disk content from an explicit disk audit (per `docs/repository-audit.md` and `SECURITY.md`).
pub fn walk_repository_inventory(
    root: &Path,
    excludes: &HashSet<String>,
    collect_links: bool,
    use_git_ignores: bool,
) -> Result<RepositoryInventory, String> {
    if !use_git_ignores || !git_info_exclude_is_safe_real_tree(root) {
        return walk_files(root, excludes, collect_links, None);
    }
    let Some(tracked_paths) = read_git_index_tracked_files(root) else {
        return walk_files(root, excludes, collect_links, None);
    };
    walk_files_gitignore_aware_with_tracked(root, excludes, collect_links, &tracked_paths)
}

/// Parses `.git/config` (pure safe Rust, zero subprocesses, regular non-symlink files only) to
/// determine whether `[core] ignorecase` is explicitly enabled for this repository.
fn git_config_core_ignorecase(root: &Path) -> bool {
    const MAX_GIT_CONFIG_BYTES: u64 = 1024 * 1024;
    let config_path = root.join(".git").join("config");
    let Ok(meta) = std::fs::symlink_metadata(&config_path) else {
        return false;
    };
    if crate::scan::is_symlink_or_reparse_dir(&meta)
        || !meta.file_type().is_file()
        || meta.len() > MAX_GIT_CONFIG_BYTES
    {
        return false;
    }
    let Ok(text) = std::fs::read_to_string(&config_path) else {
        return false;
    };
    let mut in_core = false;
    let mut ignorecase: Option<bool> = None;
    for raw_line in text.lines() {
        let mut line = String::new();
        let mut in_quotes = false;
        let mut escaped = false;
        for ch in raw_line.chars() {
            if in_quotes {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_quotes = false;
                }
                line.push(ch);
            } else if ch == '"' {
                in_quotes = true;
                line.push(ch);
            } else if ch == '#' || ch == ';' {
                break;
            } else {
                line.push(ch);
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('[')
            && let Some(end) = rest.find(']')
        {
            let header = rest[..end].trim();
            in_core = header.eq_ignore_ascii_case("core");
            continue;
        }
        if !in_core {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("ignorecase") {
                let val = v.trim().trim_matches('"').trim();
                if val.eq_ignore_ascii_case("true")
                    || val.eq_ignore_ascii_case("yes")
                    || val.eq_ignore_ascii_case("on")
                    || val == "1"
                {
                    ignorecase = Some(true);
                } else if val.eq_ignore_ascii_case("false")
                    || val.eq_ignore_ascii_case("no")
                    || val.eq_ignore_ascii_case("off")
                    || val == "0"
                    || val.is_empty()
                {
                    ignorecase = Some(false);
                }
            }
        } else if trimmed.eq_ignore_ascii_case("ignorecase") {
            // Bare boolean key without `=` means `true` in Git config syntax.
            ignorecase = Some(true);
        }
    }
    ignorecase.unwrap_or(false)
}

/// Reconciles a Git index path whose exact spelling is absent on disk (e.g. an ASCII case-only
/// rename on a case-sensitive filesystem with `core.ignorecase=true` whose disk spelling matches
/// `.gitignore`) against the actual on-disk case-variant entry, without ever traversing symlinks
/// and failing closed with `PORTABLE_PATH_COLLISION` if multiple case-variants coexist.
fn resolve_case_insensitive_disk_path(root: &Path, rel: &str) -> Result<Option<String>, String> {
    let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Ok(None);
    }
    let mut cur = root.to_path_buf();
    let mut resolved_parts: Vec<String> = Vec::with_capacity(parts.len());
    for (idx, seg) in parts.iter().enumerate() {
        let seg_key = portable_path_key(seg)?;
        let entries = match std::fs::read_dir(&cur) {
            Ok(rd) => rd,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(format!("{rel}: {e}")),
        };
        let mut matched: Vec<String> = Vec::new();
        let mut portable_matches = 0usize;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Ok(entry_key) = portable_path_key(&name)
                && entry_key == seg_key
            {
                portable_matches += 1;
            }
            if name.eq_ignore_ascii_case(seg) {
                matched.push(name);
            }
        }
        if matched.is_empty() {
            return Ok(None);
        }
        if matched.len() > 1 || portable_matches > 1 {
            return Err("PORTABLE_PATH_COLLISION".to_string());
        }
        let disk_name = matched.remove(0);
        cur.push(&disk_name);
        resolved_parts.push(disk_name);
        if idx + 1 < parts.len() {
            let meta = match std::fs::symlink_metadata(&cur) {
                Ok(m) => m,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(format!("{rel}: {e}")),
            };
            if crate::scan::is_symlink_or_reparse_dir(&meta) {
                // Never traverse into a symlink; return the path with the symlink ancestor so the
                // caller's ancestor check enforces `UNSUPPORTED_REPOSITORY_SYMLINK` / `links`.
                for rest in &parts[idx + 1..] {
                    resolved_parts.push((*rest).to_string());
                }
                return Ok(Some(resolved_parts.join("/")));
            }
            if !meta.file_type().is_dir() {
                return Ok(None);
            }
        }
    }
    Ok(Some(resolved_parts.join("/")))
}

/// Walks a verified Git repository respecting root + nested `.gitignore`, `.git/info/exclude`,
/// and `.assertledgerignore` deterministically across machines (`git_global(false)`,
/// `parents(false)`, `require_git(true)`), while retaining all Git-tracked files from
/// `tracked_paths` and strictly preserving fail-closed `UNSUPPORTED_REPOSITORY_SYMLINK` and
/// `PORTABLE_PATH_COLLISION` guarantees.
fn walk_files_gitignore_aware_with_tracked(
    root: &Path,
    excludes: &HashSet<String>,
    collect_links: bool,
    tracked_paths: &[String],
) -> Result<RepositoryInventory, String> {
    // Reject symlinked or non-regular (e.g. FIFO/socket/dir) root ignore files before
    // `ignore::WalkBuilder` can open them (opening a Unix FIFO would block indefinitely).
    match inspect_dir_ignore_files(root) {
        DirIgnoreFilesStatus::Ok => {}
        DirIgnoreFilesStatus::Symlink => {
            if !collect_links {
                return Err("UNSUPPORTED_REPOSITORY_SYMLINK".to_string());
            }
            return walk_files(root, excludes, collect_links, None);
        }
        DirIgnoreFilesStatus::NonRegular => {
            return walk_files(root, excludes, collect_links, None);
        }
    }

    let mut files = Vec::new();
    let mut directories = Vec::new();
    let mut links = Vec::new();
    let mut spellings: HashMap<String, String> = HashMap::new();
    let mut total_bytes = 0u64;

    let core_ignorecase = git_config_core_ignorecase(root);
    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(false)
        .ignore(false)
        .git_ignore(true)
        .git_exclude(true)
        .git_global(false)
        .parents(false)
        .require_git(true)
        .ignore_case_insensitive(core_ignorecase)
        .follow_links(false)
        .same_file_system(false)
        .sort_by_file_name(|a, b| compare_ordinal(&a.to_string_lossy(), &b.to_string_lossy()));
    builder.add_custom_ignore_filename(".assertledgerignore");

    let excludes_owned = excludes.clone();
    let root_owned = root.to_path_buf();
    let fatal_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let fallback_to_disk: Arc<std::sync::atomic::AtomicBool> =
        Arc::new(std::sync::atomic::AtomicBool::new(false));
    let collected_links: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let fatal_cb = Arc::clone(&fatal_err);
    let fallback_cb = Arc::clone(&fallback_to_disk);
    let links_cb = Arc::clone(&collected_links);

    let walker = builder.filter_entry(move |entry| {
        if entry.depth() == 0 {
            return true;
        }
        if fatal_cb.lock().ok().is_some_and(|g| g.is_some())
            || fallback_cb.load(std::sync::atomic::Ordering::Acquire)
        {
            return false;
        }
        let path = entry.path();
        let Some(relative) = portable_rel_from_root(&root_owned, path) else {
            return false;
        };
        let name = entry.file_name().to_string_lossy();
        if let Ok(entry_key) = portable_path_key(&name)
            && excludes_owned.contains(&entry_key)
        {
            return false;
        }
        if relative.contains('/')
            && let Ok(rel_key) = portable_path_key(&relative)
            && excludes_owned.contains(&rel_key)
        {
            return false;
        }
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e)
                if e.kind() == std::io::ErrorKind::PermissionDenied
                    && crate::scan::is_standard_noisy_dir_name(&name) =>
            {
                return false;
            }
            Err(e) => {
                if let Ok(mut guard) = fatal_cb.lock()
                    && guard.is_none()
                {
                    *guard = Some(format!("{relative}: {e}"));
                }
                return false;
            }
        };
        if crate::scan::is_symlink_or_reparse_dir(&meta) {
            if !collect_links {
                if let Ok(mut guard) = fatal_cb.lock()
                    && guard.is_none()
                {
                    *guard = Some("UNSUPPORTED_REPOSITORY_SYMLINK".to_string());
                }
            } else if let Ok(mut guard) = links_cb.lock() {
                guard.push(relative);
            }
            return false;
        }
        if meta.file_type().is_dir() {
            match inspect_dir_ignore_files(path) {
                DirIgnoreFilesStatus::Ok => {}
                DirIgnoreFilesStatus::Symlink => {
                    if !collect_links {
                        if let Ok(mut guard) = fatal_cb.lock()
                            && guard.is_none()
                        {
                            *guard = Some("UNSUPPORTED_REPOSITORY_SYMLINK".to_string());
                        }
                    } else {
                        fallback_cb.store(true, std::sync::atomic::Ordering::Release);
                    }
                    return false;
                }
                DirIgnoreFilesStatus::NonRegular => {
                    fallback_cb.store(true, std::sync::atomic::Ordering::Release);
                    return false;
                }
            }
        }
        true
    });

    for result in walker.build() {
        if let Some(err) = fatal_err.lock().ok().and_then(|mut g| g.take()) {
            return Err(err);
        }
        if fallback_to_disk.load(std::sync::atomic::Ordering::Acquire) {
            return walk_files(root, excludes, collect_links, None);
        }
        match result {
            Ok(entry) => {
                if entry.depth() == 0 {
                    continue;
                }
                let path = entry.path();
                let Some(relative) = portable_rel_from_root(root, path) else {
                    continue;
                };
                let key = portable_path_key(&relative)?;
                if let Some(existing) = spellings.get(&key)
                    && existing != &relative
                {
                    return Err("PORTABLE_PATH_COLLISION".to_string());
                }
                spellings.insert(key, relative.clone());

                let meta = match std::fs::symlink_metadata(path) {
                    Ok(m) => m,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::PermissionDenied
                            && path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(crate::scan::is_standard_noisy_dir_name) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(format!("{relative}: {e}")),
                };
                if crate::scan::is_symlink_or_reparse_dir(&meta) {
                    if !collect_links {
                        return Err("UNSUPPORTED_REPOSITORY_SYMLINK".to_string());
                    }
                    links.push(relative);
                    continue;
                }
                let ft = meta.file_type();
                if ft.is_dir() {
                    directories.push(relative);
                } else if ft.is_file() {
                    total_bytes = total_bytes.saturating_add(meta.len());
                    files.push(relative);
                }
            }
            Err(err) => {
                if let Some(io_err) = err.io_error() {
                    let is_noisy_perm = io_err.kind() == std::io::ErrorKind::PermissionDenied
                        && err.to_string().split(['/', '\\']).any(|seg| {
                            crate::scan::is_standard_noisy_dir_name(seg.trim_end_matches(':'))
                        });
                    if !is_noisy_perm {
                        return Err(err.to_string());
                    }
                }
            }
        }
    }
    if let Some(err) = fatal_err.lock().ok().and_then(|mut g| g.take()) {
        return Err(err);
    }
    if fallback_to_disk.load(std::sync::atomic::Ordering::Acquire) {
        return walk_files(root, excludes, collect_links, None);
    }
    if collect_links && let Ok(mut guard) = collected_links.lock() {
        for link in guard.drain(..) {
            let key = portable_path_key(&link)?;
            if let Some(existing) = spellings.get(&key)
                && existing != &link
            {
                return Err("PORTABLE_PATH_COLLISION".to_string());
            }
            spellings.insert(key, link.clone());
            links.push(link);
        }
    }

    // Preserve Git-tracked files even when they match `.gitignore` / `.git/info/exclude`
    // patterns (per `docs/repository-audit.md`: ignore rules apply only to untracked files,
    // while explicit `excludes`, symlink refusal, and portable-path checks still apply).
    {
        let mut seen_files: HashSet<String> = files.iter().cloned().collect();
        for raw_rel in tracked_paths {
            if seen_files.contains(raw_rel) || path_matches_excludes(raw_rel, excludes) {
                continue;
            }
            let rel = if core_ignorecase {
                let Some(disk_rel) = resolve_case_insensitive_disk_path(root, raw_rel)? else {
                    continue;
                };
                disk_rel
            } else {
                match std::fs::symlink_metadata(root.join(raw_rel)) {
                    Ok(_) => raw_rel.clone(),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(format!("{raw_rel}: {e}")),
                }
            };
            if seen_files.contains(&rel) || path_matches_excludes(&rel, excludes) {
                continue;
            }
            // Check every ancestor directory component for symlinks / NTFS junctions and
            // register its portable path spelling so case-colliding directories (e.g.
            // `generated/A/one.js` and `generated/a/two.js` under ignored `generated/`) still
            // fail closed with `PORTABLE_PATH_COLLISION`.
            let mut ancestor_missing = false;
            let mut ancestor_symlink = false;
            let mut prefix = String::new();
            let parts: Vec<&str> = rel.split('/').collect();
            for dir_part in &parts[..parts.len().saturating_sub(1)] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(dir_part);
                let ancestor_full = root.join(&prefix);
                match std::fs::symlink_metadata(&ancestor_full) {
                    Ok(m) => {
                        if crate::scan::is_symlink_or_reparse_dir(&m) {
                            if !collect_links {
                                return Err("UNSUPPORTED_REPOSITORY_SYMLINK".to_string());
                            }
                            if !links.contains(&prefix) {
                                links.push(prefix.clone());
                            }
                            ancestor_symlink = true;
                            break;
                        }
                        if !m.file_type().is_dir() {
                            // Unstaged directory-to-file replacement: tracked descendants beneath
                            // the former directory are absent on disk.
                            ancestor_missing = true;
                            break;
                        }
                        let dir_key = portable_path_key(&prefix)?;
                        if let Some(existing) = spellings.get(&dir_key) {
                            if existing != &prefix {
                                #[cfg(any(windows, target_os = "macos"))]
                                let same_disk_entry = node_realpath(&root.join(existing))
                                    .ok()
                                    .zip(node_realpath(&ancestor_full).ok())
                                    .is_some_and(|(a, b)| a == b);
                                #[cfg(not(any(windows, target_os = "macos")))]
                                let same_disk_entry = false;
                                if !same_disk_entry {
                                    return Err("PORTABLE_PATH_COLLISION".to_string());
                                }
                            }
                        } else {
                            spellings.insert(dir_key, prefix.clone());
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) =>
                    {
                        ancestor_missing = true;
                        break;
                    }
                    Err(e) => return Err(format!("{prefix}: {e}")),
                }
            }
            if ancestor_missing || ancestor_symlink {
                continue;
            }
            let full = root.join(&rel);
            let meta = match std::fs::symlink_metadata(&full) {
                Ok(m) => m,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(format!("{rel}: {e}")),
            };
            if crate::scan::is_symlink_or_reparse_dir(&meta) {
                if !collect_links {
                    return Err("UNSUPPORTED_REPOSITORY_SYMLINK".to_string());
                }
                let key = portable_path_key(&rel)?;
                if let Some(existing) = spellings.get(&key)
                    && existing != &rel
                {
                    return Err("PORTABLE_PATH_COLLISION".to_string());
                }
                spellings.insert(key, rel.clone());
                if !links.contains(&rel) {
                    links.push(rel);
                }
                continue;
            }
            if !meta.file_type().is_file() {
                continue;
            }
            let key = portable_path_key(&rel)?;
            if let Some(existing) = spellings.get(&key) {
                if existing == &rel {
                    continue;
                }
                #[cfg(any(windows, target_os = "macos"))]
                {
                    if let (Ok(a), Ok(b)) =
                        (node_realpath(&root.join(existing)), node_realpath(&full))
                        && a == b
                    {
                        continue;
                    }
                }
                return Err("PORTABLE_PATH_COLLISION".to_string());
            }
            spellings.insert(key, rel.clone());
            total_bytes = total_bytes.saturating_add(meta.len());
            seen_files.insert(rel.clone());
            files.push(rel);
        }
    }

    files.sort_by(|a, b| compare_portable_paths(a, b));
    directories.sort_by(|a, b| compare_portable_paths(a, b));
    links.sort_by(|a, b| compare_portable_paths(a, b));
    Ok(RepositoryInventory {
        files,
        directories,
        links,
        total_bytes,
    })
}

#[allow(clippy::too_many_arguments)]
fn walk_visit(
    root: &Path,
    rel_dir: &str,
    excludes: &HashSet<String>,
    collect_links: bool,
    filter: Option<&dyn Fn(&str) -> bool>,
    files: &mut Vec<String>,
    directories: &mut Vec<String>,
    links: &mut Vec<String>,
    spellings: &mut HashMap<String, String>,
    total_bytes: &mut u64,
) -> Result<(), String> {
    let dir = if rel_dir.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel_dir)
    };
    let dir_label = if rel_dir.is_empty() { "." } else { rel_dir };
    let mut names: Vec<String> = Vec::new();
    let entries = match std::fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                && !rel_dir.is_empty()
                && dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(crate::scan::is_standard_noisy_dir_name) =>
        {
            return Ok(());
        }
        Err(e) => return Err(format!("{dir_label}: {e}")),
    };
    for entry in entries {
        let entry = entry.map_err(|e| format!("{dir_label}: {e}"))?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort_by(|a, b| compare_ordinal(a, b));

    for name in names {
        let relative = if rel_dir.is_empty() {
            name.clone()
        } else {
            format!("{rel_dir}/{name}")
        };
        if let Some(f) = filter
            && !f(&relative)
        {
            continue;
        }
        if let Ok(entry_key) = portable_path_key(&name)
            && excludes.contains(&entry_key)
        {
            continue;
        }
        if relative.contains('/')
            && let Ok(rel_key) = portable_path_key(&relative)
            && excludes.contains(&rel_key)
        {
            continue;
        }
        let full = root.join(&relative);
        let meta = match std::fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(e)
                if e.kind() == std::io::ErrorKind::PermissionDenied
                    && crate::scan::is_standard_noisy_dir_name(&name) =>
            {
                continue;
            }
            Err(e) => return Err(format!("{relative}: {e}")),
        };
        let key = portable_path_key(&relative)?;
        if let Some(existing) = spellings.get(&key)
            && existing != &relative
        {
            return Err("PORTABLE_PATH_COLLISION".to_string());
        }
        spellings.insert(key, relative.clone());

        let ft = meta.file_type();
        if crate::scan::is_symlink_or_reparse_dir(&meta) {
            if !collect_links {
                return Err("UNSUPPORTED_REPOSITORY_SYMLINK".to_string());
            }
            links.push(relative);
            continue;
        }
        if ft.is_dir() {
            directories.push(relative.clone());
            walk_visit(
                root,
                &relative,
                excludes,
                collect_links,
                filter,
                files,
                directories,
                links,
                spellings,
                total_bytes,
            )?;
        } else if ft.is_file() {
            *total_bytes = total_bytes.saturating_add(meta.len());
            files.push(relative);
        }
    }
    Ok(())
}

pub fn repository_inventory_digest(root: &Path, files: &[String]) -> Result<String, String> {
    let mut hasher = Sha256::new();
    for file in files {
        let content = std::fs::read(root.join(file)).map_err(|e| e.to_string())?;
        hasher.update(format!("{file}\0{}\0", content.len()).as_bytes());
        hasher.update(&content);
    }
    let digest = hasher.finalize();
    let mut out = String::from("sha256:");
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct RepositoryLinkAssessment {
    pub links: Vec<String>,
    pub refused: Option<(String, String)>,
    pub omitted: Vec<String>,
    pub unbounded: Vec<UnboundedClosureEdge>,
}

fn link_escapes_root(root: &Path, relative: &str) -> bool {
    let link_path = root.join(relative);
    let target = match node_realpath(&link_path) {
        Ok(p) => p,
        Err(_) => match std::fs::read_link(&link_path) {
            Ok(raw) => {
                let parent = link_path.parent().unwrap_or(root);
                if raw.is_absolute() {
                    raw
                } else {
                    parent.join(raw)
                }
            }
            Err(_) => return true,
        },
    };
    !target.starts_with(root)
}

pub fn assess_repository_links(
    root: &Path,
    files: &[String],
    links: &[String],
    roots: Option<&[String]>,
    strict_unbounded: bool,
) -> Result<RepositoryLinkAssessment, String> {
    let mut assessment = RepositoryLinkAssessment {
        links: links.to_vec(),
        refused: None,
        omitted: Vec::new(),
        unbounded: Vec::new(),
    };
    if links.is_empty() {
        return Ok(assessment);
    }
    for link in links {
        if link_escapes_root(root, link) {
            assessment.refused = Some((link.clone(), "REPOSITORY_LINK_ESCAPES_ROOT".to_string()));
            return Ok(assessment);
        }
    }
    let Some(closure_roots) = roots else {
        assessment.refused = Some((links[0].clone(), "TEST_CLOSURE_UNSUPPORTED".to_string()));
        return Ok(assessment);
    };
    let input = TestClosureInput {
        files: files.to_vec(),
        links: links.to_vec(),
        roots: closure_roots.to_vec(),
        link_targets: None,
        runner_modules: None,
        directories: None,
    };
    let closure = compute_test_closure(&input, |rel| {
        let text = std::fs::read_to_string(root.join(rel)).map_err(|e| e.to_string())?;
        Ok(vec![text])
    })?;
    assessment.unbounded = closure.unbounded;
    if let Some(linked) = closure.links.first() {
        assessment.refused = Some((
            linked.clone(),
            "REPOSITORY_LINK_IN_TEST_CLOSURE".to_string(),
        ));
        return Ok(assessment);
    }
    if strict_unbounded && !assessment.unbounded.is_empty() {
        assessment.refused = Some((links[0].clone(), "TEST_CLOSURE_UNBOUNDED".to_string()));
        return Ok(assessment);
    }
    assessment.omitted = links.to_vec();
    Ok(assessment)
}

// ---- STATIC REPOSITORY ANALYSIS (`analyzeRepository`) ----

fn language_for_file(file: &str) -> Option<&'static str> {
    let ext = Path::new(file)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;
    match ext.as_str() {
        "js" | "cjs" | "mjs" => Some("JavaScript"),
        "ts" | "cts" | "mts" => Some("TypeScript"),
        "py" => Some("Python"),
        "go" => Some("Go"),
        "rs" => Some("Rust"),
        "java" => Some("Java"),
        _ => None,
    }
}

fn detect_framework_evidence(file: &str, text: &str, frameworks: &mut BTreeSet<String>) {
    let lower = file.to_ascii_lowercase();
    if lower == "package.json" || lower.ends_with("/package.json") {
        if let Ok(parsed) = serde_json::from_str::<Value>(text)
            && let Some(obj) = parsed.as_object()
        {
            for section in [
                "dependencies",
                "devDependencies",
                "peerDependencies",
                "optionalDependencies",
            ] {
                if let Some(deps) = obj.get(section).and_then(Value::as_object) {
                    if deps.contains_key("vitest") {
                        frameworks.insert("vitest".to_string());
                    }
                    if deps.contains_key("jest") || deps.contains_key("@jest/globals") {
                        frameworks.insert("jest".to_string());
                    }
                }
            }
            if let Some(test_script) = obj
                .get("scripts")
                .and_then(Value::as_object)
                .and_then(|s| s.get("test"))
                .and_then(Value::as_str)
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
            }
        }
        return;
    }

    if is_audit_javascript(file)
        && let Ok(specifiers) = init_javascript_module_specifiers(text, file)
    {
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
                _ => {}
            }
        }
    }
    if lower.ends_with(".py") && (text.contains("import pytest") || text.contains("from pytest")) {
        frameworks.insert("pytest".to_string());
    }
}

/// Port of `analyzeRepository(rootInput, options)` (`src/engine/index.ts:3983`).
/// Static only: never executes target tests or writes files.
pub async fn analyze_repository(
    root_input: &str,
    excludes: Option<&[String]>,
) -> Result<Value, String> {
    let root = node_realpath(Path::new(root_input)).map_err(|e| e.to_string())?;
    if !std::fs::metadata(&root)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }
    let declared = excludes.unwrap_or(&[]);
    let eff = effective_excludes(declared)?;
    let inv = walk_repository_inventory(&root, &eff, false, true)?;
    analyze_repository_files(&root, &inv.files)
}

fn analyze_repository_files(root: &Path, files: &[String]) -> Result<Value, String> {
    let mut hasher = Sha256::new();
    let mut lang_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut frameworks: BTreeSet<String> = BTreeSet::new();

    for file in files {
        let content = std::fs::read(root.join(file)).map_err(|e| e.to_string())?;
        hasher.update(format!("{file}\0{}\0", content.len()).as_bytes());
        hasher.update(&content);
        if let Some(lang) = language_for_file(file) {
            *lang_counts.entry(lang.to_string()).or_insert(0) += 1;
        }
        let text = String::from_utf8_lossy(&content);
        detect_framework_evidence(file, &text, &mut frameworks);
    }

    let digest_bytes = hasher.finalize();
    let mut repo_digest = String::from("sha256:");
    for b in digest_bytes {
        use std::fmt::Write;
        let _ = write!(&mut repo_digest, "{b:02x}");
    }

    let languages: Vec<Value> = lang_counts
        .into_iter()
        .map(|(name, count)| json!({ "name": name, "files": count }))
        .collect();
    let detected: Vec<Value> = frameworks.into_iter().map(Value::String).collect();

    Ok(json!({
        "root": root.to_string_lossy(),
        "fileCount": files.len(),
        "files": files,
        "languages": languages,
        "detectedTestFrameworks": detected,
        "repositoryDigest": repo_digest,
        "capabilities": {
            "canExecuteCandidates": true,
            "supportedAdapters": ["node-test", "testforge-command"],
            "isolationLevels": ["UNSANDBOXED"],
        },
    }))
}

// ---- STATIC REPOSITORY AUDIT (`auditRepository` & `auditAst`) ----

fn is_audit_javascript(file: &str) -> bool {
    let lower = file.to_ascii_lowercase();
    matches!(
        Path::new(&lower).extension().and_then(|e| e.to_str()),
        Some("js" | "cjs" | "mjs" | "jsx" | "ts" | "cts" | "mts" | "tsx")
    )
}

fn is_audit_test(file: &str) -> bool {
    let segs: Vec<&str> = file.split('/').collect();
    if segs
        .iter()
        .any(|&s| s == "test" || s == "tests" || s == "__tests__")
    {
        return true;
    }
    let base = segs.last().copied().unwrap_or("");
    let lower = base.to_ascii_lowercase();
    for suffix in [
        ".test.js",
        ".test.cjs",
        ".test.mjs",
        ".test.jsx",
        ".test.ts",
        ".test.cts",
        ".test.mts",
        ".test.tsx",
        ".spec.js",
        ".spec.cjs",
        ".spec.mjs",
        ".spec.jsx",
        ".spec.ts",
        ".spec.cts",
        ".spec.mts",
        ".spec.tsx",
    ] {
        if lower.ends_with(suffix) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone)]
pub struct AuditAstResult {
    pub decision_points: usize,
    pub exports: Vec<String>,
    pub identifiers: HashSet<String>,
    pub weak: BTreeMap<String, usize>,
}

fn re_export_decl() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bexport\s+(?:declare\s+)?(?:async\s+)?(?:const|let|var|function|class|interface|type|enum)\s+([A-Za-z_$][\w$]*)")
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| e.clone())
}

fn re_export_braces() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bexport\s*\{([^}]*)\}").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

fn re_export_default() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bexport\s+default\b").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

fn re_ident_ascii() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z_$][\w$]*$").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

fn re_weak_truthiness() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:\bassert(?:\s*\.\s*ok)?|\bexpect\s*\([^;]*?\)\s*\.\s*(?:toBeTruthy|toBeFalsy))\s*\(")
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| e.clone())
}

fn re_weak_non_throw() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:\bassert\s*\.\s*doesNotThrow\s*\(|\bexpect\s*\([^;]*?\)\s*\.\s*not\s*\.\s*toThrow\s*\()")
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| e.clone())
}

fn re_weak_definedness() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bexpect\s*\([^;]*?\)\s*\.\s*toBeDefined\s*\(").map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| e.clone())
}

fn re_weak_type() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?:\bassert\s*\.\s*(?:equal|strictEqual)\s*\(\s*typeof\b[^,]+,\s*"__LITERAL__"|\bexpect\s*\(\s*typeof\b[^)]*\)\s*\.\s*toBe\s*\(\s*"__LITERAL__")"#)
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| e.clone())
}

fn re_weak_const_bool() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:\bassert\s*\.\s*(?:equal|strictEqual)\s*\([^,]+,\s*(?:true|false)|\bexpect\s*\([^)]*\)\s*\.\s*toBe\s*\(\s*(?:true|false))")
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| e.clone())
}

/// Port of `auditAst(text, file)` (`src/engine/index.ts:4063`).
pub fn audit_ast(text: &str, file: &str) -> Result<AuditAstResult, String> {
    let tokens = scan_javascript_tokens(text, file)?;
    let mut decision_points = 0usize;
    let mut exports: BTreeSet<String> = BTreeSet::new();
    let mut identifiers: HashSet<String> = HashSet::new();
    let mut weak: BTreeMap<String, usize> = BTreeMap::new();
    let mut lexical_tokens: Vec<&str> = Vec::with_capacity(tokens.len());

    for tok in &tokens {
        if tok.kind == SyntaxKind::Identifier {
            identifiers.insert(tok.value.clone());
        }
        if matches!(
            tok.kind,
            SyntaxKind::IfKeyword
                | SyntaxKind::ForKeyword
                | SyntaxKind::WhileKeyword
                | SyntaxKind::DoKeyword
                | SyntaxKind::CatchKeyword
                | SyntaxKind::CaseKeyword
                | SyntaxKind::QuestionToken
                | SyntaxKind::AmpersandAmpersandToken
                | SyntaxKind::BarBarToken
                | SyntaxKind::QuestionQuestionToken
        ) {
            decision_points += 1;
        }
        if matches!(
            tok.kind,
            SyntaxKind::StringLiteral
                | SyntaxKind::NoSubstitutionTemplateLiteral
                | SyntaxKind::TemplateHead
                | SyntaxKind::TemplateMiddle
                | SyntaxKind::TemplateTail
        ) {
            lexical_tokens.push("\"__LITERAL__\"");
        } else {
            lexical_tokens.push(&tok.text);
        }
    }

    let lexical_text = lexical_tokens.join(" ");
    for caps in re_export_decl()?.captures_iter(&lexical_text) {
        if let Some(m) = caps.get(1) {
            exports.insert(m.as_str().to_string());
        }
    }
    let ident_re = re_ident_ascii()?;
    for caps in re_export_braces()?.captures_iter(&lexical_text) {
        if let Some(body) = caps.get(1) {
            for item in body.as_str().split(',') {
                let name = item
                    .trim()
                    .rsplit(" as ")
                    .next()
                    .map(str::trim)
                    .unwrap_or("");
                if ident_re.is_match(name) {
                    exports.insert(name.to_string());
                }
            }
        }
    }
    if re_export_default()?.is_match(&lexical_text) {
        exports.insert("default".to_string());
    }

    let mut add_matches = |re: &Regex, category: &str| {
        let count = re.find_iter(&lexical_text).count();
        if count > 0 {
            *weak.entry(category.to_string()).or_insert(0) += count;
        }
    };
    add_matches(re_weak_truthiness()?, "TRUTHINESS_ONLY");
    add_matches(re_weak_non_throw()?, "NON_THROW_ONLY");
    add_matches(re_weak_definedness()?, "DEFINEDNESS_ONLY");
    add_matches(re_weak_type()?, "TYPE_ONLY");
    add_matches(re_weak_const_bool()?, "CONSTANT_BOOLEAN_EQUALITY");

    let mut export_vec: Vec<String> = exports.into_iter().collect();
    export_vec.sort_by(|a, b| compare_ordinal(a, b));
    Ok(AuditAstResult {
        decision_points,
        exports: export_vec,
        identifiers,
        weak,
    })
}

fn associated_audit_tests(source: &str, tests: &[String]) -> Vec<String> {
    let base = source
        .rsplit('/')
        .next()
        .unwrap_or(source)
        .rsplit_once('.')
        .map_or(source, |(stem, _)| stem);
    let mut matches: Vec<String> = tests
        .iter()
        .filter(|t| {
            let tb = t.rsplit('/').next().unwrap_or(t);
            let stem = tb.rsplit_once('.').map_or(tb, |(s, _)| s);
            let stripped = stem
                .strip_suffix(".test")
                .or_else(|| stem.strip_suffix(".spec"))
                .unwrap_or(stem);
            stripped == base
        })
        .cloned()
        .collect();
    matches.sort_by(|a, b| compare_ordinal(a, b));
    matches
}

fn audit_module_prefix(file: &str) -> String {
    let segs: Vec<&str> = file.split('/').collect();
    if segs.len() > 2 {
        format!("{}/{}", segs[0], segs[1])
    } else {
        segs.first().copied().unwrap_or(file).to_string()
    }
}

#[derive(Debug, Clone, Default)]
pub struct RepositoryAuditOptions {
    pub no_git: bool,
    pub excludes: Option<Vec<String>>,
}

/// Port of `auditRepository(rootInput, options)` (`src/engine/index.ts:4535`).
/// Static only: never executes target tests or writes files.
pub async fn audit_repository(
    root_input: &str,
    options: &RepositoryAuditOptions,
) -> Result<Value, String> {
    let root = node_realpath(Path::new(root_input)).map_err(|e| e.to_string())?;
    if !std::fs::metadata(&root)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }
    let declared_excludes: Vec<String> = options.excludes.clone().unwrap_or_default();
    let eff = effective_excludes(&declared_excludes)?;
    let mut applied_entries: Vec<String> = eff.iter().cloned().collect();
    applied_entries.sort_by(|a, b| compare_ordinal(a, b));

    let inv = walk_repository_inventory(&root, &eff, false, !options.no_git)?;
    let initial = analyze_repository_files(&root, &inv.files)?;
    let initial_digest = initial
        .get("repositoryDigest")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let mut file_contents: IndexMap<String, Vec<u8>> = IndexMap::new();
    let mut repo_bytes = 0u64;
    for file in &inv.files {
        let bytes = std::fs::read(root.join(file)).map_err(|e| e.to_string())?;
        repo_bytes = repo_bytes.saturating_add(bytes.len() as u64);
        file_contents.insert(file.clone(), bytes);
    }

    let mut test_identifiers: HashSet<String> = HashSet::new();
    let mut ast_by_file: HashMap<String, AuditAstResult> = HashMap::new();
    for (file, bytes) in &file_contents {
        if !is_audit_javascript(file) {
            continue;
        }
        let text = String::from_utf8_lossy(bytes);
        let ast = audit_ast(&text, file)?;
        if is_audit_test(file) {
            for id in &ast.identifiers {
                test_identifiers.insert(id.clone());
            }
        }
        ast_by_file.insert(file.clone(), ast);
    }

    let mut reason_codes: BTreeSet<String> = BTreeSet::new();
    if options.no_git {
        reason_codes.insert("GIT_DISABLED".to_string());
    } else {
        reason_codes.insert("GIT_UNAVAILABLE".to_string());
    }
    reason_codes.insert("VERIFICATION_REQUEST_UNAVAILABLE".to_string());

    let test_files: Vec<String> = inv
        .files
        .iter()
        .filter(|f| is_audit_test(f))
        .cloned()
        .collect();

    let mut audit_files: Vec<Value> = Vec::with_capacity(inv.files.len());
    let mut module_buckets: HashMap<String, Vec<(usize, usize, usize)>> = HashMap::new();

    for file in &inv.files {
        let ast = ast_by_file.get(file);
        let assoc = if is_audit_test(file) {
            Vec::new()
        } else {
            associated_audit_tests(file, &test_files)
        };
        let bytes_len = file_contents.get(file).map_or(0, Vec::len);
        let no_obs: Option<Vec<String>> = ast.map(|a| {
            a.exports
                .iter()
                .filter(|name| name.as_str() != "default" && !test_identifiers.contains(*name))
                .cloned()
                .collect()
        });
        let weak_list: Option<Vec<Value>> = ast.map(|a| {
            a.weak
                .iter()
                .map(|(cat, cnt)| json!({ "category": cat, "count": cnt }))
                .collect()
        });
        let weak_sum: usize = ast.map_or(0, |a| a.weak.values().sum());
        let dp = ast.map_or(0, |a| a.decision_points);
        let no_obs_len = no_obs.as_ref().map_or(0, Vec::len);
        module_buckets
            .entry(audit_module_prefix(file))
            .or_default()
            .push((dp, no_obs_len, weak_sum));

        audit_files.push(json!({
            "path": file,
            "language": language_for_file(file),
            "supported": ast.is_some(),
            "bytes": bytes_len,
            "decisionPoints": ast.map(|a| a.decision_points),
            "declaredExports": ast.map(|a| &a.exports),
            "noObservedTestReference": no_obs,
            "associatedTests": assoc,
            "sourceChangedAfterAssociatedTest": Value::Null,
            "commitsInWindow": Value::Null,
            "fixCommitsInWindow": Value::Null,
            "weakAssertions": weak_list,
        }));
    }

    let mut ranked: Vec<(String, usize, [usize; 6])> = module_buckets
        .into_iter()
        .map(|(prefix, members)| {
            let dp: usize = members.iter().map(|m| m.0).sum();
            let unref: usize = members.iter().map(|m| m.1).sum();
            let weak: usize = members.iter().map(|m| m.2).sum();
            (prefix, members.len(), [dp, unref, 0, 0, 0, weak])
        })
        .collect();
    ranked.sort_by(|a, b| {
        for i in 0..6 {
            let ord = b.2[i].cmp(&a.2[i]);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        compare_portable_paths(&a.0, &b.0)
    });
    let modules: Vec<Value> = ranked
        .into_iter()
        .enumerate()
        .map(|(idx, (prefix, count, tuple))| {
            json!({
                "pathPrefix": prefix,
                "files": count,
                "factualTuple": tuple,
                "rank": idx + 1,
            })
        })
        .collect();

    let final_inv = walk_repository_inventory(&root, &eff, false, !options.no_git)?;
    let final_digest = repository_inventory_digest(&root, &final_inv.files)?;
    if final_digest != initial_digest {
        return Err("REPOSITORY_CHANGED_DURING_AUDIT".to_string());
    }

    let mut sorted_reasons: Vec<String> = reason_codes.into_iter().collect();
    sorted_reasons.sort_by(|a, b| compare_ordinal(a, b));

    Ok(json!({
        "schemaVersion": "2.0.0",
        "appliedExcludes": {
            "source": "defaults",
            "entries": applied_entries,
        },
        "root": root.to_string_lossy(),
        "repositoryDigest": initial_digest,
        "fileCount": inv.files.len(),
        "repositoryBytes": repo_bytes,
        "reasonCodes": sorted_reasons,
        "git": {
            "supported": false,
            "headTimestamp": Value::Null,
            "windowDays": 90,
            "maximumCommits": 1000,
            "shallow": Value::Null,
            "truncated": Value::Null,
        },
        "files": audit_files,
        "modules": modules,
        "cost": {
            "candidates": 0,
            "worlds": 0,
            "attempts": 0,
            "executions": "0",
            "controlExecutions": "0",
            "candidateExecutions": "0",
            "overlayBytes": "0",
            "materializationBytes": repo_bytes.to_string(),
            "timeoutLimitMs": "0",
            "capturedStreamLimitBytes": "0",
        },
        "verificationRequest": Value::Null,
    }))
}

// ---- STATIC REPOSITORY INITIALIZATION (`initializeRepository` / static `doctor`) ----

#[derive(Debug, Clone, Default)]
pub struct RepositoryInitOptions {
    pub dry_run: bool,
    pub excludes: Option<Vec<String>>,
}

fn detect_package_manager(files: &[String]) -> Option<&'static str> {
    if files.iter().any(|f| f == "pnpm-lock.yaml") {
        Some("pnpm")
    } else if files.iter().any(|f| f == "bun.lock" || f == "bun.lockb") {
        Some("bun")
    } else if files.iter().any(|f| f == "yarn.lock") {
        Some("yarn")
    } else if files.iter().any(|f| f == "package-lock.json") {
        Some("npm")
    } else if files.iter().any(|f| f == "uv.lock") {
        Some("uv")
    } else if files.iter().any(|f| f == "poetry.lock") {
        Some("poetry")
    } else {
        None
    }
}

/// Port of static `initializeRepository` (`src/engine/index.ts:3497`).
/// Never executes target tests; writes ONLY when `options.dry_run == false`.
pub async fn initialize_repository(
    requested_root: &str,
    options: &RepositoryInitOptions,
) -> Result<Value, String> {
    let root = match node_realpath(Path::new(requested_root)) {
        Ok(p) if std::fs::metadata(&p).map(|m| m.is_dir()).unwrap_or(false) => p,
        _ => {
            return Ok(json!({
                "schemaVersion": "1.0.0",
                "status": "CONFLICT",
                "reasonCodes": ["REPOSITORY_ROOT_INVALID"],
                "detections": {
                    "packageManager": Value::Null,
                    "framework": Value::Null,
                    "testCommand": Value::Null,
                    "ciProviders": [],
                    "adapterRecommendation": "unavailable",
                    "reasonCodes": ["REPOSITORY_ROOT_INVALID"],
                },
                "actions": [],
                "files": [],
                "requiredOperatorInputs": ["worlds", "candidates"],
                "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
            }));
        }
    };

    let declared = options.excludes.clone().unwrap_or_default();
    let eff = effective_excludes(&declared)?;
    let inv = walk_repository_inventory(&root, &eff, true, true)?;
    let mut pkg_mgr = detect_package_manager(&inv.files);

    let mut frameworks: BTreeSet<String> = BTreeSet::new();
    let mut root_package_doc: Option<serde_json::Map<String, Value>> = None;
    for file in &inv.files {
        if let Ok(bytes) = std::fs::read(root.join(file)) {
            let text = String::from_utf8_lossy(&bytes);
            if file == "package.json"
                && let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&text)
            {
                if pkg_mgr.is_none()
                    && let Some(pm_str) = obj.get("packageManager").and_then(Value::as_str)
                {
                    let id = pm_str.split('@').next().unwrap_or("");
                    pkg_mgr = match id {
                        "pnpm" => Some("pnpm"),
                        "bun" => Some("bun"),
                        "yarn" => Some("yarn"),
                        "npm" => Some("npm"),
                        "uv" => Some("uv"),
                        "poetry" => Some("poetry"),
                        _ => None,
                    };
                }
                root_package_doc = Some(obj);
            }
            detect_framework_evidence(file, &text, &mut frameworks);
        }
    }

    let has_bun_lock_or_config = inv
        .files
        .iter()
        .any(|f| matches!(f.as_str(), "bun.lock" | "bun.lockb" | "bunfig.toml"));
    let fw_list: Vec<String> = frameworks.iter().cloned().collect();
    let (framework, adapter_rec, mut reason_codes) = match fw_list.len() {
        0 => (
            None,
            "unavailable",
            vec!["TEST_FRAMEWORK_NOT_DETECTED".to_string()],
        ),
        1 => match fw_list[0].as_str() {
            "node:test" => (Some("node:test"), "node-test", Vec::new()),
            "bun:test" => (Some("bun:test"), "bun-test", Vec::new()),
            other => (
                Some(other),
                "unavailable",
                vec!["TEST_FRAMEWORK_UNSUPPORTED".to_string()],
            ),
        },
        _ => {
            if crate::scan::resolve_authoritative_bun_framework(
                &frameworks,
                root_package_doc.as_ref(),
                has_bun_lock_or_config,
            )
            .is_some()
            {
                (
                    Some("bun:test"),
                    "bun-test",
                    vec![crate::scan::FRAMEWORK_RESOLVED_BY_ROOT_AUTHORITY.to_string()],
                )
            } else {
                (
                    None,
                    "unavailable",
                    vec!["MULTIPLE_TEST_FRAMEWORKS_DETECTED".to_string()],
                )
            }
        }
    };

    let test_command = match framework {
        Some("node:test") => Some(json!({ "executable": "node", "arguments": ["--test"] })),
        Some("bun:test") => Some(json!({ "executable": "bun", "arguments": ["test"] })),
        _ => None,
    };

    let detections = json!({
        "packageManager": pkg_mgr,
        "framework": framework,
        "testCommand": test_command,
        "ciProviders": [],
        "adapterRecommendation": adapter_rec,
        "reasonCodes": reason_codes,
    });

    if adapter_rec == "unavailable" {
        return Ok(json!({
            "schemaVersion": "1.0.0",
            "status": "BLOCKED",
            "reasonCodes": reason_codes,
            "detections": detections,
            "actions": [],
            "files": [],
            "requiredOperatorInputs": ["worlds", "candidates"],
            "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
        }));
    }

    let bun_built_in = adapter_rec == "bun-test";
    let schema_ver = if bun_built_in { "2.0.0" } else { "1.0.0" };
    let config_doc = json!({
        "schemaVersion": schema_ver,
        "framework": framework,
        "repository": {
            "exclude": ["node_modules", ".git", ".testforge"],
        },
        "adapter": {
            "kind": adapter_rec,
            "executable": if bun_built_in { "bun" } else { "node" },
        },
    });
    let config_content = format!(
        "{}\n",
        serde_json::to_string_pretty(&config_doc).map_err(|e| e.to_string())?
    );
    let config_digest = sha256_canonical(&config_doc)?;

    let mut lock_base = json!({
        "schemaVersion": schema_ver,
        "configDigest": config_digest,
        "detector": { "name": "assertledger-init", "version": schema_ver },
        "evidence": [],
        "detections": detections,
    });
    let lock_digest = sha256_canonical(&lock_base)?;
    if let Some(obj) = lock_base.as_object_mut() {
        obj.insert("lockDigest".to_string(), Value::String(lock_digest));
    }
    let lock_content = format!(
        "{}\n",
        serde_json::to_string_pretty(&lock_base).map_err(|e| e.to_string())?
    );

    let planned_files = vec![
        json!({
            "path": INIT_CONFIG_FILE,
            "digest": sha256_str(&config_content),
            "content": config_content,
        }),
        json!({
            "path": INIT_LOCK_FILE,
            "digest": sha256_str(&lock_content),
            "content": lock_content,
        }),
    ];

    let read_managed = |name: &str| -> Result<Option<String>, String> {
        let p = root.join(name);
        match std::fs::symlink_metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
            Ok(m) if !m.file_type().is_file() || m.file_type().is_symlink() => {
                Err("INIT_MANAGED_PATH_UNSAFE".to_string())
            }
            Ok(_) => std::fs::read_to_string(&p)
                .map(Some)
                .map_err(|e| e.to_string()),
        }
    };

    let existing_config = match read_managed(INIT_CONFIG_FILE) {
        Ok(v) => v,
        Err(code) => {
            reason_codes.push(code);
            return Ok(json!({
                "schemaVersion": schema_ver,
                "status": "CONFLICT",
                "reasonCodes": reason_codes,
                "detections": detections,
                "actions": [],
                "files": [],
                "requiredOperatorInputs": ["worlds", "candidates"],
                "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
            }));
        }
    };
    let existing_lock = match read_managed(INIT_LOCK_FILE) {
        Ok(v) => v,
        Err(code) => {
            reason_codes.push(code);
            return Ok(json!({
                "schemaVersion": schema_ver,
                "status": "CONFLICT",
                "reasonCodes": reason_codes,
                "detections": detections,
                "actions": [],
                "files": [],
                "requiredOperatorInputs": ["worlds", "candidates"],
                "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
            }));
        }
    };

    if existing_config
        .as_deref()
        .is_some_and(|c| c != config_content.as_str())
    {
        return Ok(json!({
            "schemaVersion": schema_ver,
            "status": "CONFLICT",
            "reasonCodes": ["CONFIG_CONFLICT"],
            "detections": detections,
            "actions": [],
            "files": [],
            "requiredOperatorInputs": ["worlds", "candidates"],
            "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
        }));
    }

    if existing_config.as_deref() == Some(config_content.as_str())
        && existing_lock.as_deref() == Some(lock_content.as_str())
    {
        return Ok(json!({
            "schemaVersion": schema_ver,
            "status": "UNCHANGED",
            "reasonCodes": reason_codes,
            "detections": detections,
            "actions": [],
            "files": planned_files,
            "requiredOperatorInputs": ["worlds", "candidates"],
            "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
        }));
    }

    let mut actions = Vec::new();
    if existing_config.is_none() {
        actions.push(json!({ "kind": "CREATE", "path": INIT_CONFIG_FILE }));
    }
    if existing_lock.is_none() {
        actions.push(json!({ "kind": "CREATE", "path": INIT_LOCK_FILE }));
    } else if existing_lock.as_deref() != Some(lock_content.as_str()) {
        actions.push(json!({ "kind": "REGENERATE", "path": INIT_LOCK_FILE }));
    }

    if !options.dry_run {
        if existing_config.is_none() {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(root.join(INIT_CONFIG_FILE))
                .map_err(|e| e.to_string())?;
            f.write_all(config_content.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        if existing_lock.as_deref() != Some(lock_content.as_str()) {
            let tmp = root.join(format!(
                ".assertledger-lock-{}.tmp",
                ENGINE_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&tmp, lock_content.as_bytes()).map_err(|e| e.to_string())?;
            std::fs::rename(&tmp, root.join(INIT_LOCK_FILE)).map_err(|e| e.to_string())?;
        }
    }

    Ok(json!({
        "schemaVersion": schema_ver,
        "status": if options.dry_run { "WOULD_CREATE" } else { "CREATED" },
        "reasonCodes": reason_codes,
        "detections": detections,
        "actions": actions,
        "files": planned_files,
        "requiredOperatorInputs": ["worlds", "candidates"],
        "nextCommands": [{ "executable": "assertledger", "arguments": ["audit", ".", "--json"] }],
    }))
}
