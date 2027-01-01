//! Fail-closed Git base (`--base <REF|auto>`) and disjoint neutral ancestor (`--neutral auto`)
//! resolution for `assertledger check --changed`.
//!
//! All Git invocations are strictly argv-only (`std::process::Command::new("git")`) with zero
//! shells and isolated from caller Git environment variables.

use crate::git_regression::{
    MAXIMUM_OVERLAY_BYTES, build_read_only_git_command, file_paths_conflict, is_safe_git_diff_ref,
};
use assertledger_engine::common::{assert_safe_relative_path, portable_path_key};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::Path;
use std::process::Stdio;

pub const MAX_NEUTRAL_AUTO_ANCESTORS: usize = 50;
const MAX_NEUTRAL_OVERLAY_FILES: usize = 1_000;
const MAX_BATCH_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

const NEUTRAL_AUTO_FORBIDDEN_MANIFEST_FILES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "cargo.toml",
    "cargo.lock",
    "pyproject.toml",
];

const DEFAULT_EXCLUDED_DIR_NAMES: &[&str] = &[
    "node_modules",
    ".git",
    ".testforge",
    ".assertledger",
    "target",
];

const DEFAULT_BASE_BRANCH_CANDIDATES: &[(&str, &str)] = &[
    ("origin/main", "refs/remotes/origin/main"),
    ("origin/master", "refs/remotes/origin/master"),
    ("origin/develop", "refs/remotes/origin/develop"),
    ("main", "refs/heads/main"),
    ("master", "refs/heads/master"),
    ("develop", "refs/heads/develop"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGitBase {
    pub commit: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAutoNeutral {
    pub commit: String,
    pub short_commit: String,
    pub default_reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawDiffEntry {
    src_mode: String,
    dst_mode: String,
    src_oid: String,
    dst_oid: String,
    path: String,
}

pub(crate) fn is_forbidden_neutral_manifest_or_lockfile(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    let lower = base.to_ascii_lowercase();
    NEUTRAL_AUTO_FORBIDDEN_MANIFEST_FILES.contains(&lower.as_str())
}

fn is_excluded_overlay_path(rel_path: &str) -> bool {
    rel_path.replace('\\', "/").split('/').any(|part| {
        let lower = part.to_ascii_lowercase();
        DEFAULT_EXCLUDED_DIR_NAMES.contains(&lower.as_str())
    })
}

fn is_valid_commit_oid(text: &str) -> bool {
    (text.len() == 40 || text.len() == 64)
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_zero_oid(oid: &str) -> bool {
    !oid.is_empty() && oid.bytes().all(|b| b == b'0')
}

fn git_rev_parse_commit(repo_root: &Path, spec: &str) -> Option<String> {
    let commit_spec = format!("{spec}^{{commit}}");
    let mut cmd = build_read_only_git_command(
        repo_root,
        &["rev-parse", "--verify", "--end-of-options", &commit_spec],
    );
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&out.stdout).ok()?.trim();
    is_valid_commit_oid(text).then(|| text.to_string())
}

fn git_merge_base(repo_root: &Path, a_oid: &str, b_oid: &str) -> Option<String> {
    let mut cmd = build_read_only_git_command(repo_root, &["merge-base", a_oid, b_oid]);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&out.stdout).ok()?.trim();
    is_valid_commit_oid(text).then(|| text.to_string())
}

fn git_commit_distance(repo_root: &Path, ancestor_oid: &str, descendant_oid: &str) -> Option<u64> {
    let range = format!("{ancestor_oid}..{descendant_oid}");
    let mut cmd = build_read_only_git_command(repo_root, &["rev-list", "--count", &range]);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    std::str::from_utf8(&out.stdout)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

fn git_diff_changed_paths(
    repo_root: &Path,
    from_oid: &str,
    to_oid: &str,
) -> Result<Vec<String>, String> {
    let mut cmd = build_read_only_git_command(
        repo_root,
        &[
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            from_oid,
            to_oid,
            "--",
        ],
    );
    let out = cmd
        .output()
        .map_err(|_| "GIT_DIFF_DISCOVERY_FAILED".to_string())?;
    if !out.status.success() {
        return Err("GIT_DIFF_DISCOVERY_FAILED".to_string());
    }
    let mut paths = Vec::new();
    for raw in out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let path_str = std::str::from_utf8(raw).map_err(|_| "GIT_PATH_INVALID_UTF8".to_string())?;
        let safe = assert_safe_relative_path(path_str, &[".".to_string()])?;
        paths.push(safe);
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

fn resolve_git_base_auto(
    repo_root: &Path,
    after_ref: &str,
    after_oid: &str,
) -> Result<ResolvedGitBase, String> {
    let upstream_spec = if after_ref == "HEAD" {
        "@{upstream}".to_string()
    } else {
        format!("{after_ref}@{{upstream}}")
    };
    if let Some(up_oid) = git_rev_parse_commit(repo_root, &upstream_spec)
        && let Some(mb) = git_merge_base(repo_root, &up_oid, after_oid)
        && mb != after_oid
    {
        return Ok(ResolvedGitBase {
            commit: mb,
            source: "@{upstream}".to_string(),
        });
    }

    let mut best: Option<(u64, usize, String, &'static str)> = None;
    for (priority, &(label, full_ref)) in DEFAULT_BASE_BRANCH_CANDIDATES.iter().enumerate() {
        let Some(branch_oid) = git_rev_parse_commit(repo_root, full_ref) else {
            continue;
        };
        let Some(mb) = git_merge_base(repo_root, &branch_oid, after_oid) else {
            continue;
        };
        if mb == after_oid {
            continue;
        }
        let Some(dist) = git_commit_distance(repo_root, &mb, after_oid) else {
            continue;
        };
        if dist == 0 {
            continue;
        }
        let better = match &best {
            None => true,
            Some((best_dist, best_pri, _, _)) => (dist, priority) < (*best_dist, *best_pri),
        };
        if better {
            best = Some((dist, priority, mb, label));
        }
    }
    if let Some((_, _, mb, label)) = best {
        return Ok(ResolvedGitBase {
            commit: mb,
            source: format!("merge-base({label})"),
        });
    }

    let parent_spec = format!("{after_oid}~1");
    let parent_oid = git_rev_parse_commit(repo_root, &parent_spec)
        .ok_or_else(|| "GIT_REVISION_INVALID".to_string())?;
    Ok(ResolvedGitBase {
        commit: parent_oid,
        source: "HEAD~1".to_string(),
    })
}

/// Resolves `--base <REF|auto>` against `after_ref` (argv-only, zero shells).
pub fn resolve_git_base(
    repo_root: &Path,
    base_arg: &str,
    after_ref: &str,
) -> Result<ResolvedGitBase, String> {
    let trimmed_after = after_ref.trim();
    if !is_safe_git_diff_ref(trimmed_after) {
        return Err("GIT_REGRESSION_REF_INVALID".to_string());
    }
    let after_oid = git_rev_parse_commit(repo_root, trimmed_after)
        .ok_or_else(|| "GIT_REVISION_INVALID".to_string())?;

    let trimmed_base = base_arg.trim();
    if trimmed_base == "auto" {
        return resolve_git_base_auto(repo_root, trimmed_after, &after_oid);
    }
    if !is_safe_git_diff_ref(trimmed_base) {
        return Err("GIT_REGRESSION_REF_INVALID".to_string());
    }
    let ref_oid = git_rev_parse_commit(repo_root, trimmed_base)
        .ok_or_else(|| "GIT_REVISION_INVALID".to_string())?;
    let mb = git_merge_base(repo_root, &ref_oid, &after_oid)
        .ok_or_else(|| "GIT_BEFORE_NOT_ANCESTOR_OF_AFTER".to_string())?;
    Ok(ResolvedGitBase {
        commit: mb,
        source: trimmed_base.to_string(),
    })
}

fn inspect_raw_diff_tree(
    repo_root: &Path,
    from_oid: &str,
    to_oid: &str,
) -> Option<Vec<RawDiffEntry>> {
    let mut cmd = build_read_only_git_command(
        repo_root,
        &[
            "diff-tree",
            "-r",
            "--no-renames",
            "--raw",
            "-z",
            from_oid,
            to_oid,
            "--",
        ],
    );
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    if out.stdout.is_empty() {
        return Some(Vec::new());
    }
    let mut parts = out.stdout.split(|&b| b == 0);
    let mut entries = Vec::new();
    while let Some(meta_bytes) = parts.next() {
        if meta_bytes.is_empty() {
            break;
        }
        let path_bytes = parts.next()?;
        let meta = std::str::from_utf8(meta_bytes).ok()?;
        let stripped = meta.strip_prefix(':')?;
        let mut fields = stripped.split(' ');
        let src_mode = fields.next()?.to_string();
        let dst_mode = fields.next()?.to_string();
        let src_oid = fields.next()?.to_string();
        let dst_oid = fields.next()?.to_string();
        let _status = fields.next()?;
        let path = std::str::from_utf8(path_bytes).ok()?.to_string();
        entries.push(RawDiffEntry {
            src_mode,
            dst_mode,
            src_oid,
            dst_oid,
            path,
        });
    }
    Some(entries)
}

fn run_git_with_stdin_bounded(
    repo_root: &Path,
    args: &[&str],
    stdin_bytes: &[u8],
    max_stdout_bytes: usize,
) -> Option<Vec<u8>> {
    let mut cmd = build_read_only_git_command(repo_root, args);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let mut child_stdin = child.stdin.take()?;
    let mut child_stdout = child.stdout.take()?;

    std::thread::scope(|scope| {
        let writer = scope.spawn(move || {
            let _ = child_stdin.write_all(stdin_bytes);
            drop(child_stdin);
        });
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16_384];
        let mut overflow = false;
        loop {
            match child_stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len().saturating_add(n) > max_stdout_bytes {
                        overflow = true;
                        break;
                    }
                    if let Some(slice) = chunk.get(..n) {
                        buf.extend_from_slice(slice);
                    }
                }
                Err(_) => {
                    overflow = true;
                    break;
                }
            }
        }
        if overflow {
            let _ = child.kill();
        }
        let _ = writer.join();
        let status = child.wait().ok()?;
        if overflow || !status.success() {
            return None;
        }
        Some(buf)
    })
}

fn verify_utf8_overlay_blobs(repo_root: &Path, oids_with_mult: &[(String, usize)]) -> bool {
    if oids_with_mult.is_empty() {
        return true;
    }
    let mut unique_oids: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (oid, _) in oids_with_mult {
        if !is_zero_oid(oid) && seen.insert(oid.clone()) {
            unique_oids.push(oid.clone());
        }
    }
    if unique_oids.is_empty() {
        return true;
    }

    let mut input = unique_oids.join("\n");
    input.push('\n');
    let Some(meta_bytes) = run_git_with_stdin_bounded(
        repo_root,
        &[
            "cat-file",
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
        ],
        input.as_bytes(),
        MAX_BATCH_OUTPUT_BYTES,
    ) else {
        return false;
    };
    let Ok(meta_text) = std::str::from_utf8(&meta_bytes) else {
        return false;
    };
    let meta_lines: Vec<&str> = meta_text.trim().lines().collect();
    if meta_lines.len() != unique_oids.len() {
        return false;
    }

    let mut sizes: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (oid, line) in unique_oids.iter().zip(meta_lines.iter()) {
        let mut parts = line.split(' ');
        let (Some(got_oid), Some(obj_type), Some(size_str), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if got_oid != oid.as_str() || obj_type != "blob" {
            return false;
        }
        let Ok(size) = size_str.parse::<usize>() else {
            return false;
        };
        if size > MAXIMUM_OVERLAY_BYTES {
            return false;
        }
        sizes.insert(oid.clone(), size);
    }

    let mut projected_overlay_bytes = 0usize;
    for (oid, mult) in oids_with_mult {
        if is_zero_oid(oid) {
            continue;
        }
        let Some(&size) = sizes.get(oid) else {
            return false;
        };
        projected_overlay_bytes =
            projected_overlay_bytes.saturating_add(size.saturating_mul(*mult));
        if projected_overlay_bytes > MAXIMUM_OVERLAY_BYTES {
            return false;
        }
    }

    let Some(batch_raw) = run_git_with_stdin_bounded(
        repo_root,
        &["cat-file", "--batch"],
        input.as_bytes(),
        MAX_BATCH_OUTPUT_BYTES,
    ) else {
        return false;
    };

    let mut offset = 0usize;
    for expected_oid in &unique_oids {
        let Some(rest) = batch_raw.get(offset..) else {
            return false;
        };
        let Some(rel_nl) = rest.iter().position(|&b| b == b'\n') else {
            return false;
        };
        let Some(header_bytes) = rest.get(..rel_nl) else {
            return false;
        };
        let Ok(header) = std::str::from_utf8(header_bytes) else {
            return false;
        };
        let mut parts = header.split(' ');
        let (Some(got_oid), Some(obj_type), Some(size_str), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let Ok(size) = size_str.parse::<usize>() else {
            return false;
        };
        if got_oid != expected_oid.as_str()
            || obj_type != "blob"
            || sizes.get(expected_oid) != Some(&size)
        {
            return false;
        }
        let begin = offset.saturating_add(rel_nl).saturating_add(1);
        let end = begin.saturating_add(size);
        if batch_raw.get(end) != Some(&b'\n') {
            return false;
        }
        let Some(blob_bytes) = batch_raw.get(begin..end) else {
            return false;
        };
        if std::str::from_utf8(blob_bytes).is_err() || blob_bytes.contains(&0) {
            return false;
        }
        offset = end.saturating_add(1);
    }
    offset == batch_raw.len()
}

fn path_overlaps_target(
    safe_path: &str,
    target_paths: &[String],
    target_keys: &HashSet<String>,
) -> bool {
    let Ok(key) = portable_path_key(safe_path) else {
        return true;
    };
    if target_keys.contains(&key) {
        return true;
    }
    target_paths
        .iter()
        .any(|tp| file_paths_conflict(safe_path, tp).unwrap_or(true))
}

fn own_commit_overlaps_target(
    repo_root: &Path,
    ancestor_oid: &str,
    target_paths: &[String],
    target_keys: &HashSet<String>,
) -> bool {
    let parent_spec = format!("{ancestor_oid}~1");
    let Some(parent_oid) = git_rev_parse_commit(repo_root, &parent_spec) else {
        // Root commit has no `N~1` parent; disjointness is governed by `N..before`.
        return false;
    };
    let Ok(own_paths) = git_diff_changed_paths(repo_root, &parent_oid, ancestor_oid) else {
        return true;
    };
    own_paths
        .iter()
        .any(|p| path_overlaps_target(p, target_paths, target_keys))
}

fn ancestor_qualifies_for_neutral_auto(
    repo_root: &Path,
    ancestor_oid: &str,
    before_oid: &str,
    target_paths: &[String],
    target_keys: &HashSet<String>,
    explicit_base_keys: &HashSet<String>,
) -> bool {
    let Some(entries) = inspect_raw_diff_tree(repo_root, ancestor_oid, before_oid) else {
        return false;
    };
    if entries.is_empty() || entries.len() > MAX_NEUTRAL_OVERLAY_FILES {
        return false;
    }

    let mut blobs_to_check: Vec<(String, usize)> = Vec::new();
    for entry in &entries {
        if !matches!(entry.src_mode.as_str(), "100644" | "000000")
            || !matches!(entry.dst_mode.as_str(), "100644" | "000000")
        {
            return false;
        }
        let Ok(safe) = assert_safe_relative_path(&entry.path, &[".".to_string()]) else {
            return false;
        };
        if safe.chars().count() > 512
            || is_excluded_overlay_path(&safe)
            || is_forbidden_neutral_manifest_or_lockfile(&safe)
            || path_overlaps_target(&safe, target_paths, target_keys)
        {
            return false;
        }
        let Ok(key) = portable_path_key(&safe) else {
            return false;
        };
        if explicit_base_keys.contains(&key) {
            return false;
        }
        if entry.src_mode == "100644" {
            blobs_to_check.push((entry.src_oid.clone(), 1));
        } else if entry.dst_mode == "100644" {
            // Absent in `N` -> added in `N..before`, so projected into both fixed & known-bug overlays.
            blobs_to_check.push((entry.dst_oid.clone(), 2));
        }
    }

    if own_commit_overlaps_target(repo_root, ancestor_oid, target_paths, target_keys) {
        return false;
    }

    verify_utf8_overlay_blobs(repo_root, &blobs_to_check)
}

fn list_first_parent_ancestors(repo_root: &Path, before_oid: &str) -> Option<Vec<String>> {
    let start_spec = format!("{before_oid}~1");
    git_rev_parse_commit(repo_root, &start_spec)?;
    let limit = MAX_NEUTRAL_AUTO_ANCESTORS.to_string();
    let mut cmd = build_read_only_git_command(
        repo_root,
        &["rev-list", "--first-parent", "-n", &limit, &start_spec],
    );
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&out.stdout).ok()?;
    let commits: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| is_valid_commit_oid(line))
        .map(ToOwned::to_owned)
        .collect();
    (!commits.is_empty()).then_some(commits)
}

/// Fail-closed `--neutral auto` selector: walks up to 50 first-parent ancestors of `before`
/// and selects the most recent ancestor `N` whose `N..before` diff is non-empty, has zero path
/// overlap with `before..after` (and `N~1..N` has zero path overlap with `before..after`),
/// touches no build/manifest/lockfiles, touches no explicit base tests, and contains only
/// representable UTF-8 regular-file overlays.
///
/// Returns `Err("GIT_NEUTRAL_AUTO_NOT_FOUND")` if no ancestor qualifies.
pub fn resolve_neutral_auto(
    repo_root: &Path,
    before: &str,
    after: &str,
    explicit_base_tests: &[String],
) -> Result<ResolvedAutoNeutral, String> {
    if !is_safe_git_diff_ref(before) || !is_safe_git_diff_ref(after) {
        return Err("GIT_REGRESSION_REF_INVALID".to_string());
    }
    let before_oid = git_rev_parse_commit(repo_root, before.trim())
        .ok_or_else(|| "GIT_REVISION_INVALID".to_string())?;
    let after_oid = git_rev_parse_commit(repo_root, after.trim())
        .ok_or_else(|| "GIT_REVISION_INVALID".to_string())?;
    if before_oid == after_oid {
        return Err("GIT_NEUTRAL_AUTO_NOT_FOUND".to_string());
    }

    let target_paths = git_diff_changed_paths(repo_root, &before_oid, &after_oid)?;
    if target_paths.is_empty() {
        return Err("GIT_NEUTRAL_AUTO_NOT_FOUND".to_string());
    }
    let mut target_keys = HashSet::with_capacity(target_paths.len());
    for p in &target_paths {
        target_keys.insert(portable_path_key(p)?);
    }
    let mut explicit_base_keys = HashSet::with_capacity(explicit_base_tests.len());
    for bt in explicit_base_tests {
        if let Ok(safe) = assert_safe_relative_path(bt, &[".".to_string()])
            && let Ok(key) = portable_path_key(&safe)
        {
            explicit_base_keys.insert(key);
        }
    }

    let ancestors = list_first_parent_ancestors(repo_root, &before_oid)
        .ok_or_else(|| "GIT_NEUTRAL_AUTO_NOT_FOUND".to_string())?;

    let before_short = before_oid.get(..12).unwrap_or(&before_oid);
    let after_short = after_oid.get(..12).unwrap_or(&after_oid);
    for ancestor_oid in ancestors {
        if ancestor_qualifies_for_neutral_auto(
            repo_root,
            &ancestor_oid,
            &before_oid,
            &target_paths,
            &target_keys,
            &explicit_base_keys,
        ) {
            let short_commit = ancestor_oid.get(..12).unwrap_or(&ancestor_oid).to_string();
            let default_reason = format!(
                "Auto-selected disjoint ancestor {short_commit} projected onto {after_short} (zero file overlap with {before_short}..{after_short})"
            );
            return Ok(ResolvedAutoNeutral {
                commit: ancestor_oid,
                short_commit,
                default_reason,
            });
        }
    }

    Err("GIT_NEUTRAL_AUTO_NOT_FOUND".to_string())
}
