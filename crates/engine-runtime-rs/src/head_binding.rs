//! Truthful binding between a `verify` proof and the Git commit it was produced from.
//!
//! `assertledger check` projects Git trees, so its manifests name the commit they prove. `verify`
//! freezes a working directory instead: its REFERENCE world equals `HEAD` only when the checkout is
//! clean and the world adds nothing of its own. This module establishes exactly that before the
//! campaign runs, records it in the REFERENCE provenance (sealed by the manifest digests), and
//! otherwise leaves the request untouched with the reason.

use crate::git_regression::run_git_read_only;
use crate::verify::is_referenced_by_paths;
use engine_rs::common::canonicalize;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

const EVIDENCE_DIR: &str = ".assertledger";

/// Files AssertLedger itself writes as evidence. `.assertledger` never enters a campaign snapshot,
/// so refreshing or committing these files cannot change what a proof covers. Anything else in that
/// directory is ordinary repository content.
const EVIDENCE_OUTPUTS: &[&str] = &[
    ".assertledger/last-manifest.json",
    ".assertledger/report.html",
    ".assertledger/.hook-last-state.json",
];

pub(crate) fn is_evidence_output(path: &[u8]) -> bool {
    EVIDENCE_OUTPUTS.iter().any(|p| p.as_bytes() == path)
}

/// Whether two commits carry the same content apart from AssertLedger's own evidence outputs.
/// Fails closed (`false`) when Git cannot compare them, e.g. an unknown reference commit.
pub fn commits_differ_only_by_evidence(root: &Path, reference: &str, head: &str) -> bool {
    // `reference` comes from a manifest: only a full object id may become a Git argument.
    let is_object_id =
        |id: &str| matches!(id.len(), 40 | 64) && id.bytes().all(|b| b.is_ascii_hexdigit());
    if !is_object_id(reference) || !is_object_id(head) {
        return false;
    }
    run_git_read_only(
        root,
        &[
            "diff-tree",
            "-r",
            "--no-renames",
            "--name-only",
            "-z",
            reference,
            head,
            "--",
        ],
    )
    .filter(|out| out.status.success())
    .is_some_and(|out| {
        out.stdout
            .split(|&b| b == 0)
            .filter(|path| !path.is_empty())
            .all(is_evidence_output)
    })
}

/// Outcome of trying to bind a verification request to the current commit.
#[derive(Debug, Clone, PartialEq)]
pub enum HeadBinding {
    /// `root` is not the top level of a Git checkout with a commit: there is nothing to bind to.
    NoCommit,
    /// The REFERENCE world is the content of `commit`; `request` carries that provenance.
    Bound { request: Value, commit: String },
    /// Claiming `HEAD` would be false or unverifiable; the request must run as declared.
    Unbound { reason: String },
}

fn git_line(root: &Path, args: &[&str]) -> Option<String> {
    let out = run_git_read_only(root, args).filter(|out| out.status.success())?;
    let text = String::from_utf8(out.stdout).ok()?;
    let line = text.trim();
    (!line.is_empty()).then(|| line.to_string())
}

/// First reason why the checkout is not exactly `HEAD`, or `None` when it is.
fn checkout_difference(root: &Path) -> Option<String> {
    const UNREADABLE: &str = "Git could not verify the working tree";
    let listed = run_git_read_only(root, &["ls-files", "-v", "-z"]).filter(|o| o.status.success());
    let Some(listed) = listed else {
        return Some(UNREADABLE.to_string());
    };
    let hidden = listed
        .stdout
        .split(|&b| b == 0)
        .find(|entry| !entry.is_empty() && !entry.starts_with(b"H "));
    if let Some(entry) = hidden {
        let path = String::from_utf8_lossy(entry.get(2..).unwrap_or_default());
        return Some(format!("index flags can hide changes to {path}"));
    }
    let status = run_git_read_only(
        root,
        &[
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
            "--ignore-submodules=none",
            "--no-renames",
            "-z",
        ],
    )
    .filter(|o| o.status.success());
    let Some(status) = status else {
        return Some(UNREADABLE.to_string());
    };
    for entry in status.stdout.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        let (code, path) = (
            entry.get(..2).unwrap_or_default(),
            entry.get(3..).unwrap_or_default(),
        );
        let untracked = code == b"??";
        if is_evidence_output(path)
            || (untracked && path.starts_with(format!("{EVIDENCE_DIR}/").as_bytes()))
        {
            continue;
        }
        let kind = if untracked {
            "untracked file"
        } else {
            "uncommitted change"
        };
        return Some(format!("{kind}: {}", String::from_utf8_lossy(path)));
    }
    None
}

fn string_items(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect()
}

/// First REFERENCE overlay that is not byte-for-byte the tracked file it replaces.
fn overlay_difference(repository: &Path, world: &Value) -> Option<String> {
    world
        .get("files")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find_map(|overlay| {
            let path = overlay.get("path").and_then(Value::as_str)?;
            let content = overlay.get("content").and_then(Value::as_str)?;
            let tracked = run_git_read_only(
                repository,
                &["ls-files", "--error-unmatch", "-z", "--", path],
            )
            .is_some_and(|out| out.status.success());
            let same = tracked
                && fs::read(repository.join(path)).is_ok_and(|bytes| bytes == content.as_bytes());
            (!same).then(|| format!("the REFERENCE world overlays {path} with other content"))
        })
}

/// Binds the REFERENCE world of a validated verification `request` to the commit checked out at
/// `root`, when and only when that claim is true.
///
/// Files ignored by Git are outside the claim, as they are outside the commit.
pub fn bind_reference_to_head(root: &Path, cwd: &Path, request: &Value) -> HeadBinding {
    let at_top_level = run_git_read_only(root, &["rev-parse", "--show-prefix"])
        .is_some_and(|out| out.status.success() && out.stdout.trim_ascii().is_empty());
    let commit = git_line(root, &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]);
    let Some(commit) = commit.filter(|_| at_top_level) else {
        return HeadBinding::NoCommit;
    };
    let unbound = |reason: String| HeadBinding::Unbound { reason };

    let declared_root = request
        .get("repository")
        .and_then(|r| r.get("root"))
        .and_then(Value::as_str)
        .unwrap_or(".");
    let (Ok(canonical_root), Ok(repository)) = (
        fs::canonicalize(root),
        fs::canonicalize(cwd.join(declared_root)),
    ) else {
        return unbound("the campaign repository cannot be resolved".to_string());
    };
    if !repository.starts_with(&canonical_root) {
        return unbound(format!(
            "the campaign ran on {declared_root}, outside this checkout"
        ));
    }

    let adapter = request.get("adapter");
    let mut declared_paths = string_items(request.get("candidateRoots"));
    declared_paths.extend(string_items(
        request.get("repository").and_then(|r| r.get("include")),
    ));
    declared_paths.extend(string_items(adapter.and_then(|a| a.get("baseTestFiles"))));
    if is_referenced_by_paths(EVIDENCE_DIR, &declared_paths) {
        return unbound(format!("the campaign reads files from {EVIDENCE_DIR}/"));
    }

    if let Some(reason) = checkout_difference(root) {
        return unbound(reason);
    }
    let Some(tree) = git_line(root, &["rev-parse", "--verify", "--quiet", "HEAD^{tree}"]) else {
        return unbound("Git could not resolve the HEAD tree".to_string());
    };

    let mut bound = request.clone();
    let references = bound
        .get_mut("worlds")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter(|w| w.get("kind").and_then(Value::as_str) == Some("REFERENCE"));
    let mut found = false;
    for world in references {
        if let Some(reason) = overlay_difference(&repository, world) {
            return unbound(reason);
        }
        let provenance = canonicalize(&json!({
            "format": "assertledger-head-binding/1",
            "commit": commit,
            "tree": tree,
            "projection": "CLEAN_CHECKOUT_AT_HEAD",
            "declared": world.get("provenance").cloned().unwrap_or(Value::Null),
        }));
        match provenance {
            Ok(text) if text.len() <= 1_024 => world["provenance"] = Value::String(text),
            _ => return unbound("the declared REFERENCE provenance is too long".to_string()),
        }
        found = true;
    }
    if !found {
        return unbound("the campaign has no REFERENCE world".to_string());
    }
    HeadBinding::Bound {
        request: bound,
        commit,
    }
}

/// Re-checks a binding once the campaign is over: same commit, still a clean checkout.
pub fn head_binding_still_holds(root: &Path, commit: &str) -> bool {
    git_line(root, &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]).as_deref()
        == Some(commit)
        && checkout_difference(root).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_that_is_not_a_commit_id_never_reaches_git_as_an_option() {
        let root = std::env::temp_dir().join(format!(
            "assertledger-head-binding-option-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("mkdir");
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(&root)
                .envs([
                    ("GIT_AUTHOR_NAME", "Test"),
                    ("GIT_AUTHOR_EMAIL", "test@example.com"),
                    ("GIT_COMMITTER_NAME", "Test"),
                    ("GIT_COMMITTER_EMAIL", "test@example.com"),
                ])
                .status()
                .expect("spawn git");
            assert!(status.success());
        };
        git(&["init", "-q"]);
        git(&["commit", "-q", "--allow-empty", "-m", "initial"]);
        let head = git_line(&root, &["rev-parse", "HEAD"]).expect("head");

        assert!(commits_differ_only_by_evidence(&root, &head, &head));
        for reference in ["--output=written-by-option", "HEAD", "", &head[..12]] {
            assert!(
                !commits_differ_only_by_evidence(&root, reference, &head),
                "{reference:?}"
            );
        }
        assert!(!root.join("written-by-option").exists());
        let _ = fs::remove_dir_all(&root);
    }
}
