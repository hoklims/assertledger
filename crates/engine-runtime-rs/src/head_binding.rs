//! Truthful binding between a `verify` proof and the Git commit it is about.
//!
//! `verify` freezes a directory. A working directory is never known to equal a commit: ignored
//! files, converted line endings, exclusions, and concurrent edits all separate them. So the proof
//! that the strict hooks read is not run on the working directory at all: the campaign runs on the
//! content of `HEAD` exported from Git objects, and its REFERENCE provenance names that commit.
//! When the request cannot be run that way, it is left as declared, with the reason.

use crate::git_regression::{
    CommitExport, GitWorkingTreeStatus, check_git_working_tree_clean, export_head,
    run_git_read_only,
};
use crate::verify::campaign_excludes;
use engine_rs::common::{canonicalize, node_realpath, normalize_relative_path};
use engine_rs::engine::walk_files;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// Files AssertLedger itself writes as evidence. Refreshing or committing them cannot change what a
/// proof covers. Anything else, in that directory or not, is ordinary repository content.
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
            // `.gitmodules` may hide submodule changes from the whole diff family.
            "--ignore-submodules=none",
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
#[derive(Debug)]
pub enum HeadBinding {
    /// `root` is not the top level of a Git checkout: there is nothing to bind to.
    NoCommit,
    /// `request` runs on `export`, the exact content of a commit, and names it. The export must
    /// outlive the campaign.
    Bound {
        request: Value,
        export: CommitExport,
    },
    /// The request must run as declared; strict hooks will refuse its proof.
    Unbound { reason: String },
}

fn is_reference(world: &Value) -> bool {
    world.get("kind").and_then(Value::as_str) == Some("REFERENCE")
}

/// Whether the author of `request` wrote a commit into the REFERENCE provenance, which hooks would
/// otherwise read as a binding.
pub fn declares_reference_commit(request: &Value) -> bool {
    request
        .get("worlds")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|world| is_reference(world))
        .filter_map(|world| world.get("provenance").and_then(Value::as_str))
        .filter_map(|text| serde_json::from_str::<Value>(text).ok())
        .any(|provenance| provenance.get("commit").is_some())
}

/// Repository options under which a campaign does not see the whole commit and nothing else.
fn partial_repository_option(repository: &Value) -> Option<&'static str> {
    if repository.get("includeDependencies") == Some(&Value::Bool(true)) {
        return Some("repository.includeDependencies copies untracked dependencies");
    }
    if repository
        .get("include")
        .and_then(Value::as_array)
        .is_some_and(|include| !include.is_empty())
    {
        return Some("repository.include covers only part of the commit");
    }
    if repository
        .get("snapshot")
        .is_some_and(|mode| mode != "repository")
    {
        return Some("repository.snapshot covers only part of the commit");
    }
    None
}

/// First committed file that the campaign would leave out of its snapshot.
/// `.assertledger/` holds AssertLedger's own files and is never part of one by default.
fn omitted_file(request: &Value, export: &CommitExport) -> Result<Option<String>, String> {
    let excludes = campaign_excludes(request, &[])?;
    let kept: HashSet<String> = walk_files(&export.root(), &excludes, true, None)?
        .files
        .into_iter()
        .collect();
    Ok(export
        .paths()
        .find(|path| !path.starts_with(".assertledger/") && !kept.contains(*path))
        .map(String::from))
}

/// First file of a world or candidate that differs from the commit. `may_add` tolerates new paths.
fn changed_file(owner: &Value, export: &CommitExport, may_add: bool) -> Option<String> {
    owner
        .get("files")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find_map(|overlay| {
            let path = overlay.get("path").and_then(Value::as_str)?;
            let content = overlay.get("content").and_then(Value::as_str)?;
            let same = normalize_relative_path(path).is_ok_and(|safe| {
                match fs::read(export.root().join(safe)) {
                    Ok(bytes) => bytes == content.as_bytes(),
                    Err(err) => may_add && err.kind() == std::io::ErrorKind::NotFound,
                }
            });
            (!same).then(|| path.to_string())
        })
}

/// Whether any string of the adapter configuration names the working directory, from which the
/// campaign could then load content that is not in the commit.
fn adapter_names_directory(adapter: &Value, directory: &Path) -> bool {
    fn portable(text: &str) -> String {
        let mut out = text.replace('\\', "/");
        while out.contains("//") {
            out = out.replace("//", "/");
        }
        if cfg!(windows) {
            out.make_ascii_lowercase();
        }
        out
    }
    fn names(value: &Value, needles: &[String]) -> bool {
        match value {
            Value::String(text) => {
                let text = portable(text);
                needles.iter().any(|needle| text.contains(needle))
            }
            Value::Array(items) => items.iter().any(|item| names(item, needles)),
            Value::Object(fields) => fields.values().any(|field| names(field, needles)),
            _ => false,
        }
    }
    let mut needles = vec![portable(&directory.to_string_lossy())];
    if let Ok(real) = node_realpath(directory) {
        needles.push(portable(&real.to_string_lossy()));
    }
    names(adapter, &needles)
}

/// Moves a validated verification `request` onto the exact content of the commit checked out at
/// `root` and names that commit in its REFERENCE provenance.
///
/// A checkout with uncommitted tracked changes stays unbound on purpose: its author is working on
/// those changes, and silently proving the previous commit instead would mislead them.
pub async fn bind_reference_to_head(root: &Path, cwd: &Path, request: &Value) -> HeadBinding {
    let at_top_level = run_git_read_only(root, &["rev-parse", "--show-prefix"])
        .is_some_and(|out| out.status.success() && out.stdout.trim_ascii().is_empty());
    let has_commit =
        run_git_read_only(root, &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
            .is_some_and(|out| out.status.success());
    if !at_top_level || !has_commit {
        // Git also fails on repositories it refuses to open, e.g. for their ownership. The hooks
        // read `.git` themselves, so silence here would hide why they refuse the proof.
        return if fs::symlink_metadata(root.join(".git")).is_ok() {
            HeadBinding::Unbound {
                reason: "Git cannot read a commit in this repository".to_string(),
            }
        } else {
            HeadBinding::NoCommit
        };
    }
    match try_bind(root, cwd, request).await {
        Ok((request, export)) => HeadBinding::Bound { request, export },
        Err(reason) => HeadBinding::Unbound { reason },
    }
}

async fn try_bind(
    root: &Path,
    cwd: &Path,
    request: &Value,
) -> Result<(Value, CommitExport), String> {
    let repository = request.get("repository").unwrap_or(&Value::Null);
    let declared_root = repository
        .get("root")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let same_directory = match (
        fs::canonicalize(root),
        fs::canonicalize(cwd.join(declared_root)),
    ) {
        (Ok(checkout), Ok(campaign)) => checkout == campaign,
        _ => false,
    };
    if !same_directory {
        return Err(format!(
            "the campaign covers {declared_root}, not this whole repository"
        ));
    }
    if let Some(option) = partial_repository_option(repository) {
        return Err(option.to_string());
    }
    if check_git_working_tree_clean(root) != GitWorkingTreeStatus::Clean {
        return Err("tracked files have uncommitted changes".to_string());
    }

    let adapter = request.get("adapter").unwrap_or(&Value::Null);
    if adapter.get("kind").and_then(Value::as_str) == Some("vitest") {
        return Err(
            "Vitest loads installed packages from the working directory; use `assertledger check`"
                .to_string(),
        );
    }
    if adapter_names_directory(adapter, root) {
        return Err("the adapter configuration names the working directory".to_string());
    }

    let unavailable = |code: String| match code.as_str() {
        "GIT_UNSUPPORTED_ENTRY_MODE" => {
            "the commit contains an executable file, a symbolic link, or a submodule".to_string()
        }
        _ => format!("the committed content cannot be used: {code}"),
    };
    let export = export_head(root).await.map_err(unavailable)?;
    if let Some(path) = omitted_file(request, &export).map_err(unavailable)? {
        return Err(format!("the campaign leaves out the committed file {path}"));
    }
    if let Some(path) = request
        .get("candidates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find_map(|candidate| changed_file(candidate, &export, true))
    {
        return Err(format!("a candidate changes the committed file {path}"));
    }

    let mut bound = request.clone();
    bound["repository"]["root"] = json!(export.root().to_string_lossy());
    let mut found = false;
    for world in bound
        .get_mut("worlds")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter(|world| is_reference(world))
    {
        if let Some(path) = changed_file(world, &export, false) {
            return Err(format!("the REFERENCE world changes {path}"));
        }
        let provenance = canonicalize(&json!({
            "format": "assertledger-head-binding/1",
            "commit": export.commit,
            "tree": export.tree,
            "projection": "COMMITTED_CONTENT",
            "declared": world.get("provenance").cloned().unwrap_or(Value::Null),
        }))?;
        if provenance.len() > 1_024 {
            return Err("the declared REFERENCE provenance is too long to carry a commit".into());
        }
        world["provenance"] = Value::String(provenance);
        found = true;
    }
    if !found {
        return Err("the campaign has no REFERENCE world".to_string());
    }
    Ok((bound, export))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_that_change_what_a_campaign_sees_are_never_a_whole_commit() {
        let whole = json!({
            "root": ".", "exclude": [], "includeDependencies": false, "git": "excluded",
            "snapshot": "repository", "include": []
        });
        assert_eq!(partial_repository_option(&whole), None);
        for (key, value) in [
            ("includeDependencies", json!(true)),
            ("include", json!(["src"])),
            ("snapshot", json!("test-closure")),
        ] {
            let mut partial = whole.clone();
            partial[key] = value;
            assert!(partial_repository_option(&partial).is_some(), "{key}");
        }
    }

    struct Repo(std::path::PathBuf);

    impl Repo {
        fn new(label: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "assertledger-head-binding-{label}-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("src")).expect("mkdir");
            fs::write(root.join("src/lib.js"), "export const a = 1;\n").expect("write");
            let repo = Self(root);
            repo.git(&["init", "-q"]);
            repo.git(&["config", "core.autocrlf", "false"]);
            repo.git(&["add", "-A"]);
            repo.git(&["commit", "-q", "-m", "initial"]);
            repo
        }

        fn git(&self, args: &[&str]) {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(&self.0)
                .envs([
                    ("GIT_AUTHOR_NAME", "Test"),
                    ("GIT_AUTHOR_EMAIL", "test@example.com"),
                    ("GIT_COMMITTER_NAME", "Test"),
                    ("GIT_COMMITTER_EMAIL", "test@example.com"),
                ])
                .status()
                .expect("spawn git");
            assert!(status.success(), "git {args:?}");
        }

        fn request(&self) -> Value {
            json!({
                "repository": { "root": self.0.to_string_lossy(), "exclude": [] },
                "adapter": { "kind": "cargo-test", "executable": "cargo", "baseTests": ["t"] },
                "candidateRoots": ["."],
                "worlds": [{ "id": "ref", "kind": "REFERENCE", "provenance": "p", "files": [] }],
                "candidates": [{ "id": "c", "files": [{ "path": "tests/new.js", "content": "x" }] }]
            })
        }

        async fn unbound_reason(&self, request: &Value) -> Option<String> {
            match bind_reference_to_head(&self.0, &self.0, request).await {
                HeadBinding::Unbound { reason } => Some(reason),
                HeadBinding::Bound { .. } => None,
                HeadBinding::NoCommit => panic!("the repository has a commit"),
            }
        }
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn a_request_that_can_reach_the_working_directory_is_not_bound() {
        let repo = Repo::new("reach");
        assert_eq!(repo.unbound_reason(&repo.request()).await, None);

        let mut vitest = repo.request();
        vitest["adapter"]["kind"] = json!("vitest");
        let reason = repo.unbound_reason(&vitest).await.expect("vitest");
        assert!(reason.contains("assertledger check"), "{reason}");

        let native = repo.0.to_string_lossy().into_owned();
        for path in [native.replace('\\', "/"), native.replace('/', "\\"), native] {
            if cfg!(unix) && path.contains('\\') {
                continue;
            }
            let mut request = repo.request();
            request["adapter"]["extraArgs"] = json!([
                "--config",
                format!("patch.crates-io.x.path=\"{path}/ignored\"")
            ]);
            let reason = repo.unbound_reason(&request).await.expect("adapter path");
            assert!(reason.contains("working directory"), "{reason}");
        }
    }

    #[tokio::test]
    async fn a_candidate_that_changes_committed_files_is_not_bound() {
        let repo = Repo::new("candidate");
        let mut request = repo.request();
        request["candidates"][0]["files"][0]["path"] = json!("src/lib.js");
        let reason = repo.unbound_reason(&request).await.expect("changed file");
        assert!(
            reason.contains("candidate") && reason.contains("src/lib.js"),
            "{reason}"
        );
        request["candidates"][0]["files"][0]["content"] = json!("export const a = 1;\n");
        assert_eq!(repo.unbound_reason(&request).await, None);
    }

    #[tokio::test]
    async fn a_repository_that_git_cannot_read_is_unbound_not_ignored() {
        let repo = Repo::new("unreadable");
        fs::write(repo.0.join(".git/HEAD"), "not a reference\n").expect("break HEAD");
        let outcome = bind_reference_to_head(&repo.0, &repo.0, &repo.request()).await;
        assert!(
            matches!(&outcome, HeadBinding::Unbound { reason } if reason.contains("Git cannot read")),
            "{outcome:?}"
        );
        fs::remove_dir_all(repo.0.join(".git")).expect("remove .git");
        let outcome = bind_reference_to_head(&repo.0, &repo.0, &repo.request()).await;
        assert!(matches!(outcome, HeadBinding::NoCommit), "{outcome:?}");
    }

    #[tokio::test]
    async fn an_unsupported_entry_is_explained() {
        let repo = Repo::new("entry");
        repo.git(&["update-index", "--chmod=+x", "src/lib.js"]);
        repo.git(&["commit", "-q", "-m", "executable"]);
        repo.git(&["config", "core.fileMode", "false"]);
        let reason = repo.unbound_reason(&repo.request()).await.expect("mode");
        assert!(reason.contains("executable file"), "{reason}");
    }

    #[test]
    fn a_reference_that_is_not_a_commit_id_never_reaches_git_as_an_option() {
        let repo = Repo::new("option");
        let root = &repo.0;
        let head = run_git_read_only(root, &["rev-parse", "HEAD"]).expect("head");
        let head = String::from_utf8(head.stdout).expect("utf8");
        let head = head.trim();

        assert!(commits_differ_only_by_evidence(root, head, head));
        for reference in ["--output=written-by-option", "HEAD", "", &head[..12]] {
            assert!(
                !commits_differ_only_by_evidence(root, reference, head),
                "{reference:?}"
            );
        }
        assert!(!root.join("written-by-option").exists());
    }
}
