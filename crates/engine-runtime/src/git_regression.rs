//! Live Git regression qualification runner (`src/engine/git-regression.ts`).

use crate::container::{ContainerExecution, prepare_container_backend, run_container_execution};
use crate::head_binding::is_evidence_output;
use crate::verify::{VerifyCampaignOptions, verify_campaign_with_diagnostics};
use assertledger_engine::common::{
    assert_safe_relative_path, canonicalize, node_realpath, portable_path_key, sha256_canonical,
};
use assertledger_engine::container::{
    CONTAINER_WORKSPACE, ContainerIsolation, ContainerLimits, DEFAULT_CONTAINER_RUNTIME_COMMAND,
    parse_container_runtime_command, parse_container_transport,
};
use assertledger_engine::git_regression::{
    GitRegressionOptions, GitTreeEntry, batch_output_limit_for_testing, decode_git_text,
    parse_tree, render_git_regression_summary,
};
use assertledger_engine::runtime_trace::with_runtime_trace;
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

const GIT_PROCESS_LIMIT: usize = 32;
const GIT_PROCESS_TIMEOUT_MS: u64 = 5_000;
const GIT_AGGREGATE_TIMEOUT_MS: u64 = 30_000;
const GIT_PROCESS_TERMINATION_GRACE_MS: u64 = 250;
const IDENTITY_OUTPUT_LIMIT: usize = 65_536;
const TREE_OUTPUT_LIMIT: usize = 4_194_304;
const MAXIMUM_REPOSITORY_FILES: usize = 10_000;
const MAXIMUM_REPOSITORY_BYTES: usize = 104_857_600;
const MAXIMUM_BLOB_BYTES: usize = 8_388_608;
pub(crate) const MAXIMUM_OVERLAY_BYTES: usize = 1_048_576;
const MAXIMUM_CANDIDATE_BYTES: usize = 1_048_576;
const MAXIMUM_BATCH_BYTES: usize = 107_003_904;

pub use crate::git_regression_auto::{
    MAX_NEUTRAL_AUTO_ANCESTORS, ResolvedAutoNeutral, ResolvedGitBase, resolve_git_base,
    resolve_neutral_auto,
};

static GIT_SEQ: AtomicU64 = AtomicU64::new(1);

const PACKAGE_IDENTITY_FILES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
];

const CARGO_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "Path",
    "PATHEXT",
    "SystemRoot",
    "WINDIR",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "CARGO_HOME",
    "RUSTUP_HOME",
];

const CARGO_METADATA_TIMEOUT_MS: u64 = 15_000;
const CARGO_METADATA_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

fn is_safe_cargo_package_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.starts_with('-')
        && !name.contains('\0')
        && !name.chars().any(char::is_whitespace)
}

fn cargo_extra_args_forbid_package_inference(extra_args: Option<&[String]>) -> bool {
    let Some(args) = extra_args else {
        return false;
    };
    args.iter().any(|raw| {
        let arg = raw.trim();
        matches!(
            arg,
            "-p" | "--package"
                | "--workspace"
                | "--all"
                | "--exclude"
                | "--manifest-path"
                | "-F"
                | "--features"
                | "--all-features"
                | "--no-default-features"
                | "--config"
                | "-Z"
                | "--lib"
                | "--bins"
                | "--bin"
                | "--examples"
                | "--example"
                | "--tests"
                | "--test"
                | "--benches"
                | "--bench"
                | "--all-targets"
                | "--doc"
                | "--no-run"
        ) || arg.starts_with("-p")
            || arg.starts_with("--package=")
            || arg.starts_with("--exclude=")
            || arg.starts_with("--manifest-path=")
            || arg.starts_with("-F")
            || arg.starts_with("--features=")
            || arg.starts_with("--config=")
            || arg.starts_with("-Z")
            || arg.starts_with("--bin=")
            || arg.starts_with("--example=")
            || arg.starts_with("--test=")
            || arg.starts_with("--bench=")
    })
}

fn nearest_manifest_in_revision(
    entries: &IndexMap<String, GitTreeEntry>,
    rel_path: &str,
) -> Option<String> {
    let norm = rel_path.replace('\\', "/");
    let mut dir = norm.rsplit_once('/').map(|(parent, _)| parent);
    loop {
        let candidate = match dir {
            Some(prefix) if !prefix.is_empty() => format!("{prefix}/Cargo.toml"),
            _ => "Cargo.toml".to_string(),
        };
        if entries.contains_key(&candidate) {
            return Some(candidate);
        }
        match dir {
            Some(prefix) if !prefix.is_empty() => {
                dir = prefix.rsplit_once('/').map(|(parent, _)| parent);
            }
            _ => return None,
        }
    }
}

fn parse_simple_toml_string(rhs: &str) -> Option<String> {
    let trimmed = rhs.trim();
    if trimmed.starts_with("\"\"\"") || trimmed.starts_with("'''") {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let (val, trailing_raw) = rest.split_once('"')?;
        let trailing = trailing_raw.trim();
        if val.contains('\\') || (!trailing.is_empty() && !trailing.starts_with('#')) {
            return None;
        }
        return Some(val.to_string());
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let (val, trailing_raw) = rest.split_once('\'')?;
        let trailing = trailing_raw.trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return None;
        }
        return Some(val.to_string());
    }
    None
}

fn extract_cargo_toml_package_name(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.contains("\"\"\"") || text.contains("'''") {
        return None;
    }
    let mut section: Option<String> = None;
    let mut found: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("[[") {
            section = Some(String::new());
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let (header_raw, trailing_raw) = rest.split_once(']')?;
            let header = header_raw.trim();
            let trailing = trailing_raw.trim();
            if !trailing.is_empty() && !trailing.starts_with('#') {
                return None;
            }
            let normalized = header
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| header.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(header)
                .to_string();
            section = Some(normalized);
            continue;
        }

        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let is_package_name = match section.as_deref() {
            Some("package") => key == "name" || key == "\"name\"" || key == "'name'",
            None => {
                let mut parts = key
                    .split('.')
                    .map(|s| s.trim().trim_matches('"').trim_matches('\''));
                matches!(
                    (parts.next(), parts.next(), parts.next()),
                    (Some("package"), Some("name"), None)
                )
            }
            _ => false,
        };
        if is_package_name {
            let name = parse_simple_toml_string(rhs)?;
            if !is_safe_cargo_package_name(&name) || found.is_some() {
                return None;
            }
            found = Some(name);
        }
    }

    found
}

fn revision_manifest_matches_package(
    reference: &ResolvedRevision,
    revision: &ResolvedRevision,
    rel_manifest: &str,
    expected_package: &str,
) -> bool {
    let Some(ref_entry) = reference.entries.get(rel_manifest) else {
        return false;
    };
    let Some(rev_entry) = revision.entries.get(rel_manifest) else {
        return false;
    };
    if rev_entry.oid == ref_entry.oid {
        return true;
    }
    rev_entry
        .bytes
        .as_deref()
        .and_then(extract_cargo_toml_package_name)
        .is_some_and(|name| name == expected_package)
}

fn normalize_container_manifest_rel(manifest_path: &str) -> Option<String> {
    if !manifest_path.starts_with('/') {
        return None;
    }
    let mut stack: Vec<&str> = Vec::new();
    for seg in manifest_path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            part => stack.push(part),
        }
    }
    let root_segs: Vec<&str> = CONTAINER_WORKSPACE
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let rel_segs = stack.strip_prefix(root_segs.as_slice())?;
    if rel_segs.last().copied() != Some("Cargo.toml") {
        return None;
    }
    Some(rel_segs.join("/"))
}

type ResolvedContainerCfg = (String, Option<Vec<String>>, Option<String>);

async fn run_cargo_metadata_process(
    snapshot: &Path,
    temp_root: &Path,
    container_cfg: Option<&ResolvedContainerCfg>,
    limits: &ContainerLimits,
) -> Result<Option<crate::process::ProcessResult>, String> {
    let metadata_args = vec![
        "metadata".to_string(),
        "--no-deps".to_string(),
        "--format-version".to_string(),
        "1".to_string(),
        "--offline".to_string(),
    ];
    let res = if let Some((image, rt_cmd, _)) = container_cfg {
        let cmd: Vec<String> = rt_cmd.clone().unwrap_or_else(|| {
            DEFAULT_CONTAINER_RUNTIME_COMMAND
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        });
        let iso = ContainerIsolation {
            kind: "container".to_string(),
            image: image.clone(),
            environment: Vec::new(),
            limits: limits.clone(),
        };
        let cwd_str = temp_root.to_string_lossy().into_owned();
        let Ok(backend) = prepare_container_backend(&cmd, iso, &cwd_str).await else {
            return Ok(None);
        };
        let mut container_env = IndexMap::new();
        container_env.insert("HOME".to_string(), "/tmp".to_string());
        container_env.insert("TMPDIR".to_string(), "/tmp".to_string());
        container_env.insert("CARGO_NET_OFFLINE".to_string(), "true".to_string());
        let exec = ContainerExecution {
            workspace: snapshot.to_string_lossy().into_owned(),
            reporter_source: None,
            assets: Vec::new(),
            executable: "cargo".to_string(),
            args: metadata_args,
            environment: container_env,
            timeout_ms: CARGO_METADATA_TIMEOUT_MS,
            maximum_output_bytes: CARGO_METADATA_MAX_OUTPUT_BYTES,
            result_maximum_bytes: None,
            result_files: Vec::new(),
            readonly_workspace: false,
            out_assets: Vec::new(),
        };
        match run_container_execution(&backend, &exec, &cwd_str).await {
            Ok(r) => r.process,
            Err(e) if e == "CONTAINER_CLEANUP_FAILED" => return Err(e),
            Err(_) => return Ok(None),
        }
    } else {
        let mut env = IndexMap::new();
        for key in CARGO_ENV_ALLOWLIST {
            if let Ok(val) = std::env::var(key) {
                env.insert((*key).to_string(), val);
            }
        }
        let Ok(r) = crate::process::run_process(crate::process::ProcessInput {
            executable: "cargo".to_string(),
            args: metadata_args,
            cwd: snapshot.to_string_lossy().into_owned(),
            environment: env,
            timeout_ms: CARGO_METADATA_TIMEOUT_MS,
            maximum_output_bytes: CARGO_METADATA_MAX_OUTPUT_BYTES,
        })
        .await
        else {
            return Ok(None);
        };
        r
    };
    if res.outcome != crate::process::ProcessOutcome::Pass
        || res.exit_code != Some(0)
        || res.stdout.truncated
    {
        return Ok(None);
    }
    Ok(Some(res))
}

fn parse_workspace_member_manifests(
    meta: &Value,
    snapshot: &Path,
    is_container: bool,
) -> Option<HashMap<String, String>> {
    let member_arr = meta.get("workspace_members")?.as_array()?;
    let member_ids: HashSet<&str> = member_arr.iter().filter_map(Value::as_str).collect();
    if member_ids.len() < 2 {
        return None;
    }
    let snapshot_canon = if is_container {
        None
    } else {
        Some(std::fs::canonicalize(snapshot).ok()?)
    };
    let packages = meta.get("packages")?.as_array()?;
    let mut member_by_manifest: HashMap<String, String> = HashMap::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    for pkg in packages {
        let Some(id) = pkg.get("id").and_then(Value::as_str) else {
            continue;
        };
        if !member_ids.contains(id) {
            continue;
        }
        let name = pkg.get("name").and_then(Value::as_str)?;
        let manifest_path = pkg.get("manifest_path").and_then(Value::as_str)?;
        if !is_safe_cargo_package_name(name) || !seen_names.insert(name.to_string()) {
            return None;
        }
        let rel_str = if is_container {
            normalize_container_manifest_rel(manifest_path)?
        } else {
            let manifest_canon = std::fs::canonicalize(Path::new(manifest_path)).ok()?;
            if manifest_canon.file_name().and_then(|s| s.to_str()) != Some("Cargo.toml") {
                return None;
            }
            let sc = snapshot_canon.as_ref()?;
            let rel = manifest_canon.strip_prefix(sc).ok()?;
            rel.to_string_lossy().replace('\\', "/")
        };
        member_by_manifest.insert(rel_str, name.to_string());
    }
    Some(member_by_manifest)
}

#[allow(clippy::too_many_arguments)]
async fn infer_cargo_workspace_package(
    snapshot: &Path,
    temp_root: &Path,
    reference: &ResolvedRevision,
    target: &ResolvedRevision,
    neutral: &ResolvedRevision,
    selected_paths: &[String],
    container_cfg: Option<&ResolvedContainerCfg>,
    limits: &ContainerLimits,
) -> Result<Option<String>, String> {
    if selected_paths.is_empty()
        || !reference.entries.contains_key("Cargo.toml")
        || !target.entries.contains_key("Cargo.toml")
        || !neutral.entries.contains_key("Cargo.toml")
    {
        return Ok(None);
    }
    let cargo_toml_count = reference
        .entries
        .keys()
        .filter(|k| *k == "Cargo.toml" || k.ends_with("/Cargo.toml"))
        .take(2)
        .count();
    if cargo_toml_count < 2 {
        return Ok(None);
    }

    let mut shared_manifest: Option<String> = None;
    for path in selected_paths {
        let Some(nearest) = nearest_manifest_in_revision(&reference.entries, path) else {
            return Ok(None);
        };
        match &shared_manifest {
            None => shared_manifest = Some(nearest),
            Some(prev) if prev == &nearest => {}
            Some(_) => return Ok(None),
        }
    }
    let Some(shared_manifest) = shared_manifest else {
        return Ok(None);
    };

    let Some(res) = run_cargo_metadata_process(snapshot, temp_root, container_cfg, limits).await?
    else {
        return Ok(None);
    };
    let Ok(meta) = serde_json::from_str::<Value>(&res.stdout.text) else {
        return Ok(None);
    };
    let Some(member_by_manifest) =
        parse_workspace_member_manifests(&meta, snapshot, container_cfg.is_some())
    else {
        return Ok(None);
    };

    let Some(inferred_pkg) = member_by_manifest.get(&shared_manifest).cloned() else {
        return Ok(None);
    };
    if !revision_manifest_matches_package(reference, target, &shared_manifest, &inferred_pkg)
        || !revision_manifest_matches_package(reference, neutral, &shared_manifest, &inferred_pkg)
    {
        return Ok(None);
    }
    for path in selected_paths {
        if target.entries.contains_key(path)
            && nearest_manifest_in_revision(&target.entries, path).as_deref()
                != Some(shared_manifest.as_str())
        {
            return Ok(None);
        }
        if neutral.entries.contains_key(path)
            && nearest_manifest_in_revision(&neutral.entries, path).as_deref()
                != Some(shared_manifest.as_str())
        {
            return Ok(None);
        }
    }

    Ok(Some(inferred_pkg))
}

/// Result of checking whether a Git repository's working tree has uncommitted tracked or staged
/// changes relative to `HEAD`. Fails closed as `Indeterminate` if `git` cannot verify cleanliness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitWorkingTreeStatus {
    Clean,
    Dirty,
    Indeterminate,
}

/// Runs one read-only Git command in `root` (argv-only, zero shells), isolated from the caller's
/// Git environment, repository-controlled `fsmonitor`, replace objects, and pathspec magic.
pub(crate) fn run_git_read_only(root: &Path, args: &[&str]) -> Option<std::process::Output> {
    let mut cmd = std::process::Command::new("git");
    cmd.arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.ignoreStat=false",
            "-c",
            "core.pager=cat",
        ])
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GCM_INTERACTIVE", "Never");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output().ok()
}

/// Checks whether tracked and staged files in `root` match `HEAD` (argv-only, zero shells).
/// Clears `GIT_DIR` / `GIT_WORK_TREE` / `GIT_INDEX_FILE` so invoking from inside a Git hook
/// (such as `pre-push`) still inspects `root` accurately, disables repo-controlled `fsmonitor`
/// and `core.ignoreStat`, and fails closed if any tracked index entry carries `assume-unchanged`
/// or `skip-worktree` flags that could mask uncommitted edits.
///
/// Changes to AssertLedger's own evidence outputs are not counted: they never enter a campaign
/// snapshot, and writing a proof must not invalidate it.
pub fn check_git_working_tree_clean(root: &Path) -> GitWorkingTreeStatus {
    // 1. Fail closed if any tracked index entry uses `--assume-unchanged` (lowercase tag)
    //    or `--skip-worktree` (`S`/`s`) or any non-normal status tag other than `H `.
    let Some(ls_out) = run_git_read_only(root, &["ls-files", "-v", "-z"]) else {
        return GitWorkingTreeStatus::Indeterminate;
    };
    if !ls_out.status.success() {
        return GitWorkingTreeStatus::Indeterminate;
    }
    for entry in ls_out.stdout.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        if !entry.starts_with(b"H ") {
            return GitWorkingTreeStatus::Dirty;
        }
    }

    // 2. Check tracked, staged, and submodule changes against HEAD.
    let Some(status_out) = run_git_read_only(
        root,
        &[
            "status",
            "--porcelain=v1",
            "--untracked-files=no",
            "--ignore-submodules=none",
            "--no-renames",
            "-z",
        ],
    ) else {
        return GitWorkingTreeStatus::Indeterminate;
    };
    if !status_out.status.success() {
        return GitWorkingTreeStatus::Indeterminate;
    }
    // Without rename detection every entry is `XY <path>`, so a move out of product code still
    // reports the product path.
    let only_evidence = status_out
        .stdout
        .split(|&b| b == 0)
        .filter(|entry| !entry.is_empty())
        .all(|entry| entry.get(3..).is_some_and(is_evidence_output));
    if only_evidence {
        GitWorkingTreeStatus::Clean
    } else {
        GitWorkingTreeStatus::Dirty
    }
}

#[derive(Debug, Clone)]
struct ResolvedRevision {
    role: &'static str,
    commit: String,
    tree: String,
    entries: IndexMap<String, GitTreeEntry>,
}

struct GitBudget {
    started: Instant,
    processes: usize,
}

impl GitBudget {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            processes: 0,
        }
    }

    fn claim(&mut self) -> Result<u64, String> {
        self.processes += 1;
        if self.processes > GIT_PROCESS_LIMIT {
            return Err("GIT_PROCESS_BUDGET_EXCEEDED".to_string());
        }
        let elapsed = self.started.elapsed().as_millis() as u64;
        if elapsed >= GIT_AGGREGATE_TIMEOUT_MS {
            return Err("GIT_AGGREGATE_DEADLINE_EXCEEDED".to_string());
        }
        let remaining = GIT_AGGREGATE_TIMEOUT_MS - elapsed;
        Ok(GIT_PROCESS_TIMEOUT_MS.min(remaining))
    }
}

fn git_environment() -> IndexMap<String, String> {
    let mut env = IndexMap::new();
    for key in ["PATH", "SystemRoot", "WINDIR", "TEMP", "TMP"] {
        if let Ok(val) = std::env::var(key) {
            env.insert(key.to_string(), val);
        }
    }
    env.insert("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string());
    env.insert("GIT_ATTR_NOSYSTEM".to_string(), "1".to_string());
    env.insert("GIT_NO_REPLACE_OBJECTS".to_string(), "1".to_string());
    env.insert("GIT_NO_LAZY_FETCH".to_string(), "1".to_string());
    env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());
    env.insert("GCM_INTERACTIVE".to_string(), "Never".to_string());
    env
}

pub async fn run_bounded_process_bytes(
    executable: &str,
    args: &[String],
    cwd: &Path,
    environment: &IndexMap<String, String>,
    timeout_ms: u64,
    maximum_output_bytes: usize,
    stdin_bytes: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new(executable);
    cmd.args(args)
        .current_dir(cwd)
        .env_clear()
        .envs(environment.iter())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("GIT_PROCESS_START_FAILED:{e}"))?;
    let mut stdout_reader = child
        .stdout
        .take()
        .ok_or_else(|| "GIT_PROCESS_START_FAILED:stdout unavailable".to_string())?;
    let mut stderr_reader = child
        .stderr
        .take()
        .ok_or_else(|| "GIT_PROCESS_START_FAILED:stderr unavailable".to_string())?;
    let mut stdin_writer = child
        .stdin
        .take()
        .ok_or_else(|| "GIT_PROCESS_START_FAILED:stdin unavailable".to_string())?;

    let stdin_owned = stdin_bytes.map(|b| b.to_vec());
    let stdin_task = tokio::spawn(async move {
        if let Some(bytes) = stdin_owned
            && let Err(e) = stdin_writer.write_all(&bytes).await
        {
            return Err(format!("GIT_STDIN_WRITE_FAILED:{}", e.kind()));
        }
        let _ = stdin_writer.shutdown().await;
        Ok::<(), String>(())
    });

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16_384];
        loop {
            match stdout_reader.read(&mut chunk).await {
                Ok(0) => return Ok::<Vec<u8>, ()>(buf),
                Ok(n) => {
                    if buf.len().saturating_add(n) > maximum_output_bytes {
                        return Err(());
                    }
                    if let Some(slice) = chunk.get(..n) {
                        buf.extend_from_slice(slice);
                    }
                }
                Err(_) => return Ok(buf),
            }
        }
    });

    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8_192];
        loop {
            match stderr_reader.read(&mut chunk).await {
                Ok(0) => return Ok::<Vec<u8>, ()>(buf),
                Ok(n) => {
                    if buf.len().saturating_add(n) > IDENTITY_OUTPUT_LIMIT {
                        return Err(());
                    }
                    if let Some(slice) = chunk.get(..n) {
                        buf.extend_from_slice(slice);
                    }
                }
                Err(_) => return Ok(buf),
            }
        }
    });

    let status = match tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(format!("GIT_PROCESS_START_FAILED:{e}")),
        Err(_) => {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(
                Duration::from_millis(GIT_PROCESS_TERMINATION_GRACE_MS),
                child.wait(),
            )
            .await;
            return Err("GIT_PROCESS_TIMEOUT".to_string());
        }
    };

    if let Ok(Err(e)) = stdin_task.await {
        return Err(e);
    }

    let stdout = match stdout_task.await {
        Ok(Ok(b)) => b,
        _ => return Err("GIT_OUTPUT_BUDGET_EXCEEDED".to_string()),
    };
    let stderr = match stderr_task.await {
        Ok(Ok(b)) => b,
        _ => return Err("GIT_OUTPUT_BUDGET_EXCEEDED".to_string()),
    };

    if status.code() != Some(0) {
        let code_str = status
            .code()
            .map_or_else(|| "null".to_string(), |c| c.to_string());
        let stderr_text = String::from_utf8_lossy(&stderr).trim().to_string();
        return Err(format!("GIT_COMMAND_FAILED:{code_str}:none:{stderr_text}"));
    }
    Ok(stdout)
}

async fn run_git_bytes(
    repository: &Path,
    args: &[&str],
    budget: &mut GitBudget,
    maximum_output_bytes: usize,
    stdin: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let timeout_ms = budget.claim()?;
    let mut full_args = vec!["-C".to_string(), repository.to_string_lossy().into_owned()];
    full_args.extend(args.iter().map(|s| (*s).to_string()));
    run_bounded_process_bytes(
        "git",
        &full_args,
        repository,
        &git_environment(),
        timeout_ms,
        maximum_output_bytes,
        stdin,
    )
    .await
}

async fn run_git_text(
    repository: &Path,
    args: &[&str],
    budget: &mut GitBudget,
    maximum_output_bytes: usize,
    stdin: Option<&[u8]>,
) -> Result<String, String> {
    let bytes = run_git_bytes(repository, args, budget, maximum_output_bytes, stdin).await?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "GIT_OUTPUT_INVALID_UTF8".to_string())?;
    Ok(text.trim().to_string())
}

fn one_line(value: String, code: &str) -> Result<String, String> {
    if value.is_empty() || value.contains('\n') || value.contains('\r') {
        return Err(code.to_string());
    }
    Ok(value)
}

async fn resolve_revision(
    repository: &Path,
    ref_name: &str,
    role: &'static str,
    object_format: &str,
    budget: &mut GitBudget,
) -> Result<ResolvedRevision, String> {
    let commit_spec = format!("{ref_name}^{{commit}}");
    let commit = run_git_text(
        repository,
        &["rev-parse", "--verify", "--end-of-options", &commit_spec],
        budget,
        IDENTITY_OUTPUT_LIMIT,
        None,
    )
    .await
    .and_then(|v| one_line(v, "GIT_REVISION_INVALID"))
    .map_err(|_| "GIT_REVISION_INVALID".to_string())?;

    let expected_len = if object_format == "sha256" { 64 } else { 40 };
    if commit.len() != expected_len
        || !commit
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("GIT_REVISION_INVALID".to_string());
    }

    let tree_spec = format!("{commit}^{{tree}}");
    let tree = one_line(
        run_git_text(
            repository,
            &["rev-parse", "--verify", "--end-of-options", &tree_spec],
            budget,
            IDENTITY_OUTPUT_LIMIT,
            None,
        )
        .await?,
        "GIT_TREE_INVALID",
    )?;
    let raw = run_git_bytes(
        repository,
        &["ls-tree", "-rz", "--full-tree", &commit],
        budget,
        TREE_OUTPUT_LIMIT,
        None,
    )
    .await?;
    let entries = parse_tree(&raw, expected_len)?;
    Ok(ResolvedRevision {
        role,
        commit,
        tree,
        entries,
    })
}

/// Object format of `repository`, which must be the real path of a Git top level.
async fn repository_object_format(
    repository: &Path,
    budget: &mut GitBudget,
) -> Result<String, String> {
    let top_raw = one_line(
        run_git_text(
            repository,
            &["rev-parse", "--show-toplevel"],
            budget,
            IDENTITY_OUTPUT_LIMIT,
            None,
        )
        .await?,
        "GIT_REPOSITORY_INVALID",
    )?;
    let top_level =
        node_realpath(Path::new(&top_raw)).map_err(|_| "GIT_REPOSITORY_INVALID".to_string())?;
    if top_level != *repository {
        return Err("GIT_REPOSITORY_ROOT_REQUIRED".to_string());
    }
    let object_format = one_line(
        run_git_text(
            repository,
            &["rev-parse", "--show-object-format"],
            budget,
            IDENTITY_OUTPUT_LIMIT,
            None,
        )
        .await?,
        "GIT_OBJECT_FORMAT_INVALID",
    )?;
    if object_format != "sha1" && object_format != "sha256" {
        return Err("GIT_OBJECT_FORMAT_INVALID".to_string());
    }
    Ok(object_format)
}

/// Writes the selected loaded blobs into the empty directory `into`.
/// Returns the number of bytes written.
fn write_revision<'a>(
    entries: impl Iterator<Item = &'a GitTreeEntry>,
    into: &Path,
) -> Result<usize, String> {
    let mut total_written = 0usize;
    for entry in entries {
        let bytes = entry
            .bytes
            .as_deref()
            .ok_or_else(|| "GIT_BLOB_MISSING".to_string())?;
        total_written = total_written.saturating_add(bytes.len());
        if total_written > MAXIMUM_REPOSITORY_BYTES {
            return Err("GIT_REPOSITORY_BYTES_BUDGET_EXCEEDED".to_string());
        }
        let file_path = into.join(&entry.path);
        if let Some(parent) = file_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file_path)
            .map_err(|e| e.to_string())?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
    }
    Ok(total_written)
}

/// The exact content of one commit, written from Git objects into a private directory that is
/// removed on drop.
#[derive(Debug)]
pub struct CommitExport {
    pub commit: String,
    pub tree: String,
    paths: Vec<String>,
    directory: PathBuf,
}

impl CommitExport {
    pub fn root(&self) -> PathBuf {
        self.directory.join("repository")
    }

    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.paths.iter().map(String::as_str)
    }
}

impl Drop for CommitExport {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// Exports the commit checked out at `repository`, within the same limits as `check`.
pub(crate) async fn export_head(repository: &Path) -> Result<CommitExport, String> {
    let repository = node_realpath(repository).map_err(|_| "GIT_REPOSITORY_INVALID".to_string())?;
    let mut budget = GitBudget::new();
    let object_format = repository_object_format(&repository, &mut budget).await?;
    let mut revisions = [resolve_revision(
        &repository,
        "HEAD",
        "reference",
        &object_format,
        &mut budget,
    )
    .await?];
    load_blobs(&repository, &mut revisions, &mut budget).await?;
    let [revision] = revisions;

    let seq = GIT_SEQ.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!(
        "assertledger-head-export-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir(&directory).map_err(|e| e.to_string())?;
    let export = CommitExport {
        commit: revision.commit.clone(),
        tree: revision.tree.clone(),
        paths: revision.entries.keys().cloned().collect(),
        directory,
    };
    std::fs::create_dir(export.root()).map_err(|e| e.to_string())?;
    write_revision(revision.entries.values(), &export.root())?;
    Ok(export)
}

async fn load_blobs(
    repository: &Path,
    revisions: &mut [ResolvedRevision],
    budget: &mut GitBudget,
) -> Result<(), String> {
    let mut oids: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for rev in revisions.iter() {
        for entry in rev.entries.values() {
            if seen.insert(entry.oid.clone()) {
                oids.push(entry.oid.clone());
            }
        }
    }
    let mut input = oids.join("\n");
    input.push('\n');
    let metadata_text = run_git_text(
        repository,
        &[
            "cat-file",
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
        ],
        budget,
        TREE_OUTPUT_LIMIT,
        Some(input.as_bytes()),
    )
    .await?;
    let metadata: Vec<&str> = if metadata_text.is_empty() {
        Vec::new()
    } else {
        metadata_text.split('\n').collect()
    };
    if metadata.len() != oids.len() {
        return Err("GIT_BLOB_METADATA_INVALID".to_string());
    }

    let mut expected_sizes: HashMap<String, usize> = HashMap::new();
    let mut ordered_sizes: Vec<f64> = Vec::with_capacity(oids.len());
    let mut expected_payload_bytes = 0usize;
    for (idx, line) in metadata.iter().enumerate() {
        let parts: Vec<&str> = line.split(' ').collect();
        let [oid_part, "blob", size_str] = parts.as_slice() else {
            return Err("GIT_BLOB_METADATA_INVALID".to_string());
        };
        let expected_oid = oids
            .get(idx)
            .ok_or_else(|| "GIT_BLOB_METADATA_INVALID".to_string())?;
        if *oid_part != expected_oid.as_str() {
            return Err("GIT_BLOB_METADATA_INVALID".to_string());
        }
        let size: usize = size_str
            .parse()
            .map_err(|_| "GIT_BLOB_METADATA_INVALID".to_string())?;
        if size > MAXIMUM_BLOB_BYTES {
            return Err("GIT_BLOB_BUDGET_EXCEEDED_BEFORE_CONTENT".to_string());
        }
        expected_payload_bytes = expected_payload_bytes.saturating_add(size);
        if expected_payload_bytes > MAXIMUM_BATCH_BYTES {
            return Err("GIT_BLOB_BATCH_BUDGET_EXCEEDED_BEFORE_CONTENT".to_string());
        }
        expected_sizes.insert(expected_oid.clone(), size);
        ordered_sizes.push(size as f64);
    }

    let oid_len = oids.first().map_or(40, String::len) as f64;
    let max_batch_output = batch_output_limit_for_testing(&ordered_sizes, oid_len)? as usize;
    let raw = run_git_bytes(
        repository,
        &["cat-file", "--batch"],
        budget,
        max_batch_output,
        Some(input.as_bytes()),
    )
    .await?;

    let mut blobs: HashMap<String, Vec<u8>> = HashMap::new();
    let mut offset = 0usize;
    for expected_oid in &oids {
        let rest = raw
            .get(offset..)
            .ok_or_else(|| "GIT_BLOB_BATCH_TRUNCATED".to_string())?;
        let rel_nl = rest
            .iter()
            .position(|&b| b == b'\n')
            .ok_or_else(|| "GIT_BLOB_BATCH_TRUNCATED".to_string())?;
        let header_bytes = rest
            .get(..rel_nl)
            .ok_or_else(|| "GIT_BLOB_BATCH_TRUNCATED".to_string())?;
        let header =
            std::str::from_utf8(header_bytes).map_err(|_| "GIT_BLOB_BATCH_INVALID".to_string())?;
        let parts: Vec<&str> = header.split(' ').collect();
        let [oid_part, "blob", size_str] = parts.as_slice() else {
            return Err("GIT_BLOB_BATCH_INVALID".to_string());
        };
        if *oid_part != expected_oid.as_str() {
            return Err("GIT_BLOB_BATCH_INVALID".to_string());
        }
        let size: usize = size_str
            .parse()
            .map_err(|_| "GIT_BLOB_BATCH_INVALID".to_string())?;
        if expected_sizes.get(expected_oid) != Some(&size) {
            return Err("GIT_BLOB_BATCH_INVALID".to_string());
        }
        let begin = offset.saturating_add(rel_nl).saturating_add(1);
        let end = begin.saturating_add(size);
        if raw.get(end) != Some(&b'\n') {
            return Err("GIT_BLOB_BATCH_TRUNCATED".to_string());
        }
        let blob_bytes = raw
            .get(begin..end)
            .ok_or_else(|| "GIT_BLOB_BATCH_TRUNCATED".to_string())?;
        blobs.insert(expected_oid.clone(), blob_bytes.to_vec());
        offset = end + 1;
    }
    if offset != raw.len() {
        return Err("GIT_BLOB_BATCH_INVALID".to_string());
    }

    for rev in revisions.iter_mut() {
        let mut total = 0usize;
        for entry in rev.entries.values_mut() {
            let bytes = blobs
                .get(&entry.oid)
                .ok_or_else(|| "GIT_BLOB_MISSING".to_string())?;
            total = total.saturating_add(bytes.len());
            entry.bytes = Some(bytes.clone());
        }
        if total > MAXIMUM_REPOSITORY_BYTES {
            return Err("GIT_REPOSITORY_BYTES_BUDGET_EXCEEDED".to_string());
        }
    }
    Ok(())
}

fn require_utf8_entry(
    entry: &GitTreeEntry,
    maximum_bytes: usize,
    code: &str,
) -> Result<String, String> {
    let bytes = entry.bytes.as_deref().ok_or_else(|| code.to_string())?;
    if bytes.len() > maximum_bytes {
        return Err(code.to_string());
    }
    decode_git_text(bytes, &format!("{code}_INVALID_UTF8"))
}

fn assert_package_boundary(
    revisions: &[ResolvedRevision],
    allow_runtime_dependencies: bool,
    topology_changed: bool,
) -> Result<(), String> {
    let mut identity_paths: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for rev in revisions {
        for p in rev.entries.keys() {
            let base = p.rsplit('/').next().unwrap_or(p);
            // New projections must also protect aliases such as PACKAGE.JSON on Windows.
            let identity = PACKAGE_IDENTITY_FILES.contains(&base)
                || (topology_changed
                    && PACKAGE_IDENTITY_FILES
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(base)));
            if identity && seen.insert(p.clone()) {
                identity_paths.push(p.clone());
            }
        }
    }
    for file in &identity_paths {
        let first = revisions
            .first()
            .and_then(|r| r.entries.get(file))
            .map(|e| e.oid.as_str());
        if !revisions
            .iter()
            .all(|r| r.entries.get(file).map(|e| e.oid.as_str()) == first)
        {
            return Err("GIT_PACKAGE_IDENTITY_DRIFT_UNSUPPORTED".to_string());
        }
    }
    for pkg_path in identity_paths.iter().filter(|p| {
        p.rsplit('/')
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case("package.json"))
    }) {
        let Some(pkg_entry) = revisions.first().and_then(|r| r.entries.get(pkg_path)) else {
            continue;
        };
        let text = require_utf8_entry(pkg_entry, MAXIMUM_BLOB_BYTES, "GIT_PACKAGE_JSON_INVALID")?;
        let parsed: Value =
            serde_json::from_str(&text).map_err(|_| "GIT_PACKAGE_JSON_INVALID".to_string())?;
        let obj = parsed
            .as_object()
            .ok_or_else(|| "GIT_PACKAGE_JSON_INVALID".to_string())?;
        if !allow_runtime_dependencies {
            for key in ["dependencies", "optionalDependencies", "peerDependencies"] {
                if let Some(deps) = obj.get(key).and_then(Value::as_object)
                    && !deps.is_empty()
                {
                    return Err("GIT_RUNTIME_DEPENDENCIES_UNSUPPORTED".to_string());
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn file_paths_conflict(a: &str, b: &str) -> Result<bool, String> {
    for (left, right) in a.split('/').zip(b.split('/')) {
        if left != right {
            // Different spellings of the same directory would merge on Windows.
            return Ok(portable_path_key(left)? == portable_path_key(right)?);
        }
    }
    // Equal paths, or one file would have to be a directory for the other.
    Ok(true)
}

fn validate_base_tests(
    revisions: &[ResolvedRevision],
    base_tests: &[String],
) -> Result<(), String> {
    for base_test in base_tests {
        let first = revisions
            .first()
            .and_then(|r| r.entries.get(base_test))
            .map(|e| e.oid.as_str());
        if first.is_none()
            || !revisions
                .iter()
                .all(|r| r.entries.get(base_test).map(|e| e.oid.as_str()) == first)
        {
            return Err("GIT_BASE_TEST_DRIFT_UNSUPPORTED".to_string());
        }
    }
    Ok(())
}

fn re_image_ref() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[a-z0-9][a-z0-9._/:@-]{0,511}@sha256:[a-f0-9]{64}$")
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| e.clone())
}

fn build_provenance(
    revision: &ResolvedRevision,
    object_format: &str,
    projection: &str,
    reason: &str,
) -> Result<String, String> {
    let val = json!({
        "format": "assertledger-git-regression/1",
        "role": revision.role,
        "commit": revision.commit,
        "tree": revision.tree,
        "objectFormat": object_format,
        "projection": projection,
        "reason": reason,
    });
    let text = canonicalize(&val)?;
    if text.len() > 1_024 {
        return Err("GIT_REGRESSION_PROVENANCE_TOO_LARGE".to_string());
    }
    Ok(text)
}

fn changed_files(
    snapshot: &IndexMap<&str, &GitTreeEntry>,
    revision: &ResolvedRevision,
    selected_tests: &HashSet<&str>,
    topology_changed: bool,
) -> Result<Vec<Value>, String> {
    let mut files = Vec::new();
    let mut bytes = 0usize;
    for (entry_path, entry) in &revision.entries {
        if selected_tests.contains(entry_path.as_str()) {
            continue;
        }
        let base = snapshot.get(entry_path.as_str());
        if base.is_some_and(|e| e.oid == entry.oid) {
            continue;
        }
        if base.is_none() {
            // Selected tests are injected in every world, including those where
            // the original Git tree contained a directory at the test path.
            for test in selected_tests {
                if file_paths_conflict(test, entry_path)? {
                    return Err("GIT_PATH_TOPOLOGY_COLLISION".to_string());
                }
            }
        }
        let content = require_utf8_entry(
            entry,
            MAXIMUM_OVERLAY_BYTES,
            "GIT_WORLD_OVERLAY_UNSUPPORTED",
        );
        let content = if topology_changed {
            content.map_err(|_| "GIT_WORLD_OVERLAY_UNSUPPORTED".to_string())?
        } else {
            content?
        };
        bytes = bytes.saturating_add(content.len());
        if bytes > MAXIMUM_OVERLAY_BYTES {
            return Err("GIT_WORLD_OVERLAY_BUDGET_EXCEEDED".to_string());
        }
        files.push(json!({ "path": entry_path, "content": content }));
    }
    Ok(files)
}

fn seal_manifest_artifact_value(mut manifest: Value) -> Result<Value, String> {
    if let Some(obj) = manifest.as_object_mut() {
        obj.shift_remove("artifactDigest");
        let digest = sha256_canonical(&Value::Object(obj.clone()))?;
        obj.insert("artifactDigest".to_string(), Value::String(digest));
    }
    Ok(manifest)
}

/// Additional execution controls for `assertledger check` (preserving `GitRegressionOptions`
/// backward compatibility for SDK callers).
#[derive(Debug, Clone, Default)]
pub struct GitRegressionExecOptions {
    /// Additional regression test files, grouped with `GitRegressionOptions::test`
    /// into a single candidate across all three worlds.
    pub extra_tests: Vec<String>,
    /// When true, allows overwriting an existing managed AssertLedger evidence directory
    /// (refuses symlinks, subdirectories, or unrecognized files fail-closed).
    pub overwrite: bool,
    /// When true, atomically mirrors every completed check manifest (whether `VERIFIED`,
    /// `REJECTED`, or `INCONCLUSIVE`, refusing symlinks/junctions) to
    /// `.assertledger/last-manifest.json` so `assertledger status` and hooks always reflect
    /// the latest campaign verdict and never retain a stale passing proof after a rejection.
    pub sync_last_manifest: bool,
    /// Optional per-execution timeout override in milliseconds (`1_000..=600_000`).
    /// When `None`, defaults to `120_000` ms for `cargo-test`, `30_000` ms for `vitest` /
    /// `jest` / containers, and `15_000` ms for `node-test` / `bun-test`.
    pub timeout_ms: Option<u64>,
    /// Optional required attempts override (`1` for `--mode dev`, `2` for `--mode release`).
    /// Defaults to `None` (`2` attempts, release-sealed).
    pub required_attempts: Option<u64>,
    /// When true (auto-selected `--neutral auto`), projects the disjoint ancestor's `N..before`
    /// changes onto `after`'s tree so the neutral control preserves the fix while testing an
    /// independent historical perturbation.
    pub project_neutral_onto_after: bool,
}

/// Canonicalizes the complete selection and rejects unsafe, duplicate or mixed-language paths.
pub fn validate_git_regression_test_paths(
    test: &str,
    extra_tests: &[String],
) -> Result<Vec<String>, String> {
    let mut tests = Vec::with_capacity(1 + extra_tests.len());
    let mut keys = HashSet::new();
    for path in std::iter::once(test).chain(extra_tests.iter().map(String::as_str)) {
        let safe = assert_safe_relative_path(path, &[".".to_string()])?;
        if ![
            ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".rs", ".py",
        ]
        .iter()
        .any(|ext| safe.ends_with(ext))
        {
            return Err("GIT_REGRESSION_TEST_TYPE_UNSUPPORTED".to_string());
        }
        if safe.ends_with(".py") && !crate::pytest_guard::is_python_test_path(Path::new(&safe)) {
            return Err("GIT_REGRESSION_TEST_TYPE_UNSUPPORTED".to_string());
        }
        if !keys.insert(portable_path_key(&safe)?) {
            return Err("GIT_REGRESSION_TESTS_INVALID".to_string());
        }
        tests.push(safe);
    }
    if tests.iter().any(|p| p.ends_with(".rs")) && tests.iter().any(|p| !p.ends_with(".rs")) {
        return Err("GIT_REGRESSION_TEST_ADAPTER_MISMATCH".to_string());
    }
    if tests.iter().any(|p| p.ends_with(".py")) && tests.iter().any(|p| !p.ends_with(".py")) {
        return Err("GIT_REGRESSION_TEST_ADAPTER_MISMATCH".to_string());
    }
    Ok(tests)
}

/// Validates baseline paths without allowing any selected candidate to become a control.
pub fn validate_git_regression_base_test_paths(
    tests: &[String],
    base_tests: &[String],
) -> Result<Vec<String>, String> {
    let test_keys: HashSet<String> = tests
        .iter()
        .map(|p| portable_path_key(p))
        .collect::<Result<_, _>>()?;
    let mut safe_base_tests = Vec::with_capacity(base_tests.len());
    let mut base_keys = HashSet::new();
    for path in base_tests {
        let safe = assert_safe_relative_path(path, &[".".to_string()])?;
        let key = portable_path_key(&safe)?;
        if test_keys.contains(&key) || !base_keys.insert(key) {
            return Err("GIT_REGRESSION_BASE_TESTS_INVALID".to_string());
        }
        safe_base_tests.push(safe);
    }
    if safe_base_tests.is_empty() {
        return Err("GIT_REGRESSION_BASE_TESTS_INVALID".to_string());
    }
    Ok(safe_base_tests)
}

/// Returns a file's explicitly declared adapter when its extension or module imports
/// identify a runner, or `None` when the file relies on implicit globals / repo config.
fn explicit_git_regression_test_adapter_kind(
    path: &str,
    source: Option<&str>,
) -> Option<&'static str> {
    if path.ends_with(".rs") {
        return Some("cargo-test");
    }
    if path.ends_with(".py") {
        return Some("pytest");
    }
    if let Some(source) = source
        && let Ok(specs) =
            assertledger_engine::test_closure::init_javascript_module_specifiers(source, path)
    {
        for (specifier, kind) in [
            ("vitest", "vitest"),
            ("@jest/globals", "jest"),
            ("bun:test", "bun-test"),
            ("node:test", "node-test"),
        ] {
            if specs.iter().any(|s| s == specifier) {
                return Some(kind);
            }
        }
    }
    None
}

fn default_git_regression_adapter_kind(configured: Option<&str>) -> &'static str {
    match configured {
        Some("vitest") => "vitest",
        Some("jest") => "jest",
        Some("bun-test") => "bun-test",
        Some("cargo-test") => "cargo-test",
        Some("pytest") => "pytest",
        _ => "node-test",
    }
}

fn package_json_jest_signal(pkg: &serde_json::Map<String, Value>) -> Option<bool> {
    let mut has_jest = false;
    for field in ["dependencies", "devDependencies", "peerDependencies"] {
        if let Some(deps) = pkg.get(field).and_then(Value::as_object) {
            if deps.contains_key("vitest") {
                return None;
            }
            if deps.contains_key("jest") || deps.contains_key("@jest/globals") {
                has_jest = true;
            }
        }
    }
    if let Some(test_script) = pkg
        .get("scripts")
        .and_then(|s| s.get("test"))
        .and_then(Value::as_str)
    {
        if test_script.contains("vitest")
            || test_script.contains("bun test")
            || test_script.contains("node --test")
        {
            return None;
        }
        if test_script.contains("jest") {
            has_jest = true;
        }
    }
    Some(has_jest)
}

fn bunfig_has_test_section(path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    raw.lines().any(|line| {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        trimmed == "[test]" || trimmed.starts_with("[test.")
    })
}

/// Infers `"jest"` for repositories without `assertledger.config.json` whose root manifest
/// or `jest.config.*` unambiguously indicates Jest (and not Vitest or Bun test).
pub fn infer_unambiguous_jest_adapter_from_repo(repository: &Path) -> Option<&'static str> {
    let has_competing_runner_config = [
        "vitest.config.js",
        "vitest.config.cjs",
        "vitest.config.mjs",
        "vitest.config.ts",
        "vitest.config.cts",
        "vitest.config.mts",
    ]
    .iter()
    .any(|name| repository.join(name).is_file())
        || bunfig_has_test_section(&repository.join("bunfig.toml"));
    if has_competing_runner_config {
        return None;
    }

    let mut has_jest = [
        "jest.config.js",
        "jest.config.cjs",
        "jest.config.mjs",
        "jest.config.ts",
        "jest.config.cts",
        "jest.config.mts",
        "jest.config.json",
    ]
    .iter()
    .any(|name| repository.join(name).is_file());

    if let Ok(raw) = std::fs::read_to_string(repository.join("package.json"))
        && let Ok(Value::Object(pkg)) = serde_json::from_str::<Value>(&raw)
    {
        has_jest |= package_json_jest_signal(&pkg)?;
    }

    has_jest.then_some("jest")
}

/// Resolves a selected file's adapter, preferring its explicit imports to configuration.
pub fn git_regression_test_adapter_kind(
    path: &str,
    source: Option<&str>,
    configured: Option<&str>,
) -> &'static str {
    explicit_git_regression_test_adapter_kind(path, source)
        .unwrap_or_else(|| default_git_regression_adapter_kind(configured))
}

fn resolve_git_regression_shared_adapter<'a>(
    files: impl IntoIterator<Item = (&'a str, &'a str)>,
    configured: Option<&str>,
) -> Result<&'static str, String> {
    let mut explicit_adapter: Option<&'static str> = None;
    for (path, source) in files {
        if let Some(kind) = explicit_git_regression_test_adapter_kind(path, Some(source)) {
            if explicit_adapter.is_some_and(|first| first != kind) {
                return Err("GIT_REGRESSION_TEST_ADAPTER_MISMATCH".to_string());
            }
            explicit_adapter = Some(kind);
        }
    }
    Ok(explicit_adapter.unwrap_or_else(|| default_git_regression_adapter_kind(configured)))
}

/// Validates a multi-file plan against committed blobs, ignoring local edits to test files.
pub async fn detect_git_regression_adapters_at_revision(
    repository: &Path,
    after: &str,
    tests: &[String],
    base_tests: &[String],
) -> Result<&'static str, String> {
    let mut budget = GitBudget::new();
    let object_format = run_git_text(
        repository,
        &["rev-parse", "--show-object-format"],
        &mut budget,
        IDENTITY_OUTPUT_LIMIT,
        None,
    )
    .await?;
    let mut reference =
        resolve_revision(repository, after, "reference", &object_format, &mut budget).await?;
    reference
        .entries
        .retain(|path, _| tests.contains(path) || base_tests.contains(path));
    load_blobs(
        repository,
        std::slice::from_mut(&mut reference),
        &mut budget,
    )
    .await?;
    let configured = read_configured_git_regression_adapter(repository);
    let configured_kind = configured
        .as_ref()
        .and_then(|a| a.get("kind"))
        .and_then(Value::as_str)
        .or_else(|| infer_unambiguous_jest_adapter_from_repo(repository));
    let mut loaded: Vec<(String, String)> = Vec::with_capacity(tests.len() + base_tests.len());
    for path in tests.iter().chain(base_tests) {
        let entry = reference
            .entries
            .get(path)
            .ok_or_else(|| "GIT_REGRESSION_TEST_MISSING_AT_AFTER".to_string())?;
        let source = require_utf8_entry(
            entry,
            MAXIMUM_CANDIDATE_BYTES,
            "GIT_REGRESSION_CANDIDATE_BUDGET_EXCEEDED",
        )?;
        loaded.push((path.clone(), source));
    }
    resolve_git_regression_shared_adapter(
        loaded.iter().map(|(p, s)| (p.as_str(), s.as_str())),
        configured_kind,
    )
}

fn read_configured_git_regression_adapter(repository: &Path) -> Option<Value> {
    std::fs::read_to_string(repository.join("assertledger.config.json"))
        .or_else(|_| std::fs::read_to_string(repository.join("testforge.config.json")))
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.get("adapter").cloned())
}

const INLINE_RUST_CANDIDATE_MOD: &str = "__assertledger_inline_cand";

/// Returns true when a canonical relative path is a Rust source file inside a `src/` directory
/// (e.g. `src/lib.rs`, `src/calc.rs`, `crates/core/src/math/mod.rs`).
pub fn is_rust_src_file(rel_path: &str) -> bool {
    let norm = rel_path.trim().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    if !lower.ends_with(".rs") {
        return false;
    }
    let segments: Vec<&str> = lower.split('/').collect();
    let dir_segments = segments.split_last().map_or(&[][..], |(_, dirs)| dirs);
    dir_segments.contains(&"src")
}

/// Computes the staged candidate file path, synthetic child module identifier, and optional
/// `#[path = "..."]` attribute for extracted inline `#[cfg(test)]` module `module_index`
/// (out of `total_modules`) in `test_path`:
/// - Non-root `src/calc.rs` (outside `src/bin/`) stages as a sibling
///   `src/__assertledger_inline_cand_calc[__<idx>].rs` with `#[path = "..."]` so
///   source-relative `include_str!` / `include_bytes!` / `include!` paths resolve in the exact
///   same directory as `src/calc.rs`!
/// - `src/lib.rs`, `src/main.rs`, `src/foo/mod.rs` stage in the same directory as
///   `<parent>/__assertledger_inline_cand[__<idx>].rs`.
/// - Direct `src/bin/<name>.rs` stages under `src/bin/<name>/__assertledger_inline_cand[__<idx>].rs`
///   so Cargo never auto-discovers the candidate file as an extra binary target.
fn inline_rust_candidate_spec(
    test_path: &str,
    module_index: usize,
    total_modules: usize,
) -> Option<(String, String)> {
    let norm = test_path.trim().replace('\\', "/");
    let (parent, file) = match norm.rsplit_once('/') {
        Some((p, f)) => (p, f),
        None => ("", norm.as_str()),
    };
    let stem = file.strip_suffix(".rs")?;
    if stem.is_empty() {
        return None;
    }
    let multi = total_modules > 1;
    let is_direct_src_bin = parent == "src/bin" || parent.ends_with("/src/bin");
    if is_direct_src_bin {
        let filename = if multi {
            format!("{INLINE_RUST_CANDIDATE_MOD}__{module_index}.rs")
        } else {
            format!("{INLINE_RUST_CANDIDATE_MOD}.rs")
        };
        let rel = format!("{parent}/{stem}/{filename}");
        return Some((rel, format!("{stem}/{filename}")));
    }
    let filename = if matches!(stem, "lib" | "main" | "mod") {
        if multi {
            format!("{INLINE_RUST_CANDIDATE_MOD}__{module_index}.rs")
        } else {
            format!("{INLINE_RUST_CANDIDATE_MOD}.rs")
        }
    } else if multi {
        format!("{INLINE_RUST_CANDIDATE_MOD}_{stem}__{module_index}.rs")
    } else {
        format!("{INLINE_RUST_CANDIDATE_MOD}_{stem}.rs")
    };
    let rel = if parent.is_empty() {
        filename.clone()
    } else {
        format!("{parent}/{filename}")
    };
    Some((rel, filename))
}

pub fn inline_rust_candidate_path(test_path: &str) -> Option<String> {
    inline_rust_candidate_spec(test_path, 0, 1).map(|(path, _)| path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InlineRustModuleSpec {
    block_start: usize,
    block_end: usize,
    visibility: String,
    mod_ident: String,
    body: String,
    preserved_attrs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExtractedInlineRustTests {
    stripped_source: String,
    modules: Vec<InlineRustModuleSpec>,
}

#[derive(Debug, Clone)]
struct InlineRustHostModuleDecl {
    visibility: String,
    mod_ident: String,
    path_attr: String,
    preserved_attrs: Vec<String>,
}

fn skip_rust_non_code(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    let b = *bytes.get(i)?;
    if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
        let mut j = i + 2;
        while bytes.get(j).is_some_and(|&c| c != b'\n') {
            j += 1;
        }
        return Some(j);
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        let mut depth = 1usize;
        let mut j = i + 2;
        while j < len && depth > 0 {
            if bytes.get(j) == Some(&b'/') && bytes.get(j + 1) == Some(&b'*') {
                depth += 1;
                j += 2;
            } else if bytes.get(j) == Some(&b'*') && bytes.get(j + 1) == Some(&b'/') {
                depth -= 1;
                j += 2;
            } else {
                j += 1;
            }
        }
        return Some(j);
    }
    if (b == b'r' || (matches!(b, b'b' | b'c') && bytes.get(i + 1) == Some(&b'r')))
        && let Some(end) = crate::cargo_verify::skip_rust_raw_string(bytes, i)
    {
        return Some(end);
    }
    if b == b'"' || (matches!(b, b'b' | b'c') && bytes.get(i + 1) == Some(&b'"')) {
        let mut j = i + if b == b'"' { 1 } else { 2 };
        while let Some(&c) = bytes.get(j) {
            if c == b'\\' && j + 1 < len {
                j += 2;
                continue;
            }
            if c == b'"' {
                return Some(j + 1);
            }
            j += 1;
        }
        return Some(len);
    }
    if b == b'\'' || (b == b'b' && bytes.get(i + 1) == Some(&b'\'')) {
        let start = if b == b'b' { i + 1 } else { i };
        if bytes.get(start + 1).is_some_and(|&c| c != b'\\') && bytes.get(start + 2) == Some(&b'\'')
        {
            return Some(start + 3);
        }
        if bytes.get(start + 1) == Some(&b'\\') {
            let mut j = start + 2;
            while bytes
                .get(j)
                .is_some_and(|&c| c != b'\'' && c != b'\n' && j - start < 16)
            {
                j += 1;
            }
            if bytes.get(j) == Some(&b'\'') {
                return Some(j + 1);
            }
        }
    }
    None
}

fn skip_rust_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/'
            && matches!(bytes.get(i + 1), Some(b'/' | b'*'))
            && let Some(next) = skip_rust_non_code(bytes, i)
        {
            i = next;
            continue;
        }
        break;
    }
    i
}

fn find_matching_rust_delim(
    bytes: &[u8],
    open_idx: usize,
    open_b: u8,
    close_b: u8,
) -> Option<usize> {
    if bytes.get(open_idx) != Some(&open_b) {
        return None;
    }
    let mut depth = 1usize;
    let mut i = open_idx + 1;
    while let Some(&b) = bytes.get(i) {
        if let Some(next) = skip_rust_non_code(bytes, i) {
            i = next;
            continue;
        }
        if b == open_b {
            depth += 1;
        } else if b == close_b {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn parse_rust_ident_at(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    if bytes.get(i) == Some(&b'r') && bytes.get(i + 1) == Some(&b'#') && i + 2 < bytes.len() {
        i += 2;
    }
    let first = *bytes.get(i)?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    i += 1;
    while bytes
        .get(i)
        .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_')
    {
        i += 1;
    }
    Some(i)
}

fn skip_rust_optional_visibility(source: &str, bytes: &[u8], start: usize) -> (usize, usize) {
    let mut k = start;
    let mut vis_end = start;
    if let Some(id_end) = parse_rust_ident_at(bytes, k)
        && source.get(k..id_end) == Some("pub")
    {
        vis_end = id_end;
        k = skip_rust_ws_and_comments(bytes, id_end);
        if bytes.get(k) == Some(&b'(')
            && let Some(close_paren) = find_matching_rust_delim(bytes, k, b'(', b')')
        {
            vis_end = close_paren + 1;
            k = skip_rust_ws_and_comments(bytes, close_paren + 1);
        }
    }
    (vis_end, k)
}

struct InlineSpanEntry {
    block_start: usize,
    block_end: usize,
    body_start: usize,
    body_end: usize,
    visibility: String,
    mod_ident: String,
    preserved_attrs: Vec<String>,
}

fn try_parse_inline_cfg_test_mod(
    source: &str,
    bytes: &[u8],
    seq_start: usize,
) -> (Option<InlineSpanEntry>, usize) {
    let mut cursor = seq_start;
    let mut has_cfg_test = false;
    let mut local_preserved: Vec<String> = Vec::new();

    while bytes.get(cursor) == Some(&b'#') && bytes.get(cursor + 1) == Some(&b'[') {
        let Some(close_bracket) = find_matching_rust_delim(bytes, cursor + 1, b'[', b']') else {
            break;
        };
        if let Some(inner) = source.get(cursor + 2..close_bracket) {
            let compact: String = inner.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            if compact == "cfg(test)" {
                has_cfg_test = true;
            } else if let Some(raw_attr) = source.get(cursor..=close_bracket) {
                local_preserved.push(raw_attr.to_string());
            }
        }
        cursor = skip_rust_ws_and_comments(bytes, close_bracket + 1);
    }

    if has_cfg_test {
        let vis_start = cursor;
        let (vis_end, mut k) = skip_rust_optional_visibility(source, bytes, cursor);
        let visibility = source
            .get(vis_start..vis_end)
            .unwrap_or("")
            .trim()
            .to_string();
        if let Some(id_end) = parse_rust_ident_at(bytes, k)
            && source.get(k..id_end) == Some("mod")
        {
            k = skip_rust_ws_and_comments(bytes, id_end);
            if let Some(mod_name_end) = parse_rust_ident_at(bytes, k)
                && let Some(mod_ident) = source.get(k..mod_name_end)
            {
                let mod_ident = mod_ident.to_string();
                k = skip_rust_ws_and_comments(bytes, mod_name_end);
                if bytes.get(k) == Some(&b'{')
                    && let Some(close_brace) = find_matching_rust_delim(bytes, k, b'{', b'}')
                {
                    return (
                        Some(InlineSpanEntry {
                            block_start: seq_start,
                            block_end: close_brace + 1,
                            body_start: k + 1,
                            body_end: close_brace,
                            visibility,
                            mod_ident,
                            preserved_attrs: local_preserved,
                        }),
                        close_brace + 1,
                    );
                }
            }
        }
    }
    (None, cursor.max(seq_start + 1))
}

/// Lexer-safe extractor for top-level `#[cfg(test)] mod <name> { ... }` blocks in a Rust file.
/// Properly skips comments, raw strings, normal strings, and char literals, and leaves
/// non-module `#[cfg(test)]` items intact.
fn split_inline_rust_cfg_test_mod(source: &str) -> Option<ExtractedInlineRustTests> {
    let bytes = source.as_bytes();
    let mut spans: Vec<InlineSpanEntry> = Vec::new();
    let mut brace_depth = 0usize;
    let mut i = 0usize;

    while let Some(&b) = bytes.get(i) {
        if let Some(next) = skip_rust_non_code(bytes, i) {
            i = next;
            continue;
        }
        if brace_depth == 0 && b == b'#' && bytes.get(i + 1) == Some(&b'[') {
            let (entry, next_i) = try_parse_inline_cfg_test_mod(source, bytes, i);
            if let Some(sp) = entry {
                spans.push(sp);
            }
            i = next_i;
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
        } else if b == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
        }
        i += 1;
    }

    if spans.is_empty() {
        return None;
    }
    let mut stripped = String::with_capacity(source.len());
    let mut modules = Vec::with_capacity(spans.len());
    let mut last = 0usize;
    for sp in spans {
        stripped.push_str(source.get(last..sp.block_start)?);
        last = sp.block_end;
        modules.push(InlineRustModuleSpec {
            block_start: sp.block_start,
            block_end: sp.block_end,
            visibility: sp.visibility,
            mod_ident: sp.mod_ident,
            body: source.get(sp.body_start..sp.body_end)?.to_string(),
            preserved_attrs: sp.preserved_attrs,
        });
    }
    stripped.push_str(source.get(last..)?);

    Some(ExtractedInlineRustTests {
        stripped_source: stripped,
        modules,
    })
}

fn rebase_relative_rust_path_attr(rel_prefix: &str, raw_path: &str) -> String {
    let norm = raw_path.replace('\\', "/");
    if norm.starts_with('/')
        || matches!(norm.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
    {
        return raw_path.to_string();
    }
    let mut segs: Vec<&str> = rel_prefix
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    for seg in norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if segs.last().is_some_and(|&s| s != "..") {
                    segs.pop();
                } else {
                    segs.push("..");
                }
            }
            other => segs.push(other),
        }
    }
    segs.join("/")
}

fn parse_rust_path_attr_string(attr_text: &str) -> Option<String> {
    let inner = attr_text.strip_prefix("#[")?.strip_suffix(']')?.trim();
    let rest = inner.strip_prefix("path")?;
    let rest = rest.trim_start().strip_prefix('=')?.trim();
    if let Some(quoted) = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(quoted.to_string());
    }
    None
}

struct ChildModRewriteStep {
    replacement: Option<(usize, usize, String)>,
    next_index: usize,
}

fn try_rewrite_out_of_line_child_mod(
    body: &str,
    bytes: &[u8],
    start: usize,
    cand_dir: &str,
    rel_prefix: &str,
    repo_paths: &HashSet<String>,
) -> Option<ChildModRewriteStep> {
    let mut cursor = start;
    let mut path_attr_span: Option<(usize, usize, String)> = None;
    while bytes.get(cursor) == Some(&b'#') && bytes.get(cursor + 1) == Some(&b'[') {
        let Some(close_bracket) = find_matching_rust_delim(bytes, cursor + 1, b'[', b']') else {
            break;
        };
        if let Some(attr_slice) = body.get(cursor..=close_bracket)
            && let Some(raw_val) = parse_rust_path_attr_string(attr_slice)
        {
            path_attr_span = Some((cursor, close_bracket + 1, raw_val));
        }
        cursor = skip_rust_ws_and_comments(bytes, close_bracket + 1);
    }

    let decl_start = cursor;
    let (_, mut k) = skip_rust_optional_visibility(body, bytes, cursor);
    if let Some(id_end) = parse_rust_ident_at(bytes, k)
        && body.get(k..id_end) == Some("mod")
    {
        k = skip_rust_ws_and_comments(bytes, id_end);
        if let Some(child_end) = parse_rust_ident_at(bytes, k)
            && let Some(child_raw) = body.get(k..child_end)
        {
            let child_clean = child_raw.strip_prefix("r#").unwrap_or(child_raw);
            k = skip_rust_ws_and_comments(bytes, child_end);
            if bytes.get(k) == Some(&b';') {
                let replacement = if let Some((attr_start, attr_end, raw_val)) = path_attr_span {
                    let rebased = rebase_relative_rust_path_attr(rel_prefix, &raw_val);
                    (rebased != raw_val)
                        .then(|| (attr_start, attr_end, format!("#[path = \"{rebased}\"]")))
                } else {
                    let file_rel = format!("{rel_prefix}/{child_clean}.rs");
                    let dir_rel = format!("{rel_prefix}/{child_clean}/mod.rs");
                    let full_file = if cand_dir.is_empty() {
                        file_rel.clone()
                    } else {
                        format!("{cand_dir}/{file_rel}")
                    };
                    let full_dir = if cand_dir.is_empty() {
                        dir_rel.clone()
                    } else {
                        format!("{cand_dir}/{dir_rel}")
                    };
                    if repo_paths.contains(&full_file) {
                        Some((
                            decl_start,
                            decl_start,
                            format!("#[path = \"{file_rel}\"]\n"),
                        ))
                    } else if repo_paths.contains(&full_dir) {
                        Some((decl_start, decl_start, format!("#[path = \"{dir_rel}\"]\n")))
                    } else {
                        None
                    }
                };
                return Some(ChildModRewriteStep {
                    replacement,
                    next_index: k + 1,
                });
            }
        }
    }
    (cursor > start).then_some(ChildModRewriteStep {
        replacement: None,
        next_index: cursor,
    })
}

/// Rewrites top-level out-of-line child module declarations (`mod fixtures;` and
/// `#[path = "..."] mod fixtures;`) inside an extracted inline `#[cfg(test)] mod <mod_ident>`
/// body so child-module lookup resolves relative to the original inline module directory
/// (`<stem>/<mod_ident>/...`) rather than the staged candidate file's directory.
fn rewrite_inline_rust_out_of_line_child_mods(
    body: &str,
    test_path: &str,
    mod_ident: &str,
    repo_paths: &HashSet<String>,
) -> String {
    let norm = test_path.trim().replace('\\', "/");
    let (parent, file) = match norm.rsplit_once('/') {
        Some((p, f)) => (p, f),
        None => ("", norm.as_str()),
    };
    let Some(stem) = file.strip_suffix(".rs") else {
        return body.to_string();
    };
    let mod_clean = mod_ident.strip_prefix("r#").unwrap_or(mod_ident);
    let is_direct_src_bin = parent == "src/bin" || parent.ends_with("/src/bin");
    let (cand_dir, rel_prefix) = if is_direct_src_bin {
        (format!("{parent}/{stem}"), mod_clean.to_string())
    } else if matches!(stem, "lib" | "main" | "mod") {
        (parent.to_string(), mod_clean.to_string())
    } else {
        (parent.to_string(), format!("{stem}/{mod_clean}"))
    };

    let bytes = body.as_bytes();
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut brace_depth = 0usize;
    let mut i = 0usize;

    while let Some(&b) = bytes.get(i) {
        if let Some(next) = skip_rust_non_code(bytes, i) {
            i = next;
            continue;
        }
        if brace_depth == 0
            && let Some(step) = try_rewrite_out_of_line_child_mod(
                body,
                bytes,
                i,
                &cand_dir,
                &rel_prefix,
                repo_paths,
            )
        {
            if let Some(r) = step.replacement {
                replacements.push(r);
            }
            i = step.next_index;
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
        } else if b == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
        }
        i += 1;
    }

    if replacements.is_empty() {
        return body.to_string();
    }
    let mut out = String::with_capacity(body.len() + replacements.len() * 48);
    let mut last = 0usize;
    for (start, end, repl) in replacements {
        if let Some(seg) = body.get(last..start) {
            out.push_str(seg);
        }
        out.push_str(&repl);
        last = end;
    }
    if let Some(tail) = body.get(last..) {
        out.push_str(tail);
    }
    out
}

fn format_inline_rust_host_decl(decl: &InlineRustHostModuleDecl) -> String {
    let mut s = String::new();
    s.push_str("#[cfg(test)]\n");
    for attr in &decl.preserved_attrs {
        s.push_str(attr);
        s.push('\n');
    }
    s.push_str(&format!("#[path = \"{}\"]\n", decl.path_attr));
    if decl.visibility.is_empty() {
        s.push_str(&format!("mod {};", decl.mod_ident));
    } else {
        s.push_str(&format!("{} mod {};", decl.visibility, decl.mod_ident));
    }
    s
}

/// Replaces inline `#[cfg(test)]` modules in `raw` **in-place** at their original declaration
/// positions (preserving lexical `macro_rules!` scoping when macros are redefined after a test
/// module, and preserving multiple same-named conditional modules such as `#[cfg(unix)] mod tests`
/// and `#[cfg(not(unix))] mod tests`). Any helper-only `#[cfg(test)] mod` that is NOT in `decls`
/// (e.g. pre-existing `pub(crate) mod support` used by baseline tests) is preserved verbatim for
/// controls, while obsolete test-bearing modules from older revisions are stripped cleanly.
fn build_inline_rust_host_source(raw: &str, decls: &[InlineRustHostModuleDecl]) -> String {
    let mut placed = vec![false; decls.len()];
    let mut out = if let Some(extracted) = split_inline_rust_cfg_test_mod(raw) {
        let mut buf = String::with_capacity(raw.len() + decls.len() * 64);
        let mut last = 0usize;
        for m in &extracted.modules {
            if let Some(before) = raw.get(last..m.block_start) {
                buf.push_str(before);
            }
            last = m.block_end;
            let matched_idx = decls
                .iter()
                .enumerate()
                .find(|(idx, d)| {
                    !placed.get(*idx).copied().unwrap_or(true)
                        && d.mod_ident == m.mod_ident
                        && d.preserved_attrs == m.preserved_attrs
                })
                .or_else(|| {
                    decls.iter().enumerate().find(|(idx, d)| {
                        !placed.get(*idx).copied().unwrap_or(true) && d.mod_ident == m.mod_ident
                    })
                })
                .map(|(idx, _)| idx);
            if let Some(idx) = matched_idx {
                if let Some(flag) = placed.get_mut(idx) {
                    *flag = true;
                }
                if let Some(decl) = decls.get(idx) {
                    buf.push_str(&format_inline_rust_host_decl(decl));
                }
            } else if crate::cargo_verify::extract_rust_test_names(&m.body).is_empty()
                && let Some(orig) = raw.get(m.block_start..m.block_end)
            {
                buf.push_str(orig);
            }
        }
        if let Some(tail) = raw.get(last..) {
            buf.push_str(tail);
        }
        buf
    } else {
        raw.to_string()
    };

    let remaining: Vec<&InlineRustHostModuleDecl> = decls
        .iter()
        .enumerate()
        .filter_map(|(idx, d)| (!placed.get(idx).copied().unwrap_or(true)).then_some(d))
        .collect();
    if !remaining.is_empty() {
        out = out.trim_end().to_string();
        for decl in remaining {
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str(&format_inline_rust_host_decl(decl));
            out.push('\n');
        }
    } else if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

pub(crate) fn is_safe_git_diff_ref(git_ref: &str) -> bool {
    let trimmed = git_ref.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 256
        && !trimmed.starts_with('-')
        && !trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Returns true when a canonical relative path looks like a regression test file supported by
/// `assertledger check` (JS/TS test/spec files or Rust integration tests under `tests/`).
pub fn is_auto_discoverable_regression_test_path(rel_path: &str) -> bool {
    let norm = rel_path.trim().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let filename = lower.rsplit('/').next().unwrap_or("");
    let segments: Vec<&str> = lower.split('/').collect();
    let dir_segments = segments.split_last().map_or(&[][..], |(_, dirs)| dirs);

    if lower.ends_with(".rs") {
        return dir_segments.contains(&"tests");
    }
    if lower.ends_with(".py") {
        return crate::pytest_guard::is_python_test_path(Path::new(&norm));
    }
    let is_js_ts = lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts");
    if !is_js_ts {
        return false;
    }
    filename.contains(".test.")
        || filename.contains(".spec.")
        || dir_segments
            .iter()
            .any(|s| matches!(*s, "test" | "tests" | "__tests__"))
}

pub(crate) fn build_read_only_git_command(
    repo_root: &Path,
    subcommand_args: &[&str],
) -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    cmd.arg("-C")
        .arg(repo_root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.ignoreStat=false",
            "-c",
            "core.pager=cat",
        ])
        .args(subcommand_args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GCM_INTERACTIVE", "Never");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Returns the set of canonical relative paths that exist as regular blobs (`100644`) with the
/// exact same Git blob OID across EVERY revision in `refs` (argv-only, zero shells).
/// Returns `None` if `repo_root` is not a Git repository or any ref cannot be resolved.
pub fn list_common_unchanged_git_files(repo_root: &Path, refs: &[&str]) -> Option<HashSet<String>> {
    if refs.is_empty() || refs.iter().any(|r| !is_safe_git_diff_ref(r)) {
        return None;
    }
    let mut common: Option<HashMap<String, String>> = None;
    for git_ref in refs {
        let mut cmd =
            build_read_only_git_command(repo_root, &["ls-tree", "-r", "-z", git_ref.trim()]);
        let out = cmd.output().ok()?;
        if !out.status.success() {
            return None;
        }
        let mut map = HashMap::new();
        for record in out.stdout.split(|&b| b == 0) {
            if record.is_empty() {
                continue;
            }
            let Some(tab) = record.iter().position(|&b| b == b'\t') else {
                continue;
            };
            let Some((header_bytes, rest_bytes)) = record.split_at_checked(tab) else {
                continue;
            };
            let Ok(header) = std::str::from_utf8(header_bytes) else {
                continue;
            };
            let mut parts = header.split(' ');
            let (Some(mode), Some(obj_type), Some(oid)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if mode != "100644" || obj_type != "blob" {
                continue;
            }
            let Some(path_bytes) = rest_bytes.get(1..) else {
                continue;
            };
            let Ok(path_str) = std::str::from_utf8(path_bytes) else {
                continue;
            };
            let Ok(safe) = assert_safe_relative_path(path_str, &[".".to_string()]) else {
                continue;
            };
            map.insert(safe, oid.to_string());
        }
        common = Some(match common {
            None => map,
            Some(prev) => prev
                .into_iter()
                .filter(|(k, v)| map.get(k) == Some(v))
                .collect(),
        });
    }
    common.map(|m| m.into_keys().collect())
}

/// Discovers added or modified regression test files between `before` and `after` in `repo_root`
/// using argv-only `git diff --name-only --diff-filter=AM -z` (zero shells).
pub fn discover_changed_regression_tests(
    repo_root: &Path,
    before: &str,
    after: &str,
) -> Result<Vec<String>, String> {
    if !is_safe_git_diff_ref(before) || !is_safe_git_diff_ref(after) {
        return Err("GIT_REGRESSION_REF_INVALID".to_string());
    }
    let mut cmd = build_read_only_git_command(
        repo_root,
        &[
            "diff",
            "--name-only",
            "--diff-filter=AM",
            "-z",
            before.trim(),
            after.trim(),
            "--",
        ],
    );
    let out = cmd
        .output()
        .map_err(|_| "GIT_DIFF_DISCOVERY_FAILED".to_string())?;
    if !out.status.success() {
        return Err("GIT_DIFF_DISCOVERY_FAILED".to_string());
    }

    let mut candidates = Vec::new();
    let mut changed_rust_src = Vec::new();
    for raw in out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let Ok(path_str) = std::str::from_utf8(raw) else {
            continue;
        };
        let Ok(safe) = assert_safe_relative_path(path_str, &[".".to_string()]) else {
            continue;
        };
        if is_auto_discoverable_regression_test_path(&safe) {
            candidates.push(safe);
        } else if is_rust_src_file(&safe) {
            changed_rust_src.push(safe);
        }
    }
    candidates.sort();
    candidates.dedup();
    if !candidates.is_empty() {
        return Ok(candidates);
    }
    changed_rust_src.sort();
    changed_rust_src.dedup();
    let mut inline_candidates = Vec::new();
    for rel in changed_rust_src.into_iter().take(32) {
        let spec = format!("{}:{rel}", after.trim());
        let mut show_cmd = build_read_only_git_command(repo_root, &["show", &spec]);
        let Ok(show_out) = show_cmd.output() else {
            continue;
        };
        if !show_out.status.success() || show_out.stdout.len() > MAXIMUM_CANDIDATE_BYTES {
            continue;
        }
        let Ok(source) = std::str::from_utf8(&show_out.stdout) else {
            continue;
        };
        if let Some(extracted) = split_inline_rust_cfg_test_mod(source)
            && extracted
                .modules
                .iter()
                .any(|m| !crate::cargo_verify::extract_rust_test_names(&m.body).is_empty())
        {
            inline_candidates.push(rel);
        }
    }
    Ok(inline_candidates)
}

fn verify_no_symlink_components(base: &Path, rel: &str) -> Result<(), String> {
    let mut cur = base.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if assertledger_engine::scan::is_symlink_or_reparse_dir(&meta) {
                    return Err("GIT_REGRESSION_OUTPUT_SYMLINK_FORBIDDEN".to_string());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("GIT_REGRESSION_OUTPUT_INVALID".to_string()),
        }
    }
    Ok(())
}

fn is_managed_check_output_filename(name: &str) -> bool {
    matches!(
        name,
        "executed-request.json" | "summary.md" | "manifest.json" | "report.html"
    ) || (name.starts_with(".manifest-") && name.ends_with(".tmp"))
}

fn validate_managed_output_dir_for_overwrite(out_target: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(out_target)
        .map_err(|_| "GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED".to_string())?;
    if assertledger_engine::scan::is_symlink_or_reparse_dir(&meta) || !meta.file_type().is_dir() {
        return Err("GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED".to_string());
    }
    let entries = std::fs::read_dir(out_target)
        .map_err(|_| "GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED".to_string())?;
    let mut entry_count = 0usize;
    let mut has_manifest = false;
    for entry in entries {
        let entry = entry.map_err(|_| "GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED".to_string())?;
        let emeta = std::fs::symlink_metadata(entry.path())
            .map_err(|_| "GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED".to_string())?;
        if assertledger_engine::scan::is_symlink_or_reparse_dir(&emeta)
            || !emeta.file_type().is_file()
        {
            return Err("GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED".to_string());
        }
        let Some(name) = entry.file_name().to_str().map(String::from) else {
            return Err("GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED".to_string());
        };
        if !is_managed_check_output_filename(&name) {
            return Err("GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED".to_string());
        }
        if name == "manifest.json" {
            has_manifest = true;
        }
        entry_count += 1;
    }
    if entry_count > 0 {
        if !has_manifest {
            return Err("GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED".to_string());
        }
        let manifest_path = out_target.join("manifest.json");
        let manifest_meta = std::fs::symlink_metadata(&manifest_path)
            .map_err(|_| "GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED".to_string())?;
        if assertledger_engine::scan::is_symlink_or_reparse_dir(&manifest_meta)
            || !manifest_meta.file_type().is_file()
            || manifest_meta.len() > 16 * 1024 * 1024
        {
            return Err("GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED".to_string());
        }
        let raw = std::fs::read_to_string(&manifest_path)
            .map_err(|_| "GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED".to_string())?;
        let parsed: Value = serde_json::from_str(&raw)
            .map_err(|_| "GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED".to_string())?;
        if assertledger_core::contracts::parsers::manifest::parse_versioned_evidence_manifest(
            &parsed,
        )
        .is_err()
        {
            return Err("GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED".to_string());
        }
    }
    Ok(())
}

fn sync_verified_last_manifest(repository: &Path, manifest_text: &str, seq: u64) {
    let al_dir = repository.join(".assertledger");
    if let Ok(meta) = std::fs::symlink_metadata(&al_dir) {
        if assertledger_engine::scan::is_symlink_or_reparse_dir(&meta) || !meta.file_type().is_dir()
        {
            return;
        }
    } else if std::fs::create_dir(&al_dir).is_err() {
        return;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&al_dir)
        && (assertledger_engine::scan::is_symlink_or_reparse_dir(&meta)
            || !meta.file_type().is_dir())
    {
        return;
    }
    let last_path = al_dir.join("last-manifest.json");
    if let Ok(meta) = std::fs::symlink_metadata(&last_path)
        && (assertledger_engine::scan::is_symlink_or_reparse_dir(&meta)
            || !meta.file_type().is_file())
    {
        return;
    }
    let tmp_path = al_dir.join(format!(".last-manifest-{}-{seq}.tmp", std::process::id()));
    if std::fs::write(&tmp_path, manifest_text).is_ok()
        && std::fs::rename(&tmp_path, &last_path).is_err()
    {
        let _ = std::fs::remove_file(&tmp_path);
    }
}

pub async fn qualify_git_regression(options: &GitRegressionOptions) -> Result<Value, String> {
    qualify(
        options,
        "trusted-local",
        GitRegressionExecOptions::default(),
    )
    .await
}

pub async fn qualify_git_regression_v2(options: &GitRegressionOptions) -> Result<Value, String> {
    qualify(options, "container", GitRegressionExecOptions::default()).await
}

pub async fn qualify_git_regression_with_exec(
    options: &GitRegressionOptions,
    exec: GitRegressionExecOptions,
) -> Result<Value, String> {
    qualify(options, "trusted-local", exec).await
}

pub async fn qualify_git_regression_v2_with_exec(
    options: &GitRegressionOptions,
    exec: GitRegressionExecOptions,
) -> Result<Value, String> {
    qualify(options, "container", exec).await
}

struct InlineRustPlan {
    candidate_files: Vec<(String, String)>,
    reference_host: String,
    target_host: String,
    neutral_host: String,
}

fn plan_inline_rust_modules(
    is_cargo_test: bool,
    candidate_contents: &[(String, String)],
    revisions: &[ResolvedRevision; 3],
) -> Result<IndexMap<String, InlineRustPlan>, String> {
    let [reference, target, neutral] = revisions;
    let mut inline_rust_plans = IndexMap::new();
    let mut generated_keys = HashSet::new();
    for (file_index, (test, candidate_content)) in candidate_contents.iter().enumerate() {
        if !(is_cargo_test && is_rust_src_file(test) && target.entries.contains_key(test)) {
            continue;
        }
        let extracted = split_inline_rust_cfg_test_mod(candidate_content)
            .ok_or_else(|| "GIT_RUST_INLINE_CFG_TEST_NOT_FOUND".to_string())?;
        let has_any_test = extracted
            .modules
            .iter()
            .any(|m| !crate::cargo_verify::extract_rust_test_names(&m.body).is_empty());
        if !has_any_test {
            return Err("GIT_RUST_INLINE_CFG_TEST_NOT_FOUND".to_string());
        }
        let target_entry = target
            .entries
            .get(test)
            .ok_or_else(|| "GIT_WORLD_OVERLAY_UNSUPPORTED".to_string())?;
        let neutral_entry = neutral
            .entries
            .get(test)
            .ok_or_else(|| "GIT_WORLD_OVERLAY_UNSUPPORTED".to_string())?;
        let target_raw = require_utf8_entry(
            target_entry,
            MAXIMUM_OVERLAY_BYTES,
            "GIT_WORLD_OVERLAY_UNSUPPORTED",
        )?;
        let neutral_raw = require_utf8_entry(
            neutral_entry,
            MAXIMUM_OVERLAY_BYTES,
            "GIT_WORLD_OVERLAY_UNSUPPORTED",
        )?;
        let target_mod_idents: HashSet<String> = split_inline_rust_cfg_test_mod(&target_raw)
            .map(|e| e.modules.into_iter().map(|m| m.mod_ident).collect())
            .unwrap_or_default();
        let neutral_mod_idents: HashSet<String> = split_inline_rust_cfg_test_mod(&neutral_raw)
            .map(|e| e.modules.into_iter().map(|m| m.mod_ident).collect())
            .unwrap_or_default();
        let modules_to_stage: Vec<InlineRustModuleSpec> = extracted
            .modules
            .into_iter()
            .filter(|m| {
                !crate::cargo_verify::extract_rust_test_names(&m.body).is_empty()
                    || !target_mod_idents.contains(&m.mod_ident)
                    || !neutral_mod_idents.contains(&m.mod_ident)
            })
            .collect();
        let total_mods = modules_to_stage.len();
        let ref_paths: HashSet<String> = reference.entries.keys().cloned().collect();
        let mut candidate_files: Vec<(String, String)> = Vec::with_capacity(total_mods);
        let mut decls: Vec<InlineRustHostModuleDecl> = Vec::with_capacity(total_mods);
        let mut total_cand_bytes = 0usize;
        for (idx, module) in modules_to_stage.into_iter().enumerate() {
            let (mut cand_raw, mut path_attr) =
                inline_rust_candidate_spec(test, idx, total_mods)
                    .ok_or_else(|| "GIT_RUST_INLINE_CFG_TEST_NOT_FOUND".to_string())?;
            if generated_keys.contains(&portable_path_key(&cand_raw)?) {
                cand_raw = format!("{}__file_{file_index}.rs", cand_raw.trim_end_matches(".rs"));
                path_attr = format!(
                    "{}__file_{file_index}.rs",
                    path_attr.trim_end_matches(".rs")
                );
            }
            let candidate_path = assert_safe_relative_path(&cand_raw, &[".".to_string()])?;
            let cand_key = portable_path_key(&candidate_path)?;
            if !generated_keys.insert(cand_key) {
                return Err("GIT_RUST_INLINE_CANDIDATE_PATH_CONFLICT".to_string());
            }
            for rev in revisions {
                for existing in rev.entries.keys() {
                    if file_paths_conflict(existing, &candidate_path)? {
                        return Err("GIT_RUST_INLINE_CANDIDATE_PATH_CONFLICT".to_string());
                    }
                }
            }
            let rewritten_body = rewrite_inline_rust_out_of_line_child_mods(
                &module.body,
                test,
                &module.mod_ident,
                &ref_paths,
            );
            total_cand_bytes = total_cand_bytes.saturating_add(rewritten_body.len());
            if total_cand_bytes > MAXIMUM_CANDIDATE_BYTES {
                return Err("GIT_REGRESSION_CANDIDATE_BUDGET_EXCEEDED".to_string());
            }
            candidate_files.push((candidate_path, rewritten_body));
            decls.push(InlineRustHostModuleDecl {
                visibility: module.visibility,
                mod_ident: module.mod_ident,
                path_attr,
                preserved_attrs: module.preserved_attrs,
            });
        }
        let reference_host = build_inline_rust_host_source(candidate_content, &decls);
        let target_host = build_inline_rust_host_source(&target_raw, &decls);
        let neutral_host = build_inline_rust_host_source(&neutral_raw, &decls);
        if target_host.len() > MAXIMUM_OVERLAY_BYTES || neutral_host.len() > MAXIMUM_OVERLAY_BYTES {
            return Err("GIT_WORLD_OVERLAY_BUDGET_EXCEEDED".to_string());
        }
        inline_rust_plans.insert(
            test.clone(),
            InlineRustPlan {
                candidate_files,
                reference_host,
                target_host,
                neutral_host,
            },
        );
    }
    Ok(inline_rust_plans)
}

#[allow(clippy::too_many_arguments)]
fn validate_topology_changed_overlays(
    request: &Value,
    revisions: &[ResolvedRevision; 3],
    world_files: [&Vec<Value>; 3],
    snapshot_entries: &IndexMap<&str, &GitTreeEntry>,
    inline_rust_plans: &IndexMap<String, InlineRustPlan>,
    effective_candidate_roots: &[String],
    is_cargo_test: bool,
    total_written: usize,
) -> Result<(), String> {
    let excludes = crate::verify::campaign_excludes(request, &[])?;
    let mut bytes = 0usize;
    for (rev, files) in revisions.iter().zip(world_files) {
        let mut world_bytes = total_written;
        if files.len() > 1_000 {
            return Err("GIT_WORLD_OVERLAY_BUDGET_EXCEEDED".to_string());
        }
        let mut package_relative = HashSet::new();
        if is_cargo_test {
            for candidate in effective_candidate_roots {
                if let Some(manifest) = nearest_manifest_in_revision(&rev.entries, candidate)
                    && let Some(prefix) = manifest.strip_suffix("/Cargo.toml")
                    && let Some(rel) = candidate
                        .strip_prefix(prefix)
                        .and_then(|s| s.strip_prefix('/'))
                {
                    package_relative.insert(portable_path_key(rel)?);
                }
            }
        }
        for file in files {
            let path = file
                .get("path")
                .and_then(Value::as_str)
                .ok_or("GIT_WORLD_OVERLAY_UNSUPPORTED")?;
            let content = file
                .get("content")
                .and_then(Value::as_str)
                .ok_or("GIT_WORLD_OVERLAY_UNSUPPORTED")?;
            let key = portable_path_key(path)?;
            if !snapshot_entries.contains_key(path) && package_relative.contains(&key) {
                return Err("GIT_PATH_TOPOLOGY_COLLISION".to_string());
            }
            if path.chars().count() > 512
                || content.contains('\0')
                || key.split('/').any(|part| excludes.contains(part))
            {
                return Err("GIT_WORLD_OVERLAY_UNSUPPORTED".to_string());
            }
            bytes = bytes.saturating_add(content.len());
            let replaced = snapshot_entries
                .get(path)
                .and_then(|entry| entry.bytes.as_ref().map(Vec::len))
                .or_else(|| inline_rust_plans.get(path).map(|p| p.reference_host.len()))
                .unwrap_or(0);
            world_bytes = world_bytes
                .saturating_sub(replaced)
                .saturating_add(content.len());
        }
        if world_bytes > MAXIMUM_REPOSITORY_BYTES {
            return Err("GIT_REPOSITORY_BYTES_BUDGET_EXCEEDED".to_string());
        }
    }
    if bytes > MAXIMUM_OVERLAY_BYTES {
        return Err("GIT_WORLD_OVERLAY_BUDGET_EXCEEDED".to_string());
    }
    Ok(())
}

fn validate_control_observations(
    source_manifest: &Value,
    campaign_diagnostics: &[String],
    required_attempts: u64,
) -> Result<(), String> {
    let observations = source_manifest
        .get("observations")
        .and_then(Value::as_array)
        .ok_or_else(|| "GIT_BASE_TESTS_NOT_DISCOVERED".to_string())?;
    for wid in ["fixed", "known-bug", "neutral"] {
        let matching: Vec<&Value> = observations
            .iter()
            .filter(|o| {
                o.get("candidateId").is_some_and(Value::is_null)
                    && o.get("worldId").and_then(Value::as_str) == Some(wid)
            })
            .collect();
        let mut seen_attempts = HashSet::new();
        let valid = matching.len() == required_attempts as usize
            && matching.iter().all(|o| {
                let attempt = o.get("attempt").and_then(Value::as_u64).unwrap_or(0);
                o.get("outcome").and_then(Value::as_str) == Some("PASS")
                    && o.get("testsDiscovered")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        >= 1
                    && (1..=required_attempts).contains(&attempt)
                    && seen_attempts.insert(attempt)
            });
        if !valid {
            let summary = matching
                .iter()
                .map(|o| {
                    format!(
                        "{}(tests={})",
                        o.get("outcome")
                            .and_then(Value::as_str)
                            .unwrap_or("UNKNOWN"),
                        o.get("testsDiscovered")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            let control_prefix = format!("control:{wid}:");
            let diag_hint = campaign_diagnostics
                .iter()
                .find(|d| d.starts_with(&control_prefix))
                .or_else(|| campaign_diagnostics.first())
                .map(|d| d.replace(['\r', '\n'], " "))
                .map(|d| d.chars().take(200).collect::<String>());
            let detail = match diag_hint {
                Some(hint) if !hint.is_empty() => format!(
                    "GIT_BASE_TESTS_NOT_DISCOVERED: control world '{wid}' failed [{summary}] ({hint})"
                ),
                _ => format!(
                    "GIT_BASE_TESTS_NOT_DISCOVERED: control world '{wid}' failed [{summary}]"
                ),
            };
            return Err(detail);
        }
    }
    Ok(())
}

struct GitRegressionLimitationContext<'a> {
    adapter: &'a str,
    inferred_cargo_package: Option<&'a str>,
    neutral_repeats_reference: bool,
    project_neutral_onto_after: bool,
    required_attempts: u64,
}

fn append_git_regression_limitations(
    source_manifest: &mut Value,
    ctx: &GitRegressionLimitationContext<'_>,
) {
    let Some(lims) = source_manifest
        .get_mut("limitations")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    lims.push(Value::String(
        "Git regression qualification covers committed revisions only; dirty checkout content is ignored."
            .to_string(),
    ));
    lims.push(Value::String(match ctx.adapter {
        "cargo-test" => {
            "Git regression qualification used the native Cargo test adapter on committed revisions."
                .to_string()
        }
        "vitest" => {
            "Git regression qualification used the native Vitest adapter on committed revisions."
                .to_string()
        }
        "jest" => {
            "Git regression qualification used the native Jest adapter on committed revisions."
                .to_string()
        }
        "pytest" => {
            "Git regression qualification used the native pytest adapter on committed revisions."
                .to_string()
        }
        "bun-test" => {
            "Git regression qualification used the Bun test adapter on committed revisions with relative imports and no runtime dependencies."
                .to_string()
        }
        _ => {
            "The first Git slice supports node:test JavaScript with built-in and relative imports and no runtime dependencies."
                .to_string()
        }
    }));
    if let Some(inferred_pkg) = ctx.inferred_cargo_package {
        lims.push(Value::String(format!(
            "Cargo workspace package '{inferred_pkg}' was inferred from the selected test paths and sealed in adapter.package."
        )));
    }
    lims.push(Value::String(if ctx.project_neutral_onto_after {
        "The neutral control was auto-selected from a disjoint first-parent ancestor and projected onto the fixed revision (zero path overlap with before..after)."
            .to_string()
    } else if ctx.neutral_repeats_reference {
        "The neutral control repeats the fixed tree and provides no independent robustness evidence."
            .to_string()
    } else {
        "The operator supplied the neutral revision and reason; AssertLedger does not infer its independence."
            .to_string()
    }));
    if ctx.required_attempts < 2 {
        lims.push(Value::String(
            "Dev mode (requiredAttempts=1): fast local check, not release-sealed; re-run with --mode release (2 attempts) before pushing."
                .to_string(),
        ));
    }
    lims.push(Value::String(
        "Manifest integrity binds recorded Git provenance but replay does not independently authenticate Git objects or execution."
            .to_string(),
    ));
}

#[allow(clippy::too_many_arguments)]
fn write_git_regression_outputs(
    repository: &Path,
    out: &str,
    out_target: &Path,
    request: &Value,
    sealed: &Value,
    options: &GitRegressionOptions,
    tests: &[String],
    inline_rust_plans: &IndexMap<String, InlineRustPlan>,
    effective_candidate_roots: &[String],
    seq: u64,
    sync_last_manifest: bool,
) -> Result<(), String> {
    let mut summary_text = render_git_regression_summary(sealed, options)?;
    if tests.len() > 1 || !inline_rust_plans.is_empty() {
        summary_text.push_str("\nSelected candidate files:\n");
        for path in effective_candidate_roots {
            summary_text.push_str(&format!("- {path}\n"));
        }
    }

    verify_no_symlink_components(repository, out)?;
    let req_path = out_target.join("executed-request.json");
    let summary_path = out_target.join("summary.md");
    let manifest_path = out_target.join("manifest.json");
    for target_file in [&req_path, &summary_path, &manifest_path] {
        if let Ok(m) = std::fs::symlink_metadata(target_file)
            && (assertledger_engine::scan::is_symlink_or_reparse_dir(&m)
                || !m.file_type().is_file())
        {
            return Err("GIT_REGRESSION_OUTPUT_SYMLINK_FORBIDDEN".to_string());
        }
    }
    let req_text = format!("{}\n", canonicalize(request)?);
    let manifest_text = format!("{}\n", canonicalize(sealed)?);
    std::fs::write(&req_path, req_text).map_err(|e| e.to_string())?;
    std::fs::write(&summary_path, summary_text).map_err(|e| e.to_string())?;
    let pending = out_target.join(format!(".manifest-{seq}.tmp"));
    std::fs::write(&pending, &manifest_text).map_err(|e| e.to_string())?;
    std::fs::rename(&pending, &manifest_path).map_err(|e| e.to_string())?;
    if sync_last_manifest {
        sync_verified_last_manifest(repository, &manifest_text, seq);
    }
    Ok(())
}

struct ValidatedQualifyInputs {
    container_cfg: Option<ResolvedContainerCfg>,
    tests: Vec<String>,
    test: String,
    base_tests: Vec<String>,
    out: String,
    repository: PathBuf,
}

fn validate_qualify_inputs(
    options: &GitRegressionOptions,
    mode: &str,
    exec: &GitRegressionExecOptions,
) -> Result<ValidatedQualifyInputs, String> {
    if mode == "trusted-local" && options.container.is_some() {
        return Err("ISOLATION_MODE_CONFLICT".to_string());
    }
    if mode == "container" && options.allow_unsafe_execution {
        return Err("ISOLATION_MODE_CONFLICT".to_string());
    }
    if mode == "trusted-local" && !options.allow_unsafe_execution {
        return Err("GIT_REGRESSION_UNSAFE_EXECUTION_NOT_ALLOWED".to_string());
    }
    if let Some(ms) = exec.timeout_ms
        && !(1_000..=600_000).contains(&ms)
    {
        return Err("INVALID_TIMEOUT_MS".to_string());
    }
    if let Some(attempts) = exec.required_attempts
        && !matches!(attempts, 1 | 2)
    {
        return Err("INVALID_REQUIRED_ATTEMPTS".to_string());
    }

    let container_cfg = if mode == "container" {
        let cfg = options
            .container
            .as_ref()
            .ok_or_else(|| "CONTAINER_IMAGE_REFERENCE_INVALID".to_string())?;
        if !re_image_ref()?.is_match(&cfg.image) {
            return Err("CONTAINER_IMAGE_REFERENCE_INVALID".to_string());
        }
        let cmd = match &cfg.runtime_command {
            Some(c) => {
                let arr = Value::Array(c.iter().map(|s| Value::String(s.clone())).collect());
                Some(parse_container_runtime_command(&arr)?)
            }
            None => None,
        };
        let transport = match &cfg.transport {
            Some(t) => Some(parse_container_transport(&Value::String(t.clone()))?),
            None => None,
        };
        Some((cfg.image.clone(), cmd, transport))
    } else {
        None
    };

    let tests = validate_git_regression_test_paths(&options.test, &exec.extra_tests)?;
    let test = tests
        .first()
        .cloned()
        .ok_or_else(|| "GIT_REGRESSION_TEST_INVALID".to_string())?;
    let base_tests = validate_git_regression_base_test_paths(&tests, &options.base_tests)?;
    let out = assert_safe_relative_path(&options.out, &[".".to_string()])?;
    for seg in out.split('/') {
        if portable_path_key(seg)? == ".git" {
            return Err("GIT_REGRESSION_OUTPUT_METADATA_FORBIDDEN".to_string());
        }
    }
    if options.neutral_reason.trim().is_empty()
        || options.neutral_reason.encode_utf16().count() > 256
        || options
            .neutral_reason
            .chars()
            .any(|c| (c as u32) < 32 || ((c as u32) >= 127 && (c as u32) <= 159))
    {
        return Err("GIT_REGRESSION_NEUTRAL_REASON_INVALID".to_string());
    }

    let repository = match node_realpath(Path::new(&options.repository)) {
        Ok(path) => path,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let requested = Path::new(&options.repository);
            let resolved = if requested.is_absolute() {
                requested.to_path_buf()
            } else {
                std::env::current_dir()
                    .map(|cwd| cwd.join(requested))
                    .unwrap_or_else(|_| requested.to_path_buf())
            };
            return Err(format!(
                "ENOENT: no such file or directory, realpath '{}'",
                resolved.display()
            ));
        }
        Err(_) => return Err("GIT_REPOSITORY_INVALID".to_string()),
    };
    if !std::fs::metadata(&repository)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return Err("GIT_REPOSITORY_INVALID".to_string());
    }

    Ok(ValidatedQualifyInputs {
        container_cfg,
        tests,
        test,
        base_tests,
        out,
        repository,
    })
}

fn write_inline_rust_snapshot_hosts(
    snapshot: &Path,
    inline_rust_plans: &IndexMap<String, InlineRustPlan>,
    total_written: &mut usize,
) -> Result<(), String> {
    for (test, plan) in inline_rust_plans {
        *total_written = total_written.saturating_add(plan.reference_host.len());
        if *total_written > MAXIMUM_REPOSITORY_BYTES {
            return Err("GIT_REPOSITORY_BYTES_BUDGET_EXCEEDED".to_string());
        }
        let host_path = snapshot.join(test);
        if let Some(parent) = host_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut hf = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&host_path)
            .map_err(|e| e.to_string())?;
        hf.write_all(plan.reference_host.as_bytes())
            .map_err(|e| e.to_string())?;

        for (cand_path, _) in &plan.candidate_files {
            let empty_cand_path = snapshot.join(cand_path);
            if let Some(parent) = empty_cand_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let _cf = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&empty_cand_path)
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn append_inline_rust_world_overlays(
    inline_rust_plans: &IndexMap<String, InlineRustPlan>,
    known_bug_files: &mut Vec<Value>,
    neutral_files: &mut Vec<Value>,
) -> Result<(), String> {
    for (test, plan) in inline_rust_plans {
        if plan.target_host != plan.reference_host {
            let current_bytes: usize = known_bug_files
                .iter()
                .filter_map(|v| v.get("content").and_then(Value::as_str).map(str::len))
                .sum();
            if current_bytes.saturating_add(plan.target_host.len()) > MAXIMUM_OVERLAY_BYTES {
                return Err("GIT_WORLD_OVERLAY_BUDGET_EXCEEDED".to_string());
            }
            known_bug_files.push(json!({ "path": test, "content": plan.target_host }));
        }
        if plan.neutral_host != plan.reference_host {
            let current_bytes: usize = neutral_files
                .iter()
                .filter_map(|v| v.get("content").and_then(Value::as_str).map(str::len))
                .sum();
            if current_bytes.saturating_add(plan.neutral_host.len()) > MAXIMUM_OVERLAY_BYTES {
                return Err("GIT_WORLD_OVERLAY_BUDGET_EXCEEDED".to_string());
            }
            neutral_files.push(json!({ "path": test, "content": plan.neutral_host }));
        }
    }
    Ok(())
}

fn resolve_git_regression_pytest_executable(
    configured_pytest_exec: Option<&str>,
    is_container: bool,
) -> &str {
    if is_container {
        match configured_pytest_exec {
            Some("python" | "python3") | None => "python3",
            Some(other) => other,
        }
    } else if cfg!(windows) {
        match configured_pytest_exec {
            Some("python3") | None => "python",
            Some(other) => other,
        }
    } else {
        configured_pytest_exec.unwrap_or("python3")
    }
}

#[allow(clippy::too_many_arguments)]
fn build_git_regression_campaign_request(
    snapshot: &Path,
    adapter: &str,
    base_tests: &[String],
    cargo_base_test_names: &[String],
    effective_cargo_package: Option<&str>,
    configured_cargo_test_target: Option<&str>,
    configured_extra_args: Option<&[String]>,
    configured_vitest_config: Option<&str>,
    configured_pytest_exec: Option<&str>,
    container_cfg: Option<&ResolvedContainerCfg>,
    limits: &ContainerLimits,
    effective_candidate_roots: &[String],
    effective_candidate_files: &[Value],
    effective_timeout_ms: u64,
    required_attempts: u64,
    project_neutral_onto_after: bool,
    revisions: &[ResolvedRevision; 3],
    object_format: &str,
    neutral_reason: &str,
    fixed_files: &[Value],
    known_bug_files: &[Value],
    neutral_files: &[Value],
) -> Result<Value, String> {
    let [reference, target, neutral] = revisions;
    let is_cargo_test = adapter == "cargo-test";
    let is_vitest = adapter == "vitest";
    let is_jest = adapter == "jest";
    let is_bun_test = adapter == "bun-test";
    let is_pytest = adapter == "pytest";
    let is_container = container_cfg.is_some();

    let adapter_value = if is_cargo_test {
        let mut m = serde_json::Map::new();
        m.insert("kind".to_string(), json!("cargo-test"));
        m.insert("executable".to_string(), json!("cargo"));
        m.insert("baseTests".to_string(), json!(cargo_base_test_names));
        if let Some(pkg) = effective_cargo_package {
            m.insert("package".to_string(), json!(pkg));
        }
        if let Some(t) = configured_cargo_test_target {
            m.insert("testTarget".to_string(), json!(t));
        }
        if let Some(extra) = configured_extra_args {
            m.insert("extraArgs".to_string(), json!(extra));
        }
        Value::Object(m)
    } else if is_pytest {
        let py_exec =
            resolve_git_regression_pytest_executable(configured_pytest_exec, is_container);
        let mut m = serde_json::Map::new();
        m.insert("kind".to_string(), json!("pytest"));
        m.insert("executable".to_string(), json!(py_exec));
        m.insert("baseTestFiles".to_string(), json!(base_tests));
        if let Some(extra) = configured_extra_args {
            m.insert("extraArgs".to_string(), json!(extra));
        }
        Value::Object(m)
    } else if is_vitest || is_jest {
        let mut m = serde_json::Map::new();
        m.insert("kind".to_string(), json!(adapter));
        m.insert("executable".to_string(), json!(adapter));
        m.insert("baseTestFiles".to_string(), json!(base_tests));
        if let Some(cfg_path) = configured_vitest_config {
            m.insert("config".to_string(), json!(cfg_path));
        }
        Value::Object(m)
    } else if is_bun_test {
        json!({
            "kind": "bun-test",
            "executable": "bun",
            "baseTestFiles": base_tests,
        })
    } else {
        json!({
            "kind": "node-test",
            "executable": "node",
            "baseTestFiles": base_tests,
        })
    };

    let isolation_value = if let Some((img, _, _)) = container_cfg {
        json!({
            "kind": "container",
            "image": img,
            "environment": [],
            "limits": limits,
        })
    } else if is_cargo_test {
        json!({
            "kind": "trusted-local",
            "acknowledgedUnsafeExecution": true,
            "environmentAllowlist": [
                "PATH", "Path", "PATHEXT", "SystemRoot", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE", "CARGO_HOME", "RUSTUP_HOME"
            ],
        })
    } else if is_pytest {
        json!({
            "kind": "trusted-local",
            "acknowledgedUnsafeExecution": true,
            "environmentAllowlist": [
                "PATH", "Path", "PATHEXT", "SystemRoot", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE", "VIRTUAL_ENV", "PYTHONPATH"
            ],
        })
    } else if is_bun_test || is_vitest || is_jest {
        json!({
            "kind": "trusted-local",
            "acknowledgedUnsafeExecution": true,
            "environmentAllowlist": [
                "PATH", "Path", "PATHEXT", "SystemRoot", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE"
            ],
        })
    } else {
        json!({
            "kind": "trusted-local",
            "acknowledgedUnsafeExecution": true,
            "environmentAllowlist": ["PATH", "SystemRoot", "WINDIR", "TEMP", "TMP"],
        })
    };

    let repository_value = if is_pytest {
        json!({
            "root": snapshot.to_string_lossy(),
            "exclude": ["node_modules", ".git", ".testforge", ".assertledger", "target", ".venv", "__pycache__", ".pytest_cache"],
            "includeDependencies": false,
            "git": "excluded",
            "snapshot": "repository",
            "include": [],
        })
    } else if is_jest {
        json!({
            "root": snapshot.to_string_lossy(),
            "exclude": ["node_modules", ".git", ".testforge", ".assertledger", "target"],
            "includeDependencies": false,
            "git": "excluded",
            "snapshot": "repository",
            "include": [],
        })
    } else {
        json!({
            "root": snapshot.to_string_lossy(),
            "exclude": ["node_modules", ".git", ".testforge", ".assertledger", "target"],
        })
    };

    Ok(json!({
        "schemaVersion": if is_jest || is_pytest { "7.0.0" } else if is_cargo_test || is_vitest || (is_bun_test && is_container) { "6.0.0" } else if is_bun_test { "3.0.0" } else if is_container { "2.0.0" } else { "1.0.0" },
        "repository": repository_value,
        "adapter": adapter_value,
        "isolation": isolation_value,
        "candidateRoots": effective_candidate_roots,
        "budgets": {
            "maximumCandidates": 1,
            "maximumWorlds": 3,
            "maximumExecutions": 12,
            "maximumRepositoryFiles": MAXIMUM_REPOSITORY_FILES,
            "maximumRepositoryBytes": MAXIMUM_REPOSITORY_BYTES,
            "maximumWorldOverlayBytes": MAXIMUM_OVERLAY_BYTES,
            "maximumCandidateBytes": MAXIMUM_CANDIDATE_BYTES,
            "maximumTotalCandidateBytes": MAXIMUM_CANDIDATE_BYTES,
            "timeoutMsPerExecution": effective_timeout_ms,
            "maximumOutputBytes": if is_cargo_test { 262_144 } else { 65_536 },
        },
        "policy": {
            "policyVersion": "1.0.0",
            "requiredAttempts": required_attempts,
            "minimumTargetWeightPermille": 1_000,
            "maximumSelectedCandidates": 1,
            "acceptedTargetOutcomes": ["ASSERTION_FAILURE"],
        },
        "worlds": [
            {
                "id": "fixed",
                "kind": "REFERENCE",
                "required": true,
                "weight": 0,
                "provenance": build_provenance(
                    reference,
                    object_format,
                    "SELECTED_TEST_REMOVED_FOR_CONTROLS",
                    "fixed revision with selected test removed for controls",
                )?,
                "files": fixed_files,
            },
            {
                "id": "known-bug",
                "kind": "TARGET",
                "required": true,
                "weight": 1,
                "provenance": build_provenance(
                    target,
                    object_format,
                    "SELECTED_TEST_REMOVED_FOR_CONTROLS",
                    "known bug revision projected onto the fixed snapshot",
                )?,
                "files": known_bug_files,
            },
            {
                "id": "neutral",
                "kind": "NEUTRAL",
                "required": true,
                "weight": 0,
                "provenance": build_provenance(
                    neutral,
                    object_format,
                    if project_neutral_onto_after {
                        "DISJOINT_ANCESTOR_PROJECTED_ONTO_FIXED"
                    } else {
                        "SELECTED_TEST_REMOVED_FOR_CONTROLS"
                    },
                    neutral_reason,
                )?,
                "files": neutral_files,
            },
        ],
        "candidates": [
            {
                "id": "git-regression-candidate",
                "files": effective_candidate_files,
            },
        ],
    }))
}

fn configured_adapter_extra_args(
    configured_adapter_obj: Option<&Value>,
    adapter: &str,
) -> Option<Vec<String>> {
    if !matches!(adapter, "cargo-test" | "pytest") {
        return None;
    }
    configured_adapter_obj
        .filter(|a| a.get("kind").and_then(Value::as_str) == Some(adapter))
        .and_then(|a| a.get("extraArgs"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
}

fn configured_js_runner_config(
    configured_adapter_obj: Option<&Value>,
    adapter: &str,
) -> Option<String> {
    if !matches!(adapter, "vitest" | "jest") {
        return None;
    }
    configured_adapter_obj
        .filter(|a| a.get("kind").and_then(Value::as_str) == Some(adapter))
        .and_then(|a| a.get("config"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

#[allow(clippy::too_many_arguments)]
async fn execute_git_regression_in_snapshot(
    options: &GitRegressionOptions,
    exec: &GitRegressionExecOptions,
    inputs: &ValidatedQualifyInputs,
    revisions: &[ResolvedRevision; 3],
    object_format: &str,
    adapter: &str,
    configured_adapter_obj: Option<&Value>,
    snapshot_entries: &IndexMap<&str, &GitTreeEntry>,
    inline_rust_plans: &IndexMap<String, InlineRustPlan>,
    selected: &HashSet<&str>,
    topology_changed: bool,
    effective_candidate_roots: &[String],
    effective_candidate_files: &[Value],
    out_target: &Path,
    temp_root: &Path,
    snapshot: &Path,
    seq: u64,
) -> Result<Value, String> {
    let [reference, target, neutral] = revisions;
    let is_cargo_test = adapter == "cargo-test";
    let is_vitest = adapter == "vitest";
    let is_jest = adapter == "jest";
    let is_bun_test = adapter == "bun-test";
    let is_pytest = adapter == "pytest";

    let mut total_written = write_revision(snapshot_entries.values().copied(), snapshot)?;
    write_inline_rust_snapshot_hosts(snapshot, inline_rust_plans, &mut total_written)?;

    let configured_vitest_config = configured_js_runner_config(configured_adapter_obj, adapter);
    let configured_pytest_exec = configured_adapter_obj
        .filter(|a| a.get("kind").and_then(Value::as_str) == Some("pytest"))
        .and_then(|a| a.get("executable"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let configured_cargo_package = configured_adapter_obj
        .filter(|a| a.get("kind").and_then(Value::as_str) == Some("cargo-test"))
        .and_then(|a| a.get("package"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let configured_cargo_test_target = configured_adapter_obj
        .filter(|a| a.get("kind").and_then(Value::as_str) == Some("cargo-test"))
        .and_then(|a| a.get("testTarget"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let configured_extra_args = configured_adapter_extra_args(configured_adapter_obj, adapter);

    if !is_vitest
        && !is_jest
        && !is_bun_test
        && inputs
            .tests
            .iter()
            .any(|p| p.ends_with(".jsx") || p.ends_with(".tsx"))
    {
        return Err("GIT_REGRESSION_TEST_TYPE_UNSUPPORTED".to_string());
    }
    let mut cargo_base_test_names: Vec<String> = Vec::new();
    if is_cargo_test {
        for bt in &inputs.base_tests {
            if let Some(text) = reference
                .entries
                .get(bt)
                .and_then(|e| e.bytes.as_deref())
                .and_then(|b| std::str::from_utf8(b).ok())
            {
                for name in crate::cargo_verify::extract_rust_test_names(text) {
                    if !cargo_base_test_names.contains(&name) {
                        cargo_base_test_names.push(name);
                    }
                }
            }
        }
        if cargo_base_test_names.is_empty() {
            return Err("GIT_BASE_TESTS_NOT_DISCOVERED".to_string());
        }
    }

    let default_timeout_ms: u64 = if is_cargo_test {
        120_000
    } else if inputs.container_cfg.is_some() || is_vitest || is_jest || is_pytest {
        30_000
    } else {
        15_000
    };
    let effective_timeout_ms = exec.timeout_ms.unwrap_or(default_timeout_ms);
    let fixed_files = changed_files(snapshot_entries, reference, selected, topology_changed)?;
    let mut known_bug_files = changed_files(snapshot_entries, target, selected, topology_changed)?;
    let mut neutral_files = changed_files(snapshot_entries, neutral, selected, topology_changed)?;
    append_inline_rust_world_overlays(inline_rust_plans, &mut known_bug_files, &mut neutral_files)?;

    let mut limits = ContainerLimits::default();
    if is_cargo_test {
        limits.memory_bytes = 2_147_483_648;
        limits.temporary_directory_bytes = 268_435_456;
        limits.pids = 512;
    }
    let inferred_cargo_package: Option<String> = if is_cargo_test
        && configured_cargo_package.is_none()
        && configured_cargo_test_target.is_none()
        && !cargo_extra_args_forbid_package_inference(configured_extra_args.as_deref())
    {
        let mut selected_paths: Vec<String> = Vec::with_capacity(
            inputs.tests.len() + effective_candidate_roots.len() + inputs.base_tests.len(),
        );
        selected_paths.extend(inputs.tests.iter().cloned());
        selected_paths.extend(effective_candidate_roots.iter().cloned());
        selected_paths.extend(inputs.base_tests.iter().cloned());
        infer_cargo_workspace_package(
            snapshot,
            temp_root,
            reference,
            target,
            neutral,
            &selected_paths,
            inputs.container_cfg.as_ref(),
            &limits,
        )
        .await?
    } else {
        None
    };
    let effective_cargo_package = configured_cargo_package
        .as_deref()
        .or(inferred_cargo_package.as_deref());

    let required_attempts = exec.required_attempts.unwrap_or(2);
    let request = build_git_regression_campaign_request(
        snapshot,
        adapter,
        &inputs.base_tests,
        &cargo_base_test_names,
        effective_cargo_package,
        configured_cargo_test_target.as_deref(),
        configured_extra_args.as_deref(),
        configured_vitest_config.as_deref(),
        configured_pytest_exec.as_deref(),
        inputs.container_cfg.as_ref(),
        &limits,
        effective_candidate_roots,
        effective_candidate_files,
        effective_timeout_ms,
        required_attempts,
        exec.project_neutral_onto_after,
        revisions,
        object_format,
        &options.neutral_reason,
        &fixed_files,
        &known_bug_files,
        &neutral_files,
    )?;

    if topology_changed {
        validate_topology_changed_overlays(
            &request,
            revisions,
            [&fixed_files, &known_bug_files, &neutral_files],
            snapshot_entries,
            inline_rust_plans,
            effective_candidate_roots,
            is_cargo_test,
            total_written,
        )?;
    }

    let (rt_cmd, rt_transport) = match &inputs.container_cfg {
        Some((_, cmd, tr)) => (cmd.clone(), tr.clone()),
        None => (None, None),
    };
    let forbidden = vec![
        inputs.repository.to_string_lossy().into_owned(),
        out_target.to_string_lossy().into_owned(),
    ];
    let verify_opts = VerifyCampaignOptions {
        container_runtime_command: rt_cmd,
        container_transport: rt_transport,
        vitest_dependency_root: if is_vitest || is_jest || is_pytest {
            Some(inputs.repository.clone())
        } else {
            None
        },
    };
    let (mut source_manifest, campaign_diagnostics) = with_runtime_trace(&forbidden, || {
        verify_campaign_with_diagnostics(request.clone(), &verify_opts)
    })
    .await?;

    validate_control_observations(&source_manifest, &campaign_diagnostics, required_attempts)?;
    append_git_regression_limitations(
        &mut source_manifest,
        &GitRegressionLimitationContext {
            adapter,
            inferred_cargo_package: inferred_cargo_package.as_deref(),
            neutral_repeats_reference: !exec.project_neutral_onto_after
                && neutral.tree == reference.tree,
            project_neutral_onto_after: exec.project_neutral_onto_after,
            required_attempts,
        },
    );

    let sealed = seal_manifest_artifact_value(source_manifest)?;
    write_git_regression_outputs(
        &inputs.repository,
        &inputs.out,
        out_target,
        &request,
        &sealed,
        options,
        &inputs.tests,
        inline_rust_plans,
        effective_candidate_roots,
        seq,
        exec.sync_last_manifest,
    )?;
    Ok(sealed)
}

fn tree_diff_paths(a: &ResolvedRevision, b: &ResolvedRevision) -> Vec<String> {
    let mut paths = Vec::new();
    for (path, entry) in &a.entries {
        if b.entries.get(path).map(|e| e.oid.as_str()) != Some(entry.oid.as_str()) {
            paths.push(path.clone());
        }
    }
    for path in b.entries.keys() {
        if !a.entries.contains_key(path) {
            paths.push(path.clone());
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

fn project_disjoint_neutral_onto_reference(
    reference: &ResolvedRevision,
    target: &ResolvedRevision,
    neutral: &ResolvedRevision,
) -> Result<ResolvedRevision, String> {
    let before_after_paths = tree_diff_paths(target, reference);
    let n_before_paths = tree_diff_paths(neutral, target);
    if before_after_paths.is_empty() || n_before_paths.is_empty() {
        return Err("GIT_NEUTRAL_AUTO_NOT_FOUND".to_string());
    }
    let mut before_after_keys = HashSet::with_capacity(before_after_paths.len());
    for path in &before_after_paths {
        before_after_keys.insert(portable_path_key(path)?);
    }
    for path in &n_before_paths {
        if crate::git_regression_auto::is_forbidden_neutral_manifest_or_lockfile(path) {
            return Err("GIT_NEUTRAL_AUTO_NOT_FOUND".to_string());
        }
        let key = portable_path_key(path)?;
        if before_after_keys.contains(&key)
            || before_after_paths
                .iter()
                .any(|tp| file_paths_conflict(path, tp).unwrap_or(true))
        {
            return Err("GIT_NEUTRAL_AUTO_NOT_FOUND".to_string());
        }
    }

    let mut projected_entries = reference.entries.clone();
    for path in &n_before_paths {
        match neutral.entries.get(path) {
            Some(entry) => {
                projected_entries.insert(path.clone(), entry.clone());
            }
            None => {
                projected_entries.shift_remove(path);
            }
        }
    }
    Ok(ResolvedRevision {
        role: neutral.role,
        commit: neutral.commit.clone(),
        tree: neutral.tree.clone(),
        entries: projected_entries,
    })
}

async fn qualify(
    options: &GitRegressionOptions,
    mode: &str,
    exec: GitRegressionExecOptions,
) -> Result<Value, String> {
    let inputs = validate_qualify_inputs(options, mode, &exec)?;

    let mut budget = GitBudget::new();
    let object_format = repository_object_format(&inputs.repository, &mut budget).await?;

    let after_ref = options.after.as_deref().unwrap_or("HEAD");
    let reference = resolve_revision(
        &inputs.repository,
        after_ref,
        "reference",
        &object_format,
        &mut budget,
    )
    .await?;
    let target = resolve_revision(
        &inputs.repository,
        &options.before,
        "target",
        &object_format,
        &mut budget,
    )
    .await?;
    let neutral = resolve_revision(
        &inputs.repository,
        &options.neutral,
        "neutral",
        &object_format,
        &mut budget,
    )
    .await?;
    if target.tree == reference.tree {
        return Err("GIT_BEFORE_AFTER_IDENTICAL".to_string());
    }
    if run_git_text(
        &inputs.repository,
        &[
            "merge-base",
            "--is-ancestor",
            &target.commit,
            &reference.commit,
        ],
        &mut budget,
        IDENTITY_OUTPUT_LIMIT,
        None,
    )
    .await
    .is_err()
    {
        return Err("GIT_BEFORE_NOT_ANCESTOR_OF_AFTER".to_string());
    }

    if exec.project_neutral_onto_after {
        if neutral.tree == target.tree {
            return Err("GIT_NEUTRAL_AUTO_NOT_FOUND".to_string());
        }
        if run_git_text(
            &inputs.repository,
            &[
                "merge-base",
                "--is-ancestor",
                &neutral.commit,
                &target.commit,
            ],
            &mut budget,
            IDENTITY_OUTPUT_LIMIT,
            None,
        )
        .await
        .is_err()
        {
            return Err("GIT_NEUTRAL_AUTO_NOT_FOUND".to_string());
        }
    }

    let mut revisions = [reference, target, neutral];
    load_blobs(&inputs.repository, &mut revisions, &mut budget).await?;
    let revisions = if exec.project_neutral_onto_after {
        let [reference, target, neutral] = revisions;
        let projected_neutral =
            project_disjoint_neutral_onto_reference(&reference, &target, &neutral)?;
        [reference, target, projected_neutral]
    } else {
        revisions
    };
    validate_base_tests(&revisions, &inputs.base_tests)?;
    let is_cargo_test = inputs.test.ends_with(".rs");

    let [reference, target, neutral] = &revisions;
    let candidate_contents: Vec<(String, String)> = inputs
        .tests
        .iter()
        .map(|path| {
            let entry = reference
                .entries
                .get(path)
                .ok_or_else(|| "GIT_REGRESSION_TEST_MISSING_AT_AFTER".to_string())?;
            let content = require_utf8_entry(
                entry,
                MAXIMUM_CANDIDATE_BYTES,
                "GIT_REGRESSION_CANDIDATE_BUDGET_EXCEEDED",
            )?;
            Ok((path.clone(), content))
        })
        .collect::<Result<_, String>>()?;
    let inline_rust_plans =
        plan_inline_rust_modules(is_cargo_test, &candidate_contents, &revisions)?;

    let configured_adapter_obj = read_configured_git_regression_adapter(&inputs.repository);
    let configured_adapter = configured_adapter_obj
        .as_ref()
        .and_then(|a| a.get("kind"))
        .and_then(Value::as_str)
        .or_else(|| infer_unambiguous_jest_adapter_from_repo(&inputs.repository))
        .map(String::from);
    let mut base_contents: Vec<(String, String)> = Vec::with_capacity(inputs.base_tests.len());
    for path in &inputs.base_tests {
        let entry = reference
            .entries
            .get(path)
            .ok_or_else(|| "GIT_BASE_TESTS_NOT_DISCOVERED".to_string())?;
        let content = require_utf8_entry(
            entry,
            MAXIMUM_OVERLAY_BYTES,
            "GIT_WORLD_OVERLAY_UNSUPPORTED",
        )?;
        base_contents.push((path.clone(), content));
    }
    let adapter = resolve_git_regression_shared_adapter(
        candidate_contents
            .iter()
            .chain(base_contents.iter())
            .map(|(p, c)| (p.as_str(), c.as_str())),
        configured_adapter.as_deref(),
    )?;
    let allow_js_runtime_deps = matches!(adapter, "vitest" | "jest");
    let is_pytest = adapter == "pytest";

    let selected: HashSet<&str> = inputs.tests.iter().map(String::as_str).collect();
    let snapshot_entries: IndexMap<&str, &GitTreeEntry> = reference
        .entries
        .iter()
        .filter(|(path, _)| {
            !selected.contains(path.as_str())
                && target.entries.contains_key(*path)
                && neutral.entries.contains_key(*path)
        })
        .map(|(path, entry)| (path.as_str(), entry))
        .collect();
    let topology_changed = revisions.iter().any(|rev| {
        rev.entries
            .keys()
            .any(|p| !selected.contains(p.as_str()) && !snapshot_entries.contains_key(p.as_str()))
    });
    if !is_cargo_test && !is_pytest {
        assert_package_boundary(&revisions, allow_js_runtime_deps, topology_changed)?;
    }

    let mut effective_candidate_roots = Vec::new();
    let mut effective_candidate_files = Vec::new();
    let mut total_candidate_bytes = 0usize;
    for (path, content) in &candidate_contents {
        if let Some(plan) = inline_rust_plans.get(path) {
            for (candidate_path, body) in &plan.candidate_files {
                total_candidate_bytes = total_candidate_bytes.saturating_add(body.len());
                effective_candidate_roots.push(candidate_path.clone());
                effective_candidate_files.push(json!({ "path": candidate_path, "content": body }));
            }
        } else {
            if is_cargo_test && crate::cargo_verify::extract_rust_test_names(content).is_empty() {
                return Err("CARGO_CANDIDATE_TESTS_NOT_DISCOVERED".to_string());
            }
            total_candidate_bytes = total_candidate_bytes.saturating_add(content.len());
            effective_candidate_roots.push(path.clone());
            effective_candidate_files.push(json!({ "path": path, "content": content }));
        }
    }
    if total_candidate_bytes > MAXIMUM_CANDIDATE_BYTES {
        return Err("GIT_REGRESSION_CANDIDATE_BUDGET_EXCEEDED".to_string());
    }

    verify_no_symlink_components(&inputs.repository, &inputs.out)?;
    let out_target = inputs.repository.join(&inputs.out);
    let created_out_dir = if std::fs::symlink_metadata(&out_target).is_ok() {
        if !exec.overwrite {
            return Err("GIT_REGRESSION_OUTPUT_EXISTS".to_string());
        }
        validate_managed_output_dir_for_overwrite(&out_target)?;
        false
    } else {
        if let Some(parent) = out_target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        verify_no_symlink_components(&inputs.repository, &inputs.out)?;
        std::fs::create_dir(&out_target).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                "GIT_REGRESSION_OUTPUT_EXISTS".to_string()
            } else {
                e.to_string()
            }
        })?;
        true
    };

    let seq = GIT_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_root = std::env::temp_dir().join(format!(
        "assertledger-git-regression-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir(&temp_root).map_err(|e| e.to_string())?;
    let snapshot = temp_root.join("repository");
    std::fs::create_dir(&snapshot).map_err(|e| e.to_string())?;

    let result = execute_git_regression_in_snapshot(
        options,
        &exec,
        &inputs,
        &revisions,
        &object_format,
        adapter,
        configured_adapter_obj.as_ref(),
        &snapshot_entries,
        &inline_rust_plans,
        &selected,
        topology_changed,
        &effective_candidate_roots,
        &effective_candidate_files,
        &out_target,
        &temp_root,
        &snapshot,
        seq,
    )
    .await;

    let _ = std::fs::remove_dir_all(&temp_root);
    if result.is_err() && created_out_dir {
        let _ = std::fs::remove_dir(&out_target);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_rust_candidate_path_handles_roots_and_submodules() {
        assert_eq!(
            inline_rust_candidate_path("src/lib.rs").as_deref(),
            Some("src/__assertledger_inline_cand.rs")
        );
        assert_eq!(
            inline_rust_candidate_path("src/main.rs").as_deref(),
            Some("src/__assertledger_inline_cand.rs")
        );
        assert_eq!(
            inline_rust_candidate_path("src/foo/mod.rs").as_deref(),
            Some("src/foo/__assertledger_inline_cand.rs")
        );
        // Submodule `src/calc.rs` stages in `src/` (same dir!) to preserve `include_str!` paths!
        assert_eq!(
            inline_rust_candidate_path("src/calc.rs").as_deref(),
            Some("src/__assertledger_inline_cand_calc.rs")
        );
        assert_eq!(
            inline_rust_candidate_path("crates/core/src/math/calc.rs").as_deref(),
            Some("crates/core/src/math/__assertledger_inline_cand_calc.rs")
        );
        assert_eq!(
            inline_rust_candidate_path("src/bin/tool.rs").as_deref(),
            Some("src/bin/tool/__assertledger_inline_cand.rs")
        );
    }

    fn decls_for_extracted(
        test_path: &str,
        extracted: &ExtractedInlineRustTests,
    ) -> Vec<InlineRustHostModuleDecl> {
        extracted
            .modules
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let (_, path_attr) =
                    inline_rust_candidate_spec(test_path, i, extracted.modules.len())
                        .expect("spec");
                InlineRustHostModuleDecl {
                    visibility: m.visibility.clone(),
                    mod_ident: m.mod_ident.clone(),
                    path_attr,
                    preserved_attrs: m.preserved_attrs.clone(),
                }
            })
            .collect()
    }

    #[test]
    fn split_inline_rust_cfg_test_mod_preserves_multiple_namespaces_and_attrs() {
        let src = r##"
pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

// #[cfg(test)] mod commented_out { #[test] fn nope() {} }
#[cfg(test)]
fn shared_helper() -> i32 { 42 }

#[cfg(test)]
#[allow(clippy::all)]
mod first {
    use super::*;

    #[test]
    fn smoke() {
        let s = "not a } brace";
        let r = r#"also } not a brace"#;
        /* nested /* } */ comment */
        assert_eq!(add(2, 2), 4);
        assert!(!s.is_empty() && !r.is_empty());
        assert_eq!(shared_helper(), 42);
    }
}

#[cfg(test)]
#[allow(dead_code)]
mod second {
    use super::*;

    #[test]
    fn smoke() {
        assert_eq!(add(1, 2), 3);
    }
}
"##;
        let extracted = split_inline_rust_cfg_test_mod(src).expect("should extract cfg(test) mods");
        assert!(extracted.stripped_source.contains("pub fn add"));
        assert!(extracted.stripped_source.contains("fn shared_helper()"));
        assert!(!extracted.stripped_source.contains("mod first"));
        assert!(!extracted.stripped_source.contains("mod second"));
        assert_eq!(extracted.modules.len(), 2);
        assert_eq!(
            extracted.modules[0].preserved_attrs,
            vec!["#[allow(clippy::all)]"]
        );
        assert_eq!(
            extracted.modules[1].preserved_attrs,
            vec!["#[allow(dead_code)]"]
        );

        let decls = decls_for_extracted("src/calc.rs", &extracted);
        let host = build_inline_rust_host_source(src, &decls);
        assert!(host.contains(
            "#[cfg(test)]\n#[allow(clippy::all)]\n#[path = \"__assertledger_inline_cand_calc__0.rs\"]\nmod first;"
        ));
        assert!(host.contains(
            "#[cfg(test)]\n#[allow(dead_code)]\n#[path = \"__assertledger_inline_cand_calc__1.rs\"]\nmod second;"
        ));
    }

    #[test]
    fn rewrite_inline_rust_out_of_line_child_mods_preserves_fixture_resolution() {
        let mut paths = HashSet::new();
        paths.insert("src/calc/tests/fixtures.rs".to_string());
        paths.insert("src/calc/tests/helpers/mod.rs".to_string());
        let body = "\n    mod fixtures;\n    pub(super) mod helpers;\n    #[path = \"custom.rs\"]\n    mod explicit;\n    #[path = \"../shared.rs\"]\n    mod parent_rel;\n";
        let rewritten =
            rewrite_inline_rust_out_of_line_child_mods(body, "src/calc.rs", "tests", &paths);
        assert!(rewritten.contains("#[path = \"calc/tests/fixtures.rs\"]\nmod fixtures;"));
        assert!(
            rewritten.contains("#[path = \"calc/tests/helpers/mod.rs\"]\npub(super) mod helpers;")
        );
        assert!(rewritten.contains("#[path = \"calc/tests/custom.rs\"]\n    mod explicit;"));
        assert!(rewritten.contains("#[path = \"calc/shared.rs\"]\n    mod parent_rel;"));
    }

    #[test]
    fn build_inline_rust_host_source_preserves_in_place_macro_order() {
        let src = concat!(
            "macro_rules! expected { () => { 1 }; }\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    #[test]\n",
            "    fn checks_first_macro() { assert_eq!(expected!(), 1); }\n",
            "}\n",
            "macro_rules! expected { () => { 2 }; }\n",
        );
        let decls = vec![InlineRustHostModuleDecl {
            visibility: String::new(),
            mod_ident: "tests".to_string(),
            path_attr: "__assertledger_inline_cand_calc.rs".to_string(),
            preserved_attrs: Vec::new(),
        }];
        let host = build_inline_rust_host_source(src, &decls);
        let first_macro = host.find("() => { 1 }").expect("first macro");
        let mod_decl = host.find("mod tests;").expect("mod tests decl");
        let second_macro = host.find("() => { 2 }").expect("second macro");
        assert!(
            first_macro < mod_decl && mod_decl < second_macro,
            "inline module replacement must stay in place before subsequent macro redefinitions: {host}"
        );
    }

    #[test]
    fn build_inline_rust_host_source_preserves_same_named_conditional_cfg_modules() {
        let src = concat!(
            "#[cfg(test)]\n",
            "#[cfg(not(unix))]\n",
            "mod tests {\n",
            "    #[test] fn non_unix_only() { assert!(true); }\n",
            "}\n\n",
            "#[cfg(test)]\n",
            "#[cfg(unix)]\n",
            "mod tests {\n",
            "    #[test] fn unix_only() { assert!(true); }\n",
            "}\n",
        );
        let extracted = split_inline_rust_cfg_test_mod(src).expect("extract both conditional mods");
        assert_eq!(extracted.modules.len(), 2);
        let decls = decls_for_extracted("src/calc.rs", &extracted);
        let host = build_inline_rust_host_source(src, &decls);
        assert!(host.contains(
            "#[cfg(test)]\n#[cfg(not(unix))]\n#[path = \"__assertledger_inline_cand_calc__0.rs\"]\nmod tests;"
        ));
        assert!(host.contains(
            "#[cfg(test)]\n#[cfg(unix)]\n#[path = \"__assertledger_inline_cand_calc__1.rs\"]\nmod tests;"
        ));
    }

    #[test]
    fn build_inline_rust_host_source_keeps_preexisting_helper_only_support_module_for_controls() {
        let src = concat!(
            "#[cfg(test)]\n",
            "pub(crate) mod support {\n",
            "    pub fn value() -> u32 { 1 }\n",
            "}\n\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    #[test]\n",
            "    fn uses_support() { assert_eq!(super::support::value(), 1); }\n",
            "}\n",
        );
        // Only `tests` is staged (pre-existing `support` is omitted from `decls`).
        let decls = vec![InlineRustHostModuleDecl {
            visibility: String::new(),
            mod_ident: "tests".to_string(),
            path_attr: "__assertledger_inline_cand.rs".to_string(),
            preserved_attrs: Vec::new(),
        }];
        let host = build_inline_rust_host_source(src, &decls);
        assert!(
            host.contains("pub(crate) mod support {\n    pub fn value() -> u32 { 1 }\n}"),
            "pre-existing helper-only #[cfg(test)] mod support must remain verbatim for controls: {host}"
        );
        assert!(host.contains("#[path = \"__assertledger_inline_cand.rs\"]\nmod tests;"));
    }

    #[test]
    fn cargo_extra_args_forbid_package_inference_detects_scoping_flags() {
        assert!(!cargo_extra_args_forbid_package_inference(None));
        assert!(!cargo_extra_args_forbid_package_inference(Some(&[
            "--locked".to_string(),
            "--offline".to_string(),
            "--jobs".to_string(),
            "2".to_string(),
        ])));
        for flag in [
            "-p",
            "-pfoo",
            "--package",
            "--package=foo",
            "--workspace",
            "--all",
            "--exclude",
            "--exclude=foo",
            "--manifest-path",
            "--manifest-path=a/Cargo.toml",
            "-F",
            "-Ffeat",
            "--features",
            "--features=feat",
            "--all-features",
            "--no-default-features",
            "--config",
            "--config=build.jobs=1",
            "-Z",
            "-Zunstable-options",
            "--lib",
            "--test",
            "--test=smoke",
            "--all-targets",
            "--doc",
        ] {
            assert!(
                cargo_extra_args_forbid_package_inference(Some(&[flag.to_string()])),
                "expected {flag} to disable automatic package inference"
            );
        }
    }

    #[test]
    fn extract_cargo_toml_package_name_handles_standard_and_dotted_forms() {
        assert_eq!(
            extract_cargo_toml_package_name(
                b"[package]\nname = \"assertledger-engine\" # inline comment\nversion = \"1.0.0\"\n"
            )
            .as_deref(),
            Some("assertledger-engine")
        );
        assert_eq!(
            extract_cargo_toml_package_name(
                b"[workspace.package]\nversion = \"1.0.0\"\n\n[ package ]\nname = 'pkg_a'\n"
            )
            .as_deref(),
            Some("pkg_a")
        );
        assert_eq!(
            extract_cargo_toml_package_name(b"package.name = \"dotted-pkg\"\n").as_deref(),
            Some("dotted-pkg")
        );
        assert_eq!(
            extract_cargo_toml_package_name(b"[package]\nname = \"escaped\\nname\"\n"),
            None
        );
        assert_eq!(
            extract_cargo_toml_package_name(b"[package]\nname = \"-bad\"\n"),
            None
        );
        assert_eq!(
            extract_cargo_toml_package_name(
                b"[package]\nname = \"ok\"\ndescription = \"\"\"\nmulti\n\"\"\"\n"
            ),
            None
        );
    }

    #[test]
    fn nearest_manifest_in_revision_resolves_nested_and_root_manifests() {
        let mut entries = IndexMap::new();
        for p in [
            "Cargo.toml",
            "crates/a/Cargo.toml",
            "crates/a/examples/isolated/Cargo.toml",
        ] {
            entries.insert(
                p.to_string(),
                GitTreeEntry {
                    path: p.to_string(),
                    mode: "100644".to_string(),
                    entry_type: "blob".to_string(),
                    oid: "0".repeat(40),
                    bytes: None,
                },
            );
        }
        assert_eq!(
            nearest_manifest_in_revision(&entries, "crates/a/tests/reg.rs").as_deref(),
            Some("crates/a/Cargo.toml")
        );
        assert_eq!(
            nearest_manifest_in_revision(&entries, "crates/a/examples/isolated/tests/t.rs")
                .as_deref(),
            Some("crates/a/examples/isolated/Cargo.toml")
        );
        assert_eq!(
            nearest_manifest_in_revision(&entries, "tests/root_test.rs").as_deref(),
            Some("Cargo.toml")
        );
    }

    #[test]
    fn configured_js_runner_config_stays_bound_to_resolved_adapter() {
        let vitest_cfg = json!({
            "kind": "vitest",
            "executable": "vitest",
            "config": "vitest.config.ts",
            "baseTestFiles": ["tests/base.test.ts"]
        });
        let jest_cfg = json!({
            "kind": "jest",
            "executable": "jest",
            "config": "jest.config.cjs",
            "baseTestFiles": ["tests/base.test.js"]
        });

        assert_eq!(
            configured_js_runner_config(Some(&vitest_cfg), "vitest").as_deref(),
            Some("vitest.config.ts")
        );
        assert_eq!(configured_js_runner_config(Some(&vitest_cfg), "jest"), None);
        assert_eq!(
            configured_js_runner_config(Some(&jest_cfg), "jest").as_deref(),
            Some("jest.config.cjs")
        );
        assert_eq!(configured_js_runner_config(Some(&jest_cfg), "vitest"), None);
        assert_eq!(
            configured_js_runner_config(Some(&jest_cfg), "node-test"),
            None
        );

        let cargo_cfg = json!({
            "kind": "cargo-test",
            "extraArgs": ["--release"]
        });
        let pytest_cfg = json!({
            "kind": "pytest",
            "extraArgs": ["-v", "--strict-markers"]
        });
        assert_eq!(
            configured_adapter_extra_args(Some(&cargo_cfg), "cargo-test"),
            Some(vec!["--release".to_string()])
        );
        assert_eq!(
            configured_adapter_extra_args(Some(&cargo_cfg), "pytest"),
            None
        );
        assert_eq!(
            configured_adapter_extra_args(Some(&pytest_cfg), "pytest"),
            Some(vec!["-v".to_string(), "--strict-markers".to_string()])
        );
        assert_eq!(
            configured_adapter_extra_args(Some(&pytest_cfg), "cargo-test"),
            None
        );
    }

    #[test]
    fn infer_unambiguous_jest_adapter_allows_bun_lockfile_and_rejects_competing_runners() {
        let base = std::env::temp_dir().join(format!(
            "assertledger-jest-infer-bun-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);

        // 1. Bun as package manager (`bun.lock` + non-test `bunfig.toml`) with Jest config & script -> `Some("jest")`
        let bun_pm_repo = base.join("bun-pm-jest");
        std::fs::create_dir_all(&bun_pm_repo).expect("mkdir bun_pm_repo");
        std::fs::write(bun_pm_repo.join("bun.lock"), "{}\n").expect("write bun.lock");
        std::fs::write(bun_pm_repo.join("bunfig.toml"), "[install]\nexact = true\n")
            .expect("write bunfig");
        std::fs::write(
            bun_pm_repo.join("jest.config.js"),
            "module.exports = { testEnvironment: 'node' };\n",
        )
        .expect("write jest.config.js");
        std::fs::write(
            bun_pm_repo.join("package.json"),
            r#"{"name":"bun-pm","devDependencies":{"jest":"^29.7.0"},"scripts":{"test":"jest"}}"#,
        )
        .expect("write package.json");
        assert_eq!(
            infer_unambiguous_jest_adapter_from_repo(&bun_pm_repo),
            Some("jest")
        );

        // 2. Competing `bunfig.toml` `[test]` section -> `None`
        let bun_test_cfg_repo = base.join("bun-test-cfg");
        std::fs::create_dir_all(&bun_test_cfg_repo).expect("mkdir bun_test_cfg_repo");
        std::fs::write(
            bun_test_cfg_repo.join("bunfig.toml"),
            "[test]\ntimeout = 5000\n",
        )
        .expect("write bunfig test");
        std::fs::write(
            bun_test_cfg_repo.join("package.json"),
            r#"{"name":"both","devDependencies":{"jest":"^29.7.0"}}"#,
        )
        .expect("write package.json");
        assert_eq!(
            infer_unambiguous_jest_adapter_from_repo(&bun_test_cfg_repo),
            None
        );

        // 3. Competing `scripts.test: "bun test"` -> `None`
        let bun_script_repo = base.join("bun-script");
        std::fs::create_dir_all(&bun_script_repo).expect("mkdir bun_script_repo");
        std::fs::write(
            bun_script_repo.join("package.json"),
            r#"{"name":"bun-test-script","devDependencies":{"jest":"^29.7.0"},"scripts":{"test":"bun test"}}"#,
        )
        .expect("write package.json");
        assert_eq!(
            infer_unambiguous_jest_adapter_from_repo(&bun_script_repo),
            None
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn validate_git_regression_test_paths_aligns_python_test_filenames() {
        for accepted in [
            "test.py",
            "testCalculator.py",
            "TestCalculator.py",
            "test_calc.py",
            "calc_test.py",
            "tests/spec.py",
        ] {
            assert!(
                validate_git_regression_test_paths(accepted, &[]).is_ok(),
                "expected check --test to accept {accepted}"
            );
        }
        for rejected in [
            "src/calc.py",
            "src/testimonial.py",
            "conftest.py",
            "tests/conftest.py",
            "tests/__init__.py",
            "setup.py",
        ] {
            assert_eq!(
                validate_git_regression_test_paths(rejected, &[]).unwrap_err(),
                "GIT_REGRESSION_TEST_TYPE_UNSUPPORTED",
                "expected check --test to reject {rejected}"
            );
        }
    }
}
