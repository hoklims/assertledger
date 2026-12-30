//! Live verification campaign execution (`src/engine/index.ts:verifyCampaign`).

use crate::bun_verify::execute_bun_test_observation_with_backend;
use crate::cargo_verify::{
    CargoVerifyConfig, PreRunCargoWorkspaceFacts, execute_cargo_test_observation_with_backend,
    extract_manifest_dir_from_extra_args, precompute_cargo_workspace_facts,
};
use crate::container::{
    ContainerBackend, ContainerExecution, prepare_container_backend, run_container_execution,
};
use crate::process::{ProcessInput, ProcessOutcome, ProcessResult, run_process};
use crate::vitest_verify::execute_vitest_observation_with_backend;
use assertledger_core::evidence::{decide_evidence, seal_manifest_artifact};
use assertledger_engine::adapters::bun_test_profile::bun_test_adapter_profile;
use assertledger_engine::adapters::node_test_profile::node_test_adapter_profile;
use assertledger_engine::adapters::node_test_reporter::NODE_TEST_REPORTER_SOURCE;
use assertledger_engine::adapters::node_test_runtime::parse_reporter_document;
use assertledger_engine::adapters::runtime_facts::{
    RUNTIME_FACTS_VERSION, RuntimeFacts, normalize_runtime_facts,
};
use assertledger_engine::common::{
    assert_safe_relative_path, compare_ordinal, node_realpath, normalize_relative_path,
    sha256_bytes, sha256_canonical,
};
use assertledger_engine::container::{
    CONTAINER_ASSET_DIRECTORY, CONTAINER_OUT_DIR, CONTAINER_REPORTER_FILE, CONTAINER_RESULT_FILE,
    ContainerAsset, ContainerIsolation, DEFAULT_CONTAINER_RUNTIME_COMMAND,
};
use assertledger_engine::engine::{effective_excludes, repository_inventory_digest, walk_files};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use url::Url;

const CONTROLLED_REPORT_MAXIMUM_BYTES: usize = 64 * 1024;
const DEFAULT_LOCAL_MAX_CONCURRENCY: usize = 4;
const DEFAULT_CONTAINER_MAX_CONCURRENCY: usize = 2;
const HARD_MAX_CONCURRENCY: usize = 16;
static CAMPAIGN_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default)]
pub struct VerifyCampaignOptions {
    pub container_runtime_command: Option<Vec<String>>,
    pub container_transport: Option<String>,
    pub vitest_dependency_root: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ObservationRecord {
    run_id: String,
    candidate_id: Option<String>,
    world_id: String,
    attempt: u64,
    outcome: String,
    tests_discovered: u64,
    candidate_tests_discovered: u64,
    attributed: bool,
    duration_ms: u64,
    exit_code: Option<i64>,
    stdout_digest: String,
    stderr_digest: String,
}

fn non_negative_exit_code(code: Option<i32>) -> Option<i64> {
    code.filter(|&c| c >= 0).map(i64::from)
}

fn environment_from_allowlist(allowlist: &[String]) -> IndexMap<String, String> {
    let mut env = IndexMap::new();
    for key in allowlist {
        if let Ok(val) = std::env::var(key) {
            env.insert(key.clone(), val);
        }
    }
    env
}

const IN_MEMORY_SNAPSHOT_MAX_BYTES: u64 = 64 * 1024 * 1024;
const WORKSPACE_WRITE_THREADS: usize = 4;
struct SnapshotEntry {
    rel: String,
    bytes: Vec<u8>,
    #[cfg(unix)]
    mode: u32,
}
type SnapshotBuffers = Vec<SnapshotEntry>;

fn copy_repository_files(
    src: &Path,
    dst: &Path,
    files: &[String],
    skip_paths: Option<&HashSet<String>>,
) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    let mut created_dirs: HashSet<PathBuf> = HashSet::new();
    created_dirs.insert(dst.to_path_buf());
    for rel in files {
        if skip_paths.is_some_and(|skip| skip.contains(rel)) {
            continue;
        }
        let from = src.join(rel);
        let to = dst.join(rel);
        if let Some(parent) = to.parent()
            && created_dirs.insert(parent.to_path_buf())
        {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::copy(&from, &to).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Loads all frozen snapshot files into memory once when total snapshot size is within
/// `IN_MEMORY_SNAPSHOT_MAX_BYTES`, enabling fast parallel materialization of independent,
/// writable run workspaces without sharing inodes with `snapshot_dir`.
fn load_snapshot_buffers(
    snapshot_dir: &Path,
    files: &[String],
    total_bytes: u64,
) -> Option<SnapshotBuffers> {
    if total_bytes > IN_MEMORY_SNAPSHOT_MAX_BYTES {
        return None;
    }
    let mut out = Vec::with_capacity(files.len());
    let mut loaded: u64 = 0;
    for rel in files {
        let path = snapshot_dir.join(rel);
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&path).ok()?.permissions().mode()
        };
        let bytes = std::fs::read(&path).ok()?;
        loaded = loaded.saturating_add(bytes.len() as u64);
        if loaded > IN_MEMORY_SNAPSHOT_MAX_BYTES {
            return None;
        }
        out.push(SnapshotEntry {
            rel: rel.clone(),
            bytes,
            #[cfg(unix)]
            mode,
        });
    }
    Some(out)
}

fn write_materialized_entry(to: &Path, entry: &SnapshotEntry) -> Result<(), String> {
    std::fs::write(to, &entry.bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(to, std::fs::Permissions::from_mode(entry.mode))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Materializes independent, writable copies of all non-skipped snapshot files into `dst`.
/// Uses `std::fs::write` from in-memory snapshot buffers across a small thread pool (avoiding
/// Windows `CopyFileExW` ACL/metadata copy overhead and repeated snapshot reads while never
/// sharing inodes with the frozen snapshot and preserving Unix file modes).
fn materialize_snapshot_buffers(
    buffers: &[SnapshotEntry],
    dst: &Path,
    skip_paths: Option<&HashSet<String>>,
) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    let mut created_dirs: HashSet<PathBuf> = HashSet::new();
    created_dirs.insert(dst.to_path_buf());
    let mut to_write: Vec<(PathBuf, &SnapshotEntry)> = Vec::with_capacity(buffers.len());
    for entry in buffers {
        if skip_paths.is_some_and(|skip| skip.contains(&entry.rel)) {
            continue;
        }
        let to = dst.join(&entry.rel);
        if let Some(parent) = to.parent()
            && created_dirs.insert(parent.to_path_buf())
        {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        to_write.push((to, entry));
    }
    if to_write.len() < 32 {
        for (to, entry) in to_write {
            write_materialized_entry(&to, entry)?;
        }
        return Ok(());
    }
    let workers = WORKSPACE_WRITE_THREADS.min(to_write.len());
    let chunk_size = to_write.len().div_ceil(workers);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for chunk in to_write.chunks(chunk_size) {
            handles.push(scope.spawn(move || -> Result<(), String> {
                for (to, entry) in chunk {
                    write_materialized_entry(to, entry)?;
                }
                Ok(())
            }));
        }
        for h in handles {
            match h.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => return Err(err),
                Err(_) => return Err("WORKSPACE_MATERIALIZE_THREAD_PANICKED".to_string()),
            }
        }
        Ok(())
    })
}

fn resolve_campaign_concurrency_with_override(
    is_container: bool,
    adapter_kind: &str,
    env_override: Option<&str>,
) -> usize {
    if let Some(raw) = env_override
        && let Ok(parsed) = raw.trim().parse::<usize>()
        && parsed >= 1
    {
        return parsed.min(HARD_MAX_CONCURRENCY);
    }
    // Cargo already parallelizes rustc across all CPU cores internally; running multiple
    // concurrent `cargo test` workspaces in parallel can saturate RAM/CPU on large crates
    // unless the operator explicitly opts in via ASSERTLEDGER_CONCURRENCY.
    if adapter_kind == "cargo-test" {
        return 1;
    }
    let cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(2);
    let cap = if is_container {
        DEFAULT_CONTAINER_MAX_CONCURRENCY
    } else {
        DEFAULT_LOCAL_MAX_CONCURRENCY
    };
    cpus.clamp(1, cap)
}

fn resolve_campaign_concurrency(is_container: bool, adapter_kind: &str) -> usize {
    let raw = std::env::var("ASSERTLEDGER_CONCURRENCY").ok();
    resolve_campaign_concurrency_with_override(is_container, adapter_kind, raw.as_deref())
}

const VERIFY_DEFAULT_HEAVY_EXCLUDES: &[&str] = &[
    ".assertledger",
    ".pytest_cache",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
    "target",
];

fn cargo_persistent_cache_disabled() -> bool {
    std::env::var("ASSERTLEDGER_CARGO_CACHE")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no" | "disable" | "disabled"
            )
        })
}

fn resolve_cargo_persistent_cache_root() -> Option<PathBuf> {
    if cargo_persistent_cache_disabled() {
        return None;
    }
    if let Ok(custom) = std::env::var("ASSERTLEDGER_CARGO_CACHE_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
        {
            return Some(
                PathBuf::from(local)
                    .join("AssertLedger")
                    .join("cargo-cache"),
            );
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
            && !xdg.trim().is_empty()
        {
            return Some(PathBuf::from(xdg).join("assertledger").join("cargo-cache"));
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return Some(
                PathBuf::from(home)
                    .join(".cache")
                    .join("assertledger")
                    .join("cargo-cache"),
            );
        }
    }
    Some(std::env::temp_dir().join("assertledger-cargo-cache"))
}

fn overlay_mutates_cargo_build_inputs(worlds: &[Value], candidates: &[Value]) -> bool {
    for owner in worlds.iter().chain(candidates.iter()) {
        let Some(files) = owner.get("files").and_then(Value::as_array) else {
            continue;
        };
        for f in files {
            let Some(raw) = f.get("path").and_then(Value::as_str) else {
                continue;
            };
            let norm = raw.replace('\\', "/").to_ascii_lowercase();
            let file_name = norm.rsplit('/').next().unwrap_or(norm.as_str());
            if matches!(file_name, "cargo.toml" | "cargo.lock" | "build.rs")
                || norm.ends_with("/.cargo/config")
                || norm.ends_with("/.cargo/config.toml")
                || norm == ".cargo/config"
                || norm == ".cargo/config.toml"
            {
                return true;
            }
        }
    }
    false
}

fn extract_raw_manifest_path_arg(extra_args: &[String]) -> Option<String> {
    let mut found: Option<String> = None;
    let mut i = 0usize;
    while i < extra_args.len() {
        let arg = extra_args[i].as_str();
        if arg == "--manifest-path" {
            if let Some(val) = extra_args.get(i + 1) {
                found = Some(val.clone());
                i += 2;
                continue;
            }
        } else if let Some(val) = arg.strip_prefix("--manifest-path=") {
            found = Some(val.to_string());
        }
        i += 1;
    }
    found
}

fn read_cargo_lock_for_root(root: &Path, extra_args: &[String]) -> Option<Vec<u8>> {
    let lock_path = match extract_manifest_dir_from_extra_args(extra_args, root) {
        Some(dir) => root.join(dir).join("Cargo.lock"),
        None => root.join("Cargo.lock"),
    };
    let meta = std::fs::symlink_metadata(&lock_path).ok()?;
    if assertledger_engine::scan::is_symlink_or_reparse_dir(&meta)
        || !meta.file_type().is_file()
        || meta.len() > 16 * 1024 * 1024
    {
        return None;
    }
    std::fs::read(&lock_path).ok()
}

fn compute_persistent_cargo_cache_key(
    lock_bytes: &[u8],
    rustc_vv: &str,
    cargo_package: Option<&str>,
    cargo_extra_args: &[String],
    env_map: &IndexMap<String, String>,
) -> String {
    let mut buf = Vec::with_capacity(lock_bytes.len() + rustc_vv.len() + 256);
    buf.extend_from_slice(b"assertledger-cargo-cache/v1\0");
    buf.extend_from_slice(lock_bytes);
    buf.push(0);
    buf.extend_from_slice(rustc_vv.as_bytes());
    buf.push(0);
    if let Some(pkg) = cargo_package {
        buf.extend_from_slice(pkg.as_bytes());
    }
    buf.push(0);
    for arg in cargo_extra_args {
        buf.extend_from_slice(arg.as_bytes());
        buf.push(0);
    }
    for env_key in [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_TARGET",
        "RUSTC_WRAPPER",
        "RUSTC",
        "CC",
        "CXX",
        "CFLAGS",
    ] {
        if let Some(val) = env_map.get(env_key) {
            buf.extend_from_slice(env_key.as_bytes());
            buf.push(b'=');
            buf.extend_from_slice(val.as_bytes());
            buf.push(0);
        }
    }
    let digest = sha256_bytes(&buf);
    digest
        .strip_prefix("sha256:")
        .unwrap_or(&digest)
        .chars()
        .take(24)
        .collect()
}

async fn resolve_workspace_member_packages(
    executable: &str,
    snapshot_dir: &Path,
    manifest_path_arg: Option<&str>,
    env_map: &IndexMap<String, String>,
) -> Option<Vec<String>> {
    let mut args = vec![
        "metadata".to_string(),
        "--no-deps".to_string(),
        "--format-version".to_string(),
        "1".to_string(),
        "--offline".to_string(),
    ];
    if let Some(mp) = manifest_path_arg {
        args.push("--manifest-path".to_string());
        args.push(mp.to_string());
    }
    let proc = run_process(ProcessInput {
        executable: executable.to_string(),
        args,
        cwd: snapshot_dir.to_string_lossy().into_owned(),
        environment: env_map.clone(),
        timeout_ms: 15_000,
        maximum_output_bytes: 16 * 1024 * 1024,
    })
    .await
    .ok()?;
    if proc.outcome != ProcessOutcome::Pass || proc.exit_code != Some(0) || proc.stdout.truncated {
        return None;
    }
    let json: Value = serde_json::from_str(&proc.stdout.text).ok()?;
    let packages = json.get("packages")?.as_array()?;
    let mut names: Vec<String> = Vec::new();
    for pkg in packages {
        if let Some(name) = pkg.get("name").and_then(Value::as_str)
            && !name.is_empty()
            && !names.iter().any(|existing| existing == name)
        {
            names.push(name.to_string());
        }
    }
    if names.is_empty() {
        None
    } else {
        names.sort();
        Some(names)
    }
}

/// Extracts the effective `cargo clean` profile/target scope flags from `cargo_extra_args` and
/// `env_map` so workspace-artifact purging targets the exact profile and target triple compiled by
/// `cargo test`. Returns `None` (disabling persistent cache reuse fail-closed) whenever `--config`
/// overrides are passed, since arbitrary `--config` flags may alter profile/target directories.
fn extract_cargo_clean_scope_args(
    extra_args: &[String],
    env_map: &IndexMap<String, String>,
) -> Option<Vec<String>> {
    let mut clean_args: Vec<String> = Vec::new();
    let mut has_explicit_target = false;
    let mut i = 0usize;
    while i < extra_args.len() {
        let arg = extra_args[i].as_str();
        if arg == "--config" || arg.starts_with("--config=") {
            return None;
        }
        if arg == "--release" || arg == "-r" {
            clean_args.push("--release".to_string());
        } else if arg == "--profile" {
            let val = extra_args.get(i + 1)?;
            clean_args.push("--profile".to_string());
            clean_args.push(val.clone());
            i += 2;
            continue;
        } else if let Some(val) = arg.strip_prefix("--profile=") {
            if val.is_empty() {
                return None;
            }
            clean_args.push("--profile".to_string());
            clean_args.push(val.to_string());
        } else if arg == "--target" {
            let val = extra_args.get(i + 1)?;
            clean_args.push("--target".to_string());
            clean_args.push(val.clone());
            has_explicit_target = true;
            i += 2;
            continue;
        } else if let Some(val) = arg.strip_prefix("--target=") {
            if val.is_empty() {
                return None;
            }
            clean_args.push("--target".to_string());
            clean_args.push(val.to_string());
            has_explicit_target = true;
        }
        i += 1;
    }
    if !has_explicit_target
        && let Some(triple) = env_map.get("CARGO_BUILD_TARGET")
        && !triple.trim().is_empty()
    {
        clean_args.push("--target".to_string());
        clean_args.push(triple.trim().to_string());
    }
    Some(clean_args)
}

fn repository_contains_cargo_config(files: &[String]) -> bool {
    files.iter().any(|rel| {
        let norm = rel.replace('\\', "/").to_ascii_lowercase();
        norm == ".cargo/config"
            || norm == ".cargo/config.toml"
            || norm.ends_with("/.cargo/config")
            || norm.ends_with("/.cargo/config.toml")
    })
}

/// Acquires a non-blocking, OS-kernel-enforced exclusive lock on `lock_path`.
/// The lock stays held for the exact lifetime of the returned `File` (regardless of how long an
/// observation runs) and is automatically released by the OS on drop or unexpected process crash.
fn try_acquire_slot_lock_file(lock_path: &Path) -> Option<std::fs::File> {
    if let Some(parent) = lock_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .ok()?;
    file.try_lock().ok()?;
    Some(file)
}

struct CargoPersistentCachePool {
    slot_dirs: Vec<PathBuf>,
    free_slots: Arc<std::sync::Mutex<Vec<usize>>>,
    workspace_packages: Vec<String>,
    manifest_path_arg: Option<String>,
    clean_scope_args: Vec<String>,
    executable: String,
}

struct CargoSlotLease {
    slot_idx: usize,
    target_dir: PathBuf,
    /// Held open for the duration of the lease so the OS kernel enforces exclusive ownership;
    /// never unlinked on drop so concurrent contenders cannot race on lock file creation.
    _lock_handle: std::fs::File,
    free_slots: Arc<std::sync::Mutex<Vec<usize>>>,
}

impl Drop for CargoSlotLease {
    fn drop(&mut self) {
        if let Ok(mut free) = self.free_slots.lock() {
            free.push(self.slot_idx);
        }
    }
}

impl CargoPersistentCachePool {
    fn try_lease_slot(&self, preferred_slot: Option<usize>) -> Option<CargoSlotLease> {
        let mut free = self.free_slots.lock().ok()?;
        let pick_pos = if let Some(pref) = preferred_slot {
            free.iter().position(|&idx| idx == pref)
        } else if !free.is_empty() {
            Some(0)
        } else {
            None
        }?;
        let slot_idx = free.remove(pick_pos);
        drop(free);
        let target_dir = self.slot_dirs[slot_idx].clone();
        let lock_path = target_dir.with_extension("lock");
        let Some(lock_handle) = try_acquire_slot_lock_file(&lock_path) else {
            if let Ok(mut free_back) = self.free_slots.lock() {
                free_back.push(slot_idx);
            }
            return None;
        };
        let _ = std::fs::create_dir_all(&target_dir);
        Some(CargoSlotLease {
            slot_idx,
            target_dir,
            _lock_handle: lock_handle,
            free_slots: Arc::clone(&self.free_slots),
        })
    }

    async fn clean_workspace_packages(
        &self,
        target_dir: &Path,
        cwd: &Path,
        env_map: &IndexMap<String, String>,
    ) -> bool {
        let mut args = vec!["clean".to_string()];
        if let Some(mp) = self.manifest_path_arg.as_deref() {
            args.push("--manifest-path".to_string());
            args.push(mp.to_string());
        }
        args.extend(self.clean_scope_args.iter().cloned());
        for pkg in &self.workspace_packages {
            args.push("-p".to_string());
            args.push(pkg.clone());
        }
        let mut env = env_map.clone();
        env.insert(
            "CARGO_TARGET_DIR".to_string(),
            target_dir.to_string_lossy().into_owned(),
        );
        run_process(ProcessInput {
            executable: self.executable.clone(),
            args,
            cwd: cwd.to_string_lossy().into_owned(),
            environment: env,
            timeout_ms: 60_000,
            maximum_output_bytes: 256 * 1024,
        })
        .await
        .ok()
        .is_some_and(|r| r.outcome == ProcessOutcome::Pass && r.exit_code == Some(0))
    }
}

fn path_matches_include(rel: &str, includes: &[String]) -> bool {
    let norm = rel.replace('\\', "/");
    includes.iter().any(|inc| {
        let clean = inc.replace('\\', "/").trim_end_matches('/').to_string();
        if clean.is_empty() {
            return true;
        }
        norm == clean || norm.starts_with(&format!("{clean}/"))
    })
}

fn path_may_enter_include(rel: &str, includes: &[String]) -> bool {
    let norm = rel.replace('\\', "/");
    includes.iter().any(|inc| {
        let clean = inc.replace('\\', "/").trim_end_matches('/').to_string();
        if clean.is_empty() {
            return true;
        }
        norm == clean
            || norm.starts_with(&format!("{clean}/"))
            || clean.starts_with(&format!("{norm}/"))
    })
}

/// Names a campaign leaves out of its repository snapshot: the request's own exclusions, the fixed
/// ones, and heavy directories that no declared path refers to.
pub(crate) fn campaign_excludes(
    request: &Value,
    repo_includes: &[String],
) -> Result<HashSet<String>, String> {
    let strings = |value: Option<&Value>| -> Vec<String> {
        value
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect()
    };
    let repo = request.get("repository");
    let declared_base_tests = strings(request.get("adapter").and_then(|a| a.get("baseTestFiles")));
    let declared_cand_roots = strings(request.get("candidateRoots"));
    let mut combined_excludes = strings(repo.and_then(|r| r.get("exclude")));
    for heavy in VERIFY_DEFAULT_HEAVY_EXCLUDES {
        if !is_referenced_by_paths(heavy, repo_includes)
            && !is_referenced_by_paths(heavy, &declared_base_tests)
            && !is_referenced_by_paths(heavy, &declared_cand_roots)
        {
            combined_excludes.push((*heavy).to_string());
        }
    }
    let mut excludes = effective_excludes(&combined_excludes)?;
    if repo.and_then(|r| r.get("includeDependencies")) == Some(&Value::Bool(true)) {
        excludes.remove("node_modules");
    }
    Ok(excludes)
}

pub(crate) fn is_referenced_by_paths(dir_name: &str, paths: &[String]) -> bool {
    paths.iter().any(|p| {
        p.replace('\\', "/")
            .split('/')
            .any(|seg| seg.eq_ignore_ascii_case(dir_name))
    })
}

fn collect_overlay_paths(world_files: &[Value], cand_files: &[Value]) -> HashSet<String> {
    let mut skip = HashSet::new();
    for overlay in world_files.iter().chain(cand_files.iter()) {
        if let Some(raw) = overlay.get("path").and_then(Value::as_str)
            && let Ok(safe) = normalize_relative_path(raw)
        {
            skip.insert(safe);
        }
    }
    skip
}

fn apply_overlay_files(workspace: &Path, overlays: &[Value]) -> Result<(), String> {
    for overlay in overlays {
        let p = overlay
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "INVALID_OVERLAY_PATH".to_string())?;
        let c = overlay
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| "INVALID_OVERLAY_CONTENT".to_string())?;
        let safe = normalize_relative_path(p)?;
        let target = workspace.join(&safe);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(&target, c.as_bytes()).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub async fn verify_campaign(
    request: Value,
    options: &VerifyCampaignOptions,
) -> Result<Value, String> {
    let (manifest, _diagnostics) = verify_campaign_with_diagnostics(request, options).await?;
    Ok(manifest)
}

pub async fn verify_campaign_with_diagnostics(
    request: Value,
    options: &VerifyCampaignOptions,
) -> Result<(Value, Vec<String>), String> {
    let schema_version = request
        .get("schemaVersion")
        .and_then(Value::as_str)
        .unwrap_or("1.0.0")
        .to_string();
    let iso = request
        .get("isolation")
        .and_then(Value::as_object)
        .ok_or_else(|| "INVALID_ISOLATION".to_string())?;
    let iso_kind = iso
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| "INVALID_ISOLATION".to_string())?;

    let mut container_backend: Option<ContainerBackend> = None;
    let mut container_runtime_cmd: Vec<String> = Vec::new();
    let allowlist: Vec<String> = match iso_kind {
        "trusted-local" | "windows-native" => {
            if iso
                .get("acknowledgedUnsafeExecution")
                .and_then(Value::as_bool)
                != Some(true)
            {
                return Err("UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED".to_string());
            }
            iso.get("environmentAllowlist")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default()
        }
        "container" => {
            let parsed_iso: ContainerIsolation = serde_json::from_value(Value::Object(iso.clone()))
                .map_err(|_| "INVALID_CONTAINER_ISOLATION".to_string())?;
            let cmd: Vec<String> = options
                .container_runtime_command
                .clone()
                .unwrap_or_else(|| {
                    DEFAULT_CONTAINER_RUNTIME_COMMAND
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect()
                });
            let cwd = std::env::current_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| ".".to_string());
            let backend = prepare_container_backend(&cmd, parsed_iso, &cwd).await?;
            let mut env_names: Vec<String> = backend
                .record
                .controls
                .environment
                .iter()
                .map(|v| v.name.clone())
                .collect();
            env_names.sort_by(|a, b| compare_ordinal(a, b));
            env_names.dedup();
            container_runtime_cmd = cmd;
            container_backend = Some(backend);
            env_names
        }
        _ => return Err("UNSUPPORTED_ISOLATION_KIND".to_string()),
    };

    let repo = request
        .get("repository")
        .and_then(Value::as_object)
        .ok_or_else(|| "INVALID_REPOSITORY".to_string())?;
    let raw_root = repo
        .get("root")
        .and_then(Value::as_str)
        .ok_or_else(|| "INVALID_REPOSITORY_ROOT".to_string())?;
    let root = node_realpath(Path::new(raw_root)).map_err(|e| e.to_string())?;
    let repo_includes: Vec<String> = if matches!(schema_version.as_str(), "5.0.0" | "6.0.0") {
        let mut inc: Vec<String> = repo
            .get("include")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        inc.sort_by(|a, b| compare_ordinal(a, b));
        inc.dedup();
        inc
    } else {
        Vec::new()
    };
    let excludes = campaign_excludes(&request, &repo_includes)?;
    let collect_links = matches!(schema_version.as_str(), "4.0.0" | "5.0.0" | "6.0.0");
    let include_enter_filter = |rel: &str| path_may_enter_include(rel, &repo_includes);
    let mut inventory = if repo_includes.is_empty() {
        walk_files(&root, &excludes, collect_links, None)?
    } else {
        walk_files(&root, &excludes, collect_links, Some(&include_enter_filter))?
    };
    if !repo_includes.is_empty() {
        inventory
            .files
            .retain(|rel| path_matches_include(rel, &repo_includes));
        // Keep both directly included symlinks AND ancestor symlinks of explicitly included paths
        // (e.g. symlink `data` when `repository.include` names `data/flag`) so link assessment
        // fails closed instead of silently omitting an explicitly included tree.
        inventory
            .links
            .retain(|rel| path_may_enter_include(rel, &repo_includes));
        for link in &inventory.links {
            if repo_includes.iter().any(|inc| {
                let clean = inc.replace('\\', "/").trim_end_matches('/').to_string();
                let link_norm = link.replace('\\', "/");
                clean == link_norm || clean.starts_with(&format!("{link_norm}/"))
            }) {
                return Err(format!("REPOSITORY_LINK_IN_TEST_CLOSURE: {link}"));
            }
        }
    }

    let budgets = request
        .get("budgets")
        .and_then(Value::as_object)
        .ok_or_else(|| "INVALID_BUDGETS".to_string())?;
    let timeout_ms = budgets
        .get("timeoutMsPerExecution")
        .and_then(Value::as_u64)
        .unwrap_or(5_000);
    let max_output_bytes = budgets
        .get("maximumOutputBytes")
        .and_then(Value::as_u64)
        .unwrap_or(65_536) as usize;

    let policy = request
        .get("policy")
        .and_then(Value::as_object)
        .ok_or_else(|| "INVALID_POLICY".to_string())?;
    let policy_version = policy
        .get("policyVersion")
        .and_then(Value::as_str)
        .unwrap_or("1.0.0")
        .to_string();
    let required_attempts = policy
        .get("requiredAttempts")
        .and_then(Value::as_u64)
        .unwrap_or(2);
    let min_weight_permille = policy
        .get("minimumTargetWeightPermille")
        .and_then(Value::as_u64)
        .unwrap_or(1_000);
    let max_selected = policy
        .get("maximumSelectedCandidates")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    let accepted_target_outcomes: Vec<String> = policy
        .get("acceptedTargetOutcomes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_else(|| vec!["ASSERTION_FAILURE".to_string()]);

    let adapter = request
        .get("adapter")
        .and_then(Value::as_object)
        .ok_or_else(|| "INVALID_ADAPTER".to_string())?;
    let adapter_kind = adapter
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("node-test");
    let adapter_exec =
        adapter
            .get("executable")
            .and_then(Value::as_str)
            .unwrap_or(match adapter_kind {
                "cargo-test" => "cargo",
                "vitest" => "vitest",
                "bun-test" => "bun",
                _ => "node",
            });
    let adapter_args: Vec<String> = adapter
        .get("arguments")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let base_test_files: Vec<String> = adapter
        .get("baseTestFiles")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let cargo_base_tests: Vec<String> = adapter
        .get("baseTests")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let cargo_package: Option<String> = adapter
        .get("package")
        .and_then(Value::as_str)
        .map(String::from);
    let cargo_test_target: Option<String> = adapter
        .get("testTarget")
        .and_then(Value::as_str)
        .map(String::from);
    let cargo_extra_args: Vec<String> = adapter
        .get("extraArgs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let vitest_config: Option<String> = adapter
        .get("config")
        .and_then(Value::as_str)
        .map(String::from);

    let worlds = request
        .get("worlds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let candidates = request
        .get("candidates")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let candidate_roots: Vec<String> = request
        .get("candidateRoots")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    for cand in &candidates {
        if let Some(files) = cand.get("files").and_then(Value::as_array) {
            for f in files {
                if let Some(p) = f.get("path").and_then(Value::as_str) {
                    let _ = assert_safe_relative_path(p, &candidate_roots)?;
                }
            }
        }
    }

    // Reject any portable-path-key collision between repository files/links and world/candidate
    // overlays before link assessment or snapshotting (prevents case-folding shadowing on
    // case-sensitive hosts where `RepositoryIndex` keys by portable path).
    let mut portable_spellings: HashMap<String, String> = HashMap::new();
    for existing in inventory.files.iter().chain(inventory.links.iter()) {
        let key = assertledger_engine::common::portable_path_key(existing)?;
        if let Some(prev) = portable_spellings.get(&key)
            && prev != existing
        {
            return Err("PORTABLE_PATH_COLLISION".to_string());
        }
        portable_spellings.insert(key, existing.clone());
    }
    let mut world_adds_rust_source = false;
    for (index, overlay_owner) in worlds.iter().chain(candidates.iter()).enumerate() {
        if let Some(files) = overlay_owner.get("files").and_then(Value::as_array) {
            for f in files {
                if let Some(raw_path) = f.get("path").and_then(Value::as_str) {
                    let safe = normalize_relative_path(raw_path)?;
                    let key = assertledger_engine::common::portable_path_key(&safe)?;
                    if let Some(prev) = portable_spellings.get(&key) {
                        if prev != &safe {
                            return Err("PORTABLE_PATH_COLLISION".to_string());
                        }
                    } else if index < worlds.len() && key.ends_with(".rs") {
                        world_adds_rust_source = true;
                    }
                    portable_spellings.insert(key, safe);
                }
            }
        }
    }

    // Fail closed on ANY unexcluded repository symlink before snapshotting: omitting a symlink
    // from the frozen snapshot allows tests to branch on its absence via runtime `fs` calls and
    // seal `VERIFIED` evidence from a tree that diverges from the real checkout.
    if let Some(first_link) = inventory.links.first() {
        return Err(format!("UNSUPPORTED_REPOSITORY_SYMLINK: {first_link}"));
    }
    let omitted_links: Vec<String> = Vec::new();

    let seq = CAMPAIGN_SEQ.fetch_add(1, Ordering::Relaxed);
    let campaign_dir = std::env::temp_dir().join(format!(
        "assertledger-campaign-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir(&campaign_dir).map_err(|e| e.to_string())?;
    let campaign_root = node_realpath(&campaign_dir).map_err(|e| e.to_string())?;

    // Freeze ONE immutable repository snapshot once at campaign start and compute the
    // repository digest from that frozen snapshot so concurrent edits to the live working
    // tree can never invalidate the digest or diverge across runs.
    let snapshot_dir = campaign_root.join("snapshot");
    let snapshot_init = (|| -> Result<(String, Option<SnapshotBuffers>), String> {
        copy_repository_files(&root, &snapshot_dir, &inventory.files, None)?;
        let digest = repository_inventory_digest(&snapshot_dir, &inventory.files)?;
        let buffers = load_snapshot_buffers(&snapshot_dir, &inventory.files, inventory.total_bytes);
        Ok((digest, buffers))
    })();
    let (repo_digest, snapshot_buffers) = match snapshot_init {
        Ok(res) => res,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&campaign_root);
            return Err(err);
        }
    };
    let snapshot_buffers = snapshot_buffers.map(Arc::new);

    struct RunSpec {
        slot_index: usize,
        run_counter: u64,
        run_id: String,
        world_id: String,
        world_files: Vec<Value>,
        candidate_id: Option<String>,
        cand_files: Vec<Value>,
        attempt: u64,
    }

    let mut run_specs: Vec<RunSpec> = Vec::new();
    let mut run_counter = 0u64;
    for world in &worlds {
        let world_id = world
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let world_files = world
            .get("files")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut subjects: Vec<(Option<String>, Vec<Value>)> = vec![(None, Vec::new())];
        for cand in &candidates {
            let cid = cand
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let cfiles = cand
                .get("files")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            subjects.push((Some(cid), cfiles));
        }

        for (candidate_id, cand_files) in subjects {
            for attempt in 1..=required_attempts {
                run_counter += 1;
                let run_id = format!(
                    "{}:{world_id}:{attempt}",
                    candidate_id.as_deref().unwrap_or("control")
                );
                let slot_index = run_specs.len();
                run_specs.push(RunSpec {
                    slot_index,
                    run_counter,
                    run_id,
                    world_id: world_id.clone(),
                    world_files: world_files.clone(),
                    candidate_id: candidate_id.clone(),
                    cand_files: cand_files.clone(),
                    attempt,
                });
            }
        }
    }

    let env_map = Arc::new(environment_from_allowlist(&allowlist));
    let concurrency = resolve_campaign_concurrency(container_backend.is_some(), adapter_kind);
    // Isolate Cargo target directories strictly across worlds/candidates while reusing compiled
    // external dependencies across worlds and campaigns via a lockfile-keyed persistent slot pool.
    // Whenever a persistent slot is reused, ALL local workspace member packages are purged via
    // `cargo clean -p <ws_pkg>` before running Cargo so ZERO workspace artifacts can ever leak
    // between worlds (REFERENCE/TARGET/NEUTRAL) or candidates. If `Cargo.lock` is absent, any
    // world/candidate mutates Cargo manifests/build scripts, or metadata/clean fails, we fail
    // closed to per-(world, candidate) directories inside `campaign_root`.
    let cargo_lock_bytes: Option<Vec<u8>> =
        if adapter_kind == "cargo-test" && container_backend.is_none() {
            read_cargo_lock_for_root(&root, &cargo_extra_args)
        } else {
            None
        };
    let cargo_rustc_vv: Option<String> =
        if adapter_kind == "cargo-test" && container_backend.is_none() {
            run_process(ProcessInput {
                executable: "rustc".to_string(),
                args: vec!["-Vv".to_string()],
                cwd: root.to_string_lossy().into_owned(),
                environment: (*env_map).clone(),
                timeout_ms: 10_000,
                maximum_output_bytes: 16 * 1024,
            })
            .await
            .ok()
            .filter(|r| r.outcome == ProcessOutcome::Pass)
            .map(|r| r.stdout.text)
        } else {
            None
        };
    let cargo_manifest_path_arg = extract_raw_manifest_path_arg(&cargo_extra_args);
    let cargo_overlays_clean = !overlay_mutates_cargo_build_inputs(&worlds, &candidates);
    let cargo_has_repo_config = repository_contains_cargo_config(&inventory.files);
    let cargo_clean_scope_args = extract_cargo_clean_scope_args(&cargo_extra_args, &env_map);
    let cargo_persistent_pool: Option<Arc<CargoPersistentCachePool>> = if adapter_kind
        == "cargo-test"
        && container_backend.is_none()
        && cargo_overlays_clean
        && !cargo_has_repo_config
        && let Some(clean_scope_args) = cargo_clean_scope_args
        && let Some(cache_root) = resolve_cargo_persistent_cache_root()
        && let Some(ref lock_bytes) = cargo_lock_bytes
        && let Some(ref rustc_vv) = cargo_rustc_vv
        && let Some(workspace_packages) = resolve_workspace_member_packages(
            adapter_exec,
            &snapshot_dir,
            cargo_manifest_path_arg.as_deref(),
            &env_map,
        )
        .await
    {
        let key = compute_persistent_cargo_cache_key(
            lock_bytes,
            rustc_vv,
            cargo_package.as_deref(),
            &cargo_extra_args,
            &env_map,
        );
        let bucket = cache_root.join(&key);
        let slot_count = concurrency.max(1);
        let slot_dirs: Vec<PathBuf> = (0..slot_count)
            .map(|i| bucket.join(format!("slot-{i}")))
            .collect();
        let free_slots = Arc::new(std::sync::Mutex::new((0..slot_count).collect()));
        Some(Arc::new(CargoPersistentCachePool {
            slot_dirs,
            free_slots,
            workspace_packages,
            manifest_path_arg: cargo_manifest_path_arg.clone(),
            clean_scope_args,
            executable: adapter_exec.to_string(),
        }))
    } else {
        None
    };
    let cargo_precomputed_facts: Option<Arc<PreRunCargoWorkspaceFacts>> = if adapter_kind
        == "cargo-test"
        && container_backend.is_none()
        && cargo_overlays_clean
        // The snapshot lacks these paths and any targets Cargo auto-discovers from them.
        && !world_adds_rust_source
        && !candidates.is_empty()
    {
        let pre_cfg = CargoVerifyConfig {
            executable: adapter_exec,
            base_tests: &cargo_base_tests,
            package: cargo_package.as_deref(),
            test_target: cargo_test_target.as_deref(),
            extra_args: &cargo_extra_args,
            shared_target_dir: None,
            precomputed_workspace_facts: None,
        };
        precompute_cargo_workspace_facts(&pre_cfg, &snapshot_dir, &env_map, timeout_ms)
            .await
            .map(Arc::new)
    } else {
        None
    };

    let cargo_target_cache_key: Option<String> = if adapter_kind == "cargo-test"
        && container_backend.is_none()
        && cargo_persistent_pool.is_none()
    {
        let lock_bytes = cargo_lock_bytes.as_deref().unwrap_or(&[]);
        let rustc_vv = cargo_rustc_vv.as_deref().unwrap_or("");
        let mut key_buf = Vec::with_capacity(lock_bytes.len() + rustc_vv.len() + 1);
        key_buf.extend_from_slice(lock_bytes);
        key_buf.push(0);
        key_buf.extend_from_slice(rustc_vv.as_bytes());
        let key_hash = sha256_bytes(&key_buf);
        let short_key = key_hash
            .strip_prefix("sha256:")
            .unwrap_or(&key_hash)
            .chars()
            .take(16)
            .collect::<String>();
        Some(short_key)
    } else {
        None
    };
    type CargoPairKey = (String, Option<String>);
    type CargoPairTarget = (Arc<PathBuf>, Arc<tokio::sync::Mutex<()>>);
    let mut cargo_pair_targets: HashMap<CargoPairKey, CargoPairTarget> = HashMap::new();
    if let Some(ref short_key) = cargo_target_cache_key {
        for spec in &run_specs {
            let pair_key = (spec.world_id.clone(), spec.candidate_id.clone());
            cargo_pair_targets.entry(pair_key).or_insert_with(|| {
                let pair_digest = sha256_bytes(
                    format!(
                        "{}\0{}",
                        spec.world_id,
                        spec.candidate_id.as_deref().unwrap_or("")
                    )
                    .as_bytes(),
                );
                let pair_short: String = pair_digest
                    .strip_prefix("sha256:")
                    .unwrap_or(&pair_digest)
                    .chars()
                    .take(12)
                    .collect();
                let dir = campaign_root.join(format!("cargo-target-{pair_short}-{short_key}"));
                let _ = std::fs::create_dir_all(&dir);
                (Arc::new(dir), Arc::new(tokio::sync::Mutex::new(())))
            });
        }
    }
    let vitest_root_arc = Arc::new(
        options
            .vitest_dependency_root
            .clone()
            .unwrap_or_else(|| root.clone()),
    );
    let snapshot_dir = Arc::new(snapshot_dir);
    let inventory_files = Arc::new(inventory.files);
    let adapter_kind_owned = Arc::new(adapter_kind.to_string());
    let adapter_exec_owned = Arc::new(adapter_exec.to_string());
    let adapter_args_owned = Arc::new(adapter_args);
    let base_test_files_owned = Arc::new(base_test_files);
    let cargo_base_tests_owned = Arc::new(cargo_base_tests);
    let cargo_package_owned = Arc::new(cargo_package);
    let cargo_test_target_owned = Arc::new(cargo_test_target);
    let cargo_extra_args_owned = Arc::new(cargo_extra_args);
    let vitest_config_owned = Arc::new(vitest_config);
    let container_backend_arc = container_backend.map(Arc::new);
    let semaphore = Arc::new(Semaphore::new(concurrency));

    type ObservationSlot = (ObservationRecord, Option<String>);
    let total_runs = run_specs.len();
    let mut ordered_slots: Vec<Option<ObservationSlot>> = vec![None; total_runs];
    let show_progress = std::io::stderr().is_terminal();
    let mut completed_runs = 0usize;
    let mut exec_err: Option<String> = None;

    let mut join_set: JoinSet<(usize, Result<ObservationSlot, String>)> = JoinSet::new();

    for spec in run_specs {
        let permit_sem = Arc::clone(&semaphore);
        let campaign_root_clone: PathBuf = campaign_root.clone();
        let repo_root_clone = Arc::clone(&vitest_root_arc);
        let snapshot_dir_clone = Arc::clone(&snapshot_dir);
        let snapshot_buffers_clone = snapshot_buffers.as_ref().map(Arc::clone);
        let inventory_files_clone = Arc::clone(&inventory_files);
        let env_map_clone = Arc::clone(&env_map);
        let adapter_kind_clone = Arc::clone(&adapter_kind_owned);
        let adapter_exec_clone = Arc::clone(&adapter_exec_owned);
        let adapter_args_clone = Arc::clone(&adapter_args_owned);
        let base_test_files_clone = Arc::clone(&base_test_files_owned);
        let cargo_base_tests_clone = Arc::clone(&cargo_base_tests_owned);
        let cargo_package_clone = Arc::clone(&cargo_package_owned);
        let cargo_test_target_clone = Arc::clone(&cargo_test_target_owned);
        let cargo_extra_args_clone = Arc::clone(&cargo_extra_args_owned);
        let cargo_persistent_pool_clone = cargo_persistent_pool.as_ref().map(Arc::clone);
        let cargo_precomputed_facts_clone = cargo_precomputed_facts.as_ref().map(Arc::clone);
        let cargo_pair_target = cargo_pair_targets
            .get(&(spec.world_id.clone(), spec.candidate_id.clone()))
            .map(|(dir, lock)| (Arc::clone(dir), Arc::clone(lock)));
        let vitest_config_clone = Arc::clone(&vitest_config_owned);
        let container_backend_clone = container_backend_arc.as_ref().map(Arc::clone);

        join_set.spawn(async move {
            let _permit = match permit_sem.acquire_owned().await {
                Ok(p) => p,
                Err(_) => {
                    return (
                        spec.slot_index,
                        Err("CAMPAIGN_CONCURRENCY_CLOSED".to_string()),
                    );
                }
            };
            let run_dir = campaign_root_clone.join(format!("run-{:04}", spec.run_counter));
            let ws = run_dir.join("workspace");
            let ws_for_prep = ws.clone();
            let snap_for_prep = Arc::clone(&snapshot_dir_clone);
            let inv_for_prep = Arc::clone(&inventory_files_clone);
            let wfiles_for_prep = spec.world_files.clone();
            let cfiles_for_prep = spec.cand_files.clone();
            let prep = tokio::task::spawn_blocking(move || {
                let skip_paths = collect_overlay_paths(&wfiles_for_prep, &cfiles_for_prep);
                let mat = if let Some(ref bufs) = snapshot_buffers_clone {
                    materialize_snapshot_buffers(bufs, &ws_for_prep, Some(&skip_paths))
                } else {
                    copy_repository_files(
                        &snap_for_prep,
                        &ws_for_prep,
                        &inv_for_prep,
                        Some(&skip_paths),
                    )
                };
                mat.and_then(|()| apply_overlay_files(&ws_for_prep, &wfiles_for_prep))
                    .and_then(|()| apply_overlay_files(&ws_for_prep, &cfiles_for_prep))
            })
            .await
            .unwrap_or_else(|e| Err(format!("WORKSPACE_PREP_JOIN_FAILED: {e}")));

            let outcome = match prep {
                Ok(()) => {
                    if let Some(ref pool) = cargo_persistent_pool_clone {
                        let lease = pool.try_lease_slot(None);
                        let target_dir_opt = match lease.as_ref() {
                            Some(l)
                                if pool
                                    .clean_workspace_packages(&l.target_dir, &ws, &env_map_clone)
                                    .await =>
                            {
                                Some(l.target_dir.as_path())
                            }
                            _ => None,
                        };
                        execute_single_observation(
                            &spec.run_id,
                            &spec.world_id,
                            spec.candidate_id.as_deref(),
                            spec.attempt,
                            adapter_kind_clone.as_str(),
                            adapter_exec_clone.as_str(),
                            &adapter_args_clone,
                            &base_test_files_clone,
                            &cargo_base_tests_clone,
                            cargo_package_clone.as_deref(),
                            cargo_test_target_clone.as_deref(),
                            &cargo_extra_args_clone,
                            target_dir_opt,
                            cargo_precomputed_facts_clone.as_deref(),
                            vitest_config_clone.as_deref(),
                            &spec.cand_files,
                            &repo_root_clone,
                            &ws,
                            &run_dir,
                            &env_map_clone,
                            timeout_ms,
                            max_output_bytes,
                            container_backend_clone.as_deref(),
                        )
                        .await
                    } else {
                        let _pair_guard = match cargo_pair_target.as_ref() {
                            Some((_, lock)) => Some(lock.lock().await),
                            None => None,
                        };
                        let pair_target_path =
                            cargo_pair_target.as_ref().map(|(dir, _)| dir.as_path());
                        execute_single_observation(
                            &spec.run_id,
                            &spec.world_id,
                            spec.candidate_id.as_deref(),
                            spec.attempt,
                            adapter_kind_clone.as_str(),
                            adapter_exec_clone.as_str(),
                            &adapter_args_clone,
                            &base_test_files_clone,
                            &cargo_base_tests_clone,
                            cargo_package_clone.as_deref(),
                            cargo_test_target_clone.as_deref(),
                            &cargo_extra_args_clone,
                            pair_target_path,
                            cargo_precomputed_facts_clone.as_deref(),
                            vitest_config_clone.as_deref(),
                            &spec.cand_files,
                            &repo_root_clone,
                            &ws,
                            &run_dir,
                            &env_map_clone,
                            timeout_ms,
                            max_output_bytes,
                            container_backend_clone.as_deref(),
                        )
                        .await
                    }
                }
                Err(err) => Err(err),
            };
            // Reclaim per-run temporary workspace immediately so peak disk stays O(concurrency).
            let run_dir_cleanup = run_dir;
            let _ = tokio::task::spawn_blocking(move || {
                let _ = std::fs::remove_dir_all(&run_dir_cleanup);
            })
            .await;
            (spec.slot_index, outcome)
        });
    }

    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((slot_idx, Ok(obs))) => {
                completed_runs += 1;
                if show_progress {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[assertledger] {completed_runs}/{total_runs} {} -> {} ({:.1}s)",
                        obs.0.run_id,
                        obs.0.outcome,
                        obs.0.duration_ms as f64 / 1000.0,
                    );
                }
                ordered_slots[slot_idx] = Some(obs);
            }
            Ok((_, Err(err))) => {
                exec_err = Some(err);
                join_set.abort_all();
                break;
            }
            Err(join_err) => {
                exec_err = Some(format!("CAMPAIGN_TASK_FAILED: {join_err}"));
                join_set.abort_all();
                break;
            }
        }
    }

    let _ = std::fs::remove_dir_all(&campaign_root);
    if let Some(err) = exec_err {
        return Err(err);
    }
    let mut observations: Vec<ObservationRecord> = Vec::with_capacity(total_runs);
    let mut diagnostics: Vec<String> = Vec::new();
    for slot in ordered_slots {
        let (obs, diag) = slot.ok_or_else(|| "CAMPAIGN_OBSERVATION_MISSING".to_string())?;
        if let Some(d) = diag {
            diagnostics.push(format!("{}: {d}", obs.run_id));
        }
        observations.push(obs);
    }

    let mut evidence_worlds: Vec<Value> = Vec::with_capacity(worlds.len());
    let mut context_worlds: Vec<Value> = Vec::with_capacity(worlds.len());
    for world in &worlds {
        let wid = world.get("id").and_then(Value::as_str).unwrap_or("");
        let wkind = world.get("kind").and_then(Value::as_str).unwrap_or("");
        let wrequired = world
            .get("required")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let wweight = world.get("weight").and_then(Value::as_u64).unwrap_or(0);
        let provenance = world
            .get("provenance")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let wfiles = world
            .get("files")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let wdigest = sha256_canonical(&Value::Array(wfiles))?;
        evidence_worlds.push(json!({
            "id": wid,
            "kind": wkind,
            "required": wrequired,
            "weight": wweight,
        }));
        context_worlds.push(json!({
            "id": wid,
            "provenance": provenance,
            "digest": wdigest,
        }));
    }

    let mut evidence_candidates: Vec<Value> = Vec::with_capacity(candidates.len());
    for cand in &candidates {
        let cid = cand.get("id").and_then(Value::as_str).unwrap_or("");
        let cfiles = cand
            .get("files")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let size_bytes: u64 = cfiles
            .iter()
            .filter_map(|f| f.get("content").and_then(Value::as_str))
            .map(|c| c.len() as u64)
            .sum();
        let cand_digest = sha256_canonical(&Value::Array(cfiles))?;
        evidence_candidates.push(json!({
            "id": cid,
            "digest": cand_digest,
            "sizeBytes": size_bytes,
        }));
    }

    let profile = node_test_adapter_profile();
    let isolation_level = match iso_kind {
        "container" => "CONTAINER",
        "windows-native" => "WINDOWS_NATIVE_UNSANDBOXED",
        _ => "UNSANDBOXED",
    };

    let backend_required = matches!(
        schema_version.as_str(),
        "2.0.0" | "3.0.0" | "4.0.0" | "5.0.0" | "6.0.0"
    );
    let mut execution_ctx = Map::new();
    execution_ctx.insert("isolation".into(), Value::String(isolation_level.into()));
    execution_ctx.insert("environmentAllowlist".into(), json!(allowlist));
    execution_ctx.insert("budgets".into(), Value::Object(budgets.clone()));
    execution_ctx.insert("candidateRoots".into(), json!(candidate_roots));
    if backend_required {
        let backend_value = match container_backend_arc.as_deref() {
            Some(b) => serde_json::to_value(&b.record).map_err(|e| e.to_string())?,
            None if iso_kind == "windows-native" => json!({
                "kind": "windows-native",
                "level": "WINDOWS_NATIVE_UNSANDBOXED",
                "platform": "win32",
            }),
            None => json!({
                "kind": "trusted-local",
                "level": "UNSANDBOXED",
            }),
        };
        execution_ctx.insert("backend".into(), backend_value);
    }

    let adapter_cfg = match adapter_kind {
        "testforge-command" => json!({
            "kind": "testforge-command",
            "protocolVersion": "1.0.0",
        }),
        "node-test" => json!({
            "kind": "node-test",
            "profile": profile,
            "requestedExecutable": adapter_exec,
            "baseTestFiles": base_test_files_owned.as_ref(),
        }),
        "bun-test" => json!({
            "kind": "bun-test",
            "profile": bun_test_adapter_profile(),
            "requestedExecutable": adapter_exec,
            "baseTestFiles": base_test_files_owned.as_ref(),
        }),
        "cargo-test" => {
            let mut m = Map::new();
            m.insert("kind".into(), json!("cargo-test"));
            m.insert("requestedExecutable".into(), json!(adapter_exec));
            m.insert("baseTests".into(), json!(cargo_base_tests_owned.as_ref()));
            if let Some(pkg) = cargo_package_owned.as_deref() {
                m.insert("package".into(), json!(pkg));
            }
            if let Some(target) = cargo_test_target_owned.as_deref() {
                m.insert("testTarget".into(), json!(target));
            }
            if !cargo_extra_args_owned.is_empty() {
                m.insert("extraArgs".into(), json!(cargo_extra_args_owned.as_ref()));
            }
            Value::Object(m)
        }
        "vitest" => {
            let mut m = Map::new();
            m.insert("kind".into(), json!("vitest"));
            m.insert("requestedExecutable".into(), json!(adapter_exec));
            m.insert(
                "baseTestFiles".into(),
                json!(base_test_files_owned.as_ref()),
            );
            if let Some(cfg) = vitest_config_owned.as_deref() {
                m.insert("config".into(), json!(cfg));
            }
            Value::Object(m)
        }
        other => json!({
            "kind": other,
            "requestedExecutable": adapter_exec,
        }),
    };

    let mut evidence_context = Map::new();
    evidence_context.insert(
        "engine".into(),
        json!({
            "name": "assertledger",
            "version": env!("CARGO_PKG_VERSION"),
        }),
    );
    evidence_context.insert(
        "adapter".into(),
        json!({
            "name": adapter_kind,
            "version": "1.0.0",
            "configuration": adapter_cfg,
        }),
    );
    evidence_context.insert("execution".into(), Value::Object(execution_ctx));
    evidence_context.insert("worlds".into(), Value::Array(context_worlds));

    if matches!(schema_version.as_str(), "4.0.0" | "5.0.0" | "6.0.0") {
        let include_dependencies = repo
            .get("includeDependencies")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut repo_ctx = Map::new();
        repo_ctx.insert(
            "includeDependencies".into(),
            Value::Bool(include_dependencies),
        );
        repo_ctx.insert("omittedLinks".into(), json!(omitted_links));
        repo_ctx.insert("git".into(), Value::Null);
        if matches!(schema_version.as_str(), "5.0.0" | "6.0.0") {
            let snapshot = repo
                .get("snapshot")
                .and_then(Value::as_str)
                .unwrap_or("repository");
            let mut include_paths: Vec<String> = repo
                .get("include")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            include_paths.sort_by(|a, b| compare_ordinal(a, b));
            include_paths.dedup();
            repo_ctx.insert("snapshot".into(), Value::String(snapshot.into()));
            repo_ctx.insert("include".into(), json!(include_paths));
            repo_ctx.insert("preservedLinkCount".into(), json!(0));
            repo_ctx.insert("unboundedClosureEdges".into(), json!([]));
        }
        evidence_context.insert("repository".into(), Value::Object(repo_ctx));
    }

    let evidence_input = json!({
        "schemaVersion": schema_version,
        "repositoryDigest": repo_digest,
        "evidenceContext": Value::Object(evidence_context),
        "policy": {
            "policyVersion": policy_version,
            "requiredAttempts": required_attempts,
            "minimumTargetWeightPermille": min_weight_permille,
            "maximumSelectedCandidates": max_selected,
            "acceptedTargetOutcomes": accepted_target_outcomes,
        },
        "worlds": evidence_worlds,
        "candidates": evidence_candidates,
        "observations": observations,
    });

    let mut manifest = decide_evidence(&evidence_input);
    let adapter_summary = match adapter_kind {
        "testforge-command" => json!({
            "kind": "testforge-command",
            "protocolVersion": "1.0.0",
        }),
        other => json!({ "kind": other }),
    };
    let isolation_summary = match iso_kind {
        "container" => json!({
            "kind": "container",
            "level": "CONTAINER",
            "runtimeCommand": container_runtime_cmd,
        }),
        "windows-native" => json!({
            "kind": "windows-native",
            "level": "WINDOWS_NATIVE_UNSANDBOXED",
            "acknowledgedUnsafeExecution": true,
        }),
        _ => json!({
            "kind": "trusted-local",
            "level": "UNSANDBOXED",
            "acknowledgedUnsafeExecution": true,
        }),
    };
    let mut limitations: Vec<String> = match iso_kind {
        "container" => vec![
            "Container isolation enforces the declared OCI runtime controls for each run."
                .to_string(),
            "AssertLedger evaluates only the declared worlds and candidates under the specified adapter."
                .to_string(),
        ],
        "windows-native" => vec![
            "WINDOWS_NATIVE_UNSANDBOXED execution runs directly on the Windows host without container isolation."
                .to_string(),
            "Process-tree termination is best effort and depends on host operating-system facilities."
                .to_string(),
        ],
        _ => vec![
            "UNSANDBOXED trusted-local execution cannot safely contain hostile candidate code."
                .to_string(),
            "Process-tree termination is best effort and depends on host operating-system facilities."
                .to_string(),
        ],
    };
    for diag in diagnostics.iter().take(6) {
        let clean: String = diag.replace(['\r', '\n'], " ").chars().take(240).collect();
        let trimmed = clean.trim();
        if !trimmed.is_empty() {
            limitations.push(format!("Diagnostic: {trimmed}"));
        }
    }

    if let Some(obj) = manifest.as_object_mut() {
        obj.insert("adapter".into(), adapter_summary);
        obj.insert("isolation".into(), isolation_summary);
        obj.insert("limitations".into(), json!(limitations));
    }
    let sealed = seal_manifest_artifact(&manifest)?;
    Ok((sealed, diagnostics))
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_observation(
    run_id: &str,
    world_id: &str,
    candidate_id: Option<&str>,
    attempt: u64,
    adapter_kind: &str,
    adapter_exec: &str,
    adapter_args: &[String],
    base_test_files: &[String],
    cargo_base_tests: &[String],
    cargo_package: Option<&str>,
    cargo_test_target: Option<&str>,
    cargo_extra_args: &[String],
    cargo_shared_target_dir: Option<&Path>,
    cargo_precomputed_facts: Option<&PreRunCargoWorkspaceFacts>,
    vitest_config: Option<&str>,
    cand_files: &[Value],
    repo_root: &Path,
    workspace: &Path,
    run_dir: &Path,
    env_map: &IndexMap<String, String>,
    timeout_ms: u64,
    max_output_bytes: usize,
    container_backend: Option<&ContainerBackend>,
) -> Result<(ObservationRecord, Option<String>), String> {
    let has_candidate = candidate_id.is_some();
    let cand_rel_paths: Vec<String> = cand_files
        .iter()
        .filter_map(|f| f.get("path").and_then(Value::as_str).map(String::from))
        .collect();

    if adapter_kind == "node-test" {
        const NODE_CANDIDATE_DISCOVERY_REPORTER_ASSET: &str = "assertledger-node-discovery.mjs";
        const NODE_CANDIDATE_DISCOVERY_REPORT_NAME: &str = "assertledger-node-discovery.json";
        const NODE_CANDIDATE_DISCOVERY_REPORTER_SOURCE: &str = r#"
import path from "node:path";
import { fileURLToPath } from "node:url";

function normalizeFile(value) {
  if (typeof value !== "string" || value.length === 0) return undefined;
  let file = value;
  if (file.startsWith("file:")) {
    try {
      file = fileURLToPath(file);
    } catch {
      return undefined;
    }
  }
  const normalized = path.normalize(path.resolve(file));
  return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}

const candidateFiles = new Set(
  JSON.parse(process.env.TESTFORGE_NODE_CANDIDATE_FILES ?? "[]")
    .map(normalizeFile)
    .filter((file) => file !== undefined),
);

export default async function* assertledgerDiscoveryReporter(source) {
  const discovered = new Set();
  for await (const event of source) {
    const data = event && typeof event === "object" ? event.data : undefined;
    const file = normalizeFile(data?.file);
    const fileWrapper = file !== undefined && normalizeFile(data?.name) === file;
    if (
      event?.type === "test:dequeue" &&
      data?.type === "test" &&
      !fileWrapper &&
      file !== undefined &&
      candidateFiles.has(file)
    ) {
      discovered.add(file);
    }
  }
  yield JSON.stringify({
    expectedCandidateFileCount: candidateFiles.size,
    discoveredCandidateFileCount: discovered.size,
  }) + "\n";
}
"#;

        let check_all_candidate_files = has_candidate && cand_rel_paths.len() > 1;
        let mut test_files: Vec<String> = base_test_files.to_vec();
        for p in &cand_rel_paths {
            if !test_files.contains(p) {
                test_files.push(p.clone());
            }
        }

        let (proc_res, report_value, discovery_value): (
            ProcessResult,
            Option<Value>,
            Option<Value>,
        ) = if let Some(backend) = container_backend {
            let mut env = IndexMap::new();
            let container_cands: Vec<String> = cand_rel_paths
                .iter()
                .map(|p| format!("/assertledger/repository/{p}"))
                .collect();
            env.insert(
                "TESTFORGE_NODE_CANDIDATE_FILES".to_string(),
                serde_json::to_string(&container_cands).map_err(|e| e.to_string())?,
            );
            let mut args = vec![
                "--test".to_string(),
                format!("--test-reporter=file://{CONTAINER_REPORTER_FILE}"),
                format!("--test-reporter-destination={CONTAINER_RESULT_FILE}"),
            ];
            let mut assets = Vec::<ContainerAsset>::new();
            let mut result_files = Vec::<String>::new();
            if check_all_candidate_files {
                args.push(format!(
                        "--test-reporter=file://{CONTAINER_ASSET_DIRECTORY}/{NODE_CANDIDATE_DISCOVERY_REPORTER_ASSET}"
                    ));
                args.push(format!(
                        "--test-reporter-destination={CONTAINER_OUT_DIR}/{NODE_CANDIDATE_DISCOVERY_REPORT_NAME}"
                    ));
                assets.push(ContainerAsset {
                    name: NODE_CANDIDATE_DISCOVERY_REPORTER_ASSET.to_string(),
                    content: NODE_CANDIDATE_DISCOVERY_REPORTER_SOURCE.to_string(),
                });
                result_files.push(NODE_CANDIDATE_DISCOVERY_REPORT_NAME.to_string());
            }
            args.push("--".to_string());
            args.extend(test_files);
            let exec = ContainerExecution {
                workspace: workspace.to_string_lossy().into_owned(),
                reporter_source: Some(NODE_TEST_REPORTER_SOURCE.to_string()),
                assets,
                executable: adapter_exec.to_string(),
                args,
                environment: env,
                timeout_ms,
                maximum_output_bytes: max_output_bytes,
                result_maximum_bytes: Some(CONTROLLED_REPORT_MAXIMUM_BYTES),
                result_files,
            };
            let mut res =
                run_container_execution(backend, &exec, &run_dir.to_string_lossy()).await?;
            let parsed = res
                .result
                .as_deref()
                .and_then(|b| serde_json::from_slice::<Value>(b).ok());
            let discovery = res
                .results
                .remove(NODE_CANDIDATE_DISCOVERY_REPORT_NAME)
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
            (res.process, parsed, discovery)
        } else {
            let reporter_path = run_dir.join("reporter.mjs");
            let report_path = run_dir.join("report.json");
            std::fs::write(&reporter_path, NODE_TEST_REPORTER_SOURCE).map_err(|e| e.to_string())?;
            let reporter_url = Url::from_file_path(&reporter_path)
                .map_err(|_| "INVALID_REPORTER_URL".to_string())?
                .to_string();
            let mut env = env_map.clone();
            let abs_cands: Vec<String> = cand_rel_paths
                .iter()
                .map(|p| workspace.join(p).to_string_lossy().into_owned())
                .collect();
            env.insert(
                "TESTFORGE_NODE_CANDIDATE_FILES".to_string(),
                serde_json::to_string(&abs_cands).map_err(|e| e.to_string())?,
            );
            let mut args = vec![
                "--test".to_string(),
                format!("--test-reporter={reporter_url}"),
                format!("--test-reporter-destination={}", report_path.display()),
            ];
            let discovery_report_path = if check_all_candidate_files {
                let disc_reporter = run_dir.join("discovery-reporter.mjs");
                let disc_report = run_dir.join("discovery-report.json");
                std::fs::write(&disc_reporter, NODE_CANDIDATE_DISCOVERY_REPORTER_SOURCE)
                    .map_err(|e| e.to_string())?;
                let disc_url = Url::from_file_path(&disc_reporter)
                    .map_err(|_| "INVALID_REPORTER_URL".to_string())?
                    .to_string();
                args.push(format!("--test-reporter={disc_url}"));
                args.push(format!(
                    "--test-reporter-destination={}",
                    disc_report.display()
                ));
                Some(disc_report)
            } else {
                None
            };
            args.push("--".to_string());
            args.extend(test_files);
            let proc_res = run_process(ProcessInput {
                executable: adapter_exec.to_string(),
                args,
                cwd: workspace.to_string_lossy().into_owned(),
                environment: env,
                timeout_ms,
                maximum_output_bytes: max_output_bytes,
            })
            .await?;
            let parsed = std::fs::read(&report_path)
                .ok()
                .filter(|b| b.len() <= CONTROLLED_REPORT_MAXIMUM_BYTES)
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
            let discovery = discovery_report_path.and_then(|p| {
                std::fs::read(&p)
                    .ok()
                    .filter(|b| b.len() <= CONTROLLED_REPORT_MAXIMUM_BYTES)
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            });
            (proc_res, parsed, discovery)
        };

        if proc_res.outcome == ProcessOutcome::Timeout {
            return Ok((
                ObservationRecord {
                    run_id: run_id.to_string(),
                    candidate_id: candidate_id.map(String::from),
                    world_id: world_id.to_string(),
                    attempt,
                    outcome: "TIMEOUT".to_string(),
                    tests_discovered: 0,
                    candidate_tests_discovered: 0,
                    attributed: false,
                    duration_ms: proc_res.duration_ms,
                    exit_code: non_negative_exit_code(proc_res.exit_code),
                    stdout_digest: proc_res.stdout.digest,
                    stderr_digest: proc_res.stderr.digest,
                },
                None,
            ));
        }
        if proc_res.outcome == ProcessOutcome::InfraError {
            let reason = proc_res
                .error
                .clone()
                .unwrap_or_else(|| "process spawn failed".to_string());
            return Ok((
                ObservationRecord {
                    run_id: run_id.to_string(),
                    candidate_id: candidate_id.map(String::from),
                    world_id: world_id.to_string(),
                    attempt,
                    outcome: "INFRA_ERROR".to_string(),
                    tests_discovered: 0,
                    candidate_tests_discovered: 0,
                    attributed: false,
                    duration_ms: proc_res.duration_ms,
                    exit_code: non_negative_exit_code(proc_res.exit_code),
                    stdout_digest: proc_res.stdout.digest,
                    stderr_digest: proc_res.stderr.digest,
                },
                Some(format!(
                    "node-test failed to launch '{adapter_exec}': {reason}"
                )),
            ));
        }

        let doc = parse_reporter_document(report_value.as_ref());
        let missing_selected_candidate_file = check_all_candidate_files
            && !discovery_value.as_ref().is_some_and(|v| {
                let expected = v
                    .get("expectedCandidateFileCount")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let discovered = v
                    .get("discoveredCandidateFileCount")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                expected == cand_rel_paths.len() as u64 && discovered == expected
            });
        let effective_candidate_tests_discovered = if missing_selected_candidate_file {
            0
        } else {
            doc.as_ref().map_or(0, |d| d.candidate_tests_discovered)
        };
        let facts = match &doc {
            Some(d) => RuntimeFacts {
                facts_version: RUNTIME_FACTS_VERSION.to_string(),
                report_valid: true,
                has_candidate,
                process_exited_zero: proc_res.exit_code == Some(0),
                candidate_tests_discovered: effective_candidate_tests_discovered as f64,
                non_candidate_failure_count: d.non_candidate_failure_count as f64,
                candidate_collection_failure_count: 0.0,
                candidate_compile_failure_count: d.candidate_syntax_failure_count as f64,
                candidate_failure_count: d.candidate_failure_count as f64,
                candidate_failures_all_assertions: d.candidate_failures_all_assertions,
            },
            None => RuntimeFacts {
                facts_version: RUNTIME_FACTS_VERSION.to_string(),
                report_valid: false,
                has_candidate,
                process_exited_zero: proc_res.exit_code == Some(0),
                candidate_tests_discovered: 0.0,
                non_candidate_failure_count: 0.0,
                candidate_collection_failure_count: 0.0,
                candidate_compile_failure_count: 0.0,
                candidate_failure_count: 0.0,
                candidate_failures_all_assertions: false,
            },
        };
        let normalized = normalize_runtime_facts(&facts)?;
        let diag = if normalized.outcome.as_str() == "INFRA_ERROR" {
            let stderr_preview = proc_res
                .stderr
                .text
                .lines()
                .take(2)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" | ");
            Some(if doc.is_none() {
                if stderr_preview.is_empty() {
                    format!(
                        "node-test did not produce a valid reporter JSON (exitCode={:?})",
                        proc_res.exit_code
                    )
                } else {
                    format!(
                        "node-test did not produce a valid reporter JSON (exitCode={:?}); stderr: {stderr_preview}",
                        proc_res.exit_code
                    )
                }
            } else {
                format!(
                    "node-test report normalized to INFRA_ERROR (exitCode={:?})",
                    proc_res.exit_code
                )
            })
        } else {
            None
        };
        return Ok((
            ObservationRecord {
                run_id: run_id.to_string(),
                candidate_id: candidate_id.map(String::from),
                world_id: world_id.to_string(),
                attempt,
                outcome: normalized.outcome.as_str().to_string(),
                tests_discovered: doc.as_ref().map_or(0, |d| d.tests_discovered),
                candidate_tests_discovered: effective_candidate_tests_discovered,
                attributed: normalized.attributed,
                duration_ms: proc_res.duration_ms,
                exit_code: non_negative_exit_code(proc_res.exit_code),
                stdout_digest: proc_res.stdout.digest,
                stderr_digest: proc_res.stderr.digest,
            },
            diag,
        ));
    }

    if adapter_kind == "bun-test" {
        let bun_res = execute_bun_test_observation_with_backend(
            adapter_exec,
            base_test_files,
            &cand_rel_paths,
            has_candidate,
            workspace,
            run_dir,
            env_map,
            timeout_ms,
            max_output_bytes,
            container_backend,
        )
        .await?;
        return Ok((
            ObservationRecord {
                run_id: run_id.to_string(),
                candidate_id: candidate_id.map(String::from),
                world_id: world_id.to_string(),
                attempt,
                outcome: bun_res.outcome,
                tests_discovered: bun_res.tests_discovered,
                candidate_tests_discovered: bun_res.candidate_tests_discovered,
                attributed: bun_res.attributed,
                duration_ms: bun_res.duration_ms,
                exit_code: non_negative_exit_code(bun_res.exit_code),
                stdout_digest: bun_res.stdout_digest,
                stderr_digest: bun_res.stderr_digest,
            },
            bun_res.diagnostic,
        ));
    }

    if adapter_kind == "cargo-test" {
        let cfg = CargoVerifyConfig {
            executable: adapter_exec,
            base_tests: cargo_base_tests,
            package: cargo_package,
            test_target: cargo_test_target,
            extra_args: cargo_extra_args,
            shared_target_dir: cargo_shared_target_dir,
            precomputed_workspace_facts: cargo_precomputed_facts,
        };
        let cargo_res = execute_cargo_test_observation_with_backend(
            &cfg,
            cand_files,
            has_candidate,
            workspace,
            run_dir,
            env_map,
            timeout_ms,
            max_output_bytes,
            container_backend,
        )
        .await?;
        return Ok((
            ObservationRecord {
                run_id: run_id.to_string(),
                candidate_id: candidate_id.map(String::from),
                world_id: world_id.to_string(),
                attempt,
                outcome: cargo_res.outcome,
                tests_discovered: cargo_res.tests_discovered,
                candidate_tests_discovered: cargo_res.candidate_tests_discovered,
                attributed: cargo_res.attributed,
                duration_ms: cargo_res.duration_ms,
                exit_code: non_negative_exit_code(cargo_res.exit_code),
                stdout_digest: cargo_res.stdout_digest,
                stderr_digest: cargo_res.stderr_digest,
            },
            cargo_res.diagnostic,
        ));
    }

    if adapter_kind == "vitest" {
        let vitest_res = execute_vitest_observation_with_backend(
            adapter_exec,
            base_test_files,
            vitest_config,
            cand_files,
            has_candidate,
            repo_root,
            workspace,
            run_dir,
            env_map,
            timeout_ms,
            max_output_bytes,
            container_backend,
        )
        .await?;
        return Ok((
            ObservationRecord {
                run_id: run_id.to_string(),
                candidate_id: candidate_id.map(String::from),
                world_id: world_id.to_string(),
                attempt,
                outcome: vitest_res.outcome,
                tests_discovered: vitest_res.tests_discovered,
                candidate_tests_discovered: vitest_res.candidate_tests_discovered,
                attributed: vitest_res.attributed,
                duration_ms: vitest_res.duration_ms,
                exit_code: non_negative_exit_code(vitest_res.exit_code),
                stdout_digest: vitest_res.stdout_digest,
                stderr_digest: vitest_res.stderr_digest,
            },
            vitest_res.diagnostic,
        ));
    }

    if adapter_kind == "testforge-command" {
        let (proc_res, report_value): (ProcessResult, Option<Value>) = if let Some(backend) =
            container_backend
        {
            let mut env = IndexMap::new();
            env.insert(
                "TESTFORGE_RESULT_FILE".to_string(),
                CONTAINER_RESULT_FILE.to_string(),
            );
            env.insert(
                "TESTFORGE_CANDIDATE_FILES".to_string(),
                serde_json::to_string(&cand_rel_paths).map_err(|e| e.to_string())?,
            );
            let exec = ContainerExecution {
                workspace: workspace.to_string_lossy().into_owned(),
                reporter_source: None,
                assets: Vec::<ContainerAsset>::new(),
                executable: adapter_exec.to_string(),
                args: adapter_args.to_vec(),
                environment: env,
                timeout_ms,
                maximum_output_bytes: max_output_bytes,
                result_maximum_bytes: Some(CONTROLLED_REPORT_MAXIMUM_BYTES),
                result_files: Vec::new(),
            };
            let res = run_container_execution(backend, &exec, &run_dir.to_string_lossy()).await?;
            let parsed = res
                .result
                .as_deref()
                .and_then(|b| serde_json::from_slice::<Value>(b).ok());
            (res.process, parsed)
        } else {
            let result_path = run_dir.join("result.json");
            let mut env = env_map.clone();
            env.insert(
                "TESTFORGE_RESULT_FILE".to_string(),
                result_path.to_string_lossy().into_owned(),
            );
            env.insert(
                "TESTFORGE_CANDIDATE_FILES".to_string(),
                serde_json::to_string(&cand_rel_paths).map_err(|e| e.to_string())?,
            );
            let proc_res = run_process(ProcessInput {
                executable: adapter_exec.to_string(),
                args: adapter_args.to_vec(),
                cwd: workspace.to_string_lossy().into_owned(),
                environment: env,
                timeout_ms,
                maximum_output_bytes: max_output_bytes,
            })
            .await?;
            let parsed = std::fs::read(&result_path)
                .ok()
                .filter(|b| b.len() <= CONTROLLED_REPORT_MAXIMUM_BYTES)
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
            (proc_res, parsed)
        };

        if proc_res.outcome == ProcessOutcome::Timeout {
            return Ok((
                ObservationRecord {
                    run_id: run_id.to_string(),
                    candidate_id: candidate_id.map(String::from),
                    world_id: world_id.to_string(),
                    attempt,
                    outcome: "TIMEOUT".to_string(),
                    tests_discovered: 0,
                    candidate_tests_discovered: 0,
                    attributed: false,
                    duration_ms: proc_res.duration_ms,
                    exit_code: non_negative_exit_code(proc_res.exit_code),
                    stdout_digest: proc_res.stdout.digest,
                    stderr_digest: proc_res.stderr.digest,
                },
                None,
            ));
        }
        if proc_res.outcome == ProcessOutcome::InfraError {
            let reason = proc_res
                .error
                .clone()
                .unwrap_or_else(|| "process spawn failed".to_string());
            return Ok((
                ObservationRecord {
                    run_id: run_id.to_string(),
                    candidate_id: candidate_id.map(String::from),
                    world_id: world_id.to_string(),
                    attempt,
                    outcome: "INFRA_ERROR".to_string(),
                    tests_discovered: 0,
                    candidate_tests_discovered: 0,
                    attributed: false,
                    duration_ms: proc_res.duration_ms,
                    exit_code: non_negative_exit_code(proc_res.exit_code),
                    stdout_digest: proc_res.stdout.digest,
                    stderr_digest: proc_res.stderr.digest,
                },
                Some(format!(
                    "testforge-command failed to launch '{adapter_exec}': {reason}"
                )),
            ));
        }

        let (outcome, tests_discovered, candidate_tests_discovered, attributed, reject_reason) =
            parse_structured_command_report(
                report_value.as_ref(),
                has_candidate,
                proc_res.exit_code,
            );
        let diag = if outcome == "INFRA_ERROR" {
            let base_reason = reject_reason
                .unwrap_or_else(|| "report rejected fail-closed as INFRA_ERROR".to_string());
            let stderr_excerpt = sanitize_stderr_excerpt(&proc_res.stderr.text, 240);
            Some(if stderr_excerpt.is_empty() {
                format!(
                    "testforge-command: {base_reason} (exitCode={:?})",
                    proc_res.exit_code
                )
            } else {
                format!(
                    "testforge-command: {base_reason} (exitCode={:?}; stderr: {stderr_excerpt})",
                    proc_res.exit_code
                )
            })
        } else {
            None
        };
        return Ok((
            ObservationRecord {
                run_id: run_id.to_string(),
                candidate_id: candidate_id.map(String::from),
                world_id: world_id.to_string(),
                attempt,
                outcome,
                tests_discovered,
                candidate_tests_discovered,
                attributed,
                duration_ms: proc_res.duration_ms,
                exit_code: non_negative_exit_code(proc_res.exit_code),
                stdout_digest: proc_res.stdout.digest,
                stderr_digest: proc_res.stderr.digest,
            },
            diag,
        ));
    }

    let empty_digest = sha256_bytes(&[]);
    Ok((
        ObservationRecord {
            run_id: run_id.to_string(),
            candidate_id: candidate_id.map(String::from),
            world_id: world_id.to_string(),
            attempt,
            outcome: "INFRA_ERROR".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: 0,
            exit_code: None,
            stdout_digest: empty_digest.clone(),
            stderr_digest: empty_digest,
        },
        Some(format!(
            "unsupported adapter kind '{adapter_kind}' (supported: node-test, bun-test, cargo-test, vitest, testforge-command)"
        )),
    ))
}

fn sanitize_stderr_excerpt(raw: &str, max_chars: usize) -> String {
    let single_line: String = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    if single_line.chars().count() <= max_chars {
        single_line
    } else {
        let mut out: String = single_line.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

/// Strictly validates a `testforge-command` `1.0.0` result report fail-closed.
///
/// Operational/malformed/unattributed reports NEVER count as an attributed target kill.
/// Returns `(outcome, tests_discovered, candidate_tests_discovered, attributed, reject_reason)`.
fn parse_structured_command_report(
    report: Option<&Value>,
    has_candidate: bool,
    exit_code: Option<i32>,
) -> (String, u64, u64, bool, Option<String>) {
    let Some(obj) = report.and_then(Value::as_object) else {
        return (
            "INFRA_ERROR".to_string(),
            0,
            0,
            false,
            Some("missing or invalid JSON object in TESTFORGE_RESULT_FILE".to_string()),
        );
    };
    let proto = obj.get("protocolVersion").and_then(Value::as_str);
    if proto != Some("1.0.0") {
        return (
            "INFRA_ERROR".to_string(),
            0,
            0,
            false,
            Some(format!(
                "protocolVersion must be \"1.0.0\" (got {:?})",
                proto
            )),
        );
    }
    let Some(outcome) = obj.get("outcome").and_then(Value::as_str) else {
        return (
            "INFRA_ERROR".to_string(),
            0,
            0,
            false,
            Some("missing string field 'outcome'".to_string()),
        );
    };
    let valid_outcome = matches!(
        outcome,
        "PASS"
            | "ASSERTION_FAILURE"
            | "COLLECTION_FAILURE"
            | "COMPILE_FAILURE"
            | "PROCESS_CRASH"
            | "TIMEOUT"
            | "INFRA_ERROR"
            | "NO_TEST_DISCOVERED"
    );
    if !valid_outcome {
        return (
            "INFRA_ERROR".to_string(),
            0,
            0,
            false,
            Some(format!(
                "invalid outcome '{outcome}' (expected PASS|ASSERTION_FAILURE|COLLECTION_FAILURE|COMPILE_FAILURE|PROCESS_CRASH|TIMEOUT|INFRA_ERROR|NO_TEST_DISCOVERED)"
            )),
        );
    }
    let Some(tests_discovered) = obj.get("testsDiscovered").and_then(Value::as_u64) else {
        return (
            "INFRA_ERROR".to_string(),
            0,
            0,
            false,
            Some("missing non-negative integer field 'testsDiscovered'".to_string()),
        );
    };
    let Some(candidate_tests_discovered) =
        obj.get("candidateTestsDiscovered").and_then(Value::as_u64)
    else {
        return (
            "INFRA_ERROR".to_string(),
            0,
            0,
            false,
            Some("missing non-negative integer field 'candidateTestsDiscovered'".to_string()),
        );
    };
    let Some(attributed) = obj.get("attributed").and_then(Value::as_bool) else {
        return (
            "INFRA_ERROR".to_string(),
            0,
            0,
            false,
            Some("missing boolean field 'attributed'".to_string()),
        );
    };
    if candidate_tests_discovered > tests_discovered {
        return (
            "INFRA_ERROR".to_string(),
            0,
            0,
            false,
            Some(format!(
                "candidateTestsDiscovered ({candidate_tests_discovered}) exceeds testsDiscovered ({tests_discovered})"
            )),
        );
    }
    if !has_candidate && (attributed || candidate_tests_discovered > 0) {
        return (
            "INFRA_ERROR".to_string(),
            0,
            0,
            false,
            Some(
                "control run (TESTFORGE_CANDIDATE_FILES=[]) must set attributed=false and candidateTestsDiscovered=0"
                    .to_string(),
            ),
        );
    }
    match outcome {
        "PASS" => {
            if exit_code != Some(0) {
                return (
                    "PROCESS_CRASH".to_string(),
                    tests_discovered,
                    candidate_tests_discovered,
                    false,
                    None,
                );
            }
            if has_candidate && candidate_tests_discovered == 0 {
                return (
                    "NO_TEST_DISCOVERED".to_string(),
                    tests_discovered,
                    0,
                    false,
                    None,
                );
            }
            let safe_attributed = has_candidate && attributed && candidate_tests_discovered > 0;
            (
                "PASS".to_string(),
                tests_discovered,
                candidate_tests_discovered,
                safe_attributed,
                None,
            )
        }
        "ASSERTION_FAILURE" => {
            if exit_code == Some(0) {
                return (
                    "INFRA_ERROR".to_string(),
                    tests_discovered,
                    candidate_tests_discovered,
                    false,
                    Some(
                        "expected non-zero exitCode when outcome=ASSERTION_FAILURE (got exitCode=0)"
                            .to_string(),
                    ),
                );
            }
            let safe_attributed = attributed && has_candidate && candidate_tests_discovered > 0;
            (
                "ASSERTION_FAILURE".to_string(),
                tests_discovered,
                candidate_tests_discovered,
                safe_attributed,
                None,
            )
        }
        other => (
            other.to_string(),
            tests_discovered,
            candidate_tests_discovered,
            false,
            if other == "INFRA_ERROR" {
                Some("adapter explicitly reported outcome=INFRA_ERROR".to_string())
            } else {
                None
            },
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use assertledger_core::evidence::replay_evidence_manifest;

    #[test]
    fn structured_command_report_is_fail_closed_and_never_credits_operational_errors() {
        // Missing / malformed report -> INFRA_ERROR, unattributed + explicit reason
        let (o, td, ctd, attr, reason) = parse_structured_command_report(None, true, Some(1));
        assert_eq!((o.as_str(), td, ctd, attr), ("INFRA_ERROR", 0, 0, false));
        assert!(
            reason
                .as_deref()
                .unwrap_or("")
                .contains("TESTFORGE_RESULT_FILE")
        );
        // Exit code 0 claiming ASSERTION_FAILURE -> INFRA_ERROR + explicit reason
        let forged_zero = json!({
            "protocolVersion": "1.0.0",
            "outcome": "ASSERTION_FAILURE",
            "testsDiscovered": 2,
            "candidateTestsDiscovered": 1,
            "attributed": true
        });
        let (o, td, ctd, attr, reason) =
            parse_structured_command_report(Some(&forged_zero), true, Some(0));
        assert_eq!((o.as_str(), td, ctd, attr), ("INFRA_ERROR", 2, 1, false));
        assert!(
            reason
                .as_deref()
                .unwrap_or("")
                .contains("non-zero exitCode")
        );
        // Control run claiming attributed=true -> INFRA_ERROR + explicit reason
        let (o, td, ctd, attr, reason) =
            parse_structured_command_report(Some(&forged_zero), false, Some(1));
        assert_eq!((o.as_str(), td, ctd, attr), ("INFRA_ERROR", 0, 0, false));
        assert!(reason.as_deref().unwrap_or("").contains("control run"));
        // Operational PROCESS_CRASH claiming attributed=true -> forced attributed=false
        let crash = json!({
            "protocolVersion": "1.0.0",
            "outcome": "PROCESS_CRASH",
            "testsDiscovered": 2,
            "candidateTestsDiscovered": 1,
            "attributed": true
        });
        let (o, td, ctd, attr, reason) =
            parse_structured_command_report(Some(&crash), true, Some(1));
        assert_eq!((o.as_str(), td, ctd, attr), ("PROCESS_CRASH", 2, 1, false));
        assert!(reason.is_none());
        // Valid attributed target assertion failure on non-zero exit -> credited
        let (o, td, ctd, attr, reason) =
            parse_structured_command_report(Some(&forged_zero), true, Some(1));
        assert_eq!(
            (o.as_str(), td, ctd, attr),
            ("ASSERTION_FAILURE", 2, 1, true)
        );
        assert!(reason.is_none());
    }

    #[test]
    fn path_matches_include_handles_files_and_directory_prefixes() {
        let includes = vec!["src".to_string(), "tests/base.test.js".to_string()];
        assert!(path_matches_include("src/index.js", &includes));
        assert!(path_matches_include("tests/base.test.js", &includes));
        assert!(!path_matches_include("src-extra/index.js", &includes));
        assert!(!path_matches_include("README.md", &includes));
    }

    #[tokio::test]
    async fn verify_campaign_executes_testforge_command_adapter_fail_closed() {
        let seq = CAMPAIGN_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "assertledger-cmd-adapter-test-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp repo");
        std::fs::write(dir.join("mode.txt"), "reference").expect("write mode");
        std::fs::write(
            dir.join("driver.mjs"),
            r#"import { readFileSync, writeFileSync } from "node:fs";
const mode = readFileSync("mode.txt", "utf8").trim();
const cands = JSON.parse(process.env.TESTFORGE_CANDIDATE_FILES ?? "[]");
const hasCand = cands.length > 0;
let result;
let code = 0;
if (hasCand && mode === "target") {
  result = { protocolVersion: "1.0.0", outcome: "ASSERTION_FAILURE", testsDiscovered: 2, candidateTestsDiscovered: 1, attributed: true };
  code = 1;
} else {
  result = { protocolVersion: "1.0.0", outcome: "PASS", testsDiscovered: hasCand ? 2 : 1, candidateTestsDiscovered: hasCand ? 1 : 0, attributed: hasCand };
}
writeFileSync(process.env.TESTFORGE_RESULT_FILE, JSON.stringify(result));
process.exit(code);
"#,
        )
        .expect("write driver");

        let request = json!({
            "schemaVersion": "1.0.0",
            "repository": { "root": dir.to_string_lossy() },
            "adapter": {
                "kind": "testforge-command",
                "executable": "node",
                "arguments": ["driver.mjs"],
                "protocolVersion": "1.0.0"
            },
            "isolation": {
                "kind": "trusted-local",
                "acknowledgedUnsafeExecution": true,
                "environmentAllowlist": ["PATH"]
            },
            "budgets": {
                "timeoutMsPerExecution": 15000,
                "maximumOutputBytes": 65536
            },
            "policy": {
                "policyVersion": "1.0.0",
                "requiredAttempts": 2,
                "minimumTargetWeightPermille": 1000,
                "maximumSelectedCandidates": 1,
                "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
            },
            "worlds": [
                { "id": "ref", "kind": "REFERENCE", "required": true, "weight": 0, "provenance": "test", "files": [{ "path": "mode.txt", "content": "reference" }] },
                { "id": "bug", "kind": "TARGET", "required": true, "weight": 100, "provenance": "test", "files": [{ "path": "mode.txt", "content": "target" }] },
                { "id": "neu", "kind": "NEUTRAL", "required": true, "weight": 0, "provenance": "test", "files": [{ "path": "mode.txt", "content": "neutral" }] }
            ],
            "candidates": [
                { "id": "strong", "files": [{ "path": "tests/strong.test.js", "content": "// candidate" }] }
            ],
            "candidateRoots": ["tests"]
        });

        let manifest = verify_campaign(request, &VerifyCampaignOptions::default())
            .await
            .expect("verify_campaign should succeed");
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(manifest["decision"]["status"], "VERIFIED");
        assert_eq!(
            manifest["decision"]["selectedCandidateIds"],
            json!(["strong"])
        );
        let obs = manifest["observations"]
            .as_array()
            .expect("observations array");
        assert_eq!(obs.len(), 12);
        // Verify deterministic canonical order even under parallel execution
        let run_ids: Vec<&str> = obs
            .iter()
            .filter_map(|o| o.get("runId").and_then(Value::as_str))
            .collect();
        assert_eq!(
            run_ids,
            vec![
                "control:bug:1",
                "control:bug:2",
                "control:neu:1",
                "control:neu:2",
                "control:ref:1",
                "control:ref:2",
                "strong:bug:1",
                "strong:bug:2",
                "strong:neu:1",
                "strong:neu:2",
                "strong:ref:1",
                "strong:ref:2",
            ]
        );
        let replayed = replay_evidence_manifest(&manifest);
        assert!(replayed.valid, "manifest must replay cleanly");
    }

    #[tokio::test]
    async fn verify_campaign_rejects_portable_path_collision_between_world_and_candidate() {
        let seq = CAMPAIGN_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "assertledger-portable-collision-test-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("tests")).expect("mkdir tests");
        std::fs::write(dir.join("tests/ok.test.js"), "// base\n").expect("write base");

        let request = json!({
            "schemaVersion": "5.0.0",
            "repository": { "root": dir.to_string_lossy(), "snapshot": "repository", "include": [] },
            "adapter": {
                "kind": "node-test",
                "executable": "node",
                "baseTestFiles": ["tests/ok.test.js"]
            },
            "isolation": {
                "kind": "trusted-local",
                "acknowledgedUnsafeExecution": true,
                "environmentAllowlist": ["PATH"]
            },
            "budgets": { "timeoutMsPerExecution": 5000, "maximumOutputBytes": 65536 },
            "policy": {
                "policyVersion": "1.0.0",
                "requiredAttempts": 1,
                "minimumTargetWeightPermille": 1000,
                "maximumSelectedCandidates": 1,
                "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
            },
            "worlds": [
                { "id": "ref", "kind": "REFERENCE", "required": true, "weight": 0, "provenance": "test", "files": [{ "path": "tests/Base.test.js", "content": "// world" }] }
            ],
            "candidates": [
                { "id": "shadow", "files": [{ "path": "tests/base.test.js", "content": "// candidate" }] }
            ],
            "candidateRoots": ["tests"]
        });

        let err = verify_campaign(request, &VerifyCampaignOptions::default())
            .await
            .expect_err("portable path collision must fail closed");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(err, "PORTABLE_PATH_COLLISION");
    }

    #[test]
    fn cargo_test_defaults_to_single_concurrency_unless_overridden() {
        assert_eq!(
            resolve_campaign_concurrency_with_override(false, "cargo-test", None),
            1
        );
        assert_eq!(
            resolve_campaign_concurrency_with_override(true, "cargo-test", None),
            1
        );
        assert_eq!(
            resolve_campaign_concurrency_with_override(false, "cargo-test", Some("3")),
            3
        );
        assert_eq!(
            resolve_campaign_concurrency_with_override(false, "cargo-test", Some("99")),
            HARD_MAX_CONCURRENCY
        );
        assert!(resolve_campaign_concurrency_with_override(false, "node-test", None) >= 1);
    }

    #[test]
    fn persistent_cargo_cache_safety_gates_and_slot_locks() {
        // 1. Overlays touching Cargo.toml / Cargo.lock / build.rs / .cargo/config* must opt out.
        let clean_world = vec![json!({
            "files": [{"path": "rust/crates/solver/src/lib.rs", "content": ""}]
        })];
        let manifest_world = vec![json!({
            "files": [{"path": "rust/crates/solver/Cargo.toml", "content": ""}]
        })];
        let build_rs_cand = vec![json!({
            "files": [{"path": "build.rs", "content": ""}]
        })];
        let cargo_cfg_world = vec![json!({
            "files": [{"path": ".cargo/config.toml", "content": ""}]
        })];
        assert!(!overlay_mutates_cargo_build_inputs(&clean_world, &[]));
        assert!(overlay_mutates_cargo_build_inputs(&manifest_world, &[]));
        assert!(overlay_mutates_cargo_build_inputs(
            &clean_world,
            &build_rs_cand
        ));
        assert!(overlay_mutates_cargo_build_inputs(&cargo_cfg_world, &[]));

        // 2. Cache key must be deterministic and sensitive to lockfile, rustc, package, and flags.
        let empty_env = IndexMap::new();
        let k1 = compute_persistent_cargo_cache_key(
            b"lock-a",
            "rustc 1.85.0",
            Some("rtm-solver"),
            &["--manifest-path".into(), "rust/Cargo.toml".into()],
            &empty_env,
        );
        let k2 = compute_persistent_cargo_cache_key(
            b"lock-a",
            "rustc 1.85.0",
            Some("rtm-solver"),
            &["--manifest-path".into(), "rust/Cargo.toml".into()],
            &empty_env,
        );
        let k_diff_lock = compute_persistent_cargo_cache_key(
            b"lock-b",
            "rustc 1.85.0",
            Some("rtm-solver"),
            &["--manifest-path".into(), "rust/Cargo.toml".into()],
            &empty_env,
        );
        let k_diff_pkg = compute_persistent_cargo_cache_key(
            b"lock-a",
            "rustc 1.85.0",
            Some("rtm-core"),
            &["--manifest-path".into(), "rust/Cargo.toml".into()],
            &empty_env,
        );
        assert_eq!(k1, k2);
        assert_eq!(k1.len(), 24);
        assert_ne!(k1, k_diff_lock);
        assert_ne!(k1, k_diff_pkg);

        // 3. OS-held slot lock excludes concurrent acquisition and releases cleanly on drop.
        let dir = std::env::temp_dir().join(format!(
            "assertledger-slot-lock-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let pool = CargoPersistentCachePool {
            slot_dirs: vec![dir.join("slot-0")],
            free_slots: Arc::new(std::sync::Mutex::new(vec![0])),
            workspace_packages: vec!["demo".into()],
            manifest_path_arg: None,
            clean_scope_args: Vec::new(),
            executable: "cargo".into(),
        };
        let lock_path = dir.join("slot-0").with_extension("lock");
        let lease = pool.try_lease_slot(Some(0)).expect("first lease succeeds");
        assert!(
            pool.try_lease_slot(Some(0)).is_none(),
            "slot already leased must not be double-leased"
        );
        // Simulate a second process attempting to acquire the OS file lock while held.
        assert!(
            try_acquire_slot_lock_file(&lock_path).is_none(),
            "OS-held exclusive slot lock must block second contender"
        );
        drop(lease);
        let lease2 = pool
            .try_lease_slot(Some(0))
            .expect("re-lease after drop succeeds");
        drop(lease2);

        // 4. Clean scope args must forward --release / --profile / --target / CARGO_BUILD_TARGET
        //    and fail closed (None) on --config overrides.
        let env_with_target = IndexMap::from([(
            "CARGO_BUILD_TARGET".to_string(),
            "x86_64-unknown-linux-gnu".to_string(),
        )]);
        assert_eq!(
            extract_cargo_clean_scope_args(
                &["--release".into(), "--profile=bench".into()],
                &env_with_target,
            ),
            Some(vec![
                "--release".into(),
                "--profile".into(),
                "bench".into(),
                "--target".into(),
                "x86_64-unknown-linux-gnu".into(),
            ])
        );
        assert_eq!(
            extract_cargo_clean_scope_args(
                &["--target".into(), "aarch64-apple-darwin".into()],
                &env_with_target,
            ),
            Some(vec!["--target".into(), "aarch64-apple-darwin".into()])
        );
        assert_eq!(
            extract_cargo_clean_scope_args(
                &[
                    "--config".into(),
                    "build.target=\"wasm32-unknown-unknown\"".into()
                ],
                &empty_env,
            ),
            None
        );
        assert!(repository_contains_cargo_config(&[
            ".cargo/config.toml".into()
        ]));
        assert!(!repository_contains_cargo_config(&["src/lib.rs".into()]));

        // 5. Materialized workspaces must be independent writable copies (mutating ws never mutates snapshot)
        //    and preserve Unix executable permissions.
        let snap = dir.join("snap");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::write(snap.join("fixture.txt"), "original").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                snap.join("fixture.txt"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        let files = vec!["fixture.txt".to_string()];
        let bufs = load_snapshot_buffers(&snap, &files, 8).expect("load buffers");
        materialize_snapshot_buffers(&bufs, &ws, None).expect("materialize");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(ws.join("fixture.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755, "Unix executable permission must be preserved");
        }
        std::fs::write(ws.join("fixture.txt"), "mutated-by-test").unwrap();
        assert_eq!(
            std::fs::read_to_string(snap.join("fixture.txt")).unwrap(),
            "original",
            "mutating materialized run workspace must never alter frozen snapshot"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
