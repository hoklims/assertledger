use super::runner::run_cargo_exec;
use super::toml_lite::{
    parse_toml_header, parse_toml_inline_table_string, parse_toml_key_path,
    parse_toml_string_literal, split_once_toml_outside_quotes, strip_toml_comment,
};
use super::{
    CargoVerifyConfig, WalkControl, WalkEvent, is_safe_cargo_arg, is_safe_cargo_value,
    normalize_ws_rel_key, walk_cargo_workspace_files,
};
use crate::container::ContainerBackend;
use crate::process::{ProcessInput, ProcessOutcome};
use indexmap::IndexMap;
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

pub(super) const MAX_CARGO_CONFIG_FILE_BYTES: usize = 256 * 1024;

#[derive(Debug, Default, Clone)]
pub(super) struct ParsedCargoManifestInfo {
    pub(super) package_name: Option<String>,
    pub(super) declared_crates: HashSet<String>,
    pub(super) linkable_crates: HashSet<String>,
    pub(super) dependency_crates: HashSet<String>,
    pub(super) has_external_path_dep: bool,
    pub(super) has_non_local_dep: bool,
}

/// Snapshot of workspace `.rs` files, `Cargo.toml` crate/dependency identities, and `Cargo.lock`
/// package counts collected BEFORE running `cargo test` so hostile candidate code cannot defeat
/// relative-frame disambiguation by deleting colliding source files or lockfiles at runtime.
#[derive(Debug, Default, Clone)]
pub struct PreRunCargoWorkspaceFacts {
    pub(super) pre_existing_rs_rel_paths: HashSet<String>,
    pub(super) manifests: HashMap<String, ParsedCargoManifestInfo>,
    pub(super) crate_name_owners: HashMap<String, HashSet<String>>,
    /// Per-workspace-manifest set of linkable crate names (`lib`/`rlib`/`dylib`/`cdylib`/
    /// `staticlib`/`proc-macro`) exposed by OTHER packages transitively reachable from that
    /// manifest in Cargo's resolved dependency graph (`cargo metadata` `resolve.nodes`).
    /// When populated for a manifest, collision checks are scoped to crates that can actually
    /// be linked into that package instead of unrelated sibling workspace members.
    pub(super) reachable_dep_linkable_crates: HashMap<String, HashSet<String>>,
    /// Per-workspace-manifest set of linkable crate names exposed by OTHER packages in the
    /// resolved Cargo metadata graph that transitively depend on this manifest (via normal or
    /// dev dependencies). Used to prove whether an external crate in a mixed-crate trait impl
    /// (`<member::Local as external::Check>::check`) could possibly depend on the candidate crate.
    pub(super) dep_crates_depending_on_pkg: HashMap<String, HashSet<String>>,
    /// Per-workspace-package transitive local workspace relative directory closure (relative to
    /// workspace root, `""` for the workspace root itself). Used to scope assertion-macro shadow
    /// scanning strictly to the packages that can actually compile into a `-p <pkg>` run while
    /// keeping `PreRunCargoWorkspaceFacts` 100% workspace-path-independent across runs.
    pub(super) workspace_pkg_closure_rel_dirs: HashMap<String, Vec<String>>,
    pub(super) cargo_lock_max_counts: HashMap<String, usize>,
    pub(super) has_external_path_dep: bool,
    pub(super) has_non_local_dep: bool,
    pub(super) require_metadata: bool,
    pub(super) metadata_verified: bool,
    pub(super) scan_truncated: bool,
}

fn is_dep_section_name(s: &str) -> bool {
    matches!(
        s,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    )
}

fn local_dep_path_manifest_in_workspace(
    workspace: &Path,
    manifest_dir: &Path,
    dep_path: &str,
) -> bool {
    let cleaned = dep_path.trim().replace('\\', "/");
    if cleaned.is_empty() || cleaned.starts_with('/') || Path::new(&cleaned).is_absolute() {
        return false;
    }
    let Ok(base_rel) = manifest_dir.strip_prefix(workspace) else {
        return false;
    };
    let mut depth: isize = 0;
    for comp in base_rel.components() {
        match comp {
            std::path::Component::Normal(_) => depth += 1,
            std::path::Component::CurDir => {}
            _ => return false,
        }
    }
    for comp in Path::new(&cleaned).components() {
        match comp {
            std::path::Component::Normal(_) => depth += 1,
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return false,
        }
    }
    let target_manifest = manifest_dir.join(&cleaned).join("Cargo.toml");
    let Ok(meta) = std::fs::symlink_metadata(&target_manifest) else {
        return false;
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return false;
    }
    let canon_ws = assertledger_engine::common::node_realpath(workspace)
        .unwrap_or_else(|_| workspace.to_path_buf());
    let Ok(canon_target) = assertledger_engine::common::node_realpath(&target_manifest) else {
        return false;
    };
    let Ok(target_rel) = canon_target.strip_prefix(&canon_ws) else {
        return false;
    };
    !target_rel.components().any(|c| {
        matches!(
            c.as_os_str().to_str(),
            Some("target" | ".git" | "node_modules")
        )
    })
}

fn record_manifest_dep_header(
    section_is_array: bool,
    sec: &[&str],
    info: &mut ParsedCargoManifestInfo,
    declared_dep_slots: &mut HashSet<String>,
) {
    if section_is_array {
        return;
    }
    match sec {
        [dep_sec, dep_name] if is_dep_section_name(dep_sec) => {
            info.dependency_crates.insert(dep_name.replace('-', "_"));
            declared_dep_slots.insert(format!("{dep_sec}:{dep_name}"));
        }
        ["target", cfg_expr, dep_sec, dep_name] if is_dep_section_name(dep_sec) => {
            info.dependency_crates.insert(dep_name.replace('-', "_"));
            declared_dep_slots.insert(format!("target.{cfg_expr}.{dep_sec}:{dep_name}"));
        }
        _ => {}
    }
}

fn apply_manifest_identity_kv(
    section_is_array: bool,
    sec: &[&str],
    keys: &[&str],
    rhs: &str,
    info: &mut ParsedCargoManifestInfo,
    explicit_lib_name: &mut Option<String>,
) -> bool {
    if sec.is_empty() {
        if let Some(&first_key) = keys.first()
            && (is_dep_section_name(first_key)
                || matches!(first_key, "target" | "patch" | "replace" | "workspace"))
        {
            if let Some(&dep_key) = keys.get(1)
                && is_dep_section_name(first_key)
            {
                info.dependency_crates.insert(dep_key.replace('-', "_"));
            }
            info.has_non_local_dep = true;
            return true;
        }
        if matches!(keys, ["package", "name"]) {
            if let Some(val) = parse_toml_string_literal(rhs)
                && !val.is_empty()
            {
                let norm = val.replace('-', "_");
                info.package_name = Some(norm.clone());
                info.declared_crates.insert(norm);
            }
            return true;
        }
        if matches!(keys, ["lib", "name"]) {
            if let Some(val) = parse_toml_string_literal(rhs)
                && !val.is_empty()
            {
                let norm = val.replace('-', "_");
                info.declared_crates.insert(norm.clone());
                *explicit_lib_name = Some(norm);
            }
            return true;
        }
        return keys.len() == 2;
    }
    if !section_is_array && sec == ["package"] {
        if keys == ["name"]
            && let Some(val) = parse_toml_string_literal(rhs)
            && !val.is_empty()
        {
            let norm = val.replace('-', "_");
            info.package_name = Some(norm.clone());
            info.declared_crates.insert(norm);
        }
        return true;
    }
    if !section_is_array && sec == ["lib"] && keys == ["name"] {
        if let Some(val) = parse_toml_string_literal(rhs)
            && !val.is_empty()
        {
            let norm = val.replace('-', "_");
            info.declared_crates.insert(norm.clone());
            *explicit_lib_name = Some(norm);
        }
        return true;
    }
    if section_is_array && matches!(sec, ["bin" | "test"]) && keys == ["name"] {
        if let Some(val) = parse_toml_string_literal(rhs)
            && !val.is_empty()
        {
            info.declared_crates.insert(val.replace('-', "_"));
        }
        return true;
    }
    false
}

#[derive(Default)]
struct ManifestParseState {
    info: ParsedCargoManifestInfo,
    explicit_lib_name: Option<String>,
    declared_dep_slots: HashSet<String>,
    local_path_dep_slots: HashSet<String>,
}

fn record_dep_path_locality(
    workspace: &Path,
    manifest_dir: &Path,
    dep_p: &str,
    slot_key: Option<String>,
    state: &mut ManifestParseState,
) {
    if local_dep_path_manifest_in_workspace(workspace, manifest_dir, dep_p) {
        if let Some(slot) = slot_key {
            state.local_path_dep_slots.insert(slot);
        }
    } else {
        state.info.has_external_path_dep = true;
    }
}

fn apply_manifest_dep_kv(
    workspace: &Path,
    manifest_dir: &Path,
    section_is_array: bool,
    sec: &[&str],
    keys: &[&str],
    rhs: &str,
    state: &mut ManifestParseState,
) {
    if section_is_array {
        return;
    }
    let in_dep_table = matches!(sec, [dep_sec] if is_dep_section_name(dep_sec))
        || matches!(sec, ["target", _, dep_sec] if is_dep_section_name(dep_sec));
    if in_dep_table && let Some(&dep_key) = keys.first() {
        let slot_key = format!("{}:{dep_key}", sec.join("."));
        state.declared_dep_slots.insert(slot_key.clone());
        state
            .info
            .dependency_crates
            .insert(dep_key.replace('-', "_"));
        match keys {
            [_] if rhs.starts_with('{') => {
                if let Some(pkg) = parse_toml_inline_table_string(rhs, "package")
                    && !pkg.is_empty()
                {
                    state.info.dependency_crates.insert(pkg.replace('-', "_"));
                }
                if let Some(dep_p) = parse_toml_inline_table_string(rhs, "path") {
                    record_dep_path_locality(
                        workspace,
                        manifest_dir,
                        &dep_p,
                        Some(slot_key),
                        state,
                    );
                }
            }
            [_, "package"] => {
                if let Some(pkg) = parse_toml_string_literal(rhs)
                    && !pkg.is_empty()
                {
                    state.info.dependency_crates.insert(pkg.replace('-', "_"));
                }
            }
            [_, "path"] => {
                if let Some(dep_p) = parse_toml_string_literal(rhs) {
                    record_dep_path_locality(
                        workspace,
                        manifest_dir,
                        &dep_p,
                        Some(slot_key),
                        state,
                    );
                }
            }
            _ => {}
        }
        return;
    }
    let dep_subtable_slot = match sec {
        [dep_sec, dep_name] if is_dep_section_name(dep_sec) => {
            Some(format!("{dep_sec}:{dep_name}"))
        }
        ["target", cfg_expr, dep_sec, dep_name] if is_dep_section_name(dep_sec) => {
            Some(format!("target.{cfg_expr}.{dep_sec}:{dep_name}"))
        }
        _ => None,
    };
    if let Some(slot_key) = dep_subtable_slot {
        match keys {
            ["package"] => {
                if let Some(pkg) = parse_toml_string_literal(rhs)
                    && !pkg.is_empty()
                {
                    state.info.dependency_crates.insert(pkg.replace('-', "_"));
                }
            }
            ["path"] => {
                if let Some(dep_p) = parse_toml_string_literal(rhs) {
                    record_dep_path_locality(
                        workspace,
                        manifest_dir,
                        &dep_p,
                        Some(slot_key),
                        state,
                    );
                }
            }
            _ => {}
        }
        return;
    }
    if matches!(sec, ["workspace", "dependencies", ..]) {
        let dep_path = match (sec.len(), keys) {
            (2, [_]) if rhs.starts_with('{') => parse_toml_inline_table_string(rhs, "path"),
            (2, [_, "path"]) | (3, ["path"]) => parse_toml_string_literal(rhs),
            _ => None,
        };
        if let Some(dep_p) = dep_path {
            record_dep_path_locality(workspace, manifest_dir, &dep_p, None, state);
        }
    }
}

/// Parses a `Cargo.toml` manifest handling quoted/spaced TOML table headers (`[ package ]`,
/// `["package"]`, `[[test]]`, `[target.'...'.dependencies]`, etc.) to extract declared crate/target
/// identities, declared dependency crate names (including renamed `package = "..."`), and whether
/// any dependency is external/non-local (requiring `cargo metadata` target resolution).
fn parse_cargo_manifest_info(
    workspace: &Path,
    manifest_path: &Path,
) -> Option<ParsedCargoManifestInfo> {
    let meta = std::fs::symlink_metadata(manifest_path).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return None;
    }
    let text = std::fs::read_to_string(manifest_path).ok()?;
    let manifest_dir = manifest_path.parent().unwrap_or(workspace);
    let mut state = ManifestParseState::default();
    let mut section_is_array = false;
    let mut section: Vec<String> = Vec::new();

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let Some((is_arr, segs)) = parse_toml_header(line) else {
                section_is_array = false;
                section.clear();
                section.push("<invalid>".to_string());
                continue;
            };
            section_is_array = is_arr;
            section = segs;
            let sec_refs: Vec<&str> = section.iter().map(String::as_str).collect();
            record_manifest_dep_header(
                section_is_array,
                &sec_refs,
                &mut state.info,
                &mut state.declared_dep_slots,
            );
            continue;
        }
        let Some((lhs, rhs)) = split_once_toml_outside_quotes(line, '=') else {
            continue;
        };
        let Some(key_segs) = parse_toml_key_path(lhs) else {
            continue;
        };
        let sec_refs: Vec<&str> = section.iter().map(String::as_str).collect();
        let key_refs: Vec<&str> = key_segs.iter().map(String::as_str).collect();
        let rhs = rhs.trim();
        if apply_manifest_identity_kv(
            section_is_array,
            &sec_refs,
            &key_refs,
            rhs,
            &mut state.info,
            &mut state.explicit_lib_name,
        ) {
            continue;
        }
        apply_manifest_dep_kv(
            workspace,
            manifest_dir,
            section_is_array,
            &sec_refs,
            &key_refs,
            rhs,
            &mut state,
        );
    }
    if let Some(lib_name) = state.explicit_lib_name {
        state.info.linkable_crates.insert(lib_name);
    } else if let Some(pkg_name) = &state.info.package_name {
        state.info.linkable_crates.insert(pkg_name.clone());
    }
    if state
        .declared_dep_slots
        .iter()
        .any(|slot| !state.local_path_dep_slots.contains(slot))
    {
        state.info.has_non_local_dep = true;
    }
    Some(state.info)
}

fn parse_cargo_lock_package_counts(lock_path: &Path) -> Option<HashMap<String, usize>> {
    let meta = std::fs::symlink_metadata(lock_path).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return None;
    }
    let text = std::fs::read_to_string(lock_path).ok()?;
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut in_package = false;
    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_package = matches!(
                parse_toml_header(line),
                Some((true, segs)) if segs.as_slice() == ["package"]
            );
            continue;
        }
        if in_package
            && let Some((lhs, rhs)) = split_once_toml_outside_quotes(line, '=')
            && let Some(segs) = parse_toml_key_path(lhs)
            && segs.as_slice() == ["name"]
            && let Some(val) = parse_toml_string_literal(rhs)
            && !val.is_empty()
        {
            *counts.entry(val.replace('-', "_")).or_insert(0) += 1;
        }
    }
    Some(counts)
}

pub(super) fn collect_pre_run_cargo_workspace_facts(workspace: &Path) -> PreRunCargoWorkspaceFacts {
    let mut facts = PreRunCargoWorkspaceFacts::default();
    let mut inspected = 0usize;
    walk_cargo_workspace_files(&[workspace.to_path_buf()], |event| {
        let WalkEvent::File {
            path,
            name: name_str,
        } = event
        else {
            return WalkControl::Continue;
        };
        let is_relevant =
            name_str.ends_with(".rs") || name_str == "Cargo.toml" || name_str == "Cargo.lock";
        if !is_relevant {
            return WalkControl::Continue;
        }
        inspected += 1;
        if inspected > 16_384 {
            facts.scan_truncated = true;
            return WalkControl::Stop;
        }
        let Ok(rel) = path.strip_prefix(workspace) else {
            return WalkControl::Continue;
        };
        let rel_key = normalize_ws_rel_key(&rel.to_string_lossy());
        if name_str.ends_with(".rs") {
            facts.pre_existing_rs_rel_paths.insert(rel_key);
        } else if name_str == "Cargo.toml" {
            let Some(info) = parse_cargo_manifest_info(workspace, path) else {
                facts.scan_truncated = true;
                return WalkControl::Continue;
            };
            if info.has_external_path_dep {
                facts.has_external_path_dep = true;
            }
            if info.has_non_local_dep {
                facts.has_non_local_dep = true;
            }
            for crate_name in &info.linkable_crates {
                facts
                    .crate_name_owners
                    .entry(crate_name.clone())
                    .or_default()
                    .insert(rel_key.clone());
            }
            facts.manifests.insert(rel_key, info);
        } else if name_str == "Cargo.lock"
            && let Some(counts) = parse_cargo_lock_package_counts(path)
        {
            for (crate_name, count) in counts {
                let slot = facts.cargo_lock_max_counts.entry(crate_name).or_insert(0);
                *slot = (*slot).max(count);
            }
        }
        WalkControl::Continue
    });
    facts
}

#[derive(Default)]
struct MetadataGraphSeed {
    resolved_linkable_owners: HashMap<String, HashSet<String>>,
    pkg_id_to_linkable: HashMap<String, HashSet<String>>,
    proc_macro_pkg_ids: HashSet<String>,
    ws_manifest_to_pkg_id: HashMap<String, String>,
    ws_pkg_id_to_rel_dir: HashMap<String, String>,
    ws_pkg_name_to_id: HashMap<String, String>,
    ws_pkg_ids_with_external_target_src: HashSet<String>,
}

fn ingest_metadata_package_targets(
    facts: &mut PreRunCargoWorkspaceFacts,
    seed: &mut MetadataGraphSeed,
    pkg_id: &str,
    owner_key: &str,
    is_workspace_manifest: bool,
    canon_pkg_dir: Option<&Path>,
    targets: &[Value],
) {
    let mut pkg_has_runtime_lib = false;
    let mut pkg_has_proc_macro = false;
    for target in targets {
        if is_workspace_manifest {
            let target_within_pkg_dir = target
                .get("src_path")
                .and_then(Value::as_str)
                .zip(canon_pkg_dir)
                .is_some_and(|(src_str, pkg_dir)| {
                    let src_path = Path::new(src_str);
                    let canon_src = assertledger_engine::common::node_realpath(src_path)
                        .unwrap_or_else(|_| src_path.to_path_buf());
                    canon_src.starts_with(pkg_dir)
                });
            if !target_within_pkg_dir {
                seed.ws_pkg_ids_with_external_target_src
                    .insert(pkg_id.to_string());
            }
        }
        let Some(tname) = target.get("name").and_then(Value::as_str) else {
            continue;
        };
        if tname.is_empty() {
            continue;
        }
        let kinds: Vec<&str> = target
            .get("kind")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let is_runtime_linkable_crate = kinds
            .iter()
            .any(|k| matches!(*k, "lib" | "rlib" | "dylib" | "cdylib" | "staticlib"));
        let is_proc_macro_target = kinds.contains(&"proc-macro");
        let is_candidate_target = kinds.iter().any(|k| matches!(*k, "bin" | "test"));
        if is_runtime_linkable_crate {
            pkg_has_runtime_lib = true;
            let norm = tname.replace('-', "_");
            seed.resolved_linkable_owners
                .entry(norm.clone())
                .or_default()
                .insert(owner_key.to_string());
            seed.pkg_id_to_linkable
                .entry(pkg_id.to_string())
                .or_default()
                .insert(norm.clone());
            if is_workspace_manifest && let Some(m) = facts.manifests.get_mut(owner_key) {
                m.declared_crates.insert(norm.clone());
                m.linkable_crates.insert(norm);
            }
        } else if is_proc_macro_target {
            pkg_has_proc_macro = true;
            if is_workspace_manifest && let Some(m) = facts.manifests.get_mut(owner_key) {
                m.declared_crates.insert(tname.replace('-', "_"));
            }
        } else if is_workspace_manifest
            && is_candidate_target
            && let Some(m) = facts.manifests.get_mut(owner_key)
        {
            m.declared_crates.insert(tname.replace('-', "_"));
        }
    }
    if pkg_has_proc_macro && !pkg_has_runtime_lib {
        seed.proc_macro_pkg_ids.insert(pkg_id.to_string());
    }
}

fn ingest_cargo_metadata_packages(
    facts: &mut PreRunCargoWorkspaceFacts,
    workspace: &Path,
    packages: &[Value],
) -> Option<MetadataGraphSeed> {
    let canon_ws = assertledger_engine::common::node_realpath(workspace)
        .unwrap_or_else(|_| workspace.to_path_buf());
    let mut seed = MetadataGraphSeed::default();
    for pkg in packages {
        let pkg_id = pkg.get("id").and_then(Value::as_str)?;
        let mp_str = pkg.get("manifest_path").and_then(Value::as_str)?;
        let mp_path = Path::new(mp_str);
        let canon_mp = assertledger_engine::common::node_realpath(mp_path)
            .unwrap_or_else(|_| mp_path.to_path_buf());
        let owner_key = canon_mp
            .strip_prefix(&canon_ws)
            .or_else(|_| mp_path.strip_prefix(workspace))
            .map(|rel| normalize_ws_rel_key(&rel.to_string_lossy()))
            .unwrap_or_else(|_| format!("external:{pkg_id}"));
        if !owner_key.starts_with("external:") {
            facts.manifests.entry(owner_key.clone()).or_default();
        }
        let is_workspace_manifest = facts.manifests.contains_key(&owner_key);
        if is_workspace_manifest {
            seed.ws_manifest_to_pkg_id
                .insert(owner_key.clone(), pkg_id.to_string());
            if let Some(pkg_dir) = canon_mp.parent() {
                let rel_dir = pkg_dir
                    .strip_prefix(&canon_ws)
                    .or_else(|_| {
                        mp_path
                            .parent()
                            .and_then(|p| p.strip_prefix(workspace).ok())
                            .ok_or(())
                    })
                    .map(|rel| rel.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                seed.ws_pkg_id_to_rel_dir
                    .insert(pkg_id.to_string(), rel_dir);
            }
            if let Some(raw_pkg_name) = pkg.get("name").and_then(Value::as_str)
                && !raw_pkg_name.is_empty()
            {
                seed.ws_pkg_name_to_id
                    .insert(raw_pkg_name.to_string(), pkg_id.to_string());
            }
        }
        let targets = pkg.get("targets").and_then(Value::as_array)?;
        ingest_metadata_package_targets(
            facts,
            &mut seed,
            pkg_id,
            &owner_key,
            is_workspace_manifest,
            canon_mp.parent(),
            targets,
        );
        if let Some(pkg_name) = pkg.get("name").and_then(Value::as_str)
            && !pkg_name.is_empty()
            && is_workspace_manifest
            && let Some(m) = facts.manifests.get_mut(&owner_key)
        {
            m.package_name
                .get_or_insert_with(|| pkg_name.replace('-', "_"));
        }
    }
    Some(seed)
}

struct ResolveAdjacency<'a> {
    normal: HashMap<&'a str, Vec<&'a str>>,
    dev: HashMap<&'a str, Vec<&'a str>>,
    all: HashMap<&'a str, Vec<&'a str>>,
}

fn classify_dep_kinds(dep: &Value) -> (bool, bool) {
    match dep.get("dep_kinds").and_then(Value::as_array) {
        None => (true, false),
        Some(arr) if arr.is_empty() => (true, false),
        Some(arr) => {
            let mut has_normal = false;
            let mut has_dev = false;
            for entry in arr {
                match entry.get("kind") {
                    None | Some(Value::Null) => has_normal = true,
                    Some(Value::String(k)) if k == "dev" => has_dev = true,
                    _ => {}
                }
            }
            (has_normal, has_dev)
        }
    }
}

fn build_resolve_adjacency(nodes: &[Value]) -> Option<ResolveAdjacency<'_>> {
    let mut adj = ResolveAdjacency {
        normal: HashMap::new(),
        dev: HashMap::new(),
        all: HashMap::new(),
    };
    for node in nodes {
        let id = node.get("id").and_then(Value::as_str)?;
        if let Some(detailed_deps) = node.get("deps").and_then(Value::as_array) {
            let mut normal_edges = Vec::new();
            let mut dev_edges = Vec::new();
            let mut all_edges = Vec::new();
            for dep in detailed_deps {
                let Some(pkg_id) = dep.get("pkg").and_then(Value::as_str) else {
                    continue;
                };
                all_edges.push(pkg_id);
                let (is_normal, is_dev) = classify_dep_kinds(dep);
                if is_normal {
                    normal_edges.push(pkg_id);
                } else if is_dev {
                    dev_edges.push(pkg_id);
                }
            }
            adj.normal.insert(id, normal_edges);
            adj.dev.insert(id, dev_edges);
            adj.all.insert(id, all_edges);
        } else {
            let deps: Vec<&str> = node
                .get("dependencies")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            adj.all.insert(id, deps.clone());
            adj.normal.insert(id, deps);
        }
    }
    Some(adj)
}

fn compute_reachable_dep_crates(
    seed: &MetadataGraphSeed,
    adj: &ResolveAdjacency<'_>,
) -> HashMap<String, HashSet<String>> {
    let mut reachable_map: HashMap<String, HashSet<String>> = HashMap::new();
    for (manifest_rel, root_pkg_id) in &seed.ws_manifest_to_pkg_id {
        if !adj.normal.contains_key(root_pkg_id.as_str()) {
            continue;
        }
        let mut visited: HashSet<&str> = HashSet::from([root_pkg_id.as_str()]);
        let mut queue: VecDeque<&str> = VecDeque::from([root_pkg_id.as_str()]);
        let mut dep_crates: HashSet<String> = HashSet::new();
        while let Some(cur) = queue.pop_front() {
            let normal_iter = adj.normal.get(cur).into_iter().flatten();
            let dev_iter = (cur == root_pkg_id.as_str())
                .then(|| adj.dev.get(cur))
                .flatten()
                .into_iter()
                .flatten();
            for &dep_id in normal_iter.chain(dev_iter) {
                if seed.proc_macro_pkg_ids.contains(dep_id) || !visited.insert(dep_id) {
                    continue;
                }
                if let Some(crates) = seed.pkg_id_to_linkable.get(dep_id) {
                    dep_crates.extend(crates.iter().cloned());
                }
                queue.push_back(dep_id);
            }
        }
        reachable_map.insert(manifest_rel.clone(), dep_crates);
    }
    reachable_map
}

fn compute_reverse_dep_crates(
    seed: &MetadataGraphSeed,
    adj: &ResolveAdjacency<'_>,
) -> HashMap<String, HashSet<String>> {
    let mut rev_adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for (&src, dsts) in adj.normal.iter().chain(adj.dev.iter()) {
        for &dst in dsts {
            rev_adj.entry(dst).or_default().push(src);
        }
    }
    let mut reverse_dep_map: HashMap<String, HashSet<String>> = HashMap::new();
    for (manifest_rel, root_pkg_id) in &seed.ws_manifest_to_pkg_id {
        let mut visited: HashSet<&str> = HashSet::from([root_pkg_id.as_str()]);
        let mut queue: VecDeque<&str> = VecDeque::from([root_pkg_id.as_str()]);
        let mut dependents: HashSet<String> = HashSet::new();
        while let Some(cur) = queue.pop_front() {
            for &parent_id in rev_adj.get(cur).into_iter().flatten() {
                if visited.insert(parent_id) {
                    if let Some(crates) = seed.pkg_id_to_linkable.get(parent_id) {
                        dependents.extend(crates.iter().cloned());
                    }
                    queue.push_back(parent_id);
                }
            }
        }
        reverse_dep_map.insert(manifest_rel.clone(), dependents);
    }
    reverse_dep_map
}

fn compute_workspace_pkg_closures(
    seed: &MetadataGraphSeed,
    adj: &ResolveAdjacency<'_>,
) -> HashMap<String, Vec<String>> {
    let mut closure_rel_dirs: HashMap<String, Vec<String>> = HashMap::new();
    for (pkg_name, root_pkg_id) in &seed.ws_pkg_name_to_id {
        let mut visited: HashSet<&str> = HashSet::from([root_pkg_id.as_str()]);
        let mut queue: VecDeque<&str> = VecDeque::from([root_pkg_id.as_str()]);
        let mut dirs: Vec<String> = Vec::new();
        let mut seen_dirs: HashSet<String> = HashSet::new();
        let mut has_external_target_src = false;
        while let Some(cur) = queue.pop_front() {
            if seed.ws_pkg_ids_with_external_target_src.contains(cur) {
                has_external_target_src = true;
                break;
            }
            if let Some(dir) = seed.ws_pkg_id_to_rel_dir.get(cur)
                && seen_dirs.insert(dir.clone())
            {
                dirs.push(dir.clone());
            }
            for &dep_id in adj.all.get(cur).into_iter().flatten() {
                if visited.insert(dep_id) {
                    queue.push_back(dep_id);
                }
            }
        }
        if !has_external_target_src && !dirs.is_empty() {
            dirs.sort();
            closure_rel_dirs.insert(pkg_name.clone(), dirs);
        }
    }
    closure_rel_dirs
}

/// Applies `cargo metadata --format-version 1` JSON to `facts`, recording every resolved
/// package's rustc linkable target names (`[lib]` / `rlib` / `dylib` / `cdylib` / `staticlib` /
/// `proc-macro`) so a dependency whose `[lib] name` differs from its package name (e.g.
/// `dep-pkg` exposing `[lib] name = "app"`) is detected as a crate-identity collision.
pub(super) fn apply_cargo_metadata_json(
    facts: &mut PreRunCargoWorkspaceFacts,
    workspace: &Path,
    json: &Value,
) -> bool {
    let Some(packages) = json.get("packages").and_then(Value::as_array) else {
        return false;
    };
    let Some(seed) = ingest_cargo_metadata_packages(facts, workspace, packages) else {
        return false;
    };
    facts.crate_name_owners = seed.resolved_linkable_owners.clone();
    if let Some(nodes) = json
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(Value::as_array)
    {
        let Some(adj) = build_resolve_adjacency(nodes) else {
            return false;
        };
        facts.reachable_dep_linkable_crates = compute_reachable_dep_crates(&seed, &adj);
        facts.dep_crates_depending_on_pkg = compute_reverse_dep_crates(&seed, &adj);
        facts.workspace_pkg_closure_rel_dirs = compute_workspace_pkg_closures(&seed, &adj);
    }
    true
}

/// Parses `[build] target = "..."` (or top-level `build.target = "..."`) from a Cargo config TOML file.
fn parse_cargo_config_build_target_toml(text: &str) -> Option<String> {
    let mut section = String::new();
    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line
                .trim_matches(|c| c == '[' || c == ']')
                .trim()
                .to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        let is_target_key = (section == "build" && key == "target")
            || (section.is_empty() && key == "build.target");
        if !is_target_key {
            continue;
        }
        if let Some(triple) = val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        {
            let trimmed = triple.trim();
            if !trimmed.is_empty() && is_safe_cargo_value(trimmed) {
                return Some(trimmed.to_string());
            }
        } else if let Some(inner) = val.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let elems: Vec<&str> = inner
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if let [only] = elems.as_slice()
                && let Some(triple) = only
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| only.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            {
                let trimmed = triple.trim();
                if !trimmed.is_empty() && is_safe_cargo_value(trimmed) {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

/// Reads a regular, non-symlink Cargo config file up to `MAX_CARGO_CONFIG_FILE_BYTES`,
/// refusing special files (character devices such as `/dev/zero`, FIFOs, sockets, symlinks)
/// and oversized files so adversarial configs can never exhaust host memory or block indefinitely.
fn read_bounded_regular_cargo_config(path: &Path) -> Option<String> {
    use std::io::Read as _;

    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_CARGO_CONFIG_FILE_BYTES as u64 {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let open_meta = file.metadata().ok()?;
    if !open_meta.file_type().is_file() || open_meta.len() > MAX_CARGO_CONFIG_FILE_BYTES as u64 {
        return None;
    }
    let mut buf = Vec::new();
    let cap = (MAX_CARGO_CONFIG_FILE_BYTES + 1) as u64;
    file.take(cap).read_to_end(&mut buf).ok()?;
    if buf.len() > MAX_CARGO_CONFIG_FILE_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Reads a Cargo config file strictly confined inside `root` without following any symlink
/// along intermediate directories or the target file, rejecting absolute paths and `..` traversal.
fn read_confined_workspace_cargo_config(root: &Path, rel: &Path) -> Option<String> {
    use std::path::Component;

    if rel.is_absolute() {
        return None;
    }
    let mut cur = root.to_path_buf();
    let mut saw_normal = false;
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                saw_normal = true;
                cur.push(seg);
                let meta = std::fs::symlink_metadata(&cur).ok()?;
                if meta.file_type().is_symlink() {
                    return None;
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if !saw_normal {
        return None;
    }
    read_bounded_regular_cargo_config(&cur)
}

/// Resolves Cargo's configured `build.target` from `CARGO_BUILD_TARGET` or `.cargo/config.toml` /
/// `.cargo/config` (walking upward from `start_dir`, then falling back to `CARGO_HOME`).
pub(super) fn read_configured_cargo_build_target(
    start_dir: &Path,
    env: &IndexMap<String, String>,
    is_container: bool,
) -> Option<String> {
    let env_target = if is_container {
        env.get("CARGO_BUILD_TARGET").cloned()
    } else {
        env.get("CARGO_BUILD_TARGET")
            .cloned()
            .or_else(|| std::env::var("CARGO_BUILD_TARGET").ok())
    };
    if let Some(val) = env_target {
        let trimmed = val.trim();
        if !trimmed.is_empty() && is_safe_cargo_value(trimmed) {
            return Some(trimmed.to_string());
        }
    }
    if is_container {
        let legacy_rel = Path::new(".cargo").join("config");
        let text = if std::fs::symlink_metadata(start_dir.join(&legacy_rel)).is_ok() {
            read_confined_workspace_cargo_config(start_dir, &legacy_rel)
        } else {
            read_confined_workspace_cargo_config(
                start_dir,
                &Path::new(".cargo").join("config.toml"),
            )
        };
        return text.and_then(|t| parse_cargo_config_build_target_toml(&t));
    }
    let mut dir = Some(start_dir);
    while let Some(cur) = dir {
        let legacy = cur.join(".cargo").join("config");
        let cfg_path = if legacy.is_file() {
            Some(legacy)
        } else {
            let toml = cur.join(".cargo").join("config.toml");
            toml.is_file().then_some(toml)
        };
        if let Some(path) = cfg_path
            && let Some(text) = read_bounded_regular_cargo_config(&path)
            && let Some(triple) = parse_cargo_config_build_target_toml(&text)
        {
            return Some(triple);
        }
        dir = cur.parent();
    }
    let cargo_home = env
        .get("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("CARGO_HOME").map(PathBuf::from))
        .or_else(|| {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(|h| PathBuf::from(h).join(".cargo"))
        });
    if let Some(home) = cargo_home {
        let legacy = home.join("config");
        let cfg_path = if legacy.is_file() {
            Some(legacy)
        } else {
            let toml = home.join("config.toml");
            toml.is_file().then_some(toml)
        };
        if let Some(path) = cfg_path
            && let Some(text) = read_bounded_regular_cargo_config(&path)
            && let Some(triple) = parse_cargo_config_build_target_toml(&text)
        {
            return Some(triple);
        }
    }
    None
}

/// Extracts `build.target` from `--config <KEY=VALUE|PATH>` / `--config=<KEY=VALUE|PATH>`
/// command-line overrides in `extra_args` (last matching override wins, matching Cargo).
///
/// In container mode (`is_container == true`), path-valued `--config` arguments are restricted to
/// bounded, non-symlink, workspace-relative regular files inside `cwd` so repository-controlled
/// arguments such as `--config /dev/zero` or `--config ../secret` never touch host paths outside
/// the snapshot or exhaust host memory before the container runs.
pub(super) fn read_cli_config_build_target(
    extra_args: &[String],
    cwd: &Path,
    is_container: bool,
) -> Option<String> {
    let mut found: Option<String> = None;
    let mut idx = 0usize;
    while let Some(arg) = extra_args.get(idx) {
        let spec = if arg == "--config" {
            idx += 1;
            extra_args.get(idx).map(String::as_str)
        } else {
            arg.strip_prefix("--config=")
        };
        if let Some(raw_spec) = spec {
            let trimmed = raw_spec.trim();
            if trimmed.contains('=') {
                if trimmed.len() <= MAX_CARGO_CONFIG_FILE_BYTES
                    && let Some(triple) = parse_cargo_config_build_target_toml(trimmed)
                {
                    found = Some(triple);
                }
            } else if !trimmed.is_empty() {
                let p = Path::new(trimmed);
                let text = if is_container {
                    read_confined_workspace_cargo_config(cwd, p)
                } else {
                    let path = if p.is_absolute() {
                        p.to_path_buf()
                    } else {
                        cwd.join(p)
                    };
                    read_bounded_regular_cargo_config(&path)
                };
                if let Some(text) = text
                    && let Some(triple) = parse_cargo_config_build_target_toml(&text)
                {
                    found = Some(triple);
                }
            }
        }
        idx += 1;
    }
    found
}

async fn resolve_effective_cargo_target_triple(
    cfg: &CargoVerifyConfig<'_>,
    cwd: &str,
    env: &IndexMap<String, String>,
    container_backend: Option<&ContainerBackend>,
    workspace: &Path,
    run_dir: &Path,
) -> Result<Option<String>, String> {
    let mut idx = 0usize;
    while let Some(arg) = cfg.extra_args.get(idx) {
        if arg == "--target" {
            if let Some(val) = cfg.extra_args.get(idx + 1)
                && is_safe_cargo_value(val)
            {
                return Ok(Some(val.clone()));
            }
        } else if let Some(val) = arg.strip_prefix("--target=")
            && is_safe_cargo_value(val)
        {
            return Ok(Some(val.to_string()));
        }
        idx += 1;
    }
    if let Some(cli_cfg_target) =
        read_cli_config_build_target(cfg.extra_args, Path::new(cwd), container_backend.is_some())
    {
        return Ok(Some(cli_cfg_target));
    }
    let effective_env = if let Some(backend) = container_backend {
        let mut merged = IndexMap::new();
        for entry in &backend.isolation.environment {
            merged.insert(entry.name.clone(), entry.value.clone());
        }
        for (k, v) in env {
            merged.insert(k.clone(), v.clone());
        }
        merged
    } else {
        env.clone()
    };
    if let Some(configured) = read_configured_cargo_build_target(
        Path::new(cwd),
        &effective_env,
        container_backend.is_some(),
    ) {
        return Ok(Some(configured));
    }
    let rustc_exe = effective_env
        .get("RUSTC")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "rustc".to_string());
    let proc = match run_cargo_exec(
        ProcessInput {
            executable: rustc_exe,
            args: vec!["-vV".to_string()],
            cwd: cwd.to_string(),
            environment: env.clone(),
            timeout_ms: 15_000,
            maximum_output_bytes: 65_536,
        },
        container_backend,
        workspace,
        run_dir,
    )
    .await
    {
        Ok(proc) => proc,
        Err(err) if err.contains("CONTAINER_CLEANUP_FAILED") => return Err(err),
        Err(_) => return Ok(None),
    };
    if proc.outcome != ProcessOutcome::Pass || proc.exit_code != Some(0) {
        return Ok(None);
    }
    Ok(proc
        .stdout
        .text
        .lines()
        .find_map(|line| line.trim().strip_prefix("host:"))
        .map(str::trim)
        .filter(|triple| !triple.is_empty() && is_safe_cargo_value(triple))
        .map(str::to_string))
}

fn build_cargo_metadata_args(
    cfg: &CargoVerifyConfig<'_>,
    effective_triple: Option<&str>,
) -> Option<Vec<String>> {
    let mut args = vec![
        "metadata".to_string(),
        "--format-version".to_string(),
        "1".to_string(),
        "--offline".to_string(),
    ];
    if let Some(triple) = effective_triple {
        args.push("--filter-platform".to_string());
        args.push(triple.to_string());
    }
    let mut idx = 0usize;
    while let Some(arg) = cfg.extra_args.get(idx) {
        if !is_safe_cargo_arg(arg) {
            return None;
        }
        if matches!(
            arg.as_str(),
            "--all-features" | "--no-default-features" | "--locked" | "--frozen"
        ) {
            args.push(arg.clone());
        } else if matches!(
            arg.as_str(),
            "--manifest-path" | "--features" | "-F" | "--config"
        ) {
            if let Some(val) = cfg.extra_args.get(idx + 1)
                && is_safe_cargo_arg(val)
            {
                args.push(arg.clone());
                args.push(val.clone());
                idx += 1;
            }
        } else if arg.starts_with("--manifest-path=")
            || arg.starts_with("--features=")
            || arg.starts_with("-F")
            || arg.starts_with("--config=")
        {
            args.push(arg.clone());
        }
        idx += 1;
    }
    Some(args)
}

fn build_cargo_tree_args(
    cfg: &CargoVerifyConfig<'_>,
    effective_triple: Option<&str>,
) -> Option<Vec<String>> {
    let mut tree_args = vec![
        "tree".to_string(),
        "--offline".to_string(),
        "--edges".to_string(),
        "no-build,no-proc-macro".to_string(),
        "--prefix".to_string(),
        "depth".to_string(),
        "--format".to_string(),
        "{p} || {lib}".to_string(),
    ];
    if let Some(triple) = effective_triple {
        tree_args.push("--target".to_string());
        tree_args.push(triple.to_string());
    }
    if let Some(pkg) = cfg.package {
        if !is_safe_cargo_value(pkg) {
            return None;
        }
        tree_args.push("-p".to_string());
        tree_args.push(pkg.to_string());
    }
    let mut tidx = 0usize;
    while let Some(arg) = cfg.extra_args.get(tidx) {
        if !is_safe_cargo_arg(arg) {
            return None;
        }
        if arg == "--all" {
            tree_args.push("--workspace".to_string());
        } else if matches!(
            arg.as_str(),
            "--workspace" | "--all-features" | "--no-default-features" | "--locked" | "--frozen"
        ) {
            tree_args.push(arg.clone());
        } else if matches!(
            arg.as_str(),
            "-p" | "--package" | "--exclude" | "--manifest-path" | "--features" | "-F" | "--config"
        ) {
            if let Some(val) = cfg.extra_args.get(tidx + 1)
                && is_safe_cargo_arg(val)
            {
                tree_args.push(arg.clone());
                tree_args.push(val.clone());
                tidx += 1;
            }
        } else if arg.starts_with("--package=")
            || (arg.starts_with("-p") && arg.len() > 2)
            || arg.starts_with("--exclude=")
            || arg.starts_with("--manifest-path=")
            || arg.starts_with("--features=")
            || (arg.starts_with("-F") && arg.len() > 2)
            || arg.starts_with("--config=")
        {
            tree_args.push(arg.clone());
        }
        tidx += 1;
    }
    Some(tree_args)
}

pub(super) struct CargoMetadataExecCtx<'a> {
    pub(super) cfg: &'a CargoVerifyConfig<'a>,
    pub(super) canonical_workspace: &'a Path,
    pub(super) attribution_workspace: &'a Path,
    pub(super) cwd: &'a str,
    pub(super) env: &'a IndexMap<String, String>,
    pub(super) timeout_ms: u64,
    pub(super) container_backend: Option<&'a ContainerBackend>,
    pub(super) run_dir: &'a Path,
}

/// Unconditionally resolves exact rustc target names across the offline dependency graph via
/// `cargo metadata --format-version 1 --offline --filter-platform <target>` BEFORE executing
/// tests so Cargo's own TOML parser and resolver (scoped to the execution platform so uncached
/// foreign-OS deps never break offline metadata) is authoritative for crate-identity uniqueness.
/// Sets `require_metadata = true` so relative-frame attribution fails closed whenever metadata
/// resolution does not succeed.
pub(super) async fn augment_pre_run_facts_with_cargo_metadata(
    facts: &mut PreRunCargoWorkspaceFacts,
    ctx: &CargoMetadataExecCtx<'_>,
) -> Result<(), String> {
    facts.require_metadata = true;
    if facts.scan_truncated {
        return Ok(());
    }
    let effective_triple = resolve_effective_cargo_target_triple(
        ctx.cfg,
        ctx.cwd,
        ctx.env,
        ctx.container_backend,
        ctx.canonical_workspace,
        ctx.run_dir,
    )
    .await?;
    let Some(args) = build_cargo_metadata_args(ctx.cfg, effective_triple.as_deref()) else {
        return Ok(());
    };
    let meta_timeout = ctx.timeout_ms.clamp(2_000, 30_000);
    let proc = match run_cargo_exec(
        ProcessInput {
            executable: ctx.cfg.executable.to_string(),
            args,
            cwd: ctx.cwd.to_string(),
            environment: ctx.env.clone(),
            timeout_ms: meta_timeout,
            maximum_output_bytes: 16 * 1024 * 1024,
        },
        ctx.container_backend,
        ctx.canonical_workspace,
        ctx.run_dir,
    )
    .await
    {
        Ok(proc) => proc,
        Err(err) if err.contains("CONTAINER_CLEANUP_FAILED") => return Err(err),
        Err(_) => return Ok(()),
    };
    if proc.outcome != ProcessOutcome::Pass || proc.exit_code != Some(0) || proc.stdout.truncated {
        return Ok(());
    }
    let Ok(json) = serde_json::from_str::<Value>(&proc.stdout.text) else {
        return Ok(());
    };
    if !apply_cargo_metadata_json(facts, ctx.attribution_workspace, &json) {
        return Ok(());
    }
    facts.metadata_verified = true;
    let Some(tree_args) = build_cargo_tree_args(ctx.cfg, effective_triple.as_deref()) else {
        return Ok(());
    };
    match run_cargo_exec(
        ProcessInput {
            executable: ctx.cfg.executable.to_string(),
            args: tree_args,
            cwd: ctx.cwd.to_string(),
            environment: ctx.env.clone(),
            timeout_ms: meta_timeout,
            maximum_output_bytes: 16 * 1024 * 1024,
        },
        ctx.container_backend,
        ctx.canonical_workspace,
        ctx.run_dir,
    )
    .await
    {
        Ok(tree_proc)
            if tree_proc.outcome == ProcessOutcome::Pass
                && tree_proc.exit_code == Some(0)
                && !tree_proc.stdout.truncated =>
        {
            apply_cargo_tree_output(facts, ctx.attribution_workspace, &tree_proc.stdout.text);
        }
        Err(err) if err.contains("CONTAINER_CLEANUP_FAILED") => return Err(err),
        _ => {}
    }
    Ok(())
}

/// Parses `cargo tree --offline --prefix depth --format "{p} || {lib}"` output and refines
/// `facts.reachable_dep_linkable_crates` for each depth-0 workspace root manifest so collisions
/// reflect the exact selected package & feature set (without over-approximation from workspace-wide
/// feature unification across unselected sibling members).
pub(super) fn apply_cargo_tree_output(
    facts: &mut PreRunCargoWorkspaceFacts,
    workspace: &Path,
    stdout: &str,
) -> bool {
    let canon_ws = assertledger_engine::common::node_realpath(workspace)
        .unwrap_or_else(|_| workspace.to_path_buf());
    let mut adj: HashMap<String, Vec<String>> = HashMap::new();
    let mut pkg_to_lib: HashMap<String, String> = HashMap::new();
    let mut roots: Vec<String> = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let digit_len = line.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 {
            continue;
        }
        let Some((depth_str, after_depth)) = line.split_at_checked(digit_len) else {
            return false;
        };
        let Ok(depth) = depth_str.parse::<usize>() else {
            return false;
        };
        let rest = after_depth.trim();
        let rest = rest.strip_suffix(" (*)").unwrap_or(rest).trim();
        let Some((pkg_part, lib_part)) = rest.split_once("||") else {
            return false;
        };
        let pkg_label = pkg_part.trim().to_string();
        if pkg_label.is_empty() {
            return false;
        }
        let lib_norm = lib_part.trim().replace('-', "_");
        if !lib_norm.is_empty() {
            pkg_to_lib.insert(pkg_label.clone(), lib_norm);
        }
        if depth == 0 {
            roots.push(pkg_label.clone());
            stack.clear();
            stack.push(pkg_label);
        } else {
            let Some(parent) = stack.get(depth - 1).cloned() else {
                return false;
            };
            adj.entry(parent).or_default().push(pkg_label.clone());
            stack.truncate(depth);
            stack.push(pkg_label);
        }
    }
    if roots.is_empty() {
        return false;
    }
    let resolve_root_manifest_rel = |pkg_label: &str| -> Option<String> {
        let trimmed = pkg_label
            .strip_suffix(" (proc-macro)")
            .unwrap_or(pkg_label)
            .trim();
        let (_, after_open) = trimmed.split_once('(')?;
        let (inner, _) = after_open.rsplit_once(')')?;
        let inner = inner.trim();
        if inner.is_empty() {
            return None;
        }
        let raw_mp = Path::new(inner).join("Cargo.toml");
        let canon_mp =
            assertledger_engine::common::node_realpath(&raw_mp).unwrap_or_else(|_| raw_mp.clone());
        if let Ok(rel) = canon_mp
            .strip_prefix(&canon_ws)
            .or_else(|_| raw_mp.strip_prefix(workspace))
        {
            let key = normalize_ws_rel_key(&rel.to_string_lossy());
            if facts.manifests.contains_key(&key) {
                return Some(key);
            }
        }
        None
    };
    let mut updated_any = false;
    for root in &roots {
        let Some(manifest_rel) = resolve_root_manifest_rel(root) else {
            continue;
        };
        let mut visited: HashSet<&str> = HashSet::from([root.as_str()]);
        let mut queue: VecDeque<&str> = VecDeque::from([root.as_str()]);
        let mut dep_crates: HashSet<String> = HashSet::new();
        while let Some(cur) = queue.pop_front() {
            for dep in adj.get(cur).into_iter().flatten() {
                if visited.insert(dep.as_str()) {
                    if let Some(lib_name) = pkg_to_lib.get(dep) {
                        dep_crates.insert(lib_name.clone());
                    }
                    queue.push_back(dep.as_str());
                }
            }
        }
        if let Some(existing) = facts.reachable_dep_linkable_crates.get_mut(&manifest_rel) {
            existing.retain(|c| dep_crates.contains(c));
        } else {
            facts
                .reachable_dep_linkable_crates
                .insert(manifest_rel, dep_crates);
        }
        updated_any = true;
    }
    updated_any
}

pub(super) fn live_cargo_lock_max_count_for_crate(workspace: &Path, sym_crate: &str) -> usize {
    let mut max_count = 0usize;
    let mut inspected = 0usize;
    let mut truncated = false;
    walk_cargo_workspace_files(&[workspace.to_path_buf()], |event| {
        let WalkEvent::File {
            path,
            name: name_str,
        } = event
        else {
            return WalkControl::Continue;
        };
        if name_str != "Cargo.lock" {
            return WalkControl::Continue;
        }
        inspected += 1;
        if inspected > 256 {
            truncated = true;
            return WalkControl::Stop;
        }
        if let Some(counts) = parse_cargo_lock_package_counts(path)
            && let Some(&count) = counts.get(sym_crate)
        {
            max_count = max_count.max(count);
        }
        WalkControl::Continue
    });
    if truncated { usize::MAX } else { max_count }
}

/// Resolves the exact local workspace package directories to scan for assertion-macro shadowing
/// when `cargo test` is explicitly scoped to package(s) (`cfg.package` or `-p`/`--package`) and
/// authoritative `cargo metadata` is available. Returns `None` (falling back to a full workspace
/// scan) whenever `--workspace`/`--all` is requested or any package cannot be resolved cleanly.
pub(super) fn resolve_shadow_scan_roots(
    cfg: &CargoVerifyConfig<'_>,
    workspace: &Path,
    facts: Option<&PreRunCargoWorkspaceFacts>,
) -> Option<Vec<PathBuf>> {
    let facts = facts?;
    if !facts.metadata_verified || facts.scan_truncated {
        return None;
    }
    let mut selected_pkgs: Vec<String> = Vec::new();
    if let Some(pkg) = cfg.package {
        selected_pkgs.push(pkg.to_string());
    }
    let mut idx = 0usize;
    while let Some(arg) = cfg.extra_args.get(idx).map(String::as_str) {
        if matches!(arg, "--workspace" | "--all") {
            return None;
        }
        if matches!(arg, "-p" | "--package") {
            if let Some(val) = cfg.extra_args.get(idx + 1) {
                selected_pkgs.push(val.clone());
                idx += 2;
                continue;
            }
        } else if let Some(val) = arg.strip_prefix("--package=") {
            selected_pkgs.push(val.to_string());
        } else if let Some(val) = arg.strip_prefix("-p")
            && !val.is_empty()
        {
            selected_pkgs.push(val.to_string());
        }
        idx += 1;
    }
    if selected_pkgs.is_empty() {
        return None;
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    for pkg in &selected_pkgs {
        let pkg_name = pkg.split('@').next().unwrap_or(pkg.as_str());
        let pkg_rel_dirs = facts.workspace_pkg_closure_rel_dirs.get(pkg_name)?;
        for rel in pkg_rel_dirs {
            let abs = if rel.is_empty() {
                workspace.to_path_buf()
            } else {
                workspace.join(rel)
            };
            if seen.insert(abs.clone()) {
                roots.push(abs);
            }
        }
    }
    if roots.is_empty() { None } else { Some(roots) }
}

/// Precomputes campaign-wide `PreRunCargoWorkspaceFacts` once against the frozen snapshot
/// directory when no world/candidate overlay mutates Cargo manifests, lockfiles, or build scripts.
/// Returns `None` if `cargo metadata --offline` did not verify (e.g. cold registry cache before
/// the first `cargo test` run) so per-observation metadata resolution can retry cleanly.
pub(crate) async fn precompute_cargo_workspace_facts(
    cfg: &CargoVerifyConfig<'_>,
    snapshot_dir: &Path,
    env_map: &IndexMap<String, String>,
    timeout_ms: u64,
) -> Option<PreRunCargoWorkspaceFacts> {
    let canonical = assertledger_engine::common::node_realpath(snapshot_dir)
        .unwrap_or_else(|_| snapshot_dir.to_path_buf());
    let cwd = canonical.to_string_lossy().into_owned();
    let mut facts = collect_pre_run_cargo_workspace_facts(&canonical);
    let ctx = CargoMetadataExecCtx {
        cfg,
        canonical_workspace: &canonical,
        attribution_workspace: &canonical,
        cwd: &cwd,
        env: env_map,
        timeout_ms,
        container_backend: None,
        run_dir: &canonical,
    };
    if augment_pre_run_facts_with_cargo_metadata(&mut facts, &ctx)
        .await
        .is_err()
    {
        return None;
    }
    facts.metadata_verified.then_some(facts)
}
