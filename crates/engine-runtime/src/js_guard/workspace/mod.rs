//! Workspace-wide JS/TS assertion-API audit and cross-file taint join.
//!
//! Transitively audits candidate files, every relative module they import (static ESM,
//! dynamic `import(...)`, and CommonJS `require(...)`), and all executable JS/TS files
//! in the workspace (up to `WORKSPACE_JS_SCAN_FILE_LIMIT = 4096`), failing closed on
//! symlinks, workspace escapes, parse failures, and cross-file `stubGlobal` / `spyOn` leaks.

mod astro;
mod html;
mod js_scan;
mod sfc;
mod svelte;
mod vue;

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use super::JsGuardProfile;
use super::imports::{
    extract_relative_module_specifiers, is_executable_js_ts_file_name,
    is_known_non_executable_asset_file_name, normalize_lexical_path,
    path_escapes_or_traverses_symlink, raw_spec_escapes_or_traverses_symlink,
    resolve_local_js_module,
};
use super::policy::{
    FileGuardSummary, analyze_file, analyze_file_if_valid_js, analyze_file_with_asymmetric_taint,
    source_leaks_global_spy_mock_state, source_violates_stubbed_globals,
};
use sfc::extract_sfc_executable_blocks;

const WORKSPACE_JS_SCAN_FILE_LIMIT: usize = 4096;

type AuditedWorkspaceEntries = HashMap<PathBuf, Vec<(String, Option<&'static str>)>>;

#[derive(Default)]
struct WorkspaceAuditState {
    stubbed_globals: HashSet<String>,
    global_spies: HashSet<String>,
    any_uses_asymmetric_protected_ctor: bool,
    cand_already_tainted: HashSet<String>,
    audited_files: AuditedWorkspaceEntries,
}

impl WorkspaceAuditState {
    fn record_summary(&mut self, summary: FileGuardSummary) {
        self.stubbed_globals.extend(summary.stubbed_globals);
        self.global_spies.extend(summary.global_spies);
        self.any_uses_asymmetric_protected_ctor |= summary.uses_asymmetric_protected_ctor;
    }
}

fn is_sfc_component_file(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "vue" => Some("vue"),
        "svelte" => Some("svelte"),
        "astro" => Some("astro"),
        _ => None,
    }
}

fn shebang_kind(source: &str) -> Option<bool> {
    let first_line = source.lines().next()?;
    let rest = first_line.strip_prefix("#!")?;
    let lower = rest.to_ascii_lowercase();
    let is_js = lower.contains("node")
        || lower.contains("bun")
        || lower.contains("deno")
        || lower.contains("tsx")
        || lower.contains("ts-node");
    Some(is_js)
}

/// Transitively audits every relative module imported by candidate files regardless of
/// directory name (`dist/`, `coverage/`, etc.), skipping known non-executable static/binary
/// assets (`.png`, `.css`, `.svg`, `.json`), handling circular imports cleanly, and failing
/// closed on symlinks, workspace escapes, or computed dynamic imports.
fn candidate_imported_helpers_patch_assertions(
    workspace: &Path,
    cand_sources: &HashMap<String, String>,
    profile: JsGuardProfile,
    state: &mut WorkspaceAuditState,
) -> bool {
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut queue: VecDeque<(PathBuf, String)> = VecDeque::new();

    for (rel, content) in cand_sources {
        let full_cand = workspace.join(rel);
        let base_dir = normalize_lexical_path(
            &full_cand
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| workspace.to_path_buf()),
        );
        let Ok(specs) = extract_relative_module_specifiers(content, Some(Path::new(rel))) else {
            return true;
        };
        for spec in specs {
            queue.push_back((base_dir.clone(), spec));
        }
    }

    let mut depth_budget = 512usize;
    while let Some((base_dir, spec)) = queue.pop_front() {
        if depth_budget == 0 {
            return true;
        }
        depth_budget -= 1;

        let clean_spec = spec.split(['?', '#']).next().unwrap_or(&spec);
        if raw_spec_escapes_or_traverses_symlink(workspace, &base_dir, clean_spec) {
            return true;
        }
        let Some(target) = resolve_local_js_module(&base_dir, &spec) else {
            let has_known_asset_ext = is_known_non_executable_asset_file_name(clean_spec);
            if workspace.is_dir() && !has_known_asset_ext {
                return true;
            }
            continue;
        };
        if path_escapes_or_traverses_symlink(workspace, &target) {
            return true;
        }

        let file_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if is_known_non_executable_asset_file_name(file_name) || !visited.insert(target.clone()) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&target) else {
            return true;
        };
        if let Some(sfc_kind) = is_sfc_component_file(&target) {
            if audit_candidate_imported_sfc(&target, &text, sfc_kind, profile, state, &mut queue) {
                return true;
            }
            continue;
        }
        let summary = analyze_file(&text, Some(&target), false, profile);
        if summary.rejected {
            return true;
        }
        state.record_summary(summary);

        let Ok(next_specs) = extract_relative_module_specifiers(&text, Some(&target)) else {
            return true;
        };
        state
            .audited_files
            .insert(target.clone(), vec![(text, None)]);
        if let Some(next_dir) = target.parent() {
            for next_spec in next_specs {
                queue.push_back((next_dir.to_path_buf(), next_spec));
            }
        }
    }

    false
}

fn audit_candidate_imported_sfc(
    target: &Path,
    text: &str,
    sfc_kind: &str,
    profile: JsGuardProfile,
    state: &mut WorkspaceAuditState,
    queue: &mut VecDeque<(PathBuf, String)>,
) -> bool {
    let Ok(blocks) = extract_sfc_executable_blocks(text, sfc_kind, true) else {
        return true;
    };
    let mut audited_blocks: Vec<(String, Option<&'static str>)> = Vec::with_capacity(blocks.len());
    for (script_src, virtual_name) in blocks {
        let vpath = Path::new(virtual_name);
        let summary = analyze_file(&script_src, Some(vpath), false, profile);
        if summary.rejected {
            return true;
        }
        state.record_summary(summary);
        let Ok(next_specs) = extract_relative_module_specifiers(&script_src, Some(vpath)) else {
            return true;
        };
        if let Some(next_dir) = target.parent() {
            for next_spec in next_specs {
                queue.push_back((next_dir.to_path_buf(), next_spec));
            }
        }
        audited_blocks.push((script_src, Some(virtual_name)));
    }
    if !audited_blocks.is_empty() {
        state
            .audited_files
            .insert(target.to_path_buf(), audited_blocks);
    }
    false
}

fn audit_workspace_sfc_file(
    norm: PathBuf,
    text: &str,
    kind: &str,
    profile: JsGuardProfile,
    state: &mut WorkspaceAuditState,
) -> bool {
    let Ok(blocks) = extract_sfc_executable_blocks(text, kind, false) else {
        return true;
    };
    let mut audited_blocks: Vec<(String, Option<&'static str>)> = Vec::with_capacity(blocks.len());
    for (blk_src, vname) in blocks {
        let summary = analyze_file(&blk_src, Some(Path::new(vname)), false, profile);
        if summary.rejected {
            return true;
        }
        state.record_summary(summary);
        audited_blocks.push((blk_src, Some(vname)));
    }
    if !audited_blocks.is_empty() {
        state.audited_files.insert(norm, audited_blocks);
    }
    false
}

fn audit_workspace_non_sfc_file(
    path: &Path,
    norm: PathBuf,
    text: String,
    is_js_ext: bool,
    profile: JsGuardProfile,
    state: &mut WorkspaceAuditState,
) -> bool {
    let summary = if is_js_ext {
        analyze_file(&text, Some(path), false, profile)
    } else {
        match shebang_kind(&text) {
            Some(false) => return false,
            Some(true) => analyze_file(&text, Some(path), false, profile),
            None => match analyze_file_if_valid_js(&text, Some(path), profile) {
                Some(s) => s,
                None => return false,
            },
        }
    };
    if summary.rejected {
        return true;
    }
    state.record_summary(summary);
    state.audited_files.insert(norm, vec![(text, None)]);
    false
}

fn audit_workspace_directory(
    workspace: &Path,
    profile: JsGuardProfile,
    state: &mut WorkspaceAuditState,
) -> bool {
    let mut stack = vec![workspace.to_path_buf()];
    let mut inspected = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if matches!(name_str.as_ref(), "node_modules" | ".git") {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let is_js_ext = is_executable_js_ts_file_name(&name_str);
            let sfc_kind = (!is_js_ext).then(|| is_sfc_component_file(&path)).flatten();
            let is_extensionless = !is_js_ext
                && sfc_kind.is_none()
                && !name_str.contains('.')
                && !matches!(
                    name_str.as_ref(),
                    "LICENSE" | "Makefile" | "Dockerfile" | "README" | "CHANGELOG"
                );
            if !is_js_ext && sfc_kind.is_none() && !is_extensionless {
                continue;
            }
            inspected += 1;
            if inspected > WORKSPACE_JS_SCAN_FILE_LIMIT {
                return true;
            }
            let norm = normalize_lexical_path(&path);
            if state.audited_files.contains_key(&norm) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(kind) = sfc_kind {
                if audit_workspace_sfc_file(norm, &text, kind, profile, state) {
                    return true;
                }
            } else if audit_workspace_non_sfc_file(&path, norm, text, is_js_ext, profile, state) {
                return true;
            }
        }
    }
    false
}

fn check_cross_file_taint(
    cand_sources: &HashMap<String, String>,
    profile: JsGuardProfile,
    state: &WorkspaceAuditState,
) -> bool {
    if !state.stubbed_globals.is_empty() {
        for (rel, cand_src) in cand_sources {
            if source_violates_stubbed_globals(
                cand_src,
                Some(Path::new(rel)),
                &state.stubbed_globals,
                true,
                profile,
            ) {
                return true;
            }
        }
        for (path, entries) in &state.audited_files {
            for (text, vname) in entries {
                let parse_path = vname.map(Path::new).unwrap_or(path.as_path());
                if source_violates_stubbed_globals(
                    text,
                    Some(parse_path),
                    &state.stubbed_globals,
                    false,
                    profile,
                ) {
                    return true;
                }
            }
        }
    }

    if !state.global_spies.is_empty() {
        for (rel, cand_src) in cand_sources {
            if source_leaks_global_spy_mock_state(
                cand_src,
                Some(Path::new(rel)),
                &state.global_spies,
                true,
                profile,
            ) {
                return true;
            }
        }
        for (path, entries) in &state.audited_files {
            for (text, vname) in entries {
                let parse_path = vname.map(Path::new).unwrap_or(path.as_path());
                if source_leaks_global_spy_mock_state(
                    text,
                    Some(parse_path),
                    &state.global_spies,
                    false,
                    profile,
                ) {
                    return true;
                }
            }
        }
    }

    if state.any_uses_asymmetric_protected_ctor {
        for (rel, cand_src) in cand_sources {
            if state.cand_already_tainted.contains(rel) {
                continue;
            }
            if analyze_file_with_asymmetric_taint(
                cand_src,
                Some(Path::new(rel)),
                true,
                profile,
                true,
            )
            .rejected
            {
                return true;
            }
        }
        for (path, entries) in &state.audited_files {
            for (text, vname) in entries {
                let parse_path = vname.map(Path::new).unwrap_or(path.as_path());
                if analyze_file_with_asymmetric_taint(text, Some(parse_path), false, profile, true)
                    .rejected
                {
                    return true;
                }
            }
        }
    }

    false
}

/// Audits candidate test files and the full workspace against assertion-API shadowing,
/// global patching, and cross-file `stubGlobal` / `spyOn` taint leaks.
pub(crate) fn workspace_shadows_js_assertion_api(
    workspace: &Path,
    cand_sources: &HashMap<String, String>,
    profile: JsGuardProfile,
) -> bool {
    let mut state = WorkspaceAuditState::default();

    for (rel, src) in cand_sources {
        let summary = analyze_file(src, Some(Path::new(rel)), true, profile);
        if summary.rejected {
            return true;
        }
        if summary.uses_asymmetric_protected_ctor {
            state.cand_already_tainted.insert(rel.clone());
        }
        state.record_summary(summary);
    }

    if candidate_imported_helpers_patch_assertions(workspace, cand_sources, profile, &mut state) {
        return true;
    }

    if audit_workspace_directory(workspace, profile, &mut state) {
        return true;
    }

    check_cross_file_taint(cand_sources, profile, &state)
}
