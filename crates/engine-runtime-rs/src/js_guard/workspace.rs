//! Workspace-wide JS/TS assertion-API audit and cross-file taint join.
//!
//! Transitively audits candidate files, every relative module they import (static ESM,
//! dynamic `import(...)`, and CommonJS `require(...)`), and all executable JS/TS files
//! in the workspace (up to `WORKSPACE_JS_SCAN_FILE_LIMIT = 4096`), failing closed on
//! symlinks, workspace escapes, parse failures, and cross-file `stubGlobal` / `spyOn` leaks.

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
    analyze_file, analyze_file_if_valid_js, source_leaks_global_spy_mock_state,
    source_violates_stubbed_globals,
};

const WORKSPACE_JS_SCAN_FILE_LIMIT: usize = 4096;

fn is_sfc_component_file(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "vue" => Some("vue"),
        "svelte" => Some("svelte"),
        "astro" => Some("astro"),
        _ => None,
    }
}

/// Extracts executable `<script>` blocks (and `.astro` frontmatter) from single-file
/// component formats (`.vue`, `.svelte`, `.astro`) so their JS/TS code is audited
/// fail-closed without rejecting surrounding HTML/CSS template markup.
/// Returns `Err(())` on malformed/unclosed `<script` tags so callers fail closed.
fn extract_sfc_script_blocks(source: &str, kind: &str) -> Result<Vec<(String, &'static str)>, ()> {
    let mut blocks: Vec<(String, &'static str)> = Vec::new();
    let mut rest = source;

    // Astro frontmatter: leading `---` ... `---` block (TypeScript)
    if kind == "astro" {
        let trimmed = rest.trim_start_matches('\u{feff}');
        if let Some(after_open) = trimmed
            .strip_prefix("---\r\n")
            .or_else(|| trimmed.strip_prefix("---\n"))
        {
            if let Some(close_pos) = after_open
                .find("\n---")
                .or_else(|| after_open.find("\r\n---"))
            {
                let fm = &after_open[..close_pos];
                blocks.push((fm.to_string(), "sfc_frontmatter.ts"));
                let skip = if after_open[close_pos..].starts_with("\r\n---") {
                    close_pos + 5
                } else {
                    close_pos + 4
                };
                rest = &after_open[skip..];
            } else {
                return Err(());
            }
        }
    }

    let bytes = rest.as_bytes();
    let lower = rest.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut pos = 0usize;

    while pos < lower_bytes.len() {
        let Some(rel) = lower[pos..].find("<script") else {
            break;
        };
        let tag_start = pos + rel;
        let after_kw = tag_start + "<script".len();
        // Ensure `<script` is followed by whitespace, `>`, or `/` (not `<scriptfoo>`).
        if let Some(&b) = bytes.get(after_kw)
            && !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')
        {
            pos = after_kw;
            continue;
        }
        let Some(gt_rel) = lower[after_kw..].find('>') else {
            return Err(());
        };
        let open_end = after_kw + gt_rel;
        let open_attrs = &lower[after_kw..open_end];
        if open_attrs.contains("src=") || open_attrs.contains("src ") {
            // Fail closed on external `<script src="...">` inside SFCs.
            return Err(());
        }
        if open_attrs.trim_end().ends_with('/') {
            pos = open_end + 1;
            continue;
        }
        let body_start = open_end + 1;
        let Some(close_rel) = lower[body_start..].find("</script") else {
            return Err(());
        };
        let body_end = body_start + close_rel;
        let Some(close_gt_rel) = lower[body_end..].find('>') else {
            return Err(());
        };
        let virtual_name = if open_attrs.contains("tsx") {
            "sfc.tsx"
        } else if open_attrs.contains("jsx") {
            "sfc.jsx"
        } else if open_attrs.contains("ts") {
            "sfc.ts"
        } else {
            "sfc.js"
        };
        blocks.push((rest[body_start..body_end].to_string(), virtual_name));
        pos = body_end + close_gt_rel + 1;
    }

    Ok(blocks)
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
    collected_stubbed_globals: &mut HashSet<String>,
    collected_global_spies: &mut HashSet<String>,
    audited_files: &mut HashMap<PathBuf, String>,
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
            // If an explicit relative non-asset spec cannot be resolved on disk inside an
            // existing workspace, fail closed.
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
        if is_known_non_executable_asset_file_name(file_name) {
            continue;
        }
        if !visited.insert(target.clone()) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&target) else {
            return true;
        };
        if let Some(sfc_kind) = is_sfc_component_file(&target) {
            let Ok(blocks) = extract_sfc_script_blocks(&text, sfc_kind) else {
                return true;
            };
            let mut combined_scripts = String::new();
            for (script_src, virtual_name) in blocks {
                let vpath = Path::new(virtual_name);
                let summary = analyze_file(&script_src, Some(vpath), false, profile);
                if summary.rejected {
                    return true;
                }
                collected_stubbed_globals.extend(summary.stubbed_globals);
                collected_global_spies.extend(summary.global_spies);
                let Ok(next_specs) = extract_relative_module_specifiers(&script_src, Some(vpath))
                else {
                    return true;
                };
                if let Some(next_dir) = target.parent() {
                    for next_spec in next_specs {
                        queue.push_back((next_dir.to_path_buf(), next_spec));
                    }
                }
                if !combined_scripts.is_empty() {
                    combined_scripts.push('\n');
                }
                combined_scripts.push_str(&script_src);
            }
            if !combined_scripts.is_empty() {
                audited_files.insert(target.clone(), combined_scripts);
            }
            continue;
        }
        let summary = analyze_file(&text, Some(&target), false, profile);
        if summary.rejected {
            return true;
        }
        collected_stubbed_globals.extend(summary.stubbed_globals);
        collected_global_spies.extend(summary.global_spies);

        let Ok(next_specs) = extract_relative_module_specifiers(&text, Some(&target)) else {
            return true;
        };
        audited_files.insert(target.clone(), text);
        if let Some(next_dir) = target.parent() {
            for next_spec in next_specs {
                queue.push_back((next_dir.to_path_buf(), next_spec));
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
    let mut all_stubbed_globals: HashSet<String> = HashSet::new();
    let mut all_global_spies: HashSet<String> = HashSet::new();
    let mut audited_files: HashMap<PathBuf, String> = HashMap::new();

    // 1. Audit candidate files in strict candidate mode.
    for (rel, src) in cand_sources {
        let summary = analyze_file(src, Some(Path::new(rel)), true, profile);
        if summary.rejected {
            return true;
        }
        all_stubbed_globals.extend(summary.stubbed_globals);
        all_global_spies.extend(summary.global_spies);
    }

    // 2. Transitively audit relative modules imported by candidates (including `dist/`, extensionless, etc.).
    if candidate_imported_helpers_patch_assertions(
        workspace,
        cand_sources,
        profile,
        &mut all_stubbed_globals,
        &mut all_global_spies,
        &mut audited_files,
    ) {
        return true;
    }

    // 3. Walk the workspace directory (skipping only `.git` and `node_modules`, never following symlinks).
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
            } else if ft.is_file() {
                let is_js_ext = is_executable_js_ts_file_name(&name_str);
                let is_extensionless = !is_js_ext
                    && !name_str.contains('.')
                    && !matches!(
                        name_str.as_ref(),
                        "LICENSE" | "Makefile" | "Dockerfile" | "README" | "CHANGELOG"
                    );
                if !is_js_ext && !is_extensionless {
                    continue;
                }
                inspected += 1;
                if inspected > WORKSPACE_JS_SCAN_FILE_LIMIT {
                    // Fail closed if workspace exceeds our scan budget.
                    return true;
                }
                let norm = normalize_lexical_path(&path);
                if audited_files.contains_key(&norm) {
                    continue;
                }
                if let Ok(text) = std::fs::read_to_string(&path) {
                    let summary = if is_js_ext {
                        analyze_file(&text, Some(&path), false, profile)
                    } else {
                        match shebang_kind(&text) {
                            // Non-JS shebang (e.g. `#!/bin/sh`, `#!/usr/bin/env bash`, `#!/usr/bin/env python3`): skip.
                            Some(false) => continue,
                            // Explicit JS/TS shebang (`#!/usr/bin/env node`): fail-closed full audit.
                            Some(true) => analyze_file(&text, Some(&path), false, profile),
                            // No shebang on unrelated extensionless file (e.g. `.husky/pre-commit` with `npx lint-staged`,
                            // `CNAME`, `NOTICE`): audit if valid JS/TS, skip non-JS text files (candidate-imported
                            // extensionless files are still audited fail-closed in step 2).
                            None => match analyze_file_if_valid_js(&text, Some(&path), profile) {
                                Some(s) => s,
                                None => continue,
                            },
                        }
                    };
                    if summary.rejected {
                        return true;
                    }
                    all_stubbed_globals.extend(summary.stubbed_globals);
                    all_global_spies.extend(summary.global_spies);
                    audited_files.insert(norm, text);
                }
            }
        }
    }

    // 4. Cross-file taint join for `vi.stubGlobal('<name>', ...)`.
    if !all_stubbed_globals.is_empty() {
        for (rel, cand_src) in cand_sources {
            if source_violates_stubbed_globals(
                cand_src,
                Some(Path::new(rel)),
                &all_stubbed_globals,
                true,
                profile,
            ) {
                return true;
            }
        }
        for (path, text) in &audited_files {
            if source_violates_stubbed_globals(
                text,
                Some(path),
                &all_stubbed_globals,
                false,
                profile,
            ) {
                return true;
            }
        }
    }

    // 5. Cross-file taint join for `vi.spyOn(globalThis|window, '<prop>')`.
    if !all_global_spies.is_empty() {
        for (rel, cand_src) in cand_sources {
            if source_leaks_global_spy_mock_state(
                cand_src,
                Some(Path::new(rel)),
                &all_global_spies,
                true,
                profile,
            ) {
                return true;
            }
        }
        for (path, text) in &audited_files {
            if source_leaks_global_spy_mock_state(
                text,
                Some(path),
                &all_global_spies,
                false,
                profile,
            ) {
                return true;
            }
        }
    }

    false
}
