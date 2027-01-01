use super::rust_lex::{extract_rust_qualified_tests, tokenize_rust_for_shadow_scan};
use super::{
    CargoTargetKind, WalkControl, WalkEvent, is_safe_cargo_value, walk_cargo_workspace_files,
};
use std::collections::HashSet;
use std::path::Path;

fn module_prefix_from_segments(segs: &[&str], decode_inline_cand: bool) -> Option<Vec<String>> {
    let (last, parents) = segs.split_last()?;
    let stem = last.strip_suffix(".rs")?;
    let mut prefix: Vec<String> = parents
        .iter()
        .filter(|seg| !seg.is_empty())
        .map(|seg| (*seg).to_string())
        .collect();
    if decode_inline_cand
        && let Some((host_opt, mod_name)) = decode_inline_rust_candidate_stem(stem)
    {
        if let Some(host) = host_opt {
            prefix.push(host.to_string());
        }
        prefix.push(mod_name);
    } else if stem != "mod" && !stem.is_empty() {
        prefix.push(stem.to_string());
    }
    Some(prefix)
}

fn integration_target_from_parts(parts: &[&str]) -> Option<(CargoTargetKind, Vec<String>)> {
    if parts.contains(&"src") {
        return None;
    }
    let tests_idx = parts.iter().rposition(|&p| p == "tests")?;
    let sub = parts.get(tests_idx + 1..)?;
    match sub {
        [only] => {
            let stem = only.strip_suffix(".rs")?;
            if !stem.is_empty() && stem != "mod" && stem != "common" && is_safe_cargo_value(stem) {
                Some((CargoTargetKind::Integration(stem.to_string()), Vec::new()))
            } else {
                None
            }
        }
        [dir_target, rest @ ..] if !rest.is_empty() => {
            if dir_target.is_empty() || !is_safe_cargo_value(dir_target) {
                return None;
            }
            if rest == ["main.rs"] {
                return Some((
                    CargoTargetKind::Integration((*dir_target).to_string()),
                    Vec::new(),
                ));
            }
            let prefix = module_prefix_from_segments(rest, false)?;
            Some((
                CargoTargetKind::Integration((*dir_target).to_string()),
                prefix,
            ))
        }
        _ => None,
    }
}

fn bin_target_from_sub(sub: &[&str]) -> Option<(CargoTargetKind, Vec<String>)> {
    match sub {
        ["bin", file] => {
            let stem = file.strip_suffix(".rs")?;
            if !stem.is_empty() && is_safe_cargo_value(stem) {
                Some((CargoTargetKind::Bin(stem.to_string()), Vec::new()))
            } else {
                None
            }
        }
        ["bin", bin_name, rest @ ..] if !rest.is_empty() => {
            if bin_name.is_empty() || !is_safe_cargo_value(bin_name) {
                return None;
            }
            if rest == ["main.rs"] {
                return Some((CargoTargetKind::Bin((*bin_name).to_string()), Vec::new()));
            }
            let prefix = module_prefix_from_segments(rest, true)?;
            Some((CargoTargetKind::Bin((*bin_name).to_string()), prefix))
        }
        _ => None,
    }
}

pub(super) fn target_and_file_module_prefix(
    rel_path: &str,
) -> Option<(CargoTargetKind, Vec<String>)> {
    let norm = rel_path.replace('\\', "/");
    let norm = norm.trim_start_matches("./");
    if !norm.ends_with(".rs") {
        return None;
    }
    let parts: Vec<&str> = norm.split('/').collect();
    if !parts.contains(&"src") && parts.contains(&"tests") {
        return integration_target_from_parts(&parts);
    }
    let src_idx = parts.iter().rposition(|&p| p == "src")?;
    let sub = parts.get(src_idx + 1..)?;
    match sub {
        [] => None,
        ["lib.rs"] => Some((CargoTargetKind::Lib, Vec::new())),
        ["main.rs"] => Some((CargoTargetKind::Bins, Vec::new())),
        ["bin", _, ..] => bin_target_from_sub(sub),
        _ => Some((
            CargoTargetKind::Lib,
            module_prefix_from_segments(sub, true)?,
        )),
    }
}

fn find_declared_mod_in_host(host_path: &Path, expected_attr: &str) -> Option<String> {
    let meta = std::fs::symlink_metadata(host_path).ok()?;
    if assertledger_engine::scan::is_symlink_or_reparse_dir(&meta) || !meta.is_file() {
        return None;
    }
    let text = std::fs::read_to_string(host_path).ok()?;
    let marker = format!("#[path = \"{expected_attr}\"]");
    let (_, after) = text.split_once(&marker)?;
    for raw_line in after.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with("#[") || trimmed.starts_with("//") {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if let Some(mod_pos) = tokens.iter().position(|&t| t == "mod")
            && let Some(raw_ident) = tokens.get(mod_pos + 1)
        {
            let ident = raw_ident
                .trim_end_matches(';')
                .trim_start_matches("r#")
                .to_string();
            if !ident.is_empty() {
                return Some(ident);
            }
        }
        break;
    }
    None
}

fn find_declaring_host_in_dir(
    workspace: &Path,
    dir_rel: &str,
    expected_attr: &str,
    skip_filename: Option<&str>,
) -> Option<(String, String)> {
    let search_dir = if dir_rel.is_empty() {
        workspace.to_path_buf()
    } else {
        workspace.join(dir_rel)
    };
    let entries = std::fs::read_dir(&search_dir).ok()?;
    for entry in entries.flatten() {
        let e_name = entry.file_name();
        let e_str = e_name.to_string_lossy();
        if !e_str.ends_with(".rs")
            || e_str.starts_with("__assertledger_inline_cand")
            || skip_filename.is_some_and(|skip| e_str.as_ref() == skip)
        {
            continue;
        }
        if let Some(mod_ident) = find_declared_mod_in_host(&entry.path(), expected_attr) {
            let host_rel = if dir_rel.is_empty() {
                e_str.into_owned()
            } else {
                format!("{dir_rel}/{e_str}")
            };
            return Some((host_rel, mod_ident));
        }
    }
    None
}

fn find_declaring_host(workspace: &Path, target_rel: &str) -> Option<(String, String)> {
    let t_norm = target_rel.replace('\\', "/");
    let t_norm = t_norm.trim_start_matches("./");
    let (p_rel, fname) = t_norm.rsplit_once('/').unwrap_or(("", t_norm));
    if let Some((gp_rel, sub_dir)) = p_rel.rsplit_once('/') {
        let attr_val = format!("{sub_dir}/{fname}");
        if let Some(found) = find_declaring_host_in_dir(workspace, gp_rel, &attr_val, None) {
            return Some(found);
        }
    }
    find_declaring_host_in_dir(workspace, p_rel, fname, Some(fname))
}

pub(super) fn resolve_inline_path_attr_host_and_prefix(
    workspace: &Path,
    rel_path: &str,
) -> Option<(String, CargoTargetKind, Vec<String>)> {
    let norm = rel_path.replace('\\', "/");
    let norm = norm.trim_start_matches("./");
    let (_, filename) = norm.rsplit_once('/').unwrap_or(("", norm));
    if !filename.starts_with("__assertledger_inline_cand") || !filename.ends_with(".rs") {
        return None;
    }
    let (first_host, first_mod) = find_declaring_host(workspace, norm)?;
    let declaring_host = first_host.clone();
    let mut suffix_mods = vec![first_mod];
    let mut cur_rel = first_host;
    let mut visited = HashSet::new();
    visited.insert(norm.to_string());
    for _ in 0..4 {
        if !visited.insert(cur_rel.clone()) {
            break;
        }
        if let Some((parent_host, parent_mod)) = find_declaring_host(workspace, &cur_rel) {
            suffix_mods.push(parent_mod);
            cur_rel = parent_host;
        } else {
            break;
        }
    }
    let (kind, mut prefix) = target_and_file_module_prefix(&cur_rel)?;
    suffix_mods.reverse();
    prefix.extend(suffix_mods);
    Some((declaring_host, kind, prefix))
}

#[cfg(test)]
pub(super) fn resolve_inline_path_attr_module_prefix(
    workspace: &Path,
    rel_path: &str,
) -> Option<(CargoTargetKind, Vec<String>)> {
    resolve_inline_path_attr_host_and_prefix(workspace, rel_path)
        .map(|(_, kind, prefix)| (kind, prefix))
}

fn decode_inline_rust_candidate_stem(stem: &str) -> Option<(Option<&str>, String)> {
    const BASE: &str = "__assertledger_inline_cand";
    if stem == BASE {
        return Some((None, BASE.to_string()));
    }
    if let Some(rest) = stem.strip_prefix("__assertledger_inline_cand__")
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return Some((None, format!("{BASE}_{rest}")));
    }
    if let Some(rest) = stem.strip_prefix("__assertledger_inline_cand_") {
        if let Some((host, idx)) = rest.rsplit_once("__")
            && !host.is_empty()
            && !idx.is_empty()
            && idx.bytes().all(|b| b.is_ascii_digit())
        {
            return Some((Some(host), format!("{BASE}_{idx}")));
        }
        if !rest.is_empty() && !rest.bytes().all(|b| b.is_ascii_digit()) {
            return Some((Some(rest), BASE.to_string()));
        }
    }
    None
}

fn read_package_name_from_cargo_toml(crate_dir: &Path) -> Option<String> {
    let toml_text = std::fs::read_to_string(crate_dir.join("Cargo.toml")).ok()?;
    let mut in_package = false;
    for raw_line in toml_text.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if in_package
            && let Some(rest) = line.strip_prefix("name")
            && let Some(val_part) = rest.trim_start().strip_prefix('=')
        {
            let trimmed = val_part.trim().trim_matches('"').trim_matches('\'');
            if !trimmed.is_empty() && is_safe_cargo_value(trimmed) {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Checks whether a Rust crate root file (`src/lib.rs` or `src/main.rs`) declares `mod <name>;`.
fn crate_root_declares_mod(root_path: &Path, top_mod: &str) -> bool {
    let Ok(source) = std::fs::read_to_string(root_path) else {
        return false;
    };
    let tokens = tokenize_rust_for_shadow_scan(&source);
    tokens
        .windows(3)
        .any(|w| matches!(w, [a, b, c] if a == "mod" && b == top_mod && c == ";"))
}

/// Resolves whether a `src/<submod>.rs` candidate belongs to `--lib` or `--bin <pkg>` by
/// inspecting the crate's `src/lib.rs` and `src/main.rs` roots (handling binary-only crates
/// and mixed crates where a submodule is declared only in `src/main.rs`).
pub(super) fn resolve_src_module_target_kind(
    workspace: &Path,
    rel_path: &str,
    prefix: &[String],
) -> CargoTargetKind {
    let norm = rel_path.replace('\\', "/");
    let parts: Vec<&str> = norm.trim_start_matches("./").split('/').collect();
    let Some(src_idx) = parts.iter().rposition(|&p| p == "src") else {
        return CargoTargetKind::Lib;
    };
    let pkg_dir = if src_idx == 0 {
        workspace.to_path_buf()
    } else if let Some(prefix_parts) = parts.get(..src_idx) {
        workspace.join(prefix_parts.join("/"))
    } else {
        return CargoTargetKind::Lib;
    };
    let lib_rs = pkg_dir.join("src").join("lib.rs");
    let main_rs = pkg_dir.join("src").join("main.rs");
    let has_lib = lib_rs.is_file();
    let has_main = main_rs.is_file();
    let top_mod = prefix.first().map(String::as_str);

    let owned_by_main = if let Some(m) = top_mod {
        if has_lib && crate_root_declares_mod(&lib_rs, m) {
            false
        } else if has_main && crate_root_declares_mod(&main_rs, m) {
            true
        } else {
            !has_lib && has_main
        }
    } else {
        !has_lib && has_main
    };

    if owned_by_main {
        if let Some(bin_name) = read_package_name_from_cargo_toml(&pkg_dir) {
            CargoTargetKind::Bin(bin_name)
        } else {
            CargoTargetKind::Bins
        }
    } else {
        CargoTargetKind::Lib
    }
}

/// Resolves the default binary target name for `src/main.rs` from `Cargo.toml` so
/// `cargo test` targets that single binary (`--bin <name>`) instead of `--bins`.
pub(super) fn resolve_default_bin_name(workspace: &Path, rel_path: &str) -> Option<String> {
    let norm = rel_path.replace('\\', "/");
    let norm = norm.trim_start_matches("./");
    let crate_dir = norm
        .strip_suffix("src/main.rs")
        .map(|prefix| workspace.join(prefix.trim_end_matches('/')))?;
    read_package_name_from_cargo_toml(&crate_dir)
}

/// Extracts the workspace-relative parent directory of `--manifest-path <path>` or
/// `--manifest-path=<path>` from `extra_args` (e.g. `core/Cargo.toml` -> `Some("core")`,
/// `Cargo.toml` -> `None`). Rejects path traversal (`..`) and paths outside `workspace`.
pub(crate) fn extract_manifest_dir_from_extra_args(
    extra_args: &[String],
    workspace: &Path,
) -> Option<String> {
    let mut raw_manifest: Option<&str> = None;
    let mut i = 0usize;
    while let Some(arg) = extra_args.get(i).map(String::as_str) {
        if arg == "--manifest-path" {
            if let Some(val) = extra_args.get(i + 1) {
                raw_manifest = Some(val.as_str());
                i += 2;
                continue;
            }
        } else if let Some(val) = arg.strip_prefix("--manifest-path=") {
            raw_manifest = Some(val);
        }
        i += 1;
    }
    let raw = raw_manifest?.trim();
    if raw.is_empty() {
        return None;
    }
    let norm_raw = raw.replace('\\', "/");
    let rel_manifest = if Path::new(raw).is_absolute() {
        let ws_norm = workspace.to_string_lossy().replace('\\', "/");
        let ws_trimmed = ws_norm.trim_end_matches('/');
        if cfg!(windows) {
            let raw_lower = norm_raw.to_ascii_lowercase();
            let ws_lower = ws_trimmed.to_ascii_lowercase();
            let prefix = format!("{ws_lower}/");
            if !raw_lower.starts_with(&prefix) {
                return None;
            }
            norm_raw.get(prefix.len()..)?.to_string()
        } else {
            let prefix = format!("{ws_trimmed}/");
            norm_raw.strip_prefix(&prefix)?.to_string()
        }
    } else {
        norm_raw.trim_start_matches("./").to_string()
    };
    let (parent, _file) = rel_manifest.rsplit_once('/')?;
    let parent = parent.trim_matches('/');
    if parent.is_empty()
        || parent
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return None;
    }
    Some(parent.to_string())
}

fn match_manifest_test_entry(
    pkg_rel: &str,
    name_opt: &Option<String>,
    path_opt: &Option<String>,
) -> Option<(CargoTargetKind, Vec<String>)> {
    let name = name_opt.as_deref()?;
    if !is_safe_cargo_value(name) {
        return None;
    }
    let target_path = path_opt
        .as_deref()
        .map(|p| p.replace('\\', "/"))
        .map(|p| p.trim_start_matches("./").to_string())
        .unwrap_or_else(|| format!("tests/{name}.rs"));
    if target_path == pkg_rel {
        return Some((CargoTargetKind::Integration(name.to_string()), Vec::new()));
    }
    if let Some(target_dir) = target_path.strip_suffix("/main.rs")
        && let Some(rest) = pkg_rel.strip_prefix(&format!("{target_dir}/"))
    {
        let segs: Vec<&str> = rest.split('/').collect();
        let prefix = module_prefix_from_segments(&segs, false)?;
        return Some((CargoTargetKind::Integration(name.to_string()), prefix));
    }
    None
}

/// Resolves an explicit `[[test]]` target entry in the nearest package `Cargo.toml`
/// (e.g. `[[test]] name = "regression-suite" path = "tests/regression.rs"`).
pub(super) fn resolve_manifest_test_target(
    workspace: &Path,
    rel_path: &str,
) -> Option<(CargoTargetKind, Vec<String>)> {
    let norm_rel = rel_path.replace('\\', "/");
    let norm_rel = norm_rel.trim_start_matches("./");
    let full = workspace.join(norm_rel);
    let mut cur = full.parent();
    while let Some(dir) = cur {
        if !dir.starts_with(workspace) {
            break;
        }
        let manifest = dir.join("Cargo.toml");
        if std::fs::symlink_metadata(&manifest)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        {
            let pkg_rel = full
                .strip_prefix(dir)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            let pkg_rel = pkg_rel.trim_start_matches("./");
            let text = std::fs::read_to_string(&manifest).ok()?;
            let mut in_test_table = false;
            let mut cur_name: Option<String> = None;
            let mut cur_path: Option<String> = None;
            for raw_line in text.lines() {
                let line = raw_line.split('#').next().unwrap_or("").trim();
                if line.is_empty() {
                    continue;
                }
                if line.starts_with('[') {
                    if in_test_table
                        && let Some(found) =
                            match_manifest_test_entry(pkg_rel, &cur_name, &cur_path)
                    {
                        return Some(found);
                    }
                    in_test_table = line == "[[test]]";
                    cur_name = None;
                    cur_path = None;
                    continue;
                }
                if in_test_table && let Some((k, v)) = line.split_once('=') {
                    let key = k.trim();
                    let val = v.trim().trim_matches('"').trim_matches('\'');
                    if key == "name" && !val.is_empty() {
                        cur_name = Some(val.to_string());
                    } else if key == "path" && !val.is_empty() {
                        cur_path = Some(val.to_string());
                    }
                }
            }
            if in_test_table
                && let Some(found) = match_manifest_test_entry(pkg_rel, &cur_name, &cur_path)
            {
                return Some(found);
            }
            return None;
        }
        if dir == workspace {
            break;
        }
        cur = dir.parent();
    }
    None
}

/// Discovers baseline `(CargoTargetKind, qualified_test_name)` pairs from non-candidate `.rs`
/// files in `workspace` that match `base_tests` filters, so Pass 1 can scope to baseline targets
/// and Pass 2 only treats a candidate test as a baseline duplicate when BOTH target AND name match.
pub(super) fn discover_baseline_targets_and_tests(
    workspace: &Path,
    base_tests: &[String],
    cand_rel_paths: &HashSet<String>,
) -> (
    Vec<CargoTargetKind>,
    HashSet<(CargoTargetKind, String)>,
    bool,
) {
    let mut targets: Vec<CargoTargetKind> = Vec::new();
    let mut base_pairs: HashSet<(CargoTargetKind, String)> = HashSet::new();
    let mut truncated = false;
    let mut inspected = 0usize;
    walk_cargo_workspace_files(&[workspace.to_path_buf()], |event| match event {
        WalkEvent::DirDone => {
            if inspected > 512 {
                truncated = true;
                WalkControl::Stop
            } else {
                WalkControl::Continue
            }
        }
        WalkEvent::File {
            path,
            name: name_str,
        } => {
            if !name_str.ends_with(".rs") {
                return WalkControl::Continue;
            }
            inspected += 1;
            if inspected > 4096 {
                truncated = true;
                return WalkControl::Stop;
            }
            let Ok(rel) = path.strip_prefix(workspace) else {
                return WalkControl::Continue;
            };
            let rel_norm = rel.to_string_lossy().replace('\\', "/");
            let rel_cmp = if cfg!(windows) {
                rel_norm.to_ascii_lowercase()
            } else {
                rel_norm.clone()
            };
            if cand_rel_paths.contains(&rel_cmp) {
                return WalkControl::Continue;
            }
            let Ok(content) = std::fs::read_to_string(path) else {
                return WalkControl::Continue;
            };
            let Some((mut target_kind, file_prefix)) =
                resolve_manifest_test_target(workspace, &rel_norm)
                    .or_else(|| target_and_file_module_prefix(&rel_norm))
            else {
                return WalkControl::Continue;
            };
            if target_kind == CargoTargetKind::Bins
                && let Some(bin_name) = resolve_default_bin_name(workspace, &rel_norm)
            {
                target_kind = CargoTargetKind::Bin(bin_name);
            } else if target_kind == CargoTargetKind::Lib && !file_prefix.is_empty() {
                target_kind = resolve_src_module_target_kind(workspace, &rel_norm, &file_prefix);
            }
            for qname in extract_rust_qualified_tests(&file_prefix, &content) {
                if base_tests.iter().any(|f| qname.contains(f.as_str())) {
                    if !targets.contains(&target_kind) {
                        targets.push(target_kind.clone());
                    }
                    base_pairs.insert((target_kind.clone(), qname));
                }
            }
            WalkControl::Continue
        }
    });
    targets.sort();
    (targets, base_pairs, truncated)
}
