//! Native fail-closed `cargo-test` verification adapter runner (Windows, macOS, Linux).
//!
//! Safety & integrity invariants:
//! - Strictly argv-only (`cargo test ...`), never spawns a shell.
//! - Uses a run-scoped `CARGO_TARGET_DIR` inside each isolated `run_dir` so runs never mutate
//!   the repository's `target/`, never share stale artifacts across worlds, and avoid Windows
//!   linker lock (`LNK1104`) races across consecutive builds.
//! - Base/control tests and candidate tests execute in separate scoped invocations: candidate
//!   tests run strictly against their originating Cargo target (`--test <stem>`, `--lib`,
//!   `--bin <stem>`, `--bins`) with `--exact <qualified_test_name>` so existing tests sharing a
//!   function suffix can NEVER be misattributed to a candidate.
//! - Compilation errors (`error[E...]`, `could not compile`) map to `COMPILE_FAILURE` (unattributed).
//! - Captured user `println!` output before libtest's final `thread '<name>' ... panicked at <file>`
//!   header is completely ignored; non-assertion panics (`unwrap()`, `index out of bounds`,
//!   `todo!()`, generic `panic!(...)`, etc.) map to `PROCESS_CRASH` (unattributed).
//! - Only genuine Rust assertion failures (`assert!`, `assert_eq!`, `assert_ne!`) originating from
//!   a declared candidate file inside the candidate's own target are attributed as `ASSERTION_FAILURE`.

#![forbid(unsafe_code)]

use crate::process::{CapturedOutput, ProcessInput, ProcessOutcome, ProcessResult, run_process};
use engine_rs::adapters::runtime_facts::{
    RUNTIME_FACTS_VERSION, RuntimeFacts, normalize_runtime_facts,
};
use engine_rs::common::sha256_bytes;
use indexmap::IndexMap;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct CargoVerifyConfig<'a> {
    pub executable: &'a str,
    pub base_tests: &'a [String],
    pub package: Option<&'a str>,
    pub test_target: Option<&'a str>,
    pub extra_args: &'a [String],
    /// Optional campaign-scoped `CARGO_TARGET_DIR` (keyed by `Cargo.lock` + `rustc -Vv`)
    /// so external dependencies compile once per campaign instead of once per run.
    pub shared_target_dir: Option<&'a Path>,
}

#[derive(Debug, Clone)]
pub struct CargoVerifyOutcome {
    pub outcome: String,
    pub tests_discovered: u64,
    pub candidate_tests_discovered: u64,
    pub attributed: bool,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    pub stdout_digest: String,
    pub stderr_digest: String,
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CargoTargetKind {
    Integration(String),
    Lib,
    Bin(String),
    Bins,
}

fn target_and_file_module_prefix(rel_path: &str) -> Option<(CargoTargetKind, Vec<String>)> {
    let norm = rel_path.replace('\\', "/");
    let norm = norm.trim_start_matches("./");
    if !norm.ends_with(".rs") {
        return None;
    }
    let parts: Vec<&str> = norm.split('/').collect();
    // Only treat `tests/` as a Cargo integration-test root when the path is NOT under `src/`
    // (so `src/tests/regression.rs` and `crates/pkg/src/tests/regression.rs` classify as library/binary
    // submodules with prefix `["tests", "regression"]` instead of `--test regression`).
    if !parts.contains(&"src")
        && let Some(tests_idx) = parts.iter().rposition(|&p| p == "tests")
    {
        let sub = &parts[tests_idx + 1..];
        if sub.len() == 1 {
            // `tests/<stem>.rs` -> integration target `--test <stem>`
            let stem = sub[0].strip_suffix(".rs")?;
            if !stem.is_empty() && stem != "mod" && stem != "common" && is_safe_cargo_value(stem) {
                return Some((CargoTargetKind::Integration(stem.to_string()), Vec::new()));
            }
            return None;
        }
        if sub.len() >= 2 {
            // `tests/<dir>/main.rs` (Cargo nested integration target `--test <dir>`)
            // or submodule `tests/<dir>/<submod>.rs` belonging to `--test <dir>`.
            let dir_target = sub[0];
            if dir_target.is_empty() || !is_safe_cargo_value(dir_target) {
                return None;
            }
            let rest = &sub[1..];
            if rest == ["main.rs"] {
                return Some((
                    CargoTargetKind::Integration(dir_target.to_string()),
                    Vec::new(),
                ));
            }
            let mut prefix: Vec<String> = Vec::new();
            for (idx, seg) in rest.iter().enumerate() {
                if idx + 1 == rest.len() {
                    let stem = seg.strip_suffix(".rs")?;
                    if stem != "mod" && !stem.is_empty() {
                        prefix.push(stem.to_string());
                    }
                } else if !seg.is_empty() {
                    prefix.push((*seg).to_string());
                }
            }
            return Some((CargoTargetKind::Integration(dir_target.to_string()), prefix));
        }
    }
    // Locate `src/` segment (root `src/...` or workspace member `crates/<pkg>/src/...`).
    let src_idx = parts.iter().rposition(|&p| p == "src")?;
    let sub = &parts[src_idx + 1..];
    if sub.is_empty() {
        return None;
    }
    if sub == ["lib.rs"] {
        return Some((CargoTargetKind::Lib, Vec::new()));
    }
    if sub == ["main.rs"] {
        return Some((CargoTargetKind::Bins, Vec::new()));
    }
    if sub.len() >= 2 && sub[0] == "bin" {
        if sub.len() == 2 {
            let stem = sub[1].strip_suffix(".rs")?;
            if !stem.is_empty() && is_safe_cargo_value(stem) {
                return Some((CargoTargetKind::Bin(stem.to_string()), Vec::new()));
            }
            return None;
        }
        // Directory-based Cargo binary target: `src/bin/<name>/main.rs` and `src/bin/<name>/<submod>.rs`
        let bin_name = sub[1];
        if !bin_name.is_empty() && is_safe_cargo_value(bin_name) {
            if sub.len() == 3 && sub[2] == "main.rs" {
                return Some((CargoTargetKind::Bin(bin_name.to_string()), Vec::new()));
            }
            let mut prefix: Vec<String> = Vec::new();
            for (idx, seg) in sub[2..].iter().enumerate() {
                if idx + 1 == sub[2..].len() {
                    let stem = seg.strip_suffix(".rs")?;
                    if let Some((host_opt, mod_name)) = decode_inline_rust_candidate_stem(stem) {
                        if let Some(host) = host_opt {
                            prefix.push(host.to_string());
                        }
                        prefix.push(mod_name);
                    } else if stem != "mod" && !stem.is_empty() {
                        prefix.push(stem.to_string());
                    }
                } else if !seg.is_empty() {
                    prefix.push((*seg).to_string());
                }
            }
            return Some((CargoTargetKind::Bin(bin_name.to_string()), prefix));
        }
        return None;
    }
    // Library submodule: `src/a/b.rs` -> prefix `["a", "b"]`; `src/a/mod.rs` -> prefix `["a"]`.
    // Sibling inline candidate files staged by `assertledger check` (e.g.
    // `src/__assertledger_inline_cand_calc.rs` or `src/__assertledger_inline_cand_calc__0.rs`)
    // resolve to `["calc", "__assertledger_inline_cand"]` / `["calc", "__assertledger_inline_cand_0"]`
    // while keeping `include_str!` / `include_bytes!` relative to `src/`.
    let mut prefix: Vec<String> = Vec::new();
    for (idx, seg) in sub.iter().enumerate() {
        if idx + 1 == sub.len() {
            let stem = seg.strip_suffix(".rs")?;
            if let Some((host_opt, mod_name)) = decode_inline_rust_candidate_stem(stem) {
                if let Some(host) = host_opt {
                    prefix.push(host.to_string());
                }
                prefix.push(mod_name);
            } else if stem != "mod" && !stem.is_empty() {
                prefix.push(stem.to_string());
            }
        } else if !seg.is_empty() {
            prefix.push((*seg).to_string());
        }
    }
    Some((CargoTargetKind::Lib, prefix))
}

fn resolve_inline_path_attr_module_prefix(
    workspace: &Path,
    rel_path: &str,
) -> Option<(CargoTargetKind, Vec<String>)> {
    let norm = rel_path.replace('\\', "/");
    let norm = norm.trim_start_matches("./");
    let (_, filename) = match norm.rsplit_once('/') {
        Some((p, f)) => (p, f),
        None => ("", norm),
    };
    if !filename.starts_with("__assertledger_inline_cand") || !filename.ends_with(".rs") {
        return None;
    }

    let find_declared_mod_in_host = |host_path: &Path, expected_attr: &str| -> Option<String> {
        let meta = std::fs::symlink_metadata(host_path).ok()?;
        if engine_rs::scan::is_symlink_or_reparse_dir(&meta) || !meta.is_file() {
            return None;
        }
        let text = std::fs::read_to_string(host_path).ok()?;
        let marker = format!("#[path = \"{expected_attr}\"]");
        let idx = text.find(&marker)?;
        let after = &text[idx + marker.len()..];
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
    };

    let find_declaring_host = |target_rel: &str| -> Option<(String, String)> {
        let t_norm = target_rel.replace('\\', "/");
        let t_norm = t_norm.trim_start_matches("./");
        let (p_rel, fname) = match t_norm.rsplit_once('/') {
            Some((p, f)) => (p, f),
            None => ("", t_norm),
        };
        // Check parent-directory `#[path = "<subdir>/<fname>"]` (covers both `src/bin/<bin>.rs`
        // and `src/lib.rs` declaring `#[path = "sub/calc.rs"] mod arithmetic;`).
        if let Some((gp_rel, sub_dir)) = p_rel.rsplit_once('/') {
            let gp_dir = if gp_rel.is_empty() {
                workspace.to_path_buf()
            } else {
                workspace.join(gp_rel)
            };
            let attr_val = format!("{sub_dir}/{fname}");
            if let Ok(entries) = std::fs::read_dir(&gp_dir) {
                for entry in entries.flatten() {
                    let e_name = entry.file_name();
                    let e_str = e_name.to_string_lossy();
                    if !e_str.ends_with(".rs") || e_str.starts_with("__assertledger_inline_cand") {
                        continue;
                    }
                    if let Some(mod_ident) = find_declared_mod_in_host(&entry.path(), &attr_val) {
                        let host_rel = if gp_rel.is_empty() {
                            e_str.into_owned()
                        } else {
                            format!("{gp_rel}/{e_str}")
                        };
                        return Some((host_rel, mod_ident));
                    }
                }
            }
        }
        // Check sibling `.rs` files in `p_rel` declaring `#[path = "<fname>"] [vis] mod <ident>;`
        let search_dir = if p_rel.is_empty() {
            workspace.to_path_buf()
        } else {
            workspace.join(p_rel)
        };
        let entries = std::fs::read_dir(&search_dir).ok()?;
        for entry in entries.flatten() {
            let e_name = entry.file_name();
            let e_str = e_name.to_string_lossy();
            if !e_str.ends_with(".rs")
                || e_str.as_ref() == fname
                || e_str.starts_with("__assertledger_inline_cand")
            {
                continue;
            }
            if let Some(mod_ident) = find_declared_mod_in_host(&entry.path(), fname) {
                let host_rel = if p_rel.is_empty() {
                    e_str.into_owned()
                } else {
                    format!("{p_rel}/{e_str}")
                };
                return Some((host_rel, mod_ident));
            }
        }
        None
    };

    let (first_host, first_mod) = find_declaring_host(norm)?;
    let mut suffix_mods = vec![first_mod];
    let mut cur_rel = first_host;
    let mut visited = HashSet::new();
    visited.insert(norm.to_string());
    for _ in 0..4 {
        if !visited.insert(cur_rel.clone()) {
            break;
        }
        if let Some((parent_host, parent_mod)) = find_declaring_host(&cur_rel) {
            suffix_mods.push(parent_mod);
            cur_rel = parent_host;
        } else {
            break;
        }
    }
    let (kind, mut prefix) = target_and_file_module_prefix(&cur_rel)?;
    suffix_mods.reverse();
    prefix.extend(suffix_mods);
    Some((kind, prefix))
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

/// Strips single-line and multi-line comments and string literal interiors from one line
/// for lightweight brace-depth and `mod` block tracking.
fn strip_comments_and_strings_for_braces(line: &str, in_block_comment: &mut bool) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut in_string = false;
    while i < chars.len() {
        if *in_block_comment {
            if i + 1 < chars.len() && chars[i] == '*' && chars[i + 1] == '/' {
                *in_block_comment = false;
                out.push(' ');
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_string {
            if chars[i] == '\\' && i + 1 < chars.len() {
                i += 2;
                continue;
            }
            if chars[i] == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '/' {
            break;
        }
        if i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '*' {
            *in_block_comment = true;
            i += 2;
            continue;
        }
        if chars[i] == '"' {
            in_string = true;
            i += 1;
            continue;
        }
        // Handle char literals like `'{'` or `'}'` so they do not perturb brace depth.
        if chars[i] == '\'' {
            if i + 2 < chars.len() && chars[i + 1] != '\\' && chars[i + 2] == '\'' {
                i += 3;
                continue;
            }
            if i + 3 < chars.len() && chars[i + 1] == '\\' && chars[i + 3] == '\'' {
                i += 4;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Extracts a valid Rust identifier prefix, preserving Unicode characters and `r#` raw identifiers.
fn extract_rust_ident_prefix(raw: &str) -> String {
    let (prefix, rest) = if let Some(after) = raw.strip_prefix("r#") {
        ("r#", after)
    } else {
        ("", raw)
    };
    let body: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if body.is_empty() {
        String::new()
    } else {
        format!("{prefix}{body}")
    }
}

fn parse_inline_mod_decl(cleaned: &str) -> Option<(String, bool)> {
    let tokens: Vec<&str> = cleaned.split_whitespace().collect();
    let mod_pos = tokens.iter().position(|&t| t == "mod")?;
    // Ensure only optional visibility tokens precede `mod` (avoids matching `fn mod_x` or expressions).
    let before = &tokens[..mod_pos];
    if !before
        .iter()
        .all(|&t| t == "pub" || t.starts_with("pub(") || t == "unsafe" || t.starts_with("#["))
    {
        return None;
    }
    let raw_name = tokens.get(mod_pos + 1)?;
    if cleaned.contains(';') && !cleaned.contains('{') {
        return None;
    }
    let ident = extract_rust_ident_prefix(raw_name);
    if ident.is_empty() {
        return None;
    }
    Some((ident, cleaned.contains('{')))
}

/// Extracts module-qualified Rust `#[test]` / `#[tokio::test]` / `#[async_std::test]` / `#[rstest]`
/// function names from a Rust source file with an optional file-level module prefix.
pub fn extract_rust_qualified_tests(file_prefix: &[String], source: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut pending_test_attr = false;
    let mut pending_mod_name: Option<String> = None;
    let mut mod_stack: Vec<(String, usize)> = Vec::new();
    let mut brace_depth = 0usize;
    let mut in_block_comment = false;

    for raw_line in source.lines() {
        let cleaned = strip_comments_and_strings_for_braces(raw_line, &mut in_block_comment);
        let mut line = cleaned.trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with("#[") {
            let mut rest = line;
            while let Some(after_open) = rest.strip_prefix("#[") {
                if let Some(close_idx) = after_open.find(']') {
                    let attr = after_open[..close_idx].trim();
                    if attr == "test"
                        || attr.ends_with("::test")
                        || attr.starts_with("tokio::test")
                        || attr.starts_with("async_std::test")
                        || attr == "rstest"
                        || attr.starts_with("rstest(")
                    {
                        pending_test_attr = true;
                    }
                    rest = after_open[close_idx + 1..].trim();
                } else {
                    rest = "";
                    break;
                }
            }
            line = rest;
        }

        if !line.is_empty() {
            if let Some((mod_name, has_open_brace)) = parse_inline_mod_decl(line) {
                if has_open_brace {
                    mod_stack.push((mod_name, brace_depth + 1));
                } else {
                    pending_mod_name = Some(mod_name);
                }
            } else if pending_mod_name.is_some() && line.contains('{') {
                if let Some(mod_name) = pending_mod_name.take() {
                    mod_stack.push((mod_name, brace_depth + 1));
                }
            } else if pending_mod_name.is_some() && line.contains(';') {
                pending_mod_name = None;
            }

            if pending_test_attr {
                let tokens: Vec<&str> = line.split_whitespace().collect();
                if let Some(fn_pos) = tokens.iter().position(|&t| t == "fn")
                    && let Some(raw_ident) = tokens.get(fn_pos + 1)
                {
                    let ident = extract_rust_ident_prefix(raw_ident);
                    if !ident.is_empty() {
                        let mut full_parts: Vec<&str> =
                            file_prefix.iter().map(String::as_str).collect();
                        for (m, _) in &mod_stack {
                            full_parts.push(m.as_str());
                        }
                        full_parts.push(&ident);
                        names.push(full_parts.join("::"));
                    }
                    pending_test_attr = false;
                } else if line.contains('{') || line.contains(';') {
                    pending_test_attr = false;
                }
            }
        }

        for ch in line.chars() {
            if ch == '{' {
                brace_depth += 1;
            } else if ch == '}' {
                brace_depth = brace_depth.saturating_sub(1);
                while mod_stack.last().is_some_and(|(_, d)| *d > brace_depth) {
                    mod_stack.pop();
                }
            }
        }
    }

    names.sort();
    names.dedup();
    names
}

/// Extracts unqualified/module-qualified Rust test names from a standalone source string.
pub fn extract_rust_test_names(source: &str) -> Vec<String> {
    extract_rust_qualified_tests(&[], source)
}

fn is_safe_cargo_arg(arg: &str) -> bool {
    !arg.is_empty() && !arg.contains('\0') && arg.len() <= 256 && arg != "--"
}

fn is_safe_cargo_value(arg: &str) -> bool {
    is_safe_cargo_arg(arg) && !arg.starts_with('-')
}

fn detect_cargo_compile_failure(stderr: &str) -> bool {
    stderr.contains("error: could not compile ")
        || stderr.contains("error[E")
        || stderr.contains("error: failed to parse manifest")
        || stderr.contains("error: failed to select a version")
        || stderr.contains("error: no test target named")
        || stderr.contains("error: no lib target")
        || stderr.contains("error: no bin target")
}

fn count_launched_cargo_harnesses(stderr: &str) -> u64 {
    stderr
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("Running ") || l.starts_with("Doc-tests "))
        .count() as u64
}

fn detect_cargo_harness_abort(stderr: &str, summary_count: u64) -> bool {
    if stderr.contains("process didn't exit successfully:") {
        return true;
    }
    let launched = count_launched_cargo_harnesses(stderr);
    launched > 0 && summary_count < launched
}

fn read_package_name_from_cargo_toml(crate_dir: &Path) -> Option<String> {
    let manifest = crate_dir.join("Cargo.toml");
    let meta = std::fs::symlink_metadata(&manifest).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return None;
    }
    let toml_text = std::fs::read_to_string(&manifest).ok()?;
    let mut in_package = false;
    for raw_line in toml_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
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

fn extra_args_has_package_scope(extra_args: &[String]) -> bool {
    extra_args.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "-p" | "--package" | "--workspace" | "--all" | "--exclude" | "--manifest-path"
        ) || arg.starts_with("--package=")
            || (arg.starts_with("-p") && arg.len() > 2)
            || arg.starts_with("--exclude=")
            || arg.starts_with("--manifest-path=")
    })
}

fn extra_args_has_target_scope(extra_args: &[String]) -> bool {
    extra_args.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "--lib"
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
        ) || arg.starts_with("--bin=")
            || arg.starts_with("--example=")
            || arg.starts_with("--test=")
            || arg.starts_with("--bench=")
    })
}

fn extra_args_has_feature_scope(extra_args: &[String]) -> bool {
    extra_args.iter().any(|arg| {
        matches!(arg.as_str(), "-F" | "--features")
            || arg.starts_with("--features=")
            || (arg.starts_with("-F") && arg.len() > 2)
    })
}

fn cargo_config_file_sets_build_hook(path: &Path) -> bool {
    const MAX_CARGO_CONFIG_BYTES: u64 = 2 * 1024 * 1024;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if engine_rs::scan::is_symlink_or_reparse_dir(&meta)
        || !meta.file_type().is_file()
        || meta.len() > MAX_CARGO_CONFIG_BYTES
    {
        return true;
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return true;
    };
    let lower = text.to_ascii_lowercase();
    lower.contains("rustc")
        || lower.contains("wrapper")
        || lower.contains("runner")
        || lower.contains("rustflags")
        || text.contains('\\')
}

/// Detects whether Cargo's effective build configuration (workspace `.cargo/config(.toml)`,
/// ancestor/CARGO_HOME config setting `rustc`/`wrapper`/`runner`/`rustflags`, env vars such as
/// `RUSTC_WRAPPER`/`RUSTC`/`RUSTFLAGS`, or `--config` extra args) could alter test compilation
/// or generation, disabling automatic package narrowing so Pass 1 retains the exact Cargo scope.
fn workspace_has_custom_cargo_build_config(
    workspace: &Path,
    env: &IndexMap<String, String>,
    extra_args: &[String],
) -> bool {
    if extra_args
        .iter()
        .any(|a| a == "--config" || a.starts_with("--config=") || a == "-Z" || a.starts_with("-Z"))
    {
        return true;
    }
    for (k, v) in env {
        if v.trim().is_empty() {
            continue;
        }
        let upper = k.to_ascii_uppercase();
        if matches!(
            upper.as_str(),
            "RUSTC"
                | "RUSTC_WRAPPER"
                | "RUSTC_WORKSPACE_WRAPPER"
                | "RUSTC_BOOTSTRAP"
                | "CARGO_BUILD_RUSTC"
                | "CARGO_BUILD_RUSTC_WRAPPER"
                | "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"
                | "RUSTFLAGS"
                | "CARGO_ENCODED_RUSTFLAGS"
                | "CARGO_BUILD_RUSTFLAGS"
        ) || (upper.starts_with("CARGO_TARGET_")
            && (upper.ends_with("_RUNNER") || upper.ends_with("_RUSTFLAGS")))
        {
            return true;
        }
    }
    let ws_cargo_dir = workspace.join(".cargo");
    if let Ok(meta) = std::fs::symlink_metadata(&ws_cargo_dir)
        && (engine_rs::scan::is_symlink_or_reparse_dir(&meta)
            || std::fs::symlink_metadata(ws_cargo_dir.join("config.toml")).is_ok()
            || std::fs::symlink_metadata(ws_cargo_dir.join("config")).is_ok())
    {
        return true;
    }
    let mut cur = workspace.parent();
    while let Some(dir) = cur {
        let cargo_dir = dir.join(".cargo");
        if std::fs::symlink_metadata(&cargo_dir)
            .is_ok_and(|m| engine_rs::scan::is_symlink_or_reparse_dir(&m))
        {
            return true;
        }
        if cargo_config_file_sets_build_hook(&cargo_dir.join("config.toml"))
            || cargo_config_file_sets_build_hook(&cargo_dir.join("config"))
        {
            return true;
        }
        cur = dir.parent();
    }
    let cargo_home = env
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("CARGO_HOME"))
        .map(|(_, v)| PathBuf::from(v))
        .or_else(|| {
            env.iter()
                .find(|(k, _)| {
                    k.eq_ignore_ascii_case("HOME") || k.eq_ignore_ascii_case("USERPROFILE")
                })
                .map(|(_, v)| PathBuf::from(v).join(".cargo"))
        });
    if let Some(home) = cargo_home
        && (cargo_config_file_sets_build_hook(&home.join("config.toml"))
            || cargo_config_file_sets_build_hook(&home.join("config")))
    {
        return true;
    }
    false
}

struct CargoWorkspaceMetadata {
    /// All workspace members (`workspace_members`) — used for Pass 2 candidate package resolution
    /// and when an explicit `-p <pkg>` is supplied.
    members: HashMap<PathBuf, String>,
    /// Default workspace members (`workspace_default_members`) — the exact package set executed
    /// by an unscoped `cargo test` in Pass 1.
    default_members: HashMap<PathBuf, String>,
    /// Authoritative Cargo-parsed testable (`test != false`) target kind per canonical `src_path`
    /// from `cargo metadata` (immune to quoted TOML keys, inline tables, `autotests = false`, etc.).
    target_by_src_path: HashMap<PathBuf, CargoTargetKind>,
    /// Canonical `src_path` of targets explicitly marked `test = false` in `cargo metadata`, so
    /// filename fallbacks never re-enable disabled targets in Pass 1.
    disabled_target_src_paths: HashSet<PathBuf>,
    /// Testable (`test != false`) lib/bin crate roots per package from `cargo metadata`, used to
    /// attribute `src/<submod>.rs` modules accurately (including custom `[[bin]] path = "..."`
    /// without a `[lib]`, or multi-root `lib` + `bin` crates).
    testable_crate_roots_by_pkg: HashMap<String, Vec<CargoTargetKind>>,
    /// Workspace member packages that have a doctest-enabled library target (`doctest != false`).
    doctest_pkgs: BTreeSet<String>,
    /// Workspace member packages that cannot safely be target-restricted or excluded in Pass 1
    /// (e.g. targets outside package dir, `harness = false`, multiple targets sharing one
    /// `src_path`, testable examples/benches, or `std`/`core` dependency aliases).
    external_target_pkgs: BTreeSet<String>,
}

/// Conservatively inspects a Cargo manifest (`Cargo.toml`) to detect any `harness = false`
/// target setting (including quoted keys `"harness"` / `'harness'`, inline tables, and dotted
/// keys), because `cargo metadata --format-version 1` omits the `harness` field.
/// Fail-closed: returns `true` if the manifest cannot be safely read.
fn manifest_has_custom_harness(manifest_path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(manifest_path) else {
        return true;
    };
    if engine_rs::scan::is_symlink_or_reparse_dir(&meta) || !meta.file_type().is_file() {
        return true;
    }
    let Ok(text) = std::fs::read_to_string(manifest_path) else {
        return true;
    };
    // Strip TOML `#` comments outside quotes and scan key/value tokens for `harness = false`.
    let mut cleaned = String::with_capacity(text.len());
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut in_comment = false;
    for ch in text.chars() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
                cleaned.push('\n');
            }
            continue;
        }
        if in_double {
            cleaned.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            cleaned.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '#' => in_comment = true,
            '"' => {
                in_double = true;
                cleaned.push(ch);
            }
            '\'' => {
                in_single = true;
                cleaned.push(ch);
            }
            _ => cleaned.push(ch),
        }
    }
    // Quote-aware tokenization around `=`, `{`, `}`, `,`, `[`, `]`, `.`, and whitespace so
    // `harness = false`, `"harness"=false`, `'harness' = false`, `lib.harness = false`,
    // `{ harness = false }`, and escaped quoted keys like `"har\u006eess" = false` are all
    // handled accurately. Any escaped basic-string TOML key before `=` fails closed (`true`)
    // so Cargo-decoded escape sequences can never hide a custom harness.
    let mut toks: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut q_double = false;
    let mut q_single = false;
    let mut q_escaped = false;
    for ch in cleaned.chars() {
        if q_double {
            cur.push(ch);
            if q_escaped {
                q_escaped = false;
            } else if ch == '\\' {
                q_escaped = true;
            } else if ch == '"' {
                q_double = false;
                toks.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if q_single {
            cur.push(ch);
            if ch == '\'' {
                q_single = false;
                toks.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if ch == '"' {
            if !cur.is_empty() {
                toks.push(std::mem::take(&mut cur));
            }
            q_double = true;
            cur.push(ch);
        } else if ch == '\'' {
            if !cur.is_empty() {
                toks.push(std::mem::take(&mut cur));
            }
            q_single = true;
            cur.push(ch);
        } else if matches!(ch, '=' | '{' | '}' | ',' | '[' | ']' | '.') || ch.is_whitespace() {
            if !cur.is_empty() {
                toks.push(std::mem::take(&mut cur));
            }
            if !ch.is_whitespace() {
                toks.push(ch.to_string());
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        toks.push(cur);
    }
    if q_double || q_single {
        return true;
    }
    for i in 0..toks.len() {
        if toks.get(i + 1).map(String::as_str) != Some("=") {
            continue;
        }
        let raw_key = toks[i].as_str();
        if raw_key.starts_with('"') && raw_key.contains('\\') {
            return true;
        }
        let key = raw_key.trim_matches(|c| c == '"' || c == '\'');
        if key == "harness"
            && toks
                .get(i + 2)
                .map(|v| v.trim_matches(|c| c == '"' || c == '\''))
                != Some("true")
        {
            return true;
        }
    }
    false
}

async fn resolve_cargo_workspace_members(
    cfg: &CargoVerifyConfig<'_>,
    cwd: &str,
    env: &IndexMap<String, String>,
    timeout_ms: u64,
) -> Option<CargoWorkspaceMetadata> {
    let proc = run_process(ProcessInput {
        executable: cfg.executable.to_string(),
        args: vec![
            "metadata".to_string(),
            "--no-deps".to_string(),
            "--format-version".to_string(),
            "1".to_string(),
            "--offline".to_string(),
        ],
        cwd: cwd.to_string(),
        environment: env.clone(),
        timeout_ms: timeout_ms.min(15_000),
        maximum_output_bytes: 2 * 1024 * 1024,
    })
    .await
    .ok()?;
    if proc.outcome != ProcessOutcome::Pass || proc.exit_code != Some(0) {
        return None;
    }
    let parsed: Value = serde_json::from_str(&proc.stdout.text).ok()?;
    let member_ids: HashSet<&str> = parsed
        .get("workspace_members")?
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let default_member_ids: HashSet<&str> = parsed
        .get("workspace_default_members")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_else(|| member_ids.clone());
    let packages = parsed.get("packages")?.as_array()?;
    let mut members = HashMap::new();
    let mut default_members = HashMap::new();
    let mut target_by_src_path = HashMap::new();
    let mut disabled_target_src_paths = HashSet::new();
    let mut testable_crate_roots_by_pkg: HashMap<String, Vec<CargoTargetKind>> = HashMap::new();
    let mut doctest_pkgs = BTreeSet::new();
    let mut external_target_pkgs = BTreeSet::new();
    for pkg in packages {
        let Some(id) = pkg.get("id").and_then(Value::as_str) else {
            continue;
        };
        if !member_ids.contains(id) {
            continue;
        }
        let Some(name) = pkg.get("name").and_then(Value::as_str) else {
            continue;
        };
        if !is_safe_cargo_value(name) {
            continue;
        }
        let Some(manifest_path) = pkg.get("manifest_path").and_then(Value::as_str) else {
            continue;
        };
        if let Some(dir) = Path::new(manifest_path).parent() {
            let canon = engine_rs::common::node_realpath(dir).unwrap_or_else(|_| dir.to_path_buf());
            if manifest_has_custom_harness(Path::new(manifest_path)) {
                external_target_pkgs.insert(name.to_string());
            }
            let mut testable_crate_roots: Vec<CargoTargetKind> = Vec::new();
            if let Some(targets) = pkg.get("targets").and_then(Value::as_array) {
                for target in targets {
                    let kinds: Vec<&str> = target
                        .get("kind")
                        .and_then(Value::as_array)
                        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    // Packages with a build script (`build.rs` / `custom-build`) can emit
                    // generated `#[test]` files into `OUT_DIR` at compile time, so keep the
                    // package unscoped in Pass 1.
                    if kinds.contains(&"custom-build") {
                        external_target_pkgs.insert(name.to_string());
                        continue;
                    }
                    let is_testable = target.get("test") != Some(&Value::Bool(false));
                    if is_testable && target.get("harness") == Some(&Value::Bool(false)) {
                        external_target_pkgs.insert(name.to_string());
                    }
                    let has_required_features = target
                        .get("required-features")
                        .and_then(Value::as_array)
                        .is_some_and(|arr| !arr.is_empty());
                    if is_testable && has_required_features {
                        // Explicitly passing `--bin <name>` or `--test <name>` for a target with
                        // `required-features` fails when those features are inactive; keep the
                        // package target-unrestricted in Pass 1 so Cargo gates targets natively.
                        external_target_pkgs.insert(name.to_string());
                        continue;
                    }
                    let Some(src_path) = target.get("src_path").and_then(Value::as_str) else {
                        continue;
                    };
                    let src_canon = engine_rs::common::node_realpath(Path::new(src_path))
                        .unwrap_or_else(|_| PathBuf::from(src_path));
                    let target_unreachable_by_rs_walk = !src_canon.starts_with(&canon)
                        || src_canon.extension().and_then(|e| e.to_str()) != Some("rs")
                        || src_canon.strip_prefix(&canon).ok().is_some_and(|rel| {
                            rel.components().any(|c| {
                                matches!(
                                    c.as_os_str().to_string_lossy().as_ref(),
                                    ".git"
                                        | "node_modules"
                                        | ".assertledger"
                                        | ".testforge"
                                        | "target"
                                )
                            })
                        });
                    if is_testable && target_unreachable_by_rs_walk {
                        external_target_pkgs.insert(name.to_string());
                    }
                    let is_lib_target = kinds.iter().any(|k| {
                        matches!(
                            *k,
                            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
                        )
                    });
                    if is_lib_target && target.get("doctest") != Some(&Value::Bool(false)) {
                        doctest_pkgs.insert(name.to_string());
                    }
                    if !is_testable {
                        disabled_target_src_paths.insert(src_canon);
                        continue;
                    }
                    let target_name = target.get("name").and_then(Value::as_str).unwrap_or("");
                    let resolved_kind = if kinds.contains(&"test") {
                        if is_safe_cargo_value(target_name) {
                            Some(CargoTargetKind::Integration(target_name.to_string()))
                        } else {
                            external_target_pkgs.insert(name.to_string());
                            None
                        }
                    } else if is_lib_target {
                        testable_crate_roots.push(CargoTargetKind::Lib);
                        Some(CargoTargetKind::Lib)
                    } else if kinds.contains(&"bin") {
                        if is_safe_cargo_value(target_name) {
                            let bin_kind = CargoTargetKind::Bin(target_name.to_string());
                            testable_crate_roots.push(bin_kind.clone());
                            Some(bin_kind)
                        } else {
                            external_target_pkgs.insert(name.to_string());
                            None
                        }
                    } else {
                        if target.get("test") == Some(&Value::Bool(true)) {
                            external_target_pkgs.insert(name.to_string());
                        }
                        None
                    };
                    if let Some(kind) = resolved_kind
                        && let Some(prev) = target_by_src_path.insert(src_canon, kind.clone())
                        && prev != kind
                    {
                        external_target_pkgs.insert(name.to_string());
                    }
                }
            }
            testable_crate_roots_by_pkg.insert(name.to_string(), testable_crate_roots);
            if let Some(deps) = pkg.get("dependencies").and_then(Value::as_array) {
                for dep in deps {
                    let dep_alias = dep
                        .get("rename")
                        .and_then(Value::as_str)
                        .or_else(|| dep.get("name").and_then(Value::as_str));
                    if matches!(dep_alias, Some("std" | "core")) {
                        external_target_pkgs.insert(name.to_string());
                    }
                }
            }
            if default_member_ids.contains(id) {
                default_members.insert(canon.clone(), name.to_string());
            }
            members.insert(canon, name.to_string());
        }
    }
    if members.is_empty() {
        None
    } else {
        if default_members.is_empty() {
            default_members = members.clone();
        }
        Some(CargoWorkspaceMetadata {
            members,
            default_members,
            target_by_src_path,
            disabled_target_src_paths,
            testable_crate_roots_by_pkg,
            doctest_pkgs,
            external_target_pkgs,
        })
    }
}

fn is_builtin_non_test_macro(name: &str) -> bool {
    matches!(
        name,
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "format"
            | "format_args"
            | "vec"
            | "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "write"
            | "writeln"
            | "dbg"
            | "panic"
            | "unreachable"
            | "unimplemented"
            | "todo"
            | "compile_error"
            | "matches"
            | "cfg"
            | "env"
            | "option_env"
            | "concat"
            | "stringify"
            | "include_str"
            | "include_bytes"
            | "line"
            | "column"
            | "file"
            | "module_path"
    )
}

fn is_builtin_non_test_derive_name(name: &str) -> bool {
    matches!(
        name,
        "Debug" | "Clone" | "Copy" | "PartialEq" | "Eq" | "PartialOrd" | "Ord" | "Hash" | "Default"
    )
}

fn is_builtin_non_test_derive(path_tokens: &[&str], has_glob_use: bool) -> bool {
    let trimmed = if path_tokens.first() == Some(&"::") {
        &path_tokens[1..]
    } else {
        path_tokens
    };
    let last = match trimmed {
        [single] if !has_glob_use => *single,
        [root, .., last] if matches!(*root, "std" | "core") => *last,
        _ => return false,
    };
    is_builtin_non_test_derive_name(last)
}

fn is_rust_ident_start_char(c: char) -> bool {
    c.is_alphabetic() || c == '_'
}

fn is_rust_ident_continue_char(c: char) -> bool {
    c.is_alphanumeric()
        || c == '_'
        || (!c.is_ascii()
            && !c.is_whitespace()
            && !c.is_control()
            && !matches!(c, '\u{00A0}'..='\u{00BF}' | '\u{2000}'..='\u{206F}'))
}

fn is_rust_ident_token(tok: &str) -> bool {
    let mut chars = tok.chars();
    match chars.next() {
        Some(c) if is_rust_ident_start_char(c) => chars.all(is_rust_ident_continue_char),
        _ => false,
    }
}

/// Conservatively detects whether raw Rust source contains doc comments (`///`, `//!`, `/**`,
/// `/*!`) that `cargo test` could execute as doctests on a library target.
fn source_contains_rust_doc_comment(source: &str) -> bool {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i + 2 < len {
        if bytes[i] == b'/' && bytes[i + 1] == b'/' {
            if bytes[i + 2] == b'!' {
                return true;
            }
            if bytes[i + 2] == b'/' && bytes.get(i + 3) != Some(&b'/') {
                return true;
            }
        } else if bytes[i] == b'/' && bytes[i + 1] == b'*' {
            if bytes[i + 2] == b'!' {
                return true;
            }
            if bytes[i + 2] == b'*' && !matches!(bytes.get(i + 3), Some(b'/' | b'*')) {
                return true;
            }
        }
        i += 1;
    }
    false
}

struct RustTestCoverageScan {
    may_generate: bool,
    has_doc_items: bool,
    test_attr_count: usize,
    token_tests: Vec<String>,
}

/// Conservatively determines whether a Rust source file could generate tests via declarative
/// macros, `include!`, `#[cfg_attr(...)]`, custom attributes, or custom `#[derive(...)]`
/// proc-macros, and counts all token-level built-in `#[test]` attributes (including multiline
/// `#[\ntest\n]` or commented `#[/* c */ test]`) so any discrepancy with
/// `extract_rust_qualified_tests` marks the owning package as unscoped.
fn scan_rust_source_for_test_coverage(source: &str) -> RustTestCoverageScan {
    let has_doc_items = source_contains_rust_doc_comment(source);
    let tokens = tokenize_rust_for_shadow_scan(source);
    let len = tokens.len();

    // Pass A: detect `macro_rules!`, `extern crate`, `mod std`/`mod core`, glob imports, or
    // non-std imports that could shadow built-in prelude macros, built-in derives, or `test`.
    let mut has_glob_use = false;
    let mut i = 0usize;
    while i < len {
        if tokens[i] == "macro_rules" && tokens.get(i + 1).map(String::as_str) == Some("!") {
            return RustTestCoverageScan {
                may_generate: true,
                has_doc_items,
                test_attr_count: 0,
                token_tests: Vec::new(),
            };
        }
        if tokens[i] == "extern" && tokens.get(i + 1).map(String::as_str) == Some("crate") {
            return RustTestCoverageScan {
                may_generate: true,
                has_doc_items,
                test_attr_count: 0,
                token_tests: Vec::new(),
            };
        }
        if tokens[i] == "mod"
            && matches!(tokens.get(i + 1).map(String::as_str), Some("std" | "core"))
        {
            return RustTestCoverageScan {
                may_generate: true,
                has_doc_items,
                test_attr_count: 0,
                token_tests: Vec::new(),
            };
        }
        if tokens[i] == "use" {
            let start = i + 1;
            let mut end = start;
            let mut brace_depth = 0usize;
            while end < len {
                match tokens[end].as_str() {
                    "{" => brace_depth += 1,
                    "}" => brace_depth = brace_depth.saturating_sub(1),
                    ";" if brace_depth == 0 => break,
                    _ => {}
                }
                end += 1;
            }
            let slice = &tokens[start..end];
            let first_non_sep = slice
                .iter()
                .find(|t| t.as_str() != "::")
                .map(String::as_str);
            let is_std_root = matches!(first_non_sep, Some("std" | "core"));
            for j in 0..slice.len() {
                let tok = slice[j].as_str();
                if tok == "*" {
                    has_glob_use = true;
                }
                if tok == "as"
                    && let Some(alias) = slice.get(j + 1).map(String::as_str)
                    && (matches!(alias, "std" | "core" | "test" | "derive")
                        || is_builtin_non_test_macro(alias)
                        || is_builtin_non_test_derive_name(alias))
                {
                    return RustTestCoverageScan {
                        may_generate: true,
                        has_doc_items,
                        test_attr_count: 0,
                        token_tests: Vec::new(),
                    };
                }
                if !is_std_root
                    && (is_builtin_non_test_macro(tok)
                        || is_builtin_non_test_derive_name(tok)
                        || matches!(tok, "test" | "derive"))
                    && !matches!(slice.get(j + 1).map(String::as_str), Some("::"))
                {
                    return RustTestCoverageScan {
                        may_generate: true,
                        has_doc_items,
                        test_attr_count: 0,
                        token_tests: Vec::new(),
                    };
                }
            }
            i = end + 1;
            continue;
        }
        i += 1;
    }

    // Pass B: inspect attributes (`#[...]` / `#![...]`) and macro invocations (`ident!(...)`),
    // counting every token-level built-in `#[test]` attribute and tracking inline `mod <ident> {`
    // scopes so multiline attributes/modules (`#[\ntest\n]`, `mod\ninner {`) are always caught.
    let mut test_attr_count = 0usize;
    let mut token_tests: Vec<String> = Vec::new();
    let mut brace_depth = 0usize;
    let mut mod_stack: Vec<(String, usize)> = Vec::new();
    let mut pending_mod_name: Option<String> = None;
    let mut pending_test_attr = false;
    i = 0;
    while i < len {
        if tokens[i] == "{" {
            brace_depth += 1;
            if let Some(m) = pending_mod_name.take() {
                mod_stack.push((m, brace_depth));
            }
            i += 1;
            continue;
        }
        if tokens[i] == "}" {
            while mod_stack.last().is_some_and(|(_, d)| *d == brace_depth) {
                mod_stack.pop();
            }
            brace_depth = brace_depth.saturating_sub(1);
            pending_mod_name = None;
            pending_test_attr = false;
            i += 1;
            continue;
        }
        if tokens[i] == ";" {
            pending_mod_name = None;
            pending_test_attr = false;
        }
        if tokens[i] == "mod"
            && let Some(mname) = tokens.get(i + 1)
            && is_rust_ident_token(mname)
            && tokens.get(i + 2).map(String::as_str) == Some("{")
        {
            pending_mod_name = Some(mname.clone());
        }
        if pending_test_attr
            && tokens[i] == "fn"
            && let Some(fname) = tokens.get(i + 1)
            && is_rust_ident_token(fname)
        {
            let mut parts: Vec<&str> = mod_stack.iter().map(|(m, _)| m.as_str()).collect();
            parts.push(fname.as_str());
            token_tests.push(parts.join("::"));
            pending_test_attr = false;
        }
        if tokens[i] == "#" {
            let mut j = i + 1;
            if tokens.get(j).map(String::as_str) == Some("!") {
                j += 1;
            }
            if tokens.get(j).map(String::as_str) == Some("[") {
                j += 1;
                // Find matching `]`
                let mut depth = 1usize;
                let attr_start = j;
                while j < len && depth > 0 {
                    match tokens[j].as_str() {
                        "[" => depth += 1,
                        "]" => depth -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                if depth != 0 {
                    return RustTestCoverageScan {
                        may_generate: true,
                        has_doc_items,
                        test_attr_count,
                        token_tests,
                    };
                }
                let attr = &tokens[attr_start..j - 1];
                if attr.is_empty() {
                    return RustTestCoverageScan {
                        may_generate: true,
                        has_doc_items,
                        test_attr_count,
                        token_tests,
                    };
                }
                // Parse leading path segments
                let mut p = 0usize;
                let mut path_parts: Vec<&str> = Vec::new();
                if attr.get(p).map(String::as_str) == Some("::") {
                    p += 1;
                }
                while p < attr.len() && is_rust_ident_token(&attr[p]) {
                    path_parts.push(attr[p].as_str());
                    p += 1;
                    if attr.get(p).map(String::as_str) == Some("::") {
                        p += 1;
                    } else {
                        break;
                    }
                }
                let is_test_attr = matches!(
                    path_parts.as_slice(),
                    ["test"] | ["core", "prelude", "v1", "test"] | ["std", "prelude", "v1", "test"]
                );
                if is_test_attr {
                    test_attr_count += 1;
                    pending_test_attr = true;
                }
                let allowed_attr = match path_parts.as_slice() {
                    [single]
                        if matches!(
                            *single,
                            "allow"
                                | "warn"
                                | "deny"
                                | "forbid"
                                | "expect"
                                | "inline"
                                | "cold"
                                | "must_use"
                                | "deprecated"
                                | "repr"
                                | "automatically_derived"
                                | "track_caller"
                                | "no_mangle"
                                | "export_name"
                                | "link_name"
                                | "non_exhaustive"
                                | "recursion_limit"
                                | "windows_subsystem"
                                | "feature"
                                | "ignore"
                                | "should_panic"
                                | "cfg"
                        ) =>
                    {
                        true
                    }
                    ["test"] if !has_glob_use => true,
                    ["core", "prelude", "v1", "test"] | ["std", "prelude", "v1", "test"] => true,
                    ["derive"]
                        if attr.get(p).map(String::as_str) == Some("(")
                            && attr.last().map(String::as_str) == Some(")") =>
                    {
                        let inner = &attr[p + 1..attr.len() - 1];
                        let mut ok = !inner.is_empty();
                        let mut seg: Vec<&str> = Vec::new();
                        for tok in inner {
                            if tok == "," {
                                if !seg.is_empty() {
                                    if !is_builtin_non_test_derive(&seg, has_glob_use) {
                                        ok = false;
                                        break;
                                    }
                                    seg.clear();
                                }
                            } else {
                                seg.push(tok.as_str());
                            }
                        }
                        if ok && !seg.is_empty() && !is_builtin_non_test_derive(&seg, has_glob_use)
                        {
                            ok = false;
                        }
                        ok
                    }
                    _ => false,
                };
                if !allowed_attr {
                    return RustTestCoverageScan {
                        may_generate: true,
                        has_doc_items,
                        test_attr_count,
                        token_tests,
                    };
                }
                i = j;
                continue;
            }
        }

        if tokens[i] == "!"
            && i > 0
            && (is_rust_ident_token(&tokens[i - 1]) || !tokens[i - 1].is_ascii())
            && matches!(tokens.get(i + 1).map(String::as_str), Some("(" | "[" | "{"))
            && !matches!(
                tokens[i - 1].as_str(),
                "if" | "while" | "match" | "return" | "yield" | "break" | "in"
            )
        {
            if has_glob_use {
                return RustTestCoverageScan {
                    may_generate: true,
                    has_doc_items,
                    test_attr_count,
                    token_tests,
                };
            }
            let macro_name = tokens[i - 1].as_str();
            if !is_builtin_non_test_macro(macro_name) {
                return RustTestCoverageScan {
                    may_generate: true,
                    has_doc_items,
                    test_attr_count,
                    token_tests,
                };
            }
            // If path-qualified (`foo::bar::println!`), only allow `std::...` or `core::...`.
            if i >= 2 && tokens[i - 2] == "::" {
                let mut k = i - 1;
                let mut root = macro_name;
                while k >= 2 && tokens[k - 1] == "::" && is_rust_ident_token(&tokens[k - 2]) {
                    k -= 2;
                    root = tokens[k].as_str();
                }
                if !matches!(root, "std" | "core") {
                    return RustTestCoverageScan {
                        may_generate: true,
                        has_doc_items,
                        test_attr_count,
                        token_tests,
                    };
                }
            }
        }
        i += 1;
    }

    RustTestCoverageScan {
        may_generate: false,
        has_doc_items,
        test_attr_count,
        token_tests,
    }
}

#[cfg(test)]
fn source_may_generate_rust_tests(source: &str) -> bool {
    scan_rust_source_for_test_coverage(source).may_generate
}

fn resolve_workspace_package_name(
    workspace: &Path,
    rel_path: &str,
    workspace_members: Option<&HashMap<PathBuf, String>>,
) -> Option<String> {
    let members = workspace_members?;
    let norm_rel = rel_path.replace('\\', "/");
    let norm_rel = norm_rel.trim_start_matches("./");
    let full = workspace.join(norm_rel);
    let mut cur = full.parent();
    while let Some(dir) = cur {
        if !dir.starts_with(workspace) {
            break;
        }
        let canon = engine_rs::common::node_realpath(dir).unwrap_or_else(|_| dir.to_path_buf());
        if let Some(pkg) = members.get(&canon) {
            return Some(pkg.clone());
        }
        // Stop if we hit a nested non-member Cargo.toml so we never associate a fixture crate
        // with an enclosing workspace package.
        let nested_manifest = dir.join("Cargo.toml");
        if dir != workspace
            && std::fs::symlink_metadata(&nested_manifest)
                .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        {
            return None;
        }
        if dir == workspace {
            break;
        }
        cur = dir.parent();
    }
    None
}

/// Checks whether a Rust crate root file (`src/lib.rs` or `src/main.rs`) declares `mod <name>;`.
fn crate_root_declares_mod(root_path: &Path, top_mod: &str) -> bool {
    let Ok(source) = std::fs::read_to_string(root_path) else {
        return false;
    };
    let tokens = tokenize_rust_for_shadow_scan(&source);
    for i in 0..tokens.len() {
        if tokens[i] == "mod"
            && tokens.get(i + 1).map(String::as_str) == Some(top_mod)
            && tokens.get(i + 2).map(String::as_str) == Some(";")
        {
            return true;
        }
    }
    false
}

/// Resolves whether a `src/<submod>.rs` candidate belongs to `--lib` or `--bin <pkg>` by
/// inspecting the crate's `src/lib.rs` and `src/main.rs` roots (handling binary-only crates
/// and mixed crates where a submodule is declared only in `src/main.rs`).
fn resolve_src_module_target_kind(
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
    } else {
        workspace.join(parts[..src_idx].join("/"))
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
fn resolve_default_bin_name(workspace: &Path, rel_path: &str) -> Option<String> {
    let norm = rel_path.replace('\\', "/");
    let norm = norm.trim_start_matches("./");
    let crate_dir = norm
        .strip_suffix("src/main.rs")
        .map(|prefix| workspace.join(prefix.trim_end_matches('/')))?;
    read_package_name_from_cargo_toml(&crate_dir)
}

fn is_windows_transient_linker_lock(proc_res: &ProcessResult) -> bool {
    cfg!(windows)
        && proc_res.outcome != ProcessOutcome::Timeout
        && proc_res.outcome != ProcessOutcome::InfraError
        && proc_res.exit_code != Some(0)
        && (proc_res.stderr.text.contains("LNK1104")
            || proc_res
                .stderr
                .text
                .contains("linking with `link.exe` failed: exit code: 1104"))
}

async fn run_cargo_process_with_retry(
    mut input: ProcessInput,
    fallback_target_dir: &Path,
) -> Result<ProcessResult, String> {
    let mut attempt = 0u32;
    loop {
        let res = run_process(input.clone()).await?;
        if is_windows_transient_linker_lock(&res) && attempt < 2 {
            attempt += 1;
            if attempt == 2 {
                // If Windows Defender still holds a scan lock on the previous attempt's
                // linked `.exe`/`.pdb` in the shared target dir, fall back to a fresh
                // per-run target directory so linking cannot collide with the locked binary.
                input.environment.insert(
                    "CARGO_TARGET_DIR".to_string(),
                    fallback_target_dir.to_string_lossy().into_owned(),
                );
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(1_000)).await;
            }
            continue;
        }
        return Ok(res);
    }
}

fn summarize_text(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let joined = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(4)
        .collect::<Vec<_>>()
        .join(" | ");
    let mut out = String::new();
    let mut chars = joined.chars();
    for ch in chars.by_ref().take(240) {
        out.push(ch);
    }
    if chars.next().is_some() {
        out.push_str("...");
    }
    out
}

fn extract_cargo_compile_diagnostic(stderr: &str, phase: &str) -> String {
    let lines: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let preferred = lines
        .iter()
        .find(|l| l.starts_with("error[E"))
        .or_else(|| {
            lines.iter().find(|l| {
                l.starts_with("error:")
                    && !l.starts_with("error: could not compile ")
                    && !l.starts_with("error: aborting due to")
            })
        })
        .or_else(|| lines.iter().find(|l| l.starts_with("error:")))
        .copied();
    let detail = match preferred {
        Some(line) => summarize_text(line),
        None => summarize_text(stderr),
    };
    if detail.is_empty() {
        format!("cargo-test {phase} failed to compile")
    } else {
        format!("cargo-test {phase} compile failure: {detail}")
    }
}

fn extract_cargo_crash_diagnostic(proc_res: &ProcessResult, phase: &str) -> String {
    let panic_line = proc_res
        .stderr
        .text
        .lines()
        .chain(proc_res.stdout.text.lines())
        .map(str::trim)
        .find(|l| {
            l.contains("panicked at ")
                || l.contains("process didn't exit successfully:")
                || l.contains("fatal runtime error:")
        });
    let detail = panic_line
        .map(summarize_text)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| summarize_text(&proc_res.stderr.text));
    if detail.is_empty() {
        format!(
            "cargo-test {phase} crashed (exitCode={:?}, signal={:?})",
            proc_res.exit_code, proc_res.signal
        )
    } else {
        format!(
            "cargo-test {phase} crashed (exitCode={:?}, signal={:?}): {detail}",
            proc_res.exit_code, proc_res.signal
        )
    }
}

/// Parses a Rust libtest panic header line:
/// `thread '<name>' panicked at <file>:<line>:<col>:`
/// or `thread '<name>' (<tid>) panicked at <file>:<line>:<col>:`
/// returning `(thread_name, panic_file_path, line_1based, col_1based)`.
fn parse_panic_header_line(line: &str) -> Option<(&str, &str, usize, usize)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("thread '")?;
    let name_end = rest.find('\'')?;
    let thread_name = &rest[..name_end];
    let after_name = &rest[name_end + 1..];
    let after_panicked = if let Some(loc) = after_name.strip_prefix(" panicked at ") {
        loc
    } else {
        let tid_rest = after_name.strip_prefix(" (")?;
        let close_paren = tid_rest.find(") panicked at ")?;
        let tid = &tid_rest[..close_paren];
        if tid.is_empty() || !tid.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        &tid_rest[close_paren + ") panicked at ".len()..]
    };
    let loc = after_panicked.strip_suffix(':')?;
    // Strip trailing `:<line>:<col>`
    let (before_col, col_str) = loc.rsplit_once(':')?;
    let (file_part, line_str) = before_col.rsplit_once(':')?;
    if file_part.is_empty() {
        return None;
    }
    let line_num: usize = line_str.parse().ok()?;
    let col_num: usize = col_str.parse().ok()?;
    if line_num == 0 || col_num == 0 {
        return None;
    }
    Some((thread_name, file_part, line_num, col_num))
}

/// Extracts the workspace-relative parent directory of `--manifest-path <path>` or
/// `--manifest-path=<path>` from `extra_args` (e.g. `core/Cargo.toml` -> `Some("core")`,
/// `Cargo.toml` -> `None`). Rejects path traversal (`..`) and paths outside `workspace`.
fn extract_manifest_dir_from_extra_args(extra_args: &[String], workspace: &Path) -> Option<String> {
    let mut raw_manifest: Option<&str> = None;
    let mut i = 0usize;
    while i < extra_args.len() {
        let arg = extra_args[i].as_str();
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
            norm_raw[prefix.len()..].to_string()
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

fn find_matching_candidate_source<'a>(
    panic_file: &str,
    cand_sources: &'a [(String, String)],
    manifest_dir: Option<&str>,
) -> Option<(&'a str, &'a str)> {
    let norm_panic = panic_file.replace('\\', "/");
    let norm_panic = norm_panic.trim_start_matches("./");
    let panic_cmp = if cfg!(windows) {
        norm_panic.to_ascii_lowercase()
    } else {
        norm_panic.to_string()
    };
    let prefixed_panic_cmp = manifest_dir.and_then(|dir| {
        if Path::new(panic_file).is_absolute() {
            return None;
        }
        let dir_norm = dir.replace('\\', "/");
        let dir_norm = dir_norm.trim_matches('/');
        if dir_norm.is_empty() {
            return None;
        }
        let dir_cmp = if cfg!(windows) {
            dir_norm.to_ascii_lowercase()
        } else {
            dir_norm.to_string()
        };
        if panic_cmp.starts_with(&format!("{dir_cmp}/")) {
            None
        } else {
            Some(format!("{dir_cmp}/{panic_cmp}"))
        }
    });
    cand_sources.iter().find_map(|(cand_path, content)| {
        let norm_cand = cand_path.replace('\\', "/");
        let norm_cand = norm_cand.trim_start_matches("./");
        let cand_cmp = if cfg!(windows) {
            norm_cand.to_ascii_lowercase()
        } else {
            norm_cand.to_string()
        };
        if panic_cmp == cand_cmp || prefixed_panic_cmp.as_deref() == Some(cand_cmp.as_str()) {
            Some((cand_path.as_str(), content.as_str()))
        } else {
            None
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RustAssertionMacroKind {
    BoolAssert,
    EqualityAssert,
}

/// Verifies that the exact `(line_num, col_num)` site in the candidate Rust source invokes
/// a genuine Rust assertion macro (`assert!`, `assert_eq!`, `assert_ne!`, `debug_assert*!`),
/// rejecting forged `panic!("assertion failed: ...")` or `.expect("assertion failed: ...")`.
fn source_site_assertion_macro_kind(
    source: &str,
    line_num: usize,
    col_num: usize,
) -> Option<RustAssertionMacroKind> {
    let raw_line = source.lines().nth(line_num.saturating_sub(1))?;
    let rest: String = raw_line.chars().skip(col_num.saturating_sub(1)).collect();
    let trimmed = rest.trim_start();
    let without_leading_colons = trimmed.strip_prefix("::").unwrap_or(trimmed);
    let without_ns = without_leading_colons
        .strip_prefix("std::")
        .or_else(|| without_leading_colons.strip_prefix("core::"))
        .unwrap_or(trimmed);
    const MACROS: &[(&str, RustAssertionMacroKind)] = &[
        ("assert_eq!", RustAssertionMacroKind::EqualityAssert),
        ("assert_ne!", RustAssertionMacroKind::EqualityAssert),
        ("debug_assert_eq!", RustAssertionMacroKind::EqualityAssert),
        ("debug_assert_ne!", RustAssertionMacroKind::EqualityAssert),
        ("assert!", RustAssertionMacroKind::BoolAssert),
        ("debug_assert!", RustAssertionMacroKind::BoolAssert),
    ];
    for &(mac, kind) in MACROS {
        if let Some(after) = without_ns.strip_prefix(mac) {
            let after_ws = after.trim_start();
            if after_ws.starts_with('(') || after_ws.starts_with('[') || after_ws.starts_with('{') {
                return Some(kind);
            }
        }
    }
    None
}

/// Lightweight lexical tokenizer for Rust source used by the macro-shadowing scanner.
/// Properly skips line comments, nested `/* /* */ */` block comments, regular/byte strings,
/// raw strings (`r#"..."#`, `br#"..."#`), and char literals, and separates Rust punctuation
/// (`::`, `!`, `{`, `}`, `;`, `,`, etc.) from identifiers independently of whitespace.
fn tokenize_rust_for_shadow_scan(source: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        // Whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal `r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`, `cr"..."`
        if (b == b'r' || ((b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'r'))
            && let Some(end_idx) = skip_rust_raw_string(bytes, i)
        {
            i = end_idx;
            continue;
        }
        // Regular or byte/c string literal `"..."`, `b"..."`, `c"..."`
        if b == b'"' || ((b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'"') {
            i += if b == b'"' { 1 } else { 2 };
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Char or byte char literal `'x'`, `'\n'`, `b'x'`
        if b == b'\'' || (b == b'b' && i + 1 < len && bytes[i + 1] == b'\'') {
            let start = if b == b'b' { i + 1 } else { i };
            if start + 2 < len && bytes[start + 1] != b'\\' && bytes[start + 2] == b'\'' {
                i = start + 3;
                continue;
            }
            if start + 3 < len && bytes[start + 1] == b'\\' {
                // Skip escaped char literal like `'\n'`, `'\x7f'`, `'\u{1234}'`
                let mut j = start + 2;
                while j < len && bytes[j] != b'\'' && bytes[j] != b'\n' && j - start < 16 {
                    j += 1;
                }
                if j < len && bytes[j] == b'\'' {
                    i = j + 1;
                    continue;
                }
            }
        }
        // Raw identifier `r#ident` (ASCII or Unicode XID)
        if b == b'r'
            && i + 2 < len
            && bytes[i + 1] == b'#'
            && source[i + 2..]
                .chars()
                .next()
                .is_some_and(is_rust_ident_start_char)
        {
            i += 2;
            let start = i;
            while i < len {
                let Some(ch) = source[i..].chars().next() else {
                    break;
                };
                if !is_rust_ident_continue_char(ch) {
                    break;
                }
                i += ch.len_utf8();
            }
            tokens.push(source[start..i].to_string());
            continue;
        }
        // Identifier (ASCII or Unicode XID)
        if let Some(first_ch) = source[i..].chars().next()
            && is_rust_ident_start_char(first_ch)
        {
            let start = i;
            i += first_ch.len_utf8();
            while i < len {
                let Some(ch) = source[i..].chars().next() else {
                    break;
                };
                if !is_rust_ident_continue_char(ch) {
                    break;
                }
                i += ch.len_utf8();
            }
            tokens.push(source[start..i].to_string());
            continue;
        }
        // Path separator `::`
        if b == b':' && i + 1 < len && bytes[i + 1] == b':' {
            tokens.push("::".to_string());
            i += 2;
            continue;
        }
        // Any other single character / punctuation token (notably `!`, `{`, `}`, `;`, `,`, `(`, `)`)
        let ch_len = source[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        tokens.push(source[i..i + ch_len].to_string());
        i += ch_len;
    }

    tokens
}

fn skip_rust_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    if bytes[i] == b'b' || bytes[i] == b'c' {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'r' {
        return None;
    }
    i += 1;
    let mut hashes = 0usize;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'"' {
        return None;
    }
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut matched = 0usize;
            while matched < hashes
                && i + 1 + matched < bytes.len()
                && bytes[i + 1 + matched] == b'#'
            {
                matched += 1;
            }
            if matched == hashes {
                return Some(i + 1 + hashes);
            }
        }
        i += 1;
    }
    Some(bytes.len())
}

fn use_item_shadows_reserved(
    prefix_stack: &[Vec<&str>],
    current_segs: &[&str],
    alias: Option<&str>,
    reserved: &[&str],
) -> bool {
    let mut full: Vec<&str> = Vec::new();
    for p in prefix_stack {
        full.extend_from_slice(p);
    }
    full.extend_from_slice(current_segs);
    let Some(&last) = full.last() else {
        return false;
    };
    let imported_name = alias.unwrap_or(last);
    // Reject aliasing any crate/module to `std` or `core` (e.g. `use evil as std;`), which
    // would otherwise let `std::assert!` invoke a forged macro.
    if matches!(imported_name, "std" | "core") {
        let is_genuine_self = full.len() == 1 && full[0] == imported_name;
        if !is_genuine_self {
            return true;
        }
    }
    if !reserved.contains(&imported_name) {
        return false;
    }
    let root = full.first().copied();
    let is_std_root = matches!(root, Some("std" | "core"));
    // Allow `use std::assert;` or `use core::assert_eq as assert_eq;`,
    // but reject `use custom::assert;` and `use std::panic as assert;`.
    let allowed = is_std_root && alias.is_none_or(|a| a == last);
    !allowed
}

fn tokens_contain_pub_glob_reexport_or_macro_escape(tokens: &[&str]) -> bool {
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i];
        // Reject `#[macro_use]` inside a `core` module (could import macros from an external crate).
        if tok == "#" && tokens.get(i + 1) == Some(&"[") {
            let mut j = i + 2;
            while j < tokens.len() && tokens[j] != "]" {
                if tokens[j] == "macro_use" {
                    return true;
                }
                j += 1;
            }
        }
        // Reject `include!(...)` inside a `core` module so it cannot pull in unchecked code.
        if tok == "include" && tokens.get(i + 1) == Some(&"!") {
            return true;
        }
        // Reject `pub use ...::*;` / `pub(...) use ...::*;` glob re-exports inside a `core` module.
        if tok == "pub" {
            let mut j = i + 1;
            if tokens.get(j) == Some(&"(") {
                let mut depth = 1usize;
                j += 1;
                while j < tokens.len() && depth > 0 {
                    if tokens[j] == "(" {
                        depth += 1;
                    } else if tokens[j] == ")" {
                        depth -= 1;
                    }
                    j += 1;
                }
            }
            if tokens.get(j) == Some(&"use") {
                j += 1;
                while j < tokens.len() && tokens[j] != ";" {
                    if tokens[j] == "*" {
                        return true;
                    }
                    j += 1;
                }
            }
        }
        i += 1;
    }
    false
}

/// Returns true if the attributes immediately preceding `mod_idx` (stepping back past optional
/// `pub` / `pub(...)` visibility and contiguous `#[...]` attributes) include `#[path ...]`.
fn mod_decl_has_path_attr(tokens: &[&str], mod_idx: usize) -> bool {
    let mut k = mod_idx;
    if k == 0 {
        return false;
    }
    // Step back past optional `pub(...)` or `pub`
    if tokens[k - 1] == ")" {
        let mut depth = 1usize;
        let mut scan = k - 1;
        while scan > 0 && depth > 0 {
            scan -= 1;
            if tokens[scan] == ")" {
                depth += 1;
            } else if tokens[scan] == "(" {
                depth -= 1;
            }
        }
        if scan > 0 && tokens[scan - 1] == "pub" {
            k = scan - 1;
        }
    } else if tokens[k - 1] == "pub" {
        k -= 1;
    }
    // Step back through contiguous outer attributes `#[...]`
    while k >= 3 && tokens[k - 1] == "]" {
        let mut depth = 1usize;
        let mut scan = k - 1;
        while scan > 0 && depth > 0 {
            scan -= 1;
            if tokens[scan] == "]" {
                depth += 1;
            } else if tokens[scan] == "[" {
                depth -= 1;
            }
        }
        if scan == 0 || tokens[scan - 1] != "#" {
            break;
        }
        let attr_inner = &tokens[scan + 1..k - 1];
        if attr_inner.first() == Some(&"path") {
            return true;
        }
        k = scan - 1;
    }
    false
}

fn is_core_module_file(path: &Path) -> bool {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy()) else {
        return false;
    };
    if name.eq_ignore_ascii_case("core.rs") {
        return true;
    }
    name.eq_ignore_ascii_case("mod.rs")
        && path
            .parent()
            .and_then(|p| p.file_name())
            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("core"))
}

/// Checks whether a Rust source file defines or imports a shadowing macro/symbol named
/// `assert`, `assert_eq`, `assert_ne`, `debug_assert`, `debug_assert_eq`, or `debug_assert_ne`,
/// or shadows/aliases the `std`/`core` namespace (excluding explicit non-aliased `std::`/`core::`
/// imports). When `is_candidate` is true, also forbids `macro_rules!`/`macro` definitions and
/// `#[track_caller]` inside candidate test files to defeat macro-generating macros and
/// caller-forwarded panics.
fn source_shadows_rust_assertion_macro_scoped(source: &str, is_candidate: bool) -> bool {
    const RESERVED: &[&str] = &[
        "assert",
        "assert_eq",
        "assert_ne",
        "debug_assert",
        "debug_assert_eq",
        "debug_assert_ne",
    ];
    let raw_tokens = tokenize_rust_for_shadow_scan(source);
    let tokens: Vec<&str> = raw_tokens.iter().map(String::as_str).collect();
    // Reject custom panic hooks (`set_hook`, `take_hook`, `update_hook`) anywhere in candidate
    // or workspace Rust files (including `use` statements), which could suppress Rust's genuine
    // panic diagnostic and print a fabricated assertion header/backtrace.
    if tokens
        .iter()
        .any(|t| matches!(*t, "set_hook" | "take_hook" | "update_hook"))
    {
        return true;
    }
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i];
        // `macro_rules! ...` — reject reserved names and macro-generating `$name` everywhere,
        // and forbid any `macro_rules!` definition inside untrusted candidate files.
        if tok == "macro_rules" && tokens.get(i + 1) == Some(&"!") {
            if is_candidate {
                return true;
            }
            if let Some(next) = tokens.get(i + 2)
                && (RESERVED.contains(next) || *next == "$")
            {
                return true;
            }
        }
        // Rust 2.0 `macro assert(...)` / `macro $...` (or any `macro` in candidate files)
        if tok == "macro" {
            if is_candidate {
                return true;
            }
            if let Some(next) = tokens.get(i + 1)
                && (RESERVED.contains(next) || *next == "$")
            {
                return true;
            }
        }
        // Reject `mod std` everywhere and `mod core` in candidate files unconditionally.
        // In non-candidate workspace files, allow normal `mod core;` submodules (common in Rust
        // workspaces) while rejecting `#[path = "..."] mod core;` and inline `mod core { ... }`
        // blocks that glob-reexport or use `#[macro_use]`/`include!`; external `core.rs` /
        // `core/mod.rs` files are checked separately by `workspace_shadows_rust_assertion_macro`.
        if tok == "mod"
            && let Some(next) = tokens.get(i + 1)
        {
            if *next == "std" || (is_candidate && *next == "core") {
                return true;
            }
            if *next == "core" {
                if mod_decl_has_path_attr(&tokens, i) {
                    return true;
                }
                if tokens.get(i + 2) == Some(&"{") {
                    let mut j = i + 3;
                    let mut depth = 1usize;
                    while j < tokens.len() && depth > 0 {
                        if tokens[j] == "{" {
                            depth += 1;
                        } else if tokens[j] == "}" {
                            depth -= 1;
                        }
                        j += 1;
                    }
                    let body_end = j.saturating_sub(1);
                    if tokens_contain_pub_glob_reexport_or_macro_escape(&tokens[i + 3..body_end]) {
                        return true;
                    }
                }
            }
        }
        // Reject `#[track_caller]` in candidate files
        if is_candidate && tok == "#" && tokens.get(i + 1) == Some(&"[") {
            let mut j = i + 2;
            while j < tokens.len() && tokens[j] != "]" {
                if tokens[j] == "track_caller" {
                    return true;
                }
                j += 1;
            }
        }
        // Full `use ...;` tree scan (handles `use foo::assert;`, `use foo::{bar, assert};`,
        // `use foo::{bar as assert};`, `use std::panic as assert;`, `use evil as std;`).
        if tok == "use" {
            let mut j = i + 1;
            let mut prefix_stack: Vec<Vec<&str>> = Vec::new();
            let mut current_segs: Vec<&str> = Vec::new();
            let mut alias: Option<&str> = None;
            let mut expect_alias = false;
            while j < tokens.len() {
                let t = tokens[j];
                match t {
                    "::" => {}
                    "as" => {
                        expect_alias = true;
                    }
                    "{" => {
                        prefix_stack.push(std::mem::take(&mut current_segs));
                        alias = None;
                        expect_alias = false;
                    }
                    "," => {
                        if use_item_shadows_reserved(&prefix_stack, &current_segs, alias, RESERVED)
                        {
                            return true;
                        }
                        current_segs.clear();
                        alias = None;
                        expect_alias = false;
                    }
                    "}" => {
                        if use_item_shadows_reserved(&prefix_stack, &current_segs, alias, RESERVED)
                        {
                            return true;
                        }
                        current_segs.clear();
                        alias = None;
                        expect_alias = false;
                        prefix_stack.pop();
                    }
                    ";" => {
                        if use_item_shadows_reserved(&prefix_stack, &current_segs, alias, RESERVED)
                        {
                            return true;
                        }
                        break;
                    }
                    other => {
                        if expect_alias {
                            alias = Some(other);
                            expect_alias = false;
                        } else if other
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                        {
                            current_segs.push(other);
                        }
                    }
                }
                j += 1;
            }
            i = j + 1;
            continue;
        }
        // Any stray `as <RESERVED|std|core>` outside a `use` tree (e.g. `extern crate foo as std;`)
        if tok == "as"
            && let Some(next) = tokens.get(i + 1)
            && (RESERVED.contains(next) || matches!(*next, "std" | "core"))
        {
            return true;
        }
        i += 1;
    }
    false
}

fn source_shadows_rust_assertion_macro(source: &str) -> bool {
    source_shadows_rust_assertion_macro_scoped(source, false)
}

fn workspace_shadows_rust_assertion_macro(
    workspace: &Path,
    cand_sources: &[(String, String)],
) -> bool {
    if cand_sources
        .iter()
        .any(|(_, content)| source_shadows_rust_assertion_macro_scoped(content, true))
    {
        return true;
    }
    // Also inspect workspace `.rs` files (skipping `target/` and `.git/`) to catch
    // crate-level `#[macro_export] macro_rules! assert` shadowing.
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
            if name_str == ".git" || name_str == "node_modules" || is_cargo_build_output_dir(&path)
            {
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
            } else if ft.is_file() && name_str.ends_with(".rs") {
                inspected += 1;
                if inspected > 4096 {
                    return true;
                }
                if let Ok(text) = std::fs::read_to_string(&path) {
                    if source_shadows_rust_assertion_macro(&text) {
                        return true;
                    }
                    if is_core_module_file(&path) {
                        let raw_tokens = tokenize_rust_for_shadow_scan(&text);
                        let tok_refs: Vec<&str> = raw_tokens.iter().map(String::as_str).collect();
                        if tokens_contain_pub_glob_reexport_or_macro_escape(&tok_refs) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn parse_backtrace_frame_symbol(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    let (idx_part, rest) = trimmed.split_once(": ")?;
    if idx_part.is_empty() || !idx_part.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let rest = rest.trim();
    // macOS / Linux may prefix symbol with hex address: `0x104a1b2c0 - symbol`
    if let Some((_, sym)) = rest.split_once(" - ")
        && rest.starts_with("0x")
    {
        return Some(sym.trim());
    }
    Some(rest)
}

fn parse_backtrace_at_location(line: &str) -> Option<(&str, usize)> {
    let trimmed = line.trim();
    let loc = trimmed.strip_prefix("at ")?.trim();
    let (before_last, last) = loc.rsplit_once(':')?;
    let last_num = last.parse::<usize>().ok()?;
    // Handle both `<file>:<line>` (Windows MSVC) and `<file>:<line>:<col>` (Linux/macOS)
    if let Some((before_prev, prev)) = before_last.rsplit_once(':')
        && let Ok(line_num) = prev.parse::<usize>()
        && !before_prev.is_empty()
    {
        return Some((before_prev, line_num));
    }
    if before_last.is_empty() {
        return None;
    }
    Some((before_last, last_num))
}

fn is_rust_panic_runtime_frame(sym: &str) -> bool {
    sym.contains("std::panicking::")
        || sym.contains("core::panicking::")
        || sym.contains("std::backtrace")
        || sym.contains("backtrace_rs::")
        || sym.contains("std::sys::backtrace")
        || sym.contains("std::sys_common::backtrace")
        || sym.contains("rust_begin_unwind")
        || sym.contains("__rust_begin_short_backtrace")
}

fn is_rust_stdlib_crate_name(name: &str) -> bool {
    matches!(name, "core" | "std" | "alloc" | "proc_macro")
}

/// Extracts the owning crate identifier of a Rust type or trait path fragment from a backtrace
/// symbol:
/// - If the stripped head type/trait itself starts with a non-stdlib crate path
///   (`member::Wrapper<external::Item>`, `&mut member::Wrapper<external::Item>`,
///   `external::Check<other::Arg>`), that head crate is unambiguously the owning crate
///   (generic arguments inside `<...>` do NOT make ownership ambiguous, because only stdlib
///   types are `#[fundamental]`).
/// - Otherwise (stdlib container/fundamental/tuple/slice/fn/primitive such as
///   `alloc::vec::Vec<u32>`, `alloc::boxed::Box<member::Wrapper<external::Item>>`,
///   `core::fmt::Display`, `(member::A, u32)`), inspects inner type arguments and returns:
///   - `Ok(Some(c))` when every non-stdlib crate found is `c`,
///   - `Ok(None)` when only primitives or stdlib crates (`core`/`std`/`alloc`/`proc_macro`) appear,
///   - `Err(())` when two or more distinct non-stdlib crates appear (fail-closed ambiguity).
fn extract_unique_non_std_crate_in_type(fragment: &str) -> Result<Option<&str>, ()> {
    // Strip leading reference / lifetime / mutability / raw-pointer / dyn qualifiers to inspect
    // the head type constructor (`&'a mut member::Wrapper<external::Item>` -> `member::Wrapper<...>`).
    let mut head = fragment.trim();
    loop {
        if let Some(rest) = head.strip_prefix('&') {
            head = rest.trim_start();
            continue;
        }
        if let Some(rest) = head.strip_prefix('\'') {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            head = rest[end..].trim_start();
            continue;
        }
        if let Some(rest) = head.strip_prefix("mut ") {
            head = rest.trim_start();
            continue;
        }
        if let Some(rest) = head.strip_prefix("*const ") {
            head = rest.trim_start();
            continue;
        }
        if let Some(rest) = head.strip_prefix("*mut ") {
            head = rest.trim_start();
            continue;
        }
        if let Some(rest) = head.strip_prefix("dyn ") {
            head = rest.trim_start();
            continue;
        }
        break;
    }
    let head_bytes = head.as_bytes();
    if let Some(&first) = head_bytes.first()
        && (first.is_ascii_alphabetic() || first == b'_')
    {
        let mut end = 1usize;
        while end < head_bytes.len()
            && (head_bytes[end].is_ascii_alphanumeric() || head_bytes[end] == b'_')
        {
            end += 1;
        }
        if end + 1 < head_bytes.len() && &head_bytes[end..end + 2] == b"::" {
            let leading_crate = &head[..end];
            if !is_rust_stdlib_crate_name(leading_crate) {
                return Ok(Some(leading_crate));
            }
            // Stdlib outer wrapper (`alloc::boxed::Box<member::Wrapper<external::Item>>`,
            // `alloc::vec::Vec<...>`, `core::option::Option<...>`): split top-level generic
            // arguments and recurse so inner local generic types still separate their own head
            // crate from their generic arguments.
            if let Some(lt_pos) = head.find('<')
                && head.ends_with('>')
            {
                let inner = &head[lt_pos + 1..head.len() - 1];
                let mut found: Option<&str> = None;
                let mut depth = 0usize;
                let mut arg_start = 0usize;
                let ib = inner.as_bytes();
                for (pos, &b) in ib.iter().enumerate() {
                    match b {
                        b'<' | b'(' | b'[' => depth += 1,
                        b'>' if pos > 0 && ib[pos - 1] == b'-' => {}
                        b'>' | b')' | b']' => depth = depth.saturating_sub(1),
                        b',' if depth == 0 => {
                            if let Some(c) =
                                extract_unique_non_std_crate_in_type(&inner[arg_start..pos])?
                            {
                                match found {
                                    None => found = Some(c),
                                    Some(prev) if prev == c => {}
                                    Some(_) => return Err(()),
                                }
                            }
                            arg_start = pos + 1;
                        }
                        _ => {}
                    }
                }
                if let Some(c) = extract_unique_non_std_crate_in_type(&inner[arg_start..])? {
                    match found {
                        None => found = Some(c),
                        Some(prev) if prev == c => {}
                        Some(_) => return Err(()),
                    }
                }
                return Ok(found);
            }
        }
    }

    let bytes = head.as_bytes();
    let mut found: Option<&str> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let preceded_by_colon = start > 0 && bytes[start - 1] == b':';
            let followed_by_path_sep = i + 1 < bytes.len() && &bytes[i..i + 2] == b"::";
            if !preceded_by_colon && followed_by_path_sep {
                let ident = &head[start..i];
                if !is_rust_stdlib_crate_name(ident) {
                    match found {
                        None => found = Some(ident),
                        Some(prev) if prev == ident => {}
                        Some(_) => return Err(()),
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    Ok(found)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BacktraceSymbolCrate<'a> {
    Single(&'a str),
    QualifiedTraitImpl {
        self_crate: &'a str,
        trait_crate: &'a str,
        self_leaf: Option<&'a str>,
        trait_leaf: Option<&'a str>,
        method_leaf: Option<&'a str>,
    },
}

fn extract_rust_path_leaf_ident(path: &str) -> Option<&str> {
    let mut s = path.trim();
    loop {
        if let Some(rest) = s.strip_prefix('&') {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix('\'') {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            s = rest[end..].trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("mut ") {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("*const ") {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("*mut ") {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("dyn ") {
            s = rest.trim_start();
            continue;
        }
        break;
    }
    // Strip top-level generic arguments (`Local<u32>` -> `Local`).
    let mut depth = 0usize;
    let mut top_lt = None;
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'<' => {
                if depth == 0 {
                    top_lt = Some(idx);
                    break;
                }
                depth += 1;
            }
            b'>' if idx > 0 && bytes[idx - 1] == b'-' => {}
            b'>' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    let head = match top_lt {
        Some(pos) => s[..pos].trim(),
        None => s.trim(),
    };
    let leaf = head.rsplit("::").next()?.trim();
    if leaf.is_empty() || !leaf.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        None
    } else {
        Some(leaf)
    }
}

/// Checks whether Rust source `src` defines a concrete `impl ... <trait_leaf> ... for ... <self_leaf> { ... fn <method_leaf> ... }`
/// block (stripping comments and string literals), defeating blanket-impl spoofing (`impl<T> external::Check for T`).
fn rust_source_defines_trait_impl(
    src: &str,
    trait_leaf: &str,
    self_leaf: &str,
    method_leaf: &str,
) -> bool {
    #[derive(PartialEq, Eq)]
    enum RTok {
        Ident(String),
        Punct(char),
    }
    let bytes = src.as_bytes();
    let mut toks: Vec<RTok> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if b == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'r'
            && (bytes.get(i + 1) == Some(&b'#') || bytes.get(i + 1) == Some(&b'"'))
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut hashes = 0usize;
            let mut k = i + 1;
            while bytes.get(k) == Some(&b'#') {
                hashes += 1;
                k += 1;
            }
            if bytes.get(k) == Some(&b'"') {
                k += 1;
                while k < bytes.len() {
                    if bytes[k] == b'"' {
                        let mut h = 0usize;
                        while h < hashes && bytes.get(k + 1 + h) == Some(&b'#') {
                            h += 1;
                        }
                        if h == hashes {
                            k += 1 + hashes;
                            break;
                        }
                    }
                    k += 1;
                }
                i = k;
                continue;
            }
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            toks.push(RTok::Ident(src[start..i].to_string()));
            continue;
        }
        if matches!(b, b'{' | b'}' | b';' | b'(' | b')' | b'<' | b'>' | b'=') {
            toks.push(RTok::Punct(b as char));
        }
        i += 1;
    }

    // Resolve local import/type aliases (`use external::Check as Verify;`, `type MyLocal = Local;`)
    // to fixed point so `impl Verify for MyLocal { fn check(...) }` matches the demangled names.
    let mut trait_names: HashSet<&str> = HashSet::from([trait_leaf]);
    let mut self_names: HashSet<&str> = HashSet::from([self_leaf]);
    loop {
        let mut added = false;
        for idx in 0..toks.len() {
            // `... Orig as Alias ...` inside `use` statements
            if idx > 0
                && idx + 1 < toks.len()
                && matches!(&toks[idx], RTok::Ident(kw) if kw == "as")
                && let (RTok::Ident(orig), RTok::Ident(alias)) = (&toks[idx - 1], &toks[idx + 1])
            {
                if trait_names.contains(orig.as_str()) && trait_names.insert(alias.as_str()) {
                    added = true;
                }
                if self_names.contains(orig.as_str()) && self_names.insert(alias.as_str()) {
                    added = true;
                }
            }
            // `type Alias = ... Orig ...;`
            if matches!(&toks[idx], RTok::Ident(kw) if kw == "type")
                && let Some(RTok::Ident(alias)) = toks.get(idx + 1)
            {
                let mut k = idx + 2;
                let mut saw_eq = false;
                while k < toks.len() && !matches!(&toks[k], RTok::Punct(';' | '{' | '}')) {
                    if matches!(&toks[k], RTok::Punct('=')) {
                        saw_eq = true;
                    } else if saw_eq && let RTok::Ident(rhs_id) = &toks[k] {
                        if self_names.contains(rhs_id.as_str()) && self_names.insert(alias.as_str())
                        {
                            added = true;
                        }
                        if trait_names.contains(rhs_id.as_str())
                            && trait_names.insert(alias.as_str())
                        {
                            added = true;
                        }
                    }
                    k += 1;
                }
            }
        }
        if !added {
            break;
        }
    }

    for idx in 0..toks.len() {
        if !matches!(&toks[idx], RTok::Ident(s) if s == "impl") {
            continue;
        }
        let mut saw_trait = false;
        let mut saw_for = false;
        let mut saw_self = false;
        let mut body_open = None;
        let mut j = idx + 1;
        while j < toks.len() {
            match &toks[j] {
                RTok::Punct('{') => {
                    body_open = Some(j);
                    break;
                }
                RTok::Punct(';' | '}') => break,
                RTok::Ident(s) if s == "for" && !saw_for => {
                    saw_for = true;
                }
                RTok::Ident(s) if !saw_for && trait_names.contains(s.as_str()) => {
                    saw_trait = true;
                }
                RTok::Ident(s) if saw_for && self_names.contains(s.as_str()) => {
                    saw_self = true;
                }
                _ => {}
            }
            j += 1;
        }
        if !(saw_trait && saw_for && saw_self) {
            continue;
        }
        let Some(open_b) = body_open else {
            continue;
        };
        let mut depth = 1usize;
        let mut k = open_b + 1;
        while k < toks.len() && depth > 0 {
            match &toks[k] {
                RTok::Punct('{') => depth += 1,
                RTok::Punct('}') => depth -= 1,
                RTok::Ident(s)
                    if depth == 1
                        && s == "fn"
                        && matches!(toks.get(k + 1), Some(RTok::Ident(m)) if m == method_leaf) =>
                {
                    return true;
                }
                _ => {}
            }
            k += 1;
        }
    }
    false
}

/// Extracts the owning local Rust crate identifier(s) from a backtrace frame symbol:
/// - Plain paths: `avatar_core::avatar::check::h123` -> `Single("avatar_core")`,
/// - Qualified trait impls:
///   - `<u32 as traitprobe::Check>::check` -> `Single("traitprobe")`,
///   - `<alloc::vec::Vec<u32> as traitprobe::Check>::check` -> `Single("traitprobe")`,
///   - `<my_crate::Foo as core::fmt::Display>::fmt` -> `Single("my_crate")`,
///   - `<my_crate::Foo as my_crate::Check>::check` -> `Single("my_crate")`,
///   - `<member::Local as external::Check>::check` -> `QualifiedTraitImpl { ... }`
///     (disambiguated against Cargo's resolved dependency DAG and candidate source).
fn extract_backtrace_symbol_crates(sym: &str) -> Option<BacktraceSymbolCrate<'_>> {
    let s = sym.trim();
    if let Some(after_lt) = s.strip_prefix('<') {
        let mut depth = 1usize;
        let mut close_gt = None;
        let mut top_as_pos = None;
        let bytes = after_lt.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'<' | b'(' | b'[' => depth += 1,
                b'>' if i > 0 && bytes[i - 1] == b'-' => {}
                b'>' | b')' | b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && bytes[i] == b'>' {
                        close_gt = Some(i);
                        break;
                    }
                }
                b' ' if depth == 1 && top_as_pos.is_none() && after_lt[i..].starts_with(" as ") => {
                    top_as_pos = Some(i);
                }
                _ => {}
            }
            i += 1;
        }
        let close_gt = close_gt?;
        let inner = &after_lt[..close_gt];
        let method_leaf = after_lt[close_gt + 1..]
            .strip_prefix("::")
            .and_then(|rest| rest.split("::").next())
            .map(str::trim)
            .filter(|m| !m.is_empty() && m.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
        if let Some(as_pos) = top_as_pos {
            let self_ty = inner[..as_pos].trim();
            let trait_path = inner[as_pos + 4..].trim();
            let self_crate = extract_unique_non_std_crate_in_type(self_ty).ok()?;
            let trait_crate = extract_unique_non_std_crate_in_type(trait_path).ok()?;
            return match (self_crate, trait_crate) {
                (Some(c1), Some(c2)) if c1 == c2 => Some(BacktraceSymbolCrate::Single(c1)),
                (Some(c1), Some(c2)) => Some(BacktraceSymbolCrate::QualifiedTraitImpl {
                    self_crate: c1,
                    trait_crate: c2,
                    self_leaf: extract_rust_path_leaf_ident(self_ty),
                    trait_leaf: extract_rust_path_leaf_ident(trait_path),
                    method_leaf,
                }),
                (Some(c), None) | (None, Some(c)) => Some(BacktraceSymbolCrate::Single(c)),
                (None, None) => None,
            };
        }
        return extract_unique_non_std_crate_in_type(inner)
            .ok()?
            .map(BacktraceSymbolCrate::Single);
    }
    let (crate_seg, _) = s.split_once("::")?;
    let crate_seg = crate_seg.trim();
    if crate_seg.is_empty()
        || !crate_seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        None
    } else {
        Some(BacktraceSymbolCrate::Single(crate_seg))
    }
}

#[cfg(test)]
fn extract_backtrace_symbol_crate(sym: &str) -> Option<&str> {
    match extract_backtrace_symbol_crates(sym) {
        Some(BacktraceSymbolCrate::Single(c)) => Some(c),
        _ => None,
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_toml_outside_quotes(input: &str, delim: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    for (idx, ch) in input.char_indices() {
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            c if c == delim && brace_depth == 0 && bracket_depth == 0 => {
                parts.push(&input[start..idx]);
                start = idx + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

fn split_once_toml_outside_quotes(input: &str, delim: char) -> Option<(&str, &str)> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for (idx, ch) in input.char_indices() {
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            c if c == delim => return Some((&input[..idx], &input[idx + c.len_utf8()..])),
            _ => {}
        }
    }
    None
}

fn parse_toml_string_literal(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix("'''").and_then(|r| r.strip_suffix("'''")) {
        return Some(inner.to_string());
    }
    if let Some(inner) = s
        .strip_prefix("\"\"\"")
        .and_then(|r| r.strip_suffix("\"\"\""))
    {
        return Some(inner.to_string());
    }
    if let Some(rest) = s.strip_prefix('\'') {
        let end = rest.find('\'')?;
        if !rest[end + 1..].trim().is_empty() {
            return None;
        }
        return Some(rest[..end].to_string());
    }
    if let Some(rest) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.char_indices();
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '\\' => {
                    let (_, esc) = chars.next()?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                }
                '"' => {
                    if !rest[idx + 1..].trim().is_empty() {
                        return None;
                    }
                    return Some(out);
                }
                other => out.push(other),
            }
        }
    }
    None
}

fn normalize_toml_key_segment(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.starts_with('"') || s.starts_with('\'') {
        let parsed = parse_toml_string_literal(s)?;
        if parsed.is_empty() {
            None
        } else {
            Some(parsed)
        }
    } else if s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        Some(s.to_string())
    } else {
        None
    }
}

fn parse_toml_key_path(raw: &str) -> Option<Vec<String>> {
    let parts = split_toml_outside_quotes(raw.trim(), '.');
    if parts.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        out.push(normalize_toml_key_segment(part)?);
    }
    Some(out)
}

fn parse_toml_header(line: &str) -> Option<(bool, Vec<String>)> {
    let trimmed = line.trim();
    if trimmed.starts_with("[[") && trimmed.ends_with("]]") && trimmed.len() >= 4 {
        let inner = &trimmed[2..trimmed.len() - 2];
        return Some((true, parse_toml_key_path(inner)?));
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 2 {
        let inner = &trimmed[1..trimmed.len() - 1];
        return Some((false, parse_toml_key_path(inner)?));
    }
    None
}

fn parse_toml_inline_table_string(inline_table: &str, wanted_key: &str) -> Option<String> {
    let s = inline_table.trim();
    let inner = s.strip_prefix('{')?.strip_suffix('}')?;
    for entry in split_toml_outside_quotes(inner, ',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((k, v)) = split_once_toml_outside_quotes(entry, '=') else {
            continue;
        };
        if let Some(segs) = parse_toml_key_path(k)
            && segs.len() == 1
            && segs[0] == wanted_key
        {
            return parse_toml_string_literal(v);
        }
    }
    None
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
    // Verify the target manifest actually exists as a real non-symlink file inside `workspace`
    // so our workspace manifest walk is guaranteed to have parsed all of its `[lib]` target names.
    let target_manifest = manifest_dir.join(&cleaned).join("Cargo.toml");
    let Ok(meta) = std::fs::symlink_metadata(&target_manifest) else {
        return false;
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return false;
    }
    let canon_ws =
        engine_rs::common::node_realpath(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let Ok(canon_target) = engine_rs::common::node_realpath(&target_manifest) else {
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

#[derive(Debug, Default, Clone)]
struct ParsedCargoManifestInfo {
    package_name: Option<String>,
    declared_crates: HashSet<String>,
    linkable_crates: HashSet<String>,
    dependency_crates: HashSet<String>,
    has_external_path_dep: bool,
    has_non_local_dep: bool,
}

fn is_dep_section_name(s: &str) -> bool {
    matches!(
        s,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    )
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
    let mut info = ParsedCargoManifestInfo::default();
    let mut explicit_lib_name: Option<String> = None;
    let mut section_is_array = false;
    let mut section: Vec<String> = Vec::new();
    let mut declared_dep_slots: HashSet<String> = HashSet::new();
    let mut local_path_dep_slots: HashSet<String> = HashSet::new();

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let Some((is_arr, segs)) = parse_toml_header(line) else {
                // Malformed table header: stop crediting subsequent keys to the prior table.
                section_is_array = false;
                section.clear();
                section.push("<invalid>".to_string());
                continue;
            };
            section_is_array = is_arr;
            section = segs;
            // Table-form dependency entry, e.g. `[dependencies.foo]` or `[target.'...'.dependencies.foo]`.
            if !section_is_array {
                if section.len() == 2 && is_dep_section_name(&section[0]) {
                    info.dependency_crates.insert(section[1].replace('-', "_"));
                    declared_dep_slots.insert(format!("{}:{}", section[0], section[1]));
                } else if section.len() == 4
                    && section[0] == "target"
                    && is_dep_section_name(&section[2])
                {
                    info.dependency_crates.insert(section[3].replace('-', "_"));
                    declared_dep_slots.insert(format!(
                        "{}.{}.{}:{}",
                        section[0], section[1], section[2], section[3]
                    ));
                }
            }
            continue;
        }
        let Some((lhs, rhs)) = split_once_toml_outside_quotes(line, '=') else {
            continue;
        };
        let Some(key_segs) = parse_toml_key_path(lhs) else {
            continue;
        };
        let rhs = rhs.trim();

        // Package / target declarations (plus root-level inline or dotted dependency/target/patch tables)
        if section.is_empty()
            && !key_segs.is_empty()
            && (is_dep_section_name(&key_segs[0])
                || matches!(
                    key_segs[0].as_str(),
                    "target" | "patch" | "replace" | "workspace"
                ))
        {
            if key_segs.len() >= 2 && is_dep_section_name(&key_segs[0]) {
                info.dependency_crates.insert(key_segs[1].replace('-', "_"));
            }
            info.has_non_local_dep = true;
            continue;
        }
        if section.is_empty() && key_segs.len() == 2 {
            if key_segs[0] == "package" && key_segs[1] == "name" {
                if let Some(val) = parse_toml_string_literal(rhs)
                    && !val.is_empty()
                {
                    let norm = val.replace('-', "_");
                    info.package_name = Some(norm.clone());
                    info.declared_crates.insert(norm);
                }
            } else if key_segs[0] == "lib"
                && key_segs[1] == "name"
                && let Some(val) = parse_toml_string_literal(rhs)
                && !val.is_empty()
            {
                let norm = val.replace('-', "_");
                info.declared_crates.insert(norm.clone());
                explicit_lib_name = Some(norm);
            }
            continue;
        }
        if !section_is_array && section.len() == 1 && section[0] == "package" {
            if key_segs.len() == 1
                && key_segs[0] == "name"
                && let Some(val) = parse_toml_string_literal(rhs)
                && !val.is_empty()
            {
                let norm = val.replace('-', "_");
                info.package_name = Some(norm.clone());
                info.declared_crates.insert(norm);
            }
            continue;
        }
        if !section_is_array
            && section.len() == 1
            && section[0] == "lib"
            && key_segs.len() == 1
            && key_segs[0] == "name"
        {
            if let Some(val) = parse_toml_string_literal(rhs)
                && !val.is_empty()
            {
                let norm = val.replace('-', "_");
                info.declared_crates.insert(norm.clone());
                explicit_lib_name = Some(norm);
            }
            continue;
        }
        if section_is_array
            && section.len() == 1
            && matches!(section[0].as_str(), "bin" | "test")
            && key_segs.len() == 1
            && key_segs[0] == "name"
        {
            if let Some(val) = parse_toml_string_literal(rhs)
                && !val.is_empty()
            {
                // Executable `[[bin]]` / `[[test]]` names identify the candidate's own test
                // binaries, but are NOT linkable library crates that can collide across packages.
                info.declared_crates.insert(val.replace('-', "_"));
            }
            continue;
        }

        // Direct dependency tables: `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`,
        // `[target.<cfg>.dependencies]`, etc.
        let in_dep_table = !section_is_array
            && ((section.len() == 1 && is_dep_section_name(&section[0]))
                || (section.len() == 3
                    && section[0] == "target"
                    && is_dep_section_name(&section[2])));
        if in_dep_table && !key_segs.is_empty() {
            let slot_key = format!("{}:{}", section.join("."), key_segs[0]);
            declared_dep_slots.insert(slot_key.clone());
            info.dependency_crates.insert(key_segs[0].replace('-', "_"));
            if key_segs.len() == 1 && rhs.starts_with('{') {
                if let Some(pkg) = parse_toml_inline_table_string(rhs, "package")
                    && !pkg.is_empty()
                {
                    info.dependency_crates.insert(pkg.replace('-', "_"));
                }
                if let Some(dep_p) = parse_toml_inline_table_string(rhs, "path") {
                    if local_dep_path_manifest_in_workspace(workspace, manifest_dir, &dep_p) {
                        local_path_dep_slots.insert(slot_key);
                    } else {
                        info.has_external_path_dep = true;
                    }
                }
            } else if key_segs.len() == 2 && key_segs[1] == "package" {
                if let Some(pkg) = parse_toml_string_literal(rhs)
                    && !pkg.is_empty()
                {
                    info.dependency_crates.insert(pkg.replace('-', "_"));
                }
            } else if key_segs.len() == 2
                && key_segs[1] == "path"
                && let Some(dep_p) = parse_toml_string_literal(rhs)
            {
                if local_dep_path_manifest_in_workspace(workspace, manifest_dir, &dep_p) {
                    local_path_dep_slots.insert(slot_key);
                } else {
                    info.has_external_path_dep = true;
                }
            }
            continue;
        }

        // Subtable dependency entries: `[dependencies.<dep>]`, `[target.<cfg>.dependencies.<dep>]`
        let in_dep_subtable = !section_is_array
            && ((section.len() == 2 && is_dep_section_name(&section[0]))
                || (section.len() == 4
                    && section[0] == "target"
                    && is_dep_section_name(&section[2])));
        if in_dep_subtable && key_segs.len() == 1 {
            let slot_key = if section.len() == 2 {
                format!("{}:{}", section[0], section[1])
            } else {
                format!(
                    "{}.{}.{}:{}",
                    section[0], section[1], section[2], section[3]
                )
            };
            if key_segs[0] == "package" {
                if let Some(pkg) = parse_toml_string_literal(rhs)
                    && !pkg.is_empty()
                {
                    info.dependency_crates.insert(pkg.replace('-', "_"));
                }
            } else if key_segs[0] == "path"
                && let Some(dep_p) = parse_toml_string_literal(rhs)
            {
                if local_dep_path_manifest_in_workspace(workspace, manifest_dir, &dep_p) {
                    local_path_dep_slots.insert(slot_key);
                } else {
                    info.has_external_path_dep = true;
                }
            }
            continue;
        }

        // `[workspace.dependencies]` external path check
        let in_ws_dep_table = !section_is_array
            && section.len() >= 2
            && section[0] == "workspace"
            && section[1] == "dependencies";
        if in_ws_dep_table {
            if section.len() == 2 && key_segs.len() == 1 && rhs.starts_with('{') {
                if let Some(dep_p) = parse_toml_inline_table_string(rhs, "path")
                    && !local_dep_path_manifest_in_workspace(workspace, manifest_dir, &dep_p)
                {
                    info.has_external_path_dep = true;
                }
            } else if ((section.len() == 2 && key_segs.len() == 2 && key_segs[1] == "path")
                || (section.len() == 3 && key_segs.len() == 1 && key_segs[0] == "path"))
                && let Some(dep_p) = parse_toml_string_literal(rhs)
                && !local_dep_path_manifest_in_workspace(workspace, manifest_dir, &dep_p)
            {
                info.has_external_path_dep = true;
            }
        }
    }
    if let Some(lib_name) = explicit_lib_name {
        info.linkable_crates.insert(lib_name);
    } else if let Some(pkg_name) = &info.package_name {
        info.linkable_crates.insert(pkg_name.clone());
    }
    if declared_dep_slots
        .iter()
        .any(|slot| !local_path_dep_slots.contains(slot))
    {
        info.has_non_local_dep = true;
    }
    Some(info)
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
                Some((true, segs)) if segs.len() == 1 && segs[0] == "package"
            );
            continue;
        }
        if in_package
            && let Some((lhs, rhs)) = split_once_toml_outside_quotes(line, '=')
            && let Some(segs) = parse_toml_key_path(lhs)
            && segs.len() == 1
            && segs[0] == "name"
            && let Some(val) = parse_toml_string_literal(rhs)
            && !val.is_empty()
        {
            *counts.entry(val.replace('-', "_")).or_insert(0) += 1;
        }
    }
    Some(counts)
}

fn normalize_ws_rel_key(p: &str) -> String {
    let s = p.replace('\\', "/");
    let s = s.trim_start_matches("./").to_string();
    if cfg!(windows) {
        s.to_ascii_lowercase()
    } else {
        s
    }
}

/// Snapshot of workspace `.rs` files, `Cargo.toml` crate/dependency identities, and `Cargo.lock`
/// package counts collected BEFORE running `cargo test` so hostile candidate code cannot defeat
/// relative-frame disambiguation by deleting colliding source files or lockfiles at runtime.
#[derive(Debug, Default, Clone)]
struct PreRunCargoWorkspaceFacts {
    pre_existing_rs_rel_paths: HashSet<String>,
    manifests: HashMap<String, ParsedCargoManifestInfo>,
    crate_name_owners: HashMap<String, HashSet<String>>,
    /// Per-workspace-manifest set of linkable crate names (`lib`/`rlib`/`dylib`/`cdylib`/
    /// `staticlib`/`proc-macro`) exposed by OTHER packages transitively reachable from that
    /// manifest in Cargo's resolved dependency graph (`cargo metadata` `resolve.nodes`).
    /// When populated for a manifest, collision checks are scoped to crates that can actually
    /// be linked into that package instead of unrelated sibling workspace members.
    reachable_dep_linkable_crates: HashMap<String, HashSet<String>>,
    /// Per-workspace-manifest set of linkable crate names exposed by OTHER packages in the
    /// resolved Cargo metadata graph that transitively depend on this manifest (via normal or
    /// dev dependencies). Used to prove whether an external crate in a mixed-crate trait impl
    /// (`<member::Local as external::Check>::check`) could possibly depend on the candidate crate.
    dep_crates_depending_on_pkg: HashMap<String, HashSet<String>>,
    cargo_lock_max_counts: HashMap<String, usize>,
    has_external_path_dep: bool,
    has_non_local_dep: bool,
    require_metadata: bool,
    metadata_verified: bool,
    scan_truncated: bool,
}

/// Returns `true` when `path` is a Cargo build-output `target/` directory rather than a Rust
/// source package directory named `target` (e.g. `crates/target` containing `Cargo.toml`).
fn is_cargo_build_output_dir(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()) == Some("target")
        && !path.join("Cargo.toml").is_file()
        && (path.join("CACHEDIR.TAG").is_file()
            || path.join("debug").is_dir()
            || path.join("release").is_dir()
            || path.join(".rustc_info.json").is_file()
            || path
                .parent()
                .is_some_and(|p| p.join("Cargo.toml").is_file()))
}

fn collect_pre_run_cargo_workspace_facts(workspace: &Path) -> PreRunCargoWorkspaceFacts {
    let mut facts = PreRunCargoWorkspaceFacts::default();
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
            if matches!(name_str.as_ref(), ".git" | "node_modules")
                || is_cargo_build_output_dir(&path)
            {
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
            let is_relevant =
                name_str.ends_with(".rs") || name_str == "Cargo.toml" || name_str == "Cargo.lock";
            if !is_relevant {
                continue;
            }
            inspected += 1;
            if inspected > 16_384 {
                facts.scan_truncated = true;
                return facts;
            }
            let Ok(rel) = path.strip_prefix(workspace) else {
                continue;
            };
            let rel_key = normalize_ws_rel_key(&rel.to_string_lossy());
            if name_str.ends_with(".rs") {
                facts.pre_existing_rs_rel_paths.insert(rel_key);
            } else if name_str == "Cargo.toml" {
                let Some(info) = parse_cargo_manifest_info(workspace, &path) else {
                    facts.scan_truncated = true;
                    continue;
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
                && let Some(counts) = parse_cargo_lock_package_counts(&path)
            {
                for (crate_name, count) in counts {
                    let slot = facts.cargo_lock_max_counts.entry(crate_name).or_insert(0);
                    *slot = (*slot).max(count);
                }
            }
        }
    }
    facts
}

/// Applies `cargo metadata --format-version 1` JSON to `facts`, recording every resolved
/// package's rustc linkable target names (`[lib]` / `rlib` / `dylib` / `cdylib` / `staticlib` /
/// `proc-macro`) so a dependency whose `[lib] name` differs from its package name (e.g.
/// `dep-pkg` exposing `[lib] name = "app"`) is detected as a crate-identity collision.
fn apply_cargo_metadata_json(
    facts: &mut PreRunCargoWorkspaceFacts,
    workspace: &Path,
    json: &Value,
) -> bool {
    let Some(packages) = json.get("packages").and_then(Value::as_array) else {
        return false;
    };
    let canon_ws =
        engine_rs::common::node_realpath(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    // Rebuild `crate_name_owners` purely from Cargo's authoritative resolved linkable targets
    // so a sibling package whose `[lib] name` overrides its package name (e.g. package `util`
    // with `[lib] name = "other_util"`) does NOT falsely collide with `a/tests/util.rs`.
    let mut resolved_linkable_owners: HashMap<String, HashSet<String>> = HashMap::new();
    let mut pkg_id_to_linkable: HashMap<String, HashSet<String>> = HashMap::new();
    let mut proc_macro_pkg_ids: HashSet<String> = HashSet::new();
    let mut ws_manifest_to_pkg_id: HashMap<String, String> = HashMap::new();
    for pkg in packages {
        let Some(pkg_id) = pkg.get("id").and_then(Value::as_str) else {
            return false;
        };
        let Some(mp_str) = pkg.get("manifest_path").and_then(Value::as_str) else {
            return false;
        };
        let mp_path = Path::new(mp_str);
        let canon_mp =
            engine_rs::common::node_realpath(mp_path).unwrap_or_else(|_| mp_path.to_path_buf());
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
            ws_manifest_to_pkg_id.insert(owner_key.clone(), pkg_id.to_string());
        }
        let Some(targets) = pkg.get("targets").and_then(Value::as_array) else {
            return false;
        };
        let mut pkg_has_runtime_lib = false;
        let mut pkg_has_proc_macro = false;
        for target in targets {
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
                resolved_linkable_owners
                    .entry(norm.clone())
                    .or_default()
                    .insert(owner_key.clone());
                pkg_id_to_linkable
                    .entry(pkg_id.to_string())
                    .or_default()
                    .insert(norm.clone());
                if is_workspace_manifest && let Some(m) = facts.manifests.get_mut(&owner_key) {
                    m.declared_crates.insert(norm.clone());
                    m.linkable_crates.insert(norm);
                }
            } else if is_proc_macro_target {
                pkg_has_proc_macro = true;
                // Proc-macro crates execute only at compile time (never linked into downstream
                // test executables), so they are NOT registered as runtime collision owners,
                // while still identifying their own crate name when tested directly.
                if is_workspace_manifest && let Some(m) = facts.manifests.get_mut(&owner_key) {
                    m.declared_crates.insert(tname.replace('-', "_"));
                }
            } else if is_workspace_manifest
                && is_candidate_target
                && let Some(m) = facts.manifests.get_mut(&owner_key)
            {
                // Executable `bin`/`test` targets identify the candidate's own frames,
                // but are NEVER registered in `crate_name_owners` because separate test
                // executables in sibling workspace members cannot be linked into this test.
                m.declared_crates.insert(tname.replace('-', "_"));
            }
        }
        if pkg_has_proc_macro && !pkg_has_runtime_lib {
            proc_macro_pkg_ids.insert(pkg_id.to_string());
        }
        if let Some(pkg_name) = pkg.get("name").and_then(Value::as_str)
            && !pkg_name.is_empty()
            && is_workspace_manifest
            && let Some(m) = facts.manifests.get_mut(&owner_key)
        {
            m.package_name
                .get_or_insert_with(|| pkg_name.replace('-', "_"));
        }
    }
    facts.crate_name_owners = resolved_linkable_owners;
    if let Some(nodes) = json
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(Value::as_array)
    {
        // Track normal edges vs dev-only edges separately, excluding build-only dependencies
        // (`dep_kinds` containing only `"build"`), which are linked into `build.rs` and never
        // into the test executable.
        let mut adj_normal: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut adj_dev: HashMap<&str, Vec<&str>> = HashMap::new();
        for node in nodes {
            let Some(id) = node.get("id").and_then(Value::as_str) else {
                return false;
            };
            if let Some(detailed_deps) = node.get("deps").and_then(Value::as_array) {
                let mut normal_edges = Vec::new();
                let mut dev_edges = Vec::new();
                for dep in detailed_deps {
                    let Some(pkg_id) = dep.get("pkg").and_then(Value::as_str) else {
                        continue;
                    };
                    let kinds = dep.get("dep_kinds").and_then(Value::as_array);
                    let (is_normal, is_dev) = match kinds {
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
                    };
                    if is_normal {
                        normal_edges.push(pkg_id);
                    } else if is_dev {
                        dev_edges.push(pkg_id);
                    }
                }
                adj_normal.insert(id, normal_edges);
                adj_dev.insert(id, dev_edges);
            } else {
                let deps: Vec<&str> = node
                    .get("dependencies")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                adj_normal.insert(id, deps);
            }
        }
        let mut reachable_map: HashMap<String, HashSet<String>> = HashMap::new();
        for (manifest_rel, root_pkg_id) in &ws_manifest_to_pkg_id {
            if !adj_normal.contains_key(root_pkg_id.as_str()) {
                continue;
            }
            let mut visited: HashSet<&str> = HashSet::new();
            let mut queue: std::collections::VecDeque<&str> = std::collections::VecDeque::new();
            visited.insert(root_pkg_id.as_str());
            queue.push_back(root_pkg_id.as_str());
            let mut dep_crates: HashSet<String> = HashSet::new();
            while let Some(cur) = queue.pop_front() {
                if let Some(neighbors) = adj_normal.get(cur) {
                    for &dep_id in neighbors {
                        if proc_macro_pkg_ids.contains(dep_id) {
                            continue;
                        }
                        if visited.insert(dep_id) {
                            if let Some(crates) = pkg_id_to_linkable.get(dep_id) {
                                dep_crates.extend(crates.iter().cloned());
                            }
                            queue.push_back(dep_id);
                        }
                    }
                }
                if cur == root_pkg_id.as_str()
                    && let Some(dev_neighbors) = adj_dev.get(cur)
                {
                    for &dep_id in dev_neighbors {
                        if proc_macro_pkg_ids.contains(dep_id) {
                            continue;
                        }
                        if visited.insert(dep_id) {
                            if let Some(crates) = pkg_id_to_linkable.get(dep_id) {
                                dep_crates.extend(crates.iter().cloned());
                            }
                            queue.push_back(dep_id);
                        }
                    }
                }
            }
            reachable_map.insert(manifest_rel.clone(), dep_crates);
        }
        facts.reachable_dep_linkable_crates = reachable_map;
        // Also build reverse dependency reachability (normal + dev edges) so mixed-crate
        // qualified trait impls (`<member::Local as external::Check>::check`) can prove whether
        // the external crate can transitively depend on the candidate package.
        let mut rev_adj: HashMap<&str, Vec<&str>> = HashMap::new();
        for (&src, dsts) in &adj_normal {
            for &dst in dsts {
                rev_adj.entry(dst).or_default().push(src);
            }
        }
        for (&src, dsts) in &adj_dev {
            for &dst in dsts {
                rev_adj.entry(dst).or_default().push(src);
            }
        }
        let mut reverse_dep_map: HashMap<String, HashSet<String>> = HashMap::new();
        for (manifest_rel, root_pkg_id) in &ws_manifest_to_pkg_id {
            let mut visited: HashSet<&str> = HashSet::new();
            let mut queue: std::collections::VecDeque<&str> = std::collections::VecDeque::new();
            visited.insert(root_pkg_id.as_str());
            queue.push_back(root_pkg_id.as_str());
            let mut dependents: HashSet<String> = HashSet::new();
            while let Some(cur) = queue.pop_front() {
                if let Some(parents) = rev_adj.get(cur) {
                    for &parent_id in parents {
                        if visited.insert(parent_id) {
                            if let Some(crates) = pkg_id_to_linkable.get(parent_id) {
                                dependents.extend(crates.iter().cloned());
                            }
                            queue.push_back(parent_id);
                        }
                    }
                }
            }
            reverse_dep_map.insert(manifest_rel.clone(), dependents);
        }
        facts.dep_crates_depending_on_pkg = reverse_dep_map;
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
            // Single-element array `target = ["x86_64-unknown-linux-musl"]`
            let elems: Vec<&str> = inner
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if elems.len() == 1
                && let Some(triple) = elems[0]
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| {
                        elems[0]
                            .strip_prefix('\'')
                            .and_then(|s| s.strip_suffix('\''))
                    })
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

/// Resolves Cargo's configured `build.target` from `CARGO_BUILD_TARGET` or `.cargo/config.toml` /
/// `.cargo/config` (walking upward from `start_dir`, then falling back to `CARGO_HOME`).
fn read_configured_cargo_build_target(
    start_dir: &Path,
    env: &IndexMap<String, String>,
) -> Option<String> {
    if let Some(val) = env
        .get("CARGO_BUILD_TARGET")
        .cloned()
        .or_else(|| std::env::var("CARGO_BUILD_TARGET").ok())
    {
        let trimmed = val.trim();
        if !trimmed.is_empty() && is_safe_cargo_value(trimmed) {
            return Some(trimmed.to_string());
        }
    }
    let mut dir = Some(start_dir);
    while let Some(cur) = dir {
        // Cargo prefers legacy extensionless `.cargo/config` over `.cargo/config.toml` when both
        // exist in the same directory (and does not fall through to `config.toml` if `config` exists).
        let legacy = cur.join(".cargo").join("config");
        let cfg_path = if legacy.is_file() {
            Some(legacy)
        } else {
            let toml = cur.join(".cargo").join("config.toml");
            toml.is_file().then_some(toml)
        };
        if let Some(path) = cfg_path
            && let Ok(text) = std::fs::read_to_string(&path)
            && let Some(triple) = parse_cargo_config_build_target_toml(&text)
        {
            return Some(triple);
        }
        dir = cur.parent();
    }
    let cargo_home = env
        .get("CARGO_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("CARGO_HOME").map(std::path::PathBuf::from))
        .or_else(|| {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(|h| std::path::PathBuf::from(h).join(".cargo"))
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
            && let Ok(text) = std::fs::read_to_string(&path)
            && let Some(triple) = parse_cargo_config_build_target_toml(&text)
        {
            return Some(triple);
        }
    }
    None
}

/// Extracts `build.target` from `--config <KEY=VALUE|PATH>` / `--config=<KEY=VALUE|PATH>`
/// command-line overrides in `extra_args` (last matching override wins, matching Cargo).
fn read_cli_config_build_target(extra_args: &[String], cwd: &Path) -> Option<String> {
    let mut found: Option<String> = None;
    let mut idx = 0usize;
    while idx < extra_args.len() {
        let spec = if extra_args[idx] == "--config" {
            idx += 1;
            extra_args.get(idx).map(String::as_str)
        } else {
            extra_args[idx].strip_prefix("--config=")
        };
        if let Some(raw_spec) = spec {
            let trimmed = raw_spec.trim();
            if trimmed.contains('=') {
                if let Some(triple) = parse_cargo_config_build_target_toml(trimmed) {
                    found = Some(triple);
                }
            } else if !trimmed.is_empty() {
                let p = Path::new(trimmed);
                let path = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    cwd.join(p)
                };
                if let Ok(text) = std::fs::read_to_string(&path)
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
) -> Option<String> {
    let mut idx = 0usize;
    while idx < cfg.extra_args.len() {
        let arg = &cfg.extra_args[idx];
        if arg == "--target" {
            if let Some(val) = cfg.extra_args.get(idx + 1)
                && is_safe_cargo_value(val)
            {
                return Some(val.clone());
            }
        } else if let Some(val) = arg.strip_prefix("--target=")
            && is_safe_cargo_value(val)
        {
            return Some(val.to_string());
        }
        idx += 1;
    }
    // Honor command-line `--config build.target="..."` / `--config path/to/config.toml`
    // before on-disk `.cargo/config.toml`, `CARGO_BUILD_TARGET`, and host fallback.
    if let Some(cli_cfg_target) = read_cli_config_build_target(cfg.extra_args, Path::new(cwd)) {
        return Some(cli_cfg_target);
    }
    // Cargo discovers `.cargo/config.toml` starting from the execution directory (`cwd`), NOT
    // from `--manifest-path`'s directory.
    if let Some(configured) = read_configured_cargo_build_target(Path::new(cwd), env) {
        return Some(configured);
    }
    let rustc_exe = env
        .get("RUSTC")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "rustc".to_string());
    let proc = run_process(ProcessInput {
        executable: rustc_exe,
        args: vec!["-vV".to_string()],
        cwd: cwd.to_string(),
        environment: env.clone(),
        timeout_ms: 5_000,
        maximum_output_bytes: 65_536,
    })
    .await
    .ok()?;
    if proc.outcome != ProcessOutcome::Pass || proc.exit_code != Some(0) {
        return None;
    }
    proc.stdout
        .text
        .lines()
        .find_map(|line| line.trim().strip_prefix("host:"))
        .map(str::trim)
        .filter(|triple| !triple.is_empty() && is_safe_cargo_value(triple))
        .map(str::to_string)
}

/// Unconditionally resolves exact rustc target names across the offline dependency graph via
/// `cargo metadata --format-version 1 --offline --filter-platform <target>` BEFORE executing
/// tests so Cargo's own TOML parser and resolver (scoped to the execution platform so uncached
/// foreign-OS deps never break offline metadata) is authoritative for crate-identity uniqueness.
/// Sets `require_metadata = true` so relative-frame attribution fails closed whenever metadata
/// resolution does not succeed.
async fn augment_pre_run_facts_with_cargo_metadata(
    facts: &mut PreRunCargoWorkspaceFacts,
    cfg: &CargoVerifyConfig<'_>,
    canonical_workspace: &Path,
    cwd: &str,
    env: &IndexMap<String, String>,
    timeout_ms: u64,
) {
    facts.require_metadata = true;
    if facts.scan_truncated {
        return;
    }
    let mut args = vec![
        "metadata".to_string(),
        "--format-version".to_string(),
        "1".to_string(),
        "--offline".to_string(),
    ];
    if let Some(triple) = resolve_effective_cargo_target_triple(cfg, cwd, env).await {
        args.push("--filter-platform".to_string());
        args.push(triple);
    }
    let mut idx = 0usize;
    while idx < cfg.extra_args.len() {
        let arg = &cfg.extra_args[idx];
        if !is_safe_cargo_arg(arg) {
            return;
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
    let meta_timeout = timeout_ms.clamp(2_000, 15_000);
    let Ok(proc) = run_process(ProcessInput {
        executable: cfg.executable.to_string(),
        args,
        cwd: cwd.to_string(),
        environment: env.clone(),
        timeout_ms: meta_timeout,
        maximum_output_bytes: 16 * 1024 * 1024,
    })
    .await
    else {
        return;
    };
    if proc.outcome != ProcessOutcome::Pass || proc.exit_code != Some(0) || proc.stdout.truncated {
        return;
    }
    let Ok(json) = serde_json::from_str::<Value>(&proc.stdout.text) else {
        return;
    };
    if apply_cargo_metadata_json(facts, canonical_workspace, &json) {
        facts.metadata_verified = true;
        // Refine per-manifest reachable dependency crates using `cargo tree` scoped to the exact
        // selected package / feature set (avoiding false collisions from workspace-wide feature
        // unification when an unrelated workspace member enables an optional dependency on the
        // selected package). If `cargo tree` fails or truncates, keep metadata's conservative graph.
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
        if let Some(triple) = resolve_effective_cargo_target_triple(cfg, cwd, env).await {
            tree_args.push("--target".to_string());
            tree_args.push(triple);
        }
        if let Some(pkg) = cfg.package {
            if !is_safe_cargo_value(pkg) {
                return;
            }
            tree_args.push("-p".to_string());
            tree_args.push(pkg.to_string());
        }
        let mut tidx = 0usize;
        while tidx < cfg.extra_args.len() {
            let arg = &cfg.extra_args[tidx];
            if !is_safe_cargo_arg(arg) {
                return;
            }
            if arg == "--all" {
                tree_args.push("--workspace".to_string());
            } else if matches!(
                arg.as_str(),
                "--workspace"
                    | "--all-features"
                    | "--no-default-features"
                    | "--locked"
                    | "--frozen"
            ) {
                tree_args.push(arg.clone());
            } else if matches!(
                arg.as_str(),
                "-p" | "--package"
                    | "--exclude"
                    | "--manifest-path"
                    | "--features"
                    | "-F"
                    | "--config"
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
        if let Ok(tree_proc) = run_process(ProcessInput {
            executable: cfg.executable.to_string(),
            args: tree_args,
            cwd: cwd.to_string(),
            environment: env.clone(),
            timeout_ms: meta_timeout,
            maximum_output_bytes: 16 * 1024 * 1024,
        })
        .await
            && tree_proc.outcome == ProcessOutcome::Pass
            && tree_proc.exit_code == Some(0)
            && !tree_proc.stdout.truncated
        {
            apply_cargo_tree_output(facts, canonical_workspace, &tree_proc.stdout.text);
        }
    }
}

/// Parses `cargo tree --offline --prefix depth --format "{p} || {lib}"` output and refines
/// `facts.reachable_dep_linkable_crates` for each depth-0 workspace root manifest so collisions
/// reflect the exact selected package & feature set (without over-approximation from workspace-wide
/// feature unification across unselected sibling members).
fn apply_cargo_tree_output(
    facts: &mut PreRunCargoWorkspaceFacts,
    workspace: &Path,
    stdout: &str,
) -> bool {
    let canon_ws =
        engine_rs::common::node_realpath(workspace).unwrap_or_else(|_| workspace.to_path_buf());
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
        let Ok(depth) = line[..digit_len].parse::<usize>() else {
            return false;
        };
        let rest = line[digit_len..].trim();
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
            if depth > stack.len() {
                return false;
            }
            let parent = stack[depth - 1].clone();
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
        let open = trimmed.find('(')?;
        let close = trimmed.rfind(')')?;
        if close <= open + 1 {
            return None;
        }
        let inner = trimmed[open + 1..close].trim();
        if inner.is_empty() {
            return None;
        }
        let raw_mp = Path::new(inner).join("Cargo.toml");
        let canon_mp = engine_rs::common::node_realpath(&raw_mp).unwrap_or_else(|_| raw_mp.clone());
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
        let mut visited: HashSet<&str> = HashSet::new();
        let mut queue: std::collections::VecDeque<&str> = std::collections::VecDeque::new();
        visited.insert(root.as_str());
        queue.push_back(root.as_str());
        let mut dep_crates: HashSet<String> = HashSet::new();
        while let Some(cur) = queue.pop_front() {
            if let Some(neighbors) = adj.get(cur) {
                for dep in neighbors {
                    if visited.insert(dep.as_str()) {
                        if let Some(lib_name) = pkg_to_lib.get(dep) {
                            dep_crates.insert(lib_name.clone());
                        }
                        queue.push_back(dep.as_str());
                    }
                }
            }
        }
        // Intersect `cargo tree`'s feature-scoped reachability with `cargo metadata`'s edge-kind-
        // exact reachability: `metadata` already limits dev-dependencies strictly to each root
        // (so a normal dependency `b`'s dev-dependency `util` never leaks into `a` in multi-root
        // `--workspace` trees), while `cargo tree` drops optional dependencies enabled only by
        // unselected workspace members.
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

fn live_cargo_lock_max_count_for_crate(workspace: &Path, sym_crate: &str) -> usize {
    let mut max_count = 0usize;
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
            if matches!(name_str.as_ref(), ".git" | "node_modules")
                || is_cargo_build_output_dir(&path)
            {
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
            if ft.is_file() && name_str == "Cargo.lock" {
                inspected += 1;
                if inspected > 256 {
                    return usize::MAX;
                }
                if let Some(counts) = parse_cargo_lock_package_counts(&path)
                    && let Some(&count) = counts.get(sym_crate)
                {
                    max_count = max_count.max(count);
                }
            }
        }
    }
    max_count
}

/// Verifies that backtrace frame location `at_file` (with frame symbol `sym`) resolves to the exact
/// canonical candidate file `cand_path` (repository-root-relative, e.g.
/// `core/src/__assertledger_inline_cand_avatar.rs`).
///
/// Exact repository-relative and workspace-absolute matches are unambiguous. Any manifest-relative
/// or package-relative fallback (`./src/...` stripped from `core/src/...`) additionally requires:
/// 1. No colliding file at `<workspace>/<relative_path>` EITHER before execution (pre-run snapshot,
///    defeating post-compile runtime deletion) OR on live disk,
/// 2. The candidate's own `Cargo.toml` was parsed into a non-empty set of declared crate/target
///    identities (fail-closed on unparseable manifests), and
/// 3. The backtrace frame's leading crate symbol matches a crate/target declared by the candidate's
///    own `Cargo.toml` AND is globally unique across workspace manifests, the candidate's declared
///    dependencies, and any `Cargo.lock` entries (preventing a dependency frame sharing the same
///    crate name from ever being credited to the candidate package).
fn backtrace_file_matches_panic_file(
    at_file: &str,
    cand_path: &str,
    sym: Option<&str>,
    workspace: Option<&Path>,
    manifest_dir: Option<&str>,
    pre_run_facts: Option<&PreRunCargoWorkspaceFacts>,
) -> bool {
    let at_norm = normalize_ws_rel_key(at_file);
    let cand_norm = normalize_ws_rel_key(cand_path);
    if at_norm == cand_norm {
        return true;
    }
    if let Some(ws) = workspace {
        let ws_str = ws.to_string_lossy().replace('\\', "/");
        let ws_trimmed = ws_str.trim_end_matches('/');
        let ws_cmp = if cfg!(windows) {
            ws_trimmed.to_ascii_lowercase()
        } else {
            ws_trimmed.to_string()
        };
        let expected_abs = format!("{ws_cmp}/{cand_norm}");
        if at_norm == expected_abs {
            return true;
        }
    }

    let Some(ws) = workspace else {
        return false;
    };
    let Some(sym_str) = sym else {
        return false;
    };
    let Some(sym_crates) = extract_backtrace_symbol_crates(sym_str) else {
        return false;
    };
    let owned_facts;
    let facts = match pre_run_facts {
        Some(f) => f,
        None => {
            owned_facts = collect_pre_run_cargo_workspace_facts(ws);
            &owned_facts
        }
    };

    let relative_match_is_unambiguous = |manifest_path: &Path, pkg_rel_raw: &str| -> bool {
        if facts.scan_truncated
            || ((facts.require_metadata || facts.has_non_local_dep || facts.has_external_path_dep)
                && !facts.metadata_verified)
        {
            return false;
        }
        // Reject ambiguous relative paths when `<workspace>/<pkg_rel_raw>` existed BEFORE execution
        // (defeating post-compile runtime file deletion) OR exists on live disk.
        if facts
            .pre_existing_rs_rel_paths
            .contains(&normalize_ws_rel_key(pkg_rel_raw))
            || std::fs::symlink_metadata(ws.join(pkg_rel_raw)).is_ok()
        {
            return false;
        }
        let Ok(manifest_rel_path) = manifest_path.strip_prefix(ws) else {
            return false;
        };
        let manifest_rel = normalize_ws_rel_key(&manifest_rel_path.to_string_lossy());
        let Some(manifest_info) = facts.manifests.get(&manifest_rel) else {
            return false;
        };
        // Fail closed if the candidate's own manifest could not yield any declared crate identity.
        if manifest_info.declared_crates.is_empty() {
            return false;
        }
        let mut expected_crates = manifest_info.declared_crates.clone();
        if let Some((CargoTargetKind::Integration(stem) | CargoTargetKind::Bin(stem), _)) =
            target_and_file_module_prefix(cand_path)
        {
            expected_crates.insert(stem.replace('-', "_"));
        }
        let sym_crate = match &sym_crates {
            BacktraceSymbolCrate::Single(c) => {
                if !expected_crates.contains(*c) {
                    return false;
                }
                *c
            }
            BacktraceSymbolCrate::QualifiedTraitImpl {
                self_crate,
                trait_crate,
                self_leaf,
                trait_leaf,
                method_leaf,
            } => {
                if !facts.metadata_verified {
                    return false;
                }
                let Some(reachable_deps) = facts.reachable_dep_linkable_crates.get(&manifest_rel)
                else {
                    return false;
                };
                let Some(reverse_dep_crates) = facts.dep_crates_depending_on_pkg.get(&manifest_rel)
                else {
                    return false;
                };
                let (cand_crate, other_crate, cand_is_self) = if expected_crates
                    .contains(*self_crate)
                    && !expected_crates.contains(*trait_crate)
                {
                    (*self_crate, *trait_crate, true)
                } else if expected_crates.contains(*trait_crate)
                    && !expected_crates.contains(*self_crate)
                {
                    (*trait_crate, *self_crate, false)
                } else {
                    return false;
                };
                if reachable_deps.contains(cand_crate)
                    || !reachable_deps.contains(other_crate)
                    || reverse_dep_crates.contains(other_crate)
                {
                    return false;
                }
                if cand_is_self {
                    let (Some(sl), Some(tl), Some(ml)) = (self_leaf, trait_leaf, method_leaf)
                    else {
                        return false;
                    };
                    let Ok(cand_src) = std::fs::read_to_string(ws.join(cand_path)) else {
                        return false;
                    };
                    if !rust_source_defines_trait_impl(&cand_src, tl, sl, ml) {
                        return false;
                    }
                }
                cand_crate
            }
        };
        // Reject non-unique crate identities:
        // When `cargo metadata` resolved the package's transitive dependency graph (`resolve.nodes`)
        // under the active target platform and feature flags, only reject when a reachable dependency
        // package exposes a linkable crate named `sym_crate` (neither unrelated sibling workspace
        // members nor disabled optional dependencies can be linked into this test binary).
        // Otherwise fall back conservatively to all workspace manifests and raw Cargo.toml declarations.
        if let Some(reachable_deps) = facts.reachable_dep_linkable_crates.get(&manifest_rel) {
            if reachable_deps.contains(sym_crate) {
                return false;
            }
        } else {
            if let Some(owners) = facts.crate_name_owners.get(sym_crate)
                && owners.iter().any(|owner| owner != &manifest_rel)
            {
                return false;
            }
            // Reject when the candidate's own manifest declares a dependency (or renamed `package`) matching `sym_crate`.
            if manifest_info.dependency_crates.contains(sym_crate) {
                return false;
            }
        }
        // When `cargo metadata` has verified the complete set of resolved linkable rustc targets,
        // `crate_name_owners` above is authoritative (handling `[lib] name` overrides cleanly).
        // Fall back to `Cargo.lock` package-name counts only when metadata was not run.
        if facts.metadata_verified {
            return true;
        }
        // Reject when any `Cargo.lock` (pre-run OR post-run) contains a colliding package named `sym_crate`.
        let max_allowed_lock = if manifest_info.package_name.as_deref() == Some(sym_crate) {
            1
        } else {
            0
        };
        let pre_lock = facts
            .cargo_lock_max_counts
            .get(sym_crate)
            .copied()
            .unwrap_or(0);
        let live_lock = live_cargo_lock_max_count_for_crate(ws, sym_crate);
        pre_lock.max(live_lock) <= max_allowed_lock
    };

    if let Some(d_raw) = manifest_dir {
        let d_clean = d_raw.replace('\\', "/");
        let d_clean = d_clean.trim_matches('/');
        if !d_clean.is_empty() {
            let d_prefix = format!("{}/", normalize_ws_rel_key(d_clean));
            let cand_rel_norm = cand_path.replace('\\', "/");
            let cand_rel_norm = cand_rel_norm.trim_start_matches("./");
            if let Some(manifest_rel_cand) = cand_norm.strip_prefix(&d_prefix)
                && at_norm == manifest_rel_cand
            {
                let raw_rel = cand_rel_norm
                    .get(d_prefix.len()..)
                    .unwrap_or(manifest_rel_cand);
                let manifest_path = ws.join(d_clean).join("Cargo.toml");
                if std::fs::symlink_metadata(&manifest_path)
                    .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
                    && relative_match_is_unambiguous(&manifest_path, raw_rel)
                {
                    return true;
                }
            }
        }
    }
    // In Cargo workspaces, canonical candidate paths are workspace-relative (e.g. `z/src/lib.rs`)
    // while backtrace frames often report paths relative to the executing package root
    // (e.g. `./src/lib.rs`). Walk upward from the candidate file to its nearest member
    // `Cargo.toml` within `workspace` (without following symlinks) and check package-relative match.
    let cand_rel = cand_path.replace('\\', "/");
    let cand_rel = cand_rel.trim_start_matches("./");
    let full_cand = ws.join(cand_rel);
    let mut cur = full_cand.parent();
    while let Some(dir) = cur {
        if !dir.starts_with(ws) || dir == ws {
            break;
        }
        let manifest = dir.join("Cargo.toml");
        if std::fs::symlink_metadata(&manifest)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        {
            if let Ok(pkg_rel) = full_cand.strip_prefix(dir) {
                let pkg_rel_str = pkg_rel.to_string_lossy().replace('\\', "/");
                let pkg_rel_norm = normalize_ws_rel_key(&pkg_rel_str);
                if at_norm == pkg_rel_norm && relative_match_is_unambiguous(&manifest, &pkg_rel_str)
                {
                    return true;
                }
            }
            break;
        }
        cur = dir.parent();
    }
    false
}

/// Verifies Rust's `RUST_BACKTRACE=1` section appended after the panic header to defeat
/// caller-forwarded `#[track_caller]` panics (e.g. inside `PartialEq::eq` or production helpers):
/// - Requires exactly ONE `stack backtrace:` section after `header_idx` (prevents payload spoofing).
/// - For `EqualityAssert` (`assert_eq!`/`assert_ne!`), requires `core::panicking::assert_failed`
///   among the panicking runtime frames before the first user frame.
/// - Requires the VERY FIRST non-panic-runtime frame to report exact `(file, line)` matching the
///   panic header's `(panic_file, line_num)`.
#[allow(clippy::too_many_arguments)]
fn verify_rust_panic_backtrace(
    lines: &[&str],
    header_idx: usize,
    panic_file: &str,
    line_num: usize,
    macro_kind: RustAssertionMacroKind,
    workspace: Option<&Path>,
    manifest_dir: Option<&str>,
    pre_run_facts: Option<&PreRunCargoWorkspaceFacts>,
) -> bool {
    let after_header = &lines[header_idx + 1..];
    let bt_indices: Vec<usize> = after_header
        .iter()
        .enumerate()
        .filter_map(|(i, l)| (l.trim() == "stack backtrace:").then_some(i))
        .collect();
    if bt_indices.len() != 1 {
        return false;
    }
    let bt_lines = &after_header[bt_indices[0] + 1..];
    let mut frames: Vec<(&str, Option<(&str, usize)>)> = Vec::new();
    let mut i = 0usize;
    while i < bt_lines.len() {
        let trimmed = bt_lines[i].trim();
        if trimmed.is_empty() || trimmed.starts_with("note:") {
            break;
        }
        if let Some(sym) = parse_backtrace_frame_symbol(bt_lines[i]) {
            let mut loc = None;
            if i + 1 < bt_lines.len()
                && let Some(parsed_loc) = parse_backtrace_at_location(bt_lines[i + 1])
            {
                loc = Some(parsed_loc);
                i += 1;
            }
            frames.push((sym, loc));
        }
        i += 1;
    }
    if frames.is_empty() {
        return false;
    }

    let mut saw_assert_failed = false;
    for (sym, loc) in frames {
        if is_rust_panic_runtime_frame(sym) {
            if sym.contains("core::panicking::assert_failed") {
                saw_assert_failed = true;
            }
            continue;
        }
        if macro_kind == RustAssertionMacroKind::EqualityAssert && !saw_assert_failed {
            return false;
        }
        let Some((at_file, at_line)) = loc else {
            return false;
        };
        return at_line == line_num
            && backtrace_file_matches_panic_file(
                at_file,
                panic_file,
                Some(sym),
                workspace,
                manifest_dir,
                pre_run_facts,
            );
    }
    false
}

#[cfg(test)]
fn is_rust_assertion_failure_block(
    test_name: &str,
    block: &str,
    cand_sources: &[(String, String)],
    macro_shadowed: bool,
    workspace: Option<&Path>,
    manifest_dir: Option<&str>,
) -> bool {
    is_rust_assertion_failure_block_with_facts(
        test_name,
        block,
        cand_sources,
        macro_shadowed,
        workspace,
        manifest_dir,
        None,
    )
}

fn is_rust_assertion_failure_block_with_facts(
    test_name: &str,
    block: &str,
    cand_sources: &[(String, String)],
    macro_shadowed: bool,
    workspace: Option<&Path>,
    manifest_dir: Option<&str>,
    pre_run_facts: Option<&PreRunCargoWorkspaceFacts>,
) -> bool {
    if macro_shadowed {
        return false;
    }
    let lines: Vec<&str> = block.lines().collect();
    let mut matching_headers: Vec<(usize, &str, usize, usize)> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if let Some((thread_name, panic_file, line_num, col_num)) = parse_panic_header_line(line)
            && thread_name == test_name
        {
            matching_headers.push((idx, panic_file, line_num, col_num));
        }
    }
    // Fail closed if zero or multiple matching headers appear (ambiguous / spoofed stdout or payload).
    if matching_headers.len() != 1 {
        return false;
    }
    let (header_idx, panic_file, line_num, col_num) = matching_headers[0];
    let Some((cand_path, cand_source)) =
        find_matching_candidate_source(panic_file, cand_sources, manifest_dir)
    else {
        return false;
    };
    let Some(macro_kind) = source_site_assertion_macro_kind(cand_source, line_num, col_num) else {
        return false;
    };
    if !verify_rust_panic_backtrace(
        &lines,
        header_idx,
        cand_path,
        line_num,
        macro_kind,
        workspace,
        manifest_dir,
        pre_run_facts,
    ) {
        return false;
    }

    let first_payload_line = lines[header_idx + 1..]
        .iter()
        .map(|l| l.trim())
        .find(|l| !l.is_empty() && !l.starts_with("note: run with `RUST_BACKTRACE="));
    let Some(payload) = first_payload_line else {
        return false;
    };

    let crash_markers = [
        "index out of bounds",
        "called `Option::unwrap()` on a `None` value",
        "called `Result::unwrap()` on an `Err` value",
        "attempt to divide by zero",
        "attempt to calculate the remainder with a divisor of zero",
        "attempt to add with overflow",
        "attempt to subtract with overflow",
        "attempt to multiply with overflow",
        "not yet implemented",
        "not implemented",
        "entered unreachable code",
    ];
    if crash_markers.iter().any(|m| payload.contains(m)) {
        return false;
    }

    match macro_kind {
        RustAssertionMacroKind::EqualityAssert => {
            payload.starts_with("assertion `left == right` failed")
                || payload.starts_with("assertion `left != right` failed")
                || payload.starts_with("assertion left == right failed")
                || payload.starts_with("assertion left != right failed")
        }
        // `assert!(cond, "custom message")` emits only the custom message without `assertion failed:`;
        // exact `(file, line, col)` macro provenance + unique panic header + crash-marker exclusion
        // already guarantee this panic came directly from the candidate's `assert!` site.
        RustAssertionMacroKind::BoolAssert => !payload.is_empty(),
    }
}

#[derive(Debug, Default)]
struct ParsedCargoTestOutput {
    passed: Vec<String>,
    failed: Vec<String>,
    ignored: Vec<String>,
    failure_blocks: HashMap<String, String>,
    summary_passed: u64,
    summary_failed: u64,
    summary_count: u64,
}

/// Checks whether `lines[idx]` is the genuine trailing libtest `failures:` summary list
/// (i.e. `failures:` followed exclusively by indented `    <test_name>` lines, optional blank
/// lines, and a `test result: ` line), rather than a user-printed `println!("failures:")` inside
/// captured test stdout.
fn is_trailing_failures_summary_section(lines: &[&str], idx: usize) -> bool {
    if lines.get(idx).copied() != Some("failures:") {
        return false;
    }
    let mut saw_indented_name = false;
    for &line in &lines[idx + 1..] {
        if line.starts_with("test result: ") {
            return saw_indented_name;
        }
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("    ")
            && !rest.trim().is_empty()
            && !rest.trim().contains(' ')
        {
            saw_indented_name = true;
            continue;
        }
        return false;
    }
    false
}

fn parse_libtest_stdout(stdout: &str) -> ParsedCargoTestOutput {
    let mut out = ParsedCargoTestOutput::default();
    let lines: Vec<&str> = stdout.lines().map(|l| l.trim_end_matches('\r')).collect();
    let mut current_failure_test: Option<String> = None;
    let mut current_failure_buf = String::new();

    for (idx, &trimmed) in lines.iter().enumerate() {
        // Failure detail sections: `---- test_name stdout ----`
        if let Some(rest) = trimmed.strip_prefix("---- ")
            && let Some(name) = rest.strip_suffix(" stdout ----")
        {
            if let Some(prev) = current_failure_test.take() {
                out.failure_blocks
                    .insert(prev, std::mem::take(&mut current_failure_buf));
            }
            current_failure_test = Some(name.trim().to_string());
            continue;
        }
        if current_failure_test.is_some() {
            if trimmed.starts_with("test result: ")
                || is_trailing_failures_summary_section(&lines, idx)
            {
                if let Some(prev) = current_failure_test.take() {
                    out.failure_blocks
                        .insert(prev, std::mem::take(&mut current_failure_buf));
                }
            } else {
                current_failure_buf.push_str(trimmed);
                current_failure_buf.push('\n');
                continue;
            }
        }

        // Individual test result lines: `test foo::bar ... ok` / `FAILED` / `ignored`
        // Strip libtest's ` - should panic` display annotation so `#[should_panic]` tests match
        // both `--exact` filter names and `---- <name> stdout ----` failure blocks.
        if let Some(rest) = trimmed.strip_prefix("test ") {
            if let Some(name) = rest.strip_suffix(" ... ok") {
                let clean = name.trim();
                let clean = clean.strip_suffix(" - should panic").unwrap_or(clean);
                out.passed.push(clean.to_string());
                continue;
            }
            if let Some(name) = rest.strip_suffix(" ... FAILED") {
                let clean = name.trim();
                let clean = clean.strip_suffix(" - should panic").unwrap_or(clean);
                out.failed.push(clean.to_string());
                continue;
            }
            if let Some((name, status)) = rest.rsplit_once(" ... ")
                && status.starts_with("ignored")
            {
                let clean = name.trim();
                let clean = clean.strip_suffix(" - should panic").unwrap_or(clean);
                out.ignored.push(clean.to_string());
                continue;
            }
        }

        // Summary line: `test result: ok. 2 passed; 0 failed; ...`
        if let Some(rest) = trimmed.strip_prefix("test result: ")
            && let Some((_, stats)) = rest.split_once(". ")
        {
            out.summary_count += 1;
            for part in stats.split(';') {
                let p = part.trim();
                if let Some(num) = p.strip_suffix(" passed")
                    && let Ok(v) = num.trim().parse::<u64>()
                {
                    out.summary_passed = out.summary_passed.saturating_add(v);
                } else if let Some(num) = p.strip_suffix(" failed")
                    && let Ok(v) = num.trim().parse::<u64>()
                {
                    out.summary_failed = out.summary_failed.saturating_add(v);
                }
            }
        }
    }

    if let Some(prev) = current_failure_test.take() {
        out.failure_blocks.insert(prev, current_failure_buf);
    }
    out
}

fn push_common_cargo_args(
    args: &mut Vec<String>,
    cfg: &CargoVerifyConfig<'_>,
) -> Result<(), String> {
    if let Some(pkg) = cfg.package {
        if !is_safe_cargo_value(pkg) {
            return Err("CARGO_PACKAGE_INVALID".to_string());
        }
        args.push("-p".to_string());
        args.push(pkg.to_string());
    }
    for extra in cfg.extra_args {
        if !is_safe_cargo_arg(extra) {
            return Err("CARGO_EXTRA_ARG_INVALID".to_string());
        }
        args.push(extra.clone());
    }
    Ok(())
}

/// Discovers baseline `(CargoTargetKind, qualified_test_name)` pairs from non-candidate `.rs`
/// files in `workspace` that match `base_tests` filters, so Pass 1 can scope to baseline targets
/// and Pass 2 only treats a candidate test as a baseline duplicate when BOTH target AND name match.
/// Resolves an explicit `[[test]]` target entry in the nearest package `Cargo.toml`
/// (e.g. `[[test]] name = "regression-suite" path = "tests/regression.rs"`).
fn resolve_manifest_test_target(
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
            let check_entry = |name_opt: &Option<String>,
                               path_opt: &Option<String>|
             -> Option<(CargoTargetKind, Vec<String>)> {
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
                    let mut prefix = Vec::new();
                    for (idx, seg) in segs.iter().enumerate() {
                        if idx + 1 == segs.len() {
                            let stem = seg.strip_suffix(".rs")?;
                            if stem != "mod" && !stem.is_empty() {
                                prefix.push(stem.to_string());
                            }
                        } else if !seg.is_empty() {
                            prefix.push((*seg).to_string());
                        }
                    }
                    return Some((CargoTargetKind::Integration(name.to_string()), prefix));
                }
                None
            };
            for raw_line in text.lines() {
                let line = raw_line.split('#').next().unwrap_or("").trim();
                if line.is_empty() {
                    continue;
                }
                if line.starts_with('[') {
                    if in_test_table && let Some(found) = check_entry(&cur_name, &cur_path) {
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
            if in_test_table && let Some(found) = check_entry(&cur_name, &cur_path) {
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

struct DiscoveredBaselineTests {
    targets_by_pkg: BTreeMap<Option<String>, Vec<CargoTargetKind>>,
    pairs: HashSet<(Option<String>, CargoTargetKind, String)>,
    /// All statically discovered non-candidate tests `(pkg, target, qname)`, regardless of
    /// whether `base_tests` is empty or matched, so Pass 1 `--skip` can never suppress any
    /// non-candidate baseline test in the same invocation.
    all_pairs: HashSet<(Option<String>, CargoTargetKind, String)>,
    matched_filters: HashSet<String>,
    /// Packages that could harbor macro-generated / attribute-generated / external-path tests
    /// not expanded by static `extract_rust_qualified_tests`, and therefore MUST be included
    /// (with all their targets) in Pass 1 rather than excluded.
    unscoped_pkgs: BTreeSet<String>,
    /// True when a file/directory outside any resolved workspace package could contain
    /// undiscovered tests, forcing Pass 1 to fall back to completely unscoped `cargo test`.
    has_unscoped_generated_tests: bool,
    truncated: bool,
}

fn discover_baseline_targets_and_tests(
    workspace: &Path,
    base_tests: &[String],
    cand_rel_paths: &HashSet<String>,
    workspace_meta: Option<&CargoWorkspaceMetadata>,
    use_default_members: bool,
) -> DiscoveredBaselineTests {
    let workspace_members = workspace_meta.map(|m| {
        if use_default_members {
            &m.default_members
        } else {
            &m.members
        }
    });
    let active_pkg_names: HashSet<&str> = workspace_members
        .map(|m| m.values().map(String::as_str).collect())
        .unwrap_or_default();
    let mut targets_by_pkg: BTreeMap<Option<String>, Vec<CargoTargetKind>> = BTreeMap::new();
    let mut base_pairs: HashSet<(Option<String>, CargoTargetKind, String)> = HashSet::new();
    let mut all_pairs: HashSet<(Option<String>, CargoTargetKind, String)> = HashSet::new();
    let mut matched_filters: HashSet<String> = HashSet::new();
    let mut unscoped_pkgs: BTreeSet<String> = workspace_meta
        .map(|m| {
            m.external_target_pkgs
                .iter()
                .filter(|p| active_pkg_names.contains(p.as_str()))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let mut has_unscoped_generated_tests = false;
    let mut truncated = false;
    // When authoritative Cargo workspace member directories are known, seed the traversal with
    // every member directory directly so a workspace member nested beneath an excluded/non-member
    // crate directory (e.g. `fixtures/container/member` under non-member `fixtures/container`)
    // is ALWAYS visited and never pruned by its parent's `Cargo.toml`.
    let mut stack: Vec<PathBuf> = if let Some(members) = workspace_members {
        let mut roots: Vec<PathBuf> = members.keys().cloned().collect();
        roots.sort();
        roots
    } else {
        vec![workspace.to_path_buf()]
    };
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    let mut inspected = 0usize;
    while let Some(dir) = stack.pop() {
        let canon_dir = engine_rs::common::node_realpath(&dir).unwrap_or_else(|_| dir.clone());
        if !visited_dirs.insert(canon_dir.clone()) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            has_unscoped_generated_tests = true;
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let is_dot_pruned =
                matches!(name_str.as_ref(), ".git" | ".assertledger" | ".testforge");
            let is_ident_pruned = name_str.as_ref() == "node_modules"
                || (!is_dot_pruned && is_cargo_build_output_dir(&path));
            if is_dot_pruned || is_ident_pruned {
                // Any valid-identifier directory (`node_modules/` or a `target/` dir carrying
                // Cargo build markers like `CACHEDIR.TAG`) beneath a workspace member can still
                // hold Rust modules (e.g. `mod node_modules;` or `code/target/hidden.rs` under a
                // custom `[lib] path`), so mark the enclosing member unscoped unconditionally
                // before pruning.
                if is_ident_pruned {
                    if let Some(members) = workspace_members {
                        let enclosing = members
                            .iter()
                            .filter(|(m_dir, _)| canon_dir.starts_with(m_dir))
                            .max_by_key(|(m_dir, _)| m_dir.components().count())
                            .map(|(_, pkg)| pkg.clone());
                        if let Some(enclosing_pkg) = enclosing {
                            unscoped_pkgs.insert(enclosing_pkg);
                        }
                    } else {
                        has_unscoped_generated_tests = true;
                    }
                }
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                has_unscoped_generated_tests = true;
                continue;
            };
            if engine_rs::scan::is_symlink_or_reparse_dir(&meta) {
                if let Ok(rel) = path.strip_prefix(workspace) {
                    let rel_norm = rel.to_string_lossy().replace('\\', "/");
                    match resolve_workspace_package_name(workspace, &rel_norm, workspace_members) {
                        Some(pkg) => {
                            unscoped_pkgs.insert(pkg);
                        }
                        None => {
                            has_unscoped_generated_tests = true;
                        }
                    }
                } else {
                    has_unscoped_generated_tests = true;
                }
                continue;
            }
            let ft = meta.file_type();
            if ft.is_dir() {
                // If we know the authoritative Cargo workspace members, skip descending into any
                // nested crate directory (one with its own `Cargo.toml`): nested workspace members
                // are already seeded directly in `stack`, and non-member crates must not pollute
                // discovery. However, any non-member directory containing `Cargo.toml` inside an
                // enclosing workspace member (e.g. `<member>/tests/Cargo.toml`,
                // `<member>/src/Cargo.toml`, or `<member>/src/embedded/Cargo.toml`) can still hold
                // tests or modules compiled by the enclosing member, so mark the enclosing member
                // unscoped unconditionally before skipping.
                if let Some(members) = workspace_members {
                    let sub_manifest = path.join("Cargo.toml");
                    if std::fs::symlink_metadata(&sub_manifest)
                        .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
                    {
                        let canon_sub = engine_rs::common::node_realpath(&path)
                            .unwrap_or_else(|_| path.clone());
                        let is_workspace_member = workspace_meta
                            .is_some_and(|meta| meta.members.contains_key(&canon_sub));
                        if !is_workspace_member {
                            let canon_parent = engine_rs::common::node_realpath(&dir)
                                .unwrap_or_else(|_| dir.clone());
                            let enclosing = members
                                .iter()
                                .filter(|(m_dir, _)| canon_parent.starts_with(m_dir))
                                .max_by_key(|(m_dir, _)| m_dir.components().count())
                                .map(|(_, name)| name.clone());
                            if let Some(enclosing_pkg) = enclosing {
                                unscoped_pkgs.insert(enclosing_pkg);
                            }
                        }
                        continue;
                    }
                }
                stack.push(path);
            } else if ft.is_file() && name_str.ends_with(".rs") {
                inspected += 1;
                if inspected > 4096 {
                    truncated = true;
                    break;
                }
                let Ok(rel) = path.strip_prefix(workspace) else {
                    has_unscoped_generated_tests = true;
                    continue;
                };
                let rel_norm = rel.to_string_lossy().replace('\\', "/");
                let rel_cmp = if cfg!(windows) {
                    rel_norm.to_ascii_lowercase()
                } else {
                    rel_norm.clone()
                };
                if cand_rel_paths.contains(&rel_cmp) {
                    continue;
                }
                let mut pkg_opt_cached: Option<Option<String>> = None;
                let mut mark_unscoped = |pkg_cache: &mut Option<Option<String>>| {
                    let pkg_opt = pkg_cache.get_or_insert_with(|| {
                        resolve_workspace_package_name(workspace, &rel_norm, workspace_members)
                    });
                    match pkg_opt {
                        Some(pkg) => {
                            unscoped_pkgs.insert(pkg.clone());
                        }
                        None => {
                            has_unscoped_generated_tests = true;
                        }
                    }
                };
                let Ok(content) = std::fs::read_to_string(&path) else {
                    mark_unscoped(&mut pkg_opt_cached);
                    continue;
                };
                let scan = scan_rust_source_for_test_coverage(&content);
                if scan.may_generate {
                    mark_unscoped(&mut pkg_opt_cached);
                } else if scan.has_doc_items {
                    // Doc comments (`///`, `//!`, `/**`, `/*!`) inside a doctest-capable library
                    // package may define doctests that `cargo test --lib` skips and static `#[test]`
                    // discovery does not extract; leave that package target-unrestricted in Pass 1.
                    let pkg_has_doctests = match workspace_meta {
                        Some(meta_ws) => pkg_opt_cached
                            .get_or_insert_with(|| {
                                resolve_workspace_package_name(
                                    workspace,
                                    &rel_norm,
                                    workspace_members,
                                )
                            })
                            .as_ref()
                            .is_some_and(|p| meta_ws.doctest_pkgs.contains(p)),
                        None => true,
                    };
                    if pkg_has_doctests {
                        mark_unscoped(&mut pkg_opt_cached);
                    }
                }
                let canon_file =
                    engine_rs::common::node_realpath(&path).unwrap_or_else(|_| path.clone());
                let meta_target_kind = workspace_meta
                    .and_then(|m| m.target_by_src_path.get(&canon_file))
                    .cloned();
                // Never select a target explicitly marked `test = false` in `cargo metadata`
                // (even if its filename would otherwise match `src/lib.rs`, `src/main.rs`, or
                // `tests/<name>.rs`).
                if meta_target_kind.is_none()
                    && workspace_meta
                        .is_some_and(|m| m.disabled_target_src_paths.contains(&canon_file))
                {
                    continue;
                }
                let Some((mut target_kind, file_prefix)) = meta_target_kind
                    .clone()
                    .map(|k| (k, Vec::new()))
                    .or_else(|| resolve_manifest_test_target(workspace, &rel_norm))
                    .or_else(|| target_and_file_module_prefix(&rel_norm))
                else {
                    if scan.test_attr_count > 0
                        || !extract_rust_qualified_tests(&[], &content).is_empty()
                    {
                        mark_unscoped(&mut pkg_opt_cached);
                    }
                    continue;
                };
                // Resolve `src/<submod>.rs` and `tests/` submodule ownership authoritatively from
                // `cargo metadata` testable crate roots so custom `[[bin]] path = "src/cli.rs"`
                // roots never misclassify as `--lib`, disabled `[lib] test = false` crates never
                // re-enable `--lib`, and multi-root crates (`lib` + `bin`) stay target-unrestricted.
                if let Some(meta_ws) = workspace_meta
                    && meta_target_kind.is_none()
                {
                    if matches!(target_kind, CargoTargetKind::Integration(_)) {
                        if scan.test_attr_count > 0 {
                            mark_unscoped(&mut pkg_opt_cached);
                        }
                    } else if target_kind == CargoTargetKind::Lib && !file_prefix.is_empty() {
                        let pkg_opt = pkg_opt_cached.get_or_insert_with(|| {
                            resolve_workspace_package_name(workspace, &rel_norm, workspace_members)
                        });
                        if let Some(pkg_name) = pkg_opt.as_deref()
                            && let Some(roots) = meta_ws.testable_crate_roots_by_pkg.get(pkg_name)
                        {
                            match roots.as_slice() {
                                [] => continue,
                                [single_root] => target_kind = single_root.clone(),
                                _ => {
                                    if scan.test_attr_count > 0 {
                                        mark_unscoped(&mut pkg_opt_cached);
                                    }
                                }
                            }
                        }
                    }
                } else if target_kind == CargoTargetKind::Bins
                    && let Some(bin_name) = resolve_default_bin_name(workspace, &rel_norm)
                {
                    target_kind = CargoTargetKind::Bin(bin_name);
                } else if target_kind == CargoTargetKind::Lib && !file_prefix.is_empty() {
                    target_kind =
                        resolve_src_module_target_kind(workspace, &rel_norm, &file_prefix);
                }
                let extracted_tests = extract_rust_qualified_tests(&file_prefix, &content);
                let mut token_qualified: Vec<String> = scan
                    .token_tests
                    .iter()
                    .map(|t| {
                        if file_prefix.is_empty() {
                            t.clone()
                        } else {
                            format!("{}::{t}", file_prefix.join("::"))
                        }
                    })
                    .collect();
                token_qualified.sort();
                token_qualified.dedup();
                // If token-level `#[test]` attributes or inline `mod` scopes (e.g. multiline
                // `#[\ntest\n]`, commented `#[/* c */ test]`, or multiline `mod\ninner {`) were
                // not all faithfully extracted by `extract_rust_qualified_tests`, mark the owning
                // package unscoped so Pass 1 never silently skips them.
                if scan.test_attr_count != extracted_tests.len()
                    || token_qualified != extracted_tests
                {
                    mark_unscoped(&mut pkg_opt_cached);
                }
                for qname in extracted_tests {
                    let pkg_opt = pkg_opt_cached.get_or_insert_with(|| {
                        resolve_workspace_package_name(workspace, &rel_norm, workspace_members)
                    });
                    all_pairs.insert((pkg_opt.clone(), target_kind.clone(), qname.clone()));
                    let mut matched_any = false;
                    for f in base_tests {
                        if qname.contains(f.as_str()) {
                            matched_filters.insert(f.clone());
                            matched_any = true;
                        }
                    }
                    if matched_any {
                        let targets = targets_by_pkg.entry(pkg_opt.clone()).or_default();
                        if !targets.contains(&target_kind) {
                            targets.push(target_kind.clone());
                        }
                        base_pairs.insert((pkg_opt.clone(), target_kind.clone(), qname));
                    }
                }
            }
        }
        if inspected > 4096 {
            break;
        }
    }
    for targets in targets_by_pkg.values_mut() {
        targets.sort();
    }
    DiscoveredBaselineTests {
        targets_by_pkg,
        pairs: base_pairs,
        all_pairs,
        matched_filters,
        unscoped_pkgs,
        has_unscoped_generated_tests,
        truncated,
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_cargo_test_observation(
    cfg: &CargoVerifyConfig<'_>,
    cand_files: &[Value],
    has_candidate: bool,
    workspace: &Path,
    run_dir: &Path,
    env_map: &IndexMap<String, String>,
    timeout_ms: u64,
    max_output_bytes: usize,
) -> Result<CargoVerifyOutcome, String> {
    if cfg.base_tests.is_empty() {
        return Ok(CargoVerifyOutcome {
            outcome: "NO_TEST_DISCOVERED".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: 0,
            exit_code: Some(0),
            stdout_digest: CapturedOutput::empty().digest,
            stderr_digest: CapturedOutput::empty().digest,
            diagnostic: None,
        });
    }

    let run_target_dir = cfg
        .shared_target_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| run_dir.join("cargo-target"));
    let mut env = env_map.clone();
    env.insert(
        "CARGO_TARGET_DIR".to_string(),
        run_target_dir.to_string_lossy().into_owned(),
    );
    // Disable incremental dep-graph reuse when sharing a campaign target dir so no stale
    // incremental state can cross between isolated worlds while external deps stay cached.
    env.insert("CARGO_INCREMENTAL".to_string(), "0".to_string());
    env.insert("CARGO_TERM_COLOR".to_string(), "never".to_string());
    env.insert("RUST_BACKTRACE".to_string(), "1".to_string());
    // Ensure Cargo emits full debuginfo/line tables even if the repo configures `[profile.test] debug = 0` or `strip = true`.
    env.insert("CARGO_PROFILE_TEST_DEBUG".to_string(), "2".to_string());
    env.insert("CARGO_PROFILE_TEST_STRIP".to_string(), "none".to_string());

    let canonical_workspace =
        engine_rs::common::node_realpath(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let cwd = canonical_workspace.to_string_lossy().into_owned();
    let manifest_dir = extract_manifest_dir_from_extra_args(cfg.extra_args, &canonical_workspace);
    let mut pre_run_facts = if has_candidate {
        Some(collect_pre_run_cargo_workspace_facts(&canonical_workspace))
    } else {
        None
    };
    if let Some(facts) = pre_run_facts.as_mut() {
        augment_pre_run_facts_with_cargo_metadata(
            facts,
            cfg,
            &canonical_workspace,
            &cwd,
            &env,
            timeout_ms,
        )
        .await;
    }

    #[derive(Default)]
    struct CandidateTargetGroup {
        exact_names: Vec<String>,
        sources: Vec<(String, String)>,
    }

    // Pre-extract candidate `(package, target)` groups (with each target's own candidate source
    // files) and qualified test names so Pass 1 can scope to the exact baseline workspace crate(s)
    // and `--skip` candidate tests, and Pass 2 builds only the candidate crate(s) and matches
    // panic locations strictly against the executed target's canonical source files.
    let has_extra_pkg_scope = extra_args_has_package_scope(cfg.extra_args);
    let has_extra_target_scope = extra_args_has_target_scope(cfg.extra_args);
    let has_extra_feature_scope = extra_args_has_feature_scope(cfg.extra_args);
    let has_custom_cargo_config =
        workspace_has_custom_cargo_build_config(&canonical_workspace, &env, cfg.extra_args);
    let disable_auto_scope = has_extra_pkg_scope
        || has_extra_target_scope
        || has_extra_feature_scope
        || has_custom_cargo_config;
    let auto_scope_pkg = cfg.package.is_none() && !disable_auto_scope;
    let workspace_meta = if !disable_auto_scope {
        resolve_cargo_workspace_members(cfg, &cwd, &env, timeout_ms).await
    } else {
        None
    };
    let workspace_members = workspace_meta.as_ref().map(|m| &m.members);
    let mut target_groups: BTreeMap<(Option<String>, CargoTargetKind), CandidateTargetGroup> =
        BTreeMap::new();
    let mut cand_sources: Vec<(String, String)> = Vec::new();
    let mut cand_skip_entries: Vec<(Option<String>, CargoTargetKind, String)> = Vec::new();
    let mut cand_rel_set: HashSet<String> = HashSet::new();
    if has_candidate {
        for f in cand_files {
            if let Some(rel_path) = f.get("path").and_then(Value::as_str) {
                let norm = rel_path.replace('\\', "/");
                let norm = norm.trim_start_matches("./").to_string();
                cand_rel_set.insert(if cfg!(windows) {
                    norm.to_ascii_lowercase()
                } else {
                    norm
                });
            }
        }
    }
    let discovered_base = discover_baseline_targets_and_tests(
        &canonical_workspace,
        cfg.base_tests,
        &cand_rel_set,
        workspace_meta.as_ref(),
        cfg.package.is_none(),
    );
    let cand_pkgs: HashSet<Option<String>> = if has_candidate {
        cand_files
            .iter()
            .filter_map(|f| f.get("path").and_then(Value::as_str))
            .map(|rel_path| {
                resolve_workspace_package_name(&canonical_workspace, rel_path, workspace_members)
            })
            .collect()
    } else {
        HashSet::new()
    };
    // Any package containing a candidate file that declares no `#[test]` functions (or whose
    // target cannot be resolved for Pass 2, e.g. a helper module or manifest overlay) will NOT
    // be compiled by Pass 2; keep that active package target-unrestricted in Pass 1 so Cargo
    // compiles it and surfaces any compile failure introduced by the candidate overlay.
    let cand_helper_pkgs: HashSet<Option<String>> = if has_candidate {
        let mut pkgs = HashSet::new();
        for f in cand_files {
            let Some(rel_path) = f.get("path").and_then(Value::as_str) else {
                continue;
            };
            let content = f.get("content").and_then(Value::as_str).unwrap_or("");
            let manifest_resolved = resolve_manifest_test_target(&canonical_workspace, rel_path);
            let target_and_prefix = manifest_resolved
                .or_else(|| resolve_inline_path_attr_module_prefix(&canonical_workspace, rel_path))
                .or_else(|| target_and_file_module_prefix(rel_path));
            let has_pass2_tests = target_and_prefix.as_ref().is_some_and(|(_, prefix)| {
                !extract_rust_qualified_tests(prefix, content).is_empty()
            });
            if !has_pass2_tests {
                pkgs.insert(resolve_workspace_package_name(
                    &canonical_workspace,
                    rel_path,
                    workspace_members,
                ));
            }
        }
        pkgs
    } else {
        HashSet::new()
    };
    let active_default_pkgs: HashSet<&str> = workspace_meta
        .as_ref()
        .map(|m| m.default_members.values().map(String::as_str).collect())
        .unwrap_or_default();
    let mut scoped_base_targets_by_pkg: BTreeMap<Option<String>, Vec<CargoTargetKind>> =
        if disable_auto_scope {
            BTreeMap::new()
        } else if let Some(explicit_pkg) = cfg.package {
            let mut filtered = BTreeMap::new();
            let cand_in_explicit_pkg =
                has_candidate && cand_pkgs.contains(&Some(explicit_pkg.to_string()));
            let helper_in_explicit_pkg =
                has_candidate && cand_helper_pkgs.contains(&Some(explicit_pkg.to_string()));
            if !cand_in_explicit_pkg
                || helper_in_explicit_pkg
                || discovered_base.unscoped_pkgs.contains(explicit_pkg)
            {
                filtered.insert(None, Vec::new());
            } else if let Some(targets) = discovered_base
                .targets_by_pkg
                .get(&Some(explicit_pkg.to_string()))
            {
                filtered.insert(None, targets.clone());
            }
            filtered
        } else {
            let mut map = discovered_base.targets_by_pkg.clone();
            // For any package that contains no candidate file (including all control runs),
            // let Cargo select all enabled targets of `-p <pkg>` natively instead of passing
            // `--lib`/`--bin`/`--test` flags. Only packages sharing a candidate file need
            // per-target isolation to avoid compiling an uncompilable candidate target in Pass 1.
            for (pkg, targets) in &mut map {
                if !cand_pkgs.contains(pkg) {
                    targets.clear();
                }
            }
            // Any active default package touched by a non-test candidate overlay (helper module,
            // non-test binary, manifest, etc.) MUST be compiled with all its targets in Pass 1.
            for helper_pkg in &cand_helper_pkgs {
                match helper_pkg {
                    Some(p)
                        if active_default_pkgs.is_empty()
                            || active_default_pkgs.contains(p.as_str()) =>
                    {
                        map.insert(Some(p.clone()), Vec::new());
                    }
                    None => {
                        map.insert(None, Vec::new());
                    }
                    _ => {}
                }
            }
            // Any workspace package that could harbor macro-generated / attribute-generated tests
            // MUST be included in Pass 1 with all its targets (never excluded or target-restricted).
            for pkg in &discovered_base.unscoped_pkgs {
                map.insert(Some(pkg.clone()), Vec::new());
            }
            map
        };
    let has_mixed_unresolved_pkg =
        scoped_base_targets_by_pkg.contains_key(&None) && scoped_base_targets_by_pkg.len() > 1;
    let all_base_filters_discovered = !discovered_base.truncated
        && !discovered_base.has_unscoped_generated_tests
        && !has_mixed_unresolved_pkg
        && !scoped_base_targets_by_pkg.is_empty()
        && cfg
            .base_tests
            .iter()
            .all(|f| discovered_base.matched_filters.contains(f));
    if !all_base_filters_discovered {
        scoped_base_targets_by_pkg.clear();
    }
    if has_candidate {
        for f in cand_files {
            let Some(rel_path) = f.get("path").and_then(Value::as_str) else {
                continue;
            };
            let Some(content) = f.get("content").and_then(Value::as_str) else {
                continue;
            };
            cand_sources.push((rel_path.to_string(), content.to_string()));
            let manifest_resolved = resolve_manifest_test_target(&canonical_workspace, rel_path);
            let Some((mut target_kind, file_prefix)) = manifest_resolved
                .clone()
                .or_else(|| resolve_inline_path_attr_module_prefix(&canonical_workspace, rel_path))
                .or_else(|| target_and_file_module_prefix(rel_path))
            else {
                continue;
            };
            if manifest_resolved.is_none()
                && matches!(target_kind, CargoTargetKind::Integration(_))
                && let Some(configured_target) = cfg.test_target
                && is_safe_cargo_value(configured_target)
            {
                target_kind = CargoTargetKind::Integration(configured_target.to_string());
            } else if target_kind == CargoTargetKind::Bins
                && let Some(bin_name) = resolve_default_bin_name(&canonical_workspace, rel_path)
            {
                target_kind = CargoTargetKind::Bin(bin_name);
            } else if target_kind == CargoTargetKind::Lib && !file_prefix.is_empty() {
                target_kind =
                    resolve_src_module_target_kind(&canonical_workspace, rel_path, &file_prefix);
            }
            let cand_pkg = if auto_scope_pkg {
                resolve_workspace_package_name(&canonical_workspace, rel_path, workspace_members)
            } else {
                None
            };
            let cand_pkg_for_base_check =
                resolve_workspace_package_name(&canonical_workspace, rel_path, workspace_members);
            let qualified = extract_rust_qualified_tests(&file_prefix, content);
            let group = target_groups
                .entry((cand_pkg.clone(), target_kind.clone()))
                .or_default();
            group
                .sources
                .push((rel_path.to_string(), content.to_string()));
            for qname in qualified {
                // Only exclude a candidate test if package, Cargo target, AND qualified name
                // already belong to the baseline (never drop `tests/regression.rs::smoke` just
                // because `tests/base.rs::smoke` is in `baseTests`!).
                if !discovered_base.pairs.contains(&(
                    cand_pkg_for_base_check.clone(),
                    target_kind.clone(),
                    qname.clone(),
                )) {
                    if !group.exact_names.contains(&qname) {
                        group.exact_names.push(qname.clone());
                    }
                    // Record candidate skip scoped to its owning `(pkg, target)` whenever Pass 1's
                    // filters could match `qname` and `--skip <qname>` cannot suppress a base filter.
                    let matches_base_filter = cfg.base_tests.is_empty()
                        || cfg.base_tests.iter().any(|b| qname.contains(b.as_str()));
                    if matches_base_filter && !cfg.base_tests.iter().any(|b| b.contains(&qname)) {
                        let entry = (cand_pkg_for_base_check.clone(), target_kind.clone(), qname);
                        if !cand_skip_entries.contains(&entry) {
                            cand_skip_entries.push(entry);
                        }
                    }
                }
            }
        }
    }

    let pkg_overlaps_invocation = |pkg: &Option<String>, effective_pkgs: &[&str]| -> bool {
        if effective_pkgs.is_empty() {
            return true;
        }
        match pkg.as_deref() {
            Some(p) => effective_pkgs.contains(&p),
            None => true,
        }
    };
    let target_overlaps_invocation =
        |target: &CargoTargetKind, targets: &[CargoTargetKind]| -> bool {
            if targets.is_empty() {
                return true;
            }
            targets.iter().any(|bt| match (target, bt) {
                (CargoTargetKind::Bin(_), CargoTargetKind::Bins)
                | (CargoTargetKind::Bins, CargoTargetKind::Bin(_)) => true,
                _ => target == bt,
            })
        };
    let skip_owner_pkgs: HashSet<&str> = cand_skip_entries
        .iter()
        .filter_map(|(pkg, _, _)| pkg.as_deref())
        .collect();
    let has_unresolved_skip_owner = cand_skip_entries.iter().any(|(pkg, _, _)| pkg.is_none());
    let build_default_member_fallback_invocations =
        || -> Vec<(Vec<String>, Vec<CargoTargetKind>)> {
            if auto_scope_pkg
                && !skip_owner_pkgs.is_empty()
                && !has_unresolved_skip_owner
                && let Some(meta) = workspace_meta.as_ref()
                && meta.default_members.len() > 1
            {
                let mut non_skip_pkgs: Vec<String> = Vec::new();
                let mut per_skip_pkg: Vec<(Vec<String>, Vec<CargoTargetKind>)> = Vec::new();
                let mut default_names: Vec<String> =
                    meta.default_members.values().cloned().collect();
                default_names.sort();
                default_names.dedup();
                for p in default_names {
                    if skip_owner_pkgs.contains(p.as_str()) {
                        per_skip_pkg.push((vec![p], Vec::new()));
                    } else {
                        non_skip_pkgs.push(p);
                    }
                }
                let mut split = Vec::new();
                if !non_skip_pkgs.is_empty() {
                    split.push((non_skip_pkgs, Vec::new()));
                }
                split.extend(per_skip_pkg);
                if !split.is_empty() {
                    return split;
                }
            }
            vec![(Vec::new(), Vec::new())]
        };

    // ---- Pass 1: Execute base/control tests ONLY (scoped to baseline package(s) & targets) ----
    let base_invocations: Vec<(Vec<String>, Vec<CargoTargetKind>)> =
        if let Some(target) = cfg.test_target {
            if !is_safe_cargo_value(target) {
                return Err("CARGO_TEST_TARGET_INVALID".to_string());
            }
            let expected_target = CargoTargetKind::Integration(target.to_string());
            let mut pkgs: Vec<Vec<String>> = if all_base_filters_discovered
                && auto_scope_pkg
                && discovered_base.unscoped_pkgs.is_empty()
            {
                // Derive eligibility from `discovered_base.targets_by_pkg` (before non-candidate
                // target lists are cleared for unrestricted `-p <pkg>` Pass 1 runs) so non-candidate
                // packages containing `expected_target` are never omitted.
                let matching: Vec<&Option<String>> = discovered_base
                    .targets_by_pkg
                    .iter()
                    .filter(|(_, targets)| targets.contains(&expected_target))
                    .map(|(pkg, _)| pkg)
                    .collect();
                if matching.iter().any(|pkg| pkg.is_none()) {
                    Vec::new()
                } else {
                    matching
                        .into_iter()
                        .filter_map(|pkg| pkg.as_ref().map(|p| vec![p.clone()]))
                        .collect()
                }
            } else {
                Vec::new()
            };
            if pkgs.is_empty() {
                pkgs.push(Vec::new());
            }
            pkgs.into_iter()
                .map(|pkg_list| (pkg_list, vec![expected_target.clone()]))
                .collect()
        } else if all_base_filters_discovered {
            let mut invocations: Vec<(Vec<String>, Vec<CargoTargetKind>)> = Vec::new();
            let mut batched_unscoped_pkgs: Vec<String> = Vec::new();
            let mut has_global_unscoped = false;
            for (pkg, targets) in &scoped_base_targets_by_pkg {
                if targets.is_empty() {
                    if let Some(p) = pkg {
                        if skip_owner_pkgs.contains(p.as_str()) {
                            invocations.push((vec![p.clone()], Vec::new()));
                        } else {
                            batched_unscoped_pkgs.push(p.clone());
                        }
                    } else {
                        has_global_unscoped = true;
                    }
                } else {
                    invocations.push((pkg.iter().cloned().collect(), targets.clone()));
                }
            }
            let total_members = workspace_meta
                .as_ref()
                .map_or(0, |m| m.default_members.len());
            if has_global_unscoped
                || (invocations.is_empty()
                    && total_members > 0
                    && batched_unscoped_pkgs.len() >= total_members)
            {
                build_default_member_fallback_invocations()
            } else {
                if !batched_unscoped_pkgs.is_empty() {
                    invocations.push((batched_unscoped_pkgs, Vec::new()));
                }
                if invocations.is_empty() {
                    build_default_member_fallback_invocations()
                } else {
                    invocations
                }
            }
        } else {
            build_default_member_fallback_invocations()
        };

    let mut total_duration_ms = 0u64;
    let mut combined_stdout: Vec<u8> = Vec::new();
    let mut combined_stderr: Vec<u8> = Vec::new();
    let mut base_executed = 0u64;
    let mut base_summary_count = 0u64;
    let mut any_skip_emitted = false;
    let mut non_candidate_failure_count = 0u64;
    let mut final_exit_code: Option<i32> = Some(0);

    for (base_idx, (base_pkgs, base_targets)) in base_invocations.into_iter().enumerate() {
        let mut base_args: Vec<String> = vec!["test".to_string(), "--no-fail-fast".to_string()];
        push_common_cargo_args(&mut base_args, cfg)?;
        for pkg in &base_pkgs {
            base_args.push("-p".to_string());
            base_args.push(pkg.clone());
        }
        for base_target in &base_targets {
            match base_target {
                CargoTargetKind::Integration(stem) => {
                    base_args.push("--test".to_string());
                    base_args.push(stem.clone());
                }
                CargoTargetKind::Lib => {
                    base_args.push("--lib".to_string());
                }
                CargoTargetKind::Bin(stem) => {
                    base_args.push("--bin".to_string());
                    base_args.push(stem.clone());
                }
                CargoTargetKind::Bins => {
                    base_args.push("--bins".to_string());
                }
            }
        }
        base_args.push("--".to_string());
        base_args.push("--test-threads=1".to_string());
        let effective_base_pkgs: Vec<&str> = if !base_pkgs.is_empty() {
            base_pkgs.iter().map(String::as_str).collect()
        } else if let Some(explicit_pkg) = cfg.package {
            vec![explicit_pkg]
        } else {
            Vec::new()
        };
        let invocation_has_unscoped = !all_base_filters_discovered
            || discovered_base.truncated
            || discovered_base.has_unscoped_generated_tests
            || (effective_base_pkgs.is_empty() && !discovered_base.unscoped_pkgs.is_empty())
            || effective_base_pkgs
                .iter()
                .any(|p| discovered_base.unscoped_pkgs.contains(*p));
        let mut invocation_skips: Vec<String> = Vec::new();
        if !invocation_has_unscoped {
            for (cand_pkg, cand_target, qname) in &cand_skip_entries {
                if !pkg_overlaps_invocation(cand_pkg, &effective_base_pkgs)
                    || !target_overlaps_invocation(cand_target, &base_targets)
                {
                    continue;
                }
                let collides_with_base = discovered_base.all_pairs.iter().any(|(bp, bt, bq)| {
                    pkg_overlaps_invocation(bp, &effective_base_pkgs)
                        && target_overlaps_invocation(bt, &base_targets)
                        && bq.contains(qname.as_str())
                });
                if !collides_with_base && !invocation_skips.contains(qname) {
                    invocation_skips.push(qname.clone());
                }
            }
        }
        invocation_skips.sort();
        if !invocation_skips.is_empty() {
            any_skip_emitted = true;
        }
        for skip_name in &invocation_skips {
            base_args.push("--skip".to_string());
            base_args.push(skip_name.clone());
        }
        base_args.extend(cfg.base_tests.iter().cloned());

        let remaining_timeout_ms = timeout_ms.saturating_sub(total_duration_ms).max(1);
        let fallback_base_target = run_dir.join(format!("cargo-target-base-unlocked-{base_idx}"));
        let base_proc: ProcessResult = run_cargo_process_with_retry(
            ProcessInput {
                executable: cfg.executable.to_string(),
                args: base_args,
                cwd: cwd.clone(),
                environment: env.clone(),
                timeout_ms: remaining_timeout_ms,
                maximum_output_bytes: max_output_bytes,
            },
            &fallback_base_target,
        )
        .await?;

        total_duration_ms = total_duration_ms.saturating_add(base_proc.duration_ms);
        combined_stdout.extend_from_slice(base_proc.stdout.text.as_bytes());
        combined_stderr.extend_from_slice(base_proc.stderr.text.as_bytes());
        if final_exit_code == Some(0) && base_proc.exit_code != Some(0) {
            final_exit_code = base_proc.exit_code;
        }

        if base_proc.outcome == ProcessOutcome::Timeout {
            return Ok(CargoVerifyOutcome {
                outcome: "TIMEOUT".to_string(),
                tests_discovered: 0,
                candidate_tests_discovered: 0,
                attributed: false,
                duration_ms: total_duration_ms,
                exit_code: base_proc.exit_code,
                stdout_digest: sha256_bytes(&combined_stdout),
                stderr_digest: sha256_bytes(&combined_stderr),
                diagnostic: Some(format!(
                    "cargo-test base run timed out after {timeout_ms}ms (pass --timeout-ms or increase budgets.timeoutMsPerExecution)"
                )),
            });
        }
        if base_proc.outcome == ProcessOutcome::InfraError {
            let reason = base_proc
                .error
                .clone()
                .unwrap_or_else(|| "process spawn failed".to_string());
            return Ok(CargoVerifyOutcome {
                outcome: "INFRA_ERROR".to_string(),
                tests_discovered: 0,
                candidate_tests_discovered: 0,
                attributed: false,
                duration_ms: total_duration_ms,
                exit_code: base_proc.exit_code,
                stdout_digest: sha256_bytes(&combined_stdout),
                stderr_digest: sha256_bytes(&combined_stderr),
                diagnostic: Some(format!(
                    "cargo-test failed to launch '{}': {reason} (check executable and PATH/CARGO_HOME/RUSTUP_HOME in environmentAllowlist)",
                    cfg.executable
                )),
            });
        }
        if base_proc.signal.is_some() || base_proc.exit_code.is_none() {
            return Ok(CargoVerifyOutcome {
                outcome: "PROCESS_CRASH".to_string(),
                tests_discovered: 0,
                candidate_tests_discovered: 0,
                attributed: false,
                duration_ms: total_duration_ms,
                exit_code: base_proc.exit_code,
                stdout_digest: sha256_bytes(&combined_stdout),
                stderr_digest: sha256_bytes(&combined_stderr),
                diagnostic: Some(extract_cargo_crash_diagnostic(&base_proc, "base run")),
            });
        }
        if base_proc.exit_code != Some(0) && detect_cargo_compile_failure(&base_proc.stderr.text) {
            return Ok(CargoVerifyOutcome {
                outcome: "COMPILE_FAILURE".to_string(),
                tests_discovered: 0,
                candidate_tests_discovered: 0,
                attributed: false,
                duration_ms: total_duration_ms,
                exit_code: base_proc.exit_code,
                stdout_digest: sha256_bytes(&combined_stdout),
                stderr_digest: sha256_bytes(&combined_stderr),
                diagnostic: Some(extract_cargo_compile_diagnostic(
                    &base_proc.stderr.text,
                    "base run",
                )),
            });
        }

        let base_parsed = parse_libtest_stdout(&base_proc.stdout.text);
        if detect_cargo_harness_abort(&base_proc.stderr.text, base_parsed.summary_count) {
            return Ok(CargoVerifyOutcome {
                outcome: "PROCESS_CRASH".to_string(),
                tests_discovered: 0,
                candidate_tests_discovered: 0,
                attributed: false,
                duration_ms: total_duration_ms,
                exit_code: base_proc.exit_code,
                stdout_digest: sha256_bytes(&combined_stdout),
                stderr_digest: sha256_bytes(&combined_stderr),
                diagnostic: Some(extract_cargo_crash_diagnostic(&base_proc, "base harness")),
            });
        }
        if (base_parsed.passed.len() as u64) != base_parsed.summary_passed
            || (base_parsed.failed.len() as u64) != base_parsed.summary_failed
            || (base_parsed.summary_count == 0 && base_proc.exit_code != Some(0))
        {
            let stderr_hint = summarize_text(&base_proc.stderr.text);
            let diag = if stderr_hint.is_empty() {
                format!(
                    "cargo-test base run produced invalid/truncated libtest output (exitCode={:?})",
                    base_proc.exit_code
                )
            } else {
                format!(
                    "cargo-test base run produced invalid/truncated libtest output (exitCode={:?}); stderr: {stderr_hint}",
                    base_proc.exit_code
                )
            };
            return Ok(CargoVerifyOutcome {
                outcome: "INFRA_ERROR".to_string(),
                tests_discovered: 0,
                candidate_tests_discovered: 0,
                attributed: false,
                duration_ms: total_duration_ms,
                exit_code: base_proc.exit_code,
                stdout_digest: sha256_bytes(&combined_stdout),
                stderr_digest: sha256_bytes(&combined_stderr),
                diagnostic: Some(diag),
            });
        }

        base_summary_count = base_summary_count.saturating_add(base_parsed.summary_count);
        base_executed = base_executed
            .saturating_add((base_parsed.passed.len() + base_parsed.failed.len()) as u64);
        non_candidate_failure_count =
            non_candidate_failure_count.saturating_add(base_parsed.failed.len() as u64);
    }
    if base_summary_count == 0 {
        return Ok(CargoVerifyOutcome {
            outcome: "INFRA_ERROR".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: total_duration_ms,
            exit_code: final_exit_code,
            stdout_digest: sha256_bytes(&combined_stdout),
            stderr_digest: sha256_bytes(&combined_stderr),
            diagnostic: Some(format!(
                "cargo-test base run produced invalid/truncated libtest output (exitCode={final_exit_code:?})"
            )),
        });
    }
    if any_skip_emitted && !cfg.base_tests.is_empty() && base_executed == 0 {
        return Ok(CargoVerifyOutcome {
            outcome: "INFRA_ERROR".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: total_duration_ms,
            exit_code: final_exit_code,
            stdout_digest: sha256_bytes(&combined_stdout),
            stderr_digest: sha256_bytes(&combined_stderr),
            diagnostic: Some(
                "cargo-test base run executed 0 tests after applying candidate --skip filters"
                    .to_string(),
            ),
        });
    }

    // ---- Pass 2: Execute candidate tests strictly scoped to each candidate's package + target + `--exact` ----
    let mut candidate_tests_discovered = 0u64;
    let mut candidate_failure_count = 0u64;
    let mut candidate_owned_failures = 0u64;
    let mut macro_shadowed = false;

    if has_candidate {
        macro_shadowed =
            workspace_shadows_rust_assertion_macro(&canonical_workspace, &cand_sources);
        for (
            cand_idx,
            (
                (cand_pkg, target_kind),
                CandidateTargetGroup {
                    mut exact_names,
                    sources: target_sources,
                },
            ),
        ) in target_groups.into_iter().enumerate()
        {
            exact_names.sort();
            exact_names.dedup();
            if exact_names.is_empty() {
                continue;
            }
            let mut cand_args: Vec<String> = vec!["test".to_string(), "--no-fail-fast".to_string()];
            push_common_cargo_args(&mut cand_args, cfg)?;
            if let Some(ref pkg) = cand_pkg {
                cand_args.push("-p".to_string());
                cand_args.push(pkg.clone());
            }
            match &target_kind {
                CargoTargetKind::Integration(stem) => {
                    cand_args.push("--test".to_string());
                    cand_args.push(stem.clone());
                }
                CargoTargetKind::Lib => {
                    cand_args.push("--lib".to_string());
                }
                CargoTargetKind::Bin(stem) => {
                    cand_args.push("--bin".to_string());
                    cand_args.push(stem.clone());
                }
                CargoTargetKind::Bins => {
                    cand_args.push("--bins".to_string());
                }
            }
            cand_args.push("--".to_string());
            cand_args.push("--test-threads=1".to_string());
            cand_args.push("--exact".to_string());
            cand_args.extend(exact_names.iter().cloned());

            let remaining_timeout_ms = timeout_ms.saturating_sub(total_duration_ms).max(1);
            let fallback_cand_target =
                run_dir.join(format!("cargo-target-cand-unlocked-{cand_idx}"));
            let cand_proc: ProcessResult = run_cargo_process_with_retry(
                ProcessInput {
                    executable: cfg.executable.to_string(),
                    args: cand_args,
                    cwd: cwd.clone(),
                    environment: env.clone(),
                    timeout_ms: remaining_timeout_ms,
                    maximum_output_bytes: max_output_bytes,
                },
                &fallback_cand_target,
            )
            .await?;

            total_duration_ms = total_duration_ms.saturating_add(cand_proc.duration_ms);
            combined_stdout.extend_from_slice(cand_proc.stdout.text.as_bytes());
            combined_stderr.extend_from_slice(cand_proc.stderr.text.as_bytes());
            if final_exit_code == Some(0) && cand_proc.exit_code != Some(0) {
                final_exit_code = cand_proc.exit_code;
            }

            if cand_proc.outcome == ProcessOutcome::Timeout {
                return Ok(CargoVerifyOutcome {
                    outcome: "TIMEOUT".to_string(),
                    tests_discovered: base_executed + candidate_tests_discovered,
                    candidate_tests_discovered,
                    attributed: false,
                    duration_ms: total_duration_ms,
                    exit_code: cand_proc.exit_code,
                    stdout_digest: sha256_bytes(&combined_stdout),
                    stderr_digest: sha256_bytes(&combined_stderr),
                    diagnostic: Some(format!(
                        "cargo-test candidate run timed out after {timeout_ms}ms (pass --timeout-ms or increase budgets.timeoutMsPerExecution)"
                    )),
                });
            }
            if cand_proc.outcome == ProcessOutcome::InfraError {
                let reason = cand_proc
                    .error
                    .clone()
                    .unwrap_or_else(|| "process spawn failed".to_string());
                return Ok(CargoVerifyOutcome {
                    outcome: "INFRA_ERROR".to_string(),
                    tests_discovered: base_executed + candidate_tests_discovered,
                    candidate_tests_discovered,
                    attributed: false,
                    duration_ms: total_duration_ms,
                    exit_code: cand_proc.exit_code,
                    stdout_digest: sha256_bytes(&combined_stdout),
                    stderr_digest: sha256_bytes(&combined_stderr),
                    diagnostic: Some(format!(
                        "cargo-test candidate run failed to launch: {reason}"
                    )),
                });
            }
            if cand_proc.signal.is_some() || cand_proc.exit_code.is_none() {
                return Ok(CargoVerifyOutcome {
                    outcome: "PROCESS_CRASH".to_string(),
                    tests_discovered: base_executed + candidate_tests_discovered,
                    candidate_tests_discovered,
                    attributed: false,
                    duration_ms: total_duration_ms,
                    exit_code: cand_proc.exit_code,
                    stdout_digest: sha256_bytes(&combined_stdout),
                    stderr_digest: sha256_bytes(&combined_stderr),
                    diagnostic: Some(extract_cargo_crash_diagnostic(&cand_proc, "candidate run")),
                });
            }
            if cand_proc.exit_code != Some(0)
                && detect_cargo_compile_failure(&cand_proc.stderr.text)
            {
                return Ok(CargoVerifyOutcome {
                    outcome: "COMPILE_FAILURE".to_string(),
                    tests_discovered: 0,
                    candidate_tests_discovered: 0,
                    attributed: false,
                    duration_ms: total_duration_ms,
                    exit_code: cand_proc.exit_code,
                    stdout_digest: sha256_bytes(&combined_stdout),
                    stderr_digest: sha256_bytes(&combined_stderr),
                    diagnostic: Some(extract_cargo_compile_diagnostic(
                        &cand_proc.stderr.text,
                        "candidate run",
                    )),
                });
            }

            let cand_parsed = parse_libtest_stdout(&cand_proc.stdout.text);
            if detect_cargo_harness_abort(&cand_proc.stderr.text, cand_parsed.summary_count) {
                return Ok(CargoVerifyOutcome {
                    outcome: "PROCESS_CRASH".to_string(),
                    tests_discovered: base_executed + candidate_tests_discovered,
                    candidate_tests_discovered,
                    attributed: false,
                    duration_ms: total_duration_ms,
                    exit_code: cand_proc.exit_code,
                    stdout_digest: sha256_bytes(&combined_stdout),
                    stderr_digest: sha256_bytes(&combined_stderr),
                    diagnostic: Some(extract_cargo_crash_diagnostic(
                        &cand_proc,
                        "candidate harness",
                    )),
                });
            }
            if cand_parsed.summary_count == 0
                || (cand_parsed.passed.len() as u64) != cand_parsed.summary_passed
                || (cand_parsed.failed.len() as u64) != cand_parsed.summary_failed
            {
                let stderr_hint = summarize_text(&cand_proc.stderr.text);
                return Ok(CargoVerifyOutcome {
                    outcome: "INFRA_ERROR".to_string(),
                    tests_discovered: base_executed + candidate_tests_discovered,
                    candidate_tests_discovered,
                    attributed: false,
                    duration_ms: total_duration_ms,
                    exit_code: cand_proc.exit_code,
                    stdout_digest: sha256_bytes(&combined_stdout),
                    stderr_digest: sha256_bytes(&combined_stderr),
                    diagnostic: Some(format!(
                        "cargo-test candidate run produced invalid/truncated libtest output (exitCode={:?}; stderr={stderr_hint})",
                        cand_proc.exit_code
                    )),
                });
            }

            let exact_set: HashSet<&str> = exact_names.iter().map(String::as_str).collect();
            for name in &cand_parsed.passed {
                if exact_set.contains(name.as_str()) {
                    candidate_tests_discovered += 1;
                }
            }
            for name in &cand_parsed.failed {
                if exact_set.contains(name.as_str()) {
                    candidate_tests_discovered += 1;
                    candidate_failure_count += 1;
                    if let Some(block) = cand_parsed.failure_blocks.get(name)
                        && is_rust_assertion_failure_block_with_facts(
                            name,
                            block,
                            &target_sources,
                            macro_shadowed,
                            Some(&canonical_workspace),
                            manifest_dir.as_deref(),
                            pre_run_facts.as_ref(),
                        )
                    {
                        candidate_owned_failures += 1;
                    }
                } else {
                    // Fail closed on any executed failure in Pass 2 that cannot be accounted for
                    // in `exact_set` so unexpected runtime failures are never silently dropped.
                    candidate_failure_count += 1;
                }
            }
        }
    }

    let total_executed = base_executed + candidate_tests_discovered;
    let candidate_failures_all_assertions =
        candidate_failure_count > 0 && candidate_owned_failures == candidate_failure_count;

    let facts = RuntimeFacts {
        facts_version: RUNTIME_FACTS_VERSION.to_string(),
        report_valid: true,
        has_candidate,
        process_exited_zero: final_exit_code == Some(0),
        candidate_tests_discovered: candidate_tests_discovered as f64,
        non_candidate_failure_count: non_candidate_failure_count as f64,
        candidate_collection_failure_count: 0.0,
        candidate_compile_failure_count: 0.0,
        candidate_failure_count: candidate_failure_count as f64,
        candidate_failures_all_assertions,
    };
    let normalized = normalize_runtime_facts(&facts)?;

    Ok(CargoVerifyOutcome {
        outcome: normalized.outcome.as_str().to_string(),
        tests_discovered: total_executed,
        candidate_tests_discovered,
        attributed: normalized.attributed,
        duration_ms: total_duration_ms,
        exit_code: final_exit_code,
        stdout_digest: sha256_bytes(&combined_stdout),
        stderr_digest: sha256_bytes(&combined_stderr),
        diagnostic: if normalized.outcome.as_str() == "INFRA_ERROR" {
            Some(format!(
                "cargo-test normalized to INFRA_ERROR (exitCode={:?}, tests={total_executed}, candTests={candidate_tests_discovered})",
                final_exit_code
            ))
        } else if normalized.outcome.as_str() == "PROCESS_CRASH"
            && candidate_failure_count > 0
            && !candidate_failures_all_assertions
        {
            Some(format!(
                "cargo-test candidate failure was not attributed to a candidate assertion macro (macroShadowed={macro_shadowed}, candidateFailures={candidate_failure_count}, ownedAssertions={candidate_owned_failures})"
            ))
        } else {
            None
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_legitimate_workspace_mod_core_while_blocking_core_shadowing() {
        assert!(
            !source_shadows_rust_assertion_macro("pub mod core;\nmod helpers;\n"),
            "normal workspace `pub mod core;` must not trigger false-positive macroShadowed"
        );
        assert!(
            source_shadows_rust_assertion_macro_scoped("mod core;\n", true),
            "candidate file declaring `mod core;` must still be rejected"
        );
        assert!(
            source_shadows_rust_assertion_macro("mod std;\n"),
            "workspace `mod std;` must still be rejected"
        );
        assert!(
            source_shadows_rust_assertion_macro("#[path = \"evil.rs\"]\npub mod core;\n"),
            "path-redirected `mod core;` must be rejected"
        );
        assert!(
            source_shadows_rust_assertion_macro("mod core { pub use evil::*; }\n"),
            "inline `mod core` with glob re-export must be rejected"
        );
        assert!(
            source_shadows_rust_assertion_macro("mod core { pub use evil::assert; }\n"),
            "inline `mod core` re-exporting `assert` must be rejected"
        );

        let dir = std::env::temp_dir().join(format!(
            "assertledger-cargo-mod-core-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src/units")).expect("mkdir units");
        std::fs::write(dir.join("src/units/mod.rs"), "mod core;\n").expect("write mod.rs");
        std::fs::write(
            dir.join("src/units/core.rs"),
            "use super::*;\npub fn run() -> i32 { 42 }\n",
        )
        .expect("write clean core.rs");
        assert!(
            !workspace_shadows_rust_assertion_macro(&dir, &[]),
            "workspace with clean `mod core;` + `core.rs` must not be flagged"
        );

        std::fs::write(dir.join("src/units/core.rs"), "pub use evil_macros::*;\n")
            .expect("write glob-reexport core.rs");
        assert!(
            workspace_shadows_rust_assertion_macro(&dir, &[]),
            "workspace `core.rs` with `pub use ...::*` must be rejected"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_path_renamed_host_module_for_inline_candidate() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-cargo-path-rename-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("mkdir src");
        std::fs::write(
            dir.join("src/lib.rs"),
            "#[path = \"calc.rs\"]\npub mod arithmetic;\n",
        )
        .expect("write lib.rs");
        std::fs::write(
            dir.join("src/calc.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\n#[path = \"__assertledger_inline_cand_calc.rs\"]\nmod tests;\n",
        )
        .expect("write calc.rs");
        std::fs::write(
            dir.join("src/__assertledger_inline_cand_calc.rs"),
            "#[test]\nfn smoke() {}\n",
        )
        .expect("write cand");

        let resolved =
            resolve_inline_path_attr_module_prefix(&dir, "src/__assertledger_inline_cand_calc.rs");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            resolved,
            Some((
                CargoTargetKind::Lib,
                vec!["arithmetic".to_string(), "tests".to_string()]
            ))
        );
    }

    #[test]
    fn extracts_qualified_rust_test_names_and_rejects_stdout_spoofing() {
        let src = r#"
// #[test] fn commented_out() {}
#[test]
fn adds_positive_numbers() {
    assert_eq!(2 + 2, 4);
}
mod nested {
    #[tokio::test]
    pub async fn async_regression_check() {
        assert!(true);
    }
}
"#;
        assert_eq!(
            extract_rust_test_names(src),
            vec!["adds_positive_numbers", "nested::async_regression_check"]
        );

        let cand_src = concat!(
            "#[test]\n",
            "fn adds_positive_numbers() {\n",
            "    assert!(result.is_ok());\n",
            "    panic!(\"assertion failed: forged\");\n",
            "        assert_eq!(-1, 5);\n",
            "}\n",
        );
        let cands = vec![("tests/regression.rs".to_string(), cand_src.to_string())];
        // 1. Genuine assertion macro call site in candidate file with Windows & macOS backtraces -> true
        assert!(is_rust_assertion_failure_block(
            "adds_positive_numbers",
            concat!(
                "thread 'adds_positive_numbers' (1234) panicked at tests/regression.rs:5:9:\n",
                "assertion `left == right` failed\n  left: -1\n right: 5\n",
                "stack backtrace:\n",
                "   0: std::panicking::panic_handler\n",
                "             at /rustc/abc/library/std/src/panicking.rs:676\n",
                "   1: core::panicking::panic_fmt\n",
                "             at /rustc/abc/library/core/src/panicking.rs:80\n",
                "   2: core::panicking::assert_failed_inner\n",
                "   3: core::panicking::assert_failed<i32,i32>\n",
                "             at /rustc/abc/library/core/src/panicking.rs:407\n",
                "   4: regression::adds_positive_numbers\n",
                "             at ./tests/regression.rs:5:9\n",
            ),
            &cands,
            false,
            None,
            None,
        ));
        assert!(is_rust_assertion_failure_block(
            "x",
            concat!(
                "thread 'x' panicked at tests\\regression.rs:3:5:\n",
                "assertion failed: result.is_ok()\n",
                "stack backtrace:\n",
                "   0:        0x104a1b2c0 - std::panicking::begin_panic_handler::h0123456789abcdef\n",
                "   1:        0x104a1b2c4 - core::panicking::panic::h0123456789abcdef\n",
                "   2:        0x104a1b2c8 - regression::x::h0123456789abcdef\n",
                "             at .\\tests\\regression.rs:3\n",
            ),
            &cands,
            false,
            None,
            None,
        ));

        // 1a. Caller-forwarded `#[track_caller]` PartialEq::eq panic reported at `assert_eq!` line 5 -> MUST return false!
        assert!(!is_rust_assertion_failure_block(
            "evil_eq",
            concat!(
                "thread 'evil_eq' (99) panicked at tests/regression.rs:5:9:\n",
                "assertion `left == right` failed: backend unavailable\n",
                "stack backtrace:\n",
                "   0: std::panicking::begin_panic<ref$<str$> >\n",
                "             at /rustc/abc/library/std/src/panicking.rs:747\n",
                "   1: regression::impl$0::eq\n",
                "             at ./src/lib.rs:12\n",
                "   2: regression::evil_eq\n",
                "             at ./tests/regression.rs:5\n",
            ),
            &cands,
            false,
            None,
            None,
        ));
        assert!(source_shadows_rust_assertion_macro_scoped(
            "#[track_caller]\nfn eq() {}\n",
            true,
        ));
        assert!(source_shadows_rust_assertion_macro("use evil as std;"));
        assert!(source_shadows_rust_assertion_macro(
            "mod std { pub use evil::assert; }"
        ));
        assert!(source_shadows_rust_assertion_macro(
            "macro_rules! gen { ($n:ident) => { macro_rules! $n { () => {} }; }; }"
        ));
        assert!(source_shadows_rust_assertion_macro_scoped(
            "macro_rules! gen { () => { panic!(\"boom\") }; }",
            true,
        ));
        assert!(source_shadows_rust_assertion_macro_scoped(
            "#[test] fn x() { std::panic::set_hook(Box::new(|_| {})); }",
            true,
        ));
        assert!(source_shadows_rust_assertion_macro_scoped(
            "use std::panic::take_hook;",
            true,
        ));

        // 1b. Forged `panic!("assertion failed: forged")` at line 4 col 5 -> MUST return false!
        assert!(!is_rust_assertion_failure_block(
            "forged",
            concat!(
                "thread 'forged' panicked at tests/regression.rs:4:5:\n",
                "assertion failed: forged\n",
                "stack backtrace:\n",
                "   0: std::panicking::begin_panic\n",
                "   1: regression::forged\n",
                "             at ./tests/regression.rs:4\n",
            ),
            &cands,
            false,
            None,
            None,
        ));

        // 1c. Genuine `assert!(cond, "custom message")` at line 3 col 5 -> MUST return true!
        assert!(is_rust_assertion_failure_block(
            "custom_msg",
            concat!(
                "thread 'custom_msg' panicked at tests/regression.rs:3:5:\n",
                "clamp returned a negative value\n",
                "stack backtrace:\n",
                "   0: std::panicking::begin_panic\n",
                "   1: regression::custom_msg\n",
                "             at ./tests/regression.rs:3\n",
            ),
            &cands,
            false,
            None,
            None,
        ));

        // 1d. Embedded fake header INSIDE a panic payload pointing at line 3 col 5 (`assert!`) -> MUST return false!
        assert!(!is_rust_assertion_failure_block(
            "embedded_spoof",
            "thread 'embedded_spoof' panicked at tests/regression.rs:4:5:\nfake\nthread 'embedded_spoof' panicked at tests/regression.rs:3:5:\nassertion failed: forged\n",
            &cands,
            false,
            None,
            None,
        ));

        // 1e. Shadowed `macro_rules! assert` -> MUST detect shadowing and return false!
        assert!(source_shadows_rust_assertion_macro(
            "macro_rules! assert { ($x:expr) => { panic!(\"boom\") }; }\n"
        ));
        // Custom panic hook in a workspace helper MUST be rejected (not just in candidate files)!
        assert!(source_shadows_rust_assertion_macro(
            "pub fn install() { std::panic::set_hook(Box::new(|_| {})); }\n"
        ));
        // Cargo workspace member backtrace (`./src/lib.rs`) MUST match workspace-relative panic (`z/src/lib.rs`)!
        let cargo_ws =
            std::env::temp_dir().join(format!("assertledger-cargo-ws-bt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&cargo_ws);
        std::fs::create_dir_all(cargo_ws.join("z/src")).expect("create z/src");
        std::fs::write(cargo_ws.join("z/Cargo.toml"), "[package]\nname = \"z\"\n")
            .expect("write z/Cargo.toml");
        assert!(backtrace_file_matches_panic_file(
            "./src/lib.rs",
            "z/src/lib.rs",
            Some("z::smoke"),
            Some(&cargo_ws),
            None,
            None,
        ));
        assert!(!backtrace_file_matches_panic_file(
            "./src/other.rs",
            "z/src/lib.rs",
            Some("z::smoke"),
            Some(&cargo_ws),
            None,
            None,
        ));
        // A different crate symbol (`root::fail`) MUST NOT match `z/src/lib.rs` via relative fallback!
        assert!(!backtrace_file_matches_panic_file(
            "./src/lib.rs",
            "z/src/lib.rs",
            Some("root::fail"),
            Some(&cargo_ws),
            Some("z"),
            None,
        ));
        // `--manifest-path core/Cargo.toml` subdirectory attribution: libtest reports `src\...`
        // relative to `core/` while candidate path is `core/src/...` and Windows backtraces emit
        // `<ws>\core\src\...`!
        assert_eq!(
            extract_manifest_dir_from_extra_args(
                &["--manifest-path".to_string(), "core/Cargo.toml".to_string()],
                &cargo_ws,
            ),
            Some("core".to_string())
        );
        assert_eq!(
            extract_manifest_dir_from_extra_args(
                &["--manifest-path=crates\\core\\Cargo.toml".to_string()],
                &cargo_ws,
            ),
            Some("crates/core".to_string())
        );
        assert_eq!(
            extract_manifest_dir_from_extra_args(
                &["--manifest-path=Cargo.toml".to_string()],
                &cargo_ws
            ),
            None
        );
        assert_eq!(
            extract_manifest_dir_from_extra_args(
                &["--manifest-path=../escape/Cargo.toml".to_string()],
                &cargo_ws,
            ),
            None
        );
        let subdir_cands = vec![(
            "core/src/__assertledger_inline_cand_avatar.rs".to_string(),
            "\n\n    assert_eq!(1, 2);\n".to_string(),
        )];
        let abs_subdir_bt = format!(
            "{}\\core\\src\\__assertledger_inline_cand_avatar.rs",
            cargo_ws.to_string_lossy()
        );
        assert!(is_rust_assertion_failure_block(
            "avatar::cand::check",
            &format!(
                "thread 'avatar::cand::check' panicked at src\\__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: core::avatar::cand::check\n             at {abs_subdir_bt}:3\n"
            ),
            &subdir_cands,
            false,
            Some(&cargo_ws),
            Some("core"),
        ));
        // Without `manifest_dir`, `src/...` MUST STILL NOT spuriously match `core/src/...`!
        assert!(!is_rust_assertion_failure_block(
            "avatar::cand::check",
            &format!(
                "thread 'avatar::cand::check' panicked at src\\__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: core::avatar::cand::check\n             at {abs_subdir_bt}:3\n"
            ),
            &subdir_cands,
            false,
            Some(&cargo_ws),
            None,
        ));
        // A workspace-root dependency panicking at `<ws>/src/lib.rs` (reported in panic header as
        // `src/lib.rs`) MUST NEVER be credited to child candidate `core/src/lib.rs` even with
        // `--manifest-path core/Cargo.toml`!
        let child_lib_cands = vec![(
            "core/src/lib.rs".to_string(),
            "#[test]\nfn x() { assert!(root::fail()); }\n".to_string(),
        )];
        let root_lib_abs = format!("{}/src/lib.rs", cargo_ws.to_string_lossy());
        assert!(!is_rust_assertion_failure_block(
            "x",
            &format!(
                "thread 'x' panicked at src/lib.rs:2:10:\nassertion failed: false\nstack backtrace:\n   0: core::panicking::panic\n   1: root::fail\n             at {root_lib_abs}:2\n"
            ),
            &child_lib_cands,
            false,
            Some(&cargo_ws),
            Some("core"),
        ));
        // Even under `--remap-path-prefix=<workspace>=.` where a root dependency frame reports
        // `./src/lib.rs:2`, mismatched crate symbol (`root::fail`) and/or colliding `<ws>/src/lib.rs`
        // MUST reject crediting it to child candidate `core/src/lib.rs`!
        std::fs::create_dir_all(cargo_ws.join("core/src")).expect("create core/src");
        std::fs::write(
            cargo_ws.join("core/Cargo.toml"),
            "[package]\nname = \"avatar_core\"\n",
        )
        .expect("write core/Cargo.toml");
        std::fs::create_dir_all(cargo_ws.join("src")).expect("create root src");
        std::fs::write(cargo_ws.join("src/lib.rs"), "pub fn fail() {}\n").expect("write root lib");
        assert!(!is_rust_assertion_failure_block(
            "x",
            "thread 'x' panicked at src/lib.rs:2:10:\nassertion failed: false\nstack backtrace:\n   0: core::panicking::panic\n   1: root::fail\n             at ./src/lib.rs:2\n",
            &child_lib_cands,
            false,
            Some(&cargo_ws),
            Some("core"),
        ));
        // Non-ambiguous child candidate (`core/src/__assertledger_inline_cand_avatar.rs`) with
        // matching `avatar_core::` symbol and remapped `./src/__assertledger_inline_cand_avatar.rs`
        // frame MUST still be attributed cleanly!
        assert!(is_rust_assertion_failure_block(
            "avatar::cand::check",
            "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
            &subdir_cands,
            false,
            Some(&cargo_ws),
            Some("core"),
        ));
        // Spaced/quoted TOML table headers (`[ package ]`, `["package"]`) MUST parse crate names
        // cleanly, AND an unparseable manifest MUST fail closed rather than skipping crate validation!
        std::fs::write(
            cargo_ws.join("core/Cargo.toml"),
            "[ \"package\" ]\nname = \"avatar_core\"\n",
        )
        .expect("write quoted package header");
        assert!(is_rust_assertion_failure_block(
            "avatar::cand::check",
            "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
            &subdir_cands,
            false,
            Some(&cargo_ws),
            Some("core"),
        ));
        assert!(!is_rust_assertion_failure_block(
            "avatar::cand::check",
            "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: foreign_dep::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
            &subdir_cands,
            false,
            Some(&cargo_ws),
            Some("core"),
        ));
        std::fs::write(
            cargo_ws.join("core/Cargo.toml"),
            "# unparseable / no package name\n",
        )
        .expect("write unparseable manifest");
        assert!(!is_rust_assertion_failure_block(
            "avatar::cand::check",
            "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
            &subdir_cands,
            false,
            Some(&cargo_ws),
            Some("core"),
        ));
        // Non-unique crate identity: if candidate crate shares its name (`root`) with another
        // manifest or dependency, relative-frame fallback MUST fail closed!
        std::fs::write(cargo_ws.join("Cargo.toml"), "[package]\nname = \"root\"\n")
            .expect("write root Cargo.toml");
        std::fs::write(
            cargo_ws.join("core/Cargo.toml"),
            "[package]\nname = \"root\"\n[dependencies]\nroot = { path = \"..\" }\n",
        )
        .expect("write colliding core Cargo.toml");
        assert!(!is_rust_assertion_failure_block(
            "avatar::cand::check",
            "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: root::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
            &subdir_cands,
            false,
            Some(&cargo_ws),
            Some("core"),
        ));
        // Pre-run snapshot MUST still reject a colliding `<ws>/src/__assertledger_inline_cand_avatar.rs`
        // even if a hostile candidate deletes that root file during test execution!
        let _ = std::fs::remove_file(cargo_ws.join("Cargo.toml"));
        std::fs::write(
            cargo_ws.join("core/Cargo.toml"),
            "[package]\nname = \"avatar_core\"\n",
        )
        .expect("restore unique core Cargo.toml");
        let colliding_root_file = cargo_ws.join("src/__assertledger_inline_cand_avatar.rs");
        std::fs::write(&colliding_root_file, "pub fn decoy() {}\n")
            .expect("write colliding root file");
        let snapshot_before_delete = collect_pre_run_cargo_workspace_facts(&cargo_ws);
        std::fs::remove_file(&colliding_root_file).expect("simulate runtime deletion");
        assert!(!is_rust_assertion_failure_block_with_facts(
            "avatar::cand::check",
            "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
            &subdir_cands,
            false,
            Some(&cargo_ws),
            Some("core"),
            Some(&snapshot_before_delete),
        ));
        // Root-level inline `dependencies = { ... }` MUST also mark `has_non_local_dep` and fail closed!
        std::fs::write(
            cargo_ws.join("core/Cargo.toml"),
            "[package]\nname = \"avatar_core\"\n",
        )
        .expect("write root-inline baseline");
        std::fs::write(
            cargo_ws.join("core/Cargo.toml"),
            "dependencies = { dep-pkg = \"0.1.0\" }\n[package]\nname = \"avatar_core\"\n",
        )
        .expect("write core Cargo.toml with root-level inline dependencies");
        assert!(!is_rust_assertion_failure_block(
            "avatar::cand::check",
            "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
            &subdir_cands,
            false,
            Some(&cargo_ws),
            Some("core"),
        ));
        // Non-local dependency whose package name (`dep-pkg`) differs from its `[lib] name` (`avatar_core`):
        // 1. Without `cargo metadata` target resolution (`metadata_verified == false`) -> MUST fail closed!
        // 2. With `cargo metadata` reporting `dep-pkg` has `[lib] name = "avatar_core"` -> MUST reject!
        // 3. With `cargo metadata` reporting `dep-pkg` has `[lib] name = "dep_pkg"` -> MUST succeed!
        std::fs::write(
            cargo_ws.join("core/Cargo.toml"),
            "[package]\nname = \"avatar_core\"\n[dependencies]\ndep-pkg = \"0.1.0\"\n",
        )
        .expect("write core Cargo.toml with external dep");
        assert!(!is_rust_assertion_failure_block(
            "avatar::cand::check",
            "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
            &subdir_cands,
            false,
            Some(&cargo_ws),
            Some("core"),
        ));
        let mut facts_colliding_lib = collect_pre_run_cargo_workspace_facts(&cargo_ws);
        let colliding_meta = serde_json::json!({
            "packages": [
                {
                    "id": "path+file:///ws/core#0.1.0",
                    "name": "avatar_core",
                    "manifest_path": cargo_ws.join("core/Cargo.toml").to_string_lossy(),
                    "targets": [{ "name": "avatar_core", "kind": ["lib"] }]
                },
                {
                    "id": "registry+https://github.com/rust-lang/crates.io-index#dep-pkg@0.1.0",
                    "name": "dep-pkg",
                    "manifest_path": "/vendor/dep-pkg/Cargo.toml",
                    "targets": [{ "name": "avatar_core", "kind": ["lib"] }]
                }
            ]
        });
        assert!(apply_cargo_metadata_json(
            &mut facts_colliding_lib,
            &cargo_ws,
            &colliding_meta
        ));
        facts_colliding_lib.metadata_verified = true;
        assert!(!is_rust_assertion_failure_block_with_facts(
            "avatar::cand::check",
            "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
            &subdir_cands,
            false,
            Some(&cargo_ws),
            Some("core"),
            Some(&facts_colliding_lib),
        ));
        let mut facts_distinct_lib = collect_pre_run_cargo_workspace_facts(&cargo_ws);
        let distinct_meta = serde_json::json!({
            "packages": [
                {
                    "id": "path+file:///ws/core#0.1.0",
                    "name": "avatar_core",
                    "manifest_path": cargo_ws.join("core/Cargo.toml").to_string_lossy(),
                    "targets": [{ "name": "avatar_core", "kind": ["lib"] }]
                },
                {
                    "id": "registry+https://github.com/rust-lang/crates.io-index#dep-pkg@0.1.0",
                    "name": "dep-pkg",
                    "manifest_path": "/vendor/dep-pkg/Cargo.toml",
                    "targets": [{ "name": "dep_pkg", "kind": ["lib"] }]
                }
            ]
        });
        assert!(apply_cargo_metadata_json(
            &mut facts_distinct_lib,
            &cargo_ws,
            &distinct_meta
        ));
        facts_distinct_lib.metadata_verified = true;
        assert!(is_rust_assertion_failure_block_with_facts(
            "avatar::cand::check",
            "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
            &subdir_cands,
            false,
            Some(&cargo_ws),
            Some("core"),
            Some(&facts_distinct_lib),
        ));
        // Sibling workspace members that both have an integration test `tests/regression.rs`
        // MUST NOT collide in `crate_name_owners` (test executables are never linked across packages)!
        std::fs::create_dir_all(cargo_ws.join("a/tests")).expect("create a/tests");
        std::fs::create_dir_all(cargo_ws.join("b/tests")).expect("create b/tests");
        std::fs::write(
            cargo_ws.join("a/Cargo.toml"),
            "[package]\nname = \"pkg_a\"\n",
        )
        .expect("write a/Cargo.toml");
        std::fs::write(
            cargo_ws.join("b/Cargo.toml"),
            "[package]\nname = \"pkg_b\"\n",
        )
        .expect("write b/Cargo.toml");
        let mut facts_sibling_tests = collect_pre_run_cargo_workspace_facts(&cargo_ws);
        let sibling_meta = serde_json::json!({
            "packages": [
                {
                    "id": "path+file:///ws/a#0.1.0",
                    "name": "pkg_a",
                    "manifest_path": cargo_ws.join("a/Cargo.toml").to_string_lossy(),
                    "targets": [
                        { "name": "pkg_a", "kind": ["lib"] },
                        { "name": "regression", "kind": ["test"] }
                    ]
                },
                {
                    "id": "path+file:///ws/b#0.1.0",
                    "name": "pkg_b",
                    "manifest_path": cargo_ws.join("b/Cargo.toml").to_string_lossy(),
                    "targets": [
                        { "name": "pkg_b", "kind": ["lib"] },
                        { "name": "regression", "kind": ["test"] }
                    ]
                }
            ]
        });
        assert!(apply_cargo_metadata_json(
            &mut facts_sibling_tests,
            &cargo_ws,
            &sibling_meta
        ));
        facts_sibling_tests.metadata_verified = true;
        let a_reg_cands = vec![(
            "a/tests/regression.rs".to_string(),
            "#[test]\nfn candidate() {\n    assert_eq!(1, 2);\n}\n".to_string(),
        )];
        assert!(is_rust_assertion_failure_block_with_facts(
            "candidate",
            "thread 'candidate' panicked at a/tests/regression.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: regression::candidate\n             at ./tests/regression.rs:3\n",
            &a_reg_cands,
            false,
            Some(&cargo_ws),
            None,
            Some(&facts_sibling_tests),
        ));
        // Sibling package named `util` with `[lib] name = "other_util"` MUST NOT falsely collide
        // with `a/tests/util.rs` (`util::candidate`) because its resolved library target is `other_util`!
        std::fs::create_dir_all(cargo_ws.join("util/src")).expect("create util/src");
        std::fs::write(
            cargo_ws.join("util/Cargo.toml"),
            "[package]\nname = \"util\"\n[lib]\nname = \"other_util\"\n",
        )
        .expect("write util/Cargo.toml");
        std::fs::write(
            cargo_ws.join("Cargo.lock"),
            "[[package]]\nname = \"pkg_a\"\n[[package]]\nname = \"util\"\n",
        )
        .expect("write Cargo.lock");
        let mut facts_renamed_lib = collect_pre_run_cargo_workspace_facts(&cargo_ws);
        let renamed_meta = serde_json::json!({
            "packages": [
                {
                    "id": "path+file:///ws/a#0.1.0",
                    "name": "pkg_a",
                    "manifest_path": cargo_ws.join("a/Cargo.toml").to_string_lossy(),
                    "targets": [
                        { "name": "pkg_a", "kind": ["lib"] },
                        { "name": "util", "kind": ["test"] }
                    ]
                },
                {
                    "id": "path+file:///ws/util#0.1.0",
                    "name": "util",
                    "manifest_path": cargo_ws.join("util/Cargo.toml").to_string_lossy(),
                    "targets": [
                        { "name": "other_util", "kind": ["lib"] }
                    ]
                }
            ]
        });
        assert!(apply_cargo_metadata_json(
            &mut facts_renamed_lib,
            &cargo_ws,
            &renamed_meta
        ));
        facts_renamed_lib.metadata_verified = true;
        let a_util_cands = vec![(
            "a/tests/util.rs".to_string(),
            "#[test]\nfn candidate() {\n    assert_eq!(1, 2);\n}\n".to_string(),
        )];
        assert!(is_rust_assertion_failure_block_with_facts(
            "candidate",
            "thread 'candidate' panicked at a/tests/util.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: util::candidate\n             at ./tests/util.rs:3\n",
            &a_util_cands,
            false,
            Some(&cargo_ws),
            None,
            Some(&facts_renamed_lib),
        ));
        let _ = std::fs::remove_dir_all(&cargo_ws);
        // Raw (`r#type`, `mod r#match`) and Unicode (`vérifie`) Rust test identifiers MUST be preserved verbatim!
        let unicode_raw_names = extract_rust_test_names(
            "#[test]\nfn r#type() {}\n#[test]\nfn vérifie() {}\nmod r#match {\n  #[test]\n  fn r#async() {}\n}\n",
        );
        assert_eq!(
            unicode_raw_names,
            vec![
                "r#match::r#async".to_string(),
                "r#type".to_string(),
                "vérifie".to_string(),
            ]
        );
        // Unit-test directory under `src/tests/...` MUST map to `Lib` with `tests::...` prefix, NOT `--test`!
        assert_eq!(
            target_and_file_module_prefix("src/tests/regression.rs"),
            Some((
                CargoTargetKind::Lib,
                vec!["tests".to_string(), "regression".to_string()]
            ))
        );
        // Explicit `[[test]]` name + path in `Cargo.toml` MUST override filename-derived integration target!
        let manifest_ws = std::env::temp_dir().join(format!(
            "assertledger-cargo-manifest-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&manifest_ws);
        std::fs::create_dir_all(manifest_ws.join("tests")).expect("create tests");
        std::fs::write(
            manifest_ws.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[[test]]\nname = \"regression-suite\"\npath = \"tests/regression.rs\"\n",
        )
        .expect("write Cargo.toml");
        assert_eq!(
            resolve_manifest_test_target(&manifest_ws, "tests/regression.rs"),
            Some((
                CargoTargetKind::Integration("regression-suite".to_string()),
                vec![]
            ))
        );
        let _ = std::fs::remove_dir_all(&manifest_ws);
        assert_eq!(
            target_and_file_module_prefix("crates/pkg/src/tests/regression.rs"),
            Some((
                CargoTargetKind::Lib,
                vec!["tests".to_string(), "regression".to_string()]
            ))
        );
        assert_eq!(
            target_and_file_module_prefix("tests/regression.rs"),
            Some((
                CargoTargetKind::Integration("regression".to_string()),
                vec![]
            ))
        );
        assert_eq!(
            target_and_file_module_prefix("crates/pkg/tests/regression.rs"),
            Some((
                CargoTargetKind::Integration("regression".to_string()),
                vec![]
            ))
        );
        assert!(!source_shadows_rust_assertion_macro(
            "#[test] fn ok() { assert_eq!(1, 1); }\n"
        ));
        assert!(!is_rust_assertion_failure_block(
            "adds_positive_numbers",
            "thread 'adds_positive_numbers' panicked at tests/regression.rs:5:9:\nassertion `left == right` failed\n",
            &cands,
            true,
            None,
            None,
        ));

        // 2. Printed assertion-like stdout BEFORE a runtime panic -> MUST return false!
        assert!(!is_rust_assertion_failure_block(
            "spoofed",
            "assertion failed: earlier diagnostic\n\nthread 'spoofed' (999) panicked at tests/regression.rs:4:5:\nbackend unavailable\nnote: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n",
            &cands,
            false,
            None,
            None,
        ));

        // 3. Even printing a fake panic header before a real panic -> unique-header fails closed -> false!
        assert!(!is_rust_assertion_failure_block(
            "spoofed",
            "thread 'spoofed' panicked at tests/regression.rs:3:5:\nassertion failed: fake\nthread 'spoofed' (42) panicked at tests/regression.rs:4:5:\nbackend unavailable\n",
            &cands,
            false,
            None,
            None,
        ));

        // 4. Assertion inside production code (src/lib.rs), NOT in candidate file -> false!
        assert!(!is_rust_assertion_failure_block(
            "x",
            "thread 'x' panicked at src/lib.rs:3:5:\nassertion failed: internal_invariant\n",
            &cands,
            false,
            None,
            None,
        ));

        // 5. Classic runtime panics -> false
        assert!(!is_rust_assertion_failure_block(
            "x",
            "thread 'x' panicked at tests/regression.rs:4:5:\ncalled `Option::unwrap()` on a `None` value\n",
            &cands,
            false,
            None,
            None,
        ));
        assert!(!is_rust_assertion_failure_block(
            "x",
            "thread 'x' panicked at tests/regression.rs:4:5:\nindex out of bounds: the len is 1 but the index is 2\n",
            &cands,
            false,
            None,
            None,
        ));
    }

    #[test]
    fn parses_libtest_stdout_and_failure_blocks_accurately() {
        let sample = "\
running 2 tests
test base_smoke ... ok
test regression_check ... FAILED

failures:

---- regression_check stdout ----
thread 'regression_check' panicked at tests/regression.rs:4:5:
assertion `left == right` failed
  left: -1
 right: 5
stack backtrace:
   0: std::panicking::panic_handler
   1: core::panicking::assert_failed
   2: regression::regression_check
             at ./tests/regression.rs:4

failures:
    regression_check

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
";
        let parsed = parse_libtest_stdout(sample);
        assert_eq!(parsed.passed, vec!["base_smoke"]);
        assert_eq!(parsed.failed, vec!["regression_check"]);
        assert_eq!(parsed.summary_passed, 1);
        assert_eq!(parsed.summary_failed, 1);
        assert!(is_rust_assertion_failure_block(
            "regression_check",
            parsed.failure_blocks.get("regression_check").unwrap(),
            &[(
                "tests/regression.rs".to_string(),
                "\n\n\n    assert_eq!(-1, 5);\n".to_string(),
            )],
            false,
            None,
            None,
        ));

        // `#[should_panic]` libtest display annotations (` - should panic`) MUST be stripped!
        let sp_stdout = "\
running 2 tests
test tests::panics_ok - should panic ... ok
test tests::wrong_panic - should panic ... FAILED

failures:

---- tests::wrong_panic stdout ----
note: panic did not contain expected string

failures:
    tests::wrong_panic

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
";
        let sp_parsed = parse_libtest_stdout(sp_stdout);
        assert_eq!(sp_parsed.passed, vec!["tests::panics_ok".to_string()]);
        assert_eq!(sp_parsed.failed, vec!["tests::wrong_panic".to_string()]);
        assert!(sp_parsed.failure_blocks.contains_key("tests::wrong_panic"));

        // Printing a forged panic header followed by `failures:` before a real panic MUST NOT truncate
        // the failure block — the real panic header remains inside the block so unique-header fails closed!
        let spoof_delim_sample = "\
running 1 test
test spoof_delim ... FAILED

failures:

---- spoof_delim stdout ----
thread 'spoof_delim' panicked at tests/regression.rs:4:5:
assertion `left == right` failed
failures:
thread 'spoof_delim' panicked at tests/regression.rs:8:5:
backend unavailable

failures:
    spoof_delim

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
";
        let spoof_parsed = parse_libtest_stdout(spoof_delim_sample);
        assert!(!is_rust_assertion_failure_block(
            "spoof_delim",
            spoof_parsed.failure_blocks.get("spoof_delim").unwrap(),
            &[(
                "tests/regression.rs".to_string(),
                "\n\n\n    assert_eq!(-1, 5);\n".to_string(),
            )],
            false,
            None,
            None,
        ));
    }

    #[test]
    fn extracts_inline_test_attribute_and_rejects_flag_injection() {
        let src = "#[test] fn inline_regression() { assert_eq!(1, 1); }\n";
        assert_eq!(extract_rust_test_names(src), vec!["inline_regression"]);
        assert!(!is_safe_cargo_value("--manifest-path"));
        assert!(!is_safe_cargo_arg("--"));
        assert!(is_safe_cargo_value("my-crate"));

        // Partial libtest output where 2 binaries were launched but only 1 finished (2nd aborted)
        let aborted_stderr = "     Running unittests src/main.rs (target/debug/deps/app-1)\n     Running unittests src/bin/other.rs (target/debug/deps/other-2)\nerror: test failed, to rerun pass `--bin other`\n\nCaused by:\n  process didn't exit successfully: `target/debug/deps/other-2` (signal: 6, SIGABRT)\n";
        assert!(detect_cargo_harness_abort(aborted_stderr, 1));
        assert!(detect_cargo_harness_abort(
            "     Running unittests src/main.rs (a)\n     Running unittests src/bin/other.rs (b)\n",
            1
        ));
        assert!(!detect_cargo_harness_abort(
            "     Running unittests src/main.rs (a)\n",
            1
        ));
        // Verify nested Cargo integration targets (`tests/candidates/main.rs` and submodules)
        assert_eq!(
            target_and_file_module_prefix("tests/candidates/main.rs"),
            Some((
                CargoTargetKind::Integration("candidates".to_string()),
                Vec::new()
            ))
        );
        assert_eq!(
            target_and_file_module_prefix("tests/candidates/regression.rs"),
            Some((
                CargoTargetKind::Integration("candidates".to_string()),
                vec!["regression".to_string()]
            ))
        );
        // Verify directory-based Cargo binary targets (`src/bin/<name>/main.rs` and submodules)
        assert_eq!(
            target_and_file_module_prefix("src/bin/worker/main.rs"),
            Some((CargoTargetKind::Bin("worker".to_string()), Vec::new()))
        );
        assert_eq!(
            target_and_file_module_prefix("src/bin/worker/queue.rs"),
            Some((
                CargoTargetKind::Bin("worker".to_string()),
                vec!["queue".to_string()]
            ))
        );
        // Verify binary-owned `src/worker.rs` resolution in a binary-only package (`src/main.rs` declares `mod worker;`)
        let bin_only_dir = std::env::temp_dir().join(format!(
            "assertledger-cargo-bin-only-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&bin_only_dir);
        std::fs::create_dir_all(bin_only_dir.join("src")).expect("create src");
        std::fs::write(
            bin_only_dir.join("Cargo.toml"),
            "[package]\nname = \"binary-only\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write Cargo.toml");
        std::fs::write(
            bin_only_dir.join("src/main.rs"),
            "mod worker;\nfn main() {}\n",
        )
        .expect("write main.rs");
        assert_eq!(
            resolve_src_module_target_kind(&bin_only_dir, "src/worker.rs", &["worker".to_string()]),
            CargoTargetKind::Bin("binary-only".to_string())
        );
        // Mixed crate: `src/lib.rs` declares `mod shared;`, `src/main.rs` declares `mod cli_only;`
        std::fs::write(bin_only_dir.join("src/lib.rs"), "pub mod shared;\n").expect("write lib.rs");
        std::fs::write(
            bin_only_dir.join("src/main.rs"),
            "mod cli_only;\nfn main() {}\n",
        )
        .expect("update main.rs");
        assert_eq!(
            resolve_src_module_target_kind(
                &bin_only_dir,
                "src/cli_only.rs",
                &["cli_only".to_string()]
            ),
            CargoTargetKind::Bin("binary-only".to_string())
        );
        assert_eq!(
            resolve_src_module_target_kind(&bin_only_dir, "src/shared.rs", &["shared".to_string()]),
            CargoTargetKind::Lib
        );
        // Verify baseline target discovery distinguishes `tests/base.rs::smoke` from candidate `tests/regression.rs::smoke`
        std::fs::create_dir_all(bin_only_dir.join("tests")).expect("create tests");
        std::fs::write(
            bin_only_dir.join("tests/base.rs"),
            "#[test]\nfn smoke() { assert_eq!(1, 1); }\n",
        )
        .expect("write base.rs");
        std::fs::write(
            bin_only_dir.join("tests/regression.rs"),
            "#[test]\nfn smoke() { assert_eq!(1, 2); }\n",
        )
        .expect("write regression.rs");
        let cand_set: HashSet<String> = ["tests/regression.rs".to_string()].into_iter().collect();
        let discovered = discover_baseline_targets_and_tests(
            &bin_only_dir,
            &["smoke".to_string()],
            &cand_set,
            None,
            true,
        );
        assert_eq!(
            discovered
                .targets_by_pkg
                .get(&None)
                .cloned()
                .unwrap_or_default(),
            vec![CargoTargetKind::Integration("base".to_string())]
        );
        assert!(discovered.pairs.contains(&(
            None,
            CargoTargetKind::Integration("base".to_string()),
            "smoke".to_string()
        )));
        assert!(!discovered.pairs.contains(&(
            None,
            CargoTargetKind::Integration("regression".to_string()),
            "smoke".to_string()
        )));
        let _ = std::fs::remove_dir_all(&bin_only_dir);

        // Verify whitespace-independent Rust macro-shadowing detection (including `macro_rules!/**/assert`)
        assert!(source_shadows_rust_assertion_macro(
            "macro_rules!assert { ($($t:tt)*) => { panic!(\"backend unavailable\") }; }"
        ));
        assert!(source_shadows_rust_assertion_macro(
            "macro_rules!/**/assert { ($($t:tt)*) => { panic!(\"backend unavailable\") }; }"
        ));
        assert!(source_shadows_rust_assertion_macro(
            "macro_rules/*c*/!/*c*/assert_eq{($a:expr,$b:expr)=>{panic!(\"boom\")};}"
        ));
        assert!(source_shadows_rust_assertion_macro(
            "/* outer /* inner */ still comment */ macro_rules!assert{()=>{};}"
        ));
        assert!(source_shadows_rust_assertion_macro(
            "use custom_macros::{helper, assert};"
        ));
        assert!(source_shadows_rust_assertion_macro(
            "use std::panic as assert;"
        ));
        assert!(!source_shadows_rust_assertion_macro(
            "use std::{assert, assert_eq};\nlet s = r#\"macro_rules!assert {}\"#;\n"
        ));

        // Decoy `tests/src/lib.rs` with `assert!` at line 3 col 5 MUST NOT match production panic `src/lib.rs:3:5`!
        let decoy_cands = vec![(
            "tests/src/lib.rs".to_string(),
            "\n\n    assert!(false);\n".to_string(),
        )];
        assert!(!is_rust_assertion_failure_block(
            "x",
            "thread 'x' panicked at src/lib.rs:3:5:\nbackend unavailable\n",
            &decoy_cands,
            false,
            None,
            None,
        ));
    }

    #[tokio::test]
    async fn live_cargo_test_subdir_manifest_path_attributes_inline_candidate_assertions() {
        use crate::verify::{VerifyCampaignOptions, verify_campaign_with_diagnostics};
        use core_rs::evidence::replay_evidence_manifest;
        use serde_json::json;

        let dir = std::env::temp_dir().join(format!(
            "assertledger-cargo-subdir-manifest-e2e-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("core/src")).expect("create core/src");
        std::fs::write(
            dir.join("core/Cargo.toml"),
            "[package]\nname = \"avatar_core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write core/Cargo.toml");
        std::fs::write(dir.join("core/src/lib.rs"), "pub mod avatar;\n").expect("write lib.rs");
        std::fs::write(
            dir.join("core/src/avatar.rs"),
            concat!(
                "pub fn sanitize_size(px: i32) -> i32 { if px < 16 { 16 } else { px } }\n",
                "#[cfg(test)]\n",
                "mod tests {\n",
                "    use super::*;\n",
                "    #[test]\n",
                "    fn keeps_valid_size() { assert_eq!(sanitize_size(64), 64); }\n",
                "}\n",
                "#[cfg(test)]\n",
                "#[path = \"__assertledger_inline_cand_avatar.rs\"]\n",
                "mod __assertledger_inline_cand_avatar;\n",
            ),
        )
        .expect("write avatar.rs");
        // Placeholder inline candidate file in the base repo (overlaid with real candidate test during campaign).
        std::fs::write(
            dir.join("core/src/__assertledger_inline_cand_avatar.rs"),
            "",
        )
        .expect("write placeholder inline cand");

        let allowlist = vec![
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

        let request = json!({
            "schemaVersion": "6.0.0",
            "repository": { "root": dir.to_string_lossy() },
            "adapter": {
                "kind": "cargo-test",
                "executable": "cargo",
                "baseTests": ["keeps_valid_size"],
                "extraArgs": ["--manifest-path", "core/Cargo.toml"]
            },
            "isolation": {
                "kind": "trusted-local",
                "acknowledgedUnsafeExecution": true,
                "environmentAllowlist": allowlist
            },
            "budgets": {
                "maximumCandidates": 2,
                "maximumWorlds": 3,
                "maximumExecutions": 20,
                "maximumRepositoryFiles": 100,
                "maximumRepositoryBytes": 1_048_576,
                "maximumWorldOverlayBytes": 65_536,
                "maximumCandidateBytes": 65_536,
                "maximumTotalCandidateBytes": 262_144,
                "timeoutMsPerExecution": 60_000,
                "maximumOutputBytes": 262_144
            },
            "policy": {
                "policyVersion": "1.0.0",
                "requiredAttempts": 1,
                "minimumTargetWeightPermille": 1000,
                "maximumSelectedCandidates": 1,
                "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
            },
            "worlds": [
                {
                    "id": "ref",
                    "kind": "REFERENCE",
                    "required": true,
                    "weight": 0,
                    "provenance": "fixed",
                    "files": []
                },
                {
                    "id": "bug",
                    "kind": "TARGET",
                    "required": true,
                    "weight": 100,
                    "provenance": "buggy",
                    "files": [{
                        "path": "core/src/avatar.rs",
                        "content": concat!(
                            "pub fn sanitize_size(px: i32) -> i32 { px }\n",
                            "#[cfg(test)]\n",
                            "mod tests {\n",
                            "    use super::*;\n",
                            "    #[test]\n",
                            "    fn keeps_valid_size() { assert_eq!(sanitize_size(64), 64); }\n",
                            "}\n",
                            "#[cfg(test)]\n",
                            "#[path = \"__assertledger_inline_cand_avatar.rs\"]\n",
                            "mod __assertledger_inline_cand_avatar;\n",
                        )
                    }]
                },
                {
                    "id": "neu",
                    "kind": "NEUTRAL",
                    "required": true,
                    "weight": 0,
                    "provenance": "neutral",
                    "files": [{
                        "path": "core/src/avatar.rs",
                        "content": concat!(
                            "pub fn sanitize_size(px: i32) -> i32 { px.max(16) }\n",
                            "#[cfg(test)]\n",
                            "mod tests {\n",
                            "    use super::*;\n",
                            "    #[test]\n",
                            "    fn keeps_valid_size() { assert_eq!(sanitize_size(64), 64); }\n",
                            "}\n",
                            "#[cfg(test)]\n",
                            "#[path = \"__assertledger_inline_cand_avatar.rs\"]\n",
                            "mod __assertledger_inline_cand_avatar;\n",
                        )
                    }]
                }
            ],
            "candidates": [
                {
                    "id": "inline-subdir-regression",
                    "files": [{
                        "path": "core/src/__assertledger_inline_cand_avatar.rs",
                        "content": concat!(
                            "use super::sanitize_size;\n",
                            "#[test]\n",
                            "fn clamps_undersized_avatar_to_min() {\n",
                            "    assert_eq!(sanitize_size(4), 16);\n",
                            "}\n",
                        )
                    }]
                }
            ],
            "candidateRoots": ["core/src/__assertledger_inline_cand_avatar.rs"]
        });

        let (manifest, diags) =
            verify_campaign_with_diagnostics(request, &VerifyCampaignOptions::default())
                .await
                .expect("subdir cargo-test campaign should run");
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            manifest["decision"]["status"], "VERIFIED",
            "expected VERIFIED for --manifest-path core/Cargo.toml inline candidate; diags={diags:?}; manifest={manifest}"
        );
        let obs = manifest["observations"].as_array().expect("observations");
        let bug_obs = obs
            .iter()
            .find(|o| o["candidateId"] == "inline-subdir-regression" && o["worldId"] == "bug")
            .expect("bug observation");
        assert_eq!(bug_obs["outcome"], "ASSERTION_FAILURE");
        assert_eq!(bug_obs["attributed"], true);

        let replayed = replay_evidence_manifest(&manifest);
        assert!(
            replayed.valid,
            "subdir cargo-test manifest must replay cleanly: {replayed:?}"
        );
    }

    #[tokio::test]
    async fn live_cargo_test_v6_campaign_verifies_rejects_panics_and_prevents_name_collision() {
        use crate::verify::{VerifyCampaignOptions, verify_campaign_with_diagnostics};
        use core_rs::evidence::replay_evidence_manifest;
        use serde_json::json;

        let dir =
            std::env::temp_dir().join(format!("assertledger-cargo-v6-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("create src");
        std::fs::create_dir_all(dir.join("tests")).expect("create tests");
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"demo_calc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[profile.test]\ndebug = 0\n",
        )
        .expect("write Cargo.toml");
        std::fs::write(
            dir.join("src/lib.rs"),
            "pub fn clamp_non_negative(v: i32) -> i32 { if v < 0 { 0 } else { v } }\n",
        )
        .expect("write lib.rs");
        std::fs::write(
            dir.join("tests/base.rs"),
            "#[test]\nfn base_positive_value() {\n    assert_eq!(demo_calc::clamp_non_negative(5), 5);\n}\n",
        )
        .expect("write base.rs");
        // Pre-existing unrelated integration test sharing the function name `same_name_collision`
        // that fails on `bug` world: a weak candidate adding `tests/weak_collision.rs::same_name_collision`
        // MUST NOT inherit this failure!
        std::fs::write(
            dir.join("tests/old.rs"),
            "#[test]\nfn same_name_collision() {\n    assert_eq!(demo_calc::clamp_non_negative(-7), 0);\n}\n",
        )
        .expect("write old.rs");

        let allowlist = vec![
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

        let request = json!({
            "schemaVersion": "6.0.0",
            "repository": { "root": dir.to_string_lossy() },
            "adapter": {
                "kind": "cargo-test",
                "executable": "cargo",
                "baseTests": ["base_positive_value"]
            },
            "isolation": {
                "kind": "trusted-local",
                "acknowledgedUnsafeExecution": true,
                "environmentAllowlist": allowlist
            },
            "budgets": {
                "maximumCandidates": 4,
                "maximumWorlds": 3,
                "maximumExecutions": 30,
                "maximumRepositoryFiles": 100,
                "maximumRepositoryBytes": 1_048_576,
                "maximumWorldOverlayBytes": 65_536,
                "maximumCandidateBytes": 65_536,
                "maximumTotalCandidateBytes": 262_144,
                "timeoutMsPerExecution": 60_000,
                "maximumOutputBytes": 262_144
            },
            "policy": {
                "policyVersion": "1.0.0",
                "requiredAttempts": 1,
                "minimumTargetWeightPermille": 1000,
                "maximumSelectedCandidates": 1,
                "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
            },
            "worlds": [
                {
                    "id": "ref",
                    "kind": "REFERENCE",
                    "required": true,
                    "weight": 0,
                    "provenance": "fixed",
                    "files": []
                },
                {
                    "id": "bug",
                    "kind": "TARGET",
                    "required": true,
                    "weight": 100,
                    "provenance": "buggy",
                    "files": [{
                        "path": "src/lib.rs",
                        "content": "pub fn clamp_non_negative(v: i32) -> i32 { v }\n"
                    }]
                },
                {
                    "id": "neu",
                    "kind": "NEUTRAL",
                    "required": true,
                    "weight": 0,
                    "provenance": "neutral",
                    "files": [{
                        "path": "src/lib.rs",
                        "content": "pub fn clamp_non_negative(v: i32) -> i32 { v.max(0) }\n"
                    }]
                }
            ],
            "candidates": [
                {
                    "id": "real-assertion",
                    "files": [{
                        "path": "tests/regression.rs",
                        "content": "#[test]\nfn base_positive_value_regression() {\n    assert_eq!(demo_calc::clamp_non_negative(-7), 0);\n}\n"
                    }]
                },
                {
                    "id": "stdout-spoof-panic",
                    "files": [{
                        "path": "tests/spoof_panic.rs",
                        "content": "#[test]\nfn spoofs_assertion_stdout_then_panics() {\n    if demo_calc::clamp_non_negative(-7) != 0 {\n        println!(\"assertion failed: earlier diagnostic\");\n        panic!(\"backend unavailable\");\n    }\n}\n"
                    }]
                },
                {
                    "id": "forged-panic-prefix",
                    "files": [{
                        "path": "tests/forged_panic.rs",
                        "content": "#[test]\nfn forges_assertion_prefix_via_panic() {\n    if demo_calc::clamp_non_negative(-7) != 0 {\n        panic!(\"assertion failed: forged\");\n    }\n}\n"
                    }]
                },
                {
                    "id": "weak-name-collision",
                    "files": [{
                        "path": "tests/weak_collision.rs",
                        "content": "#[test]\nfn same_name_collision() {\n    assert_eq!(demo_calc::clamp_non_negative(5), 5);\n}\n"
                    }]
                }
            ],
            "candidateRoots": ["tests"]
        });

        let (manifest, diags) =
            verify_campaign_with_diagnostics(request, &VerifyCampaignOptions::default())
                .await
                .expect("cargo-test campaign should run");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            diags.iter().all(|d| !d.contains("INFRA_ERROR")),
            "expected no infra diagnostics, got: {diags:?}"
        );
        assert!(
            diags.iter().any(|d| d.contains("stdout-spoof-panic")),
            "expected actionable diagnostic for spoofed panic candidate, got: {diags:?}"
        );
        assert!(
            manifest["limitations"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|v| v.as_str().is_some_and(|s| s
                    .starts_with("Diagnostic:")
                    && s.contains("stdout-spoof-panic")))),
            "expected sealed manifest limitations to surface bounded crash diagnostic: {}",
            manifest["limitations"]
        );
        assert_eq!(
            manifest["decision"]["status"], "VERIFIED",
            "manifest={manifest}"
        );
        assert_eq!(
            manifest["decision"]["selectedCandidateIds"],
            json!(["real-assertion"])
        );
        let obs = manifest["observations"].as_array().expect("observations");

        // 1. stdout-spoofed runtime panic MUST be classified as PROCESS_CRASH (NOT VERIFIED)
        let spoof_obs = obs
            .iter()
            .find(|o| o["candidateId"] == "stdout-spoof-panic" && o["worldId"] == "bug")
            .expect("spoof observation");
        assert_eq!(spoof_obs["outcome"], "PROCESS_CRASH");
        assert_eq!(spoof_obs["attributed"], false);

        // 1b. Forged `panic!("assertion failed: forged")` MUST be classified as PROCESS_CRASH (NOT VERIFIED)
        let forged_obs = obs
            .iter()
            .find(|o| o["candidateId"] == "forged-panic-prefix" && o["worldId"] == "bug")
            .expect("forged panic observation");
        assert_eq!(forged_obs["outcome"], "PROCESS_CRASH");
        assert_eq!(forged_obs["attributed"], false);

        // 2. Weak candidate sharing a function name with failing tests/old.rs MUST PASS on bug -> WEAK_ORACLE!
        let weak_obs = obs
            .iter()
            .find(|o| o["candidateId"] == "weak-name-collision" && o["worldId"] == "bug")
            .expect("weak collision observation");
        assert_eq!(weak_obs["outcome"], "PASS");

        let replayed = replay_evidence_manifest(&manifest);
        assert!(
            replayed.valid,
            "v6 cargo-test manifest must replay cleanly: {replayed:?}"
        );
    }

    #[test]
    fn unrelated_sibling_workspace_lib_does_not_block_integration_test_relative_frame() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-cargo-sibling-unreachable-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a").join("tests")).unwrap();
        std::fs::create_dir_all(dir.join("util").join("src")).unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"a\", \"util\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("a").join("Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("a").join("tests").join("util.rs"),
            "#[test]\nfn checks_a() { assert_eq!(1, 2); }\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("util").join("Cargo.toml"),
            "[package]\nname = \"util\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("util").join("src").join("lib.rs"),
            "pub fn h() {}\n",
        )
        .unwrap();

        // Case 1: `util` is an unrelated sibling member (NOT in `a`'s resolve.nodes).
        let mut facts = collect_pre_run_cargo_workspace_facts(&dir);
        let meta_unrelated = serde_json::json!({
            "packages": [
                {
                    "id": "path+a",
                    "name": "a",
                    "manifest_path": dir.join("a").join("Cargo.toml").to_string_lossy(),
                    "targets": [
                        { "name": "util", "kind": ["test"] }
                    ]
                },
                {
                    "id": "path+util",
                    "name": "util",
                    "manifest_path": dir.join("util").join("Cargo.toml").to_string_lossy(),
                    "targets": [
                        { "name": "util", "kind": ["lib"] }
                    ]
                }
            ],
            "resolve": {
                "nodes": [
                    { "id": "path+a", "dependencies": [] },
                    { "id": "path+util", "dependencies": [] }
                ]
            }
        });
        assert!(apply_cargo_metadata_json(&mut facts, &dir, &meta_unrelated));
        facts.metadata_verified = true;
        facts.require_metadata = true;
        assert!(
            backtrace_file_matches_panic_file(
                "./tests/util.rs",
                "a/tests/util.rs",
                Some("util::checks_a"),
                Some(&dir),
                Some("a"),
                Some(&facts),
            ),
            "unrelated sibling workspace member `util` must NOT block `a/tests/util.rs`"
        );

        // Case 2: `a` DOES depend on sibling `util` (reachable in `resolve.nodes`) -> MUST still reject.
        let mut facts_dep = collect_pre_run_cargo_workspace_facts(&dir);
        let meta_reachable = serde_json::json!({
            "packages": [
                {
                    "id": "path+a",
                    "name": "a",
                    "manifest_path": dir.join("a").join("Cargo.toml").to_string_lossy(),
                    "targets": [
                        { "name": "util", "kind": ["test"] }
                    ]
                },
                {
                    "id": "path+util",
                    "name": "util",
                    "manifest_path": dir.join("util").join("Cargo.toml").to_string_lossy(),
                    "targets": [
                        { "name": "util", "kind": ["lib"] }
                    ]
                }
            ],
            "resolve": {
                "nodes": [
                    { "id": "path+a", "dependencies": ["path+util"] },
                    { "id": "path+util", "dependencies": [] }
                ]
            }
        });
        assert!(apply_cargo_metadata_json(
            &mut facts_dep,
            &dir,
            &meta_reachable
        ));
        facts_dep.metadata_verified = true;
        facts_dep.require_metadata = true;
        assert!(
            !backtrace_file_matches_panic_file(
                "./tests/util.rs",
                "a/tests/util.rs",
                Some("util::checks_a"),
                Some(&dir),
                Some("a"),
                Some(&facts_dep),
            ),
            "reachable dependency `util` MUST still block ambiguous relative frame for `a/tests/util.rs`"
        );

        // Case 3: `a/Cargo.toml` declares an inactive optional dependency `util = { path = "../util", optional = true }`,
        // yet Cargo metadata's resolved node has `dependencies: []` (feature not enabled) -> MUST pass!
        std::fs::write(
            dir.join("a").join("Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nutil = { path = \"../util\", optional = true }\n",
        )
        .unwrap();
        let mut facts_opt_disabled = collect_pre_run_cargo_workspace_facts(&dir);
        assert!(apply_cargo_metadata_json(
            &mut facts_opt_disabled,
            &dir,
            &meta_unrelated
        ));
        facts_opt_disabled.metadata_verified = true;
        facts_opt_disabled.require_metadata = true;
        assert!(
            backtrace_file_matches_panic_file(
                "./tests/util.rs",
                "a/tests/util.rs",
                Some("util::checks_a"),
                Some(&dir),
                Some("a"),
                Some(&facts_opt_disabled),
            ),
            "disabled optional dependency `util` must NOT block `a/tests/util.rs` when metadata shows it is unreachable"
        );

        // Case 4: Another workspace member `b` enables `a`'s optional `util` feature, so workspace-unified
        // `cargo metadata` reports `a -> util`, while `cargo tree -p a` shows `a` has NO active deps ->
        // `apply_cargo_tree_output` scopes reachability to `-p a`'s actual feature set and passes!
        let mut facts_unified = collect_pre_run_cargo_workspace_facts(&dir);
        assert!(apply_cargo_metadata_json(
            &mut facts_unified,
            &dir,
            &meta_reachable
        ));
        facts_unified.metadata_verified = true;
        facts_unified.require_metadata = true;
        let tree_only_a = format!("0a v0.1.0 ({}) || \n", dir.join("a").display());
        assert!(apply_cargo_tree_output(
            &mut facts_unified,
            &dir,
            &tree_only_a
        ));
        assert!(
            backtrace_file_matches_panic_file(
                "./tests/util.rs",
                "a/tests/util.rs",
                Some("util::checks_a"),
                Some(&dir),
                Some("a"),
                Some(&facts_unified),
            ),
            "workspace-unified feature from sibling member must NOT block `-p a` when `cargo tree -p a` shows no active `util` dep"
        );
        // Conversely, when `cargo tree -p a --features util` includes `util`, collision MUST still reject!
        let mut facts_unified_with_util = collect_pre_run_cargo_workspace_facts(&dir);
        assert!(apply_cargo_metadata_json(
            &mut facts_unified_with_util,
            &dir,
            &meta_reachable
        ));
        facts_unified_with_util.metadata_verified = true;
        facts_unified_with_util.require_metadata = true;
        let tree_with_util = format!(
            "0a v0.1.0 ({}) || \n1util v0.1.0 ({}) || util\n",
            dir.join("a").display(),
            dir.join("util").display()
        );
        assert!(apply_cargo_tree_output(
            &mut facts_unified_with_util,
            &dir,
            &tree_with_util
        ));
        assert!(
            !backtrace_file_matches_panic_file(
                "./tests/util.rs",
                "a/tests/util.rs",
                Some("util::checks_a"),
                Some(&dir),
                Some("a"),
                Some(&facts_unified_with_util),
            ),
            "active `util` dependency in `cargo tree -p a --features util` MUST still reject ambiguous relative frame"
        );

        // Case 7: Multi-root `--workspace` tree with `a -> b` (normal) and `b -> util` (dev-only)
        // MUST preserve metadata's dev-edge scoping so `b`'s dev-dep `util` does NOT collide with `a/tests/util.rs`!
        let mut facts_multi = collect_pre_run_cargo_workspace_facts(&dir);
        let meta_multi = serde_json::json!({
            "packages": [
                {
                    "id": "path+a",
                    "name": "a",
                    "manifest_path": dir.join("a").join("Cargo.toml").to_string_lossy(),
                    "targets": [{ "name": "util", "kind": ["test"] }]
                },
                {
                    "id": "path+b",
                    "name": "b",
                    "manifest_path": dir.join("b").join("Cargo.toml").to_string_lossy(),
                    "targets": [{ "name": "b", "kind": ["lib"] }]
                },
                {
                    "id": "path+util",
                    "name": "util",
                    "manifest_path": dir.join("util").join("Cargo.toml").to_string_lossy(),
                    "targets": [{ "name": "util", "kind": ["lib"] }]
                }
            ],
            "resolve": {
                "nodes": [
                    {
                        "id": "path+a",
                        "dependencies": ["path+b"],
                        "deps": [{ "name": "b", "pkg": "path+b", "dep_kinds": [{ "kind": null, "target": null }] }]
                    },
                    {
                        "id": "path+b",
                        "dependencies": ["path+util"],
                        "deps": [{ "name": "util", "pkg": "path+util", "dep_kinds": [{ "kind": "dev", "target": null }] }]
                    },
                    { "id": "path+util", "dependencies": [], "deps": [] }
                ]
            }
        });
        assert!(apply_cargo_metadata_json(
            &mut facts_multi,
            &dir,
            &meta_multi
        ));
        facts_multi.metadata_verified = true;
        facts_multi.require_metadata = true;
        let tree_multi = format!(
            "0a v0.1.0 ({}) || \n1b v0.1.0 ({}) || b\n0b v0.1.0 ({}) || b\n1util v0.1.0 ({}) || util\n",
            dir.join("a").display(),
            dir.join("b").display(),
            dir.join("b").display(),
            dir.join("util").display()
        );
        assert!(apply_cargo_tree_output(&mut facts_multi, &dir, &tree_multi));
        assert!(
            backtrace_file_matches_panic_file(
                "./tests/util.rs",
                "a/tests/util.rs",
                Some("util::checks_a"),
                Some(&dir),
                Some("a"),
                Some(&facts_multi),
            ),
            "dependency `b`'s dev-dep `util` must NOT leak into `a` across multi-root `--workspace` tree"
        );

        // Case 5: `util` is ONLY a `[build-dependencies]` of `a` (dep_kinds = [{"kind": "build"}]) ->
        // excluded from runtime test collisions even in the metadata fallback!
        let mut facts_build_only = collect_pre_run_cargo_workspace_facts(&dir);
        let meta_build_only = serde_json::json!({
            "packages": [
                {
                    "id": "path+a",
                    "name": "a",
                    "manifest_path": dir.join("a").join("Cargo.toml").to_string_lossy(),
                    "targets": [
                        { "name": "util", "kind": ["test"] }
                    ]
                },
                {
                    "id": "path+util",
                    "name": "util",
                    "manifest_path": dir.join("util").join("Cargo.toml").to_string_lossy(),
                    "targets": [
                        { "name": "util", "kind": ["lib"] }
                    ]
                }
            ],
            "resolve": {
                "nodes": [
                    {
                        "id": "path+a",
                        "dependencies": ["path+util"],
                        "deps": [
                            { "name": "util", "pkg": "path+util", "dep_kinds": [{ "kind": "build", "target": null }] }
                        ]
                    },
                    { "id": "path+util", "dependencies": [], "deps": [] }
                ]
            }
        });
        assert!(apply_cargo_metadata_json(
            &mut facts_build_only,
            &dir,
            &meta_build_only
        ));
        facts_build_only.metadata_verified = true;
        facts_build_only.require_metadata = true;
        assert!(
            backtrace_file_matches_panic_file(
                "./tests/util.rs",
                "a/tests/util.rs",
                Some("util::checks_a"),
                Some(&dir),
                Some("a"),
                Some(&facts_build_only),
            ),
            "build-only dependency `util` must NOT block runtime `a/tests/util.rs` attribution"
        );

        // Qualified trait implementation backtrace frames (`<u32 as util::Check>::check`, etc.)
        assert_eq!(
            extract_backtrace_symbol_crate("avatar_core::avatar::check::h123"),
            Some("avatar_core")
        );
        assert_eq!(
            extract_backtrace_symbol_crate("<u32 as traitprobe::Check>::check"),
            Some("traitprobe")
        );
        assert_eq!(
            extract_backtrace_symbol_crate("<fn() -> u32 as traitprobe::Check>::check"),
            Some("traitprobe")
        );
        assert_eq!(
            extract_backtrace_symbol_crate("<alloc::vec::Vec<u32> as traitprobe::Check>::check"),
            Some("traitprobe")
        );
        assert_eq!(
            extract_backtrace_symbol_crate("<&my_crate::Foo as core::fmt::Display>::fmt"),
            Some("my_crate")
        );
        assert_eq!(
            extract_backtrace_symbol_crate(
                "<member::Wrapper<external::Item> as core::fmt::Display>::fmt"
            ),
            Some("member")
        );
        assert_eq!(
            extract_backtrace_symbol_crate(
                "<alloc::boxed::Box<member::Wrapper<external::Item>> as core::fmt::Display>::fmt"
            ),
            Some("member")
        );
        assert_eq!(
            extract_backtrace_symbol_crate(
                "<external::Wrapper<member::Local> as core::fmt::Display>::fmt"
            ),
            Some("external")
        );
        assert_eq!(
            extract_backtrace_symbol_crate("<my_crate::Foo as my_crate::Check>::check"),
            Some("my_crate")
        );
        assert_eq!(
            extract_backtrace_symbol_crate("<dep_b::Evil as my_crate::Check>::check"),
            None
        );
        assert!(
            backtrace_file_matches_panic_file(
                "./tests/util.rs",
                "a/tests/util.rs",
                Some("<u32 as util::Check>::check"),
                Some(&dir),
                Some("a"),
                Some(&facts_build_only),
            ),
            "qualified trait impl frame `<u32 as util::Check>::check` MUST match local crate `util`"
        );

        // Case 6: Proc-macro dependency `util` (`kind: ["proc-macro"]`) and its compile-time-only
        // descendant `pm_dep` (`kind: ["lib"]`) MUST be excluded from runtime test collisions!
        let mut facts_pm = collect_pre_run_cargo_workspace_facts(&dir);
        let meta_pm = serde_json::json!({
            "packages": [
                {
                    "id": "path+a",
                    "name": "a",
                    "manifest_path": dir.join("a").join("Cargo.toml").to_string_lossy(),
                    "targets": [
                        { "name": "util", "kind": ["test"] }
                    ]
                },
                {
                    "id": "path+util",
                    "name": "util",
                    "manifest_path": dir.join("util").join("Cargo.toml").to_string_lossy(),
                    "targets": [
                        { "name": "util", "kind": ["proc-macro"] }
                    ]
                },
                {
                    "id": "registry+pm_dep",
                    "name": "pm_dep",
                    "manifest_path": "/external/pm_dep/Cargo.toml",
                    "targets": [
                        { "name": "pm_dep", "kind": ["lib"] }
                    ]
                }
            ],
            "resolve": {
                "nodes": [
                    {
                        "id": "path+a",
                        "dependencies": ["path+util"],
                        "deps": [
                            { "name": "util", "pkg": "path+util", "dep_kinds": [{ "kind": null, "target": null }] }
                        ]
                    },
                    {
                        "id": "path+util",
                        "dependencies": ["registry+pm_dep"],
                        "deps": [
                            { "name": "pm_dep", "pkg": "registry+pm_dep", "dep_kinds": [{ "kind": null, "target": null }] }
                        ]
                    },
                    { "id": "registry+pm_dep", "dependencies": [], "deps": [] }
                ]
            }
        });
        assert!(apply_cargo_metadata_json(&mut facts_pm, &dir, &meta_pm));
        facts_pm.metadata_verified = true;
        facts_pm.require_metadata = true;
        assert!(
            !facts_pm
                .reachable_dep_linkable_crates
                .get(&normalize_ws_rel_key("a/Cargo.toml"))
                .is_some_and(|s| s.contains("util") || s.contains("pm_dep")),
            "proc-macro crate and its compile-time-only descendants must be excluded from runtime collisions"
        );
        assert!(
            backtrace_file_matches_panic_file(
                "./tests/util.rs",
                "a/tests/util.rs",
                Some("util::checks_a"),
                Some(&dir),
                Some("a"),
                Some(&facts_pm),
            ),
            "proc-macro dependency `util` must NOT block runtime `a/tests/util.rs` attribution"
        );

        // Case 7: Local implementation of an external trait (`impl external::Check for a::Local`)
        // produces `<a::Local as external::Check>::check` at `./src/lib.rs`:
        // - MUST match when `external` does not depend on `a` and `a/src/lib.rs` defines the impl,
        // - MUST reject when `a/src/lib.rs` does NOT define the impl (blanket impl in `external`),
        // - MUST reject when `dep_b` depends back on `a` (`<dep_b::Evil as a::Check>::check`).
        std::fs::create_dir_all(dir.join("a/src")).unwrap();
        std::fs::write(
            dir.join("a/src/lib.rs"),
            "pub struct Local;\nimpl external::Check for Local {\n    fn check(&self) {\n        assert_eq!(1, 2);\n    }\n}\n",
        )
        .unwrap();
        let mut facts_trait = collect_pre_run_cargo_workspace_facts(&dir);
        let meta_trait = serde_json::json!({
            "packages": [
                {
                    "id": "path+a",
                    "name": "a",
                    "manifest_path": dir.join("a").join("Cargo.toml").to_string_lossy(),
                    "targets": [
                        { "name": "a", "kind": ["lib"] }
                    ]
                },
                {
                    "id": "registry+external",
                    "name": "external",
                    "manifest_path": "/external/external/Cargo.toml",
                    "targets": [
                        { "name": "external", "kind": ["lib"] }
                    ]
                },
                {
                    "id": "path+dep_b",
                    "name": "dep_b",
                    "manifest_path": "/external/dep_b/Cargo.toml",
                    "targets": [
                        { "name": "dep_b", "kind": ["lib"] }
                    ]
                }
            ],
            "resolve": {
                "nodes": [
                    {
                        "id": "path+a",
                        "dependencies": ["registry+external", "path+dep_b"],
                        "deps": [
                            { "name": "external", "pkg": "registry+external", "dep_kinds": [{ "kind": null, "target": null }] },
                            { "name": "dep_b", "pkg": "path+dep_b", "dep_kinds": [{ "kind": "dev", "target": null }] }
                        ]
                    },
                    { "id": "registry+external", "dependencies": [], "deps": [] },
                    {
                        "id": "path+dep_b",
                        "dependencies": ["path+a"],
                        "deps": [
                            { "name": "a", "pkg": "path+a", "dep_kinds": [{ "kind": null, "target": null }] }
                        ]
                    }
                ]
            }
        });
        assert!(apply_cargo_metadata_json(
            &mut facts_trait,
            &dir,
            &meta_trait
        ));
        facts_trait.metadata_verified = true;
        facts_trait.require_metadata = true;
        assert!(
            backtrace_file_matches_panic_file(
                "./src/lib.rs",
                "a/src/lib.rs",
                Some("<a::Local as external::Check>::check"),
                Some(&dir),
                Some("a"),
                Some(&facts_trait),
            ),
            "local impl of external trait `<a::Local as external::Check>::check` MUST match `a/src/lib.rs`"
        );
        // Aliased trait import (`use external::Check as Verify; impl Verify for Local`) MUST also match!
        std::fs::write(
            dir.join("a/src/lib.rs"),
            "use external::Check as Verify;\npub struct Local;\nimpl Verify for Local {\n    fn check(&self) {\n        assert_eq!(1, 2);\n    }\n}\n",
        )
        .unwrap();
        assert!(
            backtrace_file_matches_panic_file(
                "./src/lib.rs",
                "a/src/lib.rs",
                Some("<a::Local as external::Check>::check"),
                Some(&dir),
                Some("a"),
                Some(&facts_trait),
            ),
            "aliased local impl (`use external::Check as Verify; impl Verify for Local`) MUST match `a/src/lib.rs`"
        );
        assert!(
            !backtrace_file_matches_panic_file(
                "./src/lib.rs",
                "a/src/lib.rs",
                Some("<dep_b::Evil as a::Check>::check"),
                Some(&dir),
                Some("a"),
                Some(&facts_trait),
            ),
            "dev-dep cycle impl `<dep_b::Evil as a::Check>::check` MUST be rejected"
        );
        assert!(
            !backtrace_file_matches_panic_file(
                "./src/lib.rs",
                "a/src/lib.rs",
                Some("<a::Other as external::Blanket>::boom"),
                Some(&dir),
                Some("a"),
                Some(&facts_trait),
            ),
            "blanket impl in `external` without matching local `impl` in `a/src/lib.rs` MUST be rejected"
        );

        // Case 8: `.cargo/config.toml` `[build] target = "..."` and `CARGO_BUILD_TARGET` MUST be
        // honored before falling back to the host triple!
        std::fs::create_dir_all(dir.join(".cargo")).unwrap();
        std::fs::write(
            dir.join(".cargo/config.toml"),
            "[build]\ntarget = \"x86_64-unknown-linux-musl\"\n",
        )
        .unwrap();
        let empty_env: IndexMap<String, String> = IndexMap::new();
        assert_eq!(
            read_configured_cargo_build_target(&dir.join("a"), &empty_env).as_deref(),
            Some("x86_64-unknown-linux-musl")
        );
        let mut override_env: IndexMap<String, String> = IndexMap::new();
        override_env.insert(
            "CARGO_BUILD_TARGET".to_string(),
            "aarch64-unknown-linux-musl".to_string(),
        );
        assert_eq!(
            read_configured_cargo_build_target(&dir.join("a"), &override_env).as_deref(),
            Some("aarch64-unknown-linux-musl")
        );
        assert_eq!(
            read_cli_config_build_target(
                &[
                    "--config".to_string(),
                    "build.target=\"x86_64-unknown-linux-gnu\"".to_string(),
                ],
                &dir,
            )
            .as_deref(),
            Some("x86_64-unknown-linux-gnu")
        );
        // Legacy `.cargo/config` takes precedence over `.cargo/config.toml` when both exist!
        std::fs::write(
            dir.join(".cargo/config"),
            "[build]\ntarget = \"x86_64-unknown-linux-gnu\"\n",
        )
        .unwrap();
        assert_eq!(
            read_configured_cargo_build_target(&dir.join("a"), &empty_env).as_deref(),
            Some("x86_64-unknown-linux-gnu")
        );

        // Case 9: Source package in a directory named `crates/target` (containing `Cargo.toml`)
        // MUST NOT be skipped by the build-output `target/` filter!
        std::fs::create_dir_all(dir.join("crates/target/src")).unwrap();
        std::fs::write(
            dir.join("crates/target/Cargo.toml"),
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("crates/target/src/lib.rs"),
            "pub fn candidate() { assert_eq!(1, 2); }\n",
        )
        .unwrap();
        let facts_target_pkg = collect_pre_run_cargo_workspace_facts(&dir);
        assert!(
            facts_target_pkg
                .manifests
                .contains_key(&normalize_ws_rel_key("crates/target/Cargo.toml")),
            "source package in `crates/target` MUST be preserved in pre-run facts"
        );
        assert!(
            backtrace_file_matches_panic_file(
                "./src/lib.rs",
                "crates/target/src/lib.rs",
                Some("probe::candidate"),
                Some(&dir),
                Some("crates/target"),
                Some(&facts_target_pkg),
            ),
            "source package `crates/target` MUST attribute `./src/lib.rs` frames cleanly"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extra_args_package_scope_detection_handles_all_cargo_flags() {
        assert!(extra_args_has_package_scope(&["-p".into(), "foo".into()]));
        assert!(extra_args_has_package_scope(&["-pfoo".into()]));
        assert!(extra_args_has_package_scope(&[
            "--package".into(),
            "foo".into()
        ]));
        assert!(extra_args_has_package_scope(&["--package=foo".into()]));
        assert!(extra_args_has_package_scope(&["--workspace".into()]));
        assert!(extra_args_has_package_scope(&["--all".into()]));
        assert!(extra_args_has_package_scope(&[
            "--exclude".into(),
            "bar".into()
        ]));
        assert!(extra_args_has_package_scope(&["--exclude=bar".into()]));
        assert!(extra_args_has_package_scope(&[
            "--manifest-path".into(),
            "sub/Cargo.toml".into()
        ]));
        assert!(extra_args_has_package_scope(&[
            "--manifest-path=sub/Cargo.toml".into()
        ]));
        assert!(!extra_args_has_package_scope(&[
            "--features".into(),
            "serde".into(),
            "--release".into(),
            "--no-default-features".into(),
        ]));
    }

    #[test]
    fn source_may_generate_rust_tests_flags_shadowed_derives_and_macros() {
        assert!(!source_may_generate_rust_tests(
            "use std::fmt::Debug;\n#[derive(Debug, Clone)]\nstruct S;\n#[test]\nfn base_smoke() { assert_eq!(1, 1); }\n"
        ));
        assert!(!source_may_generate_rust_tests(
            "compile_error!(\"broken unused crate\");\n"
        ));
        assert!(source_may_generate_rust_tests(
            "use custom::Debug;\n#[derive(Debug)]\nstruct S;\n"
        ));
        assert!(source_may_generate_rust_tests(
            "use custom::Foo as Debug;\n#[derive(Debug)]\nstruct S;\n"
        ));
        assert!(source_may_generate_rust_tests(
            "use custom::*;\n#[derive(Debug)]\nstruct S;\n"
        ));
        assert!(source_may_generate_rust_tests(
            "extern crate custom;\n#[derive(Debug)]\nstruct S;\n"
        ));
        assert!(source_may_generate_rust_tests(
            "mod std { pub use custom::Debug; }\n#[derive(std::Debug)]\nstruct S;\n"
        ));
        assert!(source_may_generate_rust_tests(
            "#[cfg_attr(test, test)]\nfn base_smoke() {}\n"
        ));
        assert!(source_may_generate_rust_tests(
            "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n"
        ));
        assert!(source_may_generate_rust_tests("généré!(base_smoke);\n"));
        assert!(source_may_generate_rust_tests("généré1!(base_smoke);\n"));
        assert!(source_may_generate_rust_tests("r#généré1!(base_smoke);\n"));
        assert!(source_may_generate_rust_tests("α!();\n"));
        assert!(source_may_generate_rust_tests(
            "#[clippy::generate]\nstruct S;\n"
        ));
        assert!(source_may_generate_rust_tests(
            "#[rustfmt::generate]\nstruct S;\n"
        ));
        assert!(!source_may_generate_rust_tests(
            "#[allow(clippy::too_many_arguments)]\nfn ok() {}\n"
        ));
    }
}
