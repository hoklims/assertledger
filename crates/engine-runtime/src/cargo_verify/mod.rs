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

mod backtrace;
mod runner;
mod rust_lex;
mod targets;
mod toml_lite;
mod workspace_facts;

#[cfg(test)]
mod tests;

pub use runner::{execute_cargo_test_observation, execute_cargo_test_observation_with_backend};
pub use rust_lex::{extract_rust_qualified_tests, extract_rust_test_names};
pub use workspace_facts::PreRunCargoWorkspaceFacts;

pub(crate) use targets::extract_manifest_dir_from_extra_args;
pub(crate) use workspace_facts::precompute_cargo_workspace_facts;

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
    /// Optional precomputed campaign-wide `PreRunCargoWorkspaceFacts` (safe whenever no world
    /// or candidate overlay mutates `Cargo.toml`/`Cargo.lock`/`build.rs`/`.cargo/config*`).
    pub precomputed_workspace_facts: Option<&'a PreRunCargoWorkspaceFacts>,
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

fn is_safe_cargo_arg(arg: &str) -> bool {
    !arg.is_empty() && !arg.contains('\0') && arg.len() <= 256 && arg != "--"
}

fn is_safe_cargo_value(arg: &str) -> bool {
    is_safe_cargo_arg(arg) && !arg.starts_with('-')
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

enum WalkControl {
    Continue,
    Stop,
}

enum WalkEvent<'a> {
    File { path: &'a Path, name: &'a str },
    DirDone,
}

fn walk_cargo_workspace_files(
    roots: &[PathBuf],
    mut on_event: impl FnMut(WalkEvent<'_>) -> WalkControl,
) {
    let mut stack: Vec<PathBuf> = roots.to_vec();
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
            } else if ft.is_file()
                && matches!(
                    on_event(WalkEvent::File {
                        path: &path,
                        name: &name_str
                    }),
                    WalkControl::Stop
                )
            {
                return;
            }
        }
        if matches!(on_event(WalkEvent::DirDone), WalkControl::Stop) {
            return;
        }
    }
}

pub(crate) fn skip_rust_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    if matches!(bytes.get(i), Some(b'b' | b'c')) {
        i += 1;
    }
    if bytes.get(i) != Some(&b'r') {
        return None;
    }
    i += 1;
    let mut hashes = 0usize;
    while bytes.get(i) == Some(&b'#') {
        hashes += 1;
        i += 1;
    }
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    while let Some(&b) = bytes.get(i) {
        if b == b'"' {
            let mut matched = 0usize;
            while matched < hashes && bytes.get(i + 1 + matched) == Some(&b'#') {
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

pub(crate) fn summarize_output_lines(text: &str, max_lines: usize, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let joined = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(max_lines)
        .collect::<Vec<_>>()
        .join(" | ");
    let mut out = String::new();
    let mut chars = joined.chars();
    for ch in chars.by_ref().take(max_chars) {
        out.push(ch);
    }
    if chars.next().is_some() {
        out.push_str("...");
    }
    out
}

fn summarize_text(text: &str) -> String {
    summarize_output_lines(text, 4, 240)
}
