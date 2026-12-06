//! Blocking gate verification and strict external Git hook allowlist (zero shells).

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use serde::Serialize;

use super::git_config::{
    EffectiveGitHooksPath, MAX_GIT_META_BYTES, read_text_no_symlink,
    resolve_effective_git_hooks_path, resolve_git_dirs, resolve_git_pathname,
};
use super::{GIT_HOOK_REL_PATH, git_pre_push_hook_content, read_existing_lock};

pub(super) fn is_blocking_hook_path(rel_path: &str) -> bool {
    matches!(
        rel_path,
        GIT_HOOK_REL_PATH | ".claude/settings.json" | ".cursor/hooks.json"
    )
}

fn blocking_hook_strict_marker(rel_path: &str) -> Option<&'static str> {
    match rel_path {
        GIT_HOOK_REL_PATH => Some("assertledger hook git --strict"),
        ".claude/settings.json" => Some("assertledger hook claude-code --strict"),
        ".cursor/hooks.json" => Some("assertledger hook cursor --strict"),
        _ => None,
    }
}

pub(super) fn has_active_blocking_hook_on_disk<'a>(
    root: &Path,
    paths: impl IntoIterator<Item = &'a str>,
) -> bool {
    paths.into_iter().any(|rel_path| {
        let Some(marker) = blocking_hook_strict_marker(rel_path) else {
            return false;
        };
        fs::read_to_string(root.join(rel_path))
            .map(|content| content.contains(marker))
            .unwrap_or(false)
    })
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlugGateDetails {
    /// True when `.assertledger/plug.lock.json` enables `--gate` and at least one blocking hook is active.
    pub effective_gate_active: bool,
    /// True when the full expected protection gate is active (in a Git repo, requires active Git pre-push gate).
    pub full_gate_active: bool,
    pub git_repo_detected: bool,
    pub git_worktree: bool,
    pub git_gate_active: bool,
    pub ai_gate_active: bool,
    pub custom_git_hooks_path: Option<String>,
    pub gate_warning: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
enum StrictGitHookState {
    Active,
    NotExecutable,
    MissingOrUnchained,
}

fn strip_inline_shell_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'#' && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) {
            return &line[..idx];
        }
    }
    line
}

fn is_allowlisted_strict_git_hook_command(code: &str) -> bool {
    // Strictly allow ONLY bare `assertledger` / `testforge` (no directory path like `./attacker/assertledger`,
    // no quotes/expansions, no shell chaining/redirections) invoking `hook git --strict`.
    if code.contains([
        '/', '\\', '"', '\'', '$', '`', '|', '&', ';', '>', '<', '(', ')', '{', '}',
    ]) {
        return false;
    }
    let tokens: Vec<&str> = code.split_whitespace().collect();
    let cmd = if tokens.first() == Some(&"exec") {
        &tokens[1..]
    } else {
        &tokens[..]
    };
    if cmd.len() < 4 {
        return false;
    }
    let valid_prog = matches!(cmd[0], "assertledger" | "testforge");
    if !valid_prog || cmd[1] != "hook" || cmd[2] != "git" {
        return false;
    }
    // Every remaining argument must be an allowlisted hook flag (`--strict`, `--lang`, `fr`, `en`).
    let rest = &cmd[3..];
    rest.contains(&"--strict")
        && rest.iter().all(|tok| {
            matches!(
                *tok,
                "--strict" | "--lang" | "--lang=fr" | "--lang=en" | "fr" | "en"
            )
        })
}

fn is_allowlisted_errexit_only_set_line(code: &str) -> bool {
    matches!(
        code,
        "set -e" | "set -eu" | "set -euo pipefail" | "set -o errexit"
    )
}

fn is_allowlisted_hook_shebang(first_line: &str) -> bool {
    let trimmed = first_line.trim_end_matches('\r').trim();
    matches!(
        trimmed,
        "#!/bin/sh"
            | "#!/bin/sh -e"
            | "#!/usr/bin/env sh"
            | "#!/bin/bash"
            | "#!/bin/bash -e"
            | "#!/usr/bin/env bash"
    )
}

/// Strictly allowlist-validates that a Git `pre-push` hook unconditionally executes
/// `assertledger hook git --strict` without any arbitrary shell prelude, path override,
/// conditional branching, command prefix, dangerous shebang flags (`#!/bin/sh -n`), or
/// trailing exit-status masking.
fn script_invokes_strict_git_hook_unconditionally(content: &str) -> bool {
    // Fast path: exact byte-for-byte match with AssertLedger's managed strict pre-push wrapper.
    if content == git_pre_push_hook_content(true) {
        return true;
    }
    let mut lines = content.lines();
    let Some(first_line) = lines.next() else {
        return false;
    };
    if !is_allowlisted_hook_shebang(first_line) {
        return false;
    }
    let mut found_invocation = false;
    for raw_line in lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let code = strip_inline_shell_comment(trimmed).trim();
        if code.is_empty() {
            continue;
        }
        if !found_invocation && is_allowlisted_errexit_only_set_line(code) {
            continue;
        }
        if !found_invocation && is_allowlisted_strict_git_hook_command(code) {
            found_invocation = true;
            continue;
        }
        // Fail closed on ANY other shell line (arbitrary commands, `command exit 0`, `builtin`,
        // `source`, `if`, `set +e`, `PATH=...`, trailing commands, etc.).
        return false;
    }
    found_invocation
}

fn check_strict_git_hook(path: &Path) -> StrictGitHookState {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return StrictGitHookState::MissingOrUnchained;
    };
    if crate::scan::is_symlink_or_reparse_dir(&meta)
        || !meta.file_type().is_file()
        || meta.len() > MAX_GIT_META_BYTES
    {
        return StrictGitHookState::MissingOrUnchained;
    }
    let Ok(content) = fs::read_to_string(path) else {
        return StrictGitHookState::MissingOrUnchained;
    };
    if !script_invokes_strict_git_hook_unconditionally(&content) {
        return StrictGitHookState::MissingOrUnchained;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return StrictGitHookState::NotExecutable;
        }
    }
    StrictGitHookState::Active
}

/// Inspects the real blocking gate state on disk, including Git worktrees and custom `core.hooksPath`.
pub fn read_plug_gate_details(root: &Path) -> PlugGateDetails {
    let git_info = resolve_git_dirs(root);
    let git_repo_detected = git_info.is_some();
    let git_worktree = git_info.as_ref().is_some_and(|g| g.is_worktree);
    let effective_hooks_path = git_info
        .as_ref()
        .map(resolve_effective_git_hooks_path)
        .unwrap_or(EffectiveGitHooksPath::Default);
    let custom_git_hooks_path = match &effective_hooks_path {
        EffectiveGitHooksPath::Custom(hp) => Some(hp.clone()),
        _ => None,
    };

    let mut details = PlugGateDetails {
        git_repo_detected,
        git_worktree,
        custom_git_hooks_path: custom_git_hooks_path.clone(),
        ..PlugGateDetails::default()
    };

    let lock_gate = read_existing_lock(root)
        .ok()
        .flatten()
        .is_some_and(|lock| lock.gate);

    let ai_gate_active = if let Ok(Some(lock)) = read_existing_lock(root)
        && lock.gate
    {
        lock.entries.iter().any(|entry| {
            if entry.path == GIT_HOOK_REL_PATH {
                return false;
            }
            let Some(marker) = blocking_hook_strict_marker(&entry.path) else {
                return false;
            };
            read_text_no_symlink(&root.join(&entry.path), MAX_GIT_META_BYTES)
                .is_some_and(|content| content.contains(marker))
        })
    } else {
        false
    };

    // Inspect the effective Git pre-push hook independently of `lock.gate`: in repos with a
    // custom `core.hooksPath`, a Git worktree, or a user-owned pre-push hook (without Claude/Cursor
    // hooks), AssertLedger does not manage `.git/hooks/pre-push` so `lock.gate` may be `false`,
    // yet the user can still activate the Git gate externally by chaining `assertledger hook git --strict`.
    let git_gate_active = if let Some(ref info) = git_info {
        match &effective_hooks_path {
            EffectiveGitHooksPath::Indeterminate(reason) => {
                details.gate_warning = Some(reason.clone());
                false
            }
            EffectiveGitHooksPath::Custom(hp) => {
                if let Some(hooks_dir) = resolve_git_pathname(root, hp) {
                    match check_strict_git_hook(&hooks_dir.join("pre-push")) {
                        StrictGitHookState::Active => true,
                        StrictGitHookState::NotExecutable => {
                            details.gate_warning = Some(format!(
                                "Git hook {hp}/pre-push invokes 'assertledger hook git --strict' but is not executable (run chmod +x {hp}/pre-push)"
                            ));
                            false
                        }
                        StrictGitHookState::MissingOrUnchained => {
                            if lock_gate {
                                details.gate_warning = Some(format!(
                                    "Git core.hooksPath is set to '{hp}'; add 'assertledger hook git --strict' to {hp}/pre-push to activate Git push gating"
                                ));
                            }
                            false
                        }
                    }
                } else {
                    details.gate_warning = Some(format!(
                        "Git core.hooksPath '{hp}' uses unsupported tilde expansion or unset HOME; cannot verify Git push gating"
                    ));
                    false
                }
            }
            EffectiveGitHooksPath::Default if info.is_worktree => {
                match check_strict_git_hook(&info.common_dir.join("hooks").join("pre-push")) {
                    StrictGitHookState::Active => true,
                    StrictGitHookState::NotExecutable => {
                        details.gate_warning = Some(
                            "Main repository's .git/hooks/pre-push invokes 'assertledger hook git --strict' but is not executable (run chmod +x .git/hooks/pre-push)"
                                .to_string(),
                        );
                        false
                    }
                    StrictGitHookState::MissingOrUnchained => {
                        if lock_gate {
                            details.gate_warning = Some(
                                "Git worktree detected: add 'assertledger hook git --strict' to the main repository's .git/hooks/pre-push to activate Git push gating"
                                    .to_string(),
                            );
                        }
                        false
                    }
                }
            }
            EffectiveGitHooksPath::Default => {
                match check_strict_git_hook(&root.join(GIT_HOOK_REL_PATH)) {
                    StrictGitHookState::Active => true,
                    StrictGitHookState::NotExecutable => {
                        details.gate_warning = Some(
                            "Git hook .git/hooks/pre-push invokes 'assertledger hook git --strict' but is not executable (run chmod +x .git/hooks/pre-push)"
                                .to_string(),
                        );
                        false
                    }
                    StrictGitHookState::MissingOrUnchained => {
                        if lock_gate {
                            details.gate_warning = Some(
                                "Git pre-push hook does not invoke 'assertledger hook git --strict' (custom hook preserved or missing)"
                                    .to_string(),
                            );
                        }
                        false
                    }
                }
            }
        }
    } else {
        false
    };

    details.ai_gate_active = ai_gate_active;
    details.git_gate_active = git_gate_active;
    details.effective_gate_active = git_gate_active || ai_gate_active;
    details.full_gate_active = if git_repo_detected {
        git_gate_active
    } else {
        ai_gate_active
    };
    details
}

/// Returns `true` when `.assertledger/plug.lock.json` records `gate: true` AND at least one
/// tracked blocking hook file on disk is actually configured in `--strict` mode.
pub fn read_plug_gate_status(root: &Path) -> bool {
    read_plug_gate_details(root).effective_gate_active
}
