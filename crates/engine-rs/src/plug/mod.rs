//! Safe, idempotent, reversible harness integration (`assertledger plug` / `assertledger unplug`).
//!
//! Security & safety invariants:
//! - `#![forbid(unsafe_code)]`
//! - Never spawns a shell or external command.
//! - Generated MCP entries are ALWAYS strictly read-only (never `--allow-unsafe-execution`).
//! - Generated hooks are ALWAYS non-blocking by default (never `--strict`).
//! - Atomic conflict pre-flight: if any target conflicts, zero files are modified.
//! - Ownership lock (`.assertledger/plug.lock.json`) records SHA-256 digests so `unplug --write`
//!   only touches unmodified AssertLedger-managed artifacts and never overwrites user edits.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::common::{node_realpath, sha256_bytes};

pub const PLUG_LOCK_REL_PATH: &str = ".assertledger/plug.lock.json";
pub const PORTABLE_SKILLS_DIR_REL: &str = ".agents/skills";
pub const SKILL_REL_PATH: &str = ".agents/skills/assertledger/SKILL.md";
pub const CLAUDE_SKILL_REL_PATH: &str = ".claude/skills/assertledger/SKILL.md";
pub const CURSOR_SKILL_REL_PATH: &str = ".cursor/skills/assertledger/SKILL.md";
pub const VSCODE_PROMPT_REL_PATH: &str = ".github/prompts/assertledger.prompt.md";
pub const SKILL_MARKER: &str = "<!-- assertledger-managed-skill -->";
pub const GIT_HOOK_REL_PATH: &str = ".git/hooks/pre-push";
pub const GIT_HOOK_MARKER: &str = "# assertledger-managed-hook";
const MAX_GIT_TEXT_SYMLINK_BYTES: u64 = 512;

const CLAUDE_HOOK_COMMAND: &str = "assertledger hook claude-code";
const CLAUDE_HOOK_GATE_COMMAND: &str = "assertledger hook claude-code --strict";
const CURSOR_HOOK_COMMAND: &str = "assertledger hook cursor";
const CURSOR_HOOK_GATE_COMMAND: &str = "assertledger hook cursor --strict";

fn is_assertledger_claude_hook(cmd: &str) -> bool {
    cmd == CLAUDE_HOOK_COMMAND || cmd == CLAUDE_HOOK_GATE_COMMAND
}

fn is_assertledger_cursor_hook(cmd: &str) -> bool {
    cmd == CURSOR_HOOK_COMMAND || cmd == CURSOR_HOOK_GATE_COMMAND
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Harness {
    ClaudeCode,
    Cursor,
    Codex,
    Vscode,
    Antigravity,
    Git,
}

impl Harness {
    pub fn as_str(self) -> &'static str {
        match self {
            Harness::ClaudeCode => "claude-code",
            Harness::Cursor => "cursor",
            Harness::Codex => "codex",
            Harness::Vscode => "vscode",
            Harness::Antigravity => "antigravity",
            Harness::Git => "git",
        }
    }

    pub fn all() -> &'static [Harness] {
        &[
            Harness::ClaudeCode,
            Harness::Cursor,
            Harness::Codex,
            Harness::Vscode,
            Harness::Antigravity,
            Harness::Git,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarnessSelection {
    Auto,
    All,
    Single(Harness),
}

impl HarnessSelection {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(HarnessSelection::Auto),
            "all" => Ok(HarnessSelection::All),
            "claude-code" => Ok(HarnessSelection::Single(Harness::ClaudeCode)),
            "cursor" => Ok(HarnessSelection::Single(Harness::Cursor)),
            "codex" => Ok(HarnessSelection::Single(Harness::Codex)),
            "vscode" => Ok(HarnessSelection::Single(Harness::Vscode)),
            "antigravity" => Ok(HarnessSelection::Single(Harness::Antigravity)),
            "git" => Ok(HarnessSelection::Single(Harness::Git)),
            _ => Err(format!(
                "Invalid --harness value '{raw}': expected auto|all|claude-code|cursor|codex|vscode|antigravity|git"
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlugActionItem {
    pub path: String,
    pub kind: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlugResult {
    pub schema_version: String,
    pub operation: String,
    pub mode: String,
    pub status: String,
    #[serde(default)]
    pub gate: bool,
    pub repository: String,
    pub harnesses: Vec<String>,
    pub actions: Vec<PlugActionItem>,
    pub conflicts: Vec<String>,
    pub lock_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlugLockEntry {
    pub path: String,
    pub kind: String,
    pub sha256: String,
    pub created_by_assertledger: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlugLockFile {
    pub schema_version: String,
    #[serde(default)]
    pub gate: bool,
    pub harnesses: Vec<String>,
    pub entries: Vec<PlugLockEntry>,
}

mod gate;
mod git_config;

pub use gate::{PlugGateDetails, read_plug_gate_details, read_plug_gate_status};
pub use git_config::{
    EffectiveGitHooksPath, GitDirInfo, has_git_head_file, read_git_core_hooks_path,
    read_git_head_oid, resolve_effective_git_hooks_path, resolve_git_dirs,
};

use gate::{has_active_blocking_hook_on_disk, is_blocking_hook_path};

/// Auto-detects present AI harnesses and Git in `root`.
pub fn detect_harnesses(root: &Path) -> Vec<Harness> {
    let mut detected = Vec::new();
    if root.join(".claude").exists() || root.join("CLAUDE.md").exists() {
        detected.push(Harness::ClaudeCode);
    }
    if root.join(".cursor").exists() {
        detected.push(Harness::Cursor);
    }
    if root.join(".codex").exists() || root.join("AGENTS.md").exists() {
        detected.push(Harness::Codex);
    }
    if root.join(".vscode").exists() {
        detected.push(Harness::Vscode);
    }
    if root.join(".gemini").exists()
        || root.join(".antigravity").exists()
        || root.join(".agent").exists()
    {
        detected.push(Harness::Antigravity);
    }
    if resolve_git_dirs(root).is_some() {
        detected.push(Harness::Git);
    }
    detected
}

fn skill_runbook_body() -> &'static str {
    "\
# AssertLedger — Guided Label Workflow (`/assertledger`)

Run the subcommand requested in `$ARGUMENTS` (default to **`start`** when no argument is given). Always reply in the user's language in plain, human-friendly terms.

## `/assertledger start` (default)
Guide the user cleanly to a **5/5 AssertLedger Label** with minimal friction:

1. **Check current status (read-only)**
   - Run `assertledger status --json`.
   - Summarize the current Label score (`X/5`) and what is missing in 2–3 plain lines.
   - If the repository is already `5/5`, celebrate the active AssertLedger Label and offer to prove a recent fix or open the visual report (`assertledger view .assertledger/last-manifest.json --open`).

2. **Produce ONE fast, real cryptographic proof** (when `proofVerified` is `false`)
   - Stay **strictly surgical**: target **ONE** fast, concrete regression fix or unit test.
   - **DO NOT** run slow monorepo-wide CI/lint gates or rewrite intentionally skipped legacy tests.
   - If an eligible recent Git fix exists, run `assertledger check` and copy `.assertledger/check-evidence/manifest.json` to `.assertledger/last-manifest.json`; otherwise build a minimal targeted `assertledger verify` campaign and save the JSON manifest with `--out .assertledger/last-manifest.json`.
   - Verify the manifest offline with `assertledger replay .assertledger/last-manifest.json --brief`.
   - Present the 3-world result clearly (fixed code passes, real bug caught by assertion, neutral change stays green).

3. **Offer to lock in continuous protection (5/5)** (once `proofVerified` is `true` and `blockingGateActive` is `false`)
   - Ask the user ONE simple confirmation question:
     *\"Your proof is verified (4/5)! Shall I enable the continuous protection gate (`assertledger install --gate`) so your project gets the ★ 5/5 AssertLedger Label?\"*
   - On confirmation, run `assertledger install --gate` and re-check `assertledger status`.
   - If a user-owned `.git/hooks/pre-push` was preserved untouched, do NOT overwrite it; show the single line (`assertledger hook git --strict`) they can optionally add.

## `/assertledger status`
- Run `assertledger status` and explain the result in plain language.

## `/assertledger gate`
- Check `assertledger status --json` first: only enable the blocking gate once `proofVerified` is `true`, then run `assertledger install --gate`.

## Hard Integrity Rules
- Operational errors (`PROCESS_CRASH`, `TIMEOUT`, `COMPILE_ERROR`, `COLLECTION_ERROR`, `EXECUTION_ERROR`) **NEVER** count as bug detection.
- Never edit or fabricate a proof manifest by hand.
- Keep MCP strictly read-only (`assertledger mcp --root .`).
"
}

fn portable_skill_content() -> String {
    format!(
        "\
---
name: assertledger
description: >-
  Guide the repository to a 5/5 AssertLedger Label: inspect tests, produce ONE fast
  cryptographically verified proof manifest, and enable continuous protection hooks.
  Supports `/assertledger start`, `/assertledger status`, and `/assertledger gate`.
argument-hint: \"[start|status|gate]\"
---
{SKILL_MARKER}

{}",
        skill_runbook_body()
    )
}

fn vscode_prompt_content() -> String {
    format!(
        "\
---
name: assertledger
description: \"Guide this repository to a 5/5 AssertLedger Label (status, ONE fast cryptographic proof, continuous gate).\"
argument-hint: \"[start|status|gate]\"
agent: \"agent\"
---
{SKILL_MARKER}

{}",
        skill_runbook_body()
    )
}

fn git_pre_push_hook_content(gate: bool) -> String {
    if gate {
        format!(
            "\
#!/bin/sh
{GIT_HOOK_MARKER}
# Blocking AssertLedger proof gate on push (opt-in via --gate).
if command -v assertledger >/dev/null 2>&1; then
  assertledger hook git --strict
  exit $?
fi
echo \"[assertledger] Blocking gate failed: 'assertledger' binary not found on PATH. Install AssertLedger or disable the gate with 'assertledger plug . --write'.\" >&2
exit 1
"
        )
    } else {
        format!(
            "\
#!/bin/sh
{GIT_HOOK_MARKER}
# Non-blocking advisory AssertLedger proof summary on push.
if command -v assertledger >/dev/null 2>&1; then
  assertledger hook git || true
fi
exit 0
"
        )
    }
}

fn read_only_mcp_entry() -> Value {
    json!({
        "command": "assertledger",
        "args": ["mcp", "--root", "."]
    })
}

fn vscode_read_only_mcp_entry() -> Value {
    json!({
        "type": "stdio",
        "command": "assertledger",
        "args": ["mcp", "--root", "."]
    })
}

fn claude_stop_hook_entry(gate: bool) -> Value {
    let command = if gate {
        CLAUDE_HOOK_GATE_COMMAND
    } else {
        CLAUDE_HOOK_COMMAND
    };
    json!({
        "hooks": [
            {
                "type": "command",
                "command": command
            }
        ]
    })
}

fn cursor_stop_hook_entry(gate: bool) -> Value {
    let command = if gate {
        CURSOR_HOOK_GATE_COMMAND
    } else {
        CURSOR_HOOK_COMMAND
    };
    json!({
        "command": command
    })
}

fn format_pretty_json(value: &Value) -> Result<String, String> {
    let serialized = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    Ok(format!("{serialized}\n"))
}

fn is_allowed_managed_path(rel_path: &str) -> bool {
    matches!(
        rel_path,
        SKILL_REL_PATH
            | CLAUDE_SKILL_REL_PATH
            | CURSOR_SKILL_REL_PATH
            | VSCODE_PROMPT_REL_PATH
            | ".mcp.json"
            | ".cursor/mcp.json"
            | ".vscode/mcp.json"
            | ".claude/settings.json"
            | ".cursor/hooks.json"
            | GIT_HOOK_REL_PATH
    )
}

fn validate_safe_rel_path(rel_path: &str) -> Result<Vec<String>, String> {
    if rel_path.is_empty()
        || rel_path.contains('\\')
        || rel_path.contains('\0')
        || rel_path.contains(':')
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
    {
        return Err(format!("PLUG_PATH_UNSAFE: {rel_path}"));
    }
    let parsed_rel = Path::new(rel_path);
    let mut segments = Vec::new();
    for comp in parsed_rel.components() {
        let Component::Normal(segment) = comp else {
            return Err(format!("PLUG_PATH_UNSAFE: {rel_path}"));
        };
        let seg_str = segment.to_string_lossy();
        if seg_str.is_empty() || seg_str == "." || seg_str == ".." {
            return Err(format!("PLUG_PATH_UNSAFE: {rel_path}"));
        }
        segments.push(seg_str.into_owned());
    }
    if segments.is_empty() {
        return Err(format!("PLUG_PATH_UNSAFE: {rel_path}"));
    }
    Ok(segments)
}

/// Lexically resolves a relative symlink target from `ancestor_rel`'s parent directory
/// without escaping `repo_root`.
fn resolve_rel_symlink_target(ancestor_rel: &str, raw_target: &str) -> Option<String> {
    if raw_target.is_empty()
        || raw_target.contains('\0')
        || raw_target.contains(':')
        || raw_target.starts_with('/')
        || raw_target.starts_with('\\')
    {
        return None;
    }
    let normalized = raw_target.replace('\\', "/");
    let trimmed = normalized.strip_suffix('/').unwrap_or(&normalized);
    if trimmed.is_empty() || trimmed.contains("//") {
        return None;
    }

    let mut stack: Vec<&str> = ancestor_rel.split('/').collect();
    stack.pop()?; // Resolve relative to the symlink's parent directory.

    for segment in trimmed.split('/') {
        match segment {
            "" => return None,
            "." => {}
            ".." => {
                stack.pop()?;
            }
            normal => stack.push(normal),
        }
    }
    if stack.is_empty() {
        return None;
    }
    Some(stack.join("/"))
}

fn os_symlink_resolves_to_agents_skills(root: &Path, cur: &Path, ancestor_rel: &str) -> bool {
    if let Ok(target) = fs::read_link(cur)
        && target.is_relative()
        && let Some(target_str) = target.to_str()
        && resolve_rel_symlink_target(ancestor_rel, target_str).as_deref()
            == Some(PORTABLE_SKILLS_DIR_REL)
    {
        return true;
    }
    if let (Ok(resolved_cur), Ok(resolved_agents)) = (
        node_realpath(cur),
        node_realpath(&root.join(PORTABLE_SKILLS_DIR_REL)),
    ) {
        return resolved_cur == resolved_agents;
    }
    false
}

/// Detects a Git text-file symlink (checked out on Windows when `core.symlinks = false`)
/// whose single-line relative path resolves strictly inside `root` to `.agents/skills`.
fn is_git_text_symlink_to_agents_skills(
    root: &Path,
    cur: &Path,
    ancestor_rel: &str,
    file_len: u64,
) -> bool {
    if file_len == 0 || file_len > MAX_GIT_TEXT_SYMLINK_BYTES {
        return false;
    }
    let Ok(bytes) = fs::read(cur) else {
        return false;
    };
    if bytes.is_empty() || (bytes.len() as u64) > MAX_GIT_TEXT_SYMLINK_BYTES || bytes.contains(&0) {
        return false;
    }
    let Ok(raw) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let line = raw
        .strip_suffix('\n')
        .map(|s| s.strip_suffix('\r').unwrap_or(s))
        .unwrap_or(raw);
    if line.is_empty() || line.contains('\n') || line.contains('\r') || line.trim() != line {
        return false;
    }
    if resolve_rel_symlink_target(ancestor_rel, line).as_deref() != Some(PORTABLE_SKILLS_DIR_REL) {
        return false;
    }
    // Verify `.agents/skills` (or `.agents` if not yet created) is not itself blocked by a file/symlink.
    match fs::symlink_metadata(root.join(PORTABLE_SKILLS_DIR_REL)) {
        Ok(meta) => meta.file_type().is_dir() && !crate::scan::is_symlink_or_reparse_dir(&meta),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match fs::symlink_metadata(root.join(".agents")) {
                Ok(meta) => {
                    meta.file_type().is_dir() && !crate::scan::is_symlink_or_reparse_dir(&meta)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                _ => false,
            }
        }
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParentCheck {
    Ok,
    SymlinkOrJunction {
        ancestor_rel: String,
        links_to_agents_skills: bool,
    },
    GitTextSymlinkToAgentsSkills {
        ancestor_rel: String,
    },
    NonDirectory {
        ancestor_rel: String,
    },
}

fn inspect_parent_components(root: &Path, rel_path: &str) -> Result<ParentCheck, String> {
    let segments = validate_safe_rel_path(rel_path)?;
    let mut cur = root.to_path_buf();
    let parent_count = segments.len().saturating_sub(1);
    for idx in 0..parent_count {
        cur.push(&segments[idx]);
        let cur_rel = segments[..=idx].join("/");
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if crate::scan::is_symlink_or_reparse_dir(&meta) {
                    let links_to_agents_skills =
                        os_symlink_resolves_to_agents_skills(root, &cur, &cur_rel);
                    return Ok(ParentCheck::SymlinkOrJunction {
                        ancestor_rel: cur_rel,
                        links_to_agents_skills,
                    });
                }
                if !meta.file_type().is_dir() {
                    if meta.file_type().is_file()
                        && is_git_text_symlink_to_agents_skills(root, &cur, &cur_rel, meta.len())
                    {
                        return Ok(ParentCheck::GitTextSymlinkToAgentsSkills {
                            ancestor_rel: cur_rel,
                        });
                    }
                    return Ok(ParentCheck::NonDirectory {
                        ancestor_rel: cur_rel,
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(err.to_string()),
        }
    }
    Ok(ParentCheck::Ok)
}

fn check_no_symlink_components(root: &Path, rel_path: &str) -> Result<(), String> {
    let segments = validate_safe_rel_path(rel_path)?;
    let mut cur = root.to_path_buf();
    let last_idx = segments.len() - 1;
    for (idx, segment) in segments.iter().enumerate() {
        cur.push(segment);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if crate::scan::is_symlink_or_reparse_dir(&meta) {
                    return Err(format!("PLUG_SYMLINK_REFUSED: {rel_path}"));
                }
                if idx < last_idx && !meta.file_type().is_dir() {
                    let ancestor_rel = segments[..=idx].join("/");
                    return Err(format!(
                        "PLUG_PARENT_NOT_DIRECTORY: {ancestor_rel} blocks {rel_path}"
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(err.to_string()),
        }
    }
    Ok(())
}

fn read_existing_lock(root: &Path) -> Result<Option<PlugLockFile>, String> {
    check_no_symlink_components(root, PLUG_LOCK_REL_PATH)?;
    let lock_path = root.join(PLUG_LOCK_REL_PATH);
    match fs::symlink_metadata(&lock_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Err("PLUG_LOCK_PATH_UNSAFE".to_string());
            }
        }
    }
    let raw = fs::read_to_string(&lock_path).map_err(|e| e.to_string())?;
    let parsed: PlugLockFile =
        serde_json::from_str(&raw).map_err(|e| format!("PLUG_LOCK_INVALID: {e}"))?;
    Ok(Some(parsed))
}

#[derive(Debug, Clone)]
enum PlannedWrite {
    Unchanged {
        rel_path: String,
        kind: String,
        current_bytes: Vec<u8>,
        created_by_assertledger: bool,
    },
    AlreadyInstalledExternal {
        rel_path: String,
        kind: String,
    },
    Write {
        rel_path: String,
        kind: String,
        action: String,
        content: Vec<u8>,
        executable: bool,
        created_by_assertledger: bool,
    },
    SkipExisting {
        rel_path: String,
        kind: String,
        detail: String,
    },
    Conflict {
        rel_path: String,
        kind: String,
        detail: String,
    },
}

fn is_existing_assertledger_skill(content: &str) -> bool {
    let normalized = content.replace("\r\n", "\n");
    normalized.starts_with("---\n")
        && normalized
            .lines()
            .skip(1)
            .take_while(|line| *line != "---")
            .any(|line| line.trim() == "name: assertledger")
}

fn normalize_crlf_to_lf(bytes: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if !bytes.windows(2).any(|w| w == b"\r\n") {
        return std::borrow::Cow::Borrowed(bytes);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    std::borrow::Cow::Owned(out)
}

fn plan_managed_text_file(
    root: &Path,
    rel_path: &str,
    kind: &str,
    marker: &str,
    desired_content: &str,
    executable: bool,
    prev_lock: &BTreeMap<String, PlugLockEntry>,
) -> Result<PlannedWrite, String> {
    match inspect_parent_components(root, rel_path)? {
        ParentCheck::Ok => {}
        ParentCheck::SymlinkOrJunction { .. } => {
            return Err(format!("PLUG_SYMLINK_REFUSED: {rel_path}"));
        }
        ParentCheck::GitTextSymlinkToAgentsSkills { ancestor_rel }
        | ParentCheck::NonDirectory { ancestor_rel } => {
            return Ok(PlannedWrite::Conflict {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                detail: format!("parent path '{ancestor_rel}' exists and is not a directory"),
            });
        }
    }
    check_no_symlink_components(root, rel_path)?;
    let full = root.join(rel_path);
    match fs::symlink_metadata(&full) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(PlannedWrite::Write {
            rel_path: rel_path.to_string(),
            kind: kind.to_string(),
            action: "CREATE".to_string(),
            content: desired_content.as_bytes().to_vec(),
            executable,
            created_by_assertledger: true,
        }),
        Err(err) => Err(err.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "target exists and is not a regular file".to_string(),
                });
            }
            let existing = fs::read(&full).map_err(|e| e.to_string())?;
            let matches_desired = if executable {
                // Executable shell hooks (e.g. `.git/hooks/pre-push`) require strict LF so
                // POSIX shells never fail on `#!/bin/sh\r\n`.
                existing == desired_content.as_bytes()
            } else {
                normalize_crlf_to_lf(&existing).as_ref() == desired_content.as_bytes()
            };
            if matches_desired {
                let created = prev_lock
                    .get(rel_path)
                    .map(|e| e.created_by_assertledger)
                    .unwrap_or(true);
                return Ok(PlannedWrite::Unchanged {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    current_bytes: existing,
                    created_by_assertledger: created,
                });
            }
            let existing_text = String::from_utf8_lossy(&existing);
            if existing_text.contains(marker) {
                let created = prev_lock
                    .get(rel_path)
                    .map(|e| e.created_by_assertledger)
                    .unwrap_or(true);
                Ok(PlannedWrite::Write {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    action: "UPDATE".to_string(),
                    content: desired_content.as_bytes().to_vec(),
                    executable,
                    created_by_assertledger: created,
                })
            } else if matches!(
                kind,
                "skill" | "claude-skill" | "cursor-skill" | "vscode-prompt"
            ) && is_existing_assertledger_skill(&existing_text)
            {
                Ok(PlannedWrite::AlreadyInstalledExternal {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                })
            } else {
                Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "existing user-owned file without AssertLedger marker".to_string(),
                })
            }
        }
    }
}

/// Plans a harness-specific skill/prompt mirror (`.claude/skills/assertledger/SKILL.md`,
/// `.cursor/skills/assertledger/SKILL.md`, `.github/prompts/assertledger.prompt.md`).
///
/// Security invariant: NEVER writes through a symlink, Windows NTFS directory junction, or
/// Git text-file symlink. In multi-agent repositories where `.claude/skills` or `.cursor/skills`
/// links to `.agents/skills` (either via OS symlink/junction or Windows `core.symlinks=false`
/// text-file symlink), gracefully preserves the link via `SkipExisting` when the portable skill
/// at `.agents/skills/assertledger/SKILL.md` is planned or present. Any non-symlink regular file
/// blocking a parent component produces an atomic pre-flight `Conflict`.
fn plan_optional_skill_mirror(
    root: &Path,
    rel_path: &str,
    kind: &str,
    desired_content: &str,
    portable_skill_available: bool,
    prev_lock: &BTreeMap<String, PlugLockEntry>,
) -> Result<PlannedWrite, String> {
    let is_agents_linked_skill = matches!(rel_path, CLAUDE_SKILL_REL_PATH | CURSOR_SKILL_REL_PATH);
    match inspect_parent_components(root, rel_path)? {
        ParentCheck::Ok => {}
        ParentCheck::SymlinkOrJunction {
            ancestor_rel,
            links_to_agents_skills,
        } => {
            let detail = if links_to_agents_skills && portable_skill_available {
                format!(
                    "{ancestor_rel} links to {PORTABLE_SKILLS_DIR_REL}; skill is already exposed via {SKILL_REL_PATH}"
                )
            } else {
                format!(
                    "symlink/junction preserved untouched; portable skill managed at {SKILL_REL_PATH}"
                )
            };
            return Ok(PlannedWrite::SkipExisting {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                detail,
            });
        }
        ParentCheck::GitTextSymlinkToAgentsSkills { ancestor_rel }
            if is_agents_linked_skill && portable_skill_available =>
        {
            return Ok(PlannedWrite::SkipExisting {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                detail: format!(
                    "{ancestor_rel} links to {PORTABLE_SKILLS_DIR_REL}; skill is already exposed via {SKILL_REL_PATH}"
                ),
            });
        }
        ParentCheck::GitTextSymlinkToAgentsSkills { ancestor_rel }
        | ParentCheck::NonDirectory { ancestor_rel } => {
            return Ok(PlannedWrite::Conflict {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                detail: format!("parent path '{ancestor_rel}' exists and is not a directory"),
            });
        }
    }

    match plan_managed_text_file(
        root,
        rel_path,
        kind,
        SKILL_MARKER,
        desired_content,
        false,
        prev_lock,
    ) {
        Ok(PlannedWrite::Conflict {
            rel_path,
            kind,
            detail,
        }) if detail == "target exists and is not a regular file"
            && fs::symlink_metadata(root.join(&rel_path))
                .map(|m| crate::scan::is_symlink_or_reparse_dir(&m))
                .unwrap_or(false) =>
        {
            Ok(PlannedWrite::SkipExisting {
                rel_path,
                kind,
                detail: format!(
                    "symlink/junction preserved untouched; portable skill managed at {SKILL_REL_PATH}"
                ),
            })
        }
        Err(err) if err.starts_with("PLUG_SYMLINK_REFUSED:") => Ok(PlannedWrite::SkipExisting {
            rel_path: rel_path.to_string(),
            kind: kind.to_string(),
            detail: format!(
                "symlink/junction preserved untouched; portable skill managed at {SKILL_REL_PATH}"
            ),
        }),
        other => other,
    }
}

fn plan_mcp_json_merge(
    root: &Path,
    rel_path: &str,
    kind: &str,
    container_key: &str,
    desired_entry: Value,
    prev_lock: &BTreeMap<String, PlugLockEntry>,
) -> Result<PlannedWrite, String> {
    match inspect_parent_components(root, rel_path)? {
        ParentCheck::Ok => {}
        ParentCheck::SymlinkOrJunction { .. } => {
            return Err(format!("PLUG_SYMLINK_REFUSED: {rel_path}"));
        }
        ParentCheck::GitTextSymlinkToAgentsSkills { ancestor_rel }
        | ParentCheck::NonDirectory { ancestor_rel } => {
            return Ok(PlannedWrite::Conflict {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                detail: format!("parent path '{ancestor_rel}' exists and is not a directory"),
            });
        }
    }
    check_no_symlink_components(root, rel_path)?;
    let full = root.join(rel_path);
    match fs::symlink_metadata(&full) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut servers = Map::new();
            servers.insert("assertledger".to_string(), desired_entry);
            let mut doc = Map::new();
            doc.insert(container_key.to_string(), Value::Object(servers));
            let formatted = format_pretty_json(&Value::Object(doc))?;
            Ok(PlannedWrite::Write {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                action: "CREATE".to_string(),
                content: formatted.into_bytes(),
                executable: false,
                created_by_assertledger: true,
            })
        }
        Err(err) => Err(err.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "target exists and is not a regular file".to_string(),
                });
            }
            let existing_bytes = fs::read(&full).map_err(|e| e.to_string())?;
            let Ok(mut parsed) = serde_json::from_slice::<Value>(&existing_bytes) else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "existing file contains invalid JSON".to_string(),
                });
            };
            let Some(root_obj) = parsed.as_object_mut() else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "existing JSON root is not an object".to_string(),
                });
            };
            if !root_obj.contains_key(container_key) {
                root_obj.insert(container_key.to_string(), Value::Object(Map::new()));
            }
            let Some(servers_obj) = root_obj
                .get_mut(container_key)
                .and_then(Value::as_object_mut)
            else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: format!("'{container_key}' is not a JSON object"),
                });
            };

            if let Some(current_entry) = servers_obj.get("assertledger") {
                if *current_entry == desired_entry {
                    let created = prev_lock
                        .get(rel_path)
                        .map(|e| e.created_by_assertledger)
                        .unwrap_or(false);
                    return Ok(PlannedWrite::Unchanged {
                        rel_path: rel_path.to_string(),
                        kind: kind.to_string(),
                        current_bytes: existing_bytes,
                        created_by_assertledger: created,
                    });
                }
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "foreign 'assertledger' MCP entry already exists".to_string(),
                });
            }

            servers_obj.insert("assertledger".to_string(), desired_entry);
            let formatted = format_pretty_json(&parsed)?;
            let created = prev_lock
                .get(rel_path)
                .map(|e| e.created_by_assertledger)
                .unwrap_or(false);
            Ok(PlannedWrite::Write {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                action: "MERGE".to_string(),
                content: formatted.into_bytes(),
                executable: false,
                created_by_assertledger: created,
            })
        }
    }
}

fn claude_stop_has_exact_command(entries: &[Value], expected: &str) -> bool {
    entries.iter().any(|item| {
        item.get("hooks")
            .and_then(Value::as_array)
            .is_some_and(|inner| {
                inner.iter().any(|h| {
                    h.get("command")
                        .and_then(Value::as_str)
                        .is_some_and(|c| c == expected)
                })
            })
    })
}

fn plan_claude_settings_merge(
    root: &Path,
    gate: bool,
    prev_lock: &BTreeMap<String, PlugLockEntry>,
) -> Result<PlannedWrite, String> {
    let rel_path = ".claude/settings.json";
    let kind = "claude-stop-hook";
    let expected_cmd = if gate {
        CLAUDE_HOOK_GATE_COMMAND
    } else {
        CLAUDE_HOOK_COMMAND
    };
    match inspect_parent_components(root, rel_path)? {
        ParentCheck::Ok => {}
        ParentCheck::SymlinkOrJunction { .. } => {
            return Err(format!("PLUG_SYMLINK_REFUSED: {rel_path}"));
        }
        ParentCheck::GitTextSymlinkToAgentsSkills { ancestor_rel }
        | ParentCheck::NonDirectory { ancestor_rel } => {
            return Ok(PlannedWrite::Conflict {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                detail: format!("parent path '{ancestor_rel}' exists and is not a directory"),
            });
        }
    }
    check_no_symlink_components(root, rel_path)?;
    let full = root.join(rel_path);

    match fs::symlink_metadata(&full) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let doc = json!({
                "hooks": {
                    "Stop": [claude_stop_hook_entry(gate)]
                }
            });
            let formatted = format_pretty_json(&doc)?;
            Ok(PlannedWrite::Write {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                action: "CREATE".to_string(),
                content: formatted.into_bytes(),
                executable: false,
                created_by_assertledger: true,
            })
        }
        Err(err) => Err(err.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "target exists and is not a regular file".to_string(),
                });
            }
            let existing_bytes = fs::read(&full).map_err(|e| e.to_string())?;
            let Ok(mut parsed) = serde_json::from_slice::<Value>(&existing_bytes) else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "existing .claude/settings.json contains invalid JSON".to_string(),
                });
            };
            let Some(root_obj) = parsed.as_object_mut() else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: ".claude/settings.json root is not a JSON object".to_string(),
                });
            };
            if !root_obj.contains_key("hooks") {
                root_obj.insert("hooks".to_string(), Value::Object(Map::new()));
            }
            let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "'hooks' in .claude/settings.json is not an object".to_string(),
                });
            };
            if !hooks_obj.contains_key("Stop") {
                hooks_obj.insert("Stop".to_string(), Value::Array(Vec::new()));
            }
            let Some(stop_arr) = hooks_obj.get_mut("Stop").and_then(Value::as_array_mut) else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "'hooks.Stop' in .claude/settings.json is not an array".to_string(),
                });
            };

            if claude_stop_has_exact_command(stop_arr, expected_cmd) {
                let created = prev_lock
                    .get(rel_path)
                    .map(|e| e.created_by_assertledger)
                    .unwrap_or(false);
                return Ok(PlannedWrite::Unchanged {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    current_bytes: existing_bytes,
                    created_by_assertledger: created,
                });
            }

            // Update any existing AssertLedger command in place (e.g. switching advisory <-> gate)
            // without deleting unrelated user hooks grouped in the same Stop entry.
            let mut updated_in_place = false;
            for item in stop_arr.iter_mut() {
                if let Some(inner) = item.get_mut("hooks").and_then(Value::as_array_mut) {
                    for hook in inner.iter_mut() {
                        if let Some(obj) = hook.as_object_mut()
                            && obj
                                .get("command")
                                .and_then(Value::as_str)
                                .is_some_and(is_assertledger_claude_hook)
                        {
                            obj.insert(
                                "command".to_string(),
                                Value::String(expected_cmd.to_string()),
                            );
                            updated_in_place = true;
                        }
                    }
                }
            }
            if !updated_in_place {
                stop_arr.push(claude_stop_hook_entry(gate));
            }
            let formatted = format_pretty_json(&parsed)?;
            let created = prev_lock
                .get(rel_path)
                .map(|e| e.created_by_assertledger)
                .unwrap_or(false);
            Ok(PlannedWrite::Write {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                action: if updated_in_place { "UPDATE" } else { "MERGE" }.to_string(),
                content: formatted.into_bytes(),
                executable: false,
                created_by_assertledger: created,
            })
        }
    }
}

fn cursor_stop_has_exact_command(entries: &[Value], expected: &str) -> bool {
    entries.iter().any(|item| {
        item.get("command")
            .and_then(Value::as_str)
            .is_some_and(|c| c == expected)
    })
}

fn plan_cursor_hooks_merge(
    root: &Path,
    gate: bool,
    prev_lock: &BTreeMap<String, PlugLockEntry>,
) -> Result<PlannedWrite, String> {
    let rel_path = ".cursor/hooks.json";
    let kind = "cursor-stop-hook";
    let expected_cmd = if gate {
        CURSOR_HOOK_GATE_COMMAND
    } else {
        CURSOR_HOOK_COMMAND
    };
    match inspect_parent_components(root, rel_path)? {
        ParentCheck::Ok => {}
        ParentCheck::SymlinkOrJunction { .. } => {
            return Err(format!("PLUG_SYMLINK_REFUSED: {rel_path}"));
        }
        ParentCheck::GitTextSymlinkToAgentsSkills { ancestor_rel }
        | ParentCheck::NonDirectory { ancestor_rel } => {
            return Ok(PlannedWrite::Conflict {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                detail: format!("parent path '{ancestor_rel}' exists and is not a directory"),
            });
        }
    }
    check_no_symlink_components(root, rel_path)?;
    let full = root.join(rel_path);

    match fs::symlink_metadata(&full) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let doc = json!({
                "version": 1,
                "hooks": {
                    "stop": [cursor_stop_hook_entry(gate)]
                }
            });
            let formatted = format_pretty_json(&doc)?;
            Ok(PlannedWrite::Write {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                action: "CREATE".to_string(),
                content: formatted.into_bytes(),
                executable: false,
                created_by_assertledger: true,
            })
        }
        Err(err) => Err(err.to_string()),
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "target exists and is not a regular file".to_string(),
                });
            }
            let existing_bytes = fs::read(&full).map_err(|e| e.to_string())?;
            let Ok(mut parsed) = serde_json::from_slice::<Value>(&existing_bytes) else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "existing .cursor/hooks.json contains invalid JSON".to_string(),
                });
            };
            let Some(root_obj) = parsed.as_object_mut() else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: ".cursor/hooks.json root is not a JSON object".to_string(),
                });
            };
            if !root_obj.contains_key("hooks") {
                root_obj.insert("hooks".to_string(), Value::Object(Map::new()));
            }
            let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "'hooks' in .cursor/hooks.json is not an object".to_string(),
                });
            };
            if !hooks_obj.contains_key("stop") {
                hooks_obj.insert("stop".to_string(), Value::Array(Vec::new()));
            }
            let Some(stop_arr) = hooks_obj.get_mut("stop").and_then(Value::as_array_mut) else {
                return Ok(PlannedWrite::Conflict {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    detail: "'hooks.stop' in .cursor/hooks.json is not an array".to_string(),
                });
            };

            if cursor_stop_has_exact_command(stop_arr, expected_cmd) {
                let created = prev_lock
                    .get(rel_path)
                    .map(|e| e.created_by_assertledger)
                    .unwrap_or(false);
                return Ok(PlannedWrite::Unchanged {
                    rel_path: rel_path.to_string(),
                    kind: kind.to_string(),
                    current_bytes: existing_bytes,
                    created_by_assertledger: created,
                });
            }

            let had_prev = stop_arr.iter().any(|item| {
                item.get("command")
                    .and_then(Value::as_str)
                    .is_some_and(is_assertledger_cursor_hook)
            });
            stop_arr.retain(|item| {
                item.get("command")
                    .and_then(Value::as_str)
                    .is_none_or(|c| !is_assertledger_cursor_hook(c))
            });
            stop_arr.push(cursor_stop_hook_entry(gate));
            let formatted = format_pretty_json(&parsed)?;
            let created = prev_lock
                .get(rel_path)
                .map(|e| e.created_by_assertledger)
                .unwrap_or(false);
            Ok(PlannedWrite::Write {
                rel_path: rel_path.to_string(),
                kind: kind.to_string(),
                action: if had_prev { "UPDATE" } else { "MERGE" }.to_string(),
                content: formatted.into_bytes(),
                executable: false,
                created_by_assertledger: created,
            })
        }
    }
}

struct RollbackEntry {
    full_path: std::path::PathBuf,
    prior_bytes: Option<Vec<u8>>,
    #[cfg(unix)]
    prior_permissions: Option<fs::Permissions>,
    created_dirs: Vec<std::path::PathBuf>,
}

/// Transactional write journal for `plug --write`.
/// Restores modified files and deletes newly created files/directories if any write fails.
struct WriteRollbackJournal {
    entries: Vec<RollbackEntry>,
}

impl WriteRollbackJournal {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn write_with<F>(
        &mut self,
        root: &Path,
        rel_path: &str,
        bytes: &[u8],
        executable: bool,
        writer: &mut F,
    ) -> Result<(), String>
    where
        F: FnMut(&Path, &str, &[u8], bool) -> Result<(), String>,
    {
        let full_path = root.join(rel_path);
        let prior_bytes = match fs::symlink_metadata(&full_path) {
            Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {
                Some(fs::read(&full_path).map_err(|e| e.to_string())?)
            }
            _ => None,
        };
        #[cfg(unix)]
        let prior_permissions = match fs::symlink_metadata(&full_path) {
            Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {
                Some(meta.permissions())
            }
            _ => None,
        };

        let mut created_dirs = Vec::new();
        if let Some(parent) = full_path.parent() {
            let mut cur = parent.to_path_buf();
            while cur != root && cur.starts_with(root) {
                if cur.exists() {
                    break;
                }
                created_dirs.push(cur.clone());
                let Some(next) = cur.parent() else {
                    break;
                };
                cur = next.to_path_buf();
            }
        }

        // Record before writing so even a partial write or created parent dir is cleaned up on error.
        self.entries.push(RollbackEntry {
            full_path,
            prior_bytes,
            #[cfg(unix)]
            prior_permissions,
            created_dirs,
        });

        writer(root, rel_path, bytes, executable)
    }

    fn rollback(self) {
        for entry in self.entries.into_iter().rev() {
            match entry.prior_bytes {
                Some(orig) => {
                    let _ = fs::write(&entry.full_path, orig);
                    #[cfg(unix)]
                    if let Some(perms) = entry.prior_permissions {
                        let _ = fs::set_permissions(&entry.full_path, perms);
                    }
                }
                None => {
                    let _ = fs::remove_file(&entry.full_path);
                    for dir in entry.created_dirs {
                        let _ = fs::remove_dir(&dir);
                    }
                }
            }
        }
    }
}

fn apply_planned_writes_transactional<F>(
    root: &Path,
    planned: &[PlannedWrite],
    prev_lock_map: BTreeMap<String, PlugLockEntry>,
    lock_harnesses: BTreeSet<String>,
    mut writer: F,
) -> Result<bool, String>
where
    F: FnMut(&Path, &str, &[u8], bool) -> Result<(), String>,
{
    let mut merged_entries: BTreeMap<String, PlugLockEntry> = prev_lock_map;
    let mut journal = WriteRollbackJournal::new();

    for item in planned {
        match item {
            PlannedWrite::Write {
                rel_path,
                kind,
                content,
                executable,
                created_by_assertledger,
                ..
            } => {
                if let Err(err) =
                    journal.write_with(root, rel_path, content, *executable, &mut writer)
                {
                    journal.rollback();
                    return Err(err);
                }
                merged_entries.insert(
                    rel_path.clone(),
                    PlugLockEntry {
                        path: rel_path.clone(),
                        kind: kind.clone(),
                        sha256: sha256_bytes(content),
                        created_by_assertledger: *created_by_assertledger,
                    },
                );
            }
            PlannedWrite::Unchanged {
                rel_path,
                kind,
                current_bytes,
                created_by_assertledger,
            } => {
                merged_entries.insert(
                    rel_path.clone(),
                    PlugLockEntry {
                        path: rel_path.clone(),
                        kind: kind.clone(),
                        sha256: sha256_bytes(current_bytes),
                        created_by_assertledger: *created_by_assertledger,
                    },
                );
            }
            PlannedWrite::AlreadyInstalledExternal { .. }
            | PlannedWrite::SkipExisting { .. }
            | PlannedWrite::Conflict { .. } => {}
        }
    }

    let final_gate =
        has_active_blocking_hook_on_disk(root, merged_entries.keys().map(String::as_str));

    let lock_file = PlugLockFile {
        schema_version: "1.0.0".to_string(),
        gate: final_gate,
        harnesses: lock_harnesses.into_iter().collect(),
        entries: merged_entries.into_values().collect(),
    };
    let lock_json = match serde_json::to_value(&lock_file)
        .map_err(|e| e.to_string())
        .and_then(|v| format_pretty_json(&v))
    {
        Ok(json_str) => json_str,
        Err(err) => {
            journal.rollback();
            return Err(err);
        }
    };
    if let Err(err) = journal.write_with(
        root,
        PLUG_LOCK_REL_PATH,
        lock_json.as_bytes(),
        false,
        &mut writer,
    ) {
        journal.rollback();
        return Err(err);
    }

    Ok(final_gate)
}

fn write_file_safe(
    root: &Path,
    rel_path: &str,
    bytes: &[u8],
    executable: bool,
) -> Result<(), String> {
    check_no_symlink_components(root, rel_path)?;
    let full = root.join(rel_path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&full, bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&full)
            .map_err(|e| e.to_string())?
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&full, perms).map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    let _ = executable;
    Ok(())
}

fn cleanup_empty_ancestors(root: &Path, rel_path: &str) {
    let mut current = root.join(rel_path);
    while let Some(parent) = current.parent() {
        if parent == root || !parent.starts_with(root) {
            break;
        }
        // Never remove top-level `.git` or `.git/hooks`.
        if let Ok(rel) = parent.strip_prefix(root) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if rel_str == ".git" || rel_str == ".git/hooks" {
                break;
            }
        }
        match fs::read_dir(parent) {
            Ok(mut entries) => {
                if entries.next().is_none() {
                    let _ = fs::remove_dir(parent);
                    current = parent.to_path_buf();
                } else {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

/// Executes `assertledger plug` (advisory non-blocking hooks, dry-run by default).
pub fn plug_repository(
    requested_root: &Path,
    selection: HarnessSelection,
    write: bool,
) -> Result<PlugResult, String> {
    plug_repository_with_gate(requested_root, selection, write, false)
}

/// Executes `assertledger plug` with explicit `gate` mode (`false` = advisory default;
/// `true` = opt-in `--strict` blocking hooks).
pub fn plug_repository_with_gate(
    requested_root: &Path,
    selection: HarnessSelection,
    write: bool,
    gate: bool,
) -> Result<PlugResult, String> {
    let root = node_realpath(requested_root).map_err(|e| e.to_string())?;
    let meta = fs::metadata(&root).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }

    let harnesses: Vec<Harness> = match selection {
        HarnessSelection::Auto => detect_harnesses(&root),
        HarnessSelection::All => Harness::all().to_vec(),
        HarnessSelection::Single(h) => vec![h],
    };
    let include_root_mcp_always =
        matches!(selection, HarnessSelection::Auto | HarnessSelection::All);
    let preserve_existing_git_hook =
        matches!(selection, HarnessSelection::Auto | HarnessSelection::All);
    let require_git_dir = matches!(selection, HarnessSelection::Single(Harness::Git));

    plug_repository_internal(
        &root,
        &harnesses,
        include_root_mcp_always,
        preserve_existing_git_hook,
        require_git_dir,
        write,
        gate,
    )
}

/// Executes `assertledger plug` for an explicit list of selected harnesses (e.g. from the
/// interactive `start` wizard). Preserves an existing user-owned `.git/hooks/pre-push` hook
/// (`SKIP_EXISTING`) unless `Git` is the sole selected harness.
pub fn plug_repository_for_harnesses(
    requested_root: &Path,
    selected_harnesses: &[Harness],
    write: bool,
    gate: bool,
) -> Result<PlugResult, String> {
    let root = node_realpath(requested_root).map_err(|e| e.to_string())?;
    let meta = fs::metadata(&root).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }

    let unique: BTreeSet<Harness> = selected_harnesses.iter().copied().collect();
    let harnesses: Vec<Harness> = unique.into_iter().collect();
    let git_only = harnesses.len() == 1 && harnesses[0] == Harness::Git;
    plug_repository_internal(
        &root,
        &harnesses,
        harnesses.is_empty(),
        !git_only,
        git_only,
        write,
        gate,
    )
}

fn plug_repository_internal(
    root: &Path,
    harnesses: &[Harness],
    include_root_mcp_always: bool,
    preserve_existing_git_hook: bool,
    require_git_dir: bool,
    write: bool,
    gate: bool,
) -> Result<PlugResult, String> {
    let harness_set: BTreeSet<Harness> = harnesses.iter().copied().collect();
    let harness_names: Vec<String> = harnesses.iter().map(|h| h.as_str().to_string()).collect();

    let mut planned: Vec<PlannedWrite> = Vec::new();

    // 0. Pre-flight check on `.assertledger/plug.lock.json` parent directory before reading lock.
    let existing_lock = match inspect_parent_components(root, PLUG_LOCK_REL_PATH)? {
        ParentCheck::Ok => read_existing_lock(root)?,
        ParentCheck::SymlinkOrJunction { .. } => {
            return Err(format!("PLUG_SYMLINK_REFUSED: {PLUG_LOCK_REL_PATH}"));
        }
        ParentCheck::GitTextSymlinkToAgentsSkills { ancestor_rel }
        | ParentCheck::NonDirectory { ancestor_rel } => {
            planned.push(PlannedWrite::Conflict {
                rel_path: PLUG_LOCK_REL_PATH.to_string(),
                kind: "plug-lock".to_string(),
                detail: format!("parent path '{ancestor_rel}' exists and is not a directory"),
            });
            None
        }
    };
    let existing_lock_harnesses: Vec<String> = existing_lock
        .as_ref()
        .map(|lock| lock.harnesses.clone())
        .unwrap_or_default();
    let prev_lock_map: BTreeMap<String, PlugLockEntry> = existing_lock
        .map(|lock| {
            lock.entries
                .into_iter()
                .map(|e| (e.path.clone(), e))
                .collect()
        })
        .unwrap_or_default();

    // 1. Always manage portable skill `.agents/skills/assertledger/SKILL.md`.
    let portable_skill_plan = plan_managed_text_file(
        root,
        SKILL_REL_PATH,
        "skill",
        SKILL_MARKER,
        &portable_skill_content(),
        false,
        &prev_lock_map,
    )?;
    let portable_skill_available = !matches!(portable_skill_plan, PlannedWrite::Conflict { .. });
    planned.push(portable_skill_plan);

    // 2. Project-level read-only `.mcp.json` when applicable.
    let include_root_mcp = include_root_mcp_always
        || harness_set.contains(&Harness::ClaudeCode)
        || harness_set.contains(&Harness::Codex)
        || harness_set.contains(&Harness::Antigravity);
    if include_root_mcp {
        planned.push(plan_mcp_json_merge(
            root,
            ".mcp.json",
            "mcp-server",
            "mcpServers",
            read_only_mcp_entry(),
            &prev_lock_map,
        )?);
    }

    // 3. Cursor MCP, unified `/assertledger` skill (Cursor 2.4+), & stop hook.
    if harness_set.contains(&Harness::Cursor) {
        planned.push(plan_mcp_json_merge(
            root,
            ".cursor/mcp.json",
            "cursor-mcp-server",
            "mcpServers",
            read_only_mcp_entry(),
            &prev_lock_map,
        )?);
        planned.push(plan_optional_skill_mirror(
            root,
            CURSOR_SKILL_REL_PATH,
            "cursor-skill",
            &portable_skill_content(),
            portable_skill_available,
            &prev_lock_map,
        )?);
        planned.push(plan_cursor_hooks_merge(root, gate, &prev_lock_map)?);
    }

    // 4. VS Code read-only MCP config & Copilot Chat `/assertledger` prompt file.
    if harness_set.contains(&Harness::Vscode) {
        planned.push(plan_mcp_json_merge(
            root,
            ".vscode/mcp.json",
            "vscode-mcp-server",
            "servers",
            vscode_read_only_mcp_entry(),
            &prev_lock_map,
        )?);
        planned.push(plan_optional_skill_mirror(
            root,
            VSCODE_PROMPT_REL_PATH,
            "vscode-prompt",
            &vscode_prompt_content(),
            portable_skill_available,
            &prev_lock_map,
        )?);
    }

    // 5. Claude Code unified `/assertledger` skill & Stop hook (advisory by default; --strict when gate == true).
    if harness_set.contains(&Harness::ClaudeCode) {
        planned.push(plan_optional_skill_mirror(
            root,
            CLAUDE_SKILL_REL_PATH,
            "claude-skill",
            &portable_skill_content(),
            portable_skill_available,
            &prev_lock_map,
        )?);
        planned.push(plan_claude_settings_merge(root, gate, &prev_lock_map)?);
    }

    // 6. Git pre-push hook (handles standard `.git/` directories, Git worktrees, and custom `core.hooksPath`).
    // When `core.hooksPath` is set (e.g. Husky / `.vite-hooks/_`) or the repo is a Git worktree,
    // never write a dead `.git/hooks/pre-push` that Git would ignore; emit an explicit notice instead.
    if harness_set.contains(&Harness::Git) {
        let chain_cmd = if gate {
            "assertledger hook git --strict"
        } else {
            "assertledger hook git"
        };
        if let Some(git_info) = resolve_git_dirs(root) {
            match resolve_effective_git_hooks_path(&git_info) {
                EffectiveGitHooksPath::Indeterminate(reason) => {
                    let detail = format!(
                        "{reason}; refusing to install .git/hooks/pre-push blindly — chain '{chain_cmd}' in your active Git pre-push hook"
                    );
                    if preserve_existing_git_hook {
                        planned.push(PlannedWrite::SkipExisting {
                            rel_path: GIT_HOOK_REL_PATH.to_string(),
                            kind: "git-pre-push-hook".to_string(),
                            detail,
                        });
                    } else {
                        planned.push(PlannedWrite::Conflict {
                            rel_path: GIT_HOOK_REL_PATH.to_string(),
                            kind: "git-pre-push-hook".to_string(),
                            detail,
                        });
                    }
                }
                EffectiveGitHooksPath::Custom(custom_hp) => {
                    let detail = format!(
                        "custom Git core.hooksPath detected ('{custom_hp}'); .git/hooks/pre-push would be ignored — chain '{chain_cmd}' in {custom_hp}/pre-push"
                    );
                    if preserve_existing_git_hook {
                        planned.push(PlannedWrite::SkipExisting {
                            rel_path: GIT_HOOK_REL_PATH.to_string(),
                            kind: "git-pre-push-hook".to_string(),
                            detail,
                        });
                    } else {
                        planned.push(PlannedWrite::Conflict {
                            rel_path: GIT_HOOK_REL_PATH.to_string(),
                            kind: "git-pre-push-hook".to_string(),
                            detail,
                        });
                    }
                }
                EffectiveGitHooksPath::Default if git_info.is_worktree => {
                    let detail = format!(
                        "Git worktree detected (.git is a file); configure '{chain_cmd}' in the main repository's .git/hooks/pre-push"
                    );
                    if preserve_existing_git_hook {
                        planned.push(PlannedWrite::SkipExisting {
                            rel_path: GIT_HOOK_REL_PATH.to_string(),
                            kind: "git-pre-push-hook".to_string(),
                            detail,
                        });
                    } else {
                        planned.push(PlannedWrite::Conflict {
                            rel_path: GIT_HOOK_REL_PATH.to_string(),
                            kind: "git-pre-push-hook".to_string(),
                            detail,
                        });
                    }
                }
                EffectiveGitHooksPath::Default => {
                    let planned_git = plan_managed_text_file(
                        root,
                        GIT_HOOK_REL_PATH,
                        "git-pre-push-hook",
                        GIT_HOOK_MARKER,
                        &git_pre_push_hook_content(gate),
                        true,
                        &prev_lock_map,
                    )?;
                    let planned_git = match planned_git {
                        PlannedWrite::Conflict {
                            rel_path,
                            kind,
                            detail,
                        } if preserve_existing_git_hook
                            && detail == "existing user-owned file without AssertLedger marker" =>
                        {
                            PlannedWrite::SkipExisting {
                                rel_path,
                                kind,
                                detail: format!(
                                    "existing user-owned pre-push hook preserved; add '{chain_cmd}' to chain it"
                                ),
                            }
                        }
                        other => other,
                    };
                    planned.push(planned_git);
                }
            }
        } else if require_git_dir {
            planned.push(PlannedWrite::Conflict {
                rel_path: GIT_HOOK_REL_PATH.to_string(),
                kind: "git-pre-push-hook".to_string(),
                detail: ".git directory not found".to_string(),
            });
        }
    }

    let mut actions = Vec::with_capacity(planned.len());
    let mut conflicts = Vec::new();
    let mut any_change = false;

    for item in &planned {
        match item {
            PlannedWrite::Unchanged { rel_path, kind, .. }
            | PlannedWrite::AlreadyInstalledExternal { rel_path, kind } => {
                actions.push(PlugActionItem {
                    path: rel_path.clone(),
                    kind: kind.clone(),
                    action: "UNCHANGED".to_string(),
                    detail: None,
                });
            }
            PlannedWrite::Write {
                rel_path,
                kind,
                action,
                ..
            } => {
                any_change = true;
                actions.push(PlugActionItem {
                    path: rel_path.clone(),
                    kind: kind.clone(),
                    action: action.clone(),
                    detail: None,
                });
            }
            PlannedWrite::SkipExisting {
                rel_path,
                kind,
                detail,
            } => {
                actions.push(PlugActionItem {
                    path: rel_path.clone(),
                    kind: kind.clone(),
                    action: "SKIP_EXISTING".to_string(),
                    detail: Some(detail.clone()),
                });
            }
            PlannedWrite::Conflict {
                rel_path,
                kind,
                detail,
            } => {
                conflicts.push(rel_path.clone());
                actions.push(PlugActionItem {
                    path: rel_path.clone(),
                    kind: kind.clone(),
                    action: "CONFLICT".to_string(),
                    detail: Some(detail.clone()),
                });
            }
        }
    }

    let mode = if write { "write" } else { "dry-run" }.to_string();
    let lock_full = root.join(PLUG_LOCK_REL_PATH).to_string_lossy().into_owned();
    let has_blocking_hook = actions.iter().any(|a| {
        is_blocking_hook_path(&a.path) && !matches!(a.action.as_str(), "CONFLICT" | "SKIP_EXISTING")
    });
    let effective_gate = gate && has_blocking_hook;

    if !conflicts.is_empty() {
        return Ok(PlugResult {
            schema_version: "1.0.0".to_string(),
            operation: "plug".to_string(),
            mode,
            status: "CONFLICT".to_string(),
            gate: effective_gate,
            repository: root.to_string_lossy().into_owned(),
            harnesses: harness_names,
            actions,
            conflicts,
            lock_path: lock_full,
        });
    }

    if !write {
        return Ok(PlugResult {
            schema_version: "1.0.0".to_string(),
            operation: "plug".to_string(),
            mode,
            status: if any_change { "DRY_RUN" } else { "UNCHANGED" }.to_string(),
            gate: effective_gate,
            repository: root.to_string_lossy().into_owned(),
            harnesses: harness_names,
            actions,
            conflicts,
            lock_path: lock_full,
        });
    }

    // Apply all writes transactionally and build updated ownership lockfile.
    let mut lock_harnesses: BTreeSet<String> = existing_lock_harnesses.into_iter().collect();
    for h in &harness_names {
        lock_harnesses.insert(h.clone());
    }

    let final_gate = apply_planned_writes_transactional(
        root,
        &planned,
        prev_lock_map,
        lock_harnesses,
        write_file_safe,
    )?;

    Ok(PlugResult {
        schema_version: "1.0.0".to_string(),
        operation: "plug".to_string(),
        mode,
        status: if any_change { "WRITTEN" } else { "UNCHANGED" }.to_string(),
        gate: final_gate,
        repository: root.to_string_lossy().into_owned(),
        harnesses: harness_names,
        actions,
        conflicts,
        lock_path: lock_full,
    })
}

fn entry_matches_selection(entry: &PlugLockEntry, selection: HarnessSelection) -> bool {
    match selection {
        HarnessSelection::Auto | HarnessSelection::All => true,
        HarnessSelection::Single(harness) => match harness {
            Harness::ClaudeCode => {
                matches!(
                    entry.kind.as_str(),
                    "claude-stop-hook" | "claude-skill" | "mcp-server"
                )
            }
            Harness::Cursor => {
                matches!(
                    entry.kind.as_str(),
                    "cursor-stop-hook" | "cursor-skill" | "cursor-mcp-server"
                )
            }
            Harness::Vscode => {
                matches!(entry.kind.as_str(), "vscode-mcp-server" | "vscode-prompt")
            }
            Harness::Codex | Harness::Antigravity => {
                matches!(entry.kind.as_str(), "mcp-server" | "skill")
            }
            Harness::Git => entry.kind == "git-pre-push-hook",
        },
    }
}

fn remove_managed_json_entry(kind: &str, bytes: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut parsed: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let Some(root_obj) = parsed.as_object_mut() else {
        return Err("JSON root is not an object".to_string());
    };

    match kind {
        "mcp-server" | "cursor-mcp-server" => {
            if let Some(servers) = root_obj
                .get_mut("mcpServers")
                .and_then(Value::as_object_mut)
            {
                servers.remove("assertledger");
                if servers.is_empty() {
                    root_obj.remove("mcpServers");
                }
            }
        }
        "vscode-mcp-server" => {
            if let Some(servers) = root_obj.get_mut("servers").and_then(Value::as_object_mut) {
                servers.remove("assertledger");
                if servers.is_empty() {
                    root_obj.remove("servers");
                }
            }
        }
        "claude-stop-hook" => {
            if let Some(hooks) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) {
                if let Some(stop) = hooks.get_mut("Stop").and_then(Value::as_array_mut) {
                    stop.retain(|item| {
                        !item
                            .get("hooks")
                            .and_then(Value::as_array)
                            .is_some_and(|inner| {
                                inner.iter().any(|h| {
                                    h.get("command")
                                        .and_then(Value::as_str)
                                        .is_some_and(is_assertledger_claude_hook)
                                })
                            })
                    });
                    if stop.is_empty() {
                        hooks.remove("Stop");
                    }
                }
                if hooks.is_empty() {
                    root_obj.remove("hooks");
                }
            }
        }
        "cursor-stop-hook" => {
            if let Some(hooks) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) {
                if let Some(stop) = hooks.get_mut("stop").and_then(Value::as_array_mut) {
                    stop.retain(|item| {
                        item.get("command")
                            .and_then(Value::as_str)
                            .is_none_or(|c| !is_assertledger_cursor_hook(c))
                    });
                    if stop.is_empty() {
                        hooks.remove("stop");
                    }
                }
                if hooks.is_empty() {
                    root_obj.remove("hooks");
                }
            }
        }
        _ => return Ok(None),
    }

    if root_obj.is_empty() {
        return Ok(None);
    }
    let formatted = format_pretty_json(&parsed)?;
    Ok(Some(formatted.into_bytes()))
}

enum PlannedUnplug {
    DeleteFile {
        entry: PlugLockEntry,
    },
    StripJsonEntry {
        entry: PlugLockEntry,
        new_bytes: Vec<u8>,
    },
    AlreadyAbsent {
        entry: PlugLockEntry,
    },
    PreservedUserModified {
        entry: PlugLockEntry,
        detail: String,
    },
}

/// Executes `assertledger unplug` (dry-run by default; modifies only when `write == true`).
///
/// Only removes files/entries recorded in `.assertledger/plug.lock.json` whose SHA-256 still
/// matches what AssertLedger wrote, guaranteeing user-modified files are NEVER touched.
pub fn unplug_repository(
    requested_root: &Path,
    selection: HarnessSelection,
    write: bool,
) -> Result<PlugResult, String> {
    let root = node_realpath(requested_root).map_err(|e| e.to_string())?;
    let meta = fs::metadata(&root).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Err("REPOSITORY_ROOT_NOT_DIRECTORY".to_string());
    }

    let mode = if write { "write" } else { "dry-run" }.to_string();
    let lock_full = root.join(PLUG_LOCK_REL_PATH).to_string_lossy().into_owned();

    let Some(lock) = read_existing_lock(&root)? else {
        return Ok(PlugResult {
            schema_version: "1.0.0".to_string(),
            operation: "unplug".to_string(),
            mode,
            status: "UNCHANGED".to_string(),
            gate: false,
            repository: root.to_string_lossy().into_owned(),
            harnesses: Vec::new(),
            actions: Vec::new(),
            conflicts: Vec::new(),
            lock_path: lock_full,
        });
    };

    let mut targeted: Vec<PlugLockEntry> = Vec::new();
    let mut kept_in_lock: Vec<PlugLockEntry> = Vec::new();
    for entry in lock.entries {
        if entry_matches_selection(&entry, selection) {
            targeted.push(entry);
        } else {
            kept_in_lock.push(entry);
        }
    }

    let mut plans: Vec<PlannedUnplug> = Vec::with_capacity(targeted.len());
    for entry in targeted {
        if !is_allowed_managed_path(&entry.path) {
            return Err(format!("PLUG_LOCK_PATH_UNSAFE: {}", entry.path));
        }
        check_no_symlink_components(&root, &entry.path)?;
        let full = root.join(&entry.path);
        match fs::symlink_metadata(&full) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                plans.push(PlannedUnplug::AlreadyAbsent { entry });
            }
            Err(err) => return Err(err.to_string()),
            Ok(m) => {
                if !m.file_type().is_file() || m.file_type().is_symlink() {
                    plans.push(PlannedUnplug::PreservedUserModified {
                        entry,
                        detail: "target is no longer a regular file".to_string(),
                    });
                    continue;
                }
                let current_bytes = fs::read(&full).map_err(|e| e.to_string())?;
                let current_hash = sha256_bytes(&current_bytes);
                let hash_matches = current_hash == entry.sha256
                    || (entry.kind != "git-pre-push-hook"
                        && sha256_bytes(normalize_crlf_to_lf(&current_bytes).as_ref())
                            == entry.sha256);
                if !hash_matches {
                    plans.push(PlannedUnplug::PreservedUserModified {
                        entry,
                        detail: "file modified by user (SHA-256 differs from plug.lock.json)"
                            .to_string(),
                    });
                    continue;
                }
                if entry.created_by_assertledger {
                    plans.push(PlannedUnplug::DeleteFile { entry });
                } else {
                    match remove_managed_json_entry(&entry.kind, &current_bytes) {
                        Ok(Some(new_bytes)) => {
                            plans.push(PlannedUnplug::StripJsonEntry { entry, new_bytes });
                        }
                        Ok(None) => {
                            plans.push(PlannedUnplug::DeleteFile { entry });
                        }
                        Err(detail) => {
                            plans.push(PlannedUnplug::PreservedUserModified { entry, detail });
                        }
                    }
                }
            }
        }
    }

    let mut actions = Vec::with_capacity(plans.len());
    let mut conflicts = Vec::new();
    let mut any_change = false;

    for plan in &plans {
        match plan {
            PlannedUnplug::DeleteFile { entry } => {
                any_change = true;
                actions.push(PlugActionItem {
                    path: entry.path.clone(),
                    kind: entry.kind.clone(),
                    action: "DELETE".to_string(),
                    detail: None,
                });
            }
            PlannedUnplug::StripJsonEntry { entry, .. } => {
                any_change = true;
                actions.push(PlugActionItem {
                    path: entry.path.clone(),
                    kind: entry.kind.clone(),
                    action: "REMOVE_ENTRY".to_string(),
                    detail: None,
                });
            }
            PlannedUnplug::AlreadyAbsent { entry } => {
                actions.push(PlugActionItem {
                    path: entry.path.clone(),
                    kind: entry.kind.clone(),
                    action: "ABSENT".to_string(),
                    detail: None,
                });
            }
            PlannedUnplug::PreservedUserModified { entry, detail } => {
                conflicts.push(entry.path.clone());
                actions.push(PlugActionItem {
                    path: entry.path.clone(),
                    kind: entry.kind.clone(),
                    action: "PRESERVED".to_string(),
                    detail: Some(detail.clone()),
                });
            }
        }
    }

    if !write {
        let status = if !conflicts.is_empty() {
            "CONFLICT"
        } else if any_change {
            "DRY_RUN"
        } else {
            "UNCHANGED"
        };
        return Ok(PlugResult {
            schema_version: "1.0.0".to_string(),
            operation: "unplug".to_string(),
            mode,
            status: status.to_string(),
            gate: lock.gate,
            repository: root.to_string_lossy().into_owned(),
            harnesses: lock.harnesses,
            actions,
            conflicts,
            lock_path: lock_full,
        });
    }

    for plan in &plans {
        match plan {
            PlannedUnplug::DeleteFile { entry } => {
                let full = root.join(&entry.path);
                if full.exists() {
                    fs::remove_file(&full).map_err(|e| e.to_string())?;
                }
                cleanup_empty_ancestors(&root, &entry.path);
            }
            PlannedUnplug::StripJsonEntry { entry, new_bytes } => {
                write_file_safe(&root, &entry.path, new_bytes, false)?;
            }
            PlannedUnplug::AlreadyAbsent { .. } => {}
            PlannedUnplug::PreservedUserModified { entry, .. } => {
                // Keep untouched; retain record or drop ownership? Drop from lock since user owns it now.
                let _ = entry;
            }
        }
    }

    if kept_in_lock.is_empty() {
        let lock_file_path = root.join(PLUG_LOCK_REL_PATH);
        if lock_file_path.exists() {
            fs::remove_file(&lock_file_path).map_err(|e| e.to_string())?;
        }
        cleanup_empty_ancestors(&root, PLUG_LOCK_REL_PATH);
    } else {
        let updated = PlugLockFile {
            schema_version: "1.0.0".to_string(),
            gate: lock.gate,
            harnesses: lock.harnesses.clone(),
            entries: kept_in_lock,
        };
        let lock_json =
            format_pretty_json(&serde_json::to_value(&updated).map_err(|e| e.to_string())?)?;
        write_file_safe(&root, PLUG_LOCK_REL_PATH, lock_json.as_bytes(), false)?;
    }

    let status = if !conflicts.is_empty() {
        "CONFLICT"
    } else if any_change {
        "REMOVED"
    } else {
        "UNCHANGED"
    };

    Ok(PlugResult {
        schema_version: "1.0.0".to_string(),
        operation: "unplug".to_string(),
        mode,
        status: status.to_string(),
        gate: false,
        repository: root.to_string_lossy().into_owned(),
        harnesses: lock.harnesses,
        actions,
        conflicts,
        lock_path: lock_full,
    })
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static UNIT_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let seq = UNIT_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "assertledger-plug-unit-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir temp dir");
        dir
    }

    #[test]
    fn resolve_rel_symlink_target_handles_valid_and_rejects_unsafe_paths() {
        assert_eq!(
            resolve_rel_symlink_target(".cursor/skills", "../.agents/skills").as_deref(),
            Some(".agents/skills")
        );
        assert_eq!(
            resolve_rel_symlink_target(".claude/skills", r"..\.agents\skills").as_deref(),
            Some(".agents/skills")
        );
        assert_eq!(
            resolve_rel_symlink_target(".cursor/skills", "../.agents/skills/").as_deref(),
            Some(".agents/skills")
        );
        // Must reject root escapes, absolute paths, drive letters, double slashes, and NUL bytes.
        assert_eq!(
            resolve_rel_symlink_target(".cursor/skills", "../../.agents/skills"),
            None
        );
        assert_eq!(
            resolve_rel_symlink_target(".cursor/skills", "/etc/passwd"),
            None
        );
        assert_eq!(
            resolve_rel_symlink_target(".cursor/skills", r"C:\.agents\skills"),
            None
        );
        assert_eq!(
            resolve_rel_symlink_target(".cursor/skills", "..//.agents/skills"),
            None
        );
        assert_eq!(
            resolve_rel_symlink_target(".cursor/skills", "../.agents\0/skills"),
            None
        );
    }

    #[test]
    fn git_text_symlink_detector_accepts_exact_links_and_rejects_ordinary_files() {
        let root = temp_dir("text-symlink");
        fs::create_dir_all(root.join(".agents/skills")).unwrap();
        fs::create_dir_all(root.join(".cursor")).unwrap();
        let link = root.join(".cursor/skills");

        for valid in [
            "../.agents/skills",
            "../.agents/skills\n",
            "..\\.agents\\skills\r\n",
        ] {
            fs::write(&link, valid).unwrap();
            let meta = fs::symlink_metadata(&link).unwrap();
            assert!(
                is_git_text_symlink_to_agents_skills(&root, &link, ".cursor/skills", meta.len()),
                "expected valid Git text symlink for {valid:?}"
            );
        }

        for invalid in [
            "",
            "../.agents/skills\nextra line\n",
            " ../.agents/skills ",
            "../other/skills",
            "just a user note",
            "../.agents/skills\0",
        ] {
            fs::write(&link, invalid).unwrap();
            let meta = fs::symlink_metadata(&link).unwrap();
            assert!(
                !is_git_text_symlink_to_agents_skills(&root, &link, ".cursor/skills", meta.len()),
                "must NOT misclassify ordinary file as Git text symlink: {invalid:?}"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn transactional_apply_rolls_back_all_writes_on_mid_apply_or_lock_failure() {
        let root = temp_dir("rollback");
        fs::create_dir_all(root.join(".cursor")).unwrap();
        let original_mcp = "{\n  \"mcpServers\": {\n    \"existing\": { \"command\": \"demo\", \"args\": [] }\n  }\n}\n";
        fs::write(root.join(".mcp.json"), original_mcp).unwrap();

        let planned = vec![
            PlannedWrite::Write {
                rel_path: SKILL_REL_PATH.to_string(),
                kind: "skill".to_string(),
                action: "CREATE".to_string(),
                content: b"new skill\n".to_vec(),
                executable: false,
                created_by_assertledger: true,
            },
            PlannedWrite::Write {
                rel_path: ".mcp.json".to_string(),
                kind: "mcp-server".to_string(),
                action: "MERGE".to_string(),
                content: b"{\"mcpServers\":{\"mutated\":true}}\n".to_vec(),
                executable: false,
                created_by_assertledger: false,
            },
            PlannedWrite::Write {
                rel_path: ".cursor/mcp.json".to_string(),
                kind: "cursor-mcp-server".to_string(),
                action: "CREATE".to_string(),
                content: b"{\"mcpServers\":{}}\n".to_vec(),
                executable: false,
                created_by_assertledger: true,
            },
        ];

        // Case 1: Fail on third file write -> skill must be removed, .mcp.json restored, pre-existing .cursor preserved.
        let err = apply_planned_writes_transactional(
            &root,
            &planned,
            BTreeMap::new(),
            BTreeSet::new(),
            |r, rel, bytes, exec| {
                if rel == ".cursor/mcp.json" {
                    return Err("SIMULATED_IO_ERROR".to_string());
                }
                write_file_safe(r, rel, bytes, exec)
            },
        )
        .expect_err("simulated mid-apply error must propagate");
        assert_eq!(err, "SIMULATED_IO_ERROR");
        assert!(!root.join(SKILL_REL_PATH).exists());
        assert!(
            !root.join(".agents").exists(),
            "newly created empty dirs must be cleaned up on rollback"
        );
        assert_eq!(
            fs::read_to_string(root.join(".mcp.json")).unwrap(),
            original_mcp,
            "modified existing file must be restored verbatim"
        );
        assert!(
            root.join(".cursor").is_dir(),
            "pre-existing .cursor directory must NOT be deleted on rollback"
        );
        assert!(!root.join(PLUG_LOCK_REL_PATH).exists());

        // Case 2: Fail on final lockfile write -> ALL planned writes must also be rolled back.
        let lock_err = apply_planned_writes_transactional(
            &root,
            &planned,
            BTreeMap::new(),
            BTreeSet::new(),
            |r, rel, bytes, exec| {
                if rel == PLUG_LOCK_REL_PATH {
                    return Err("SIMULATED_LOCK_WRITE_ERROR".to_string());
                }
                write_file_safe(r, rel, bytes, exec)
            },
        )
        .expect_err("simulated lockfile write error must propagate");
        assert_eq!(lock_err, "SIMULATED_LOCK_WRITE_ERROR");
        assert!(!root.join(SKILL_REL_PATH).exists());
        assert!(!root.join(".cursor/mcp.json").exists());
        assert_eq!(
            fs::read_to_string(root.join(".mcp.json")).unwrap(),
            original_mcp
        );
        assert!(!root.join(PLUG_LOCK_REL_PATH).exists());
        assert!(!root.join(".assertledger").exists());

        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod crlf_tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempRepo(PathBuf);

    impl TempRepo {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("al-plug-crlf-{label}-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join(".git").join("hooks")).expect("create .git/hooks");
            fs::create_dir_all(dir.join(".github").join("prompts"))
                .expect("create .github/prompts");
            Self(dir)
        }
    }

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn managed_text_files_checked_out_with_crlf_stay_unchanged_and_unplug_cleanly() {
        let repo = TempRepo::new("prompt");
        let installed = plug_repository_with_gate(&repo.0, HarnessSelection::All, true, true)
            .expect("plug install --gate");
        assert_eq!(installed.status, "WRITTEN");

        // Simulate `git checkout` on Windows with `core.autocrlf=true` converting LF -> CRLF.
        let prompt_path = repo.0.join(".github/prompts/assertledger.prompt.md");
        let lf_content = fs::read_to_string(&prompt_path).expect("read prompt");
        assert!(!lf_content.contains("\r\n"));
        let crlf_content = lf_content.replace('\n', "\r\n");
        fs::write(&prompt_path, crlf_content.as_bytes()).expect("write CRLF prompt");

        // Dry-run status check must report UNCHANGED (not DRY_RUN).
        let check = plug_repository_with_gate(&repo.0, HarnessSelection::All, false, true)
            .expect("plug status dry-run");
        assert_eq!(
            check.status, "UNCHANGED",
            "CRLF line endings on committed prompt file should not trigger DRY_RUN: {:?}",
            check.actions
        );

        // Unplug must recognize the CRLF file as unmodified even when plug.lock.json holds the original LF digest.
        let removed =
            unplug_repository(&repo.0, HarnessSelection::All, true).expect("unplug --write");
        assert_eq!(removed.status, "REMOVED");
        assert!(
            !prompt_path.exists(),
            "CRLF-checked-out managed prompt file should be cleanly deleted on unplug"
        );
    }

    #[test]
    fn unchanged_crlf_file_preserves_raw_byte_lockfile_digest() {
        let repo = TempRepo::new("lock-compat");
        let installed = plug_repository_with_gate(&repo.0, HarnessSelection::All, true, false)
            .expect("plug install");
        assert_eq!(installed.status, "WRITTEN");

        let prompt_path = repo.0.join(".github/prompts/assertledger.prompt.md");
        let lf_content = fs::read_to_string(&prompt_path).expect("read prompt");
        let crlf_bytes = lf_content.replace('\n', "\r\n").into_bytes();
        fs::write(&prompt_path, &crlf_bytes).expect("write CRLF prompt");

        // Re-running plug --write (e.g. enabling --gate) leaves the CRLF prompt untouched and
        // preserves raw-byte SHA-256 recording in plug.lock.json for compatibility with older clients.
        let updated = plug_repository_with_gate(&repo.0, HarnessSelection::All, true, true)
            .expect("plug --write --gate");
        assert_eq!(updated.status, "WRITTEN");

        let lock_text =
            fs::read_to_string(repo.0.join(PLUG_LOCK_REL_PATH)).expect("read plug.lock.json");
        let lock: PlugLockFile = serde_json::from_str(&lock_text).expect("parse plug.lock.json");
        let prompt_entry = lock
            .entries
            .iter()
            .find(|e| e.path == ".github/prompts/assertledger.prompt.md")
            .expect("prompt lock entry");
        assert_eq!(prompt_entry.sha256, sha256_bytes(&crlf_bytes));

        let removed =
            unplug_repository(&repo.0, HarnessSelection::All, true).expect("unplug --write");
        assert_eq!(removed.status, "REMOVED");
        assert!(!prompt_path.exists());
    }

    #[test]
    fn executable_git_hook_still_enforces_strict_lf() {
        let repo = TempRepo::new("hook");
        let installed = plug_repository_with_gate(&repo.0, HarnessSelection::All, true, true)
            .expect("plug install --gate");
        assert_eq!(installed.status, "WRITTEN");

        let hook_path = repo.0.join(".git/hooks/pre-push");
        let lf_hook = fs::read_to_string(&hook_path).expect("read pre-push hook");
        fs::write(&hook_path, lf_hook.replace('\n', "\r\n").as_bytes()).expect("write CRLF hook");

        let check = plug_repository_with_gate(&repo.0, HarnessSelection::All, false, true)
            .expect("plug dry-run after CRLF hook");
        assert_eq!(
            check.status, "DRY_RUN",
            "executable git hook with CRLF must still be flagged for UPDATE back to LF"
        );
        assert!(
            check
                .actions
                .iter()
                .any(|a| a.path == ".git/hooks/pre-push" && a.action == "UPDATE")
        );
    }
}
