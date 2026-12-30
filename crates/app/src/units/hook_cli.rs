//! Pure-Rust harness hook adapters (`assertledger hook <claude-code|cursor|codex|git>`).
//!
//! Reads bounded stdin (<= 1 MiB), auto-discovers the repository's AssertLedger proof manifest,
//! executes pure-Rust in-memory cryptographic replay, and emits harness-native output.
//! Advisory (non-blocking) by default unless `--strict` is explicitly requested.

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use assertledger_core::contracts::parsers::manifest::parse_versioned_evidence_manifest;
use assertledger_core::evidence::replay_evidence_manifest;
use serde_json::{Value, json};

use crate::units::brief::{self, Lang};

const MAX_STDIN_BYTES: usize = 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_HOOK_STATE_BYTES: u64 = 16 * 1024;
const HOOK_STATE_REL_PATH: &str = ".assertledger/.hook-last-state.json";

const MANIFEST_DISCOVERY_CANDIDATES: &[&str] = &[
    ".assertledger/last-manifest.json",
    ".assertledger/check-evidence/manifest.json",
    "preuve.json",
    "manifest.json",
    "proof.json",
    "assertledger-manifest.json",
];

const HOOK_USAGE: &str = "\
Usage: assertledger hook <claude-code|cursor|codex|git> [options]

Run a fast, non-blocking proof replay hook for an AI harness or Git.

Options:
  --root <dir>         Repository root directory (defaults to stdin cwd or current dir)
  --manifest <path>    Explicit path to an AssertLedger evidence manifest
  --strict             Block (non-zero exit / continue: false) on invalid or failed proofs
  --lang <fr|en>       Output language (defaults to ASSERTLEDGER_LANG / LC_ALL / LANG)
  -h, --help           Show this help message
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookHarness {
    ClaudeCode,
    Cursor,
    Codex,
    Git,
}

impl HookHarness {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude-code" => Ok(HookHarness::ClaudeCode),
            "cursor" => Ok(HookHarness::Cursor),
            "codex" => Ok(HookHarness::Codex),
            "git" => Ok(HookHarness::Git),
            _ => Err(format!(
                "Unknown hook harness '{raw}': expected claude-code|cursor|codex|git"
            )),
        }
    }
}

#[derive(Debug)]
struct HookOptions {
    harness: Option<HookHarness>,
    root: Option<PathBuf>,
    manifest: Option<PathBuf>,
    strict: bool,
    lang: Option<Lang>,
    help: bool,
}

fn parse_hook_args(args: &[String]) -> Result<HookOptions, String> {
    let mut opts = HookOptions {
        harness: None,
        root: None,
        manifest: None,
        strict: false,
        lang: None,
        help: false,
    };

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => {
                opts.help = true;
                return Ok(opts);
            }
            "--strict" => {
                opts.strict = true;
                idx += 1;
            }
            "--root" => {
                let Some(val) = args.get(idx + 1) else {
                    return Err("Missing value for --root".to_string());
                };
                if val.is_empty() || val.starts_with('-') {
                    return Err(format!("Invalid value for --root: '{val}'"));
                }
                opts.root = Some(PathBuf::from(val));
                idx += 2;
            }
            other if other.starts_with("--root=") => {
                let val = &other["--root=".len()..];
                if val.is_empty() {
                    return Err("Missing value for --root".to_string());
                }
                opts.root = Some(PathBuf::from(val));
                idx += 1;
            }
            "--manifest" => {
                let Some(val) = args.get(idx + 1) else {
                    return Err("Missing value for --manifest".to_string());
                };
                if val.is_empty() || val.starts_with('-') {
                    return Err(format!("Invalid value for --manifest: '{val}'"));
                }
                opts.manifest = Some(PathBuf::from(val));
                idx += 2;
            }
            other if other.starts_with("--manifest=") => {
                let val = &other["--manifest=".len()..];
                if val.is_empty() {
                    return Err("Missing value for --manifest".to_string());
                }
                opts.manifest = Some(PathBuf::from(val));
                idx += 1;
            }
            "--lang" => {
                let Some(val) = args.get(idx + 1) else {
                    return Err("Missing value for --lang".to_string());
                };
                if val.starts_with('-') {
                    return Err(format!("Invalid value for --lang: '{val}'"));
                }
                opts.lang = Some(brief::parse_lang(val)?);
                idx += 2;
            }
            other if other.starts_with("--lang=") => {
                let val = &other["--lang=".len()..];
                opts.lang = Some(brief::parse_lang(val)?);
                idx += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("Unknown flag: {other}"));
            }
            positional => {
                if opts.harness.is_some() {
                    return Err(format!("Unexpected positional argument: '{positional}'"));
                }
                opts.harness = Some(HookHarness::parse(positional)?);
                idx += 1;
            }
        }
    }

    if opts.harness.is_none() {
        return Err("Missing hook harness: expected claude-code|cursor|codex|git".to_string());
    }

    Ok(opts)
}

#[derive(Debug, Default)]
struct StdinHookContext {
    cwd: Option<PathBuf>,
    hook_event_name: Option<String>,
    stop_hook_active: bool,
    session_id: Option<String>,
    has_payload: bool,
}

fn parse_stdin_context(raw: &[u8]) -> StdinHookContext {
    if raw.is_empty() {
        return StdinHookContext::default();
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        return StdinHookContext::default();
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return StdinHookContext::default();
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) else {
        return StdinHookContext::default();
    };

    let cwd = map
        .get("cwd")
        .and_then(Value::as_str)
        .or_else(|| map.get("workspace_root").and_then(Value::as_str))
        .or_else(|| map.get("workspaceRoot").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let hook_event_name = map
        .get("hook_event_name")
        .and_then(Value::as_str)
        .or_else(|| map.get("hookEventName").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let stop_hook_active = map
        .get("stop_hook_active")
        .and_then(Value::as_bool)
        .or_else(|| map.get("stopHookActive").and_then(Value::as_bool))
        .unwrap_or(false);

    let session_id = map
        .get("session_id")
        .and_then(Value::as_str)
        .or_else(|| map.get("sessionId").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    StdinHookContext {
        cwd,
        hook_event_name,
        stop_hook_active,
        session_id,
        has_payload: true,
    }
}

fn is_symlink_or_reparse(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| assertledger_engine::scan::is_symlink_or_reparse_dir(&m))
        .unwrap_or(false)
}

fn read_last_hook_fingerprint(root: &Path) -> Option<String> {
    let state_dir = root.join(".assertledger");
    if is_symlink_or_reparse(&state_dir) {
        return None;
    }
    let state_path = root.join(HOOK_STATE_REL_PATH);
    let meta = fs::symlink_metadata(&state_path).ok()?;
    if assertledger_engine::scan::is_symlink_or_reparse_dir(&meta)
        || !meta.file_type().is_file()
        || meta.len() > MAX_HOOK_STATE_BYTES
    {
        return None;
    }
    let raw = fs::read_to_string(&state_path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    val.get("fingerprint")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

fn write_last_hook_fingerprint(root: &Path, fingerprint: &str) {
    let state_dir = root.join(".assertledger");
    if is_symlink_or_reparse(&state_dir) {
        return;
    }
    if !state_dir.exists() && fs::create_dir_all(&state_dir).is_err() {
        return;
    }
    if is_symlink_or_reparse(&state_dir) {
        return;
    }
    let state_path = root.join(HOOK_STATE_REL_PATH);
    if is_symlink_or_reparse(&state_path) {
        return;
    }
    let payload = json!({
        "schemaVersion": "1.0.0",
        "fingerprint": fingerprint,
    });
    if let Ok(bytes) = serde_json::to_vec(&payload) {
        let _ = fs::write(&state_path, bytes);
    }
}

fn manifest_digest_hint(path: &Path) -> String {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return "missing".to_string();
    };
    if assertledger_engine::scan::is_symlink_or_reparse_dir(&meta)
        || !meta.file_type().is_file()
        || meta.len() > MAX_MANIFEST_BYTES as u64
    {
        return "unreadable".to_string();
    }
    let Ok(raw) = fs::read(path) else {
        return "unreadable".to_string();
    };
    assertledger_engine::common::sha256_bytes(&raw)
}

fn read_bounded_stdin_safe() -> Vec<u8> {
    if io::stdin().is_terminal() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    let mut limited = io::stdin().lock().take(MAX_STDIN_BYTES as u64);
    let _ = limited.read_to_end(&mut buf);
    buf
}

fn discover_manifest(root: &Path) -> Option<(PathBuf, String)> {
    for rel in MANIFEST_DISCOVERY_CANDIDATES {
        let candidate = root.join(rel);
        if candidate.is_file() {
            return Some((candidate, (*rel).to_string()));
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProofEvalStatus {
    Ok,
    /// Intact, `VERIFIED` evidence that does not describe the current checkout.
    NotCurrent,
    Failed,
    Missing,
}

impl ProofEvalStatus {
    fn as_codex_status(self) -> &'static str {
        match self {
            ProofEvalStatus::Ok => "ok",
            ProofEvalStatus::NotCurrent | ProofEvalStatus::Failed => "failed",
            ProofEvalStatus::Missing => "missing",
        }
    }
}

fn evaluate_manifest_file(
    path: &Path,
    display_label: &str,
    root: &Path,
    lang: Lang,
) -> (ProofEvalStatus, String, &'static str) {
    let meta = match fs::metadata(path) {
        Ok(m) if m.is_file() && m.len() <= MAX_MANIFEST_BYTES as u64 => m,
        _ => {
            let replay = json!({
                "valid": false,
                "schemaValid": false,
                "decisionDigestValid": false,
                "artifactDigestValid": false,
                "decisionSemanticsValid": false,
            });
            let brief_text =
                brief::render_replay_brief(&Value::Null, &replay, lang, Some(display_label));
            return (
                ProofEvalStatus::Failed,
                brief_text.trim().to_string(),
                "invalid",
            );
        }
    };
    let _ = meta;

    let Ok(raw) = fs::read(path) else {
        let replay = json!({
            "valid": false,
            "schemaValid": false,
            "decisionDigestValid": false,
            "artifactDigestValid": false,
            "decisionSemanticsValid": false,
        });
        let brief_text =
            brief::render_replay_brief(&Value::Null, &replay, lang, Some(display_label));
        return (
            ProofEvalStatus::Failed,
            brief_text.trim().to_string(),
            "invalid",
        );
    };

    let Ok(manifest_val) = serde_json::from_slice::<Value>(&raw) else {
        let replay = json!({
            "valid": false,
            "schemaValid": false,
            "decisionDigestValid": false,
            "artifactDigestValid": false,
            "decisionSemanticsValid": false,
        });
        let brief_text =
            brief::render_replay_brief(&Value::Null, &replay, lang, Some(display_label));
        return (
            ProofEvalStatus::Failed,
            brief_text.trim().to_string(),
            "invalid",
        );
    };

    if parse_versioned_evidence_manifest(&manifest_val).is_err() {
        let replay = json!({
            "valid": false,
            "schemaValid": false,
            "decisionDigestValid": false,
            "artifactDigestValid": false,
            "decisionSemanticsValid": false,
        });
        let brief_text =
            brief::render_replay_brief(&manifest_val, &replay, lang, Some(display_label));
        return (
            ProofEvalStatus::Failed,
            brief_text.trim().to_string(),
            "invalid",
        );
    }

    let replayed = replay_evidence_manifest(&manifest_val);
    let replay_json = json!({
        "valid": replayed.valid,
        "schemaValid": true,
        "decisionDigestValid": replayed.decision_digest_valid,
        "artifactDigestValid": replayed.artifact_digest_valid,
        "decisionSemanticsValid": replayed.decision_semantics_valid,
    });

    let brief_text =
        brief::render_replay_brief(&manifest_val, &replay_json, lang, Some(display_label));
    let decision_ok = manifest_val
        .get("decision")
        .and_then(|d| d.get("status"))
        .and_then(Value::as_str)
        == Some("VERIFIED");

    if !(replayed.valid && decision_ok) {
        return (
            ProofEvalStatus::Failed,
            brief_text.trim().to_string(),
            "invalid",
        );
    }

    let (freshness, stale, _, _) =
        crate::units::unix_cli::assess_manifest_git_freshness(&manifest_val, root);
    if stale {
        let stale_msg = match (freshness, lang) {
            ("dirty", Lang::Fr) => format!(
                "[NON] Preuve obsolete ({display_label}) : copie de travail modifiee depuis HEAD. Relancez la preuve sur un etat propre."
            ),
            ("dirty", Lang::En) => format!(
                "[FAIL] Stale proof ({display_label}): working tree has uncommitted tracked changes relative to HEAD. Re-run proof on a clean checkout."
            ),
            ("unbound", Lang::Fr) => format!(
                "[NON] Preuve non liee a HEAD ({display_label}) : provenance Git absente. Depuis une copie de travail propre, relancez `assertledger check` ou `assertledger verify --out .assertledger/last-manifest.json`."
            ),
            ("unbound", Lang::En) => format!(
                "[FAIL] Unbound proof ({display_label}): missing Git reference commit provenance. From a clean checkout, re-run `assertledger check` or `assertledger verify --out .assertledger/last-manifest.json`."
            ),
            (_, Lang::Fr) => format!(
                "[NON] Preuve obsolete ({display_label}) : HEAD a change depuis la preuve. Relancez la preuve sur le commit courant."
            ),
            (_, Lang::En) => format!(
                "[FAIL] Stale proof ({display_label}): HEAD moved since proof was produced. Re-run proof on current HEAD."
            ),
        };
        return (ProofEvalStatus::NotCurrent, stale_msg, freshness);
    }

    (
        ProofEvalStatus::Ok,
        brief_text.trim().to_string(),
        freshness,
    )
}

pub fn run_hook_with_io(
    args: &[String],
    stdin_bytes: &[u8],
    cwd: &Path,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> i32 {
    let opts = match parse_hook_args(args) {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(stderr, "{msg}");
            let _ = write!(stderr, "{HOOK_USAGE}");
            return 64;
        }
    };

    if opts.help {
        let _ = write!(stdout, "{HOOK_USAGE}");
        return 0;
    }

    let Some(harness) = opts.harness else {
        let _ = write!(stderr, "{HOOK_USAGE}");
        return 64;
    };

    let lang = brief::resolve_lang(opts.lang);
    let stdin_ctx = parse_stdin_context(stdin_bytes);
    let effective_root = opts
        .root
        .or(stdin_ctx.cwd)
        .unwrap_or_else(|| cwd.to_path_buf());

    let (status, summary, manifest_sig, freshness_sig) = if let Some(explicit_manifest) =
        opts.manifest
    {
        let full_path = if explicit_manifest.is_absolute() {
            explicit_manifest.clone()
        } else {
            effective_root.join(&explicit_manifest)
        };
        let label = explicit_manifest.to_string_lossy().into_owned();
        let sig = manifest_digest_hint(&full_path);
        let (st, sum, fresh) = evaluate_manifest_file(&full_path, &label, &effective_root, lang);
        (st, sum, sig, fresh)
    } else if let Some((found_path, rel_label)) = discover_manifest(&effective_root) {
        let sig = manifest_digest_hint(&found_path);
        let (st, sum, fresh) =
            evaluate_manifest_file(&found_path, &rel_label, &effective_root, lang);
        (st, sum, sig, fresh)
    } else {
        let missing_summary = if assertledger_engine::plug::resolve_git_dirs(&effective_root)
            .is_some_and(|git| git.is_worktree)
        {
            brief::render_missing_worktree_manifest_brief(lang)
        } else {
            brief::render_missing_manifest_brief(lang)
        };
        (
            ProofEvalStatus::Missing,
            missing_summary.trim().to_string(),
            "missing".to_string(),
            "missing",
        )
    };

    // A turn ends in the middle of the work: edits are uncommitted, so no proof can describe the
    // checkout yet and blocking would demand the impossible on every answer. Broken or missing
    // evidence still blocks here; whether the proof is current is enforced at delivery (`git`).
    // The event must be explicit: an unreadable payload is not a turn end.
    let is_turn_end = harness != HookHarness::Git
        && stdin_ctx
            .hook_event_name
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case("stop"));
    let deferred = opts.strict && is_turn_end && status == ProofEvalStatus::NotCurrent;
    let should_block = opts.strict && status != ProofEvalStatus::Ok && !deferred;
    let summary = if deferred {
        brief::render_deferred_proof_note(freshness_sig, lang)
    } else {
        summary
    };
    let git_head_sig = format!(
        "{}|{}",
        assertledger_engine::plug::read_git_head_oid(&effective_root)
            .unwrap_or_else(|| "no-git".to_string()),
        freshness_sig
    );

    match harness {
        HookHarness::ClaudeCode => {
            // Anti-loop guard for non-blocking/advisory or already-verified Stop hooks.
            // In `--strict` mode with missing/invalid proof (`should_block == true`), ALWAYS fail
            // closed even on `stop_hook_active: true` so retries cannot bypass the blocking gate.
            if stdin_ctx.stop_hook_active && !should_block {
                return 0;
            }
            let event_name = stdin_ctx
                .hook_event_name
                .unwrap_or_else(|| "Stop".to_string());
            let is_stop_event = event_name.eq_ignore_ascii_case("stop");

            if !should_block && stdin_ctx.has_payload {
                // On Stop hooks, stay completely silent once the proof is verified, and stay
                // silent whenever nothing changed since the last reported state.
                if is_stop_event && status == ProofEvalStatus::Ok {
                    let fp = format!(
                        "claude-code|{}|{}|{}|{}",
                        stdin_ctx.session_id.as_deref().unwrap_or(""),
                        status.as_codex_status(),
                        manifest_sig,
                        git_head_sig
                    );
                    write_last_hook_fingerprint(&effective_root, &fp);
                    return 0;
                }
                let fp = format!(
                    "claude-code|{}|{}|{}|{}",
                    stdin_ctx.session_id.as_deref().unwrap_or(""),
                    status.as_codex_status(),
                    manifest_sig,
                    git_head_sig
                );
                if read_last_hook_fingerprint(&effective_root).as_deref() == Some(fp.as_str()) {
                    return 0;
                }
                write_last_hook_fingerprint(&effective_root, &fp);
            }

            // Never emit `hookSpecificOutput.additionalContext` on advisory Stop hooks because
            // Claude Code treats it as new context and wakes the assistant for empty turns.
            let payload = if should_block {
                json!({
                    "continue": false,
                    "decision": "block",
                    "reason": summary,
                    "systemMessage": summary,
                })
            } else if is_stop_event {
                json!({
                    "continue": true,
                    "systemMessage": summary,
                })
            } else {
                json!({
                    "continue": true,
                    "systemMessage": summary,
                    "hookSpecificOutput": {
                        "hookEventName": event_name,
                        "additionalContext": summary,
                    }
                })
            };
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string(&payload).unwrap_or_default()
            );
            if should_block { 2 } else { 0 }
        }
        HookHarness::Cursor => {
            if stdin_ctx.stop_hook_active && !should_block {
                return 0;
            }
            if !should_block && stdin_ctx.has_payload {
                let fp = format!(
                    "cursor|{}|{}|{}|{}",
                    stdin_ctx.session_id.as_deref().unwrap_or(""),
                    status.as_codex_status(),
                    manifest_sig,
                    git_head_sig
                );
                if status == ProofEvalStatus::Ok
                    || read_last_hook_fingerprint(&effective_root).as_deref() == Some(fp.as_str())
                {
                    write_last_hook_fingerprint(&effective_root, &fp);
                    return 0;
                }
                write_last_hook_fingerprint(&effective_root, &fp);
            }
            let payload = json!({
                "continue": !should_block,
                "userMessage": summary,
                "agentMessage": summary,
            });
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string(&payload).unwrap_or_default()
            );
            if should_block { 2 } else { 0 }
        }
        HookHarness::Codex => {
            let payload = json!({
                "status": status.as_codex_status(),
                "summary": summary,
            });
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string(&payload).unwrap_or_default()
            );
            if should_block { 1 } else { 0 }
        }
        HookHarness::Git => {
            let _ = writeln!(stdout, "{summary}");
            if should_block { 1 } else { 0 }
        }
    }
}

pub fn run_hook_command(args: &[String]) -> i32 {
    let needs_stdin = matches!(
        parse_hook_args(args),
        Ok(HookOptions {
            help: false,
            harness: Some(HookHarness::ClaudeCode | HookHarness::Cursor | HookHarness::Codex),
            ..
        })
    );
    let stdin_bytes = if needs_stdin {
        read_bounded_stdin_safe()
    } else {
        Vec::new()
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_hook_with_io(args, &stdin_bytes, &cwd, &mut stdout, &mut stderr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stdin_json_and_handles_garbage_safely() {
        let ctx = parse_stdin_context(br#"{"cwd":"/tmp/demo","hook_event_name":"PostToolUse"}"#);
        assert_eq!(ctx.cwd, Some(PathBuf::from("/tmp/demo")));
        assert_eq!(ctx.hook_event_name.as_deref(), Some("PostToolUse"));

        let empty = parse_stdin_context(b"");
        assert!(empty.cwd.is_none());
        assert!(empty.hook_event_name.is_none());

        let non_json = parse_stdin_context(b"not valid json at all\xff");
        assert!(non_json.cwd.is_none());
        assert!(non_json.hook_event_name.is_none());
    }

    #[test]
    fn missing_manifest_is_advisory_for_all_harnesses() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-hook-unit-empty-{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);

        for (harness, expected_key) in [
            ("claude-code", "systemMessage"),
            ("cursor", "agentMessage"),
            ("codex", "summary"),
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_hook_with_io(
                &[
                    harness.to_string(),
                    "--root".to_string(),
                    dir.to_string_lossy().into_owned(),
                    "--lang".to_string(),
                    "en".to_string(),
                ],
                b"",
                &dir,
                &mut out,
                &mut err,
            );
            assert_eq!(code, 0);
            assert!(err.is_empty());
            let val: Value = serde_json::from_slice(&out).expect("valid hook json");
            assert!(val.get(expected_key).is_some());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_mode_blocks_on_missing_manifest_for_all_harnesses() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-hook-unit-strict-missing-{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);

        for (harness, expected_code, check_continue_false) in [
            ("claude-code", 2, true),
            ("cursor", 2, true),
            ("codex", 1, false),
            ("git", 1, false),
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_hook_with_io(
                &[
                    harness.to_string(),
                    "--root".to_string(),
                    dir.to_string_lossy().into_owned(),
                    "--strict".to_string(),
                    "--lang".to_string(),
                    "en".to_string(),
                ],
                b"",
                &dir,
                &mut out,
                &mut err,
            );
            assert_eq!(
                code, expected_code,
                "{harness} --strict must block when manifest is missing"
            );
            assert!(err.is_empty());
            if check_continue_false {
                let val: Value = serde_json::from_slice(&out).expect("valid hook json");
                assert_eq!(
                    val.get("continue").and_then(Value::as_bool),
                    Some(false),
                    "{harness} --strict must return continue=false on missing manifest"
                );
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn claude_stop_hook_prevents_infinite_loop_and_silences_unchanged_or_ok_state() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-hook-stop-loop-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // 1a. stop_hook_active=true in advisory mode -> completely silent exit 0
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_hook_with_io(
            &[
                "claude-code".to_string(),
                "--root".to_string(),
                dir.to_string_lossy().into_owned(),
                "--lang".to_string(),
                "en".to_string(),
            ],
            br#"{"hook_event_name":"Stop","stop_hook_active":true,"session_id":"s1"}"#,
            &dir,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0);
        assert!(
            out.is_empty(),
            "advisory stop_hook_active=true must emit empty stdout"
        );
        assert!(err.is_empty());

        // 1b. stop_hook_active=true in `--strict` mode with missing proof -> MUST still block
        let mut strict_retry_out = Vec::new();
        let strict_retry_code = run_hook_with_io(
            &[
                "claude-code".to_string(),
                "--root".to_string(),
                dir.to_string_lossy().into_owned(),
                "--strict".to_string(),
                "--lang".to_string(),
                "en".to_string(),
            ],
            br#"{"hook_event_name":"Stop","stop_hook_active":true,"session_id":"s1"}"#,
            &dir,
            &mut strict_retry_out,
            &mut Vec::new(),
        );
        assert_eq!(
            strict_retry_code, 2,
            "--strict with missing proof must fail-closed even when stop_hook_active=true"
        );
        let strict_retry_val: Value =
            serde_json::from_slice(&strict_retry_out).expect("strict retry json");
        assert_eq!(strict_retry_val["continue"], false);

        // 2. First advisory Stop turn (missing proof) emits systemMessage WITHOUT hookSpecificOutput
        let mut out1 = Vec::new();
        let code1 = run_hook_with_io(
            &[
                "claude-code".to_string(),
                "--root".to_string(),
                dir.to_string_lossy().into_owned(),
                "--lang".to_string(),
                "en".to_string(),
            ],
            br#"{"hook_event_name":"Stop","stop_hook_active":false,"session_id":"s1"}"#,
            &dir,
            &mut out1,
            &mut Vec::new(),
        );
        assert_eq!(code1, 0);
        let val1: Value = serde_json::from_slice(&out1).expect("first advisory json");
        assert_eq!(val1["continue"], true);
        assert!(val1.get("systemMessage").is_some());
        assert!(
            val1.get("hookSpecificOutput").is_none(),
            "advisory Stop hook must never emit hookSpecificOutput.additionalContext"
        );
        assert!(
            !val1["systemMessage"]
                .as_str()
                .unwrap_or("")
                .contains("--allow-unsafe-execution"),
            "missing manifest message must not nudge --allow-unsafe-execution"
        );

        // 3. Second identical advisory Stop turn -> completely silent (deduplicated)
        let mut out2 = Vec::new();
        let code2 = run_hook_with_io(
            &[
                "claude-code".to_string(),
                "--root".to_string(),
                dir.to_string_lossy().into_owned(),
                "--lang".to_string(),
                "en".to_string(),
            ],
            br#"{"hook_event_name":"Stop","stop_hook_active":false,"session_id":"s1"}"#,
            &dir,
            &mut out2,
            &mut Vec::new(),
        );
        assert_eq!(code2, 0);
        assert!(
            out2.is_empty(),
            "unchanged Stop hook state must stay silent, got: {}",
            String::from_utf8_lossy(&out2)
        );

        // 4. Verified proof present on Stop -> completely silent exit 0
        let manifest = crate::units::start_cli::cached_verified_fixture_manifest();
        fs::create_dir_all(dir.join(".assertledger")).expect("mkdir .assertledger");
        fs::write(
            dir.join(".assertledger/last-manifest.json"),
            serde_json::to_string_pretty(manifest).unwrap(),
        )
        .expect("write manifest");
        let mut out3 = Vec::new();
        let code3 = run_hook_with_io(
            &[
                "claude-code".to_string(),
                "--root".to_string(),
                dir.to_string_lossy().into_owned(),
                "--lang".to_string(),
                "en".to_string(),
            ],
            br#"{"hook_event_name":"Stop","stop_hook_active":false,"session_id":"s2"}"#,
            &dir,
            &mut out3,
            &mut Vec::new(),
        );
        assert_eq!(code3, 0);
        assert!(
            out3.is_empty(),
            "verified proof on Stop hook must stay silent, got: {}",
            String::from_utf8_lossy(&out3)
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
