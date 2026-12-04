//! Pure-Rust harness hook adapters (`assertledger hook <claude-code|cursor|codex|git>`).
//!
//! Reads bounded stdin (<= 1 MiB), auto-discovers the repository's AssertLedger proof manifest,
//! executes pure-Rust in-memory cryptographic replay, and emits harness-native output.
//! Advisory (non-blocking) by default unless `--strict` is explicitly requested.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use core_rs::contracts::parsers::manifest::parse_versioned_evidence_manifest;
use core_rs::evidence::replay_evidence_manifest;
use serde_json::{Value, json};

use crate::units::brief::{self, Lang};

const MAX_STDIN_BYTES: usize = 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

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

    StdinHookContext {
        cwd,
        hook_event_name,
    }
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
    Failed,
    Missing,
}

impl ProofEvalStatus {
    fn as_codex_status(self) -> &'static str {
        match self {
            ProofEvalStatus::Ok => "ok",
            ProofEvalStatus::Failed => "failed",
            ProofEvalStatus::Missing => "missing",
        }
    }
}

fn evaluate_manifest_file(
    path: &Path,
    display_label: &str,
    lang: Lang,
) -> (ProofEvalStatus, String) {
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
            return (ProofEvalStatus::Failed, brief_text.trim().to_string());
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
        return (ProofEvalStatus::Failed, brief_text.trim().to_string());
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
        return (ProofEvalStatus::Failed, brief_text.trim().to_string());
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
        return (ProofEvalStatus::Failed, brief_text.trim().to_string());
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

    let status = if replayed.valid && decision_ok {
        ProofEvalStatus::Ok
    } else {
        ProofEvalStatus::Failed
    };

    (status, brief_text.trim().to_string())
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

    let (status, summary) = if let Some(explicit_manifest) = opts.manifest {
        let full_path = if explicit_manifest.is_absolute() {
            explicit_manifest.clone()
        } else {
            effective_root.join(&explicit_manifest)
        };
        let label = explicit_manifest.to_string_lossy().into_owned();
        evaluate_manifest_file(&full_path, &label, lang)
    } else if let Some((found_path, rel_label)) = discover_manifest(&effective_root) {
        evaluate_manifest_file(&found_path, &rel_label, lang)
    } else {
        (
            ProofEvalStatus::Missing,
            brief::render_missing_manifest_brief(lang)
                .trim()
                .to_string(),
        )
    };

    let should_block = opts.strict && status != ProofEvalStatus::Ok;

    match harness {
        HookHarness::ClaudeCode => {
            let event_name = stdin_ctx
                .hook_event_name
                .unwrap_or_else(|| "Stop".to_string());
            let payload = json!({
                "continue": !should_block,
                "systemMessage": summary,
                "hookSpecificOutput": {
                    "hookEventName": event_name,
                    "additionalContext": summary,
                }
            });
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string(&payload).unwrap_or_default()
            );
            if should_block { 2 } else { 0 }
        }
        HookHarness::Cursor => {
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
}
