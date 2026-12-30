//! Composable Unix-philosophy CLI primitives for AssertLedger:
//! - `assertledger status`: instant read-only Label score (X/5) with strict exit codes (0/1/2).
//! - `assertledger prompt`: emits a short, surgical AI prompt on stdout for piping (`| clip`,
//!   `| codex exec -`, `| claude -p`) with zero coupling to vendor CLIs.
//! - `assertledger watch`: passive live observer that monitors test hygiene and cryptographically
//!   verifies `.assertledger/last-manifest.json` the moment your assistant produces it.
//!
//! Security & Unix invariants:
//! - `#![forbid(unsafe_code)]`
//! - Never spawns any AI provider CLI (`codex`, `claude`, `agy`, `cursor-agent`, `gemini`).
//! - Never executes target repository tests or disables sandboxing.
//! - `prompt` writes ONLY raw prompt text to stdout (status notices go strictly to stderr).
//! - Non-interactive by default; never blocks stdin in pipes, `--json`, or CI.

use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use assertledger_core::contracts::parsers::manifest::parse_versioned_evidence_manifest;
use assertledger_core::evidence::replay_evidence_manifest;
use assertledger_engine::common::node_realpath;
use assertledger_engine::plug::{
    HarnessSelection, has_git_head_file, plug_repository_with_gate, read_git_head_oid,
    read_plug_gate_details,
};
use assertledger_engine::scan::{
    RepositoryScanOptions, TestHygieneSummary, inspect_repository_universal,
};
use assertledger_engine_runtime::git_regression::{
    GitWorkingTreeStatus, check_git_working_tree_clean,
};
use assertledger_engine_runtime::head_binding::commits_differ_only_by_evidence;
use serde_json::{Value, json};

use crate::units::brief::{self, Lang};
use crate::units::prefs::{self, Tone};
use crate::units::start_cli::{self, DiscoveredCampaign, MaturityAssessment, ProofStepResult};
use crate::units::tty::{self, Style};

const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

const STATUS_USAGE: &str = "\
Usage: assertledger status [repository] [options]

Instant, read-only AssertLedger Label status (X/5) with composable Unix exit codes:
  0  Repository is AssertLedger Labeled (5/5: verified proof + active blocking gate)
  1  Not labeled yet (< 5/5: missing proof, inactive gate, or assistants not plugged)
  2  Error, tampered/invalid proof manifest, or plug conflict

Options:
  --tone <human|dev>  Output style: human (plain language) or dev (technical)
  --json              Emit pure machine-readable JSON output (no ANSI colors)
  --lang <fr|en>      Output language (defaults to saved preference / ASSERTLEDGER_LANG / LANG)
  -h, --help          Show this help message
";

const PROMPT_USAGE: &str = "\
Usage: assertledger prompt [repository] [options]

Emit a short, surgical AI prompt on stdout tailored to this repository so you can pipe it into
any assistant or clipboard without vendor lock-in:
  assertledger prompt | clip            (Windows clipboard)
  assertledger prompt | pbcopy          (macOS clipboard)
  assertledger prompt | codex exec -    (Codex CLI with your own flags)
  assertledger prompt | claude -p       (Claude Code CLI)

Options:
  --focus <proof|hygiene|all>  Target one fast proof (default: proof), test hygiene, or both
  --copy                       Also copy the prompt to the OS clipboard (notice printed to stderr)
  --json                       Emit structured JSON instead of raw prompt text
  --lang <fr|en>               Output language (defaults to saved preference / ASSERTLEDGER_LANG / LANG)
  -h, --help                   Show this help message
";

const WATCH_USAGE: &str = "\
Usage: assertledger watch [repository] [options]

Passively monitor this repository while your AI assistant works in its native editor/terminal.
Tracks test-hygiene changes live and cryptographically verifies `.assertledger/last-manifest.json`
(or `preuve.json` / `manifest.json`) the moment a valid proof appears.

Exit codes:
  0  Cryptographically verified proof detected and replayed
  1  Timeout reached (or `--once` found no verified proof yet)
  2  Invalid flags or unreadable repository

Options:
  --interval <ms>     Polling interval in milliseconds (default: 2000, min: 200)
  --timeout <secs>    Stop after N seconds if no verified proof appears (0 = wait until Ctrl+C)
  --once              Check once without polling and exit immediately
  --json              Emit machine-readable JSON result
  --lang <fr|en>      Output language (defaults to saved preference / ASSERTLEDGER_LANG / LANG)
  -h, --help          Show this help message
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptFocus {
    Proof,
    Hygiene,
    All,
}

impl PromptFocus {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "proof" | "preuve" => Ok(PromptFocus::Proof),
            "hygiene" | "tests" => Ok(PromptFocus::Hygiene),
            "all" | "tout" | "both" => Ok(PromptFocus::All),
            _ => Err(format!(
                "Invalid --focus value '{raw}': expected proof|hygiene|all"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            PromptFocus::Proof => "proof",
            PromptFocus::Hygiene => "hygiene",
            PromptFocus::All => "all",
        }
    }
}

/// Best-effort OS clipboard copy using direct, non-shell executables only (`clip.exe` on Windows,
/// `pbcopy` on macOS, `wl-copy` / `xclip` / `xsel` on Linux).
pub fn try_copy_to_clipboard(text: &str) -> bool {
    #[cfg(windows)]
    let candidates: &[(&str, &[&str])] = &[("clip.exe", &[])];

    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &[&str])] = &[("pbcopy", &[])];

    #[cfg(all(unix, not(target_os = "macos")))]
    let candidates: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];

    #[cfg(windows)]
    let payload: Vec<u8> = {
        // Windows clip.exe natively decodes UTF-16LE when prefixed with a BOM (0xFF, 0xFE),
        // preserving full Unicode / French accents without invoking any shell interpreter.
        let mut bytes = Vec::with_capacity(2 + text.len() * 2);
        bytes.extend_from_slice(&[0xFF, 0xFE]);
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    };
    #[cfg(not(windows))]
    let payload: Vec<u8> = text.as_bytes().to_vec();

    for (prog, args) in candidates {
        let Ok(mut child) = Command::new(prog)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        if let Some(mut stdin_pipe) = child.stdin.take() {
            let _ = stdin_pipe.write_all(&payload);
            let _ = stdin_pipe.flush();
            drop(stdin_pipe);
        }
        if child.wait().is_ok_and(|s| s.success()) {
            return true;
        }
    }
    false
}

/// Builds a concise, surgical prompt for ANY AI assistant.
///
/// Unlike monolithic "audit the whole repo and run all CI gates" prompts, the default `Proof`
/// focus targets ONE fast, verifiable regression/unit proof so the assistant finishes quickly
/// and produces `.assertledger/last-manifest.json` without getting lost in unrelated suites.
#[allow(clippy::too_many_arguments)]
pub fn build_surgical_prompt(
    project_name: &str,
    frameworks: &[String],
    test_file_count: u64,
    has_git: bool,
    campaign: Option<&DiscoveredCampaign>,
    hygiene: &TestHygieneSummary,
    focus: PromptFocus,
    lang: Lang,
) -> String {
    let fw_list = if frameworks.is_empty() {
        match lang {
            Lang::Fr => "aucun framework detecte".to_string(),
            Lang::En => "none detected".to_string(),
        }
    } else {
        frameworks.join(", ")
    };

    let mut findings_block = String::new();
    if hygiene.total_findings() > 0 {
        for f in hygiene.sample_findings.iter().take(5) {
            findings_block.push_str(&format!(
                "- [{}] {}:{} — {}\n",
                f.kind, f.path, f.line, f.snippet
            ));
        }
    }

    match (focus, lang) {
        (PromptFocus::Proof, Lang::Fr) => {
            let entry_hint = if let Some(camp) = campaign {
                format!(
                    "Campagne detectee : `{}` (execute-la avec `assertledger verify` et enregistre le JSON dans `.assertledger/last-manifest.json`).",
                    camp.rel_path
                )
            } else if has_git {
                "Depot Git detecte : choisis 1 correctif recent ou 1 test unitaire rapide et prouve-le via `assertledger check` ou une campagne minimale `assertledger verify` enregistree dans `.assertledger/last-manifest.json`.".to_string()
            } else {
                "Cree une campagne minimale ciblant 1 test unitaire rapide, execute-la avec `assertledger verify` et enregistre le JSON dans `.assertledger/last-manifest.json`.".to_string()
            };
            format!(
                "Objectif unique sur '{project_name}' ({fw_list}, {test_file_count} fichiers de test) : produire UNE vraie preuve cryptographique AssertLedger.\n\
                 {entry_hint}\n\
                 Etapes strictes :\n\
                 1. Reste cible sur 1 seul comportement / test rapide (NE LANCE PAS toute la CI du depot et ne reecris pas des tests volontairement desactives).\n\
                 2. Enregistre le manifeste dans `.assertledger/last-manifest.json`.\n\
                 3. Verifie hors-ligne avec `assertledger replay .assertledger/last-manifest.json --brief`.\n\
                 Regles : ne modifie jamais un manifeste a la main ; un crash ou timeout n'est jamais une detection de bug."
            )
        }
        (PromptFocus::Proof, Lang::En) => {
            let entry_hint = if let Some(camp) = campaign {
                format!(
                    "Detected campaign: `{}` (run it with `assertledger verify` and save the JSON output to `.assertledger/last-manifest.json`).",
                    camp.rel_path
                )
            } else if has_git {
                "Git repository detected: pick ONE recent fix or ONE fast unit test and prove it via `assertledger check` or a minimal `assertledger verify` campaign saved to `.assertledger/last-manifest.json`.".to_string()
            } else {
                "Create a minimal campaign targeting ONE fast unit test, run it with `assertledger verify`, and save the JSON output to `.assertledger/last-manifest.json`.".to_string()
            };
            format!(
                "Single goal on '{project_name}' ({fw_list}, {test_file_count} test files): produce ONE real cryptographically verified AssertLedger proof.\n\
                 {entry_hint}\n\
                 Strict steps:\n\
                 1. Stay focused on ONE fast behavior/test (do NOT run full repo-wide CI gates or rewrite intentionally skipped tests).\n\
                 2. Save the manifest at `.assertledger/last-manifest.json`.\n\
                 3. Verify offline with `assertledger replay .assertledger/last-manifest.json --brief`.\n\
                 Rules: never edit a manifest by hand; crashes and timeouts never count as bug detection."
            )
        }
        (PromptFocus::Hygiene, Lang::Fr) => {
            let mut prompt = format!(
                "Passe d'hygiene ciblee sur '{project_name}' ({fw_list}, {test_file_count} fichiers de test).\n"
            );
            if hygiene.total_findings() > 0 {
                prompt.push_str(&format!(
                    "Points reperes ({} total : {} desactive(s), {} trivial(es), {} sans assertion) :\n{findings_block}",
                    hygiene.total_findings(),
                    hygiene.skipped_tests,
                    hygiene.trivial_assertions,
                    hygiene.empty_test_files
                ));
            } else {
                prompt.push_str(
                    "Aucun test desactive ou trivial repere : renforce un test critique a faible couverture.\n",
                );
            }
            prompt.push_str(
                "Regles : corrige uniquement les cas injustifies (laisse les skips volontaires documentes) et execute uniquement les fichiers de test modifies.",
            );
            prompt
        }
        (PromptFocus::Hygiene, Lang::En) => {
            let mut prompt = format!(
                "Targeted test hygiene pass on '{project_name}' ({fw_list}, {test_file_count} test files).\n"
            );
            if hygiene.total_findings() > 0 {
                prompt.push_str(&format!(
                    "Findings ({} total: {} skipped, {} trivial assertion(s), {} assertion-less file(s)):\n{findings_block}",
                    hygiene.total_findings(),
                    hygiene.skipped_tests,
                    hygiene.trivial_assertions,
                    hygiene.empty_test_files
                ));
            } else {
                prompt.push_str(
                    "No skipped or trivial tests spotted: strengthen one high-value test with real assertions.\n",
                );
            }
            prompt.push_str(
                "Rules: fix only unjustified findings (keep intentionally skipped tests documented) and run only the modified test files.",
            );
            prompt
        }
        (PromptFocus::All, Lang::Fr) => {
            let hygiene_part = build_surgical_prompt(
                project_name,
                frameworks,
                test_file_count,
                has_git,
                campaign,
                hygiene,
                PromptFocus::Hygiene,
                lang,
            );
            let proof_part = build_surgical_prompt(
                project_name,
                frameworks,
                test_file_count,
                has_git,
                campaign,
                hygiene,
                PromptFocus::Proof,
                lang,
            );
            format!("{hygiene_part}\n\n{proof_part}")
        }
        (PromptFocus::All, Lang::En) => {
            let hygiene_part = build_surgical_prompt(
                project_name,
                frameworks,
                test_file_count,
                has_git,
                campaign,
                hygiene,
                PromptFocus::Hygiene,
                lang,
            );
            let proof_part = build_surgical_prompt(
                project_name,
                frameworks,
                test_file_count,
                has_git,
                campaign,
                hygiene,
                PromptFocus::Proof,
                lang,
            );
            format!("{hygiene_part}\n\n{proof_part}")
        }
    }
}

// ---------------------------------------------------------------------------
// `assertledger prompt`
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct PromptOptions {
    repository: Option<PathBuf>,
    focus: PromptFocus,
    copy: bool,
    json: bool,
    lang: Option<Lang>,
    help: bool,
}

impl Default for PromptOptions {
    fn default() -> Self {
        Self {
            repository: None,
            focus: PromptFocus::Proof,
            copy: false,
            json: false,
            lang: None,
            help: false,
        }
    }
}

fn parse_prompt_args(args: &[String]) -> Result<PromptOptions, String> {
    let mut opts = PromptOptions::default();
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => {
                opts.help = true;
                return Ok(opts);
            }
            "--copy" => {
                opts.copy = true;
                idx += 1;
            }
            "--json" => {
                opts.json = true;
                idx += 1;
            }
            "--focus" => {
                let Some(val) = args.get(idx + 1) else {
                    return Err("Missing value for --focus".to_string());
                };
                opts.focus = PromptFocus::parse(val)?;
                idx += 2;
            }
            other if other.starts_with("--focus=") => {
                opts.focus = PromptFocus::parse(&other["--focus=".len()..])?;
                idx += 1;
            }
            "--lang" => {
                let Some(val) = args.get(idx + 1) else {
                    return Err("Missing value for --lang".to_string());
                };
                opts.lang = Some(brief::parse_lang(val)?);
                idx += 2;
            }
            other if other.starts_with("--lang=") => {
                opts.lang = Some(brief::parse_lang(&other["--lang=".len()..])?);
                idx += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("Unknown flag: {other}"));
            }
            positional => {
                if opts.repository.is_some() {
                    return Err(format!("Unexpected positional argument: '{positional}'"));
                }
                opts.repository = Some(PathBuf::from(positional));
                idx += 1;
            }
        }
    }
    Ok(opts)
}

pub fn run_prompt_command(args: &[String]) -> i32 {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut out = io::stdout();
    let mut err = io::stderr();
    run_prompt_with(args, &cwd, true, &mut out, &mut err)
}

pub fn run_prompt_with(
    args: &[String],
    cwd: &Path,
    allow_clipboard: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> i32 {
    let opts = match parse_prompt_args(args) {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(stderr, "{msg}\n\n{PROMPT_USAGE}");
            return 2;
        }
    };
    if opts.help {
        let _ = write!(stdout, "{PROMPT_USAGE}");
        return 0;
    }

    let saved_prefs = prefs::load_user_preferences_for_session(allow_clipboard);
    let lang = prefs::resolve_lang_with_prefs(opts.lang, saved_prefs.lang);

    let target = opts
        .repository
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));
    let abs_target = if target.is_absolute() {
        target
    } else {
        cwd.join(target)
    };
    let root = match node_realpath(&abs_target) {
        Ok(p) if p.is_dir() => p,
        _ => {
            let _ = writeln!(
                stderr,
                "Repository path is not a readable directory: {}",
                abs_target.display()
            );
            return 2;
        }
    };

    let scan = match inspect_repository_universal(&root, &RepositoryScanOptions::default()) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(stderr, "Failed to inspect repository: {msg}");
            return 2;
        }
    };
    let project_name = root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repository");
    let campaign = start_cli::discover_campaign_file(&root);
    let prompt = build_surgical_prompt(
        project_name,
        &scan.detected_test_frameworks,
        scan.test_file_count as u64,
        scan.has_git,
        campaign.as_ref(),
        &scan.test_hygiene,
        opts.focus,
        lang,
    );

    if opts.copy && allow_clipboard {
        if try_copy_to_clipboard(&prompt) {
            let msg = match lang {
                Lang::Fr => "[OK] Prompt copie dans le presse-papiers.",
                Lang::En => "[OK] Prompt copied to clipboard.",
            };
            let _ = writeln!(stderr, "{msg}");
        } else {
            let msg = match lang {
                Lang::Fr => "[INFO] Presse-papiers indisponible ; le prompt reste sur stdout.",
                Lang::En => "[INFO] Clipboard unavailable; prompt emitted on stdout.",
            };
            let _ = writeln!(stderr, "{msg}");
        }
    }

    if opts.json {
        let payload = json!({
            "schemaVersion": "1.0.0",
            "command": "prompt",
            "repository": root.to_string_lossy(),
            "focus": opts.focus.as_str(),
            "lang": match lang { Lang::Fr => "fr", Lang::En => "en" },
            "frameworks": scan.detected_test_frameworks,
            "testFileCount": scan.test_file_count,
            "hygieneFindings": scan.test_hygiene.total_findings(),
            "prompt": prompt,
        });
        let _ = writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        // Pure Unix stdout: prompt text only, ready for `| clip`, `| codex exec -`, `| claude -p`.
        let _ = writeln!(stdout, "{prompt}");
    }
    0
}

// ---------------------------------------------------------------------------
// `assertledger status`
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct StatusOptions {
    repository: Option<PathBuf>,
    tone: Option<Tone>,
    json: bool,
    lang: Option<Lang>,
    help: bool,
}

fn parse_status_args(args: &[String]) -> Result<StatusOptions, String> {
    let mut opts = StatusOptions::default();
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => {
                opts.help = true;
                return Ok(opts);
            }
            "--json" => {
                opts.json = true;
                idx += 1;
            }
            "--tone" => {
                let Some(val) = args.get(idx + 1) else {
                    return Err("Missing value for --tone".to_string());
                };
                opts.tone = Some(prefs::parse_tone(val)?);
                idx += 2;
            }
            other if other.starts_with("--tone=") => {
                opts.tone = Some(prefs::parse_tone(&other["--tone=".len()..])?);
                idx += 1;
            }
            "--lang" => {
                let Some(val) = args.get(idx + 1) else {
                    return Err("Missing value for --lang".to_string());
                };
                opts.lang = Some(brief::parse_lang(val)?);
                idx += 2;
            }
            other if other.starts_with("--lang=") => {
                opts.lang = Some(brief::parse_lang(&other["--lang=".len()..])?);
                idx += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("Unknown flag: {other}"));
            }
            positional => {
                if opts.repository.is_some() {
                    return Err(format!("Unexpected positional argument: '{positional}'"));
                }
                opts.repository = Some(PathBuf::from(positional));
                idx += 1;
            }
        }
    }
    Ok(opts)
}

fn replay_discovered_manifest_offline(root: &Path, lang: Lang) -> ProofStepResult {
    let Some((path, label)) = start_cli::discover_manifest(root) else {
        return ProofStepResult::OptInNeeded;
    };
    let Ok(meta) = fs::metadata(&path) else {
        return ProofStepResult::Error(format!("Failed to read manifest '{label}'"));
    };
    if meta.len() > MAX_MANIFEST_BYTES as u64 {
        return ProofStepResult::Error(format!("Manifest '{label}' exceeds size limit"));
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return ProofStepResult::Error(format!("Failed to read manifest '{label}'"));
    };
    let Ok(manifest_val) = serde_json::from_str::<Value>(&raw) else {
        let replay = json!({
            "valid": false,
            "schemaValid": false,
            "decisionDigestValid": false,
            "artifactDigestValid": false,
            "decisionSemanticsValid": false,
        });
        let brief_summary = brief::render_replay_brief(&Value::Null, &replay, lang, Some(&label));
        return ProofStepResult::ReplayedExisting {
            label,
            valid: false,
            decision_verified: false,
            brief_summary: brief_summary.trim().to_string(),
            manifest: Value::Null,
        };
    };
    if parse_versioned_evidence_manifest(&manifest_val).is_err() {
        let replay = json!({
            "valid": false,
            "schemaValid": false,
            "decisionDigestValid": false,
            "artifactDigestValid": false,
            "decisionSemanticsValid": false,
        });
        let brief_summary = brief::render_replay_brief(&manifest_val, &replay, lang, Some(&label));
        return ProofStepResult::ReplayedExisting {
            label,
            valid: false,
            decision_verified: false,
            brief_summary: brief_summary.trim().to_string(),
            manifest: manifest_val,
        };
    }
    let replayed = replay_evidence_manifest(&manifest_val);
    let replay_json = json!({
        "valid": replayed.valid,
        "schemaValid": true,
        "decisionDigestValid": replayed.decision_digest_valid,
        "artifactDigestValid": replayed.artifact_digest_valid,
        "decisionSemanticsValid": replayed.decision_semantics_valid,
    });
    let brief_summary = brief::render_replay_brief(&manifest_val, &replay_json, lang, Some(&label));
    let decision_verified = manifest_val
        .get("decision")
        .and_then(|d| d.get("status"))
        .and_then(Value::as_str)
        == Some("VERIFIED");
    ProofStepResult::ReplayedExisting {
        label,
        valid: replayed.valid,
        decision_verified,
        brief_summary: brief_summary.trim().to_string(),
        manifest: manifest_val,
    }
}

fn classify_proof_status(proof: &ProofStepResult) -> (bool, bool, bool, Option<String>) {
    match proof {
        ProofStepResult::ReplayedExisting {
            label,
            valid: true,
            decision_verified: true,
            ..
        } => (true, false, false, Some(label.clone())),
        ProofStepResult::ReplayedExisting {
            label,
            valid: true,
            decision_verified: false,
            ..
        } => (false, false, true, Some(label.clone())),
        ProofStepResult::ReplayedExisting { label, .. } => {
            (false, true, false, Some(label.clone()))
        }
        ProofStepResult::Error(_) => (false, true, false, None),
        _ => (false, false, false, None),
    }
}

struct ProofMetadataSummary {
    selected_candidates: usize,
    adapter_name: Option<String>,
    official_adapter: bool,
    isolation_kind: Option<String>,
    reference_revision: Option<String>,
    current_git_head: Option<String>,
    freshness: &'static str,
    stale: bool,
}

fn extract_reference_commit_from_manifest(manifest: &Value) -> Option<String> {
    // 1. Primary source for `assertledger check` manifests: JSON-encoded provenance on the
    //    REFERENCE world (`git_regression.rs::build_provenance` writes `{"commit":"<oid>",...}`).
    let ref_world_ids: Vec<&str> = manifest
        .get("worlds")
        .and_then(Value::as_array)
        .map(|worlds| {
            worlds
                .iter()
                .filter(|w| w.get("kind").and_then(Value::as_str) == Some("REFERENCE"))
                .filter_map(|w| w.get("id").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();

    if let Some(ctx_worlds) = manifest
        .get("evidenceContext")
        .and_then(|c| c.get("worlds"))
        .and_then(Value::as_array)
    {
        for cw in ctx_worlds {
            let wid = cw.get("id").and_then(Value::as_str);
            if !wid.is_some_and(|id| ref_world_ids.contains(&id)) {
                continue;
            }
            if let Some(prov_str) = cw.get("provenance").and_then(Value::as_str)
                && let Ok(prov_json) = serde_json::from_str::<Value>(prov_str)
                && let Some(commit) = prov_json.get("commit").and_then(Value::as_str)
                && (commit.len() == 40 || commit.len() == 64)
                && commit.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Some(commit.to_ascii_lowercase());
            }
        }
    }

    // 2. Fallback for custom manifests carrying an explicit referenceRevision field.
    manifest
        .get("evidenceContext")
        .and_then(|c| c.get("repository"))
        .and_then(|r| r.get("git"))
        .and_then(|g| g.get("referenceRevision"))
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
}

fn extract_isolation_kind_from_manifest(manifest: &Value) -> Option<String> {
    // 1. Structured backend kind (`evidenceContext.execution.backend.kind` in v2-v6 manifests)
    if let Some(kind) = manifest
        .get("evidenceContext")
        .and_then(|c| c.get("execution"))
        .and_then(|e| e.get("backend"))
        .and_then(|b| b.get("kind"))
        .and_then(Value::as_str)
    {
        return Some(kind.to_string());
    }
    // 2. Top-level structured isolation object (`manifest.isolation.kind`)
    if let Some(kind) = manifest
        .get("isolation")
        .and_then(|i| i.get("kind"))
        .and_then(Value::as_str)
    {
        return Some(kind.to_string());
    }
    // 3. String execution isolation level (`evidenceContext.execution.isolation` in v1-v6 manifests)
    let raw = manifest
        .get("evidenceContext")
        .and_then(|c| c.get("execution"))
        .and_then(|e| e.get("isolation"))
        .and_then(Value::as_str)?;
    match raw {
        "CONTAINER" => Some("container".to_string()),
        "WINDOWS_NATIVE_UNSANDBOXED" => Some("windows-native".to_string()),
        "UNSANDBOXED" => Some("trusted-local".to_string()),
        other => Some(other.to_ascii_lowercase()),
    }
}

pub(crate) fn assess_manifest_git_freshness(
    manifest: &Value,
    root: &Path,
) -> (&'static str, bool, Option<String>, Option<String>) {
    let reference_revision = extract_reference_commit_from_manifest(manifest);
    if !has_git_head_file(root) {
        return ("no-git", false, reference_revision, None);
    }
    let current_git_head = read_git_head_oid(root);
    let (freshness, stale) = match (reference_revision.as_deref(), current_git_head.as_deref()) {
        // Committing the proof itself moves HEAD without changing what was proven.
        (Some(ref_rev), Some(head))
            if ref_rev.eq_ignore_ascii_case(head)
                || commits_differ_only_by_evidence(root, ref_rev, head) =>
        {
            match check_git_working_tree_clean(root) {
                GitWorkingTreeStatus::Clean => ("fresh", false),
                GitWorkingTreeStatus::Dirty | GitWorkingTreeStatus::Indeterminate => {
                    ("dirty", true)
                }
            }
        }
        (Some(_), Some(_)) => ("stale", true),
        // Fail-closed in Git repositories with a real HEAD: a proof without recorded Git
        // reference provenance (e.g. a `verify` run on uncommitted work) cannot be assumed fresh.
        (None, Some(_)) => ("unbound", true),
        // Git HEAD file exists but could not be resolved (unborn branch, cyclic/dangling symref,
        // or unreadable HEAD): fail closed instead of misclassifying as `no-git`.
        (_, None) => ("stale", true),
    };
    (freshness, stale, reference_revision, current_git_head)
}

fn extract_proof_metadata(proof: &ProofStepResult, root: &Path) -> Option<ProofMetadataSummary> {
    let manifest = match proof {
        ProofStepResult::ReplayedExisting { manifest, .. } if manifest.is_object() => manifest,
        _ => return None,
    };
    let selected_candidates = manifest
        .get("decision")
        .and_then(|d| d.get("selectedCandidateIds"))
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let adapter_name = manifest
        .get("evidenceContext")
        .and_then(|c| c.get("adapter"))
        .and_then(|a| a.get("name"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let official_adapter = matches!(
        adapter_name.as_deref(),
        Some("node-test" | "bun-test" | "cargo-test" | "vitest")
    );
    let isolation_kind = extract_isolation_kind_from_manifest(manifest);
    let (freshness, stale, reference_revision, current_git_head) =
        assess_manifest_git_freshness(manifest, root);
    Some(ProofMetadataSummary {
        selected_candidates,
        adapter_name,
        official_adapter,
        isolation_kind,
        reference_revision,
        current_git_head,
        freshness,
        stale,
    })
}

fn format_proof_detail_tag(
    meta: Option<&ProofMetadataSummary>,
    total_test_files: usize,
    lang: Lang,
) -> String {
    let Some(m) = meta else {
        return String::new();
    };
    let mut parts: Vec<String> = Vec::new();
    let cand_word = match lang {
        Lang::Fr => {
            if m.selected_candidates == 1 {
                "1 candidat"
            } else {
                "candidats"
            }
        }
        Lang::En => {
            if m.selected_candidates == 1 {
                "1 candidate"
            } else {
                "candidates"
            }
        }
    };
    let scope = if m.selected_candidates == 1 {
        format!("{cand_word} / {total_test_files} tests")
    } else {
        format!(
            "{} {cand_word} / {total_test_files} tests",
            m.selected_candidates
        )
    };
    parts.push(scope);
    if let Some(ref adapter) = m.adapter_name {
        if m.official_adapter {
            parts.push(adapter.clone());
        } else {
            let tag = match lang {
                Lang::Fr => format!("{adapter} [maison]"),
                Lang::En => format!("{adapter} [custom]"),
            };
            parts.push(tag);
        }
    }
    if let Some(ref iso) = m.isolation_kind {
        let iso_label = if iso == "container" {
            "container".to_string()
        } else {
            match lang {
                Lang::Fr => format!("{iso}, non sandboxe"),
                Lang::En => format!("{iso}, unsandboxed"),
            }
        };
        parts.push(iso_label);
    }
    format!(" ({})", parts.join(" · "))
}

pub fn run_status_command(args: &[String]) -> i32 {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let is_tty = io::stdout().is_terminal();
    let mut out = io::stdout();
    let mut err = io::stderr();
    run_status_with(args, &cwd, is_tty, &mut out, &mut err)
}

pub fn run_status_with(
    args: &[String],
    cwd: &Path,
    is_tty: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> i32 {
    let opts = match parse_status_args(args) {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(stderr, "{msg}\n\n{STATUS_USAGE}");
            return 2;
        }
    };
    if opts.help {
        let _ = write!(stdout, "{STATUS_USAGE}");
        return 0;
    }

    let saved_prefs = prefs::load_user_preferences_for_session(is_tty);
    let lang = prefs::resolve_lang_with_prefs(opts.lang, saved_prefs.lang);
    let tone = opts.tone.or(saved_prefs.tone).unwrap_or(Tone::Human);
    let color_on = tty::color_enabled_for(
        is_tty && !opts.json,
        std::env::var("NO_COLOR").ok().as_deref(),
        std::env::var("TERM").ok().as_deref(),
    );
    let style = Style::new(color_on);

    let target = opts
        .repository
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));
    let abs_target = if target.is_absolute() {
        target
    } else {
        cwd.join(target)
    };
    let root = match node_realpath(&abs_target) {
        Ok(p) if p.is_dir() => p,
        _ => {
            let _ = writeln!(
                stderr,
                "Repository path is not a readable directory: {}",
                abs_target.display()
            );
            return 2;
        }
    };

    let scan = match inspect_repository_universal(&root, &RepositoryScanOptions::default()) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(stderr, "Failed to inspect repository: {msg}");
            return 2;
        }
    };
    let gate_details = read_plug_gate_details(&root);
    let gate_enabled = gate_details.full_gate_active;
    let plug = match plug_repository_with_gate(
        &root,
        HarnessSelection::Auto,
        false,
        gate_details.effective_gate_active,
    ) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(stderr, "Failed to inspect assistant integrations: {msg}");
            return 2;
        }
    };
    let pending_plug = start_cli::count_pending_plug_changes(&plug);
    let is_plugged = plug.status != "CONFLICT" && pending_plug == 0;
    let proof = replay_discovered_manifest_offline(&root, lang);

    let (has_valid_proof_raw, proof_error, proof_unverified_decision, proof_label) =
        classify_proof_status(&proof);
    let proof_meta = extract_proof_metadata(&proof, &root);
    let proof_freshness = proof_meta.as_ref().map(|m| m.freshness);
    let proof_stale = proof_meta.as_ref().is_some_and(|m| m.stale);
    let has_valid_proof = has_valid_proof_raw && !proof_stale;

    let maturity = MaturityAssessment::compute(
        !scan.detected_test_frameworks.is_empty(),
        scan.test_file_count > 0,
        is_plugged,
        has_valid_proof,
        gate_enabled,
    );
    let labeled = maturity.score == maturity.max_score && !proof_error && plug.status != "CONFLICT";

    let mut next_commands: Vec<String> = Vec::new();
    if !is_plugged {
        next_commands.push("assertledger install".to_string());
    }
    if proof_stale {
        next_commands.push("/assertledger start   (refresh proof for current HEAD)".to_string());
    } else if !has_valid_proof {
        next_commands.push("/assertledger start   (in your AI assistant)".to_string());
        next_commands.push("assertledger watch .".to_string());
    } else if !gate_enabled {
        if let Some(ref hp) = gate_details.custom_git_hooks_path {
            next_commands.push(format!(
                "Add 'assertledger hook git --strict' to {hp}/pre-push"
            ));
        } else if gate_details.git_worktree && gate_details.effective_gate_active {
            next_commands.push(
                "Add 'assertledger hook git --strict' to the main repo .git/hooks/pre-push"
                    .to_string(),
            );
        } else {
            next_commands.push("assertledger install --gate".to_string());
        }
    }

    if opts.json {
        let proof_summary_json = proof_meta.as_ref().map(|m| {
            json!({
                "selectedCandidates": m.selected_candidates,
                "totalTestFiles": scan.test_file_count,
                "adapter": m.adapter_name,
                "officialAdapter": m.official_adapter,
                "isolation": m.isolation_kind,
                "referenceRevision": m.reference_revision,
                "currentGitHead": m.current_git_head,
                "freshness": m.freshness,
                "stale": m.stale,
            })
        });
        let payload = json!({
            "schemaVersion": "1.0.0",
            "command": "status",
            "repository": root.to_string_lossy(),
            "labeled": labeled,
            "score": maturity.score,
            "maxScore": maturity.max_score,
            "percent": maturity.percent,
            "checks": {
                "frameworkDetected": maturity.has_framework,
                "testsPresent": maturity.has_tests,
                "assistantsPlugged": maturity.is_plugged,
                "proofVerified": maturity.has_valid_proof,
                "blockingGateActive": maturity.gate_enabled,
                "gitBlockingGateActive": gate_details.git_gate_active,
                "aiBlockingGateActive": gate_details.ai_gate_active,
            },
            "frameworks": scan.detected_test_frameworks,
            "testFileCount": scan.test_file_count,
            "testHygiene": scan.test_hygiene,
            "proofManifest": proof_label,
            "proofError": proof_error,
            "proofUnverifiedDecision": proof_unverified_decision,
            "proofFreshness": proof_freshness,
            "proofStale": proof_stale,
            "proofSummary": proof_summary_json,
            "plugStatus": plug.status,
            "customGitHooksPath": gate_details.custom_git_hooks_path,
            "gitWorktree": gate_details.git_worktree,
            "gateWarning": gate_details.gate_warning,
            "nextCommands": next_commands,
        });
        let _ = writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        let project_name = root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("repository");
        let title = format!(
            "AssertLedger {}",
            assertledger_version::ASSERTLEDGER_VERSION
        );
        let bar = style.progress_bar(maturity.score, maturity.max_score, 10);
        let check = |ok: bool| {
            if ok {
                style.bold_green("✓")
            } else {
                style.dim("○")
            }
        };

        let header_label = match (lang, tone) {
            (Lang::Fr, Tone::Human) => "Label AssertLedger",
            (Lang::Fr, Tone::Dev) => "Score de maturite ",
            (Lang::En, Tone::Human) => "AssertLedger Label",
            (Lang::En, Tone::Dev) => "Maturity score    ",
        };
        let status_text = match (labeled, lang) {
            (true, Lang::Fr) => style.bold_green("★ Labellise AssertLedger (5/5)"),
            (true, Lang::En) => style.bold_green("★ AssertLedger Labeled (5/5)"),
            (false, Lang::Fr) => style.yellow("En cours vers le Label 5/5"),
            (false, Lang::En) => style.yellow("In progress toward 5/5 Label"),
        };
        let lines = vec![
            format!(
                "{header_label}  {bar}  {}  {}",
                style.bold(&format!("{}/{}", maturity.score, maturity.max_score)),
                style.dim(&format!("({}%)", maturity.percent))
            ),
            format!("Statut              {status_text}"),
        ];
        let _ = writeln!(
            stdout,
            "{}",
            style.panel_box(&title, project_name, &lines, 68)
        );
        match lang {
            Lang::Fr => {
                let fw = if scan.detected_test_frameworks.is_empty() {
                    "aucun".to_string()
                } else {
                    scan.detected_test_frameworks.join(", ")
                };
                let _ = writeln!(
                    stdout,
                    "  {} {:<22} {} ({} fichiers de test)",
                    check(maturity.has_framework && maturity.has_tests),
                    "Tests",
                    fw,
                    scan.test_file_count
                );
                let _ = writeln!(
                    stdout,
                    "  {} {:<22} {}",
                    check(maturity.is_plugged),
                    "Assistants & skill",
                    if maturity.is_plugged {
                        style.green("branches")
                    } else {
                        style.yellow(&format!("{pending_plug} fichier(s) a brancher"))
                    }
                );
                let proof_tag =
                    format_proof_detail_tag(proof_meta.as_ref(), scan.test_file_count, Lang::Fr);
                let _ = writeln!(
                    stdout,
                    "  {} {:<22} {}",
                    check(maturity.has_valid_proof),
                    "Preuve cryptographique",
                    if maturity.has_valid_proof {
                        format!(
                            "{}{}",
                            style.bold_green(proof_label.as_deref().unwrap_or("verifiee")),
                            style.dim(&proof_tag)
                        )
                    } else if proof_stale {
                        if proof_freshness == Some("unbound") {
                            style.yellow(&format!(
                                "{} (non liee a HEAD : provenance Git absente)",
                                proof_label.as_deref().unwrap_or("preuve")
                            ))
                        } else if proof_freshness == Some("dirty") {
                            style.yellow(&format!(
                                "{} (copie de travail modifiee : fichiers suivis modifies depuis HEAD)",
                                proof_label.as_deref().unwrap_or("preuve")
                            ))
                        } else {
                            style.yellow(&format!(
                                "{} (obsolete : HEAD a change depuis la preuve)",
                                proof_label.as_deref().unwrap_or("preuve")
                            ))
                        }
                    } else if proof_unverified_decision {
                        style.yellow(&format!(
                            "{} (intacte mais non VERIFIED)",
                            proof_label.as_deref().unwrap_or("preuve")
                        ))
                    } else if proof_error {
                        style.bold_red("invalide ou alteree")
                    } else {
                        style.yellow("aucune preuve verifiee")
                    }
                );
                let gate_text_fr = if maturity.gate_enabled {
                    style.bold_green("actif")
                } else if gate_details.effective_gate_active && gate_details.git_repo_detected {
                    style.yellow("partiel (assistants uniquement — Git pre-push non chaine)")
                } else {
                    style.dim("inactif")
                };
                let _ = writeln!(
                    stdout,
                    "  {} {:<22} {}",
                    check(maturity.gate_enabled),
                    "Maintien (gate)",
                    gate_text_fr
                );
                if let Some(ref warn) = gate_details.gate_warning {
                    let _ = writeln!(
                        stdout,
                        "    {} {}",
                        style.bold_yellow("!"),
                        style.yellow(warn)
                    );
                }
                if !next_commands.is_empty() {
                    let _ = writeln!(stdout);
                    for cmd in &next_commands {
                        let _ = writeln!(stdout, "  {} {}", style.bold_cyan("→"), style.cyan(cmd));
                    }
                }
            }
            Lang::En => {
                let fw = if scan.detected_test_frameworks.is_empty() {
                    "none".to_string()
                } else {
                    scan.detected_test_frameworks.join(", ")
                };
                let _ = writeln!(
                    stdout,
                    "  {} {:<22} {} ({} test files)",
                    check(maturity.has_framework && maturity.has_tests),
                    "Tests",
                    fw,
                    scan.test_file_count
                );
                let _ = writeln!(
                    stdout,
                    "  {} {:<22} {}",
                    check(maturity.is_plugged),
                    "Assistants & skill",
                    if maturity.is_plugged {
                        style.green("plugged")
                    } else {
                        style.yellow(&format!("{pending_plug} file(s) ready"))
                    }
                );
                let proof_tag =
                    format_proof_detail_tag(proof_meta.as_ref(), scan.test_file_count, Lang::En);
                let _ = writeln!(
                    stdout,
                    "  {} {:<22} {}",
                    check(maturity.has_valid_proof),
                    "Cryptographic proof",
                    if maturity.has_valid_proof {
                        format!(
                            "{}{}",
                            style.bold_green(proof_label.as_deref().unwrap_or("verified")),
                            style.dim(&proof_tag)
                        )
                    } else if proof_stale {
                        if proof_freshness == Some("unbound") {
                            style.yellow(&format!(
                                "{} (unbound to HEAD: missing Git reference provenance)",
                                proof_label.as_deref().unwrap_or("manifest")
                            ))
                        } else if proof_freshness == Some("dirty") {
                            style.yellow(&format!(
                                "{} (dirty working tree: uncommitted tracked changes relative to HEAD)",
                                proof_label.as_deref().unwrap_or("manifest")
                            ))
                        } else {
                            style.yellow(&format!(
                                "{} (stale: HEAD has moved since proof)",
                                proof_label.as_deref().unwrap_or("manifest")
                            ))
                        }
                    } else if proof_unverified_decision {
                        style.yellow(&format!(
                            "{} (intact but decision is not VERIFIED)",
                            proof_label.as_deref().unwrap_or("manifest")
                        ))
                    } else if proof_error {
                        style.bold_red("invalid or tampered")
                    } else {
                        style.yellow("no verified proof yet")
                    }
                );
                let gate_text_en = if maturity.gate_enabled {
                    style.bold_green("active")
                } else if gate_details.effective_gate_active && gate_details.git_repo_detected {
                    style.yellow("partial (AI assistants only — Git pre-push not chained)")
                } else {
                    style.dim("inactive")
                };
                let _ = writeln!(
                    stdout,
                    "  {} {:<22} {}",
                    check(maturity.gate_enabled),
                    "Continuous gate",
                    gate_text_en
                );
                if let Some(ref warn) = gate_details.gate_warning {
                    let _ = writeln!(
                        stdout,
                        "    {} {}",
                        style.bold_yellow("!"),
                        style.yellow(warn)
                    );
                }
                if !next_commands.is_empty() {
                    let _ = writeln!(stdout);
                    for cmd in &next_commands {
                        let _ = writeln!(stdout, "  {} {}", style.bold_cyan("→"), style.cyan(cmd));
                    }
                }
            }
        }
    }

    if proof_error || plug.status == "CONFLICT" {
        2
    } else if labeled {
        0
    } else {
        1
    }
}

// ---------------------------------------------------------------------------
// `assertledger watch`
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct WatchOptions {
    repository: Option<PathBuf>,
    interval_ms: u64,
    timeout_secs: u64,
    once: bool,
    json: bool,
    lang: Option<Lang>,
    help: bool,
}

impl Default for WatchOptions {
    fn default() -> Self {
        Self {
            repository: None,
            interval_ms: 2000,
            timeout_secs: 0,
            once: false,
            json: false,
            lang: None,
            help: false,
        }
    }
}

fn parse_watch_args(args: &[String]) -> Result<WatchOptions, String> {
    let mut opts = WatchOptions::default();
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => {
                opts.help = true;
                return Ok(opts);
            }
            "--once" => {
                opts.once = true;
                idx += 1;
            }
            "--json" => {
                opts.json = true;
                idx += 1;
            }
            "--interval" => {
                let Some(val) = args.get(idx + 1) else {
                    return Err("Missing value for --interval".to_string());
                };
                let ms = val.parse::<u64>().map_err(|_| {
                    format!("Invalid --interval value '{val}': expected integer ms")
                })?;
                opts.interval_ms = ms.max(200);
                idx += 2;
            }
            other if other.starts_with("--interval=") => {
                let val = &other["--interval=".len()..];
                let ms = val.parse::<u64>().map_err(|_| {
                    format!("Invalid --interval value '{val}': expected integer ms")
                })?;
                opts.interval_ms = ms.max(200);
                idx += 1;
            }
            "--timeout" => {
                let Some(val) = args.get(idx + 1) else {
                    return Err("Missing value for --timeout".to_string());
                };
                opts.timeout_secs = val
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --timeout value '{val}': expected seconds"))?;
                idx += 2;
            }
            other if other.starts_with("--timeout=") => {
                let val = &other["--timeout=".len()..];
                opts.timeout_secs = val
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --timeout value '{val}': expected seconds"))?;
                idx += 1;
            }
            "--lang" => {
                let Some(val) = args.get(idx + 1) else {
                    return Err("Missing value for --lang".to_string());
                };
                opts.lang = Some(brief::parse_lang(val)?);
                idx += 2;
            }
            other if other.starts_with("--lang=") => {
                opts.lang = Some(brief::parse_lang(&other["--lang=".len()..])?);
                idx += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("Unknown flag: {other}"));
            }
            positional => {
                if opts.repository.is_some() {
                    return Err(format!("Unexpected positional argument: '{positional}'"));
                }
                opts.repository = Some(PathBuf::from(positional));
                idx += 1;
            }
        }
    }
    Ok(opts)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ManifestStamp {
    label: String,
    len: u64,
    modified: Option<SystemTime>,
    content_hash: Option<u64>,
}

fn read_manifest_stamp(root: &Path) -> Option<ManifestStamp> {
    let (path, label) = start_cli::discover_manifest(root)?;
    let meta = fs::metadata(&path).ok()?;
    let len = meta.len();
    let content_hash = if len <= MAX_MANIFEST_BYTES as u64 {
        fs::read(&path).ok().map(|bytes| {
            let mut hasher = DefaultHasher::new();
            bytes.hash(&mut hasher);
            hasher.finish()
        })
    } else {
        None
    };
    Some(ManifestStamp {
        label,
        len,
        modified: meta.modified().ok(),
        content_hash,
    })
}

pub enum WatchOutcome {
    Verified { label: String, elapsed_secs: u64 },
    TimedOut { elapsed_secs: u64 },
}

/// Passively watches `root` for a cryptographically valid, VERIFIED proof manifest while
/// displaying live test-count & hygiene changes. Never spawns any external process.
#[allow(clippy::too_many_arguments)]
pub fn watch_for_verified_proof(
    root: &Path,
    interval: Duration,
    timeout: Option<Duration>,
    once: bool,
    json_mode: bool,
    lang: Lang,
    style: Style,
    stdout: &mut impl Write,
) -> Result<WatchOutcome, String> {
    let initial_scan = inspect_repository_universal(root, &RepositoryScanOptions::default())?;
    let started = Instant::now();
    let mut last_tests = initial_scan.test_file_count;
    let mut last_skipped = initial_scan.test_hygiene.skipped_tests;
    let mut last_trivial = initial_scan.test_hygiene.trivial_assertions;
    let mut last_empty = initial_scan.test_hygiene.empty_test_files;

    let mut last_stamp: Option<ManifestStamp> = None;
    let mut poll_count: u64 = 0;

    if !once && !json_mode {
        let banner = match lang {
            Lang::Fr => {
                "En attente passive d'une preuve cryptographique (.assertledger/last-manifest.json ou preuve.json) — Ctrl+C pour quitter..."
            }
            Lang::En => {
                "Passively watching for a verified cryptographic proof (.assertledger/last-manifest.json or preuve.json) — press Ctrl+C to stop..."
            }
        };
        let _ = writeln!(stdout, "  {} {}", style.bold_cyan("◉"), style.dim(banner));
        let _ = stdout.flush();
    }

    loop {
        let current_stamp = read_manifest_stamp(root);
        if current_stamp != last_stamp || poll_count == 0 {
            last_stamp = current_stamp;
            match replay_discovered_manifest_offline(root, lang) {
                ProofStepResult::ReplayedExisting {
                    label,
                    valid: true,
                    decision_verified: true,
                    manifest,
                    ..
                } => {
                    let elapsed_secs = started.elapsed().as_secs();
                    if !json_mode {
                        let _ = writeln!(stdout);
                        for line in start_cli::render_three_worlds_matrix(&manifest, lang, style) {
                            let _ = writeln!(stdout, "{line}");
                        }
                        let msg = match lang {
                            Lang::Fr => format!(
                                "Preuve cryptographique verifiee ({label}, {elapsed_secs}s) !"
                            ),
                            Lang::En => {
                                format!("Cryptographic proof verified ({label}, {elapsed_secs}s)!")
                            }
                        };
                        let _ = writeln!(
                            stdout,
                            "  {} {}",
                            style.bold_green("★"),
                            style.bold_green(&msg)
                        );
                        let _ = stdout.flush();
                    }
                    return Ok(WatchOutcome::Verified {
                        label,
                        elapsed_secs,
                    });
                }
                ProofStepResult::ReplayedExisting { label, .. } if !json_mode => {
                    let ts = style.dim(&format!("[{:>2}s]", started.elapsed().as_secs()));
                    let msg = match lang {
                        Lang::Fr => format!(
                            "Manifeste '{label}' detecte mais non valide — en attente d'une preuve verifiee..."
                        ),
                        Lang::En => format!(
                            "Manifest '{label}' spotted but not valid/verified yet — still watching..."
                        ),
                    };
                    let _ = writeln!(
                        stdout,
                        "  {ts} {} {}",
                        style.bold_yellow("!"),
                        style.yellow(&msg)
                    );
                    let _ = stdout.flush();
                }
                _ => {}
            }
        }

        if once {
            return Ok(WatchOutcome::TimedOut {
                elapsed_secs: started.elapsed().as_secs(),
            });
        }

        if let Some(limit) = timeout
            && started.elapsed() >= limit
        {
            return Ok(WatchOutcome::TimedOut {
                elapsed_secs: started.elapsed().as_secs(),
            });
        }

        // Rescan test hygiene gently every 3rd poll to show live progress without busy CPU.
        poll_count += 1;
        if !json_mode
            && poll_count.is_multiple_of(3)
            && let Ok(scan) = inspect_repository_universal(root, &RepositoryScanOptions::default())
        {
            let cur_tests = scan.test_file_count;
            let cur_skipped = scan.test_hygiene.skipped_tests;
            let cur_trivial = scan.test_hygiene.trivial_assertions;
            let cur_empty = scan.test_hygiene.empty_test_files;
            if cur_tests != last_tests
                || cur_skipped != last_skipped
                || cur_trivial != last_trivial
                || cur_empty != last_empty
            {
                let ts = style.dim(&format!("[{:>2}s]", started.elapsed().as_secs()));
                let line = match lang {
                    Lang::Fr => format!(
                        "Tests : {last_tests} → {cur_tests} · Desactives : {last_skipped} → {cur_skipped} · Triviales : {last_trivial} → {cur_trivial} · Sans assertion : {last_empty} → {cur_empty}"
                    ),
                    Lang::En => format!(
                        "Tests: {last_tests} → {cur_tests} · Skipped: {last_skipped} → {cur_skipped} · Trivial: {last_trivial} → {cur_trivial} · Empty: {last_empty} → {cur_empty}"
                    ),
                };
                let _ = writeln!(stdout, "  {ts} {} {line}", style.bold_cyan("✎"));
                let _ = stdout.flush();
                last_tests = cur_tests;
                last_skipped = cur_skipped;
                last_trivial = cur_trivial;
                last_empty = cur_empty;
            }
        }

        let sleep_dur = match timeout {
            Some(limit) => interval.min(limit.saturating_sub(started.elapsed())),
            None => interval,
        };
        if sleep_dur.is_zero() {
            return Ok(WatchOutcome::TimedOut {
                elapsed_secs: started.elapsed().as_secs(),
            });
        }
        thread::sleep(sleep_dur);
    }
}

pub fn run_watch_command(args: &[String]) -> i32 {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let is_tty = io::stdout().is_terminal();
    let mut out = io::stdout();
    let mut err = io::stderr();
    run_watch_with(args, &cwd, is_tty, &mut out, &mut err)
}

pub fn run_watch_with(
    args: &[String],
    cwd: &Path,
    is_tty: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> i32 {
    let opts = match parse_watch_args(args) {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(stderr, "{msg}\n\n{WATCH_USAGE}");
            return 2;
        }
    };
    if opts.help {
        let _ = write!(stdout, "{WATCH_USAGE}");
        return 0;
    }

    let saved_prefs = prefs::load_user_preferences_for_session(is_tty);
    let lang = prefs::resolve_lang_with_prefs(opts.lang, saved_prefs.lang);
    let color_on = tty::color_enabled_for(
        is_tty && !opts.json,
        std::env::var("NO_COLOR").ok().as_deref(),
        std::env::var("TERM").ok().as_deref(),
    );
    let style = Style::new(color_on);

    let target = opts
        .repository
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));
    let abs_target = if target.is_absolute() {
        target
    } else {
        cwd.join(target)
    };
    let root = match node_realpath(&abs_target) {
        Ok(p) if p.is_dir() => p,
        _ => {
            let _ = writeln!(
                stderr,
                "Repository path is not a readable directory: {}",
                abs_target.display()
            );
            return 2;
        }
    };

    let timeout = if opts.timeout_secs > 0 {
        Some(Duration::from_secs(opts.timeout_secs))
    } else {
        None
    };
    let outcome = match watch_for_verified_proof(
        &root,
        Duration::from_millis(opts.interval_ms),
        timeout,
        opts.once,
        opts.json,
        lang,
        style,
        stdout,
    ) {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(stderr, "Failed to inspect repository: {msg}");
            return 2;
        }
    };

    match outcome {
        WatchOutcome::Verified {
            label,
            elapsed_secs,
            ..
        } => {
            if opts.json {
                let payload = json!({
                    "schemaVersion": "1.0.0",
                    "command": "watch",
                    "repository": root.to_string_lossy(),
                    "verified": true,
                    "manifest": label,
                    "elapsedSecs": elapsed_secs,
                });
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
                );
            }
            0
        }
        WatchOutcome::TimedOut { elapsed_secs } => {
            if opts.json {
                let payload = json!({
                    "schemaVersion": "1.0.0",
                    "command": "watch",
                    "repository": root.to_string_lossy(),
                    "verified": false,
                    "elapsedSecs": elapsed_secs,
                });
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                let msg = match lang {
                    Lang::Fr => "Aucune preuve cryptographique verifiee detectee pour l'instant.",
                    Lang::En => "No verified cryptographic proof detected yet.",
                };
                let _ = writeln!(stdout, "  {} {}", style.bold_yellow("!"), style.yellow(msg));
            }
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_focus_and_surgical_prompt_stay_tight_and_pipe_clean() {
        assert_eq!(PromptFocus::parse("proof").unwrap(), PromptFocus::Proof);
        assert_eq!(PromptFocus::parse("hygiene").unwrap(), PromptFocus::Hygiene);
        assert_eq!(PromptFocus::parse("all").unwrap(), PromptFocus::All);
        assert!(PromptFocus::parse("invalid").is_err());

        let hygiene = TestHygieneSummary::default();
        let prompt_fr = build_surgical_prompt(
            "demo-app",
            &["bun:test".to_string()],
            12,
            true,
            None,
            &hygiene,
            PromptFocus::Proof,
            Lang::Fr,
        );
        assert!(prompt_fr.contains(".assertledger/last-manifest.json"));
        assert!(prompt_fr.contains("NE LANCE PAS toute la CI"));
        assert!(
            !prompt_fr.contains("\x1b["),
            "prompt must never contain ANSI"
        );

        let prompt_en = build_surgical_prompt(
            "demo-app",
            &["pytest".to_string()],
            5,
            false,
            None,
            &hygiene,
            PromptFocus::Proof,
            Lang::En,
        );
        assert!(prompt_en.contains("do NOT run full repo-wide CI gates"));
        assert!(prompt_en.contains("assertledger replay"));
    }

    #[test]
    fn prompt_status_and_watch_behave_with_strict_unix_exit_codes() {
        let base =
            std::env::temp_dir().join(format!("assertledger-unix-cli-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("tests")).expect("mkdir tests");
        fs::write(
            base.join("package.json"),
            r#"{"name":"unix-demo","scripts":{"test":"bun test"}}"#,
        )
        .expect("pkg");
        fs::write(
            base.join("tests/math.test.ts"),
            "import { test, expect } from 'bun:test';\ntest('add', () => expect(1 + 1).toBe(2));\n",
        )
        .expect("test");

        // 1. `prompt` emits pure raw text on stdout with exit 0
        let mut p_out = Vec::new();
        let mut p_err = Vec::new();
        let p_code = run_prompt_with(
            &[".".to_string(), "--lang".to_string(), "fr".to_string()],
            &base,
            false,
            &mut p_out,
            &mut p_err,
        );
        assert_eq!(p_code, 0, "stderr={}", String::from_utf8_lossy(&p_err));
        let p_text = String::from_utf8_lossy(&p_out);
        assert!(
            p_text.contains(".assertledger/last-manifest.json"),
            "{p_text}"
        );
        assert!(
            p_err.is_empty(),
            "prompt without --copy must keep stderr quiet"
        );

        // 2. `status --json` returns exit 1 when not yet 5/5 labeled
        let mut s_out = Vec::new();
        let mut s_err = Vec::new();
        let s_code = run_status_with(
            &[
                ".".to_string(),
                "--json".to_string(),
                "--lang".to_string(),
                "en".to_string(),
            ],
            &base,
            false,
            &mut s_out,
            &mut s_err,
        );
        assert_eq!(s_code, 1, "unlabeled repo must exit 1");
        let s_json: Value = serde_json::from_slice(&s_out).expect("valid status json");
        assert_eq!(s_json["labeled"], false);
        assert_eq!(s_json["score"], 2);
        assert_eq!(s_json["maxScore"], 5);

        // 3. `watch --once --json` returns exit 1 when no proof manifest exists
        let mut w_out = Vec::new();
        let mut w_err = Vec::new();
        let w_code = run_watch_with(
            &[".".to_string(), "--once".to_string(), "--json".to_string()],
            &base,
            false,
            &mut w_out,
            &mut w_err,
        );
        assert_eq!(w_code, 1, "watch --once without proof must exit 1");
        let w_json: Value = serde_json::from_slice(&w_out).expect("valid watch json");
        assert_eq!(w_json["verified"], false);

        // 4. Write a tampered manifest -> `status` exits 2, `watch --once` exits 1 (refuses fake proof)
        fs::create_dir_all(base.join(".assertledger")).expect("mkdir .assertledger");
        fs::write(
            base.join(".assertledger/last-manifest.json"),
            r#"{"schemaVersion":"3.0.0","decision":{"status":"VERIFIED"}}"#,
        )
        .expect("fake manifest");
        let mut s2_out = Vec::new();
        let s2_code = run_status_with(
            &[".".to_string(), "--json".to_string()],
            &base,
            false,
            &mut s2_out,
            &mut Vec::new(),
        );
        assert_eq!(s2_code, 2, "tampered/invalid manifest must exit 2");
        let mut w2_out = Vec::new();
        let w2_code = run_watch_with(
            &[".".to_string(), "--once".to_string(), "--json".to_string()],
            &base,
            false,
            &mut w2_out,
            &mut Vec::new(),
        );
        assert_eq!(w2_code, 1, "watch --once must refuse invalid manifest");

        // 5. Real verified proof + active blocking gate -> `watch --once` exits 0 AND `status` exits 0 (5/5)
        fs::create_dir_all(base.join(".git/hooks")).expect("mkdir .git/hooks");
        plug_repository_with_gate(&base, HarnessSelection::Auto, true, true).expect("plug gate");
        let real_manifest = start_cli::cached_verified_fixture_manifest();
        fs::write(
            base.join(".assertledger/last-manifest.json"),
            serde_json::to_string_pretty(real_manifest).unwrap(),
        )
        .expect("write real manifest");

        let mut w3_out = Vec::new();
        let w3_code = run_watch_with(
            &[".".to_string(), "--once".to_string(), "--json".to_string()],
            &base,
            false,
            &mut w3_out,
            &mut Vec::new(),
        );
        assert_eq!(w3_code, 0, "watch --once must exit 0 on verified manifest");
        let w3_json: Value = serde_json::from_slice(&w3_out).expect("watch json");
        assert_eq!(w3_json["verified"], true);

        let mut s3_out = Vec::new();
        let s3_code = run_status_with(
            &[".".to_string(), "--json".to_string()],
            &base,
            false,
            &mut s3_out,
            &mut Vec::new(),
        );
        assert_eq!(s3_code, 0, "5/5 labeled repo must exit 0");
        let s3_json: Value = serde_json::from_slice(&s3_out).expect("status json");
        assert_eq!(s3_json["labeled"], true);
        assert_eq!(s3_json["score"], 5);
        assert_eq!(s3_json["proofError"], false);
        assert_eq!(s3_json["proofUnverifiedDecision"], false);

        // 6. Intact manifest whose decision is not VERIFIED (e.g. REJECTED / INCONCLUSIVE) must
        //    classify as unverified (exit 1), NOT corrupted/tampered (exit 2).
        let unverified_intact = ProofStepResult::ReplayedExisting {
            label: ".assertledger/last-manifest.json".to_string(),
            valid: true,
            decision_verified: false,
            brief_summary: String::new(),
            manifest: Value::Null,
        };
        assert_eq!(
            classify_proof_status(&unverified_intact),
            (
                false,
                false,
                true,
                Some(".assertledger/last-manifest.json".to_string())
            )
        );
        let tampered = ProofStepResult::ReplayedExisting {
            label: ".assertledger/last-manifest.json".to_string(),
            valid: false,
            decision_verified: false,
            brief_summary: String::new(),
            manifest: Value::Null,
        };
        assert_eq!(
            classify_proof_status(&tampered),
            (
                false,
                true,
                false,
                Some(".assertledger/last-manifest.json".to_string())
            )
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn status_honestly_reports_custom_hooks_path_and_proof_summary_metadata() {
        let base = std::env::temp_dir().join(format!(
            "assertledger-status-honest-label-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join(".git/hooks")).expect("mkdir .git/hooks");
        fs::create_dir_all(base.join(".claude")).expect("mkdir .claude");
        fs::create_dir_all(base.join("tests")).expect("mkdir tests");
        fs::write(
            base.join(".git/config"),
            "[core]\n\thooksPath = .vite-hooks/_\n",
        )
        .expect("write .git/config");
        fs::write(
            base.join("tests/sample.test.js"),
            "import { test } from 'node:test';\nimport assert from 'node:assert/strict';\ntest('ok', () => assert.equal(1, 1));\n",
        )
        .expect("write test");

        // Plug with --gate: .claude/settings.json gets --strict, while .git/hooks/pre-push is NOT written
        let plugged =
            plug_repository_with_gate(&base, HarnessSelection::Auto, true, true).expect("plug");
        assert!(
            !base.join(".git/hooks/pre-push").exists(),
            "must not write dead .git/hooks/pre-push when core.hooksPath is customized"
        );
        assert!(
            plugged
                .actions
                .iter()
                .any(|a| a.kind == "git-pre-push-hook" && a.action == "SKIP_EXISTING"),
            "expected SKIP_EXISTING for custom core.hooksPath: {:?}",
            plugged.actions
        );

        let real_manifest = start_cli::cached_verified_fixture_manifest();
        fs::write(
            base.join(".assertledger/last-manifest.json"),
            serde_json::to_string_pretty(real_manifest).unwrap(),
        )
        .expect("write manifest");

        // Status MUST NOT claim 5/5 labeled when Git pre-push is not chained in custom hooksPath
        let mut s_out = Vec::new();
        let s_code = run_status_with(
            &[".".to_string(), "--json".to_string()],
            &base,
            false,
            &mut s_out,
            &mut Vec::new(),
        );
        assert_eq!(s_code, 1, "partial gate without Git pre-push must exit 1");
        let s_json: Value = serde_json::from_slice(&s_out).expect("status json");
        assert_eq!(s_json["labeled"], false);
        assert_eq!(s_json["score"], 4);
        assert_eq!(s_json["checks"]["blockingGateActive"], false);
        assert_eq!(s_json["checks"]["gitBlockingGateActive"], false);
        assert_eq!(s_json["checks"]["aiBlockingGateActive"], true);
        assert_eq!(s_json["customGitHooksPath"], ".vite-hooks/_");
        assert!(s_json["gateWarning"].as_str().is_some());
        assert_eq!(s_json["proofSummary"]["selectedCandidates"], 1);
        assert_eq!(s_json["proofSummary"]["totalTestFiles"], 1);
        assert_eq!(s_json["proofSummary"]["adapter"], "node-test");
        assert_eq!(s_json["proofSummary"]["officialAdapter"], true);
        assert_eq!(s_json["proofSummary"]["isolation"], "trusted-local");
        assert_eq!(s_json["proofSummary"]["freshness"], "no-git");
        assert_eq!(s_json["proofSummary"]["stale"], false);

        // Once the user chains `assertledger hook git --strict` into `.vite-hooks/_/pre-push`
        // (and makes it executable on Unix), status reaches 5/5!
        fs::create_dir_all(base.join(".vite-hooks/_")).expect("mkdir custom hooks");
        let custom_pre_push = base.join(".vite-hooks/_/pre-push");
        fs::write(
            &custom_pre_push,
            "#!/bin/sh\nassertledger hook git --strict\n",
        )
        .expect("write custom pre-push");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Without executable bit, Unix Git ignores the hook so status must NOT claim 5/5.
            let mut non_exec_out = Vec::new();
            let non_exec_code = run_status_with(
                &[".".to_string(), "--json".to_string()],
                &base,
                false,
                &mut non_exec_out,
                &mut Vec::new(),
            );
            assert_eq!(non_exec_code, 1, "non-executable hook must stay < 5/5");
            let non_exec_json: Value = serde_json::from_slice(&non_exec_out).expect("status json");
            assert_eq!(non_exec_json["labeled"], false);
            assert_eq!(non_exec_json["checks"]["gitBlockingGateActive"], false);
            assert!(
                non_exec_json["gateWarning"]
                    .as_str()
                    .unwrap_or("")
                    .contains("not executable")
            );
            fs::set_permissions(&custom_pre_push, fs::Permissions::from_mode(0o755))
                .expect("chmod +x custom pre-push");
        }
        let mut s2_out = Vec::new();
        let s2_code = run_status_with(
            &[".".to_string(), "--json".to_string()],
            &base,
            false,
            &mut s2_out,
            &mut Vec::new(),
        );
        assert_eq!(s2_code, 0, "chained custom hooksPath must reach 5/5");
        let s2_json: Value = serde_json::from_slice(&s2_out).expect("status json");
        assert_eq!(s2_json["labeled"], true);
        assert_eq!(s2_json["score"], 5);
        assert_eq!(s2_json["checks"]["gitBlockingGateActive"], true);

        // Once the repo has a real Git HEAD, an unbound manifest (no Git commit provenance)
        // must fail-closed as `unbound`/`stale`, and matching HEAD must STILL fail-closed as
        // `dirty` if any tracked file has uncommitted modifications.
        let git_repo = std::env::temp_dir().join(format!(
            "assertledger-status-git-freshness-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&git_repo);
        fs::create_dir_all(&git_repo).expect("mkdir git_repo");
        fs::write(git_repo.join("tracked.txt"), "v1\n").expect("write tracked.txt");
        let run_git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(&git_repo)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()
                .expect("spawn git");
            assert!(status.success(), "git {args:?} failed");
        };
        run_git(&["init"]);
        run_git(&["add", "tracked.txt"]);
        run_git(&["commit", "-m", "initial"]);

        let head_oid = read_git_head_oid(&git_repo).expect("real HEAD oid");
        let old_oid = "1111111111111111111111111111111111111111";

        // Copy the valid unbound fixture manifest into git_repo -> must be unbound + stale
        fs::create_dir_all(git_repo.join(".assertledger")).expect("mkdir .assertledger");
        fs::copy(
            base.join(".assertledger/last-manifest.json"),
            git_repo.join(".assertledger/last-manifest.json"),
        )
        .expect("copy fixture manifest");

        let mut s3_out = Vec::new();
        let s3_code = run_status_with(
            &[".".to_string(), "--json".to_string()],
            &git_repo,
            false,
            &mut s3_out,
            &mut Vec::new(),
        );
        assert_eq!(
            s3_code, 1,
            "unbound proof in Git repo with HEAD must exit 1"
        );
        let s3_json: Value = serde_json::from_slice(&s3_out).expect("status json");
        assert_eq!(s3_json["labeled"], false);
        assert_eq!(s3_json["proofFreshness"], "unbound");
        assert_eq!(s3_json["proofStale"], true);

        // Strict Git hook must also block fail-closed on an unbound proof in a Git repo
        let mut hook_out = Vec::new();
        let hook_unbound_code = crate::units::hook_cli::run_hook_with_io(
            &[
                "git".to_string(),
                "--root".to_string(),
                git_repo.to_string_lossy().into_owned(),
                "--strict".to_string(),
                "--lang".to_string(),
                "en".to_string(),
            ],
            &[],
            &git_repo,
            &mut hook_out,
            &mut Vec::new(),
        );
        assert_eq!(
            hook_unbound_code, 1,
            "strict git hook must block on unbound proof in Git repo"
        );

        // Mismatched REFERENCE-world provenance -> stale
        let prov_manifest = json!({
            "decision": { "selectedCandidateIds": ["cand-1"] },
            "worlds": [{ "id": "ref", "kind": "REFERENCE" }],
            "evidenceContext": {
                "adapter": { "name": "vitest" },
                "execution": { "isolation": "UNSANDBOXED" },
                "worlds": [{
                    "id": "ref",
                    "provenance": format!(r#"{{"format":"assertledger-git-regression/1","role":"after","commit":"{old_oid}"}}"#)
                }]
            }
        });
        let stale_meta = extract_proof_metadata(
            &ProofStepResult::ReplayedExisting {
                label: ".assertledger/last-manifest.json".to_string(),
                valid: true,
                decision_verified: true,
                brief_summary: String::new(),
                manifest: prov_manifest,
            },
            &git_repo,
        )
        .expect("extract metadata");
        assert_eq!(stale_meta.reference_revision.as_deref(), Some(old_oid));
        assert_eq!(
            stale_meta.current_git_head.as_deref(),
            Some(head_oid.as_str())
        );
        assert_eq!(stale_meta.isolation_kind.as_deref(), Some("trusted-local"));
        assert_eq!(stale_meta.freshness, "stale");
        assert!(stale_meta.stale, "mismatched HEAD must mark proof stale");

        // Matching HEAD on clean working tree -> fresh
        let fresh_manifest = json!({
            "decision": { "selectedCandidateIds": ["cand-1"] },
            "worlds": [{ "id": "ref", "kind": "REFERENCE" }],
            "evidenceContext": {
                "adapter": { "name": "vitest" },
                "execution": { "isolation": "UNSANDBOXED" },
                "worlds": [{
                    "id": "ref",
                    "provenance": format!(r#"{{"format":"assertledger-git-regression/1","role":"after","commit":"{head_oid}"}}"#)
                }]
            }
        });
        let fresh_meta = extract_proof_metadata(
            &ProofStepResult::ReplayedExisting {
                label: ".assertledger/last-manifest.json".to_string(),
                valid: true,
                decision_verified: true,
                brief_summary: String::new(),
                manifest: fresh_manifest.clone(),
            },
            &git_repo,
        )
        .expect("extract fresh metadata");
        assert_eq!(fresh_meta.freshness, "fresh");
        assert!(!fresh_meta.stale);

        // Modifying a tracked file without committing -> dirty & stale!
        fs::write(git_repo.join("tracked.txt"), "v2-uncommitted\n").expect("modify tracked.txt");
        let dirty_meta = extract_proof_metadata(
            &ProofStepResult::ReplayedExisting {
                label: ".assertledger/last-manifest.json".to_string(),
                valid: true,
                decision_verified: true,
                brief_summary: String::new(),
                manifest: fresh_manifest.clone(),
            },
            &git_repo,
        )
        .expect("extract dirty metadata");
        assert_eq!(dirty_meta.freshness, "dirty");
        assert!(
            dirty_meta.stale,
            "dirty working tree must invalidate proof freshness even when HEAD matches"
        );

        // Marking a tracked file `--assume-unchanged` and editing it must ALSO fail closed as dirty!
        fs::write(git_repo.join("tracked.txt"), "v1\n").expect("restore tracked.txt");
        run_git(&["update-index", "--assume-unchanged", "tracked.txt"]);
        fs::write(
            git_repo.join("tracked.txt"),
            "v3-hidden-by-assume-unchanged\n",
        )
        .expect("edit assume-unchanged file");
        let hidden_meta = extract_proof_metadata(
            &ProofStepResult::ReplayedExisting {
                label: ".assertledger/last-manifest.json".to_string(),
                valid: true,
                decision_verified: true,
                brief_summary: String::new(),
                manifest: fresh_manifest.clone(),
            },
            &git_repo,
        )
        .expect("extract assume-unchanged metadata");
        assert_eq!(hidden_meta.freshness, "dirty");
        assert!(
            hidden_meta.stale,
            "assume-unchanged tracked entry must fail closed as dirty"
        );
        run_git(&["update-index", "--no-assume-unchanged", "tracked.txt"]);

        // Chained symbolic ref (`HEAD -> refs/heads/alias -> refs/heads/<default>`) must still resolve!
        fs::write(git_repo.join("tracked.txt"), "v1\n").expect("restore tracked.txt");
        let orig_head = fs::read_to_string(git_repo.join(".git/HEAD")).expect("read HEAD");
        fs::write(git_repo.join(".git/refs/heads/alias"), &orig_head).expect("write symref alias");
        fs::write(git_repo.join(".git/HEAD"), "ref: refs/heads/alias\n")
            .expect("point HEAD to alias");
        assert_eq!(
            read_git_head_oid(&git_repo).as_deref(),
            Some(head_oid.as_str()),
            "chained symbolic ref must resolve to commit OID"
        );

        // Unresolvable/dangling HEAD in a Git repo must fail closed as stale (never `no-git`).
        fs::write(
            git_repo.join(".git/HEAD"),
            "ref: refs/heads/does-not-exist\n",
        )
        .expect("write dangling HEAD");
        let dangling_meta = extract_proof_metadata(
            &ProofStepResult::ReplayedExisting {
                label: ".assertledger/last-manifest.json".to_string(),
                valid: true,
                decision_verified: true,
                brief_summary: String::new(),
                manifest: fresh_manifest.clone(),
            },
            &git_repo,
        )
        .expect("extract dangling metadata");
        assert_eq!(dangling_meta.freshness, "stale");
        assert!(
            dangling_meta.stale,
            "unresolved Git HEAD must fail closed instead of returning no-git"
        );

        // Uninspectable `.git` metadata (e.g. refused worktree pointer or symlinked `.git`)
        // must ALSO fail closed instead of falling back to `no-git`.
        let uninspectable_repo = std::env::temp_dir().join(format!(
            "assertledger-status-uninspectable-git-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&uninspectable_repo);
        fs::create_dir_all(&uninspectable_repo).expect("mkdir uninspectable_repo");
        fs::write(
            uninspectable_repo.join(".git"),
            "gitdir: /nonexistent/refused\n",
        )
        .expect("write malformed .git pointer");
        let uninspectable_meta = extract_proof_metadata(
            &ProofStepResult::ReplayedExisting {
                label: ".assertledger/last-manifest.json".to_string(),
                valid: true,
                decision_verified: true,
                brief_summary: String::new(),
                manifest: fresh_manifest,
            },
            &uninspectable_repo,
        )
        .expect("extract uninspectable metadata");
        assert_eq!(uninspectable_meta.freshness, "stale");
        assert!(
            uninspectable_meta.stale,
            "refused/uninspectable .git metadata must fail closed as stale"
        );
        let _ = fs::remove_dir_all(&uninspectable_repo);

        let _ = fs::remove_dir_all(&git_repo);
        let _ = fs::remove_dir_all(&base);
    }
}
