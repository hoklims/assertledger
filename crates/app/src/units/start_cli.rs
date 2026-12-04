//! Guided 3-step onboarding & modernization dashboard (`assertledger start`).
//!
//! Designed for first-time and non-technical users:
//! - Header card with 5-point visual Maturity / Modernization score gauge.
//! - `[1/3]` Doctor & Modernization check (files, source vs. test files, framework, plug & gate).
//! - `[2/3]` Colored 3-Worlds terminal matrix (when a proof exists) or guided Verification Pass
//!   proposals for brand-new projects (explicitly disclosing `UNSANDBOXED` for fixture demos).
//! - `[3/3]` Concrete next actions leading from Modernization -> Verification Pass -> Hook Gate.
//!
//! Security invariants:
//! - `#![forbid(unsafe_code)]`
//! - Never writes files unless `--write` (or explicit `--out`) is given.
//! - Never executes target/fixture code unless `--allow-unsafe-execution` is explicitly passed.
//! - Never enables `--allow-unsafe-execution` in MCP configs; `--gate` (`--strict`) is opt-in only.
//! - ANSI styling is emitted ONLY when stdout is a TTY (or `--color`), never in `--json` or pipes.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use core_rs::contracts::parsers::manifest::parse_versioned_evidence_manifest;
use core_rs::evidence::replay_evidence_manifest;
use engine_rs::common::node_realpath;
use engine_rs::demo::run_fixture_demo_with;
use engine_rs::plug::{
    Harness, HarnessSelection, PlugResult, detect_harnesses, plug_repository_for_harnesses,
    plug_repository_with_gate, read_plug_gate_status,
};
use engine_rs::scan::{
    LanguageStat, RepositoryScanOptions, SkippedEntry, TestHygieneSummary,
    inspect_repository_universal,
};
use engine_runtime_rs::verify::{VerifyCampaignOptions, verify_campaign};
use serde_json::{Value, json};

use crate::units::ai_runner::{self, AiProvider, ProviderExecutionMode, SandboxBlockKind};
use crate::units::brief::{self, Lang};
use crate::units::engine_cli::{self, ExistingConfigStatus};
use crate::units::prefs::{self, Tone, UserPreferences};
use crate::units::tty::{self, Style};
use crate::units::view_cli;

const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

const MANIFEST_CANDIDATES: &[&str] = &[
    ".assertledger/last-manifest.json",
    "preuve.json",
    "manifest.json",
    "proof.json",
    "assertledger-manifest.json",
];

const CAMPAIGN_CANDIDATES: &[&str] =
    &["campagne.json", "request.json", "verification-request.json"];

const START_USAGE: &str = "\
Usage: assertledger start [repository] [options]

Guided 3-step onboarding & modernization dashboard for AssertLedger:
  [1/3] Doctor & Modernization check: maturity score, source/test inventory, assistants & gate (read-only)
  [2/3] 3-Worlds terminal matrix from existing proof (or Verification Pass guide / local UNSANDBOXED fixture demo)
  [3/3] Recommended next pass: plug assistants, verify tests, open Simple View, or enable --gate

Options:
  --write                     Apply assistant integration (read-only MCP, portable SKILL.md & hooks)
  --gate                      With --write, enable blocking hook gate (--strict) instead of advisory mode
  --allow-unsafe-execution    Run the built-in 3-world fixture locally (UNSANDBOXED) when no proof exists yet
  --open                      Open the Simple View Proof Explorer in the default browser
  --out <file.html>           Write the Simple View Proof Explorer HTML report to this path
  --json                      Emit pure machine-readable JSON output (no ANSI colors)
  --tone <human|dev>          Output style: human (plain language) or dev (technical dashboard)
  --provider <name>           Pre-select AI subscription provider (codex|claude-code|antigravity|cursor|gemini)
  --no-prompt                 Disable interactive wizard prompts even on a terminal
  --lang <fr|en>              Output language (defaults to saved preference / ASSERTLEDGER_LANG / LANG)
  -h, --help                  Show this help message
";

#[derive(Debug, Default)]
struct StartOptions {
    repository: Option<PathBuf>,
    write: bool,
    gate: bool,
    allow_unsafe_execution: bool,
    open: bool,
    out_path: Option<PathBuf>,
    json: bool,
    tone: Option<Tone>,
    provider: Option<AiProvider>,
    no_prompt: bool,
    lang: Option<Lang>,
    help: bool,
}

fn parse_start_args(args: &[String]) -> Result<StartOptions, String> {
    let mut opts = StartOptions::default();
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => {
                opts.help = true;
                return Ok(opts);
            }
            "--write" => {
                opts.write = true;
                idx += 1;
            }
            "--gate" => {
                opts.gate = true;
                idx += 1;
            }
            "--allow-unsafe-execution" => {
                opts.allow_unsafe_execution = true;
                idx += 1;
            }
            "--open" => {
                opts.open = true;
                idx += 1;
            }
            "--json" => {
                opts.json = true;
                idx += 1;
            }
            "--out" => {
                let Some(val) = args.get(idx + 1) else {
                    return Err("Missing value for --out".to_string());
                };
                if val.is_empty() || val.starts_with('-') {
                    return Err(format!("Invalid value for --out: '{val}'"));
                }
                opts.out_path = Some(PathBuf::from(val));
                idx += 2;
            }
            other if other.starts_with("--out=") => {
                let val = &other["--out=".len()..];
                if val.is_empty() {
                    return Err("Missing value for --out".to_string());
                }
                opts.out_path = Some(PathBuf::from(val));
                idx += 1;
            }
            "--no-prompt" => {
                opts.no_prompt = true;
                idx += 1;
            }
            "--provider" => {
                if opts.provider.is_some() {
                    return Err("Duplicate --provider flag".to_string());
                }
                let Some(val) = args.get(idx + 1) else {
                    return Err("Missing value for --provider".to_string());
                };
                if val.starts_with('-') {
                    return Err(format!("Invalid value for --provider: '{val}'"));
                }
                opts.provider = Some(AiProvider::parse(val)?);
                idx += 2;
            }
            other if other.starts_with("--provider=") => {
                if opts.provider.is_some() {
                    return Err("Duplicate --provider flag".to_string());
                }
                opts.provider = Some(AiProvider::parse(&other["--provider=".len()..])?);
                idx += 1;
            }
            "--tone" => {
                if opts.tone.is_some() {
                    return Err("Duplicate --tone flag".to_string());
                }
                let Some(val) = args.get(idx + 1) else {
                    return Err("Missing value for --tone".to_string());
                };
                if val.starts_with('-') {
                    return Err(format!("Invalid value for --tone: '{val}'"));
                }
                opts.tone = Some(prefs::parse_tone(val)?);
                idx += 2;
            }
            other if other.starts_with("--tone=") => {
                if opts.tone.is_some() {
                    return Err("Duplicate --tone flag".to_string());
                }
                opts.tone = Some(prefs::parse_tone(&other["--tone=".len()..])?);
                idx += 1;
            }
            "--lang" => {
                if opts.lang.is_some() {
                    return Err("Duplicate --lang flag".to_string());
                }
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
                if opts.lang.is_some() {
                    return Err("Duplicate --lang flag".to_string());
                }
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

fn discover_manifest(root: &Path) -> Option<(PathBuf, String)> {
    for rel in MANIFEST_CANDIDATES {
        let candidate = root.join(rel);
        if candidate.is_file() {
            return Some((candidate, (*rel).to_string()));
        }
    }
    None
}

#[derive(Debug, Clone)]
struct DiscoveredCampaign {
    rel_path: String,
    isolation_kind: String,
}

fn discover_campaign_file(root: &Path) -> Option<DiscoveredCampaign> {
    for rel in CAMPAIGN_CANDIDATES {
        let full = root.join(rel);
        if !full.is_file() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&full) else {
            continue;
        };
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        // Only treat files that look like real verification requests (worlds + candidates + isolation).
        if !obj.contains_key("worlds") || !obj.contains_key("candidates") {
            continue;
        }
        let Some(iso_kind) = obj
            .get("isolation")
            .and_then(|v| v.get("kind"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        return Some(DiscoveredCampaign {
            rel_path: (*rel).to_string(),
            isolation_kind: iso_kind.to_string(),
        });
    }
    None
}

struct MaturityAssessment {
    score: usize,
    max_score: usize,
    percent: usize,
    has_framework: bool,
    has_tests: bool,
    is_plugged: bool,
    has_valid_proof: bool,
    gate_enabled: bool,
}

impl MaturityAssessment {
    fn compute(
        has_framework: bool,
        has_tests: bool,
        is_plugged: bool,
        has_valid_proof: bool,
        gate_enabled: bool,
    ) -> Self {
        let checks = [
            has_framework,
            has_tests,
            is_plugged,
            has_valid_proof,
            gate_enabled,
        ];
        let score = checks.iter().filter(|&&b| b).count();
        let max_score = checks.len();
        let percent = (score * 100) / max_score;
        Self {
            score,
            max_score,
            percent,
            has_framework,
            has_tests,
            is_plugged,
            has_valid_proof,
            gate_enabled,
        }
    }
}

enum ProofStepResult {
    ReplayedExisting {
        label: String,
        valid: bool,
        decision_verified: bool,
        brief_summary: String,
        manifest: Value,
    },
    RanFixtureDemo {
        valid: bool,
        brief_summary: String,
        manifest: Value,
    },
    OptInNeeded,
    Error(String),
}

fn run_step3_proof(
    rt: &tokio::runtime::Runtime,
    root: &Path,
    allow_unsafe_execution: bool,
    lang: Lang,
) -> ProofStepResult {
    if let Some((path, label)) = discover_manifest(root) {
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
            let brief_summary =
                brief::render_replay_brief(&Value::Null, &replay, lang, Some(&label));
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
            let brief_summary =
                brief::render_replay_brief(&manifest_val, &replay, lang, Some(&label));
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
        let brief_summary =
            brief::render_replay_brief(&manifest_val, &replay_json, lang, Some(&label));
        let decision_verified = manifest_val
            .get("decision")
            .and_then(|d| d.get("status"))
            .and_then(Value::as_str)
            == Some("VERIFIED");

        return ProofStepResult::ReplayedExisting {
            label,
            valid: replayed.valid,
            decision_verified,
            brief_summary: brief_summary.trim().to_string(),
            manifest: manifest_val,
        };
    }

    if !allow_unsafe_execution {
        return ProofStepResult::OptInNeeded;
    }

    let captured_manifest: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let capture_clone = Arc::clone(&captured_manifest);

    let demo_res = rt.block_on(run_fixture_demo_with(None, true, move |request| {
        let sink = Arc::clone(&capture_clone);
        async move {
            let manifest = verify_campaign(request, &VerifyCampaignOptions::default()).await?;
            if let Ok(mut guard) = sink.lock() {
                *guard = Some(manifest.clone());
            }
            Ok(manifest)
        }
    }));

    match demo_res {
        Ok(_summary) => {
            let manifest = captured_manifest
                .lock()
                .ok()
                .and_then(|mut g| g.take())
                .unwrap_or(Value::Null);
            let valid = manifest
                .get("decision")
                .and_then(|d| d.get("status"))
                .and_then(Value::as_str)
                == Some("VERIFIED");
            let brief_summary = brief::render_manifest_brief(&manifest, lang, None);
            ProofStepResult::RanFixtureDemo {
                valid,
                brief_summary: brief_summary.trim().to_string(),
                manifest,
            }
        }
        Err(err) => ProofStepResult::Error(err),
    }
}

fn format_list(items: &[String], empty_label: &str) -> String {
    if items.is_empty() {
        empty_label.to_string()
    } else {
        items.join(", ")
    }
}

fn count_pending_plug_changes(plug: &PlugResult) -> usize {
    plug.actions
        .iter()
        .filter(|a| {
            !matches!(
                a.action.to_ascii_uppercase().as_str(),
                "UNCHANGED" | "SKIP" | "SKIP_EXISTING" | "ABSENT"
            )
        })
        .count()
}

/// Shell-safe argument quoting that preserves `$`, backticks, whitespace, and backslashes
/// across PowerShell (on Windows) and POSIX shells (on Unix) without triggering variable expansion.
fn quote_cli_arg(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }
    let safe_bare = value.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '/' | '\\' | ':' | '-' | '_' | '@')
    });
    if safe_bare {
        value.to_string()
    } else {
        #[cfg(windows)]
        let escaped = value.replace('\'', "''");
        #[cfg(not(windows))]
        let escaped = value.replace('\'', "'\\''");
        format!("'{escaped}'")
    }
}

fn format_repo_arg(repo_display: &str) -> String {
    quote_cli_arg(repo_display)
}

fn format_manifest_arg(repo_display: &str, label: &str) -> String {
    if repo_display == "." {
        quote_cli_arg(label)
    } else {
        let joined = Path::new(repo_display).join(label);
        quote_cli_arg(&joined.to_string_lossy())
    }
}

struct RecommendedAction {
    label_fr: String,
    label_en: String,
    command: String,
}

fn format_verify_campaign_cmd(repo_display: &str, camp: &DiscoveredCampaign) -> String {
    let camp_arg = quote_cli_arg(&camp.rel_path);
    let verify_part = match camp.isolation_kind.as_str() {
        "container" => format!("assertledger verify {camp_arg} --json > manifest.json"),
        "windows-native" => format!(
            "assertledger verify --allow-windows-native-execution {camp_arg} --json > manifest.json"
        ),
        _ => format!(
            "assertledger verify --allow-unsafe-execution {camp_arg} --json > manifest.json"
        ),
    };
    if repo_display == "." {
        verify_part
    } else {
        let repo_arg = format_repo_arg(repo_display);
        format!("cd {repo_arg} && {verify_part}")
    }
}

#[allow(clippy::too_many_arguments)]
fn build_recommended_actions(
    repo_display: &str,
    inspection_error: Option<&str>,
    existing_config_status: Option<&ExistingConfigStatus>,
    plug: &PlugResult,
    proof: &ProofStepResult,
    campaign_file: Option<&DiscoveredCampaign>,
    gate_enabled: bool,
    report_path: Option<&Path>,
    lang: Lang,
) -> Vec<RecommendedAction> {
    let lang_flag = match lang {
        Lang::Fr => "--lang fr",
        Lang::En => "--lang en",
    };
    let repo_arg = format_repo_arg(repo_display);
    let repo_prefix = if repo_display == "." {
        String::new()
    } else {
        format!(" {repo_arg}")
    };
    let mut actions = Vec::new();

    if inspection_error.is_some() {
        actions.push(RecommendedAction {
            label_fr: "Diagnostiquer le blocage".to_string(),
            label_en: "Inspect repository block".to_string(),
            command: format!("assertledger doctor {repo_arg} --brief {lang_flag}"),
        });
        return actions;
    }

    if plug.status == "CONFLICT" {
        actions.push(RecommendedAction {
            label_fr: "Inspecter les conflits".to_string(),
            label_en: "Inspect conflicts".to_string(),
            command: format!("assertledger plug {repo_arg} --dry-run --brief {lang_flag}"),
        });
        return actions;
    }

    if let Some(ExistingConfigStatus::Outdated { update_command, .. }) = existing_config_status {
        actions.push(RecommendedAction {
            label_fr: "Mettre a jour la configuration".to_string(),
            label_en: "Update local configuration".to_string(),
            command: update_command.clone(),
        });
    }

    let pending = count_pending_plug_changes(plug);
    let gate_flag = if gate_enabled { " --gate" } else { "" };

    match proof {
        ProofStepResult::OptInNeeded => {
            if let Some(camp) = campaign_file {
                actions.push(RecommendedAction {
                    label_fr: "Lancer la passe de verification".to_string(),
                    label_en: "Run verification pass".to_string(),
                    command: format_verify_campaign_cmd(repo_display, camp),
                });
            }
            if plug.mode == "dry-run" && pending > 0 {
                actions.push(RecommendedAction {
                    label_fr: "Brancher + lancer la demo 3 mondes".to_string(),
                    label_en: "Plug + run 3-world demo".to_string(),
                    command: format!(
                        "assertledger start{repo_prefix} --write{gate_flag} --allow-unsafe-execution --open {lang_flag}"
                    ),
                });
            } else {
                actions.push(RecommendedAction {
                    label_fr: "Voir la demo 3 mondes".to_string(),
                    label_en: "Run 3-world demo".to_string(),
                    command: format!(
                        "assertledger start{repo_prefix} --allow-unsafe-execution --open {lang_flag}"
                    ),
                });
            }
        }
        ProofStepResult::ReplayedExisting {
            label,
            valid,
            decision_verified,
            ..
        } => {
            if plug.mode == "dry-run" && pending > 0 {
                actions.push(RecommendedAction {
                    label_fr: "Brancher les assistants".to_string(),
                    label_en: "Plug assistants".to_string(),
                    command: format!(
                        "assertledger start{repo_prefix} --write{gate_flag} {lang_flag}"
                    ),
                });
            }
            if *valid && *decision_verified {
                if report_path.is_none() {
                    let manifest_arg = format_manifest_arg(repo_display, label);
                    actions.push(RecommendedAction {
                        label_fr: "Ouvrir le rapport visuel".to_string(),
                        label_en: "Open visual report".to_string(),
                        command: format!("assertledger view {manifest_arg} --open"),
                    });
                }
                if !gate_enabled {
                    actions.push(RecommendedAction {
                        label_fr: "Activer le gate bloquant (hooks)".to_string(),
                        label_en: "Enable blocking hook gate".to_string(),
                        command: format!("assertledger plug {repo_arg} --write --gate"),
                    });
                }
            }
        }
        ProofStepResult::RanFixtureDemo { .. } => {
            if plug.mode == "dry-run" && pending > 0 {
                actions.push(RecommendedAction {
                    label_fr: "Brancher les assistants".to_string(),
                    label_en: "Plug assistants".to_string(),
                    command: format!(
                        "assertledger start{repo_prefix} --write{gate_flag} {lang_flag}"
                    ),
                });
            }
            if let Some(camp) = campaign_file {
                actions.push(RecommendedAction {
                    label_fr: "Prouver ce projet (passe reelle)".to_string(),
                    label_en: "Prove this repository".to_string(),
                    command: format_verify_campaign_cmd(repo_display, camp),
                });
            } else {
                actions.push(RecommendedAction {
                    label_fr: "Voir les options pour prouver ce projet".to_string(),
                    label_en: "See options to prove this repository".to_string(),
                    command: "assertledger check --help".to_string(),
                });
            }
        }
        ProofStepResult::Error(_) => {}
    }

    actions
}

fn world_ids_by_kind<'a>(manifest: &'a Value, kind: &str) -> Vec<&'a str> {
    manifest
        .get("worlds")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|w| w.get("kind").and_then(Value::as_str) == Some(kind))
                .filter_map(|w| w.get("id").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default()
}

fn is_operational_error_outcome(outcome: &str) -> bool {
    matches!(
        outcome,
        "PROCESS_CRASH"
            | "TIMEOUT"
            | "COMPILE_FAILURE"
            | "COMPILE_ERROR"
            | "COLLECTION_FAILURE"
            | "COLLECTION_ERROR"
            | "INFRA_ERROR"
            | "EXECUTION_ERROR"
            | "NO_TEST_DISCOVERED"
    )
}

fn candidate_world_outcome<'a>(
    manifest: &'a Value,
    cand_id: &str,
    world_id: Option<&str>,
    is_target: bool,
) -> Option<&'a str> {
    let wid = world_id?;
    let required_attempts = manifest
        .get("policy")
        .and_then(|p| p.get("requiredAttempts"))
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .max(1) as usize;
    let runs: Vec<&Value> = manifest
        .get("observations")
        .and_then(Value::as_array)?
        .iter()
        .filter(|o| {
            o.get("candidateId").and_then(Value::as_str) == Some(cand_id)
                && o.get("worldId").and_then(Value::as_str) == Some(wid)
        })
        .collect();
    if runs.is_empty() {
        return None;
    }

    // Operational / inconclusive failures across ANY attempt must never be masked by a prior run.
    for run in &runs {
        if let Some(out) = run.get("outcome").and_then(Value::as_str)
            && is_operational_error_outcome(out)
        {
            return Some(out);
        }
    }

    if runs.len() < required_attempts {
        return Some("INCOMPLETE");
    }

    let first_outcome = runs[0].get("outcome").and_then(Value::as_str)?;
    if !runs
        .iter()
        .all(|r| r.get("outcome").and_then(Value::as_str) == Some(first_outcome))
    {
        return Some("UNSTABLE");
    }

    if is_target && first_outcome == "ASSERTION_FAILURE" {
        let all_attributed = runs
            .iter()
            .all(|r| r.get("attributed").and_then(Value::as_bool) == Some(true));
        if !all_attributed {
            return Some("UNATTRIBUTED");
        }
    }

    Some(first_outcome)
}

fn candidate_worlds_outcome<'a>(
    manifest: &'a Value,
    cand_id: &str,
    world_ids: &[&str],
    is_target: bool,
) -> Option<&'a str> {
    if world_ids.is_empty() {
        return None;
    }
    let outcomes: Vec<Option<&'a str>> = world_ids
        .iter()
        .map(|wid| candidate_world_outcome(manifest, cand_id, Some(wid), is_target))
        .collect();

    // Operational or inconclusive failure in ANY world takes precedence over every other world.
    for out in outcomes.iter().flatten() {
        if is_operational_error_outcome(out) {
            return Some(out);
        }
    }
    if outcomes
        .iter()
        .any(|o| matches!(o, None | Some("INCOMPLETE")))
    {
        return Some("INCOMPLETE");
    }
    if outcomes.contains(&Some("UNSTABLE")) {
        return Some("UNSTABLE");
    }
    if is_target {
        if outcomes.contains(&Some("UNATTRIBUTED")) {
            return Some("UNATTRIBUTED");
        }
        if outcomes.contains(&Some("PASS")) {
            return Some("PASS");
        }
        if outcomes.iter().all(|o| *o == Some("ASSERTION_FAILURE")) {
            return Some("ASSERTION_FAILURE");
        }
    } else {
        if outcomes.contains(&Some("ASSERTION_FAILURE")) {
            return Some("ASSERTION_FAILURE");
        }
        if outcomes.iter().all(|o| *o == Some("PASS")) {
            return Some("PASS");
        }
    }
    outcomes.into_iter().flatten().next()
}

fn render_world_cell(outcome: Option<&str>, is_target: bool, lang: Lang, style: Style) -> String {
    match (outcome, is_target, lang) {
        (Some("PASS"), false, _) => style.bold_green("■ PASS"),
        (Some("PASS"), true, Lang::Fr) => style.bold_yellow("■ BUG MANQUE"),
        (Some("PASS"), true, Lang::En) => style.bold_yellow("■ BUG MISSED"),
        (Some("ASSERTION_FAILURE"), true, Lang::Fr) => style.bold_green("■ BUG ATTRAPE"),
        (Some("ASSERTION_FAILURE"), true, Lang::En) => style.bold_green("■ BUG CAUGHT"),
        (Some("ASSERTION_FAILURE"), false, Lang::Fr) => style.bold_red("■ ECHEC"),
        (Some("ASSERTION_FAILURE"), false, Lang::En) => style.bold_red("■ FAIL"),
        (Some("PROCESS_CRASH"), _, Lang::Fr) => style.bold_red("■ PLANTAGE"),
        (Some("PROCESS_CRASH"), _, Lang::En) => style.bold_red("■ CRASH"),
        (Some("TIMEOUT"), _, _) => style.bold_red("■ TIMEOUT"),
        (Some("UNSTABLE"), _, Lang::Fr) => style.bold_yellow("■ INSTABLE"),
        (Some("UNSTABLE"), _, Lang::En) => style.bold_yellow("■ UNSTABLE"),
        (Some("INCOMPLETE"), _, Lang::Fr) => style.bold_yellow("■ INCOMPLET"),
        (Some("INCOMPLETE"), _, Lang::En) => style.bold_yellow("■ INCOMPLETE"),
        (Some("UNATTRIBUTED"), _, Lang::Fr) => style.bold_yellow("■ NON ATTRIBUE"),
        (Some("UNATTRIBUTED"), _, Lang::En) => style.bold_yellow("■ UNATTRIBUTED"),
        (Some(other), _, _) => style.bold_red(&format!("■ {other}")),
        (None, _, _) => style.dim("· —"),
    }
}

fn render_candidate_verdict(
    cand_id: &str,
    status: &str,
    selected: &[String],
    lang: Lang,
    style: Style,
) -> String {
    if selected.iter().any(|s| s == cand_id) {
        return match lang {
            Lang::Fr => style.bold_green("● RETENU"),
            Lang::En => style.bold_green("● SELECTED"),
        };
    }
    match (status, lang) {
        ("WEAK_ORACLE", Lang::Fr) => style.bold_yellow("▲ TROP FAIBLE"),
        ("WEAK_ORACLE", Lang::En) => style.bold_yellow("▲ TOO WEAK"),
        ("INVALID", Lang::Fr) => style.bold_red("✕ REJETE"),
        ("INVALID", Lang::En) => style.bold_red("✕ REJECTED"),
        ("UNSTABLE", Lang::Fr) => style.bold_yellow("▲ INSTABLE"),
        ("UNSTABLE", Lang::En) => style.bold_yellow("▲ UNSTABLE"),
        (_, Lang::Fr) => style.dim("○ ECARTE"),
        (_, Lang::En) => style.dim("○ SKIPPED"),
    }
}

fn render_three_worlds_matrix(manifest: &Value, lang: Lang, style: Style) -> Vec<String> {
    let Some(candidates) = manifest.get("candidates").and_then(Value::as_array) else {
        return Vec::new();
    };
    if candidates.is_empty() {
        return Vec::new();
    }

    let ref_ids = world_ids_by_kind(manifest, "REFERENCE");
    let target_ids = world_ids_by_kind(manifest, "TARGET");
    let neutral_ids = world_ids_by_kind(manifest, "NEUTRAL");
    let selected: Vec<String> = manifest
        .get("decision")
        .and_then(|d| d.get("selectedCandidateIds"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let headers = match lang {
        Lang::Fr => ["CANDIDAT", "CODE SAIN", "BUG CONNU", "TEMOIN", "VERDICT"],
        Lang::En => ["CANDIDATE", "FIXED CODE", "KNOWN BUG", "NEUTRAL", "VERDICT"],
    };

    let mut rows: Vec<[String; 5]> = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let id = cand
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let status = cand.get("status").and_then(Value::as_str).unwrap_or("");
        let ref_cell = render_world_cell(
            candidate_worlds_outcome(manifest, &id, &ref_ids, false),
            false,
            lang,
            style,
        );
        let tgt_cell = render_world_cell(
            candidate_worlds_outcome(manifest, &id, &target_ids, true),
            true,
            lang,
            style,
        );
        let neu_cell = render_world_cell(
            candidate_worlds_outcome(manifest, &id, &neutral_ids, false),
            false,
            lang,
            style,
        );
        let verdict = render_candidate_verdict(&id, status, &selected, lang, style);
        rows.push([style.bold(&id), ref_cell, tgt_cell, neu_cell, verdict]);
    }

    let mut widths = [0usize; 5];
    for (i, h) in headers.iter().enumerate() {
        widths[i] = h.chars().count();
    }
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(Style::visible_len(cell));
        }
    }

    let mut lines = Vec::with_capacity(rows.len() + 2);
    let mut header_line = String::from("  ");
    let mut rule_line = String::from("  ");
    for (i, h) in headers.iter().enumerate() {
        let pad = widths[i].saturating_sub(h.chars().count());
        if i > 0 {
            header_line.push_str("  ");
            rule_line.push_str("  ");
        }
        header_line.push_str(h);
        if i + 1 < headers.len() {
            header_line.push_str(&" ".repeat(pad));
        }
        rule_line.push_str(&"─".repeat(widths[i]));
    }
    lines.push(style.dim(&header_line));
    lines.push(style.dim(&rule_line));

    for row in rows {
        let mut line = String::from("  ");
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            line.push_str(cell);
            if i + 1 < row.len() {
                let pad = widths[i].saturating_sub(Style::visible_len(cell));
                line.push_str(&" ".repeat(pad));
            }
        }
        lines.push(line);
    }

    lines
}

fn read_bounded_line(stdin: &mut impl BufRead) -> Option<String> {
    let mut raw = String::new();
    match stdin.take(256).read_line(&mut raw) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(raw.trim().to_string()),
    }
}

fn prompt_yes_no(prompt: &str, stdin: &mut impl BufRead, stdout: &mut impl Write) -> bool {
    let _ = write!(stdout, "{prompt}");
    let _ = stdout.flush();
    let Some(answer) = read_bounded_line(stdin) else {
        return false;
    };
    matches!(
        answer.to_ascii_lowercase().as_str(),
        "o" | "oui" | "y" | "yes"
    )
}

fn prompt_initial_preferences(
    explicit_lang: Option<Lang>,
    saved_prefs: &UserPreferences,
    prefs_dir_override: Option<&Path>,
    style: Style,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) -> (Tone, Lang) {
    let saved_lang = saved_prefs.lang;
    let has_lang_hint = explicit_lang.is_some()
        || saved_lang.is_some()
        || std::env::var("ASSERTLEDGER_LANG")
            .ok()
            .is_some_and(|v| !v.trim().is_empty());

    let (tone, lang, got_input) = if !has_lang_hint {
        let _ = writeln!(
            stdout,
            "{}",
            style.bold(
                "Bienvenue dans AssertLedger ! Choisis ton style d'affichage (memorise pour la suite) :"
            )
        );
        let _ = writeln!(
            stdout,
            "  {} Francais — Langage humain {}",
            style.bold_cyan("[1]"),
            style.dim("(recommande)")
        );
        let _ = writeln!(stdout, "  {} English  — Human-friendly", style.cyan("[2]"));
        let _ = writeln!(
            stdout,
            "  {} Francais — Mode developpeur",
            style.cyan("[3]")
        );
        let _ = writeln!(stdout, "  {} English  — Developer mode", style.cyan("[4]"));
        let _ = write!(stdout, "Ton choix [1] : ");
        let _ = stdout.flush();

        match read_bounded_line(stdin) {
            None => (Tone::Human, brief::resolve_lang(None), false),
            Some(ans) => match ans.to_ascii_lowercase().as_str() {
                "" | "1" | "fr" | "humain" => (Tone::Human, Lang::Fr, true),
                "2" | "en" | "human" => (Tone::Human, Lang::En, true),
                "3" => (Tone::Dev, Lang::Fr, true),
                "4" | "dev" => (Tone::Dev, Lang::En, true),
                _ => (Tone::Human, Lang::Fr, true),
            },
        }
    } else {
        let lang = prefs::resolve_lang_with_prefs(explicit_lang, saved_lang);
        match lang {
            Lang::Fr => {
                let _ = writeln!(
                    stdout,
                    "{}",
                    style.bold(
                        "Bienvenue dans AssertLedger ! Quel style d'affichage preferes-tu ? (memorise pour la suite)"
                    )
                );
                let _ = writeln!(
                    stdout,
                    "  {} Langage humain {}",
                    style.bold_cyan("[1]"),
                    style.dim("(recommande)")
                );
                let _ = writeln!(stdout, "  {} Mode developpeur", style.cyan("[2]"));
                let _ = write!(stdout, "Ton choix [1] : ");
            }
            Lang::En => {
                let _ = writeln!(
                    stdout,
                    "{}",
                    style.bold(
                        "Welcome to AssertLedger! Which output style do you prefer? (saved for next runs)"
                    )
                );
                let _ = writeln!(
                    stdout,
                    "  {} Human-friendly {}",
                    style.bold_cyan("[1]"),
                    style.dim("(recommended)")
                );
                let _ = writeln!(stdout, "  {} Developer mode", style.cyan("[2]"));
                let _ = write!(stdout, "Your choice [1]: ");
            }
        }
        let _ = stdout.flush();
        match read_bounded_line(stdin) {
            None => (Tone::Human, lang, false),
            Some(ans) => match ans.to_ascii_lowercase().as_str() {
                "2" | "dev" | "developer" | "developpeur" => (Tone::Dev, lang, true),
                _ => (Tone::Human, lang, true),
            },
        }
    };

    if got_input {
        let new_prefs = UserPreferences {
            tone: Some(tone),
            lang: Some(lang),
            provider: saved_prefs.provider.clone(),
        };
        let save_res = match prefs_dir_override {
            Some(dir) => prefs::save_user_preferences_to_dir(dir, &new_prefs),
            None => prefs::save_user_preferences(&new_prefs),
        };
        if save_res.is_ok() {
            let note = match lang {
                Lang::Fr => {
                    "✓ Style memorise (modifiable a tout moment avec --tone human|dev et --lang fr|en)."
                }
                Lang::En => {
                    "✓ Preference saved (change anytime with --tone human|dev and --lang fr|en)."
                }
            };
            let _ = writeln!(stdout, "{}", style.dim(note));
            let _ = writeln!(stdout);
        }
    }

    (tone, lang)
}

fn format_hygiene_breakdown(hygiene: &TestHygieneSummary, lang: Lang) -> String {
    let mut parts = Vec::new();
    match lang {
        Lang::Fr => {
            if hygiene.skipped_tests > 0 {
                parts.push(format!("{} test(s) desactive(s)", hygiene.skipped_tests));
            }
            if hygiene.trivial_assertions > 0 {
                parts.push(format!(
                    "{} verification(s) triviale(s)",
                    hygiene.trivial_assertions
                ));
            }
            if hygiene.empty_test_files > 0 {
                parts.push(format!(
                    "{} fichier(s) de test sans assertion",
                    hygiene.empty_test_files
                ));
            }
        }
        Lang::En => {
            if hygiene.skipped_tests > 0 {
                parts.push(format!("{} skipped test(s)", hygiene.skipped_tests));
            }
            if hygiene.trivial_assertions > 0 {
                parts.push(format!(
                    "{} trivial assertion(s)",
                    hygiene.trivial_assertions
                ));
            }
            if hygiene.empty_test_files > 0 {
                parts.push(format!(
                    "{} assertion-less test file(s)",
                    hygiene.empty_test_files
                ));
            }
        }
    }
    parts.join(", ")
}

fn build_ai_assistant_prompt(hygiene: &TestHygieneSummary, lang: Lang) -> String {
    let example_hint = hygiene
        .sample_findings
        .first()
        .map(|f| format!("{}:{}", f.path, f.line));
    match (lang, hygiene.total_findings() > 0, example_hint) {
        (Lang::Fr, true, Some(loc)) => format!(
            "\"Fais une passe qualite sur mes tests avec AssertLedger : corrige les tests desactives ou trop faibles reperes (ex. {loc}) et genere une preuve verifiee.\""
        ),
        (Lang::Fr, true, None) => {
            "\"Fais une passe qualite sur mes tests avec AssertLedger : corrige les tests desactives ou trop faibles reperes et genere une preuve verifiee.\""
                .to_string()
        }
        (Lang::Fr, false, _) => {
            "\"Renforce mes tests avec AssertLedger et genere une preuve verifiee sur mon dernier correctif.\""
                .to_string()
        }
        (Lang::En, true, Some(loc)) => format!(
            "\"Run a test quality pass with AssertLedger: fix the skipped or weak tests spotted (e.g. {loc}) and generate a verified proof.\""
        ),
        (Lang::En, true, None) => {
            "\"Run a test quality pass with AssertLedger: fix the skipped or weak tests spotted and generate a verified proof.\""
                .to_string()
        }
        (Lang::En, false, _) => {
            "\"Strengthen my tests with AssertLedger and generate a verified proof for my latest bug fix.\""
                .to_string()
        }
    }
}

#[cfg(test)]
pub fn run_start_with_style(
    args: &[String],
    cwd: &Path,
    color: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> i32 {
    let mut empty_stdin = io::Cursor::new(&[][..]);
    run_start_interactive(
        args,
        cwd,
        color,
        false,
        None,
        &mut empty_stdin,
        stdout,
        stderr,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_start_interactive(
    args: &[String],
    cwd: &Path,
    color: bool,
    interactive: bool,
    prefs_dir_override: Option<&Path>,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> i32 {
    let opts = match parse_start_args(args) {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(stderr, "{msg}");
            let _ = write!(stderr, "{START_USAGE}");
            return 64;
        }
    };

    if opts.help {
        let _ = write!(stdout, "{START_USAGE}");
        return 0;
    }

    if opts.gate && !opts.write {
        let _ = writeln!(stderr, "--gate requires --write");
        let _ = write!(stderr, "{START_USAGE}");
        return 64;
    }

    let effective_interactive = interactive && !opts.no_prompt;
    let saved_prefs = match prefs_dir_override {
        Some(dir) => prefs::load_user_preferences_from_dir(dir),
        None => prefs::load_user_preferences_for_session(interactive),
    };
    let env_tone = prefs::env_tone();
    let style = Style::new(color);

    let (tone, lang) = if !opts.json
        && effective_interactive
        && opts.tone.is_none()
        && env_tone.is_none()
        && saved_prefs.tone.is_none()
    {
        prompt_initial_preferences(
            opts.lang,
            &saved_prefs,
            prefs_dir_override,
            style,
            stdin,
            stdout,
        )
    } else {
        let resolved_lang = prefs::resolve_lang_with_prefs(opts.lang, saved_prefs.lang);
        let resolved_tone = opts
            .tone
            .or(env_tone)
            .or(saved_prefs.tone)
            .unwrap_or(Tone::Dev);
        (resolved_tone, resolved_lang)
    };

    let repo_display = opts
        .repository
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".".to_string());
    let target_raw = opts.repository.unwrap_or_else(|| cwd.to_path_buf());
    let target_path = if target_raw.is_absolute() {
        target_raw
    } else {
        cwd.join(target_raw)
    };
    let root = match node_realpath(&target_path) {
        Ok(p) if p.is_dir() => p,
        _ => {
            let _ = writeln!(
                stderr,
                "Repository path is not a readable directory: '{}'",
                target_path.display()
            );
            return 64;
        }
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            let _ = writeln!(stderr, "Failed to initialize runtime: {err}");
            return 1;
        }
    };

    // [1/3] Universal resilient repository inspection (read-only, .gitignore-aware, Windows-safe)
    let scan_res = inspect_repository_universal(&root, &RepositoryScanOptions::default());
    let (
        file_count,
        source_file_count,
        test_file_count,
        languages,
        frameworks,
        package_managers,
        has_git,
        has_gitignore,
        skipped_symlinks,
        unreadable_paths,
        skipped_noisy_dirs,
        truncated,
        scan_elapsed_ms,
        test_hygiene,
        inspection_error,
    ) = match scan_res {
        Ok(rep) => (
            rep.file_count as u64,
            rep.source_file_count as u64,
            rep.test_file_count as u64,
            rep.languages,
            rep.detected_test_frameworks,
            rep.detected_package_managers,
            rep.has_git,
            rep.has_gitignore,
            rep.skipped_symlinks,
            rep.unreadable_paths,
            rep.skipped_noisy_dirs,
            rep.truncated,
            rep.elapsed_ms,
            rep.test_hygiene,
            None,
        ),
        Err(err) => (
            0,
            0,
            0,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            root.join(".git").exists(),
            root.join(".gitignore").is_file(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            false,
            0,
            TestHygieneSummary::default(),
            Some(err),
        ),
    };
    let campaign_file = discover_campaign_file(&root);
    let existing_config_status = if inspection_error.is_none() && !truncated && file_count <= 20_000
    {
        engine_cli::check_existing_config_status(&root, &repo_display)
    } else {
        None
    };

    // Plug & Play (dry-run by default; refuse writes if repository inspection failed)
    let allow_plug_write = opts.write && inspection_error.is_none();
    let effective_gate_request = if allow_plug_write {
        opts.gate
    } else {
        read_plug_gate_status(&root)
    };
    let plug_res = match plug_repository_with_gate(
        &root,
        HarnessSelection::Auto,
        allow_plug_write,
        effective_gate_request,
    ) {
        Ok(p) => p,
        Err(err) => {
            let _ = writeln!(stderr, "Plug inspection failed: {err}");
            return 1;
        }
    };
    let gate_enabled = read_plug_gate_status(&root);

    // Proof step (replay existing manifest OR run built-in fixture demo if opted in)
    let proof_res = run_step3_proof(&rt, &root, opts.allow_unsafe_execution, lang);

    // Optional Simple View Proof Explorer generation + browser open
    let mut report_path: Option<PathBuf> = None;
    let mut browser_opened = false;
    let mut report_error: Option<String> = None;

    let maybe_manifest = match &proof_res {
        ProofStepResult::ReplayedExisting { manifest, .. } if manifest.is_object() => {
            Some(manifest)
        }
        ProofStepResult::RanFixtureDemo { manifest, .. } if manifest.is_object() => Some(manifest),
        _ => None,
    };

    if let Some(manifest) = maybe_manifest
        && (opts.out_path.is_some() || opts.open)
    {
        let out = opts
            .out_path
            .clone()
            .unwrap_or_else(view_cli::default_temp_report_path);
        match serde_json::to_string(manifest)
            .map_err(|e| e.to_string())
            .and_then(|json_str| view_cli::write_proof_explorer_html(&json_str, &out))
        {
            Ok(()) => {
                report_path = Some(out.clone());
                if opts.open {
                    match view_cli::open_in_browser(&out) {
                        Ok(()) => browser_opened = true,
                        Err(err) => report_error = Some(err),
                    }
                }
            }
            Err(err) => report_error = Some(err),
        }
    }

    let pending_plug = count_pending_plug_changes(&plug_res);
    let is_plugged = inspection_error.is_none()
        && plug_res.status != "CONFLICT"
        && (plug_res.mode == "write" || pending_plug == 0);
    let has_valid_proof = matches!(
        &proof_res,
        ProofStepResult::ReplayedExisting {
            valid: true,
            decision_verified: true,
            ..
        }
    );
    let maturity = MaturityAssessment::compute(
        !frameworks.is_empty(),
        test_file_count > 0,
        is_plugged,
        has_valid_proof,
        gate_enabled,
    );

    let recommended = build_recommended_actions(
        &repo_display,
        inspection_error.as_deref(),
        existing_config_status.as_ref(),
        &plug_res,
        &proof_res,
        campaign_file.as_ref(),
        gate_enabled,
        report_path.as_deref(),
        lang,
    );
    let next_cmds: Vec<String> = recommended.iter().map(|a| a.command.clone()).collect();

    let has_conflict = plug_res.status == "CONFLICT";
    let mut proof_failed = match &proof_res {
        ProofStepResult::ReplayedExisting {
            valid,
            decision_verified,
            ..
        } => !(*valid && *decision_verified),
        ProofStepResult::RanFixtureDemo { valid, .. } => !*valid,
        ProofStepResult::Error(_) => true,
        ProofStepResult::OptInNeeded => false,
    };

    if opts.json {
        let proof_json = match &proof_res {
            ProofStepResult::ReplayedExisting {
                label,
                valid,
                decision_verified,
                brief_summary,
                ..
            } => json!({
                "mode": "replayed-existing",
                "manifest": label,
                "valid": valid,
                "decisionVerified": decision_verified,
                "summary": brief_summary,
            }),
            ProofStepResult::RanFixtureDemo {
                valid,
                brief_summary,
                ..
            } => json!({
                "mode": "fixture-demo",
                "isolation": "UNSANDBOXED",
                "scope": "SHIPPED_FIXTURE_ONLY",
                "valid": valid,
                "summary": brief_summary,
            }),
            ProofStepResult::OptInNeeded => json!({
                "mode": "opt-in-required",
                "valid": null,
                "summary": null,
            }),
            ProofStepResult::Error(err) => json!({
                "mode": "error",
                "valid": false,
                "error": err,
            }),
        };

        let (local_config_status, local_config_diff): (&str, &[String]) =
            match existing_config_status.as_ref() {
                Some(ExistingConfigStatus::UpToDate) => ("UP_TO_DATE", &[]),
                Some(ExistingConfigStatus::Outdated { diff, .. }) => ("OUTDATED", diff.as_slice()),
                None => ("ABSENT", &[]),
            };

        let payload = json!({
            "schemaVersion": "1.0.0",
            "version": version_rs::ASSERTLEDGER_VERSION,
            "tone": tone.as_str(),
            "repository": root.to_string_lossy(),
            "maturity": {
                "score": maturity.score,
                "maxScore": maturity.max_score,
                "percent": maturity.percent,
                "checks": {
                    "frameworkDetected": maturity.has_framework,
                    "testFilesPresent": maturity.has_tests,
                    "assistantsPlugged": maturity.is_plugged,
                    "validProofPresent": maturity.has_valid_proof,
                    "blockingGateEnabled": maturity.gate_enabled,
                },
            },
            "step1Doctor": {
                "status": if inspection_error.is_some() { "ERROR" } else { "OK" },
                "error": inspection_error,
                "fileCount": file_count,
                "sourceFileCount": source_file_count,
                "testFileCount": test_file_count,
                "languages": languages,
                "detectedTestFrameworks": frameworks,
                "detectedPackageManagers": package_managers,
                "detectedHarnesses": plug_res.harnesses,
                "hasGit": has_git,
                "hasGitignore": has_gitignore,
                "skippedSymlinks": skipped_symlinks,
                "unreadablePaths": unreadable_paths,
                "skippedNoisyDirs": skipped_noisy_dirs,
                "truncated": truncated,
                "scanElapsedMs": scan_elapsed_ms,
                "testHygiene": test_hygiene,
                "campaignFile": campaign_file.as_ref().map(|c| c.rel_path.as_str()),
                "gateEnabled": gate_enabled,
                "localConfigStatus": local_config_status,
                "localConfigDiff": local_config_diff,
            },
            "step2Plug": plug_res,
            "step3Proof": proof_json,
            "reportPath": report_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
            "browserOpened": browser_opened,
            "reportError": report_error,
            "nextCommands": next_cmds,
        });
        let _ = writeln!(
            stdout,
            "{}",
            serde_json::to_string(&payload).unwrap_or_default()
        );
    } else {
        match tone {
            Tone::Human => render_guided_human_friendly(
                stdout,
                lang,
                style,
                &root,
                &repo_display,
                file_count,
                source_file_count,
                test_file_count,
                &languages,
                &frameworks,
                has_git,
                &skipped_symlinks,
                &unreadable_paths,
                truncated,
                &test_hygiene,
                campaign_file.as_ref(),
                existing_config_status.as_ref(),
                inspection_error.as_deref(),
                &maturity,
                &plug_res,
                &proof_res,
                report_path.as_deref(),
                browser_opened,
                report_error.as_deref(),
                &recommended,
            ),
            Tone::Dev => render_guided_human(
                stdout,
                lang,
                style,
                &root,
                &repo_display,
                file_count,
                source_file_count,
                test_file_count,
                &languages,
                &frameworks,
                has_git,
                &skipped_symlinks,
                &unreadable_paths,
                truncated,
                &test_hygiene,
                campaign_file.as_ref(),
                existing_config_status.as_ref(),
                inspection_error.as_deref(),
                &maturity,
                &plug_res,
                &proof_res,
                report_path.as_deref(),
                browser_opened,
                report_error.as_deref(),
                &recommended,
            ),
        }

        if effective_interactive && inspection_error.is_none() && plug_res.status != "CONFLICT" {
            let allow_external_exec = prefs_dir_override.is_none();
            if let Some(updated_proof_failed) = run_interactive_progression(
                &rt,
                &root,
                lang,
                tone,
                style,
                opts.write,
                opts.gate,
                effective_gate_request,
                opts.provider,
                &saved_prefs,
                prefs_dir_override,
                allow_external_exec,
                &frameworks,
                test_file_count,
                existing_config_status.as_ref(),
                &test_hygiene,
                &plug_res,
                pending_plug,
                &maturity,
                stdin,
                stdout,
            ) {
                proof_failed = updated_proof_failed;
            }
        }
    }

    if inspection_error.is_some() || has_conflict || proof_failed || report_error.is_some() {
        2
    } else {
        0
    }
}

fn check_mark(ok: bool, style: Style) -> String {
    if ok {
        style.bold_green("✓")
    } else {
        style.dim("○")
    }
}

fn format_top_languages(languages: &[LanguageStat]) -> String {
    let top: Vec<String> = languages.iter().take(3).map(|l| l.name.clone()).collect();
    top.join(", ")
}

fn format_skipped_preview(
    symlinks: &[String],
    unreadable: &[SkippedEntry],
) -> Option<(usize, String)> {
    let mut items: Vec<String> = Vec::new();
    for s in symlinks {
        items.push(s.clone());
    }
    for u in unreadable {
        items.push(format!(
            "{} ({})",
            u.path,
            u.reason.to_ascii_lowercase().replace('_', " ")
        ));
    }
    if items.is_empty() {
        return None;
    }
    let total = items.len();
    let preview = if total <= 3 {
        items.join(", ")
    } else {
        format!("{} (+{})", items[..3].join(", "), total - 3)
    };
    Some((total, preview))
}

#[allow(clippy::too_many_arguments)]
fn render_guided_human(
    out: &mut impl Write,
    lang: Lang,
    style: Style,
    root: &Path,
    repo_display: &str,
    file_count: u64,
    source_file_count: u64,
    test_file_count: u64,
    languages: &[LanguageStat],
    frameworks: &[String],
    has_git: bool,
    skipped_symlinks: &[String],
    unreadable_paths: &[SkippedEntry],
    truncated: bool,
    test_hygiene: &TestHygieneSummary,
    campaign_file: Option<&DiscoveredCampaign>,
    existing_config_status: Option<&ExistingConfigStatus>,
    inspection_error: Option<&str>,
    maturity: &MaturityAssessment,
    plug: &PlugResult,
    proof: &ProofStepResult,
    report_path: Option<&Path>,
    browser_opened: bool,
    report_error: Option<&str>,
    recommended: &[RecommendedAction],
) {
    let pending = count_pending_plug_changes(plug);
    let repo_arg = format_repo_arg(repo_display);
    let project_name = root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repository");
    let title = format!("AssertLedger {}", version_rs::ASSERTLEDGER_VERSION);
    let bar = style.progress_bar(maturity.score, maturity.max_score, 10);

    match lang {
        Lang::Fr => {
            let gate_line = if maturity.gate_enabled {
                format!(
                    "Mode hooks          {}",
                    style.bold_green("Gate bloquant (--strict)")
                )
            } else if maturity.is_plugged {
                format!(
                    "Mode hooks          {}",
                    style.yellow("Consultatif (non bloquant)")
                )
            } else {
                format!("Mode hooks          {}", style.dim("Non branche"))
            };
            let score_line = format!(
                "Score de maturite   {bar}  {}  {}",
                style.bold(&format!("{}/{}", maturity.score, maturity.max_score)),
                style.dim(&format!("({} %)", maturity.percent))
            );
            let _ = writeln!(
                out,
                "{}",
                style.panel_box(&title, project_name, &[score_line, gate_line], 68)
            );
            let _ = writeln!(out);

            // [1/3] Doctor & Modernisation
            let _ = writeln!(
                out,
                "{} {}",
                style.bold_cyan("[1/3]"),
                style.bold("Doctor & Modernisation")
            );
            if let Some(err) = inspection_error {
                let readable = brief::translate_reason_code(err, lang);
                let _ = writeln!(
                    out,
                    "  {} {}",
                    style.bold_red("✗"),
                    style.red(&format!("Inspection du depot impossible : {readable}"))
                );
            } else {
                let lang_prefix = format_top_languages(languages);
                let trunc_note = if truncated { "+" } else { "" };
                let detail = if lang_prefix.is_empty() {
                    format!(
                        "({file_count}{trunc_note} fichiers : {source_file_count} code, {test_file_count} tests)"
                    )
                } else {
                    format!(
                        "({lang_prefix} · {file_count}{trunc_note} fichiers : {source_file_count} code, {test_file_count} tests)"
                    )
                };
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    check_mark(maturity.has_framework, style),
                    "Framework de test",
                    format_list(frameworks, "aucun detecte"),
                    style.dim(&detail)
                );
                if test_hygiene.total_findings() > 0 {
                    let breakdown = format_hygiene_breakdown(test_hygiene, lang);
                    let sample = test_hygiene
                        .sample_findings
                        .first()
                        .map(|f| format!(" (ex. {}:{})", f.path, f.line))
                        .unwrap_or_default();
                    let _ = writeln!(
                        out,
                        "  {} {:<22} {}",
                        style.bold_yellow("!"),
                        "Hygiene des tests",
                        style.yellow(&format!("{breakdown}{sample}"))
                    );
                }
                if let Some((total, preview)) =
                    format_skipped_preview(skipped_symlinks, unreadable_paths)
                {
                    let _ = writeln!(
                        out,
                        "  {} {:<22} {}",
                        style.bold_yellow("!"),
                        "Chemins ignores",
                        style.yellow(&format!("{total} entree(s) : {preview}"))
                    );
                }
            }
            if inspection_error.is_some() {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_red("✗"),
                    "Assistants & hooks",
                    style.red("ecriture ignoree tant que l'inspection echoue")
                );
            } else if plug.status == "CONFLICT" {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_red("✗"),
                    "Assistants & hooks",
                    style.red(&format!(
                        "conflit sur {} (aucun fichier ecrase)",
                        plug.conflicts.join(", ")
                    ))
                );
            } else if plug.mode == "write" {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    style.bold_green("✓"),
                    "Assistants & hooks",
                    format_list(&plug.harnesses, "skill universel"),
                    style.dim(&format!(
                        "(branche : {} fichiers, reversible via 'assertledger unplug {repo_arg} --write')",
                        plug.actions.len()
                    ))
                );
            } else if pending == 0 {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    style.bold_green("✓"),
                    "Assistants & hooks",
                    format_list(&plug.harnesses, "skill universel"),
                    style.dim(&format!("(deja a jour : {} fichiers)", plug.actions.len()))
                );
            } else {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    style.dim("○"),
                    "Assistants & hooks",
                    format_list(&plug.harnesses, "skill universel"),
                    style.yellow(&format!("({pending} fichier(s) prets a brancher)"))
                );
            }
            if plug
                .actions
                .iter()
                .any(|a| a.action.eq_ignore_ascii_case("SKIP_EXISTING"))
            {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_yellow("!"),
                    "Hook Git pre-push",
                    style.yellow(
                        "deja present (conserve intact — ajoutez 'assertledger hook git' dans votre hook si souhaite)"
                    )
                );
            }
            if let Some(ExistingConfigStatus::Outdated {
                reason_code, diff, ..
            }) = existing_config_status
            {
                let target_file = if reason_code == "CONFIG_CONFLICT" {
                    "assertledger.config.json"
                } else {
                    "assertledger.lock.json"
                };
                let preview = diff.first().map(|d| format!(" ({d})")).unwrap_or_default();
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_yellow("!"),
                    "Configuration locale",
                    style.yellow(&format!("{target_file} n'est plus a jour{preview}"))
                );
            }

            let proof_label = match proof {
                ProofStepResult::ReplayedExisting {
                    label,
                    valid: true,
                    decision_verified: true,
                    ..
                } => format!("{label} {}", style.bold_green("(sceau SHA-256 intact)")),
                ProofStepResult::ReplayedExisting { label, .. } => {
                    format!("{label} {}", style.bold_red("(preuve invalide ou alteree)"))
                }
                ProofStepResult::RanFixtureDemo { valid: true, .. } => {
                    style.bold_green("demo 3 mondes validee (exemple embarque, UNSANDBOXED)")
                }
                ProofStepResult::RanFixtureDemo { valid: false, .. } => {
                    style.bold_red("demo 3 mondes echouee")
                }
                ProofStepResult::OptInNeeded => {
                    style.yellow("aucune preuve encore enregistree sur ce projet")
                }
                ProofStepResult::Error(err) => style.bold_red(err),
            };
            let _ = writeln!(
                out,
                "  {} {:<22} {}",
                check_mark(maturity.has_valid_proof, style),
                "Preuve cryptographique",
                proof_label
            );

            let gate_detail = if maturity.gate_enabled {
                style.bold_green("actif (bloque si preuve absente ou alteree)")
            } else {
                style.dim("inactif (activez-le apres votre passe de verification)")
            };
            let _ = writeln!(
                out,
                "  {} {:<22} {}",
                check_mark(maturity.gate_enabled, style),
                "Gate bloquant (hooks)",
                gate_detail
            );
            let _ = writeln!(out);

            // [2/3] Matrice 3 mondes OU Passe de modernisation
            match proof {
                ProofStepResult::ReplayedExisting {
                    label,
                    valid,
                    manifest,
                    brief_summary,
                    ..
                } => {
                    let _ = writeln!(
                        out,
                        "{} {} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("Matrice des 3 mondes"),
                        style.dim(&format!("({label})"))
                    );
                    let matrix = render_three_worlds_matrix(manifest, lang, style);
                    if !matrix.is_empty() {
                        for line in matrix {
                            let _ = writeln!(out, "{line}");
                        }
                        if *valid {
                            let _ = writeln!(
                                out,
                                "  {} {}",
                                style.bold_green("✓"),
                                style.green("Sceau cryptographique verifie — aucune alteration")
                            );
                        } else {
                            let _ = writeln!(
                                out,
                                "  {} {}",
                                style.bold_red("✗"),
                                style.red("Sceau cryptographique brise ou preuve invalide")
                            );
                        }
                    } else {
                        for line in brief_summary.lines() {
                            let _ = writeln!(out, "  {line}");
                        }
                    }
                }
                ProofStepResult::RanFixtureDemo {
                    manifest,
                    brief_summary,
                    ..
                } => {
                    let _ = writeln!(
                        out,
                        "{} {} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("Matrice des 3 mondes"),
                        style.yellow("(exemple embarque local — UNSANDBOXED)")
                    );
                    let matrix = render_three_worlds_matrix(manifest, lang, style);
                    if !matrix.is_empty() {
                        for line in matrix {
                            let _ = writeln!(out, "{line}");
                        }
                    } else {
                        for line in brief_summary.lines() {
                            let _ = writeln!(out, "  {line}");
                        }
                    }
                }
                ProofStepResult::OptInNeeded => {
                    let _ = writeln!(
                        out,
                        "{} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("Passe de verification (nouveau projet)")
                    );
                    let _ = writeln!(
                        out,
                        "  {} Aucun test n'est execute sans votre accord explicite.",
                        style.dim("·")
                    );
                    if let Some(camp) = campaign_file {
                        let _ = writeln!(
                            out,
                            "  {} Campagne locale detectee : {}",
                            style.bold_cyan("→"),
                            style.bold(&camp.rel_path)
                        );
                    } else if has_git {
                        let _ = writeln!(
                            out,
                            "  {} Depot Git detecte : vous pouvez prouver un correctif recent avec 'assertledger check'.",
                            style.bold_cyan("→")
                        );
                    }
                    let _ = writeln!(
                        out,
                        "  {} Dans votre assistant IA : {}",
                        style.bold_cyan("→"),
                        style.dim(
                            "\"Fais une passe de modernisation des tests et prouve-les avec AssertLedger\""
                        )
                    );
                }
                ProofStepResult::Error(err) => {
                    let _ = writeln!(
                        out,
                        "{} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("Passe de verification")
                    );
                    let _ = writeln!(
                        out,
                        "  {} {}",
                        style.bold_red("✗"),
                        style.red(&format!("Verification impossible : {err}"))
                    );
                }
            }

            if let Some(path) = report_path {
                let opened_note = if browser_opened {
                    " (ouvert dans votre navigateur)"
                } else {
                    ""
                };
                let _ = writeln!(
                    out,
                    "  {} Rapport Vue Simple : {}{}",
                    style.bold_green("✓"),
                    path.display(),
                    opened_note
                );
            }
            if let Some(err) = report_error {
                let _ = writeln!(out, "  {} Rapport visuel : {err}", style.yellow("!"));
            }

            // [3/3] Prochaine passe recommandee
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "{} {}",
                style.bold_cyan("[3/3]"),
                style.bold("Prochaine passe recommandee")
            );
            if recommended.is_empty() {
                if maturity.has_valid_proof && maturity.gate_enabled && inspection_error.is_none() {
                    let _ = writeln!(
                        out,
                        "  {} {}",
                        style.bold_green("✓"),
                        style
                            .bold_green("Projet blinde : preuve verifiee et gate bloquant actif !")
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  {} {}",
                        style.bold_red("✗"),
                        style.red(
                            "Corrigez l'erreur signalee ci-dessus puis relancez 'assertledger start'."
                        )
                    );
                }
            } else {
                for act in recommended {
                    let _ = writeln!(
                        out,
                        "  {} {:<34} {}",
                        style.bold_cyan("→"),
                        act.label_fr,
                        style.cyan(&act.command)
                    );
                }
            }
        }
        Lang::En => {
            let gate_line = if maturity.gate_enabled {
                format!(
                    "Hook mode           {}",
                    style.bold_green("Blocking gate (--strict)")
                )
            } else if maturity.is_plugged {
                format!(
                    "Hook mode           {}",
                    style.yellow("Advisory (non-blocking)")
                )
            } else {
                format!("Hook mode           {}", style.dim("Not plugged yet"))
            };
            let score_line = format!(
                "Maturity score      {bar}  {}  {}",
                style.bold(&format!("{}/{}", maturity.score, maturity.max_score)),
                style.dim(&format!("({}%)", maturity.percent))
            );
            let _ = writeln!(
                out,
                "{}",
                style.panel_box(&title, project_name, &[score_line, gate_line], 68)
            );
            let _ = writeln!(out);

            // [1/3] Doctor & Modernization
            let _ = writeln!(
                out,
                "{} {}",
                style.bold_cyan("[1/3]"),
                style.bold("Doctor & Modernization")
            );
            if let Some(err) = inspection_error {
                let readable = brief::translate_reason_code(err, lang);
                let _ = writeln!(
                    out,
                    "  {} {}",
                    style.bold_red("✗"),
                    style.red(&format!("Repository inspection failed: {readable}"))
                );
            } else {
                let lang_prefix = format_top_languages(languages);
                let trunc_note = if truncated { "+" } else { "" };
                let detail = if lang_prefix.is_empty() {
                    format!(
                        "({file_count}{trunc_note} files: {source_file_count} source, {test_file_count} tests)"
                    )
                } else {
                    format!(
                        "({lang_prefix} · {file_count}{trunc_note} files: {source_file_count} source, {test_file_count} tests)"
                    )
                };
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    check_mark(maturity.has_framework, style),
                    "Test framework",
                    format_list(frameworks, "none detected"),
                    style.dim(&detail)
                );
                if test_hygiene.total_findings() > 0 {
                    let breakdown = format_hygiene_breakdown(test_hygiene, lang);
                    let sample = test_hygiene
                        .sample_findings
                        .first()
                        .map(|f| format!(" (e.g. {}:{})", f.path, f.line))
                        .unwrap_or_default();
                    let _ = writeln!(
                        out,
                        "  {} {:<22} {}",
                        style.bold_yellow("!"),
                        "Test hygiene",
                        style.yellow(&format!("{breakdown}{sample}"))
                    );
                }
                if let Some((total, preview)) =
                    format_skipped_preview(skipped_symlinks, unreadable_paths)
                {
                    let _ = writeln!(
                        out,
                        "  {} {:<22} {}",
                        style.bold_yellow("!"),
                        "Skipped paths",
                        style.yellow(&format!("{total} entry(ies): {preview}"))
                    );
                }
            }
            if inspection_error.is_some() {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_red("✗"),
                    "Assistants & hooks",
                    style.red("skipped writing integrations while inspection is failing")
                );
            } else if plug.status == "CONFLICT" {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_red("✗"),
                    "Assistants & hooks",
                    style.red(&format!(
                        "conflict on {} (no files overwritten)",
                        plug.conflicts.join(", ")
                    ))
                );
            } else if plug.mode == "write" {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    style.bold_green("✓"),
                    "Assistants & hooks",
                    format_list(&plug.harnesses, "universal skill"),
                    style.dim(&format!(
                        "(plugged: {} files, reversible via 'assertledger unplug {repo_arg} --write')",
                        plug.actions.len()
                    ))
                );
            } else if pending == 0 {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    style.bold_green("✓"),
                    "Assistants & hooks",
                    format_list(&plug.harnesses, "universal skill"),
                    style.dim(&format!("(up to date: {} files)", plug.actions.len()))
                );
            } else {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    style.dim("○"),
                    "Assistants & hooks",
                    format_list(&plug.harnesses, "universal skill"),
                    style.yellow(&format!("({pending} file(s) ready to configure)"))
                );
            }
            if plug
                .actions
                .iter()
                .any(|a| a.action.eq_ignore_ascii_case("SKIP_EXISTING"))
            {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_yellow("!"),
                    "Git pre-push hook",
                    style.yellow(
                        "already present (kept untouched — add 'assertledger hook git' to your hook manager if desired)"
                    )
                );
            }
            if let Some(ExistingConfigStatus::Outdated {
                reason_code, diff, ..
            }) = existing_config_status
            {
                let target_file = if reason_code == "CONFIG_CONFLICT" {
                    "assertledger.config.json"
                } else {
                    "assertledger.lock.json"
                };
                let preview = diff.first().map(|d| format!(" ({d})")).unwrap_or_default();
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_yellow("!"),
                    "Local configuration",
                    style.yellow(&format!("{target_file} is out of date{preview}"))
                );
            }

            let proof_label = match proof {
                ProofStepResult::ReplayedExisting {
                    label,
                    valid: true,
                    decision_verified: true,
                    ..
                } => format!("{label} {}", style.bold_green("(SHA-256 seal intact)")),
                ProofStepResult::ReplayedExisting { label, .. } => {
                    format!("{label} {}", style.bold_red("(invalid or tampered proof)"))
                }
                ProofStepResult::RanFixtureDemo { valid: true, .. } => {
                    style.bold_green("3-world fixture verified (shipped fixture, UNSANDBOXED)")
                }
                ProofStepResult::RanFixtureDemo { valid: false, .. } => {
                    style.bold_red("3-world fixture failed")
                }
                ProofStepResult::OptInNeeded => {
                    style.yellow("no proof manifest recorded yet in this repository")
                }
                ProofStepResult::Error(err) => style.bold_red(err),
            };
            let _ = writeln!(
                out,
                "  {} {:<22} {}",
                check_mark(maturity.has_valid_proof, style),
                "Cryptographic proof",
                proof_label
            );

            let gate_detail = if maturity.gate_enabled {
                style.bold_green("enabled (blocks on missing or tampered proof)")
            } else {
                style.dim("inactive (enable after your verification pass)")
            };
            let _ = writeln!(
                out,
                "  {} {:<22} {}",
                check_mark(maturity.gate_enabled, style),
                "Blocking hook gate",
                gate_detail
            );
            let _ = writeln!(out);

            // [2/3] 3-Worlds Matrix OR Verification Pass
            match proof {
                ProofStepResult::ReplayedExisting {
                    label,
                    valid,
                    manifest,
                    brief_summary,
                    ..
                } => {
                    let _ = writeln!(
                        out,
                        "{} {} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("3-Worlds Matrix"),
                        style.dim(&format!("({label})"))
                    );
                    let matrix = render_three_worlds_matrix(manifest, lang, style);
                    if !matrix.is_empty() {
                        for line in matrix {
                            let _ = writeln!(out, "{line}");
                        }
                        if *valid {
                            let _ = writeln!(
                                out,
                                "  {} {}",
                                style.bold_green("✓"),
                                style.green("Cryptographic seal verified — zero tampering")
                            );
                        } else {
                            let _ = writeln!(
                                out,
                                "  {} {}",
                                style.bold_red("✗"),
                                style.red("Cryptographic seal broken or invalid manifest")
                            );
                        }
                    } else {
                        for line in brief_summary.lines() {
                            let _ = writeln!(out, "  {line}");
                        }
                    }
                }
                ProofStepResult::RanFixtureDemo {
                    manifest,
                    brief_summary,
                    ..
                } => {
                    let _ = writeln!(
                        out,
                        "{} {} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("3-Worlds Matrix"),
                        style.yellow("(shipped fixture executed locally — UNSANDBOXED)")
                    );
                    let matrix = render_three_worlds_matrix(manifest, lang, style);
                    if !matrix.is_empty() {
                        for line in matrix {
                            let _ = writeln!(out, "{line}");
                        }
                    } else {
                        for line in brief_summary.lines() {
                            let _ = writeln!(out, "  {line}");
                        }
                    }
                }
                ProofStepResult::OptInNeeded => {
                    let _ = writeln!(
                        out,
                        "{} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("Verification Pass (new repository)")
                    );
                    let _ = writeln!(
                        out,
                        "  {} No test code runs without your explicit opt-in.",
                        style.dim("·")
                    );
                    if let Some(camp) = campaign_file {
                        let _ = writeln!(
                            out,
                            "  {} Local campaign detected: {}",
                            style.bold_cyan("→"),
                            style.bold(&camp.rel_path)
                        );
                    } else if has_git {
                        let _ = writeln!(
                            out,
                            "  {} Git repository detected: prove a recent bug fix with 'assertledger check'.",
                            style.bold_cyan("→")
                        );
                    }
                    let _ = writeln!(
                        out,
                        "  {} In your AI assistant: {}",
                        style.bold_cyan("→"),
                        style.dim(
                            "\"Run a test modernization pass and prove them with AssertLedger\""
                        )
                    );
                }
                ProofStepResult::Error(err) => {
                    let _ = writeln!(
                        out,
                        "{} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("Verification Pass")
                    );
                    let _ = writeln!(
                        out,
                        "  {} {}",
                        style.bold_red("✗"),
                        style.red(&format!("Proof step failed: {err}"))
                    );
                }
            }

            if let Some(path) = report_path {
                let opened_note = if browser_opened {
                    " (opened in your browser)"
                } else {
                    ""
                };
                let _ = writeln!(
                    out,
                    "  {} Simple View report: {}{}",
                    style.bold_green("✓"),
                    path.display(),
                    opened_note
                );
            }
            if let Some(err) = report_error {
                let _ = writeln!(out, "  {} Visual report: {err}", style.yellow("!"));
            }

            // [3/3] Recommended next pass
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "{} {}",
                style.bold_cyan("[3/3]"),
                style.bold("Recommended Next Pass")
            );
            if recommended.is_empty() {
                if maturity.has_valid_proof && maturity.gate_enabled && inspection_error.is_none() {
                    let _ = writeln!(
                        out,
                        "  {} {}",
                        style.bold_green("✓"),
                        style.bold_green(
                            "Repository hardened: proof verified and blocking gate active!"
                        )
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  {} {}",
                        style.bold_red("✗"),
                        style.red("Fix the error reported above and re-run 'assertledger start'.")
                    );
                }
            } else {
                for act in recommended {
                    let _ = writeln!(
                        out,
                        "  {} {:<34} {}",
                        style.bold_cyan("→"),
                        act.label_en,
                        style.cyan(&act.command)
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_guided_human_friendly(
    out: &mut impl Write,
    lang: Lang,
    style: Style,
    root: &Path,
    repo_display: &str,
    file_count: u64,
    source_file_count: u64,
    test_file_count: u64,
    languages: &[LanguageStat],
    frameworks: &[String],
    has_git: bool,
    skipped_symlinks: &[String],
    unreadable_paths: &[SkippedEntry],
    truncated: bool,
    test_hygiene: &TestHygieneSummary,
    campaign_file: Option<&DiscoveredCampaign>,
    existing_config_status: Option<&ExistingConfigStatus>,
    inspection_error: Option<&str>,
    maturity: &MaturityAssessment,
    plug: &PlugResult,
    proof: &ProofStepResult,
    report_path: Option<&Path>,
    browser_opened: bool,
    report_error: Option<&str>,
    recommended: &[RecommendedAction],
) {
    let pending = count_pending_plug_changes(plug);
    let repo_arg = format_repo_arg(repo_display);
    let project_name = root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repository");
    let title = format!("AssertLedger {}", version_rs::ASSERTLEDGER_VERSION);
    let bar = style.progress_bar(maturity.score, maturity.max_score, 10);
    let ai_prompt = build_ai_assistant_prompt(test_hygiene, lang);

    match lang {
        Lang::Fr => {
            let status_line = if maturity.has_valid_proof && maturity.gate_enabled {
                format!(
                    "Protection          {}",
                    style.bold_green("★ Projet labellise AssertLedger (gate actif)")
                )
            } else if maturity.gate_enabled {
                format!(
                    "Protection          {}",
                    style.bold_green("Protection continue active (gate)")
                )
            } else if maturity.is_plugged {
                format!(
                    "Protection          {}",
                    style.yellow("Surveillance douce (non bloquante)")
                )
            } else {
                format!("Protection          {}", style.dim("Pas encore installee"))
            };
            let score_line = format!(
                "Label AssertLedger  {bar}  {}  {}",
                style.bold(&format!("{}/{}", maturity.score, maturity.max_score)),
                style.dim(&format!("({} %)", maturity.percent))
            );
            let _ = writeln!(
                out,
                "{}",
                style.panel_box(&title, project_name, &[score_line, status_line], 68)
            );
            let _ = writeln!(out);

            // [1/3] Bilan de ton projet
            let _ = writeln!(
                out,
                "{} {}",
                style.bold_cyan("[1/3]"),
                style.bold("Bilan de ton projet")
            );
            if let Some(err) = inspection_error {
                let readable = brief::translate_reason_code(err, lang);
                let _ = writeln!(
                    out,
                    "  {} {}",
                    style.bold_red("✗"),
                    style.red(&format!("Je n'ai pas pu lire ce dossier : {readable}"))
                );
            } else {
                let lang_prefix = format_top_languages(languages);
                let trunc_note = if truncated { "+" } else { "" };
                let detail = if lang_prefix.is_empty() {
                    format!(
                        "({test_file_count} fichiers de test sur {file_count}{trunc_note} fichiers, {source_file_count} code)"
                    )
                } else {
                    format!(
                        "({lang_prefix} · {test_file_count} tests sur {file_count}{trunc_note} fichiers)"
                    )
                };
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    check_mark(maturity.has_framework, style),
                    "Tes tests",
                    format_list(frameworks, "aucun outil de test detecte"),
                    style.dim(&detail)
                );

                let hygiene_plus = if test_hygiene.budget_reached { "+" } else { "" };
                if test_hygiene.total_findings() > 0 {
                    let breakdown = format_hygiene_breakdown(test_hygiene, lang);
                    let _ = writeln!(
                        out,
                        "  {} {:<22} {} {}",
                        style.bold_yellow("!"),
                        "Points a renforcer",
                        style.yellow(&breakdown),
                        style.dim(&format!(
                            "({}{hygiene_plus} fichiers inspectes)",
                            test_hygiene.scanned_test_files
                        ))
                    );
                    for finding in test_hygiene.sample_findings.iter().take(3) {
                        let _ = writeln!(
                            out,
                            "      {} {}:{} — {}",
                            style.dim("·"),
                            finding.path,
                            finding.line,
                            style.dim(&finding.snippet)
                        );
                    }
                } else if test_hygiene.scanned_test_files > 0 {
                    let _ = writeln!(
                        out,
                        "  {} {:<22} {}",
                        style.bold_green("✓"),
                        "Hygiene des tests",
                        style.dim(&format!(
                            "aucun test desactive ni verification triviale repere ({}{hygiene_plus} fichiers inspectes)",
                            test_hygiene.scanned_test_files
                        ))
                    );
                }

                if let Some((total, preview)) =
                    format_skipped_preview(skipped_symlinks, unreadable_paths)
                {
                    let _ = writeln!(
                        out,
                        "  {} {:<22} {}",
                        style.bold_yellow("!"),
                        "Elements ignores",
                        style.yellow(&format!("{total} entree(s) : {preview}"))
                    );
                }
            }

            if inspection_error.is_some() {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_red("✗"),
                    "Assistants IA",
                    style.red("installation mise en pause tant que la lecture echoue")
                );
            } else if plug.status == "CONFLICT" {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_red("✗"),
                    "Assistants IA",
                    style.red(&format!(
                        "conflit sur {} (rien n'a ete ecrase)",
                        plug.conflicts.join(", ")
                    ))
                );
            } else if plug.mode == "write" {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    style.bold_green("✓"),
                    "Assistants IA",
                    format_list(&plug.harnesses, "skill universel"),
                    style.dim(&format!(
                        "(installe : {} fichiers, reversible via 'assertledger unplug {repo_arg} --write')",
                        plug.actions.len()
                    ))
                );
            } else if pending == 0 {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    style.bold_green("✓"),
                    "Assistants IA",
                    format_list(&plug.harnesses, "skill universel"),
                    style.dim(&format!(
                        "(deja installe : {} fichiers)",
                        plug.actions.len()
                    ))
                );
            } else {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    style.dim("○"),
                    "Assistants IA",
                    format_list(&plug.harnesses, "skill universel"),
                    style.yellow(&format!("(pret a installer : {pending} fichier(s))"))
                );
            }

            if plug
                .actions
                .iter()
                .any(|a| a.action.eq_ignore_ascii_case("SKIP_EXISTING"))
            {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_yellow("!"),
                    "Ton hook Git",
                    style.yellow("deja present et laisse intact (rien d'ecrase)")
                );
            }

            if let Some(ExistingConfigStatus::Outdated {
                reason_code, diff, ..
            }) = existing_config_status
            {
                let target_file = if reason_code == "CONFIG_CONFLICT" {
                    "assertledger.config.json"
                } else {
                    "assertledger.lock.json"
                };
                let preview = diff.first().map(|d| format!(" ({d})")).unwrap_or_default();
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_yellow("!"),
                    "Configuration locale",
                    style.yellow(&format!("{target_file} n'est plus a jour{preview}"))
                );
            }

            let proof_label = match proof {
                ProofStepResult::ReplayedExisting {
                    label,
                    valid: true,
                    decision_verified: true,
                    ..
                } => format!("{label} {}", style.bold_green("(verifiee et intacte)")),
                ProofStepResult::ReplayedExisting { label, .. } => {
                    format!(
                        "{label} {}",
                        style.bold_red("(preuve invalide ou modifiee)")
                    )
                }
                ProofStepResult::RanFixtureDemo { valid: true, .. } => {
                    style.bold_green("demo validee (exemple integre execute en local)")
                }
                ProofStepResult::RanFixtureDemo { valid: false, .. } => {
                    style.bold_red("demo echouee")
                }
                ProofStepResult::OptInNeeded => {
                    style.yellow("pas encore de preuve validee sur ce projet")
                }
                ProofStepResult::Error(err) => style.bold_red(err),
            };
            let _ = writeln!(
                out,
                "  {} {:<22} {}",
                check_mark(maturity.has_valid_proof, style),
                "Preuve du projet",
                proof_label
            );

            let gate_detail = if maturity.gate_enabled {
                style.bold_green("active (verifie tes prochains commits)")
            } else {
                style.dim("desactivee (s'active apres ta preuve pour passer a 5/5)")
            };
            let _ = writeln!(
                out,
                "  {} {:<22} {}",
                check_mark(maturity.gate_enabled, style),
                "Protection continue",
                gate_detail
            );
            let _ = writeln!(out);

            // [2/3] Objectif 5/5 — Label AssertLedger
            match proof {
                ProofStepResult::ReplayedExisting {
                    label,
                    valid,
                    manifest,
                    brief_summary,
                    ..
                } => {
                    let _ = writeln!(
                        out,
                        "{} {} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("Resultat de ta preuve (3 mondes)"),
                        style.dim(&format!("({label})"))
                    );
                    let matrix = render_three_worlds_matrix(manifest, lang, style);
                    if !matrix.is_empty() {
                        for line in matrix {
                            let _ = writeln!(out, "{line}");
                        }
                        if *valid {
                            let _ = writeln!(
                                out,
                                "  {} {}",
                                style.bold_green("✓"),
                                style.green("Preuve intacte — aucune modification detectee")
                            );
                        } else {
                            let _ = writeln!(
                                out,
                                "  {} {}",
                                style.bold_red("✗"),
                                style.red("Preuve invalide ou alteree")
                            );
                        }
                    } else {
                        for line in brief_summary.lines() {
                            let _ = writeln!(out, "  {line}");
                        }
                    }
                }
                ProofStepResult::RanFixtureDemo {
                    manifest,
                    brief_summary,
                    ..
                } => {
                    let _ = writeln!(
                        out,
                        "{} {} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("Demo des 3 mondes"),
                        style.yellow("(exemple integre execute en local — UNSANDBOXED)")
                    );
                    let matrix = render_three_worlds_matrix(manifest, lang, style);
                    if !matrix.is_empty() {
                        for line in matrix {
                            let _ = writeln!(out, "{line}");
                        }
                    } else {
                        for line in brief_summary.lines() {
                            let _ = writeln!(out, "  {line}");
                        }
                    }
                    let _ = writeln!(
                        out,
                        "  {} Dans ton assistant IA pour prouver TON projet : {}",
                        style.bold_cyan("→"),
                        style.dim(&ai_prompt)
                    );
                }
                ProofStepResult::OptInNeeded => {
                    let _ = writeln!(
                        out,
                        "{} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("Objectif 5/5 — Label AssertLedger")
                    );
                    let _ = writeln!(
                        out,
                        "  {} Inspection en lecture seule : aucun code n'est execute sans ton accord.",
                        style.dim("·")
                    );
                    if test_hygiene.total_findings() > 0 {
                        let _ = writeln!(
                            out,
                            "  {} J'ai repere {} point(s) concret(s) a renforcer dans tes tests.",
                            style.bold_yellow("→"),
                            test_hygiene.total_findings()
                        );
                    } else if let Some(camp) = campaign_file {
                        let _ = writeln!(
                            out,
                            "  {} Une campagne de verification est deja prete : {}",
                            style.bold_cyan("→"),
                            style.bold(&camp.rel_path)
                        );
                    } else if has_git {
                        let _ = writeln!(
                            out,
                            "  {} Ton depot Git est pret : ton assistant IA peut prouver tes tests en 1 passe.",
                            style.bold_cyan("→")
                        );
                    }
                    let _ = writeln!(
                        out,
                        "  {} Phrase prete a coller dans ton assistant IA :",
                        style.bold_cyan("→")
                    );
                    let _ = writeln!(out, "      {}", style.cyan(&ai_prompt));
                    let _ = writeln!(
                        out,
                        "  {} Une fois ta preuve validee (4/5), active le gate → {}",
                        style.dim("·"),
                        style.bold_green("★ 5/5 Projet labellise AssertLedger")
                    );
                }
                ProofStepResult::Error(err) => {
                    let _ = writeln!(
                        out,
                        "{} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("Verification du projet")
                    );
                    let _ = writeln!(
                        out,
                        "  {} {}",
                        style.bold_red("✗"),
                        style.red(&format!("Impossible de lire la preuve : {err}"))
                    );
                }
            }

            if let Some(path) = report_path {
                let opened_note = if browser_opened {
                    " (ouvert dans ton navigateur)"
                } else {
                    ""
                };
                let _ = writeln!(
                    out,
                    "  {} Rapport Vue Simple : {}{}",
                    style.bold_green("✓"),
                    path.display(),
                    opened_note
                );
            }
            if let Some(err) = report_error {
                let _ = writeln!(out, "  {} Rapport visuel : {err}", style.yellow("!"));
            }

            // [3/3] Prochaine etape
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "{} {}",
                style.bold_cyan("[3/3]"),
                style.bold("Prochaine etape")
            );
            if recommended.is_empty() {
                if maturity.has_valid_proof && maturity.gate_enabled && inspection_error.is_none() {
                    let _ = writeln!(
                        out,
                        "  {} {}",
                        style.bold_green("★"),
                        style.bold_green(
                            "Bravo ! Ton projet est labellise AssertLedger (5/5) : preuves verifiees et protection active."
                        )
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  {} {}",
                        style.bold_red("✗"),
                        style.red(
                            "Corrige le probleme signale ci-dessus puis relance 'assertledger start'."
                        )
                    );
                }
            } else {
                for act in recommended {
                    let _ = writeln!(
                        out,
                        "  {} {:<34} {}",
                        style.bold_cyan("→"),
                        act.label_fr,
                        style.cyan(&act.command)
                    );
                }
            }
        }
        Lang::En => {
            let status_line = if maturity.has_valid_proof && maturity.gate_enabled {
                format!(
                    "Protection          {}",
                    style.bold_green("★ AssertLedger Labeled (gate active)")
                )
            } else if maturity.gate_enabled {
                format!(
                    "Protection          {}",
                    style.bold_green("Continuous protection active (gate)")
                )
            } else if maturity.is_plugged {
                format!(
                    "Protection          {}",
                    style.yellow("Gentle check (non-blocking)")
                )
            } else {
                format!("Protection          {}", style.dim("Not installed yet"))
            };
            let score_line = format!(
                "AssertLedger Label  {bar}  {}  {}",
                style.bold(&format!("{}/{}", maturity.score, maturity.max_score)),
                style.dim(&format!("({}%)", maturity.percent))
            );
            let _ = writeln!(
                out,
                "{}",
                style.panel_box(&title, project_name, &[score_line, status_line], 68)
            );
            let _ = writeln!(out);

            // [1/3] Project checkup
            let _ = writeln!(
                out,
                "{} {}",
                style.bold_cyan("[1/3]"),
                style.bold("Project checkup")
            );
            if let Some(err) = inspection_error {
                let readable = brief::translate_reason_code(err, lang);
                let _ = writeln!(
                    out,
                    "  {} {}",
                    style.bold_red("✗"),
                    style.red(&format!("Could not inspect this folder: {readable}"))
                );
            } else {
                let lang_prefix = format_top_languages(languages);
                let trunc_note = if truncated { "+" } else { "" };
                let detail = if lang_prefix.is_empty() {
                    format!(
                        "({test_file_count} test files out of {file_count}{trunc_note} files, {source_file_count} source)"
                    )
                } else {
                    format!(
                        "({lang_prefix} · {test_file_count} tests out of {file_count}{trunc_note} files)"
                    )
                };
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    check_mark(maturity.has_framework, style),
                    "Your tests",
                    format_list(frameworks, "no test runner detected"),
                    style.dim(&detail)
                );

                let hygiene_plus = if test_hygiene.budget_reached { "+" } else { "" };
                if test_hygiene.total_findings() > 0 {
                    let breakdown = format_hygiene_breakdown(test_hygiene, lang);
                    let _ = writeln!(
                        out,
                        "  {} {:<22} {} {}",
                        style.bold_yellow("!"),
                        "Things to strengthen",
                        style.yellow(&breakdown),
                        style.dim(&format!(
                            "({}{hygiene_plus} files scanned)",
                            test_hygiene.scanned_test_files
                        ))
                    );
                    for finding in test_hygiene.sample_findings.iter().take(3) {
                        let _ = writeln!(
                            out,
                            "      {} {}:{} — {}",
                            style.dim("·"),
                            finding.path,
                            finding.line,
                            style.dim(&finding.snippet)
                        );
                    }
                } else if test_hygiene.scanned_test_files > 0 {
                    let _ = writeln!(
                        out,
                        "  {} {:<22} {}",
                        style.bold_green("✓"),
                        "Test hygiene",
                        style.dim(&format!(
                            "no skipped tests or trivial assertions spotted ({}{hygiene_plus} files scanned)",
                            test_hygiene.scanned_test_files
                        ))
                    );
                }

                if let Some((total, preview)) =
                    format_skipped_preview(skipped_symlinks, unreadable_paths)
                {
                    let _ = writeln!(
                        out,
                        "  {} {:<22} {}",
                        style.bold_yellow("!"),
                        "Skipped entries",
                        style.yellow(&format!("{total} entry(ies): {preview}"))
                    );
                }
            }

            if inspection_error.is_some() {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_red("✗"),
                    "AI assistants",
                    style.red("paused setup until inspection succeeds")
                );
            } else if plug.status == "CONFLICT" {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_red("✗"),
                    "AI assistants",
                    style.red(&format!(
                        "conflict on {} (no files overwritten)",
                        plug.conflicts.join(", ")
                    ))
                );
            } else if plug.mode == "write" {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    style.bold_green("✓"),
                    "AI assistants",
                    format_list(&plug.harnesses, "universal skill"),
                    style.dim(&format!(
                        "(installed: {} files, reversible via 'assertledger unplug {repo_arg} --write')",
                        plug.actions.len()
                    ))
                );
            } else if pending == 0 {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    style.bold_green("✓"),
                    "AI assistants",
                    format_list(&plug.harnesses, "universal skill"),
                    style.dim(&format!(
                        "(already installed: {} files)",
                        plug.actions.len()
                    ))
                );
            } else {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    style.dim("○"),
                    "AI assistants",
                    format_list(&plug.harnesses, "universal skill"),
                    style.yellow(&format!("(ready to install: {pending} file(s))"))
                );
            }

            if plug
                .actions
                .iter()
                .any(|a| a.action.eq_ignore_ascii_case("SKIP_EXISTING"))
            {
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_yellow("!"),
                    "Your Git hook",
                    style.yellow("already present and left untouched")
                );
            }

            if let Some(ExistingConfigStatus::Outdated {
                reason_code, diff, ..
            }) = existing_config_status
            {
                let target_file = if reason_code == "CONFIG_CONFLICT" {
                    "assertledger.config.json"
                } else {
                    "assertledger.lock.json"
                };
                let preview = diff.first().map(|d| format!(" ({d})")).unwrap_or_default();
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_yellow("!"),
                    "Local configuration",
                    style.yellow(&format!("{target_file} is out of date{preview}"))
                );
            }

            let proof_label = match proof {
                ProofStepResult::ReplayedExisting {
                    label,
                    valid: true,
                    decision_verified: true,
                    ..
                } => format!("{label} {}", style.bold_green("(verified and intact)")),
                ProofStepResult::ReplayedExisting { label, .. } => {
                    format!("{label} {}", style.bold_red("(invalid or modified proof)"))
                }
                ProofStepResult::RanFixtureDemo { valid: true, .. } => {
                    style.bold_green("demo passed (built-in example run locally)")
                }
                ProofStepResult::RanFixtureDemo { valid: false, .. } => {
                    style.bold_red("demo failed")
                }
                ProofStepResult::OptInNeeded => {
                    style.yellow("no verified proof recorded for this project yet")
                }
                ProofStepResult::Error(err) => style.bold_red(err),
            };
            let _ = writeln!(
                out,
                "  {} {:<22} {}",
                check_mark(maturity.has_valid_proof, style),
                "Project proof",
                proof_label
            );

            let gate_detail = if maturity.gate_enabled {
                style.bold_green("active (protects your upcoming commits)")
            } else {
                style.dim("inactive (turn on after your proof to hit 5/5)")
            };
            let _ = writeln!(
                out,
                "  {} {:<22} {}",
                check_mark(maturity.gate_enabled, style),
                "Continuous gate",
                gate_detail
            );
            let _ = writeln!(out);

            // [2/3] Road to 5/5 — AssertLedger Label
            match proof {
                ProofStepResult::ReplayedExisting {
                    label,
                    valid,
                    manifest,
                    brief_summary,
                    ..
                } => {
                    let _ = writeln!(
                        out,
                        "{} {} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("Your proof result (3 worlds)"),
                        style.dim(&format!("({label})"))
                    );
                    let matrix = render_three_worlds_matrix(manifest, lang, style);
                    if !matrix.is_empty() {
                        for line in matrix {
                            let _ = writeln!(out, "{line}");
                        }
                        if *valid {
                            let _ = writeln!(
                                out,
                                "  {} {}",
                                style.bold_green("✓"),
                                style.green("Proof intact — zero tampering detected")
                            );
                        } else {
                            let _ = writeln!(
                                out,
                                "  {} {}",
                                style.bold_red("✗"),
                                style.red("Invalid or tampered proof")
                            );
                        }
                    } else {
                        for line in brief_summary.lines() {
                            let _ = writeln!(out, "  {line}");
                        }
                    }
                }
                ProofStepResult::RanFixtureDemo {
                    manifest,
                    brief_summary,
                    ..
                } => {
                    let _ = writeln!(
                        out,
                        "{} {} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("3-Worlds Demo"),
                        style.yellow("(built-in example run locally — UNSANDBOXED)")
                    );
                    let matrix = render_three_worlds_matrix(manifest, lang, style);
                    if !matrix.is_empty() {
                        for line in matrix {
                            let _ = writeln!(out, "{line}");
                        }
                    } else {
                        for line in brief_summary.lines() {
                            let _ = writeln!(out, "  {line}");
                        }
                    }
                    let _ = writeln!(
                        out,
                        "  {} Paste in your AI assistant to prove YOUR project: {}",
                        style.bold_cyan("→"),
                        style.dim(&ai_prompt)
                    );
                }
                ProofStepResult::OptInNeeded => {
                    let _ = writeln!(
                        out,
                        "{} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("Road to 5/5 — AssertLedger Label")
                    );
                    let _ = writeln!(
                        out,
                        "  {} Read-only checkup: no code runs without your explicit approval.",
                        style.dim("·")
                    );
                    if test_hygiene.total_findings() > 0 {
                        let _ = writeln!(
                            out,
                            "  {} Spotted {} concrete thing(s) to strengthen in your tests.",
                            style.bold_yellow("→"),
                            test_hygiene.total_findings()
                        );
                    } else if let Some(camp) = campaign_file {
                        let _ = writeln!(
                            out,
                            "  {} A verification campaign is already ready: {}",
                            style.bold_cyan("→"),
                            style.bold(&camp.rel_path)
                        );
                    } else if has_git {
                        let _ = writeln!(
                            out,
                            "  {} Your Git repo is ready: your AI assistant can prove your tests in one pass.",
                            style.bold_cyan("→")
                        );
                    }
                    let _ = writeln!(
                        out,
                        "  {} Copy-paste this into your AI assistant:",
                        style.bold_cyan("→")
                    );
                    let _ = writeln!(out, "      {}", style.cyan(&ai_prompt));
                    let _ = writeln!(
                        out,
                        "  {} Once your proof passes (4/5), enable the gate → {}",
                        style.dim("·"),
                        style.bold_green("★ 5/5 AssertLedger Labeled Repository")
                    );
                }
                ProofStepResult::Error(err) => {
                    let _ = writeln!(
                        out,
                        "{} {}",
                        style.bold_cyan("[2/3]"),
                        style.bold("Project verification")
                    );
                    let _ = writeln!(
                        out,
                        "  {} {}",
                        style.bold_red("✗"),
                        style.red(&format!("Could not verify proof: {err}"))
                    );
                }
            }

            if let Some(path) = report_path {
                let opened_note = if browser_opened {
                    " (opened in your browser)"
                } else {
                    ""
                };
                let _ = writeln!(
                    out,
                    "  {} Simple View report: {}{}",
                    style.bold_green("✓"),
                    path.display(),
                    opened_note
                );
            }
            if let Some(err) = report_error {
                let _ = writeln!(out, "  {} Visual report: {err}", style.yellow("!"));
            }

            // [3/3] Next step
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "{} {}",
                style.bold_cyan("[3/3]"),
                style.bold("Next step")
            );
            if recommended.is_empty() {
                if maturity.has_valid_proof && maturity.gate_enabled && inspection_error.is_none() {
                    let _ = writeln!(
                        out,
                        "  {} {}",
                        style.bold_green("★"),
                        style.bold_green(
                            "Awesome! Your repository is AssertLedger Labeled (5/5): verified proof and active protection."
                        )
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  {} {}",
                        style.bold_red("✗"),
                        style.red(
                            "Fix the issue reported above and run 'assertledger start' again."
                        )
                    );
                }
            } else {
                for act in recommended {
                    let _ = writeln!(
                        out,
                        "  {} {:<34} {}",
                        style.bold_cyan("→"),
                        act.label_en,
                        style.cyan(&act.command)
                    );
                }
            }
        }
    }
}

fn save_provider_preference(
    tone: Tone,
    lang: Lang,
    provider: AiProvider,
    prefs_dir_override: Option<&Path>,
) {
    let updated = UserPreferences {
        tone: Some(tone),
        lang: Some(lang),
        provider: Some(provider.as_str().to_string()),
    };
    let _ = match prefs_dir_override {
        Some(dir) => prefs::save_user_preferences_to_dir(dir, &updated),
        None => prefs::save_user_preferences(&updated),
    };
}

fn parse_harness_selection_input(raw: &str, default_harnesses: &[Harness]) -> Vec<Harness> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return default_harnesses.to_vec();
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(lower.as_str(), "a" | "all" | "tous" | "tout") {
        return Harness::all().to_vec();
    }
    let mut selected = Vec::new();
    for token in lower.split(|c: char| c == ',' || c.is_ascii_whitespace() || c == ';') {
        let tok = token.trim();
        if tok.is_empty() {
            continue;
        }
        let mapped = match tok {
            "1" | "codex" | "openai" => Some(Harness::Codex),
            "2" | "claude" | "claude-code" | "anthropic" => Some(Harness::ClaudeCode),
            "3" | "antigravity" | "agy" | "gemini" => Some(Harness::Antigravity),
            "4" | "cursor" => Some(Harness::Cursor),
            "5" | "vscode" | "vs-code" => Some(Harness::Vscode),
            "6" | "git" | "pre-push" => Some(Harness::Git),
            _ => None,
        };
        if let Some(h) = mapped
            && !selected.contains(&h)
        {
            selected.push(h);
        }
    }
    if selected.is_empty() {
        default_harnesses.to_vec()
    } else {
        selected
    }
}

fn prompt_subscription_provider(
    preferred: Option<AiProvider>,
    detected: &[(AiProvider, Option<PathBuf>)],
    lang: Lang,
    style: Style,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) -> Option<(AiProvider, Option<PathBuf>)> {
    let default_idx = preferred
        .and_then(|p| detected.iter().position(|(cand, _)| *cand == p))
        .or_else(|| detected.iter().position(|(_, bin)| bin.is_some()))
        .unwrap_or(0);

    let _ = writeln!(stdout);
    match lang {
        Lang::Fr => {
            let _ = writeln!(
                stdout,
                "{}",
                style.bold(
                    "Quel fournisseur d'abonnement utilises-tu pour lancer la passe de couverture & validation ?"
                )
            );
        }
        Lang::En => {
            let _ = writeln!(
                stdout,
                "{}",
                style.bold(
                    "Which AI subscription provider do you use to run the coverage & verification pass?"
                )
            );
        }
    }
    for (idx, (provider, bin)) in detected.iter().enumerate() {
        let num = idx + 1;
        let badge = match (bin.is_some(), lang) {
            (true, Lang::Fr) => style.bold_green("✓ CLI detecte (lancement direct)"),
            (true, Lang::En) => style.bold_green("✓ CLI detected (direct launch)"),
            (false, Lang::Fr) => style.dim("○ mode editeur (prompt pret a coller)"),
            (false, Lang::En) => style.dim("○ editor mode (ready-to-paste prompt)"),
        };
        let num_str = if idx == default_idx {
            style.bold_cyan(&format!("[{num}]"))
        } else {
            style.cyan(&format!("[{num}]"))
        };
        let _ = writeln!(
            stdout,
            "  {} {:<25} {}",
            num_str,
            provider.display_name(),
            badge
        );
    }
    let cancel_label = match lang {
        Lang::Fr => "Passer cette etape",
        Lang::En => "Skip this step",
    };
    let _ = writeln!(stdout, "  {} {cancel_label}", style.dim("[0]"));
    let default_num = default_idx + 1;
    let prompt_label = match lang {
        Lang::Fr => format!("Ton choix [{default_num}] : "),
        Lang::En => format!("Your choice [{default_num}]: "),
    };
    let _ = write!(stdout, "{prompt_label}");
    let _ = stdout.flush();

    let answer = read_bounded_line(stdin)?;
    let lower = answer.to_ascii_lowercase();
    if matches!(lower.as_str(), "0" | "q" | "quit" | "non" | "no" | "skip") {
        return None;
    }
    if lower.is_empty() {
        return detected.get(default_idx).cloned();
    }
    if let Ok(num) = lower.parse::<usize>()
        && num >= 1
        && num <= detected.len()
    {
        return detected.get(num - 1).cloned();
    }
    if let Ok(parsed) = AiProvider::parse(&lower) {
        return detected.iter().find(|(p, _)| *p == parsed).cloned();
    }
    detected.get(default_idx).cloned()
}

fn render_before_after_delta(
    stdout: &mut impl Write,
    lang: Lang,
    style: Style,
    before_tests: u64,
    after_tests: u64,
    before_hygiene: &TestHygieneSummary,
    after_hygiene: &TestHygieneSummary,
) {
    let fmt_arrow = |before: usize, after: usize, lower_is_better: bool| -> String {
        let base = format!("{before} → {after}");
        if lower_is_better {
            if after < before {
                style.bold_green(&format!("{base} ✓"))
            } else if after == 0 {
                style.green(&format!("{base} ✓"))
            } else {
                style.yellow(&base)
            }
        } else if after > before {
            style.bold_green(&format!("{base} ✓"))
        } else {
            style.dim(&base)
        }
    };
    let _ = writeln!(stdout);
    match lang {
        Lang::Fr => {
            let _ = writeln!(stdout, "{}", style.bold("Bilan avant / apres la passe :"));
            let _ = writeln!(
                stdout,
                "  · {:<24} {}",
                "Fichiers de test",
                fmt_arrow(before_tests as usize, after_tests as usize, false)
            );
            let _ = writeln!(
                stdout,
                "  · {:<24} {}",
                "Tests desactives",
                fmt_arrow(
                    before_hygiene.skipped_tests,
                    after_hygiene.skipped_tests,
                    true
                )
            );
            let _ = writeln!(
                stdout,
                "  · {:<24} {}",
                "Assertions triviales",
                fmt_arrow(
                    before_hygiene.trivial_assertions,
                    after_hygiene.trivial_assertions,
                    true
                )
            );
            let _ = writeln!(
                stdout,
                "  · {:<24} {}",
                "Fichiers sans assertion",
                fmt_arrow(
                    before_hygiene.empty_test_files,
                    after_hygiene.empty_test_files,
                    true
                )
            );
        }
        Lang::En => {
            let _ = writeln!(stdout, "{}", style.bold("Before / after pass summary:"));
            let _ = writeln!(
                stdout,
                "  · {:<24} {}",
                "Test files",
                fmt_arrow(before_tests as usize, after_tests as usize, false)
            );
            let _ = writeln!(
                stdout,
                "  · {:<24} {}",
                "Skipped tests",
                fmt_arrow(
                    before_hygiene.skipped_tests,
                    after_hygiene.skipped_tests,
                    true
                )
            );
            let _ = writeln!(
                stdout,
                "  · {:<24} {}",
                "Trivial assertions",
                fmt_arrow(
                    before_hygiene.trivial_assertions,
                    after_hygiene.trivial_assertions,
                    true
                )
            );
            let _ = writeln!(
                stdout,
                "  · {:<24} {}",
                "Assertion-less files",
                fmt_arrow(
                    before_hygiene.empty_test_files,
                    after_hygiene.empty_test_files,
                    true
                )
            );
        }
    }
}

fn prompt_target_setup_harnesses(
    root: &Path,
    chosen_provider: Option<AiProvider>,
    lang: Lang,
    style: Style,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) -> Vec<Harness> {
    let mut defaults = detect_harnesses(root);
    if let Some(prov) = chosen_provider {
        let h = prov.default_harness();
        if !defaults.contains(&h) {
            defaults.push(h);
        }
    }
    if root.join(".git").is_dir() && !defaults.contains(&Harness::Git) {
        defaults.push(Harness::Git);
    }
    if defaults.is_empty() {
        defaults.push(Harness::Codex);
    }
    let default_names: Vec<&str> = defaults.iter().map(|h| h.as_str()).collect();
    let default_preview = default_names.join(", ");

    let _ = writeln!(stdout);
    match lang {
        Lang::Fr => {
            let _ = writeln!(
                stdout,
                "{}",
                style.bold(
                    "Sur quel(s) fournisseur(s) veux-tu configurer AssertLedger ? (ex. 1,2,3 ou 'tous', Entree = selection par defaut)"
                )
            );
            let _ = writeln!(stdout, "  {} Codex (OpenAI)", style.cyan("[1]"));
            let _ = writeln!(
                stdout,
                "  {} Claude Code (Anthropic)  {}",
                style.cyan("[2]"),
                style.dim("+ hook Stop automatique")
            );
            let _ = writeln!(stdout, "  {} Antigravity (Google)", style.cyan("[3]"));
            let _ = writeln!(
                stdout,
                "  {} Cursor                   {}",
                style.cyan("[4]"),
                style.dim("+ hook Stop automatique")
            );
            let _ = writeln!(stdout, "  {} VS Code", style.cyan("[5]"));
            let _ = writeln!(
                stdout,
                "  {} Hook Git (pre-push)      {}",
                style.cyan("[6]"),
                style.dim("(conserve ton hook existant intact)")
            );
            let _ = writeln!(stdout, "  {} Tous les fournisseurs", style.cyan("[a]"));
            let _ = write!(stdout, "Ton choix [{default_preview}] : ");
        }
        Lang::En => {
            let _ = writeln!(
                stdout,
                "{}",
                style.bold(
                    "Which provider(s) do you want to set up AssertLedger for? (e.g. 1,2,3 or 'all', Enter = default)"
                )
            );
            let _ = writeln!(stdout, "  {} Codex (OpenAI)", style.cyan("[1]"));
            let _ = writeln!(
                stdout,
                "  {} Claude Code (Anthropic)  {}",
                style.cyan("[2]"),
                style.dim("+ automatic Stop hook")
            );
            let _ = writeln!(stdout, "  {} Antigravity (Google)", style.cyan("[3]"));
            let _ = writeln!(
                stdout,
                "  {} Cursor                   {}",
                style.cyan("[4]"),
                style.dim("+ automatic Stop hook")
            );
            let _ = writeln!(stdout, "  {} VS Code", style.cyan("[5]"));
            let _ = writeln!(
                stdout,
                "  {} Git pre-push hook        {}",
                style.cyan("[6]"),
                style.dim("(keeps any existing hook untouched)")
            );
            let _ = writeln!(stdout, "  {} All providers", style.cyan("[a]"));
            let _ = write!(stdout, "Your choice [{default_preview}]: ");
        }
    }
    let _ = stdout.flush();
    let answer = read_bounded_line(stdin).unwrap_or_default();
    parse_harness_selection_input(&answer, &defaults)
}

#[allow(clippy::too_many_arguments)]
fn run_editor_prompt_flow(
    provider: AiProvider,
    full_prompt: &str,
    allow_external_exec: bool,
    lang: Lang,
    style: Style,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) -> bool {
    let copied = allow_external_exec && ai_runner::try_copy_to_clipboard(full_prompt);
    let _ = writeln!(stdout);
    let prompt_lines: Vec<String> = full_prompt.lines().map(ToOwned::to_owned).collect();
    let box_title = match lang {
        Lang::Fr => format!("Prompt pret pour {}", provider.display_name()),
        Lang::En => format!("Ready prompt for {}", provider.display_name()),
    };
    let _ = writeln!(
        stdout,
        "{}",
        style.panel_box(&box_title, "AssertLedger", &prompt_lines, 74)
    );
    match (lang, copied) {
        (Lang::Fr, true) => {
            let _ = writeln!(
                stdout,
                "{} Prompt copie dans ton presse-papiers ! Colle-le dans {}.",
                style.bold_green("✓"),
                style.bold(provider.display_name())
            );
        }
        (Lang::En, true) => {
            let _ = writeln!(
                stdout,
                "{} Prompt copied to your clipboard! Paste it into {}.",
                style.bold_green("✓"),
                style.bold(provider.display_name())
            );
        }
        (Lang::Fr, false) => {
            let _ = writeln!(
                stdout,
                "{} Copie-colle le prompt ci-dessus dans {}.",
                style.bold_cyan("→"),
                style.bold(provider.display_name())
            );
        }
        (Lang::En, false) => {
            let _ = writeln!(
                stdout,
                "{} Copy-paste the prompt above into {}.",
                style.bold_cyan("→"),
                style.bold(provider.display_name())
            );
        }
    }
    let wait_prompt = match lang {
        Lang::Fr => {
            "Appuie sur Entree des que ton assistant a termine pour verifier la couverture et le Label (ou 'q' pour passer) : "
        }
        Lang::En => {
            "Press Enter once your assistant finishes to verify coverage and award the Label (or 'q' to skip): "
        }
    };
    let _ = write!(stdout, "{wait_prompt}");
    let _ = stdout.flush();
    matches!(
        read_bounded_line(stdin),
        Some(ans) if !matches!(ans.to_ascii_lowercase().as_str(), "q" | "quit")
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostPassRecoveryAction {
    RetryCodexUnsandboxed,
    EditorClipboard,
    SwitchProvider,
    ConfigureSetupNow,
    Finish,
}

fn render_codex_sandbox_block_diagnostic(
    kind: SandboxBlockKind,
    exec_mode: ProviderExecutionMode,
    lang: Lang,
    style: Style,
    stdout: &mut impl Write,
) {
    let cause = match (kind, lang) {
        (SandboxBlockKind::WindowsAclSetupRefresh, Lang::Fr) => {
            "Cause identifiee : le sandbox Windows (elevated) de Codex echoue a modifier les permissions ACL de ce dossier (`os error 5` / `setup refresh had errors`) — bug connu d'OpenAI Codex sous Windows, pas un bug de ton projet."
        }
        (SandboxBlockKind::WindowsAclSetupRefresh, Lang::En) => {
            "Identified cause: Codex's Windows elevated sandbox failed to update folder ACLs (`os error 5` / `setup refresh had errors`) — a known OpenAI Codex Windows issue, not a bug in your repository."
        }
        (SandboxBlockKind::WindowsSplitRoots, Lang::Fr) => {
            "Cause identifiee : le sandbox Windows non-eleve de Codex refuse les racines d'ecriture separees (`split writable root sets`) sur ce poste."
        }
        (SandboxBlockKind::WindowsSplitRoots, Lang::En) => {
            "Identified cause: Codex's Windows unelevated sandbox refused split writable root sets on this machine."
        }
        (SandboxBlockKind::WindowsChildInit, Lang::Fr) => {
            "Cause identifiee : le conteneur Windows de Codex (MXC / ConPTY) echoue a initialiser le shell enfant (`0xC0000142` / `-1073741502`)."
        }
        (SandboxBlockKind::WindowsChildInit, Lang::En) => {
            "Identified cause: Codex's Windows container sandbox (MXC / ConPTY) failed to initialize the child shell (`0xC0000142` / `-1073741502`)."
        }
        (SandboxBlockKind::GenericSandboxBlock, Lang::Fr) => {
            "Cause identifiee : le sandbox local de Codex bloque le demarrage du terminal sur ce poste."
        }
        (SandboxBlockKind::GenericSandboxBlock, Lang::En) => {
            "Identified cause: Codex's local sandbox is blocking terminal startup on this machine."
        }
    };
    let _ = writeln!(
        stdout,
        "  {} {}",
        style.bold_yellow("!"),
        style.yellow(cause)
    );

    let permanent_fix = match lang {
        Lang::Fr => {
            "Pour reparer Codex durablement : 'winget upgrade OpenAI.Codex' (ou rends ton compte Windows proprietaire du dossier puis lance 'codex sandbox setup --elevated --current-user')."
        }
        Lang::En => {
            "Permanent Codex fix: run 'winget upgrade OpenAI.Codex' (or take ownership of the repo folder and run 'codex sandbox setup --elevated --current-user')."
        }
    };
    let _ = writeln!(stdout, "  {} {}", style.dim("·"), style.dim(permanent_fix));

    let tip = match (exec_mode, lang) {
        (ProviderExecutionMode::Sandboxed, Lang::Fr) => {
            "Pour debloquer tout de suite : choisis [1] pour relancer Codex en mode local non-sandboxe (UNSANDBOXED sur ce depot de confiance), ou [2] pour le mode editeur."
        }
        (ProviderExecutionMode::Sandboxed, Lang::En) => {
            "To unblock right now: choose [1] to relaunch Codex in trusted-local UNSANDBOXED mode on this repository, or [2] for editor mode."
        }
        (ProviderExecutionMode::TrustedLocalUnsandboxed, Lang::Fr) => {
            "Conseil : choisis [1] ci-dessous pour basculer en mode editeur (prompt copie dans le presse-papiers)."
        }
        (ProviderExecutionMode::TrustedLocalUnsandboxed, Lang::En) => {
            "Tip: choose [1] below to switch to editor mode (prompt copied to your clipboard)."
        }
    };
    let _ = writeln!(stdout, "  {} {}", style.bold_cyan("→"), tip);
}

fn prompt_post_pass_recovery(
    offer_unsandboxed_codex: bool,
    lang: Lang,
    style: Style,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) -> PostPassRecoveryAction {
    let _ = writeln!(stdout);
    if offer_unsandboxed_codex {
        match lang {
            Lang::Fr => {
                let _ = writeln!(stdout, "{}", style.bold("Que veux-tu faire maintenant ?"));
                let _ = writeln!(
                    stdout,
                    "  {} Relancer Codex en mode local non-sandboxe {}",
                    style.bold_yellow("[1]"),
                    style.dim("(UNSANDBOXED — code local de confiance uniquement)")
                );
                let _ = writeln!(
                    stdout,
                    "  {} Basculer en mode editeur {}",
                    style.bold_cyan("[2]"),
                    style.dim("(copier le prompt dans le presse-papiers et verifier ici)")
                );
                let _ = writeln!(
                    stdout,
                    "  {} Essayer un autre fournisseur d'abonnement",
                    style.cyan("[3]")
                );
                let _ = writeln!(
                    stdout,
                    "  {} Configurer / verifier le maintien du Label (assistants & hooks) des maintenant",
                    style.cyan("[4]")
                );
                let _ = writeln!(stdout, "  {} Terminer pour l'instant", style.dim("[0]"));
                let _ = write!(stdout, "Ton choix [2] : ");
            }
            Lang::En => {
                let _ = writeln!(stdout, "{}", style.bold("What would you like to do next?"));
                let _ = writeln!(
                    stdout,
                    "  {} Relaunch Codex in local non-sandboxed mode {}",
                    style.bold_yellow("[1]"),
                    style.dim("(UNSANDBOXED — trusted local code only)")
                );
                let _ = writeln!(
                    stdout,
                    "  {} Switch to editor mode {}",
                    style.bold_cyan("[2]"),
                    style.dim("(copy prompt to clipboard and verify right here)")
                );
                let _ = writeln!(
                    stdout,
                    "  {} Try another AI subscription provider",
                    style.cyan("[3]")
                );
                let _ = writeln!(
                    stdout,
                    "  {} Set up / review Label maintenance (assistants & hooks) right now",
                    style.cyan("[4]")
                );
                let _ = writeln!(stdout, "  {} Finish for now", style.dim("[0]"));
                let _ = write!(stdout, "Your choice [2]: ");
            }
        }
        let _ = stdout.flush();
        let Some(ans) = read_bounded_line(stdin) else {
            return PostPassRecoveryAction::Finish;
        };
        return match ans.to_ascii_lowercase().as_str() {
            "1" | "unsandboxed" | "local" => PostPassRecoveryAction::RetryCodexUnsandboxed,
            "" | "2" | "editeur" | "editor" => PostPassRecoveryAction::EditorClipboard,
            "3" | "autre" | "provider" => PostPassRecoveryAction::SwitchProvider,
            "4" | "setup" | "hooks" | "config" => PostPassRecoveryAction::ConfigureSetupNow,
            _ => PostPassRecoveryAction::Finish,
        };
    }

    match lang {
        Lang::Fr => {
            let _ = writeln!(stdout, "{}", style.bold("Que veux-tu faire maintenant ?"));
            let _ = writeln!(
                stdout,
                "  {} Basculer en mode editeur {}",
                style.bold_cyan("[1]"),
                style.dim("(copier le prompt dans le presse-papiers et verifier ici)")
            );
            let _ = writeln!(
                stdout,
                "  {} Essayer un autre fournisseur d'abonnement",
                style.cyan("[2]")
            );
            let _ = writeln!(
                stdout,
                "  {} Configurer / verifier le maintien du Label (assistants & hooks) des maintenant",
                style.cyan("[3]")
            );
            let _ = writeln!(stdout, "  {} Terminer pour l'instant", style.dim("[0]"));
            let _ = write!(stdout, "Ton choix [1] : ");
        }
        Lang::En => {
            let _ = writeln!(stdout, "{}", style.bold("What would you like to do next?"));
            let _ = writeln!(
                stdout,
                "  {} Switch to editor mode {}",
                style.bold_cyan("[1]"),
                style.dim("(copy prompt to clipboard and verify right here)")
            );
            let _ = writeln!(
                stdout,
                "  {} Try another AI subscription provider",
                style.cyan("[2]")
            );
            let _ = writeln!(
                stdout,
                "  {} Set up / review Label maintenance (assistants & hooks) right now",
                style.cyan("[3]")
            );
            let _ = writeln!(stdout, "  {} Finish for now", style.dim("[0]"));
            let _ = write!(stdout, "Your choice [1]: ");
        }
    }
    let _ = stdout.flush();
    let Some(ans) = read_bounded_line(stdin) else {
        return PostPassRecoveryAction::Finish;
    };
    match ans.to_ascii_lowercase().as_str() {
        "" | "1" | "editeur" | "editor" => PostPassRecoveryAction::EditorClipboard,
        "2" | "autre" | "provider" => PostPassRecoveryAction::SwitchProvider,
        "3" | "setup" | "hooks" | "config" => PostPassRecoveryAction::ConfigureSetupNow,
        _ => PostPassRecoveryAction::Finish,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_interactive_progression(
    rt: &tokio::runtime::Runtime,
    root: &Path,
    lang: Lang,
    tone: Tone,
    style: Style,
    already_wrote: bool,
    already_gated: bool,
    effective_gate_request: bool,
    explicit_provider: Option<AiProvider>,
    saved_prefs: &UserPreferences,
    prefs_dir_override: Option<&Path>,
    allow_external_exec: bool,
    frameworks: &[String],
    initial_test_file_count: u64,
    existing_config_status: Option<&ExistingConfigStatus>,
    initial_hygiene: &TestHygieneSummary,
    _plug: &PlugResult,
    pending_plug: usize,
    maturity: &MaturityAssessment,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) -> Option<bool> {
    let mut has_valid_proof_now = maturity.has_valid_proof;
    let mut gate_enabled_now = maturity.gate_enabled;
    let mut has_framework_now = maturity.has_framework;
    let mut has_tests_now = maturity.has_tests;
    let mut refreshed_proof_failed: Option<bool> = None;
    let mut force_setup_stage = false;
    let mut chosen_provider = explicit_provider.or_else(|| {
        saved_prefs
            .provider
            .as_deref()
            .and_then(|s| AiProvider::parse(s).ok())
    });

    // Stage 1: Offer to update outdated local AssertLedger config in place
    if matches!(
        existing_config_status,
        Some(ExistingConfigStatus::Outdated { .. })
    ) {
        let _ = writeln!(stdout);
        let prompt = match (lang, tone) {
            (Lang::Fr, Tone::Human) => {
                "Ta config AssertLedger n'est plus a jour. Veux-tu que je la mette a jour maintenant ? [o/N] "
            }
            (Lang::Fr, Tone::Dev) => "Mettre a jour assertledger.config.json maintenant ? [o/N] ",
            (Lang::En, Tone::Human) => {
                "Your AssertLedger config is out of date. Update it now? [y/N] "
            }
            (Lang::En, Tone::Dev) => "Update assertledger.config.json now? [y/N] ",
        };
        if prompt_yes_no(prompt, stdin, stdout) {
            match engine_cli::apply_existing_config_update(root) {
                Ok(true) => {
                    let msg = match lang {
                        Lang::Fr => "Configuration mise a jour.",
                        Lang::En => "Configuration updated.",
                    };
                    let _ = writeln!(stdout, "{} {}", style.bold_green("[OK]"), msg);
                }
                Ok(false) | Err(_) => {
                    let msg = match lang {
                        Lang::Fr => {
                            "Mise a jour automatique ignoree (lancez 'assertledger doctor .' pour le detail)."
                        }
                        Lang::En => {
                            "Automatic update skipped (run 'assertledger doctor .' for details)."
                        }
                    };
                    let _ = writeln!(stdout, "{} {}", style.bold_yellow("[INFO]"), msg);
                }
            }
        }
    }

    // Stage 2: Subscription AI coverage & verification pass with live progress + guided recovery
    if !has_valid_proof_now {
        let _ = writeln!(stdout);
        let launch_prompt = match (lang, tone) {
            (Lang::Fr, Tone::Human) => {
                "Veux-tu lancer maintenant une passe de couverture & validation avec ton assistant IA pour viser le Label AssertLedger ? [o/N] "
            }
            (Lang::Fr, Tone::Dev) => {
                "Lancer une passe de couverture & preuve via votre assistant IA maintenant ? [o/N] "
            }
            (Lang::En, Tone::Human) => {
                "Want to launch a test coverage & verification pass with your AI assistant now to earn the AssertLedger Label? [y/N] "
            }
            (Lang::En, Tone::Dev) => {
                "Launch a coverage & proof pass via your AI assistant now? [y/N] "
            }
        };
        if prompt_yes_no(launch_prompt, stdin, stdout) {
            let detected = if allow_external_exec {
                ai_runner::detect_installed_providers()
            } else {
                AiProvider::ALL.iter().copied().map(|p| (p, None)).collect()
            };
            let project_name = root
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("repository");
            let full_prompt = ai_runner::build_detailed_coverage_prompt(
                project_name,
                frameworks,
                initial_test_file_count,
                initial_hygiene,
                lang,
            );

            let mut pending_choice = prompt_subscription_provider(
                chosen_provider,
                &detected,
                lang,
                style,
                stdin,
                stdout,
            );
            let mut force_editor_mode = false;
            let mut next_exec_mode = ProviderExecutionMode::Sandboxed;

            while let Some((provider, maybe_bin)) = pending_choice.take() {
                chosen_provider = Some(provider);
                save_provider_preference(tone, lang, provider, prefs_dir_override);

                let current_exec_mode = next_exec_mode;
                next_exec_mode = ProviderExecutionMode::Sandboxed;

                let use_cli_bin = if force_editor_mode { None } else { maybe_bin };
                force_editor_mode = false;
                let mut offer_unsandboxed_codex = false;

                let proceed_to_recheck = if let Some(ref bin_path) = use_cli_bin {
                    let spec = ai_runner::build_provider_command_with_mode(
                        provider,
                        bin_path,
                        root,
                        &full_prompt,
                        current_exec_mode,
                    );
                    let _ = writeln!(stdout);
                    match lang {
                        Lang::Fr => {
                            let _ = writeln!(
                                stdout,
                                "{} Lancement de {} ({})...",
                                style.bold_cyan("▶"),
                                style.bold(provider.display_name()),
                                style.dim(&spec.display_command)
                            );
                            let _ = writeln!(
                                stdout,
                                "  {} Suivi de l'avancement en direct :",
                                style.dim("·")
                            );
                        }
                        Lang::En => {
                            let _ = writeln!(
                                stdout,
                                "{} Launching {} ({})...",
                                style.bold_cyan("▶"),
                                style.bold(provider.display_name()),
                                style.dim(&spec.display_command)
                            );
                            let _ = writeln!(stdout, "  {} Live progress:", style.dim("·"));
                        }
                    }
                    let _ = stdout.flush();

                    let run_summary = ai_runner::run_provider_cli(&spec, root, lang, style, stdout);
                    let secs = (run_summary.elapsed_ms / 1000).max(1);
                    let stalled = run_summary.error.is_some()
                        || (spec.structured_telemetry && run_summary.made_no_progress());
                    if stalled {
                        let _ = writeln!(stdout);
                        let headline = match lang {
                            Lang::Fr => format!(
                                "La passe automatique via {} n'a pas pu aboutir ({secs}s · {} fichier(s) touche(s), {} test(s), {} preuve(s)).",
                                provider.display_name(),
                                run_summary.files_touched.len(),
                                run_summary.test_commands_run,
                                run_summary.proof_commands_run
                            ),
                            Lang::En => format!(
                                "Automatic pass via {} did not complete ({secs}s · {} file(s) edited, {} test run(s), {} proof run(s)).",
                                provider.display_name(),
                                run_summary.files_touched.len(),
                                run_summary.test_commands_run,
                                run_summary.proof_commands_run
                            ),
                        };
                        let _ = writeln!(
                            stdout,
                            "  {} {}",
                            style.bold_yellow("!"),
                            style.yellow(&headline)
                        );
                        if let Some(err) = run_summary.error.as_deref() {
                            let _ = writeln!(stdout, "    {}", style.dim(err));
                        }
                        if let Some(full_msg) = run_summary.last_full_message.as_deref() {
                            let header = match lang {
                                Lang::Fr => "Detail renvoye par l'assistant :",
                                Lang::En => "Full assistant message:",
                            };
                            let _ = writeln!(stdout, "  {}", style.bold(header));
                            for line in full_msg.lines() {
                                let _ = writeln!(stdout, "    {}", style.dim(line));
                            }
                        }
                        if let Some(block_kind) =
                            ai_runner::detect_codex_sandbox_block(provider, &run_summary)
                        {
                            render_codex_sandbox_block_diagnostic(
                                block_kind,
                                current_exec_mode,
                                lang,
                                style,
                                stdout,
                            );
                            offer_unsandboxed_codex =
                                current_exec_mode == ProviderExecutionMode::Sandboxed;
                        } else {
                            let tip = match lang {
                                Lang::Fr => {
                                    "Conseil : si le sandbox local du CLI bloque le terminal, choisis [1] ci-dessous pour copier le prompt directement dans ton editeur."
                                }
                                Lang::En => {
                                    "Tip: if the local CLI sandbox blocks the terminal, pick [1] below to copy the prompt straight into your editor."
                                }
                            };
                            let _ = writeln!(stdout, "  {} {}", style.bold_cyan("→"), tip);
                        }
                    } else {
                        match lang {
                            Lang::Fr => {
                                let _ = writeln!(
                                    stdout,
                                    "  {} Passe terminee en {secs}s ({} fichier(s) touche(s), {} lancement(s) de tests, {} commande(s) de preuve).",
                                    style.bold_green("✓"),
                                    run_summary.files_touched.len(),
                                    run_summary.test_commands_run,
                                    run_summary.proof_commands_run
                                );
                            }
                            Lang::En => {
                                let _ = writeln!(
                                    stdout,
                                    "  {} Pass finished in {secs}s ({} file(s) edited, {} test run(s), {} proof command(s)).",
                                    style.bold_green("✓"),
                                    run_summary.files_touched.len(),
                                    run_summary.test_commands_run,
                                    run_summary.proof_commands_run
                                );
                            }
                        }
                    }
                    true
                } else {
                    run_editor_prompt_flow(
                        provider,
                        &full_prompt,
                        allow_external_exec,
                        lang,
                        style,
                        stdin,
                        stdout,
                    )
                };

                if proceed_to_recheck {
                    if let Ok(after_scan) =
                        inspect_repository_universal(root, &RepositoryScanOptions::default())
                    {
                        has_framework_now = !after_scan.detected_test_frameworks.is_empty();
                        has_tests_now = after_scan.test_file_count > 0;
                        render_before_after_delta(
                            stdout,
                            lang,
                            style,
                            initial_test_file_count,
                            after_scan.test_file_count as u64,
                            initial_hygiene,
                            &after_scan.test_hygiene,
                        );
                    }
                    let after_proof = run_step3_proof(rt, root, false, lang);
                    match after_proof {
                        ProofStepResult::ReplayedExisting {
                            label,
                            valid: true,
                            decision_verified: true,
                            manifest,
                            ..
                        } => {
                            has_valid_proof_now = true;
                            refreshed_proof_failed = Some(false);
                            let _ = writeln!(stdout);
                            let matrix = render_three_worlds_matrix(&manifest, lang, style);
                            for line in matrix {
                                let _ = writeln!(stdout, "{line}");
                            }
                            let msg = match lang {
                                Lang::Fr => format!(
                                    "Preuve cryptographique verifiee ({label}) ! Ton projet est valide et pret pour le Label AssertLedger !"
                                ),
                                Lang::En => format!(
                                    "Cryptographic proof verified ({label})! Your project is verified and ready for the AssertLedger Label!"
                                ),
                            };
                            let _ = writeln!(
                                stdout,
                                "  {} {}",
                                style.bold_green("★"),
                                style.bold_green(&msg)
                            );
                            break;
                        }
                        ProofStepResult::ReplayedExisting { .. } | ProofStepResult::Error(_) => {
                            refreshed_proof_failed = Some(true);
                            let msg = match lang {
                                Lang::Fr => "Le manifeste trouve est invalide ou non verifie.",
                                Lang::En => "The manifest found is invalid or unverified.",
                            };
                            let _ =
                                writeln!(stdout, "  {} {}", style.bold_red("✗"), style.red(msg));
                        }
                        _ => {
                            let msg = match lang {
                                Lang::Fr => {
                                    "Aucune preuve cryptographique validee n'a encore ete enregistree dans .assertledger/last-manifest.json (ou preuve.json)."
                                }
                                Lang::En => {
                                    "No verified proof manifest was recorded yet at .assertledger/last-manifest.json (or preuve.json)."
                                }
                            };
                            let _ = writeln!(
                                stdout,
                                "  {} {}",
                                style.bold_yellow("!"),
                                style.yellow(msg)
                            );
                        }
                    }
                }

                // Never drop the user at a dead end when proof is still missing!
                let mut exit_wizard = false;
                loop {
                    match prompt_post_pass_recovery(
                        offer_unsandboxed_codex,
                        lang,
                        style,
                        stdin,
                        stdout,
                    ) {
                        PostPassRecoveryAction::RetryCodexUnsandboxed => {
                            let confirm_prompt = match lang {
                                Lang::Fr => {
                                    "Confirmer la relance de Codex sans son sandbox Windows sur ce depot local de confiance ? [o/N] "
                                }
                                Lang::En => {
                                    "Confirm relaunching Codex without its Windows sandbox on this trusted local repository? [y/N] "
                                }
                            };
                            if prompt_yes_no(confirm_prompt, stdin, stdout) {
                                next_exec_mode = ProviderExecutionMode::TrustedLocalUnsandboxed;
                                pending_choice = Some((provider, use_cli_bin.clone()));
                                break;
                            }
                        }
                        PostPassRecoveryAction::EditorClipboard => {
                            force_editor_mode = true;
                            pending_choice = Some((provider, None));
                            break;
                        }
                        PostPassRecoveryAction::SwitchProvider => {
                            pending_choice = prompt_subscription_provider(
                                chosen_provider,
                                &detected,
                                lang,
                                style,
                                stdin,
                                stdout,
                            );
                            break;
                        }
                        PostPassRecoveryAction::ConfigureSetupNow => {
                            force_setup_stage = true;
                            exit_wizard = true;
                            break;
                        }
                        PostPassRecoveryAction::Finish => {
                            exit_wizard = true;
                            break;
                        }
                    }
                }
                if exit_wizard {
                    break;
                }
            }
        }
    }

    // Stage 3: Maintain the AssertLedger Label over time (transparent preview + multi-provider setup)
    let needs_maintain_setup = force_setup_stage
        || (!already_wrote && pending_plug > 0)
        || (has_valid_proof_now && !gate_enabled_now && !already_gated);
    if needs_maintain_setup {
        let desired_gate = has_valid_proof_now || effective_gate_request;
        let confirmed_setup = if force_setup_stage {
            true
        } else {
            let _ = writeln!(stdout);
            let maintain_prompt = match (lang, has_valid_proof_now) {
                (Lang::Fr, true) => {
                    "Veux-tu maintenir ce Label AssertLedger automatiquement dans le temps (sur tous tes prochains commits) ? [o/N] "
                }
                (Lang::En, true) => {
                    "Want to maintain this AssertLedger Label automatically over time (on all future commits)? [y/N] "
                }
                (Lang::Fr, false) => {
                    "Veux-tu installer AssertLedger sur ton repo maintenant pour automatiser la suite dans tes assistants et hooks ? [o/N] "
                }
                (Lang::En, false) => {
                    "Want to install AssertLedger on your repo now so your assistants and hooks are automated? [y/N] "
                }
            };
            prompt_yes_no(maintain_prompt, stdin, stdout)
        };

        if confirmed_setup {
            // Transparent preview of everything that will be configured
            let _ = writeln!(stdout);
            match lang {
                Lang::Fr => {
                    let _ = writeln!(
                        stdout,
                        "{}",
                        style.bold("Voici exactement ce qui va etre configure sur ton projet :")
                    );
                    let _ = writeln!(
                        stdout,
                        "  {} Skill portable AssertLedger ({})",
                        style.bold_cyan("·"),
                        style.dim(".agents/skills/assertledger/SKILL.md")
                    );
                    let _ = writeln!(
                        stdout,
                        "  {} Connexion MCP en lecture seule ({})",
                        style.bold_cyan("·"),
                        style.dim(".mcp.json / .cursor/mcp.json / .vscode/mcp.json")
                    );
                    let hook_mode = if desired_gate {
                        "gate bloquant (--strict)"
                    } else {
                        "surveillance douce (non bloquante)"
                    };
                    let _ = writeln!(
                        stdout,
                        "  {} Hooks automatiques ({hook_mode}) — sans jamais ecraser un hook Git existant",
                        style.bold_cyan("·")
                    );
                    let _ = writeln!(
                        stdout,
                        "  {} 100 % reversible a tout moment via '{}'",
                        style.bold_cyan("·"),
                        style.dim("assertledger unplug . --write")
                    );
                }
                Lang::En => {
                    let _ = writeln!(
                        stdout,
                        "{}",
                        style.bold("Here is exactly what will be set up on your project:")
                    );
                    let _ = writeln!(
                        stdout,
                        "  {} Portable AssertLedger skill ({})",
                        style.bold_cyan("·"),
                        style.dim(".agents/skills/assertledger/SKILL.md")
                    );
                    let _ = writeln!(
                        stdout,
                        "  {} Read-only MCP connection ({})",
                        style.bold_cyan("·"),
                        style.dim(".mcp.json / .cursor/mcp.json / .vscode/mcp.json")
                    );
                    let hook_mode = if desired_gate {
                        "blocking gate (--strict)"
                    } else {
                        "advisory mode (non-blocking)"
                    };
                    let _ = writeln!(
                        stdout,
                        "  {} Automatic hooks ({hook_mode}) — never overwrites an existing Git hook",
                        style.bold_cyan("·")
                    );
                    let _ = writeln!(
                        stdout,
                        "  {} 100% reversible anytime via '{}'",
                        style.bold_cyan("·"),
                        style.dim("assertledger unplug . --write")
                    );
                }
            }

            let selected_harnesses =
                prompt_target_setup_harnesses(root, chosen_provider, lang, style, stdin, stdout);
            match plug_repository_for_harnesses(root, &selected_harnesses, true, desired_gate) {
                Ok(applied) if applied.status != "CONFLICT" => {
                    gate_enabled_now = applied.gate && read_plug_gate_status(root);
                    let updated = MaturityAssessment::compute(
                        has_framework_now,
                        has_tests_now,
                        true,
                        has_valid_proof_now,
                        gate_enabled_now,
                    );
                    let _ = writeln!(stdout);
                    for item in &applied.actions {
                        if item.action.eq_ignore_ascii_case("SKIP_EXISTING") {
                            let _ = writeln!(
                                stdout,
                                "  {} {} {}",
                                style.bold_yellow("!"),
                                item.path,
                                style.yellow(&format!(
                                    "({})",
                                    item.detail.as_deref().unwrap_or("preserved")
                                ))
                            );
                        } else {
                            let _ = writeln!(
                                stdout,
                                "  {} {} {}",
                                style.bold_green("✓"),
                                item.path,
                                style.dim(&format!("[{}]", item.action))
                            );
                        }
                    }
                    let _ = writeln!(stdout);

                    if has_valid_proof_now && gate_enabled_now {
                        match lang {
                            Lang::Fr => {
                                let _ = writeln!(
                                    stdout,
                                    "{} {}",
                                    style.bold_green("★"),
                                    style.bold_green(
                                        "C'est configure ! Ton projet est labellise AssertLedger (5/5)."
                                    )
                                );
                                let _ = writeln!(
                                    stdout,
                                    "  {}",
                                    style.green(
                                        "Tu n'as plus rien a faire : tes assistants et hooks maintiennent automatiquement le label sur tes prochains commits."
                                    )
                                );
                            }
                            Lang::En => {
                                let _ = writeln!(
                                    stdout,
                                    "{} {}",
                                    style.bold_green("★"),
                                    style.bold_green(
                                        "All set! Your repository is AssertLedger Labeled (5/5)."
                                    )
                                );
                                let _ = writeln!(
                                    stdout,
                                    "  {}",
                                    style.green(
                                        "Nothing else to do: your assistants and hooks now automatically maintain the label on future commits."
                                    )
                                );
                            }
                        }
                    } else if has_valid_proof_now && !gate_enabled_now {
                        let skipped_git_hook = applied
                            .actions
                            .iter()
                            .any(|a| a.action.eq_ignore_ascii_case("SKIP_EXISTING"));
                        match (lang, skipped_git_hook) {
                            (Lang::Fr, true) => {
                                let _ = writeln!(
                                    stdout,
                                    "{} Configuration installee (4/5), mais le gate bloquant n'est pas encore actif car ton hook Git pre-push existant a ete conserve intact.",
                                    style.bold_yellow("[INFO]")
                                );
                                let _ = writeln!(
                                    stdout,
                                    "  {} Ajoute '{}' dans ton hook pre-push (ou active Claude Code / Cursor) pour passer a 5/5.",
                                    style.bold_cyan("→"),
                                    style.cyan("assertledger hook git --strict")
                                );
                            }
                            (Lang::En, true) => {
                                let _ = writeln!(
                                    stdout,
                                    "{} Setup applied (4/5), but the blocking gate is not active yet because your existing Git pre-push hook was kept untouched.",
                                    style.bold_yellow("[INFO]")
                                );
                                let _ = writeln!(
                                    stdout,
                                    "  {} Add '{}' to your pre-push hook (or enable Claude Code / Cursor) to reach 5/5.",
                                    style.bold_cyan("→"),
                                    style.cyan("assertledger hook git --strict")
                                );
                            }
                            (Lang::Fr, false) => {
                                let _ = writeln!(
                                    stdout,
                                    "{} Configuration installee (4/5). Ajoute un hook bloquant (Claude Code, Cursor ou Git pre-push) pour activer la protection continue 5/5.",
                                    style.bold_yellow("[INFO]")
                                );
                            }
                            (Lang::En, false) => {
                                let _ = writeln!(
                                    stdout,
                                    "{} Setup applied (4/5). Add a blocking hook harness (Claude Code, Cursor, or Git pre-push) to enable 5/5 continuous protection.",
                                    style.bold_yellow("[INFO]")
                                );
                            }
                        }
                    } else {
                        let ai_prompt = build_ai_assistant_prompt(initial_hygiene, lang);
                        match lang {
                            Lang::Fr => {
                                let _ = writeln!(
                                    stdout,
                                    "{} C'est configure sur ton repo ({} fichiers) ! Note : {}/{} ({} %).",
                                    style.bold_green("[OK]"),
                                    applied.actions.len(),
                                    updated.score,
                                    updated.max_score,
                                    updated.percent
                                );
                                let _ = writeln!(
                                    stdout,
                                    "  {} Colle cette phrase dans ton assistant IA pour passer a 4/5 :",
                                    style.bold_cyan("→")
                                );
                                let _ = writeln!(stdout, "      {}", style.cyan(&ai_prompt));
                                let _ = writeln!(
                                    stdout,
                                    "  {} Ensuite relance 'assertledger start' pour activer le gate et decrocher le Label 5/5 ★ !",
                                    style.dim("·")
                                );
                            }
                            Lang::En => {
                                let _ = writeln!(
                                    stdout,
                                    "{} Setup applied ({} files)! Score: {}/{} ({}%).",
                                    style.bold_green("[OK]"),
                                    applied.actions.len(),
                                    updated.score,
                                    updated.max_score,
                                    updated.percent
                                );
                                let _ = writeln!(
                                    stdout,
                                    "  {} Paste this into your AI assistant to reach 4/5:",
                                    style.bold_cyan("→")
                                );
                                let _ = writeln!(stdout, "      {}", style.cyan(&ai_prompt));
                                let _ = writeln!(
                                    stdout,
                                    "  {} Then re-run 'assertledger start' to enable the gate and earn the 5/5 Label ★!",
                                    style.dim("·")
                                );
                            }
                        }
                    }
                }
                Ok(_) | Err(_) => {
                    let msg = match lang {
                        Lang::Fr => {
                            "Installation ignoree (conflit detecte — aucun fichier ecrase)."
                        }
                        Lang::En => {
                            "Installation skipped (conflict detected — no files overwritten)."
                        }
                    };
                    let _ = writeln!(stdout, "{} {}", style.bold_yellow("[INFO]"), msg);
                }
            }
        }
    }
    refreshed_proof_failed
}

pub fn run_start_command(args: &[String]) -> i32 {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let interactive = tty::stdout_is_terminal()
        && io::stdin().is_terminal()
        && !engine_cli::is_ci_or_non_interactive_env();
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_start_interactive(
        args,
        &cwd,
        tty::color_enabled(),
        interactive,
        None,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_start_flags_and_rejects_unknown_or_duplicate() {
        let ok = parse_start_args(&[
            ".".to_string(),
            "--write".to_string(),
            "--gate".to_string(),
            "--allow-unsafe-execution".to_string(),
            "--open".to_string(),
            "--lang".to_string(),
            "fr".to_string(),
        ])
        .expect("valid start args");
        assert!(ok.write);
        assert!(ok.gate);
        assert!(ok.allow_unsafe_execution);
        assert!(ok.open);
        assert_eq!(ok.lang, Some(Lang::Fr));
        assert_eq!(ok.repository, Some(PathBuf::from(".")));

        assert!(parse_start_args(&["--unknown".to_string()]).is_err());
        assert!(parse_start_args(&["--lang".to_string(), "de".to_string()]).is_err());
        assert!(parse_start_args(&["--out".to_string()]).is_err());
    }

    #[test]
    fn quote_cli_arg_protects_spaces_and_shell_expansions() {
        assert_eq!(quote_cli_arg("."), ".");
        assert_eq!(quote_cli_arg("preuve.json"), "preuve.json");
        assert_eq!(quote_cli_arg("my project"), "'my project'");
        assert_eq!(quote_cli_arg("/tmp/project-$USER"), "'/tmp/project-$USER'");
        assert_eq!(quote_cli_arg("a`id`b"), "'a`id`b'");
        #[cfg(windows)]
        assert_eq!(
            quote_cli_arg(r"C:\Users\O'Brien\project"),
            r"'C:\Users\O''Brien\project'"
        );
        #[cfg(not(windows))]
        assert_eq!(quote_cli_arg("it's"), "'it'\\''s'");
    }

    #[test]
    fn colored_start_output_emits_ansi_and_plain_emits_zero_ansi() {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-start-tty-unit-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("package.json"), r#"{"name":"x"}"#).expect("write");

        let mut plain_out = Vec::new();
        let mut plain_err = Vec::new();
        let code = run_start_with_style(
            &[".".to_string(), "--lang".to_string(), "fr".to_string()],
            &dir,
            false,
            &mut plain_out,
            &mut plain_err,
        );
        assert_eq!(code, 0);
        let plain = String::from_utf8_lossy(&plain_out);
        assert!(!plain.contains('\x1b'), "plain output must have zero ANSI");
        assert!(plain.contains("Score de maturite"), "{plain}");
        assert!(plain.contains("[1/3] Doctor & Modernisation"), "{plain}");

        let mut color_out = Vec::new();
        let mut color_err = Vec::new();
        let code2 = run_start_with_style(
            &[".".to_string(), "--lang".to_string(), "fr".to_string()],
            &dir,
            true,
            &mut color_out,
            &mut color_err,
        );
        assert_eq!(code2, 0);
        let colored = String::from_utf8_lossy(&color_out);
        assert!(
            colored.contains('\x1b'),
            "TTY output must include ANSI colors"
        );
        assert!(
            colored.contains("╭─"),
            "TTY output must include Metrology box"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn matrix_target_outcome_requires_all_attributed_attempts_and_never_masks_timeout() {
        let mixed_timeout = json!({
            "policy": { "requiredAttempts": 2 },
            "observations": [
                { "candidateId": "c1", "worldId": "w-bug", "outcome": "ASSERTION_FAILURE", "attributed": true },
                { "candidateId": "c1", "worldId": "w-bug", "outcome": "TIMEOUT", "attributed": false }
            ]
        });
        assert_eq!(
            candidate_world_outcome(&mixed_timeout, "c1", Some("w-bug"), true),
            Some("TIMEOUT")
        );

        let unattributed = json!({
            "policy": { "requiredAttempts": 1 },
            "observations": [
                { "candidateId": "c1", "worldId": "w-bug", "outcome": "ASSERTION_FAILURE", "attributed": false }
            ]
        });
        assert_eq!(
            candidate_world_outcome(&unattributed, "c1", Some("w-bug"), true),
            Some("UNATTRIBUTED")
        );

        let incomplete = json!({
            "policy": { "requiredAttempts": 2 },
            "observations": [
                { "candidateId": "c1", "worldId": "w-bug", "outcome": "ASSERTION_FAILURE", "attributed": true }
            ]
        });
        assert_eq!(
            candidate_world_outcome(&incomplete, "c1", Some("w-bug"), true),
            Some("INCOMPLETE")
        );

        let valid_kill = json!({
            "policy": { "requiredAttempts": 2 },
            "observations": [
                { "candidateId": "c1", "worldId": "w-bug", "outcome": "ASSERTION_FAILURE", "attributed": true },
                { "candidateId": "c1", "worldId": "w-bug", "outcome": "ASSERTION_FAILURE", "attributed": true }
            ]
        });
        assert_eq!(
            candidate_world_outcome(&valid_kill, "c1", Some("w-bug"), true),
            Some("ASSERTION_FAILURE")
        );

        let multi_world = json!({
            "policy": { "requiredAttempts": 1 },
            "worlds": [
                { "id": "t1", "kind": "TARGET" },
                { "id": "t2", "kind": "TARGET" },
                { "id": "n1", "kind": "NEUTRAL" },
                { "id": "n2", "kind": "NEUTRAL" }
            ],
            "observations": [
                { "candidateId": "c1", "worldId": "t1", "outcome": "ASSERTION_FAILURE", "attributed": true },
                { "candidateId": "c1", "worldId": "t2", "outcome": "TIMEOUT", "attributed": false },
                { "candidateId": "c1", "worldId": "n1", "outcome": "PASS", "attributed": true },
                { "candidateId": "c1", "worldId": "n2", "outcome": "ASSERTION_FAILURE", "attributed": true }
            ]
        });
        assert_eq!(
            candidate_worlds_outcome(&multi_world, "c1", &["t1", "t2"], true),
            Some("TIMEOUT")
        );
        assert_eq!(
            candidate_worlds_outcome(&multi_world, "c1", &["n1", "n2"], false),
            Some("ASSERTION_FAILURE")
        );
    }

    #[test]
    fn parses_tone_flag_and_rejects_duplicate_or_invalid() {
        let ok = parse_start_args(&["--tone".to_string(), "human".to_string()]).unwrap();
        assert_eq!(ok.tone, Some(Tone::Human));
        let ok2 = parse_start_args(&["--tone=dev".to_string()]).unwrap();
        assert_eq!(ok2.tone, Some(Tone::Dev));
        assert!(parse_start_args(&["--tone".to_string(), "robot".to_string()]).is_err());
        assert!(
            parse_start_args(&[
                "--tone".to_string(),
                "human".to_string(),
                "--tone".to_string(),
                "dev".to_string()
            ])
            .is_err()
        );
    }

    #[test]
    fn interactive_first_run_saves_preferences_and_guides_repo_install() {
        let base = std::env::temp_dir().join(format!(
            "assertledger-start-interactive-{}",
            std::process::id()
        ));
        let repo = base.join("repo");
        let prefs_dir = base.join("prefs");
        fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
        fs::create_dir_all(&prefs_dir).expect("mkdir prefs");
        fs::write(
            repo.join("package.json"),
            r#"{"name":"vibedemo","scripts":{"test":"bun test"}}"#,
        )
        .expect("pkg");
        fs::write(
            repo.join("tests/feature.test.ts"),
            "import { test, expect } from 'bun:test';\ntest.skip('wip', () => {});\ntest('weak', () => expect(true).toBe(true));\n",
        )
        .expect("test file");

        // Run 1: First-run prompt chooses [1] French Human, declines AI pass ("n") and setup ("n")
        let mut stdin1 = io::Cursor::new(b"1\nn\nn\n".as_slice());
        let mut out1 = Vec::new();
        let mut err1 = Vec::new();
        let code1 = run_start_interactive(
            &[".".to_string()],
            &repo,
            false,
            true,
            Some(&prefs_dir),
            &mut stdin1,
            &mut out1,
            &mut err1,
        );
        assert_eq!(code1, 0, "stderr={}", String::from_utf8_lossy(&err1));
        let text1 = String::from_utf8_lossy(&out1);
        assert!(text1.contains("Choisis ton style"), "{text1}");
        assert!(text1.contains("Label AssertLedger"), "{text1}");
        assert!(text1.contains("[1/3] Bilan de ton projet"), "{text1}");
        assert!(text1.contains("Points a renforcer"), "{text1}");
        assert!(text1.contains("tests/feature.test.ts"), "{text1}");
        assert!(
            text1.contains("passe de couverture & validation avec ton assistant IA"),
            "{text1}"
        );
        assert!(
            text1.contains("Veux-tu installer AssertLedger sur ton repo"),
            "{text1}"
        );
        assert!(
            !repo.join(".mcp.json").exists(),
            "declined install must not write"
        );

        let saved = prefs::load_user_preferences_from_dir(&prefs_dir);
        assert_eq!(saved.tone, Some(Tone::Human));
        assert_eq!(saved.lang, Some(Lang::Fr));

        // Run 2: Preference is remembered (NO style prompt); declines AI pass ("n"),
        // accepts setup ("o"), and picks Codex + Antigravity ("1,3")
        let mut stdin2 = io::Cursor::new(b"n\no\n1,3\n".as_slice());
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let code2 = run_start_interactive(
            &[".".to_string()],
            &repo,
            false,
            true,
            Some(&prefs_dir),
            &mut stdin2,
            &mut out2,
            &mut err2,
        );
        assert_eq!(code2, 0, "stderr={}", String::from_utf8_lossy(&err2));
        let text2 = String::from_utf8_lossy(&out2);
        assert!(
            !text2.contains("Choisis ton style"),
            "must not re-prompt style once saved: {text2}"
        );
        assert!(
            text2.contains("Voici exactement ce qui va etre configure"),
            "{text2}"
        );
        assert!(
            text2.contains("[OK] C'est configure sur ton repo"),
            "{text2}"
        );
        assert!(text2.contains("Note : 3/5 (60 %)"), "{text2}");
        assert!(
            repo.join(".mcp.json").is_file(),
            "install must write .mcp.json"
        );
        assert!(repo.join(".agents/skills/assertledger/SKILL.md").is_file());

        let _ = fs::remove_dir_all(&base);
    }

    fn cached_verified_fixture_manifest() -> &'static Value {
        static MANIFEST: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
        MANIFEST.get_or_init(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("rt");
            let captured: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
            let cap_clone = Arc::clone(&captured);
            rt.block_on(run_fixture_demo_with(None, true, move |req| {
                let sink = Arc::clone(&cap_clone);
                async move {
                    let m = verify_campaign(req, &VerifyCampaignOptions::default()).await?;
                    *sink.lock().unwrap() = Some(m.clone());
                    Ok(m)
                }
            }))
            .expect("fixture manifest");
            let manifest = captured.lock().unwrap().clone().expect("manifest");
            assert_eq!(
                manifest
                    .get("decision")
                    .and_then(|d| d.get("status"))
                    .and_then(Value::as_str),
                Some("VERIFIED"),
                "fixture manifest must be VERIFIED"
            );
            manifest
        })
    }

    #[test]
    fn interactive_start_promotes_verified_repo_to_five_out_of_five_label() {
        let base = std::env::temp_dir().join(format!(
            "assertledger-start-gate-5of5-{}",
            std::process::id()
        ));
        let repo = base.join("repo");
        let prefs_dir = base.join("prefs");
        fs::create_dir_all(repo.join(".git/hooks")).expect("mkdir .git/hooks");
        fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
        fs::create_dir_all(&prefs_dir).expect("mkdir prefs");
        prefs::save_user_preferences_to_dir(
            &prefs_dir,
            &UserPreferences {
                tone: Some(Tone::Human),
                lang: Some(Lang::Fr),
                provider: None,
            },
        )
        .expect("save prefs");
        fs::write(
            repo.join("package.json"),
            r#"{"name":"labeled","scripts":{"test":"bun test"}}"#,
        )
        .expect("pkg");
        fs::write(
            repo.join("tests/app.test.ts"),
            "import { test, expect } from 'bun:test';\ntest('real', () => expect(2 + 2).toBe(4));\n",
        )
        .expect("test");

        // Pre-plug without gate (advisory)
        plug_repository_with_gate(&repo, HarnessSelection::Auto, true, false).expect("plug");

        let manifest = cached_verified_fixture_manifest();
        fs::write(
            repo.join("preuve.json"),
            serde_json::to_string_pretty(manifest).unwrap(),
        )
        .expect("write preuve.json");

        // Run interactive start at 4/5: confirm maintaining label ("o") and pick Codex + Claude Code + Git ("1,2,6")
        let mut stdin = io::Cursor::new(b"o\n1,2,6\n".as_slice());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_start_interactive(
            &[".".to_string()],
            &repo,
            false,
            true,
            Some(&prefs_dir),
            &mut stdin,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&err));
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("4/5"), "{text}");
        assert!(
            text.contains("maintenir ce Label AssertLedger automatiquement"),
            "{text}"
        );
        assert!(
            text.contains("Voici exactement ce qui va etre configure"),
            "{text}"
        );
        assert!(
            text.contains("C'est configure ! Ton projet est labellise AssertLedger (5/5)"),
            "{text}"
        );
        assert!(text.contains("Tu n'as plus rien a faire"), "{text}");
        assert!(read_plug_gate_status(&repo), "gate must now be enabled");
        assert!(
            fs::read_to_string(repo.join(".claude/settings.json"))
                .unwrap()
                .contains("assertledger hook claude-code --strict")
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn interactive_gate_prompt_does_not_claim_5_of_5_when_custom_git_hook_kept_untouched() {
        let base = std::env::temp_dir().join(format!(
            "assertledger-start-custom-hook-gate-{}",
            std::process::id()
        ));
        let repo = base.join("repo");
        let prefs_dir = base.join("prefs");
        fs::create_dir_all(repo.join(".git/hooks")).expect("mkdir .git/hooks");
        fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
        fs::create_dir_all(&prefs_dir).expect("mkdir prefs");
        prefs::save_user_preferences_to_dir(
            &prefs_dir,
            &UserPreferences {
                tone: Some(Tone::Human),
                lang: Some(Lang::Fr),
                provider: None,
            },
        )
        .expect("save prefs");
        let custom_hook = "#!/bin/sh\necho user-owned-pre-push\n";
        fs::write(repo.join(".git/hooks/pre-push"), custom_hook).expect("write custom hook");
        fs::write(
            repo.join("package.json"),
            r#"{"name":"custom-hook","scripts":{"test":"bun test"}}"#,
        )
        .expect("pkg");
        fs::write(
            repo.join("tests/app.test.ts"),
            "import { test, expect } from 'bun:test';\ntest('real', () => expect(2 + 2).toBe(4));\n",
        )
        .expect("test");

        plug_repository_with_gate(&repo, HarnessSelection::Auto, true, false).expect("plug");

        let manifest = cached_verified_fixture_manifest();
        fs::write(
            repo.join("preuve.json"),
            serde_json::to_string_pretty(manifest).unwrap(),
        )
        .expect("write preuve.json");

        // Confirm maintaining label ("o") and pick Codex + Git ("1,6") — no Claude/Cursor hook
        let mut stdin = io::Cursor::new(b"o\n1,6\n".as_slice());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_start_interactive(
            &[".".to_string()],
            &repo,
            false,
            true,
            Some(&prefs_dir),
            &mut stdin,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&err));
        let text = String::from_utf8_lossy(&out);
        assert!(
            !text.contains("labellise AssertLedger (5/5)"),
            "must NOT claim 5/5 when custom pre-push hook prevented gate activation: {text}"
        );
        assert!(
            text.contains("assertledger hook git --strict"),
            "must explain how to chain the strict git hook: {text}"
        );
        assert!(!read_plug_gate_status(&repo), "gate must still be false");
        assert_eq!(
            fs::read_to_string(repo.join(".git/hooks/pre-push")).unwrap(),
            custom_hook,
            "user-owned pre-push hook must remain untouched"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn interactive_wizard_subscription_provider_prompt_delta_and_no_prompt_flag() {
        let base = std::env::temp_dir().join(format!(
            "assertledger-start-wizard-provider-{}",
            std::process::id()
        ));
        let repo = base.join("repo");
        let prefs_dir = base.join("prefs");
        fs::create_dir_all(repo.join(".git/hooks")).expect("mkdir .git/hooks");
        fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
        fs::create_dir_all(&prefs_dir).expect("mkdir prefs");
        prefs::save_user_preferences_to_dir(
            &prefs_dir,
            &UserPreferences {
                tone: Some(Tone::Human),
                lang: Some(Lang::Fr),
                provider: None,
            },
        )
        .expect("save prefs");
        fs::write(
            repo.join("package.json"),
            r#"{"name":"wizard","scripts":{"test":"bun test"}}"#,
        )
        .expect("pkg");
        fs::write(
            repo.join("tests/check.test.ts"),
            "import { test, expect } from 'bun:test';\ntest.skip('wip', () => {});\n",
        )
        .expect("test");

        // 1. --no-prompt must skip all wizard prompts even when interactive == true
        let mut stdin_np = io::Cursor::new(b"o\n".as_slice());
        let mut out_np = Vec::new();
        let mut err_np = Vec::new();
        let code_np = run_start_interactive(
            &[".".to_string(), "--no-prompt".to_string()],
            &repo,
            false,
            true,
            Some(&prefs_dir),
            &mut stdin_np,
            &mut out_np,
            &mut err_np,
        );
        assert_eq!(code_np, 0);
        let text_np = String::from_utf8_lossy(&out_np);
        assert!(
            !text_np.contains("Quel fournisseur d'abonnement"),
            "--no-prompt must not ask provider: {text_np}"
        );

        // 2. Full wizard: accept AI pass ("o"), pick [3] Antigravity, press Enter to recheck,
        //    then from the recovery menu choose [3] Configure setup now and pick Codex + Antigravity + Cursor ("1,3,4")
        let mut stdin = io::Cursor::new(b"o\n3\n\n3\n1,3,4\n".as_slice());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_start_interactive(
            &[".".to_string()],
            &repo,
            false,
            true,
            Some(&prefs_dir),
            &mut stdin,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&err));
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("Quel fournisseur d'abonnement"), "{text}");
        assert!(
            text.contains("Prompt pret pour Antigravity (Google)"),
            "{text}"
        );
        assert!(text.contains("Bilan avant / apres la passe"), "{text}");
        assert!(
            text.contains("Que veux-tu faire maintenant ?"),
            "wizard must offer guided recovery menu instead of dropping the user: {text}"
        );
        assert!(text.contains("Basculer en mode editeur"), "{text}");
        assert!(text.contains("Sur quel(s) fournisseur(s)"), "{text}");
        assert!(repo.join(".mcp.json").is_file());
        assert!(repo.join(".cursor/mcp.json").is_file());
        assert!(repo.join(".cursor/hooks.json").is_file());
        assert_eq!(
            prefs::load_user_preferences_from_dir(&prefs_dir)
                .provider
                .as_deref(),
            Some("antigravity")
        );

        // 3. Multi-harness parser coverage
        assert_eq!(
            parse_harness_selection_input("1,2,3,6", &[Harness::Codex]),
            vec![
                Harness::Codex,
                Harness::ClaudeCode,
                Harness::Antigravity,
                Harness::Git
            ]
        );
        assert_eq!(
            parse_harness_selection_input("tous", &[Harness::Codex]),
            Harness::all().to_vec()
        );
        assert_eq!(
            parse_harness_selection_input("", &[Harness::Antigravity]),
            vec![Harness::Antigravity]
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn post_pass_recovery_menu_keeps_safe_default_when_codex_unsandboxed_retry_is_offered() {
        let style = Style::new(false);

        // Bare Enter must default to SAFE editor mode, never UNSANDBOXED execution!
        let mut out = Vec::new();
        let mut stdin = io::Cursor::new(b"\n".as_slice());
        assert_eq!(
            prompt_post_pass_recovery(true, Lang::Fr, style, &mut stdin, &mut out),
            PostPassRecoveryAction::EditorClipboard
        );
        let menu_text = String::from_utf8_lossy(&out);
        assert!(menu_text.contains("UNSANDBOXED"), "{menu_text}");
        assert!(menu_text.contains("Ton choix [2] :"), "{menu_text}");

        // Explicit "1" selects RetryCodexUnsandboxed; "3" SwitchProvider; "4" ConfigureSetupNow
        let mut stdin_1 = io::Cursor::new(b"1\n".as_slice());
        assert_eq!(
            prompt_post_pass_recovery(true, Lang::En, style, &mut stdin_1, &mut Vec::new()),
            PostPassRecoveryAction::RetryCodexUnsandboxed
        );
        let mut stdin_3 = io::Cursor::new(b"3\n".as_slice());
        assert_eq!(
            prompt_post_pass_recovery(true, Lang::En, style, &mut stdin_3, &mut Vec::new()),
            PostPassRecoveryAction::SwitchProvider
        );
        let mut stdin_4 = io::Cursor::new(b"4\n".as_slice());
        assert_eq!(
            prompt_post_pass_recovery(true, Lang::En, style, &mut stdin_4, &mut Vec::new()),
            PostPassRecoveryAction::ConfigureSetupNow
        );
        let mut stdin_eof = io::Cursor::new(b"".as_slice());
        assert_eq!(
            prompt_post_pass_recovery(true, Lang::Fr, style, &mut stdin_eof, &mut Vec::new()),
            PostPassRecoveryAction::Finish
        );

        // Standard 4-option menu when unsandboxed Codex retry is not offered
        let mut stdin_std = io::Cursor::new(b"1\n".as_slice());
        assert_eq!(
            prompt_post_pass_recovery(false, Lang::Fr, style, &mut stdin_std, &mut Vec::new()),
            PostPassRecoveryAction::EditorClipboard
        );

        // Diagnostic output mentions permanent Windows Codex fix
        let mut diag_out = Vec::new();
        render_codex_sandbox_block_diagnostic(
            SandboxBlockKind::WindowsAclSetupRefresh,
            ProviderExecutionMode::Sandboxed,
            Lang::Fr,
            style,
            &mut diag_out,
        );
        let diag_text = String::from_utf8_lossy(&diag_out);
        assert!(
            diag_text.contains("setup refresh had errors"),
            "{diag_text}"
        );
        assert!(
            diag_text.contains("winget upgrade OpenAI.Codex"),
            "{diag_text}"
        );
    }
}
