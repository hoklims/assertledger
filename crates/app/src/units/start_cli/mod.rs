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

mod interactive;
mod matrix;
mod render;

#[cfg(test)]
mod tests;

use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use assertledger_engine::demo::run_fixture_demo_with;
use assertledger_engine::plug::{
    HarnessSelection, PlugResult, plug_repository_with_gate, read_plug_gate_status,
};
use assertledger_engine::scan::{
    LanguageStat, RepositoryScanOptions, SkippedEntry, TestHygieneSummary,
    inspect_repository_universal,
};
use assertledger_engine_runtime::verify::{VerifyCampaignOptions, verify_campaign};
use serde_json::{Value, json};

use crate::units::brief::{self, Lang};
use crate::units::cli_common;
use crate::units::engine_cli::{self, ExistingConfigStatus};
use crate::units::prefs::{self, Tone};
use crate::units::tty::{self, Style};
use crate::units::unix_cli;
use crate::units::view_cli;

use interactive::{
    InteractiveProgressionContext, prompt_initial_preferences, run_interactive_progression,
};
pub(crate) use matrix::render_three_worlds_matrix;
use render::{StartRenderContext, render_guided_dashboard};

const MANIFEST_CANDIDATES: &[&str] = &[
    ".assertledger/last-manifest.json",
    ".assertledger/check-evidence/manifest.json",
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
  --no-prompt                 Disable interactive prompts even on a terminal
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
    no_prompt: bool,
    lang: Option<Lang>,
    help: bool,
}

fn parse_start_args(args: &[String]) -> Result<StartOptions, String> {
    let mut opts = StartOptions::default();
    let mut idx = 0;

    while let Some(arg) = args.get(idx).map(String::as_str) {
        if cli_common::parse_tone_flag(args, &mut idx, &mut opts.tone, true, true)?
            || cli_common::parse_lang_flag(args, &mut idx, &mut opts.lang, true, true)?
        {
            continue;
        }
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
                let val = cli_common::take_flag_value(args, &mut idx, "--out", true, true)?;
                opts.out_path = Some(PathBuf::from(val));
            }
            other if other.starts_with("--out=") => {
                let val = other.strip_prefix("--out=").unwrap_or("");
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
            other => {
                cli_common::parse_repo_positional(other, &mut opts.repository)?;
                idx += 1;
            }
        }
    }

    Ok(opts)
}

pub(crate) fn discover_manifest(root: &Path) -> Option<(PathBuf, String)> {
    for rel in MANIFEST_CANDIDATES {
        let candidate = root.join(rel);
        if candidate.is_file() {
            return Some((candidate, (*rel).to_string()));
        }
    }
    None
}

#[derive(Debug, Clone)]
pub(crate) struct DiscoveredCampaign {
    pub(crate) rel_path: String,
    pub(crate) isolation_kind: String,
}

pub(crate) fn discover_campaign_file(root: &Path) -> Option<DiscoveredCampaign> {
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

pub(crate) struct MaturityAssessment {
    pub(crate) score: usize,
    pub(crate) max_score: usize,
    pub(crate) percent: usize,
    pub(crate) has_framework: bool,
    pub(crate) has_tests: bool,
    pub(crate) is_plugged: bool,
    pub(crate) has_valid_proof: bool,
    pub(crate) gate_enabled: bool,
}

impl MaturityAssessment {
    pub(crate) fn compute(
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

pub(crate) enum ProofStepResult {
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
    let offline = unix_cli::replay_discovered_manifest_offline(root, lang);
    if !matches!(offline, ProofStepResult::OptInNeeded) {
        return offline;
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

pub(crate) fn count_pending_plug_changes(plug: &PlugResult) -> usize {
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

fn format_repo_arg(repo_display: &str) -> String {
    cli_common::quote_cli_display_arg(repo_display)
}

fn format_manifest_arg(repo_display: &str, label: &str) -> String {
    if repo_display == "." {
        cli_common::quote_cli_display_arg(label)
    } else {
        let joined = Path::new(repo_display).join(label);
        cli_common::quote_cli_display_arg(&joined.to_string_lossy())
    }
}

struct RecommendedAction {
    label_fr: String,
    label_en: String,
    command: String,
}

fn format_verify_campaign_cmd(repo_display: &str, camp: &DiscoveredCampaign) -> String {
    let camp_arg = cli_common::quote_cli_display_arg(&camp.rel_path);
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

fn push_plug_action_if_pending(
    actions: &mut Vec<RecommendedAction>,
    plug: &PlugResult,
    pending: usize,
    repo_prefix: &str,
    gate_flag: &str,
    lang_flag: &str,
) {
    if plug.mode == "dry-run" && pending > 0 {
        actions.push(RecommendedAction {
            label_fr: "Brancher les assistants".to_string(),
            label_en: "Plug assistants".to_string(),
            command: format!("assertledger start{repo_prefix} --write{gate_flag} {lang_flag}"),
        });
    }
}

struct RecommendationInputs<'a> {
    repo_display: &'a str,
    inspection_error: Option<&'a str>,
    existing_config_status: Option<&'a ExistingConfigStatus>,
    plug: &'a PlugResult,
    proof: &'a ProofStepResult,
    campaign_file: Option<&'a DiscoveredCampaign>,
    gate_enabled: bool,
    report_path: Option<&'a Path>,
    lang: Lang,
}

fn push_proof_recommended_actions(
    actions: &mut Vec<RecommendedAction>,
    inputs: &RecommendationInputs<'_>,
    repo_arg: &str,
    repo_prefix: &str,
    lang_flag: &str,
) {
    let pending = count_pending_plug_changes(inputs.plug);
    let gate_flag = if inputs.gate_enabled { " --gate" } else { "" };

    match inputs.proof {
        ProofStepResult::OptInNeeded => {
            if let Some(camp) = inputs.campaign_file {
                actions.push(RecommendedAction {
                    label_fr: "Lancer la passe de verification".to_string(),
                    label_en: "Run verification pass".to_string(),
                    command: format_verify_campaign_cmd(inputs.repo_display, camp),
                });
            }
            if inputs.plug.mode == "dry-run" && pending > 0 {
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
            push_plug_action_if_pending(
                actions,
                inputs.plug,
                pending,
                repo_prefix,
                gate_flag,
                lang_flag,
            );
            if *valid && *decision_verified {
                if inputs.report_path.is_none() {
                    let manifest_arg = format_manifest_arg(inputs.repo_display, label);
                    actions.push(RecommendedAction {
                        label_fr: "Ouvrir le rapport visuel".to_string(),
                        label_en: "Open visual report".to_string(),
                        command: format!("assertledger view {manifest_arg} --open"),
                    });
                }
                if !inputs.gate_enabled {
                    actions.push(RecommendedAction {
                        label_fr: "Activer le gate bloquant (hooks)".to_string(),
                        label_en: "Enable blocking hook gate".to_string(),
                        command: format!("assertledger plug {repo_arg} --write --gate"),
                    });
                }
            }
        }
        ProofStepResult::RanFixtureDemo { .. } => {
            push_plug_action_if_pending(
                actions,
                inputs.plug,
                pending,
                repo_prefix,
                gate_flag,
                lang_flag,
            );
            if let Some(camp) = inputs.campaign_file {
                actions.push(RecommendedAction {
                    label_fr: "Prouver ce projet (passe reelle)".to_string(),
                    label_en: "Prove this repository".to_string(),
                    command: format_verify_campaign_cmd(inputs.repo_display, camp),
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
}

fn build_recommended_actions(inputs: &RecommendationInputs<'_>) -> Vec<RecommendedAction> {
    let lang_flag = match inputs.lang {
        Lang::Fr => "--lang fr",
        Lang::En => "--lang en",
    };
    let repo_arg = format_repo_arg(inputs.repo_display);
    let repo_prefix = if inputs.repo_display == "." {
        String::new()
    } else {
        format!(" {repo_arg}")
    };
    let mut actions = Vec::new();

    if inputs.inspection_error.is_some() {
        actions.push(RecommendedAction {
            label_fr: "Diagnostiquer le blocage".to_string(),
            label_en: "Inspect repository block".to_string(),
            command: format!("assertledger doctor {repo_arg} --brief {lang_flag}"),
        });
        return actions;
    }
    if inputs.plug.status == "CONFLICT" {
        actions.push(RecommendedAction {
            label_fr: "Inspecter les conflits".to_string(),
            label_en: "Inspect conflicts".to_string(),
            command: format!("assertledger plug {repo_arg} --dry-run --brief {lang_flag}"),
        });
        return actions;
    }
    if let Some(ExistingConfigStatus::Outdated { update_command, .. }) =
        inputs.existing_config_status
    {
        actions.push(RecommendedAction {
            label_fr: "Mettre a jour la configuration".to_string(),
            label_en: "Update local configuration".to_string(),
            command: update_command.clone(),
        });
    }

    push_proof_recommended_actions(&mut actions, inputs, &repo_arg, &repo_prefix, lang_flag);
    actions
}

struct StartScanSnapshot {
    file_count: u64,
    source_file_count: u64,
    test_file_count: u64,
    languages: Vec<LanguageStat>,
    frameworks: Vec<String>,
    package_managers: Vec<String>,
    has_git: bool,
    has_gitignore: bool,
    skipped_symlinks: Vec<String>,
    unreadable_paths: Vec<SkippedEntry>,
    skipped_noisy_dirs: Vec<String>,
    truncated: bool,
    scan_elapsed_ms: u64,
    test_hygiene: TestHygieneSummary,
    inspection_error: Option<String>,
}

fn inspect_start_repository(root: &Path) -> StartScanSnapshot {
    match inspect_repository_universal(root, &RepositoryScanOptions::default()) {
        Ok(rep) => StartScanSnapshot {
            file_count: rep.file_count as u64,
            source_file_count: rep.source_file_count as u64,
            test_file_count: rep.test_file_count as u64,
            languages: rep.languages,
            frameworks: rep.detected_test_frameworks,
            package_managers: rep.detected_package_managers,
            has_git: rep.has_git,
            has_gitignore: rep.has_gitignore,
            skipped_symlinks: rep.skipped_symlinks,
            unreadable_paths: rep.unreadable_paths,
            skipped_noisy_dirs: rep.skipped_noisy_dirs,
            truncated: rep.truncated,
            scan_elapsed_ms: rep.elapsed_ms,
            test_hygiene: rep.test_hygiene,
            inspection_error: None,
        },
        Err(err) => StartScanSnapshot {
            file_count: 0,
            source_file_count: 0,
            test_file_count: 0,
            languages: Vec::new(),
            frameworks: Vec::new(),
            package_managers: Vec::new(),
            has_git: root.join(".git").exists(),
            has_gitignore: root.join(".gitignore").is_file(),
            skipped_symlinks: Vec::new(),
            unreadable_paths: Vec::new(),
            skipped_noisy_dirs: Vec::new(),
            truncated: false,
            scan_elapsed_ms: 0,
            test_hygiene: TestHygieneSummary::default(),
            inspection_error: Some(err),
        },
    }
}

struct StartReportOutcome {
    report_path: Option<PathBuf>,
    browser_opened: bool,
    report_error: Option<String>,
}

fn maybe_generate_start_report(
    proof_res: &ProofStepResult,
    out_path: Option<&Path>,
    open: bool,
) -> StartReportOutcome {
    let mut outcome = StartReportOutcome {
        report_path: None,
        browser_opened: false,
        report_error: None,
    };
    let maybe_manifest = match proof_res {
        ProofStepResult::ReplayedExisting { manifest, .. } if manifest.is_object() => {
            Some(manifest)
        }
        ProofStepResult::RanFixtureDemo { manifest, .. } if manifest.is_object() => Some(manifest),
        _ => None,
    };
    if let Some(manifest) = maybe_manifest
        && (out_path.is_some() || open)
    {
        let out = out_path
            .map(Path::to_path_buf)
            .unwrap_or_else(view_cli::default_temp_report_path);
        match serde_json::to_string(manifest)
            .map_err(|e| e.to_string())
            .and_then(|json_str| view_cli::write_proof_explorer_html(&json_str, &out))
        {
            Ok(()) => {
                outcome.report_path = Some(out.clone());
                if open {
                    match view_cli::open_in_browser(&out) {
                        Ok(()) => outcome.browser_opened = true,
                        Err(err) => outcome.report_error = Some(err),
                    }
                }
            }
            Err(err) => outcome.report_error = Some(err),
        }
    }
    outcome
}

struct StartJsonPayloadInputs<'a> {
    tone: Tone,
    root: &'a Path,
    maturity: &'a MaturityAssessment,
    scan: &'a StartScanSnapshot,
    campaign_file: Option<&'a DiscoveredCampaign>,
    existing_config_status: Option<&'a ExistingConfigStatus>,
    gate_enabled: bool,
    plug_res: &'a PlugResult,
    proof_res: &'a ProofStepResult,
    report: &'a StartReportOutcome,
    next_cmds: &'a [String],
}

fn emit_start_json(inputs: &StartJsonPayloadInputs<'_>, stdout: &mut impl Write) {
    let proof_json = match inputs.proof_res {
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
        match inputs.existing_config_status {
            Some(ExistingConfigStatus::UpToDate) => ("UP_TO_DATE", &[]),
            Some(ExistingConfigStatus::Outdated { diff, .. }) => ("OUTDATED", diff.as_slice()),
            None => ("ABSENT", &[]),
        };

    let payload = json!({
        "schemaVersion": "1.0.0",
        "version": assertledger_version::ASSERTLEDGER_VERSION,
        "tone": inputs.tone.as_str(),
        "repository": inputs.root.to_string_lossy(),
        "maturity": {
            "score": inputs.maturity.score,
            "maxScore": inputs.maturity.max_score,
            "percent": inputs.maturity.percent,
            "checks": {
                "frameworkDetected": inputs.maturity.has_framework,
                "testFilesPresent": inputs.maturity.has_tests,
                "assistantsPlugged": inputs.maturity.is_plugged,
                "validProofPresent": inputs.maturity.has_valid_proof,
                "blockingGateEnabled": inputs.maturity.gate_enabled,
            },
        },
        "step1Doctor": {
            "status": if inputs.scan.inspection_error.is_some() { "ERROR" } else { "OK" },
            "error": inputs.scan.inspection_error,
            "fileCount": inputs.scan.file_count,
            "sourceFileCount": inputs.scan.source_file_count,
            "testFileCount": inputs.scan.test_file_count,
            "languages": inputs.scan.languages,
            "detectedTestFrameworks": inputs.scan.frameworks,
            "detectedPackageManagers": inputs.scan.package_managers,
            "detectedHarnesses": inputs.plug_res.harnesses,
            "hasGit": inputs.scan.has_git,
            "hasGitignore": inputs.scan.has_gitignore,
            "skippedSymlinks": inputs.scan.skipped_symlinks,
            "unreadablePaths": inputs.scan.unreadable_paths,
            "skippedNoisyDirs": inputs.scan.skipped_noisy_dirs,
            "truncated": inputs.scan.truncated,
            "scanElapsedMs": inputs.scan.scan_elapsed_ms,
            "testHygiene": inputs.scan.test_hygiene,
            "campaignFile": inputs.campaign_file.map(|c| c.rel_path.as_str()),
            "gateEnabled": inputs.gate_enabled,
            "localConfigStatus": local_config_status,
            "localConfigDiff": local_config_diff,
        },
        "step2Plug": inputs.plug_res,
        "step3Proof": proof_json,
        "reportPath": inputs.report.report_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
        "browserOpened": inputs.report.browser_opened,
        "reportError": inputs.report.report_error,
        "nextCommands": inputs.next_cmds,
    });
    let _ = writeln!(
        stdout,
        "{}",
        serde_json::to_string(&payload).unwrap_or_default()
    );
}

#[cfg(test)]
pub(crate) fn run_start_with_style(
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

fn resolve_start_tone_and_lang(
    opts: &StartOptions,
    interactive: bool,
    effective_interactive: bool,
    prefs_dir_override: Option<&Path>,
    style: Style,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) -> (Tone, Lang) {
    let saved_prefs = match prefs_dir_override {
        Some(dir) => prefs::load_user_preferences_from_dir(dir),
        None => prefs::load_user_preferences_for_session(interactive),
    };
    let env_tone = prefs::env_tone();
    if !opts.json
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
    }
}

struct StartExecutionState {
    scan: StartScanSnapshot,
    campaign_file: Option<DiscoveredCampaign>,
    existing_config_status: Option<ExistingConfigStatus>,
    effective_gate_request: bool,
    plug_res: PlugResult,
    pending_plug: usize,
    gate_enabled: bool,
    proof_res: ProofStepResult,
    report: StartReportOutcome,
    maturity: MaturityAssessment,
}

fn evaluate_start_repository(
    rt: &tokio::runtime::Runtime,
    root: &Path,
    repo_display: &str,
    opts: &StartOptions,
    lang: Lang,
) -> Result<StartExecutionState, String> {
    let scan = inspect_start_repository(root);
    let campaign_file = discover_campaign_file(root);
    let existing_config_status =
        if scan.inspection_error.is_none() && !scan.truncated && scan.file_count <= 20_000 {
            engine_cli::check_existing_config_status(root, repo_display)
        } else {
            None
        };

    let allow_plug_write = opts.write && scan.inspection_error.is_none();
    let effective_gate_request = if allow_plug_write {
        opts.gate
    } else {
        read_plug_gate_status(root)
    };
    let plug_res = plug_repository_with_gate(
        root,
        HarnessSelection::Auto,
        allow_plug_write,
        effective_gate_request,
    )?;
    let gate_enabled = read_plug_gate_status(root);
    let proof_res = run_step3_proof(rt, root, opts.allow_unsafe_execution, lang);
    let report = maybe_generate_start_report(&proof_res, opts.out_path.as_deref(), opts.open);

    let pending_plug = count_pending_plug_changes(&plug_res);
    let is_plugged = scan.inspection_error.is_none()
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
        !scan.frameworks.is_empty(),
        scan.test_file_count > 0,
        is_plugged,
        has_valid_proof,
        gate_enabled,
    );

    Ok(StartExecutionState {
        scan,
        campaign_file,
        existing_config_status,
        effective_gate_request,
        plug_res,
        pending_plug,
        gate_enabled,
        proof_res,
        report,
        maturity,
    })
}

fn proof_step_failed(proof_res: &ProofStepResult) -> bool {
    match proof_res {
        ProofStepResult::ReplayedExisting {
            valid,
            decision_verified,
            ..
        } => !(*valid && *decision_verified),
        ProofStepResult::RanFixtureDemo { valid, .. } => !*valid,
        ProofStepResult::Error(_) => true,
        ProofStepResult::OptInNeeded => false,
    }
}

struct StartHumanPass<'a> {
    rt: &'a tokio::runtime::Runtime,
    root: &'a Path,
    repo_display: &'a str,
    opts: &'a StartOptions,
    effective_interactive: bool,
    prefs_dir_override: Option<&'a Path>,
    lang: Lang,
    tone: Tone,
    style: Style,
    state: &'a StartExecutionState,
    recommended: &'a [RecommendedAction],
}

fn render_start_human_and_progress(
    pass: &StartHumanPass<'_>,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) -> Option<bool> {
    let state = pass.state;
    render_guided_dashboard(
        stdout,
        &StartRenderContext {
            lang: pass.lang,
            tone: pass.tone,
            style: pass.style,
            root: pass.root,
            repo_display: pass.repo_display,
            file_count: state.scan.file_count,
            source_file_count: state.scan.source_file_count,
            test_file_count: state.scan.test_file_count,
            languages: &state.scan.languages,
            frameworks: &state.scan.frameworks,
            has_git: state.scan.has_git,
            skipped_symlinks: &state.scan.skipped_symlinks,
            unreadable_paths: &state.scan.unreadable_paths,
            truncated: state.scan.truncated,
            test_hygiene: &state.scan.test_hygiene,
            campaign_file: state.campaign_file.as_ref(),
            existing_config_status: state.existing_config_status.as_ref(),
            inspection_error: state.scan.inspection_error.as_deref(),
            maturity: &state.maturity,
            plug: &state.plug_res,
            proof: &state.proof_res,
            report_path: state.report.report_path.as_deref(),
            browser_opened: state.report.browser_opened,
            report_error: state.report.report_error.as_deref(),
            recommended: pass.recommended,
        },
    );

    if !(pass.effective_interactive
        && state.scan.inspection_error.is_none()
        && state.plug_res.status != "CONFLICT")
    {
        return None;
    }

    let prog_ctx = InteractiveProgressionContext {
        rt: pass.rt,
        root: pass.root,
        lang: pass.lang,
        tone: pass.tone,
        style: pass.style,
        already_wrote: pass.opts.write,
        already_gated: pass.opts.gate,
        effective_gate_request: state.effective_gate_request,
        allow_external_exec: pass.prefs_dir_override.is_none(),
        frameworks: &state.scan.frameworks,
        has_git: state.scan.has_git,
        campaign_file: state.campaign_file.as_ref(),
        initial_test_file_count: state.scan.test_file_count,
        existing_config_status: state.existing_config_status.as_ref(),
        initial_hygiene: &state.scan.test_hygiene,
        pending_plug: state.pending_plug,
        maturity: &state.maturity,
    };
    run_interactive_progression(&prog_ctx, stdin, stdout)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_start_interactive(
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
    let style = Style::new(color);
    let (tone, lang) = resolve_start_tone_and_lang(
        &opts,
        interactive,
        effective_interactive,
        prefs_dir_override,
        style,
        stdin,
        stdout,
    );

    let repo_display = opts
        .repository
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".".to_string());
    let root = match cli_common::resolve_readable_repository_root(opts.repository.as_deref(), cwd) {
        Ok(p) => p,
        Err(target_path) => {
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

    let state = match evaluate_start_repository(&rt, &root, &repo_display, &opts, lang) {
        Ok(s) => s,
        Err(err) => {
            let _ = writeln!(stderr, "Plug inspection failed: {err}");
            return 1;
        }
    };

    let recommended = build_recommended_actions(&RecommendationInputs {
        repo_display: &repo_display,
        inspection_error: state.scan.inspection_error.as_deref(),
        existing_config_status: state.existing_config_status.as_ref(),
        plug: &state.plug_res,
        proof: &state.proof_res,
        campaign_file: state.campaign_file.as_ref(),
        gate_enabled: state.gate_enabled,
        report_path: state.report.report_path.as_deref(),
        lang,
    });
    let next_cmds: Vec<String> = recommended.iter().map(|a| a.command.clone()).collect();
    let has_conflict = state.plug_res.status == "CONFLICT";
    let mut proof_failed = proof_step_failed(&state.proof_res);

    if opts.json {
        emit_start_json(
            &StartJsonPayloadInputs {
                tone,
                root: &root,
                maturity: &state.maturity,
                scan: &state.scan,
                campaign_file: state.campaign_file.as_ref(),
                existing_config_status: state.existing_config_status.as_ref(),
                gate_enabled: state.gate_enabled,
                plug_res: &state.plug_res,
                proof_res: &state.proof_res,
                report: &state.report,
                next_cmds: &next_cmds,
            },
            stdout,
        );
    } else if let Some(updated_proof_failed) = render_start_human_and_progress(
        &StartHumanPass {
            rt: &rt,
            root: &root,
            repo_display: &repo_display,
            opts: &opts,
            effective_interactive,
            prefs_dir_override,
            lang,
            tone,
            style,
            state: &state,
            recommended: &recommended,
        },
        stdin,
        stdout,
    ) {
        proof_failed = updated_proof_failed;
    }

    if state.scan.inspection_error.is_some()
        || has_conflict
        || proof_failed
        || state.report.report_error.is_some()
    {
        2
    } else {
        0
    }
}

pub(crate) fn run_start_command(args: &[String]) -> i32 {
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
pub(crate) fn cached_verified_fixture_manifest() -> &'static Value {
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
