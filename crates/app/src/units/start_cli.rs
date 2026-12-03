//! Guided 3-step onboarding command (`assertledger start`).
//!
//! Designed for first-time and non-technical users:
//! - `[1/3]` Inspects the repository statically (frameworks, AI assistants, existing proof).
//! - `[2/3]` Previews or applies read-only Plug & Play (`--write`).
//! - `[3/3]` Replays an existing proof manifest in-memory, or runs the built-in 3-world demo
//!   when `--allow-unsafe-execution` is explicitly provided, and optionally opens the
//!   Simple View Proof Explorer (`--open` / `--out`).
//!
//! Security invariants:
//! - `#![forbid(unsafe_code)]`
//! - Never writes files unless `--write` (or explicit `--out`) is given.
//! - Never executes target/fixture code unless `--allow-unsafe-execution` is explicitly passed.
//! - Never enables `--allow-unsafe-execution` in MCP configs or `--strict` in hooks.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use core_rs::contracts::parsers::manifest::parse_versioned_evidence_manifest;
use core_rs::evidence::replay_evidence_manifest;
use engine_rs::common::node_realpath;
use engine_rs::demo::run_fixture_demo_with;
use engine_rs::engine::analyze_repository;
use engine_rs::plug::{HarnessSelection, PlugResult, plug_repository};
use engine_runtime_rs::verify::{VerifyCampaignOptions, verify_campaign};
use serde_json::{Value, json};

use crate::units::brief::{self, Lang};
use crate::units::view_cli;

const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

const MANIFEST_CANDIDATES: &[&str] = &[
    ".assertledger/last-manifest.json",
    "preuve.json",
    "manifest.json",
    "proof.json",
    "assertledger-manifest.json",
];

const START_USAGE: &str = "\
Usage: assertledger start [repository] [options]

Guided 3-step onboarding for AssertLedger:
  [1/3] Inspect repository readiness, detected assistants, and existing proofs (read-only)
  [2/3] Preview or apply read-only MCP, portable SKILL.md, and advisory hooks (--write)
  [3/3] Replay an existing proof manifest (or run the built-in 3-world fixture locally, UNSANDBOXED, with --allow-unsafe-execution)

Options:
  --write                     Apply step 2 (plug read-only MCP, skill & advisory hooks)
  --allow-unsafe-execution    Run the built-in 3-world fixture locally (UNSANDBOXED) when no proof exists yet
  --open                      Open the Simple View Proof Explorer in the default browser
  --out <file.html>           Write the Simple View Proof Explorer HTML report to this path
  --json                      Emit machine-readable JSON output
  --lang <fr|en>              Output language (defaults to ASSERTLEDGER_LANG / LC_ALL / LANG)
  -h, --help                  Show this help message
";

#[derive(Debug, Default)]
struct StartOptions {
    repository: Option<PathBuf>,
    write: bool,
    allow_unsafe_execution: bool,
    open: bool,
    out_path: Option<PathBuf>,
    json: bool,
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
                "UNCHANGED" | "SKIP" | "ABSENT"
            )
        })
        .count()
}

fn quote_cli_arg(value: &str) -> String {
    if value.is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '$' | '`' | '&' | '|' | ';'))
    {
        let escaped = value.replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        value.to_string()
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

fn next_commands(
    repo_display: &str,
    inspection_error: Option<&str>,
    plug: &PlugResult,
    proof: &ProofStepResult,
    report_path: Option<&Path>,
    lang: Lang,
) -> Vec<String> {
    let lang_flag = match lang {
        Lang::Fr => "--lang fr",
        Lang::En => "--lang en",
    };
    let repo_arg = format_repo_arg(repo_display);
    let mut cmds = Vec::new();

    if inspection_error.is_some() {
        cmds.push(format!(
            "assertledger doctor {repo_arg} --brief {lang_flag}"
        ));
        return cmds;
    }

    let pending = count_pending_plug_changes(plug);

    if plug.status == "CONFLICT" {
        cmds.push(format!(
            "assertledger plug {repo_arg} --dry-run --brief {lang_flag}"
        ));
        return cmds;
    }

    let repo_prefix = if repo_display == "." {
        String::new()
    } else {
        format!(" {repo_arg}")
    };

    match proof {
        ProofStepResult::OptInNeeded => {
            if plug.mode == "dry-run" && pending > 0 {
                cmds.push(format!(
                    "assertledger start{repo_prefix} --write --allow-unsafe-execution --open {lang_flag}"
                ));
            } else {
                cmds.push(format!(
                    "assertledger start{repo_prefix} --allow-unsafe-execution --open {lang_flag}"
                ));
            }
        }
        ProofStepResult::ReplayedExisting { label, .. } => {
            if plug.mode == "dry-run" && pending > 0 {
                cmds.push(format!(
                    "assertledger start{repo_prefix} --write {lang_flag}"
                ));
            }
            if report_path.is_none() {
                let manifest_arg = format_manifest_arg(repo_display, label);
                cmds.push(format!("assertledger view {manifest_arg} --open"));
            }
        }
        ProofStepResult::RanFixtureDemo { .. } => {
            if plug.mode == "dry-run" && pending > 0 {
                cmds.push(format!(
                    "assertledger start{repo_prefix} --write {lang_flag}"
                ));
            }
        }
        ProofStepResult::Error(_) => {}
    }

    cmds
}

pub fn run_start_with_io(
    args: &[String],
    cwd: &Path,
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

    let lang = brief::resolve_lang(opts.lang);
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

    // [1/3] Static repository inspection (read-only)
    let root_str = root.to_string_lossy().into_owned();
    let analysis = rt.block_on(analyze_repository(&root_str, None));
    let (file_count, frameworks, inspection_error) = match &analysis {
        Ok(val) => {
            let count = val.get("fileCount").and_then(Value::as_u64).unwrap_or(0);
            let fw: Vec<String> = val
                .get("detectedTestFrameworks")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            (count, fw, None)
        }
        Err(err) => (0, Vec::new(), Some(err.clone())),
    };

    // [2/3] Plug & Play (dry-run by default; refuse writes if repository inspection failed)
    let allow_plug_write = opts.write && inspection_error.is_none();
    let plug_res = match plug_repository(&root, HarnessSelection::Auto, allow_plug_write) {
        Ok(p) => p,
        Err(err) => {
            let _ = writeln!(stderr, "Plug inspection failed: {err}");
            return 1;
        }
    };

    // [3/3] First proof (replay existing manifest OR run built-in demo if opted in)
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

    let next = next_commands(
        &repo_display,
        inspection_error.as_deref(),
        &plug_res,
        &proof_res,
        report_path.as_deref(),
        lang,
    );

    let has_conflict = plug_res.status == "CONFLICT";
    let proof_failed = match &proof_res {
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

        let payload = json!({
            "schemaVersion": "1.0.0",
            "version": version_rs::ASSERTLEDGER_VERSION,
            "repository": root.to_string_lossy(),
            "step1Doctor": {
                "status": if inspection_error.is_some() { "ERROR" } else { "OK" },
                "error": inspection_error,
                "fileCount": file_count,
                "detectedTestFrameworks": frameworks,
                "detectedHarnesses": plug_res.harnesses,
            },
            "step2Plug": plug_res,
            "step3Proof": proof_json,
            "reportPath": report_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
            "browserOpened": browser_opened,
            "reportError": report_error,
            "nextCommands": next,
        });
        let _ = writeln!(
            stdout,
            "{}",
            serde_json::to_string(&payload).unwrap_or_default()
        );
    } else {
        render_guided_human(
            stdout,
            lang,
            &root,
            &repo_display,
            file_count,
            &frameworks,
            inspection_error.as_deref(),
            &plug_res,
            &proof_res,
            report_path.as_deref(),
            browser_opened,
            report_error.as_deref(),
            &next,
        );
    }

    if inspection_error.is_some() || has_conflict || proof_failed || report_error.is_some() {
        2
    } else {
        0
    }
}

#[allow(clippy::too_many_arguments)]
fn render_guided_human(
    out: &mut impl Write,
    lang: Lang,
    root: &Path,
    repo_display: &str,
    file_count: u64,
    frameworks: &[String],
    inspection_error: Option<&str>,
    plug: &PlugResult,
    proof: &ProofStepResult,
    report_path: Option<&Path>,
    browser_opened: bool,
    report_error: Option<&str>,
    next: &[String],
) {
    let pending = count_pending_plug_changes(plug);
    let repo_arg = format_repo_arg(repo_display);

    match lang {
        Lang::Fr => {
            let _ = writeln!(
                out,
                "AssertLedger {} — Parcours d'accueil",
                version_rs::ASSERTLEDGER_VERSION
            );
            let _ = writeln!(out);
            let _ = writeln!(out, "[1/3] Etat des lieux ({})", root.display());
            if let Some(err) = inspection_error {
                let _ = writeln!(out, "      [NON] Inspection du depot impossible : {err}");
            } else {
                let _ = writeln!(
                    out,
                    "      Fichiers analyses : {} | Tests detectes : {}",
                    file_count,
                    format_list(frameworks, "aucun detecte")
                );
            }
            let _ = writeln!(
                out,
                "      Assistants detectes : {}",
                format_list(&plug.harnesses, "skill universel (.agents/skills)")
            );
            let _ = writeln!(out);
            let _ = writeln!(out, "[2/3] Branchement des assistants (lecture seule)");
            if inspection_error.is_some() {
                let _ = writeln!(
                    out,
                    "      [NON] Ecriture ignoree tant que l'inspection du depot echoue."
                );
            } else if plug.status == "CONFLICT" {
                let _ = writeln!(
                    out,
                    "      [NON] Conflit sur {} — aucun fichier ecrase.",
                    plug.conflicts.join(", ")
                );
            } else if plug.mode == "write" {
                let _ = writeln!(
                    out,
                    "      [OK] Branchement applique ({} fichier(s) geres, reversible via 'assertledger unplug {repo_arg} --write').",
                    plug.actions.len()
                );
            } else if pending == 0 {
                let _ = writeln!(
                    out,
                    "      [OK] Deja branche proprement ({} fichier(s) a jour).",
                    plug.actions.len()
                );
            } else {
                let _ = writeln!(
                    out,
                    "      [INFO] Apercu pret ({pending} fichier(s) a configurer ; rien n'a ete modifie)."
                );
            }
            let _ = writeln!(out);
            let _ = writeln!(out, "[3/3] Premiere preuve");
            match proof {
                ProofStepResult::ReplayedExisting {
                    label,
                    brief_summary,
                    ..
                } => {
                    let _ = writeln!(out, "      Preuve existante relue ({label}) :");
                    for line in brief_summary.lines() {
                        let _ = writeln!(out, "      {line}");
                    }
                }
                ProofStepResult::RanFixtureDemo { brief_summary, .. } => {
                    let _ = writeln!(
                        out,
                        "      Demonstration 3 mondes executee localement (UNSANDBOXED, exemple embarque uniquement) :"
                    );
                    for line in brief_summary.lines() {
                        let _ = writeln!(out, "      {line}");
                    }
                }
                ProofStepResult::OptInNeeded => {
                    let _ = writeln!(
                        out,
                        "      [INFO] Aucune preuve trouvee ici et aucun test n'est lance sans votre accord explicite."
                    );
                }
                ProofStepResult::Error(err) => {
                    let _ = writeln!(out, "      [NON] Verification impossible : {err}");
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
                    "      Rapport Vue Simple : {}{}",
                    path.display(),
                    opened_note
                );
            }
            if let Some(err) = report_error {
                let _ = writeln!(out, "      [INFO] Rapport visuel : {err}");
            }
            if let Some(first_cmd) = next.first() {
                let _ = writeln!(out);
                let _ = writeln!(out, "Etape suivante conseillee :");
                let _ = writeln!(out, "  {first_cmd}");
            }
        }
        Lang::En => {
            let _ = writeln!(
                out,
                "AssertLedger {} — Guided Onboarding",
                version_rs::ASSERTLEDGER_VERSION
            );
            let _ = writeln!(out);
            let _ = writeln!(out, "[1/3] Repository Check ({})", root.display());
            if let Some(err) = inspection_error {
                let _ = writeln!(out, "      [FAIL] Repository inspection failed: {err}");
            } else {
                let _ = writeln!(
                    out,
                    "      Files scanned: {} | Test frameworks: {}",
                    file_count,
                    format_list(frameworks, "none detected")
                );
            }
            let _ = writeln!(
                out,
                "      Detected assistants: {}",
                format_list(&plug.harnesses, "universal skill (.agents/skills)")
            );
            let _ = writeln!(out);
            let _ = writeln!(out, "[2/3] Assistant Integration (read-only)");
            if inspection_error.is_some() {
                let _ = writeln!(
                    out,
                    "      [FAIL] Skipped writing integrations while repository inspection is failing."
                );
            } else if plug.status == "CONFLICT" {
                let _ = writeln!(
                    out,
                    "      [FAIL] Conflict on {} — no files were overwritten.",
                    plug.conflicts.join(", ")
                );
            } else if plug.mode == "write" {
                let _ = writeln!(
                    out,
                    "      [OK] Plugged cleanly ({} file(s) managed, reversible via 'assertledger unplug {repo_arg} --write').",
                    plug.actions.len()
                );
            } else if pending == 0 {
                let _ = writeln!(
                    out,
                    "      [OK] Already plugged cleanly ({} file(s) up to date).",
                    plug.actions.len()
                );
            } else {
                let _ = writeln!(
                    out,
                    "      [INFO] Preview ready ({pending} file(s) to configure; nothing was modified)."
                );
            }
            let _ = writeln!(out);
            let _ = writeln!(out, "[3/3] First Proof");
            match proof {
                ProofStepResult::ReplayedExisting {
                    label,
                    brief_summary,
                    ..
                } => {
                    let _ = writeln!(out, "      Replayed existing proof ({label}):");
                    for line in brief_summary.lines() {
                        let _ = writeln!(out, "      {line}");
                    }
                }
                ProofStepResult::RanFixtureDemo { brief_summary, .. } => {
                    let _ = writeln!(
                        out,
                        "      Built-in 3-world fixture executed locally (UNSANDBOXED, shipped fixture only):"
                    );
                    for line in brief_summary.lines() {
                        let _ = writeln!(out, "      {line}");
                    }
                }
                ProofStepResult::OptInNeeded => {
                    let _ = writeln!(
                        out,
                        "      [INFO] No proof manifest found here and no test code runs without your explicit opt-in."
                    );
                }
                ProofStepResult::Error(err) => {
                    let _ = writeln!(out, "      [FAIL] Proof step failed: {err}");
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
                    "      Simple View report: {}{}",
                    path.display(),
                    opened_note
                );
            }
            if let Some(err) = report_error {
                let _ = writeln!(out, "      [INFO] Visual report: {err}");
            }
            if let Some(first_cmd) = next.first() {
                let _ = writeln!(out);
                let _ = writeln!(out, "Recommended next step:");
                let _ = writeln!(out, "  {first_cmd}");
            }
        }
    }
}

pub fn run_start_command(args: &[String]) -> i32 {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_start_with_io(args, &cwd, &mut stdout, &mut stderr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_start_flags_and_rejects_unknown_or_duplicate() {
        let ok = parse_start_args(&[
            ".".to_string(),
            "--write".to_string(),
            "--allow-unsafe-execution".to_string(),
            "--open".to_string(),
            "--lang".to_string(),
            "fr".to_string(),
        ])
        .expect("valid start args");
        assert!(ok.write);
        assert!(ok.allow_unsafe_execution);
        assert!(ok.open);
        assert_eq!(ok.lang, Some(Lang::Fr));
        assert_eq!(ok.repository, Some(PathBuf::from(".")));

        assert!(parse_start_args(&["--unknown".to_string()]).is_err());
        assert!(parse_start_args(&["--lang".to_string(), "de".to_string()]).is_err());
        assert!(parse_start_args(&["--out".to_string()]).is_err());
    }
}
