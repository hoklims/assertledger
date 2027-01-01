use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::time::Duration;

use assertledger_engine::plug::{
    Harness, PlugResult, detect_harnesses, plug_repository_for_harnesses, read_plug_gate_status,
};
use assertledger_engine::scan::{
    RepositoryScanOptions, TestHygieneSummary, inspect_repository_universal,
};

use crate::units::brief::{self, Lang};
use crate::units::engine_cli::{self, ExistingConfigStatus};
use crate::units::prefs::{self, Tone, UserPreferences};
use crate::units::tty::Style;
use crate::units::unix_cli::{self, PromptFocus, WatchOutcome};

use super::matrix::render_three_worlds_matrix;
use super::render::build_ai_assistant_prompt;
use super::{DiscoveredCampaign, MaturityAssessment, ProofStepResult, run_step3_proof};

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

pub(super) fn prompt_initial_preferences(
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

pub(super) fn parse_harness_selection_input(
    raw: &str,
    default_harnesses: &[Harness],
) -> Vec<Harness> {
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
    let (title, labels) = match lang {
        Lang::Fr => (
            "Bilan avant / apres la passe :",
            [
                "Fichiers de test",
                "Tests desactives",
                "Assertions triviales",
                "Fichiers sans assertion",
            ],
        ),
        Lang::En => (
            "Before / after pass summary:",
            [
                "Test files",
                "Skipped tests",
                "Trivial assertions",
                "Assertion-less files",
            ],
        ),
    };
    let rows = [
        (before_tests as usize, after_tests as usize, false),
        (
            before_hygiene.skipped_tests,
            after_hygiene.skipped_tests,
            true,
        ),
        (
            before_hygiene.trivial_assertions,
            after_hygiene.trivial_assertions,
            true,
        ),
        (
            before_hygiene.empty_test_files,
            after_hygiene.empty_test_files,
            true,
        ),
    ];
    let _ = writeln!(stdout);
    let _ = writeln!(stdout, "{}", style.bold(title));
    for (label, (before, after, lower_is_better)) in labels.iter().zip(rows.iter()) {
        let _ = writeln!(
            stdout,
            "  · {:<24} {}",
            label,
            fmt_arrow(*before, *after, *lower_is_better)
        );
    }
}

fn prompt_target_setup_harnesses(
    root: &Path,
    lang: Lang,
    style: Style,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) -> Vec<Harness> {
    let mut defaults = detect_harnesses(root);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProofWaitChoice {
    VerifyNow,
    WatchLive,
    Skip,
}

fn run_unix_prompt_handoff(
    full_prompt: &str,
    allow_external_exec: bool,
    lang: Lang,
    style: Style,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) -> ProofWaitChoice {
    let copied = allow_external_exec && unix_cli::try_copy_to_clipboard(full_prompt);
    let _ = writeln!(stdout);
    let prompt_lines: Vec<String> = full_prompt.lines().map(ToOwned::to_owned).collect();
    let box_title = match lang {
        Lang::Fr => "Prompt cible AssertLedger (assertledger prompt)",
        Lang::En => "Focused AssertLedger prompt (assertledger prompt)",
    };
    let _ = writeln!(
        stdout,
        "{}",
        style.panel_box(box_title, "Unix pipe ready", &prompt_lines, 74)
    );
    match (lang, copied) {
        (Lang::Fr, true) => {
            let _ = writeln!(
                stdout,
                "{} Prompt copie dans ton presse-papiers ! Colle-le dans le CHAT de ton assistant IA (pas dans ce terminal), ou tape '/assertledger start' dans ton assistant.",
                style.bold_green("✓")
            );
        }
        (Lang::En, true) => {
            let _ = writeln!(
                stdout,
                "{} Prompt copied to your clipboard! Paste it into your AI assistant CHAT (not this terminal), or simply run '/assertledger start' inside your assistant.",
                style.bold_green("✓")
            );
        }
        (Lang::Fr, false) => {
            let _ = writeln!(
                stdout,
                "{} Copie le prompt ci-dessus dans le CHAT de ton assistant IA (ou lance '/assertledger start' apres 'assertledger install') :",
                style.bold_cyan("→")
            );
        }
        (Lang::En, false) => {
            let _ = writeln!(
                stdout,
                "{} Paste the prompt above into your AI assistant CHAT (or run '/assertledger start' after 'assertledger install'):",
                style.bold_cyan("→")
            );
        }
    }
    let _ = writeln!(
        stdout,
        "  {} {}  |  {}",
        style.dim("Unix :"),
        style.cyan("assertledger prompt | codex exec -"),
        style.cyan("assertledger prompt | claude -p")
    );
    let wait_prompt = match lang {
        Lang::Fr => {
            "Appuie sur Entree pour verifier la preuve maintenant, 'w' pour surveiller en direct (assertledger watch), ou 'q' pour passer : "
        }
        Lang::En => {
            "Press Enter to verify proof now, 'w' to watch live (assertledger watch), or 'q' to skip: "
        }
    };
    let _ = write!(stdout, "{wait_prompt}");
    let _ = stdout.flush();
    match read_bounded_line(stdin) {
        Some(ans) => match ans.to_ascii_lowercase().as_str() {
            "q" | "quit" | "skip" => ProofWaitChoice::Skip,
            "w" | "watch" => ProofWaitChoice::WatchLive,
            _ => ProofWaitChoice::VerifyNow,
        },
        None => ProofWaitChoice::Skip,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostCheckAction {
    VerifyAgain,
    WatchLive,
    ConfigureSetupNow,
    Finish,
}

fn prompt_post_check_next(
    lang: Lang,
    style: Style,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) -> PostCheckAction {
    let _ = writeln!(stdout);
    match lang {
        Lang::Fr => {
            let _ = writeln!(stdout, "{}", style.bold("Que veux-tu faire maintenant ?"));
            let _ = writeln!(
                stdout,
                "  {} Re-verifier la preuve maintenant",
                style.bold_cyan("[1]")
            );
            let _ = writeln!(
                stdout,
                "  {} Surveiller en direct jusqu'a arrivee de la preuve {}",
                style.cyan("[2]"),
                style.dim("(assertledger watch)")
            );
            let _ = writeln!(
                stdout,
                "  {} Configurer / verifier les assistants & hooks des maintenant",
                style.cyan("[3]")
            );
            let _ = writeln!(stdout, "  {} Terminer pour l'instant", style.dim("[0]"));
            let _ = write!(stdout, "Ton choix [1] : ");
        }
        Lang::En => {
            let _ = writeln!(stdout, "{}", style.bold("What would you like to do next?"));
            let _ = writeln!(stdout, "  {} Re-check proof now", style.bold_cyan("[1]"));
            let _ = writeln!(
                stdout,
                "  {} Watch live until the proof arrives {}",
                style.cyan("[2]"),
                style.dim("(assertledger watch)")
            );
            let _ = writeln!(
                stdout,
                "  {} Set up / review assistants & hooks right now",
                style.cyan("[3]")
            );
            let _ = writeln!(stdout, "  {} Finish for now", style.dim("[0]"));
            let _ = write!(stdout, "Your choice [1]: ");
        }
    }
    let _ = stdout.flush();
    let Some(ans) = read_bounded_line(stdin) else {
        return PostCheckAction::Finish;
    };
    match ans.to_ascii_lowercase().as_str() {
        "" | "1" | "check" | "verifier" => PostCheckAction::VerifyAgain,
        "2" | "w" | "watch" => PostCheckAction::WatchLive,
        "3" | "setup" | "hooks" | "config" => PostCheckAction::ConfigureSetupNow,
        _ => PostCheckAction::Finish,
    }
}

pub(super) struct InteractiveProgressionContext<'a> {
    pub(super) rt: &'a tokio::runtime::Runtime,
    pub(super) root: &'a Path,
    pub(super) lang: Lang,
    pub(super) tone: Tone,
    pub(super) style: Style,
    pub(super) already_wrote: bool,
    pub(super) already_gated: bool,
    pub(super) effective_gate_request: bool,
    pub(super) allow_external_exec: bool,
    pub(super) frameworks: &'a [String],
    pub(super) has_git: bool,
    pub(super) campaign_file: Option<&'a DiscoveredCampaign>,
    pub(super) initial_test_file_count: u64,
    pub(super) existing_config_status: Option<&'a ExistingConfigStatus>,
    pub(super) initial_hygiene: &'a TestHygieneSummary,
    pub(super) pending_plug: usize,
    pub(super) maturity: &'a MaturityAssessment,
}

struct ProgressionState {
    has_valid_proof_now: bool,
    gate_enabled_now: bool,
    has_framework_now: bool,
    has_tests_now: bool,
    refreshed_proof_failed: Option<bool>,
    force_setup_stage: bool,
}

fn run_stage1_config_update(
    ctx: &InteractiveProgressionContext<'_>,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) {
    if !matches!(
        ctx.existing_config_status,
        Some(ExistingConfigStatus::Outdated { .. })
    ) {
        return;
    }
    let _ = writeln!(stdout);
    let prompt = match (ctx.lang, ctx.tone) {
        (Lang::Fr, Tone::Human) => {
            "Ta config AssertLedger n'est plus a jour. Veux-tu que je la mette a jour maintenant ? [o/N] "
        }
        (Lang::Fr, Tone::Dev) => "Mettre a jour assertledger.config.json maintenant ? [o/N] ",
        (Lang::En, Tone::Human) => "Your AssertLedger config is out of date. Update it now? [y/N] ",
        (Lang::En, Tone::Dev) => "Update assertledger.config.json now? [y/N] ",
    };
    if !prompt_yes_no(prompt, stdin, stdout) {
        return;
    }
    match engine_cli::apply_existing_config_update(ctx.root) {
        Ok(true) => {
            let msg = match ctx.lang {
                Lang::Fr => "Configuration mise a jour.",
                Lang::En => "Configuration updated.",
            };
            let _ = writeln!(stdout, "{} {}", ctx.style.bold_green("[OK]"), msg);
        }
        Ok(false) | Err(_) => {
            let msg = match ctx.lang {
                Lang::Fr => {
                    "Mise a jour automatique ignoree (lancez 'assertledger doctor .' pour le detail)."
                }
                Lang::En => "Automatic update skipped (run 'assertledger doctor .' for details).",
            };
            let _ = writeln!(stdout, "{} {}", ctx.style.bold_yellow("[INFO]"), msg);
        }
    }
}

fn run_stage2_verify_now(
    ctx: &InteractiveProgressionContext<'_>,
    state: &mut ProgressionState,
    stdout: &mut impl Write,
) -> bool {
    if let Ok(after_scan) =
        inspect_repository_universal(ctx.root, &RepositoryScanOptions::default())
    {
        state.has_framework_now = !after_scan.detected_test_frameworks.is_empty();
        state.has_tests_now = after_scan.test_file_count > 0;
        render_before_after_delta(
            stdout,
            ctx.lang,
            ctx.style,
            ctx.initial_test_file_count,
            after_scan.test_file_count as u64,
            ctx.initial_hygiene,
            &after_scan.test_hygiene,
        );
    }
    match run_step3_proof(ctx.rt, ctx.root, false, ctx.lang) {
        ProofStepResult::ReplayedExisting {
            label,
            valid: true,
            decision_verified: true,
            manifest,
            ..
        } => {
            state.has_valid_proof_now = true;
            state.refreshed_proof_failed = Some(false);
            let _ = writeln!(stdout);
            for line in render_three_worlds_matrix(&manifest, ctx.lang, ctx.style) {
                let _ = writeln!(stdout, "{line}");
            }
            let msg = match ctx.lang {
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
                ctx.style.bold_green("★"),
                ctx.style.bold_green(&msg)
            );
            true
        }
        ProofStepResult::ReplayedExisting { .. } | ProofStepResult::Error(_) => {
            state.refreshed_proof_failed = Some(true);
            let msg = match ctx.lang {
                Lang::Fr => "Le manifeste trouve est invalide ou non verifie.",
                Lang::En => "The manifest found is invalid or unverified.",
            };
            let _ = writeln!(
                stdout,
                "  {} {}",
                ctx.style.bold_red("✗"),
                ctx.style.red(msg)
            );
            false
        }
        _ => {
            let msg = match ctx.lang {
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
                ctx.style.bold_yellow("!"),
                ctx.style.yellow(msg)
            );
            false
        }
    }
}

fn run_stage2_proof_handoff(
    ctx: &InteractiveProgressionContext<'_>,
    state: &mut ProgressionState,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) {
    if state.has_valid_proof_now {
        return;
    }
    let _ = writeln!(stdout);
    let launch_prompt = match (ctx.lang, ctx.tone) {
        (Lang::Fr, Tone::Human) => {
            "Veux-tu preparer le prompt cible pour ton assistant IA et verifier la preuve ici pour viser le Label AssertLedger ? [o/N] "
        }
        (Lang::Fr, Tone::Dev) => {
            "Generer le prompt cible ('assertledger prompt') et verifier la preuve maintenant ? [o/N] "
        }
        (Lang::En, Tone::Human) => {
            "Want to copy the focused prompt for your AI assistant and verify the proof right here for the AssertLedger Label? [y/N] "
        }
        (Lang::En, Tone::Dev) => {
            "Generate the focused prompt ('assertledger prompt') and verify proof now? [y/N] "
        }
    };
    if !prompt_yes_no(launch_prompt, stdin, stdout) {
        return;
    }

    let project_name = ctx
        .root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repository");
    let full_prompt = unix_cli::build_surgical_prompt(
        project_name,
        ctx.frameworks,
        ctx.initial_test_file_count,
        ctx.has_git,
        ctx.campaign_file,
        ctx.initial_hygiene,
        PromptFocus::Proof,
        ctx.lang,
    );
    let mut next_wait = run_unix_prompt_handoff(
        &full_prompt,
        ctx.allow_external_exec,
        ctx.lang,
        ctx.style,
        stdin,
        stdout,
    );

    loop {
        match next_wait {
            ProofWaitChoice::Skip => break,
            ProofWaitChoice::WatchLive => {
                let watch_timeout = if ctx.allow_external_exec {
                    None
                } else {
                    Some(Duration::from_millis(10))
                };
                match unix_cli::watch_for_verified_proof(
                    ctx.root,
                    Duration::from_secs(2),
                    watch_timeout,
                    !ctx.allow_external_exec,
                    false,
                    ctx.lang,
                    ctx.style,
                    stdout,
                ) {
                    Ok(WatchOutcome::Verified { .. }) => {
                        if let Ok(after_scan) = inspect_repository_universal(
                            ctx.root,
                            &RepositoryScanOptions::default(),
                        ) {
                            state.has_framework_now =
                                !after_scan.detected_test_frameworks.is_empty();
                            state.has_tests_now = after_scan.test_file_count > 0;
                        }
                        state.has_valid_proof_now = true;
                        state.refreshed_proof_failed = Some(false);
                        break;
                    }
                    Ok(WatchOutcome::TimedOut { .. }) => {}
                    Err(err) => {
                        let _ = writeln!(
                            stdout,
                            "  {} {}",
                            ctx.style.bold_red("✗"),
                            ctx.style.red(&err)
                        );
                    }
                }
            }
            ProofWaitChoice::VerifyNow => {
                if run_stage2_verify_now(ctx, state, stdout) {
                    break;
                }
            }
        }

        match prompt_post_check_next(ctx.lang, ctx.style, stdin, stdout) {
            PostCheckAction::VerifyAgain => next_wait = ProofWaitChoice::VerifyNow,
            PostCheckAction::WatchLive => next_wait = ProofWaitChoice::WatchLive,
            PostCheckAction::ConfigureSetupNow => {
                state.force_setup_stage = true;
                break;
            }
            PostCheckAction::Finish => break,
        }
    }
}

fn render_stage3_setup_preview(
    lang: Lang,
    style: Style,
    desired_gate: bool,
    stdout: &mut impl Write,
) {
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
}

fn render_stage3_partial_gate_notice(
    lang: Lang,
    style: Style,
    skipped_git_hook: bool,
    stdout: &mut impl Write,
) {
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
}

fn render_stage3_next_proof_prompt(
    ctx: &InteractiveProgressionContext<'_>,
    actions_len: usize,
    updated: &MaturityAssessment,
    stdout: &mut impl Write,
) {
    let style = ctx.style;
    let ai_prompt = build_ai_assistant_prompt(ctx.initial_hygiene, ctx.lang);
    match ctx.lang {
        Lang::Fr => {
            let _ = writeln!(
                stdout,
                "{} C'est configure sur ton repo ({actions_len} fichiers) ! Note : {}/{} ({} %).",
                style.bold_green("[OK]"),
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
                "{} Setup applied ({actions_len} files)! Score: {}/{} ({}%).",
                style.bold_green("[OK]"),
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

fn render_stage3_applied_outcome(
    ctx: &InteractiveProgressionContext<'_>,
    state: &ProgressionState,
    applied: &PlugResult,
    stdout: &mut impl Write,
) {
    let style = ctx.style;
    let updated = MaturityAssessment::compute(
        state.has_framework_now,
        state.has_tests_now,
        true,
        state.has_valid_proof_now,
        state.gate_enabled_now,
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

    if state.has_valid_proof_now && state.gate_enabled_now {
        let (headline, detail) = match ctx.lang {
            Lang::Fr => (
                "C'est configure ! Ton projet est labellise AssertLedger (5/5).",
                "Tu n'as plus rien a faire : tes assistants et hooks maintiennent automatiquement le label sur tes prochains commits.",
            ),
            Lang::En => (
                "All set! Your repository is AssertLedger Labeled (5/5).",
                "Nothing else to do: your assistants and hooks now automatically maintain the label on future commits.",
            ),
        };
        let _ = writeln!(
            stdout,
            "{} {}",
            style.bold_green("★"),
            style.bold_green(headline)
        );
        let _ = writeln!(stdout, "  {}", style.green(detail));
        return;
    }

    if state.has_valid_proof_now && !state.gate_enabled_now {
        let skipped_git_hook = applied.actions.iter().any(|a| {
            a.kind == "git-pre-push-hook" && a.action.eq_ignore_ascii_case("SKIP_EXISTING")
        });
        render_stage3_partial_gate_notice(ctx.lang, style, skipped_git_hook, stdout);
        return;
    }

    render_stage3_next_proof_prompt(ctx, applied.actions.len(), &updated, stdout);
}

fn run_stage3_maintain_setup(
    ctx: &InteractiveProgressionContext<'_>,
    state: &mut ProgressionState,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) {
    let needs_maintain_setup = state.force_setup_stage
        || (!ctx.already_wrote && ctx.pending_plug > 0)
        || (state.has_valid_proof_now && !state.gate_enabled_now && !ctx.already_gated);
    if !needs_maintain_setup {
        return;
    }

    let desired_gate = state.has_valid_proof_now || ctx.effective_gate_request;
    let confirmed_setup = if state.force_setup_stage {
        true
    } else {
        let _ = writeln!(stdout);
        let maintain_prompt = match (ctx.lang, state.has_valid_proof_now) {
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
    if !confirmed_setup {
        return;
    }

    render_stage3_setup_preview(ctx.lang, ctx.style, desired_gate, stdout);
    let selected_harnesses =
        prompt_target_setup_harnesses(ctx.root, ctx.lang, ctx.style, stdin, stdout);
    match plug_repository_for_harnesses(ctx.root, &selected_harnesses, true, desired_gate) {
        Ok(applied) if applied.status != "CONFLICT" => {
            state.gate_enabled_now = applied.gate && read_plug_gate_status(ctx.root);
            render_stage3_applied_outcome(ctx, state, &applied, stdout);
        }
        Ok(_) | Err(_) => {
            let msg = match ctx.lang {
                Lang::Fr => "Installation ignoree (conflit detecte — aucun fichier ecrase).",
                Lang::En => "Installation skipped (conflict detected — no files overwritten).",
            };
            let _ = writeln!(stdout, "{} {}", ctx.style.bold_yellow("[INFO]"), msg);
        }
    }
}

pub(super) fn run_interactive_progression(
    ctx: &InteractiveProgressionContext<'_>,
    stdin: &mut impl BufRead,
    stdout: &mut impl Write,
) -> Option<bool> {
    let mut state = ProgressionState {
        has_valid_proof_now: ctx.maturity.has_valid_proof,
        gate_enabled_now: ctx.maturity.gate_enabled,
        has_framework_now: ctx.maturity.has_framework,
        has_tests_now: ctx.maturity.has_tests,
        refreshed_proof_failed: None,
        force_setup_stage: false,
    };

    run_stage1_config_update(ctx, stdin, stdout);
    run_stage2_proof_handoff(ctx, &mut state, stdin, stdout);
    run_stage3_maintain_setup(ctx, &mut state, stdin, stdout);

    state.refreshed_proof_failed
}
