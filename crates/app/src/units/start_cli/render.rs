use std::io::Write;
use std::path::Path;

use assertledger_engine::plug::PlugResult;
use assertledger_engine::scan::{LanguageStat, SkippedEntry, TestHygieneSummary};

use crate::units::brief::{self, Lang};
use crate::units::engine_cli::ExistingConfigStatus;
use crate::units::prefs::Tone;
use crate::units::tty::Style;

use super::matrix::render_three_worlds_matrix;
use super::{
    DiscoveredCampaign, MaturityAssessment, ProofStepResult, RecommendedAction,
    count_pending_plug_changes, format_list, format_repo_arg,
};

pub(super) struct StartRenderContext<'a> {
    pub(super) lang: Lang,
    pub(super) tone: Tone,
    pub(super) style: Style,
    pub(super) root: &'a Path,
    pub(super) repo_display: &'a str,
    pub(super) file_count: u64,
    pub(super) source_file_count: u64,
    pub(super) test_file_count: u64,
    pub(super) languages: &'a [LanguageStat],
    pub(super) frameworks: &'a [String],
    pub(super) has_git: bool,
    pub(super) skipped_symlinks: &'a [String],
    pub(super) unreadable_paths: &'a [SkippedEntry],
    pub(super) truncated: bool,
    pub(super) test_hygiene: &'a TestHygieneSummary,
    pub(super) campaign_file: Option<&'a DiscoveredCampaign>,
    pub(super) existing_config_status: Option<&'a ExistingConfigStatus>,
    pub(super) inspection_error: Option<&'a str>,
    pub(super) maturity: &'a MaturityAssessment,
    pub(super) plug: &'a PlugResult,
    pub(super) proof: &'a ProofStepResult,
    pub(super) report_path: Option<&'a Path>,
    pub(super) browser_opened: bool,
    pub(super) report_error: Option<&'a str>,
    pub(super) recommended: &'a [RecommendedAction],
}

fn check_mark(ok: bool, style: Style) -> String {
    if ok {
        style.bold_green("✓")
    } else {
        style.dim("○")
    }
}

fn format_top_languages(languages: &[LanguageStat]) -> String {
    languages
        .iter()
        .take(3)
        .map(|l| l.name.clone())
        .collect::<Vec<_>>()
        .join(", ")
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
        let head = items.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
        format!("{head} (+{})", total - 3)
    };
    Some((total, preview))
}

pub(super) fn format_hygiene_breakdown(hygiene: &TestHygieneSummary, lang: Lang) -> String {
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

pub(super) fn build_ai_assistant_prompt(hygiene: &TestHygieneSummary, lang: Lang) -> String {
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

fn render_header_panel(out: &mut impl Write, ctx: &StartRenderContext<'_>) {
    let style = ctx.style;
    let project_name = ctx
        .root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repository");
    let title = format!(
        "AssertLedger {}",
        assertledger_version::ASSERTLEDGER_VERSION
    );
    let bar = style.progress_bar(ctx.maturity.score, ctx.maturity.max_score, 10);

    let (score_label, pct_text) = match (ctx.tone, ctx.lang) {
        (Tone::Human, Lang::Fr) => (
            "Label AssertLedger  ",
            format!("({} %)", ctx.maturity.percent),
        ),
        (Tone::Human, Lang::En) => (
            "AssertLedger Label  ",
            format!("({}%)", ctx.maturity.percent),
        ),
        (Tone::Dev, Lang::Fr) => (
            "Score de maturite   ",
            format!("({} %)", ctx.maturity.percent),
        ),
        (Tone::Dev, Lang::En) => (
            "Maturity score      ",
            format!("({}%)", ctx.maturity.percent),
        ),
    };
    let score_line = format!(
        "{score_label}{bar}  {}  {}",
        style.bold(&format!(
            "{}/{}",
            ctx.maturity.score, ctx.maturity.max_score
        )),
        style.dim(&pct_text)
    );

    let status_line = match (ctx.tone, ctx.lang) {
        (Tone::Human, Lang::Fr) => {
            let status = if ctx.maturity.has_valid_proof && ctx.maturity.gate_enabled {
                style.bold_green("★ Projet labellise AssertLedger (gate actif)")
            } else if ctx.maturity.gate_enabled {
                style.bold_green("Protection continue active (gate)")
            } else if ctx.maturity.is_plugged {
                style.yellow("Surveillance douce (non bloquante)")
            } else {
                style.dim("Pas encore installee")
            };
            format!("Protection          {status}")
        }
        (Tone::Human, Lang::En) => {
            let status = if ctx.maturity.has_valid_proof && ctx.maturity.gate_enabled {
                style.bold_green("★ AssertLedger Labeled (gate active)")
            } else if ctx.maturity.gate_enabled {
                style.bold_green("Continuous protection active (gate)")
            } else if ctx.maturity.is_plugged {
                style.yellow("Gentle check (non-blocking)")
            } else {
                style.dim("Not installed yet")
            };
            format!("Protection          {status}")
        }
        (Tone::Dev, Lang::Fr) => {
            let status = if ctx.maturity.gate_enabled {
                style.bold_green("Gate bloquant (--strict)")
            } else if ctx.maturity.is_plugged {
                style.yellow("Consultatif (non bloquant)")
            } else {
                style.dim("Non branche")
            };
            format!("Mode hooks          {status}")
        }
        (Tone::Dev, Lang::En) => {
            let status = if ctx.maturity.gate_enabled {
                style.bold_green("Blocking gate (--strict)")
            } else if ctx.maturity.is_plugged {
                style.yellow("Advisory (non-blocking)")
            } else {
                style.dim("Not plugged yet")
            };
            format!("Hook mode           {status}")
        }
    };

    let _ = writeln!(
        out,
        "{}",
        style.panel_box(&title, project_name, &[score_line, status_line], 68)
    );
    let _ = writeln!(out);
}

fn render_step1_inspection(out: &mut impl Write, ctx: &StartRenderContext<'_>) {
    let style = ctx.style;
    let heading = match (ctx.tone, ctx.lang) {
        (Tone::Human, Lang::Fr) => "Bilan de ton projet",
        (Tone::Human, Lang::En) => "Project checkup",
        (Tone::Dev, Lang::Fr) => "Doctor & Modernisation",
        (Tone::Dev, Lang::En) => "Doctor & Modernization",
    };
    let _ = writeln!(out, "{} {}", style.bold_cyan("[1/3]"), style.bold(heading));

    if let Some(err) = ctx.inspection_error {
        let readable = brief::translate_reason_code(err, ctx.lang);
        let msg = match (ctx.tone, ctx.lang) {
            (Tone::Human, Lang::Fr) => format!("Je n'ai pas pu lire ce dossier : {readable}"),
            (Tone::Human, Lang::En) => format!("Could not inspect this folder: {readable}"),
            (Tone::Dev, Lang::Fr) => format!("Inspection du depot impossible : {readable}"),
            (Tone::Dev, Lang::En) => format!("Repository inspection failed: {readable}"),
        };
        let _ = writeln!(out, "  {} {}", style.bold_red("✗"), style.red(&msg));
        return;
    }

    let lang_prefix = format_top_languages(ctx.languages);
    let trunc_note = if ctx.truncated { "+" } else { "" };
    let (label, empty_fw, detail) = match (ctx.tone, ctx.lang) {
        (Tone::Human, Lang::Fr) => (
            "Tes tests",
            "aucun outil de test detecte",
            if lang_prefix.is_empty() {
                format!(
                    "({} fichiers de test sur {}{trunc_note} fichiers, {} code)",
                    ctx.test_file_count, ctx.file_count, ctx.source_file_count
                )
            } else {
                format!(
                    "({lang_prefix} · {} tests sur {}{trunc_note} fichiers)",
                    ctx.test_file_count, ctx.file_count
                )
            },
        ),
        (Tone::Human, Lang::En) => (
            "Your tests",
            "no test runner detected",
            if lang_prefix.is_empty() {
                format!(
                    "({} test files out of {}{trunc_note} files, {} source)",
                    ctx.test_file_count, ctx.file_count, ctx.source_file_count
                )
            } else {
                format!(
                    "({lang_prefix} · {} tests out of {}{trunc_note} files)",
                    ctx.test_file_count, ctx.file_count
                )
            },
        ),
        (Tone::Dev, Lang::Fr) => (
            "Framework de test",
            "aucun detecte",
            if lang_prefix.is_empty() {
                format!(
                    "({}{trunc_note} fichiers : {} code, {} tests)",
                    ctx.file_count, ctx.source_file_count, ctx.test_file_count
                )
            } else {
                format!(
                    "({lang_prefix} · {}{trunc_note} fichiers : {} code, {} tests)",
                    ctx.file_count, ctx.source_file_count, ctx.test_file_count
                )
            },
        ),
        (Tone::Dev, Lang::En) => (
            "Test framework",
            "none detected",
            if lang_prefix.is_empty() {
                format!(
                    "({}{trunc_note} files: {} source, {} tests)",
                    ctx.file_count, ctx.source_file_count, ctx.test_file_count
                )
            } else {
                format!(
                    "({lang_prefix} · {}{trunc_note} files: {} source, {} tests)",
                    ctx.file_count, ctx.source_file_count, ctx.test_file_count
                )
            },
        ),
    };
    let _ = writeln!(
        out,
        "  {} {:<22} {} {}",
        check_mark(ctx.maturity.has_framework, style),
        label,
        format_list(ctx.frameworks, empty_fw),
        style.dim(&detail)
    );

    render_step1_hygiene(out, ctx);

    if let Some((total, preview)) =
        format_skipped_preview(ctx.skipped_symlinks, ctx.unreadable_paths)
    {
        let (skip_label, skip_detail) = match (ctx.tone, ctx.lang) {
            (Tone::Human, Lang::Fr) => {
                ("Elements ignores", format!("{total} entree(s) : {preview}"))
            }
            (Tone::Human, Lang::En) => {
                ("Skipped entries", format!("{total} entry(ies): {preview}"))
            }
            (Tone::Dev, Lang::Fr) => ("Chemins ignores", format!("{total} entree(s) : {preview}")),
            (Tone::Dev, Lang::En) => ("Skipped paths", format!("{total} entry(ies): {preview}")),
        };
        let _ = writeln!(
            out,
            "  {} {:<22} {}",
            style.bold_yellow("!"),
            skip_label,
            style.yellow(&skip_detail)
        );
    }
}

fn render_step1_hygiene(out: &mut impl Write, ctx: &StartRenderContext<'_>) {
    let style = ctx.style;
    let hygiene = ctx.test_hygiene;
    match ctx.tone {
        Tone::Dev => {
            if hygiene.total_findings() == 0 {
                return;
            }
            let breakdown = format_hygiene_breakdown(hygiene, ctx.lang);
            let sample = hygiene
                .sample_findings
                .first()
                .map(|f| match ctx.lang {
                    Lang::Fr => format!(" (ex. {}:{})", f.path, f.line),
                    Lang::En => format!(" (e.g. {}:{})", f.path, f.line),
                })
                .unwrap_or_default();
            let heading = match ctx.lang {
                Lang::Fr => "Hygiene des tests",
                Lang::En => "Test hygiene",
            };
            let _ = writeln!(
                out,
                "  {} {:<22} {}",
                style.bold_yellow("!"),
                heading,
                style.yellow(&format!("{breakdown}{sample}"))
            );
        }
        Tone::Human => {
            let hygiene_plus = if hygiene.budget_reached { "+" } else { "" };
            if hygiene.total_findings() > 0 {
                let breakdown = format_hygiene_breakdown(hygiene, ctx.lang);
                let (heading, scanned_note) = match ctx.lang {
                    Lang::Fr => (
                        "Points a renforcer",
                        format!(
                            "({}{hygiene_plus} fichiers inspectes)",
                            hygiene.scanned_test_files
                        ),
                    ),
                    Lang::En => (
                        "Things to strengthen",
                        format!(
                            "({}{hygiene_plus} files scanned)",
                            hygiene.scanned_test_files
                        ),
                    ),
                };
                let _ = writeln!(
                    out,
                    "  {} {:<22} {} {}",
                    style.bold_yellow("!"),
                    heading,
                    style.yellow(&breakdown),
                    style.dim(&scanned_note)
                );
                for finding in hygiene.sample_findings.iter().take(3) {
                    let _ = writeln!(
                        out,
                        "      {} {}:{} — {}",
                        style.dim("·"),
                        finding.path,
                        finding.line,
                        style.dim(&finding.snippet)
                    );
                }
            } else if hygiene.scanned_test_files > 0 {
                let (heading, detail) = match ctx.lang {
                    Lang::Fr => (
                        "Hygiene des tests",
                        format!(
                            "aucun test desactive ni verification triviale repere ({}{hygiene_plus} fichiers inspectes)",
                            hygiene.scanned_test_files
                        ),
                    ),
                    Lang::En => (
                        "Test hygiene",
                        format!(
                            "no skipped tests or trivial assertions spotted ({}{hygiene_plus} files scanned)",
                            hygiene.scanned_test_files
                        ),
                    ),
                };
                let _ = writeln!(
                    out,
                    "  {} {:<22} {}",
                    style.bold_green("✓"),
                    heading,
                    style.dim(&detail)
                );
            }
        }
    }
}

fn render_step1_git_hook_and_config(out: &mut impl Write, ctx: &StartRenderContext<'_>) {
    let style = ctx.style;
    if ctx
        .plug
        .actions
        .iter()
        .any(|a| a.kind == "git-pre-push-hook" && a.action.eq_ignore_ascii_case("SKIP_EXISTING"))
    {
        let (hook_heading, hook_note) = match (ctx.tone, ctx.lang) {
            (Tone::Human, Lang::Fr) => (
                "Ton hook Git",
                "deja present et laisse intact (rien d'ecrase)",
            ),
            (Tone::Human, Lang::En) => ("Your Git hook", "already present and left untouched"),
            (Tone::Dev, Lang::Fr) => (
                "Hook Git pre-push",
                "deja present (conserve intact — ajoutez 'assertledger hook git' dans votre hook si souhaite)",
            ),
            (Tone::Dev, Lang::En) => (
                "Git pre-push hook",
                "already present (kept untouched — add 'assertledger hook git' to your hook manager if desired)",
            ),
        };
        let _ = writeln!(
            out,
            "  {} {:<22} {}",
            style.bold_yellow("!"),
            hook_heading,
            style.yellow(hook_note)
        );
    }

    if let Some(ExistingConfigStatus::Outdated {
        reason_code, diff, ..
    }) = ctx.existing_config_status
    {
        let target_file = if reason_code == "CONFIG_CONFLICT" {
            "assertledger.config.json"
        } else {
            "assertledger.lock.json"
        };
        let preview = diff.first().map(|d| format!(" ({d})")).unwrap_or_default();
        let (cfg_heading, cfg_note) = match ctx.lang {
            Lang::Fr => (
                "Configuration locale",
                format!("{target_file} n'est plus a jour{preview}"),
            ),
            Lang::En => (
                "Local configuration",
                format!("{target_file} is out of date{preview}"),
            ),
        };
        let _ = writeln!(
            out,
            "  {} {:<22} {}",
            style.bold_yellow("!"),
            cfg_heading,
            style.yellow(&cfg_note)
        );
    }
}

fn render_step1_plug_and_config(out: &mut impl Write, ctx: &StartRenderContext<'_>) {
    let style = ctx.style;
    let pending = count_pending_plug_changes(ctx.plug);
    let repo_arg = format_repo_arg(ctx.repo_display);
    let heading = match (ctx.tone, ctx.lang) {
        (Tone::Human, Lang::Fr) => "Assistants IA",
        (Tone::Human, Lang::En) => "AI assistants",
        (Tone::Dev, Lang::Fr) => "Assistants & hooks",
        (Tone::Dev, Lang::En) => "Assistants & hooks",
    };
    let empty_harness = match ctx.lang {
        Lang::Fr => "skill universel",
        Lang::En => "universal skill",
    };

    if ctx.inspection_error.is_some() {
        let msg = match (ctx.tone, ctx.lang) {
            (Tone::Human, Lang::Fr) => "installation mise en pause tant que la lecture echoue",
            (Tone::Human, Lang::En) => "paused setup until inspection succeeds",
            (Tone::Dev, Lang::Fr) => "ecriture ignoree tant que l'inspection echoue",
            (Tone::Dev, Lang::En) => "skipped writing integrations while inspection is failing",
        };
        let _ = writeln!(
            out,
            "  {} {:<22} {}",
            style.bold_red("✗"),
            heading,
            style.red(msg)
        );
    } else if ctx.plug.status == "CONFLICT" {
        let msg = match (ctx.tone, ctx.lang) {
            (Tone::Human, Lang::Fr) => format!(
                "conflit sur {} (rien n'a ete ecrase)",
                ctx.plug.conflicts.join(", ")
            ),
            (Tone::Dev, Lang::Fr) => format!(
                "conflit sur {} (aucun fichier ecrase)",
                ctx.plug.conflicts.join(", ")
            ),
            (_, Lang::En) => format!(
                "conflict on {} (no files overwritten)",
                ctx.plug.conflicts.join(", ")
            ),
        };
        let _ = writeln!(
            out,
            "  {} {:<22} {}",
            style.bold_red("✗"),
            heading,
            style.red(&msg)
        );
    } else if ctx.plug.mode == "write" {
        let note = match (ctx.tone, ctx.lang) {
            (Tone::Human, Lang::Fr) => format!(
                "(installe : {} fichiers, reversible via 'assertledger unplug {repo_arg} --write')",
                ctx.plug.actions.len()
            ),
            (Tone::Human, Lang::En) => format!(
                "(installed: {} files, reversible via 'assertledger unplug {repo_arg} --write')",
                ctx.plug.actions.len()
            ),
            (Tone::Dev, Lang::Fr) => format!(
                "(branche : {} fichiers, reversible via 'assertledger unplug {repo_arg} --write')",
                ctx.plug.actions.len()
            ),
            (Tone::Dev, Lang::En) => format!(
                "(plugged: {} files, reversible via 'assertledger unplug {repo_arg} --write')",
                ctx.plug.actions.len()
            ),
        };
        let _ = writeln!(
            out,
            "  {} {:<22} {} {}",
            style.bold_green("✓"),
            heading,
            format_list(&ctx.plug.harnesses, empty_harness),
            style.dim(&note)
        );
    } else if pending == 0 {
        let note = match (ctx.tone, ctx.lang) {
            (Tone::Human, Lang::Fr) => {
                format!("(deja installe : {} fichiers)", ctx.plug.actions.len())
            }
            (Tone::Human, Lang::En) => {
                format!("(already installed: {} files)", ctx.plug.actions.len())
            }
            (Tone::Dev, Lang::Fr) => format!("(deja a jour : {} fichiers)", ctx.plug.actions.len()),
            (Tone::Dev, Lang::En) => format!("(up to date: {} files)", ctx.plug.actions.len()),
        };
        let _ = writeln!(
            out,
            "  {} {:<22} {} {}",
            style.bold_green("✓"),
            heading,
            format_list(&ctx.plug.harnesses, empty_harness),
            style.dim(&note)
        );
    } else {
        let note = match (ctx.tone, ctx.lang) {
            (Tone::Human, Lang::Fr) => format!("(pret a installer : {pending} fichier(s))"),
            (Tone::Human, Lang::En) => format!("(ready to install: {pending} file(s))"),
            (Tone::Dev, Lang::Fr) => format!("({pending} fichier(s) prets a brancher)"),
            (Tone::Dev, Lang::En) => format!("({pending} file(s) ready to configure)"),
        };
        let _ = writeln!(
            out,
            "  {} {:<22} {} {}",
            style.dim("○"),
            heading,
            format_list(&ctx.plug.harnesses, empty_harness),
            style.yellow(&note)
        );
    }

    render_step1_git_hook_and_config(out, ctx);
}

fn format_step1_proof_label(ctx: &StartRenderContext<'_>) -> String {
    let style = ctx.style;
    match (ctx.proof, ctx.tone, ctx.lang) {
        (
            ProofStepResult::ReplayedExisting {
                label,
                valid: true,
                decision_verified: true,
                ..
            },
            Tone::Human,
            Lang::Fr,
        ) => format!("{label} {}", style.bold_green("(verifiee et intacte)")),
        (
            ProofStepResult::ReplayedExisting {
                label,
                valid: true,
                decision_verified: true,
                ..
            },
            Tone::Human,
            Lang::En,
        ) => format!("{label} {}", style.bold_green("(verified and intact)")),
        (
            ProofStepResult::ReplayedExisting {
                label,
                valid: true,
                decision_verified: true,
                ..
            },
            Tone::Dev,
            Lang::Fr,
        ) => format!("{label} {}", style.bold_green("(sceau SHA-256 intact)")),
        (
            ProofStepResult::ReplayedExisting {
                label,
                valid: true,
                decision_verified: true,
                ..
            },
            Tone::Dev,
            Lang::En,
        ) => format!("{label} {}", style.bold_green("(SHA-256 seal intact)")),
        (ProofStepResult::ReplayedExisting { label, .. }, Tone::Human, Lang::Fr) => {
            format!(
                "{label} {}",
                style.bold_red("(preuve invalide ou modifiee)")
            )
        }
        (ProofStepResult::ReplayedExisting { label, .. }, Tone::Human, Lang::En) => {
            format!("{label} {}", style.bold_red("(invalid or modified proof)"))
        }
        (ProofStepResult::ReplayedExisting { label, .. }, Tone::Dev, Lang::Fr) => {
            format!("{label} {}", style.bold_red("(preuve invalide ou alteree)"))
        }
        (ProofStepResult::ReplayedExisting { label, .. }, Tone::Dev, Lang::En) => {
            format!("{label} {}", style.bold_red("(invalid or tampered proof)"))
        }
        (ProofStepResult::RanFixtureDemo { valid: true, .. }, Tone::Human, Lang::Fr) => {
            style.bold_green("demo validee (exemple integre execute en local)")
        }
        (ProofStepResult::RanFixtureDemo { valid: true, .. }, Tone::Human, Lang::En) => {
            style.bold_green("demo passed (built-in example run locally)")
        }
        (ProofStepResult::RanFixtureDemo { valid: true, .. }, Tone::Dev, Lang::Fr) => {
            style.bold_green("demo 3 mondes validee (exemple embarque, UNSANDBOXED)")
        }
        (ProofStepResult::RanFixtureDemo { valid: true, .. }, Tone::Dev, Lang::En) => {
            style.bold_green("3-world fixture verified (shipped fixture, UNSANDBOXED)")
        }
        (ProofStepResult::RanFixtureDemo { valid: false, .. }, Tone::Human, Lang::Fr) => {
            style.bold_red("demo echouee")
        }
        (ProofStepResult::RanFixtureDemo { valid: false, .. }, Tone::Human, Lang::En) => {
            style.bold_red("demo failed")
        }
        (ProofStepResult::RanFixtureDemo { valid: false, .. }, Tone::Dev, Lang::Fr) => {
            style.bold_red("demo 3 mondes echouee")
        }
        (ProofStepResult::RanFixtureDemo { valid: false, .. }, Tone::Dev, Lang::En) => {
            style.bold_red("3-world fixture failed")
        }
        (ProofStepResult::OptInNeeded, Tone::Human, Lang::Fr) => {
            style.yellow("pas encore de preuve validee sur ce projet")
        }
        (ProofStepResult::OptInNeeded, Tone::Human, Lang::En) => {
            style.yellow("no verified proof recorded for this project yet")
        }
        (ProofStepResult::OptInNeeded, Tone::Dev, Lang::Fr) => {
            style.yellow("aucune preuve encore enregistree sur ce projet")
        }
        (ProofStepResult::OptInNeeded, Tone::Dev, Lang::En) => {
            style.yellow("no proof manifest recorded yet in this repository")
        }
        (ProofStepResult::Error(err), _, _) => style.bold_red(err),
    }
}

fn render_step1_proof_and_gate(out: &mut impl Write, ctx: &StartRenderContext<'_>) {
    let style = ctx.style;
    let proof_heading = match (ctx.tone, ctx.lang) {
        (Tone::Human, Lang::Fr) => "Preuve du projet",
        (Tone::Human, Lang::En) => "Project proof",
        (Tone::Dev, Lang::Fr) => "Preuve cryptographique",
        (Tone::Dev, Lang::En) => "Cryptographic proof",
    };
    let _ = writeln!(
        out,
        "  {} {:<22} {}",
        check_mark(ctx.maturity.has_valid_proof, style),
        proof_heading,
        format_step1_proof_label(ctx)
    );

    let (gate_heading, gate_detail) = match (ctx.tone, ctx.lang, ctx.maturity.gate_enabled) {
        (Tone::Human, Lang::Fr, true) => (
            "Protection continue",
            style.bold_green("active (verifie tes prochains commits)"),
        ),
        (Tone::Human, Lang::Fr, false) => (
            "Protection continue",
            style.dim("desactivee (s'active apres ta preuve pour passer a 5/5)"),
        ),
        (Tone::Human, Lang::En, true) => (
            "Continuous gate",
            style.bold_green("active (protects your upcoming commits)"),
        ),
        (Tone::Human, Lang::En, false) => (
            "Continuous gate",
            style.dim("inactive (turn on after your proof to hit 5/5)"),
        ),
        (Tone::Dev, Lang::Fr, true) => (
            "Gate bloquant (hooks)",
            style.bold_green("actif (bloque si preuve absente ou alteree)"),
        ),
        (Tone::Dev, Lang::Fr, false) => (
            "Gate bloquant (hooks)",
            style.dim("inactif (activez-le apres votre passe de verification)"),
        ),
        (Tone::Dev, Lang::En, true) => (
            "Blocking hook gate",
            style.bold_green("enabled (blocks on missing or tampered proof)"),
        ),
        (Tone::Dev, Lang::En, false) => (
            "Blocking hook gate",
            style.dim("inactive (enable after your verification pass)"),
        ),
    };
    let _ = writeln!(
        out,
        "  {} {:<22} {}",
        check_mark(ctx.maturity.gate_enabled, style),
        gate_heading,
        gate_detail
    );
    let _ = writeln!(out);
}

fn render_step2_replayed_existing(
    out: &mut impl Write,
    ctx: &StartRenderContext<'_>,
    label: &str,
    valid: bool,
    manifest: &serde_json::Value,
    brief_summary: &str,
) {
    let style = ctx.style;
    let heading = match (ctx.tone, ctx.lang) {
        (Tone::Human, Lang::Fr) => "Resultat de ta preuve (3 mondes)",
        (Tone::Human, Lang::En) => "Your proof result (3 worlds)",
        (Tone::Dev, Lang::Fr) => "Matrice des 3 mondes",
        (Tone::Dev, Lang::En) => "3-Worlds Matrix",
    };
    let _ = writeln!(
        out,
        "{} {} {}",
        style.bold_cyan("[2/3]"),
        style.bold(heading),
        style.dim(&format!("({label})"))
    );
    let matrix = render_three_worlds_matrix(manifest, ctx.lang, style);
    if !matrix.is_empty() {
        for line in matrix {
            let _ = writeln!(out, "{line}");
        }
        let (glyph, msg) = match (valid, ctx.tone, ctx.lang) {
            (true, Tone::Human, Lang::Fr) => (
                style.bold_green("✓"),
                style.green("Preuve intacte — aucune modification detectee"),
            ),
            (true, Tone::Human, Lang::En) => (
                style.bold_green("✓"),
                style.green("Proof intact — zero tampering detected"),
            ),
            (true, Tone::Dev, Lang::Fr) => (
                style.bold_green("✓"),
                style.green("Sceau cryptographique verifie — aucune alteration"),
            ),
            (true, Tone::Dev, Lang::En) => (
                style.bold_green("✓"),
                style.green("Cryptographic seal verified — zero tampering"),
            ),
            (false, Tone::Human, Lang::Fr) => {
                (style.bold_red("✗"), style.red("Preuve invalide ou alteree"))
            }
            (false, Tone::Human, Lang::En) => {
                (style.bold_red("✗"), style.red("Invalid or tampered proof"))
            }
            (false, Tone::Dev, Lang::Fr) => (
                style.bold_red("✗"),
                style.red("Sceau cryptographique brise ou preuve invalide"),
            ),
            (false, Tone::Dev, Lang::En) => (
                style.bold_red("✗"),
                style.red("Cryptographic seal broken or invalid manifest"),
            ),
        };
        let _ = writeln!(out, "  {glyph} {msg}");
    } else {
        for line in brief_summary.lines() {
            let _ = writeln!(out, "  {line}");
        }
    }
}

fn render_step2_replayed_or_demo(
    out: &mut impl Write,
    ctx: &StartRenderContext<'_>,
    ai_prompt: &str,
) {
    let style = ctx.style;
    match ctx.proof {
        ProofStepResult::ReplayedExisting {
            label,
            valid,
            manifest,
            brief_summary,
            ..
        } => render_step2_replayed_existing(out, ctx, label, *valid, manifest, brief_summary),
        ProofStepResult::RanFixtureDemo {
            manifest,
            brief_summary,
            ..
        } => {
            let (heading, subtitle) = match (ctx.tone, ctx.lang) {
                (Tone::Human, Lang::Fr) => (
                    "Demo des 3 mondes",
                    "(exemple integre execute en local — UNSANDBOXED)",
                ),
                (Tone::Human, Lang::En) => (
                    "3-Worlds Demo",
                    "(built-in example run locally — UNSANDBOXED)",
                ),
                (Tone::Dev, Lang::Fr) => (
                    "Matrice des 3 mondes",
                    "(exemple embarque local — UNSANDBOXED)",
                ),
                (Tone::Dev, Lang::En) => (
                    "3-Worlds Matrix",
                    "(shipped fixture executed locally — UNSANDBOXED)",
                ),
            };
            let _ = writeln!(
                out,
                "{} {} {}",
                style.bold_cyan("[2/3]"),
                style.bold(heading),
                style.yellow(subtitle)
            );
            let matrix = render_three_worlds_matrix(manifest, ctx.lang, style);
            if !matrix.is_empty() {
                for line in matrix {
                    let _ = writeln!(out, "{line}");
                }
            } else {
                for line in brief_summary.lines() {
                    let _ = writeln!(out, "  {line}");
                }
            }
            if ctx.tone == Tone::Human {
                let hint = match ctx.lang {
                    Lang::Fr => "Dans ton assistant IA pour prouver TON projet :",
                    Lang::En => "Paste in your AI assistant to prove YOUR project:",
                };
                let _ = writeln!(
                    out,
                    "  {} {hint} {}",
                    style.bold_cyan("→"),
                    style.dim(ai_prompt)
                );
            }
        }
        _ => {}
    }
}

fn render_step2_opt_in_body(out: &mut impl Write, ctx: &StartRenderContext<'_>, ai_prompt: &str) {
    let style = ctx.style;
    if ctx.tone == Tone::Human {
        if ctx.test_hygiene.total_findings() > 0 {
            let msg = match ctx.lang {
                Lang::Fr => format!(
                    "J'ai repere {} point(s) concret(s) a renforcer dans tes tests.",
                    ctx.test_hygiene.total_findings()
                ),
                Lang::En => format!(
                    "Spotted {} concrete thing(s) to strengthen in your tests.",
                    ctx.test_hygiene.total_findings()
                ),
            };
            let _ = writeln!(out, "  {} {msg}", style.bold_yellow("→"));
        } else if let Some(camp) = ctx.campaign_file {
            let prefix = match ctx.lang {
                Lang::Fr => "Une campagne de verification est deja prete :",
                Lang::En => "A verification campaign is already ready:",
            };
            let _ = writeln!(
                out,
                "  {} {prefix} {}",
                style.bold_cyan("→"),
                style.bold(&camp.rel_path)
            );
        } else if ctx.has_git {
            let msg = match ctx.lang {
                Lang::Fr => {
                    "Ton depot Git est pret : ton assistant IA peut prouver tes tests en 1 passe."
                }
                Lang::En => {
                    "Your Git repo is ready: your AI assistant can prove your tests in one pass."
                }
            };
            let _ = writeln!(out, "  {} {msg}", style.bold_cyan("→"));
        }
        let (paste_label, road_prefix, road_badge) = match ctx.lang {
            Lang::Fr => (
                "Phrase prete a coller dans ton assistant IA :",
                "Une fois ta preuve validee (4/5), active le gate →",
                "★ 5/5 Projet labellise AssertLedger",
            ),
            Lang::En => (
                "Copy-paste this into your AI assistant:",
                "Once your proof passes (4/5), enable the gate →",
                "★ 5/5 AssertLedger Labeled Repository",
            ),
        };
        let _ = writeln!(out, "  {} {paste_label}", style.bold_cyan("→"));
        let _ = writeln!(out, "      {}", style.cyan(ai_prompt));
        let _ = writeln!(
            out,
            "  {} {road_prefix} {}",
            style.dim("·"),
            style.bold_green(road_badge)
        );
        return;
    }

    if let Some(camp) = ctx.campaign_file {
        let prefix = match ctx.lang {
            Lang::Fr => "Campagne locale detectee :",
            Lang::En => "Local campaign detected:",
        };
        let _ = writeln!(
            out,
            "  {} {prefix} {}",
            style.bold_cyan("→"),
            style.bold(&camp.rel_path)
        );
    } else if ctx.has_git {
        let msg = match ctx.lang {
            Lang::Fr => {
                "Depot Git detecte : vous pouvez prouver un correctif recent avec 'assertledger check'."
            }
            Lang::En => {
                "Git repository detected: prove a recent bug fix with 'assertledger check'."
            }
        };
        let _ = writeln!(out, "  {} {msg}", style.bold_cyan("→"));
    }
    let (prefix, dev_prompt) = match ctx.lang {
        Lang::Fr => (
            "Dans votre assistant IA :",
            "\"Fais une passe de modernisation des tests et prouve-les avec AssertLedger\"",
        ),
        Lang::En => (
            "In your AI assistant:",
            "\"Run a test modernization pass and prove them with AssertLedger\"",
        ),
    };
    let _ = writeln!(
        out,
        "  {} {prefix} {}",
        style.bold_cyan("→"),
        style.dim(dev_prompt)
    );
}

fn render_step2_opt_in_or_error(
    out: &mut impl Write,
    ctx: &StartRenderContext<'_>,
    ai_prompt: &str,
) {
    let style = ctx.style;
    match ctx.proof {
        ProofStepResult::OptInNeeded => {
            let (heading, note) = match (ctx.tone, ctx.lang) {
                (Tone::Human, Lang::Fr) => (
                    "Objectif 5/5 — Label AssertLedger",
                    "Inspection en lecture seule : aucun code n'est execute sans ton accord.",
                ),
                (Tone::Human, Lang::En) => (
                    "Road to 5/5 — AssertLedger Label",
                    "Read-only checkup: no code runs without your explicit approval.",
                ),
                (Tone::Dev, Lang::Fr) => (
                    "Passe de verification (nouveau projet)",
                    "Aucun test n'est execute sans votre accord explicite.",
                ),
                (Tone::Dev, Lang::En) => (
                    "Verification Pass (new repository)",
                    "No test code runs without your explicit opt-in.",
                ),
            };
            let _ = writeln!(out, "{} {}", style.bold_cyan("[2/3]"), style.bold(heading));
            let _ = writeln!(out, "  {} {note}", style.dim("·"));
            render_step2_opt_in_body(out, ctx, ai_prompt);
        }
        ProofStepResult::Error(err) => {
            let (heading, detail) = match (ctx.tone, ctx.lang) {
                (Tone::Human, Lang::Fr) => (
                    "Verification du projet",
                    format!("Impossible de lire la preuve : {err}"),
                ),
                (Tone::Human, Lang::En) => (
                    "Project verification",
                    format!("Could not verify proof: {err}"),
                ),
                (Tone::Dev, Lang::Fr) => (
                    "Passe de verification",
                    format!("Verification impossible : {err}"),
                ),
                (Tone::Dev, Lang::En) => ("Verification Pass", format!("Proof step failed: {err}")),
            };
            let _ = writeln!(out, "{} {}", style.bold_cyan("[2/3]"), style.bold(heading));
            let _ = writeln!(out, "  {} {}", style.bold_red("✗"), style.red(&detail));
        }
        _ => {}
    }
}

fn render_step2_report_and_step3(out: &mut impl Write, ctx: &StartRenderContext<'_>) {
    let style = ctx.style;
    if let Some(path) = ctx.report_path {
        let (label, opened_note) = match (ctx.tone, ctx.lang, ctx.browser_opened) {
            (Tone::Human, Lang::Fr, true) => {
                ("Rapport Vue Simple :", " (ouvert dans ton navigateur)")
            }
            (Tone::Dev, Lang::Fr, true) => {
                ("Rapport Vue Simple :", " (ouvert dans votre navigateur)")
            }
            (_, Lang::Fr, false) => ("Rapport Vue Simple :", ""),
            (_, Lang::En, true) => ("Simple View report:", " (opened in your browser)"),
            (_, Lang::En, false) => ("Simple View report:", ""),
        };
        let _ = writeln!(
            out,
            "  {} {label} {}{opened_note}",
            style.bold_green("✓"),
            path.display()
        );
    }
    if let Some(err) = ctx.report_error {
        let label = match ctx.lang {
            Lang::Fr => "Rapport visuel :",
            Lang::En => "Visual report:",
        };
        let _ = writeln!(out, "  {} {label} {err}", style.yellow("!"));
    }

    let _ = writeln!(out);
    let step3_heading = match (ctx.tone, ctx.lang) {
        (Tone::Human, Lang::Fr) => "Prochaine etape",
        (Tone::Human, Lang::En) => "Next step",
        (Tone::Dev, Lang::Fr) => "Prochaine passe recommandee",
        (Tone::Dev, Lang::En) => "Recommended Next Pass",
    };
    let _ = writeln!(
        out,
        "{} {}",
        style.bold_cyan("[3/3]"),
        style.bold(step3_heading)
    );

    if ctx.recommended.is_empty() {
        if ctx.maturity.has_valid_proof
            && ctx.maturity.gate_enabled
            && ctx.inspection_error.is_none()
        {
            let (glyph, msg) = match (ctx.tone, ctx.lang) {
                (Tone::Human, Lang::Fr) => (
                    "★",
                    "Bravo ! Ton projet est labellise AssertLedger (5/5) : preuves verifiees et protection active.",
                ),
                (Tone::Human, Lang::En) => (
                    "★",
                    "Awesome! Your repository is AssertLedger Labeled (5/5): verified proof and active protection.",
                ),
                (Tone::Dev, Lang::Fr) => (
                    "✓",
                    "Projet blinde : preuve verifiee et gate bloquant actif !",
                ),
                (Tone::Dev, Lang::En) => (
                    "✓",
                    "Repository hardened: proof verified and blocking gate active!",
                ),
            };
            let _ = writeln!(
                out,
                "  {} {}",
                style.bold_green(glyph),
                style.bold_green(msg)
            );
        } else {
            let msg = match (ctx.tone, ctx.lang) {
                (Tone::Human, Lang::Fr) => {
                    "Corrige le probleme signale ci-dessus puis relance 'assertledger start'."
                }
                (Tone::Human, Lang::En) => {
                    "Fix the issue reported above and run 'assertledger start' again."
                }
                (Tone::Dev, Lang::Fr) => {
                    "Corrigez l'erreur signalee ci-dessus puis relancez 'assertledger start'."
                }
                (Tone::Dev, Lang::En) => {
                    "Fix the error reported above and re-run 'assertledger start'."
                }
            };
            let _ = writeln!(out, "  {} {}", style.bold_red("✗"), style.red(msg));
        }
        return;
    }

    for act in ctx.recommended {
        let label = match ctx.lang {
            Lang::Fr => act.label_fr.as_str(),
            Lang::En => act.label_en.as_str(),
        };
        let _ = writeln!(
            out,
            "  {} {:<34} {}",
            style.bold_cyan("→"),
            label,
            style.cyan(&act.command)
        );
    }
}

pub(super) fn render_guided_dashboard(out: &mut impl Write, ctx: &StartRenderContext<'_>) {
    let ai_prompt = build_ai_assistant_prompt(ctx.test_hygiene, ctx.lang);
    render_header_panel(out, ctx);
    render_step1_inspection(out, ctx);
    render_step1_plug_and_config(out, ctx);
    render_step1_proof_and_gate(out, ctx);
    render_step2_replayed_or_demo(out, ctx, &ai_prompt);
    render_step2_opt_in_or_error(out, ctx, &ai_prompt);
    render_step2_report_and_step3(out, ctx);
}
