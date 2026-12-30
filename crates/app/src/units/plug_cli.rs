//! CLI handler for `assertledger install` / `uninstall` (applies by default) and
//! `assertledger plug` / `unplug` (defaults to `--dry-run` preview for backward compatibility).

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use assertledger_engine::plug::{
    HarnessSelection, PlugResult, plug_repository_with_gate, unplug_repository,
};

use crate::units::brief::{self, Lang};
use crate::units::prefs;
use crate::units::tty::{self, Style};

const INSTALL_USAGE: &str = "\
Usage: assertledger install [repository] [options]
       assertledger uninstall [repository] [options]

Install (or cleanly remove) AssertLedger on a repository: native `/assertledger` slash-command
skills (Claude Code, Cursor, Antigravity, Codex, VS Code), strictly read-only MCP configs, and
hooks (advisory by default; `--gate` for blocking verification).

Applies changes immediately by default (pass `--dry-run` to preview without writing).

Options:
  --harness <target>   auto (default) | all | claude-code | cursor | codex | vscode | antigravity | git
  --all                Shorthand for `--harness all` (configure every supported assistant)
  --gate               Enable blocking hook gate (`--strict`) after your proof is verified (`install` only)
  --dry-run            Preview planned changes without modifying any files
  --json               Emit machine-readable JSON output
  --brief              Emit concise human summary
  --lang <fr|en>       Output language (defaults to saved preference / ASSERTLEDGER_LANG / LANG)
  -h, --help           Show this help message
";

const PLUG_USAGE: &str = "\
Usage: assertledger plug [repository] [options]
       assertledger unplug [repository] [options]

Auto-detect AI harnesses and Git in a repository and install (or cleanly remove)
strictly read-only MCP configs, portable SKILL.md, and advisory hooks (or opt-in --gate).

Options:
  --harness <target>   auto (default) | all | claude-code | cursor | codex | vscode | antigravity | git
  --dry-run            Preview changes without modifying any files (default)
  --write              Apply planned changes and update .assertledger/plug.lock.json
  --gate               Opt-in blocking mode: configure hooks with --strict (plug only)
  --json               Emit machine-readable JSON output
  --brief              Emit concise 3-5 line human summary
  --lang <fr|en>       Language for --brief output (defaults to environment)
  -h, --help           Show this help message
";

#[derive(Debug)]
struct PlugCliOptions {
    repository: Option<PathBuf>,
    harness: HarnessSelection,
    dry_run: bool,
    write: bool,
    gate: bool,
    json: bool,
    brief: bool,
    lang: Option<Lang>,
    help: bool,
}

fn parse_plug_args(args: &[String]) -> Result<PlugCliOptions, String> {
    let mut opts = PlugCliOptions {
        repository: None,
        harness: HarnessSelection::Auto,
        dry_run: false,
        write: false,
        gate: false,
        json: false,
        brief: false,
        lang: None,
        help: false,
    };
    let mut harness_seen = false;

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => {
                opts.help = true;
                return Ok(opts);
            }
            "--dry-run" => {
                opts.dry_run = true;
                idx += 1;
            }
            "--write" => {
                opts.write = true;
                idx += 1;
            }
            "--gate" => {
                opts.gate = true;
                idx += 1;
            }
            "--json" => {
                opts.json = true;
                idx += 1;
            }
            "--brief" => {
                opts.brief = true;
                idx += 1;
            }
            "--all" => {
                if harness_seen {
                    return Err("Duplicate --harness/--all flag".to_string());
                }
                opts.harness = HarnessSelection::All;
                harness_seen = true;
                idx += 1;
            }
            "--harness" => {
                if harness_seen {
                    return Err("Duplicate --harness flag".to_string());
                }
                let Some(val) = args.get(idx + 1) else {
                    return Err("Missing value for --harness".to_string());
                };
                if val.starts_with('-') {
                    return Err(format!("Invalid value for --harness: '{val}'"));
                }
                opts.harness = HarnessSelection::parse(val)?;
                harness_seen = true;
                idx += 2;
            }
            other if other.starts_with("--harness=") => {
                if harness_seen {
                    return Err("Duplicate --harness flag".to_string());
                }
                opts.harness = HarnessSelection::parse(&other["--harness=".len()..])?;
                harness_seen = true;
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

    if opts.dry_run && opts.write {
        return Err("Cannot combine --dry-run and --write".to_string());
    }
    if opts.brief && opts.json {
        return Err("Cannot combine --brief and --json".to_string());
    }

    Ok(opts)
}

fn render_plug_human(result: &PlugResult) -> String {
    let mut lines = Vec::new();
    let title = if result.operation == "unplug" {
        "AssertLedger unplug"
    } else {
        "AssertLedger plug"
    };
    lines.push(format!("{title} [{}] ({})", result.status, result.mode));
    lines.push(format!("Repository: {}", result.repository));
    if !result.harnesses.is_empty() {
        lines.push(format!("Harnesses: {}", result.harnesses.join(", ")));
    } else {
        lines.push("Harnesses: none detected (portable skill + read-only MCP)".to_string());
    }

    if result.actions.is_empty() {
        lines.push("Actions: none".to_string());
    } else {
        for item in &result.actions {
            match &item.detail {
                Some(detail) => {
                    lines.push(format!("  [{}] {} ({detail})", item.action, item.path));
                }
                None => {
                    lines.push(format!("  [{}] {}", item.action, item.path));
                }
            }
        }
    }

    if !result.conflicts.is_empty() {
        lines.push(format!("Conflicts: {}", result.conflicts.join(", ")));
    } else if result.mode == "dry-run" {
        if result.operation == "unplug" {
            lines.push(
                "Dry-run only: no files modified. Re-run with 'assertledger unplug --write' to apply."
                    .to_string(),
            );
        } else {
            lines.push(
                "Dry-run only: no files modified. Re-run with 'assertledger plug --write' to apply."
                    .to_string(),
            );
        }
    }

    format!("{}\n", lines.join("\n"))
}

fn render_install_human(result: &PlugResult, lang: Lang, style: Style) -> String {
    let mut lines = Vec::new();
    let repo_name = Path::new(&result.repository)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repository");
    let skipped_git_detail: Option<&str> = result
        .actions
        .iter()
        .find(|a| a.kind == "git-pre-push-hook" && a.action.eq_ignore_ascii_case("SKIP_EXISTING"))
        .map(|a| {
            a.detail
                .as_deref()
                .unwrap_or("existing Git pre-push hook preserved")
        });
    let skipped_git = skipped_git_detail.is_some();

    if result.status == "CONFLICT" {
        match lang {
            Lang::Fr => {
                lines.push(format!(
                    "{} Conflit detecte sur {} (aucun fichier ecrase) : {}",
                    style.bold_red("✗"),
                    repo_name,
                    result.conflicts.join(", ")
                ));
            }
            Lang::En => {
                lines.push(format!(
                    "{} Conflict detected on {} (no files overwritten): {}",
                    style.bold_red("✗"),
                    repo_name,
                    result.conflicts.join(", ")
                ));
            }
        }
        return format!("{}\n", lines.join("\n"));
    }

    if result.mode == "dry-run" {
        let cmd = if result.operation == "unplug" {
            "assertledger uninstall"
        } else {
            "assertledger install"
        };
        let mut dry = Vec::new();
        match lang {
            Lang::Fr => {
                dry.push(format!(
                    "{} Apercu {} sur {} (aucun fichier modifie)",
                    style.bold_cyan("·"),
                    cmd,
                    style.bold(repo_name)
                ));
            }
            Lang::En => {
                dry.push(format!(
                    "{} Preview of {} on {} (no files modified)",
                    style.bold_cyan("·"),
                    cmd,
                    style.bold(repo_name)
                ));
            }
        }
        for item in &result.actions {
            match &item.detail {
                Some(detail) => {
                    dry.push(format!("  [{}] {} ({detail})", item.action, item.path));
                }
                None => {
                    dry.push(format!("  [{}] {}", item.action, item.path));
                }
            }
        }
        match lang {
            Lang::Fr => {
                dry.push(format!(
                    "Apercu uniquement : aucun fichier modifie. Lance '{cmd}' pour appliquer."
                ));
            }
            Lang::En => {
                dry.push(format!(
                    "Dry-run only: no files modified. Re-run '{cmd}' to apply."
                ));
            }
        }
        return format!("{}\n", dry.join("\n"));
    }

    if result.operation == "unplug" {
        let removed = result
            .actions
            .iter()
            .filter(|a| matches!(a.action.as_str(), "DELETE" | "REMOVE_ENTRY"))
            .count();
        match lang {
            Lang::Fr => {
                if removed == 0 {
                    lines.push(format!(
                        "{} Aucun fichier AssertLedger a retirer sur {repo_name}.",
                        style.dim("·")
                    ));
                } else {
                    lines.push(format!(
                        "{} AssertLedger desinstalle proprement de {} ({removed} element(s) retire(s)).",
                        style.bold_green("✓"),
                        style.bold(repo_name)
                    ));
                }
            }
            Lang::En => {
                if removed == 0 {
                    lines.push(format!(
                        "{} No AssertLedger artifacts to remove in {repo_name}.",
                        style.dim("·")
                    ));
                } else {
                    lines.push(format!(
                        "{} AssertLedger cleanly uninstalled from {} ({removed} item(s) removed).",
                        style.bold_green("✓"),
                        style.bold(repo_name)
                    ));
                }
            }
        }
        for item in &result.actions {
            if item.action == "PRESERVED" {
                lines.push(format!(
                    "  {} {} ({})",
                    style.bold_yellow("!"),
                    item.path,
                    item.detail.as_deref().unwrap_or("preserved")
                ));
            }
        }
        return format!("{}\n", lines.join("\n"));
    }

    let harnesses_label = if result.harnesses.is_empty() {
        match lang {
            Lang::Fr => "skill universel + MCP lecture seule".to_string(),
            Lang::En => "universal skill + read-only MCP".to_string(),
        }
    } else {
        result.harnesses.join(", ")
    };

    match lang {
        Lang::Fr => {
            lines.push(format!(
                "{} AssertLedger installe sur {} ({} element(s), reversible via '{}').",
                style.bold_green("✓"),
                style.bold(repo_name),
                result.actions.len(),
                style.dim("assertledger uninstall")
            ));
            lines.push(format!(
                "  {} Assistants : {} {}",
                style.dim("·"),
                harnesses_label,
                style.dim("(skills /assertledger, MCP lecture seule, hooks)")
            ));
            if let Some(detail) = skipped_git_detail {
                lines.push(format!(
                    "  {} {}",
                    style.bold_yellow("!"),
                    style.yellow(&format!("Hook Git pre-push non ecrase : {detail}"))
                ));
            }
            lines.push(String::new());
            if result.gate && skipped_git {
                lines.push(format!(
                    "{} {}",
                    style.bold_yellow("!"),
                    style.yellow(
                        "Gate partiel : hooks assistants actives, mais le hook Git pre-push reste a chainer manuellement (voir ci-dessus)."
                    )
                ));
            } else if result.gate {
                lines.push(format!(
                    "{} {}",
                    style.bold_green("★"),
                    style.bold_green(
                        "Protection continue (gate bloquant) activee ! Tes assistants et hooks maintiennent le Label automatiquement."
                    )
                ));
            } else {
                lines.push(
                    style.bold("Etape suivante — ouvre ton assistant IA et tape simplement :"),
                );
                lines.push(format!(
                    "  {} {}",
                    style.bold_cyan("→"),
                    style.bold_cyan("/assertledger start")
                ));
                lines.push(format!(
                    "    {}",
                    style.dim(
                        "(Claude Code, Cursor, Antigravity, VS Code : /assertledger start · Codex : $assertledger start)"
                    )
                ));
            }
        }
        Lang::En => {
            lines.push(format!(
                "{} AssertLedger installed on {} ({} item(s), reversible via '{}').",
                style.bold_green("✓"),
                style.bold(repo_name),
                result.actions.len(),
                style.dim("assertledger uninstall")
            ));
            lines.push(format!(
                "  {} Assistants: {} {}",
                style.dim("·"),
                harnesses_label,
                style.dim("(/assertledger skills, read-only MCP, hooks)")
            ));
            if let Some(detail) = skipped_git_detail {
                lines.push(format!(
                    "  {} {}",
                    style.bold_yellow("!"),
                    style.yellow(&format!("Git pre-push hook not overwritten: {detail}"))
                ));
            }
            lines.push(String::new());
            if result.gate && skipped_git {
                lines.push(format!(
                    "{} {}",
                    style.bold_yellow("!"),
                    style.yellow(
                        "Partial gate: AI assistant hooks enabled, but Git pre-push must still be chained manually (see above)."
                    )
                ));
            } else if result.gate {
                lines.push(format!(
                    "{} {}",
                    style.bold_green("★"),
                    style.bold_green(
                        "Continuous protection (blocking gate) is active! Your assistants and hooks now maintain the Label automatically."
                    )
                ));
            } else {
                lines.push(style.bold("Next step — open your AI assistant and simply type:"));
                lines.push(format!(
                    "  {} {}",
                    style.bold_cyan("→"),
                    style.bold_cyan("/assertledger start")
                ));
                lines.push(format!(
                    "    {}",
                    style.dim(
                        "(Claude Code, Cursor, Antigravity, VS Code: /assertledger start · Codex: $assertledger start)"
                    )
                ));
            }
        }
    }

    format!("{}\n", lines.join("\n"))
}

pub fn run_install_with_io(
    uninstall: bool,
    args: &[String],
    cwd: &Path,
    is_tty: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> i32 {
    let opts = match parse_plug_args(args) {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(stderr, "{msg}");
            let _ = write!(stderr, "{INSTALL_USAGE}");
            return 64;
        }
    };

    if opts.help {
        let _ = write!(stdout, "{INSTALL_USAGE}");
        return 0;
    }

    if uninstall && opts.gate {
        let _ = writeln!(stderr, "Cannot use --gate with 'uninstall'");
        let _ = write!(stderr, "{INSTALL_USAGE}");
        return 64;
    }

    let target_root = match opts.repository {
        Some(p) if p.is_absolute() => p,
        Some(p) => cwd.join(p),
        None => cwd.to_path_buf(),
    };

    let saved_prefs = prefs::load_user_preferences_for_session(is_tty);
    let lang = prefs::resolve_lang_with_prefs(opts.lang, saved_prefs.lang);
    let color_on = tty::color_enabled_for(
        is_tty && !opts.json,
        std::env::var("NO_COLOR").ok().as_deref(),
        std::env::var("TERM").ok().as_deref(),
    );
    let style = Style::new(color_on);

    // `install` / `uninstall` apply by default unless `--dry-run` is explicitly passed.
    let write = !opts.dry_run;
    let result = if uninstall {
        unplug_repository(&target_root, opts.harness, write)
    } else {
        plug_repository_with_gate(&target_root, opts.harness, write, opts.gate)
    };

    match result {
        Ok(res) => {
            if opts.json {
                let serialized = serde_json::to_string(&res).unwrap_or_default();
                let _ = writeln!(stdout, "{serialized}");
            } else if opts.brief {
                let rendered = brief::render_plug_brief(&res, lang);
                let _ = stdout.write_all(rendered.as_bytes());
            } else {
                let rendered = render_install_human(&res, lang, style);
                let _ = stdout.write_all(rendered.as_bytes());
                if !uninstall && opts.gate && !res.gate && res.status != "CONFLICT" && write {
                    let note = match lang {
                        Lang::Fr => {
                            "  ! Le gate bloquant n'est pas encore actif (hook Git existant conserve ou aucun assistant avec hook bloquant selectionne).\n  → Ajoute 'assertledger hook git --strict' dans ton hook pre-push, ou lance 'assertledger install --all --gate'.\n"
                        }
                        Lang::En => {
                            "  ! Blocking gate is not active yet (existing Git hook was preserved or no blocking-hook assistant selected).\n  → Add 'assertledger hook git --strict' to your pre-push hook, or run 'assertledger install --all --gate'.\n"
                        }
                    };
                    let _ = stdout.write_all(note.as_bytes());
                }
            }

            if res.status == "CONFLICT" { 4 } else { 0 }
        }
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            5
        }
    }
}

pub fn run_install_command(uninstall: bool, args: &[String]) -> i32 {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let is_tty = io::stdout().is_terminal();
    let mut out = io::stdout();
    let mut err = io::stderr();
    run_install_with_io(uninstall, args, &cwd, is_tty, &mut out, &mut err)
}

pub fn run_plug_with_io(
    unplug: bool,
    args: &[String],
    cwd: &Path,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> i32 {
    let opts = match parse_plug_args(args) {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(stderr, "{msg}");
            let _ = write!(stderr, "{PLUG_USAGE}");
            return 64;
        }
    };

    if opts.help {
        let _ = write!(stdout, "{PLUG_USAGE}");
        return 0;
    }

    let target_root = match opts.repository {
        Some(p) if p.is_absolute() => p,
        Some(p) => cwd.join(p),
        None => cwd.to_path_buf(),
    };

    let lang = brief::resolve_lang(opts.lang);
    if unplug && opts.gate {
        let _ = writeln!(stderr, "Cannot use --gate with 'unplug'");
        let _ = write!(stderr, "{PLUG_USAGE}");
        return 64;
    }
    let result = if unplug {
        unplug_repository(&target_root, opts.harness, opts.write)
    } else {
        plug_repository_with_gate(&target_root, opts.harness, opts.write, opts.gate)
    };

    match result {
        Ok(res) => {
            if opts.json {
                let serialized = serde_json::to_string(&res).unwrap_or_default();
                let _ = writeln!(stdout, "{serialized}");
            } else if opts.brief {
                let rendered = brief::render_plug_brief(&res, lang);
                let _ = stdout.write_all(rendered.as_bytes());
            } else {
                let rendered = render_plug_human(&res);
                let _ = stdout.write_all(rendered.as_bytes());
            }

            if res.status == "CONFLICT" { 4 } else { 0 }
        }
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            5
        }
    }
}

pub fn run_plug_command(unplug: bool, args: &[String]) -> i32 {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_plug_with_io(unplug, args, &cwd, &mut stdout, &mut stderr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn install_and_uninstall_manage_native_slash_command_skills_and_respect_dry_run_and_gate() {
        let base =
            std::env::temp_dir().join(format!("assertledger-install-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join(".git/hooks")).expect("mkdir .git/hooks");
        let custom_hook = "#!/bin/sh\necho custom-user-hook\n";
        fs::write(base.join(".git/hooks/pre-push"), custom_hook).expect("write custom hook");

        // 1. `--dry-run` writes zero files
        let mut dry_out = Vec::new();
        let mut dry_err = Vec::new();
        let dry_code = run_install_with_io(
            false,
            &[
                ".".to_string(),
                "--all".to_string(),
                "--dry-run".to_string(),
            ],
            &base,
            false,
            &mut dry_out,
            &mut dry_err,
        );
        assert_eq!(dry_code, 0, "stderr={}", String::from_utf8_lossy(&dry_err));
        assert!(!base.join(".agents/skills/assertledger/SKILL.md").exists());
        assert!(!base.join(".claude/skills/assertledger/SKILL.md").exists());

        // 2. `install --all` applies immediately by default and creates modern 2026 skills/prompts
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_install_with_io(
            false,
            &[
                ".".to_string(),
                "--all".to_string(),
                "--lang".to_string(),
                "fr".to_string(),
            ],
            &base,
            false,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&err));
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("/assertledger start"), "{text}");
        assert!(text.contains("$assertledger start"), "{text}");
        assert!(base.join(".agents/skills/assertledger/SKILL.md").is_file());
        assert!(base.join(".claude/skills/assertledger/SKILL.md").is_file());
        assert!(base.join(".cursor/skills/assertledger/SKILL.md").is_file());
        assert!(
            base.join(".github/prompts/assertledger.prompt.md")
                .is_file()
        );
        assert!(base.join(".mcp.json").is_file());
        assert!(base.join(".cursor/mcp.json").is_file());
        assert!(base.join(".vscode/mcp.json").is_file());
        assert!(base.join(".claude/settings.json").is_file());
        assert!(base.join(".cursor/hooks.json").is_file());

        let claude_skill = fs::read_to_string(base.join(".claude/skills/assertledger/SKILL.md"))
            .expect("read claude skill");
        assert!(claude_skill.contains("argument-hint: \"[start|status|gate]\""));
        assert!(claude_skill.contains("$ARGUMENTS"));
        let vscode_prompt = fs::read_to_string(base.join(".github/prompts/assertledger.prompt.md"))
            .expect("read vscode prompt");
        assert!(vscode_prompt.contains("agent: \"agent\""));

        // 3. `install --all --gate` preserves a custom user-owned Git pre-push hook while activating blocking hooks
        let mut gate_out = Vec::new();
        let gate_code = run_install_with_io(
            false,
            &[
                ".".to_string(),
                "--all".to_string(),
                "--gate".to_string(),
                "--lang".to_string(),
                "en".to_string(),
            ],
            &base,
            false,
            &mut gate_out,
            &mut Vec::new(),
        );
        assert_eq!(
            gate_code, 0,
            "install --all --gate must preserve custom Git hook instead of conflicting"
        );
        assert!(assertledger_engine::plug::read_plug_gate_status(&base));
        assert_eq!(
            fs::read_to_string(base.join(".git/hooks/pre-push")).unwrap(),
            custom_hook,
            "user-owned pre-push hook must stay untouched"
        );

        // 4. `uninstall --gate` is rejected with exit 64
        let bad_code = run_install_with_io(
            true,
            &[".".to_string(), "--gate".to_string()],
            &base,
            false,
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert_eq!(bad_code, 64);

        // 5. `uninstall --all` cleanly removes all unmodified AssertLedger files & lockfile
        let mut un_out = Vec::new();
        let un_code = run_install_with_io(
            true,
            &[".".to_string(), "--all".to_string()],
            &base,
            false,
            &mut un_out,
            &mut Vec::new(),
        );
        assert_eq!(un_code, 0);
        assert!(!base.join(".agents/skills/assertledger/SKILL.md").exists());
        assert!(!base.join(".claude/skills/assertledger/SKILL.md").exists());
        assert!(!base.join(".cursor/skills/assertledger/SKILL.md").exists());
        assert!(!base.join(".github/prompts/assertledger.prompt.md").exists());
        assert!(!base.join(".assertledger/plug.lock.json").exists());
        assert_eq!(
            fs::read_to_string(base.join(".git/hooks/pre-push")).unwrap(),
            custom_hook,
            "uninstall --all must keep user-owned pre-push hook untouched"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn uninstall_rejects_malicious_lock_paths_with_windows_traversal_or_unmanaged_targets() {
        let base =
            std::env::temp_dir().join(format!("assertledger-uninstall-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        fs::create_dir_all(repo.join(".assertledger")).expect("mkdir .assertledger");
        fs::create_dir_all(repo.join("src")).expect("mkdir src");

        let outside = base.join("outside.txt");
        let outside_bytes = b"do-not-delete-outside";
        fs::write(&outside, outside_bytes).expect("write outside");
        let inside_src = repo.join("src/app.rs");
        fs::write(&inside_src, b"fn main() {}\n").expect("write app.rs");

        // Compute exact SHA-256 of outside.txt and plant malicious traversal / unmanaged lock entries
        let outside_hash = assertledger_engine::common::sha256_bytes(outside_bytes);
        let inside_hash = assertledger_engine::common::sha256_bytes(b"fn main() {}\n");

        for malicious_path in [
            r"..\outside.txt",
            "../outside.txt",
            &outside.to_string_lossy(),
            "src/app.rs",
        ] {
            let hash = if malicious_path == "src/app.rs" {
                &inside_hash
            } else {
                &outside_hash
            };
            let lock = serde_json::json!({
                "schemaVersion": "1.0.0",
                "gate": false,
                "harnesses": ["codex"],
                "entries": [{
                    "path": malicious_path,
                    "kind": "skill",
                    "sha256": hash,
                    "createdByAssertledger": true
                }]
            });
            fs::write(
                repo.join(".assertledger/plug.lock.json"),
                serde_json::to_string_pretty(&lock).unwrap(),
            )
            .expect("write malicious lock");

            let mut out = Vec::new();
            let mut err = Vec::new();
            let code =
                run_install_with_io(true, &[".".to_string()], &repo, false, &mut out, &mut err);
            assert_eq!(
                code, 5,
                "malicious lock path '{malicious_path}' must be rejected (exit 5)"
            );
            assert!(
                String::from_utf8_lossy(&err).contains("PLUG_LOCK_PATH_UNSAFE"),
                "stderr={}",
                String::from_utf8_lossy(&err)
            );
            assert!(outside.is_file(), "outside file must NEVER be deleted");
            assert!(
                inside_src.is_file(),
                "unmanaged repo file must NEVER be deleted"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn install_succeeds_cleanly_when_claude_skills_dir_is_symlink() {
        let base = std::env::temp_dir().join(format!(
            "assertledger-install-symlink-skills-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join(".agents/skills")).expect("mkdir .agents/skills");
        fs::create_dir_all(base.join(".claude")).expect("mkdir .claude");

        let target = base.join(".agents/skills");
        let link = base.join(".claude/skills");
        #[cfg(unix)]
        let created_link = std::os::unix::fs::symlink(&target, &link).is_ok();
        #[cfg(windows)]
        let created_link = std::os::windows::fs::symlink_dir(&target, &link).is_ok();
        if !created_link {
            // Mirror `scan_crash_tests.rs` & `mcp_protocol.rs`: skip gracefully when OS disallows symlinks.
            let _ = fs::remove_dir_all(&base);
            return;
        }

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_install_with_io(
            false,
            &[".".to_string(), "--lang".to_string(), "fr".to_string()],
            &base,
            false,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&err));
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("/assertledger start"), "{text}");
        assert!(
            !text.contains("Hook Git pre-push existant"),
            "symlinked skills dir must NOT trigger fake git hook notice: {text}"
        );
        assert!(base.join(".agents/skills/assertledger/SKILL.md").is_file());
        assert!(base.join(".claude/settings.json").is_file());
        assert!(base.join(".mcp.json").is_file());

        // Uninstall also succeeds cleanly without touching the symlink itself
        let mut un_out = Vec::new();
        let mut un_err = Vec::new();
        let un_code = run_install_with_io(
            true,
            &[".".to_string()],
            &base,
            false,
            &mut un_out,
            &mut un_err,
        );
        assert_eq!(un_code, 0, "stderr={}", String::from_utf8_lossy(&un_err));
        assert!(!base.join(".agents/skills/assertledger/SKILL.md").exists());

        #[cfg(windows)]
        let _ = fs::remove_dir(&link);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn install_dry_run_renders_localized_install_hint() {
        let base = std::env::temp_dir().join(format!(
            "assertledger-install-dry-run-fr-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir");
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_install_with_io(
            false,
            &[
                ".".to_string(),
                "--dry-run".to_string(),
                "--lang".to_string(),
                "fr".to_string(),
            ],
            &base,
            false,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&err));
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("assertledger install"), "{text}");
        assert!(!text.contains("assertledger plug --write"), "{text}");
        let _ = fs::remove_dir_all(&base);
    }
}
