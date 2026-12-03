//! CLI handler for `assertledger plug` and `assertledger unplug`.
//!
//! Defaults to `--dry-run` (safe preview). Writes only when `--write` is explicitly provided.

#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use engine_rs::plug::{HarnessSelection, PlugResult, plug_repository_with_gate, unplug_repository};

use crate::units::brief::{self, Lang};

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
