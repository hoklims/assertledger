//! Pure-Rust command dispatch for lifted `rust/app` (ADR-010): every command is answered in Rust.

use std::process::ExitCode;

use clap::ArgMatches;

pub(crate) mod brief;
pub(crate) mod cli_common;
pub(crate) mod cli_misc;
mod contracts;
mod core;
pub(crate) mod core_cli;
mod diagnostics;
mod engine;
pub(crate) mod engine_cli;
mod evaluation;
pub(crate) mod evaluation_cli;
pub(crate) mod explain;
pub(crate) mod hook_cli;
pub(crate) mod mcp_cli;
pub(crate) mod plug_cli;
pub(crate) mod prefs;
pub(crate) mod schema;
pub(crate) mod start_cli;
pub(crate) mod tty;
pub(crate) mod unix_cli;
pub(crate) mod usage;
pub(crate) mod version;
pub(crate) mod view_cli;

fn collect_utf8_args(matches: &ArgMatches) -> Option<Vec<String>> {
    let mut rest = Vec::new();
    if let Some(args) = matches.get_many::<std::ffi::OsString>("args") {
        for arg in args {
            let text = arg.to_str()?;
            rest.push(text.to_owned());
        }
    }
    Some(rest)
}

pub(crate) fn dispatch(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    match command {
        "view" => {
            let Some(rest) = collect_utf8_args(matches) else {
                return Some(ExitCode::from(64));
            };
            let code = view_cli::run_view_command(&rest);
            Some(ExitCode::from(u8::try_from(code).unwrap_or(1)))
        }
        "hook" => {
            let Some(rest) = collect_utf8_args(matches) else {
                return Some(ExitCode::from(64));
            };
            let code = hook_cli::run_hook_command(&rest);
            Some(ExitCode::from(u8::try_from(code).unwrap_or(1)))
        }
        "install" => {
            let Some(rest) = collect_utf8_args(matches) else {
                return Some(ExitCode::from(64));
            };
            let code = plug_cli::run_install_command(false, &rest);
            Some(ExitCode::from(u8::try_from(code).unwrap_or(1)))
        }
        "uninstall" => {
            let Some(rest) = collect_utf8_args(matches) else {
                return Some(ExitCode::from(64));
            };
            let code = plug_cli::run_install_command(true, &rest);
            Some(ExitCode::from(u8::try_from(code).unwrap_or(1)))
        }
        "plug" => {
            let Some(rest) = collect_utf8_args(matches) else {
                return Some(ExitCode::from(64));
            };
            let code = plug_cli::run_plug_command(false, &rest);
            Some(ExitCode::from(u8::try_from(code).unwrap_or(1)))
        }
        "unplug" => {
            let Some(rest) = collect_utf8_args(matches) else {
                return Some(ExitCode::from(64));
            };
            let code = plug_cli::run_plug_command(true, &rest);
            Some(ExitCode::from(u8::try_from(code).unwrap_or(1)))
        }
        "start" => {
            let Some(rest) = collect_utf8_args(matches) else {
                return Some(ExitCode::from(64));
            };
            let code = start_cli::run_start_command(&rest);
            Some(ExitCode::from(u8::try_from(code).unwrap_or(1)))
        }
        "status" => {
            let Some(rest) = collect_utf8_args(matches) else {
                return Some(ExitCode::from(64));
            };
            let code = unix_cli::run_status_command(&rest);
            Some(ExitCode::from(u8::try_from(code).unwrap_or(1)))
        }
        "prompt" => {
            let Some(rest) = collect_utf8_args(matches) else {
                return Some(ExitCode::from(64));
            };
            let code = unix_cli::run_prompt_command(&rest);
            Some(ExitCode::from(u8::try_from(code).unwrap_or(1)))
        }
        "watch" => {
            let Some(rest) = collect_utf8_args(matches) else {
                return Some(ExitCode::from(64));
            };
            let code = unix_cli::run_watch_command(&rest);
            Some(ExitCode::from(u8::try_from(code).unwrap_or(1)))
        }
        "schema" => Some(contracts::run(command, matches)),
        "explain" => Some(diagnostics::run(command, matches)),
        "replay"
        | "export"
        | "export-replay"
        | "provider"
        | "qualification-plan"
        | "qualification-replay"
        | "qualification-ci"
        | "profile"
        | "profile-replay"
        | "profile-v2"
        | "profile-v2-replay"
        | "benchmark"
        | "benchmark-replay"
        | "benchmark-acquire-replay"
        | "corpus-allocate"
        | "corpus-allocation-replay" => Some(core::run(command, matches)),
        "corpus-experiment-replay"
        | "corpus-status"
        | "corpus-evaluate-public"
        | "corpus-evaluate-holdout" => Some(evaluation::run(command, matches)),
        "doctor" | "setup" | "demo" | "connect" | "disconnect" | "analyze" | "init" | "audit"
        | "check" | "import-witness" | "verify" | "qualify" | "benchmark-acquire" | "version"
        | "mcp" | "cli" => Some(engine::run(command, matches)),
        _ => None,
    }
}
