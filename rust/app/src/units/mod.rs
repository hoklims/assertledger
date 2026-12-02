//! Pure-Rust command dispatch for lifted `rust/app` (ADR-010): every command is answered in Rust.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::ArgMatches;

pub mod cli_misc;
mod contracts;
mod core;
pub mod core_cli;
mod diagnostics;
mod engine;
pub mod engine_cli;
mod evaluation;
pub mod evaluation_cli;
pub mod explain;
pub mod mcp_cli;
pub mod schema;
pub mod usage;
pub mod version;

pub fn dispatch(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    match command {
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
