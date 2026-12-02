#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::ArgMatches;

pub fn run(command: &str, matches: &ArgMatches) -> ExitCode {
    let code = match command {
        "version" => super::version::run(command, matches),
        "mcp" => super::mcp_cli::run(command, matches),
        crate::cli::ROOT => super::version::run(command, matches)
            .or_else(|| super::schema::run(command, matches))
            .or_else(|| super::explain::run(command, matches))
            .or_else(|| super::core_cli::run(command, matches))
            .or_else(|| super::evaluation_cli::run(command, matches))
            .or_else(|| super::engine_cli::run(command, matches))
            .or_else(|| super::mcp_cli::run(command, matches))
            .or_else(|| super::cli_misc::run(command, matches)),
        _ => super::engine_cli::run(command, matches),
    };
    code.unwrap_or(ExitCode::from(5))
}
