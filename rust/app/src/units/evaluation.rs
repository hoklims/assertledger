#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::ArgMatches;

pub fn run(command: &str, matches: &ArgMatches) -> ExitCode {
    super::evaluation_cli::run(command, matches).unwrap_or(ExitCode::from(5))
}
