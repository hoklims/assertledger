#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::ArgMatches;

pub fn run(command: &str, matches: &ArgMatches) -> ExitCode {
    super::schema::run(command, matches).unwrap_or(ExitCode::from(5))
}
