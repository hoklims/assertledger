#![forbid(unsafe_code)]

mod cli;
mod units;

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().collect();
    match cli::command().try_get_matches_from(&argv) {
        Ok(matches) => {
            let (command, sub) = matches.subcommand().unwrap_or((cli::ROOT, &matches));
            units::dispatch(command, sub).unwrap_or_else(|| {
                let _ = std::io::stderr().write_all(units::usage::USAGE.as_bytes());
                ExitCode::from(64)
            })
        }
        Err(_) => {
            let _ = std::io::stderr().write_all(units::usage::USAGE.as_bytes());
            ExitCode::from(64)
        }
    }
}
