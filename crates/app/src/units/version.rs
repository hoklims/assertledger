use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use clap::ArgMatches;

use crate::units::usage::USAGE;

/// Resolves whether `argv` (without argv[0]) dispatches to the `version` branch in `src/cli.ts`.
fn is_version_command(argv: &[OsString]) -> bool {
    let first = argv.first().and_then(|arg| arg.to_str());
    let resolved = match first {
        Some("--help" | "-h" | "--version" | "-v") => first,
        _ => argv
            .iter()
            .find(|arg| !arg.to_str().is_some_and(|text| text.starts_with("--")))
            .and_then(|arg| arg.to_str()),
    };
    matches!(resolved, Some("version" | "--version" | "-v"))
}

fn execute(
    argv: &[OsString],
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Option<ExitCode> {
    if !is_version_command(argv) {
        return None;
    }
    if argv.len() != 1 {
        let _ = stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    }
    let _ = writeln!(
        stdout,
        "assertledger {}",
        assertledger_version::ASSERTLEDGER_VERSION
    );
    Some(ExitCode::SUCCESS)
}

pub fn run(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    let mut argv = Vec::new();
    if command == "version" {
        argv.push(OsString::from("version"));
    }
    if let Some(rest) = matches.get_many::<OsString>("args") {
        argv.extend(rest.cloned());
    }

    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    execute(&argv, &mut stdout, &mut stderr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn handles_version_word_and_flags_matching_src_cli() {
        for flag in ["version", "--version", "-v"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = execute(&os_args(&[flag]), &mut out, &mut err);
            assert_eq!(code, Some(ExitCode::SUCCESS));
            assert_eq!(
                String::from_utf8_lossy(&out),
                format!(
                    "assertledger {}\n",
                    assertledger_version::ASSERTLEDGER_VERSION
                )
            );
            assert!(err.is_empty());
        }
    }

    #[test]
    fn rejects_extra_args_with_usage_and_exit_64() {
        let cases: &[&[&str]] = &[
            &["version", "extra"],
            &["--version", "extra"],
            &["-v", "extra"],
            &["--version", "héllo wörld"],
            &["--version", "👍🏽 thumbs"],
            &["--json", "version"],
        ];

        for args in cases {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = execute(&os_args(args), &mut out, &mut err);
            assert_eq!(code, Some(ExitCode::from(64)), "case {args:?}");
            assert!(out.is_empty(), "case {args:?}");
            assert_eq!(err, USAGE.as_bytes(), "case {args:?}");
        }
    }

    #[test]
    fn declines_non_version_commands() {
        let cases: &[&[&str]] = &[
            &[],
            &["help"],
            &["--help"],
            &["explain", "--version"],
            &["schema", "version"],
            &["unknown"],
        ];

        for args in cases {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = execute(&os_args(args), &mut out, &mut err);
            assert_eq!(code, None, "case {args:?}");
            assert!(out.is_empty());
            assert!(err.is_empty());
        }
    }
}
