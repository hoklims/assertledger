use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use assertledger_contracts::schemas::{format_schema_compact, schema_by_cli_name};
use clap::ArgMatches;

use crate::units::usage::USAGE;

/// Resolves positional arguments identically to `src/cli.ts:759-762` and checks for `schema`.
fn schema_positional(argv: &[OsString]) -> Option<Vec<&OsString>> {
    let first = argv.first().and_then(|arg| arg.to_str());
    if matches!(first, Some("--help" | "-h" | "--version" | "-v")) {
        return None;
    }
    let positional: Vec<&OsString> = argv
        .iter()
        .filter(|arg| !arg.to_str().is_some_and(|text| text.starts_with("--")))
        .collect();
    if positional.first().and_then(|arg| arg.to_str()) == Some("schema") {
        Some(positional)
    } else {
        None
    }
}

fn execute(
    argv: &[OsString],
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Option<ExitCode> {
    let positional = schema_positional(argv)?;
    let Some(name) = positional.get(1).and_then(|arg| arg.to_str()) else {
        let _ = stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    };

    match schema_by_cli_name(name) {
        None => {
            let _ = stderr.write_all(USAGE.as_bytes());
            Some(ExitCode::from(64))
        }
        Some(Ok(schema)) => match format_schema_compact(&schema) {
            Ok(serialized) => {
                let _ = stdout.write_all(serialized.as_bytes());
                Some(ExitCode::SUCCESS)
            }
            Err(err) => {
                let _ = writeln!(stderr, "{err}");
                Some(ExitCode::from(1))
            }
        },
        Some(Err(err)) => {
            let _ = writeln!(stderr, "{err}");
            Some(ExitCode::from(1))
        }
    }
}

pub fn run(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    let mut argv = Vec::new();
    if command == "schema" {
        argv.push(OsString::from("schema"));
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
    fn emits_compact_json_schema_with_optional_flags() {
        for args in [
            &["schema", "verification-request"][..],
            &["schema", "verification-request", "--json"][..],
            &["--json", "schema", "verification-request"][..],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = execute(&os_args(args), &mut out, &mut err);
            assert_eq!(code, Some(ExitCode::SUCCESS), "case {args:?}");
            assert!(err.is_empty());
            let text = String::from_utf8_lossy(&out);
            assert!(text.ends_with('\n'));
            assert!(
                text.contains("\"https://testforge.dev/schemas/verification-request.v1.json\"")
            );
        }
    }

    #[test]
    fn rejects_missing_or_unknown_schema_with_usage_and_exit_64() {
        for args in [
            &["schema"][..],
            &["schema", "--json"][..],
            &["schema", "does-not-exist"][..],
            &["schema", "héllo wörld", "--json"][..],
            &["schema", "👍🏽 thumbs", "--json"][..],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = execute(&os_args(args), &mut out, &mut err);
            assert_eq!(code, Some(ExitCode::from(64)), "case {args:?}");
            assert!(out.is_empty());
            assert_eq!(err, USAGE.as_bytes());
        }
    }

    #[test]
    fn declines_non_schema_commands() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            execute(&os_args(&["explain", "schema"]), &mut out, &mut err),
            None
        );
        assert_eq!(
            execute(&os_args(&["--help", "schema"]), &mut out, &mut err),
            None
        );
    }
}
