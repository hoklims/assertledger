use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::process::ExitCode;

use assertledger_diagnostics::{explain_reason_codes, render_diagnostics_slice};
use clap::ArgMatches;

use crate::units::usage::USAGE;

/// Resolves whether `argv` (without argv[0]) dispatches to `case "explain":` in `src/cli.ts:759-766`.
fn is_explain_command(argv: &[OsString]) -> bool {
    let first = argv.first().and_then(|arg| arg.to_str());
    let resolved = match first {
        Some("--help" | "-h" | "--version" | "-v") => first,
        _ => argv
            .iter()
            .find(|arg| !arg.to_str().is_some_and(|text| text.starts_with("--")))
            .and_then(|arg| arg.to_str()),
    };
    resolved == Some("explain")
}

fn execute(
    argv: &[OsString],
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Option<ExitCode> {
    if !is_explain_command(argv) {
        return None;
    }

    let json_count = argv
        .iter()
        .filter(|arg| arg.as_os_str() == OsStr::new("--json"))
        .count();
    let code_args: Vec<&OsString> = argv
        .get(1..)
        .unwrap_or(&[])
        .iter()
        .filter(|arg| arg.as_os_str() != OsStr::new("--json"))
        .collect();

    if code_args.is_empty()
        || code_args
            .iter()
            .any(|code| code.to_str().is_some_and(|text| text.starts_with('-')))
        || json_count > 1
    {
        let _ = stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    }

    let mut codes = Vec::with_capacity(code_args.len());
    for arg in code_args {
        let Some(text) = arg.to_str() else {
            let _ = writeln!(stderr, "DIAGNOSTIC_CODES_INVALID");
            return Some(ExitCode::from(4));
        };
        codes.push(text.to_owned());
    }

    let report = match explain_reason_codes(&codes) {
        Ok(report) => report,
        Err(_) => {
            let _ = writeln!(stderr, "DIAGNOSTIC_CODES_INVALID");
            return Some(ExitCode::from(4));
        }
    };

    if json_count == 1 {
        match serde_json::to_string(&report) {
            Ok(serialized) => {
                let _ = writeln!(stdout, "{serialized}");
                Some(ExitCode::SUCCESS)
            }
            Err(err) => {
                let _ = writeln!(stderr, "{err}");
                Some(ExitCode::from(1))
            }
        }
    } else {
        match render_diagnostics_slice(&codes) {
            Ok(rendered) => {
                let _ = writeln!(stdout, "{rendered}");
                Some(ExitCode::SUCCESS)
            }
            Err(_) => {
                let _ = writeln!(stderr, "DIAGNOSTIC_CODES_INVALID");
                Some(ExitCode::from(4))
            }
        }
    }
}

pub fn run(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    let mut argv = Vec::new();
    if command == "explain" {
        argv.push(OsString::from("explain"));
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
    fn renders_text_and_json_reports() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = execute(
            &os_args(&["explain", "GIT_DISABLED", "NO_SUCH_CODE"]),
            &mut out,
            &mut err,
        );
        assert_eq!(code, Some(ExitCode::SUCCESS));
        assert!(err.is_empty());
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("GIT_DISABLED:"));
        assert!(text.contains("NO_SUCH_CODE: This code has no explanation"));

        let mut json_out = Vec::new();
        let mut json_err = Vec::new();
        let code = execute(
            &os_args(&["explain", "GIT_DISABLED", "--json"]),
            &mut json_out,
            &mut json_err,
        );
        assert_eq!(code, Some(ExitCode::SUCCESS));
        assert!(json_err.is_empty());
        assert!(String::from_utf8_lossy(&json_out).starts_with(r#"{"catalogueVersion":"1.0.0""#));
    }

    #[test]
    fn rejects_usage_and_invalid_code_errors_with_exact_exit_codes() {
        for args in [
            &["explain"][..],
            &["explain", "--bad"][..],
            &["explain", "GIT_DISABLED", "--json", "--json"][..],
            &["explain", "👍🏽 thumbs", "--json", "--json"][..],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = execute(&os_args(args), &mut out, &mut err);
            assert_eq!(code, Some(ExitCode::from(64)), "case {args:?}");
            assert!(out.is_empty());
            assert_eq!(err, USAGE.as_bytes());
        }

        for args in [
            &["explain", "not-a-code"][..],
            &["explain", "héllo wörld", "GIT_DISABLED", "--json"][..],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = execute(&os_args(args), &mut out, &mut err);
            assert_eq!(code, Some(ExitCode::from(4)), "case {args:?}");
            assert!(out.is_empty());
            assert_eq!(String::from_utf8_lossy(&err), "DIAGNOSTIC_CODES_INVALID\n");
        }
    }
}
