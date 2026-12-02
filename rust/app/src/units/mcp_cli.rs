#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use clap::ArgMatches;
use mcp_rs::{
    AssertLedgerServerOptions, MCP_ROOT_NOT_DIRECTORY, McpCliError, parse_mcp_cli_args,
    resolve_path_like_node, serve_stdio,
};

use crate::units::usage::USAGE;

/// Resolves whether `argv` (without argv[0]) dispatches to `case "mcp":` in `src/cli.ts:759-766`.
fn is_mcp_command(argv: &[OsString]) -> bool {
    let first = argv.first().and_then(|arg| arg.to_str());
    let resolved = match first {
        Some("--help" | "-h" | "--version" | "-v") => first,
        _ => argv
            .iter()
            .find(|arg| !arg.to_str().is_some_and(|text| text.starts_with("--")))
            .and_then(|arg| arg.to_str()),
    };
    resolved == Some("mcp")
}

fn requested_root_flag(args: &[String]) -> Option<&str> {
    let index = args.iter().position(|arg| arg == "--root")?;
    args.get(index + 1).map(String::as_str)
}

fn parse_for_cli(
    argv: &[OsString],
    cwd: &Path,
    stderr: &mut impl Write,
) -> Result<AssertLedgerServerOptions, ExitCode> {
    let mut flag_args = Vec::with_capacity(argv.len().saturating_sub(1));
    for arg in argv.get(1..).unwrap_or(&[]) {
        let Some(text) = arg.to_str() else {
            let _ = stderr.write_all(USAGE.as_bytes());
            return Err(ExitCode::from(64));
        };
        flag_args.push(text.to_owned());
    }

    match parse_mcp_cli_args(&flag_args, cwd) {
        Ok(options) => Ok(options),
        Err(McpCliError::Usage) => {
            let _ = stderr.write_all(USAGE.as_bytes());
            Err(ExitCode::from(64))
        }
        Err(McpCliError::RootNotDirectory(msg)) => {
            if msg == MCP_ROOT_NOT_DIRECTORY {
                let _ = writeln!(stderr, "{MCP_ROOT_NOT_DIRECTORY}");
            } else if let Some(raw_root) = requested_root_flag(&flag_args) {
                let resolved = resolve_path_like_node(cwd, raw_root);
                if matches!(
                    std::fs::symlink_metadata(&resolved),
                    Err(err) if err.kind() == io::ErrorKind::NotFound
                ) {
                    let _ = writeln!(
                        stderr,
                        "ENOENT: no such file or directory, realpath '{}'",
                        resolved.display()
                    );
                } else {
                    let _ = writeln!(stderr, "{msg}");
                }
            } else {
                let _ = writeln!(stderr, "{msg}");
            }
            Err(ExitCode::from(5))
        }
    }
}

pub fn run(command: &str, matches: &ArgMatches) -> Option<ExitCode> {
    let mut argv = Vec::new();
    if command != crate::cli::ROOT {
        argv.push(OsString::from(command));
    }
    if let Some(rest) = matches.get_many::<OsString>("args") {
        argv.extend(rest.cloned());
    }

    if !is_mcp_command(&argv) {
        return None;
    }

    let Ok(cwd) = std::env::current_dir() else {
        return None;
    };

    let options = {
        let mut stderr = io::stderr().lock();
        match parse_for_cli(&argv, &cwd, &mut stderr) {
            Ok(opts) => opts,
            Err(code) => return Some(code),
        }
    };

    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        return None;
    };

    match rt.block_on(serve_stdio(options)) {
        Ok(()) => Some(ExitCode::SUCCESS),
        Err(err) => {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "AssertLedger MCP error: {err}");
            Some(ExitCode::from(5))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn rejects_invalid_duplicate_and_missing_mcp_flags_with_exit_64() {
        let cwd = std::env::temp_dir();
        for args in [
            &["mcp", "--unknown"][..],
            &["mcp", "--root"][..],
            &["mcp", "--root", ".", "--root", "."][..],
            &[
                "mcp",
                "--allow-unsafe-execution",
                "--allow-unsafe-execution",
            ][..],
            &["mcp", "--root", "--allow-unsafe-execution"][..],
            &["--allow-unsafe-execution", "mcp"][..],
        ] {
            let mut err = Vec::new();
            let res = parse_for_cli(&os_args(args), &cwd, &mut err);
            assert_eq!(res, Err(ExitCode::from(64)), "case {args:?}");
            assert_eq!(err, USAGE.as_bytes());
        }
    }

    #[test]
    fn reports_missing_and_non_directory_root_with_node_parity_exit_5() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-app-mcp-cli-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let file = dir.join("not-a-dir.txt");
        std::fs::write(&file, "x").map_err(|e| e.to_string())?;

        let mut err_file = Vec::new();
        let res_file = parse_for_cli(
            &os_args(&["mcp", "--root", "not-a-dir.txt"]),
            &dir,
            &mut err_file,
        );
        assert_eq!(res_file, Err(ExitCode::from(5)));
        assert_eq!(
            String::from_utf8_lossy(&err_file),
            "MCP_ROOT_NOT_DIRECTORY\n"
        );

        let mut err_missing = Vec::new();
        let res_missing = parse_for_cli(
            &os_args(&["mcp", "--root", "missing-input.txt"]),
            &dir,
            &mut err_missing,
        );
        assert_eq!(res_missing, Err(ExitCode::from(5)));
        let expected_missing = format!(
            "ENOENT: no such file or directory, realpath '{}'\n",
            dir.join("missing-input.txt").display()
        );
        assert_eq!(String::from_utf8_lossy(&err_missing), expected_missing);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
