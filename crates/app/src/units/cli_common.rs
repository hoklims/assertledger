use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use assertledger_engine::common::node_realpath;
use assertledger_mcp::handlers::normalize_js_numbers;
pub(crate) use assertledger_mcp::resolve_path_like_node;
use clap::ArgMatches;
use serde_json::{Value, json};

use crate::units::brief::{self, Lang};
use crate::units::cli_misc::format_v8_json_parse_error;
use crate::units::prefs::{self, Tone};

/// Matches `MAXIMUM_JSON_INPUT_BYTES` in `src/cli.ts:134`.
pub(crate) const MAXIMUM_JSON_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Resolves top-level command identically to `src/cli.ts:759-762`.
pub(crate) fn resolve_command(argv: &[OsString]) -> Option<String> {
    let first = argv.first().and_then(|arg| arg.to_str());
    if matches!(first, Some("--help" | "-h" | "--version" | "-v")) {
        return None;
    }
    argv.iter()
        .find(|arg| !arg.to_str().is_some_and(|text| text.starts_with("--")))
        .and_then(|arg| arg.to_str())
        .map(ToOwned::to_owned)
}

/// Collects `[command, ...args]` from Clap matches for root-or-subcommand dispatch.
pub(crate) fn collect_command_argv(command: &str, matches: &ArgMatches) -> Vec<OsString> {
    let mut argv = Vec::new();
    if command != crate::cli::ROOT {
        argv.push(OsString::from(command));
    }
    if let Some(rest) = matches.get_many::<OsString>("args") {
        argv.extend(rest.cloned());
    }
    argv
}

/// Collects `[expected, ...args]` when `command == expected` and runs with locked stdio.
pub(crate) fn run_named_command(
    command: &str,
    expected: &str,
    matches: &ArgMatches,
    execute: fn(
        &[OsString],
        &mut io::StdoutLock<'static>,
        &mut io::StderrLock<'static>,
    ) -> Option<ExitCode>,
) -> Option<ExitCode> {
    let mut argv = Vec::new();
    if command == expected {
        argv.push(OsString::from(expected));
    }
    if let Some(rest) = matches.get_many::<OsString>("args") {
        argv.extend(rest.cloned());
    }

    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    execute(&argv, &mut stdout, &mut stderr)
}

pub(crate) fn positional_arguments_os(argv: &[OsString], value_flags: &[&str]) -> Vec<String> {
    let mut values = Vec::new();
    let mut index = 0;
    while let Some(raw) = argv.get(index) {
        let argument = raw.to_string_lossy();
        if value_flags.iter().any(|flag| *flag == argument.as_ref()) {
            index += 2;
        } else {
            if !argument.starts_with("--") {
                values.push(argument.into_owned());
            }
            index += 1;
        }
    }
    values
}

pub(crate) fn positional_arguments_str(argv: &[String], value_flags: &[&str]) -> Vec<String> {
    let mut values = Vec::new();
    let mut index = 0;
    while let Some(argument) = argv.get(index) {
        if value_flags.contains(&argument.as_str()) {
            index += 2;
        } else {
            if !argument.starts_with("--") {
                values.push(argument.clone());
            }
            index += 1;
        }
    }
    values
}

fn missing_flag_code(name: &str, missing_code: Option<&str>) -> String {
    if let Some(code) = missing_code {
        code.to_string()
    } else {
        let suffix = name
            .trim_start_matches("--")
            .to_ascii_uppercase()
            .replace('-', "_");
        format!("MISSING_{suffix}")
    }
}

pub(crate) fn optional_flag_os(argv: &[OsString], name: &str) -> Result<Option<String>, String> {
    let Some(index) = argv
        .iter()
        .position(|arg| arg.to_str().is_some_and(|text| text == name))
    else {
        return Ok(None);
    };
    let value = argv.get(index + 1).and_then(|arg| arg.to_str());
    match value {
        Some(v) if !v.starts_with("--") => Ok(Some(v.to_owned())),
        _ => Err(missing_flag_code(name, None)),
    }
}

pub(crate) fn required_flag_os(argv: &[OsString], name: &str) -> Result<String, String> {
    match optional_flag_os(argv, name)? {
        Some(value) => Ok(value),
        None => Err(missing_flag_code(name, None)),
    }
}

pub(crate) fn optional_flag_str(
    argv: &[String],
    name: &str,
    missing_code: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(index) = argv.iter().position(|arg| arg == name) else {
        return Ok(None);
    };
    match argv.get(index + 1) {
        Some(v) if !v.starts_with("--") => Ok(Some(v.clone())),
        _ => Err(missing_flag_code(name, missing_code)),
    }
}

pub(crate) fn repeated_flag_values(argv: &[String], name: &str) -> Vec<String> {
    let mut values = Vec::new();
    for (index, argument) in argv.iter().enumerate() {
        if argument == name
            && let Some(val) = argv.get(index + 1)
        {
            values.push(val.clone());
        }
    }
    values
}

pub(crate) fn quote_cli_display_arg(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }
    let safe_bare = value.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '/' | '\\' | ':' | '-' | '_' | '@')
    });
    if safe_bare {
        value.to_string()
    } else {
        #[cfg(windows)]
        let escaped = value.replace('\'', "''");
        #[cfg(not(windows))]
        let escaped = value.replace('\'', "'\\''");
        format!("'{escaped}'")
    }
}

pub(crate) enum InputOutcome {
    Value(Value),
    Exit(ExitCode),
}

pub(crate) fn read_json_input(
    argument: Option<&str>,
    cwd: &Path,
    stdin_cache: &mut Option<Vec<u8>>,
    stderr: &mut impl Write,
) -> InputOutcome {
    let raw_bytes = match argument {
        None | Some("-") => {
            if let Some(cached) = stdin_cache.as_ref() {
                cached.clone()
            } else {
                let mut buf = Vec::new();
                let mut limited = io::stdin()
                    .lock()
                    .take((MAXIMUM_JSON_INPUT_BYTES + 1) as u64);
                if let Err(err) = limited.read_to_end(&mut buf) {
                    let _ = writeln!(stderr, "{err}");
                    return InputOutcome::Exit(ExitCode::from(5));
                }
                *stdin_cache = Some(buf.clone());
                buf
            }
        }
        Some(path_arg) => {
            let resolved = resolve_path_like_node(cwd, path_arg);
            match fs::metadata(&resolved) {
                Ok(meta) => {
                    if meta.is_dir() {
                        let _ = writeln!(
                            stderr,
                            "EISDIR: illegal operation on a directory, read '{}'",
                            resolved.display()
                        );
                        return InputOutcome::Exit(ExitCode::from(5));
                    }
                    if meta.len() > MAXIMUM_JSON_INPUT_BYTES as u64 {
                        let _ = writeln!(stderr, "JSON_INPUT_TOO_LARGE");
                        return InputOutcome::Exit(ExitCode::from(4));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    let _ = writeln!(
                        stderr,
                        "ENOENT: no such file or directory, stat '{}'",
                        resolved.display()
                    );
                    return InputOutcome::Exit(ExitCode::from(5));
                }
                Err(err) => {
                    let _ = writeln!(stderr, "{err}");
                    return InputOutcome::Exit(ExitCode::from(5));
                }
            }
            match fs::read(&resolved) {
                Ok(bytes) => bytes,
                Err(err) => {
                    let _ = writeln!(stderr, "{err}");
                    return InputOutcome::Exit(ExitCode::from(5));
                }
            }
        }
    };

    if raw_bytes.len() > MAXIMUM_JSON_INPUT_BYTES {
        let _ = writeln!(stderr, "JSON_INPUT_TOO_LARGE");
        return InputOutcome::Exit(ExitCode::from(4));
    }

    let text = match String::from_utf8(raw_bytes) {
        Ok(text) => text,
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            return InputOutcome::Exit(ExitCode::from(4));
        }
    };
    if text.trim().is_empty() {
        let _ = writeln!(stderr, "JSON input is required");
        return InputOutcome::Exit(ExitCode::from(4));
    }

    match serde_json::from_str::<Value>(&text) {
        Ok(value) => InputOutcome::Value(value),
        Err(err) => {
            if let Some(message) = format_v8_json_parse_error(&text) {
                let _ = writeln!(stderr, "{message}");
            } else {
                let _ = writeln!(stderr, "{err}");
            }
            InputOutcome::Exit(ExitCode::from(4))
        }
    }
}

pub(crate) fn write_json_value(stdout: &mut impl Write, value: &Value) -> ExitCode {
    let mut normalized = value.clone();
    normalize_js_numbers(&mut normalized);
    match serde_json::to_string(&normalized) {
        Ok(serialized) => {
            let _ = writeln!(stdout, "{serialized}");
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::from(5),
    }
}

pub(crate) fn take_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    reject_dash: bool,
    reject_empty: bool,
) -> Result<&'a str, String> {
    let Some(val) = args.get(*idx + 1) else {
        return Err(format!("Missing value for {flag}"));
    };
    if (reject_empty && val.is_empty()) || (reject_dash && val.starts_with('-')) {
        return Err(format!("Invalid value for {flag}: '{val}'"));
    }
    *idx += 2;
    Ok(val.as_str())
}

pub(crate) fn parse_lang_flag(
    args: &[String],
    idx: &mut usize,
    slot: &mut Option<Lang>,
    reject_duplicate: bool,
    reject_dash: bool,
) -> Result<bool, String> {
    let Some(arg) = args.get(*idx).map(String::as_str) else {
        return Ok(false);
    };
    if arg == "--lang" {
        if reject_duplicate && slot.is_some() {
            return Err("Duplicate --lang flag".to_string());
        }
        let val = take_flag_value(args, idx, "--lang", reject_dash, false)?;
        *slot = Some(brief::parse_lang(val)?);
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--lang=") {
        if reject_duplicate && slot.is_some() {
            return Err("Duplicate --lang flag".to_string());
        }
        *slot = Some(brief::parse_lang(val)?);
        *idx += 1;
        return Ok(true);
    }
    Ok(false)
}

pub(crate) fn parse_tone_flag(
    args: &[String],
    idx: &mut usize,
    slot: &mut Option<Tone>,
    reject_duplicate: bool,
    reject_dash: bool,
) -> Result<bool, String> {
    let Some(arg) = args.get(*idx).map(String::as_str) else {
        return Ok(false);
    };
    if arg == "--tone" {
        if reject_duplicate && slot.is_some() {
            return Err("Duplicate --tone flag".to_string());
        }
        let val = take_flag_value(args, idx, "--tone", reject_dash, false)?;
        *slot = Some(prefs::parse_tone(val)?);
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--tone=") {
        if reject_duplicate && slot.is_some() {
            return Err("Duplicate --tone flag".to_string());
        }
        *slot = Some(prefs::parse_tone(val)?);
        *idx += 1;
        return Ok(true);
    }
    Ok(false)
}

pub(crate) fn parse_repo_positional(arg: &str, slot: &mut Option<PathBuf>) -> Result<(), String> {
    if arg.starts_with('-') {
        return Err(format!("Unknown flag: {arg}"));
    }
    if slot.is_some() {
        return Err(format!("Unexpected positional argument: '{arg}'"));
    }
    *slot = Some(PathBuf::from(arg));
    Ok(())
}

pub(crate) fn resolve_readable_repository_root(
    repository: Option<&Path>,
    cwd: &Path,
) -> Result<PathBuf, PathBuf> {
    let target = repository
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let abs_target = if target.is_absolute() {
        target
    } else {
        cwd.join(target)
    };
    match node_realpath(&abs_target) {
        Ok(p) if p.is_dir() => Ok(p),
        _ => Err(abs_target),
    }
}

pub(crate) fn invalid_replay_json() -> Value {
    json!({
        "valid": false,
        "schemaValid": false,
        "decisionDigestValid": false,
        "artifactDigestValid": false,
        "decisionSemanticsValid": false,
    })
}
