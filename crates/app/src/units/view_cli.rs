//! Standalone Proof Explorer HTML renderer and `assertledger view` command.

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

pub(crate) const PROOF_EXPLORER_HTML: &str = include_str!("../../assets/proof-explorer.html");

const MANIFEST_PLACEHOLDER: &str = "/*__ASSERTLEDGER_MANIFEST_JSON__*/null";
const MAXIMUM_MANIFEST_INPUT_BYTES: usize = 16 * 1024 * 1024;
const VIEW_USAGE: &str = "\
Usage: assertledger view [manifest.json|-] [--out <file.html>] [--open] [--json]

Render a self-contained, offline Proof Explorer HTML report from an AssertLedger manifest.

Options:
  --out <file.html>  Write the standalone HTML report to this path
  --open             Open the rendered report in the default browser
  --json             Print machine-readable JSON summary to stdout
  -h, --help         Show this help message
";

/// Escape JSON for safe inline `<script>` embedding (prevents `</script>`, `<!--`, and
/// JS line-separator syntax issues while keeping valid JSON/JS syntax).
fn escape_json_for_inline_script(compact_json: &str) -> String {
    let mut out = String::with_capacity(compact_json.len());
    for ch in compact_json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

/// Validates that `manifest_json` parses as a JSON object, safely escapes it against
/// inline `<script>` injection, and embeds it into `PROOF_EXPLORER_HTML`.
pub(crate) fn render_proof_explorer_html(manifest_json: &str) -> Result<String, String> {
    let parsed: Value = serde_json::from_str(manifest_json)
        .map_err(|err| format!("Invalid manifest JSON: {err}"))?;
    if !parsed.is_object() {
        return Err("Manifest JSON must be a JSON object".to_string());
    }
    if !PROOF_EXPLORER_HTML.contains(MANIFEST_PLACEHOLDER) {
        return Err("Embedded Proof Explorer template is missing manifest placeholder".to_string());
    }
    let compact = serde_json::to_string(&parsed)
        .map_err(|err| format!("Failed to serialize manifest JSON: {err}"))?;
    let escaped = escape_json_for_inline_script(&compact);
    Ok(PROOF_EXPLORER_HTML.replacen(MANIFEST_PLACEHOLDER, &escaped, 1))
}

/// Renders the standalone Proof Explorer HTML for `manifest_json` and writes UTF-8 output
/// to `out_path`, creating parent directories when needed.
pub(crate) fn write_proof_explorer_html(
    manifest_json: &str,
    out_path: &Path,
) -> Result<(), String> {
    let html = render_proof_explorer_html(manifest_json)?;
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "Failed to create output directory '{}': {err}",
                parent.display()
            )
        })?;
    }
    fs::write(out_path, html.as_bytes()).map_err(|err| {
        format!(
            "Failed to write Proof Explorer HTML to '{}': {err}",
            out_path.display()
        )
    })
}

#[derive(Debug, Default)]
struct ViewOptions {
    input: Option<String>,
    out_path: Option<PathBuf>,
    open: bool,
    json: bool,
    help: bool,
}

fn parse_view_args(args: &[String]) -> Result<ViewOptions, String> {
    let mut opts = ViewOptions::default();
    let mut idx = 0;
    while let Some(arg) = args.get(idx).map(String::as_str) {
        match arg {
            "-h" | "--help" => {
                opts.help = true;
                return Ok(opts);
            }
            "--open" => {
                opts.open = true;
                idx += 1;
            }
            "--json" => {
                opts.json = true;
                idx += 1;
            }
            "--out" => {
                let Some(next) = args.get(idx + 1) else {
                    return Err("Missing value for --out".to_string());
                };
                if next.is_empty() || next.starts_with('-') {
                    return Err(format!("Invalid value for --out: '{next}'"));
                }
                opts.out_path = Some(PathBuf::from(next));
                idx += 2;
            }
            other if other.starts_with("--out=") => {
                let val = other.strip_prefix("--out=").unwrap_or("");
                if val.is_empty() {
                    return Err("Missing value for --out".to_string());
                }
                opts.out_path = Some(PathBuf::from(val));
                idx += 1;
            }
            "-" => {
                if opts.input.is_some() {
                    return Err("Unexpected extra positional argument '-'".to_string());
                }
                opts.input = Some("-".to_string());
                idx += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("Unknown flag: {other}"));
            }
            positional => {
                if opts.input.is_some() {
                    return Err(format!(
                        "Unexpected extra positional argument: {positional}"
                    ));
                }
                opts.input = Some(positional.to_string());
                idx += 1;
            }
        }
    }
    Ok(opts)
}

fn read_manifest_input(input: Option<&str>) -> Result<String, String> {
    match input {
        None => {
            if io::stdin().is_terminal() {
                return Err(
                    "Missing manifest path. Pass <manifest.json> or pipe JSON via stdin ('-')."
                        .to_string(),
                );
            }
            read_bounded_stdin()
        }
        Some("-") => read_bounded_stdin(),
        Some(path_str) => {
            let path = Path::new(path_str);
            let meta = fs::metadata(path)
                .map_err(|err| format!("Failed to read manifest '{}': {err}", path.display()))?;
            if meta.is_dir() {
                return Err(format!(
                    "Manifest path is a directory: '{}'",
                    path.display()
                ));
            }
            if meta.len() > MAXIMUM_MANIFEST_INPUT_BYTES as u64 {
                return Err(format!(
                    "Manifest '{}' exceeds maximum input size ({MAXIMUM_MANIFEST_INPUT_BYTES} bytes)",
                    path.display()
                ));
            }
            fs::read_to_string(path)
                .map_err(|err| format!("Failed to read manifest '{}': {err}", path.display()))
        }
    }
}

fn read_bounded_stdin() -> Result<String, String> {
    let mut buf = Vec::new();
    let mut limited = io::stdin()
        .lock()
        .take((MAXIMUM_MANIFEST_INPUT_BYTES + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|err| format!("Failed to read manifest from stdin: {err}"))?;
    if buf.len() > MAXIMUM_MANIFEST_INPUT_BYTES {
        return Err(format!(
            "Manifest stdin exceeds maximum input size ({MAXIMUM_MANIFEST_INPUT_BYTES} bytes)"
        ));
    }
    String::from_utf8(buf).map_err(|err| format!("Manifest stdin is not valid UTF-8: {err}"))
}

pub(crate) fn default_temp_report_path() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("assertledger-proof-explorer-{pid}-{nanos}.html"))
}

/// Opens `path` in the OS default browser using argv-only `Command::new` (never a shell).
pub(crate) fn open_in_browser(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    let mut cmd = Command::new("explorer.exe");
    #[cfg(target_os = "macos")]
    let mut cmd = Command::new("open");
    #[cfg(not(any(windows, target_os = "macos")))]
    let mut cmd = Command::new("xdg-open");

    cmd.arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("Failed to open browser for '{}': {err}", path.display()))
}

fn run_view_with_io(args: &[String], stdout: &mut impl Write, stderr: &mut impl Write) -> i32 {
    let opts = match parse_view_args(args) {
        Ok(opts) => opts,
        Err(msg) => {
            let _ = writeln!(stderr, "{msg}");
            return 2;
        }
    };

    if opts.help {
        let _ = write!(stdout, "{VIEW_USAGE}");
        return 0;
    }

    let manifest_json = match read_manifest_input(opts.input.as_deref()) {
        Ok(text) => text,
        Err(msg) => {
            let _ = writeln!(stderr, "{msg}");
            return 2;
        }
    };

    let output_path = opts.out_path.unwrap_or_else(default_temp_report_path);
    if let Err(msg) = write_proof_explorer_html(&manifest_json, &output_path) {
        let _ = writeln!(stderr, "{msg}");
        return 2;
    }

    let bytes = fs::metadata(&output_path).map(|m| m.len()).unwrap_or(0);
    let opened = if opts.open {
        match open_in_browser(&output_path) {
            Ok(()) => true,
            Err(msg) => {
                if !opts.json {
                    let _ = writeln!(stderr, "Warning: {msg}");
                }
                false
            }
        }
    } else {
        false
    };

    if opts.json {
        let payload = json!({
            "schemaVersion": "1.0.0",
            "outputPath": output_path.to_string_lossy(),
            "opened": opened,
            "bytes": bytes,
        });
        let _ = writeln!(stdout, "{payload}");
    } else {
        let _ = writeln!(
            stdout,
            "Proof Explorer written to: {} ({bytes} bytes)",
            output_path.display()
        );
        if opened {
            let _ = writeln!(stdout, "Opened in default browser.");
        }
    }

    0
}

/// Entry point for `assertledger view [manifest.json|-] [--out <file.html>] [--open] [--json]`.
pub(crate) fn run_view_command(args: &[String]) -> i32 {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_view_with_io(args, &mut stdout, &mut stderr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "assertledger-view-cli-{label}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn embedded_asset_is_within_size_budget_and_has_placeholder() {
        assert!(
            PROOF_EXPLORER_HTML.len() <= 100 * 1024,
            "Proof Explorer HTML asset exceeds 100 KB ({} bytes)",
            PROOF_EXPLORER_HTML.len()
        );
        assert!(PROOF_EXPLORER_HTML.contains(MANIFEST_PLACEHOLDER));
        assert!(!PROOF_EXPLORER_HTML.contains("https://"));
        assert!(!PROOF_EXPLORER_HTML.contains("http://"));
    }

    #[test]
    fn renders_valid_manifest_and_replaces_placeholder() {
        let manifest = r#"{"schemaVersion":"1.0.0","decision":{"status":"VERIFIED"}}"#;
        let html = render_proof_explorer_html(manifest).expect("should render valid manifest");
        assert!(!html.contains(MANIFEST_PLACEHOLDER));
        assert!(html.contains(r#"window.__ASSERTLEDGER_MANIFEST__ = {"schemaVersion":"1.0.0""#));
    }

    #[test]
    fn escapes_script_breakout_and_xss_characters() {
        let payload = json!({
            "schemaVersion": "1.0.0",
            "note": "</script><img src=x onerror=alert(1)>&\u{2028}\u{2029}<!--",
        });
        let raw = serde_json::to_string(&payload).expect("serialize payload");
        let html = render_proof_explorer_html(&raw).expect("render escaped html");

        let marker = "window.__ASSERTLEDGER_MANIFEST__ = ";
        let start = html.find(marker).expect("manifest assignment present") + marker.len();
        let end = html
            .get(start..)
            .expect("html tail")
            .find(";\n")
            .expect("assignment terminator")
            + start;
        let injected = html.get(start..end).expect("injected manifest json");

        assert!(!injected.contains("</script>"));
        assert!(!injected.contains('<'));
        assert!(!injected.contains('>'));
        assert!(!injected.contains('&'));
        assert!(!injected.contains('\u{2028}'));
        assert!(!injected.contains('\u{2029}'));
        assert!(injected.contains(r"\u003c/script\u003e"));
        assert!(injected.contains(r"\u0026"));
        assert!(injected.contains(r"\u2028"));
        assert!(injected.contains(r"\u2029"));

        let roundtrip: Value = serde_json::from_str(injected).expect("injected JSON stays valid");
        assert_eq!(roundtrip, payload);
    }

    #[test]
    fn rejects_invalid_or_non_object_json() {
        assert!(render_proof_explorer_html("").is_err());
        assert!(render_proof_explorer_html("{not-json").is_err());
        assert!(render_proof_explorer_html("[1, 2, 3]").is_err());
        assert!(render_proof_explorer_html("\"hello\"").is_err());
        assert!(render_proof_explorer_html("null").is_err());
    }

    #[test]
    fn write_creates_parent_directories_and_writes_utf8_html() {
        let root = unique_temp_dir("write");
        let out = root.join("nested").join("reports").join("proof.html");
        let manifest = r#"{"schemaVersion":"1.0.0","decision":{"status":"VERIFIED"}}"#;

        write_proof_explorer_html(manifest, &out).expect("write report");
        let written = fs::read_to_string(&out).expect("read written report");
        assert!(written.starts_with("<!doctype html>"));
        assert!(written.contains("VERIFIED"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cli_help_prints_usage_and_returns_zero() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_view_with_io(&["--help".to_string()], &mut out, &mut err);
        assert_eq!(code, 0);
        let text = String::from_utf8(out).expect("utf8 stdout");
        assert!(text.contains("Usage: assertledger view"));
        assert!(err.is_empty());
    }

    #[test]
    fn cli_generates_out_file_and_emits_pure_json() {
        let root = unique_temp_dir("cli-json");
        fs::create_dir_all(&root).expect("create temp root");
        let manifest_path = root.join("manifest.json");
        let out_path = root.join("out").join("explorer.html");
        fs::write(
            &manifest_path,
            r#"{"schemaVersion":"1.0.0","decision":{"status":"VERIFIED","selectedCandidateIds":["strong"],"reasonCodes":["POLICY_SATISFIED"]}}"#,
        )
        .expect("write manifest");

        let args = vec![
            manifest_path.to_string_lossy().into_owned(),
            "--out".to_string(),
            out_path.to_string_lossy().into_owned(),
            "--json".to_string(),
        ];
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_view_with_io(&args, &mut out, &mut err);
        assert_eq!(code, 0);
        assert!(err.is_empty());

        let parsed: Value = serde_json::from_slice(&out).expect("stdout must be pure valid JSON");
        assert_eq!(parsed["schemaVersion"], "1.0.0");
        assert_eq!(parsed["opened"], false);
        assert!(parsed["bytes"].as_u64().unwrap_or(0) > 10_000);
        assert!(out_path.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cli_returns_exit_2_on_invalid_flags_missing_file_or_bad_json() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_view_with_io(&["--bogus".to_string()], &mut out, &mut err),
            2
        );

        let root = unique_temp_dir("cli-err");
        fs::create_dir_all(&root).expect("create root");
        let missing = root.join("does-not-exist.json");
        assert_eq!(
            run_view_with_io(
                &[missing.to_string_lossy().into_owned()],
                &mut out,
                &mut err
            ),
            2
        );

        let bad_json = root.join("bad.json");
        fs::write(&bad_json, "not valid json").expect("write bad json");
        assert_eq!(
            run_view_with_io(
                &[bad_json.to_string_lossy().into_owned()],
                &mut out,
                &mut err
            ),
            2
        );

        let _ = fs::remove_dir_all(&root);
    }
}
