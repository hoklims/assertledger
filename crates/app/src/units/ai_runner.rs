//! Subscription AI provider detection, prompt generation, argv-only execution, and live
//! progress streaming for `assertledger start`.
//!
//! Security & honesty invariants:
//! - `#![forbid(unsafe_code)]`
//! - Strictly argv-only `Command::new(...)` — NEVER spawns a shell (`sh -c` / `cmd /C`).
//! - Never passes `--dangerously-bypass-approvals-and-sandbox` or disables sandboxing.
//! - Prompts are passed over stdin when supported (`codex exec -`, `claude -p`) to avoid OS
//!   command-line length/quoting pitfalls on Windows.
//! - Never executes any provider unless the user explicitly opts in during an interactive session.
//! - Never fabricates a proof or label: AssertLedger independently verifies the resulting proof
//!   manifest cryptographically after the provider finishes.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use engine_rs::plug::Harness;
use engine_rs::scan::TestHygieneSummary;
use serde_json::Value;

use crate::units::brief::Lang;
use crate::units::tty::Style;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AiProvider {
    Codex,
    ClaudeCode,
    Antigravity,
    Cursor,
    Gemini,
}

impl AiProvider {
    pub const ALL: &'static [AiProvider] = &[
        AiProvider::Codex,
        AiProvider::ClaudeCode,
        AiProvider::Antigravity,
        AiProvider::Cursor,
        AiProvider::Gemini,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            AiProvider::Codex => "codex",
            AiProvider::ClaudeCode => "claude-code",
            AiProvider::Antigravity => "antigravity",
            AiProvider::Cursor => "cursor",
            AiProvider::Gemini => "gemini",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            AiProvider::Codex => "Codex (OpenAI)",
            AiProvider::ClaudeCode => "Claude Code (Anthropic)",
            AiProvider::Antigravity => "Antigravity (Google)",
            AiProvider::Cursor => "Cursor",
            AiProvider::Gemini => "Gemini CLI (Google)",
        }
    }

    pub const fn cli_binary_name(self) -> &'static str {
        match self {
            AiProvider::Codex => "codex",
            AiProvider::ClaudeCode => "claude",
            AiProvider::Antigravity => "agy",
            AiProvider::Cursor => "cursor-agent",
            AiProvider::Gemini => "gemini",
        }
    }

    pub const fn default_harness(self) -> Harness {
        match self {
            AiProvider::Codex => Harness::Codex,
            AiProvider::ClaudeCode => Harness::ClaudeCode,
            AiProvider::Antigravity => Harness::Antigravity,
            AiProvider::Cursor => Harness::Cursor,
            AiProvider::Gemini => Harness::Antigravity,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "codex" | "openai" => Ok(AiProvider::Codex),
            "claude" | "claude-code" | "anthropic" => Ok(AiProvider::ClaudeCode),
            "antigravity" | "agy" => Ok(AiProvider::Antigravity),
            "cursor" | "cursor-agent" => Ok(AiProvider::Cursor),
            "gemini" | "gemini-cli" => Ok(AiProvider::Gemini),
            _ => Err(format!(
                "Invalid --provider value '{raw}': expected codex|claude-code|antigravity|cursor|gemini"
            )),
        }
    }
}

fn resolve_absolute_executable(candidate: PathBuf) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(&candidate) {
        return canon;
    }
    if candidate.is_absolute() {
        candidate
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(candidate)
    } else {
        candidate
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

fn is_inside_git_worktree(dir: &Path) -> bool {
    let mut current = Some(dir);
    while let Some(path) = current {
        if path.join(".git").exists() {
            return true;
        }
        current = path.parent();
    }
    false
}

/// Pure-Rust PATH lookup (never spawns `which` or `where`), checking executable permissions on
/// Unix and resolving matched executables to absolute paths so changing `current_dir` to another
/// repository cannot hijack or break relative `PATH` entries (e.g. `./bin`).
pub fn find_executable_on_path(binary_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    #[cfg(windows)]
    let extensions: Vec<String> = std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".to_string())
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();

    for dir in std::env::split_paths(&path_var) {
        let direct = dir.join(binary_name);
        if is_executable_file(&direct) {
            return Some(resolve_absolute_executable(direct));
        }
        #[cfg(windows)]
        {
            for ext in &extensions {
                let candidate = dir.join(format!("{binary_name}{ext}"));
                if is_executable_file(&candidate) {
                    return Some(resolve_absolute_executable(candidate));
                }
            }
        }
    }
    None
}

pub fn detect_installed_providers() -> Vec<(AiProvider, Option<PathBuf>)> {
    AiProvider::ALL
        .iter()
        .copied()
        .map(|provider| {
            (
                provider,
                find_executable_on_path(provider.cli_binary_name()),
            )
        })
        .collect()
}

/// Argv-only specification for launching a provider CLI without any shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderCommandSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub stdin_prompt: Option<String>,
    pub display_command: String,
    pub structured_telemetry: bool,
}

pub fn build_provider_command(
    provider: AiProvider,
    executable: &Path,
    root: &Path,
    prompt: &str,
) -> ProviderCommandSpec {
    let root_str = root.to_string_lossy().into_owned();
    match provider {
        AiProvider::Codex => {
            let mut args = vec![
                "exec".to_string(),
                "--cd".to_string(),
                root_str,
                "--sandbox".to_string(),
                "workspace-write".to_string(),
                "--json".to_string(),
            ];
            let outside_git = !is_inside_git_worktree(root);
            if outside_git {
                args.push("--skip-git-repo-check".to_string());
            }
            args.push("-".to_string());
            let display_command = if outside_git {
                "codex exec --sandbox workspace-write --json --skip-git-repo-check -".to_string()
            } else {
                "codex exec --sandbox workspace-write --json -".to_string()
            };
            ProviderCommandSpec {
                program: executable.to_path_buf(),
                args,
                stdin_prompt: Some(prompt.to_string()),
                display_command,
                structured_telemetry: true,
            }
        }
        AiProvider::ClaudeCode => ProviderCommandSpec {
            program: executable.to_path_buf(),
            args: vec![
                "-p".to_string(),
                "--output-format".to_string(),
                "stream-json".to_string(),
                "--verbose".to_string(),
            ],
            stdin_prompt: Some(prompt.to_string()),
            display_command: "claude -p --output-format stream-json --verbose".to_string(),
            structured_telemetry: true,
        },
        AiProvider::Antigravity => ProviderCommandSpec {
            program: executable.to_path_buf(),
            args: vec!["-p".to_string(), prompt.to_string()],
            stdin_prompt: None,
            display_command: "agy -p <prompt>".to_string(),
            structured_telemetry: false,
        },
        AiProvider::Cursor => ProviderCommandSpec {
            program: executable.to_path_buf(),
            args: vec!["-p".to_string(), prompt.to_string()],
            stdin_prompt: None,
            display_command: "cursor-agent -p <prompt>".to_string(),
            structured_telemetry: false,
        },
        AiProvider::Gemini => ProviderCommandSpec {
            program: executable.to_path_buf(),
            args: vec!["-p".to_string(), prompt.to_string()],
            stdin_prompt: None,
            display_command: "gemini -p <prompt>".to_string(),
            structured_telemetry: false,
        },
    }
}

/// Builds a concrete, self-contained prompt tailored to the repository's detected frameworks
/// and static test-hygiene findings so the user's AI subscription can strengthen tests and
/// produce a cryptographically verified AssertLedger proof manifest.
pub fn build_detailed_coverage_prompt(
    project_name: &str,
    frameworks: &[String],
    test_file_count: u64,
    hygiene: &TestHygieneSummary,
    lang: Lang,
) -> String {
    let fw_list = if frameworks.is_empty() {
        match lang {
            Lang::Fr => "aucun framework detecte".to_string(),
            Lang::En => "none detected".to_string(),
        }
    } else {
        frameworks.join(", ")
    };

    let mut findings_block = String::new();
    if hygiene.total_findings() > 0 {
        for f in hygiene.sample_findings.iter().take(5) {
            findings_block.push_str(&format!(
                "- [{}] {}:{} — {}\n",
                f.kind, f.path, f.line, f.snippet
            ));
        }
    }

    match lang {
        Lang::Fr => {
            let mut prompt = format!(
                "Fais une passe complete de couverture et validation des tests sur le projet '{project_name}' avec AssertLedger.\n\
                 Contexte detecte : frameworks = {fw_list}, {test_file_count} fichiers de test.\n"
            );
            if hygiene.total_findings() > 0 {
                prompt.push_str(&format!(
                    "\nPoints d'hygiene reperes ({} au total : {} desactive(s), {} assertion(s) triviale(s), {} fichier(s) sans assertion) :\n{findings_block}",
                    hygiene.total_findings(),
                    hygiene.skipped_tests,
                    hygiene.trivial_assertions,
                    hygiene.empty_test_files
                ));
            }
            prompt.push_str(
                "\nObjectifs precis :\n\
                 1. Renforce ou corrige les tests desactives, triviaux ou incomplets reperes sans casser le code existant.\n\
                 2. Lance les tests du projet et verifie qu'ils passent tous proprement.\n\
                 3. Genere une vraie preuve cryptographique AssertLedger enregistree dans `.assertledger/last-manifest.json` \
                    (via `assertledger check` sur un correctif Git ou `assertledger verify <campagne.json> --json > .assertledger/last-manifest.json`).\n\
                 4. Verifie la preuve hors-ligne avec `assertledger replay .assertledger/last-manifest.json --brief`.\n\
                 Regles strictes : ne modifie jamais un manifeste a la main et ne considere jamais un crash ou timeout comme une detection de bug.\n",
            );
            prompt
        }
        Lang::En => {
            let mut prompt = format!(
                "Run a complete test coverage and verification pass on project '{project_name}' using AssertLedger.\n\
                 Detected context: frameworks = {fw_list}, {test_file_count} test files.\n"
            );
            if hygiene.total_findings() > 0 {
                prompt.push_str(&format!(
                    "\nTest hygiene findings ({} total: {} skipped, {} trivial assertion(s), {} assertion-less file(s)):\n{findings_block}",
                    hygiene.total_findings(),
                    hygiene.skipped_tests,
                    hygiene.trivial_assertions,
                    hygiene.empty_test_files
                ));
            }
            prompt.push_str(
                "\nConcrete goals:\n\
                 1. Strengthen or fix the skipped, trivial, or assertion-less tests spotted without breaking existing behavior.\n\
                 2. Run the project test suite and confirm all tests pass cleanly.\n\
                 3. Produce a real cryptographically verified AssertLedger proof manifest saved at `.assertledger/last-manifest.json` \
                    (using `assertledger check` on a Git regression fix or `assertledger verify <campaign.json> --json > .assertledger/last-manifest.json`).\n\
                 4. Verify the manifest offline with `assertledger replay .assertledger/last-manifest.json --brief`.\n\
                 Strict rules: never edit a manifest by hand and never count crashes or timeouts as bug detection.\n",
            );
            prompt
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveProgressEvent {
    FileTouched(String),
    TestCommand(String),
    ProofCommand(String),
    ShellCommand(String),
    CommandFailed(i32),
    AssistantNote { short: String, full: String },
    TurnCompleted,
}

#[derive(Debug, Default, Clone)]
pub struct AiRunSummary {
    pub steps: usize,
    pub files_touched: BTreeSet<String>,
    pub test_commands_run: usize,
    pub proof_commands_run: usize,
    pub failed_commands: usize,
    pub last_note: Option<String>,
    pub last_full_message: Option<String>,
    pub exit_code: Option<i32>,
    pub elapsed_ms: u64,
    pub error: Option<String>,
}

impl AiRunSummary {
    pub fn made_no_progress(&self) -> bool {
        self.files_touched.is_empty() && self.test_commands_run == 0 && self.proof_commands_run == 0
    }
}

fn sanitize_single_line(raw: &str, max_chars: usize) -> String {
    let clean: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let mut s: String = collapsed
            .chars()
            .take(max_chars.saturating_sub(1))
            .collect();
        s.push('…');
        s
    }
}

fn sanitize_multiline_message(raw: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_chars));
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        // Strip ANSI escape sequences if any
        if c == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for seq_c in chars.by_ref() {
                if seq_c.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        if c == '\n' {
            cleaned.push('\n');
        } else if c == '\r' || c == '\t' {
            cleaned.push(' ');
        } else if !c.is_control() {
            cleaned.push(c);
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut s: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        s.push('…');
        s
    }
}

/// Extracts the meaningful inner command from common shell wrappers like
/// `"C:\...\pwsh.exe" -NoProfile -Command "bun test"` or `/bin/bash -lc "pytest"` so live
/// progress stays human-readable instead of displaying noisy executable paths.
fn unwrap_shell_command(cmd: &str) -> &str {
    let trimmed = cmd.trim();
    let lower = trimmed.to_ascii_lowercase();
    for marker in [" -command ", " -lc ", " -c ", " /c "] {
        if let Some(pos) = lower.find(marker) {
            let inner = trimmed[pos + marker.len()..].trim();
            let unquoted = inner
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| inner.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(inner)
                .trim();
            if !unquoted.is_empty() {
                return unquoted;
            }
        }
    }
    trimmed
}

fn classify_command_event(cmd: &str) -> LiveProgressEvent {
    let inner = unwrap_shell_command(cmd);
    let lower = inner.to_ascii_lowercase();
    let short = sanitize_single_line(inner, 78);
    if lower.contains("assertledger")
        && (lower.contains("check") || lower.contains("verify") || lower.contains("replay"))
    {
        LiveProgressEvent::ProofCommand(short)
    } else if lower.contains("pytest")
        || lower.contains("bun test")
        || lower.contains("cargo test")
        || lower.contains("npm test")
        || lower.contains("pnpm test")
        || lower.contains("vitest")
        || lower.contains("jest")
        || lower.contains("go test")
        || lower.contains("unittest")
        || lower.contains("node --test")
    {
        LiveProgressEvent::TestCommand(short)
    } else {
        LiveProgressEvent::ShellCommand(short)
    }
}

fn make_assistant_note(raw: &str) -> Option<LiveProgressEvent> {
    let short = sanitize_single_line(raw, 96);
    if short.is_empty() {
        return None;
    }
    let full = sanitize_multiline_message(raw, 1500);
    Some(LiveProgressEvent::AssistantNote { short, full })
}

/// Parses one stdout line from `codex exec --json`, `claude --output-format stream-json`,
/// or a plain-text agent CLI into zero or more structured live progress events.
pub fn parse_stream_line(line: &str) -> Vec<LiveProgressEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) {
        let event_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
        let mut events = Vec::new();

        // Codex JSONL events (`item.started`, `item.completed`, `turn.completed`)
        if matches!(event_type, "item.started" | "item.completed")
            && let Some(item) = obj.get("item").and_then(Value::as_object)
        {
            let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
            match item_type {
                "command_execution" => {
                    if event_type == "item.started"
                        && let Some(cmd) = item.get("command").and_then(Value::as_str)
                    {
                        events.push(classify_command_event(cmd));
                    } else if event_type == "item.completed"
                        && let Some(code) = item.get("exit_code").and_then(Value::as_i64)
                        && code != 0
                    {
                        events.push(LiveProgressEvent::CommandFailed(code as i32));
                    }
                }
                "file_change" => {
                    if let Some(changes) = item.get("changes").and_then(Value::as_array) {
                        for change in changes {
                            if let Some(p) = change.get("path").and_then(Value::as_str) {
                                events.push(LiveProgressEvent::FileTouched(sanitize_single_line(
                                    p, 72,
                                )));
                            }
                        }
                    } else if let Some(p) = item.get("path").and_then(Value::as_str) {
                        events.push(LiveProgressEvent::FileTouched(sanitize_single_line(p, 72)));
                    }
                }
                "agent_message" => {
                    if let Some(text) = item.get("text").and_then(Value::as_str)
                        && let Some(ev) = make_assistant_note(text)
                    {
                        events.push(ev);
                    }
                }
                _ => {}
            }
            return events;
        }
        if event_type == "turn.completed" {
            events.push(LiveProgressEvent::TurnCompleted);
            return events;
        }

        // Claude Code stream-json events (`assistant`, `result`)
        if event_type == "assistant"
            && let Some(content) = obj
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(Value::as_array)
        {
            for block in content {
                let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
                if btype == "tool_use" {
                    let name = block.get("name").and_then(Value::as_str).unwrap_or("");
                    let input = block.get("input");
                    if matches!(name, "Edit" | "Write" | "MultiEdit")
                        && let Some(p) = input
                            .and_then(|i| i.get("file_path").or_else(|| i.get("path")))
                            .and_then(Value::as_str)
                    {
                        events.push(LiveProgressEvent::FileTouched(sanitize_single_line(p, 72)));
                    } else if name == "Bash"
                        && let Some(cmd) =
                            input.and_then(|i| i.get("command")).and_then(Value::as_str)
                    {
                        events.push(classify_command_event(cmd));
                    }
                } else if btype == "text"
                    && let Some(text) = block.get("text").and_then(Value::as_str)
                    && let Some(ev) = make_assistant_note(text)
                {
                    events.push(ev);
                }
            }
            return events;
        }
        if event_type == "result" {
            if let Some(res) = obj.get("result").and_then(Value::as_str)
                && let Some(ev) = make_assistant_note(res)
            {
                events.push(ev);
            }
            events.push(LiveProgressEvent::TurnCompleted);
            return events;
        }
        return events;
    }

    // Plain-text fallback
    make_assistant_note(trimmed).into_iter().collect()
}

pub fn apply_stream_events(
    events: &[LiveProgressEvent],
    elapsed_secs: u64,
    lang: Lang,
    style: Style,
    summary: &mut AiRunSummary,
    stdout: &mut impl Write,
) {
    let ts = style.dim(&format!("[{elapsed_secs:>2}s]"));
    for ev in events {
        match ev {
            LiveProgressEvent::FileTouched(path) => {
                summary.steps += 1;
                summary.files_touched.insert(path.clone());
                let label = match lang {
                    Lang::Fr => "Modification",
                    Lang::En => "Edited",
                };
                let _ = writeln!(stdout, "  {ts} {} {label} : {}", style.bold_cyan("✎"), path);
            }
            LiveProgressEvent::TestCommand(cmd) => {
                summary.steps += 1;
                summary.test_commands_run += 1;
                let label = match lang {
                    Lang::Fr => "Tests",
                    Lang::En => "Tests",
                };
                let _ = writeln!(
                    stdout,
                    "  {ts} {} {label} : {}",
                    style.bold_yellow("▶"),
                    style.dim(cmd)
                );
            }
            LiveProgressEvent::ProofCommand(cmd) => {
                summary.steps += 1;
                summary.proof_commands_run += 1;
                let label = match lang {
                    Lang::Fr => "Preuve AssertLedger",
                    Lang::En => "AssertLedger proof",
                };
                let _ = writeln!(
                    stdout,
                    "  {ts} {} {label} : {}",
                    style.bold_green("◆"),
                    style.cyan(cmd)
                );
            }
            LiveProgressEvent::ShellCommand(cmd) => {
                summary.steps += 1;
                let _ = writeln!(stdout, "  {ts} {} {}", style.dim("·"), style.dim(cmd));
            }
            LiveProgressEvent::CommandFailed(code) => {
                summary.failed_commands += 1;
                let msg = match lang {
                    Lang::Fr => format!("Commande bloquee ou en echec (code {code})"),
                    Lang::En => format!("Command blocked or failed (exit {code})"),
                };
                let _ = writeln!(
                    stdout,
                    "  {ts} {} {}",
                    style.bold_yellow("!"),
                    style.yellow(&msg)
                );
            }
            LiveProgressEvent::AssistantNote { short, full } => {
                summary.last_note = Some(short.clone());
                summary.last_full_message = Some(full.clone());
                let _ = writeln!(stdout, "  {ts} {} {short}", style.dim("·"));
            }
            LiveProgressEvent::TurnCompleted => {
                summary.steps += 1;
            }
        }
    }
    let _ = stdout.flush();
}

const MAX_STDERR_CAPTURE_BYTES: usize = 64 * 1024;

/// Reads a stream to EOF (preventing broken-pipe termination of noisy child processes) while
/// retaining at most `limit` bytes in memory.
fn drain_reader_bounded(mut reader: impl Read, limit: usize) -> Vec<u8> {
    let mut captured = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if captured.len() < limit {
                    let take = n.min(limit - captured.len());
                    captured.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    captured
}

const MAX_STDOUT_LINE_BYTES: usize = 64 * 1024;

/// Reads one newline-delimited line as raw bytes while capping retained memory at `limit` bytes.
/// Excess bytes on oversized lines are still drained until `\n` or EOF, and UTF-8 decoding is
/// lossy so splitting a multibyte character at `limit` never aborts or drops the provider pipe.
fn read_bounded_line_lossy(reader: &mut impl BufRead, limit: usize) -> Option<String> {
    let mut captured = Vec::new();
    let mut saw_any = false;
    loop {
        let buf = match reader.fill_buf() {
            Ok([]) => break,
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        saw_any = true;
        let newline_pos = buf.iter().position(|&b| b == b'\n');
        let consume_len = newline_pos.map_or(buf.len(), |idx| idx + 1);
        if captured.len() < limit {
            let take = consume_len.min(limit - captured.len());
            captured.extend_from_slice(&buf[..take]);
        }
        reader.consume(consume_len);
        if newline_pos.is_some() {
            break;
        }
    }
    if !saw_any {
        None
    } else {
        Some(String::from_utf8_lossy(&captured).into_owned())
    }
}

/// Runs the selected subscription AI provider CLI directly (argv-only, no shell) and streams
/// live progress to `stdout`.
pub fn run_provider_cli(
    spec: &ProviderCommandSpec,
    cwd: &Path,
    lang: Lang,
    style: Style,
    stdout: &mut impl Write,
) -> AiRunSummary {
    let started = Instant::now();
    let mut summary = AiRunSummary::default();

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if spec.stdin_prompt.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            summary.error = Some(format!(
                "Failed to launch '{}': {err}",
                spec.program.display()
            ));
            summary.elapsed_ms = started.elapsed().as_millis() as u64;
            return summary;
        }
    };

    if let Some(prompt_text) = spec.stdin_prompt.as_deref()
        && let Some(mut stdin_pipe) = child.stdin.take()
    {
        let _ = stdin_pipe.write_all(prompt_text.as_bytes());
        let _ = stdin_pipe.flush();
        drop(stdin_pipe);
    }

    // Drain stderr completely to EOF in a background thread while capping retained diagnostics
    // to MAX_STDERR_CAPTURE_BYTES so noisy providers never hit EPIPE or cause pipe deadlocks.
    let stderr_handle = child.stderr.take().map(|err_pipe| {
        std::thread::spawn(move || {
            let buf = drain_reader_bounded(err_pipe, MAX_STDERR_CAPTURE_BYTES);
            String::from_utf8_lossy(&buf).into_owned()
        })
    });

    if let Some(out_pipe) = child.stdout.take() {
        let mut reader = BufReader::new(out_pipe);
        while let Some(line) = read_bounded_line_lossy(&mut reader, MAX_STDOUT_LINE_BYTES) {
            let events = parse_stream_line(&line);
            if !events.is_empty() {
                apply_stream_events(
                    &events,
                    started.elapsed().as_secs(),
                    lang,
                    style,
                    &mut summary,
                    stdout,
                );
            }
        }
    }

    let status = child.wait();
    let stderr_text = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    summary.elapsed_ms = started.elapsed().as_millis() as u64;
    match status {
        Ok(st) => {
            summary.exit_code = st.code();
            if !st.success() && summary.error.is_none() {
                let detail = sanitize_single_line(&stderr_text, 160);
                summary.error = Some(if detail.is_empty() {
                    format!("Provider exited with status {:?}", st.code())
                } else {
                    detail
                });
            }
        }
        Err(err) => {
            summary.error = Some(format!("Failed waiting for provider: {err}"));
        }
    }

    summary
}

/// Best-effort OS clipboard copy using direct, non-shell executables only (`clip.exe` on Windows,
/// `pbcopy` on macOS, `wl-copy` / `xclip` / `xsel` on Linux) for IDE-based providers such as
/// Antigravity IDE or Cursor IDE.
pub fn try_copy_to_clipboard(text: &str) -> bool {
    #[cfg(windows)]
    let candidates: &[(&str, &[&str])] = &[("clip.exe", &[])];

    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &[&str])] = &[("pbcopy", &[])];

    #[cfg(all(unix, not(target_os = "macos")))]
    let candidates: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];

    #[cfg(windows)]
    let payload: Vec<u8> = {
        // Windows clip.exe natively decodes UTF-16LE when prefixed with a BOM (0xFF, 0xFE),
        // preserving full Unicode / French accents without invoking any shell interpreter.
        let mut bytes = Vec::with_capacity(2 + text.len() * 2);
        bytes.extend_from_slice(&[0xFF, 0xFE]);
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    };
    #[cfg(not(windows))]
    let payload: Vec<u8> = text.as_bytes().to_vec();

    for (prog, args) in candidates {
        let Ok(mut child) = Command::new(prog)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        if let Some(mut stdin_pipe) = child.stdin.take() {
            let _ = stdin_pipe.write_all(&payload);
            let _ = stdin_pipe.flush();
            drop(stdin_pipe);
        }
        if child.wait().is_ok_and(|s| s.success()) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_parsing_and_command_specs_stay_sandboxed_and_argv_only() {
        assert_eq!(AiProvider::parse("codex").unwrap(), AiProvider::Codex);
        assert_eq!(AiProvider::parse("claude").unwrap(), AiProvider::ClaudeCode);
        assert_eq!(
            AiProvider::parse("antigravity").unwrap(),
            AiProvider::Antigravity
        );
        assert_eq!(AiProvider::parse("cursor").unwrap(), AiProvider::Cursor);
        assert_eq!(AiProvider::parse("gemini").unwrap(), AiProvider::Gemini);
        assert!(AiProvider::parse("unknown-ai").is_err());

        let spec = build_provider_command(
            AiProvider::Codex,
            Path::new("/usr/bin/codex"),
            Path::new("/tmp/repo"),
            "hello prompt",
        );
        assert_eq!(spec.args[0], "exec");
        assert!(spec.args.contains(&"workspace-write".to_string()));
        assert!(
            !spec
                .args
                .iter()
                .any(|a| a.contains("dangerously-bypass-approvals")),
            "must never bypass sandbox"
        );
        assert_eq!(spec.stdin_prompt.as_deref(), Some("hello prompt"));
    }

    #[test]
    fn parses_codex_and_claude_jsonl_progress_streams() {
        let codex_cmd =
            r#"{"type":"item.started","item":{"type":"command_execution","command":"bun test"}}"#;
        assert_eq!(
            parse_stream_line(codex_cmd),
            vec![LiveProgressEvent::TestCommand("bun test".to_string())]
        );

        let wrapped_pwsh = r#"{"type":"item.started","item":{"type":"command_execution","command":"\"C:\\Users\\Guillaume\\AppData\\Local\\Microsoft\\WindowsApps\\pwsh.exe\" -NoProfile -Command \"bun test\""}}"#;
        assert_eq!(
            parse_stream_line(wrapped_pwsh),
            vec![LiveProgressEvent::TestCommand("bun test".to_string())]
        );

        let failed_cmd =
            r#"{"type":"item.completed","item":{"type":"command_execution","exit_code":1}}"#;
        assert_eq!(
            parse_stream_line(failed_cmd),
            vec![LiveProgressEvent::CommandFailed(1)]
        );

        let long_msg = r#"{"type":"item.completed","item":{"type":"agent_message","text":"La passe est bloquee par l'environnement d'execution : le terminal echoue a demarrer a cause du sandbox Windows local.\nDetail complet conserve."}}"#;
        let parsed_msg = parse_stream_line(long_msg);
        assert_eq!(parsed_msg.len(), 1);
        let mut msg_summary = AiRunSummary::default();
        let mut msg_out = Vec::new();
        apply_stream_events(
            &parsed_msg,
            2,
            Lang::Fr,
            Style::new(false),
            &mut msg_summary,
            &mut msg_out,
        );
        assert!(msg_summary.made_no_progress());
        assert!(
            msg_summary
                .last_full_message
                .as_deref()
                .unwrap_or("")
                .contains("Detail complet conserve."),
            "must retain full untruncated assistant message"
        );

        let codex_proof = r#"{"type":"item.started","item":{"type":"command_execution","command":"assertledger check . --dry-run"}}"#;
        assert_eq!(
            parse_stream_line(codex_proof),
            vec![LiveProgressEvent::ProofCommand(
                "assertledger check . --dry-run".to_string()
            )]
        );

        let codex_file = r#"{"type":"item.completed","item":{"type":"file_change","changes":[{"path":"tests/auth.test.ts"}]}}"#;
        assert_eq!(
            parse_stream_line(codex_file),
            vec![LiveProgressEvent::FileTouched(
                "tests/auth.test.ts".to_string()
            )]
        );

        let claude_tool = r#"{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Edit","input":{"file_path":"tests/bot.py"}},{"type":"tool_use","name":"Bash","input":{"command":"pytest -q"}}]}}"#;
        assert_eq!(
            parse_stream_line(claude_tool),
            vec![
                LiveProgressEvent::FileTouched("tests/bot.py".to_string()),
                LiveProgressEvent::TestCommand("pytest -q".to_string()),
            ]
        );

        let mut summary = AiRunSummary::default();
        let mut out = Vec::new();
        apply_stream_events(
            &parse_stream_line(claude_tool),
            4,
            Lang::Fr,
            Style::new(false),
            &mut summary,
            &mut out,
        );
        assert_eq!(summary.files_touched.len(), 1);
        assert_eq!(summary.test_commands_run, 1);
        let rendered = String::from_utf8_lossy(&out);
        assert!(rendered.contains("tests/bot.py"), "{rendered}");
        assert!(rendered.contains("pytest -q"), "{rendered}");
    }

    #[test]
    fn drain_reader_bounded_reads_past_limit_to_eof_without_truncating_pipe() {
        let noisy = vec![b'x'; MAX_STDERR_CAPTURE_BYTES * 3 + 123];
        let mut cursor = std::io::Cursor::new(noisy.as_slice());
        let captured = drain_reader_bounded(&mut cursor, MAX_STDERR_CAPTURE_BYTES);
        assert_eq!(captured.len(), MAX_STDERR_CAPTURE_BYTES);
        assert_eq!(
            cursor.position() as usize,
            noisy.len(),
            "reader must be drained all the way to EOF"
        );
    }

    #[test]
    fn read_bounded_line_lossy_handles_split_multibyte_utf8_and_drains_remaining_lines() {
        let mut stream = vec![b'a'; 15];
        stream.extend_from_slice("é".as_bytes()); // bytes 15..17 -> split across limit=16
        stream.extend_from_slice(b"tail\nsecond line\n");
        let mut reader = BufReader::new(std::io::Cursor::new(stream));

        let first = read_bounded_line_lossy(&mut reader, 16).expect("first line");
        assert!(first.starts_with("aaaaaaaaaaaaaaa"), "{first}");
        let second = read_bounded_line_lossy(&mut reader, 16).expect("second line");
        assert_eq!(second, "second line\n");
        assert!(read_bounded_line_lossy(&mut reader, 16).is_none());
    }

    #[test]
    fn codex_command_adds_skip_git_repo_check_only_outside_git_worktree() {
        let base = std::env::temp_dir().join(format!(
            "assertledger-codex-git-check-{}",
            std::process::id()
        ));
        let non_git = base.join("plain");
        let git_repo = base.join("with-git");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&non_git).expect("mkdir non_git");
        std::fs::create_dir_all(git_repo.join(".git")).expect("mkdir .git");

        let spec_plain = build_provider_command(
            AiProvider::Codex,
            Path::new("/usr/bin/codex"),
            &non_git,
            "prompt",
        );
        assert!(
            spec_plain
                .args
                .contains(&"--skip-git-repo-check".to_string()),
            "non-git project should pass --skip-git-repo-check: {:?}",
            spec_plain.args
        );

        let spec_git = build_provider_command(
            AiProvider::Codex,
            Path::new("/usr/bin/codex"),
            &git_repo,
            "prompt",
        );
        assert!(
            !spec_git.args.contains(&"--skip-git-repo-check".to_string()),
            "git repo should omit --skip-git-repo-check: {:?}",
            spec_git.args
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
