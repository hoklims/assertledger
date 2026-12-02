//! Bounded process execution and SHA-256 output accumulation (`src/engine/index.ts:214-610`).
//!
//! Safety invariant (AGENTS.md / ADR-006): commands are ALWAYS executed as
//! executable + argument arrays via `tokio::process::Command::new`; shell-string
//! execution is never used.

#![forbid(unsafe_code)]

use engine_rs::common::{node_realpath, sha256_hex};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

const PROCESS_TERMINATION_GRACE_MS: u64 = 250;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInput {
    pub executable: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub environment: IndexMap<String, String>,
    pub timeout_ms: u64,
    pub maximum_output_bytes: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProcessOutcome {
    #[serde(rename = "PASS")]
    Pass,
    #[serde(rename = "PROCESS_CRASH")]
    ProcessCrash,
    #[serde(rename = "TIMEOUT")]
    Timeout,
    #[serde(rename = "INFRA_ERROR")]
    InfraError,
}

impl ProcessOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::ProcessCrash => "PROCESS_CRASH",
            Self::Timeout => "TIMEOUT",
            Self::InfraError => "INFRA_ERROR",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CapturedOutput {
    pub text: String,
    pub total_bytes: usize,
    pub truncated: bool,
    pub digest: String,
}

impl CapturedOutput {
    pub fn empty() -> Self {
        Self {
            text: String::new(),
            total_bytes: 0,
            truncated: false,
            digest: "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .to_string(),
        }
    }

    pub fn from_bytes(bytes: &[u8], total_bytes: usize, truncated: bool) -> Self {
        Self {
            text: String::from_utf8_lossy(bytes).into_owned(),
            total_bytes,
            truncated,
            digest: format!("sha256:{}", sha256_hex(bytes)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessResult {
    pub outcome: ProcessOutcome,
    pub exit_code: Option<i32>,
    pub signal: Option<String>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: CapturedOutput,
    pub stderr: CapturedOutput,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BoundedProcessResult {
    pub process: ProcessResult,
    pub stdout_bytes: Vec<u8>,
}

pub struct OutputAccumulator {
    hasher: Sha256,
    captured: Vec<u8>,
    maximum_bytes: usize,
    total_bytes: usize,
}

impl OutputAccumulator {
    pub fn new(maximum_bytes: usize) -> Self {
        Self {
            hasher: Sha256::new(),
            captured: Vec::new(),
            maximum_bytes,
            total_bytes: 0,
        }
    }

    pub fn add(&mut self, chunk: &[u8]) {
        self.hasher.update(chunk);
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        let remaining = self.maximum_bytes.saturating_sub(self.captured.len());
        if remaining > 0 {
            let take = remaining.min(chunk.len());
            self.captured.extend_from_slice(&chunk[..take]);
        }
    }

    pub fn captured_bytes(&self) -> Vec<u8> {
        self.captured.clone()
    }

    pub fn finish(self) -> (CapturedOutput, Vec<u8>) {
        let digest_bytes = self.hasher.finalize();
        let mut digest = String::with_capacity(7 + 64);
        digest.push_str("sha256:");
        for b in digest_bytes {
            use std::fmt::Write;
            let _ = write!(&mut digest, "{b:02x}");
        }
        let decoded = String::from_utf8_lossy(&self.captured);
        let mut text = String::new();
        let mut encoded_bytes = 0usize;
        for ch in decoded.chars() {
            let ch_len = ch.len_utf8();
            if encoded_bytes.saturating_add(ch_len) > self.maximum_bytes {
                break;
            }
            text.push(ch);
            encoded_bytes += ch_len;
        }
        let output = CapturedOutput {
            text,
            total_bytes: self.total_bytes,
            truncated: self.total_bytes > self.captured.len(),
            digest,
        };
        (output, self.captured)
    }
}

pub fn validate_process_input(input: &ProcessInput) -> Result<(), String> {
    if input.executable.is_empty() {
        return Err("TypeError: INVALID_EXECUTABLE".to_string());
    }
    if input.cwd.is_empty() {
        return Err("TypeError: INVALID_CWD".to_string());
    }
    if input.timeout_ms == 0 {
        return Err("TypeError: INVALID_TIMEOUT_MS".to_string());
    }
    if input.maximum_output_bytes == 0 {
        return Err("TypeError: INVALID_MAXIMUM_OUTPUT_BYTES".to_string());
    }
    for key in input.environment.keys() {
        if key.contains('=') {
            return Err("TypeError: INVALID_ENVIRONMENT".to_string());
        }
    }
    Ok(())
}

/// Terminate a process tree cleanly using argv-only commands (never shell strings).
pub async fn terminate_process_tree(pid: Option<u32>) {
    let Some(pid) = pid else {
        return;
    };
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill.exe")
            .args(["/pid", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-9", &format!("-{pid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
        let _ = Command::new("kill")
            .args(["-9", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
}

/// Port of `runProcess` (`src/engine/index.ts:503`).
pub async fn run_process(input: ProcessInput) -> Result<ProcessResult, String> {
    let bounded = run_bounded_process(input, None).await?;
    Ok(bounded.process)
}

/// Port of `runBoundedProcess` (`src/engine/index.ts:514`).
pub async fn run_bounded_process(
    input: ProcessInput,
    stdin_bytes: Option<Vec<u8>>,
) -> Result<BoundedProcessResult, String> {
    validate_process_input(&input)?;
    let cwd =
        node_realpath(Path::new(&input.cwd)).map_err(|e| format!("TypeError: INVALID_CWD: {e}"))?;
    let meta = std::fs::metadata(&cwd).map_err(|e| format!("TypeError: INVALID_CWD: {e}"))?;
    if !meta.is_dir() {
        return Err("TypeError: INVALID_CWD".to_string());
    }

    let started = Instant::now();
    let mut cmd = Command::new(&input.executable);
    cmd.args(&input.args).current_dir(&cwd).env_clear();

    // Match Node.js/libuv Windows `make_program_env` behavior: preserve minimal
    // OS-required system variables when not explicitly supplied by the caller so
    // child runtimes (e.g. `node --test` worker isolation on Windows Server) can
    // initialize DLLs, Winsock/IPC, and temp paths without leaking host secrets.
    #[cfg(windows)]
    {
        const WINDOWS_SYSTEM_VARS: &[&str] = &[
            "SystemRoot",
            "SystemDrive",
            "WINDIR",
            "TEMP",
            "TMP",
            "ComSpec",
        ];
        for key in WINDOWS_SYSTEM_VARS {
            let already_set = input
                .environment
                .keys()
                .any(|k| k.eq_ignore_ascii_case(key));
            if !already_set && let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
    }

    cmd.envs(input.environment.iter())
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return Ok(BoundedProcessResult {
                process: ProcessResult {
                    outcome: ProcessOutcome::InfraError,
                    exit_code: None,
                    signal: None,
                    timed_out: false,
                    duration_ms: started.elapsed().as_millis() as u64,
                    stdout: CapturedOutput::empty(),
                    stderr: CapturedOutput::empty(),
                    error: Some(err.to_string()),
                },
                stdout_bytes: Vec::new(),
            });
        }
    };

    let pid = child.id();
    let max_out = input.maximum_output_bytes;

    let stdout_handle = child.stdout.take().map(|mut reader| {
        tokio::spawn(async move {
            let mut acc = OutputAccumulator::new(max_out);
            let mut buf = [0u8; 16_384];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => acc.add(&buf[..n]),
                }
            }
            acc.finish()
        })
    });

    let stderr_handle = child.stderr.take().map(|mut reader| {
        tokio::spawn(async move {
            let mut acc = OutputAccumulator::new(max_out);
            let mut buf = [0u8; 16_384];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => acc.add(&buf[..n]),
                }
            }
            acc.finish()
        })
    });

    let stdin_handle = match (stdin_bytes, child.stdin.take()) {
        (Some(bytes), Some(mut writer)) => Some(tokio::spawn(async move {
            let res = writer.write_all(&bytes).await;
            let _ = writer.shutdown().await;
            res.map_err(|e| e.to_string())
        })),
        _ => None,
    };

    let timeout = Duration::from_millis(input.timeout_ms);
    let mut timed_out = false;
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => Some(status),
        Ok(Err(_)) => None,
        Err(_) => {
            timed_out = true;
            let _ = child.start_kill();
            terminate_process_tree(pid).await;
            match tokio::time::timeout(
                Duration::from_millis(PROCESS_TERMINATION_GRACE_MS),
                child.wait(),
            )
            .await
            {
                Ok(Ok(s)) => Some(s),
                _ => None,
            }
        }
    };

    let input_error = match stdin_handle {
        Some(h) => {
            match tokio::time::timeout(Duration::from_millis(PROCESS_TERMINATION_GRACE_MS), h).await
            {
                Ok(Ok(Err(e))) => Some(e),
                Ok(Err(e)) => Some(e.to_string()),
                _ => None,
            }
        }
        None => None,
    };

    let (stdout, stdout_bytes) = match stdout_handle {
        Some(h) => {
            if timed_out {
                match tokio::time::timeout(Duration::from_millis(PROCESS_TERMINATION_GRACE_MS), h)
                    .await
                {
                    Ok(Ok(res)) => res,
                    _ => (CapturedOutput::empty(), Vec::new()),
                }
            } else {
                h.await
                    .unwrap_or_else(|_| (CapturedOutput::empty(), Vec::new()))
            }
        }
        None => (CapturedOutput::empty(), Vec::new()),
    };

    let (stderr, _) = match stderr_handle {
        Some(h) => {
            if timed_out {
                match tokio::time::timeout(Duration::from_millis(PROCESS_TERMINATION_GRACE_MS), h)
                    .await
                {
                    Ok(Ok(res)) => res,
                    _ => (CapturedOutput::empty(), Vec::new()),
                }
            } else {
                h.await
                    .unwrap_or_else(|_| (CapturedOutput::empty(), Vec::new()))
            }
        }
        None => (CapturedOutput::empty(), Vec::new()),
    };

    let exit_code = status.and_then(|s| s.code());
    let signal = extract_signal(status);
    let outcome = if timed_out {
        ProcessOutcome::Timeout
    } else if input_error.is_some() || status.is_none() {
        ProcessOutcome::InfraError
    } else if exit_code == Some(0) {
        ProcessOutcome::Pass
    } else {
        ProcessOutcome::ProcessCrash
    };

    Ok(BoundedProcessResult {
        process: ProcessResult {
            outcome,
            exit_code,
            signal,
            timed_out,
            duration_ms: started.elapsed().as_millis() as u64,
            stdout,
            stderr,
            error: input_error,
        },
        stdout_bytes,
    })
}

#[cfg(unix)]
fn extract_signal(status: Option<std::process::ExitStatus>) -> Option<String> {
    use std::os::unix::process::ExitStatusExt;
    status.and_then(|s| s.signal()).map(|sig| match sig {
        1 => "SIGHUP".to_string(),
        2 => "SIGINT".to_string(),
        3 => "SIGQUIT".to_string(),
        6 => "SIGABRT".to_string(),
        9 => "SIGKILL".to_string(),
        11 => "SIGSEGV".to_string(),
        13 => "SIGPIPE".to_string(),
        15 => "SIGTERM".to_string(),
        other => format!("SIG{other}"),
    })
}

#[cfg(not(unix))]
fn extract_signal(_status: Option<std::process::ExitStatus>) -> Option<String> {
    None
}
