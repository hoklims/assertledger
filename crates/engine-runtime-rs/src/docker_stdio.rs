//! Docker stdio HTTP control subprocess (`src/engine/docker-stdio.ts:155-522`).

#![forbid(unsafe_code)]

use crate::process::{
    BoundedProcessResult, CapturedOutput, ProcessInput, ProcessOutcome, ProcessResult,
};
use engine_rs::common::sha256_hex;
use engine_rs::docker_stdio::{ExpectedContainerIdentity, build_docker_create_request};
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

const HANDSHAKE_BYTES: usize = 1_048_576;
const HANDSHAKE_TIMEOUT_MS: u64 = 30_000;
const CLOSE_TIMEOUT_MS: u64 = 5_000;
const MAX_HEADER_BYTES: usize = 16_384;

fn unavailable() -> String {
    "CONTAINER_STDIO_UNAVAILABLE".to_string()
}

fn field<'a>(args: &'a [String], key: &str) -> Result<&'a str, String> {
    let prefix = format!("{key}=");
    let mut found: Option<&'a str> = None;
    for arg in args {
        if let Some(rest) = arg.strip_prefix(&prefix) {
            if found.is_some() {
                return Err(unavailable());
            }
            found = Some(rest);
        }
    }
    found.ok_or_else(unavailable)
}

fn re_name() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^assertledger-[\w-]+$").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

fn re_image_pin() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"@sha256:([a-f0-9]{64})$").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

fn re_hex64() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-f0-9]{64}$").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

fn re_api_version() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^1\.(\d+)$").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            );
        if unreserved {
            out.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

fn validate_container_name(name: Option<&str>) -> Result<String, String> {
    let name = name.ok_or_else(unavailable)?;
    if !re_name()?.is_match(name) {
        return Err(unavailable());
    }
    Ok(percent_encode_component(name))
}

struct StdioInner {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    alive: bool,
    api: String,
    configuration_bytes: HashMap<String, usize>,
}

/// Persistent Docker stdio HTTP control connection (`openDockerStdioControl`).
pub struct DockerStdioControl {
    executable: String,
    prefix: Vec<String>,
    expected_image_ref: String,
    inner: Mutex<StdioInner>,
}

impl DockerStdioControl {
    pub async fn open(
        command: &[String],
        cwd: &str,
        expected: &ExpectedContainerIdentity,
    ) -> Result<Self, String> {
        let executable = command.first().ok_or_else(unavailable)?;
        if executable.is_empty()
            || command
                .iter()
                .any(|arg| arg.is_empty() || arg.contains('\0'))
        {
            return Err(unavailable());
        }
        let prefix: Vec<String> = command[1..].to_vec();
        let mut spawn_args = prefix.clone();
        spawn_args.extend(["system".to_string(), "dial-stdio".to_string()]);

        let mut cmd = Command::new(executable);
        cmd.args(&spawn_args)
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd.spawn().map_err(|_| unavailable())?;
        let stdin = child.stdin.take().ok_or_else(unavailable)?;
        let stdout = BufReader::new(child.stdout.take().ok_or_else(unavailable)?);
        if let Some(mut stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let mut total = 0usize;
                loop {
                    match stderr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            total = total.saturating_add(n);
                            if total > HANDSHAKE_BYTES {
                                break;
                            }
                        }
                    }
                }
            });
        }

        let control = Self {
            executable: executable.clone(),
            prefix,
            expected_image_ref: expected.image_reference.clone(),
            inner: Mutex::new(StdioInner {
                child,
                stdin,
                stdout,
                alive: true,
                api: String::new(),
                configuration_bytes: HashMap::new(),
            }),
        };

        if let Err(err) = control.handshake(expected).await {
            control.close().await;
            return Err(err);
        }
        Ok(control)
    }

    pub async fn is_alive(&self) -> bool {
        self.inner.lock().await.alive
    }

    pub async fn close(&self) {
        let mut guard = self.inner.lock().await;
        guard.alive = false;
        let _ = guard.child.start_kill();
        let _ =
            tokio::time::timeout(Duration::from_millis(CLOSE_TIMEOUT_MS), guard.child.wait()).await;
    }

    async fn handshake(&self, expected: &ExpectedContainerIdentity) -> Result<(), String> {
        let version = self.get_json("/version").await?;
        let api_ver = version
            .get("ApiVersion")
            .and_then(Value::as_str)
            .ok_or_else(unavailable)?;
        let caps = re_api_version()?
            .captures(api_ver)
            .ok_or_else(unavailable)?;
        let minor: u64 = caps
            .get(1)
            .ok_or_else(unavailable)?
            .as_str()
            .parse()
            .map_err(|_| unavailable())?;
        if minor < 41
            || version.get("Version").and_then(Value::as_str)
                != Some(expected.server_version.as_str())
            || version.get("Os").and_then(Value::as_str) != Some(expected.server_os.as_str())
            || version.get("Arch").and_then(Value::as_str)
                != Some(expected.server_architecture.as_str())
        {
            return Err(unavailable());
        }
        let api = format!("/v1.{}", minor.min(55));
        {
            let mut guard = self.inner.lock().await;
            guard.api = api.clone();
        }
        let info = self.get_json(&format!("{api}/info")).await?;
        let image = self
            .get_json(&format!(
                "{api}/images/{}/json",
                percent_encode_component(&expected.image_reference)
            ))
            .await?;

        let mut actual_sec: Vec<String> = info
            .get("SecurityOptions")
            .and_then(Value::as_array)
            .ok_or_else(unavailable)?
            .iter()
            .map(|v| v.as_str().map(String::from).ok_or_else(unavailable))
            .collect::<Result<Vec<_>, _>>()?;
        actual_sec.sort();
        let mut expected_sec = expected.security_options.clone();
        expected_sec.sort();

        if info.get("OSType").and_then(Value::as_str) != Some("linux")
            || info.get("CgroupVersion").and_then(Value::as_str)
                != Some(expected.cgroup_version.as_str())
            || actual_sec != expected_sec
            || image.get("Id").and_then(Value::as_str) != Some(expected.image_id.as_str())
            || image.get("Os").and_then(Value::as_str) != Some(expected.image_os.as_str())
            || image.get("Architecture").and_then(Value::as_str)
                != Some(expected.image_architecture.as_str())
        {
            return Err(unavailable());
        }

        let pin_caps = re_image_pin()?
            .captures(&expected.image_reference)
            .ok_or_else(unavailable)?;
        let pin = pin_caps.get(1).ok_or_else(unavailable)?.as_str();
        let id_matches = image.get("Id").and_then(Value::as_str) == Some(&format!("sha256:{pin}"));
        let digest_matches = image
            .get("RepoDigests")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|d| {
                    d.as_str()
                        .is_some_and(|s| s.ends_with(&format!("@sha256:{pin}")))
                })
            });
        if !id_matches && !digest_matches {
            return Err(unavailable());
        }
        Ok(())
    }

    async fn get_json(&self, path: &str) -> Result<Map<String, Value>, String> {
        let (status, bytes) = self
            .exchange(
                "GET",
                path,
                HANDSHAKE_TIMEOUT_MS,
                HANDSHAKE_BYTES,
                None,
                None,
            )
            .await?;
        if status != 200 {
            return Err(unavailable());
        }
        let parsed: Value = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
        parsed.as_object().cloned().ok_or_else(unavailable)
    }

    async fn exchange(
        &self,
        method: &str,
        url: &str,
        timeout_ms: u64,
        maximum_bytes: usize,
        content_type: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        if timeout_ms == 0 {
            return Err(unavailable());
        }
        let mut guard = self.inner.lock().await;
        if !guard.alive {
            return Err(unavailable());
        }
        let res = tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            Self::exchange_locked(&mut guard, method, url, maximum_bytes, content_type, body),
        )
        .await;
        match res {
            Ok(Ok(val)) => Ok(val),
            _ => {
                guard.alive = false;
                let _ = guard.child.start_kill();
                Err(unavailable())
            }
        }
    }

    async fn exchange_locked(
        inner: &mut StdioInner,
        method: &str,
        url: &str,
        maximum_bytes: usize,
        content_type: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        let mut req = format!("{method} {url} HTTP/1.1\r\nHost: docker\r\n");
        if let Some(ct) = content_type {
            req.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        if let Some(bytes) = body {
            req.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
        }
        req.push_str("\r\n");
        inner
            .stdin
            .write_all(req.as_bytes())
            .await
            .map_err(|_| unavailable())?;
        if let Some(bytes) = body {
            inner
                .stdin
                .write_all(bytes)
                .await
                .map_err(|_| unavailable())?;
        }
        inner.stdin.flush().await.map_err(|_| unavailable())?;

        let mut status_line = String::new();
        let n = inner
            .stdout
            .read_line(&mut status_line)
            .await
            .map_err(|_| unavailable())?;
        if n == 0 || status_line.len() > MAX_HEADER_BYTES {
            return Err(unavailable());
        }
        let mut parts = status_line.split_whitespace();
        let _http = parts.next().ok_or_else(unavailable)?;
        let status: u16 = parts
            .next()
            .ok_or_else(unavailable)?
            .parse()
            .map_err(|_| unavailable())?;

        let mut header_bytes = status_line.len();
        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        loop {
            let mut line = String::new();
            let read = inner
                .stdout
                .read_line(&mut line)
                .await
                .map_err(|_| unavailable())?;
            if read == 0 {
                return Err(unavailable());
            }
            header_bytes = header_bytes.saturating_add(read);
            if header_bytes > MAX_HEADER_BYTES {
                return Err(unavailable());
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_length = Some(v.trim().parse().map_err(|_| unavailable())?);
                } else if k.eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
            }
        }

        let mut out = Vec::new();
        if status == 204 || status == 304 {
            // No body.
        } else if chunked {
            loop {
                let mut size_line = String::new();
                let read = inner
                    .stdout
                    .read_line(&mut size_line)
                    .await
                    .map_err(|_| unavailable())?;
                if read == 0 {
                    return Err(unavailable());
                }
                let size_hex = size_line.trim().split(';').next().unwrap_or("").trim();
                let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| unavailable())?;
                if chunk_len == 0 {
                    let mut trailer = String::new();
                    let _ = inner.stdout.read_line(&mut trailer).await;
                    break;
                }
                if out.len().saturating_add(chunk_len) > maximum_bytes {
                    return Err(unavailable());
                }
                let start = out.len();
                out.resize(start + chunk_len, 0);
                inner
                    .stdout
                    .read_exact(&mut out[start..])
                    .await
                    .map_err(|_| unavailable())?;
                let mut crlf = [0u8; 2];
                inner
                    .stdout
                    .read_exact(&mut crlf)
                    .await
                    .map_err(|_| unavailable())?;
            }
        } else if let Some(len) = content_length {
            if len > maximum_bytes {
                return Err(unavailable());
            }
            out.resize(len, 0);
            inner
                .stdout
                .read_exact(&mut out)
                .await
                .map_err(|_| unavailable())?;
        }

        if !(200..300).contains(&status) {
            return Err(unavailable());
        }
        Ok((status, out))
    }

    pub async fn run(
        &self,
        input: &ProcessInput,
        standard_input: Option<&[u8]>,
    ) -> BoundedProcessResult {
        let started = Instant::now();
        match self.run_inner(input, standard_input).await {
            Ok(bytes) => {
                let total = bytes.len();
                BoundedProcessResult {
                    process: ProcessResult {
                        outcome: ProcessOutcome::Pass,
                        exit_code: Some(0),
                        signal: None,
                        timed_out: false,
                        duration_ms: started.elapsed().as_millis() as u64,
                        stdout: CapturedOutput::from_bytes(&bytes, total, false),
                        stderr: CapturedOutput::empty(),
                        error: None,
                    },
                    stdout_bytes: bytes,
                }
            }
            Err(_) => {
                {
                    let mut guard = self.inner.lock().await;
                    guard.alive = false;
                    let _ = guard.child.start_kill();
                }
                BoundedProcessResult {
                    process: ProcessResult {
                        outcome: ProcessOutcome::InfraError,
                        exit_code: None,
                        signal: None,
                        timed_out: false,
                        duration_ms: started.elapsed().as_millis() as u64,
                        stdout: CapturedOutput::empty(),
                        stderr: CapturedOutput::empty(),
                        error: Some(unavailable()),
                    },
                    stdout_bytes: Vec::new(),
                }
            }
        }
    }

    async fn run_inner(
        &self,
        input: &ProcessInput,
        standard_input: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
        if input.executable != self.executable
            || input.args.len() < self.prefix.len()
            || input.args[..self.prefix.len()] != self.prefix[..]
        {
            return Err(unavailable());
        }
        let args = &input.args[self.prefix.len()..];
        let is_cp_upload =
            args.len() == 4 && args[0] == "cp" && args[1] == "--archive" && args[2] == "-";
        if standard_input.is_some() && !is_cp_upload {
            return Err(unavailable());
        }
        let api = { self.inner.lock().await.api.clone() };
        let output: Vec<u8> = match args.first().map(String::as_str) {
            Some("create") => {
                let payload = build_docker_create_request(args)?;
                if payload.get("Image").and_then(Value::as_str)
                    != Some(self.expected_image_ref.as_str())
                    || standard_input.is_some()
                {
                    return Err(unavailable());
                }
                let body = serde_json::to_vec(&payload).map_err(|_| unavailable())?;
                let name = field(args, "--name")?;
                {
                    self.inner
                        .lock()
                        .await
                        .configuration_bytes
                        .insert(name.to_string(), body.len());
                }
                let (status, bytes) = self
                    .exchange(
                        "POST",
                        &format!(
                            "{api}/containers/create?name={}",
                            percent_encode_component(name)
                        ),
                        input.timeout_ms,
                        input.maximum_output_bytes,
                        Some("application/json"),
                        Some(&body),
                    )
                    .await?;
                if status != 201 {
                    return Err(unavailable());
                }
                let parsed: Value = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
                let id = parsed
                    .as_object()
                    .and_then(|o| o.get("Id"))
                    .and_then(Value::as_str)
                    .ok_or_else(unavailable)?;
                if !re_hex64()?.is_match(id) {
                    return Err(unavailable());
                }
                format!("{id}\n").into_bytes()
            }
            Some("cp") if is_cp_upload => {
                let dest = args.get(3).ok_or_else(unavailable)?;
                let container_name = dest
                    .strip_suffix(":/assertledger")
                    .ok_or_else(unavailable)?;
                let encoded = validate_container_name(Some(container_name))?;
                let body = standard_input.ok_or_else(unavailable)?;
                let (status, _) = self
                    .exchange(
                        "PUT",
                        &format!(
                            "{api}/containers/{encoded}/archive?path=%2Fassertledger&copyUIDGID=true&noOverwriteDirNonDir=true"
                        ),
                        input.timeout_ms,
                        input.maximum_output_bytes,
                        Some("application/x-tar"),
                        Some(body),
                    )
                    .await?;
                if status != 200 {
                    return Err(unavailable());
                }
                Vec::new()
            }
            Some("inspect")
                if args.len() == 4
                    && args[1] == "--type=container"
                    && args[2] == "--format={{json .State}}" =>
            {
                let name = args.get(3).map(String::as_str);
                let encoded = validate_container_name(name)?;
                let cfg_len = {
                    let guard = self.inner.lock().await;
                    name.and_then(|n| guard.configuration_bytes.get(n).copied())
                        .unwrap_or(0)
                };
                let budget = input
                    .maximum_output_bytes
                    .saturating_add(HANDSHAKE_BYTES)
                    .saturating_add(6usize.saturating_mul(cfg_len));
                let (status, bytes) = self
                    .exchange(
                        "GET",
                        &format!("{api}/containers/{encoded}/json"),
                        input.timeout_ms,
                        budget,
                        None,
                        None,
                    )
                    .await?;
                if status != 200 {
                    return Err(unavailable());
                }
                let parsed: Value = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
                let state = parsed
                    .as_object()
                    .and_then(|o| o.get("State"))
                    .and_then(Value::as_object)
                    .ok_or_else(unavailable)?;
                serde_json::to_vec(state).map_err(|_| unavailable())?
            }
            Some("cp") if args.len() == 3 && args[2] == "-" => {
                let src = args.get(1).ok_or_else(unavailable)?;
                let container_name = src
                    .strip_suffix(":/assertledger/out/result.json")
                    .ok_or_else(unavailable)?;
                let encoded = validate_container_name(Some(container_name))?;
                let (status, bytes) = self
                    .exchange(
                        "GET",
                        &format!(
                            "{api}/containers/{encoded}/archive?path=%2Fassertledger%2Fout%2Fresult.json"
                        ),
                        input.timeout_ms,
                        input.maximum_output_bytes,
                        None,
                        None,
                    )
                    .await?;
                if status != 200 {
                    return Err(unavailable());
                }
                bytes
            }
            Some("kill") if args.len() == 2 => {
                let encoded = validate_container_name(args.get(1).map(String::as_str))?;
                let (status, _) = self
                    .exchange(
                        "POST",
                        &format!("{api}/containers/{encoded}/kill"),
                        input.timeout_ms,
                        input.maximum_output_bytes,
                        None,
                        None,
                    )
                    .await?;
                if status != 204 {
                    return Err(unavailable());
                }
                Vec::new()
            }
            Some("rm") if args.len() == 4 && args[1] == "--force" && args[2] == "--volumes" => {
                let name = args.get(3).map(String::as_str);
                let encoded = validate_container_name(name)?;
                let (status, _) = self
                    .exchange(
                        "DELETE",
                        &format!("{api}/containers/{encoded}?force=true&v=true"),
                        input.timeout_ms,
                        input.maximum_output_bytes,
                        None,
                        None,
                    )
                    .await?;
                if status != 204 {
                    return Err(unavailable());
                }
                if let Some(n) = name {
                    self.inner.lock().await.configuration_bytes.remove(n);
                }
                Vec::new()
            }
            _ => return Err(unavailable()),
        };

        if output.len() > input.maximum_output_bytes {
            return Err(unavailable());
        }
        let _ = sha256_hex(&output);
        Ok(output)
    }
}
