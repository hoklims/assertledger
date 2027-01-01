//! Docker stdio HTTP control subprocess (`src/engine/docker-stdio.ts:155-522`).

use crate::process::{
    BoundedProcessResult, CapturedOutput, OutputAccumulator, ProcessInput, ProcessOutcome,
    ProcessResult,
};
use assertledger_engine::common::sha256_hex;
use assertledger_engine::container::validate_container_output_file_name;
use assertledger_engine::docker_stdio::{
    ExpectedContainerIdentity, build_docker_create_request, field, unavailable,
};
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, Semaphore};

const HANDSHAKE_BYTES: usize = 1_048_576;
const HANDSHAKE_TIMEOUT_MS: u64 = 30_000;
const CLOSE_TIMEOUT_MS: u64 = 5_000;
const MAX_HEADER_BYTES: usize = 16_384;
const ATTACH_READ_CHUNK_BYTES: usize = 16_384;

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

struct StdioSlot {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Drop for StdioSlot {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

pub struct PreSpawnedAttach {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Drop for PreSpawnedAttach {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

fn spawn_dial_stdio_child(
    executable: &str,
    prefix: &[String],
    cwd: &str,
) -> Result<(Child, ChildStdin, BufReader<ChildStdout>), String> {
    let mut spawn_args = prefix.to_vec();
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
            let mut buf = vec![0u8; 4096];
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
    Ok((child, stdin, stdout))
}

async fn read_bounded_line(
    reader: &mut BufReader<ChildStdout>,
    max_bytes: usize,
) -> Result<String, String> {
    let limit = (max_bytes.saturating_add(1)) as u64;
    let mut raw = Vec::new();
    let n = reader
        .take(limit)
        .read_until(b'\n', &mut raw)
        .await
        .map_err(|_| unavailable())?;
    if n == 0 || raw.len() > max_bytes {
        return Err(unavailable());
    }
    String::from_utf8(raw).map_err(|_| unavailable())
}

fn parse_http_status_line(status_line: &str) -> Result<(&str, u16), String> {
    let mut parts = status_line.split_whitespace();
    let http = parts.next().ok_or_else(unavailable)?;
    if !matches!(http, "HTTP/1.0" | "HTTP/1.1") {
        return Err(unavailable());
    }
    let status: u16 = parts
        .next()
        .ok_or_else(unavailable)?
        .parse()
        .map_err(|_| unavailable())?;
    Ok((http, status))
}

struct HttpResponseHead {
    status: u16,
    content_length: Option<usize>,
    chunked: bool,
    connection_close: bool,
}

async fn write_http_request(
    stdin: &mut ChildStdin,
    method: &str,
    url: &str,
    content_type: Option<&str>,
    body: Option<&[u8]>,
) -> Result<(), String> {
    let mut req = format!("{method} {url} HTTP/1.1\r\nHost: docker\r\n");
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if let Some(bytes) = body {
        req.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
    }
    req.push_str("\r\n");
    stdin
        .write_all(req.as_bytes())
        .await
        .map_err(|_| unavailable())?;
    if let Some(bytes) = body {
        stdin.write_all(bytes).await.map_err(|_| unavailable())?;
    }
    stdin.flush().await.map_err(|_| unavailable())
}

fn apply_http_header(
    head: &mut HttpResponseHead,
    http_version: &str,
    key: &str,
    val: &str,
) -> Result<(), String> {
    if key.eq_ignore_ascii_case("content-length") {
        let parsed: usize = val.trim().parse().map_err(|_| unavailable())?;
        if let Some(prev) = head.content_length
            && prev != parsed
        {
            return Err(unavailable());
        }
        head.content_length = Some(parsed);
    } else if key.eq_ignore_ascii_case("transfer-encoding") {
        if !val.trim().eq_ignore_ascii_case("chunked") {
            return Err(unavailable());
        }
        head.chunked = true;
    } else if key.eq_ignore_ascii_case("connection") {
        for token in val.split(',').map(str::trim) {
            if token.eq_ignore_ascii_case("close") {
                head.connection_close = true;
            } else if token.eq_ignore_ascii_case("keep-alive") && http_version == "HTTP/1.0" {
                head.connection_close = false;
            }
        }
    }
    Ok(())
}

async fn read_http_response_head(
    stdout: &mut BufReader<ChildStdout>,
) -> Result<HttpResponseHead, String> {
    let status_line = read_bounded_line(stdout, MAX_HEADER_BYTES).await?;
    let (http, status) = parse_http_status_line(&status_line)?;
    let http_version = http.to_string();

    let mut head = HttpResponseHead {
        status,
        content_length: None,
        chunked: false,
        connection_close: http_version == "HTTP/1.0",
    };
    let mut header_bytes = status_line.len();
    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(header_bytes);
        let line = read_bounded_line(stdout, remaining.max(1)).await?;
        header_bytes = header_bytes.saturating_add(line.len());
        if header_bytes > MAX_HEADER_BYTES {
            return Err(unavailable());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            apply_http_header(&mut head, &http_version, k, v)?;
        }
    }
    if head.chunked && head.content_length.is_some() {
        return Err(unavailable());
    }
    Ok(head)
}

async fn drain_chunked_trailers(stdout: &mut BufReader<ChildStdout>) -> Result<(), String> {
    let mut trailer_bytes = 0usize;
    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(trailer_bytes);
        let trailer = read_bounded_line(stdout, remaining.max(1)).await?;
        trailer_bytes = trailer_bytes.saturating_add(trailer.len());
        if trailer_bytes > MAX_HEADER_BYTES {
            return Err(unavailable());
        }
        if trailer.trim_end_matches(['\r', '\n']).is_empty() {
            return Ok(());
        }
    }
}

async fn read_chunked_body(
    stdout: &mut BufReader<ChildStdout>,
    maximum_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let size_line = read_bounded_line(stdout, MAX_HEADER_BYTES).await?;
        let size_hex = size_line.trim().split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(unavailable());
        }
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| unavailable())?;
        if chunk_len == 0 {
            drain_chunked_trailers(stdout).await?;
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > maximum_bytes {
            return Err(unavailable());
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        let dest = out.get_mut(start..).ok_or_else(unavailable)?;
        stdout.read_exact(dest).await.map_err(|_| unavailable())?;
        let mut crlf = [0u8; 2];
        stdout
            .read_exact(&mut crlf)
            .await
            .map_err(|_| unavailable())?;
        if crlf != *b"\r\n" {
            return Err(unavailable());
        }
    }
}

async fn read_eof_body(
    stdout: &mut BufReader<ChildStdout>,
    maximum_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 8192];
    loop {
        let n = stdout.read(&mut buf).await.map_err(|_| unavailable())?;
        if n == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(n) > maximum_bytes {
            return Err(unavailable());
        }
        let slice = buf.get(..n).ok_or_else(unavailable)?;
        out.extend_from_slice(slice);
    }
}

async fn exchange_on_slot(
    slot: &mut StdioSlot,
    method: &str,
    url: &str,
    maximum_bytes: usize,
    content_type: Option<&str>,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>, bool), String> {
    write_http_request(&mut slot.stdin, method, url, content_type, body).await?;
    let head = read_http_response_head(&mut slot.stdout).await?;

    let out = if head.status == 204 || head.status == 304 {
        Vec::new()
    } else if head.chunked {
        read_chunked_body(&mut slot.stdout, maximum_bytes).await?
    } else if let Some(len) = head.content_length {
        if len > maximum_bytes {
            return Err(unavailable());
        }
        let mut body_buf = vec![0u8; len];
        slot.stdout
            .read_exact(&mut body_buf)
            .await
            .map_err(|_| unavailable())?;
        body_buf
    } else if head.connection_close {
        read_eof_body(&mut slot.stdout, maximum_bytes).await?
    } else {
        return Err(unavailable());
    };

    Ok((head.status, out, head.connection_close))
}

fn verify_daemon_version(
    version: &Map<String, Value>,
    expected_server_version: &str,
    expected_server_os: &str,
    expected_server_architecture: &str,
) -> Result<String, String> {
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
        || version.get("Version").and_then(Value::as_str) != Some(expected_server_version)
        || version.get("Os").and_then(Value::as_str) != Some(expected_server_os)
        || version.get("Arch").and_then(Value::as_str) != Some(expected_server_architecture)
    {
        return Err(unavailable());
    }
    Ok(format!("/v1.{}", minor.min(55)))
}

fn verify_daemon_info_and_image(
    info: &Map<String, Value>,
    image: &Map<String, Value>,
    expected: &ExpectedContainerIdentity,
) -> Result<(), String> {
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
        || info
            .get("CgroupVersion")
            .and_then(Value::as_str)
            .unwrap_or("")
            != expected.cgroup_version.as_str()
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

async fn send_and_verify_attach_upgrade(
    attach: &mut PreSpawnedAttach,
    api: &str,
    encoded: &str,
) -> Result<(), String> {
    let req = format!(
        "POST {api}/containers/{encoded}/attach?stream=1&stdout=1&stderr=1 HTTP/1.1\r\n\
         Host: docker\r\n\
         Connection: Upgrade\r\n\
         Upgrade: tcp\r\n\
         \r\n"
    );
    attach
        .stdin
        .write_all(req.as_bytes())
        .await
        .map_err(|_| unavailable())?;
    attach.stdin.flush().await.map_err(|_| unavailable())?;

    let status_line = read_bounded_line(&mut attach.stdout, MAX_HEADER_BYTES).await?;
    let (_, status) = parse_http_status_line(&status_line)?;
    if status != 101 {
        return Err(unavailable());
    }
    let mut header_bytes = status_line.len();
    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(header_bytes);
        let line = read_bounded_line(&mut attach.stdout, remaining.max(1)).await?;
        header_bytes = header_bytes.saturating_add(line.len());
        if header_bytes > MAX_HEADER_BYTES {
            return Err(unavailable());
        }
        if line.trim_end_matches(['\r', '\n']).is_empty() {
            return Ok(());
        }
    }
}

async fn drain_multiplexed_attach_stream(
    attach_stdout: &mut BufReader<ChildStdout>,
    stdout_acc: &mut OutputAccumulator,
    stderr_acc: &mut OutputAccumulator,
) -> Result<(), String> {
    let mut chunk = vec![0u8; ATTACH_READ_CHUNK_BYTES];
    loop {
        let mut hdr = [0u8; 8];
        let (first_byte, rest_hdr) = hdr.split_first_mut().ok_or_else(unavailable)?;
        let first = attach_stdout
            .read(std::slice::from_mut(first_byte))
            .await
            .map_err(|_| unavailable())?;
        if first == 0 {
            return Ok(());
        }
        attach_stdout
            .read_exact(rest_hdr)
            .await
            .map_err(|_| unavailable())?;
        let [stream_type, p1, p2, p3, b0, b1, b2, b3] = hdr;
        if p1 != 0 || p2 != 0 || p3 != 0 || !matches!(stream_type, 1 | 2) {
            return Err(unavailable());
        }
        let mut remaining = u32::from_be_bytes([b0, b1, b2, b3]) as usize;
        while remaining > 0 {
            let take = remaining.min(chunk.len());
            let buf_slice = chunk.get_mut(..take).ok_or_else(unavailable)?;
            attach_stdout
                .read_exact(buf_slice)
                .await
                .map_err(|_| unavailable())?;
            if stream_type == 1 {
                stdout_acc.add(buf_slice);
            } else {
                stderr_acc.add(buf_slice);
            }
            remaining -= take;
        }
    }
}

enum ControlCallOutcome {
    Pass(Vec<u8>),
    NonZero { exit_code: i32 },
}

/// Persistent pooled Docker stdio HTTP control connection (`openDockerStdioControl`).
pub struct DockerStdioControl {
    executable: String,
    prefix: Vec<String>,
    cwd: String,
    expected_image_ref: String,
    expected_server_version: String,
    expected_server_os: String,
    expected_server_architecture: String,
    api: String,
    closed: AtomicBool,
    pool_sem: Semaphore,
    idle_slots: Mutex<Vec<StdioSlot>>,
    configuration_bytes: Mutex<HashMap<String, usize>>,
}

impl DockerStdioControl {
    pub async fn open(
        command: &[String],
        cwd: &str,
        expected: &ExpectedContainerIdentity,
    ) -> Result<Self, String> {
        Self::open_with_pool_size(command, cwd, expected, 1).await
    }

    pub async fn open_with_pool_size(
        command: &[String],
        cwd: &str,
        expected: &ExpectedContainerIdentity,
        pool_size: usize,
    ) -> Result<Self, String> {
        let (executable, rest) = command.split_first().ok_or_else(unavailable)?;
        if executable.is_empty()
            || command
                .iter()
                .any(|arg| arg.is_empty() || arg.contains('\0'))
        {
            return Err(unavailable());
        }
        let prefix: Vec<String> = rest.to_vec();
        let (child, stdin, stdout) = spawn_dial_stdio_child(executable, &prefix, cwd)?;
        let mut first_slot = StdioSlot {
            child,
            stdin,
            stdout,
        };

        let api = match Self::handshake_slot(&mut first_slot, expected).await {
            Ok(api) => api,
            Err(err) => {
                let _ = first_slot.child.start_kill();
                let _ = tokio::time::timeout(
                    Duration::from_millis(CLOSE_TIMEOUT_MS),
                    first_slot.child.wait(),
                )
                .await;
                return Err(err);
            }
        };

        let permits = pool_size.clamp(1, 16);
        Ok(Self {
            executable: executable.clone(),
            prefix,
            cwd: cwd.to_string(),
            expected_image_ref: expected.image_reference.clone(),
            expected_server_version: expected.server_version.clone(),
            expected_server_os: expected.server_os.clone(),
            expected_server_architecture: expected.server_architecture.clone(),
            api,
            closed: AtomicBool::new(false),
            pool_sem: Semaphore::new(permits),
            idle_slots: Mutex::new(vec![first_slot]),
            configuration_bytes: Mutex::new(HashMap::new()),
        })
    }

    pub async fn is_alive(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }

    pub async fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let drained: Vec<StdioSlot> = {
            let mut guard = self.idle_slots.lock().await;
            std::mem::take(&mut *guard)
        };
        for mut slot in drained {
            let _ = slot.child.start_kill();
            let _ =
                tokio::time::timeout(Duration::from_millis(CLOSE_TIMEOUT_MS), slot.child.wait())
                    .await;
        }
    }

    pub fn spawn_attach_stream(&self) -> Result<PreSpawnedAttach, String> {
        if self.closed.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        let (child, stdin, stdout) =
            spawn_dial_stdio_child(&self.executable, &self.prefix, &self.cwd)?;
        Ok(PreSpawnedAttach {
            child,
            stdin,
            stdout,
        })
    }

    async fn get_json_on_slot(
        slot: &mut StdioSlot,
        path: &str,
    ) -> Result<Map<String, Value>, String> {
        let (status, bytes, close) = tokio::time::timeout(
            Duration::from_millis(HANDSHAKE_TIMEOUT_MS),
            exchange_on_slot(slot, "GET", path, HANDSHAKE_BYTES, None, None),
        )
        .await
        .map_err(|_| unavailable())??;
        if status != 200 || close {
            return Err(unavailable());
        }
        let parsed: Value = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
        parsed.as_object().cloned().ok_or_else(unavailable)
    }

    async fn handshake_slot(
        slot: &mut StdioSlot,
        expected: &ExpectedContainerIdentity,
    ) -> Result<String, String> {
        let version = Self::get_json_on_slot(slot, "/version").await?;
        let api = verify_daemon_version(
            &version,
            &expected.server_version,
            &expected.server_os,
            &expected.server_architecture,
        )?;
        let info = Self::get_json_on_slot(slot, &format!("{api}/info")).await?;
        let image = Self::get_json_on_slot(
            slot,
            &format!(
                "{api}/images/{}/json",
                percent_encode_component(&expected.image_reference)
            ),
        )
        .await?;
        verify_daemon_info_and_image(&info, &image, expected)?;
        Ok(api)
    }

    async fn open_secondary_slot(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<StdioSlot, String> {
        let (child, stdin, stdout) =
            spawn_dial_stdio_child(&self.executable, &self.prefix, &self.cwd)?;
        let mut slot = StdioSlot {
            child,
            stdin,
            stdout,
        };
        let (status, bytes, close) = tokio::time::timeout_at(
            deadline,
            exchange_on_slot(&mut slot, "GET", "/version", HANDSHAKE_BYTES, None, None),
        )
        .await
        .map_err(|_| unavailable())??;
        if status != 200 || close {
            return Err(unavailable());
        }
        let parsed: Value = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
        let version = parsed.as_object().ok_or_else(unavailable)?;
        let api = verify_daemon_version(
            version,
            &self.expected_server_version,
            &self.expected_server_os,
            &self.expected_server_architecture,
        )?;
        if api != self.api {
            return Err(unavailable());
        }
        Ok(slot)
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
        if timeout_ms == 0 || self.closed.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        let _permit = tokio::time::timeout_at(deadline, self.pool_sem.acquire())
            .await
            .map_err(|_| unavailable())?
            .map_err(|_| unavailable())?;
        if self.closed.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        let mut slot = {
            let mut idle = self.idle_slots.lock().await;
            idle.pop()
        };
        if slot.is_none() {
            let secondary_deadline = deadline
                .min(tokio::time::Instant::now() + Duration::from_millis(HANDSHAKE_TIMEOUT_MS));
            slot = Some(self.open_secondary_slot(secondary_deadline).await?);
            if self.closed.load(Ordering::Acquire) {
                return Err(unavailable());
            }
        }
        let mut slot = slot.ok_or_else(unavailable)?;

        let res = tokio::time::timeout_at(
            deadline,
            exchange_on_slot(&mut slot, method, url, maximum_bytes, content_type, body),
        )
        .await;

        match res {
            Ok(Ok((status, out, connection_close))) => {
                if !connection_close {
                    let mut idle = self.idle_slots.lock().await;
                    if !self.closed.load(Ordering::Acquire) {
                        idle.push(slot);
                    }
                }
                Ok((status, out))
            }
            _ => Err(unavailable()),
        }
    }

    async fn start_and_wait_container(
        &self,
        attach: &mut PreSpawnedAttach,
        encoded: &str,
        exchange_timeout_ms: u64,
        stdout_acc: &mut OutputAccumulator,
        stderr_acc: &mut OutputAccumulator,
    ) -> Result<i32, String> {
        let api = self.api.as_str();
        send_and_verify_attach_upgrade(attach, api, encoded).await?;

        let start_fut = async {
            let (start_status, _) = self
                .exchange(
                    "POST",
                    &format!("{api}/containers/{encoded}/start"),
                    exchange_timeout_ms,
                    HANDSHAKE_BYTES,
                    None,
                    None,
                )
                .await?;
            if start_status != 204 {
                return Err(unavailable());
            }
            Ok::<(), String>(())
        };
        let read_fut = drain_multiplexed_attach_stream(&mut attach.stdout, stdout_acc, stderr_acc);
        tokio::try_join!(start_fut, read_fut)?;

        let _ = attach.child.start_kill();

        let (wait_status, wait_bytes) = self
            .exchange(
                "POST",
                &format!("{api}/containers/{encoded}/wait?condition=not-running"),
                exchange_timeout_ms,
                HANDSHAKE_BYTES,
                None,
                None,
            )
            .await?;
        if wait_status != 200 {
            return Err(unavailable());
        }
        let parsed: Value = serde_json::from_slice(&wait_bytes).map_err(|_| unavailable())?;
        let obj = parsed.as_object().ok_or_else(unavailable)?;
        if let Some(err_msg) = obj
            .get("Error")
            .and_then(Value::as_object)
            .and_then(|e| e.get("Message"))
            .and_then(Value::as_str)
            && !err_msg.is_empty()
        {
            return Err(unavailable());
        }
        let status_code = obj
            .get("StatusCode")
            .and_then(Value::as_i64)
            .ok_or_else(unavailable)?;
        i32::try_from(status_code).map_err(|_| unavailable())
    }

    pub async fn run_attached_start(
        &self,
        pre_attach: Option<PreSpawnedAttach>,
        container_name: &str,
        timeout_ms: u64,
        maximum_output_bytes: usize,
    ) -> BoundedProcessResult {
        let started = Instant::now();
        let make_infra = |stdout: CapturedOutput, stderr: CapturedOutput| BoundedProcessResult {
            process: ProcessResult {
                outcome: ProcessOutcome::InfraError,
                exit_code: None,
                signal: None,
                timed_out: false,
                duration_ms: started.elapsed().as_millis() as u64,
                stdout,
                stderr,
                error: Some(unavailable()),
            },
            stdout_bytes: Vec::new(),
        };

        if timeout_ms == 0 || maximum_output_bytes == 0 || self.closed.load(Ordering::Acquire) {
            return make_infra(CapturedOutput::empty(), CapturedOutput::empty());
        }
        let Ok(encoded) = validate_container_name(Some(container_name)) else {
            return make_infra(CapturedOutput::empty(), CapturedOutput::empty());
        };
        let mut attach = match pre_attach {
            Some(pre) => pre,
            None => match self.spawn_attach_stream() {
                Ok(pre) => pre,
                Err(_) => return make_infra(CapturedOutput::empty(), CapturedOutput::empty()),
            },
        };

        let mut stdout_acc = OutputAccumulator::new(maximum_output_bytes);
        let mut stderr_acc = OutputAccumulator::new(maximum_output_bytes);
        let outer_deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        let exchange_timeout_ms = timeout_ms.saturating_add(1_000);

        let waited = tokio::time::timeout_at(
            outer_deadline,
            self.start_and_wait_container(
                &mut attach,
                &encoded,
                exchange_timeout_ms,
                &mut stdout_acc,
                &mut stderr_acc,
            ),
        )
        .await;
        drop(attach);
        let (stdout, stdout_bytes) = stdout_acc.finish();
        let (stderr, _) = stderr_acc.finish();
        let duration_ms = started.elapsed().as_millis() as u64;

        match waited {
            Err(_) => BoundedProcessResult {
                process: ProcessResult {
                    outcome: ProcessOutcome::Timeout,
                    exit_code: None,
                    signal: None,
                    timed_out: true,
                    duration_ms,
                    stdout,
                    stderr,
                    error: Some("PROCESS_TIMEOUT".to_string()),
                },
                stdout_bytes,
            },
            Ok(Ok(exit_code)) => BoundedProcessResult {
                process: ProcessResult {
                    outcome: if exit_code == 0 {
                        ProcessOutcome::Pass
                    } else {
                        ProcessOutcome::ProcessCrash
                    },
                    exit_code: Some(exit_code),
                    signal: None,
                    timed_out: false,
                    duration_ms,
                    stdout,
                    stderr,
                    error: None,
                },
                stdout_bytes,
            },
            Ok(Err(_)) => make_infra(stdout, stderr),
        }
    }

    pub async fn run(
        &self,
        input: &ProcessInput,
        standard_input: Option<&[u8]>,
    ) -> BoundedProcessResult {
        let started = Instant::now();
        match self.run_inner(input, standard_input).await {
            Ok(ControlCallOutcome::Pass(bytes)) => {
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
            Ok(ControlCallOutcome::NonZero { exit_code }) => BoundedProcessResult {
                process: ProcessResult {
                    outcome: ProcessOutcome::ProcessCrash,
                    exit_code: Some(exit_code),
                    signal: None,
                    timed_out: false,
                    duration_ms: started.elapsed().as_millis() as u64,
                    stdout: CapturedOutput::empty(),
                    stderr: CapturedOutput::empty(),
                    error: None,
                },
                stdout_bytes: Vec::new(),
            },
            Err(_) => BoundedProcessResult {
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
            },
        }
    }

    async fn run_create(
        &self,
        args: &[String],
        input: &ProcessInput,
        standard_input: Option<&[u8]>,
    ) -> Result<ControlCallOutcome, String> {
        let payload = build_docker_create_request(args)?;
        if payload.get("Image").and_then(Value::as_str) != Some(self.expected_image_ref.as_str())
            || standard_input.is_some()
        {
            return Err(unavailable());
        }
        let body = serde_json::to_vec(&payload).map_err(|_| unavailable())?;
        let name = field(args, "--name")?;
        let (status, bytes) = self
            .exchange(
                "POST",
                &format!(
                    "{}/containers/create?name={}",
                    self.api,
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
        self.configuration_bytes
            .lock()
            .await
            .insert(name.to_string(), body.len());
        Ok(ControlCallOutcome::Pass(format!("{id}\n").into_bytes()))
    }

    async fn run_inspect(
        &self,
        name: &str,
        input: &ProcessInput,
    ) -> Result<ControlCallOutcome, String> {
        let encoded = validate_container_name(Some(name))?;
        let cfg_len = {
            let guard = self.configuration_bytes.lock().await;
            guard.get(name).copied().unwrap_or(0)
        };
        let budget = input
            .maximum_output_bytes
            .saturating_add(HANDSHAKE_BYTES)
            .saturating_add(6usize.saturating_mul(cfg_len));
        let (status, bytes) = self
            .exchange(
                "GET",
                &format!("{}/containers/{encoded}/json", self.api),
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
        Ok(ControlCallOutcome::Pass(
            serde_json::to_vec(state).map_err(|_| unavailable())?,
        ))
    }

    async fn run_cp_upload(
        &self,
        dest: &str,
        input: &ProcessInput,
        standard_input: Option<&[u8]>,
    ) -> Result<ControlCallOutcome, String> {
        let container_name = dest
            .strip_suffix(":/assertledger")
            .ok_or_else(unavailable)?;
        let encoded = validate_container_name(Some(container_name))?;
        let body = standard_input.ok_or_else(unavailable)?;
        let (status, _) = self
            .exchange(
                "PUT",
                &format!(
                    "{}/containers/{encoded}/archive?path=%2Fassertledger&copyUIDGID=true&noOverwriteDirNonDir=true",
                    self.api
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
        Ok(ControlCallOutcome::Pass(Vec::new()))
    }

    async fn run_cp_download(
        &self,
        src: &str,
        input: &ProcessInput,
    ) -> Result<ControlCallOutcome, String> {
        let (container_name, file_name) = src
            .split_once(":/assertledger/out/")
            .ok_or_else(unavailable)?;
        let encoded = validate_container_name(Some(container_name))?;
        validate_container_output_file_name(file_name).map_err(|_| unavailable())?;
        let encoded_file = percent_encode_component(file_name);
        let (status, bytes) = self
            .exchange(
                "GET",
                &format!(
                    "{}/containers/{encoded}/archive?path=%2Fassertledger%2Fout%2F{encoded_file}",
                    self.api
                ),
                input.timeout_ms,
                input.maximum_output_bytes,
                None,
                None,
            )
            .await?;
        if status == 404 {
            return Ok(ControlCallOutcome::NonZero { exit_code: 1 });
        }
        if status != 200 {
            return Err(unavailable());
        }
        Ok(ControlCallOutcome::Pass(bytes))
    }

    async fn run_kill(
        &self,
        name: &str,
        input: &ProcessInput,
    ) -> Result<ControlCallOutcome, String> {
        let encoded = validate_container_name(Some(name))?;
        let (status, _) = self
            .exchange(
                "POST",
                &format!("{}/containers/{encoded}/kill", self.api),
                input.timeout_ms,
                input.maximum_output_bytes,
                None,
                None,
            )
            .await?;
        if status == 409 {
            return Ok(ControlCallOutcome::NonZero { exit_code: 1 });
        }
        if status != 204 {
            return Err(unavailable());
        }
        Ok(ControlCallOutcome::Pass(Vec::new()))
    }

    async fn run_rm(&self, name: &str, input: &ProcessInput) -> Result<ControlCallOutcome, String> {
        let encoded = validate_container_name(Some(name))?;
        let (status, _) = self
            .exchange(
                "DELETE",
                &format!("{}/containers/{encoded}?force=true&v=true", self.api),
                input.timeout_ms,
                input.maximum_output_bytes,
                None,
                None,
            )
            .await?;
        if status != 204 {
            return Err(unavailable());
        }
        self.configuration_bytes.lock().await.remove(name);
        Ok(ControlCallOutcome::Pass(Vec::new()))
    }

    async fn run_inner(
        &self,
        input: &ProcessInput,
        standard_input: Option<&[u8]>,
    ) -> Result<ControlCallOutcome, String> {
        if input.executable != self.executable {
            return Err(unavailable());
        }
        let args = input
            .args
            .strip_prefix(self.prefix.as_slice())
            .ok_or_else(unavailable)?;
        let arg_strs: Vec<&str> = args.iter().map(String::as_str).collect();
        let is_cp_upload = matches!(arg_strs.as_slice(), ["cp", "--archive", "-", _]);
        if standard_input.is_some() && !is_cp_upload {
            return Err(unavailable());
        }
        let outcome = match arg_strs.as_slice() {
            ["create", ..] => self.run_create(args, input, standard_input).await?,
            ["cp", "--archive", "-", dest] => {
                self.run_cp_upload(dest, input, standard_input).await?
            }
            [
                "inspect",
                "--type=container",
                "--format={{json .State}}",
                name,
            ] => self.run_inspect(name, input).await?,
            ["cp", src, "-"] => self.run_cp_download(src, input).await?,
            ["kill", name] => self.run_kill(name, input).await?,
            ["rm", "--force", "--volumes", name] => self.run_rm(name, input).await?,
            _ => return Err(unavailable()),
        };

        if let ControlCallOutcome::Pass(ref output) = outcome {
            if output.len() > input.maximum_output_bytes {
                return Err(unavailable());
            }
            let _ = sha256_hex(output);
        }
        Ok(outcome)
    }
}
