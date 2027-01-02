//! Container execution lifecycle (`src/engine/container.ts:228-855`).

use crate::docker_stdio::{DockerStdioControl, PreSpawnedAttach};
use crate::process::{
    BoundedProcessResult, CapturedOutput, ProcessInput, ProcessOutcome, ProcessResult,
    run_bounded_process,
};
use assertledger_engine::common::{compare_ordinal, is_safe_integer, sha256_hex};
use assertledger_engine::container::{
    ArchiveFileEntry, CONTAINER_OUT_DIR, CONTAINER_RESULT_FILE, CONTAINER_ROOT,
    CONTAINER_WORKSPACE, CachedUploadArchive, ContainerAsset, ContainerBackendRecord,
    ContainerControlsRecord, ContainerImageRecord, ContainerIsolation, ContainerRuntimeRecord,
    ContainerUploadArchives, ContainerUploadOptions,
    build_upload_archive_from_entries_with_options, build_upload_archive_with_options,
    parse_container_runtime_command, read_container_named_file_archive,
    read_container_result_archive, validate_container_output_file_name,
};
use assertledger_engine::js;
use assertledger_engine::runtime_trace::{
    RuntimeTraceContext, trace_operation, with_runtime_trace,
};
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

const SANDBOX_USER: &str = "65534:65534";
const CONTROL_TIMEOUT_MS: u64 = 30_000;
const LIFECYCLE_TIMEOUT_MS: u64 = 120_000;
const UPLOAD_TIMEOUT_MS: u64 = 600_000;
const CONTROL_OUTPUT_BYTES: usize = 1_048_576;
const RESULT_ARCHIVE_OVERHEAD_BYTES: usize = 16_384;
const RAW_TAR_STDIO_THRESHOLD_BYTES: usize = 2 * 1024 * 1024;
static CONTAINER_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct InMemoryWorkspaceFile {
    pub path: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct InMemoryWorkspace {
    pub base_files: Arc<Vec<InMemoryWorkspaceFile>>,
    pub overlays: Vec<InMemoryWorkspaceFile>,
}

type UploadInflightMap = Arc<std::sync::Mutex<HashMap<String, tokio::sync::watch::Receiver<bool>>>>;

struct UploadInflightGuard {
    map: UploadInflightMap,
    key: String,
    _tx: tokio::sync::watch::Sender<bool>,
}

impl Drop for UploadInflightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.remove(&self.key);
        }
    }
}

#[derive(Clone)]
pub struct ContainerBackend {
    pub runtime_command: Vec<String>,
    pub isolation: ContainerIsolation,
    pub record: ContainerBackendRecord,
    pub trace_context: Option<RuntimeTraceContext>,
    pub control_runner: Option<Arc<DockerStdioControl>>,
    pub workspace_identity: Option<String>,
    pub upload_archives: Option<Arc<tokio::sync::Mutex<ContainerUploadArchives>>>,
    pub in_memory_workspace: Option<InMemoryWorkspace>,
    upload_inflight: UploadInflightMap,
}

#[derive(Debug, Clone)]
pub struct ContainerExecution {
    pub workspace: String,
    pub reporter_source: Option<String>,
    pub assets: Vec<ContainerAsset>,
    pub executable: String,
    pub args: Vec<String>,
    pub environment: IndexMap<String, String>,
    pub timeout_ms: u64,
    pub maximum_output_bytes: usize,
    pub result_maximum_bytes: Option<usize>,
    /// Optional list of single-segment filenames under `/assertledger/out/` to extract back
    /// individually via bounded `cp` archives. When empty, falls back to the legacy single
    /// `/assertledger/out/result.json` file.
    pub result_files: Vec<String>,
    /// When true, archive `/assertledger/repository` owned by `root:root` with read-only
    /// permissions (`0555` dirs / `0444` files) so the unprivileged sandbox UID (`65534:65534`)
    /// cannot rewrite workspace modules prior to importing them.
    pub readonly_workspace: bool,
    /// Optional ephemeral single-segment files staged into `/assertledger/out/` (`0600`, owned by
    /// `65534:65534`) before container start (e.g., a one-time consume-and-unlink HMAC key file
    /// that never enters `process.env` or `/proc/self/environ`). Bypasses upload archive caching.
    pub out_assets: Vec<ContainerAsset>,
}

#[derive(Debug, Clone)]
pub struct ContainerExecutionResult {
    pub process: ProcessResult,
    pub result: Option<Vec<u8>>,
    pub results: HashMap<String, Vec<u8>>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContainerRuntimeProbe {
    pub runtime_command: Vec<String>,
    pub runtime: ContainerRuntimeRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<ContainerImageRecord>,
}

fn bounded_string(value: Option<&Value>, max_len: usize, min_len: usize) -> Option<&str> {
    let s = value?.as_str()?;
    let len = s.encode_utf16().count();
    if len >= min_len && len <= max_len {
        Some(s)
    } else {
        None
    }
}

fn parse_json_output(result: &BoundedProcessResult) -> Option<Value> {
    if result.process.outcome != ProcessOutcome::Pass || result.process.stdout.truncated {
        return None;
    }
    serde_json::from_str(result.process.stdout.text.trim()).ok()
}

fn re_sha256_prefixed() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^sha256:[a-f0-9]{64}$").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

fn host_environment() -> IndexMap<String, String> {
    std::env::vars().collect()
}

#[allow(clippy::too_many_arguments)]
async fn run_runtime_cmd(
    command: &[String],
    working_directory: &str,
    control_runner: Option<&DockerStdioControl>,
    trace_context: Option<&RuntimeTraceContext>,
    args: &[String],
    timeout_ms: u64,
    maximum_output_bytes: usize,
    standard_input: Option<Vec<u8>>,
    reused_archive: Option<bool>,
) -> Result<BoundedProcessResult, String> {
    let (executable, rest) = command
        .split_first()
        .ok_or_else(|| "CONTAINER_RUNTIME_COMMAND_INVALID".to_string())?;
    let mut full_args = rest.to_vec();
    full_args.extend(args.iter().cloned());

    let phase = match args.first().map(String::as_str) {
        Some("cp") => {
            if args.iter().any(|a| a == "--archive") {
                "upload"
            } else {
                "download"
            }
        }
        Some("rm") => "remove",
        Some("image") => "image-inspect",
        Some(other) => other,
        None => "unknown",
    };

    let use_control = args.first().map(String::as_str) != Some("start") && control_runner.is_some();
    let mut ctx = trace_context.cloned().unwrap_or_default();
    ctx.timeout_ms = Some(timeout_ms);
    ctx.transport = Some(if use_control { "stdio-api" } else { "cli" }.to_string());
    let input_bytes = standard_input.as_ref().map_or(0, Vec::len);

    let input = ProcessInput {
        executable: executable.clone(),
        args: full_args,
        cwd: working_directory.to_string(),
        environment: host_environment(),
        timeout_ms,
        maximum_output_bytes,
    };

    let result = trace_operation(
        phase,
        ctx,
        || async {
            if let Some(ctrl) = control_runner.filter(|_| use_control) {
                Ok(ctrl.run(&input, standard_input.as_deref()).await)
            } else {
                run_bounded_process(input, standard_input).await
            }
        },
        |res| {
            let mut facts = Map::new();
            facts.insert("inputBytes".to_string(), Value::from(input_bytes as u64));
            facts.insert(
                "runtimeInvocations".to_string(),
                Value::from(if use_control { 0u64 } else { 1u64 }),
            );
            if phase == "upload" {
                facts.insert(
                    "archiveReused".to_string(),
                    Value::Bool(reused_archive.unwrap_or(false)),
                );
            }
            if let Some(Ok(r)) = res {
                facts.insert(
                    "outcome".to_string(),
                    Value::String(r.process.outcome.as_str().to_string()),
                );
                facts.insert(
                    "processDurationMs".to_string(),
                    Value::from(r.process.duration_ms),
                );
            } else {
                facts.insert("outcome".to_string(), Value::Null);
                facts.insert("processDurationMs".to_string(), Value::Null);
            }
            facts
        },
    )
    .await?;

    if use_control
        && result.process.outcome == ProcessOutcome::InfraError
        && matches!(args.first().map(String::as_str), Some("kill" | "rm"))
    {
        return Box::pin(run_runtime_cmd(
            command,
            working_directory,
            None,
            trace_context,
            args,
            timeout_ms,
            maximum_output_bytes,
            None,
            None,
        ))
        .await;
    }
    Ok(result)
}

struct RuntimeVersionProbe {
    client_version: String,
    server_version: String,
    server_architecture: String,
}

async fn probe_runtime_version(
    validated_cmd: &[String],
    working_directory: &str,
) -> Result<RuntimeVersionProbe, String> {
    let version = run_runtime_cmd(
        validated_cmd,
        working_directory,
        None,
        None,
        &["version".to_string(), "--format={{json .}}".to_string()],
        CONTROL_TIMEOUT_MS,
        CONTROL_OUTPUT_BYTES,
        None,
        None,
    )
    .await?;
    if version.process.outcome == ProcessOutcome::InfraError {
        return Err("CONTAINER_RUNTIME_NOT_FOUND".to_string());
    }
    let version_report =
        parse_json_output(&version).ok_or_else(|| "CONTAINER_RUNTIME_UNAVAILABLE".to_string())?;
    let client = version_report
        .get("Client")
        .and_then(Value::as_object)
        .ok_or_else(|| "CONTAINER_RUNTIME_UNAVAILABLE".to_string())?;
    let server = version_report
        .get("Server")
        .and_then(Value::as_object)
        .ok_or_else(|| "CONTAINER_RUNTIME_UNAVAILABLE".to_string())?;
    let client_version = bounded_string(client.get("Version"), 128, 1)
        .ok_or_else(|| "CONTAINER_RUNTIME_UNAVAILABLE".to_string())?
        .to_string();
    let server_version = bounded_string(server.get("Version"), 128, 1)
        .ok_or_else(|| "CONTAINER_RUNTIME_UNAVAILABLE".to_string())?
        .to_string();
    let server_arch = bounded_string(server.get("Arch"), 64, 1)
        .ok_or_else(|| "CONTAINER_RUNTIME_UNAVAILABLE".to_string())?
        .to_string();
    if server.get("Os").and_then(Value::as_str) != Some("linux") {
        return Err("CONTAINER_RUNTIME_PLATFORM_UNSUPPORTED".to_string());
    }
    Ok(RuntimeVersionProbe {
        client_version,
        server_version,
        server_architecture: server_arch,
    })
}

async fn probe_runtime_info(
    validated_cmd: &[String],
    working_directory: &str,
) -> Result<(String, Vec<String>), String> {
    let info_res = run_runtime_cmd(
        validated_cmd,
        working_directory,
        None,
        None,
        &["info".to_string(), "--format={{json .}}".to_string()],
        CONTROL_TIMEOUT_MS,
        CONTROL_OUTPUT_BYTES,
        None,
        None,
    )
    .await?;
    let info = parse_json_output(&info_res)
        .and_then(|v| v.as_object().cloned())
        .ok_or_else(|| "CONTAINER_RUNTIME_UNAVAILABLE".to_string())?;
    let cgroup_val = info
        .get("CgroupVersion")
        .cloned()
        .unwrap_or_else(|| Value::String(String::new()));
    let cgroup_version = bounded_string(Some(&cgroup_val), 16, 0)
        .ok_or_else(|| "CONTAINER_RUNTIME_UNAVAILABLE".to_string())?
        .to_string();
    let sec_arr = info
        .get("SecurityOptions")
        .and_then(Value::as_array)
        .ok_or_else(|| "CONTAINER_RUNTIME_UNAVAILABLE".to_string())?;
    if sec_arr.len() > 64 {
        return Err("CONTAINER_RUNTIME_UNAVAILABLE".to_string());
    }
    let mut security_options = Vec::with_capacity(sec_arr.len());
    for opt in sec_arr {
        let s = bounded_string(Some(opt), 512, 1)
            .ok_or_else(|| "CONTAINER_RUNTIME_UNAVAILABLE".to_string())?;
        security_options.push(s.to_string());
    }
    Ok((cgroup_version, security_options))
}

async fn probe_runtime_and_optional_image(
    validated_cmd: &[String],
    image_ref: Option<&str>,
    working_directory: &str,
) -> Result<(ContainerRuntimeRecord, Option<ContainerImageRecord>), String> {
    let version = probe_runtime_version(validated_cmd, working_directory).await?;
    let (info_res, image_res) = match image_ref {
        Some(img) => {
            let (info_r, img_r) = tokio::join!(
                Box::pin(probe_runtime_info(validated_cmd, working_directory)),
                Box::pin(inspect_pinned_image(validated_cmd, img, working_directory))
            );
            (info_r, Some(img_r))
        }
        None => (
            Box::pin(probe_runtime_info(validated_cmd, working_directory)).await,
            None,
        ),
    };
    let (cgroup_version, security_options) = info_res?;
    let image = match image_res {
        Some(r) => Some(r?),
        None => None,
    };
    Ok((
        ContainerRuntimeRecord {
            client_version: version.client_version,
            server_version: version.server_version,
            server_os: "linux".to_string(),
            server_architecture: version.server_architecture,
            cgroup_version,
            security_options,
        },
        image,
    ))
}

async fn inspect_pinned_image(
    validated_cmd: &[String],
    image_ref: &str,
    working_directory: &str,
) -> Result<ContainerImageRecord, String> {
    let sha_re = re_sha256_prefixed()?;
    let Some((_, digest)) = image_ref.rsplit_once('@') else {
        return Err("CONTAINER_IMAGE_REFERENCE_INVALID".to_string());
    };
    if image_ref.starts_with('-') || !sha_re.is_match(digest) {
        return Err("CONTAINER_IMAGE_REFERENCE_INVALID".to_string());
    }

    let inspected = run_runtime_cmd(
        validated_cmd,
        working_directory,
        None,
        None,
        &[
            "image".to_string(),
            "inspect".to_string(),
            "--format={{json .}}".to_string(),
            image_ref.to_string(),
        ],
        CONTROL_TIMEOUT_MS,
        CONTROL_OUTPUT_BYTES,
        None,
        None,
    )
    .await?;
    if inspected.process.outcome != ProcessOutcome::Pass {
        return Err("CONTAINER_IMAGE_NOT_PRESENT".to_string());
    }
    let image = parse_json_output(&inspected)
        .and_then(|v| v.as_object().cloned())
        .ok_or_else(|| "CONTAINER_RUNTIME_UNAVAILABLE".to_string())?;
    if image.get("Os").and_then(Value::as_str) != Some("linux") {
        return Err("CONTAINER_IMAGE_PLATFORM_UNSUPPORTED".to_string());
    }
    let image_id = image
        .get("Id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let architecture = bounded_string(image.get("Architecture"), 64, 1)
        .ok_or_else(|| "CONTAINER_IMAGE_DIGEST_MISMATCH".to_string())?
        .to_string();
    let repo_digests = image.get("RepoDigests").and_then(Value::as_array);
    let matches_digest = image_id == digest
        || repo_digests.is_some_and(|arr| {
            arr.iter().any(|v| {
                v.as_str()
                    .is_some_and(|s| s.ends_with(&format!("@{digest}")))
            })
        });
    if !sha_re.is_match(&image_id) || !matches_digest {
        return Err("CONTAINER_IMAGE_DIGEST_MISMATCH".to_string());
    }

    Ok(ContainerImageRecord {
        reference: image_ref.to_string(),
        id: image_id,
        os: "linux".to_string(),
        architecture,
    })
}

/// Probes the operator-configured container runtime (and optional digest-pinned image)
/// without creating any container or executing repository code.
pub async fn probe_container_runtime(
    command: &[String],
    image_ref: Option<&str>,
    working_directory: &str,
) -> Result<ContainerRuntimeProbe, String> {
    let cmd_val = Value::Array(command.iter().map(|s| Value::String(s.clone())).collect());
    let validated_cmd = parse_container_runtime_command(&cmd_val)?;
    let (runtime, image) =
        probe_runtime_and_optional_image(&validated_cmd, image_ref, working_directory).await?;
    Ok(ContainerRuntimeProbe {
        runtime_command: validated_cmd,
        runtime,
        image,
    })
}

pub async fn prepare_container_backend(
    command: &[String],
    isolation: ContainerIsolation,
    working_directory: &str,
) -> Result<ContainerBackend, String> {
    let cmd_val = Value::Array(command.iter().map(|s| Value::String(s.clone())).collect());
    let validated_cmd = parse_container_runtime_command(&cmd_val)?;
    let (runtime, image_opt) =
        probe_runtime_and_optional_image(&validated_cmd, Some(&isolation.image), working_directory)
            .await?;
    let image = image_opt.ok_or_else(|| "CONTAINER_IMAGE_NOT_PRESENT".to_string())?;

    let record = ContainerBackendRecord {
        kind: "container".to_string(),
        level: "CONTAINER".to_string(),
        image,
        runtime,
        controls: ContainerControlsRecord {
            network: "none".to_string(),
            root_filesystem: "read-only".to_string(),
            host_mounts: "none".to_string(),
            workspace: "anonymous-volume".to_string(),
            user: SANDBOX_USER.to_string(),
            capabilities: "none".to_string(),
            no_new_privileges: true,
            image_pull: "never".to_string(),
            log_driver: "none".to_string(),
            environment: isolation.environment.clone(),
            limits: isolation.limits.clone(),
        },
    };

    Ok(ContainerBackend {
        runtime_command: validated_cmd,
        isolation,
        record,
        trace_context: None,
        control_runner: None,
        workspace_identity: None,
        upload_archives: None,
        in_memory_workspace: None,
        upload_inflight: Arc::new(std::sync::Mutex::new(HashMap::new())),
    })
}

fn format_cpus(millicores: u64) -> String {
    js::number_to_string((millicores as f64) / 1_000.0)
}

fn infrastructure_failure(source: Option<&BoundedProcessResult>) -> ProcessResult {
    ProcessResult {
        outcome: ProcessOutcome::InfraError,
        exit_code: None,
        signal: None,
        timed_out: false,
        duration_ms: source.map_or(0, |s| s.process.duration_ms),
        stdout: source.map_or_else(CapturedOutput::empty, |s| s.process.stdout.clone()),
        stderr: source.map_or_else(CapturedOutput::empty, |s| s.process.stderr.clone()),
        error: source.and_then(|s| s.process.error.clone()),
    }
}

pub async fn run_container_execution(
    backend: &ContainerBackend,
    execution: &ContainerExecution,
    working_directory: &str,
) -> Result<ContainerExecutionResult, String> {
    let forbidden = vec![execution.workspace.clone()];
    with_runtime_trace(&forbidden, || {
        run_single_container_execution(backend, execution, working_directory)
    })
    .await
}

fn build_container_create_args(
    backend: &ContainerBackend,
    execution: &ContainerExecution,
    name: &str,
) -> Vec<String> {
    let limits = &backend.isolation.limits;
    let mut env_map: HashMap<String, String> = backend
        .isolation
        .environment
        .iter()
        .map(|e| (e.name.clone(), e.value.clone()))
        .collect();
    for (k, v) in &execution.environment {
        env_map.insert(k.clone(), v.clone());
    }
    let mut env_pairs: Vec<(String, String)> = env_map.into_iter().collect();
    env_pairs.sort_by(|(a, _), (b, _)| compare_ordinal(a, b));

    let tmpfs_exec = if execution.readonly_workspace {
        "noexec,"
    } else {
        ""
    };
    let mut create_args = vec![
        "create".to_string(),
        "--pull=never".to_string(),
        format!("--name={name}"),
        format!("--label=assertledger.execution={name}"),
        "--network=none".to_string(),
        "--read-only".to_string(),
        format!("--mount=type=volume,target={CONTAINER_ROOT}"),
        format!(
            "--tmpfs=/tmp:rw,nosuid,nodev,{tmpfs_exec}size={}",
            limits.temporary_directory_bytes
        ),
        format!("--user={SANDBOX_USER}"),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges".to_string(),
        format!("--pids-limit={}", limits.pids),
        format!("--memory={}", limits.memory_bytes),
        format!("--memory-swap={}", limits.memory_bytes),
        format!("--cpus={}", format_cpus(limits.cpu_millicores)),
        "--log-driver=none".to_string(),
        format!("--workdir={CONTAINER_WORKSPACE}"),
    ];
    for (k, v) in env_pairs {
        create_args.push(format!("--env={k}={v}"));
    }
    create_args.push(format!("--entrypoint={}", execution.executable));
    create_args.push(backend.isolation.image.clone());
    create_args.extend(execution.args.iter().cloned());
    create_args
}

async fn upload_and_run_container(
    backend: &ContainerBackend,
    execution: &ContainerExecution,
    working_directory: &str,
    trace_ctx: &RuntimeTraceContext,
    name: &str,
    pre_attach: Option<PreSpawnedAttach>,
    upload_archive: (Vec<u8>, bool),
) -> Result<ContainerExecutionResult, String> {
    let ctrl = backend.control_runner.as_deref();
    let (archive_bytes, reused) = upload_archive;
    let uploaded = run_runtime_cmd(
        &backend.runtime_command,
        working_directory,
        ctrl,
        Some(trace_ctx),
        &[
            "cp".to_string(),
            "--archive".to_string(),
            "-".to_string(),
            format!("{name}:{CONTAINER_ROOT}"),
        ],
        UPLOAD_TIMEOUT_MS,
        CONTROL_OUTPUT_BYTES,
        Some(archive_bytes),
        Some(reused),
    )
    .await?;
    if uploaded.process.outcome != ProcessOutcome::Pass {
        return Ok(ContainerExecutionResult {
            process: infrastructure_failure(Some(&uploaded)),
            result: None,
            results: HashMap::new(),
        });
    }
    Box::pin(start_and_collect(
        &backend.runtime_command,
        working_directory,
        ctrl,
        pre_attach,
        trace_ctx,
        name,
        execution,
    ))
    .await
}

async fn run_single_container_execution(
    backend: &ContainerBackend,
    execution: &ContainerExecution,
    working_directory: &str,
) -> Result<ContainerExecutionResult, String> {
    if execution.result_files.len() > 16 {
        return Err("CONTAINER_ASSET_NAME_INVALID".to_string());
    }
    let mut seen_result_files =
        std::collections::HashSet::with_capacity(execution.result_files.len());
    for file_name in &execution.result_files {
        validate_container_output_file_name(file_name)?;
        if !seen_result_files.insert(file_name.as_str()) {
            return Err("CONTAINER_ASSET_NAME_INVALID".to_string());
        }
    }
    let seq = CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = format!("assertledger-{}-{seq}", std::process::id());
    let mut trace_ctx = backend.trace_context.clone().unwrap_or_default();
    trace_ctx.container = Some(name.clone());

    let create_args = build_container_create_args(backend, execution, &name);
    let upload_archive = prepare_upload_bytes(backend, execution).await?;

    let ctrl = backend.control_runner.as_deref();
    let pre_attach = ctrl.and_then(|c| c.spawn_attach_stream().ok());
    let created = run_runtime_cmd(
        &backend.runtime_command,
        working_directory,
        ctrl,
        Some(&trace_ctx),
        &create_args,
        LIFECYCLE_TIMEOUT_MS,
        CONTROL_OUTPUT_BYTES,
        None,
        None,
    )
    .await;

    let mut created_ok = false;
    let outcome: Result<ContainerExecutionResult, String> = match created {
        Err(e) => Err(e),
        Ok(ref c) if c.process.outcome != ProcessOutcome::Pass => Ok(ContainerExecutionResult {
            process: infrastructure_failure(Some(c)),
            result: None,
            results: HashMap::new(),
        }),
        Ok(_) => {
            created_ok = true;
            upload_and_run_container(
                backend,
                execution,
                working_directory,
                &trace_ctx,
                &name,
                pre_attach,
                upload_archive,
            )
            .await
        }
    };

    let removed = run_runtime_cmd(
        &backend.runtime_command,
        working_directory,
        ctrl,
        Some(&trace_ctx),
        &[
            "rm".to_string(),
            "--force".to_string(),
            "--volumes".to_string(),
            name.clone(),
        ],
        LIFECYCLE_TIMEOUT_MS,
        CONTROL_OUTPUT_BYTES,
        None,
        None,
    )
    .await;

    if created_ok {
        match removed {
            Ok(ref r) if r.process.outcome == ProcessOutcome::Pass => {}
            _ => return Err("CONTAINER_CLEANUP_FAILED".to_string()),
        }
    }
    outcome
}

fn build_upload_bytes_for_backend(
    backend: &ContainerBackend,
    execution: &ContainerExecution,
    compress: bool,
) -> Result<Vec<u8>, String> {
    let upload_opts = ContainerUploadOptions {
        compress,
        readonly_workspace: execution.readonly_workspace,
        out_assets: &execution.out_assets,
    };
    if let Some(ref mem) = backend.in_memory_workspace {
        let overlay_paths: HashSet<&str> = mem.overlays.iter().map(|f| f.path.as_str()).collect();
        let mut entries: Vec<ArchiveFileEntry<'_>> =
            Vec::with_capacity(mem.base_files.len() + mem.overlays.len());
        for f in mem.base_files.iter() {
            if !overlay_paths.contains(f.path.as_str()) {
                entries.push(ArchiveFileEntry {
                    path: f.path.as_str(),
                    bytes: &f.bytes,
                });
            }
        }
        for f in &mem.overlays {
            entries.push(ArchiveFileEntry {
                path: f.path.as_str(),
                bytes: &f.bytes,
            });
        }
        return build_upload_archive_from_entries_with_options(
            &entries,
            execution.reporter_source.as_deref(),
            &execution.assets,
            upload_opts,
        );
    }
    build_upload_archive_with_options(
        Path::new(&execution.workspace),
        execution.reporter_source.as_deref(),
        &execution.assets,
        upload_opts,
    )
}

fn should_compress_upload(backend: &ContainerBackend, execution: &ContainerExecution) -> bool {
    if backend.control_runner.is_none() {
        return true;
    }
    let Some(ref mem) = backend.in_memory_workspace else {
        return true;
    };
    let mut estimated = execution.reporter_source.as_deref().map_or(0, str::len);
    for asset in &execution.assets {
        estimated = estimated.saturating_add(asset.content.len() + 1024);
    }
    for f in mem.base_files.iter() {
        estimated = estimated.saturating_add(f.bytes.len() + 1024);
    }
    for f in &mem.overlays {
        estimated = estimated.saturating_add(f.bytes.len() + 1024);
    }
    estimated > RAW_TAR_STDIO_THRESHOLD_BYTES
}

async fn try_read_cached_upload(
    store_mutex: &tokio::sync::Mutex<ContainerUploadArchives>,
    key: &str,
) -> Option<Vec<u8>> {
    let mut store = store_mutex.lock().await;
    if let Some(existing) = store.entries.get(key) {
        if existing.size == existing.bytes.len() && existing.digest == sha256_hex(&existing.bytes) {
            return Some(existing.bytes.clone());
        }
        let old_size = existing.size;
        store.entries.remove(key);
        store.bytes = store.bytes.saturating_sub(old_size);
    }
    None
}

async fn insert_cached_upload(
    store_mutex: &tokio::sync::Mutex<ContainerUploadArchives>,
    key: String,
    bytes: &[u8],
) {
    let mut store = store_mutex.lock().await;
    if !store.entries.contains_key(&key)
        && bytes.len() <= store.maximum_bytes.saturating_sub(store.bytes)
    {
        let digest = sha256_hex(bytes);
        let size = bytes.len();
        store.bytes = store.bytes.saturating_add(size);
        store.entries.insert(
            key,
            CachedUploadArchive {
                bytes: bytes.to_vec(),
                digest,
                size,
            },
        );
    }
}

fn acquire_upload_inflight(
    map: &UploadInflightMap,
    key: &str,
) -> Result<tokio::sync::watch::Receiver<bool>, UploadInflightGuard> {
    let mut inflight = map.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(rx) = inflight.get(key) {
        Ok(rx.clone())
    } else {
        let (tx, rx) = tokio::sync::watch::channel(false);
        inflight.insert(key.to_string(), rx);
        Err(UploadInflightGuard {
            map: Arc::clone(map),
            key: key.to_string(),
            _tx: tx,
        })
    }
}

async fn prepare_upload_bytes(
    backend: &ContainerBackend,
    execution: &ContainerExecution,
) -> Result<(Vec<u8>, bool), String> {
    let compress = should_compress_upload(backend, execution);
    if !execution.out_assets.is_empty() {
        return Ok((
            build_upload_bytes_for_backend(backend, execution, compress)?,
            false,
        ));
    }
    let Some(store_mutex) = &backend.upload_archives else {
        return Ok((
            build_upload_bytes_for_backend(backend, execution, compress)?,
            false,
        ));
    };
    let Some(ws_id) = &backend.workspace_identity else {
        return Ok((
            build_upload_bytes_for_backend(backend, execution, compress)?,
            false,
        ));
    };

    let key_json = json!({
        "workspace": ws_id,
        "compress": compress,
        "readonlyWorkspace": execution.readonly_workspace,
        "reporter": execution.reporter_source,
        "assets": execution.assets.iter().map(|a| json!({ "name": a.name, "content": a.content })).collect::<Vec<_>>(),
    });
    let key = sha256_hex(
        serde_json::to_string(&key_json)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    );
    loop {
        if let Some(hit) = try_read_cached_upload(store_mutex, &key).await {
            return Ok((hit, true));
        }
        match acquire_upload_inflight(&backend.upload_inflight, &key) {
            Ok(mut rx) => {
                let _ = rx.changed().await;
            }
            Err(_guard) => {
                if let Some(hit) = try_read_cached_upload(store_mutex, &key).await {
                    return Ok((hit, true));
                }
                let bytes = build_upload_bytes_for_backend(backend, execution, compress)?;
                insert_cached_upload(store_mutex, key, &bytes).await;
                return Ok((bytes, false));
            }
        }
    }
}

async fn collect_container_outputs(
    command: &[String],
    working_directory: &str,
    ctrl: Option<&DockerStdioControl>,
    trace_ctx: &RuntimeTraceContext,
    name: &str,
    execution: &ContainerExecution,
    proc_res: ProcessResult,
) -> Result<ContainerExecutionResult, String> {
    let max_bytes = execution.result_maximum_bytes.unwrap_or(0);
    if max_bytes == 0 {
        return Ok(ContainerExecutionResult {
            process: proc_res,
            result: None,
            results: HashMap::new(),
        });
    }
    if !execution.result_files.is_empty() {
        let mut results = HashMap::with_capacity(execution.result_files.len());
        for file_name in &execution.result_files {
            let copied = run_runtime_cmd(
                command,
                working_directory,
                ctrl,
                Some(trace_ctx),
                &[
                    "cp".to_string(),
                    format!("{name}:{CONTAINER_OUT_DIR}/{file_name}"),
                    "-".to_string(),
                ],
                CONTROL_TIMEOUT_MS,
                max_bytes.saturating_add(RESULT_ARCHIVE_OVERHEAD_BYTES),
                None,
                None,
            )
            .await?;
            if copied.process.outcome == ProcessOutcome::Pass
                && !copied.process.stdout.truncated
                && let Some(bytes) =
                    read_container_named_file_archive(&copied.stdout_bytes, file_name, max_bytes)
            {
                results.insert(file_name.clone(), bytes);
            }
        }
        let legacy_result = results.get("result.json").cloned();
        return Ok(ContainerExecutionResult {
            process: proc_res,
            result: legacy_result,
            results,
        });
    }
    let copied = run_runtime_cmd(
        command,
        working_directory,
        ctrl,
        Some(trace_ctx),
        &[
            "cp".to_string(),
            format!("{name}:{CONTAINER_RESULT_FILE}"),
            "-".to_string(),
        ],
        CONTROL_TIMEOUT_MS,
        max_bytes.saturating_add(RESULT_ARCHIVE_OVERHEAD_BYTES),
        None,
        None,
    )
    .await?;
    let result =
        if copied.process.outcome == ProcessOutcome::Pass && !copied.process.stdout.truncated {
            read_container_result_archive(&copied.stdout_bytes, max_bytes)
        } else {
            None
        };
    Ok(ContainerExecutionResult {
        process: proc_res,
        result,
        results: HashMap::new(),
    })
}

async fn run_container_start(
    command: &[String],
    working_directory: &str,
    ctrl: Option<&DockerStdioControl>,
    pre_attach: Option<PreSpawnedAttach>,
    trace_ctx: &RuntimeTraceContext,
    name: &str,
    execution: &ContainerExecution,
) -> Result<BoundedProcessResult, String> {
    if let Some(ctrl) = ctrl {
        let mut ctx = trace_ctx.clone();
        ctx.timeout_ms = Some(execution.timeout_ms);
        ctx.transport = Some("stdio-api".to_string());
        trace_operation(
            "start",
            ctx,
            || async {
                Ok::<BoundedProcessResult, String>(
                    ctrl.run_attached_start(
                        pre_attach,
                        name,
                        execution.timeout_ms,
                        execution.maximum_output_bytes,
                    )
                    .await,
                )
            },
            |res| {
                let mut facts = Map::new();
                facts.insert("inputBytes".to_string(), Value::from(0u64));
                facts.insert("runtimeInvocations".to_string(), Value::from(1u64));
                if let Some(Ok(r)) = res {
                    facts.insert(
                        "outcome".to_string(),
                        Value::String(r.process.outcome.as_str().to_string()),
                    );
                    facts.insert(
                        "processDurationMs".to_string(),
                        Value::from(r.process.duration_ms),
                    );
                } else {
                    facts.insert("outcome".to_string(), Value::Null);
                    facts.insert("processDurationMs".to_string(), Value::Null);
                }
                facts
            },
        )
        .await
    } else {
        drop(pre_attach);
        run_runtime_cmd(
            command,
            working_directory,
            None,
            Some(trace_ctx),
            &[
                "start".to_string(),
                "--attach".to_string(),
                name.to_string(),
            ],
            execution.timeout_ms,
            execution.maximum_output_bytes,
            None,
            None,
        )
        .await
    }
}

async fn start_and_collect(
    command: &[String],
    working_directory: &str,
    ctrl: Option<&DockerStdioControl>,
    pre_attach: Option<PreSpawnedAttach>,
    trace_ctx: &RuntimeTraceContext,
    name: &str,
    execution: &ContainerExecution,
) -> Result<ContainerExecutionResult, String> {
    let run = run_container_start(
        command,
        working_directory,
        ctrl,
        pre_attach,
        trace_ctx,
        name,
        execution,
    )
    .await?;
    if run.process.outcome == ProcessOutcome::Timeout {
        let _ = run_runtime_cmd(
            command,
            working_directory,
            ctrl,
            Some(trace_ctx),
            &["kill".to_string(), name.to_string()],
            CONTROL_TIMEOUT_MS,
            CONTROL_OUTPUT_BYTES,
            None,
            None,
        )
        .await;
        let mut p = run.process;
        p.exit_code = None;
        p.signal = None;
        return Ok(ContainerExecutionResult {
            process: p,
            result: None,
            results: HashMap::new(),
        });
    }

    let state_res = run_runtime_cmd(
        command,
        working_directory,
        ctrl,
        Some(trace_ctx),
        &[
            "inspect".to_string(),
            "--type=container".to_string(),
            "--format={{json .State}}".to_string(),
            name.to_string(),
        ],
        CONTROL_TIMEOUT_MS,
        CONTROL_OUTPUT_BYTES,
        None,
        None,
    )
    .await?;
    let state = parse_json_output(&state_res).and_then(|v| {
        let obj = v.as_object()?;
        let status = obj.get("Status")?.as_str()?.to_string();
        let exit_code_f = obj.get("ExitCode")?.as_f64()?;
        if !is_safe_integer(exit_code_f) {
            return None;
        }
        let error = obj.get("Error")?.as_str()?.to_string();
        let started_at = obj.get("StartedAt")?.as_str()?.to_string();
        Some((status, exit_code_f as i32, error, started_at))
    });

    match state {
        Some((status, exit_code, error, started_at))
            if run.process.outcome != ProcessOutcome::InfraError
                && status == "exited"
                && error.is_empty()
                && !started_at.starts_with("0001-")
                && run.process.exit_code == Some(exit_code) =>
        {
            let mut proc_res = run.process;
            proc_res.outcome = if exit_code == 0 {
                ProcessOutcome::Pass
            } else {
                ProcessOutcome::ProcessCrash
            };
            proc_res.exit_code = Some(exit_code);
            collect_container_outputs(
                command,
                working_directory,
                ctrl,
                trace_ctx,
                name,
                execution,
                proc_res,
            )
            .await
        }
        other => {
            if let Some((status, _, _, _)) = other
                && status == "running"
            {
                let _ = run_runtime_cmd(
                    command,
                    working_directory,
                    ctrl,
                    Some(trace_ctx),
                    &["kill".to_string(), name.to_string()],
                    CONTROL_TIMEOUT_MS,
                    CONTROL_OUTPUT_BYTES,
                    None,
                    None,
                )
                .await;
            }
            Ok(ContainerExecutionResult {
                process: infrastructure_failure(Some(&run)),
                result: None,
                results: HashMap::new(),
            })
        }
    }
}
