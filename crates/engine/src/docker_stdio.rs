//! Docker stdio request builder and container identity model (`src/engine/docker-stdio.ts`).
//!
//! Persistent subprocess control (`DockerStdioControl`) lives in `assertledger-engine-runtime::docker_stdio`
//! per ADR-009.

use crate::common::is_safe_integer;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::sync::OnceLock;

pub fn unavailable() -> String {
    "CONTAINER_STDIO_UNAVAILABLE".to_string()
}

pub fn field<'a>(args: &'a [String], key: &str) -> Result<&'a str, String> {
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

fn parse_positive_safe_integer(value: &str) -> Result<u64, String> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(unavailable());
    }
    let parsed: f64 = value.parse().map_err(|_| unavailable())?;
    if !is_safe_integer(parsed) || parsed <= 0.0 {
        return Err(unavailable());
    }
    Ok(parsed as u64)
}

fn re_name() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^assertledger-[\w-]+$").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

fn re_tmpfs() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^/tmp:(rw,nosuid,nodev,(?:noexec,)?size=(\d+))$").map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| e.clone())
}

fn re_cpus() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\d+)(?:\.(\d{1,3}))?$").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

fn re_image_pin() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"@sha256:([a-f0-9]{64})$").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

fn re_env() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[^=\x00]+=[^\x00]*$").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

#[derive(Debug, Clone)]
pub struct ExpectedContainerIdentity {
    pub image_reference: String,
    pub image_id: String,
    pub image_os: String,
    pub image_architecture: String,
    pub server_version: String,
    pub server_os: String,
    pub server_architecture: String,
    pub cgroup_version: String,
    pub security_options: Vec<String>,
}

fn validate_docker_create_flags(flags: &[String]) -> Result<(), String> {
    for arg in flags {
        let key = arg.split('=').next().unwrap_or("");
        let permitted = matches!(
            key,
            "--pull"
                | "--name"
                | "--label"
                | "--network"
                | "--read-only"
                | "--mount"
                | "--tmpfs"
                | "--user"
                | "--cap-drop"
                | "--security-opt"
                | "--pids-limit"
                | "--memory"
                | "--memory-swap"
                | "--cpus"
                | "--log-driver"
                | "--workdir"
                | "--env"
                | "--entrypoint"
        );
        if !permitted {
            return Err(unavailable());
        }
    }

    let invariants = [
        ("--pull", "never"),
        ("--network", "none"),
        ("--mount", "type=volume,target=/assertledger"),
        ("--user", "65534:65534"),
        ("--cap-drop", "ALL"),
        ("--security-opt", "no-new-privileges"),
        ("--log-driver", "none"),
        ("--workdir", "/assertledger/repository"),
    ];
    for (key, expected) in invariants {
        if field(flags, key)? != expected {
            return Err(unavailable());
        }
    }

    let read_only_flags: Vec<&str> = flags
        .iter()
        .filter(|arg| arg.split('=').next() == Some("--read-only"))
        .map(String::as_str)
        .collect();
    if read_only_flags.join(",") != "--read-only" {
        return Err(unavailable());
    }
    Ok(())
}

fn parse_nano_cpus(cpus: &str) -> Result<u64, String> {
    let cpu_caps = re_cpus()?.captures(cpus).ok_or_else(unavailable)?;
    let whole_str = cpu_caps.get(1).ok_or_else(unavailable)?.as_str();
    let frac_str = cpu_caps.get(2).map(|m| m.as_str()).unwrap_or("");
    let whole: f64 = whole_str.parse().map_err(|_| unavailable())?;
    let mut padded = String::from(frac_str);
    while padded.len() < 9 {
        padded.push('0');
    }
    let frac: f64 = padded.parse().map_err(|_| unavailable())?;
    let nano_cpus = whole * 1_000_000_000.0 + frac;
    if !is_safe_integer(nano_cpus) || nano_cpus <= 0.0 {
        return Err(unavailable());
    }
    Ok(nano_cpus as u64)
}

/// Port of `buildDockerCreateRequest(args)` (`src/engine/docker-stdio.ts:35`).
///
/// Accepts only the engine's hardened invocation; unknown options never silently disappear.
pub fn build_docker_create_request(args: &[String]) -> Result<Value, String> {
    if args.first().map(String::as_str) != Some("create") {
        return Err(unavailable());
    }
    let image_index = args
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, arg)| !arg.starts_with("--"))
        .map(|(idx, _)| idx)
        .ok_or_else(unavailable)?;

    let flags = args.get(1..image_index).ok_or_else(unavailable)?;
    validate_docker_create_flags(flags)?;

    let name = field(flags, "--name")?;
    if !re_name()?.is_match(name) {
        return Err(unavailable());
    }
    if field(flags, "--label")? != format!("assertledger.execution={name}") {
        return Err(unavailable());
    }

    let tmpfs = field(flags, "--tmpfs")?;
    let tmpfs_caps = re_tmpfs()?.captures(tmpfs).ok_or_else(unavailable)?;
    let tmpfs_opts = tmpfs_caps.get(1).ok_or_else(unavailable)?.as_str();
    let tmpfs_size_str = tmpfs_caps.get(2).ok_or_else(unavailable)?.as_str();
    let _ = parse_positive_safe_integer(tmpfs_size_str)?;

    let nano_cpus = parse_nano_cpus(field(flags, "--cpus")?)?;

    let image = args.get(image_index).ok_or_else(unavailable)?;
    if !re_image_pin()?.is_match(image) {
        return Err(unavailable());
    }

    let env_re = re_env()?;
    let mut env_list: Vec<Value> = Vec::new();
    for arg in flags {
        if let Some(val) = arg.strip_prefix("--env=") {
            if !env_re.is_match(val) {
                return Err(unavailable());
            }
            env_list.push(Value::String(val.to_string()));
        }
    }

    let executable = field(flags, "--entrypoint")?;
    if executable.is_empty() || executable.contains('\0') {
        return Err(unavailable());
    }

    let pids_limit = parse_positive_safe_integer(field(flags, "--pids-limit")?)?;
    let memory = parse_positive_safe_integer(field(flags, "--memory")?)?;
    let memory_swap = parse_positive_safe_integer(field(flags, "--memory-swap")?)?;

    let mut labels = Map::new();
    labels.insert(
        "assertledger.execution".to_string(),
        Value::String(name.to_string()),
    );

    let mut tmpfs_map = Map::new();
    tmpfs_map.insert("/tmp".to_string(), Value::String(tmpfs_opts.to_string()));

    let mut host_config = Map::new();
    host_config.insert("NetworkMode".to_string(), Value::String("none".to_string()));
    host_config.insert("ReadonlyRootfs".to_string(), Value::Bool(true));
    host_config.insert(
        "Mounts".to_string(),
        json!([{ "Type": "volume", "Target": "/assertledger" }]),
    );
    host_config.insert("Tmpfs".to_string(), Value::Object(tmpfs_map));
    host_config.insert("CapDrop".to_string(), json!(["ALL"]));
    host_config.insert("SecurityOpt".to_string(), json!(["no-new-privileges"]));
    host_config.insert("PidsLimit".to_string(), Value::from(pids_limit));
    host_config.insert("Memory".to_string(), Value::from(memory));
    host_config.insert("MemorySwap".to_string(), Value::from(memory_swap));
    host_config.insert("NanoCpus".to_string(), Value::from(nano_cpus));
    host_config.insert("LogConfig".to_string(), json!({ "Type": "none" }));

    let cmd_args = args.get(image_index + 1..).unwrap_or(&[]);
    let mut root = Map::new();
    root.insert("Image".to_string(), Value::String(image.clone()));
    root.insert(
        "Entrypoint".to_string(),
        Value::Array(vec![Value::String(executable.to_string())]),
    );
    root.insert(
        "Cmd".to_string(),
        Value::Array(cmd_args.iter().map(|s| Value::String(s.clone())).collect()),
    );
    root.insert("Env".to_string(), Value::Array(env_list));
    root.insert("AttachStdout".to_string(), Value::Bool(true));
    root.insert("AttachStderr".to_string(), Value::Bool(true));
    root.insert("User".to_string(), Value::String("65534:65534".to_string()));
    root.insert(
        "WorkingDir".to_string(),
        Value::String("/assertledger/repository".to_string()),
    );
    root.insert("Labels".to_string(), Value::Object(labels));
    root.insert("HostConfig".to_string(), Value::Object(host_config));

    Ok(Value::Object(root))
}
