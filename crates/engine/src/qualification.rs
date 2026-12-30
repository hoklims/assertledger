//! Orchestration qualification digests and static validation (`src/engine/qualification.ts`).
//!
//! Live action execution and standalone mechanism digest computation live in
//! `assertledger-engine-runtime::qualification` per ADR-009.

use crate::common::{
    compare_ordinal, is_windows_reserved_device_name, node_realpath, sha256_bytes, sha256_canonical,
};
use regex::Regex;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const ASSERTLEDGER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const ORCHESTRATION_ADAPTER_VERSION: &str = "1.0.0";

pub const QUALIFICATION_ADAPTER_VERSIONS: &[(&str, &str)] = &[
    ("command", "1.0.0"),
    ("turbo", "1.0.0"),
    ("node-test", "1.0.0"),
    ("bun-native", "1.0.0"),
    ("ci-config", "1.0.0"),
];

pub const QUALIFICATION_SNAPSHOT_EXCLUDES: &[&str] =
    &[".git", ".testforge", ".turbo", "coverage", "node_modules"];

const MAXIMUM_INPUT_BYTES: usize = 32 * 1024 * 1024;
const MAXIMUM_FILES: usize = 10_000;

/// Port of `qualificationFileDigest(file)` (`src/engine/qualification.ts:54`).
pub async fn qualification_file_digest(file: &str) -> Result<String, String> {
    let bytes = tokio::fs::read(file).await.map_err(|e| e.to_string())?;
    Ok(sha256_bytes(&bytes))
}

/// Port of `qualificationToolDigest(identityPath)` (`src/engine/qualification.ts:61`).
pub async fn qualification_tool_digest(identity_path: &str) -> Result<String, String> {
    let resolved = node_realpath(Path::new(identity_path)).map_err(|e| e.to_string())?;
    let meta = std::fs::symlink_metadata(&resolved).map_err(|e| e.to_string())?;
    let resolved_str = resolved.to_string_lossy().into_owned();
    if meta.file_type().is_dir() {
        qualification_repository_digest(&resolved_str).await
    } else {
        qualification_file_digest(&resolved_str).await
    }
}

pub fn confined_path(root: &Path, relative: &str) -> Result<PathBuf, String> {
    if relative.is_empty()
        || relative.contains('\\')
        || relative.starts_with('/')
        || relative.contains(':')
    {
        return Err("QUALIFICATION_PATH_INVALID".to_string());
    }
    let mut out = root.to_path_buf();
    for part in relative.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err("QUALIFICATION_PATH_INVALID".to_string());
        }
        out.push(part);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct SnapshotFile {
    pub path: String,
    pub content: Vec<u8>,
    pub digest: String,
}

pub fn snapshot_inputs_from_root(root: &Path) -> Result<Vec<SnapshotFile>, String> {
    let mut files = Vec::new();
    let mut bytes = 0usize;
    visit_snapshot_dir(root, "", &mut files, &mut bytes)?;
    Ok(files)
}

fn visit_snapshot_dir(
    root: &Path,
    relative: &str,
    files: &mut Vec<SnapshotFile>,
    bytes: &mut usize,
) -> Result<(), String> {
    let directory = if relative.is_empty() {
        root.to_path_buf()
    } else {
        confined_path(root, relative)?
    };
    let mut entries: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(&directory).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        entries.push(entry.file_name().to_string_lossy().into_owned());
    }
    entries.sort_by(|a, b| compare_ordinal(a, b));

    for entry in entries {
        if relative.is_empty() && QUALIFICATION_SNAPSHOT_EXCLUDES.contains(&entry.as_str()) {
            continue;
        }
        let name = if relative.is_empty() {
            entry
        } else {
            format!("{relative}/{entry}")
        };
        let target = confined_path(root, &name)?;
        let meta = std::fs::symlink_metadata(&target).map_err(|e| e.to_string())?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err("QUALIFICATION_INPUT_SYMLINK".to_string());
        }
        if ft.is_dir() {
            visit_snapshot_dir(root, &name, files, bytes)?;
        } else if ft.is_file() {
            let content = std::fs::read(&target).map_err(|e| e.to_string())?;
            *bytes = bytes.saturating_add(content.len());
            if *bytes > MAXIMUM_INPUT_BYTES || files.len() >= MAXIMUM_FILES {
                return Err("QUALIFICATION_INPUT_BUDGET".to_string());
            }
            let digest = sha256_bytes(&content);
            files.push(SnapshotFile {
                path: name,
                content,
                digest,
            });
        } else {
            return Err("QUALIFICATION_INPUT_NOT_REGULAR".to_string());
        }
    }
    Ok(())
}

/// Port of `qualificationRepositoryDigest(root)` (`src/engine/qualification.ts:147`).
pub async fn qualification_repository_digest(root: &str) -> Result<String, String> {
    let resolved = node_realpath(Path::new(root)).map_err(|e| e.to_string())?;
    let files = snapshot_inputs_from_root(&resolved)?;
    let arr: Vec<Value> = files
        .into_iter()
        .map(|f| json!({ "path": f.path, "digest": f.digest }))
        .collect();
    sha256_canonical(&Value::Array(arr))
}

pub fn qualification_binding(
    plan_digest: &str,
    candidate_digest: &str,
    world_id: &str,
    attempt: u64,
    action_id: &str,
) -> Result<String, String> {
    sha256_canonical(&json!({
        "schemaVersion": "1.0.0",
        "planDigest": plan_digest,
        "candidateDigest": candidate_digest,
        "worldId": world_id,
        "attempt": attempt,
        "actionId": action_id,
    }))
}

fn re_id() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*$").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

fn re_digest() -> Result<&'static Regex, String> {
    static RE: OnceLock<Result<Regex, String>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^sha256:[a-f0-9]{64}$").map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

fn is_valid_relative_path(value: &str) -> bool {
    if value.is_empty()
        || value.encode_utf16().count() > 512
        || value.contains('\\')
        || value.contains(':')
        || value.starts_with('/')
    {
        return false;
    }
    value.split('/').all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part.chars().all(|c| (c as u32) >= 32)
            && !part.ends_with('.')
            && !part.ends_with(' ')
            && !is_windows_reserved_device_name(part)
    })
}

pub fn validate_qualification_execution_request(value: &Value) -> Result<(), String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "Invalid qualification execution request".to_string())?;
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    if keys != ["candidate", "plan", "planDigest", "root"] {
        return Err("Invalid qualification execution request keys".to_string());
    }
    let root = obj
        .get("root")
        .and_then(Value::as_str)
        .ok_or_else(|| "Invalid root".to_string())?;
    if root.is_empty() || root.encode_utf16().count() > 4096 {
        return Err("Invalid root length".to_string());
    }
    let plan_digest = obj
        .get("planDigest")
        .and_then(Value::as_str)
        .ok_or_else(|| "Invalid planDigest".to_string())?;
    if !re_digest()?.is_match(plan_digest) {
        return Err("Invalid planDigest format".to_string());
    }
    let cand = obj
        .get("candidate")
        .and_then(Value::as_object)
        .ok_or_else(|| "Invalid candidate".to_string())?;
    if cand.len() != 1 || !cand.contains_key("files") {
        return Err("Invalid candidate keys".to_string());
    }
    let cand_files = cand
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| "Invalid candidate files".to_string())?;
    if cand_files.len() > 1000 {
        return Err("Too many candidate files".to_string());
    }
    for f in cand_files {
        let fo = f
            .as_object()
            .ok_or_else(|| "Invalid candidate file".to_string())?;
        if fo.len() != 2 {
            return Err("Invalid candidate file keys".to_string());
        }
        let p = fo
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "Invalid candidate file path".to_string())?;
        let c = fo
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| "Invalid candidate file content".to_string())?;
        if !is_valid_relative_path(p) || c.encode_utf16().count() > 1_048_576 {
            return Err("Invalid candidate file".to_string());
        }
    }

    // Basic structural validation of plan matching QualificationPlanSchema.
    let plan = obj
        .get("plan")
        .and_then(Value::as_object)
        .ok_or_else(|| "Invalid plan".to_string())?;
    if plan.get("schemaVersion").and_then(Value::as_str) != Some("1.0.0") {
        return Err("Invalid plan schemaVersion".to_string());
    }
    let id_re = re_id()?;
    if !plan
        .get("profileId")
        .and_then(Value::as_str)
        .is_some_and(|s| id_re.is_match(s))
    {
        return Err("Invalid profileId".to_string());
    }
    let iso = plan
        .get("isolation")
        .and_then(Value::as_object)
        .ok_or_else(|| "Invalid isolation".to_string())?;
    if iso.get("kind").and_then(Value::as_str) != Some("trusted-local")
        || iso
            .get("acknowledgedUnsafeExecution")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err("Invalid isolation".to_string());
    }
    Ok(())
}

/// Pure validation entry point for bridged `qualifyOrchestration` (`src/engine/qualification.ts:648`).
///
/// Enforces explicit opt-in (`allowUnsafeExecution: true`), validates request schema, plan digest,
/// candidate digest, allowed candidate paths, and repository input digest without spawning any
/// subprocesses. Full live execution lives in `assertledger-engine-runtime::qualification::qualify_orchestration`.
pub struct ValidatedQualificationInputs<'a> {
    pub plan: &'a Value,
    pub plan_digest: &'a str,
    pub cand_files: &'a [Value],
    pub candidate_digest: String,
    pub root: PathBuf,
    pub inputs: Vec<SnapshotFile>,
    pub input_digest: String,
}

pub fn validate_qualify_orchestration_inputs<'a>(
    value: &'a Value,
    options: Option<&Value>,
) -> Result<ValidatedQualificationInputs<'a>, String> {
    let allow = options
        .and_then(Value::as_object)
        .and_then(|o| o.get("allowUnsafeExecution"))
        .and_then(Value::as_bool)
        == Some(true);
    if !allow {
        return Err("QUALIFICATION_UNSAFE_EXECUTION_NOT_AUTHORIZED".to_string());
    }
    validate_qualification_execution_request(value)?;

    let plan = value
        .get("plan")
        .ok_or_else(|| "Invalid plan".to_string())?;
    let plan_digest = value
        .get("planDigest")
        .and_then(Value::as_str)
        .ok_or_else(|| "Invalid planDigest".to_string())?;
    if sha256_canonical(plan)? != plan_digest {
        return Err("QUALIFICATION_PLAN_DIGEST_MISMATCH".to_string());
    }

    let cand_files = value
        .get("candidate")
        .and_then(|c| c.get("files"))
        .and_then(Value::as_array)
        .ok_or_else(|| "Invalid candidate".to_string())?;
    let candidate_digest = sha256_canonical(&Value::Array(cand_files.clone()))?;
    let expected_cand = plan
        .get("subject")
        .and_then(|s| s.get("candidateDigest"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if candidate_digest != expected_cand {
        return Err("QUALIFICATION_CANDIDATE_DIGEST_MISMATCH".to_string());
    }

    let allowed_paths: Vec<&str> = plan
        .get("allowedCandidatePaths")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    for f in cand_files {
        let p = f.get("path").and_then(Value::as_str).unwrap_or("");
        if !allowed_paths.contains(&p) {
            return Err("QUALIFICATION_CANDIDATE_SCOPE".to_string());
        }
    }

    let raw_root = value
        .get("root")
        .and_then(Value::as_str)
        .ok_or_else(|| "Invalid root".to_string())?;
    let root = node_realpath(Path::new(raw_root)).map_err(|e| e.to_string())?;
    let inputs = snapshot_inputs_from_root(&root)?;
    let input_entries: Vec<Value> = inputs
        .iter()
        .map(|f| json!({ "path": f.path, "digest": f.digest }))
        .collect();
    let input_digest = sha256_canonical(&Value::Array(input_entries))?;
    let expected_input = plan
        .get("subject")
        .and_then(|s| s.get("inputDigest"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if input_digest != expected_input {
        return Err("QUALIFICATION_INPUT_DIGEST_MISMATCH".to_string());
    }

    Ok(ValidatedQualificationInputs {
        plan,
        plan_digest,
        cand_files,
        candidate_digest,
        root,
        inputs,
        input_digest,
    })
}

pub async fn qualify_orchestration(value: Value, options: Option<Value>) -> Result<Value, String> {
    let _validated = validate_qualify_orchestration_inputs(&value, options.as_ref())?;
    Err("QUALIFICATION_RUNTIME_REQUIRED".to_string())
}
