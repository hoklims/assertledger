//! Recorded red/green witness import and replay (`src/engine/witness-import.ts`).

use crate::common::{
    assert_safe_relative_path, canonicalize, json_stringify_string, node_realpath, sha256_bytes,
    sha256_canonical,
};
use crate::container::ContainerLimits;
use crate::runtime_trace::with_runtime_trace;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::OpenOptions;
use std::future::Future;
use std::io::Write;
use std::path::Path;

pub const DEFAULT_WITNESS_ENVIRONMENT_ALLOWLIST: &[&str] = &[
    "PATH",
    "SystemRoot",
    "WINDIR",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "LOCALAPPDATA",
];

const WITNESS_CANDIDATE_ID: &str = "witness";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum WitnessImportIsolation {
    #[serde(rename = "trusted-local")]
    TrustedLocal {
        #[serde(rename = "environmentAllowlist")]
        environment_allowlist: Vec<String>,
    },
    #[serde(rename = "windows-native")]
    WindowsNative {
        #[serde(rename = "environmentAllowlist")]
        environment_allowlist: Vec<String>,
    },
    #[serde(rename = "container")]
    Container {
        image: String,
        #[serde(rename = "runtimeCommand")]
        runtime_command: Option<Vec<String>>,
        transport: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct WitnessImportOptions {
    pub out: String,
    pub isolation: WitnessImportIsolation,
}

fn is_within(candidate: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        let c = candidate.to_string_lossy().to_lowercase();
        let r = root.to_string_lossy().to_lowercase();
        c == r || c.starts_with(&format!("{r}\\"))
    }
    #[cfg(not(windows))]
    {
        candidate == root || candidate.starts_with(root)
    }
}

fn collect_verified_witness_targets(
    root: &Path,
    witness: &Value,
) -> Result<(Vec<Value>, usize), String> {
    let raw_targets = witness
        .get("targets")
        .and_then(Value::as_array)
        .ok_or_else(|| "WITNESS_TARGET_PATH_INVALID".to_string())?;

    let mut targets = Vec::with_capacity(raw_targets.len());
    let mut target_overlay_bytes = 0usize;
    for target in raw_targets {
        let raw_path = target
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "WITNESS_TARGET_PATH_INVALID".to_string())?;
        let safe_path = assert_safe_relative_path(raw_path, &[".".to_string()])
            .map_err(|_| "WITNESS_TARGET_PATH_INVALID".to_string())?;
        let before_digest = target
            .get("beforeDigest")
            .and_then(Value::as_str)
            .ok_or_else(|| "WITNESS_TARGET_BASE_MISMATCH".to_string())?;
        let content = target
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| "WITNESS_TARGET_BASE_MISMATCH".to_string())?;

        let file_path = root.join(&safe_path);
        let meta = std::fs::symlink_metadata(&file_path)
            .map_err(|_| "WITNESS_TARGET_BASE_MISMATCH".to_string())?;
        if !meta.file_type().is_file() {
            return Err("WITNESS_TARGET_BASE_MISMATCH".to_string());
        }
        let bytes =
            std::fs::read(&file_path).map_err(|_| "WITNESS_TARGET_BASE_MISMATCH".to_string())?;
        if sha256_bytes(&bytes) != before_digest {
            return Err("WITNESS_TARGET_BASE_MISMATCH".to_string());
        }
        if bytes == content.as_bytes() {
            return Err("WITNESS_TARGET_UNCHANGED".to_string());
        }
        target_overlay_bytes = target_overlay_bytes.saturating_add(content.len());
        targets.push(json!({ "path": safe_path, "content": content }));
    }
    Ok((targets, target_overlay_bytes))
}

fn build_witness_isolation_value(isolation: &WitnessImportIsolation) -> Value {
    match isolation {
        WitnessImportIsolation::Container { image, .. } => json!({
            "kind": "container",
            "image": image,
            "environment": [],
            "limits": ContainerLimits::default(),
        }),
        WitnessImportIsolation::TrustedLocal {
            environment_allowlist,
        } => json!({
            "kind": "trusted-local",
            "acknowledgedUnsafeExecution": true,
            "environmentAllowlist": environment_allowlist,
        }),
        WitnessImportIsolation::WindowsNative {
            environment_allowlist,
        } => json!({
            "kind": "windows-native",
            "acknowledgedUnsafeExecution": true,
            "environmentAllowlist": environment_allowlist,
        }),
    }
}

fn build_witness_repository_value(
    root: &Path,
    repo: &serde_json::Map<String, Value>,
    schema_v2: bool,
) -> Value {
    let mut repo_obj = json!({
        "root": root.to_string_lossy(),
        "exclude": repo.get("exclude").cloned().unwrap_or_else(|| json!([])),
        "includeDependencies": repo.get("includeDependencies").cloned().unwrap_or(Value::Bool(false)),
        "git": repo.get("git").cloned().unwrap_or_else(|| Value::String("excluded".to_string())),
    });
    if schema_v2 && let Some(map) = repo_obj.as_object_mut() {
        if let Some(snap) = repo.get("snapshot") {
            map.insert("snapshot".to_string(), snap.clone());
        }
        if let Some(inc) = repo.get("include") {
            map.insert("include".to_string(), inc.clone());
        }
    }
    repo_obj
}

fn collect_witness_neutral_files(neutral: Option<&Value>) -> (Vec<Value>, usize) {
    let neutral_files: Vec<Value> = neutral
        .and_then(|n| n.get("files"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|f| {
                    let p = f.get("path")?.as_str()?;
                    let c = f.get("content")?.as_str()?;
                    Some(json!({ "path": p, "content": c }))
                })
                .collect()
        })
        .unwrap_or_default();
    let neutral_overlay_bytes: usize = neutral_files
        .iter()
        .filter_map(|f| f.get("content").and_then(Value::as_str))
        .map(str::len)
        .sum();
    (neutral_files, neutral_overlay_bytes)
}

/// Port of `witnessVerificationRequest(witness, isolation)` (`src/engine/witness-import.ts:90`).
pub async fn witness_verification_request(
    witness: &Value,
    isolation: &WitnessImportIsolation,
) -> Result<Value, String> {
    let repo = witness
        .get("repository")
        .and_then(Value::as_object)
        .ok_or_else(|| "WITNESS_REPOSITORY_INVALID".to_string())?;
    let raw_root = repo
        .get("root")
        .and_then(Value::as_str)
        .ok_or_else(|| "WITNESS_REPOSITORY_INVALID".to_string())?;
    let root =
        node_realpath(Path::new(raw_root)).map_err(|_| "WITNESS_REPOSITORY_INVALID".to_string())?;
    if !std::fs::metadata(&root)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return Err("WITNESS_REPOSITORY_INVALID".to_string());
    }

    let (targets, target_overlay_bytes) = collect_verified_witness_targets(&root, witness)?;
    let neutral = witness.get("neutral");
    let (neutral_files, neutral_overlay_bytes) = collect_witness_neutral_files(neutral);

    let attempts = witness
        .get("requiredAttempts")
        .and_then(Value::as_u64)
        .unwrap_or(2);
    let timeout_ms = witness
        .get("timeoutMsPerExecution")
        .and_then(Value::as_u64)
        .unwrap_or(30_000);
    let provenance = witness
        .get("provenance")
        .and_then(Value::as_str)
        .unwrap_or("");
    let test_file = witness
        .get("test")
        .and_then(|t| t.get("file"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let test_path = witness
        .get("test")
        .and_then(|t| t.get("path"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    let expected_failure = witness
        .get("expectedFailure")
        .cloned()
        .unwrap_or(Value::Null);
    let schema_v2 = witness.get("schemaVersion").and_then(Value::as_str) == Some("2.0.0");

    let repo_obj = build_witness_repository_value(&root, repo, schema_v2);
    let adapter_val = witness.get("adapter").cloned().unwrap_or_else(|| json!({}));
    let isolation_val = build_witness_isolation_value(isolation);

    let neutral_prov = match neutral
        .and_then(|n| n.get("reason"))
        .and_then(Value::as_str)
    {
        None => format!("{provenance} | identity control: repeats the repository snapshot"),
        Some(reason) => format!("{provenance} | {reason}"),
    };

    Ok(json!({
        "schemaVersion": if schema_v2 { "5.0.0" } else { "4.0.0" },
        "repository": repo_obj,
        "adapter": adapter_val,
        "isolation": isolation_val,
        "candidateRoots": [test_file],
        "budgets": {
            "maximumCandidates": 1,
            "maximumWorlds": 3,
            "maximumExecutions": 3 * attempts * 2,
            "maximumRepositoryFiles": 2_000_000,
            "maximumRepositoryBytes": 20_000_000_000u64,
            "maximumWorldOverlayBytes": 1usize.max(target_overlay_bytes + neutral_overlay_bytes),
            "maximumCandidateBytes": 1,
            "maximumTotalCandidateBytes": 1,
            "timeoutMsPerExecution": timeout_ms,
            "maximumOutputBytes": 1_048_576,
        },
        "policy": {
            "policyVersion": "1.0.0",
            "requiredAttempts": attempts,
            "minimumTargetWeightPermille": 1_000,
            "maximumSelectedCandidates": 1,
            "acceptedTargetOutcomes": ["ASSERTION_FAILURE"],
        },
        "worlds": [
            {
                "id": "reference",
                "kind": "REFERENCE",
                "required": true,
                "weight": 0,
                "provenance": format!("{provenance} | repository snapshot"),
                "files": [],
            },
            {
                "id": "mutant",
                "kind": "TARGET",
                "required": true,
                "weight": 1,
                "provenance": format!("{provenance} | recorded mutated targets"),
                "files": targets,
            },
            {
                "id": "neutral",
                "kind": "NEUTRAL",
                "required": true,
                "weight": 0,
                "provenance": neutral_prov,
                "files": neutral_files,
            },
        ],
        "candidates": [
            {
                "id": WITNESS_CANDIDATE_ID,
                "test": { "file": test_file, "path": test_path },
                "expectedFailure": expected_failure,
            },
        ],
    }))
}

fn format_witness_world_observations(observations: &[Value], world_id: &str) -> String {
    let joined: String = observations
        .iter()
        .filter(|r| {
            r.get("candidateId").and_then(Value::as_str) == Some(WITNESS_CANDIDATE_ID)
                && r.get("worldId").and_then(Value::as_str) == Some(world_id)
        })
        .map(|r| {
            format!(
                "attempt {}: {}, attributed={}",
                r.get("attempt").and_then(Value::as_u64).unwrap_or(0),
                r.get("outcome").and_then(Value::as_str).unwrap_or(""),
                r.get("attributed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    if joined.is_empty() {
        "none".to_string()
    } else {
        joined
    }
}

pub fn render_witness_summary(manifest: &Value, witness: &Value, manifest_path: &str) -> String {
    let observations = manifest
        .get("observations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let test_file = witness
        .get("test")
        .and_then(|t| t.get("file"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let test_path_joined: String = witness
        .get("test")
        .and_then(|t| t.get("path"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(json_stringify_string)
                .collect::<Vec<_>>()
                .join(" › ")
        })
        .unwrap_or_default();
    let expected_failure =
        serde_json::to_string(witness.get("expectedFailure").unwrap_or(&Value::Null))
            .unwrap_or_else(|_| "null".to_string());
    let status = manifest
        .get("decision")
        .and_then(|d| d.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let reason_codes: String = manifest
        .get("decision")
        .and_then(|d| d.get("reasonCodes"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let isolation_level = manifest
        .get("isolation")
        .and_then(|i| i.get("level"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let repo_ctx = manifest
        .get("evidenceContext")
        .and_then(|ec| ec.get("repository"));
    let omitted_links = repo_ctx
        .and_then(|r| r.get("omittedLinks"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len);

    let mut lines = vec![
        "# AssertLedger witness replay".to_string(),
        String::new(),
        format!("- Verdict: **{status}**"),
        format!(
            "- Designated test: {} › {test_path_joined}",
            json_stringify_string(test_file)
        ),
        format!("- Expected failure line: {expected_failure}"),
        format!(
            "- Mutant observations: {}",
            format_witness_world_observations(&observations, "mutant")
        ),
        format!(
            "- Reference observations: {}",
            format_witness_world_observations(&observations, "reference")
        ),
        format!(
            "- Reason codes: {}",
            if reason_codes.is_empty() {
                "none"
            } else {
                &reason_codes
            }
        ),
        format!("- Isolation: **{isolation_level}**"),
        format!("- Omitted repository links: {omitted_links}"),
    ];
    if let Some(snap) = repo_ctx
        .and_then(|r| r.get("snapshot"))
        .and_then(Value::as_str)
    {
        let preserved = repo_ctx
            .and_then(|r| r.get("preservedLinkCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        lines.push(format!(
            "- Snapshot: {snap}, {preserved} repository-internal link(s) reproduced"
        ));
    }
    lines.push(String::new());
    lines.push("## Limitations".to_string());
    lines.push(String::new());
    if let Some(lims) = manifest.get("limitations").and_then(Value::as_array) {
        for lim in lims.iter().filter_map(Value::as_str) {
            lines.push(format!("- {lim}"));
        }
    }
    lines.push(String::new());
    lines.push(format!(
        "Replay: assertledger replay {} --json",
        json_stringify_string(manifest_path)
    ));
    lines.push(String::new());
    lines.join("\n")
}

/// Port of `importWitness` (`src/engine/witness-import.ts:262`).
pub async fn import_witness_with<F, Fut>(
    witness: &Value,
    options: &WitnessImportOptions,
    verify_fn: F,
) -> Result<Value, String>
where
    F: FnOnce(Value, Option<Vec<String>>, Option<String>) -> Fut,
    Fut: Future<Output = Result<Value, String>>,
{
    let request = witness_verification_request(witness, &options.isolation).await?;
    let repo_root = request
        .get("repository")
        .and_then(|r| r.get("root"))
        .and_then(Value::as_str)
        .ok_or_else(|| "WITNESS_REPOSITORY_INVALID".to_string())?;
    let out_path = Path::new(&options.out);
    let abs_out = if out_path.is_absolute() {
        out_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(out_path)
    };
    let parent = node_realpath(
        abs_out
            .parent()
            .ok_or_else(|| "WITNESS_OUTPUT_INVALID".to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let target = parent.join(
        abs_out
            .file_name()
            .ok_or_else(|| "WITNESS_OUTPUT_INVALID".to_string())?,
    );
    if is_within(&target, Path::new(repo_root)) {
        return Err("WITNESS_OUTPUT_INSIDE_REPOSITORY".to_string());
    }
    if std::fs::symlink_metadata(&target).is_ok() {
        return Err("WITNESS_OUTPUT_EXISTS".to_string());
    }

    let (cmd, transport) = match &options.isolation {
        WitnessImportIsolation::Container {
            runtime_command,
            transport,
            ..
        } => (runtime_command.clone(), transport.clone()),
        _ => (None, None),
    };
    let forbidden = vec![repo_root.to_string(), target.to_string_lossy().into_owned()];
    let mut source =
        with_runtime_trace(&forbidden, || verify_fn(request.clone(), cmd, transport)).await?;

    let neutral_is_null = witness.get("neutral").is_none_or(Value::is_null);
    if let Some(lims) = source.get_mut("limitations").and_then(Value::as_array_mut) {
        lims.push(Value::String(
            "The witness import replays operator-recorded targets; AssertLedger checked each target's recorded base digest against the repository and does not infer the fault's meaning.".to_string(),
        ));
        lims.push(Value::String(if neutral_is_null {
            "The neutral control repeats the reference snapshot and provides no independent robustness evidence.".to_string()
        } else {
            "The operator supplied the neutral control and its reason; AssertLedger does not infer its independence.".to_string()
        }));
    }
    if let Some(obj) = source.as_object_mut() {
        obj.shift_remove("artifactDigest");
        let digest = sha256_canonical(&Value::Object(obj.clone()))?;
        obj.insert("artifactDigest".to_string(), Value::String(digest));
    }

    std::fs::create_dir(&target).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            "WITNESS_OUTPUT_EXISTS".to_string()
        } else {
            e.to_string()
        }
    })?;

    let write_res = (|| -> Result<(), String> {
        let manifest_path = target.join("manifest.json");
        let mut req_f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(target.join("executed-request.json"))
            .map_err(|e| e.to_string())?;
        req_f
            .write_all(format!("{}\n", canonicalize(&request)?).as_bytes())
            .map_err(|e| e.to_string())?;

        let mut sum_f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(target.join("summary.md"))
            .map_err(|e| e.to_string())?;
        let summary = render_witness_summary(&source, witness, &manifest_path.to_string_lossy());
        sum_f
            .write_all(summary.as_bytes())
            .map_err(|e| e.to_string())?;

        let pending = target.join(".manifest.tmp");
        let mut man_f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&pending)
            .map_err(|e| e.to_string())?;
        man_f
            .write_all(format!("{}\n", canonicalize(&source)?).as_bytes())
            .map_err(|e| e.to_string())?;
        std::fs::rename(&pending, &manifest_path).map_err(|e| e.to_string())?;
        Ok(())
    })();

    if let Err(err) = write_res {
        for name in [".manifest.tmp", "summary.md", "executed-request.json"] {
            let _ = std::fs::remove_file(target.join(name));
        }
        let _ = std::fs::remove_dir(&target);
        return Err(err);
    }

    Ok(source)
}
