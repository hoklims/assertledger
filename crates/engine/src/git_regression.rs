//! Git regression parsing, budget helpers, and summary rendering (`src/engine/git-regression.ts`).
//!
//! Live bounded `git` execution (`qualify_git_regression_with`, `qualify_git_regression`) lives
//! in `assertledger-engine-runtime::git_regression` per ADR-009.

use crate::common::{assert_safe_relative_path, is_safe_integer, portable_path_key};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

const MAXIMUM_REPOSITORY_FILES: usize = 10_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitTreeEntry {
    pub mode: String,
    #[serde(rename = "type")]
    pub entry_type: String,
    pub oid: String,
    pub path: String,
    #[serde(skip)]
    pub bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct GitRegressionOptions {
    pub repository: String,
    pub before: String,
    pub after: Option<String>,
    pub neutral: String,
    pub neutral_reason: String,
    pub test: String,
    pub base_tests: Vec<String>,
    pub out: String,
    pub allow_unsafe_execution: bool,
    pub container: Option<GitRegressionContainerOptions>,
}

#[derive(Debug, Clone)]
pub struct GitRegressionContainerOptions {
    pub image: String,
    pub runtime_command: Option<Vec<String>>,
    pub transport: Option<String>,
}

/// Strict UTF-8 decoding preserving BOM (no silent replacement).
pub fn decode_git_text(bytes: &[u8], code: &str) -> Result<String, String> {
    let decoded = std::str::from_utf8(bytes).map_err(|_| code.to_string())?;
    if decoded.as_bytes() != bytes {
        return Err(code.to_string());
    }
    Ok(decoded.to_string())
}

/// Port of `decodeGitTextForTesting(bytes)` (`src/engine/git-regression.ts:302`).
pub fn decode_git_text_for_testing(bytes: &[u8]) -> Result<String, String> {
    decode_git_text(bytes, "GIT_TEXT_INVALID_UTF8")
}

/// Port of `parseTree(raw, oidLength)` (`src/engine/git-regression.ts:347`).
pub fn parse_tree(raw: &[u8], oid_length: usize) -> Result<IndexMap<String, GitTreeEntry>, String> {
    let mut entries: IndexMap<String, GitTreeEntry> = IndexMap::new();
    let mut portable: HashMap<String, String> = HashMap::new();
    let mut file_keys: HashSet<String> = HashSet::new();
    let mut directory_keys: HashSet<String> = HashSet::new();

    let mut remaining = raw;
    while !remaining.is_empty() {
        let Some(rel_end) = remaining.iter().position(|&b| b == 0) else {
            return Err("GIT_TREE_RECORD_TRUNCATED".to_string());
        };
        let Some((record, after_record)) = remaining.split_at_checked(rel_end) else {
            return Err("GIT_TREE_RECORD_TRUNCATED".to_string());
        };
        let Some((_, next_remaining)) = after_record.split_first() else {
            return Err("GIT_TREE_RECORD_TRUNCATED".to_string());
        };
        remaining = next_remaining;

        let Some(tab) = record.iter().position(|&b| b == b'\t') else {
            return Err("GIT_TREE_RECORD_INVALID".to_string());
        };
        let Some((header_bytes, after_tab)) = record.split_at_checked(tab) else {
            return Err("GIT_TREE_RECORD_INVALID".to_string());
        };
        let Some((_, path_bytes)) = after_tab.split_first() else {
            return Err("GIT_TREE_RECORD_INVALID".to_string());
        };
        let header =
            std::str::from_utf8(header_bytes).map_err(|_| "GIT_TREE_RECORD_INVALID".to_string())?;
        let parts: Vec<&str> = header.split(' ').collect();
        let [mode, obj_type, oid] = parts.as_slice() else {
            return Err("GIT_TREE_RECORD_INVALID".to_string());
        };
        if mode.len() != 6
            || !mode.bytes().all(|b| b.is_ascii_digit())
            || obj_type.is_empty()
            || !obj_type.bytes().all(|b| b.is_ascii_lowercase())
            || oid.len() != oid_length
            || !oid
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("GIT_TREE_RECORD_INVALID".to_string());
        }

        let entry_path = decode_git_text(path_bytes, "GIT_PATH_INVALID_UTF8")?;
        let safe_path = assert_safe_relative_path(&entry_path, &[".".to_string()])?;
        if safe_path != entry_path {
            return Err("GIT_PATH_NOT_CANONICAL".to_string());
        }

        let segments: Vec<&str> = safe_path.split('/').collect();
        let mut spelling = String::new();
        for (idx, segment) in segments.iter().enumerate() {
            if !spelling.is_empty() {
                spelling.push('/');
            }
            spelling.push_str(segment);
            let key = portable_path_key(&spelling)?;
            if let Some(prior) = portable.get(&key)
                && prior != &spelling
            {
                return Err("PORTABLE_PATH_COLLISION".to_string());
            }
            let is_file = idx + 1 == segments.len();
            if (is_file && (directory_keys.contains(&key) || file_keys.contains(&key)))
                || (!is_file && file_keys.contains(&key))
            {
                return Err("GIT_PATH_TOPOLOGY_COLLISION".to_string());
            }
            portable.insert(key.clone(), spelling.clone());
            if is_file {
                file_keys.insert(key);
            } else {
                directory_keys.insert(key);
            }
        }

        if *mode != "100644" || *obj_type != "blob" {
            return Err("GIT_UNSUPPORTED_ENTRY_MODE".to_string());
        }

        entries.insert(
            safe_path.clone(),
            GitTreeEntry {
                mode: (*mode).to_string(),
                entry_type: (*obj_type).to_string(),
                oid: (*oid).to_string(),
                path: safe_path,
                bytes: None,
            },
        );
    }

    if entries.len() > MAXIMUM_REPOSITORY_FILES {
        return Err("GIT_REPOSITORY_FILE_BUDGET_EXCEEDED".to_string());
    }
    Ok(entries)
}

/// Port of `parseGitTreeForTesting(raw)` (`src/engine/git-regression.ts:397`).
pub fn parse_git_tree_for_testing(raw: &[u8]) -> Result<IndexMap<String, GitTreeEntry>, String> {
    parse_tree(raw, 40)
}

/// Port of `batchOutputLimitForTesting(sizes, oidLength)` (`src/engine/git-regression.ts:412`).
pub fn batch_output_limit_for_testing(sizes: &[f64], oid_length: f64) -> Result<f64, String> {
    const MAX_SAFE: f64 = 9_007_199_254_740_991.0;
    let overhead = oid_length + 1.0 + 4.0 + 1.0 + 7.0 + 2.0; // String(8_388_608).length == 7
    let mut total = 0.0_f64;
    for &size in sizes {
        let next = size + overhead;
        if !is_safe_integer(next) || next < 0.0 || total > MAX_SAFE - next {
            return Err("GIT_BLOB_BATCH_OUTPUT_BUDGET_INVALID".to_string());
        }
        total += next;
    }
    Ok(total)
}

fn markdown_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\r' | '\n' => out.push(' '),
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '(' | ')' | '<' | '>' | '#' | '+'
            | '.' | '!' | '|' | '~' | '-' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

fn inline_code(value: &str) -> String {
    let mut longest = 0usize;
    let mut current = 0usize;
    for ch in value.chars() {
        if ch == '`' {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    let fence = "`".repeat(longest + 1);
    format!("{fence} {value} {fence}")
}

fn shell_argument(value: &str) -> String {
    let escaped = if cfg!(windows) {
        value.replace('\'', "''")
    } else {
        value.replace('\'', "'\"'\"'")
    };
    format!("'{escaped}'")
}

fn resolved_world_commit(manifest: &Value, world_id: &str) -> Result<String, String> {
    let worlds = manifest
        .get("evidenceContext")
        .and_then(|ec| ec.get("worlds"))
        .and_then(Value::as_array)
        .ok_or_else(|| "GIT_REGRESSION_PROVENANCE_INVALID".to_string())?;
    let prov = worlds
        .iter()
        .find(|w| w.get("id").and_then(Value::as_str) == Some(world_id))
        .and_then(|w| w.get("provenance"))
        .and_then(Value::as_str)
        .ok_or_else(|| "GIT_REGRESSION_PROVENANCE_INVALID".to_string())?;
    let parsed: Value =
        serde_json::from_str(prov).map_err(|_| "GIT_REGRESSION_PROVENANCE_INVALID".to_string())?;
    parsed
        .get("commit")
        .and_then(Value::as_str)
        .map(String::from)
        .ok_or_else(|| "GIT_REGRESSION_PROVENANCE_INVALID".to_string())
}

fn format_known_bug_observations(manifest: &Value) -> String {
    let observations = manifest
        .get("observations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    observations
        .iter()
        .filter(|o| {
            o.get("candidateId").and_then(Value::as_str) == Some("git-regression-candidate")
                && o.get("worldId").and_then(Value::as_str) == Some("known-bug")
        })
        .map(|o| {
            format!(
                "attempt {}: {}, attributed={}",
                o.get("attempt").and_then(Value::as_u64).unwrap_or(0),
                o.get("outcome").and_then(Value::as_str).unwrap_or(""),
                o.get("attributed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn format_execution_line(manifest: &Value) -> String {
    if manifest.get("schemaVersion").and_then(Value::as_str) == Some("2.0.0")
        && manifest
            .get("evidenceContext")
            .and_then(|e| e.get("execution"))
            .and_then(|e| e.get("backend"))
            .and_then(|b| b.get("kind"))
            .and_then(Value::as_str)
            == Some("container")
    {
        let img = manifest
            .get("evidenceContext")
            .and_then(|e| e.get("execution"))
            .and_then(|e| e.get("backend"))
            .and_then(|b| b.get("image"))
            .and_then(|i| i.get("reference"))
            .and_then(Value::as_str)
            .unwrap_or("");
        format!(
            "- Execution: **CONTAINER** isolation ({}; no network, no host mounts, read-only root filesystem)",
            inline_code(img)
        )
    } else {
        "- Execution: **UNSANDBOXED trusted-local** (explicit operator opt-in)".to_string()
    }
}

/// Port of `renderGitRegressionSummary(manifest, options)` (`src/engine/git-regression.ts:822`).
pub fn render_git_regression_summary(
    manifest: &Value,
    options: &GitRegressionOptions,
) -> Result<String, String> {
    let target_commit = resolved_world_commit(manifest, "known-bug")?;
    let reference_commit = resolved_world_commit(manifest, "fixed")?;
    let manifest_path = Path::new(&options.repository)
        .join(&options.out)
        .join("manifest.json");
    let manifest_abs = if manifest_path.is_absolute() {
        manifest_path
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(manifest_path)
    };
    let replay_cmd = format!(
        "assertledger replay {} --json",
        shell_argument(&manifest_abs.to_string_lossy())
    );
    let detection = format_known_bug_observations(manifest);

    let decision_status = manifest
        .get("decision")
        .and_then(|d| d.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let decision_reasons: Vec<String> = manifest
        .get("decision")
        .and_then(|d| d.get("reasonCodes"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let mut lines = vec![
        "# AssertLedger Git regression qualification".to_string(),
        String::new(),
        format!("- Verdict: **{decision_status}**"),
    ];
    if manifest
        .get("policy")
        .and_then(|p| p.get("requiredAttempts"))
        .and_then(Value::as_u64)
        .is_some_and(|attempts| attempts < 2)
    {
        lines.push("- Mode: **[DEV / 1 attempt — not release-sealed]**".to_string());
    }
    lines.extend([
        format!("- Candidate: {}", inline_code(&options.test)),
        format!("- Known bug commit: `{target_commit}`"),
        format!("- Fixed commit: `{reference_commit}`"),
        format!(
            "- Known-bug observations: {}",
            if detection.is_empty() {
                "none"
            } else {
                &detection
            }
        ),
        format!(
            "- Reason codes: {}",
            if decision_reasons.is_empty() {
                "none".to_string()
            } else {
                decision_reasons.join(", ")
            }
        ),
    ]);

    if let Some(candidates) = manifest.get("candidates").and_then(Value::as_array) {
        for cand in candidates {
            let cid = cand.get("id").and_then(Value::as_str).unwrap_or("");
            let rcs: Vec<&str> = cand
                .get("reasonCodes")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            lines.push(format!(
                "- Candidate reasons ({cid}): {}",
                if rcs.is_empty() {
                    "none".to_string()
                } else {
                    rcs.join(", ")
                }
            ));
        }
    }

    lines.push(format!(
        "- Neutral reason: {}",
        markdown_escape(&options.neutral_reason)
    ));
    lines.push(format_execution_line(manifest));
    lines.push(String::new());
    lines.push("## Limitations:".to_string());
    lines.push(String::new());
    if let Some(lims) = manifest.get("limitations").and_then(Value::as_array) {
        for lim in lims.iter().filter_map(Value::as_str) {
            lines.push(format!("- {}", markdown_escape(lim)));
        }
    }
    lines.push(String::new());
    lines.push("The saved executed request points to a removed disposable snapshot and is inspection evidence, not a standalone rerun input.".to_string());
    lines.push(format!(
        "Replay ({}): {}",
        if cfg!(windows) {
            "PowerShell"
        } else {
            "POSIX shell"
        },
        inline_code(&replay_cmd)
    ));
    lines.push("A REJECTED verdict only describes this declared fault model; it does not prove that the test has no value elsewhere.".to_string());
    lines.push(String::new());
    Ok(lines.join("\n"))
}

/// Convert parsed `GitTreeEntry` map to the `$map` JSON marker format for N-API bridge parity.
pub fn git_tree_map_to_js_value(entries: &IndexMap<String, GitTreeEntry>) -> Value {
    let pairs: Vec<Value> = entries
        .iter()
        .map(|(k, v)| {
            let mut obj = Map::new();
            obj.insert("mode".to_string(), Value::String(v.mode.clone()));
            obj.insert("type".to_string(), Value::String(v.entry_type.clone()));
            obj.insert("oid".to_string(), Value::String(v.oid.clone()));
            obj.insert("path".to_string(), Value::String(v.path.clone()));
            Value::Array(vec![Value::String(k.clone()), Value::Object(obj)])
        })
        .collect();
    let mut marker = Map::new();
    marker.insert("$map".to_string(), Value::Array(pairs));
    Value::Object(marker)
}
