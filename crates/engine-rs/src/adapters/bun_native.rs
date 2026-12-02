//! Native Bun collector adapter types and canonical path validation (`src/engine/adapters/bun-native.ts`).
//!
//! Live process execution lives in `engine-runtime-rs::bun_native` per ADR-009.

#![forbid(unsafe_code)]

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

pub const BUN_NATIVE_ADAPTER_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BunNativeInput {
    pub executable: String,
    pub files: Vec<String>,
    pub cwd: String,
    pub environment: IndexMap<String, String>,
    pub timeout_ms: u64,
    pub maximum_output_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BunNativeFacts {
    pub exit_code: Option<i32>,
    pub tests_discovered: u64,
    pub test_outcome: String,
    pub attributed: bool,
    pub test_files: Vec<String>,
    pub assertion_failure_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BunNativeRuntime {
    pub adapter_version: String,
    pub bun_revision: String,
    pub executable: String,
    pub executable_digest: String,
    pub driver_digest: String,
    pub preload_digest: String,
    pub isolation: String,
    pub provenance: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BunNativeCollection {
    pub state: String,
    pub facts: BunNativeFacts,
    pub runtime: BunNativeRuntime,
}

fn normalize_path_separators(file: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in file.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(last) = parts.last()
                && *last != ".."
            {
                parts.pop();
                continue;
            }
            parts.push("..");
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join(std::path::MAIN_SEPARATOR_STR)
    }
}

pub fn is_canonical_file_list(value: Option<&Value>) -> Option<Vec<String>> {
    let arr = value?.as_array()?;
    let mut out: Vec<String> = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let file = item.as_str()?;
        if file.is_empty() || file.starts_with('-') || Path::new(file).is_absolute() {
            return None;
        }
        if file == ".." || file.starts_with(&format!("..{}", std::path::MAIN_SEPARATOR)) {
            return None;
        }
        if normalize_path_separators(file) != file {
            return None;
        }
        if cfg!(windows) && file.to_lowercase() != file {
            return None;
        }
        if idx > 0 && out[idx - 1].as_str() >= file {
            return None;
        }
        out.push(file.to_string());
    }
    Some(out)
}
