//! Shipped disposable fixture demonstration (`src/engine/demo.ts`).

#![forbid(unsafe_code)]

use crate::assets::{
    DEMO_NODE_TEST_BASE_TEST_JS, DEMO_NODE_TEST_IS_EVEN_JS, DEMO_NODE_TEST_PACKAGE_JSON,
    DEMO_NODE_TEST_REQUEST_JSON,
};
use crate::common::node_realpath;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::OpenOptions;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static DEMO_SEQ: AtomicU64 = AtomicU64::new(1);

const DEMO_LIMITATION: &str = "This demonstration verifies only AssertLedger's shipped disposable fixture; it does not prove any user repository.";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FixtureDemoResult {
    pub status: String,
    pub scope: String,
    pub artifact_digest: String,
    pub selected_candidate_ids: Vec<String>,
    pub reason_codes: Vec<String>,
    pub limitation: String,
    pub temporary_workspace_removed: bool,
}

fn create_demo_temp_dir() -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = DEMO_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("assertledger-demo-{pid}-{seq}"));
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("DEMO_TEMP_DIR_UNAVAILABLE".to_string())
}

fn validate_cli_package_root(requested_cli_entry: &str) -> Result<PathBuf, String> {
    let cli_entry = node_realpath(Path::new(requested_cli_entry))
        .map_err(|_| "DEMO_BUILD_REQUIRED".to_string())?;
    let meta = std::fs::metadata(&cli_entry).map_err(|_| "DEMO_BUILD_REQUIRED".to_string())?;
    let ok = meta.is_file()
        && cli_entry.file_name().and_then(|n| n.to_str()) == Some("cli.js")
        && cli_entry
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            == Some("dist");
    if !ok {
        return Err("DEMO_BUILD_REQUIRED".to_string());
    }
    cli_entry
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "DEMO_BUILD_REQUIRED".to_string())
}

fn materialize_embedded_fixture(repository: &Path) -> Result<Value, String> {
    std::fs::create_dir_all(repository.join("src")).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(repository.join("tests")).map_err(|e| e.to_string())?;
    std::fs::write(repository.join("package.json"), DEMO_NODE_TEST_PACKAGE_JSON)
        .map_err(|e| e.to_string())?;
    std::fs::write(
        repository.join("src").join("is-even.js"),
        DEMO_NODE_TEST_IS_EVEN_JS,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(
        repository.join("tests").join("base.test.js"),
        DEMO_NODE_TEST_BASE_TEST_JS,
    )
    .map_err(|e| e.to_string())?;
    serde_json::from_str(DEMO_NODE_TEST_REQUEST_JSON).map_err(|e| e.to_string())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir(dst).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let target = dst.join(entry.file_name());
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        if ft.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Port of `runFixtureDemo` (`src/engine/demo.ts:35`).
///
/// Requires explicit `allow_unsafe_execution == true` and cleans up its disposable workspace
/// unconditionally. When `requested_cli_entry` is `None`, uses vendored embedded fixture assets.
pub async fn run_fixture_demo_with<F, Fut>(
    requested_cli_entry: Option<&str>,
    allow_unsafe_execution: bool,
    verify_fn: F,
) -> Result<FixtureDemoResult, String>
where
    F: FnOnce(Value) -> Fut,
    Fut: Future<Output = Result<Value, String>>,
{
    if !allow_unsafe_execution {
        return Err("UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED".to_string());
    }
    let pkg_root = match requested_cli_entry {
        Some(entry) => Some(validate_cli_package_root(entry)?),
        None => None,
    };

    let temp_root = create_demo_temp_dir()?;
    let run_result = async {
        let repository = temp_root.join("repository");
        let mut request: Value = if let Some(ref root) = pkg_root {
            let example_root = root.join("examples").join("node-test");
            copy_dir_recursive(&example_root.join("repository"), &repository)?;
            let raw = std::fs::read_to_string(example_root.join("request.json"))
                .map_err(|e| e.to_string())?;
            serde_json::from_str(&raw).map_err(|e| e.to_string())?
        } else {
            materialize_embedded_fixture(&repository)?
        };

        if let Some(repo_obj) = request.get_mut("repository").and_then(Value::as_object_mut) {
            repo_obj.insert(
                "root".to_string(),
                Value::String(repository.to_string_lossy().into_owned()),
            );
        }

        let request_path = temp_root.join("request.json");
        let mut req_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&request_path)
            .map_err(|e| e.to_string())?;
        let req_text = serde_json::to_string(&request).map_err(|e| e.to_string())?;
        req_file
            .write_all(format!("{req_text}\n").as_bytes())
            .map_err(|e| e.to_string())?;

        let manifest = verify_fn(request).await?;
        let status = manifest
            .get("decision")
            .and_then(|d| d.get("status"))
            .and_then(Value::as_str)
            .ok_or_else(|| "DEMO_RESULT_UNAVAILABLE".to_string())?
            .to_string();
        let artifact_digest = manifest
            .get("artifactDigest")
            .and_then(Value::as_str)
            .ok_or_else(|| "DEMO_RESULT_UNAVAILABLE".to_string())?
            .to_string();
        let selected_candidate_ids = manifest
            .get("decision")
            .and_then(|d| d.get("selectedCandidateIds"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        let reason_codes = manifest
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

        Ok::<FixtureDemoResult, String>(FixtureDemoResult {
            status,
            scope: "SHIPPED_FIXTURE_ONLY".to_string(),
            artifact_digest,
            selected_candidate_ids,
            reason_codes,
            limitation: DEMO_LIMITATION.to_string(),
            temporary_workspace_removed: true,
        })
    }
    .await;

    let _ = std::fs::remove_dir_all(&temp_root);
    run_result
}
