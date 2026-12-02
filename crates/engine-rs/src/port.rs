//! The Rust port of `src/engine/` (bridged N-API exports + clean public Rust library API).
//!
//! All 15 bridged exports in `rust-anything.json` delegate cleanly to our modular pure-Rust
//! engine implementation with zero `unsafe`, zero `Command::new`, and zero `unwrap`/`expect`/`panic!`.

#![forbid(unsafe_code)]

use crate::{
    connection, container, docker_stdio, engine, git_regression, js, qualification, test_closure,
};
use serde_json::{Map, Value};

/// Extract raw bytes from a JS `Uint8Array` (`{"$bytes": [...]}`) or `Buffer` (`{"$buffer": [...]}`).
fn extract_js_bytes(value: &Value) -> Result<Vec<u8>, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "TypeError: Expected Uint8Array or Buffer".to_string())?;
    if obj.len() != 1 {
        return Err("TypeError: Expected Uint8Array or Buffer".to_string());
    }
    let arr = obj
        .get("$bytes")
        .or_else(|| obj.get("$buffer"))
        .and_then(Value::as_array)
        .ok_or_else(|| "TypeError: Expected Uint8Array or Buffer".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let b = item
            .as_u64()
            .and_then(|v| u8::try_from(v).ok())
            .ok_or_else(|| "TypeError: Invalid byte value".to_string())?;
        out.push(b);
    }
    Ok(out)
}

/// Port of `createCodexProjectConfig` (`src/engine/connection.ts:130`).
pub async fn create_codex_project_config(
    requested_root: String,
    requested_cli_entry: String,
    write: bool,
) -> Result<Value, String> {
    let result =
        connection::create_codex_project_config(&requested_root, &requested_cli_entry, write)
            .await?;
    serde_json::to_value(result).map_err(|e| e.to_string())
}

/// Port of `disconnectClient` (`src/engine/connection.ts:524`).
pub async fn disconnect_client(
    requested_root: String,
    requested_cli_entry: String,
    client: Value,
    write: bool,
) -> Result<Value, String> {
    let client_str = client
        .as_str()
        .ok_or_else(|| "DISCONNECT_CLIENT_UNSUPPORTED".to_string())?;
    let result =
        connection::disconnect_client(&requested_root, &requested_cli_entry, client_str, write)
            .await?;
    serde_json::to_value(result).map_err(|e| e.to_string())
}

/// Port of `parseContainerTransport` (`src/engine/container.ts:169`).
pub fn parse_container_transport(value: Value) -> Result<String, String> {
    container::parse_container_transport(&value)
}

/// Port of `parseContainerRuntimeCommand` (`src/engine/container.ts:176`).
pub fn parse_container_runtime_command(value: Value) -> Result<Vec<String>, String> {
    container::parse_container_runtime_command(&value)
}

/// Port of `buildDockerCreateRequest` (`src/engine/docker-stdio.ts:35`).
pub fn build_docker_create_request(args: Vec<String>) -> Result<Value, String> {
    docker_stdio::build_docker_create_request(&args)
}

/// Port of `decodeGitTextForTesting` (`src/engine/git-regression.ts:302`).
pub fn decode_git_text_for_testing(bytes: Value) -> Result<String, String> {
    let raw = extract_js_bytes(&bytes).map_err(|_| "GIT_TEXT_INVALID_UTF8".to_string())?;
    git_regression::decode_git_text_for_testing(&raw)
}

/// Port of `parseGitTreeForTesting` (`src/engine/git-regression.ts:397`).
pub fn parse_git_tree_for_testing(raw: Value) -> Result<Value, String> {
    if raw.is_null() {
        return Err("TypeError: Cannot read properties of null (reading 'length')".to_string());
    }
    if js::is_undefined(&raw) {
        return Err(
            "TypeError: Cannot read properties of undefined (reading 'length')".to_string(),
        );
    }
    if let Ok(bytes) = extract_js_bytes(&raw) {
        let entries = git_regression::parse_git_tree_for_testing(&bytes)?;
        return Ok(git_regression::git_tree_map_to_js_value(&entries));
    }
    match &raw {
        Value::String(s) if !s.is_empty() => Err("GIT_TREE_RECORD_TRUNCATED".to_string()),
        Value::Array(arr) if !arr.is_empty() => Err("GIT_TREE_RECORD_TRUNCATED".to_string()),
        _ => {
            let mut marker = Map::new();
            marker.insert("$map".to_string(), Value::Array(Vec::new()));
            Ok(Value::Object(marker))
        }
    }
}

/// Port of `batchOutputLimitForTesting` (`src/engine/git-regression.ts:412`).
pub fn batch_output_limit_for_testing(sizes: Vec<f64>, oid_length: f64) -> Result<f64, String> {
    git_regression::batch_output_limit_for_testing(&sizes, oid_length)
}

/// Port of `benchmarkCacheDirectoryKey` (`src/engine/index.ts:7680`).
pub fn benchmark_cache_directory_key(
    _candidate_id: String,
    candidate_ordinal: f64,
    regime: String,
    run_ordinal: f64,
) -> Result<String, String> {
    Ok(engine::benchmark_cache_directory_key(
        &_candidate_id,
        candidate_ordinal,
        &regime,
        run_ordinal,
    ))
}

/// Port of `qualificationFileDigest` (`src/engine/qualification.ts:54`).
pub async fn qualification_file_digest(file: String) -> Result<String, String> {
    qualification::qualification_file_digest(&file).await
}

/// Port of `qualificationToolDigest` (`src/engine/qualification.ts:61`).
pub async fn qualification_tool_digest(identity_path: String) -> Result<String, String> {
    qualification::qualification_tool_digest(&identity_path).await
}

/// Port of `qualificationRepositoryDigest` (`src/engine/qualification.ts:147`).
pub async fn qualification_repository_digest(root: String) -> Result<String, String> {
    qualification::qualification_repository_digest(&root).await
}

/// Port of `qualifyOrchestration` (`src/engine/qualification.ts:648`).
pub async fn qualify_orchestration(value: Value, options: Value) -> Result<Value, String> {
    if options.is_null() {
        return Err(
            "TypeError: Cannot read properties of null (reading 'allowUnsafeExecution')"
                .to_string(),
        );
    }
    let normalized_options = if js::is_undefined(&options) {
        None
    } else {
        Some(options)
    };
    qualification::qualify_orchestration(value, normalized_options).await
}

/// Port of `scanModuleSpecifiers` (`src/engine/test-closure.ts:70`).
pub fn scan_module_specifiers(source: String, file: Option<String>) -> Result<Value, String> {
    let scan = test_closure::scan_module_specifiers(&source, file.as_deref())?;
    let mut set_marker = Map::new();
    set_marker.insert(
        "$set".to_string(),
        Value::Array(scan.specifiers.into_iter().map(Value::String).collect()),
    );
    let mut obj = Map::new();
    obj.insert("specifiers".to_string(), Value::Object(set_marker));
    obj.insert("nonLiteral".to_string(), Value::Bool(scan.non_literal));
    Ok(Value::Object(obj))
}

/// Port of `bunTestPreloads` (`src/engine/test-closure.ts:848`).
pub fn bun_test_preloads(bunfig: String) -> Result<Option<Vec<String>>, String> {
    Ok(test_closure::bun_test_preloads(&bunfig))
}
