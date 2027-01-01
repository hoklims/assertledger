//! Comprehensive MCP protocol & live tool integration tests for `assertledger-mcp`.
//!
//! Covers:
//! - MCP `2026-07-28` (`server/discover` + `_meta` envelope) AND legacy `2025-11-25` `initialize`
//! - Exact 37 read-only tool names vs 48 opt-in unsafe tool names + `testforge_*` alias parity
//! - Read-only refusal on all 11 unsafe tools matching `/not found|unknown|not available/`
//! - `isError` omitted (`None`) on tool success; `isError: true` on handler & validation errors
//! - `$id` stripping in `outputSchema` vs `$id` preserved in `assertledger_schema` results
//! - `confinedRepositoryRoot` escape refusal (`MCP_REPOSITORY_ROOT_FORBIDDEN`)
//! - Live `assertledger_explain`, `assertledger_doctor`, `assertledger_analyze`, `assertledger_replay`,
//!   `assertledger_provider`, `assertledger_schema`, `assertledger_corpus_allocate`,
//!   `assertledger_qualification_plan`, `assertledger_qualification_replay`,
//!   opt-in `assertledger_qualify`, and opt-in `assertledger_doctor_runtime`

#![forbid(unsafe_code)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "Integration tests use Result ergonomics with assertions"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use assertledger_engine::common::{node_realpath, sha256_canonical};
use assertledger_engine::qualification::{
    qualification_file_digest, qualification_repository_digest,
};
use assertledger_mcp::{
    AssertLedgerServerOptions, MCP_APP_MIME_TYPE, MCP_REPOSITORY_ROOT_FORBIDDEN,
    MCP_ROOT_NOT_DIRECTORY, McpCliError, PROOF_CARD_HTML, PROOF_CARD_RESOURCE_URI,
    confined_repository_root, parse_mcp_cli_args, serve_io,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!(
            "assertledger-mcp-test-{prefix}-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let real = node_realpath(&dir).map_err(|e| e.to_string())?;
        Ok(Self(real))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct WireSession {
    to_server: DuplexStream,
    from_server: BufReader<DuplexStream>,
    server_task: tokio::task::JoinHandle<Result<(), String>>,
}

impl WireSession {
    fn spawn(options: AssertLedgerServerOptions) -> Self {
        let (client_write, server_read) = tokio::io::duplex(256 * 1024);
        let (server_write, client_read) = tokio::io::duplex(256 * 1024);
        let server_task =
            tokio::spawn(async move { serve_io(options, server_read, server_write).await });
        Self {
            to_server: client_write,
            from_server: BufReader::new(client_read),
            server_task,
        }
    }

    async fn send_raw(&mut self, msg: &Value) -> Result<(), String> {
        let mut line = serde_json::to_string(msg).map_err(|e| e.to_string())?;
        line.push('\n');
        self.to_server
            .write_all(line.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        self.to_server.flush().await.map_err(|e| e.to_string())
    }

    async fn read_raw(&mut self) -> Result<Value, String> {
        let mut line = String::new();
        let n = self
            .from_server
            .read_line(&mut line)
            .await
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("unexpected EOF from MCP server".to_string());
        }
        serde_json::from_str(&line).map_err(|e| format!("invalid JSON from server ({e}): {line}"))
    }

    async fn request(&mut self, msg: &Value) -> Result<Value, String> {
        self.send_raw(msg).await?;
        self.read_raw().await
    }

    async fn close(self) -> Result<(), String> {
        drop(self.to_server);
        drop(self.from_server);
        self.server_task
            .await
            .map_err(|e| format!("server task panicked: {e}"))?
    }
}

fn meta_2026() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": { "name": "assertledger-mcp-test", "version": "1.0.0" },
        "io.modelcontextprotocol/clientCapabilities": {}
    })
}

fn expected_readonly_tool_names() -> Vec<&'static str> {
    vec![
        "assertledger_analyze",
        "assertledger_benchmark",
        "assertledger_benchmark_acquire_replay",
        "assertledger_benchmark_replay",
        "assertledger_corpus_allocate",
        "assertledger_corpus_allocation_replay",
        "assertledger_doctor",
        "assertledger_explain",
        "assertledger_export",
        "assertledger_export_replay",
        "assertledger_profile",
        "assertledger_profile_replay",
        "assertledger_profile_v2",
        "assertledger_profile_v2_replay",
        "assertledger_provider",
        "assertledger_qualification_ci",
        "assertledger_qualification_plan",
        "assertledger_qualification_replay",
        "assertledger_replay",
        "assertledger_schema",
        "testforge_analyze",
        "testforge_benchmark",
        "testforge_benchmark_acquire_replay",
        "testforge_benchmark_replay",
        "testforge_corpus_allocate",
        "testforge_corpus_allocation_replay",
        "testforge_doctor",
        "testforge_explain",
        "testforge_export",
        "testforge_export_replay",
        "testforge_profile",
        "testforge_profile_replay",
        "testforge_profile_v2",
        "testforge_profile_v2_replay",
        "testforge_provider",
        "testforge_replay",
        "testforge_schema",
    ]
}

fn expected_unsafe_tool_names() -> Vec<&'static str> {
    vec![
        "assertledger_benchmark_acquire",
        "assertledger_check",
        "assertledger_doctor_runtime",
        "assertledger_qualify",
        "assertledger_verify",
        "assertledger_verify_v3",
        "testforge_benchmark_acquire",
        "testforge_check",
        "testforge_doctor_runtime",
        "testforge_verify",
        "testforge_verify_v3",
    ]
}

fn resolve_node_executable() -> Result<String, String> {
    let binary = if cfg!(windows) { "node.exe" } else { "node" };
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(binary);
            if candidate.is_file() {
                let real = node_realpath(&candidate).map_err(|e| e.to_string())?;
                return Ok(real.to_string_lossy().into_owned());
            }
        }
    }
    Err("node executable not found on PATH".to_string())
}

#[tokio::test]
async fn mcp_2026_discover_and_readonly_tool_registry_match_ts() -> Result<(), String> {
    let mut session = WireSession::spawn(AssertLedgerServerOptions::default());

    // 1. MCP 2026-07-28 server/discover probe (no initialize!)
    let discover = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": { "_meta": meta_2026() }
        }))
        .await?;
    assert_eq!(discover["id"], 1);
    let result = &discover["result"];
    let versions = result["supportedVersions"]
        .as_array()
        .ok_or("missing supportedVersions")?;
    assert!(
        versions.iter().any(|v| v.as_str() == Some("2026-07-28")),
        "2026-07-28 must be advertised: {versions:?}"
    );
    let server_info = &result["_meta"]["io.modelcontextprotocol/serverInfo"];
    assert_eq!(server_info["name"], "assertledger");
    assert_eq!(
        server_info["version"],
        assertledger_version::ASSERTLEDGER_VERSION
    );
    assert!(result["capabilities"]["tools"].is_object());
    assert!(result["capabilities"]["resources"].is_object());
    assert!(result["capabilities"]["prompts"].is_null());

    // 2. tools/list inline under 2026-07-28
    let listed = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": { "_meta": meta_2026() }
        }))
        .await?;
    let tools = listed["result"]["tools"]
        .as_array()
        .ok_or("missing tools array")?;
    let mut names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    names.sort_unstable();
    assert_eq!(names.len(), 37);
    assert_eq!(names, expected_readonly_tool_names());

    // Verify outputSchema strips top-level $id on every tool that declares outputSchema,
    // and assertledger_schema omits outputSchema.
    for tool in tools {
        let name = tool["name"].as_str().unwrap_or("");
        if name == "assertledger_schema" || name == "testforge_schema" {
            assert!(
                tool.get("outputSchema").is_none(),
                "{name} must not declare outputSchema"
            );
        } else {
            let out_schema = tool
                .get("outputSchema")
                .and_then(Value::as_object)
                .ok_or_else(|| format!("{name} missing outputSchema"))?;
            assert!(
                !out_schema.contains_key("$id"),
                "{name} outputSchema must strip $id"
            );
        }
    }

    // Verify all 11 unsafe tools fail at the JSON-RPC protocol level matching
    // `/not found|unknown|not available/`
    for (idx, unsafe_name) in expected_unsafe_tool_names().iter().enumerate() {
        let resp = session
            .request(&json!({
                "jsonrpc": "2.0",
                "id": 100 + idx,
                "method": "tools/call",
                "params": {
                    "_meta": meta_2026(),
                    "name": unsafe_name,
                    "arguments": {}
                }
            }))
            .await?;
        let err = resp
            .get("error")
            .ok_or_else(|| format!("expected JSON-RPC error for {unsafe_name}: {resp}"))?;
        assert_eq!(err["code"], -32602);
        let msg = err["message"].as_str().unwrap_or("");
        assert!(
            msg.contains("not found") || msg.contains("unknown") || msg.contains("not available"),
            "unexpected error message for {unsafe_name}: {msg}"
        );
    }

    session.close().await
}

#[tokio::test]
async fn legacy_initialize_handshake_and_tool_call_succeed() -> Result<(), String> {
    let mut session = WireSession::spawn(AssertLedgerServerOptions::default());

    let init = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "legacy-client", "version": "1.0.0" }
            }
        }))
        .await?;
    assert_eq!(init["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(init["result"]["serverInfo"]["name"], "assertledger");
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        assertledger_version::ASSERTLEDGER_VERSION
    );

    session
        .send_raw(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .await?;

    let call = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "assertledger_explain",
                "arguments": { "codes": ["GIT_DISABLED", "NO_SUCH_CODE"] }
            }
        }))
        .await?;
    let res = call["result"].as_object().ok_or("missing result object")?;
    assert!(
        !res.contains_key("isError"),
        "isError must be omitted on success, got: {call}"
    );
    assert!(
        !res.contains_key("resultType"),
        "resultType must be stripped for legacy 2025-11-25 peers, got: {call}"
    );
    assert_eq!(res["structuredContent"]["catalogueVersion"], "1.0.0");
    assert_eq!(
        res["structuredContent"]["diagnostics"][0]["code"],
        "GIT_DISABLED"
    );
    assert_eq!(res["structuredContent"]["diagnostics"][0]["known"], true);
    assert_eq!(
        res["structuredContent"]["diagnostics"][1]["code"],
        "NO_SUCH_CODE"
    );
    assert_eq!(res["structuredContent"]["diagnostics"][1]["known"], false);

    // Compact JSON text must match structuredContent
    let text = res["content"][0]["text"]
        .as_str()
        .ok_or("missing content[0].text")?;
    let parsed_text: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    assert_eq!(parsed_text, res["structuredContent"]);

    session.close().await
}

#[tokio::test]
async fn unsafe_opt_in_registers_48_tools_and_preserves_schema_security() -> Result<(), String> {
    let mut session = WireSession::spawn(AssertLedgerServerOptions {
        allow_unsafe_execution: true,
        allowed_repository_roots: None,
    });

    let listed = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": { "_meta": meta_2026() }
        }))
        .await?;
    let tools = listed["result"]["tools"]
        .as_array()
        .ok_or("missing tools")?;
    let mut names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    names.sort_unstable();

    let mut expected = expected_readonly_tool_names();
    expected.extend(expected_unsafe_tool_names());
    expected.sort_unstable();
    assert_eq!(names.len(), 48);
    assert_eq!(names, expected);

    // Verify assertledger_verify and testforge_verify parity + no allowUnsafeExecution property
    let pref = tools
        .iter()
        .find(|t| t["name"] == "assertledger_verify")
        .ok_or("missing assertledger_verify")?;
    let legacy = tools
        .iter()
        .find(|t| t["name"] == "testforge_verify")
        .ok_or("missing testforge_verify")?;
    assert_eq!(pref["inputSchema"], legacy["inputSchema"]);
    assert_eq!(pref["outputSchema"], legacy["outputSchema"]);
    assert_eq!(pref["annotations"], legacy["annotations"]);
    assert_eq!(pref["inputSchema"]["required"], json!(["request"]));
    assert!(
        pref["inputSchema"]["properties"]
            .get("allowUnsafeExecution")
            .is_none()
    );
    assert_eq!(
        pref["annotations"],
        json!({
            "readOnlyHint": false,
            "destructiveHint": true,
            "idempotentHint": false,
            "openWorldHint": true
        })
    );

    // Verify anyOf outputSchema preserved on doctor & doctor_runtime
    let doctor = tools
        .iter()
        .find(|t| t["name"] == "assertledger_doctor")
        .ok_or("missing assertledger_doctor")?;
    assert_eq!(
        doctor["outputSchema"]["anyOf"].as_array().map(Vec::len),
        Some(3)
    );
    let runtime_doctor = tools
        .iter()
        .find(|t| t["name"] == "assertledger_doctor_runtime")
        .ok_or("missing assertledger_doctor_runtime")?;
    assert_eq!(
        runtime_doctor["outputSchema"]["anyOf"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );

    session.close().await
}

#[tokio::test]
async fn live_readonly_tools_schema_provider_explain_replay_and_corpus() -> Result<(), String> {
    let mut session = WireSession::spawn(AssertLedgerServerOptions::default());

    // 1. assertledger_schema & testforge_schema
    let pref_schema = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_schema",
                "arguments": { "name": "verification-request" }
            }
        }))
        .await?;
    let legacy_schema = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "testforge_schema",
                "arguments": { "name": "verification-request" }
            }
        }))
        .await?;
    assert!(pref_schema["result"].get("isError").is_none());
    assert!(legacy_schema["result"].get("isError").is_none());
    assert_eq!(
        pref_schema["result"]["structuredContent"],
        legacy_schema["result"]["structuredContent"]
    );
    assert_eq!(
        pref_schema["result"]["structuredContent"]["$id"],
        "https://testforge.dev/schemas/verification-request.v1.json"
    );

    // Reject extra unknown argument key (strictObject parity) -> isError: true
    let extra_arg = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_schema",
                "arguments": { "name": "verification-request", "extra": true }
            }
        }))
        .await?;
    assert_eq!(extra_arg["result"]["isError"], true);
    assert!(extra_arg["result"].get("structuredContent").is_none());

    // 2. assertledger_provider & testforge_provider
    let provider = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_provider",
                "arguments": {}
            }
        }))
        .await?;
    assert!(provider["result"].get("isError").is_none());
    assert_eq!(
        provider["result"]["structuredContent"]["provider"]["name"],
        "assertledger"
    );
    assert_eq!(
        provider["result"]["structuredContent"]["provider"]["version"],
        assertledger_version::ASSERTLEDGER_VERSION
    );
    assert!(
        provider["result"]["structuredContent"]["manifestDigest"]
            .as_str()
            .is_some_and(|d| d.starts_with("sha256:"))
    );

    // 3. assertledger_replay on a real conformance manifest (valid and tampered)
    let golden_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("conformance")
        .join("v1")
        .join("inputs")
        .join("create-profile-v1-qualified.json");
    let raw_profile_req = fs::read_to_string(&golden_path).map_err(|e| e.to_string())?;
    let profile_req: Value = serde_json::from_str(&raw_profile_req).map_err(|e| e.to_string())?;
    let manifest = profile_req
        .get("manifest")
        .cloned()
        .ok_or("missing manifest in conformance fixture")?;

    let replay_ok = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_replay",
                "arguments": { "manifest": manifest }
            }
        }))
        .await?;
    assert!(replay_ok["result"].get("isError").is_none());
    assert_eq!(replay_ok["result"]["structuredContent"]["valid"], true);
    assert_eq!(
        replay_ok["result"]["structuredContent"]["schemaValid"],
        true
    );

    let mut tampered = manifest;
    if let Some(obj) = tampered.as_object_mut() {
        obj.insert(
            "artifactDigest".to_string(),
            Value::String(format!("sha256:{}", "0".repeat(64))),
        );
    }
    let replay_bad = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "testforge_replay",
                "arguments": { "manifest": tampered }
            }
        }))
        .await?;
    assert!(replay_bad["result"].get("isError").is_none());
    assert_eq!(replay_bad["result"]["structuredContent"]["valid"], false);
    assert_eq!(
        replay_bad["result"]["structuredContent"]["artifactDigestValid"],
        false
    );

    // 4. assertledger_corpus_allocate -> assertledger_corpus_allocation_replay
    let seed_digest = sha256_canonical(&json!("seed-12345678"))?;
    let source_digest = sha256_canonical(&json!("corpus-1"))?;
    let alloc = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_corpus_allocate",
                "arguments": {
                    "request": {
                        "schemaVersion": "1.0.0",
                        "allocationId": "mcp-test-alloc",
                        "seedDigest": seed_digest,
                        "strata": [{
                            "sourceId": "corpus-1",
                            "sourceIdentityDigest": source_digest,
                            "calibrationCount": 2,
                            "caseIds": ["case-a", "case-b", "case-c", "case-d"]
                        }]
                    }
                }
            }
        }))
        .await?;
    assert!(
        alloc["result"].get("isError").is_none(),
        "corpus_allocate failed: {alloc}"
    );
    let allocation = alloc["result"]["structuredContent"].clone();
    let alloc_replay = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_corpus_allocation_replay",
                "arguments": { "allocation": allocation }
            }
        }))
        .await?;
    assert!(alloc_replay["result"].get("isError").is_none());
    assert_eq!(alloc_replay["result"]["structuredContent"]["valid"], true);

    session.close().await
}

#[tokio::test]
async fn live_static_doctor_never_mutates_and_enforces_confinement() -> Result<(), String> {
    let fixture = TempDirGuard::new("doctor")?;
    let outside = TempDirGuard::new("outside")?;
    let root = fixture.path();

    fs::create_dir_all(root.join("test")).map_err(|e| e.to_string())?;
    let pkg_content = serde_json::to_string(&json!({
        "name": "fixture",
        "packageManager": "pnpm@11.0.0",
        "scripts": { "test": "node --test test/*.test.js" }
    }))
    .map_err(|e| e.to_string())?;
    fs::write(root.join("package.json"), &pkg_content).map_err(|e| e.to_string())?;
    fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n")
        .map_err(|e| e.to_string())?;
    let sentinel = root.join("doctor-executed.txt");
    fs::write(
        root.join("test").join("base.test.js"),
        "import test from 'node:test';\nimport { writeFileSync } from 'node:fs';\nwriteFileSync(new URL('../doctor-executed.txt', import.meta.url), 'executed');\n",
    )
    .map_err(|e| e.to_string())?;

    let mut session = WireSession::spawn(AssertLedgerServerOptions {
        allow_unsafe_execution: false,
        allowed_repository_roots: Some(vec![root.to_path_buf()]),
    });

    let root_str = root.to_string_lossy().into_owned();
    let pref = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_doctor",
                "arguments": { "root": root_str }
            }
        }))
        .await?;
    let legacy = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "testforge_doctor",
                "arguments": { "root": root_str }
            }
        }))
        .await?;
    assert!(pref["result"].get("isError").is_none());
    assert!(legacy["result"].get("isError").is_none());
    assert_eq!(
        pref["result"]["structuredContent"],
        legacy["result"]["structuredContent"]
    );
    assert_eq!(
        pref["result"]["structuredContent"]["status"],
        "WOULD_CREATE"
    );

    // Verify NO files written and target test NOT executed
    assert_eq!(
        fs::read_to_string(root.join("package.json")).map_err(|e| e.to_string())?,
        pkg_content
    );
    assert!(!root.join("assertledger.config.json").exists());
    assert!(!root.join("assertledger.lock.json").exists());
    assert!(!sentinel.exists());

    // Invalid excludes produce INVALID_REPOSITORY_EXCLUDE with isError omitted
    for invalid_ex in [vec!["nested/name"], vec![""]] {
        let resp = session
            .request(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "_meta": meta_2026(),
                    "name": "assertledger_doctor",
                    "arguments": { "root": root_str, "exclude": invalid_ex }
                }
            }))
            .await?;
        assert!(resp["result"].get("isError").is_none());
        assert_eq!(
            resp["result"]["structuredContent"]["reasonCodes"],
            json!(["INVALID_REPOSITORY_EXCLUDE"])
        );
    }

    // Confinement refusal on outside path -> isError: true + MCP_REPOSITORY_ROOT_FORBIDDEN
    let outside_str = outside.path().to_string_lossy().into_owned();
    let escaped = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_doctor",
                "arguments": { "root": outside_str }
            }
        }))
        .await?;
    assert_eq!(escaped["result"]["isError"], true);
    let err_text = escaped["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        err_text.contains(MCP_REPOSITORY_ROOT_FORBIDDEN),
        "expected {MCP_REPOSITORY_ROOT_FORBIDDEN}, got {err_text}"
    );

    // Live analyze succeeds inside root
    let analyzed = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_analyze",
                "arguments": { "root": root_str }
            }
        }))
        .await?;
    assert!(analyzed["result"].get("isError").is_none());
    assert!(
        analyzed["result"]["structuredContent"]["repositoryDigest"]
            .as_str()
            .is_some_and(|d| d.starts_with("sha256:"))
    );

    session.close().await
}

#[tokio::test]
async fn live_qualification_plan_qualify_replay_and_runtime_doctor_opt_in() -> Result<(), String> {
    let fixture = TempDirGuard::new("qual")?;
    let outside = TempDirGuard::new("qual-outside")?;
    let root = fixture.path();

    let smoke_test_source = "import assert from \"node:assert/strict\";\nimport test from \"node:test\";\ntest(\"public qualification\", () => assert.equal(1, 1));\n";
    fs::write(root.join("public.test.mjs"), smoke_test_source).map_err(|e| e.to_string())?;

    let node_exec = resolve_node_executable()?;
    let node_ver_out = std::process::Command::new(&node_exec)
        .arg("--version")
        .output()
        .map_err(|e| e.to_string())?;
    let node_version = String::from_utf8_lossy(&node_ver_out.stdout)
        .trim()
        .trim_start_matches('v')
        .to_string();
    let node_digest = qualification_file_digest(&node_exec).await?;
    let input_digest = qualification_repository_digest(&root.to_string_lossy()).await?;
    let candidate_digest = sha256_canonical(&json!([]))?;

    let plan = json!({
        "schemaVersion": "1.0.0",
        "profileId": "public-package-node-test-v1",
        "subject": {
            "commit": "public-smoke-commit",
            "baseCommit": "public-smoke-base",
            "candidateDigest": candidate_digest,
            "inputDigest": input_digest,
        },
        "tools": [{
            "id": "node",
            "version": node_version,
            "digest": node_digest,
        }],
        "suites": [{
            "id": "public",
            "files": ["public.test.mjs"],
            "extraction": "COMPLETE",
        }],
        "obligations": [{
            "id": "tests",
            "kind": "tests",
            "required": true,
            "suiteIds": ["public"],
            "checks": [{
                "id": "outcome",
                "actionId": "test",
                "field": "testOutcome",
                "expected": "PASS",
            }],
            "limits": [],
        }],
        "actions": [{
            "id": "test",
            "adapter": "node-test",
            "executable": node_exec,
            "arguments": ["public.test.mjs"],
            "environment": {},
            "prepareFiles": [],
            "removePaths": [],
            "observe": { "trace": false, "outputs": [], "report": null },
        }],
        "allowedCandidatePaths": ["public.test.mjs"],
        "worlds": [
            { "id": "reference", "kind": "REFERENCE", "files": [], "discriminants": [] },
            {
                "id": "assertion-fault",
                "kind": "TARGET",
                "files": [{
                    "path": "public.test.mjs",
                    "content": smoke_test_source.replace("equal(1, 1)", "equal(1, 2)"),
                }],
                "discriminants": [{ "obligationId": "tests", "checkIds": ["outcome"] }],
            },
            {
                "id": "neutral",
                "kind": "NEUTRAL",
                "files": [{
                    "path": "public.test.mjs",
                    "content": format!("// neutral comment\n{smoke_test_source}"),
                }],
                "discriminants": [],
            },
        ],
        "requiredAttempts": 2,
        "timeoutMs": 10000,
        "maximumOutputBytes": 65536,
        "isolation": { "kind": "trusted-local", "acknowledgedUnsafeExecution": true },
    });

    let mut session = WireSession::spawn(AssertLedgerServerOptions {
        allow_unsafe_execution: true,
        allowed_repository_roots: Some(vec![root.to_path_buf()]),
    });

    // 1. Seal plan via assertledger_qualification_plan
    let sealed_resp = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_qualification_plan",
                "arguments": { "plan": plan }
            }
        }))
        .await?;
    assert!(sealed_resp["result"].get("isError").is_none());
    let plan_digest = sealed_resp["result"]["structuredContent"]["planDigest"]
        .as_str()
        .ok_or("missing planDigest")?
        .to_string();

    // 2. Execute live qualification via opt-in assertledger_qualify
    let qual_request = json!({
        "root": root.to_string_lossy(),
        "plan": sealed_resp["result"]["structuredContent"]["plan"],
        "planDigest": plan_digest,
        "candidate": { "files": [] },
    });
    let qual_resp = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_qualify",
                "arguments": { "request": qual_request }
            }
        }))
        .await?;
    assert!(
        qual_resp["result"].get("isError").is_none(),
        "qualify failed: {qual_resp}"
    );
    let receipt = qual_resp["result"]["structuredContent"].clone();
    assert_eq!(receipt["decision"], "QUALIFIED", "receipt={receipt}");
    assert_eq!(receipt["observations"].as_array().map(Vec::len), Some(6));

    // 3. Replay intact receipt -> valid: true, reexecuted: false
    let replay_resp = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_qualification_replay",
                "arguments": { "receipt": receipt }
            }
        }))
        .await?;
    assert!(
        replay_resp["result"].get("isError").is_none(),
        "replay_resp error: {replay_resp}"
    );
    assert_eq!(
        replay_resp["result"]["structuredContent"]["valid"], true,
        "replay_resp={replay_resp} receipt={receipt}"
    );
    assert_eq!(
        replay_resp["result"]["structuredContent"]["reexecuted"],
        false
    );

    // 4. Forged receipt -> valid: false
    let mut forged = receipt;
    if let Some(obs) = forged
        .get_mut("observations")
        .and_then(Value::as_array_mut)
        .and_then(|arr| arr.first_mut())
        .and_then(|o| o.get_mut("facts"))
        .and_then(Value::as_object_mut)
    {
        obs.insert(
            "testOutcome".to_string(),
            Value::String("ASSERTION_FAILURE".to_string()),
        );
    }
    let forged_resp = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_qualification_replay",
                "arguments": { "receipt": forged }
            }
        }))
        .await?;
    assert!(forged_resp["result"].get("isError").is_none());
    assert_eq!(forged_resp["result"]["structuredContent"]["valid"], false);

    // 5. Escaping root on qualify -> isError: true + MCP_REPOSITORY_ROOT_FORBIDDEN
    let mut outside_req = qual_request;
    if let Some(obj) = outside_req.as_object_mut() {
        obj.insert(
            "root".to_string(),
            Value::String(outside.path().to_string_lossy().into_owned()),
        );
    }
    let escaped = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_qualify",
                "arguments": { "request": outside_req }
            }
        }))
        .await?;
    assert_eq!(escaped["result"]["isError"], true);
    assert!(
        escaped["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains(MCP_REPOSITORY_ROOT_FORBIDDEN)
    );

    // 6. Opt-in assertledger_doctor_runtime on the confined root
    let runtime_resp = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_doctor_runtime",
                "arguments": { "root": root.to_string_lossy() }
            }
        }))
        .await?;
    assert!(
        runtime_resp["result"].get("isError").is_none(),
        "doctor_runtime failed: {runtime_resp}"
    );
    assert_eq!(
        runtime_resp["result"]["structuredContent"]["executionMode"],
        "UNSANDBOXED_TRUSTED_LOCAL"
    );

    session.close().await
}

#[test]
fn confinement_and_cli_arg_parsing_contracts() -> Result<(), String> {
    let dir = TempDirGuard::new("cli")?;
    let sub = dir.path().join("nested");
    fs::create_dir_all(&sub).map_err(|e| e.to_string())?;
    let file = dir.path().join("not-a-dir.txt");
    fs::write(&file, "hello").map_err(|e| e.to_string())?;
    let sibling = TempDirGuard::new("cli-sibling")?;

    // Confinement permits self and nested dir, rejects sibling
    assert!(
        confined_repository_root(&dir.path().to_string_lossy(), &[dir.path().to_path_buf()])
            .is_ok()
    );
    assert!(confined_repository_root(&sub.to_string_lossy(), &[dir.path().to_path_buf()]).is_ok());
    let err = confined_repository_root(
        &sibling.path().to_string_lossy(),
        &[dir.path().to_path_buf()],
    );
    assert_eq!(err, Err(MCP_REPOSITORY_ROOT_FORBIDDEN.to_string()));

    // CLI args: defaults -> read-only
    let default_opts = parse_mcp_cli_args(&[], dir.path()).map_err(|e| e.to_string())?;
    assert!(!default_opts.allow_unsafe_execution);
    assert_eq!(
        default_opts.allowed_repository_roots,
        Some(vec![dir.path().to_path_buf()])
    );

    // CLI args: --root + --allow-unsafe-execution
    let opt_in = parse_mcp_cli_args(
        &[
            "--root".to_string(),
            "nested".to_string(),
            "--allow-unsafe-execution".to_string(),
        ],
        dir.path(),
    )
    .map_err(|e| e.to_string())?;
    assert!(opt_in.allow_unsafe_execution);
    assert_eq!(opt_in.allowed_repository_roots, Some(vec![sub]));

    // CLI args: invalid flags -> Usage
    for bad in [
        vec!["--unknown"],
        vec!["--root"],
        vec!["--root", "--allow-unsafe-execution"],
        vec!["--root", ".", "--root", "."],
        vec!["--allow-unsafe-execution", "--allow-unsafe-execution"],
    ] {
        let owned: Vec<String> = bad.into_iter().map(String::from).collect();
        assert_eq!(
            parse_mcp_cli_args(&owned, dir.path()),
            Err(McpCliError::Usage)
        );
    }

    // CLI args: --root pointing to a regular file -> MCP_ROOT_NOT_DIRECTORY
    let not_dir = parse_mcp_cli_args(
        &["--root".to_string(), "not-a-dir.txt".to_string()],
        dir.path(),
    );
    assert_eq!(
        not_dir,
        Err(McpCliError::RootNotDirectory(
            MCP_ROOT_NOT_DIRECTORY.to_string()
        ))
    );

    Ok(())
}

#[tokio::test]
async fn live_profile_export_and_benchmark_roundtrips() -> Result<(), String> {
    let mut session = WireSession::spawn(AssertLedgerServerOptions::default());

    let inputs_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("conformance")
        .join("v1")
        .join("inputs");

    // 1. assertledger_profile -> assertledger_profile_replay
    let raw_profile_req = fs::read_to_string(inputs_dir.join("create-profile-v1-qualified.json"))
        .map_err(|e| e.to_string())?;
    let profile_req: Value = serde_json::from_str(&raw_profile_req).map_err(|e| e.to_string())?;
    let manifest = profile_req
        .get("manifest")
        .cloned()
        .ok_or("missing manifest")?;

    let profile_resp = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_profile",
                "arguments": { "request": profile_req }
            }
        }))
        .await?;
    assert!(
        profile_resp["result"].get("isError").is_none(),
        "profile failed: {profile_resp}"
    );
    let report = profile_resp["result"]["structuredContent"].clone();
    assert_eq!(report["status"], "QUALIFIED");

    let profile_replay = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_profile_replay",
                "arguments": { "report": report }
            }
        }))
        .await?;
    assert!(profile_replay["result"].get("isError").is_none());
    assert_eq!(profile_replay["result"]["structuredContent"]["valid"], true);

    // 2. assertledger_export -> assertledger_export_replay
    let export_resp = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_export",
                "arguments": {
                    "request": {
                        "schemaVersion": "1.0.0",
                        "manifest": manifest,
                        "consumerRequest": Value::Null
                    }
                }
            }
        }))
        .await?;
    assert!(
        export_resp["result"].get("isError").is_none(),
        "export failed: {export_resp}"
    );
    let exported = export_resp["result"]["structuredContent"].clone();
    let export_replay = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_export_replay",
                "arguments": { "evidenceExport": exported }
            }
        }))
        .await?;
    assert!(export_replay["result"].get("isError").is_none());
    assert_eq!(export_replay["result"]["structuredContent"]["valid"], true);

    // 3. assertledger_benchmark -> assertledger_benchmark_replay
    let raw_bench_req = fs::read_to_string(inputs_dir.join("create-benchmark-v1-measured.json"))
        .map_err(|e| e.to_string())?;
    let bench_req: Value = serde_json::from_str(&raw_bench_req).map_err(|e| e.to_string())?;
    let bench_resp = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_benchmark",
                "arguments": { "request": bench_req }
            }
        }))
        .await?;
    assert!(
        bench_resp["result"].get("isError").is_none(),
        "benchmark failed: {bench_resp}"
    );
    let artifact = bench_resp["result"]["structuredContent"].clone();
    let bench_replay = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_benchmark_replay",
                "arguments": { "artifact": artifact }
            }
        }))
        .await?;
    assert!(bench_replay["result"].get("isError").is_none());
    assert_eq!(bench_replay["result"]["structuredContent"]["valid"], true);

    session.close().await
}

#[tokio::test]
async fn live_opt_in_verify_campaign_and_confinement() -> Result<(), String> {
    let fixture = TempDirGuard::new("verify")?;
    let outside = TempDirGuard::new("verify-outside")?;
    let root = fixture.path();

    fs::create_dir_all(root.join("src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(root.join("tests")).map_err(|e| e.to_string())?;
    fs::write(
        root.join("package.json"),
        serde_json::to_string(&json!({ "name": "verify-fixture", "type": "module" }))
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        root.join("src").join("math.js"),
        "export function add(a, b) { return a + b; }\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        root.join("tests").join("base.test.js"),
        "import assert from 'node:assert/strict';\nimport test from 'node:test';\nimport { add } from '../src/math.js';\ntest('base', () => assert.equal(add(2, 0), 2));\n",
    )
    .map_err(|e| e.to_string())?;

    let mut session = WireSession::spawn(AssertLedgerServerOptions {
        allow_unsafe_execution: true,
        allowed_repository_roots: Some(vec![root.to_path_buf()]),
    });

    let verify_request = json!({
        "schemaVersion": "1.0.0",
        "repository": {
            "root": root.to_string_lossy(),
            "exclude": ["node_modules", ".git", ".testforge"]
        },
        "adapter": {
            "kind": "node-test",
            "executable": "node",
            "baseTestFiles": ["tests/base.test.js"]
        },
        "isolation": {
            "kind": "trusted-local",
            "acknowledgedUnsafeExecution": false,
            "environmentAllowlist": ["PATH", "SystemRoot", "WINDIR", "TEMP", "TMP"]
        },
        "candidateRoots": ["tests/candidates"],
        "worlds": [
            {
                "id": "reference",
                "kind": "REFERENCE",
                "provenance": "test:reference",
                "required": true,
                "weight": 0,
                "files": []
            },
            {
                "id": "bug-subtract",
                "kind": "TARGET",
                "provenance": "test:bug-subtract",
                "required": true,
                "weight": 1,
                "files": [{
                    "path": "src/math.js",
                    "content": "export function add(a, b) { return a - b; }\n"
                }]
            },
            {
                "id": "neutral-comment",
                "kind": "NEUTRAL",
                "provenance": "test:neutral",
                "required": true,
                "weight": 0,
                "files": [{
                    "path": "src/math.js",
                    "content": "// comment\nexport function add(a, b) { return a + b; }\n"
                }]
            }
        ],
        "candidates": [{
            "id": "cand-1",
            "files": [{
                "path": "tests/candidates/add.test.js",
                "content": "import assert from 'node:assert/strict';\nimport test from 'node:test';\nimport { add } from '../../src/math.js';\ntest('adds positive', () => assert.equal(add(2, 5), 7));\n"
            }]
        }],
        "policy": {
            "policyVersion": "1.0.0",
            "requiredAttempts": 1,
            "minimumTargetWeightPermille": 1000,
            "maximumSelectedCandidates": 1,
            "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
        },
        "budgets": {
            "timeoutMsPerExecution": 10000,
            "maximumOutputBytes": 65536,
            "maximumExecutions": 10,
            "maximumRepositoryFiles": 100,
            "maximumRepositoryBytes": 1048576,
            "maximumWorlds": 10,
            "maximumWorldOverlayBytes": 65536,
            "maximumCandidates": 5,
            "maximumCandidateBytes": 65536,
            "maximumTotalCandidateBytes": 131072
        }
    });

    // Live opt-in verify succeeds even though client passed acknowledgedUnsafeExecution: false
    // (server operator authorized --allow-unsafe-execution).
    let resp = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_verify",
                "arguments": { "request": verify_request }
            }
        }))
        .await?;
    assert!(
        resp["result"].get("isError").is_none(),
        "verify failed: {resp}"
    );
    assert_eq!(
        resp["result"]["structuredContent"]["decision"]["status"],
        "VERIFIED"
    );

    // Escaping root on verify -> isError: true + MCP_REPOSITORY_ROOT_FORBIDDEN
    let mut outside_req = verify_request;
    if let Some(repo) = outside_req
        .get_mut("repository")
        .and_then(Value::as_object_mut)
    {
        repo.insert(
            "root".to_string(),
            Value::String(outside.path().to_string_lossy().into_owned()),
        );
    }
    let escaped = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_verify",
                "arguments": { "request": outside_req }
            }
        }))
        .await?;
    assert_eq!(escaped["result"]["isError"], true);
    assert!(
        escaped["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains(MCP_REPOSITORY_ROOT_FORBIDDEN)
    );

    session.close().await
}

#[tokio::test]
async fn live_symlink_refusal_in_doctor_and_analyze() -> Result<(), String> {
    let fixture = TempDirGuard::new("symlink")?;
    let root = fixture.path();

    fs::create_dir_all(root.join("test")).map_err(|e| e.to_string())?;
    fs::create_dir_all(root.join(".local-tools")).map_err(|e| e.to_string())?;
    fs::write(
        root.join("package.json"),
        serde_json::to_string(&json!({
            "name": "fixture",
            "packageManager": "pnpm@11.0.0",
            "scripts": { "test": "node --test test/*.test.js" }
        }))
        .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n")
        .map_err(|e| e.to_string())?;
    let base_test = root.join("test").join("base.test.js");
    fs::write(&base_test, "import test from 'node:test';\n").map_err(|e| e.to_string())?;
    let linked = root.join(".local-tools").join("linked.test.js");

    #[cfg(windows)]
    let link_res = std::os::windows::fs::symlink_file(&base_test, &linked);
    #[cfg(unix)]
    let link_res = std::os::unix::fs::symlink(&base_test, &linked);

    if let Err(err) = link_res {
        // Mirror `tests/mcp-stdio.test.ts:230-235`: skip gracefully when OS disallows symlinks.
        if err.kind() == std::io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(1314) {
            return Ok(());
        }
        return Err(err.to_string());
    }

    let mut session = WireSession::spawn(AssertLedgerServerOptions {
        allow_unsafe_execution: false,
        allowed_repository_roots: Some(vec![root.to_path_buf()]),
    });
    let root_str = root.to_string_lossy().into_owned();

    // assertledger_analyze refuses symlink with Link detail + Next action
    let analyze_refused = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_analyze",
                "arguments": { "root": root_str }
            }
        }))
        .await?;
    assert_eq!(analyze_refused["result"]["isError"], true);
    let text = analyze_refused["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(text.contains("UNSUPPORTED_REPOSITORY_SYMLINK"), "{text}");
    assert!(
        text.contains("Link detail: \".local-tools/linked.test.js\""),
        "{text}"
    );
    assert!(text.contains("Next action: "), "{text}");

    // assertledger_doctor reports symlink in test closure, then accepts declared exclude
    let undeclared = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_doctor",
                "arguments": { "root": root_str }
            }
        }))
        .await?;
    assert!(undeclared["result"].get("isError").is_none());
    assert_eq!(
        undeclared["result"]["structuredContent"]["reasonCodes"],
        json!([
            "REPOSITORY_LINK_IN_TEST_CLOSURE",
            "UNSUPPORTED_REPOSITORY_SYMLINK"
        ])
    );

    let declared = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_doctor",
                "arguments": { "root": root_str, "exclude": [".local-tools"] }
            }
        }))
        .await?;
    assert!(declared["result"].get("isError").is_none());
    assert_eq!(
        declared["result"]["structuredContent"]["status"],
        "WOULD_CREATE"
    );

    session.close().await
}

#[tokio::test]
async fn mcp_apps_resources_list_read_and_unknown_uri() -> Result<(), String> {
    // Static asset invariants
    assert!(
        PROOF_CARD_HTML.len() <= 45 * 1024,
        "proof-card.html exceeds 45 KiB ({} bytes)",
        PROOF_CARD_HTML.len()
    );
    assert!(!PROOF_CARD_HTML.contains("http://"));
    assert!(!PROOF_CARD_HTML.contains("https://"));

    // 1. MCP 2026-07-28 resources/list & resources/read
    let mut session = WireSession::spawn(AssertLedgerServerOptions::default());

    let listed = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "resources/list",
            "params": { "_meta": meta_2026() }
        }))
        .await?;
    let resources = listed["result"]["resources"]
        .as_array()
        .ok_or("missing resources array")?;
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0]["uri"], PROOF_CARD_RESOURCE_URI);
    assert_eq!(resources[0]["mimeType"], MCP_APP_MIME_TYPE);
    assert_eq!(resources[0]["_meta"]["ui"]["prefersBorder"], false);

    let read = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": {
                "_meta": meta_2026(),
                "uri": PROOF_CARD_RESOURCE_URI
            }
        }))
        .await?;
    let contents = read["result"]["contents"]
        .as_array()
        .ok_or("missing contents array")?;
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0]["uri"], PROOF_CARD_RESOURCE_URI);
    assert_eq!(contents[0]["mimeType"], MCP_APP_MIME_TYPE);
    assert_eq!(contents[0]["_meta"]["ui"]["prefersBorder"], false);
    let html = contents[0]["text"]
        .as_str()
        .ok_or("missing resource text")?;
    assert_eq!(html, PROOF_CARD_HTML);
    assert!(html.contains("ui/initialize"));
    assert!(html.contains("2026-01-26"));
    assert!(html.contains("ui/notifications/initialized"));
    assert!(html.contains("ui/notifications/tool-result"));
    assert!(html.contains("ui/notifications/size-changed"));
    assert!(html.contains("crypto.subtle.digest"));

    let unknown = session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": {
                "_meta": meta_2026(),
                "uri": "ui://assertledger/unknown.html"
            }
        }))
        .await?;
    let err = unknown
        .get("error")
        .ok_or_else(|| format!("expected JSON-RPC error for unknown URI: {unknown}"))?;
    assert_eq!(err["code"], -32602);
    assert!(err["message"].as_str().unwrap_or("").contains("not found"));
    session.close().await?;

    // 2. Legacy 2025-11-25 session also lists/reads the UI resource and gets -32002 on unknown URI
    let mut legacy = WireSession::spawn(AssertLedgerServerOptions::default());
    let init = legacy
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "legacy-ui-client", "version": "1.0.0" }
            }
        }))
        .await?;
    assert!(init["result"]["capabilities"]["resources"].is_object());
    legacy
        .send_raw(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .await?;

    let legacy_read = legacy
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": { "uri": PROOF_CARD_RESOURCE_URI }
        }))
        .await?;
    assert_eq!(
        legacy_read["result"]["contents"][0]["mimeType"],
        MCP_APP_MIME_TYPE
    );
    assert_eq!(
        legacy_read["result"]["contents"][0]["_meta"]["ui"]["prefersBorder"],
        false
    );

    let legacy_unknown = legacy
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": { "uri": "ui://assertledger/missing.html" }
        }))
        .await?;
    assert_eq!(legacy_unknown["error"]["code"], -32002);

    legacy.close().await
}

#[tokio::test]
async fn mcp_apps_tool_meta_and_provider_aux_pane_entrypoint() -> Result<(), String> {
    let readonly_ui_tools = [
        "assertledger_replay",
        "testforge_replay",
        "assertledger_qualification_replay",
        "assertledger_doctor",
        "testforge_doctor",
        "assertledger_provider",
        "testforge_provider",
    ];
    let unsafe_ui_tools = [
        "assertledger_verify",
        "testforge_verify",
        "assertledger_verify_v3",
        "testforge_verify_v3",
        "assertledger_check",
        "testforge_check",
        "assertledger_qualify",
        "assertledger_doctor_runtime",
        "testforge_doctor_runtime",
    ];

    // 1. Read-only mode: exact 37 tools + UI _meta + aux_pane entrypoint on assertledger_provider
    let mut ro_session = WireSession::spawn(AssertLedgerServerOptions::default());
    let ro_list = ro_session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": { "_meta": meta_2026() }
        }))
        .await?;
    let ro_tools = ro_list["result"]["tools"]
        .as_array()
        .ok_or("missing tools")?;
    assert_eq!(ro_tools.len(), 37);

    for tool in ro_tools {
        let name = tool["name"].as_str().unwrap_or("");
        if readonly_ui_tools.contains(&name) {
            assert_eq!(
                tool["_meta"]["ui"]["resourceUri"], PROOF_CARD_RESOURCE_URI,
                "{name} missing _meta.ui.resourceUri"
            );
            if name == "assertledger_provider" {
                assert_eq!(
                    tool["_meta"]["com.google.antigravity/ui"],
                    json!({
                        "entrypoints": [
                            { "type": "aux_pane", "title": "AssertLedger Proof" }
                        ]
                    })
                );
            } else {
                assert!(
                    tool["_meta"].get("com.google.antigravity/ui").is_none(),
                    "{name} must not declare antigravity entrypoint"
                );
            }
        } else {
            assert!(
                tool.get("_meta").is_none(),
                "non-UI tool {name} should not declare _meta"
            );
        }
    }

    // assertledger_provider succeeds with {} AND with omitted arguments (None)
    let prov_empty_obj = ro_session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_provider",
                "arguments": {}
            }
        }))
        .await?;
    assert!(prov_empty_obj["result"].get("isError").is_none());
    assert_eq!(
        prov_empty_obj["result"]["structuredContent"]["provider"]["name"],
        "assertledger"
    );

    let prov_no_args = ro_session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "_meta": meta_2026(),
                "name": "assertledger_provider"
            }
        }))
        .await?;
    assert!(prov_no_args["result"].get("isError").is_none());
    assert_eq!(
        prov_no_args["result"]["structuredContent"],
        prov_empty_obj["result"]["structuredContent"]
    );
    ro_session.close().await?;

    // 2. Opt-in unsafe mode: exact 48 tools + all 16 UI tools carry _meta.ui.resourceUri
    let mut unsafe_session = WireSession::spawn(AssertLedgerServerOptions {
        allow_unsafe_execution: true,
        allowed_repository_roots: None,
    });
    let unsafe_list = unsafe_session
        .request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": { "_meta": meta_2026() }
        }))
        .await?;
    let all_tools = unsafe_list["result"]["tools"]
        .as_array()
        .ok_or("missing tools")?;
    assert_eq!(all_tools.len(), 48);

    for tool in all_tools {
        let name = tool["name"].as_str().unwrap_or("");
        if readonly_ui_tools.contains(&name) || unsafe_ui_tools.contains(&name) {
            assert_eq!(
                tool["_meta"]["ui"]["resourceUri"], PROOF_CARD_RESOURCE_URI,
                "{name} missing _meta.ui.resourceUri"
            );
        } else {
            assert!(
                tool.get("_meta").is_none(),
                "non-UI tool {name} should not declare _meta"
            );
        }
    }

    unsafe_session.close().await
}
