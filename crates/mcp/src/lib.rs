//! AssertLedger MCP server (`src/mcp/index.ts` + `src/mcp/stdio.ts`, ADR-006 & ADR-007).
//!
//! - Uses `rmcp` (`3.12.x`, `features = ["server", "transport-io"]`, NO `macros`/`schemars`)
//!   with a manual [`rmcp::ServerHandler`] supporting BOTH MCP `2026-07-28` (`server/discover` +
//!   `_meta` envelope) AND legacy `initialize` handshakes.
//! - Starts **read-only by default** (37 tools: 20 `assertledger_*` + 17 `testforge_*` aliases).
//! - Registers the 11 unsafe execution tools ONLY when `allow_unsafe_execution == true` (48 total).
//! - Unregistered tools fail with JSON-RPC `InvalidParams` (`"Tool <name> not found"`), matching
//!   `/not found|unknown|not available/u`.
//! - Tool success omits `isError` (`is_error: None`, NEVER `Some(false)`) and emits both compact
//!   JSON `content` and `structured_content`.

#![forbid(unsafe_code)]

pub mod benchmark_acquire;
pub mod confinement;
pub mod handlers;
pub mod schemas;
pub mod static_doctor;
pub mod tools;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use assertledger_engine::common::node_realpath;
use rmcp::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, ErrorData as McpError, Implementation,
    ListResourcesResult, ListToolsResult, MetaObject, PaginatedRequestParams,
    ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, Resource,
    ResourceContents, ResourcesCapability, ServerCapabilities, ServerConfig, Tool, ToolsCapability,
};
use rmcp::service::{RequestContext, RoleServer, ServerInitializeError, serve_server};
use rmcp::transport::io::stdio;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};

pub use confinement::{
    MCP_REPOSITORY_ROOT_FORBIDDEN, MCP_ROOT_NOT_DIRECTORY, confined_repository_root,
    resolve_path_like_node,
};
pub use schemas::MCP_SCHEMA_NAMES;
pub use tools::{MCP_APP_MIME_TYPE, PROOF_CARD_RESOURCE_URI, RegisteredTool, ToolKind};

/// Self-contained SEP-1865 MCP Apps HTML document for `ui://assertledger/proof-card.html`.
pub const PROOF_CARD_HTML: &str = include_str!("../assets/proof-card.html");

fn proof_card_resource_meta() -> MetaObject {
    let mut meta = MetaObject::new();
    meta.insert(
        "ui".to_string(),
        serde_json::json!({
            "prefersBorder": false,
        }),
    );
    meta
}

fn proof_card_resource() -> Resource {
    Resource::new(PROOF_CARD_RESOURCE_URI, "assertledger-proof-card")
        .with_title("AssertLedger Proof Card")
        .with_description(
            "Interactive verification proof card with 3-world verdict summary and live SHA-256 tamper detection.",
        )
        .with_mime_type(MCP_APP_MIME_TYPE)
        .with_size(PROOF_CARD_HTML.len() as u64)
        .with_meta(proof_card_resource_meta())
}

/// Options configuring an [`AssertLedgerMcpServer`] (`src/mcp/index.ts:68-73`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssertLedgerServerOptions {
    /// Operator-owned capability. Candidate code execution is unavailable unless explicitly enabled.
    #[serde(default)]
    pub allow_unsafe_execution: bool,
    /// Repository roots this MCP instance may inspect or execute within.
    /// Defaults to `[std::env::current_dir()]` when `None`.
    #[serde(default)]
    pub allowed_repository_roots: Option<Vec<PathBuf>>,
}

/// Legacy v1 alias retained for parity with `TestForgeServerOptions` (`src/mcp/index.ts:76`).
pub type TestForgeServerOptions = AssertLedgerServerOptions;

/// CLI argument parsing errors for `assertledger mcp [--root <dir>] [--allow-unsafe-execution]`
/// (`src/cli.ts:1720-1754`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpCliError {
    /// Invalid/unknown/duplicate flag or missing `--root` value -> exit code 64 + USAGE.
    Usage,
    /// `--root` does not resolve to a directory (`MCP_ROOT_NOT_DIRECTORY`).
    RootNotDirectory(String),
}

impl std::fmt::Display for McpCliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Usage => write!(f, "MCP_USAGE_INVALID"),
            Self::RootNotDirectory(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for McpCliError {}

/// Parses `assertledger mcp` arguments identically to `src/cli.ts:1720-1754`.
///
/// `args` is the slice of flags AFTER `"mcp"` (e.g. `["--root", ".", "--allow-unsafe-execution"]`).
pub fn parse_mcp_cli_args(
    args: &[String],
    cwd: &Path,
) -> Result<AssertLedgerServerOptions, McpCliError> {
    let mut root_seen = false;
    let mut unsafe_seen = false;
    let mut requested_root: Option<&str> = None;

    let mut index = 0usize;
    while index < args.len() {
        let argument = args[index].as_str();
        match argument {
            "--root" => {
                if root_seen {
                    return Err(McpCliError::Usage);
                }
                let Some(value) = args.get(index + 1).map(String::as_str) else {
                    return Err(McpCliError::Usage);
                };
                if value.starts_with('-') {
                    return Err(McpCliError::Usage);
                }
                root_seen = true;
                requested_root = Some(value);
                index += 2;
            }
            "--allow-unsafe-execution" => {
                if unsafe_seen {
                    return Err(McpCliError::Usage);
                }
                unsafe_seen = true;
                index += 1;
            }
            _ => return Err(McpCliError::Usage),
        }
    }

    let resolved_root = match requested_root {
        None => cwd.to_path_buf(),
        Some(raw) => {
            let candidate = resolve_path_like_node(cwd, raw);
            node_realpath(&candidate)
                .map_err(|err| McpCliError::RootNotDirectory(err.to_string()))?
        }
    };

    let is_dir = std::fs::metadata(&resolved_root)
        .map(|meta| meta.is_dir())
        .unwrap_or(false);
    if !is_dir {
        return Err(McpCliError::RootNotDirectory(
            MCP_ROOT_NOT_DIRECTORY.to_string(),
        ));
    }

    Ok(AssertLedgerServerOptions {
        allow_unsafe_execution: unsafe_seen,
        allowed_repository_roots: Some(vec![resolved_root]),
    })
}

/// AssertLedger MCP `ServerHandler` implementation.
#[derive(Debug, Clone)]
pub struct AssertLedgerMcpServer {
    allow_unsafe_execution: bool,
    allowed_repository_roots: Arc<Vec<PathBuf>>,
    tools: Arc<Vec<Tool>>,
    dispatch_table: Arc<HashMap<String, ToolKind>>,
    tool_index: Arc<HashMap<String, usize>>,
}

impl AssertLedgerMcpServer {
    /// Creates a new MCP server instance from [`AssertLedgerServerOptions`].
    pub fn new(options: AssertLedgerServerOptions) -> Self {
        let allowed_roots = options.allowed_repository_roots.unwrap_or_else(|| {
            std::env::current_dir()
                .map(|dir| vec![dir])
                .unwrap_or_default()
        });
        let registered = tools::build_tool_registry(options.allow_unsafe_execution);
        let mut tool_defs = Vec::with_capacity(registered.len());
        let mut dispatch_table = HashMap::with_capacity(registered.len());
        let mut tool_index = HashMap::with_capacity(registered.len());

        for (idx, entry) in registered.into_iter().enumerate() {
            let name = entry.tool.name.as_ref().to_string();
            dispatch_table.insert(name.clone(), entry.kind);
            tool_index.insert(name, idx);
            tool_defs.push(entry.tool);
        }

        Self {
            allow_unsafe_execution: options.allow_unsafe_execution,
            allowed_repository_roots: Arc::new(allowed_roots),
            tools: Arc::new(tool_defs),
            dispatch_table: Arc::new(dispatch_table),
            tool_index: Arc::new(tool_index),
        }
    }

    /// Returns whether unsafe execution tools are registered on this server instance.
    pub fn allows_unsafe_execution(&self) -> bool {
        self.allow_unsafe_execution
    }

    /// Returns the registered tool descriptors in registration order.
    pub fn registered_tools(&self) -> &[Tool] {
        &self.tools
    }
}

/// Factory matching `createAssertLedgerServer(options)` (`src/mcp/index.ts:78`).
pub fn create_assertledger_server(options: AssertLedgerServerOptions) -> AssertLedgerMcpServer {
    AssertLedgerMcpServer::new(options)
}

/// Legacy v1 factory alias matching `createTestForgeServer` (`src/mcp/index.ts:755`).
pub fn create_testforge_server(options: TestForgeServerOptions) -> AssertLedgerMcpServer {
    create_assertledger_server(options)
}

impl ServerHandler for AssertLedgerMcpServer {
    fn get_info(&self) -> ServerConfig {
        let mut capabilities = ServerCapabilities::default();
        capabilities.tools = Some(ToolsCapability::default());
        capabilities.resources = Some(ResourcesCapability::default());
        ServerConfig::new(capabilities).with_server_info(Implementation::new(
            "assertledger",
            assertledger_version::ASSERTLEDGER_VERSION,
        ))
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        Ok(ListResourcesResult::with_all_items(vec![
            proof_card_resource(),
        ]))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        if request.uri != PROOF_CARD_RESOURCE_URI {
            return Err(McpError::resource_not_found(
                format!("Resource {} not found", request.uri),
                Some(serde_json::json!({ "uri": request.uri })),
            ));
        }
        let content = ResourceContents::text(PROOF_CARD_HTML, PROOF_CARD_RESOURCE_URI)
            .with_mime_type(MCP_APP_MIME_TYPE)
            .with_meta(proof_card_resource_meta());
        Ok(ReadResourceResponse::from(ReadResourceResult::new(vec![
            content,
        ])))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items((*self.tools).clone()))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.tool_index
            .get(name)
            .and_then(|&idx| self.tools.get(idx))
            .cloned()
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let tool_name = request.name.as_ref();
        let Some(&kind) = self.dispatch_table.get(tool_name) else {
            return Err(McpError::invalid_params(
                format!("Tool {tool_name} not found"),
                None,
            ));
        };
        let result = handlers::dispatch_tool(
            kind,
            tool_name,
            request.arguments,
            self.allow_unsafe_execution,
            &self.allowed_repository_roots,
        )
        .await;
        Ok(CallToolResponse::from(result))
    }
}

/// Serves the AssertLedger MCP server over any `AsyncRead` / `AsyncWrite` stream pair.
///
/// Exits cleanly (`Ok(())`) when the input stream reaches EOF before or after session setup.
pub async fn serve_io<R, W>(
    options: AssertLedgerServerOptions,
    read: R,
    write: W,
) -> Result<(), String>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let server = create_assertledger_server(options);
    let running = match serve_server(server, (read, write)).await {
        Ok(running) => running,
        Err(ServerInitializeError::ConnectionClosed(_)) => return Ok(()),
        Err(err) => return Err(err.to_string()),
    };
    running.waiting().await.map_err(|err| err.to_string())?;
    Ok(())
}

/// Serves the AssertLedger MCP server over process `stdin` / `stdout`
/// (`src/mcp/stdio.ts` + `src/cli.ts:1755-1767`).
///
/// Never writes non-JSON-RPC bytes to `stdout`. Exits cleanly on `stdin` EOF.
pub async fn serve_stdio(options: AssertLedgerServerOptions) -> Result<(), String> {
    let (stdin, stdout) = stdio();
    serve_io(options, stdin, stdout).await
}
