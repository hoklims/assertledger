# Primary-Source Research: Replacing `@modelcontextprotocol/server` in AssertLedger (`src/mcp/`)

**Date:** 2026-12-02  
**Target Wave:** Wave 4 (`src/mcp/`) — ADR-003 & ADR-006 research gate  
**Installed TS Reference:** `@modelcontextprotocol/server@2.4.0` + `@modelcontextprotocol/core@2.4.0` (`package.json:76`), tested with `@modelcontextprotocol/client@2.4.0` (`package.json:82`)  
**Scope Inspected:**
- `src/mcp/index.ts` (755 lines)
- `src/mcp/stdio.ts` (18 lines)
- `src/cli.ts` (`case "mcp":`, L1720–1770)
- `tests/mcp-stdio.test.ts` (411 lines)
- `tests/qualification-mcp.test.ts` (74 lines)
- `tests/support/public-surface.ts` (100 lines)
- `node_modules/.pnpm/@modelcontextprotocol+server@2.4.0/node_modules/@modelcontextprotocol/server/dist/stdio.mjs`
- `crates.io/crates/rmcp` (`3.12.0`), `docs.rs/rmcp`

---

## 1. Executive Recommendation

**Use `rmcp` (`3.12.x`, `features = ["server", "transport-io"]` — WITHOUT `macros` or `schemars`) paired with a manual `ServerHandler` implementation over `tokio` stdio.**

**Why `rmcp` beats minimal hand-rolled JSON-RPC 2.0 over stdio here:**  
Inspecting `tests/mcp-stdio.test.ts:35-43` and `node_modules/@modelcontextprotocol/server/dist/stdio.mjs` revealed a **critical protocol requirement** that makes hand-rolling JSON-RPC 2.0 brittle:
- `@modelcontextprotocol/server@2.4.0`'s `serveStdio` implements **dual-era MCP negotiation** over newline-delimited JSON-RPC stdio:
  1. **Modern Era (`2026-07-28`)**: stateless `server/discover` probing + `_meta` envelope protocol-version claims (`_meta` validation, `UnsupportedProtocolVersionError` codes/data), with **no** legacy `initialize` handshake. `tests/mcp-stdio.test.ts:35-43` explicitly pins `{ versionNegotiation: { mode: { pin: "2026-07-28" } } }` and asserts `client.getNegotiatedProtocolVersion() === "2026-07-28"`.
  2. **Legacy Era (`2025-11-25`, `2025-06-18`, `2025-03-26`, etc.)**: traditional `initialize` → `notifications/initialized` handshake (used by `tests/support/public-surface.ts:91` default `Client` auto-probing and older MCP hosts).
- **`rmcp@3.12.0`** (the official Rust MCP SDK, stable 3.x series) natively implements **both** MCP `2026-07-28` (`ProtocolVersion::V_2026_07_28`, `server/discover`, `_meta` envelopes) AND legacy `initialize` fallback over `transport-io` (`tokio::io::stdin()` / `tokio::io::stdout()`), AND exposes `rmcp::model::Tool` with raw `input_schema: Arc<JsonObject>`, `output_schema: Option<Arc<JsonObject>>`, `annotations: Option<ToolAnnotations>`, and `CallToolResult { content, structured_content, is_error, meta }`!
- By implementing `ServerHandler` manually (without `#[tool]` macros or `schemars`), Wave 4:
  - Builds the exact tool list dynamically at startup based on `allow_unsafe_execution` (preserving ADR-006 read-only-by-default!),
  - Reuses Wave 0's exact frozen/stripped JSON schemas directly as `Arc<JsonObject>` (zero `schemars` divergence!),
  - Validates tool inputs strictly via Wave 0's `contracts` validators (preserving all `.refine()` and precondition checks!),
  - Avoids re-implementing and maintaining the complex dual-era `2026-07-28` + legacy stdio negotiation state machine by hand.

*(Fallback option: if any edge-case wire incompatibility between `rmcp@3.12.x` and `@modelcontextprotocol/client@2.4.0` surfaces during Wave 4 `tests/mcp-stdio.test.ts` testing, a ~350-LOC custom Tokio stdio router implementing `server/discover` + `initialize` + `tools/list` + `tools/call` remains straightforward, because AssertLedger uses **only** `capabilities: { tools: {} }` — zero resources, zero prompts, zero sampling, zero subscriptions. Verify interoperability against `@modelcontextprotocol/client@2.4.0` as the FIRST Wave 4 integration test!)*

---

## 2. Measured `@modelcontextprotocol/server` Surface in `src/mcp/`

### 2.1 Server Identity & Capabilities (`src/mcp/index.ts:98-101`)
- `serverInfo`: `{ name: "assertledger", version: ASSERTLEDGER_VERSION }`
- `capabilities`: `{ tools: {} }` (no resources, prompts, logging, or roots capabilities declared)
- Transport: newline-delimited JSON-RPC 2.0 over `stdin`/`stdout` (`serveStdio`); errors logged to `stderr` as `AssertLedger MCP error: <message>\n` (`src/mcp/stdio.ts:15`, `src/cli.ts:1763`); server exits cleanly when `stdin` reaches EOF (`stdio.mjs` `StdioServerTransport` close contract).
- **Never write non-JSON-RPC output to `stdout`** while serving MCP.

### 2.2 Complete Tool Registry (37 Read-Only + 11 Unsafe Opt-In = 48 Total)

#### Read-Only Tools (Registered by Default — 37 tools: 20 `assertledger_*` + 17 `testforge_*`)
Verified against `src/mcp/index.ts` and `tests/mcp-stdio.test.ts:78-116`:

| Tool Name (`assertledger_*`) | Legacy `testforge_*` Alias? | `outputSchema`? | `annotations`? | Confinement (`confinedRepositoryRoot`)? |
| --- | --- | --- | --- | --- |
| `assertledger_qualification_plan` | **No** | Yes (`{ plan, planDigest }`) | Read-only (`r:T,d:F,i:T,o:F`) | No |
| `assertledger_qualification_ci` | **No** | Yes (`QualificationReceipt`) | Read-only | No |
| `assertledger_qualification_replay` | **No** | Yes (`QualificationReplayResult`) | Read-only | No |
| `assertledger_explain` | Yes | Yes (`DiagnosticReport`) | Read-only | No |
| `assertledger_analyze` | Yes | Yes (`RepositoryAnalysis`) | **Omitted** (`None`) | **Yes** (`root`) + link refusal wrapping |
| `assertledger_doctor` | Yes | Yes (union of `RepositoryInitResult` v1/v2/v3) | Read-only | **Yes** (`root`) |
| `assertledger_replay` | Yes | Yes (`ReplayResult`) | **Omitted** (`None`) | No |
| `assertledger_benchmark` | Yes | Yes (`AgenticBenchmarkArtifact`) | Read-only | No |
| `assertledger_benchmark_replay` | Yes | Yes (`AgenticBenchmarkReplayResult`) | Read-only | No |
| `assertledger_benchmark_acquire_replay` | Yes | Yes (`AgenticBenchmarkAcquisitionReplayResult`) | Read-only | No |
| `assertledger_corpus_allocate` | Yes | Yes (`AgenticCorpusAllocation`) | Read-only | No |
| `assertledger_corpus_allocation_replay` | Yes | Yes (`AgenticCorpusAllocationReplayResult`) | Read-only | No |
| `assertledger_profile` | Yes | Yes (`AgenticProfileReport`) | Read-only | No |
| `assertledger_profile_replay` | Yes | Yes (`AgenticProfileReplayResult`) | Read-only | No |
| `assertledger_profile_v2` | Yes | Yes (`AgenticProfileReportV2`) | Read-only | No |
| `assertledger_profile_v2_replay` | Yes | Yes (`AgenticProfileReplayResultV2`) | Read-only | No |
| `assertledger_export` | Yes | Yes (`EvidenceExport`) | Read-only | No |
| `assertledger_export_replay` | Yes | Yes (`EvidenceExportReplayResult`) | Read-only | No |
| `assertledger_provider` | Yes | Yes (`EvidenceProviderManifest`) | Read-only | No |
| `assertledger_schema` | Yes | **No** (`None`) | **Omitted** (`None`) | No (36-name enum, `index.ts:702-739`) |

#### Unsafe Execution Tools (Registered ONLY when `allowUnsafeExecution === true` — 11 tools: 6 `assertledger_*` + 5 `testforge_*`)
Verified against `src/mcp/index.ts:167-192,268-425` and `tests/mcp-stdio.test.ts:327-376`:

| Tool Name (`assertledger_*`) | Legacy `testforge_*` Alias? | `outputSchema` | `annotations` | Confinement (`confinedRepositoryRoot`) |
| --- | --- | --- | --- | --- |
| `assertledger_qualify` | **No** | `QualificationReceipt` | Unsafe (`r:F,d:T,i:F,o:T`) | `request.root` |
| `assertledger_doctor_runtime` | Yes | union(`RuntimeDoctorResult` v1/v2) | Unsafe | `root` |
| `assertledger_check` | Yes | `EvidenceManifest` | Unsafe | `repository` |
| `assertledger_verify` | Yes | `EvidenceManifest` | Unsafe | `request.repository.root` |
| `assertledger_verify_v3` | Yes | `EvidenceManifestV3` | Unsafe | `request.repository.root` |
| `assertledger_benchmark_acquire` | Yes | `AgenticBenchmarkAcquisitionResult` | Unsafe | `request.verificationRequest.repository.root` |

### 2.3 CLI Flag Parsing Contract (`src/cli.ts:1720-1766`)
- `assertledger mcp [--root <dir>] [--allow-unsafe-execution]`
- Unknown flag, duplicate `--root`, duplicate `--allow-unsafe-execution`, missing `--root` value, or `--root` value starting with `-` → write `USAGE` to `stderr`, return **exit code 64**.
- `--root` defaults to `cwd`; when supplied, resolved via `realpath(path.resolve(cwd, requestedRoot))` and verified `isDirectory()`, otherwise throws `Error("MCP_ROOT_NOT_DIRECTORY")`.

---

## 3. Non-Negotiable Security & Behavioral Invariants (ADR-006)

1. **Read-only by default — unsafe tools MUST NOT exist in the registry without operator opt-in:**
   - When `allowUnsafeExecution` is false/omitted, the 11 execution tools MUST NOT appear in `tools/list` AND calling any of them (e.g., `assertledger_qualify`, `assertledger_verify`) MUST fail at the **protocol level** (JSON-RPC error `InvalidParams` / `MethodNotFound` with message matching `/not found|unknown|not available/u`, verified by `tests/qualification-mcp.test.ts:47-50`!).
2. **Client arguments can NEVER escalate execution privilege:**
   - `assertledger_verify` / `testforge_verify` `inputSchema` MUST NOT expose `allowUnsafeExecution` (`tests/mcp-stdio.test.ts:386` explicitly asserts `preferredVerify.inputSchema.properties?.allowUnsafeExecution === undefined`).
   - Only when the operator started the server with `--allow-unsafe-execution` does the server handler inject `allowUnsafeExecution: true` / `acknowledgedUnsafeExecution: true` (and for `verify_v3`, ONLY when `request.isolation.kind === "trusted-local"`, preserving container isolation untouched!).
3. **Repository root confinement (`confinedRepositoryRoot`, `src/mcp/index.ts:82-96`):**
   - Resolves **both** `requestedRoot` and every entry of `allowedRepositoryRoots` via canonical realpath (`std::fs::canonicalize`) — preventing symlink escapes outside the allowed root!
   - Rejects any path outside every allowed root with `MCP_REPOSITORY_ROOT_FORBIDDEN` (`tests/qualification-mcp.test.ts:62-67`).
   - Note on Windows: `std::fs::canonicalize` returns extended-length `\\?\C:\...` paths on both `requested` and `allowed`, so `Path::strip_prefix` handles drive letters, case-insensitivity considerations, and symlinks cleanly — verify case-insensitive drive/path prefix comparison on Windows AND strip `\\?\` before forwarding to external tools (`node`/`bun`/`git`) if needed so child processes and manifest paths stay identical to Node's `fs.realpath`.
4. **Static `doctor` never mutates files or executes repository code:**
   - `tests/mcp-stdio.test.ts:143-205` verifies `assertledger_doctor` leaves `package.json` untouched, writes neither `assertledger.config.json` nor `assertledger.lock.json`, and never executes `test/base.test.js`.
5. **Tool handler errors vs protocol errors:**
   - Unregistered tool name → **JSON-RPC protocol error** (rejects `client.callTool`, `tests/qualification-mcp.test.ts:47-50`).
   - Registered tool handler error (e.g., `MCP_REPOSITORY_ROOT_FORBIDDEN`, `UNSUPPORTED_REPOSITORY_SYMLINK`) → **`CallToolResult { is_error: Some(true), content: [Content::text(err_msg)], structured_content: None }`** (`tests/mcp-stdio.test.ts:310-315`, `tests/qualification-mcp.test.ts:66-67`).
   - Specifically, `assertledger_analyze` / `testforge_analyze` catches repository symlink refusals via `renderRepositoryLinkRefusal(error)` and formats `UNSUPPORTED_REPOSITORY_SYMLINK\n${linkRefusal}` (`Link detail: "..."`, `Next action: ...`, `tests/mcp-stdio.test.ts:312-314`).

---

## 4. Semantic Traps & Implementation Notes for Wave 4

### Trap 1: `mcpOutputSchema` Strips `$id` (`src/mcp/index.ts:64-66`)
- `mcpOutputSchema(schema)` clears `id: undefined` so `outputSchema` in `tools/list` does NOT carry top-level `$id` (unlike `assertledger_schema` results, which DO carry `$id: "https://testforge.dev/schemas/..."`!).
- Also verify `inputSchema` / `outputSchema` equality between every `assertledger_*` and `testforge_*` pair (`tests/mcp-stdio.test.ts:382-384`).
- Note: `assertledger_doctor` (`outputSchema` = union of v1/v2/v3) and `assertledger_doctor_runtime` (`outputSchema` = union of v1/v2) have root `anyOf` schemas — `rmcp`'s `Tool.output_schema: Option<Arc<JsonObject>>` accepts any JSON Schema 2020-12 object (including `anyOf`), whereas older MCP 2025-06-18 specs required `"type": "object"` at root. Confirm `rmcp@3.12.x` preserves `anyOf` output schemas cleanly without wrapping or rejecting them.

### Trap 2: `jsonResult` Response Shape (`src/mcp/index.ts:53-62`)
Every successful tool call returns BOTH:
- `content: [{ type: "text", text: JSON.stringify(value) }]` (compact JSON, no pretty indentation!)
- `structuredContent`: the JSON object `value` directly (or `{ "value": value }` if `value` is not a plain object), with `isError` **omitted** (`None`, NOT `Some(false)`! Look at `tests/mcp-stdio.test.ts:130`: `assert.equal(preferred.isError, undefined)`!).
- **CRITICAL TRAP:** In `rmcp::model::CallToolResult`, ensure `is_error` is `None` (serialized omitted) on success, NEVER `Some(false)` — otherwise `assert.equal(preferred.isError, undefined)` in `tests/mcp-stdio.test.ts:130,191,243` will FAIL!

### Trap 3: `rmcp` Unknown-Tool Error Message Format
- `tests/qualification-mcp.test.ts:49` matches `/not found|unknown|not available/u` (case-sensitive lowercase!).
- When returning a JSON-RPC error for an unregistered tool in `ServerHandler::call_tool`, return `ErrorData::invalid_params(format!("Tool {name} not found"), None)` (matching `@modelcontextprotocol/server`'s `McpError(ErrorCode.InvalidParams, "Tool <name> not found")`), guaranteeing the regex passes!

### Trap 4: `mechanismDigest` in `tests/qualification-mcp.test.ts:57-60`
- `tests/qualification-mcp.test.ts:22-26,57-60` compares `receipt.provenance.runtime.mechanismDigest` against `dist/engine/qualification.js`'s `qualificationMechanismDigest()`. Flagged for Wave 2/4/5: during the hybrid bridge phase, the qualification engine must preserve exact `mechanismDigest` semantics; after `app lift` (ADR-001), confirm how `qualificationMechanismDigest()` computes the binary/mechanism identity.

### Trap 5: Input Validation Strictness
- All MCP tool inputs in `src/mcp/index.ts` use `z.strictObject(...)` — unknown top-level argument keys MUST be rejected!
- In `ServerHandler::call_tool`, validate `params.arguments` against the exact Wave 0 strict validators before invoking the SDK method, returning an `is_error: Some(true)` (or JSON-RPC `InvalidParams` matching `@modelcontextprotocol/server` — verify whether `@modelcontextprotocol/server` returns `isError: true` or JSON-RPC error on input schema validation failure during Wave 4 recording!).

---

## 5. Recommended Wave 4 Crate Architecture (`rust/mcp-rs`)

```toml
[dependencies]
rmcp = { version = "3.12", features = ["server", "transport-io"] }
tokio = { version = "1", features = ["io-std", "rt-multi-thread", "macros", "process"] }
serde = { version = "1", features = ["derive"] }
serde_json = { version = "1", features = ["preserve_order"] }
```

**Mandatory Wave 4 Verification Gate:**
1. Spawn the Rust `assertledger mcp` binary directly from `tests/mcp-stdio.test.ts` (using `@modelcontextprotocol/client@2.4.0` pinned to `"2026-07-28"`) and verify:
   - Negotiated protocol version === `"2026-07-28"`.
   - Exact 37 read-only tools by default; exact 48 tools with `--allow-unsafe-execution`.
   - `isError` is `undefined` (omitted) on success; `true` on handler errors (`UNSUPPORTED_REPOSITORY_SYMLINK`, `MCP_REPOSITORY_ROOT_FORBIDDEN`).
   - Calling `assertledger_qualify` without `--allow-unsafe-execution` rejects with `/not found|unknown|not available/u`.
   - `assertledger_doctor` does not write files or execute target test files.
   - `assertledger_verify` / `testforge_verify` schemas and annotations match identically and never expose `allowUnsafeExecution`.
2. Also test connecting with a legacy `2025-11-25` MCP client (auto-negotiation / `initialize`) to confirm dual-era compatibility.

---

## 6. Primary Sources Cited
- Repo: `src/mcp/index.ts`, `src/mcp/stdio.ts`, `src/cli.ts` (L1720–1766)
- Repo tests: `tests/mcp-stdio.test.ts`, `tests/qualification-mcp.test.ts`, `tests/support/public-surface.ts`
- Installed MCP SDK: `node_modules/.pnpm/@modelcontextprotocol+server@2.4.0/node_modules/@modelcontextprotocol/server/dist/stdio.mjs` (`serveStdio`, `StdioServerTransport`, dual-era `2026-07-28` `server/discover` + legacy `initialize`)
- Crates / Specs: `crates.io/crates/rmcp` (`3.12.0`), `docs.rs/rmcp` (`ServerHandler`, `model::Tool`, `model::CallToolResult`, `ProtocolVersion::V_2026_07_28`, `transport-io`), Model Context Protocol `2026-07-28` specification.
