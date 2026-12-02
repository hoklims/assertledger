# Migrating from TestForge to AssertLedger

AssertLedger is a rename, not a protocol break. The evidence model, gates, decision semantics, and
every wire-level identifier described in [proof-model.md](proof-model.md) and
[conformance-v1.md](conformance-v1.md) are unchanged. Existing integrations continue to work without
modification during the compatibility window; there is no forced migration date.

## What changed

- The preferred public name is **AssertLedger**.
- The preferred CLI binary is `assertledger` (distributed as a standalone native Rust binary in
  v3.0.0; the v1/v2 npm package and JS/TS programmatic SDK were retired in v3.0.0).
- The preferred MCP server name and tool prefix is `assertledger`.

## What did not change

Nothing at the wire level. The following identifiers are frozen for replay and interoperability
compatibility and are **not** renamed by this migration:

| Identifier | Value | Where |
| --- | --- | --- |
| Schema `$id` domain | `https://testforge.dev/schemas/...` | every published JSON Schema |
| H3 payload schema domain | `https://testforge.dev/payloads/...` | `crates/contracts-rs` |
| Structured-command adapter kind | `"testforge-command"` | verification request/manifest `adapter.kind` |
| Reserved environment prefix | `TESTFORGE_*` | `RESERVED_ENVIRONMENT_VARIABLE` allowlist rejection |
| Corpus allocation canonicalization domain | `"TESTFORGE_AGENTIC_CORPUS_CASE_V1"` | `crates/contracts-rs` |
| Observation taxonomy domain | `"TESTFORGE_OBSERVATION_V1"` | `crates/contracts-rs` |
| H3 structured-result protocol | `"TESTFORGE_H3_STRUCTURED_RESULT_V1"` | `crates/contracts-rs` |
| Evidence context engine name | `"testforge"` | `evidenceContext.engine.name` in every manifest |
| Repository-digest exclusion directory | `.testforge` | repository analyzer default excludes |
| All published schema bytes and conformance bundle digests | unchanged | `schemas/`, `conformance/v1/` |

Changing any of these would be a public contract change requiring a major version and a documented
compatibility break under [AGENTS.md](../AGENTS.md). This migration deliberately does not do that.

## Compatibility surface

| Surface | Preferred | Legacy (still supported) |
| --- | --- | --- |
| CLI binary | `assertledger` | `testforge` — shipped alongside as an identical native binary alias (symlink on Unix, copy on Windows) |
| MCP server name | `assertledger` | reported server name; no separate legacy server identity |
| MCP tool names | `assertledger_*` | `testforge_*` — every tool is registered twice with the exact same handler and tool configuration; every pair except the variable schema-document lookup also shares one output-schema object |
| JS/TS npm package & SDK (`v1`/`v2` only) | — *(retired in v3.0.0)* | `AssertLedger` / `TestForge` SDK classes and `createAssertLedgerServer` / `createTestForgeServer` factories were retired with the Node.js runtime in v3.0.0 |

Every alias pair calls the identical underlying function. None of the facades (`crates/sdk-rs`,
`crates/app`, `crates/mcp-rs`) reimplement a gate, a schema, or a digest computation for either name.

## What operators and integrators should do

- New integrations: use the standalone `assertledger` binary and the `assertledger_*` MCP tool names.
- Existing integrations: `testforge` and `testforge_*` continue to resolve to the same native code.
  Consumers that previously imported the v1/v2 JS/TS SDK should migrate to the standalone CLI or
  MCP stdio server in v3.0.0.
- Do not expect a new schema version, a new adapter kind, or a new reserved environment prefix. None
  was introduced by this rename.

## What is deliberately not covered by this migration

- No npm publish, GitHub repository rename, domain change, or release under the new name — those are
  external delivery actions outside this compatibility slice.
- No change to the `conformance/v1/` bundle or `schemas/*.json` bytes.
- No removal date for the `testforge`/`TestForge`/`testforge_*` aliases has been set.
