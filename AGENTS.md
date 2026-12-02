# AssertLedger contributor instructions

AssertLedger judges evidence. Changes to outcomes, gates, canonicalization, schemas, exit codes,
or manifest digests are public contract changes.

## Architecture boundaries

AssertLedger v3.0.0 is a 100% pure-Rust Cargo workspace (`Cargo.toml` + 12 crates under `crates/`),
producing the standalone native binary `assertledger` (legacy alias: `testforge`):

- `crates/version-rs`, `crates/build-info-rs`: package version (`3.0.0`) and source revision metadata.
- `crates/contracts-rs`: versioned wire contracts, embedded SHA-256-locked JSON schemas (`schemas/`),
  and strict validation.
- `crates/diagnostics-rs`: versioned diagnostic reason-code catalogue and safe next-action guidance.
- `crates/core-rs`: pure deterministic decision logic (verdicts, gates, canonical JSON, digests).
  No filesystem, process, network, clock, or random input.
- `crates/proof-planner-rs`, `crates/evaluation-rs`: proportionate proof planning, qualification,
  agentic profiles, benchmarks, and corpus evaluation.
- `crates/engine-rs`: pure/static repository analysis, context-free JS/TS lexical scanning, module
  closure analysis, `doctor`/`audit`/`init`/`connect`/`setup` planning, and archive/request builders.
- `crates/engine-runtime-rs`: disposable workspaces, argv-only subprocess execution, container
  isolation, Git regression, qualification, and target test adapters (`node:test`, `bun:test`,
  structured command).
- `crates/sdk-rs`, `crates/mcp-rs`, `crates/app`: thin integration facades (Rust library facade,
  MCP v2 stdio server, and standalone `assertledger` CLI). They must not reimplement gates.

## Non-negotiable invariants & required workflow

1. Add or update a failing behavioral test before changing a public contract.
2. Never count timeout, compilation/syntax, collection, process, or infrastructure errors as target kills.
3. Keep external commands as executable plus argument arrays (`std::process::Command::new`); never
   introduce shell-string execution.
4. Preserve `trusted-local` as explicitly `UNSANDBOXED` and opt-in (`--allow-unsafe-execution` /
   `acknowledgedUnsafeExecution: true`).
5. Keep the MCP stdio server read-only by default (37 tools; 48 tools only with explicit
   `--allow-unsafe-execution`).
6. Enforce `#![forbid(unsafe_code)]` at the crate root of every workspace crate (zero `unsafe` blocks).
7. Run the full Rust local gate before claiming completion:
   - `cargo fmt --all --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`

Do not change schema major versions or decision- or artifact-digest projections silently. Add a
migration note and compatibility tests for any such change.
