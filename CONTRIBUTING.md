# Contributing

AssertLedger accepts small, reviewable changes backed by observable behavior.

## Toolchain

AssertLedger v3.0.0 is a 100% pure-Rust workspace (`Cargo.toml` + 12 crates under `crates/*`).
Contributing to AssertLedger itself requires only a **stable Rust toolchain** (edition 2024) with
`rustfmt` and `clippy`. There is zero Node.js or TypeScript build requirement to compile or test
AssertLedger.

Node.js 22.15+, Bun 1.4.4, and Docker are only needed as external **target runtimes** when running
end-to-end verification against JS/TS target repositories or container-isolated campaigns.

## Workflow

1. Read `AGENTS.md`, `docs/architecture.md`, `docs/proof-model.md`, and `docs/adr/rust-migration.md`.
2. Add or update a failing behavioral test for any public contract change.
3. Respect crate boundaries:
   - Keep deterministic decision logic in `crates/core-rs` (pure: no I/O, clock, or randomness).
   - Keep wire contracts and embedded schemas (`schemas/`) in `crates/contracts-rs`.
   - Keep pure/static analysis and planning in `crates/engine-rs`.
   - Keep subprocess execution and target test runners in `crates/engine-runtime-rs` using argv-only
     `std::process::Command::new` (zero shell strings).
   - Keep `crates/sdk-rs`, `crates/mcp-rs`, and `crates/app` as thin facades that never reimplement gates.
4. Preserve `#![forbid(unsafe_code)]` at the crate root of all 12 workspace crates.
5. Run the complete local Rust gate and include relevant evidence in the pull request:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin assertledger
```

## Public contracts & safety

Commits should follow Conventional Commits. Contract-breaking changes require a schema-version and
migration discussion before implementation.

The following surfaces are public contracts: request schemas (`schemas/`), conformance locks
(`conformance/`), normalized outcomes, candidate and campaign statuses, gate ordering, reason codes,
CLI exit codes, canonicalization, decision-digest scope, artifact-digest scope, adapter protocols,
and MCP tool schemas (read-only by default: 37 tools; 48 with `--allow-unsafe-execution`). Add
compatibility tests and a migration note before changing any of them.

Do not run `trusted-local` campaigns on untrusted contributions or credential-bearing CI runners.
The normal `cargo test --workspace` gate does not require a user-supplied unsafe campaign.
