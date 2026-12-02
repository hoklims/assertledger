# AssertLedger

Read and follow `AGENTS.md`. The project is deliberately model-, provider-, and harness-independent;
this file exists only as an editor or agent entry point and contains no product logic.

AssertLedger v3.0.0 is a 100% pure-Rust workspace (`Cargo.toml` + `crates/*`) with
`#![forbid(unsafe_code)]` across all 12 crates. Building and testing AssertLedger requires only a
stable Rust toolchain; Node.js, Bun, and Docker are only needed as target runtimes when verifying
JS/TS repositories.

Useful commands:

- `cargo fmt --all --check` — formatting verification
- `cargo clippy --workspace --all-targets -- -D warnings` — strict Rust linting
- `cargo test --workspace` — behavioral, conformance, and integration tests
- `cargo build --release --bin assertledger` — build the standalone native binary (`target/release/assertledger`)
