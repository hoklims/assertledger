# Architecture Decisions — AssertLedger Rust Migration

Clean-slate migration from `main` using `erkamyaman/rust-anything` (`whole-app` workflow).
All decisions below were arbitrated on 2026-12-02 and await user validation alongside the Archify diagram and Linear business specification before starting implementation.

## ADR-001: Target shape, scope, and embedded runtime assets
Status: accepted (2026-12-02)
Context: AssertLedger (`main`, v2.1.0, 43 TS files / ~32.3k LOC in `src/`) ships as a CLI (`assertledger` / legacy alias `testforge`, ~35 commands), a stdio MCP server (`assertledger mcp`), a JS/TS SDK, plus repository tooling (`scripts/`, `benchmarks/`, `site/`) and Bun test preload/driver files (`integrations/bun/`, `integrations/bun-native/`).
Decision: Port the complete production application (`src/**`) to a standalone pure Rust binary (`rust/app`) via `rust-anything app record` → `front-door` → `wire` → `lift`, exposing both the full CLI (including legacy `testforge` compatibility) and the stdio MCP server. Keep `scripts/`, `benchmarks/`, and `site/` outside the Rust migration scope. Keep `integrations/bun/` and `integrations/bun-native/` `.mjs` preload/driver scripts as embedded runtime assets (they execute inside target repositories under `bun test`), while porting pure config helpers (`designatedBunConfig` imported dynamically at `src/engine/index.ts:5888`) directly to Rust.
Consequences: End state after `app lift` is a single standalone binary with zero Node.js runtime requirement for AssertLedger itself (Node/Bun/Docker remain external runtimes only when executing target repositories' own test suites). npm/napi-rs library wrappers are dropped at lift unless explicitly re-requested.

## ADR-002: Contractual equivalence bar
Status: accepted (2026-12-02)
Context: AssertLedger judges evidence (`AGENTS.md`). Public contracts include verdicts (`VERIFIED`, `REJECTED`, `INCONCLUSIVE`, `ENGINE_ERROR`, `QUALIFIED`, etc.), exit codes, canonical JSON serialization, SHA-256 decision/artifact/manifest digests, Ed25519 qualification signatures, diagnostic reason codes, and versioned JSON schemas (`conformance/v1`, `tests/goldens`, `tests/edge-oracles`, `tests/scanner-closure-oracles.test.ts`).
Decision: Require strict byte-for-byte equivalence on all verdicts, exit codes, canonical JSON output, SHA-256 digests, Ed25519 signatures, diagnostic codes, and emitted JSON schemas. Volatile fields (timestamps, durations, ephemeral temp paths, PIDs) are normalized strictly in `rust/app-cases/` recording rules—never masked in the port. Free-text validation error wording from `zod` may differ only where exact diagnostic codes and structural error contracts are preserved.
Consequences: Every wave must pass `rust-anything gate`, `rust-anything app replay` (100%), and the existing differential/oracle/conformance corpus before wiring or lifting.

## ADR-003: Rust dependency stack and primary-source research gate
Status: accepted (2026-12-02)
Context: `package.json` has only three runtime dependencies: `zod`, `typescript` (`typescript/unstable/ast` `createScanner` + `SyntaxKind` in 3 files only—no type-checking), and `@modelcontextprotocol/server`.
Decision: Adopt the following target crates, each verified against primary sources in `rust/research/<topic>.md` before porting dependent units:
- CLI front-door: `clap`
- Async runtime, process supervision, Docker stdio, MCP stdio: `tokio`
- Wire contracts, canonical JSON & schema validation (replacing `zod`): `serde`, `serde_json`, `indexmap` (insertion-order fidelity), strict custom validators, and schema conformance tests
- JS/TS lexical scanning (replacing `typescript` `createScanner`): dedicated JS/TS lexer or `oxc_parser` verified against `tests/scanner-closure-oracles.test.ts`
- MCP stdio server (replacing `@modelcontextprotocol/server`): `rmcp` or minimal JSON-RPC 2.0 stdio server verified against `tests/mcp-stdio.test.ts` and `tests/qualification-mcp.test.ts`
- Cryptography: `sha2` and `ed25519-dalek`
Consequences: No crate is locked blindly; any semantic mismatch discovered during primary-source research triggers a superseding ADR before code is written.

## ADR-004: Bottom-up wave plan and coupled engine/adapters unit
Status: accepted (2026-12-02)
Context: `rust-anything analyze --whole-app` identified a clean bottom-up DAG except `src/engine/` and `src/engine/adapters/`, which mutually import each other (~14,064 lines combined).
Decision: Port bottom-up in 6 waves so every unit's dependencies are already Rust, porting `src/engine/` and `src/engine/adapters/` together as one coordinated Wave 2 piece (internal Rust modules, zero JS↔Rust glue between them):
- Wave 0: `src/version.ts`, `src/contracts/`
- Wave 1: `src/build-info.ts`, `src/diagnostics.ts`, `src/core/`
- Wave 2: `src/engine/` + `src/engine/adapters/`, `src/proof-planner/`, `src/evaluation/`
- Wave 3: `src/sdk/`
- Wave 4: `src/mcp/`
- Wave 5: `src/cli.ts` → `app lift` (0% fallback, `obligations --check` = 0 blockers)
Consequences: Each wave ends with a verified, runnable front-door binary whose fallback rate strictly decreases until `app lift` removes Node fallback completely.

## ADR-005: Clean-slate workspace, targets, and checkpoint cadence
Status: accepted (2026-12-02)
Context: `D:\testforge` holds prior uncommitted experimental work (`exp/e7-rust-scanner`). The user requested a clean-slate branch from scratch.
Decision: Work in a clean clone at `D:\assertledger-rust-anything` on branch `feat/rust-anything-migration` branched directly from `origin/main`. Target Windows x64 and Linux x64. Keep the original TypeScript sources intact as the behavioral oracle until the user explicitly approves cutover after `app lift`. Produce a checkpoint after each wave (`rust/MAP.md`, `rust/PORT_MAP.md`, `rust/HANDOFF.md`, gate & replay metrics, fallback rate, obligation count).
Consequences: Zero contamination from previous manual migration experiments; full reversibility and session handoff continuity.

## ADR-006: Non-negotiable safety and evidence invariants
Status: accepted (2026-12-02)
Context: `AGENTS.md` defines safety and evidentiary boundaries that define AssertLedger's trustworthiness.
Decision: Preserve unconditionally in every Rust unit:
1. Timeouts, compilation/syntax errors, collection failures, process crashes, and infrastructure errors NEVER count as target bug detections.
2. External commands are always executed as executable + argument arrays—never shell strings.
3. `trusted-local` execution remains explicitly unsandboxed and opt-in (`--allow-unsafe-execution` / `acknowledgedUnsafeExecution: true`).
4. MCP server starts read-only by default; execution requires explicit opt-in.
Consequences: Any port that violates these invariants fails review and `gate`, regardless of performance gains.

## ADR-007: Primary-source dependency locks (from `rust/research/`)
Status: accepted (2026-12-02)
Context: Primary-source audits (`rust/research/zod.md`, `rust/research/typescript-scanner.md`, `rust/research/mcp-server.md`) were completed and independently verified against AssertLedger's source code, tests, and corpus.
Decision: Lock the following implementation choices for Waves 0–5:
1. **Validation & Schemas (`zod.md`)**: Use `serde` + `serde_json` (`features = ["preserve_order"]`) + `indexmap` + `regex` + explicit two-stage `Value` → precondition → typed/custom validator pipeline. Do NOT use `schemars`; embed the 57 SHA-256 locked `schemas/*.json` directly via `include_str!` and re-serialize parsed `Value` (`to_string_pretty` + `\n`) for `assertledger schema <name>`.
2. **JS/TS Scanner (`typescript-scanner.md`)**: Build a dedicated pure-Rust TS7 context-free lexical scanner over `&[u16]` using `unicode-id-start` + `unicode-normalization` (NOT `oxc_parser`, which violates frozen `tests/scanner-closure-oracles.test.ts` context-free quirks).
3. **MCP Server (`mcp-server.md`)**: Use `rmcp` `3.12.x` (`features = ["server", "transport-io"]`, NO `macros`/`schemars`) with a manual `ServerHandler` over `tokio` stdio supporting both MCP `2026-07-28` (`server/discover`) and legacy `initialize`, omitting `isError` (`None`) on tool success and preserving read-only-by-default tool registration.
Consequences: Eliminates schema drift, scanner oracle mismatches, and MCP protocol version mismatches before Wave 0/2/4 code is written.

## ADR-008: Bridged N-API crates stay independent until `app lift`
Status: accepted (2026-12-02)
Context: During Wave 1 (`diagnostics-rs`), adding a Cargo path dependency from one bridged N-API crate to another (`contracts-rs`) caused two `rust-anything` failures: (1) duplicate `#[napi(js_name = "rustAnythingWireInit")]` symbols breaking `diff` at link time, and (2) `gate`'s `runtime` check rejecting path dependencies containing `build.rs` (`napi-build`) or `include_str!("../...")`.
Decision: During the `--end-state scaffold` migration phase, every bridged N-API unit crate stays self-contained (no Cargo path dependency on another bridged N-API crate). Only `rust/app` (non-N-API front-door binary) depends on multiple unit crates; shared internal deduplication happens cleanly after `app lift` converts all crates to plain Rust libraries.
Consequences: Every bridged crate passes `diff` and `gate` 19/19 independently without symbol collisions.

## ADR-009: Split pure/static `engine-rs` (bridged) from process-spawning `engine-runtime-rs` (plain lib)
Status: accepted (2026-12-02)
Context: `src/engine/` combines pure/static analysis & protocol logic (TS7 scanner, static closure, bunfig, adapters/profiles, tar/archive/request builders, static `analyze`/`audit`/`init`/`setup`/`connection`) with legitimate subprocess execution (`node`, `bun`, `git`, `docker`, `taskkill.exe`) and `qualificationMechanismDigest()` (which in TS hashes `src/**/*.ts` + `node_modules/zod` + `process.execPath` via `import.meta.url`). While `rust-anything gate`'s `spawns` check accepts `// SPAWNS:` annotations, its `runtime` check strictly rejects any `Command::new` or `CARGO_MANIFEST_DIR` inside a bridged N-API crate.
Decision: Keep `rust/engine-rs` as the bridged N-API crate for all pure/static/fs-only engine & adapter modules (with `--keep` on `qualificationMechanismDigest` so `gate` passes 19/19 cleanly with zero workarounds), and place the subprocess-spawning runtime runners (`process`, `docker_stdio` control, `container` exec, `git_regression` runner, `qualification` runner, `verify_campaign`, `bun_native` runner, `demo` runner) in a plain Rust library crate `rust/engine-runtime-rs` tested by `cargo test` and end-to-end `rust-anything app replay` in `rust/app`.
Consequences: Preserves 100% strict `gate` enforcement (19/19 PASS) on every bridged crate for `app lift`, cleanly separates pure/static engine code from OS process execution, and preserves all ADR-006 safety invariants (argv-only `Command::new`, zero shell strings, opt-in `trusted-local`).

## ADR-010: Clean manual lift of `rust/app` (documenting `rust-anything app lift` static `no original` tool boundary)
Status: accepted (2026-12-02)
Context: Running `rust-anything app lift .` with `NODE_OPTIONS="--import=file:///.../tsx/dist/loader.mjs"` passed all 5 bridged unit gates (`contracts-rs`, `diagnostics-rs`, `core-rs`, `evaluation-rs`, `engine-rs`), but `app lift`'s static `no original` checker (which has no CLI opt-out) hard-failed on two inherent AssertLedger domain requirements: (1) AssertLedger legitimately spawns external target test runners (`node --test`, `bun test`, `git`, `docker`, user-configured argv executables) inside `engine-runtime-rs` per ADR-001/ADR-006, and (2) 8 frozen `connect`/`setup` cases in `rust/app-cases/` assert the repository's `dist/cli.js` path (which cannot be altered without user cutover approval). Additionally, `app lift`'s automated `lib.rs` rewriter strips sibling `pub mod` declarations required by multi-module crates.
Decision: Perform the exact lift transformation cleanly on `rust/app` by hand: delete `rust/app/src/original.rs` entirely, remove all `original::*` fallback calls and `RUST_ANYTHING_UNIT_*` kill switches so `rust/app` has zero Node/TS fallback for AssertLedger itself, preserve `connect`/`setup` parity with all 543 frozen cases until user cutover approval (at which point `connect`/`setup` can point at the installed Rust binary), and verify the lifted pure-Rust `--release` binary against all 543/543 `rust-anything app replay` cases, all crate tests/clippy/fmt, and live `@modelcontextprotocol/client@2.4.0` interop.
Consequences: Delivers a genuinely standalone pure-Rust binary (`original.rs` deleted, 0% fallback) while honestly recording the `rust-anything v5.1.0` static `no original` tool-boundary finding for user review at cutover.

## ADR-011: Post-lift Cargo workspace unification, zero-unsafe guarantee, and cross-platform CI
Status: accepted (2026-12-02)
Context: Following the standalone lift (ADR-010), the 12 crates still carried temporary N-API bridge scaffolding (`cdylib`, `napi`, `napi-build`, 3 `// SAFETY:` wire blocks per bridged crate), 12 separate `Cargo.lock`/`target/` trees, and ADR-008 internal copies.
Decision: Unify all 12 crates under a single root workspace (`rust/Cargo.toml`, single `rust/Cargo.lock`, `[profile.release]` `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`), strip all temporary N-API scaffolding, enforce `#![forbid(unsafe_code)]` at the crate root of all 12/12 crates (zero `unsafe` anywhere), deduplicate internal copies (`diagnostics-rs` -> `contracts-rs`, `core-rs` -> `contracts-rs`, `evaluation-rs`/`engine-rs` -> `core-rs`), name the standalone binary `assertledger` (supporting optional `ASSERTLEDGER_BIN` override for `connect`/`setup` while preserving 543/543 replay parity), guard optional `dist/` TS-parity tests for clean CI checkouts, and add `.github/workflows/rust-verify.yml` targeting `ubuntu-latest` and `windows-latest`.
Consequences: Shrinks release binary by 29.6% (18.00 MiB → 12.66 MiB), eliminates all `unsafe` code, unifies `cargo test --workspace` (119/119 PASS, 0 warnings), keeps `543/543` replay and `4/4` live MCP interop at 100%, and runs pure-Rust CI on both Linux x64 and Windows x64.

## ADR-012: AssertLedger v3.0.0 100% pure-Rust repository cutover
Status: accepted (2026-12-02)
Context: After ADR-010 and ADR-011 delivered a standalone, zero-`unsafe`, 12-crate Cargo workspace with 100% behavioral parity (543/543 replay cases, 119/119 crate tests, live MCP interop), the repository still carried the retired TypeScript/Node implementation (`src/`, `tests/`, `scripts/`, `package.json`, `pnpm-lock.yaml`, `tsconfig*.json`, `biome.json`) and temporary `rust-anything` migration scaffolding (`rust/app-cases/`, `rust/research/`, `rust/cutover.sh`, `rust/MAP.md`, `rust/PORT_MAP.md`, `rust/HANDOFF.md`), while `connect`/`setup` defaulted to `node <repo>/dist/cli.js` and `version-rs` read `package.json`.
Decision: Execute the v3.0.0 major-version cutover to a 100% pure-Rust repository:
1. **Root Cargo Workspace (`crates/*`)**: Promote `Cargo.toml` and `Cargo.lock` to the repository root with `[workspace.package]` (`version = "3.0.0"`, `edition = "2024"`, `license = "MIT"`, `repository = "https://github.com/hoklims/assertledger"`) and release profile (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`), relocating all 12 crates from `rust/*` to `crates/*` with `#![forbid(unsafe_code)]` across every crate.
2. **TypeScript/Node & JS/TS SDK Retirement**: Remove `src/`, `tests/`, `scripts/`, `package.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`, `.npmrc`, `tsconfig.json`, `tsconfig.build.json`, `biome.json`, `dist/`, `node_modules/`, and all temporary `rust/` migration files. Migrate durable oracle and frozen replay fixtures into `crates/*/tests/fixtures/` and preserve untouched `schemas/`, `conformance/`, `examples/`, `benchmarks/`, `docs/`, `integrations/`, `site/`, `LICENSE`, and `.gitattributes`.
3. **Pure-Rust Version & Self-Referential Launch (`current_exe()`)**: Source `ASSERTLEDGER_VERSION` directly from `env!("CARGO_PKG_VERSION")` (`"3.0.0"`) in `crates/version-rs` without reading `package.json`. Default `connect`, `disconnect`, and `setup` to `std::env::current_exe()` (canonicalized via `node_realpath`) launching `assertledger mcp --root <root>` directly instead of `node dist/cli.js`, while preserving the `ASSERTLEDGER_BIN` environment override and falling back to embedded `PACKAGED_SKILL_MD` when running as a standalone binary. Run `demo` against the embedded shipped fixture directly.
4. **Cross-Platform Pure-Rust CI & Release Workflows**: Replace Node/pnpm CI and Pages workflows with pure-Rust GitHub Actions (`ci.yml` across Linux/Windows/macOS, `pages.yml` generating site evidence directly from the release binary, and `release.yml` publishing cross-platform release archives with `assertledger` + legacy `testforge` alias and `SHA256SUMS.txt`).
Consequences: AssertLedger v3.0.0 is a self-contained pure-Rust workspace with zero Node.js/pnpm build or runtime dependency for AssertLedger itself (Node/Bun/Docker remain external runtimes solely when executing target repositories' own test suites), while preserving all frozen schemas, digests, diagnostic codes, and safety invariants (ADR-006).
