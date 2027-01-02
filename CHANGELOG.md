# Changelog

## [3.20.0] - 2027-01-02

AssertLedger v3.20.0 expands native fail-closed verification to **6 official adapters**
(`node:test`, `bun:test`, `vitest`, `jest`, `cargo-test`, `pytest`) via additive schema `7.0.0`,
eliminates daily plumbing with `check --changed --neutral auto` and `--mode dev|release`, and adds
a reproducible public agent-bug showcase with a standalone Proof Explorer page:

- **Additive `v7.0.0` verification/manifest & `v5.0.0` repository-init schemas (`#200`)**:
  - Adds `verification-request.v7.json`, `evidence-manifest.v7.json`,
    `repository-init-config.v5.json`, `repository-init-lock.v5.json`, and
    `repository-init-result.v5.json` identically under `schemas/` and `crates/contracts/schemas/`
    for native `jest` and `pytest` adapters (67 embedded schemas total).
  - Keeps all 62 existing v1–v6 schemas and fixtures 100% byte-for-byte immutable and SHA-256
    locked.
- **Zero-friction daily proof loop (`#201`, `HOK-1434`)**:
  - Adds `--changed` and `--base <REF|auto>` to `assertledger check`, resolving `@{upstream}` or
    closest merge-base and auto-discovering changed regression test files.
  - Adds fail-closed `--neutral auto` disjoint-ancestor selection (`GIT_NEUTRAL_AUTO_NOT_FOUND`
    when no zero-overlap non-manifest ancestor exists).
  - Adds `--mode <release|dev>` (`requiredAttempts: 2` default vs `1` dev), clearly labeling dev
    manifests (`[DEV / 1 attempt — not release-sealed]`) while keeping `hook git --strict`
    enforced (`DEV_PROOF_NOT_RELEASE_SEALED`) and treating agent `Stop` hooks as advisory.
  - Updates `action.yml` to default `neutral` to `"auto"` on `pull_request` events and accept an
    optional `mode` input while preserving the security guard against unsandboxed PR comments.
- **Native fail-closed `jest` adapter with Docker container isolation (`#202`, `HOK-1403`)**:
  - Extends `js_guard` with `JsGuardProfile::Jest` (`@jest/globals` and safe `jest.*` helpers
    while blocking `jest.spyOn(expect, ...)`, `matcherResult`, and global assertion tampering).
  - Adds argv-only `jest_verify.rs` with frozen `node:assert` preload, proxy-safe CommonJS
    reporter, V8 stack-frame attribution, and live Docker `Container CI` E2E verification.
- **Native fail-closed `pytest` adapter with Docker container isolation (`#203`, `HOK-2069`)**:
  - Adds pure-Rust Python 3 integrity guard (`crates/engine-runtime/src/pytest_guard/`, zero new
    external crates) blocking symlinks, `.pyc`/`.so`/`.pth`/`.whl`, stdlib/`sitecustomize`/
    `conftest.py` hijacks, and forged assertions.
  - Adds hardened 2-process coordinator/plugin HMAC isolation (`PR_SET_DUMPABLE=0`, consume-and-
    unlink key, PEP 578 audit/monitoring capability revocation) and live Docker `Container CI` E2E
    verification (`python:3.13-slim` + `pytest==8.3.5`, zero leaked containers).
- **Reproducible public agent-bug showcase (`#204`)**:
  - Adds `examples/agent-bug-showcase/` with real sealed, replay-valid `manifest.json` proofs for
    `node-test`, `bun-test`, and `cargo-test` (contrasting `WEAK_ORACLE`, `PROCESS_CRASH`, and
    `VERIFIED`), plus schema v7 recipes for `pytest` and `jest`.
  - Publishes standalone interactive Proof Explorer `site/showcase.html` (emitted directly from the
    sealed `node-test` manifest) linked from `site/index.html`, `README.md`, and `README.fr.md`.

## [3.19.0] - 2027-01-01

AssertLedger v3.19.0 accelerates Docker container verification by 1.5–2×, supports file
additions/deletions/renames outside `--test` in `assertledger check`, renames the workspace crates
to `assertledger-*` with locked anti-panic lints, adds a verified Rattle two-attempt target credit
model, and refreshes core Rust dependencies:

- **Faster Docker container verification (`#197`, closes `#196`)**:
  - Wires `--container-transport` (`auto` / `stdio` / `cli`) with a pooled `DockerStdioControl`
    connection pool, hijacked `POST /containers/{id}/attach` (`101 UPGRADED`) + `start` + `wait`
    over pre-spawned `dial-stdio` streams, hardened HTTP/1.1 framing and pool deadlines, and
    parallelized `docker info` / `docker image inspect` startup.
  - Eliminates redundant host disk materialization for container adapters that do not read the
    host workspace via single-pass in-memory USTAR+PAX archives (`build_upload_archive_from_entries`)
    and a 32 MiB immutable upload cache with cancel-safe in-flight coalescing, using uncompressed
    tar for stdio uploads ≤ 2 MiB while preserving gzip for CLI and larger archives.
  - Measured 1.46×–1.97× faster end-to-end (51–58% lower `create → start`) with full OCI
    hardening, fail-closed `CONTAINER_STDIO_UNAVAILABLE` under `stdio`, and semantic manifest
    parity across `auto` / `stdio` / `cli`.
- **File topology changes outside `--test` in `assertledger check` (`#190`)**:
  - Builds the base snapshot from the intersection of the three Git worlds
    (`reference ∩ target ∩ neutral \ selected`) and carries added, deleted, and renamed files
    outside `--test` as per-world overlays with collision guards and saturating byte accounting.
  - Disables reuse of precomputed Cargo facts whenever a world overlay introduces a `.rs` file
    absent from the base snapshot, keeping auto-discovered Cargo targets and attribution roots
    exact per world.
- **Workspace renaming, deduplication, and anti-panic lint lock (`#195`)**:
  - Renames the 11 internal library crates from legacy `testforge-*` to `assertledger-*` across
    `Cargo.toml`, `crates/*`, and `Cargo.lock` with zero public contract or schema changes.
  - Deduplicates canonical/path/signing helpers onto `assertledger-core`, decomposes complex
    modules across all 12 crates, and locks `[workspace.lints.rust]` (`unsafe_code = "forbid"`)
    and `[workspace.lints.clippy]` anti-panic lints (`unwrap_used`, `expect_used`, `panic`,
    `indexing_slicing`, `string_slice`).
- **Rattle-verified two-attempt target credit model (`#178`)**:
  - Adds a standalone Rattle formal model (`experiments/rattle/`) and Rust integration test
    (`crates/core/tests/rattle_target_credit.rs`) checking all 1,024 ordered input combinations
    against `decide_evidence`, confirming that only the single doubly attributed assertion-failure
    combination earns target credit.
- **Rust dependency batch (`#198`, supersedes `#191`–`#194`)**:
  - Updates `indexmap` `2.14.2` → `2.15.0`, the `oxc_*` group `0.163.0` → `0.165.1`, `tokio`
    `1.54.2` → `1.55.1`, and `rmcp` `3.16.0` → `3.17.1` with zero production behavior changes.
- **CLI & docs polish**:
  - Updates the stale `assertledger check` help summary to reflect all four supported runners
    (`node:test`, `bun:test`, `vitest`, `cargo-test`).
  - Adds historical-context banners to `docs/roadmap.md` and `docs/project-intent.md` pointing
    to Linear `P-HOK-39` and GitHub issue `#62`.

## [3.18.0] - 2026-12-22

AssertLedger v3.18.0 makes the guided `verify` workflow usable with the strict gate, binds its proofs
to the commit they actually cover, and stops strict `Stop` hooks from blocking every answer while work
is in progress:

- **`verify --out .assertledger/last-manifest.json` now proves a commit (`head_binding.rs`)**:
  - The guided workflow recommends this command, but its manifests never named a commit, so
    `hook --strict` refused every one of them as `unbound`, whatever the user did.
  - Without uncommitted tracked changes, the campaign now runs on the content of `HEAD` exported from Git
    objects, with the same export and limits as `check`, and its REFERENCE provenance names that commit.
    Ignored files, untracked files, converted line endings, and concurrent edits cannot enter the proof.
  - **Behaviour change**: a campaign that relied on ignored files, such as build output, must now produce
    them itself or write its manifest elsewhere. Any other `--out` path is unaffected.
  - When the request does not see the whole commit and nothing else, it runs as declared and says why on
    stderr. A request that declares a commit `verify` could not establish is refused
    (`VERIFY_DECLARED_COMMIT_UNVERIFIED`).
- **A proof no longer invalidates itself (`git_regression.rs`, `unix_cli.rs`)**:
  - Rewriting or committing `.assertledger/last-manifest.json`, `.assertledger/report.html`, or
    `.assertledger/.hook-last-state.json` keeps the proof current. Any other tracked change, including
    lookalikes, renames, and submodule bumps hidden by `.gitmodules`, does not.
- **Strict `Stop` hooks gate evidence, not work in progress (`hook_cli.rs`)**:
  - **Behaviour change**: on an explicit `Stop` event, `claude-code`, `cursor`, and `codex` hooks still
    block missing, tampered, or unverified evidence, but only report intact evidence that is not current.
    Edits are uncommitted when a turn ends, so that check could not be satisfied. Every other event and
    `hook git --strict` are as strict as before.
- **Hardening**: a commit read from a manifest must be a full object id before it is passed to Git.

See [What makes a proof current](docs/client-connections.md#what-makes-a-proof-current).

## [3.17.0] - 2026-12-21

AssertLedger v3.17.0 completes Docker container isolation across all four native test adapters,
adds repeatable `--test` support in `assertledger check` with multi-worktree `pre-push` guidance,
hardens Windows `plug` handling (Git text-file symlinks and CRLF line endings), resolves Bun
monorepo framework detection in `doctor`/`init`, and upgrades the Oxc JS/TS AST guard to `0.163.0`:

- **Repeatable `--test` in `assertledger check` & multi-worktree `pre-push` guidance (#180)**:
  - `assertledger check` now accepts repeatable `--test <path>` flags to verify multiple candidate
    test files in a single campaign, while verifying per-file JS/TS test discovery across
    `node-test`, `vitest`, and `bun-test` so empty candidate files cannot be masked by sibling files.
  - Distinguishes explicit vs implicit runner inference in Git regression planning so Vitest
    `globals: true` baselines remain compatible with explicit `vitest` imports while explicit
    runner mismatches continue to fail closed.
  - Groups mutually exclusive `#[cfg(...)]` inline Rust test modules by their exact declaring host
    path so platform-conditional inline tests verify cleanly without filename-suffix ambiguity.
  - Improves `pre-push` hook diagnostics with explicit multi-worktree guidance when a linked
    worktree is dirty or out of sync.
- **Container isolation for `vitest` & `cargo-test` + live Docker CI (#171)**:
  - Extends fail-closed Docker container isolation to `vitest` and `cargo-test` alongside
    `node-test` and `bun-test`, adds turnkey container image recipes, and exercises live container
    execution in GitHub Actions Container CI.
- **Windows `plug` reliability & Bun monorepo `doctor`/`init` authority (#177, #176, closes #175)**:
  - Adds transactional pre-flight ancestor inspection (`WriteRollbackJournal`) and support for
    Windows Git text-file skill symlinks (when `core.symlinks = false`) so `plug --write` never
    leaves partial writes on conflict.
  - Tolerates Windows CRLF line endings on non-executable managed text files during `plug` /
    `plug verify` while preserving lockfile digest compatibility.
  - Adds authoritative Bun monorepo framework resolution (`FRAMEWORK_RESOLVED_BY_ROOT_AUTHORITY`)
    in `doctor`/`init` when a root Bun workspace also contains secondary test runners in catalogs
    or helper scripts, staying fail-closed on genuinely ambiguous or polyglot repos.
- **Core evidence-domain test hardening & dependency upgrades (#179, #181, #187)**:
  - Expands `core-rs` evidence-domain regression tests beyond the finite Rattle model.
  - Migrates the `js_guard` Oxc AST/semantic analyzer to `oxc_* 0.163.0` (`PropertyKey::is_computed()`,
    `ArrayPatternElement`, `ObjectPropertyKind::MethodProperty` / `AstKind::ObjectMethodProperty`)
    with full fail-closed anti-forgery parity, groups `oxc_*` updates in Dependabot, and refreshes
    Rust (`serde`, `tokio`, `rmcp`, etc.) and GitHub Actions dependencies.

## [3.16.0] - 2026-12-12

AssertLedger v3.16.0 delivers major Cargo verification speedups (up to 9× faster on multi-crate
Rust workspaces), fixes real-world Rust assertion-macro shadow false positives, adds Oxc AST
guarding for Vitest, scopes Cargo workspace builds & `.gitignore` handling, and introduces
`bun-test` container isolation:

- **Persistent Cargo dependency cache pool & fast independent workspace materialization (`verify.rs`, `cargo_verify.rs`)**:
  - Adds a lockfile-keyed persistent Cargo target slot pool (`%LOCALAPPDATA%\AssertLedger\cargo-cache`
    on Windows, `$XDG_CACHE_HOME/assertledger/cargo-cache` / `~/.cache/assertledger/cargo-cache`
    on Unix; overridable via `ASSERTLEDGER_CARGO_CACHE_DIR` or disabled via `ASSERTLEDGER_CARGO_CACHE=0`),
    guarded by OS-kernel-held exclusive file locks (`File::try_lock`) with automatic fail-closed
    workspace-member purging (`cargo clean -p <ws_pkg>`, forwarding `--release`/`--profile`/`--target`/
    `CARGO_BUILD_TARGET`) before every observation and automatic fallback whenever `Cargo.lock` is
    missing, `.cargo/config*` or `--config` is present, or any overlay mutates Cargo manifests,
    lockfiles, build scripts, or `.cargo/config*`.
  - Materializes independent, writable run workspaces via in-memory snapshot buffers written in
    parallel (`std::fs::write`), slashing Windows workspace prep overhead while never sharing
    inodes with the frozen campaign snapshot.
  - Precomputes `PreRunCargoWorkspaceFacts` (`cargo metadata` + `cargo tree`) once per campaign
    when overlays do not mutate Cargo build inputs.
- **Rust `cargo-test` shadow-scanner false positive fixes (`cargo_verify.rs`)**:
  - Allows standard qualified stdlib/core type casts (`expr as std::sync::Arc<...>`,
    `ptr as core::ffi::c_void`) while keeping `extern crate evil as std;`, `use evil as std;`,
    and reserved assertion-macro aliases strictly blocked.
  - Scopes workspace assertion-macro shadow scanning to the targeted package(s) and their local
    workspace dependency closure when Cargo metadata resolves `-p <pkg>` (automatically falling
    back to a full-workspace scan whenever a scoped file uses `#[path = ...]` or `include!(...)`).
- **Previously merged on `main` since `v3.15.2`**:
  - **Vitest Oxc AST + semantic guard** (#166): replaces lexical scanning with Oxc AST + semantic
    analysis.
  - **Scoped Cargo workspace builds & `.gitignore` support** (#169): scopes `assertledger check`
    to owning workspace packages and respects `.gitignore`, `.git/info/exclude`, and
    `.assertledgerignore` in `audit`/`analyze`/`init`.
  - **`bun-test` container isolation & `doctor --container`** (#170): adds fail-closed container
    isolation for `bun-test` plus operator env defaults.

## [3.15.2] - 2026-12-07

AssertLedger v3.15.2 resolves the two remaining real-world false negatives reported on
[#162](https://github.com/hoklims/assertledger/issues/162) when running `cargo-test` on a
subdirectory crate and `vitest` on large TypeScript codebases:

- **Cargo `--manifest-path` subdirectory attribution (`cargo_verify.rs`)**:
  - Extracts the workspace-relative manifest directory from `--manifest-path <dir>/Cargo.toml` or
    `--manifest-path=<dir>/Cargo.toml` in `adapter.extraArgs` (rejecting traversal/out-of-workspace
    paths).
  - Matches libtest panic headers relative to the manifest directory (e.g.
    `src\__assertledger_inline_cand_avatar.rs`) against repository-root candidate paths
    (`core/src/__assertledger_inline_cand_avatar.rs`) and locks Windows/Unix backtrace validation
    strictly to the matched candidate path.
- **Vitest workspace anti-shadowing false positives (`vitest_verify.rs`)**:
  - Exempts local `window` and `self` binding declaration targets
    (`(window: DayWindow) => ...`, `function f(window: T)`, pure-constant literal `const window = { ... }`,
    and braced `for (const window of ...) { ... }`) while keeping value-position escapes strictly
    blocked, plus support for TypeScript property declarations (`window?: DayWindow;`), optional
    chaining (`window?.location`), and non-escaping nullish/boolean checks (`!window`, `window === undefined`).
  - Allows validated non-assertion `vi` helpers across workspace files: `vi.mocked(...)`,
    `vi.isFakeTimers()`, `vi.isMockFunction(...)`, `vi.unstubAllGlobals()`, `vi.unstubAllEnvs()`,
    `vi.stubEnv(...)`, `vi.stubGlobal('<safe-global>', ...)`, `vi.mock('<non-assertion-module>', ...)`,
    `vi.spyOn(<target>, '<safe-prop>')`, and inline TypeScript `import { type Mock } from 'vitest'`,
    while keeping all assertion/error/loader/computed/return-value-escape tampering attempts
    fail-closed.

## [3.15.1] - 2026-12-06

AssertLedger v3.15.1 fixes a real-world Rust workspace false positive caught while dogfooding
`v3.15.0` on AssertLedger's own 12-crate workspace and adds interactive progress feedback during
long campaigns:

- **Allow legitimate `mod core;` submodules in Rust workspaces (`cargo_verify.rs`)**:
  - Previously, any non-candidate workspace file declaring `mod core;` triggered `macroShadowed=true`,
    causing genuine `ASSERTION_FAILURE` outcomes to be rejected as `PROCESS_CRASH`.
  - Workspace `mod core;` / `pub mod core;` declarations are now permitted when `core.rs` /
    `core/mod.rs` is clean, while still rejecting `mod std`, candidate `mod core`,
    `#[path = "..."] mod core;`, `#[macro_use]`, `include!`, and `pub use ...::*;` glob re-exports
    inside `core` modules.
- **Interactive campaign progress on `stderr` (`verify.rs`)**:
  - When `stderr` is attached to a terminal, `assertledger check` and `assertledger verify` now emit
    a concise 1-line progress update as each world/candidate run finishes (leaving `stdout` and
    non-interactive `--json` pipelines completely untouched).

## [3.15.0] - 2026-12-06

AssertLedger v3.15.0 fixes real-world Vitest + pnpm false negatives, adds native support for inline
Rust `#[cfg(test)]` tests in `assertledger check`, lowers default Cargo concurrency to prevent CPU/RAM
oversubscription, and surfaces actionable crash/compile diagnostics across manifests and `check`
errors (closing [#162](https://github.com/hoklims/assertledger/issues/162)):

- **Vitest 3.x + pnpm monorepo & Windows reliability (`vitest_verify.rs`)**:
  - Mounts the repository's `node_modules` directory into each temporary Vitest execution workspace via
    an RAII symlink (or unprivileged NTFS junction on Windows) — resolving direct and parent pnpm
    monorepo roots without copying `node_modules` or needing `includeDependencies: true`.
  - Added V8 `err.stack` user-frame fallback (strictly stripping `err.message` first to prevent message
    spoofing) when Vitest 3.x+ `TestCase.result().errors` omits `err.stacks`.
  - Strips Windows verbatim path prefixes (`\\?\` / `//?/`) in `normalize_path_key` so candidate paths
    always match canonical workspace paths on Windows.
- **Inline Rust `#[cfg(test)]` tests in `assertledger check` (`git_regression.rs`, `engine_cli/check.rs`)**:
  - `assertledger check` now supports idiomatic Rust unit tests living inside existing `src/*.rs` files
    (`src/lib.rs`, `src/main.rs`, `src/foo.rs`, `src/foo/mod.rs`) with top-level
    `#[cfg(test)] mod <name> { ... }` blocks, extracting the inline test module cleanly into a
    dedicated child candidate module (`__assertledger_inline_cand.rs`) while keeping each Git world's
    production code intact.
  - Auto-discovery now falls back to changed `src/*.rs` files containing inline `#[cfg(test)]` tests
    and unchanged `src/*.rs` baseline test files when no `tests/*.rs` directory is present.
- **Safer Cargo defaults & `--timeout-ms` (`verify.rs`, `git_regression.rs`, `cargo_verify.rs`, `engine_cli/check.rs`)**:
  - `cargo-test` campaigns now default to concurrency `1` so parallel `rustc` builds do not
    oversubscribe RAM/CPU (override via `ASSERTLEDGER_CONCURRENCY=<N>`).
  - Bumped default `cargo-test` `check` timeout from 60s to 120s and added `--timeout-ms <ms>`
    (`1000..=600000`) to `assertledger check`.
  - Added automatic retry on transient Windows MSVC `link.exe` `LNK1104` file locks during sequential
    `cargo test` attempts.
  - Documented `--manifest-path` via `adapter.extraArgs` and outer-harness Cargo process caveat in
    `verify --help` / `check --help`.
- **Actionable crash, compile, and control diagnostics (`verify.rs`, `cargo_verify.rs`, `vitest_verify.rs`, `git_regression.rs`)**:
  - `cargo-test` and `vitest` now attach concise 1-line diagnostics on `COMPILE_FAILURE`,
    `PROCESS_CRASH`, `COLLECTION_FAILURE`, `TIMEOUT`, and unattributed candidate failures.
  - Sealed manifests mirror up to 6 bounded diagnostics into `limitations` (schema-safe for v1–v6),
    and `GIT_BASE_TESTS_NOT_DISCOVERED` now includes the failing control world, outcome, and
    diagnostic hint.

## [3.14.0] - 2026-12-06

AssertLedger v3.14.0 streamlines the nominal path to a first real regression proof in one command,
brings PR-native `check` verification and sticky verdict comments to the official GitHub Action,
and modularizes the largest internal CLI and harness modules without changing any public contract:

- **1-command `assertledger check` auto-discovery, safe `--overwrite`, and automatic proof sync (`git_regression.rs`, `engine_cli/check.rs`)**:
  - `--test` is now optional: when omitted, `assertledger check` runs argv-only `git diff --name-only --diff-filter=AM -z <before> <after> --` and auto-selects the single changed regression test file (`.test.*` / `.spec.*` / `tests/*.rs`), failing closed with `GIT_REGRESSION_TEST_AMBIGUOUS` listing all candidates if more than one changed.
  - When `--base-test` is omitted and no `assertledger.config.json` exists yet, `check` safely auto-selects the nearest sibling test files in the same ecosystem so fresh repositories work out of the box.
  - Added `--overwrite` to safely replace a previous managed AssertLedger output directory (refusing symlinks, subdirectories, or unrecognized files fail-closed with `GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED`).
  - Verified `check` runs automatically mirror the sealed manifest atomically (symlink-safe) to `.assertledger/last-manifest.json` so `assertledger status` and `hook --strict` immediately see the fresh `HEAD`-bound proof.
- **PR-first GitHub Action (`action.yml`, `examples/github-actions/assertledger-pr-check.yml`)**:
  - Added native `command: check` support to `action.yml` with PR base/head SHA defaults, optional `test` / `base-test` auto-discovery, `container-image`, `overwrite`, and opt-in `comment-on-pr: "true"` (creates/updates a single sticky `<!-- assertledger-pr-verdict -->` PR comment authored by `github-actions[bot]`).
  - Added a ready-to-copy workflow template in `examples/github-actions/assertledger-pr-check.yml` and updated `README.md` / `README.fr.md`.
- **Internal modularization (`crates/engine-rs/src/plug/`, `crates/app/src/units/engine_cli/`)**:
  - Split `crates/engine-rs/src/plug.rs` (2,832 lines) into `plug/{mod.rs, git_config.rs, gate.rs}` with 100% preserved public exports and zero-shell boundary.
  - Split `crates/app/src/units/engine_cli.rs` (8,282 lines) into `engine_cli/{mod.rs, check.rs, client_setup.rs, render.rs, usage.rs, tests.rs}` with zero behavioral regressions.

## [3.13.0] - 2026-12-06

AssertLedger v3.13.0 hardens real-world reliability, Label honesty, and developer ergonomics based on
production field feedback across Rust/Windows workspaces and large pnpm/Vite+/Vitest monorepos:

- **Claude Code / Cursor `Stop` hook anti-loop hardening (`hook_cli.rs`, `brief.rs`)**:
  - Honors `stop_hook_active: true` by exiting `0` silently so a Stop hook can never trigger an infinite turn loop.
  - Stops emitting `hookSpecificOutput.additionalContext` on advisory `Stop` hooks, stays silent when a `Stop` hook sees a verified proof (`status == Ok`), and deduplicates unchanged hook state via `.assertledger/.hook-last-state.json` (symlink-safe).
  - Removed `--allow-unsafe-execution` / `demo` nudges from missing-manifest and plug brief summaries.
- **Custom Git `core.hooksPath` & Git worktree support (`plug.rs`, `plug_cli.rs`, `unix_cli.rs`)**:
  - Pure-Rust Git resolution supports both standard `.git/` directories and Git worktrees (`.git` `gitdir:` files) and parses `[core] hooksPath` (e.g. Husky, `.vite-hooks/_`) without spawning shells or following symlinks.
  - Never installs a dead `.git/hooks/pre-push` when `core.hooksPath` is customized or in a Git worktree; prints the exact chaining command instead.
  - `status` refuses to claim `5/5` (`labeled: true`) in a Git repository when Git `pre-push` gating is inactive, exposing `gitBlockingGateActive`, `aiBlockingGateActive`, `customGitHooksPath`, `gitWorktree`, and `gateWarning`.
- **Honest Label metadata & proof freshness (`unix_cli.rs`, `plug.rs`)**:
  - Surfaces proof scope (`selectedCandidates / totalTestFiles`), adapter provenance (`official` vs `[custom]` `testforge-command`), isolation level (`container` vs `trusted-local`), and freshness against current Git `HEAD` (`proofStale` / `proofSummary`) in both human and `--json` output.
- **`verify --out <path>`, explicit `testforge-command` diagnostics, `omittedLinks`, and subcommand `--help` (`engine_cli.rs`, `core_cli.rs`, `verify.rs`, `usage.rs`)**:
  - Added `--out <path>` / `--out=<path>` to `assertledger verify` writing UTF-8 JSON without BOM (refusing symlinks), eliminating Windows PowerShell redirection BOM/encoding corruption.
  - `testforge-command` `INFRA_ERROR` diagnostics now report the exact violated protocol rule plus a bounded single-line `stderr` excerpt, and `assertledger verify --help` documents the full `testforge-command` v1.0.0 contract.
  - Fails closed with the exact offending symlink path (`UNSUPPORTED_REPOSITORY_SYMLINK: <path>`) instead of silently omitting symlinks from frozen snapshots.
  - Added dedicated `--help` output for `import-witness`, `qualify`, `qualification-plan`, `qualification-replay`, and `qualification-ci`.
- **Campaign speed, Bun semver, and monorepo scanner accuracy (`cargo_verify.rs`, `verify.rs`, `bun_native.rs`, `scan.rs`, `plug.rs`)**:
  - Per-`(world, candidate)` isolated `CARGO_TARGET_DIR` keyed by `sha256(Cargo.lock + rustc -Vv)` with `CARGO_INCREMENTAL=0` reuses compiled artifacts across repeated attempts while keeping every world and candidate 100% isolated.
  - Relaxed `bun_native` version check to accept compatible Bun `>= 1.0.0` releases instead of rejecting everything except one exact revision.
  - Per-extension framework sampling (`MAX_CONTENT_SAMPLE_PER_EXT`) ensures nested `pytest` suites (e.g. `tools/*`) are detected in 1,000+ test TS monorepos, and tightened Gradle/Maven JUnit detection to avoid comment false positives.
  - Expanded Antigravity auto-detection in `detect_harnesses` to recognize `.agent` alongside `.gemini` and `.antigravity`.

## [3.12.0] - 2026-12-05

AssertLedger v3.12.0 adds first-class fail-closed **`cargo-test`** (Rust) and **`vitest`** (TS/JS)
verification adapters on additive schema `6.0.0`, Cargo/Vitest support in `check`, `doctor`, and
`init`, and standalone proof-engine + custom-runner (`testforge-command`, e.g. Luau) guidance:

- **Additive `v6.0.0` verification & manifest contracts + `v4.0.0` init contracts (`contracts-rs`, `core-rs`, `sdk-rs`, `proof-explorer.html`)**:
  - Added `verification-request.v6.json`, `evidence-manifest.v6.json`, `repository-init-config.v4.json`,
    `repository-init-lock.v4.json`, and `repository-init-result.v4.json` (all 57 v1–v5 schemas remain
    byte-for-byte immutable and SHA-256 locked; 62 embedded schemas / 58 CLI schema names total).
  - Exposed `verification-request-v6`, `evidence-manifest-v6`, and `repository-init-*-v4` via `assertledger schema` and SDK `SchemaName`.
- **Native fail-closed `cargo-test` adapter (`cargo_verify.rs`, `verify.rs`, `git_regression.rs`)**:
  - Argv-only `cargo test --no-fail-fast` execution with isolated per-run `CARGO_TARGET_DIR`
    (zero repo `target/` mutation, no Windows `LNK1104` linker lock races, parallel-safe).
  - Classifies compilation failures as `COMPILE_FAILURE`, runtime panics (`unwrap()`, out-of-bounds,
    `todo!()`, arithmetic overflow) as `PROCESS_CRASH` (unattributed), and attributes only genuine
    Rust assertion failures (`assert!`, `assert_eq!`, `assert_ne!`) in candidate test functions.
- **Native fail-closed `vitest` adapter (`vitest_verify.rs`, `verify.rs`, `git_regression.rs`)**:
  - Shell-free `vitest run --reporter=json --outputFile=...` execution (direct `node <repo>/node_modules/vitest/vitest.mjs`
    resolution across Windows/macOS/Linux with zero `.cmd` shims).
  - Classifies syntax/transform errors as `COMPILE_FAILURE`, `unhandledErrors` as `COLLECTION_FAILURE`,
    runtime/generic `Error` throws as `PROCESS_CRASH`, and attributes only genuine `AssertionError` /
    `ERR_ASSERTION` failures in candidate files.
- **CLI & dogfooding polish (`engine_cli.rs`, `plug_cli.rs`, `brief.rs`, `.gitignore`, docs)**:
  - `assertledger check` auto-detects `.rs` (`cargo-test`) and `vitest` imports alongside `node:test` and `bun:test`.
  - `assertledger doctor` and `init` natively recognize Cargo workspaces (`Cargo.toml` / `Cargo.lock` -> `cargo-test`)
    and Vitest repositories (`vitest`), and include `cargo` in `--package-manager` hints.
  - Localized `assertledger install --dry-run` / `uninstall --dry-run` previews to reference `install`/`uninstall`.
  - Added `.assertledger/` to `.gitignore` and documented Standalone Proof Engine usage (zero hooks /
    zero quality-gate duplication) plus a `testforge-command` custom-runner recipe (e.g. Luau).

## [3.11.0] - 2026-12-05

AssertLedger v3.11.0 delivers first-class cross-platform **`bun-test`** execution on Windows,
macOS, and Linux, actionable `INFRA_ERROR` diagnostics, and major monorepo ergonomic and speed
improvements from real-world Windows/Bun field testing:

- **Cross-platform `bun-test` adapter in `assertledger verify` (`bun_verify.rs`, `verify.rs`)**:
  - Implemented native `bun-test` execution using controlled run-scoped preload + HMAC-SHA256
    signed event log + Bun native JUnit XML cross-checking (zero Unix-only `fd 3`/`fd 4` pipes,
    works across Bun versions on Windows, macOS, and Linux).
  - Surfaces explicit `[INFRA_ERROR diagnostic]` causes on `stderr` (spawn failures, missing
    reports, unsupported adapters) while keeping `stdout` 100% pure replayable JSON.
- **Upgraded `assertledger check` (`git_regression.rs`, `engine_cli.rs`)**:
  - Added `.ts`/`.mts`/`.cts` and `bun:test` auto-detection alongside `node:test`.
  - Validates test extensions and isolation conflicts during `--dry-run` (fail-fast).
  - Emits structured JSON error payloads (`reasonCode`, `explanation`, `nextAction`) when `--json`
    is passed.
  - Ranks auto-detected `baseTestFiles` by directory/package proximity (capped at 5 nearest with an
    explicit `baseTestSelectionNote`) instead of pulling 500+ monorepo tests into a single check.
- **Fast, aligned `assertledger doctor --runtime` (`runtime_doctor.rs`, `engine_cli.rs`)**:
  - Reuses static `doctor` configuration inspection and configured excludes (eliminating multi-minute
    full-monorepo scans and contradictions with static `doctor --json`), fails fast when
    unauthorized or uninitialized with exact reason details, and runs live Bun runtime probes on
    `bun:test` repositories.
- **Structured `audit` and full v4/v5 schema exposure**:
  - `audit --emit-verification-request` now emits a structured JSON error (`INIT_REQUIRED` /
    `auditReasonCodes`) on `stderr` instead of exiting silently.
  - Exposed `verification-request-v4`, `verification-request-v5`, `evidence-manifest-v4`, and
    `evidence-manifest-v5` in `assertledger schema` and SDK `SchemaName` (53 schemas total).
- **Monorepo performance (`engine.rs`, `verify.rs`)**:
  - Added subpath matching in `repository.exclude` (e.g. `rust/target`, `packages/heavy`).
  - Auto-excludes heavy build/cache directories (`.assertledger`, `target`, `.venv`, `.pytest_cache`,
    `__pycache__`, `.mypy_cache`, `.ruff_cache`, `.tox`) in `verify` unless explicitly referenced,
    and fixed ancestor directory traversal for v5 `repository.include`.

## [3.10.1] - 2026-12-05

AssertLedger v3.10.1 fixes `assertledger install` / `plug` on multi-agent repositories where
`.claude/skills`, `.cursor/skills`, or `.github/prompts` is a symlink or Windows NTFS junction
(commonly pointing to `.agents/skills` or a shared skills directory):

- **Safe symlink/junction handling for harness skill mirrors (`plug.rs`, `plug_cli.rs`, `start_cli.rs`)**:
  - Preserves symlinked/junctioned harness skill directories untouched via `SKIP_EXISTING` without
    ever writing through a symlink or aborting the rest of `assertledger install` (portable skill
    `.agents/skills/assertledger/SKILL.md`, read-only MCP configs, and hooks still install cleanly).
  - Scoped Git `pre-push` hook skip notices strictly to `kind == "git-pre-push-hook"` so skipped
    symlinked skill mirrors never trigger a misleading Git hook warning.

## [3.10.0] - 2026-12-04

AssertLedger v3.10.0 introduces the zero-friction **`assertledger install` → `/assertledger start`**
workflow using modern 2026 unified Agent Skills & slash-command standards across every major AI
coding assistant:

- **First-class `assertledger install` and `assertledger uninstall` (`plug_cli.rs`)**:
  - `assertledger install` applies repository integrations immediately by default (`--dry-run` to
    preview, `--all` for all assistants, `--gate` for blocking verification hooks) and points the
    user directly to `/assertledger start` inside their native AI assistant.
  - `assertledger uninstall` cleanly removes unmodified AssertLedger-managed artifacts verified by
    `.assertledger/plug.lock.json` SHA-256 digests, never deleting user-modified files.
  - Legacy `assertledger plug` / `unplug` remain 100% backward-compatible (dry-run by default).
- **Native 2026 `/assertledger` slash-command skills & prompts (`plug.rs`)**:
  - `.agents/skills/assertledger/SKILL.md` (portable Open Agent Skills standard: Antigravity
    `/assertledger`, Codex `$assertledger`, OpenCode, Windsurf).
  - `.claude/skills/assertledger/SKILL.md` (Claude Code unified slash-command skill:
    `/assertledger start|status|gate` with `$ARGUMENTS` and `argument-hint`).
  - `.cursor/skills/assertledger/SKILL.md` (Cursor 2.4+ unified slash-command skill:
    `/assertledger start`).
  - `.github/prompts/assertledger.prompt.md` (VS Code / GitHub Copilot Chat prompt file with
    `agent: "agent"`).
  - The guided `/assertledger start` runbook runs `assertledger status --json`, targets ONE fast
    cryptographic proof (without running slow monorepo-wide CI gates), replays offline, and asks
    once in chat before enabling `assertledger install --gate` for a **5/5 AssertLedger Label**.

## [3.9.0] - 2026-12-04

AssertLedger v3.9.0 redesigns the onboarding & verification workflow around the **Unix philosophy**
— small, composable, single-purpose primitives instead of spawning fragile vendor AI CLIs:

- **Three new composable Unix primitives (`unix_cli.rs`)**:
  - `assertledger status [repo] [--tone human|dev] [--json] [--lang fr|en]`: instant read-only
    **AssertLedger Label (X/5)** status with strict Unix exit codes (`0` = 5/5 labeled, `1` = not
    labeled yet, `2` = invalid/tampered proof or conflict).
  - `assertledger prompt [repo] [--focus proof|hygiene|all] [--copy] [--json] [--lang fr|en]`:
    emits a short, surgical prompt targeting **one fast cryptographic proof** (instead of running
    monorepo-wide CI gates) cleanly on `stdout` so you can pipe it anywhere (`assertledger prompt |
    clip`, `assertledger prompt | pbcopy`, `assertledger prompt | codex exec -`, `assertledger
    prompt | claude -p`).
  - `assertledger watch [repo] [--interval MS] [--timeout SECS] [--once] [--json] [--lang fr|en]`:
    passive live observer that tracks test-hygiene updates while your AI assistant works in its own
    native IDE/terminal, then automatically replays and verifies `.assertledger/last-manifest.json`
    the moment it lands.
- **Slimmed `assertledger start` + zero AI subprocess surface**:
  - Removed all vendor AI CLI spawning (`ai_runner.rs`, JSONL parsers, `--provider`, and Windows
    Codex sandbox workarounds). `start` is now a clean Unix composition facade (`status` ->
    `prompt` + clipboard/pipe handoff -> passive `watch` -> multi-provider `plug --write --gate`).
- **Resilient `audit` / `init` walker (`engine-rs/src/engine.rs`)**:
  - Gracefully skips `PermissionDenied` on ephemeral tool-cache directories (`.pytest_cache`,
    `__pycache__`, `.mypy_cache`, `.ruff_cache`, `.tox`, `.venv`, `.assertledger`) while preserving
    all portable audit-v2 exclusion contracts intact.

## [3.8.2] - 2026-12-04

AssertLedger v3.8.2 diagnoses OpenAI Codex CLI Windows sandbox infrastructure failures cleanly and
offers explicit, fail-closed recovery right inside `assertledger start`:

- **Windows Codex sandbox diagnostics & opt-in recovery (`ai_runner.rs`, `start_cli.rs`)**:
  - Passes canonical OS-cased repository paths (with Windows verbatim `\\?\` prefixes stripped) to
    `codex exec --cd` to prevent split-root casing mismatches on Windows.
  - Always captures bounded stderr diagnostics and distinguishes attempted commands from actually
    completed commands so blocked test/proof commands (`exit_code: -1`, `helper_unknown_error: setup
    refresh had errors`, `split writable root sets`, `0xC0000142`) are never miscounted as progress.
  - Displays a clear French/English root-cause diagnosis plus the permanent Codex repair command
    (`winget upgrade OpenAI.Codex` / folder ownership + `codex sandbox setup --elevated --current-user`).
  - Offers `[1] Relaunch Codex in local non-sandboxed mode (UNSANDBOXED)` with safe default `[2]`
    (editor mode) on bare Enter and an explicit `[o/N]` / `[y/N]` confirmation before running
    `--sandbox danger-full-access`. Never passes `--dangerously-bypass-approvals-and-sandbox`.

## [3.8.1] - 2026-12-04

AssertLedger v3.8.1 eliminates dead ends in the interactive `assertledger start` AI wizard and
improves live progress readability on Windows:

- **Guided recovery menu instead of dead ends (`start_cli.rs`)**:
  - When an automatic provider pass finishes without producing a verified proof (for example when a
    local CLI sandbox blocks terminal startup), AssertLedger no longer prints a misleading green
    checkmark or drops the user back to the shell.
  - Displays the full untruncated assistant message explaining the block and immediately offers a
    clear recovery menu: `[1]` switch to editor mode (copy prompt to clipboard & verify right
    here), `[2]` try another subscription provider, `[3]` configure/review Label maintenance hooks
    & assistants right now, or `[0]` finish for now.
- **Readable live command progress (`ai_runner.rs`)**:
  - Unwraps noisy shell wrappers (`pwsh.exe -Command "..."`, `bash -lc "..."`) before displaying
    and classifying live test/proof commands, and surfaces non-zero command failures explicitly.

## [3.8.0] - 2026-12-04

AssertLedger v3.8.0 turns `assertledger start` into a complete end-to-end guided wizard from
initial checkup to automated **AssertLedger Label (5/5)** maintenance:

- **Subscription AI provider launcher & live progress tracking (`ai_runner.rs`)**:
  - Interactive `assertledger start` now asks which AI subscription provider you use (**Codex**,
    **Claude Code**, **Antigravity**, **Cursor**, or **Gemini CLI**), detects installed CLIs on
    `PATH` in pure Rust, and saves your preferred provider in `preferences.json`.
  - When a CLI is available (`codex`, `claude`, `agy`, `cursor-agent`, `gemini`), AssertLedger
    launches the tailored coverage & verification prompt directly (argv-only, no shell, sandboxed
    `workspace-write` for Codex) and streams real-time progress (edited files, test runs, proof
    commands, elapsed time).
  - For editor-based providers (such as Antigravity IDE or Cursor IDE), AssertLedger copies the
    tailored prompt to your clipboard, displays a clean copy box, and waits for Enter to verify.
  - Immediately after the pass, AssertLedger shows a before/after hygiene & test-count summary and
    cryptographically verifies `.assertledger/last-manifest.json` (or `preuve.json`) before awarding
    the **AssertLedger Label** (zero fake labels).
- **Transparent multi-provider Label maintenance setup (`plug_repository_for_harnesses`)**:
  - Once verified (or when installing early), `start` asks if you want to maintain the Label over
    time, explains every artifact that will be configured (portable skill, read-only MCP, automatic
    hooks with `--strict` gate, 100% reversible), lets you select any combination of providers
    (`Codex`, `Claude Code`, `Antigravity`, `Cursor`, `VS Code`, `Git`), applies the setup
    atomically while preserving any existing user-owned Git `pre-push` hook, and confirms once
    automated protection is active.
- **New `start` CLI flags**: `--provider <name>` and `--no-prompt`.

## [3.7.0] - 2026-12-04

AssertLedger v3.7.0 introduces a guided human-friendly `start` experience toward the
**AssertLedger Label (5/5)**, read-only static test-hygiene inspection, persistent tone &
language preferences, and fixes `--help` across `check` and engine subcommands:

- **Human-friendly mode (`--tone human|dev`) & one-time saved preferences (`prefs`)**:
  - First interactive TTY run of `assertledger start` asks once for your preferred display style
    (`human` plain language vs. `dev` technical dashboard) and language (`fr` / `en`), saving the
    choice atomically in a symlink-safe user preferences file (`%LOCALAPPDATA%\AssertLedger\preferences.json`
    on Windows, `$XDG_CONFIG_HOME/assertledger/preferences.json` or `~/.config/assertledger/preferences.json`
    on Unix; overridable via `ASSERTLEDGER_CONFIG_DIR`).
  - Interactive `doctor` and `demo` sessions automatically respect the saved language, while
    non-TTY scripts, CI environments, and `--json` stay 100% deterministic and never prompt.
- **Read-only static test-hygiene audit (`engine-rs::scan`)**:
  - Bounded, zero-execution static inspection across JS/TS, Python, Rust, and Go test files spots
    skipped/disabled tests (`test.skip`, `@pytest.mark.skip`, `#[ignore]`, `t.Skip`), trivial
    assertions (`expect(true).toBe(true)`, `assert True`, `assert!(true)`), and assertion-less test
    files, surfacing concrete `file:line` examples in `start` and `start --json` (`step1Doctor.testHygiene`).
- **Proactive interactive progression to the 5/5 AssertLedger Label (`start`)**:
  - On interactive terminals, `start` proactively offers to update outdated local config, install
    AssertLedger on the repository (assistants + non-destructive hooks) with live score updates and
    a tailored copy-paste AI assistant prompt referencing real findings, and promote verified `4/5`
    repositories to `5/5` (`--gate`) once a real proof passes.
- **Subcommand `--help` / `-h` bugfix**:
  - `assertledger check --help` (and `-h`) now prints dedicated usage & examples and exits `0`
    instead of printing `Refusing trusted-local execution without --allow-unsafe-execution.`.
  - Added dedicated `--help` / `-h` support to `doctor`, `init`, `demo`, `verify`, `replay`, and
    all engine/core subcommands.

## [3.6.1] - 2026-12-04

AssertLedger v3.6.1 eliminates dead ends after `assertledger doctor` diagnostics and interactive
configuration updates:

- **Guided post-update & ready next steps (`doctor`)**:
  - Immediately after accepting an interactive update (`[OK] Configuration mise a jour`), `doctor`
    now displays a concise summary of what is configured (framework, package manager, base test
    file count) followed by tailored, copy-pasteable next steps (`start --write` if assistants are
    not plugged yet or `start` if already wired, `doctor --runtime --allow-unsafe-execution`, and
    the ready-to-paste AI assistant prompt).
  - When `doctor` is already ready (`UNCHANGED` / `WOULD_CREATE`), human mode now shows the same
    guided next steps (preserving any `--framework`/`--package-manager` flags on `init` if config
    has not been written yet) instead of dead-ending on `assertledger audit . --json`.
- **Consistent FR/EN localization in `doctor` human mode**:
  - Passing `--lang fr` now localizes `doctor` labels, translated causes, configuration diffs, and
    execution-limit disclosures cleanly in French while keeping `--json` and `--brief` contracts
    unchanged.

## [3.6.0] - 2026-12-03

AssertLedger v3.6.0 adds **proactive configuration diffing and interactive updates** whenever an
existing `assertledger.config.json` or `assertledger.lock.json` is out of date:

- **Clear configuration diffing (`doctor`, `doctor --brief`, `start`)**:
  When an existing `assertledger.config.json` differs from the freshly detected initialization plan
  (for example after adding new test files or switching frameworks), AssertLedger now computes and
  displays the exact field-level differences instead of reporting an opaque `CONFIG_CONFLICT`.
- **Proactive interactive update prompt in `assertledger doctor`**:
  On interactive TTY terminals (never in `--json`, `--brief`, pipes, CI, or MCP), `assertledger doctor`
  now proactively asks whether to update the outdated configuration immediately (`[o/N]` in FR,
  `[y/N]` in EN, default No for safety) and exits `0` once updated.
- **Explicit `assertledger init [root] --update` flag**:
  Updates an existing `assertledger.config.json` and `assertledger.lock.json` atomically (and supports
  `--dry-run --update` for previews), while keeping `assertledger init` without `--update` strictly
  fail-closed (`CONFIG_CONFLICT`) and always refusing unsafe symlink paths (`INIT_MANAGED_PATH_UNSAFE`).
- **Outdated config visibility in `assertledger start`**:
  When `assertledger.config.json` exists and is stale, `assertledger start` surfaces a non-blocking
  advisory in `[1/3]` (and `localConfigStatus: "OUTDATED"` in `--json`) and recommends
  `assertledger init . --update` in `[3/3]`.

## [3.5.1] - 2026-12-03

AssertLedger v3.5.1 resolves structural friction on existing and polyglot repositories:

- **Silent noisy/cache subtrees (`engine_rs::scan`)**: `PermissionDenied` or traversal errors
  inside standard excluded build/cache/venv directories (such as `.pytest_cache`, `.venv`,
  `target`, `node_modules`) are now pruned cleanly instead of emitting false-positive warnings.
- **Non-destructive coexistence with existing `.git/hooks/pre-push` (`plug` & `start`)**:
  In `Auto` mode (`assertledger start`, `assertledger plug .`), a pre-existing user-owned
  `.git/hooks/pre-push` (Husky, `pre-commit`, `prek`, `lefthook`, or custom script) is preserved
  untouched (`SKIP_EXISTING`) with a clear chaining hint instead of blocking installation of AI
  assistant skills, read-only MCP configs, and Claude/Cursor hooks. Explicit `--harness git` still
  reports `CONFLICT` and never overwrites user hooks.
- **Polyglot `doctor` disambiguation & accurate `--brief` output**:
  - `--package-manager <pm>` now disambiguates polyglot repositories with multiple detected lockfiles
    (symmetric with `--framework`).
  - `doctor --brief` now reads `detections.framework` / `detections.packageManager`, translates all
    ambiguity/missing-config reason codes into plain FR/EN, and emits tailored next-step flags.

## [3.5.0] - 2026-12-03

AssertLedger v3.5.0 introduces a **universal, `.gitignore`-aware, resilient repository scanner**
powered by the `ignore` (`ripgrep`) traversal engine so `assertledger start` and `assertledger doctor`
work fast and reliably on **any** real-world repository across Windows, macOS, and Linux.

### Highlights

- **Universal Resilient Repository Scanner (`engine_rs::scan`)**:
  - Respects root & nested `.gitignore`, `.git/info/exclude`, `.ignore`, and `.assertledgerignore`
    even outside a `.git` repository (`require_git(false)`), while staying deterministic across
    machines (`git_global(false)`, `parents(false)`).
  - Automatically prunes standard noisy virtual-environment, build, and cache directories
    (`.venv`, `venv`, `target`, `dist`, `__pycache__`, `.pytest_cache`, `.next`, `.cache`,
    `node_modules`, `.worktrees`, etc.).
  - Immune to Windows NTFS directory junctions / reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`),
    symlinks, `PermissionDenied` (`os error 5`), and giant binary files: problematic entries are
    isolated and reported transparently with their exact relative paths instead of crashing.
  - Bounded inspection reads (≤ 256 KiB per candidate manifest/test header; binary files skipped).
- **Multi-Ecosystem Detection**:
  - Detects languages, package managers, and test frameworks across Python (`pytest`, `unittest`,
    `uv`, `poetry`, `pip`), Rust (`cargo test`, `cargo nextest`, inline `#[cfg(test)]`), Go
    (`go test`), JavaScript/TypeScript (`node:test`, `bun:test`, `vitest`, `jest`, `mocha`,
    `playwright`, `cypress`), Java/Kotlin (`junit`), .NET (`xunit`, `nunit`, `mstest`), PHP
    (`phpunit`, `pest`), and Ruby (`rspec`, `minitest`).
- **Automated 3-OS Crash-Test Suite**:
  - Added dedicated crash-test coverage for Python `.venv` + symlinks, nested `.gitignore`,
    non-Git folders with `.gitignore`, large binaries, `PermissionDenied` subtrees, and polyglot
    repositories.

## [3.4.0] - 2026-12-03

AssertLedger v3.4.0 upgrades the onboarding and terminal experience into a complete
**Modernization / Doctor -> Verification Pass -> Hook Gate** workflow with Metrology-styled
ANSI TTY visuals (automatically falling back to plain text in pipes, `NO_COLOR`, and `--json`).

### Highlights

- **Colored Metrology Terminal Dashboard (`assertledger start`)**:
  - Adds a framed header panel with a **5-point Maturity / Modernization score gauge**
    (`████████░░ 4/5 (80%)`) evaluating test framework detection, source vs. test file inventory,
    assistant integration status, verified proof freshness, and blocking hook gate status.
  - Renders a **colored 3-Worlds terminal matrix** directly in the CLI (`FIXED CODE`, `KNOWN BUG`,
    `NEUTRAL`, `VERDICT`) whenever a proof manifest is replayed or the fixture demo runs, or a
    concrete **Verification Pass** guide for brand-new repositories.
  - Uses shell-safe single-quoting for follow-up commands containing spaces or expansion characters.
- **Opt-In Blocking Hook Gate (`--gate`)**:
  - Added `--gate` to `assertledger plug --write --gate` and `assertledger start --write --gate` to
    promote managed Git `pre-push`, Claude Code `Stop`, and Cursor `stop` hooks to `--strict`
    blocking mode after a repository passes its verification pass.
  - Advisory non-blocking hooks remain the strict default; MCP stays strictly read-only even with
    `--gate`; switching back to advisory or removing everything via `assertledger unplug --write`
    remains 100% reversible.

## [3.3.1] - 2026-12-03

AssertLedger v3.3.1 introduces **`assertledger start`** — a single guided 3-step onboarding command
for first-time and non-technical users — while preserving every fail-closed security, opt-in
execution (`UNSANDBOXED` disclosure), and read-only default invariant (`#![forbid(unsafe_code)]`).

### Highlights

- **Guided 1-Command Onboarding (`assertledger start`)**:
  - Runs 3 plain-language steps in FR or EN (`--lang fr|en`, auto-detected from environment):
    1. **`[1/3]` Repository Check** (static, read-only): scans files, test frameworks, detected AI
       assistants, and existing proof manifests.
    2. **`[2/3]` Assistant Integration**: safely previews Plug & Play by default (or applies
       read-only MCP + `.agents/skills/assertledger/SKILL.md` + non-blocking advisory hooks with
       `--write`, refusing conflicts without overwriting).
    3. **`[3/3]` First Proof**: replays an existing repository proof manifest in-memory, or runs
       the built-in 3-world fixture demo when `--allow-unsafe-execution` is explicitly provided,
       and optionally renders/opens the Simple View Proof Explorer (`--out` / `--open`).
  - Supports pure machine-readable `--json` output and returns exit code `0` on clean preview/run,
    `2` on plug conflict or failed/tampered proof, and `64` on usage error.

## [3.2.0] - 2026-12-03

AssertLedger v3.2.0 focuses on **zero-friction AI assistant onboarding** and **plain-language proof
readability**: native MCP Apps (`SEP-1865`) inline proof cards, a non-technical Simple View by
default in the Proof Explorer, ultra-concise `--brief` verdicts (`--lang fr|en`), stateless Rust
lifecycle hooks, and 1-command universal Plug & Play (`assertledger plug` / `unplug`) with native
ecosystem bundles — while preserving `#![forbid(unsafe_code)]`, read-only MCP by default (37 tools;
48 tools only with explicit `--allow-unsafe-execution`), advisory-by-default hooks, and every frozen
schema, digest, and evidentiary invariant.

### Highlights

- **Campaign Runtime Throughput, Frozen Snapshot & `testforge-command` Execution (`crates/engine-runtime-rs`)**:
  - `verify_campaign` now creates **one frozen repository snapshot** at campaign start and computes
    `repositoryDigest` directly from that immutable snapshot, eliminating mid-campaign TOCTOU drift
    while skipping redundant copies of overlaid paths and reclaiming each run workspace immediately.
  - Replaced sequential `(world, subject, attempt)` execution with **bounded parallel execution**
    (`tokio::sync::Semaphore` + `JoinSet`, default `min(CPUs, 4)` locally / `2` for containers,
    overridable via `ASSERTLEDGER_CONCURRENCY`), cutting a 24-run Node campaign from **5.43 s to
    1.14 s (4.8× faster)** with byte-for-byte identical `decisionDigest`.
  - Implemented fail-closed `testforge-command` `1.0.0` adapter execution (argv-only,
    `TESTFORGE_RESULT_FILE` + `TESTFORGE_CANDIDATE_FILES`) and wired v5 `repository.include`
    filtering into campaign snapshot inventory.
- **MCP Apps (`SEP-1865`) Inline Proof Card (`ui://assertledger/proof-card.html`)**:
  - `assertledger mcp` now exposes MCP `resources/list` and `resources/read` serving a self-contained
    inline proof card (`ui://assertledger/proof-card.html`, MIME `text/html;profile=mcp-app`, zero
    CDN) attached via `_meta.ui.resourceUri` to proof, verdict, and status tools (`replay`,
    `qualification_replay`, `doctor`, `provider`, `verify`, `verify_v3`, `check`, `qualify`,
    `doctor_runtime` and their `testforge_*` aliases).
  - Automatically adapts to the host's light/dark theme (`hostContext.theme` and host CSS variables),
    supports EN/FR display, includes a 1-click **Tamper Test** button that recomputes SHA-256 live,
    and declares the Antigravity `com.google.antigravity/ui` `aux_pane` entrypoint on
    `assertledger_provider`.
- **Simple View by Default in Proof Explorer**:
  - `assertledger view` and `--report-html` now open in a non-technical **Simple View** by default:
    plain-language verdict banner, clear explanation of selected vs. rejected candidate tests,
    3-Worlds Matrix, and 1-click Tamper Test.
  - Full cryptographic SHA-256 digests, 6-gate pipeline details, raw per-attempt observations, and
    environment metadata remain accessible behind a collapsed **Technical details** toggle.
- **Ultra-Concise `--brief` Output (`--lang fr|en`)**:
  - Added `--brief` and `--lang fr|en` (falling back to `ASSERTLEDGER_LANG` / `LC_ALL` / `LANG`) to
    `verify`, `replay`, `demo`, `doctor`, and `check`.
  - Emits a 3–5 line, jargon-free plain-text summary (< 60 tokens, zero ANSI codes) translating
    reason codes (`WEAK_ORACLE`, `PROCESS_CRASH`, `TIMEOUT`, `TAMPERED`, etc.) into actionable
    language. `--json` output remains 100% unchanged; combining `--brief` with `--json` exits 64.
- **Stateless Rust Lifecycle Hooks (`assertledger hook`)**:
  - Added `assertledger hook <claude-code|cursor|codex|git>` (`--root`, `--manifest`, `--strict`,
    `--lang fr|en`) to inspect bounded stdin payloads (max 1 MiB), auto-discover the latest local
    evidence manifest, run deterministic in-memory Rust replay (~5 ms), and emit harness-native
    advisory summaries.
  - Strictly non-blocking and advisory by default; opt-in `--strict` enforces refusal exit codes
    (`continue: false` + exit `2` for `claude-code`/`cursor`, exit `1` for `codex`/`git`).
- **1-Command Universal Plug & Play (`assertledger plug` / `unplug`) & Native Bundles**:
  - Added `assertledger plug [repository] [--harness auto|all|claude-code|cursor|codex|vscode|antigravity|git] [--dry-run|--write]`
    to auto-detect coding assistants and Git, safely merge strictly read-only MCP entries and
    advisory hooks without overwriting unrelated user config, install the portable skill, and record
    exact SHA-256 ownership in `.assertledger/plug.lock.json`.
  - `assertledger unplug [repository] --write` reverses only AssertLedger-owned files and entries
    without touching user-modified artifacts.
  - Added native distribution bundles: universal `agentskills.io` skill
    (`.agents/skills/assertledger/SKILL.md`), Claude Code plugin (`.claude-plugin/plugin.json` +
    `hooks/hooks.json`), and Antigravity plugin (`packaging/antigravity/`).

## [3.1.0]

AssertLedger v3.1.0 focuses on **2-minute developer onboarding** and visual evidence inspection:
1-line verified installers, signed SLSA provenance, an embedded offline Proof Explorer with an
interactive Tamper Lab, a reusable GitHub Action, universal AI/IDE MCP connectors, and cleaner
progressive CLI ergonomics — while preserving `#![forbid(unsafe_code)]`, zero Node.js build
requirements, and every frozen schema, digest, and safety invariant.

### Highlights

- **Interactive Proof Explorer (`assertledger view`, `--report-html`, & GitHub Pages)**:
  - New `assertledger view <manifest.json> [--open] [--out <path>]` command and `--report-html <path>`
    option on `demo` and `verify` emit a single self-contained, zero-CDN HTML report directly from
    the native binary.
  - Features the **3-Worlds Matrix** (`REFERENCE` / `TARGET` / `NEUTRAL`), side-by-side bug ↔ test
    inspector, dark/light themes, and a live 4-rail **Tamper Lab** that recomputes canonical JSON +
    SHA-256 `decisionDigest` and `artifactDigest`, schema validity, and decision semantics directly
    in the browser.
  - Updated GitHub Pages (`https://hoklims.github.io/assertledger/`) with 100% client-side,
    zero-upload Drag & Drop manifest inspection and live interactive Tamper Lab.
- **1-Line Verified Installers & SLSA Build Provenance**:
  - Added `install.sh` (macOS/Linux) and `install.ps1` (Windows PowerShell) served via GitHub Pages
    and published with GitHub Releases; both enforce mandatory `SHA256SUMS.txt` checksum
    verification before installing `assertledger` and `testforge`.
  - Release workflow now attaches signed SLSA build provenance (`actions/attest-build-provenance@v2`),
    verifiable via `gh attestation verify <archive> --repo hoklims/assertledger`.
- **Official Reusable GitHub Action (`action.yml`)**:
  - Cross-platform (`ubuntu-latest`, `macos-latest`, `windows-latest`) composite action
    (`uses: hoklims/assertledger@v3`) providing verified binary installation into the runner tool
    cache, optional command execution (`doctor`, `demo`, `verify`, `replay`), Markdown PR Job
    Summaries (`$GITHUB_STEP_SUMMARY`), and standalone HTML Proof Explorer artifacts.
    `allow-unsafe-execution` strictly defaults to `'false'`.
- **Universal MCP Connectors (`mcp-json`, `cursor`, `vscode`)**:
  - Extended `connect`, `setup`, and `disconnect` with `--client mcp-json` (universal `.mcp.json`),
    `--client cursor` (`.cursor/mcp.json`), and `--client vscode` (`.vscode/mcp.json`) alongside
    existing `codex`, `claude-code`, and `mcp` targets — preserving preview-first safety, conflict
    refusal, exact-byte ownership removal, and read-only default (37 tools; 48 tools only with
    explicit `--allow-unsafe-execution`).
- **Progressive `check` Ergonomics & TTY Human Output**:
  - Added `check --dry-run` (resolves and prints the planned regression check as human output or
    `--json` without executing tests or requiring `--allow-unsafe-execution`) and additive smart
    defaults (`--before HEAD~1`, `--after HEAD`, `--out .assertledger/check-evidence`).
  - Added TTY-only human terminal formatting for `demo`, `verify`, `replay`, `doctor`, and `check`
    (respecting `NO_COLOR` and `TERM=dumb`, while guaranteeing `--json` stdout remains 100% pure
    machine-readable JSON with zero ANSI codes).
- **Packaging Templates (`packaging/`)**:
  - Added Homebrew formula (`packaging/homebrew/assertledger.rb`), Scoop manifest
    (`packaging/scoop/assertledger.json`), and zero-`postinstall` npm binary-wrapper package
    generator (`packaging/npm/`).

## [3.0.0]

AssertLedger v3.0.0 completes the full cutover to a 100% pure-Rust standalone native binary
(`assertledger`, with legacy alias `testforge`), retiring the Node.js/TypeScript runtime and
programmatic JS/TS SDK while preserving strict byte-for-byte parity on all frozen wire schemas,
canonical JSON serialization, SHA-256 digests, Ed25519 qualification signatures, exit codes, and
safety invariants.

### Breaking changes

- **Retired Node.js/TypeScript runtime and programmatic JS/TS SDK**: Removed the TypeScript
  source tree, `package.json`/npm package distribution, `pnpm` build pipeline, and the JS/TS
  programmatic API (`import { AssertLedger } from "assertledger"`).
- **Standalone native distribution**: AssertLedger v3.0.0 is distributed via precompiled
  cross-platform binaries on GitHub Releases (accompanied by `SHA256SUMS.txt`) or built from
  source via Cargo (`cargo build --release --bin assertledger` / `cargo install --path crates/app`).
  Zero Node.js or TypeScript tooling is required to install, run, or contribute to AssertLedger
  itself (Node.js, Bun, and Docker are only required as external target runtimes when verifying
  JS/TS repositories or container-isolated campaigns).

### Highlights

- **Root 12-crate pure-Rust workspace (`Cargo.toml` + `crates/*`)**: Rust edition 2024 with
  `#![forbid(unsafe_code)]` enforced at the crate root of all 12 crates (zero `unsafe` blocks),
  LTO-optimized stripped release builds, and zero Node.js fallback.
- **20x–27x CLI speedup**: Measured warm CLI latency drops 20x–27x compared to the retired
  Node.js runtime across static diagnostics, schema emission, analysis, and audit commands.
- **Native `connect` and `setup`**: Project-local Codex, Claude Code, and MCP configurations now
  automatically point to the native `assertledger` executable (with optional `ASSERTLEDGER_BIN`
  environment override).
- **Native MCP v2 stdio server**: `assertledger mcp --root <repo>` runs natively over stdio with
  protocol support for `2026-07-28` and `2025-11-25`, starting read-only by default (37 tools;
  48 tools only with explicit `--allow-unsafe-execution`).
- **Unified pure-Rust CI, Pages & cross-platform Releases**: Unified GitHub Actions CI matrix
  across Linux, Windows, and macOS (`fmt`, `clippy -D warnings`, `test --workspace`, release build,
  end-to-end smoke + live MCP handshake), pure-Rust GitHub Pages evidence generation, and
  automated release archives for Linux x64/arm64, Windows x64, and macOS arm64 with
  `SHA256SUMS.txt`.
- **Unchanged safety & evidentiary invariants**: Timeouts, syntax/compilation errors, collection
  failures, and crashes never count as target bug detections; all external commands execute via
  argv-only `std::process::Command::new` with zero shell strings; `trusted-local` remains
  explicitly `UNSANDBOXED` and opt-in; frozen `schemas/` and `conformance/` locks remain intact.
  Architecture decisions are archived in [docs/adr/rust-migration.md](docs/adr/rust-migration.md).

## Unreleased (pre-3.0.0)

- The explicitly acknowledged Windows-native x64 backend supports an additional exact runtime
  for designated Bun tests and witness import: Bun 1.4.3 at revision
  `c6da4a4d3010e5553438c60f6bd76d981976867c`. Verification v4 and v5 record this runtime
  in the designated profile and evidence. The primary Bun runtime is still 1.4.4.

- `doctor` accepts the detection overrides of `init`: `--package-manager`, `--test-command-json`
  (`-` reads stdin) and `--adapter-config`, also in `AssertLedger.doctor` options. A dry run that
  `init` accepts is now reproducible by `doctor`: these flags take the same values as for `init`
  (`-` for stdin, a path such as `-adapter.json`). The MCP `assertledger_doctor` input is unchanged.
- A package of a pnpm workspace (a directory with a `package.json`) that declares no package
  manager (a `packageManager` field that is not a string is `PACKAGE_MANAGER_INVALID`, not an
  absent one) now inherits it from the nearest `pnpm-workspace.yaml` when it selects the package
  (the search stops there, as pnpm's does), within the same repository and never above a `.git`.
  Quoted scalars are decoded (`''`), and an escape a pattern cannot hold is refused. This
  previously returned
  `PACKAGE_MANAGER_UNDETECTED`; it now succeeds and reports the informational
  `PACKAGE_MANAGER_FROM_WORKSPACE_ROOT`. Only `pnpm-workspace.yaml` declares members: the npm,
  Yarn and Bun `workspaces` field is not read. Its `packages` list is read as a block or flow
  list (also across lines), under a plain or quoted `packages` key (a file that repeats a
  top-level key declares nothing, as pnpm refuses it), with `!` exclusions, `*`, `**`, `?`,
  `{a,b}` and `[a-z]` (a class opening with `!` or `^` is not understood, as dialects disagree on
  negation), where a
  wildcard does not select a dot-prefixed directory (only a pattern that spells the dot does),
  redundant separators and `.` segments are normalized, a directory below `node_modules` or
  `bower_components` is never selected, a leading byte-order mark is skipped, a line break
  inside a flow-list scalar makes the file unread (between items it is fine), `-foo: bar` is an
  ordinary key, lines may end with
  `\r`, a line indented with a tab makes the file unread, parent segments are normalized (`packages/../other/a`), a leading class that can match a dot (`[.]`, `[.a]`) spells it, a comma
  or a brace inside a class is not a brace separator, and an equally indented root mapping is read from its
  column; Unicode whitespace other
  than space and tab anywhere in the file, a lone quote
  inside a quoted scalar, a top-level line that is not a `key: value` entry, a comment or a
  document marker, a `-` item at column 0 that does not continue a block sequence, an unclosed
  or mismatched (`[}`) quoted scalar or flow collection under any key, a manager
  lockfile at the workspace root that is not a regular file, and any other syntax, any other shape under `packages`, an entry that is not a string (`42`, `true`,
  `null`, an empty item), anything but whitespace after a flow list, a pattern
  beyond fixed bounds (256 characters, 8 nested braces, 1,024 patterns and alternations in total,
  1,024-character paths) or a file that exists but cannot be read (over 1 MiB, a link) declares
  nothing. Matching and parsing are linear: no regular expression is built from a pattern. The
  root `package.json` must be valid JSON (`PACKAGE_MANIFEST_INVALID`) and within 16 MiB, and its
  `packageManager` field (a value that is not a string is `PACKAGE_MANAGER_INVALID`) and lockfiles
  must converge on pnpm. The inherited facts are read again
  before writing, like the in-package evidence. Inputs that already detect a manager or take an
  override are unchanged.
- `doctor` with a value flag given no value (`--framework`, and the new ones) now exits 64 with the
  usage text, as `--exclude` already did, instead of exit 4. `doctor --framework` takes the same
  values as `init --framework`, a single dash included (`-x` reaches the engine and returns the
  structured `FRAMEWORK_OVERRIDE_INVALID`, exit 4, instead of a usage error).
- Commands that redirect their working directory or workspace selection now return `BLOCKED`
  with `TEST_COMMAND_INDIRECT` instead of deriving base test files against the wrong package.
  This includes `pnpm --dir other exec node --test`, workspace filters, and Bun's `--cwd`.
  Directory values `.` and `./` remain supported. Run `doctor` on the intended package or declare
  a direct command with package-relative test paths and no redirection; explicit adapter
  configurations remain operator-owned.
- A `node:test` or `bun:test` command that does not invoke the runner (`node --test`, `bun test`,
  also behind a launcher; `--test` must come before a program's entry point and before a `--`, so
  `node script`, `node script --test`, `./node script --test` and `node -- --test` are not Node's
  runner, and `bun test` (global switches such as `--smol` allowed before `test`) counts only when
  the command is Bun or a launcher that runs it, so `echo bun test`, `npm run bun test` and
  `pnpm bun test` are not Bun; from a package script, the program that owns `--test` must be a
  Node runtime and the command a runtime or one of its launchers, so `echo --test`, `echo node
  --test`, `npm run node --test`, `corepack bun test` and `bun -e test` are not a runner, while a
  command declared with
  `--test-command-json` is taken for the direct runner) and spells no test path (a glob, a nested
  path or a test file name) now returns `BLOCKED` with `TEST_COMMAND_INDIRECT`. For a command that
  does invoke Node's runner, only the words after `--test` are path filters (`pnpm exec node
  --test` no longer filters on a `node` directory; a `--` before the runtime belongs to its
  launcher), the values of `bun test` options are not filters, and an executable such as `./node`
  is never read as a script. Its operands were read as path filters:
  `turbo test` selected the tests under `test/`, or none and `BASE_TEST_FILES_UNAVAILABLE`, and
  `npm run test:unit` selected every test. A command like that is no longer accepted with a
  guessed inventory: declare the direct runner with `--test-command-json`. Commands that invoke
  the runner, or spell a path, are unchanged, as are init schemas and digests. Closes
  [#72](https://github.com/hoklims/assertledger/issues/72).
- Qualify Bun 1.4.4 (revision `38afee6c84fcf48c0edb2466aa4b27d287a59c30`) in place of Bun 1.4.2
  for the `bun-test` and `bun-test-designated` adapters, `doctor --runtime`, witness import and
  the `bun-native` collector. Any other Bun is refused before execution
  (`BUN_TEST_VERSION_UNSUPPORTED`, exit 4) and is never a target kill. Schemas, profile versions,
  digest projections, outcomes and conformance are unchanged. New Bun manifests carry new
  executable, driver and preload digests and therefore new decision and artifact digests; evidence
  sealed under 1.4.2 still parses and replays and attests 1.4.2 only. CI installs Bun 1.4.4. The
  public orchestration profile script now targets Bun 1.4.4 as
  `public-turbo-orchestration-2.11.7-bun-1.4.4`; receipts collected on 1.4.2 must be recollected
  and no 1.4.4 receipt ships with the package.
  See [the migration note](docs/migration-bun-1.4.4.md).
- Explain audit Git limitations, missing verification requests and Bun runtime doctor refusals.
  Ambiguous framework detection now returns init result v3 with the evidence files; see the
  [migration guide](docs/migration-init-result-v3.md).
- Keep diagnostic producer codes tied to the catalogue, and reject non-portable paths in v3
  framework evidence. Historical v1 and v2 result parsers remain unchanged.

## 2.1.0 — 2026-10-13

- Add verification request and evidence manifest v5 and witness import request v2. A designated
  Bun test can run in its package (`workingDirectory: "test-package"`) with the package's
  `bunfig.toml`, under `bun test --isolate`, with operator-declared trusted custom matchers.
  Repository-internal links are reproduced and bound in the digest, and a `test-closure` snapshot
  copies only what the executed tests can load, plus declared `include` paths. V1 to v4 schemas,
  parsers and manifests are unchanged. See the
  [v5 migration guide](docs/migration-verification-v5.md).
- Harden designated campaigns, v4 included: Bun runs with a generated configuration that puts
  AssertLedger's preload before every repository preload, so a built-in matcher that a repository
  preload replaced is no longer treated as a built-in assertion; v5 can explicitly trust its
  replacement. A `bunfig.toml` whose test preloads cannot
  be rewritten refuses the campaign (`BUNFIG_TEST_PRELOAD_UNSUPPORTED`). The designated preflight
  adds probes for replaced built-ins, preload and trusted matchers and isolated runs.
- `init` and `doctor` with the `bun:test` framework inventory specs that import `vitest` or
  `@jest/globals`, which `bun test` answers itself.

- Preserve extended compiler settings, package import aliases, multiline test preloads, configured
  JSX runtimes and included empty directories in closure snapshots. Retained empty directories are
  bound in v5 repository digests. Preserve typed v1 witness-import SDK return compatibility.
- Update MCP server and client to 2.3.0, Biome to 2.5.15, Node types to 22.20.5 and tsx to 4.23.15.
  Keep Zod 4.4.3 to preserve frozen schema projections and public validation behavior.

## 2.0.3 — 2026-10-11

- Reduce container runtime launches through a qualified generic `system dial-stdio` connection,
  compress uploads and retain up to 32 MiB of validated immutable archive bytes within a campaign.
  Every execution still receives a fresh writable workspace and volume. All preflight probes,
  controls, attempts, isolation settings, image checks and time ceilings remain unchanged.
- Add optional phase and container timings through `ASSERTLEDGER_RUNTIME_TRACE`, outside proof
  inputs and outputs. `--container-transport cli|stdio` selects a transport explicitly; automatic
  fallback is permitted only before mutation. No preflight-result cache or execution concurrency.
- On the measured Windows/WSL Bun witness, median time falls from 419.722 s to 130.577 s across
  three runs per producer, with equal semantic observations, `VERIFIED` and valid replay in all
  six runs. See the [method, limits and raw measurements](docs/container-runtime-performance.md).

## 2.0.2 — 2026-10-11

- Preserve the failed Bun preflight probe, expected and observed outcomes, attribution and
  discovery counts on stderr and in JSON for `verify` and `import-witness` across backends.
  Unavailable reports retain null observations and separate process facts. The refusal code,
  exit status and qualification predicates remain unchanged.
- Create witness output only after verification succeeds, so a refused preflight never writes
  to `--out`. Exclusive output ownership and manifest-last writes remain intact.
- Give actionable `explain BUN_TEST_PROFILE_PREFLIGHT_FAILED` guidance. See the
  [refusal diagnostic migration note](docs/migration-bun-preflight-diagnostics.md).

## 2.0.1 — 2026-10-11

- Fix audit nontermination on template substitutions followed by `#`. Initialization, audit and
  test-module closure share a consuming tokenizer that handles nested template continuations.
- Report unrecoverable scanner faults as `JAVASCRIPT_TOKENIZATION_FAILED`, with the source file
  and offset, and provide operator guidance through `explain`. Audit output remains schema v2.

## 2.0.0 — 2026-10-10

- Breaking producer change: `audit()` and the audit CLI emit schema v2 with the applied exclusion
  names and their source (`request`, `config`, `defaults`). Strict consumers expecting v1 output
  must select the v2 schema/parser. Historical v1 schemas, parsers and artifacts remain supported.
  See the [audit migration guide](docs/repository-audit-v2-migration.md).
- With a verification request, audit inventories exactly the request exclusions plus defaults,
  matching campaign copying and cost projection. Without a request, a valid initialization
  configuration supplies exclusions. Configuration never hides files from a campaign audit.
- Return structured `CONFLICT` results for doctor/init inventory limits instead of validation
  exceptions: base-test count, evidence path length and generated plan content. The 1,000-test
  limit remains unchanged, and conflicts install no managed files.
- Explain listed static doctor/init reason codes with actionable guidance, including explicit
  framework selection for ambiguous repositories. Campaign outcome and digest policies are unchanged.

## 1.5.0 — 2026-10-10

- Add obligation-based qualification through CLI, SDK and MCP, with plans sealed before execution,
  strict receipts and deterministic replay. Receipts name covered and open guarantees; omitted or
  unsupported suites remain open. See the [qualification guide](docs/orchestration-qualification.md)
  and [additive contract migration](docs/migration-orchestration-qualification-v1.md).
- Qualify the anonymous `public-turbo-orchestration-2.11.7-bun-1.4.2` profile for seven local
  obligations, using isolated cold, warm and invalidation caches, physical task execution and output
  restoration, uncached-task repetitions, end-to-end failure propagation and local CI routing.
  Its fifteen declared faults are checked against reference and neutral worlds. The nine private
  consumer obligations, including independent observation of real Bitbucket CI, remain open.
- Attribute native Node and Bun assertions to their owning test files. Fresh structured-command
  completion and terminal observations distinguish expected nonzero exits from crashes, timeouts,
  collection failures and exceptions after a report. Opaque zero-exit commands cover only that
  exit-code check and cannot supply a fault discriminant.
- Refuse incomplete or contradictory test inventories, stale reports, unknown adapter versions,
  altered receipts and evidence reused outside its bound domain. Replay verifies integrity and
  decision semantics; it neither reruns tests nor authenticates the observation producer.

Verification request and evidence manifest v4 verify existing Bun tests by name, judge repository
links against the tests that run, and declare every isolation level. V1 to v3 schemas, parsers and
manifests are unchanged. See the [v4 migration guide](docs/migration-verification-v4.md).

- New `bun-test-designated` adapter (v4): runs one existing `bun:test` test, named by file and
  describe path, with an optional expected first failure line and a declared per-test timeout. Only a
  built-in matcher or `assertSame` failure attributed to that test is red; a timeout, crash, hook,
  collection or compile error, or a missing test never is, and diverging runs are `UNSTABLE`. It
  runs trusted-local, Windows-native or in a container, including the native WSL2 engine through
  `--container-runtime`; `bun-test` with candidate files is still refused in a container.
- New `import-witness` command and `importWitness` SDK method: replay a recorded red/green witness
  (mutated targets with base digests, a designated test and its failure line) as a v4 campaign under
  an operator-chosen backend, and save the manifest, executed request and summary in a new directory.
- Behavior change: `doctor` no longer refuses a repository for a link outside every test closure.
  It plans the repository and reports `REPOSITORY_LINK_OUTSIDE_TEST_CLOSURE`, plus
  `TEST_CLOSURE_UNBOUNDED` when a test's imports are computed. A link on a test's module closure,
  one through which a runner could discover a test, or one leaving the root still refuses, now with
  `REPOSITORY_LINK_IN_TEST_CLOSURE` or `REPOSITORY_LINK_ESCAPES_ROOT` beside
  `UNSUPPORTED_REPOSITORY_SYMLINK`, and the CLI names the path. Because the closure depends on the
  framework, a framework conflict is now reported before a link refusal. `analyze`, `audit` and
  v1 to v3 campaigns still refuse any link.
- v4 campaigns leave links outside the executed tests' closure out of the snapshot and record them in
  the manifest; `repository.includeDependencies` keeps `node_modules`, and `repository.git:
  "synthesized"` gives tests a fresh, deterministic Git repository of the snapshot, recorded by tree.
- New `windows-native` isolation (v4) for tests that only run natively on Windows: declared in the
  request, acknowledged with `--allow-windows-native-execution`, refused on other hosts, and
  recorded as `WINDOWS_NATIVE_UNSANDBOXED`.
- Tightened: the v3 `bun-test` driver now classifies any test Bun reports as timed out as an
  infrastructure error, so a synchronous test that overran its timeout before failing an assertion
  is no longer counted as an assertion failure.
- New schemas `verification-request.v4.json`, `evidence-manifest.v4.json` and
  `witness-import-request.v1.json` join the post-conformance lock; the frozen v1 bundle is unchanged.

## 1.4.0 — 2026-10-02

- Behavior change: `analyze` now refuses an unknown option with the usage on stderr and exit code 64,
  and writes nothing to stdout. It used to ignore the option silently, so
  `analyze . --exclude .claude` ran on the full set while looking as if the exclusion were applied.
  `--json` stays accepted (the output is always JSON), and `analyze`, `analyze <repository>` and
  `analyze <repository> --json` are unchanged, byte for byte. Exit codes are a public contract: an
  invocation that carried an ignored option and exited 0 now exits 64. Migration: drop the option;
  to leave an entry out of the analyzed set, declare it with `assertledger init --exclude NAME`,
  which records it in `assertledger.config.json` for `analyze` to honor. An argument that starts
  with `-` is an option, so a repository directory whose name starts with `-` is passed as
  `./-name`. No other command changes with this entry; reason codes, schemas and digests are
  unchanged.

## 1.3.1 — 2026-10-02

- A refused repository link is now named. After the unchanged `UNSUPPORTED_REPOSITORY_SYMLINK`
  line, `analyze` on the CLI prints `Link detail: "<path>"` and the catalogue guidance, and
  `assertledger_analyze` returns the same lines in its error. The path is the first link found,
  quoted as a JSON string with every non-printable-ASCII character escaped and long names
  truncated, because a file name is repository content. The error message, exit code 4, schemas and
  digests are unchanged; `doctor` still reports the code only.
- The `UNSUPPORTED_REPOSITORY_SYMLINK` guidance no longer suggests that `analyze` takes
  `--exclude`: it belongs to `doctor` and `init`, and `init` records it in `assertledger.config.json`
  for `analyze` to honor.

## 1.3.0 — 2026-09-25

AssertLedger now offers one conflict-checked onboarding command for static repository initialization
and project-local agent connection, plus a bounded demonstration of the installed engine.

- `setup [repository] --client codex|claude-code` previews initialization and client artifacts as
  one JSON plan. `--write` applies it only after both preflights succeed; a second run is unchanged.
- A connection conflict discovered after initialization rolls back only regular init files created
  by that setup call whose bytes still match the applied plan. Changed or regenerated files are
  preserved and reported as `PARTIAL_FAILURE` with exit code 5 and explicit unresolved paths.
- `demo --allow-unsafe-execution` copies the packaged `node:test` example to a disposable temporary
  directory, executes it there and removes it. Its result is scoped to `SHIPPED_FIXTURE_ONLY`, keeps
  the exact `VERIFIED`, `REJECTED`, `INCONCLUSIVE` or `ENGINE_ERROR` decision and uses the same exit
  codes as `verify`.

## 1.2.0 — 2026-09-25

An explicitly authored `bun:test` regression candidate can now produce attributed AssertLedger
evidence on the qualified Bun 1.4.2 runtime. The built-in v3 adapter wraps `bun:test` callbacks
before test files load and identifies only errors thrown by the packaged `assertSame` helper.
Native Bun `expect` failures stay non-attributed. Bun's JUnit totals check completeness; they
never decide whether a failure is an assertion.

- Add verification request/evidence manifest v3, Bun initialization v2, and Bun runtime doctor v2.
  Historical v1/v2 schema bytes and replay remain unchanged; the new schemas extend the additive
  schema lock. The manifest binds Bun executable, driver, preload, helper, and preflight identity.
- Pin Bun 1.4.2 on the Windows, Linux, and macOS verification matrix. The adapter uses serialized
  `bun:test` callback instrumentation in explicitly unsandboxed trusted-local execution; container
  Bun requests are refused. Missing or inconsistent callback and JUnit counts, ordinary errors,
  and timeouts cannot kill a target.
- Carry assertion ownership from the preload through a signed process pipe and emit the final
  report from the driver. Candidate-written files cannot forge either evidence channel. Ownership
  is scoped to each test callback execution, including each parameterized row, so a saved error
  cannot be replayed. AsyncLocalStorage preserves that scope across asynchronous continuations.
  Multiple failing candidate rows are credited only when every failure is an owned assertion.
- Package the `assertledger/bun` helper and validate its JavaScript and TypeScript exports in a
  fresh package consumer. See [verification v3 migration](docs/migration-verification-v3.md).
- Let static `doctor` select `--framework bun:test` in mixed repositories, including through SDK
  and MCP, without executing repository code.

Compatibility: existing Node and structured-command requests keep their v1/v2 contracts and
decisions. Bun campaigns require v3 requests and new candidate tests that import `assertSame`;
old Bun `expect` tests can remain base controls but their failures do not count as target evidence.
The v1 evidence provider/export surface does not project Bun v3 evidence.

A repository that keeps a local-only symbolic link, such as an agent's skill directory, can now be
diagnosed and initialized without weakening the link refusal.

- `doctor` and `init` accept `--exclude NAME`, repeatable, and the MCP `assertledger_doctor` tool an
  optional `exclude` array. Each value is one portable entry name, skipped at any depth like the
  defaults; anything else is a `CONFLICT` with `INVALID_REPOSITORY_EXCLUDE`. The names are written to
  `repository.exclude`, and a valid configuration's list then applies to `init` and `doctor` without
  flags, `analyze` and runtime doctor's configuration check. A different explicit list fails closed,
  for example with `CONFIG_CONFLICT`, or with `UNSUPPORTED_REPOSITORY_SYMLINK` when it exposes a
  link again.
- `audit`, campaign copies and manifest digests ignore the configured list: they keep the defaults
  and, for a campaign, the verification request's `repository.exclude`. `audit` therefore still
  refuses a repository whose linked entry is only declared in the configuration.
- A link inside the inventory still fails closed. `init` and every static doctor now report it as a
  `CONFLICT` result with `UNSUPPORTED_REPOSITORY_SYMLINK` instead of throwing, so the CLI keeps exit
  code 4 and the MCP tool returns the result instead of an error. `analyze` still throws. Runtime
  doctor therefore reports such a repository as `RUNTIME_CONFIGURATION_BLOCKED` instead of
  `RUNTIME_CONFIGURATION_UNAVAILABLE`.
- `explain UNSUPPORTED_REPOSITORY_SYMLINK` now has a catalogue entry, and the
  `INVALID_REPOSITORY_EXCLUDE` guidance describes entry names.
- `isRepositoryExcludeName` is exported beside the configuration parser, and `analyzeRepository`
  takes an optional `{ configuredExcludes: true }`; without it, the engine function is unchanged.

Compatibility: schema, policy, profile, benchmark and conformance versions, manifest, audit and
benchmark digest projections are unchanged. `setup` and `demo` are additive CLI surfaces; existing
`init`, `connect`, SDK and MCP contracts remain available. The public `analyze` result, whose digest
is not evidence, now omits configured names, so its `files` and `repositoryDigest` can differ from an
audit of the same tree. A configuration written by 1.1.1 plans the same bytes. A configuration whose
`repository.exclude` was edited by hand used to return `CONFIG_CONFLICT`; its names now apply to the
static inventory. SDK callers that caught the `UNSUPPORTED_REPOSITORY_SYMLINK` rejection from `init`
or `doctor` now receive a `CONFLICT` result.

## 1.1.1 — 2026-09-23

A candidate whose runs hang or fail in the infrastructure is no longer reported as an invalid test.
`TIMEOUT` and `INFRA_ERROR` observe nothing, as the proof model already said, so such a candidate
is now inconclusive.

- When every run that fails candidate discovery is `TIMEOUT` or `INFRA_ERROR`, the `DISCOVERY` gate
  fails with `CANDIDATE_EXECUTION_INCONCLUSIVE` and the candidate is `INCONCLUSIVE`, instead of
  `INVALID` with `CANDIDATE_DISCOVERY_INVALID`. A campaign that selects no candidate then ends
  `INCONCLUSIVE` (exit code 3) instead of `REJECTED` (exit code 2), never with a selection.
- A completed run that disproves discovery still makes the candidate `INVALID`, and a timeout or an
  infrastructure error still never counts as a kill.
- Internal: `src/proof-planner`, which is not exported, plans proportionate evidence for a change;
  see `docs/proof-planner.md`.

Compatibility: schema, policy, profile, benchmark and conformance versions, the conformance-v1 lock
and the digest projections are unchanged. Manifests sealed by 1.1.0 or earlier with such a
candidate, including `VERIFIED` ones with an affected neighbour, no longer replay: their decision
semantics fail. Every other manifest replays unchanged.
`docs/migration-timeout-discovery-inconclusive.md` records the decision to keep `policyVersion`
`1.0.0`, its cost and the alternative.

## 1.1.0 — 2026-09-18

AssertLedger can run a qualification campaign in fresh Linux containers instead of on the host.
Version 2 of the verification request and evidence manifest adds this `container` backend beside
v1, which is unchanged. Replay-valid evidence can also be exported to external consumers.

- Container isolation through `check --container-image NAME@sha256:DIGEST`, with an optional
  `--container-runtime` JSON argv, and through `verify` for v2 requests.
- Each probe, preflight and observation runs in a fresh container with no host mount, no network,
  a read-only root filesystem, dropped capabilities, a non-root user and resource limits.
- The backend is probed before any execution: a missing runtime, an unreachable or non-Linux daemon,
  or an absent or differently identified image stops with a cataloged diagnostic; nothing is pulled.
- Verification request and evidence manifest v2 contracts; v2 manifests bind the execution backend
  to the decision digest. `assertledger schema` prints both v2 schemas; the SDK adds `verifyV2()`,
  `checkGitRegressionV2()` and v2 parsers.
- Evidence export: CLI `provider`, `export` and `export-replay`, matching SDK methods and read-only
  MCP tools. Unrecorded data stays `UNKNOWN` or `NOT_RECORDED`, and tampered or re-digested exports
  fail replay.
- `dist/build-info.json` records the source revision of the build.
- Agentic Test Profile v1 CLI exit codes are documented; the copyable profile-manifest example now
  exits like `assertledger profile` instead of returning 2 for every non-qualified status.
- The CI checks job also runs on macOS; Linux CI runs hostile container scenarios against a real
  Docker Engine.

Compatibility: v1 schema bytes, the conformance-v1 lock, decision and artifact digest projections,
outcomes, gates and reason-code semantics are unchanged; v1 requests still produce v1 manifests
that replay as before. SDK `verify()` and `checkGitRegression()` keep their 1.0.0 inputs, results
and types. A request declaring `schemaVersion: "2.0.0"`, previously refused with
`SCHEMA_VERSION_UNSUPPORTED`, is now validated as v2 by CLI `verify`, `verifyV2()` and
`verifyCampaign()`. Container failures use new `CONTAINER_*` and `ISOLATION_MODE_CONFLICT` reason
codes with CLI exit code 4. The six new schemas are locked additively in
`conformance/schema-extensions.json`. New MCP tools also have legacy `testforge_*` names.

Scope: `trusted-local` stays explicitly `UNSANDBOXED` and still requires `--allow-unsafe-execution`.
Containers share the daemon host's kernel, and the daemon, the image and the engine remain trusted.
Only Linux daemons are supported, images must already be present, and AssertLedger does not bound
the workspace volume. MCP, evidence export, Agentic Test Profiles and benchmarks accept only v1.

## 1.0.0 — 2026-09-08

AssertLedger qualifies a committed JavaScript `node:test` regression against a declared buggy
revision, its correction and a neutral control. The same candidate bytes run in all three worlds;
only attributed assertion failures can count as detection. Evidence can be replayed without a model.

- High-level Git qualification through CLI, SDK and operator-enabled MCP.
- Static doctor plus explicitly authorized runtime probes for Node, discovery, reporter and attribution.
- Versioned reason-code explanations with matching CLI, SDK and MCP results.
- Project-local Codex and Claude Code configuration and skills, generic MCP descriptor, safe removal.
- English and French getting-started guides and a reproducible historical bug example.
- Fresh-consumer package checks on Windows/Linux and Node 22.15/24.
- Static discovery keeps progressing when context-free scanning encounters a zero-width token.

Compatibility: legacy `testforge` CLI/MCP names and the `TestForge` SDK alias remain available.
Existing wire major versions, schema identities and manifest digest projections are preserved.
Runtime doctor and diagnostic guidance are additive contracts; neither changes existing evidence.
Client connection preview now includes both configuration and skill content. Existing differing
configuration files are refused. Unsafe managed paths return `INIT_MANAGED_PATH_UNSAFE`.

Scope: trusted-local execution is explicitly unsandboxed. The Git workflow supports committed,
dependency-free JavaScript and stable file topology. Other test frameworks, dependency transport,
hostile-code isolation and empirical performance or adoption claims retain separate qualification.
