# AssertLedger

**Does your regression test actually catch the bug?**

AssertLedger runs the same test against fixed code, a known fault and a neutral control.
You get a verdict, the observations behind it and an evidence file you can replay.

**English** · [Français](README.fr.md)

[Quickstart](#quickstart-3-steps) · [Install](#install) · [Proof Explorer](#interactive-proof-explorer-assertledger-view) · [Try the example](#try-the-example) · [Use your repository](#use-your-repository) · [AI Agents & MCP](#1-click-ai-agent--mcp-onboarding) · [GitHub Action](#official-github-action) · [Documentation](#documentation)

**v3.20.0 · 100% pure Rust (`#![forbid(unsafe_code)]`) · 6 native adapters (`node:test`, `bun:test`, `vitest`, `jest`, `cargo-test`, `pytest`) · Schema v7.0.0 · MCP Apps (`SEP-1865`) · MIT**

AssertLedger v3.20.0 ships as a standalone native binary (`assertledger`, with legacy alias
`testforge`) built from a 12-crate Rust workspace (`Cargo.toml` + `crates/*`). Installing or
contributing to AssertLedger requires **zero Node.js or TypeScript build tooling** — Cargo,
Vitest, Bun, Node.js, or Docker are only needed as target runtimes when verifying repositories.

## Quickstart (2 steps)

1. **Install the verified native binary:**
   ```sh
   # macOS / Linux:
   curl -fsSL https://hoklims.github.io/assertledger/install.sh | sh
   ```
   ```powershell
   # Windows (PowerShell):
   irm https://hoklims.github.io/assertledger/install.ps1 | iex
   ```
2. **Run the guided onboarding inside any project:**
   ```sh
   # Safe read-only preview (checks your repo, assistants, and existing proofs):
   assertledger start

   # Full 1-command onboarding (plugs your AI assistants + runs the 3-world demo + opens Simple View):
   assertledger start --write --allow-unsafe-execution --open
   ```
   Or install directly via native agent ecosystems:
   ```sh
   npx skills add hoklims/assertledger
   claude plugin add hoklims/assertledger
   ```
   Inside MCP Apps-compatible hosts (`SEP-1865`), proof tools also render the interactive inline
   proof card (`ui://assertledger/proof-card.html`) directly in chat or in the Antigravity side pane.

## Install

### 1-Line Install (recommended)

**macOS / Linux:**

```sh
curl -fsSL https://hoklims.github.io/assertledger/install.sh | sh
```

**Windows (PowerShell):**

```powershell
irm https://hoklims.github.io/assertledger/install.ps1 | iex
```

Both installers download the matching release archive and **verify its SHA-256 checksum against
`SHA256SUMS.txt` before installing** `assertledger` (and the legacy `testforge` alias). After
installation, verify with:

```sh
assertledger version
assertledger doctor .
```

### Package managers & build from source

- **Homebrew** (macOS arm64 / Linux): formula template in [`packaging/homebrew/assertledger.rb`](packaging/homebrew/assertledger.rb)
  ```sh
  brew install ./packaging/homebrew/assertledger.rb
  ```
- **Scoop** (Windows x64): manifest in [`packaging/scoop/assertledger.json`](packaging/scoop/assertledger.json)
  ```powershell
  scoop install ./packaging/scoop/assertledger.json
  ```
- **Cargo** (Rust stable, edition 2024):
  ```sh
  git clone --branch v3.20.0 https://github.com/hoklims/assertledger.git
  cd assertledger
  cargo install --path crates/app
  ```

### Precompiled binaries & SLSA provenance (GitHub Releases)

Download the archive for your platform from
[GitHub Releases](https://github.com/hoklims/assertledger/releases):

- Linux x64 (`x86_64-unknown-linux-gnu`, `.tar.gz`)
- Linux arm64 (`aarch64-unknown-linux-gnu`, `.tar.gz`)
- Windows x64 (`x86_64-pc-windows-msvc`, `.zip`)
- macOS arm64 (`aarch64-apple-darwin`, `.tar.gz`)

Verify both its checksum against `SHA256SUMS.txt` and its signed **SLSA build provenance** via
GitHub CLI:

```sh
gh attestation verify <archive> --repo hoklims/assertledger
```

Each archive includes `assertledger` (`.exe` on Windows), the legacy `testforge` alias, `LICENSE`,
and `README.md`. The [historical correction demo](examples/git-history/README.md) runs directly
from the installed binary.

## Interactive Proof Explorer (`assertledger view`)

Generate a self-contained, offline-ready HTML Proof Explorer from a demo run, a verification
campaign, or any saved `manifest.json` — with zero CDN calls and zero external dependencies:

```sh
# Run the shipped example and emit a standalone interactive report:
assertledger demo --allow-unsafe-execution --report-html report.html

# Open any saved manifest in your browser or save it as a standalone HTML file:
assertledger view manifest.json --open
assertledger view manifest.json --out report.html
```

What you get inside the Proof Explorer:

- **Simple View by Default**: Opens directly on a non-technical verdict banner, plain-language
  explanation of selected vs. rejected candidate tests, and a 1-click **Tamper Test** — with full
  SHA-256 digests, the 6-gate pipeline, and raw per-attempt observations cleanly collapsed under
  **Technical details**.
- **3-Worlds Matrix**: Every candidate test evaluated against Fixed code (`REFERENCE`), Known fault
  (`TARGET`), and Neutral control (`NEUTRAL`), separating strong detections, `WEAK_ORACLE` tests,
  and operational errors (timeouts and crashes never count as bug detections).
- **Side-by-Side Bug ↔ Test Inspector**: Click any row or cell to inspect world fault details,
  candidate gates, per-attempt observations, exit codes, durations, and actionable next steps.
- **Live 4-Rail Tamper Lab**: Recomputes canonical JSON + SHA-256 `decisionDigest` and
  `artifactDigest`, schema validity, and deterministic decision semantics right in the browser —
  edit any field in the Tamper Lab to watch the integrity rails fail in real time.
- **Zero-Upload Drag & Drop**: Inspect any local `manifest.json` directly in your browser on GitHub
  Pages at **[https://hoklims.github.io/assertledger/](https://hoklims.github.io/assertledger/)**
  (100% client-side, zero network upload).
- **Real Public Showcase**: Explore a real sealed `node-test` proof contrasting `WEAK_ORACLE`,
  `PROCESS_CRASH`, and `VERIFIED` at
  **[https://hoklims.github.io/assertledger/showcase.html](https://hoklims.github.io/assertledger/showcase.html)**,
  or replay all committed proofs from [`examples/agent-bug-showcase/`](examples/agent-bug-showcase/README.md)
  (`node-test`, `bun-test`, and `cargo-test`, plus `pytest` and `jest` v7 recipes).

## A passing test can miss the bug

Suppose `isEven(2)` should return `true`. A regression accidentally inverts the implementation.

```js
// Both tests pass on the correct implementation.
assert.equal(typeof isEven(2), "boolean"); // Also passes when the answer is wrong.
assert.equal(isEven(2), true);             // Detects this particular regression.
```

AssertLedger makes that distinction explicit:

| Same candidate test | Fixed code | Known fault | Neutral control | Result |
| --- | --- | --- | --- | --- |
| “Returns a boolean” | Pass | Pass | Pass | `WEAK_ORACLE` for this fault |
| “Two is even” | Pass | Assertion failure | Pass | Eligible for selection |
| Test crashes or times out | — | Operational error | — | No credited detection |

The operator supplies the fault and the neutral control. AssertLedger does not invent their meaning.
Repeated runs and base tests check that the observed difference can be attributed to the candidate.

```mermaid
flowchart LR
    T[Same candidate test] --> R[Fixed code]
    T --> B[Known fault]
    T --> N[Neutral control]
    R --> E[Recorded observations]
    B --> E
    N --> E
    E --> V[Deterministic verdict]
    V --> M[Replayable evidence]
```

## Try the example

The bundled example targets Node.js (`node:test`, requiring Node.js 22.15+ as the target runtime).
It contains a correct parity function, an inverted version, a neutral equivalent, and the two
tests above. Inspect [its request](examples/node-test/request.json), then run:

```sh
assertledger demo --brief
assertledger demo --allow-unsafe-execution
# Generate an interactive HTML Proof Explorer at the same time:
assertledger demo --allow-unsafe-execution --report-html report.html
# Or emit the complete machine-readable manifest:
assertledger verify examples/node-test/request.json --allow-unsafe-execution --json
```

`demo` copies the shipped example to a disposable temporary directory and removes it afterward.
Its result demonstrates the installed AssertLedger binary only; it is not evidence about your
repository. Pass `--brief [--lang fr|en]` on `verify`, `replay`, `demo`, `doctor`, or `check` for a
jargon-free 3–5 line summary (zero ANSI escape codes). On interactive terminals, standard commands
print concise human-readable summaries (honoring `NO_COLOR` and `TERM=dumb`); passing `--json`
always emits 100% pure machine-readable JSON on stdout with zero ANSI escape sequences.

> **Run trusted code only.** `--allow-unsafe-execution` authorizes local code execution.
> This backend is explicitly **UNSANDBOXED**. Use a trusted checkout; it cannot contain hostile code.

Expected decision:

```json
{
  "status": "VERIFIED",
  "selectedCandidateIds": ["strong"],
  "reasonCodes": ["POLICY_SATISFIED"]
}
```

That is the `decision` section of the full manifest. The `weak` candidate is marked `WEAK_ORACLE`.
The manifest also records the controls, attempts, observed outcomes, digests and execution limits.

### Save, replay, and explore the evidence

Write the manifest directly from the CLI, replay it without re-running tests, or open it in the
Proof Explorer:

```sh
assertledger verify examples/node-test/request.json --allow-unsafe-execution --json > manifest.json
assertledger replay manifest.json --json
assertledger view manifest.json --open
```

All five replay fields should be `true`: `valid`, `schemaValid`, `decisionDigestValid`,
`artifactDigestValid` and `decisionSemanticsValid`. Replay requires no model and does not run tests again.

## Understand the result

| Campaign verdict | What it tells you | Next step |
| --- | --- | --- |
| `VERIFIED` | Selected tests meet the declared policy for these worlds and attempts. | Review the fault, controls and evidence before accepting the test. |
| `REJECTED` | No candidate meets the declared policy. | Read candidate reasons; strengthen the assertion or correct the declared worlds. |
| `INCONCLUSIVE` | The observations do not support a stable decision. | Inspect unstable runs, discovery and operational errors. |
| `ENGINE_ERROR` | The campaign could not produce a usable result. | Fix the environment or configuration, then rerun. |

A timeout, syntax error, collection failure or process crash **never counts as a detected bug**.
A rejection concerns the declared fault model; the test may still have value elsewhere.

Replay checks integrity and decision consistency. It does **not** authenticate whoever produced the
observations, prove general program correctness or guarantee permanent freedom from flaky tests.

## Use your repository

Start with a static diagnostic. It reads the repository without running its tests or writing files:

```sh
assertledger doctor path/to/your-repository
assertledger doctor path/to/your-repository --json
```

To preview initialization and a read-only agent connection as one conflict-checked operation:

```sh
assertledger setup path/to/your-repository --client mcp-json --dry-run
assertledger setup path/to/your-repository --client mcp-json --write
```

Supported `--client` targets are `mcp-json` (universal `.mcp.json`), `cursor`, `vscode`, `codex`,
and `claude-code`. Preview is the default when neither mode flag is present. `setup` and `connect`
configure the native `assertledger` binary automatically (with an optional `ASSERTLEDGER_BIN`
environment variable override). Setup checks every initialization and connection target before its
first managed-file write. If a connection conflict appears after initialization, setup removes only
init files that this invocation created and that still match its exact bytes. Anything it cannot
safely restore is reported as `PARTIAL_FAILURE` with exit code 5 and an explicit unresolved-file list.

`WOULD_CREATE` means a configuration can be planned. You still supply the candidate and controls.
The [initialization guide](docs/repository-init.md) explains `init`, the configuration and evidence
lock. Detection of a framework is not proof that AssertLedger can execute it.

After initialization, [runtime doctor](docs/runtime-doctor.md) can check the target runtime,
reporter, discovery and assertion attribution with `assertledger doctor --runtime --allow-unsafe-execution`.
For a refusal, use `assertledger explain CODE` to get a safe next action.

### Native Rust (`cargo-test`) & Vitest (`vitest`) — Schema v6.0.0

AssertLedger v3.12.0 adds first-class fail-closed adapters for **Cargo (`cargo-test`)** and
**Vitest (`vitest`)** alongside `node-test` and `bun-test`, via additive schema `6.0.0`
(`assertledger schema verification-request-v6` / `evidence-manifest-v6`):

- **`cargo-test`** (Rust): runs `cargo test --no-fail-fast` with an isolated run-scoped `CARGO_TARGET_DIR`
  (zero mutation of your repo's `target/`, full per-run isolation, and `RUSTC_WRAPPER` compatible), classifying compile errors as
  `COMPILE_FAILURE`, runtime panics (`unwrap()`, out-of-bounds, `todo!()`, overflow) as
  `PROCESS_CRASH`, and attributing only genuine Rust assertions (`assert!`, `assert_eq!`,
  `assert_ne!`) in candidate tests.
- **`vitest`** (TypeScript/JavaScript): runs `vitest run --reporter=json --outputFile=...`
  (directly via `node <repo>/node_modules/vitest/vitest.mjs` on Windows/macOS/Linux without shell
  or `.cmd` shims), classifying syntax/transform errors as `COMPILE_FAILURE`, `unhandledErrors` as
  `COLLECTION_FAILURE`, `TypeError`/`ReferenceError`/generic `Error` crashes as `PROCESS_CRASH`,
  and attributing only genuine Vitest/Chai/Node `AssertionError` failures in candidate files.
- Both work with `assertledger verify` (`schemaVersion: "6.0.0"` or `"7.0.0"`), `assertledger check` (auto-detecting
  `.rs` files and `vitest` imports), and `assertledger doctor` / `init`.

### Native Jest (`jest`) & Python (`pytest`) — Schema v7.0.0

AssertLedger v3.20.0 expands native fail-closed verification to **6 official adapters** via
additive schema `7.0.0` (`assertledger schema verification-request-v7` / `evidence-manifest-v7`,
while keeping all 62 v1–v6 schemas byte-identical):

- **`jest`** (JavaScript/TypeScript): runs `jest --maxWorkers=1 --workerThreads=false --no-cache --watchAll=false`
  directly via `node` (zero shells or `.cmd` shims) in a two-process `--permission`-sandboxed
  worker with an Oxc `@jest/globals` integrity guard, frozen `node:assert` preload, proxy-safe
  CommonJS reporter, and Docker container isolation.
- **`pytest`** (Python): runs `pytest` with a pure-Rust Python 3 integrity guard, hardened
  2-process coordinator/plugin HMAC isolation, audit/monitoring capability revocation, and Docker
  container isolation.

### Zero-Friction Daily Proof Loop (`check --changed`, `--neutral auto`, `--mode dev|release`)

- `assertledger check --changed` automatically resolves `--base auto` (`@{upstream}` or closest
  merge-base), changed regression tests, and a fail-closed disjoint `--neutral auto` ancestor
  (`GIT_NEUTRAL_AUTO_NOT_FOUND` if none exists).
- `--mode dev` (`requiredAttempts: 1`) speeds up in-progress checks and labels outputs
  `[DEV / 1 attempt — not release-sealed]`; `hook git --strict` continues to refuse dev manifests
  (`DEV_PROOF_NOT_RELEASE_SEALED`) until sealed with the default `--mode release` (`requiredAttempts: 2`).
- The official GitHub Action defaults `neutral` to `"auto"` on `pull_request` events and supports
  an optional `mode` input while preserving its security guard against unsandboxed PR comments.

### Standalone Proof Engine (zero hooks, zero gate duplication)

Already have your own quality gate or AI harness? You do **not** need `assertledger install`,
Git hooks, or MCP integration. Use AssertLedger purely as a stateless, fail-closed proof CLI:

```sh
assertledger verify request.json --allow-unsafe-execution --json > manifest.json
assertledger replay manifest.json --brief
```

### Custom Test Runners (`testforge-command` — e.g. Luau, Go, Zig)

Any language or custom test harness (such as **Luau** / Lune / Roblox CLI) plugs into AssertLedger
with `adapter.kind = "testforge-command"` (`protocolVersion: "1.0.0"`). AssertLedger invokes your
executable (argv-only, no shell) with `TESTFORGE_RESULT_FILE` and `TESTFORGE_CANDIDATE_FILES` set;
your runner simply writes a tiny JSON verdict to `$TESTFORGE_RESULT_FILE`:

```json
{
  "protocolVersion": "1.0.0",
  "outcome": "ASSERTION_FAILURE",
  "testsDiscovered": 2,
  "candidateTestsDiscovered": 1,
  "attributed": true
}
```

Exit `0` for `PASS`, non-zero for `ASSERTION_FAILURE` (or `PROCESS_CRASH` / `COMPILE_FAILURE` /
`TIMEOUT`, which AssertLedger always rejects fail-closed as non-detections).

### Bun 1.4.4

For a `bun:test` repository, run `assertledger doctor . --framework bun:test`. After `init` and
the runtime doctor, author v3 regression candidates using the bundled `assertSame` helper.
The Bun adapter pins version 1.4.4 and attributes failures from this helper. Native Bun `expect`
failures remain operational failures and cannot count as target detection. See the
[Bun migration guide](docs/migration-verification-v3.md) for the request, execution and replay
contract. The execution mode is explicitly unsandboxed and intended for trusted local code.
The qualified runtime moved from 1.4.2; see the
[Bun 1.4.4 migration note](docs/migration-bun-1.4.4.md).
To verify an existing `bun:test` test by name, or to replay a recorded red/green witness, use a v4
request or `import-witness`, which also run in a container or a declared Windows-native backend; see
the [v4 migration guide](docs/migration-verification-v4.md). A v5 request or a v2 witness runs the
test in its package with the package's `bunfig.toml`, through the links of an isolated install; see
the [v5 migration guide](docs/migration-verification-v5.md).

### Qualify a committed regression test

Choose the buggy commit (`BEFORE`), its correction (`AFTER`) and a neutral control (`NEUTRAL`).
The candidate comes from `AFTER`; the exact same bytes run in all three worlds.

`check` provides smart defaults when omitted (`--before HEAD~1`, `--after HEAD`,
`--out .assertledger/check-evidence`) and a safe `--dry-run` mode that prints the resolved
campaign plan without executing any tests or requiring `--allow-unsafe-execution`:

```sh
# Safe preview (no test execution, exit 0):
assertledger check . --neutral NEUTRAL --neutral-reason "Explain why this control preserves the expected behavior" --test tests/regression.test.js --base-test tests/base.test.js --dry-run

# Full execution (explicit opt-in required):
assertledger check path/to/your-repository --before BEFORE --after AFTER --neutral NEUTRAL --neutral-reason "Explain why this control preserves the expected behavior" --test tests/regression.test.js --base-test tests/base.test.js --out .assertledger/evidence-001 --allow-unsafe-execution
```

| Required for this first Git workflow | Why |
| --- | --- |
| Committed JavaScript `node:test` candidate | Each world receives the same recorded test. |
| No declared runtime dependencies | This workflow does not install or transport dependencies. |
| An unchanged base test in every revision | The control must not change with the correction. |
| The same file paths, apart from the candidate | File additions, deletions and renames are not qualified yet. |

The command saves `summary.md`, `executed-request.json` and `manifest.json` in a new output directory.
`manifest.json` is published last; its presence marks a complete result. The saved request refers to
a temporary snapshot that has been removed; preserve the Git revisions if you need to run again.
Read the [Git workflow guide](docs/git-regression.md) for limits and neutral-control semantics.

## 1-Click AI Agent / MCP Onboarding

An agent can propose a candidate; the deterministic Rust engine evaluates the observations.
Every generated MCP configuration starts **read-only by default (37 tools)**; execution tools
(**48 tools**) require an explicit operator opt-in (`--allow-unsafe-execution`). Generated lifecycle
hooks are strictly **advisory and non-blocking by default** (`--strict` is opt-in).

### 1-Command Universal Plug & Play (`assertledger plug` / `unplug`)

```sh
# Preview auto-detected assistants & Git hooks (safe dry-run by default):
assertledger plug .

# Apply read-only MCP config, portable skill, and advisory hooks with SHA-256 ownership lock:
assertledger plug . --write

# Cleanly remove only AssertLedger-owned files and entries:
assertledger unplug . --write
```

### Native Ecosystem Bundles & MCP Apps (`SEP-1865`)

- **Universal Agent Skill (`agentskills.io`)**:
  ```sh
  npx skills add hoklims/assertledger
  ```
  Ships `.agents/skills/assertledger/SKILL.md`.
- **Claude Code Plugin** (`.claude-plugin/plugin.json` + `hooks/hooks.json`, read-only MCP +
  advisory `Stop` hook):
  ```sh
  claude plugin add hoklims/assertledger
  ```
- **Antigravity Plugin** (`packaging/antigravity/`): bundles `plugin.json`, read-only
  `mcp_config.json`, `hooks.json`, `skills/assertledger/SKILL.md`, and exposes the `aux_pane`
  entrypoint (`AssertLedger Proof`) via `assertledger_provider`.
- **MCP Apps Inline Proof Card (`ui://assertledger/proof-card.html`, `text/html;profile=mcp-app`)**:
  MCP Apps-compatible hosts automatically render a self-contained visual verdict card alongside
  `replay`, `doctor`, `provider`, `verify`, `check`, and `qualify` results — synced to the host's
  light/dark theme with a 1-click **Tamper Test** and collapsed technical details.
- **Stateless Rust Lifecycle Hooks**:
  ```sh
  assertledger hook claude-code
  assertledger hook cursor
  assertledger hook codex
  assertledger hook git
  ```
  Reads bounded stdin JSON (up to 1 MiB), auto-discovers the latest local manifest, replays it in
  memory (~5 ms), and emits a concise advisory summary (add `--strict` to block on invalid or
  tampered evidence).

### Universal `.mcp.json` & client-specific setup

```sh
# Universal .mcp.json (Claude Code, Cursor, VS Code, Antigravity):
assertledger setup . --client mcp-json --write

# Or target a specific client directly (connect previews by default; add --write to apply):
assertledger connect . --client cursor --write
assertledger connect . --client vscode --write
assertledger connect . --client codex --write
assertledger connect . --client claude-code --write
```

### Quick CLI & deeplink install

- **Claude Code CLI**:
  ```sh
  claude mcp add assertledger -- assertledger mcp --root .
  ```
- **Cursor deeplink** (read-only):
  `cursor://anysphere.cursor-deeplink/mcp/install?name=assertledger&config=eyJjb21tYW5kIjoiYXNzZXJ0bGVkZ2VyIiwiYXJncyI6WyJtY3AiLCItLXJvb3QiLCIuIl19`
- **VS Code deeplink** (read-only):
  `vscode:mcp/install?%7B%22name%22%3A%22assertledger%22%2C%22command%22%3A%22assertledger%22%2C%22args%22%3A%5B%22mcp%22%2C%22--root%22%2C%22.%22%5D%7D`
- **Direct stdio server**:
  ```sh
  assertledger mcp --root path/to/your-repository
  ```

`assertledger connect . --client mcp` prints a generic stdio descriptor without writing files.
`assertledger disconnect . --client <target> --write` removes only byte-identical owned files.
See the [client connections guide](docs/client-connections.md), the
[portable agent skill](.agents/skills/assertledger/SKILL.md), and the
[MCP v2 stdio reference](docs/reference.md#mcp-v2-over-stdio).

## Official GitHub Action

Use `hoklims/assertledger@v3` in GitHub Actions for instant verified binary installation, a
Markdown PR Job Summary (`$GITHUB_STEP_SUMMARY`), and a downloadable standalone HTML Proof Explorer
artifact:

```yaml
name: AssertLedger Evidence

on: [pull_request]

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false

      - name: Prove regression test on this PR
        id: assertledger
        uses: hoklims/assertledger@v3
        with:
          command: check
          # before defaults to merge-base(PR base, PR head); after defaults to PR head;
          # test & base-test are auto-detected from the diff when omitted!
          # neutral MUST be a bug-free commit that preserves the expected behavior.
          neutral: ${{ github.event.pull_request.head.sha }}
          neutral-reason: "Replace with an independent bug-free commit ref that preserves expected behavior"
          allow-unsafe-execution: "true" # Or pass container-image: node@sha256:... for untrusted forks
          report-html: assertledger-report.html
          summary: "true" # For sticky PR comments, run `command: replay` + `comment-on-pr: "true"` in a separate job (see examples/github-actions/assertledger-pr-check.yml)

      - name: Upload Proof Explorer report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: assertledger-proof-explorer
          path: ${{ steps.assertledger.outputs.report-html }}
```

`allow-unsafe-execution` defaults to `'false'` and `comment-on-pr` defaults to `'false'`. Leave `command` empty to use the action in
install-only mode (putting the verified `assertledger` binary on `PATH`), or set `command` to
`check`, `doctor`, `demo`, `verify`, or `replay`. See [`examples/github-actions/assertledger-pr-check.yml`](examples/github-actions/assertledger-pr-check.yml)
and [docs/reference.md](docs/reference.md#github-action-actionyml) for all inputs and outputs.

## Documentation

| You want to… | Start here |
| --- | --- |
| Connect an AI agent or IDE | [Client connections](docs/client-connections.md) · [Developer entry points](docs/developer-experience.md) |
| Set up a repository | [Initialization](docs/repository-init.md) · [Static audit](docs/repository-audit.md) |
| Verify a Bun regression | [Bun migration](docs/migration-verification-v3.md) |
| Diagnose a blockage | [Runtime doctor](docs/runtime-doctor.md) · [Reason-code guidance](docs/diagnostics.md) |
| Try a historical correction | [Unicode-regexp example](examples/git-history/README.md) |
| Qualify a committed correction | [Git workflow](docs/git-regression.md) |
| Understand attribution, controls and digests | [Proof model](docs/proof-model.md) |
| Integrate the CLI, Action, or MCP | [Integration reference](docs/reference.md) |
| Review the Rust architecture & ADRs | [Rust migration ADRs](docs/adr/rust-migration.md) · [Architecture](docs/architecture.md) |
| Verify the distributed release | [Distribution checks](docs/distribution.md) · [CI evidence](docs/ci.md) |
| Extend an adapter | [Adapter protocol](docs/adapter-protocol.md) |
| Review the 1.0 scope | [Release criteria](docs/release-1.0.md) · [Roadmap](docs/roadmap.md) |
| Explore advanced evaluation work | [Profiles](docs/agentic-test-profile.md) · [Benchmarks](docs/agentic-benchmark.md) · [Calibration](docs/agentic-corpus-plan.md) · [Campaign duration](benchmarks/campaign-profile/README.md) |

Scientific profiles and calibration retain their own evidence requirements. Their presence does
not establish an improvement on an external product or a measured product-market fit.

## Contribute

Building and testing AssertLedger requires only a stable Rust toolchain (edition 2024):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin assertledger
```

Add a failing behavioral test for public contract changes. Keep deterministic decision logic in
`crates/core`, static analysis in `crates/engine`, subprocess execution in
`crates/engine-runtime` (argv-only `Command::new`, zero shell strings), and preserve
`#![forbid(unsafe_code)]` across all 12 crates. Read [CONTRIBUTING.md](CONTRIBUTING.md),
[AGENTS.md](AGENTS.md), and [SECURITY.md](SECURITY.md).

**Compatibility:** AssertLedger is the current name. The legacy `testforge` binary alias and
versioned wire identifiers remain available so existing integrations and evidence can be replayed.
See the [migration guide](docs/migration-testforge-to-assertledger.md).

Licensed under [MIT](LICENSE).
