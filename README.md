# AssertLedger

**Does your regression test actually catch the bug?**

AssertLedger runs the same test against fixed code, a known fault and a neutral control.
You get a verdict, the observations behind it and an evidence file you can replay.

**English** · [Français](README.fr.md)

[Install](#install) · [Try the example](#try-the-example) · [Understand the result](#understand-the-result) · [Use your repository](#use-your-repository) · [Documentation](#documentation)

**v3.0.0 · 100% pure Rust (`#![forbid(unsafe_code)]`) · `node:test` & `bun:test` target adapters · CLI & MCP · MIT**

AssertLedger v3.0.0 ships as a standalone native binary (`assertledger`, with legacy alias
`testforge`) built from a 12-crate Rust workspace (`Cargo.toml` + `crates/*`). Installing or
contributing to AssertLedger requires **zero Node.js or TypeScript build tooling** — Node.js,
Bun, or Docker are only needed as target runtimes when verifying JS/TS repositories.

## Install

### Precompiled binaries (GitHub Releases)

Download the archive for your platform from
[GitHub Releases](https://github.com/hoklims/assertledger/releases) and verify its checksum
against `SHA256SUMS.txt`:

- Linux x64 (`x86_64-unknown-linux-gnu`, `.tar.gz`)
- Linux arm64 (`aarch64-unknown-linux-gnu`, `.tar.gz`)
- Windows x64 (`x86_64-pc-windows-msvc`, `.zip`)
- macOS arm64 (`aarch64-apple-darwin`, `.tar.gz`)

Each archive includes `assertledger` (`.exe` on Windows), the legacy `testforge` alias, `LICENSE`,
and `README.md`. Place the binary on your `PATH`, then run:

```sh
assertledger version
assertledger doctor .
```

### Build from source (Rust stable)

```sh
git clone --branch v3.0.0 https://github.com/hoklims/assertledger.git
cd assertledger
cargo build --release --bin assertledger
# Or install directly into ~/.cargo/bin:
cargo install --path crates/app
```

The [historical correction demo](examples/git-history/README.md) runs from the installed binary.
The source example below walks through the evidence step by step.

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
assertledger demo --allow-unsafe-execution
# Or inspect the complete manifest directly:
assertledger verify examples/node-test/request.json --allow-unsafe-execution --json
```

`demo` copies the shipped example to a disposable temporary directory and removes it afterward.
Its result demonstrates the installed AssertLedger binary only; it is not evidence about your
repository.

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

### Save and replay the evidence

Write the manifest directly from the CLI and replay it without re-running tests:

```sh
assertledger verify examples/node-test/request.json --allow-unsafe-execution --json > manifest.json
assertledger replay manifest.json --json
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
assertledger setup path/to/your-repository --client codex --dry-run
assertledger setup path/to/your-repository --client codex --write
```

Use `--client claude-code` for Claude Code. The preview is also the default when neither mode flag
is present. `setup` and `connect` configure the native `assertledger` binary automatically (with an
optional `ASSERTLEDGER_BIN` environment variable override). Setup checks every initialization and
connection target before its first managed-file write. If a connection conflict appears after
initialization, setup removes only init files that this invocation created and that still match its
exact bytes. Anything it cannot safely restore is reported as `PARTIAL_FAILURE` with exit code 5
and an explicit unresolved-file list.

`WOULD_CREATE` means a configuration can be planned. You still supply the candidate and controls.
The [initialization guide](docs/repository-init.md) explains `init`, the configuration and evidence
lock. Detection of a framework is not proof that AssertLedger can execute it.

After initialization, [runtime doctor](docs/runtime-doctor.md) can check the target runtime,
reporter, discovery and assertion attribution with `assertledger doctor --runtime --allow-unsafe-execution`.
For a refusal, use `assertledger explain CODE` to get a safe next action.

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
Replace the paths, revisions and neutral reason below with your own:

```sh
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

## Use it with an agent

An agent can propose a candidate; the deterministic Rust engine evaluates the observations.
Use the CLI, the [agent skill](integrations/skill/SKILL.md), or the
[MCP v2 stdio server](docs/reference.md#mcp-v2-over-stdio).

Run the MCP server directly over stdio (read-only by default — 37 tools; 48 tools only when
explicitly started with `--allow-unsafe-execution`):

```sh
assertledger mcp --root path/to/your-repository
```

Or generate a project-scoped Codex configuration pointing automatically at the native binary
(override with `ASSERTLEDGER_BIN` if needed):

```sh
assertledger connect path/to/your-repository --client codex
```

This previews the configuration and packaged skill. Add `--write` to install both; different
existing content is preserved and reported as a conflict. The generated MCP server starts read-only.
Candidate execution requires a separate explicit opt-in. See [developer entry points](docs/developer-experience.md)
for project trust and reload requirements.

Use `--client claude-code` for Claude Code or `--client mcp` for a generic descriptor.
`assertledger disconnect --client codex --write` removes only byte-identical owned files.
The [client guide](docs/client-connections.md) covers installation and removal.

## Documentation

| You want to… | Start here |
| --- | --- |
| Set up a repository | [Initialization](docs/repository-init.md) · [Static audit](docs/repository-audit.md) |
| Verify a Bun regression | [Bun migration](docs/migration-verification-v3.md) |
| Diagnose a blockage | [Runtime doctor](docs/runtime-doctor.md) · [Reason-code guidance](docs/diagnostics.md) |
| Try a historical correction | [Unicode-regexp example](examples/git-history/README.md) |
| Qualify a correction or connect Codex | [Git workflow](docs/git-regression.md) · [Developer entry points](docs/developer-experience.md) |
| Understand attribution, controls and digests | [Proof model](docs/proof-model.md) |
| Integrate the CLI or MCP | [Integration reference](docs/reference.md) |
| Review the Rust v3.0.0 architecture & ADRs | [Rust migration ADRs](docs/adr/rust-migration.md) · [Architecture](docs/architecture.md) |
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
`crates/core-rs`, static analysis in `crates/engine-rs`, subprocess execution in
`crates/engine-runtime-rs` (argv-only `Command::new`, zero shell strings), and preserve
`#![forbid(unsafe_code)]` across all 12 crates. Read [CONTRIBUTING.md](CONTRIBUTING.md),
[AGENTS.md](AGENTS.md), and [SECURITY.md](SECURITY.md).

**Compatibility:** AssertLedger is the current name. The legacy `testforge` binary alias and
versioned wire identifiers remain available so existing integrations and evidence can be replayed.
See the [migration guide](docs/migration-testforge-to-assertledger.md).

Licensed under [MIT](LICENSE).
