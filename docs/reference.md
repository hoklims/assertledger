# CLI and MCP reference

[Back to the introduction](../README.md) · [Introduction en français](../README.fr.md)

## JSON CLI

This reference uses the installed `assertledger` binary. When working from the source branch, build
first with `cargo build --release --bin assertledger` and replace `assertledger` with
`./target/release/assertledger` (or `.\target\release\assertledger.exe` on Windows).

For a first run, use `assertledger doctor .` and the [Git qualification guide](git-regression.md).
`assertledger connect . --client mcp-json` previews a universal read-only `.mcp.json` configuration
(also supporting `--client cursor`, `--client vscode`, `--client codex`, `--client claude-code`,
and `--client mcp`); see [client connections](client-connections.md) and
[developer entry points](developer-experience.md) for creation, conflicts and trust requirements.

```sh
assertledger plug . --dry-run --json
assertledger plug . --write --brief --lang en
assertledger unplug . --write
assertledger hook claude-code --root .
assertledger hook cursor --root .
assertledger hook codex --root .
assertledger hook git --root .
assertledger init . --dry-run --json
assertledger init . --json
assertledger setup . --client mcp-json --dry-run --json
assertledger setup . --client mcp-json --write --json
assertledger connect . --client cursor --write
assertledger connect . --client vscode --write
assertledger demo --brief --lang en
assertledger demo --allow-unsafe-execution --json
assertledger demo --allow-unsafe-execution --report-html report.html
assertledger check . --neutral NEUTRAL --neutral-reason "..." --test tests/reg.test.js --base-test tests/base.test.js --dry-run
assertledger view manifest.json --open
assertledger view manifest.json --out report.html
assertledger audit . --json
assertledger analyze . --json
assertledger schema verification-request --json
assertledger verify assertledger.request.json --allow-unsafe-execution --brief --lang en
assertledger verify assertledger.request.json --allow-unsafe-execution --json
assertledger verify assertledger.request.json --allow-unsafe-execution --report-html report.html
assertledger verify assertledger.container-request.json --container-runtime '["docker"]' --json
assertledger verify assertledger.windows-request.json --allow-windows-native-execution --json
assertledger import-witness witness.json --out evidence --allow-unsafe-execution --json
assertledger replay assertledger.manifest.json --brief --lang en
assertledger replay assertledger.manifest.json --json
assertledger provider --json
assertledger export assertledger.export-request.json --json
assertledger export-replay assertledger.evidence-export.json --json
assertledger profile assertledger.profile-request.json --json
assertledger profile-replay assertledger.profile-report.json --json
assertledger profile-v2 assertledger.profile-v2-request.json --json
assertledger profile-v2-replay assertledger.profile-v2-report.json --json
assertledger benchmark assertledger.benchmark-request.json --json
assertledger benchmark-replay assertledger.benchmark-artifact.json --json
assertledger benchmark-acquire assertledger.benchmark-acquisition-request.json --allow-unsafe-execution --json
assertledger benchmark-acquire-replay assertledger.benchmark-acquisition-result.json --json
assertledger mcp --root .
# Operator-only opt-in: assertledger mcp --root . --allow-unsafe-execution
```

Every command above also runs identically under the legacy `testforge` binary name.

On interactive terminals, human-readable commands (`demo`, `verify`, `replay`, `doctor`, `check`)
emit concise colored verdict headers and tables (respecting `NO_COLOR` and `TERM=dumb`). Whenever
`--json` is passed, stdout is strictly pure machine-readable JSON with zero ANSI escape sequences.

### Ultra-concise output (`--brief` and `--lang fr|en`)

`verify`, `replay`, `demo`, `doctor`, and `check` (as well as `plug` / `unplug`) accept `--brief`
and `--lang <fr|en>`:

- **Language selection**: `--lang fr|en` takes precedence; when omitted, AssertLedger checks
  `ASSERTLEDGER_LANG`, `LC_ALL`, and `LANG` (`fr*` selects French, otherwise English).
- **Format**: 3–5 lines of plain text (< 60 tokens, zero ANSI escape codes, zero emojis) using
  plain-language status tags (`[OK]` / `[FAIL]` / `[INFO]` in EN; `[OK]` / `[NON]` / `[INFO]` in
  FR), human translations of common reason codes (`WEAK_ORACLE`, `TARGET_STRENGTH_INSUFFICIENT`,
  `PROCESS_CRASH`, `TIMEOUT`, `COMPILE_ERROR`, `COLLECTION_ERROR`, `REGRESSION`, `FLAKY`,
  `TAMPERED`, etc.), and one clear next action.
- **Purity**: `--json` output is strictly unchanged; combining `--brief` and `--json` returns a
  usage error with exit code `64`.

### Universal Plug & Play (`plug` / `unplug`) and native bundles

```sh
assertledger plug [repository] [--harness auto|all|claude-code|cursor|codex|vscode|antigravity|git] [--dry-run|--write] [--json] [--brief] [--lang fr|en]
assertledger unplug [repository] [--harness auto|all|claude-code|cursor|codex|vscode|antigravity|git] [--dry-run|--write] [--json] [--brief] [--lang fr|en]
```

- **Preview by default**: omitting `--write` runs in `--dry-run` mode and writes nothing.
- **Auto-detection (`--harness auto`)**: detects `.claude`/`CLAUDE.md` (`claude-code`), `.cursor`
  (`cursor`), `.codex`/`AGENTS.md` (`codex`), `.vscode` (`vscode`), `.gemini`/`.antigravity`
  (`antigravity`), and `.git` (`git`).
- **Managed writes**: installs `.agents/skills/assertledger/SKILL.md`, merges strictly read-only
  MCP server entries (`assertledger mcp --root .`) into `.mcp.json` / `.cursor/mcp.json` /
  `.vscode/mcp.json` without overwriting unrelated servers, merges advisory hooks into
  `.claude/settings.json` (`hooks.Stop`), `.cursor/hooks.json`, or `.git/hooks/pre-push` (tagged
  with `# assertledger-managed-hook`), and records SHA-256 ownership in
  `.assertledger/plug.lock.json`.
- **Conflict refusal & rollback**: foreign `"assertledger"` MCP entries, malformed JSON, or
  foreign `.git/hooks/pre-push` files report `CONFLICT` before writing. `assertledger unplug --write`
  removes only AssertLedger-owned files and merged entries matching the lock.
- **Native bundles**: `.agents/skills/assertledger/SKILL.md` (`npx skills add hoklims/assertledger`),
  `.claude-plugin/plugin.json` + `hooks/hooks.json` (`claude plugin add hoklims/assertledger`), and
  `packaging/antigravity/` (`plugin.json`, `mcp_config.json`, `hooks.json`,
  `skills/assertledger/SKILL.md`).

### Stateless Rust lifecycle hooks (`hook`)

```sh
assertledger hook <claude-code|cursor|codex|git> [--root DIR] [--manifest PATH] [--strict] [--lang fr|en]
```

- Reads bounded stdin (maximum 1 MiB; safely handles empty or non-JSON stdin and extracts `cwd`,
  `workspace_root`, or `hook_event_name` when JSON is present).
- When `--manifest` is omitted, searches the root directory in deterministic order:
  1. `.assertledger/last-manifest.json`
  2. `preuve.json`
  3. `manifest.json`
  4. `proof.json`
  5. `assertledger-manifest.json`
- Runs deterministic in-memory Rust replay (~5 ms) and formats the `--brief` summary per harness:
  - `claude-code`: JSON `{"continue": true, "systemMessage": "<brief>", "hookSpecificOutput": {"hookEventName": "<event|Stop>", "additionalContext": "<brief>"}}` (`continue: false` + exit `2` on invalid/tampered manifest with `--strict`).
  - `cursor`: JSON `{"continue": true, "userMessage": "<brief>", "agentMessage": "<brief>"}` (`continue: false` + exit `2` on failure with `--strict`).
  - `codex`: JSON `{"status": "ok"|"failed"|"missing", "summary": "<brief>"}` (exit `1` on failure with `--strict`).
  - `git`: plain-text `--brief` summary (exit `0` by default; exit `1` on failure with `--strict`).
  - On an explicit `Stop` event, strict agent hooks report intact evidence that is not current without blocking;
    `git --strict` still refuses it. See [What makes a proof current](client-connections.md#what-makes-a-proof-current).

### Progressive `check` defaults and `--dry-run`

`check` supports additive defaults when omitted:
- `--before` defaults to `HEAD~1`
- `--after` defaults to `HEAD`
- `--out` defaults to `.assertledger/check-evidence`

`--neutral`, `--neutral-reason`, `--test`, and `--base-test` remain explicitly declared. Passing
`--dry-run` resolves and prints the planned regression check (human output or `--json`) and exits
`0` without executing tests or requiring `--allow-unsafe-execution`. Actual test execution still
strictly requires `--allow-unsafe-execution` or `--container-image`.

### Interactive Proof Explorer (`view` and `--report-html`)

`assertledger view <manifest.json> [--open] [--out <path>]` renders a single, self-contained,
zero-CDN HTML Proof Explorer embedded directly in the native binary. `demo` and `verify` also
accept `--report-html <path>` to write the same standalone report alongside their normal output
(without altering `--json` stdout when both flags are passed).

The generated HTML report opens in **Simple View by default** and includes:
- **Simple View & Technical Details Toggle**: plain-language verdict banner, clear explanation of
  selected vs. rejected tests, and a 1-click **Tamper Test** upfront; full SHA-256 digests, the
  6-gate pipeline, raw observations, and environment metadata are collapsed by default under
  **Technical details**.
- **3-Worlds Matrix**: candidate outcomes across Fixed code (`REFERENCE`), Known fault (`TARGET`),
  and Neutral control (`NEUTRAL`).
- **Side-by-Side Bug ↔ Test Inspector**: declared world files, candidate gates, per-attempt
  observations, exit codes, durations, and next actions.
- **Live 4-Rail Tamper Lab**: client-side canonical JSON + SHA-256 recomputation (`decisionDigest`,
  `artifactDigest`, schema validity, and decision semantics) plus zero-upload local Drag & Drop
  (also hosted at `https://hoklims.github.io/assertledger/`).

`analyze` takes the repository root and `--json` only; its output is always JSON. Any other option
exits 64 with the usage and writes nothing to stdout. To leave an entry out of the analyzed set,
declare it with `init --exclude NAME`: `analyze` honors the `repository.exclude` that `init` records
in `assertledger.config.json`. An argument that starts with `-` is an option, so a repository
directory whose name starts with `-` is passed as `./-name`.

`init` is static: it never executes detected commands or adapters and manages only
`assertledger.config.json` and `assertledger.lock.json`. It requires operator-owned worlds and
candidates rather than inventing a verification request. See
[`docs/repository-init.md`](repository-init.md) for detection conflicts, recovery behavior,
adapter availability, and the trust boundary.

Repository analysis reports a test framework only from framework-specific evidence such as a
declared dependency, a dedicated configuration file, or a real `node:test` import below a test
directory or in a colocated `*.test.*`/`*.spec.*` source file. Comments, string examples, and
documentation-like config filenames do not count; no evidence produces an empty list. Detection is
intentionally incomplete: an unrecognized manifest layout or test-file convention yields no claim.

`verify`, `replay`, `export`, `export-replay`, `profile`, `profile-replay`, `profile-v2`,
`profile-v2-replay`, `benchmark`, and
`benchmark-replay`, `benchmark-acquire`, and `benchmark-acquire-replay` also accept `-`
or an omitted file argument and
then read JSON from stdin. The CLI rejects file and stdin JSON inputs larger than 16 MiB. JSON
results go to stdout. Diagnostics go to stderr. `assertledger mcp` reserves stdout for JSON-RPC.

`--allow-unsafe-execution` is an external authorization signal. The CLI requires it for every
trusted-local campaign and sets the request's local acknowledgement before validation. The flag does
not create a sandbox.

`--allow-windows-native-execution` authorizes a v4 request with `windows-native` isolation on a Windows
host, recorded as `WINDOWS_NATIVE_UNSANDBOXED`; it cannot be combined with the other backend flags.
`import-witness` replays a recorded red/green witness under exactly one operator-chosen backend; see
[witness import](witness-import.md) and the [v4](migration-verification-v4.md) and
[v5](migration-verification-v5.md) migration guides.

A v2 request with `container` isolation runs without that flag: each execution uses a fresh
container from a digest-pinned local image through the operator's `--container-runtime` JSON argv,
which defaults to `["docker"]`. `check` selects the same backend with `--container-image`. Combining
the two modes fails with `ISOLATION_MODE_CONFLICT`. See [container isolation](container-isolation.md).

`profile` exits with `0` for `QUALIFIED`, `2` for `NOT_QUALIFIED` or `BUDGET_MISSED`, and `3` for
`INSUFFICIENT_TIMING_EVIDENCE`. A malformed request or a replay-invalid source manifest writes no
report, prints its reason code such as `AGENTIC_PROFILE_SOURCE_INVALID` to stderr, and exits with
`4`. `profile-replay` exits with `0` only when every replay rail is valid and with `4` otherwise.
`profile-v2` has no `NOT_QUALIFIED` status; it uses the same codes for the statuses it shares with
v1 and `4` for `OBSERVED_BENCHMARK_FAILURE` and `COMPARISON_SCOPE_MISMATCH`, and
`profile-v2-replay` follows `profile-replay`. Unexpected engine errors exit with `5`.

`provider` prints the evidence provider manifest and exits with `0`. `export` exits with `0` after
writing an [evidence export](evidence-export.md), whatever its detection result; a malformed request
or a replay-invalid source manifest writes no export, prints `EVIDENCE_EXPORT_REQUEST_INVALID` or
`EVIDENCE_EXPORT_SOURCE_INVALID` to stderr, and exits with `4`. `export-replay` exits with `0` only
when every replay rail is valid and with `4` otherwise.

Versioned JSON Schemas are published for the
[`verification request`](../schemas/verification-request.v1.json),
[`repository analysis`](../schemas/repository-analysis.v1.json),
[`repository init config`](../schemas/repository-init-config.v1.json),
[`repository init lock`](../schemas/repository-init-lock.v1.json),
[`repository init result`](../schemas/repository-init-result.v1.json),
[`evidence manifest`](../schemas/evidence-manifest.v1.json),
[`replay result`](../schemas/replay-result.v1.json),
[`Agentic Test Profile request`](../schemas/agentic-profile-request.v1.json),
[`Agentic Test Profile report`](../schemas/agentic-profile-report.v1.json),
[`Agentic Test Profile replay result`](../schemas/agentic-profile-replay-result.v1.json),
[`Agentic Benchmark request`](../schemas/agentic-benchmark-request.v1.json),
[`Agentic Benchmark artifact`](../schemas/agentic-benchmark-artifact.v1.json), and
[`Agentic Benchmark replay result`](../schemas/agentic-benchmark-replay-result.v1.json),
[`Agentic Benchmark acquisition request`](../schemas/agentic-benchmark-acquisition-request.v1.json),
[`Agentic Benchmark acquisition result`](../schemas/agentic-benchmark-acquisition-result.v1.json),
[`Agentic Benchmark acquisition replay result`](../schemas/agentic-benchmark-acquisition-replay-result.v1.json),
[`Agentic Test Profile v2 request`](../schemas/agentic-profile-request.v2.json),
[`Agentic Test Profile v2 report`](../schemas/agentic-profile-report.v2.json), and
[`Agentic Test Profile v2 replay result`](../schemas/agentic-profile-replay-result.v2.json), plus the
[`corpus trust policy`](../schemas/agentic-corpus-trust-policy.v1.json) and paired
[`corpus provenance`](../schemas/agentic-corpus-provenance.v1.json), six corpus allocation and
two-party [`commitment/reveal`](../schemas/agentic-corpus-allocation-commitment.v1.json) contracts,
plus six pre-declared [`H3 experiment`](../schemas/agentic-corpus-experiment-plan.v1.json) contracts,
and the [`evidence provider manifest`](../schemas/evidence-provider-manifest.v1.json),
[`evidence export request`](../schemas/evidence-export-request.v1.json),
[`evidence export`](../schemas/evidence-export.v1.json), and
[`evidence export replay result`](../schemas/evidence-export-replay-result.v1.json).
The main CLI `schema` command prints the thirty-six facade schemas by name; the corpus evaluator consumes
the two trust/provenance schemas directly.
A complete runnable verification request
is available at
[`examples/node-test/request.json`](../examples/node-test/request.json).
With the installed binary or a release build, the
[`Agentic Test Profile example`](../examples/agentic-profile/profile-manifest.mjs) derives a report
directly from any replay-valid manifest. The first two real-campaign results and their limitations
are recorded in [`docs/agentic-test-profile-pilot.md`](agentic-test-profile-pilot.md).
The [`Agentic Benchmark example`](../examples/agentic-benchmark/benchmark-request.mjs) consumes a
strict benchmark request. See [`docs/agentic-benchmark.md`](agentic-benchmark.md) for the fixed
protocol, comparison scope, replay rails, and current acquisition limitation.
The benchmark-backed [`Agentic Test Profile v2`](agentic-test-profile-v2.md) replaces v1's
campaign wall-time proxy with an exact scoped warm-total-wall p95 cost basis. It is additive: v1
artifacts and commands remain supported.

The checked-in [`conformance v1 bundle`](conformance-v1.md) locks autonomous inputs, complete
expected outputs, negative replay witnesses, the v1 schema bytes, and selected public digests; an
additive lock covers the schemas published after v1. `cargo test --workspace` validates this static
oracle without regenerating it.

## TypeScript SDK (retired in v3.0.0)

> **Retired in v3.0.0:** The JS/TS programmatic SDK (`import { AssertLedger } from "assertledger"`)
> was retired with the v3.0.0 cutover to the standalone native Rust binary. New integrations should
> invoke the `assertledger` CLI (JSON over stdout/stdin) or the `assertledger mcp` stdio server.
> The v1/v2 SDK details below are retained for historical reference.

```ts
import { readFile } from "node:fs/promises";
import { AssertLedger } from "assertledger";

const assertLedger = new AssertLedger();
const initialized = await assertLedger.init("/absolute/path/to/repository", { dryRun: true });
const context = await assertLedger.analyze("/absolute/path/to/repository");
const request = JSON.parse(await readFile("assertledger.request.json", "utf8"));
const manifest = await assertLedger.verify(request);
const integrity = assertLedger.replay(manifest);

const profile = assertLedger.profile({
  schemaVersion: "1.0.0",
  manifest,
  policy: {
    profileVersion: "1.0.0",
    profileId: "my-repository/default",
    mode: "HARDENING",
    minimumTimingSamples: 3,
    lanes: [
      { id: "instant", maximumReferenceP95Ms: 2_000 },
      { id: "loop", maximumReferenceP95Ms: 10_000 },
    ],
  },
});
const profileIntegrity = assertLedger.replayProfile(profile);

const provider = assertLedger.providerManifest();
const evidenceExport = assertLedger.exportEvidence({
  schemaVersion: "1.0.0",
  manifest,
  consumerRequest: null,
});
const exportIntegrity = assertLedger.replayEvidenceExport(evidenceExport);

const benchmarkRequest = JSON.parse(await readFile("assertledger.benchmark-request.json", "utf8"));
const benchmark = assertLedger.benchmark(benchmarkRequest);
const benchmarkIntegrity = assertLedger.replayBenchmark(benchmark);

const profileV2 = assertLedger.profileV2({
  schemaVersion: "2.0.0",
  benchmarkArtifact: benchmark,
  policy: {
    profileVersion: "2.0.0",
    profileId: "my-repository/hardening-v2",
    mode: "HARDENING",
    requiredComparisonScopeDigest: benchmark.comparisonScopeDigest,
    costBasis: {
      regime: "WARM",
      measure: "WALL",
      aggregation: "TOTAL",
      statistic: "P95",
      unit: "MICROSECOND",
      portfolioAggregation: "SUM_OF_INDIVIDUAL_P95",
    },
    lanes: [{ id: "loop", maximumWarmTotalWallP95Us: 10_000_000 }],
  },
});
const profileV2Integrity = assertLedger.replayProfileV2(profileV2);
```

`AssertLedger` is exported alongside a deprecated `TestForge` subclass alias with an identical
surface, for consumers migrating from the prior name.

The SDK accepts plain JSON-compatible values and validates them against the same contracts as the
CLI. Unlike the CLI and MCP tool, `AssertLedger.verify()` has no separate authorization parameter: the
caller must set `isolation.acknowledgedUnsafeExecution` to `true` after applying its own policy.
`verify()` and `checkGitRegression()` accept only v1 inputs and return v1 manifests.
`verifyV2(request, { containerRuntime: { command } })` and `checkGitRegressionV2(options)` run
[container isolation](container-isolation.md) and return v2 manifests; a container request needs no
acknowledgement, and the runtime argv never comes from the request.

`AssertLedger.replay()` reports schema validity, both digest checks, and deterministic
decision-semantic validity. Its aggregate `valid` field is true only when all four checks pass. Replay
does not rerun the campaign, authenticate the producer, or establish that the observations were
truthful.

`AssertLedger.profile()` accepts only a replay-valid manifest. It qualifies selected `ELIGIBLE`
hardening candidates against repository-scoped latency lanes and publishes evidence strength,
observed consistency, nearest-rank p50/p95, marginal target weight, and Pareto status. Latency never
compensates for a failed evidence gate. For each declared lane, the report also selects an
explainable greedy portfolio that maximizes new target weight per unit of recorded reference p95
within the lane's total budget. See
[`docs/agentic-test-profile.md`](agentic-test-profile.md) for the contract and its non-claims.

`AssertLedger.benchmark()` accepts only a replay-valid `VERIFIED` source manifest plus a complete,
fingerprinted cold/warm run plan. It summarizes declared microsecond phase timings and never changes
the source decision. `await assertLedger.acquireBenchmark()` runs the fresh campaign and strict
framework-neutral phase acquisition directly. The built-in `node:test` adapter remains unsupported
because it cannot faithfully expose all four phase boundaries.
`AssertLedger.replayBenchmarkAcquisition()` independently checks the source, artifact, context, result
digest, and exact status/reason semantics.

H3 replay requires three externally pinned digests and separate SDK options for the trust policy,
two-party commitment/reveal, allocation, pre-declared plan, subject provenance and evidence bytes.
Allocation is source-stratified; arms use content-addressed candidate references and derived suite
digests. Replay resolves and re-hashes every candidate's supplied bytes; this proves byte identity,
not that those bytes were executed. Scheduled process counts and planned timeout ceilings must be
exactly equal. H3
non-inferiority must hold per source and in aggregate. Receipts attest the applied timeout limit but
do not independently prove enforcement or equal observed CPU/wall time.
The CLI exposes the same boundary through mandatory `--trust-policy-digest`,
`--allocation-commitment-digest`, and `--experiment-plan-digest` flags plus separate files. See
[`docs/agentic-corpus-experiment-h3.md`](agentic-corpus-experiment-h3.md).

`AssertLedger.profileV2()` accepts only a replay-valid benchmark artifact. Its comparison scope must
match the policy, all warm measurements must be usable, and every cost is the declared warm total
wall p95 in microseconds. It publishes a Pareto frontier and deterministic greedy portfolios only
over source-selected eligible candidates. The portfolio cost is a sum of individual p95 values,
not a measured portfolio p95 and not a universal optimum.

## Calibration corpus

The versioned scaffold under [`benchmarks/agentic-profile`](../benchmarks/agentic-profile) evaluates
the falsifiable H1-H4 hypotheses without an LLM judge. It remains `NOT_READY` until at least 20
strict cases from three sources cover every hypothesis and include physically separate public and
private splits.

```sh
assertledger corpus-status benchmarks/agentic-profile \
  --trust-policy operator-policy.json --trust-policy-digest sha256:...
assertledger corpus-evaluate-public benchmarks/agentic-profile \
  --trust-policy operator-policy.json --trust-policy-digest sha256:...
assertledger corpus-evaluate-holdout benchmarks/agentic-profile \
  --trust-policy operator-policy.json --trust-policy-digest sha256:...
```

Public evaluation returns per-case reason codes. Holdout evaluation returns aggregate hypothesis
counts only and suppresses case identifiers, source identifiers, raw values, and readiness counts.
The repository intentionally contains no fabricated cases; private `*.case.json` files are ignored.
The first empirical calibration is frozen in the
[24-case corpus plan](agentic-corpus-plan.md). The plan fixes sources and admission rules; it
is not evidence that every tranche has already been executed. The receipt-linked
[TestExplora calibration](testexplora-calibration.md) contributes eight real, stable cases but
is explicitly curated calibration rather than holdout or `READY_H3` evidence.

## MCP v2 over stdio

Start the read-only server with `assertledger mcp`, or configure an MCP client with `assertledger` as
the command and `["mcp"]` as its argument array (`testforge mcp` runs the identical server). The
server name reported to clients is `assertledger`. Every tool is registered twice, under a preferred
`assertledger_*` name and a legacy `testforge_*` name bound to the same handler and the same tool
configuration. The schema lookup pair has no single fixed output schema because its selected JSON
Schema document varies; every other pair shares the same output-schema object. The default server
exposes 37 read-only tools (48 tools when started with `--allow-unsafe-execution`), including the
core pairs below:

| Preferred tool | Legacy alias | Purpose |
| --- | --- | --- |
| `assertledger_analyze` | `testforge_analyze` | Produce repository context for test generation |
| `assertledger_doctor` | `testforge_doctor` | Return a static repository initialization plan without writing files or executing repository code |
| `assertledger_explain` | `testforge_explain` | Explain bounded reason codes with versioned guidance and safe next actions |
| `assertledger_benchmark` | `testforge_benchmark` | Derive scoped cold/warm phase summaries from declared raw runs |
| `assertledger_benchmark_replay` | `testforge_benchmark_replay` | Replay a self-contained benchmark artifact |
| `assertledger_profile` | `testforge_profile` | Derive an Agentic Test Profile from replay-valid evidence |
| `assertledger_profile_replay` | `testforge_profile_replay` | Replay a self-contained profile report |
| `assertledger_profile_v2` | `testforge_profile_v2` | Derive a benchmark-backed strength and warm-cost profile |
| `assertledger_profile_v2_replay` | `testforge_profile_v2_replay` | Replay a self-contained Profile v2 report |
| `assertledger_schema` | `testforge_schema` | Return any of the published JSON Schemas |
| `assertledger_provider` | `testforge_provider` | Describe the evidence provider, its announced capabilities, cost model, and limits |
| `assertledger_export` | `testforge_export` | Export replay-valid evidence for an external consumer |
| `assertledger_export_replay` | `testforge_export_replay` | Replay a self-contained evidence export |
| `assertledger_replay` | `testforge_replay` | Validate and replay a manifest's schema, digests, and decision semantics |
| `assertledger_benchmark_acquire_replay` | `testforge_benchmark_acquire_replay` | Replay acquisition source, artifact, context, digest, and status bindings |
| `assertledger_corpus_allocate` | `testforge_corpus_allocate` | Create a deterministic calibration/holdout allocation |
| `assertledger_corpus_allocation_replay` | `testforge_corpus_allocation_replay` | Replay allocation scores, partition, and digest semantics |

H3 creation and replay are deliberately absent from the default agent-facing MCP server. Its
operator-owned policy, commitment and plan pins cannot be supplied safely as self-attested tool
input.

`assertledger_verify`/`testforge_verify` and `assertledger_benchmark_acquire`/`testforge_benchmark_acquire`
are absent by default, as are `assertledger_check`/`testforge_check` and
`assertledger_doctor_runtime`/`testforge_doctor_runtime`. A server operator may register these pairs by starting
`assertledger mcp --root <repo> --allow-unsafe-execution`. The tool then accepts a verification
request and executes it without a second per-call authorization field. Run that server only inside
the intended isolation boundary; do not let an MCP caller decide whether the capability exists. The
server resolves repository roots to real paths and confines them to the configured `--root` (or the
server process's current working directory when `--root` is omitted).

The doctor pair accepts a strict `{ "root": "...", "exclude": ["..."] }` input, where the optional
`exclude` entry names follow the [repository initialization](repository-init.md) exclusion rules,
and returns the existing `repository-init-result` contract. It is read-only in both the default and operator-enabled server;
enabling unsafe execution does not change doctor behavior. Dynamic runtime and client diagnostics
remain outside this static readiness result.

`doctor_runtime` accepts only the strict root input and returns the separate
[runtime diagnostic contract](runtime-doctor.md), v2 for a generated Bun configuration. `check` accepts the
[high-level Git options](git-regression.md), without a permission field, and returns the existing
evidence manifest. The operator's capability is required for both tools.

### MCP Apps (`SEP-1865`) inline proof card

`assertledger mcp` advertises the MCP `resources` capability and implements `resources/list` and
`resources/read` for the embedded, zero-CDN proof card:

- **Resource URI**: `ui://assertledger/proof-card.html`
- **MIME type**: `text/html;profile=mcp-app`
- **Resource metadata**: `_meta: { "ui": { "prefersBorder": false } }` (unknown URIs return a
  structured error).
- **Tool UI attachment**: proof, verdict, and status tools (`assertledger_replay`,
  `assertledger_qualification_replay`, `assertledger_doctor`, `assertledger_provider`,
  `assertledger_verify`, `assertledger_verify_v3`, `assertledger_check`, `assertledger_qualify`,
  `assertledger_doctor_runtime`, and their `testforge_*` aliases) declare
  `_meta: { "ui": { "resourceUri": "ui://assertledger/proof-card.html" } }`.
- **Antigravity side-pane entrypoint**: the read-only `assertledger_provider` tool (which accepts
  `{}` or omitted arguments) additionally declares
  `"com.google.antigravity/ui": { "entrypoints": [{ "type": "aux_pane", "title": "AssertLedger Proof" }] }`.
- **Interactive capabilities**: implements the `SEP-1865` `postMessage` JSON-RPC 2.0 handshake
  (`ui/initialize`, `ui/notifications/initialized`, `ui/notifications/tool-input`,
  `ui/notifications/tool-result`, `ui/notifications/host-context-changed`, `ui/notifications/size-changed`,
  and `ping`), syncs light/dark theme automatically from `hostContext.theme` and host CSS variables
  (with manual Light/Dark and EN/FR toggles), shows a plain-language Simple View with a 1-click
  live SHA-256 **Tamper Test**, and keeps full SHA-256 digests and raw JSON collapsed by default.

## GitHub Action (`action.yml`)

The official composite action (`uses: hoklims/assertledger@v3`, defined in [`action.yml`](../action.yml))
supports `ubuntu-latest`, `macos-latest`, and `windows-latest`. It downloads the matching release
archive, verifies its SHA-256 checksum against `SHA256SUMS.txt`, caches the binary in
`$RUNNER_TOOL_CACHE`, adds it to `PATH`, and optionally runs a command, writes a Markdown summary
to `$GITHUB_STEP_SUMMARY`, and emits a standalone HTML Proof Explorer report.

| Input | Default | Description |
| --- | --- | --- |
| `version` | `'latest'` | Release tag to install (e.g. `v3.2.0`) or `'latest'`. |
| `command` | `''` | Optional subcommand: `''` (install-only), `'doctor'`, `'demo'`, `'verify'`, or `'replay'`. |
| `repository` | `'.'` | Repository path passed to `doctor`. |
| `request` | `''` | Path to `request.json` when `command: verify`. |
| `manifest` | `''` | Path to `manifest.json` when `command: replay`. |
| `allow-unsafe-execution` | `'false'` | Explicit opt-in for `demo` or trusted-local `verify` (never defaults to `'true'`). |
| `report-html` | `''` | Optional output path for a standalone HTML Proof Explorer report. |
| `summary` | `'true'` | Appends a Markdown verdict, worlds/candidates, and digests summary to `$GITHUB_STEP_SUMMARY`. |

| Output | Description |
| --- | --- |
| `binary` | Path to the installed `assertledger` executable. |
| `version` | Installed AssertLedger version string. |
| `verdict` | Campaign verdict or replay status (when `command` is set). |
| `manifest-path` | Path to the generated or replayed manifest JSON (when applicable). |
| `report-html` | Path to the generated HTML Proof Explorer file (when `report-html` is set). |

## Release verification and SLSA provenance

1-line verified installers are hosted on GitHub Pages and attached to every GitHub Release:
- macOS / Linux: `curl -fsSL https://hoklims.github.io/assertledger/install.sh | sh`
- Windows (PowerShell): `irm https://hoklims.github.io/assertledger/install.ps1 | iex`

Both scripts refuse installation unless the downloaded archive matches `SHA256SUMS.txt`. Release
archives also carry signed **SLSA build provenance** attestations generated via
`actions/attest-build-provenance@v2`, which can be verified with GitHub CLI:

```sh
gh attestation verify <archive> --repo hoklims/assertledger
```

Package-manager and plugin templates live under [`packaging/`](../packaging): Homebrew
(`packaging/homebrew/assertledger.rb`), Scoop (`packaging/scoop/assertledger.json`), a
zero-`postinstall` npm binary-wrapper generator (`packaging/npm/`), and the Antigravity plugin
bundle (`packaging/antigravity/`).

## Continuous integration

Run the pure-Rust workspace gate on every change:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin assertledger
```

The included GitHub Actions CI workflow (`.github/workflows/ci.yml`) runs this gate plus end-to-end
release-binary smoke tests and a live MCP stdio handshake on Ubuntu, Windows, and macOS. A CI job
that executes campaigns must treat `trusted-local` as `UNSANDBOXED`: use an isolated runner without
secrets or host credentials, and pass `--allow-unsafe-execution` only from reviewed CI configuration.

## Decision semantics

- `VERIFIED`: at least one candidate completed all required evidence and was selected.
- `REJECTED`: the campaign completed, but no candidate satisfied the policy.
- `INCONCLUSIVE`: controls or candidate evidence were incomplete, unstable, timed out, or affected
  by infrastructure failure. Once its attempts are complete and agree, a completed candidate run
  that reports no attributed candidate test still makes that candidate invalid, whatever else timed
  out; see the [proof model](proof-model.md#candidate-gates).
- `ENGINE_ERROR`: the deterministic core could not normalize the supplied evidence safely.

Only an attributed `ASSERTION_FAILURE` can kill a target in protocol v1. Compilation errors,
collection failures, crashes, timeouts, and infrastructure errors never count as target evidence.

Campaign budgets cover aggregate candidate, world, repository, overlay, and execution counts or
bytes. `timeoutMsPerExecution` and `maximumOutputBytes` apply to each process execution; the timeout
and process-tree termination are best effort on the local host.

Before a built-in `node:test` campaign runs, AssertLedger probes the requested executable, resolves its
real path, probes that resolved file again, and requires matching Node.js versions of at least
22.15. The manifest records the requested executable, resolved path, Node.js version, and executable
SHA-256 digest.

Each candidate records the ordered gates `COMPLETENESS`, `STABILITY`, `DISCOVERY`, `REFERENCE`,
`NEUTRAL`, and `TARGET_STRENGTH`, including evidence run IDs and reason codes. See
[docs/proof-model.md](proof-model.md) for candidate statuses, controls, selection, and digest
scope.

The manifest is sufficient to replay AssertLedger's deterministic decision, but it is not a complete
audit archive. It stores content and process-output digests, not candidate or world bodies, a
repository archive, or raw logs. Preserve the original request, repository snapshot or trusted
source reference, raw logs, dependencies, and any structured-command executable identity separately
when independent audit or reproduction matters. Manifest digests detect changes; they do not
authenticate the producer.

## Project status and roadmap

The [intent and restart assessment](project-intent.md) records the current implementation,
adoption gaps, and proposed delivery order. It distinguishes local evidence from release and
empirical claims.

Version `1.0.0` qualifies the supported node:test workflow. The
deterministic core and protocols are framework-independent; `node:test` is the first built-in
framework adapter. Other frameworks integrate through the structured-command protocol described in
[docs/adapter-protocol.md](adapter-protocol.md).

Planned work is not shipped behavior. Priorities include VM isolation, container evidence in
derived reports, additional
framework reporters with runtime attribution, signed provenance, cross-runtime conformance
fixtures, and more built-in adapters. See [docs/roadmap.md](roadmap.md).

Contributions are welcome under the [MIT license](../LICENSE). Read [CONTRIBUTING.md](../CONTRIBUTING.md)
before changing a public contract.
