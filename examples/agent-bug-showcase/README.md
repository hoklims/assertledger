# Agent-Bug Proof Showcase

Self-contained, reproducible regression-test scenarios showing how AssertLedger separates three
common AI-generated test outcomes against the same bug:

1. **`weak-oracle`** (`WEAK_ORACLE` / `TARGET_STRENGTH_INSUFFICIENT`): passes normal CI and every
   world — including the buggy `TARGET` implementation.
2. **`crash-error`** (`INVALID` / `CANDIDATE_DISCOVERY_INVALID`): throws a generic error or panic
   (`PROCESS_CRASH`, `attributed: false`) — AssertLedger refuses to credit crashes as bug detections.
3. **`strong-regression`** (`ELIGIBLE` / `POLICY_SATISFIED`): fails by attributed assertion on
   `TARGET` (`ASSERTION_FAILURE`, `attributed: true`) across both attempts while passing
   `REFERENCE` and the behavior-preserving `NEUTRAL` control.

An interactive standalone Proof Explorer generated directly from the real `node-test` manifest is
published at **[`site/showcase.html`](../../site/showcase.html)**
([live page](https://hoklims.github.io/assertledger/showcase.html)).

## Verified Proofs vs. Unexecuted Recipes

Generated on **Windows x86_64** with `assertledger 3.19.0` built from `main`
(`0a2f54da44f55c97022fbb9da6410d00440bc0a1`), `requiredAttempts: 2`, and `trusted-local`
(`UNSANDBOXED`) execution. Every committed `manifest.json` passes `assertledger replay --json`
with `valid: true`, `schemaValid: true`, `decisionDigestValid: true`, `artifactDigestValid: true`,
and `decisionSemanticsValid: true` (zero local usernames or machine paths).

| Scenario | Status | Bug modeled | Runtime used | Verdict / Selected | `obs` / sum `durationMs` | Replay |
| --- | --- | --- | --- | --- | --- | --- |
| [`node-test/`](node-test/) | **Executed & sealed** (`manifest.json`) | `applyDiscount` returns discount amount instead of discounted total | Node.js `v26.13.1` | `VERIFIED` / `strong-regression` | 24 / `3,514 ms` | `valid: true` (5/5) |
| [`bun-test/`](bun-test/) | **Executed & sealed** (`manifest.json`) | `normalizeSlug` leaves uncollapsed and edge hyphens | Bun `1.4.3` | `VERIFIED` / `strong-regression` | 24 / `1,160 ms` | `valid: true` (5/5) |
| [`cargo-test/`](cargo-test/) | **Executed & sealed** (`manifest.json`) | `clamp_retry_delay_ms` drops the upper bound | Cargo / Rust `1.100.0` | `VERIFIED` / `strong-regression` | 24 / `37,261 ms` | `valid: true` (5/5) |
| [`pytest/`](pytest/) | **Recipe only** (no `manifest.json`) | `split_csv_row` skips stripping surrounding spaces | `pytest` not installed on this host | Not executed locally | — | Schema v7 checked |
| [`jest/`](jest/) | **Recipe only** (no `manifest.json`) | `isAllowedRole` uses substring match instead of exact match | `jest` not installed on this host | Not executed locally | — | Schema v7 checked |

> **Why are `pytest` and `jest` recipes only?** Neither `pytest` nor `jest` is installed on the
> host used to generate these manifests. No proof files are fabricated for unexecuted scenarios;
> run them yourself in an environment with `pytest` or `jest` installed (or in a pinned container
> image). See [`docs/container-isolation.md`](../../docs/container-isolation.md) for container
> recipes.

## Observed Candidate Outcomes & Digests

### `node-test` (`examples/agent-bug-showcase/node-test/manifest.json`)
- `schemaVersion`: `6.0.0`
- `decisionDigest`: `sha256:ce8b9ce5ce8b8126166e546bbdd3b531816a5f6542853f6835e0ea5b0c1bae2e`
- `artifactDigest`: `sha256:73d2d6280ff47c5dd4f50dcf9bfd017e84a3cb4a08d514b927c0e59a70defb04`
- `weak-oracle` → `WEAK_ORACLE` (`TARGET_STRENGTH_INSUFFICIENT`; target: `PASS` × 2, `260 ms` / `137 ms`)
- `crash-error` → `INVALID` (`CANDIDATE_DISCOVERY_INVALID`; target: `PROCESS_CRASH`, `attributed: false` × 2, `137 ms` / `136 ms`)
- `strong-regression` → `ELIGIBLE` (`POLICY_SATISFIED`; target: `ASSERTION_FAILURE`, `attributed: true` × 2, `139 ms` / `119 ms`)

### `bun-test` (`examples/agent-bug-showcase/bun-test/manifest.json`)
- `schemaVersion`: `6.0.0`
- `decisionDigest`: `sha256:b16c247eb20268b5d8092946d8856e1bb9d3f232c9471cddc7ee0b3cec722961`
- `artifactDigest`: `sha256:7dbb7a8c60f4e69cab6dd57ea5fa034c5012365999be3e8cc0736ebc13a83da3`
- `weak-oracle` → `WEAK_ORACLE` (`TARGET_STRENGTH_INSUFFICIENT`; target: `PASS` × 2, `48 ms` / `47 ms`)
- `crash-error` → `INVALID` (`CANDIDATE_DISCOVERY_INVALID`; target: `PROCESS_CRASH`, `attributed: false` × 2, `50 ms` / `44 ms`)
- `strong-regression` → `ELIGIBLE` (`POLICY_SATISFIED`; target: `ASSERTION_FAILURE`, `attributed: true` × 2, `48 ms` / `49 ms`)

### `cargo-test` (`examples/agent-bug-showcase/cargo-test/manifest.json`)
- `schemaVersion`: `6.0.0`
- `decisionDigest`: `sha256:f2c466767a5f90c3502447c4a02b29888b97be47164220cee573f4568dd77ec9`
- `artifactDigest`: `sha256:d00d458e45794829bd1acb20d1ef44bf2146beeade26139280ad738a4f29364d`
- `weak-oracle` → `WEAK_ORACLE` (`TARGET_STRENGTH_INSUFFICIENT`; target: `PASS` × 2, `1,592 ms` / `2,160 ms`)
- `crash-error` → `INVALID` (`CANDIDATE_DISCOVERY_INVALID`; target: `PROCESS_CRASH`, `attributed: false` × 2, `1,769 ms` / `1,645 ms`)
- `strong-regression` → `ELIGIBLE` (`POLICY_SATISFIED`; target: `ASSERTION_FAILURE`, `attributed: true` × 2, `1,655 ms` / `1,862 ms`)

## Reproduce & Replay

Replay the committed proofs offline (executes **zero** test code):

```sh
assertledger replay examples/agent-bug-showcase/node-test/manifest.json --json
assertledger replay examples/agent-bug-showcase/bun-test/manifest.json --json
assertledger replay examples/agent-bug-showcase/cargo-test/manifest.json --json
```

Regenerate the proofs locally from the repository root (`trusted-local` is **UNSANDBOXED**):

```sh
assertledger verify examples/agent-bug-showcase/node-test/request.json --allow-unsafe-execution --out examples/agent-bug-showcase/node-test/manifest.json
assertledger verify examples/agent-bug-showcase/bun-test/request.json --allow-unsafe-execution --out examples/agent-bug-showcase/bun-test/manifest.json
assertledger verify examples/agent-bug-showcase/cargo-test/request.json --allow-unsafe-execution --out examples/agent-bug-showcase/cargo-test/manifest.json

# Recipes (requires pytest or jest installed in your environment):
assertledger verify examples/agent-bug-showcase/pytest/request.json --allow-unsafe-execution --out pytest-manifest.json
assertledger verify examples/agent-bug-showcase/jest/request.json --allow-unsafe-execution --out jest-manifest.json
```

Rebuild the standalone HTML Proof Explorer from the `node-test` manifest:

```sh
assertledger view examples/agent-bug-showcase/node-test/manifest.json --out site/showcase.html
```
