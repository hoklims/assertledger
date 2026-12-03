---
name: assertledger
description: Verify AI-generated regression tests and bug fixes with fail-closed, cryptographically replayable proofs using AssertLedger. Use when validating regression tests, replaying proof manifests, showing plain-language verdicts, or plugging AssertLedger into a repository.
---

# AssertLedger

AssertLedger is a fail-closed, cryptographically replayable proof engine for AI-generated tests. It proves that a regression test fails on the buggy state (`before`), passes on the fixed state (`after`), and stays stable on an unrelated control (`neutral`), then seals the evidence into a tamper-evident manifest.

## Core Rules

1. **Keep MCP read-only by default.** Connect MCP clients using `assertledger mcp --root .` without `--allow-unsafe-execution`. Never enable unsandboxed local execution unless the user explicitly asks for it or runs inside an isolated container (`--container-image`).
2. **Never count a crash, timeout, or build failure as bug detection.** An execution error (`EXECUTION_ERROR`), missing dependency, syntax error, or timeout is NOT proof that a test caught a bug. Only a clean, deterministic assertion failure on `before`, pass on `after`, and stability on `neutral` qualifies as `VERIFIED`.
3. **Show concise verdicts to non-technical users.** Use `--brief` (with `--lang en` or `--lang fr`) on `demo`, `verify`, `replay`, `doctor`, and `check` to present a 3–5 line plain-language summary. Keep `--json` for scripts, hooks, and CI.
4. **Verify manifests by replaying, never by trusting summaries.** Run `assertledger replay <manifest.json> --brief` (or call the `assertledger_replay` MCP tool) to confirm SHA-256 digests and decision semantics before declaring a proof valid.
5. **Prefer reversible one-command setup.** Inspect changes first with `assertledger plug .` (dry-run by default), then wire the repository with `assertledger plug . --write` and remove cleanly with `assertledger unplug . --write`.

## Common Workflows

- **Connect this repository (preview then apply):**
  ```sh
  assertledger plug .
  assertledger plug . --write
  ```
- **Run a quick self-contained proof demo (plain-language summary):**
  ```sh
  assertledger demo --allow-unsafe-execution --brief --lang en
  ```
- **Replay an existing proof manifest (read-only, offline):**
  ```sh
  assertledger replay .assertledger/last-manifest.json --brief
  ```
- **Open a visual proof report (Simple View by default):**
  ```sh
  assertledger view .assertledger/last-manifest.json --out report.html
  ```
- **Check repository readiness (read-only):**
  ```sh
  assertledger doctor . --brief
  ```
- **Remove AssertLedger wiring cleanly:**
  ```sh
  assertledger unplug . --write
  ```
