# Verification v7 and Repository Init v5: additive contracts for `jest` and `pytest`

Verification request and evidence manifest v7 (`schemaVersion: "7.0.0"`), together with repository
initialization v5 (`schemaVersion: "5.0.0"`), introduce the additive wire contracts for native
fail-closed `jest` (JS/TS) and `pytest` (Python) adapters on top of v6 / init v4.

## Backwards compatibility

- All 62 existing v1–v6 JSON schemas under `schemas/` and `crates/contracts/schemas/` are
  byte-for-byte unchanged and remain SHA-256 locked.
- Decision-digest and artifact-digest projections, canonical JSON formatting, gate semantics, exit
  codes, and historical v1–v6 manifests are unchanged and remain replayable.
- Earlier contract versions remain strictly closed: v1–v6 verification requests and manifests
  reject `jest` and `pytest`, and repository-init v1–v4 reject `jest` and `pytest` native adapters.

## New schemas

Five additive schemas are published under both `schemas/` and `crates/contracts/schemas/` and
exposed via `assertledger schema <name>` and `assertledger_sdk::SchemaName`:

- `verification-request.v7.json` (`verification-request-v7`)
- `evidence-manifest.v7.json` (`evidence-manifest-v7`)
- `repository-init-config.v5.json` (`repository-init-config-v5`)
- `repository-init-lock.v5.json` (`repository-init-lock-v5`)
- `repository-init-result.v5.json` (`repository-init-result-v5`)

## Adapter contracts and fail-closed validation

`verification-request.v7.json` and `repository-init-config.v5.json` add two `adapter` `oneOf`
branches:

- **`jest`**:
  - `kind`: `"jest"`
  - `executable`: non-empty string
  - `baseTestFiles`: 1–1,000 non-empty portable repository-relative paths
  - `config` (optional): non-empty portable repository-relative path (max 512 code points)
- **`pytest`**:
  - `kind`: `"pytest"`
  - `executable`: non-empty string
  - `baseTestFiles`: 1–1,000 non-empty portable repository-relative paths
  - `extraArgs` (optional): 0–32 non-empty strings (max 256 code points each)

Fail-closed validation enforces:

- `UNSAFE_JEST_CONFIG_PATH`: rejects path traversal (`..`, `.`), absolute paths, backslashes, drive
  prefixes, leading `-`, control characters, and reserved Windows names in `jest.config`.
- `UNSAFE_ADAPTER_TEST_PATH`: rejects unsafe paths in `jest.baseTestFiles` and
  `pytest.baseTestFiles`.
- `DUPLICATE_BASE_TEST_FILE`: rejects duplicate entries in `baseTestFiles` under case-insensitive
  NFC portable path normalization.
- `UNSAFE_PYTEST_ARGUMENT`: rejects flag-injecting or configuration-overriding `pytest.extraArgs`
  (`-p`, `-o`, `--override-ini`, `-c`, `--rootdir`, `--confcutdir`, `--import-mode`, `--basetemp`,
  `--pythonpath`, `--noconftest`, `--assert`, `--tb`, `--collect-only`, `--pdb`, `--`, `-`,
  `@file`, bundled short flags such as `-vp`/`-qo`/`-vc`, control characters, and blank strings).
- Duplicate JSON object keys fail closed via `parse_verification_request_v7_str` and
  `parse_evidence_manifest_v7_str` (`parse_json_no_duplicate_keys`).

## Runtime execution status (staged rollout)

This contract foundation enables schema validation, deterministic decision and replay
(`decide_evidence` / `replay_evidence_manifest`), CLI `schema` lookup, SDK `SchemaName` support,
and Proof Explorer v7 display/replay immediately.

Live campaign execution in `assertledger_engine_runtime::verify::verify_campaign` intentionally
fails closed with `ENGINE_ERROR` for `adapter.kind` `"jest"` and `"pytest"` until the dedicated
native fail-closed Jest and Pytest runtime adapter PRs wire their runners and anti-forgery guards
into `engine-runtime`. Existing v1–v6 adapters (`node-test`, `bun-test`, `bun-test-designated`,
`cargo-test`, `vitest`, `testforge-command`) continue to execute unchanged on both v6 and v7
requests.
