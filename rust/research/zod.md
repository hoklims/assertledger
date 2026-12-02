# Primary-Source Research: Replacing `zod` in AssertLedger (`src/contracts/`)

**Date:** 2026-12-02  
**Target Wave:** Wave 0 (`src/contracts/`) — ADR-003 research gate  
**Installed TS Reference:** `zod@4.6.7` (`package.json:78`), `ajv@8.17.1` (dev/test oracle)  
**Scope Inspected:**
- `src/contracts/index.ts` (4,987 lines)
- `src/contracts/qualification.ts` (436 lines)
- `src/contracts/runtime-doctor.ts` (188 lines)
- `src/contracts/diagnostics.ts` (52 lines; imports `zod/v4`)
- `src/contracts/diagnostic-catalogue.ts` (770 lines; zero `zod` imports)
- `tests/schema-zod.test.ts` + `tests/schema-zod-corpus/{corpus,results}.json.gz` (211 oracle cases)
- `scripts/schema-registry.ts`, `scripts/generate-schemas.ts`, `scripts/check-schemas.ts`, `scripts/check-conformance-v1.ts`
- `conformance/v1/schemas/expected-digests.json`, `conformance/schema-extensions.json`, `schemas/*.json` (57 files)
- `node_modules/zod/v4/core/{checks,schemas,api}.js`

---

## 1. Executive Recommendation

Replace `zod@4.6.7` with:
1. **`serde` (`1.0`, `derive`) + `serde_json` (`1.0`, `features = ["preserve_order"]`) + `indexmap` (`2`)** for JSON parsing, strict object deserialization, and insertion-order preservation.
2. **A thin, explicit custom validation layer** (struct/newtype validators + post-parse semantic checks) that mirrors every Zod constraint, custom `.refine(...)`, precondition check, and post-parse invariant while returning exact `ContractError` diagnostic codes.
3. **`regex` (`1`)** for standard regex patterns, **paired with pure-Rust predicate helpers** for patterns that use JavaScript lookarounds (`EnvironmentVariableSchema`) or `.refine(...)` logic (`RelativePath`, `RuntimePath`, reserved env keys in `qualification.ts`).
4. **Embedded frozen JSON Schema assets (`include_str!`) from `schemas/*.json`** for `assertledger schema <name>`, `ledger.schema(name)`, and `conformance/v1` verification—**never** dynamically synthesized via `schemars`—guarded by a Rust test that verifies all 57 embedded schemas against the locked SHA-256 digests in `conformance/v1/schemas/expected-digests.json`, `conformance/schema-extensions.json`, `scripts/qualification-schema-lock.ts`, and `scripts/audit-schema-lock.ts`.

No superseding ADR is required; this confirms ADR-002 and ADR-003.

---

## 2. Measured `zod@4.6.7` Surface in `src/contracts/`

### 2.1 Schema Constructors and Combinators Used

Across all four `zod`-importing files (`index.ts`, `qualification.ts`, `runtime-doctor.ts`, `diagnostics.ts`), the entire surface is purely synchronous structural validation (zero `.transform()`, zero `.default()`, zero `.catch()`, zero `.pipe()`, zero `.superRefine()`, zero async refinements, zero coercion, zero `.passthrough()`/`.catchall()`):

| Zod API | Occurrences | Where / Notes |
| --- | ---: | --- |
| `z.strictObject({...})` / `z.object({...}).strict()` | 204+ | **Every** contract object forbids unknown keys (`additionalProperties: false`). `runtime-doctor.ts:17-52` uses `.object(...).strict()`, all others use `z.strictObject(...)`. |
| `z.literal(...)` | 190+ | `schemaVersion`, `policyVersion`, `kind` tags, fixed tuple literals, `reexecuted: z.literal(false)`, `acknowledgedUnsafeExecution: z.literal(true)`. |
| `z.int()` / `z.number().int()` | 137 / 138 | Safe integers `[-9007199254740991, 9007199254740991]` with `.min()`/`.max()`/`.nonnegative()`. |
| `z.number().finite().min(0)` | 8 | Non-negative finite `f64` timings (`durationMs`, `minimumMs`, `p50Ms`, `p95Ms`, `maximumMs`, `totalCandidateDurationMs`, `totalReferenceP95Ms`, `recordedWallTimeMs`). |
| `z.string()` + `.min()`/`.max()`/`.regex()` | 131+ / 20+ regex | Measured in **Unicode code points**, not UTF-8 bytes or UTF-16 code units (see §5.1). |
| `z.enum([...])` | 76+ | Closed string literal unions. |
| `z.discriminatedUnion("kind", [...])` | 16 | Tagged unions (e.g., `AdapterSchema`, `Isolation`, etc.). |
| `z.union([...])` | 6 | Untagged unions (`CandidateV4Schema`, `repositoryDigest` with `"invalid"`, `policy` with `InvalidEvidencePolicySchema`, etc.). |
| `z.tuple([...])` | 6+ | Fixed-length heterogeneous/literal tuples (`snapshotExcludes`, `limitations`, `factualTuple`, `requiredOperatorInputs`, `phases`, `signers`, `shares`, `verifiedRails`). |
| `z.record(keySchema, valueSchema)` | 4+ | `qualification.ts:54,143,324,346` (some with key regex + `.refine()`!). |
| `z.json()` | 3 | `src/contracts/index.ts:721,726` (`configuration`, `budgets`), `src/contracts/qualification.ts:12` (`QualificationJsonSchema`). |
| `.nullable()` / `.optional()` | 47 / 6+ | Strict distinction between absent key (`Option<T>` omitted) vs explicit `null` (`Option<T>` = `null`). |
| `.refine(...)` | 4 | **All 4 are in `src/contracts/qualification.ts`**: `RelativePath` (L24), `identityPath` (L88), `environment` record key (L147), `RuntimePath` (L306). |
| `.meta({ id, title, description })` | ~53 | Metadata attached for `z.toJSONSchema(...)` output only; no runtime validation effect. |
| `z.toJSONSchema(schema, ...)` | 5 call sites | 1 helper `jsonSchemaFor` in `index.ts:4616` (`{ target: "draft-2020-12", reused: "ref" }`), plus 4 direct calls in `qualification.ts:411,418,425,432` (default options, no `reused: "ref"`!). |
| `z.prettifyError(parsed.error)` | ~54 | Used only to build the optional `detail` string of `ContractError(code, detail)`. |

### 2.2 Error Taxonomy: Codes vs Messages (Contractual vs Free-Text)

Per ADR-002 and verified across `src/contracts/` and `tests/schema-zod.test.ts:153-167`, there are **four distinct error classes** across the contract layer:

1. **`ContractError(code, detail?)`** (`src/contracts/index.ts:2460-2472`):
   - `error.code` is a **contractual diagnostic code** validated against `CATALOGUE` via `knownDiagnosticCode(code)` (`src/contracts/diagnostic-catalogue.ts`).
   - `src/cli.ts:716-719` maps `SyntaxError | ContractError` to **exit code 4**.
   - **Precondition checks run BEFORE Zod `.safeParse()`** in `parseVerificationRequest*`:
     - `schemaVersion` mismatch → `SCHEMA_VERSION_UNSUPPORTED` (`index.ts:2617-2624`)
     - `assertVerificationRequestPreconditions` (`index.ts:2884-2908`):
       - non-`ASSERTION_FAILURE` in `policy.acceptedTargetOutcomes` → `UNSAFE_TARGET_OUTCOME`
       - non-empty `adapter.extraArguments` for `node-test` → `UNSAFE_NODE_TEST_ARGUMENT`
       - reserved env var in `isolation.environmentAllowlist` or `isolation.environment[].name` → `RESERVED_ENVIRONMENT_VARIABLE`
     - **CRITICAL ORDERING:** If Wave 0 ran `serde` struct deserialization *before* these preconditions, an input with `acceptedTargetOutcomes: ["TIMEOUT"]` or `environmentAllowlist: ["NODE_OPTIONS"]` would fail with `REQUEST_SCHEMA_INVALID` instead of `UNSAFE_TARGET_OUTCOME` / `RESERVED_ENVIRONMENT_VARIABLE`, breaking `tests/schema-zod.test.ts`! Therefore, **parse into `serde_json::Value` first**, run version + precondition checks on `Value`, then validate/deserialize into typed structs, then run post-parse semantic checks!
   - Zod failure → `ContractError("<ENTITY>_INVALID", z.prettifyError(err))`. Per ADR-002, the `code` is strict; the `detail` wording from `z.prettifyError` may differ in Rust provided `code` and exit code match.
   - Post-parse invariants → specific `ContractError` codes (`DUPLICATE_WORLD_ID`, `DUPLICATE_CANDIDATE_ID`, `REFERENCE_WORLD_REQUIRED`, `TARGET_WORLD_REQUIRED`, `NEUTRAL_WORLD_REQUIRED`, `TARGET_WEIGHT_REQUIRED`, `NON_TARGET_WEIGHT_FORBIDDEN`, `CANDIDATE_BUDGET_EXCEEDED`, `WORLD_BUDGET_EXCEEDED`, `EXECUTION_BUDGET_EXCEEDED`, `WORLD_OVERLAY_BYTES_EXCEEDED`, `CANDIDATE_BYTES_EXCEEDED`, `TOTAL_CANDIDATE_BYTES_EXCEEDED`, `EVIDENCE_MANIFEST_INCONSISTENT`, `REPLAY_RESULT_INCONSISTENT`, `REPOSITORY_AUDIT_EXCLUSIONS_INCONSISTENT`, `REPOSITORY_INIT_RESULT_INCONSISTENT`, etc.).
2. **`ZodError`** (`src/contracts/qualification.ts:209`, `runtime-doctor.ts:98,140`, `core/qualification.ts`, `engine/bun-preflight.ts:10`):
   - `parseQualificationPlan` calls `QualificationPlanSchema.parse(value)` directly (not `safeParse`), throwing `ZodError` on structural or `.refine()` failures.
   - `parseRuntimeDoctorResult` / `V2` call `.parse(value)` directly, throwing `ZodError` on schema failure.
3. **Plain `Error` with exact message** (`src/contracts/qualification.ts:212-296`):
   - `parseQualificationPlan` throws plain `Error` with exact messages tested by `tests/schema-zod.test.ts:160-164` (`"Duplicate tool"`, `"Unknown obligation reference"`, `"Reference and neutral worlds required"`, `"Only target worlds declare discriminants"`, `"Target world requires a discriminant"`, `"Unknown discriminant reference"`, `"Target discriminant requires a locally evaluated obligation"`, `"Test obligation requires a suite"`, `"Test suite requires a checked test action:<suiteId>"`).
4. **`TypeError("RUNTIME_DOCTOR_RESULT_INVALID")`** (`src/contracts/runtime-doctor.ts:134,175`):
   - Thrown when post-parse check-order / status invariants fail.

---

## 3. Measured Non-Equivalence Oracle (`tests/schema-zod.test.ts` — 211 Cases)

Inspecting `tests/schema-zod-corpus/{corpus,results}.json.gz` reveals the exact contract between JSON Schema (Ajv 2020-12), Zod 4.6.7, and the `parse*()` functions:

| Family | Count | `jsonSchema` vs `zod` | `parser` vs `zod` | What It Proves for the Rust Port |
| --- | ---: | --- | --- | --- |
| `historical-document`, `historical-request`, `historical-plan`, `synthetic-control`, `structural-accept` | 40 | Both `true` | Accepted | Real historical manifests/requests/plans & empty optional arrays must deserialize cleanly. |
| `structural-reject` | 120 | Both `false` | Rejected (`ContractError` / `ZodError`) | Strict objects (`deny_unknown_fields`), missing fields, `null` roots, precondition error codes (`SCHEMA_VERSION_UNSUPPORTED`, `UNSAFE_TARGET_OUTCOME`, `RESERVED_ENVIRONMENT_VARIABLE`). |
| `post-parse` | 15 | Both `true` | **Rejected** | Cross-field invariants (`assertUniqueIdentifiers`, `assertWorldKinds`, `assertBudgets`, case-insensitive duplicate IDs in `parseQualificationPlan`, `EVIDENCE_MANIFEST_INCONSISTENT`, etc.) live **outside** JSON Schema and Zod schema—they MUST be ported in full. |
| `unicode-length` | 8 | Both agree (5 `true`, 3 `false`) | Matches | Proves Zod 4.6.7 & JSON Schema both count **Unicode code points**, NOT UTF-8 bytes and NOT UTF-16 code units (see §5.1). |
| `numeric` | 7 | Both agree (2 `true`, 5 `false`) | 1 post-parse budget reject | Rejects string `"1"`, float `1.5`, `0`, `MAX_SAFE_INTEGER` (above max), and `9007199254740992` (unsafe int > `2^53 - 1`). |
| `refinement-path` | 11 | **JS `true`, Zod `false`** | Rejected (`ZodError`) | `RelativePath` `.refine()` is NOT representable in JSON Schema; Rust must enforce every branch (`\`, `:`, leading `/`, empty/`.`/`..` segments, control chars `< 32`, trailing `.`/` `, Windows reserved device names `CON`/`PRN`/`AUX`/`NUL`/`COM1-9`/`LPT1-9`). |
| `refinement-identity` | 2 | **JS `true`, Zod `false`** | Rejected (`ZodError`) | `identityPath` `.refine()` requires absolute Unix/Windows/UNC path with no control chars `< 32`. |
| `refinement-env` | 3 | **JS `true`, Zod `false`** | Rejected (`ZodError`) | `actions[].environment` key `.refine()` rejects `HOME`, `NODE_OPTIONS`, `ASSERTLEDGER_*`, `TESTFORGE_*`, `QUALIFICATION_*`, `NODE_TEST_*`, `USERPROFILE`, `COMSPEC`, `SHELL` (case-insensitive). |
| `refinement-runtime` | 1 | **JS `true`, Zod `false`** | (no standalone parser) | `RuntimePath` `.refine()` in `QualificationRuntimeSchema`. |
| `refinement-nested` | 2 | **JS `true`, Zod `false`** | (no standalone parser) | Nested `File`/`RelativePath` refinements inside `QualificationExecutionRequestSchema` & `QualificationReceiptSchema`. |
| `replay-only` | 2 | Both `true` | Accepted (replay fails) | Digest mismatches are validated in `core` replay, not schema parsing. |

**Key Takeaway:** JSON Schema validation alone (e.g., running a Rust JSON Schema validator crate like `jsonschema`) is **strictly weaker** than AssertLedger's contract layer: it misses all 19 `.refine()` cases in `qualification.ts` and all 15 `post-parse` cases. Rust MUST implement typed/custom validation + post-parse checks, and run the entire 211-case corpus as a Rust integration test.

---

## 4. JSON Schema Generation Strategy (`assertledger schema` & `conformance/v1`)

### Primary-Source Facts
1. There are **57** published JSON Schema files in `schemas/*.json` (`scripts/schema-registry.ts`), **every single one SHA-256 byte-locked** by `scripts/check-conformance-v1.ts`:
   - 34 locked in `conformance/v1/schemas/expected-digests.json`
   - 18 locked in `conformance/schema-extensions.json`
   - 4 locked in `scripts/qualification-schema-lock.ts`
   - 1 locked in `scripts/audit-schema-lock.ts`
2. **49** of the 57 are exposed via `assertledger schema <name>` (`src/cli.ts:1373-1431`) and `AssertLedger::schema(name)` (`src/sdk/index.ts:579-680`). The remaining 8 (`agentic-corpus-trust-policy.v1.json`, `agentic-corpus-provenance.v1.json`, `verification-request.v4/v5`, `witness-import-request.v1/v2`, `evidence-manifest.v4/v5`) are published in `schemas/` and conformance-locked, though not listed in the CLI `schema` switch.
3. `src/contracts/index.ts:4615-4625` calls `z.toJSONSchema(schema, { target: "draft-2020-12", reused: "ref" })`, which emits Zod-specific synthetic `$defs` identifiers (`__schema0`, `__schema1`, ..., URL-escaped JSON Pointers like `#/$defs/https:~1~1testforge.dev~1schemas~1verification-request.v1.json`), exact property ordering, and `oneOf` layouts (`schemas/verification-request.v1.json:1-120`).
4. `src/contracts/qualification.ts:409-436` calls `z.toJSONSchema(...)` **without** `{ reused: "ref" }`, producing fully inlined schemas (`schemas/qualification-plan.v1.json:1-120`).

### Decision for Rust
- **Do NOT use `schemars` to regenerate JSON Schemas at runtime.** `schemars` generates different `$defs` names, key ordering, and draft idioms, which would immediately violate ADR-002's byte-for-byte parity requirement and break all 57 locked SHA-256 digests in `conformance/v1` and `rust/app-cases/` CLI replays.
- **DO embed the 57 frozen `schemas/*.json` files at compile time** (`include_str!("../../../schemas/...")`) in the Rust `contracts` crate:
  - `assertledger schema <name>` prints the exact embedded JSON (preserving exact key order and 2-space pretty-printing with trailing `\n`, matching `JSON.stringify(schema, null, 2) + "\n"` in `writeJson` / `scripts/generate-schemas.ts:12`).
  - Note: Check whether `schemas/*.json` formatting matches `writeJson(io, ledger.schema(name))` byte-for-byte! `scripts/generate-schemas.ts:12` writes `${JSON.stringify(schema, null, 2)}\n`, and `writeJson` in `src/cli.ts` also writes `${JSON.stringify(value, null, 2)}\n`—wait: `biome format` reformatted multi-line arrays like `"required": ["root", "exclude"]` on one line in `schemas/*.json`! **CRITICAL TRAP (see §5.8):** `schemas/*.json` on disk was formatted by Biome (compact short arrays), whereas `assertledger schema <name>` runs `JSON.stringify(obj, null, 2) + "\n"` in memory (multi-line arrays)! Parsing the embedded `schemas/*.json` via `serde_json::from_str::<serde_json::Value>` with **`preserve_order`** and serializing via `serde_json::to_string_pretty` + `"\n"` reproduces `JSON.stringify(schema, null, 2) + "\n"` **byte-for-byte**, while keeping `include_bytes!` for raw file digest verification in conformance checks!

---

## 5. Semantic Traps & Rust Mapping

Every trap below is verified from primary sources (`src/contracts/`, `node_modules/zod/v4`, `docs.rs/serde_json`, `docs.rs/regex`, ECMA-262):

### Trap 1: String Length = Unicode Code Points (`chars().count()`), NOT UTF-8 Bytes (`len()`) or UTF-16 Units
- **Primary source:** `node_modules/zod/v4/core/checks.js:272-273,295-297,320-322` (`util.codePointLength(input)`) and `tests/schema-zod-corpus` (`unicode-length` family: `astral-512` has 1,024 UTF-16 units / 2,048 UTF-8 bytes / 512 code points → **accepted**; `astral-513` → **rejected**; `combining-257` = 257 `"e\u{0301}"` = 514 code points → **rejected**).
- **Rust trap:** Using `s.len()` counts UTF-8 bytes and will wrongly reject valid astral/multi-byte strings (`astral-256` has 1,024 bytes > 512).
- **Fix:** For every Zod `.min(n)` / `.max(n)` / `.length(n)` on strings, check `s.chars().count()`. **Contrast with `assertBudgets` (`src/contracts/index.ts:2537,2553`)**: `Buffer.byteLength(file.content, "utf8")` DOES count UTF-8 bytes → use `file.content.len()` there!

### Trap 2: Negative Lookahead `(?!...)` and JS `.` Semantics in `EnvironmentVariableSchema`
- **Primary source:** `src/contracts/index.ts:90-96`:
  ```ts
  /^(?!(?:[Nn][Oo][Dd][Ee]_[Oo][Pp][Tt][Ii][Oo][Nn][Ss]$|[Tt][Ee][Ss][Tt][Ff][Oo][Rr][Gg][Ee]_|[Nn][Oo][Dd][Ee]_[Tt][Ee][Ss][Tt]_)).+$/
  ```
  And `docs.rs/regex` ("lacks a few features like look around and backreferences").
- **Rust trap:** Passing this regex to `regex::Regex::new` panics/errors at compile time. Also, in JS regex without the `s` (`dotAll`) flag, `.` rejects line terminators `\n` (`U+000A`), `\r` (`U+000D`), `\u{2028}`, and `\u{2029}` (whereas Rust `regex`'s `.` only excludes `\n` unless configured).
- **Fix:** Implement `is_valid_env_var(s: &str) -> bool` directly in Rust without `fancy-regex`:
  1. `let cp = s.chars().count(); (1..=128).contains(&cp)`
  2. `!s.chars().any(|c| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}'))`
  3. `!s.eq_ignore_ascii_case("NODE_OPTIONS")`
  4. `!s.get(..10).is_some_and(|p| p.eq_ignore_ascii_case("TESTFORGE_"))`
  5. `!s.get(..10).is_some_and(|p| p.eq_ignore_ascii_case("NODE_TEST_"))`
- **Other regexes in `src/contracts/`:** All other ~19 regexes (`IdentifierSchema`, `Sha256DigestSchema`, `ReasonCodeSchema`, `ContainerImageReferenceSchema`, `TrustedMatcherSourceSchema`, `GitObjectIdSchema`, `SecretShareSchema`, `node` semver, `signature` base64) use only ASCII classes, non-capturing groups, and quantifiers—100% compatible with `regex` crate (use `(?-u)` or explicit ASCII ranges `[A-Za-z0-9]`, note `\d` and `\w` in Rust `regex` are Unicode-aware by default whereas JS `/^\d+$/` and `/^[A-Za-z_$][\w$]*$/` without `u` flag are **ASCII-only**! Always translate `\d` → `[0-9]` and `\w` → `[A-Za-z0-9_]` in Rust `regex`!).

### Trap 3: Integer Deserialization (`z.int()`) vs `serde_json` Float-Int Split & Safe Integer Bounds
- **Primary source:** `node_modules/zod/v4/core/api.js` (`_int` uses `format: "safeint"`, i.e. `Number.isSafeInteger`, bounds `[-9007199254740991, 9007199254740991]`), `tests/schema-zod-corpus` (`numeric`: `unsafe-int` = `9007199254740992` rejected), and `docs.rs/serde_json` (`Number::as_i64` returns `None` for JSON `1.0`).
- **Rust traps:**
  1. JSON `1.0` parses in JS as `number` `1` (`Number.isSafeInteger(1.0) === true`), so Zod accepts it. Direct `serde_json` deserialization into `i64`/`u64` **rejects** `1.0`.
  2. JSON `9007199254740992` (`2^53`) fits in Rust `i64`/`u64`, so `serde_json` **accepts** it into `i64`, whereas Zod `z.int()` **rejects** it as exceeding `Number.MAX_SAFE_INTEGER` (`9_007_199_254_740_991`).
  3. JSON `-0.0` in JS is `0` (`Object.is(-0, 0)` is false, `-0 === 0` is true, `Number.isSafeInteger(-0)` is true, `JSON.stringify(-0)` is `"0"`).
- **Fix:** Write a small `parse_js_safe_int(val: &serde_json::Value) -> Option<i64>` helper:
  - If `val.as_i64()` is `Some(n)` and `(-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&n)` → `Some(n)`.
  - Else if `val.as_u64()` is `Some(n)` and `n <= 9_007_199_254_740_991` → `Some(n as i64)`.
  - Else if `val.as_f64()` is `Some(f)` and `f.is_finite() && f.fract() == 0.0 && (-9_007_199_254_740_991.0..=9_007_199_254_740_991.0).contains(&f)` → `Some(f as i64)` (normalizes `-0.0` to `0`).
  - Otherwise `None`.

### Trap 4: `optional()` vs `nullable()` vs `undefined` in `serde`
- **Primary source:** `src/contracts/index.ts:58,761-764,1225` (`.optional()`, `.nullable().optional()`), `qualification.ts:77,94,100,161,204,391`.
- **Rust trap:** In `serde`, a plain `Option<T>` with `#[serde(default)]` accepts **both** missing field AND explicit `"field": null`! In Zod:
  - `T.optional()` accepts missing field (or JS `undefined`), **rejects** explicit `null`.
  - `T.nullable()` accepts explicit `null`, **rejects** missing field.
  - `T.nullable().optional()` (`exitCode` at `index.ts:762`) accepts missing field, `null`, or `T` (3-state: `Absent | Null | Present(T)`).
- **Fix:**
  - `T.nullable()` → `Option<T>` **without** `#[serde(default)]` (so missing key is an error, `null` is `None`, serialize always emits key as `null`).
  - `T.optional()` → `Option<T>` with `#[serde(default, skip_serializing_if = "Option::is_none")]` **plus** a custom deserializer that rejects `null` (or validate against `serde_json::Value::Object` before/during deserialization).
  - `T.nullable().optional()` → custom enum `OptionalNullable<T> { Absent, Null, Value(T) }` with `#[serde(default, skip_serializing_if = "OptionalNullable::is_absent")]`.

### Trap 5: `serde_json` Key Order (`preserve_order`) vs Canonical JSON UTF-16 Key Sorting
- **Primary source:** `src/core/index.ts:210-255,378-380` (`compareOrdinal`: `left < right ? -1 : left > right ? 1 : 0`), `src/contracts/index.ts:3149-3166` (`initCanonicalize` uses `Object.keys(record).sort()`, which in JS is also UTF-16 code-unit order per ECMA-262 §23.1.3.30).
- **Rust traps:**
  1. Default `serde_json::Map` uses `BTreeMap` (UTF-8 / code-point sorted), which destroys insertion order when round-tripping `z.json()` fields (`configuration`, `budgets`, `facts`, `externalCi`) or emitting schemas! Enabling `serde_json = { version = "1", features = ["preserve_order"] }` backs `Map` with `IndexMap`, preserving insertion order.
  2. When canonicalizing (`canonicalize` / `initCanonicalize`), sorting keys with Rust `str::cmp` (UTF-8 / Unicode scalar value order) **diverges** from JS UTF-16 code-unit order (`compareOrdinal` / `Array.prototype.sort()`) for keys comparing `U+E000..=U+FFFF` against astral characters `U+10000..=U+10FFFF` (which encode as surrogates `0xD800..0xDFFF` < `0xE000`).
  3. **Canonical number serialization:** JS `JSON.stringify(-0)` → `"0"`, `JSON.stringify(1.0)` → `"1"`, `JSON.stringify(1e21)` → `"1e+21"` (ECMA-262 `Number::toString`, same as RFC 8785 JCS). Rust `serde_json` formats `f64` `1.0` as `"1.0"` and `-0.0` as `"-0.0"`.
- **Fix:**
  - Enable `serde_json` feature `preserve_order` workspace-wide.
  - Sort canonical keys using `a.encode_utf16().cmp(b.encode_utf16())`.
  - Format finite `f64` values in `canonicalize` / `initCanonicalize` using ECMA-262 `Number::toString` (e.g., `ryu-js` crate or exact JCS/ECMA-262 formatter, mapping `-0.0` → `"0"` and integral safe floats to integer strings).

### Trap 6: Untagged Unions (`z.union`) & Strict Object Field Rejection
- **Primary source:** `src/contracts/index.ts:250` (`CandidateV4Schema = z.union([CandidateSchema, DesignatedCandidateSchema])`), `index.ts:808` (`z.union([PolicySchema, InvalidEvidencePolicySchema])`), `index.ts:2288,2309`.
- **Rust trap:** `serde`'s `#[serde(untagged)]` tries variants in declaration order and can silently misclassify or swallow errors if variants overlap, and `#[serde(deny_unknown_fields)]` interacts subtly with `#[serde(flatten)]` (Serde famously documents that `deny_unknown_fields` is incompatible with `#[serde(flatten)]`!).
- **Fix:** **Never combine `#[serde(flatten)]` with `#[serde(deny_unknown_fields)]`** when porting Zod's `...BaseSchema.shape` object spreads (`VerificationRequestV2..V5`, `RuntimeDoctorCheckV2Schema`, etc.). Define explicit flat struct fields (or a small macro) with `#[serde(deny_unknown_fields)]` and validate unions in exact Zod variant order against `serde_json::Value`.

### Trap 7: `qualification.ts` `.refine()` Rules & Case-Insensitive Uniqueness
- **Primary source:** `src/contracts/qualification.ts:20-41,84-94,143-155,210-213,302-311`.
- **Subtle details easily missed:**
  - `RelativePath` checks `[...part].every(ch => ch.charCodeAt(0) >= 32)`: note that for astral code points (`>= U+10000`), `ch.charCodeAt(0)` is the high surrogate `0xD800..0xDBFF` which is `>= 32`, so in Rust `c as u32 >= 32` is identical (rejects ASCII control chars `0x00..=0x1F`, **allows** `0x7F` DEL!).
  - `RelativePath` rejects trailing `.` or space (`/[. ]$/`) and case-insensitive Windows device names `con`, `prn`, `aux`, `nul`, `com1`..`com9`, `lpt1`..`lpt9` (whole segment or followed by `.`, e.g., `CON.txt` is rejected; `com0` is allowed!).
  - `parseQualificationPlan` uniqueness (`qualification.ts:211`) uses **`.toLowerCase()`** (case-insensitive!), whereas `assertUniqueIdentifiers` in `index.ts:2474` is **case-sensitive**!
  - `parseAgenticCorpusAllocationRequest` also has a case-collision check (`allocation-request/case-collision` in the 211-case corpus!).

### Trap 8: Biome-Formatted `schemas/*.json` vs `assertledger schema <name>` Pretty Output
- **Primary source:** `schemas/verification-request.v1.json:70` (`"required": ["root", "exclude"]` on one line due to Biome formatting) vs `src/cli.ts` `writeJson` (`JSON.stringify(value, null, 2) + "\n"`, which puts `"root"` and `"exclude"` on separate lines).
- **Rust trap:** Printing `include_str!("../../../schemas/verification-request.v1.json")` raw to stdout in `assertledger schema` would **FAIL** `rust-anything app replay` byte-for-byte comparison against `dist/cli.js`!
- **Fix:** Parse the embedded schema with `serde_json::from_str::<serde_json::Value>` (with `preserve_order` enabled) and serialize with `serde_json::to_string_pretty(&val)` + `"\n"`. That matches Node's `JSON.stringify(obj, null, 2) + "\n"` (2-space indent, `": "` separator, multi-line arrays, empty arrays `[]` on one line—verify empty array/object formatting with a unit test against `dist/cli.js schema`!). Keep raw `include_bytes!` for `conformance/v1` `rawSha256` checks.

### Trap 9: Duplicate JSON Keys & 16 MiB Input Limit
- **Primary source:** `src/cli.ts` (`JSON_INPUT_TOO_LARGE`, 16 MiB limit in `diagnostic-catalogue.ts:32-34`), JS `JSON.parse` duplicate-key last-wins semantics.
- **Fix:** Parse incoming JSON via `serde_json::from_str::<serde_json::Value>` first (which uses last-key-wins in `IndexMap::insert`, matching JS `JSON.parse`), then run preconditions + typed validation on the `Value` tree. This simultaneously solves Trap 2/3/4/6/9 cleanly in one architecture!

---

## 6. Recommended Wave 0 Crate Architecture (`rust/contracts`)

```toml
[dependencies]
serde = { version = "1", features = ["derive"] }
serde_json = { version = "1", features = ["preserve_order"] }
indexmap = { version = "2", features = ["serde"] }
regex = "1"
sha2 = "0.10"
```

*(Note: `ryu-js` or a ~40-line ECMA-262 `f64` formatter for `initCanonicalize` in `contracts` and `canonicalize` in Wave 1 `core` — share one `canonical` helper module!)*

**Two-stage parsing pipeline for every `parse*()` function:**
1. Accept `&serde_json::Value` (so callers parsing raw JSON get JS last-wins key semantics and zero input mutation).
2. Run version & security preconditions (`SCHEMA_VERSION_UNSUPPORTED`, `UNSAFE_TARGET_OUTCOME`, `UNSAFE_NODE_TEST_ARGUMENT`, `RESERVED_ENVIRONMENT_VARIABLE`).
3. Validate & materialize typed Rust struct using strict key-set checks, `parse_js_safe_int`, Unicode code-point `.chars().count()` bounds, regex/predicate validators, and `qualification.ts` refinements.
4. Run post-parse cross-field invariants (uniqueness, world kinds, UTF-8 byte budgets, digest/canonical checks) emitting exact `ContractError` codes or `qualification.ts` / `runtime-doctor.ts` errors.

**Mandatory Wave 0 Verification Gate:**
- Port `tests/schema-zod.test.ts` (all 211 cases from `tests/schema-zod-corpus/{corpus,results}.json.gz`) as a Rust test verifying identical acceptance/rejection and identical `ContractError.code` / exact error message on every case.
- Verify all 57 embedded `schemas/*.json` raw bytes match the SHA-256 locks in `conformance/v1/schemas/expected-digests.json`, `conformance/schema-extensions.json`, `scripts/qualification-schema-lock.ts`, and `scripts/audit-schema-lock.ts`.
- Verify all 49 `assertledger schema <name>` outputs match `dist/cli.js schema <name>` byte-for-byte.

---

## 7. Primary Sources Cited
- Repo: `src/contracts/index.ts`, `src/contracts/qualification.ts`, `src/contracts/runtime-doctor.ts`, `src/contracts/diagnostics.ts`, `src/contracts/diagnostic-catalogue.ts`
- Repo tests & conformance: `tests/schema-zod.test.ts`, `tests/schema-zod-corpus/{corpus,results}.json.gz`, `scripts/schema-registry.ts`, `scripts/generate-schemas.ts`, `scripts/check-schemas.ts`, `scripts/check-conformance-v1.ts`, `conformance/v1/schemas/expected-digests.json`, `conformance/schema-extensions.json`, `schemas/verification-request.v1.json`, `schemas/qualification-plan.v1.json`
- Installed Zod 4.6.7 runtime: `node_modules/zod/v4/core/checks.js` (L270–332), `node_modules/zod/v4/core/schemas.js` (L640–652), `node_modules/zod/v4/core/api.js` (`_int`)
- Crates / Specs: `docs.rs/serde_json` (`preserve_order`, `Number::as_i64` float rejection), `docs.rs/regex` (no lookaround, Unicode `\d`/`\w` defaults), ECMA-262 §23.1.3.30 (UTF-16 string sort) & `Number::toString`, RFC 8785 (JCS), JSON Schema Draft 2020-12 §6.3.1–6.3.2.
