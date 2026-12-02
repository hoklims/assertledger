# Domain Glossary — AssertLedger

Shared vocabulary mapping AssertLedger's domain concepts to consistent Rust module and type names across every migrated crate.

| Domain Term | Business Meaning | Original TS Location | Planned Rust Module / Type |
| --- | --- | --- | --- |
| **World** | One isolated snapshot of the repository under test: Fixed (`after`), Known Fault (`before`/buggy), or Neutral Control. | `src/contracts/index.ts` | `contracts::World`, `contracts::WorldRole` |
| **Candidate** | A regression test under evaluation; exact same bytes executed across all declared worlds. | `src/contracts/index.ts` | `contracts::Candidate` |
| **Neutral Control** | An alternate implementation preserving expected behavior, proving the candidate does not fail arbitrarily. | `src/contracts/index.ts` | `contracts::WorldRole::NeutralControl` |
| **Weak Oracle** | A candidate test that passes on both fixed code and the known fault (fails to catch the declared bug). | `src/core/index.ts` | `core::CandidateReasonCode::WeakOracle` |
| **Attributed Assertion** | A verified assertion failure tied to the candidate test itself (distinguished from crash, timeout, syntax, or collection errors). | `src/core/index.ts`, `src/engine/adapters/` | `core::ObservationOutcome::AssertionFailure` |
| **Operational Error** | Timeout, compilation error, discovery/collection failure, process crash, or infra failure—never credited as a bug kill. | `src/core/index.ts` | `core::ObservationOutcome::OperationalError` |
| **Campaign Verdict** | Final deterministic decision (`VERIFIED`, `REJECTED`, `INCONCLUSIVE`, `ENGINE_ERROR`). | `src/core/index.ts` | `core::CampaignStatus` |
| **Manifest** | Self-contained, canonicalized evidence document recording request, observations, verdict, and SHA-256 digests. | `src/contracts/index.ts`, `src/core/index.ts` | `contracts::VerificationManifest` |
| **Decision / Artifact Digest** | Deterministic SHA-256 fingerprint over canonical JSON projections of the decision and evidence artifact. | `src/core/index.ts` | `core::canonical::decision_digest`, `artifact_digest` |
| **Replay** | Offline re-verification of a manifest's schema, digests, and decision semantics without re-running tests. | `src/core/index.ts` | `core::replay::replay_manifest` |
| **Qualification** | End-to-end signed verification (`QUALIFIED`, Ed25519 signature) of a regression test against Git revisions or a witness. | `src/contracts/qualification.ts`, `src/core/qualification.ts` | `core::qualification` |
| **Witness** | Recorded red/green test observation imported and re-verified (`import-witness`). | `src/engine/witness-import.ts` | `engine::witness_import` |
| **Static Module Closure** | Bounded static import graph of test files and package/TS/Bun configs snapped into a disposable workspace. | `src/engine/test-closure.ts`, `src/engine/javascript-tokens.ts` | `engine::test_closure`, `engine::js_tokens` |
| **Diagnostic Catalogue** | Actionable reason codes and safe remediation guidance surfaced by `doctor` and `explain`. | `src/contracts/diagnostic-catalogue.ts`, `src/diagnostics.ts` | `contracts::diagnostics`, `diagnostics::explain` |
| **Proof Planner** | Deterministic planning and carry-over policy for verification campaigns. | `src/proof-planner/` | `proof_planner` |
| **Trusted-Local Backend** | Explicitly unsandboxed local execution mode requiring explicit opt-in (`--allow-unsafe-execution`). | `src/engine/index.ts` | `engine::backend::TrustedLocal` |
| **Container Backend** | Isolated Docker stdio execution backend for untrusted or reproducible runs. | `src/engine/container.ts`, `src/engine/docker-stdio.ts` | `engine::container`, `engine::docker_stdio` |
