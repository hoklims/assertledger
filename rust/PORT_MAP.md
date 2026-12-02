# Port map: assertledger-rust-anything

6 of 20 units have a Rust port; no original changed since it was recorded.

## Ports

| Unit | Crate | In Rust | Kept in the original | Cases | Last diff | Original | Last change |
| --- | --- | --- | --- | ---: | ---: | --- | --- |
| `src/contracts/` | `rust/contracts-rs` | `isRepositoryExcludeName` | `assertKnownDiagnosticCodes`, `knownDiagnosticCode`, `ContractError`, `parseRepositoryAuditV2`, `repositoryAuditV2JsonSchema`, `parseVerificationRequest`, `parseVersionedVerificationRequest`, `parseVerificationRequestV3`, `parseVerificationRequestV4`, `parseVerificationRequestV5`, `parseWitnessImportRequest`, `parseWitnessImportRequestV2`, `parseVersionedWitnessImportRequest`, `parseVerificationRequestV2`, `parseRepositoryAnalysis`, `parseRepositoryAudit`, `parseRepositoryInitConfig`, `parseRepositoryInitConfigV2`, `parseVersionedRepositoryInitConfig`, `repositoryInitConfigDigest`, `repositoryInitConfigV2Digest`, `repositoryInitLockDigest`, `repositoryInitLockV2Digest`, `parseRepositoryInitLock`, `parseRepositoryInitLockV2`, `parseVersionedRepositoryInitLock`, `parseRepositoryInitResult`, `parseRepositoryInitResultV2`, `parseVersionedRepositoryInitResult`, `parseEvidenceManifest`, `parseEvidenceManifestV2`, `parseEvidenceManifestV3`, `parseEvidenceManifestV4`, `parseEvidenceManifestV5`, `parseVersionedEvidenceManifest`, `parseReplayResult`, `parseAgenticProfileRequest`, `parseAgenticProfileReport`, `parseAgenticProfileReplayResult`, `parseAgenticBenchmarkRequest`, `parseAgenticBenchmarkArtifact`, `parseAgenticBenchmarkReplayResult`, `parseAgenticBenchmarkAcquisitionRequest`, `parseAgenticBenchmarkAcquisitionResult`, `parseAgenticBenchmarkAcquisitionReplayResult`, `parseAgenticProfileRequestV2`, `parseAgenticProfileReportV2`, `parseAgenticProfileReplayResultV2`, `parseAgenticCorpusTrustPolicy`, `parseAgenticCorpusProvenance`, `parseAgenticCorpusAllocationRequest`, `parseAgenticCorpusAllocation`, `parseAgenticCorpusAllocationReplayResult`, `parseAgenticCorpusAllocationCommitment`, `parseAgenticCorpusAllocationReveal`, `parseAgenticCorpusAllocationCommitmentReplayResult`, `parseAgenticCorpusExperimentPlan`, `parseAgenticCorpusExperimentPlanReplayResult`, `parseAgenticCorpusExperimentRequest`, `parseAgenticCorpusExperimentArtifact`, `parseAgenticCorpusExperimentReplayRequest`, `parseAgenticCorpusExperimentReplayResult`, `parseAgenticCorpusExperimentReceipt`, `parseAgenticCorpusExperimentStructuredResult`, `parseEvidenceProviderManifest`, `parseEvidenceExportRequest`, `parseEvidenceExport`, `parseEvidenceExportReplayResult`, `verificationRequestJsonSchema`, `repositoryAnalysisJsonSchema`, `repositoryAuditJsonSchema`, `repositoryInitConfigJsonSchema`, `repositoryInitLockJsonSchema`, `repositoryInitResultJsonSchema`, `repositoryInitConfigV2JsonSchema`, `repositoryInitLockV2JsonSchema`, `repositoryInitResultV2JsonSchema`, `repositoryInitResultV3JsonSchema`, `evidenceManifestJsonSchema`, `verificationRequestV2JsonSchema`, `evidenceManifestV2JsonSchema`, `verificationRequestV3JsonSchema`, `evidenceManifestV3JsonSchema`, `verificationRequestV4JsonSchema`, `evidenceManifestV4JsonSchema`, `witnessImportRequestJsonSchema`, `verificationRequestV5JsonSchema`, `evidenceManifestV5JsonSchema`, `witnessImportRequestV2JsonSchema`, `replayResultJsonSchema`, `agenticProfileRequestJsonSchema`, `agenticProfileReportJsonSchema`, `agenticProfileReplayResultJsonSchema`, `agenticBenchmarkRequestJsonSchema`, `agenticBenchmarkArtifactJsonSchema`, `agenticBenchmarkReplayResultJsonSchema`, `agenticBenchmarkAcquisitionRequestJsonSchema`, `agenticBenchmarkAcquisitionResultJsonSchema`, `agenticBenchmarkAcquisitionReplayResultJsonSchema`, `agenticProfileRequestV2JsonSchema`, `agenticProfileReportV2JsonSchema`, `agenticProfileReplayResultV2JsonSchema`, `agenticCorpusTrustPolicyJsonSchema`, `agenticCorpusProvenanceJsonSchema`, `agenticCorpusAllocationRequestJsonSchema`, `agenticCorpusAllocationJsonSchema`, `agenticCorpusAllocationReplayResultJsonSchema`, `agenticCorpusAllocationCommitmentJsonSchema`, `agenticCorpusAllocationRevealJsonSchema`, `agenticCorpusAllocationCommitmentReplayResultJsonSchema`, `agenticCorpusExperimentPlanJsonSchema`, `agenticCorpusExperimentPlanReplayResultJsonSchema`, `agenticCorpusExperimentRequestJsonSchema`, `agenticCorpusExperimentArtifactJsonSchema`, `agenticCorpusExperimentReplayRequestJsonSchema`, `agenticCorpusExperimentReplayResultJsonSchema`, `evidenceProviderManifestJsonSchema`, `evidenceExportRequestJsonSchema`, `evidenceExportJsonSchema`, `evidenceExportReplayResultJsonSchema`, `parseQualificationPlan`, `qualificationPlanJsonSchema`, `qualificationReceiptJsonSchema`, `qualificationReplayResultJsonSchema`, `qualificationExecutionRequestJsonSchema`, `parseRuntimeDoctorResult`, `parseRuntimeDoctorResultV2`, `parseVersionedRuntimeDoctorResult` | 223 | 223/223 | unchanged | 2026-12-02: wired to schema, gate SKIPPED |
| `src/core/` | `rust/core-rs` | `canonicalize`, `sha256Canonical`, `selectCandidates`, `verifyDecisionDigest`, `verifyManifestIntegrity`, `agenticCorpusAllocationShareCommitmentDigest`, `agenticCorpusExperimentSelectedSuiteDigest`, `agenticCorpusExperimentCandidateSetDigest`, `resolveAgenticCorpusExperimentEvidence`, `portablePathKey`, `assertSafeRelativePath`, `qualificationBinding` | `EvidenceValidationError`, `sealManifestArtifact`, `decideEvidence`, `replayEvidenceManifest`, `createAgenticProfile`, `replayAgenticProfile`, `createEvidenceProviderManifest`, `createEvidenceExport`, `replayEvidenceExport`, `createAgenticBenchmark`, `replayAgenticBenchmark`, `replayAgenticBenchmarkAcquisition`, `createAgenticProfileV2`, `replayAgenticProfileV2`, `agenticCorpusAllocationDigest`, `createAgenticCorpusAllocation`, `replayAgenticCorpusAllocation`, `agenticCorpusAllocationCommitmentSigningBytes`, `agenticCorpusAllocationCommitmentDigest`, `agenticCorpusAllocationRevealDigest`, `agenticCorpusAllocationFinalSeedDigest`, `replayAgenticCorpusAllocationCommitment`, `agenticCorpusExperimentPlanDigest`, `agenticCorpusExperimentCommandDigest`, `replayAgenticCorpusExperimentPlan`, `agenticCorpusExperimentArtifactDigest`, `createAgenticCorpusExperimentArtifact`, `replayAgenticCorpusExperimentArtifact`, `sealQualificationPlan`, `verifyQualificationCiObservation`, `createQualificationReceipt`, `replayQualificationReceipt`, `admitQualificationCi` | 3314 | 3314/3314 | unchanged | 2026-12-02: wired to replay, export, export-replay, provider, qualification-plan, qualification-replay, qualification-ci, profile, profile-replay, profile-v2, profile-v2-replay, benchmark, benchmark-replay, benchmark-acquire-replay, corpus-allocate, corpus-allocation-replay, gate SKIPPED |
| `src/diagnostics.ts` | `rust/diagnostics-rs` | `quoteRepositoryEntry`, `renderDiagnostics` | `explainReasonCodes`, `renderRepositoryLinkRefusal` | 429 | 429/429 | unchanged | 2026-12-02: wired to explain, gate SKIPPED |
| `src/engine/` | `rust/engine-rs` | `createCodexProjectConfig`, `disconnectClient`, `parseContainerTransport`, `parseContainerRuntimeCommand`, `buildDockerCreateRequest`, `decodeGitTextForTesting`, `parseGitTreeForTesting`, `batchOutputLimitForTesting`, `benchmarkCacheDirectoryKey`, `qualificationFileDigest`, `qualificationToolDigest`, `qualificationRepositoryDigest`, `qualifyOrchestration`, `scanModuleSpecifiers`, `bunTestPreloads` | `BunPreflightError`, `renderBunPreflightRefusal`, `ClientConnectionApplyError`, `connectClient`, `planClientConnection`, `prepareContainerBackend`, `runContainerExecution`, `runFixtureDemo`, `openDockerStdioControl`, `runBoundedProcessForTesting`, `renderGitRegressionSummary`, `qualifyGitRegression`, `qualifyGitRegressionV2`, `RepositoryInitWriteError`, `RepositoryAuditInventoryError`, `runProcess`, `initializeRepository`, `doctorRepositoryRuntime`, `analyzeRepository`, `auditRepository`, `verifyCampaign`, `acquireAgenticBenchmark`, `scanJavaScriptTokens`, `runBunRuntimeDoctorChecks`, `runRuntimeDoctorChecks`, `RuntimeTraceQueue`, `withRuntimeTrace`, `traceOperation`, `setupRepository`, `computeTestClosure`, `expandIncludedPaths`, `witnessVerificationRequest`, `qualificationMechanismDigest`, `importWitness` | 2622 | 2622/2622 | unchanged | 2026-12-02: wired to doctor, setup, demo, connect, disconnect, analyze, init, audit, check, import-witness, verify, qualify, benchmark-acquire, version, mcp, cli, gate SKIPPED |
| `src/evaluation/` | `rust/evaluation-rs` | `replayAgenticCorpusProvenance`, `evaluateAgenticCorpusPublic` | `AgenticCorpusError`, `agenticCorpusTrustPolicyDigest`, `agenticCorpusProvenanceProjection`, `agenticCorpusProvenanceSigningBytes`, `agenticCorpusProvenanceDigest`, `verifyAgenticCorpusAllocationCommitmentSignatures`, `parseAgenticCorpusCase`, `inspectAgenticCorpus`, `evaluateAgenticCorpusHoldout` | 689 | 689/689 | unchanged | 2026-12-02: wired to corpus-experiment-replay, corpus-status, corpus-evaluate-public, corpus-evaluate-holdout, gate SKIPPED |
| `src/proof-planner/` | `rust/proof-planner-rs` | `compareOrdinal` | `carryOverEvidence`, `ProofPlannerError`, `subjectOfRole`, `levelIndex`, `levelAt`, `sortedUnique`, `planAssurance`, `isUnresolvedSignal`, `isFactId`, `parseAssurancePolicy`, `evidenceKindSemanticDigest`, `assurancePolicyDigest`, `renderAssurancePlan` | 667 | 667/667 | unchanged | none |

## Whole app

| Glue | Runs |
| --- | --- |
| `rust/app/src/units/cli_misc.rs` | Rust only |
| `rust/app/src/units/contracts.rs` | Rust only |
| `rust/app/src/units/core.rs` | Rust only |
| `rust/app/src/units/core_cli.rs` | Rust only |
| `rust/app/src/units/diagnostics.rs` | Rust only |
| `rust/app/src/units/engine.rs` | Rust only |
| `rust/app/src/units/engine_cli.rs` | Rust only |
| `rust/app/src/units/evaluation.rs` | Rust only |
| `rust/app/src/units/evaluation_cli.rs` | Rust only |
| `rust/app/src/units/explain.rs` | Rust only |
| `rust/app/src/units/mcp_cli.rs` | Rust only |
| `rust/app/src/units/schema.rs` | Rust only |
| `rust/app/src/units/usage.rs` | Rust only |
| `rust/app/src/units/version.rs` | Rust only |

## Not ported yet

In the order `analyze` suggests.

| Unit | Status | Lines | Exports | Readiness |
| --- | --- | ---: | ---: | ---: |
| `benchmarks/campaign-profile/` | ready | 311 | 2 | 60 |
| `src/engine/adapters/` | ready | 682 | 5 | 63 |
| `src/build-info.ts` | caution | 20 | 1 | 100 |
| `src/index.ts` | ready | 10 | 0 | 100 |
| `benchmarks/campaign-profile/2026-11-06/repository/src/is-even.js` | ready | 3 | 1 | 100 |
| `src/sdk/` | caution | 656 | 2 | 75 |
| `src/version.ts` | ready | 11 | 0 | 94 |
| `site/assets/` | ready | 509 | 0 | 61 |
| `src/mcp/` | caution | 734 | 1 | 68 |
| `benchmarks/self-hosted-core/` | caution | 1028 | 7 | 39 |
| `src/cli.ts` | caution | 1773 | 1 | 10 |
| `integrations/bun-native/` | caution | 750 | 1 | 19 |
| `integrations/bun/` | caution | 1219 | 6 | 0 |
| `scripts/` | blocked | 5781 | 7 | 0 |

1 of these unit has no port on purpose (1 blocked, 0 kept in the original), so 13 units are left to port:

- `scripts/`: blocked, Uses dynamic code (eval, code built at runtime or computed imports)

Regenerate with `rust-anything map --write`. Commit this file: when the original changes upstream, the next map marks every port whose recording it outdated.
