//! Thin programmatic SDK facade for AssertLedger (`src/sdk/index.ts`).
//!
//! Architecture boundary (`AGENTS.md`): `assertledger-sdk` is a thin integration facade over
//! `assertledger-version`, `assertledger-build-info`, `assertledger-contracts`, `assertledger-diagnostics`, `assertledger-core`,
//! `assertledger-proof-planner`, `assertledger-evaluation`, `assertledger-engine`, and `assertledger-engine-runtime`.
//! It MUST NOT reimplement decision gates or execute shell strings.

#![forbid(unsafe_code)]

pub mod port;

pub use port::{
    AgenticCorpusAllocationCommitmentReplayInput, AgenticCorpusExperimentReplayOptions,
    AssertLedger, AssertLedgerError, AssurancePlan, AssurancePolicy, ClientConnectionPlan,
    ClientConnectionResult, DiagnosticReport, EvidenceCarryOver, EvidenceReplayResult,
    FixtureDemoResult, GitRegressionOptions, ManifestIntegrityResult, PlanAssuranceInput,
    QualificationExpectedDomain, QualificationPlan, QualificationReceipt,
    QualificationReplayResult, ReplayResult, RepositoryAnalysis, RepositoryAuditOptions,
    RepositoryAuditV2, RepositoryInitOptions, RepositorySetupResult, SchemaName, SdkResult,
    SealedQualificationPlan, SourceRevision, SubjectEvidenceItem, VerifyCampaignOptions,
    VerifyDecisionDigestResult, VersionedRepositoryInitResult, VersionedRuntimeDoctorResult,
    WitnessImportIsolation, WitnessImportOptions, analyze_repository, audit_repository,
    carry_over_evidence, connect_client, create_agentic_benchmark,
    create_agentic_corpus_allocation, create_agentic_corpus_experiment_artifact,
    create_agentic_profile, create_agentic_profile_v2, create_evidence_export,
    create_evidence_provider_manifest, default_assurance_policy, disconnect_client,
    doctor_repository_runtime, import_witness, initialize_repository, parse_verification_request,
    plan_assurance, plan_client_connection, qualify_git_regression, qualify_git_regression_v2,
    render_assurance_plan, replay_agentic_benchmark, replay_agentic_benchmark_acquisition,
    replay_agentic_corpus_allocation, replay_agentic_corpus_experiment_artifact,
    replay_agentic_profile, replay_agentic_profile_v2, replay_evidence_export,
    replay_evidence_manifest, run_fixture_demo, verification_request_json_schema, verify_campaign,
    verify_decision_digest, verify_manifest_integrity,
};

#[allow(deprecated)]
pub use port::TestForge;
