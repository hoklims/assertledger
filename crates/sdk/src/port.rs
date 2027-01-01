//! Programmatic facade implementation mirroring `src/sdk/index.ts`.
//!
//! Strictly delegates to upstream deterministic/runtime crates without reimplementing
//! any decision gate, digest projection, or safety rule.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use assertledger_build_info::ASSERTLEDGER_SOURCE_REVISION;
use assertledger_contracts::error::ContractError;
use assertledger_contracts::parsers::agentic::{
    parse_agentic_benchmark_acquisition_replay_result, parse_agentic_benchmark_acquisition_request,
    parse_agentic_benchmark_artifact, parse_agentic_benchmark_replay_result,
    parse_agentic_benchmark_request, parse_agentic_corpus_allocation,
    parse_agentic_corpus_allocation_commitment_replay_result,
    parse_agentic_corpus_allocation_replay_result, parse_agentic_corpus_allocation_request,
    parse_agentic_corpus_experiment_artifact, parse_agentic_corpus_experiment_plan,
    parse_agentic_corpus_experiment_replay_result, parse_agentic_corpus_experiment_request,
    parse_agentic_profile_replay_result, parse_agentic_profile_replay_result_v2,
    parse_agentic_profile_report, parse_agentic_profile_report_v2, parse_agentic_profile_request,
    parse_agentic_profile_request_v2, parse_evidence_export, parse_evidence_export_replay_result,
    parse_evidence_export_request, parse_evidence_provider_manifest,
};
use assertledger_contracts::parsers::manifest::{
    parse_replay_result, parse_versioned_evidence_manifest,
};
use assertledger_contracts::parsers::repository::{
    parse_repository_analysis, parse_repository_audit_v2,
};
use assertledger_contracts::parsers::verification::{
    parse_verification_request as contracts_parse_verification_request,
    parse_verification_request_v2, parse_verification_request_v3, parse_verification_request_v4,
    parse_verification_request_v5,
};
use assertledger_contracts::qualification::validate_qualification_execution_request;
use assertledger_contracts::runtime_doctor::{
    RuntimeDoctorError, parse_versioned_runtime_doctor_result,
};
use assertledger_contracts::schemas::schema_by_cli_name;
use assertledger_core::corpus::{
    AgenticCorpusAllocationCommitmentSignatureResult, AgenticCorpusExperimentReplayDependencies,
    replay_agentic_corpus_allocation_commitment,
};
use assertledger_core::error::{EvidenceValidationError, QualificationCoreError};
use assertledger_engine::adapters::node_test_profile::node_test_adapter_profile;
use assertledger_engine::connection::ClientConnectionApplyError;
use assertledger_engine::setup::setup_repository_with;
use assertledger_evaluation::corpus::{
    replay_agentic_corpus_provenance, verify_agentic_corpus_allocation_commitment_signatures_value,
};
use assertledger_proof_planner::model::ProofPlannerError;
use assertledger_version::ASSERTLEDGER_VERSION;
use serde_json::{Value, json};

// ---- Re-exported domain types and helpers mirroring `src/sdk/index.ts:686-716` ----

pub use assertledger_build_info::SourceRevision;
pub use assertledger_contracts::parsers::verification::parse_verification_request;
pub use assertledger_contracts::runtime_doctor::VersionedRuntimeDoctorResult;
pub use assertledger_contracts::schemas::verification_request_json_schema;
pub use assertledger_contracts::types::{
    ReplayResult, RepositoryAnalysis, RepositoryAuditV2, VersionedRepositoryInitResult,
};
pub use assertledger_core::benchmark::{
    create_agentic_benchmark, replay_agentic_benchmark, replay_agentic_benchmark_acquisition,
};
pub use assertledger_core::contracts::qualification::{
    QualificationExpectedDomain, QualificationPlan, QualificationReceipt, QualificationReplayResult,
};
pub use assertledger_core::corpus::{
    AgenticCorpusAllocationCommitmentReplayInput, SubjectEvidenceItem,
    create_agentic_corpus_allocation, create_agentic_corpus_experiment_artifact,
    replay_agentic_corpus_allocation, replay_agentic_corpus_experiment_artifact,
};
pub use assertledger_core::evidence::{
    EvidenceReplayResult, ManifestIntegrityResult, VerifyDecisionDigestResult,
    replay_evidence_manifest, verify_decision_digest, verify_manifest_integrity,
};
pub use assertledger_core::export::{
    create_evidence_export, create_evidence_provider_manifest, replay_evidence_export,
};
pub use assertledger_core::profile::{
    create_agentic_profile, create_agentic_profile_v2, replay_agentic_profile,
    replay_agentic_profile_v2,
};
pub use assertledger_core::qualification::SealedQualificationPlan;
pub use assertledger_diagnostics::DiagnosticReport;
pub use assertledger_engine::connection::{
    ClientConnectionPlan, ClientConnectionResult, connect_client, disconnect_client,
    plan_client_connection,
};
pub use assertledger_engine::demo::FixtureDemoResult;
pub use assertledger_engine::engine::{
    RepositoryAuditOptions, RepositoryInitOptions, analyze_repository, audit_repository,
    initialize_repository,
};
pub use assertledger_engine::git_regression::GitRegressionOptions;
pub use assertledger_engine::setup::RepositorySetupResult;
pub use assertledger_engine::witness_import::{WitnessImportIsolation, WitnessImportOptions};
pub use assertledger_engine_runtime::demo::run_fixture_demo;
pub use assertledger_engine_runtime::git_regression::{
    qualify_git_regression, qualify_git_regression_v2,
};
pub use assertledger_engine_runtime::runtime_doctor::doctor_repository_runtime;
pub use assertledger_engine_runtime::verify::{VerifyCampaignOptions, verify_campaign};
pub use assertledger_engine_runtime::witness_import::import_witness;
pub use assertledger_proof_planner::carry_over::{EvidenceCarryOver, carry_over_evidence};
pub use assertledger_proof_planner::plan::{AssurancePlan, PlanAssuranceInput, plan_assurance};
pub use assertledger_proof_planner::policy::{AssurancePolicy, default_assurance_policy};
pub use assertledger_proof_planner::render::render_assurance_plan;

/// Unified error type returned by `AssertLedger` SDK methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertLedgerError {
    pub code: Option<String>,
    pub message: String,
}

impl AssertLedgerError {
    pub fn new(message: impl Into<String>) -> Self {
        let message = message.into();
        let code = extract_error_code(&message);
        Self { code, message }
    }

    pub fn with_code(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: Some(code.into()),
            message: message.into(),
        }
    }

    pub fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

fn extract_error_code(message: &str) -> Option<String> {
    let token = message.split([':', ' ']).next()?;
    let valid = !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && token.bytes().any(|b| b.is_ascii_uppercase());
    if valid { Some(token.to_string()) } else { None }
}

impl fmt::Display for AssertLedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AssertLedgerError {}

impl From<String> for AssertLedgerError {
    fn from(message: String) -> Self {
        Self::new(message)
    }
}

impl From<&str> for AssertLedgerError {
    fn from(message: &str) -> Self {
        Self::new(message)
    }
}

impl From<ContractError> for AssertLedgerError {
    fn from(err: ContractError) -> Self {
        Self::new(err.to_string())
    }
}

impl From<EvidenceValidationError> for AssertLedgerError {
    fn from(err: EvidenceValidationError) -> Self {
        Self::new(err.to_string())
    }
}

impl From<QualificationCoreError> for AssertLedgerError {
    fn from(err: QualificationCoreError) -> Self {
        Self::new(err.to_string())
    }
}

impl From<RuntimeDoctorError> for AssertLedgerError {
    fn from(err: RuntimeDoctorError) -> Self {
        Self::new(err.to_string())
    }
}

impl From<ProofPlannerError> for AssertLedgerError {
    fn from(err: ProofPlannerError) -> Self {
        Self::new(err.to_string())
    }
}

impl From<ClientConnectionApplyError> for AssertLedgerError {
    fn from(err: ClientConnectionApplyError) -> Self {
        Self::new(err.message)
    }
}

/// Convenience result alias for SDK facade calls.
pub type SdkResult<T> = Result<T, AssertLedgerError>;

/// All 63 published JSON Schema identifiers exposed by `AssertLedger::schema`
/// (`src/sdk/index.ts:182-231` plus v6/v7 additive contracts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SchemaName {
    QualificationPlan,
    QualificationExecutionRequest,
    QualificationReceipt,
    QualificationReplayResult,
    AgenticCorpusAllocationRequest,
    AgenticCorpusAllocation,
    AgenticCorpusAllocationReplayResult,
    AgenticCorpusAllocationCommitment,
    AgenticCorpusAllocationReveal,
    AgenticCorpusAllocationCommitmentReplayResult,
    AgenticCorpusExperimentPlan,
    AgenticCorpusExperimentPlanReplayResult,
    AgenticCorpusExperimentRequest,
    AgenticCorpusExperimentArtifact,
    AgenticCorpusExperimentReplayRequest,
    AgenticCorpusExperimentReplayResult,
    AgenticBenchmarkRequest,
    AgenticBenchmarkArtifact,
    AgenticBenchmarkReplayResult,
    AgenticBenchmarkAcquisitionRequest,
    AgenticBenchmarkAcquisitionResult,
    AgenticBenchmarkAcquisitionReplayResult,
    AgenticProfileRequest,
    AgenticProfileReport,
    AgenticProfileReplayResult,
    AgenticProfileRequestV2,
    AgenticProfileReportV2,
    AgenticProfileReplayResultV2,
    VerificationRequest,
    VerificationRequestV2,
    VerificationRequestV3,
    VerificationRequestV4,
    VerificationRequestV5,
    VerificationRequestV6,
    VerificationRequestV7,
    RepositoryAnalysis,
    RepositoryAudit,
    RepositoryAuditV2,
    RepositoryInitConfig,
    RepositoryInitConfigV2,
    RepositoryInitConfigV4,
    RepositoryInitConfigV5,
    RepositoryInitLock,
    RepositoryInitLockV2,
    RepositoryInitLockV4,
    RepositoryInitLockV5,
    RepositoryInitResult,
    RepositoryInitResultV2,
    RepositoryInitResultV3,
    RepositoryInitResultV4,
    RepositoryInitResultV5,
    EvidenceManifest,
    EvidenceManifestV2,
    EvidenceManifestV3,
    EvidenceManifestV4,
    EvidenceManifestV5,
    EvidenceManifestV6,
    EvidenceManifestV7,
    ReplayResult,
    EvidenceProviderManifest,
    EvidenceExportRequest,
    EvidenceExport,
    EvidenceExportReplayResult,
}

impl SchemaName {
    pub const ALL: &'static [Self] = &[
        Self::QualificationPlan,
        Self::QualificationExecutionRequest,
        Self::QualificationReceipt,
        Self::QualificationReplayResult,
        Self::AgenticCorpusAllocationRequest,
        Self::AgenticCorpusAllocation,
        Self::AgenticCorpusAllocationReplayResult,
        Self::AgenticCorpusAllocationCommitment,
        Self::AgenticCorpusAllocationReveal,
        Self::AgenticCorpusAllocationCommitmentReplayResult,
        Self::AgenticCorpusExperimentPlan,
        Self::AgenticCorpusExperimentPlanReplayResult,
        Self::AgenticCorpusExperimentRequest,
        Self::AgenticCorpusExperimentArtifact,
        Self::AgenticCorpusExperimentReplayRequest,
        Self::AgenticCorpusExperimentReplayResult,
        Self::AgenticBenchmarkRequest,
        Self::AgenticBenchmarkArtifact,
        Self::AgenticBenchmarkReplayResult,
        Self::AgenticBenchmarkAcquisitionRequest,
        Self::AgenticBenchmarkAcquisitionResult,
        Self::AgenticBenchmarkAcquisitionReplayResult,
        Self::AgenticProfileRequest,
        Self::AgenticProfileReport,
        Self::AgenticProfileReplayResult,
        Self::AgenticProfileRequestV2,
        Self::AgenticProfileReportV2,
        Self::AgenticProfileReplayResultV2,
        Self::VerificationRequest,
        Self::VerificationRequestV2,
        Self::VerificationRequestV3,
        Self::VerificationRequestV4,
        Self::VerificationRequestV5,
        Self::VerificationRequestV6,
        Self::VerificationRequestV7,
        Self::RepositoryAnalysis,
        Self::RepositoryAudit,
        Self::RepositoryAuditV2,
        Self::RepositoryInitConfig,
        Self::RepositoryInitConfigV2,
        Self::RepositoryInitConfigV4,
        Self::RepositoryInitConfigV5,
        Self::RepositoryInitLock,
        Self::RepositoryInitLockV2,
        Self::RepositoryInitLockV4,
        Self::RepositoryInitLockV5,
        Self::RepositoryInitResult,
        Self::RepositoryInitResultV2,
        Self::RepositoryInitResultV3,
        Self::RepositoryInitResultV4,
        Self::RepositoryInitResultV5,
        Self::EvidenceManifest,
        Self::EvidenceManifestV2,
        Self::EvidenceManifestV3,
        Self::EvidenceManifestV4,
        Self::EvidenceManifestV5,
        Self::EvidenceManifestV6,
        Self::EvidenceManifestV7,
        Self::ReplayResult,
        Self::EvidenceProviderManifest,
        Self::EvidenceExportRequest,
        Self::EvidenceExport,
        Self::EvidenceExportReplayResult,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualificationPlan => "qualification-plan",
            Self::QualificationExecutionRequest => "qualification-execution-request",
            Self::QualificationReceipt => "qualification-receipt",
            Self::QualificationReplayResult => "qualification-replay-result",
            Self::AgenticCorpusAllocationRequest => "agentic-corpus-allocation-request",
            Self::AgenticCorpusAllocation => "agentic-corpus-allocation",
            Self::AgenticCorpusAllocationReplayResult => "agentic-corpus-allocation-replay-result",
            Self::AgenticCorpusAllocationCommitment => "agentic-corpus-allocation-commitment",
            Self::AgenticCorpusAllocationReveal => "agentic-corpus-allocation-reveal",
            Self::AgenticCorpusAllocationCommitmentReplayResult => {
                "agentic-corpus-allocation-commitment-replay-result"
            }
            Self::AgenticCorpusExperimentPlan => "agentic-corpus-experiment-plan",
            Self::AgenticCorpusExperimentPlanReplayResult => {
                "agentic-corpus-experiment-plan-replay-result"
            }
            Self::AgenticCorpusExperimentRequest => "agentic-corpus-experiment-request",
            Self::AgenticCorpusExperimentArtifact => "agentic-corpus-experiment-artifact",
            Self::AgenticCorpusExperimentReplayRequest => {
                "agentic-corpus-experiment-replay-request"
            }
            Self::AgenticCorpusExperimentReplayResult => "agentic-corpus-experiment-replay-result",
            Self::AgenticBenchmarkRequest => "agentic-benchmark-request",
            Self::AgenticBenchmarkArtifact => "agentic-benchmark-artifact",
            Self::AgenticBenchmarkReplayResult => "agentic-benchmark-replay-result",
            Self::AgenticBenchmarkAcquisitionRequest => "agentic-benchmark-acquisition-request",
            Self::AgenticBenchmarkAcquisitionResult => "agentic-benchmark-acquisition-result",
            Self::AgenticBenchmarkAcquisitionReplayResult => {
                "agentic-benchmark-acquisition-replay-result"
            }
            Self::AgenticProfileRequest => "agentic-profile-request",
            Self::AgenticProfileReport => "agentic-profile-report",
            Self::AgenticProfileReplayResult => "agentic-profile-replay-result",
            Self::AgenticProfileRequestV2 => "agentic-profile-request-v2",
            Self::AgenticProfileReportV2 => "agentic-profile-report-v2",
            Self::AgenticProfileReplayResultV2 => "agentic-profile-replay-result-v2",
            Self::VerificationRequest => "verification-request",
            Self::VerificationRequestV2 => "verification-request-v2",
            Self::VerificationRequestV3 => "verification-request-v3",
            Self::VerificationRequestV4 => "verification-request-v4",
            Self::VerificationRequestV5 => "verification-request-v5",
            Self::VerificationRequestV6 => "verification-request-v6",
            Self::VerificationRequestV7 => "verification-request-v7",
            Self::RepositoryAnalysis => "repository-analysis",
            Self::RepositoryAudit => "repository-audit",
            Self::RepositoryAuditV2 => "repository-audit-v2",
            Self::RepositoryInitConfig => "repository-init-config",
            Self::RepositoryInitConfigV2 => "repository-init-config-v2",
            Self::RepositoryInitConfigV4 => "repository-init-config-v4",
            Self::RepositoryInitConfigV5 => "repository-init-config-v5",
            Self::RepositoryInitLock => "repository-init-lock",
            Self::RepositoryInitLockV2 => "repository-init-lock-v2",
            Self::RepositoryInitLockV4 => "repository-init-lock-v4",
            Self::RepositoryInitLockV5 => "repository-init-lock-v5",
            Self::RepositoryInitResult => "repository-init-result",
            Self::RepositoryInitResultV2 => "repository-init-result-v2",
            Self::RepositoryInitResultV3 => "repository-init-result-v3",
            Self::RepositoryInitResultV4 => "repository-init-result-v4",
            Self::RepositoryInitResultV5 => "repository-init-result-v5",
            Self::EvidenceManifest => "evidence-manifest",
            Self::EvidenceManifestV2 => "evidence-manifest-v2",
            Self::EvidenceManifestV3 => "evidence-manifest-v3",
            Self::EvidenceManifestV4 => "evidence-manifest-v4",
            Self::EvidenceManifestV5 => "evidence-manifest-v5",
            Self::EvidenceManifestV6 => "evidence-manifest-v6",
            Self::EvidenceManifestV7 => "evidence-manifest-v7",
            Self::ReplayResult => "replay-result",
            Self::EvidenceProviderManifest => "evidence-provider-manifest",
            Self::EvidenceExportRequest => "evidence-export-request",
            Self::EvidenceExport => "evidence-export",
            Self::EvidenceExportReplayResult => "evidence-export-replay-result",
        }
    }
}

impl fmt::Display for SchemaName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SchemaName {
    type Err = AssertLedgerError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|name| name.as_str() == value)
            .ok_or_else(|| {
                AssertLedgerError::with_code(
                    "UNKNOWN_SCHEMA_NAME",
                    format!("Unknown schema name: {value}"),
                )
            })
    }
}

/// Options for `AssertLedger::replay_corpus_experiment`, mirroring TS
/// `AgenticCorpusExperimentReplayOptions` (`src/sdk/index.ts:233-236`).
pub struct AgenticCorpusExperimentReplayOptions<'a> {
    pub expected_trust_policy_digest: &'a str,
    pub expected_allocation_commitment_digest: &'a str,
    pub expected_experiment_plan_digest: &'a str,
    pub trust_policy: &'a Value,
    pub allocation_commitment: &'a Value,
    pub allocation_reveal: &'a Value,
    pub allocation: &'a Value,
    pub experiment_plan: &'a Value,
    pub subject_evidence: &'a [SubjectEvidenceItem<'a>],
    pub evidence_contents: &'a HashMap<String, Vec<u8>>,
}

/// Provider-neutral programmatic facade over AssertLedger's deterministic components
/// (`src/sdk/index.ts:239`).
#[derive(Debug, Default, Clone, Copy)]
pub struct AssertLedger;

/// Deprecated v1 compatibility alias (`export class TestForge extends AssertLedger {}`).
#[deprecated(note = "Use `AssertLedger`. Alias retained for v1 compatibility.")]
pub type TestForge = AssertLedger;

impl AssertLedger {
    pub const fn new() -> Self {
        Self
    }

    pub const fn version(&self) -> &'static str {
        ASSERTLEDGER_VERSION
    }

    pub const fn source_revision(&self) -> &'static SourceRevision {
        &ASSERTLEDGER_SOURCE_REVISION
    }

    // ---- Qualification ----

    pub fn seal_qualification_plan(&self, plan: &Value) -> SdkResult<SealedQualificationPlan> {
        Ok(assertledger_core::qualification::seal_qualification_plan(
            plan,
        )?)
    }

    pub async fn qualify_orchestration(
        &self,
        request: Value,
        options: Option<Value>,
    ) -> SdkResult<Value> {
        let _ =
            validate_qualification_execution_request(&request).map_err(AssertLedgerError::new)?;
        assertledger_engine_runtime::qualification::qualify_orchestration(request, options)
            .await
            .map_err(AssertLedgerError::new)
    }

    pub fn replay_qualification(
        &self,
        receipt: &Value,
        expected_domain: Option<&QualificationExpectedDomain>,
    ) -> QualificationReplayResult {
        assertledger_core::qualification::replay_qualification_receipt(receipt, expected_domain)
    }

    pub fn admit_qualification_ci(
        &self,
        receipt: &Value,
        observation: &Value,
    ) -> SdkResult<QualificationReceipt> {
        Ok(assertledger_core::qualification::admit_qualification_ci(
            receipt,
            observation,
        )?)
    }

    // ---- Diagnostics ----

    pub fn explain(&self, codes: &[&str]) -> SdkResult<DiagnosticReport> {
        assertledger_diagnostics::explain_reason_codes(codes).map_err(AssertLedgerError::new)
    }

    // ---- Repository analysis, audit, init, doctor, setup, connect, disconnect ----

    pub async fn analyze(&self, root: &str) -> SdkResult<RepositoryAnalysis> {
        let raw = assertledger_engine::engine::analyze_repository(root, None)
            .await
            .map_err(AssertLedgerError::new)?;
        Ok(parse_repository_analysis(&raw)?)
    }

    pub async fn audit(
        &self,
        root: &str,
        options: &RepositoryAuditOptions,
    ) -> SdkResult<RepositoryAuditV2> {
        let raw = assertledger_engine::engine::audit_repository(root, options)
            .await
            .map_err(AssertLedgerError::new)?;
        Ok(parse_repository_audit_v2(&raw)?)
    }

    pub async fn init(&self, root: &str, options: &RepositoryInitOptions) -> SdkResult<Value> {
        assertledger_engine::engine::initialize_repository(root, options)
            .await
            .map_err(AssertLedgerError::new)
    }

    pub async fn doctor(&self, root: &str, options: &RepositoryInitOptions) -> SdkResult<Value> {
        let dry_run_options = RepositoryInitOptions {
            dry_run: true,
            excludes: options.excludes.clone(),
        };
        self.init(root, &dry_run_options).await
    }

    pub async fn doctor_runtime(
        &self,
        root: &str,
        allow_unsafe_execution: bool,
    ) -> SdkResult<VersionedRuntimeDoctorResult> {
        let raw = assertledger_engine_runtime::runtime_doctor::doctor_repository_runtime(
            root,
            allow_unsafe_execution,
        )
        .await
        .map_err(AssertLedgerError::new)?;
        let value =
            serde_json::to_value(&raw).map_err(|err| AssertLedgerError::new(err.to_string()))?;
        Ok(parse_versioned_runtime_doctor_result(&value)?)
    }

    pub async fn demo(
        &self,
        requested_cli_entry: Option<&str>,
        allow_unsafe_execution: bool,
    ) -> SdkResult<FixtureDemoResult> {
        assertledger_engine_runtime::demo::run_fixture_demo(
            requested_cli_entry,
            allow_unsafe_execution,
        )
        .await
        .map_err(AssertLedgerError::new)
    }

    pub async fn setup(
        &self,
        root: &str,
        cli_entry: &str,
        client: &str,
        write: bool,
    ) -> RepositorySetupResult {
        setup_repository_with(
            root,
            cli_entry,
            client,
            write,
            |repo_root| async move {
                initialize_repository(
                    &repo_root,
                    &RepositoryInitOptions {
                        dry_run: true,
                        excludes: None,
                    },
                )
                .await
            },
            |repo_root| async move {
                initialize_repository(
                    &repo_root,
                    &RepositoryInitOptions {
                        dry_run: false,
                        excludes: None,
                    },
                )
                .await
            },
        )
        .await
    }

    pub async fn plan_connection(
        &self,
        root: &str,
        cli_entry: &str,
        client: &str,
    ) -> SdkResult<ClientConnectionPlan> {
        plan_client_connection(root, cli_entry, client)
            .await
            .map_err(AssertLedgerError::new)
    }

    pub async fn connect(
        &self,
        root: &str,
        cli_entry: &str,
        client: &str,
        write: bool,
    ) -> SdkResult<ClientConnectionResult> {
        connect_client(root, cli_entry, client, write)
            .await
            .map_err(AssertLedgerError::from)
    }

    pub async fn disconnect(
        &self,
        root: &str,
        cli_entry: &str,
        client: &str,
        write: bool,
    ) -> SdkResult<ClientConnectionResult> {
        disconnect_client(root, cli_entry, client, write)
            .await
            .map_err(AssertLedgerError::new)
    }

    // ---- Verification campaigns, witness import, git regression ----

    pub async fn verify(&self, request: &Value) -> SdkResult<Value> {
        let _ = contracts_parse_verification_request(request)?;
        assertledger_engine_runtime::verify::verify_campaign(
            request.clone(),
            &VerifyCampaignOptions::default(),
        )
        .await
        .map_err(AssertLedgerError::new)
    }

    pub async fn verify_v2(
        &self,
        request: &Value,
        options: &VerifyCampaignOptions,
    ) -> SdkResult<Value> {
        let _ = parse_verification_request_v2(request)?;
        assertledger_engine_runtime::verify::verify_campaign(request.clone(), options)
            .await
            .map_err(AssertLedgerError::new)
    }

    pub async fn verify_v3(
        &self,
        request: &Value,
        options: &VerifyCampaignOptions,
    ) -> SdkResult<Value> {
        let _ = parse_verification_request_v3(request)?;
        assertledger_engine_runtime::verify::verify_campaign(request.clone(), options)
            .await
            .map_err(AssertLedgerError::new)
    }

    pub async fn verify_v4(
        &self,
        request: &Value,
        options: &VerifyCampaignOptions,
    ) -> SdkResult<Value> {
        let _ = parse_verification_request_v4(request)?;
        assertledger_engine_runtime::verify::verify_campaign(request.clone(), options)
            .await
            .map_err(AssertLedgerError::new)
    }

    pub async fn verify_v5(
        &self,
        request: &Value,
        options: &VerifyCampaignOptions,
    ) -> SdkResult<Value> {
        let _ = parse_verification_request_v5(request)?;
        assertledger_engine_runtime::verify::verify_campaign(request.clone(), options)
            .await
            .map_err(AssertLedgerError::new)
    }

    pub async fn import_witness(
        &self,
        witness: &Value,
        options: &WitnessImportOptions,
    ) -> SdkResult<Value> {
        assertledger_engine_runtime::witness_import::import_witness(witness, options)
            .await
            .map_err(AssertLedgerError::new)
    }

    pub async fn check_git_regression(&self, options: &GitRegressionOptions) -> SdkResult<Value> {
        assertledger_engine_runtime::git_regression::qualify_git_regression(options)
            .await
            .map_err(AssertLedgerError::new)
    }

    pub async fn check_git_regression_v2(
        &self,
        options: &GitRegressionOptions,
    ) -> SdkResult<Value> {
        assertledger_engine_runtime::git_regression::qualify_git_regression_v2(options)
            .await
            .map_err(AssertLedgerError::new)
    }

    // ---- Replay ----

    pub fn replay(&self, manifest: &Value) -> ReplayResult {
        if parse_versioned_evidence_manifest(manifest).is_err() {
            return ReplayResult {
                valid: false,
                schema_valid: false,
                decision_digest_valid: false,
                artifact_digest_valid: false,
                decision_semantics_valid: false,
            };
        }
        let replayed = assertledger_core::evidence::replay_evidence_manifest(manifest);
        let candidate = json!({
            "valid": replayed.valid,
            "schemaValid": true,
            "decisionDigestValid": replayed.decision_digest_valid,
            "artifactDigestValid": replayed.artifact_digest_valid,
            "decisionSemanticsValid": replayed.decision_semantics_valid,
        });
        parse_replay_result(&candidate).unwrap_or(ReplayResult {
            valid: false,
            schema_valid: false,
            decision_digest_valid: false,
            artifact_digest_valid: false,
            decision_semantics_valid: false,
        })
    }

    // ---- Profile, Export, Provider Manifest ----

    pub fn profile(&self, request: &Value) -> SdkResult<Value> {
        let parsed = parse_agentic_profile_request(request)?;
        let report = assertledger_core::profile::create_agentic_profile(&parsed)?;
        Ok(parse_agentic_profile_report(&report)?)
    }

    pub fn replay_profile(&self, report: &Value) -> Value {
        let fallback = json!({
            "valid": false,
            "schemaValid": false,
            "sourceManifestValid": false,
            "policyDigestValid": false,
            "reportDigestValid": false,
            "semanticsValid": false,
        });
        let Ok(parsed) = parse_agentic_profile_report(report) else {
            return fallback;
        };
        let replayed = assertledger_core::profile::replay_agentic_profile(&parsed);
        parse_agentic_profile_replay_result(&replayed).unwrap_or(fallback)
    }

    pub fn export_evidence(&self, request: &Value) -> SdkResult<Value> {
        let parsed = parse_evidence_export_request(request)?;
        let exported = assertledger_core::export::create_evidence_export(&parsed)?;
        Ok(parse_evidence_export(&exported)?)
    }

    pub fn replay_evidence_export(&self, evidence_export: &Value) -> Value {
        let fallback = json!({
            "valid": false,
            "schemaValid": false,
            "sourceManifestValid": false,
            "exportDigestValid": false,
            "semanticsValid": false,
        });
        let replayed = assertledger_core::export::replay_evidence_export(evidence_export);
        parse_evidence_export_replay_result(&replayed).unwrap_or(fallback)
    }

    pub fn provider_manifest(&self) -> SdkResult<Value> {
        let profile = node_test_adapter_profile();
        let source_revision = serde_json::to_value(&ASSERTLEDGER_SOURCE_REVISION)
            .map_err(|err| AssertLedgerError::new(err.to_string()))?;
        let identity = json!({
            "version": ASSERTLEDGER_VERSION,
            "sourceRevision": source_revision,
            "adapters": [
                {
                    "kind": "node-test",
                    "profileId": profile.profile_id,
                    "profileVersion": profile.profile_version,
                    "official": profile.official,
                },
                {
                    "kind": "testforge-command",
                    "profileId": Value::Null,
                    "profileVersion": Value::Null,
                    "official": false,
                },
            ],
        });
        let manifest = assertledger_core::export::create_evidence_provider_manifest(&identity)?;
        Ok(parse_evidence_provider_manifest(&manifest)?)
    }

    // ---- Benchmark & Profile V2 ----

    pub fn benchmark(&self, request: &Value) -> SdkResult<Value> {
        let parsed = parse_agentic_benchmark_request(request)?;
        let artifact = assertledger_core::benchmark::create_agentic_benchmark(&parsed)?;
        Ok(parse_agentic_benchmark_artifact(&artifact)?)
    }

    pub fn replay_benchmark(&self, artifact: &Value) -> Value {
        let fallback = json!({
            "valid": false,
            "schemaValid": false,
            "sourceManifestValid": false,
            "sourceBindingValid": false,
            "policyDigestValid": false,
            "protocolDigestValid": false,
            "fingerprintDigestValid": false,
            "comparisonScopeDigestValid": false,
            "artifactDigestValid": false,
            "summarySemanticsValid": false,
        });
        let Ok(parsed) = parse_agentic_benchmark_artifact(artifact) else {
            return fallback;
        };
        let replayed = assertledger_core::benchmark::replay_agentic_benchmark(&parsed);
        parse_agentic_benchmark_replay_result(&replayed).unwrap_or(fallback)
    }

    pub async fn acquire_benchmark(&self, request: &Value) -> SdkResult<Value> {
        let parsed = parse_agentic_benchmark_acquisition_request(request)?;
        let verification_request = parsed
            .get("verificationRequest")
            .and_then(Value::as_object)
            .ok_or_else(|| AssertLedgerError::new("INVALID_VERIFICATION_REQUEST"))?;
        if let Some(isolation) = verification_request
            .get("isolation")
            .and_then(Value::as_object)
            && isolation.get("kind").and_then(Value::as_str) == Some("trusted-local")
            && isolation
                .get("acknowledgedUnsafeExecution")
                .and_then(Value::as_bool)
                != Some(true)
        {
            return Err(AssertLedgerError::with_code(
                "UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED",
                "UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED",
            ));
        }
        let adapter_kind = verification_request
            .get("adapter")
            .and_then(|a| a.get("kind"))
            .and_then(Value::as_str);
        if adapter_kind != Some("testforge-command") {
            return Err(AssertLedgerError::with_code(
                "BENCHMARK_PHASE_ACQUISITION_UNSUPPORTED_NODE_TEST",
                "BENCHMARK_PHASE_ACQUISITION_UNSUPPORTED_NODE_TEST",
            ));
        }
        Err(AssertLedgerError::with_code(
            "BENCHMARK_ACQUISITION_RUNTIME_UNAVAILABLE",
            "BENCHMARK_ACQUISITION_RUNTIME_UNAVAILABLE",
        ))
    }

    pub fn replay_benchmark_acquisition(&self, result: &Value) -> SdkResult<Value> {
        let replayed = assertledger_core::benchmark::replay_agentic_benchmark_acquisition(result);
        Ok(parse_agentic_benchmark_acquisition_replay_result(
            &replayed,
        )?)
    }

    pub fn profile_v2(&self, request: &Value) -> SdkResult<Value> {
        let parsed = parse_agentic_profile_request_v2(request)?;
        let report = assertledger_core::profile::create_agentic_profile_v2(&parsed)?;
        Ok(parse_agentic_profile_report_v2(&report)?)
    }

    pub fn replay_profile_v2(&self, report: &Value) -> Value {
        let fallback = json!({
            "valid": false,
            "schemaValid": false,
            "sourceBenchmarkValid": false,
            "sourceBindingValid": false,
            "policyDigestValid": false,
            "reportDigestValid": false,
            "semanticsValid": false,
        });
        let Ok(parsed) = parse_agentic_profile_report_v2(report) else {
            return fallback;
        };
        let replayed = assertledger_core::profile::replay_agentic_profile_v2(&parsed);
        parse_agentic_profile_replay_result_v2(&replayed).unwrap_or(fallback)
    }

    // ---- Corpus Allocation & Experiment ----

    pub fn allocate_corpus(&self, request: &Value) -> SdkResult<Value> {
        let parsed = parse_agentic_corpus_allocation_request(request)?;
        let allocation = assertledger_core::corpus::create_agentic_corpus_allocation(&parsed)?;
        Ok(parse_agentic_corpus_allocation(&allocation)?)
    }

    pub fn replay_corpus_allocation(&self, allocation: &Value) -> Value {
        let fallback = json!({
            "valid": false,
            "schemaValid": false,
            "allocationDigestValid": false,
            "sourceCaseIdsValid": false,
            "assignmentScoresValid": false,
            "partitionSemanticsValid": false,
        });
        let Ok(parsed) = parse_agentic_corpus_allocation(allocation) else {
            return fallback;
        };
        let replayed = assertledger_core::corpus::replay_agentic_corpus_allocation(&parsed);
        parse_agentic_corpus_allocation_replay_result(&replayed).unwrap_or(fallback)
    }

    pub fn corpus_experiment(&self, request: &Value, plan: &Value) -> SdkResult<Value> {
        let parsed_request = parse_agentic_corpus_experiment_request(request)?;
        let parsed_plan = parse_agentic_corpus_experiment_plan(plan)?;
        let artifact = assertledger_core::corpus::create_agentic_corpus_experiment_artifact(
            &parsed_request,
            &parsed_plan,
        )?;
        Ok(parse_agentic_corpus_experiment_artifact(&artifact)?)
    }

    pub fn replay_corpus_experiment(
        &self,
        artifact: &Value,
        options: &AgenticCorpusExperimentReplayOptions<'_>,
    ) -> SdkResult<Value> {
        let input = json!({ "artifact": artifact });
        let deps = AgenticCorpusExperimentReplayDependencies {
            expected_trust_policy_digest: options.expected_trust_policy_digest,
            expected_allocation_commitment_digest: options.expected_allocation_commitment_digest,
            expected_experiment_plan_digest: options.expected_experiment_plan_digest,
            trust_policy: options.trust_policy,
            allocation_commitment: options.allocation_commitment,
            allocation_reveal: options.allocation_reveal,
            allocation: options.allocation,
            experiment_plan: options.experiment_plan,
            subject_evidence: options.subject_evidence,
            evidence_contents: options.evidence_contents,
            replay_provenance: |case_doc: &Value,
                                sidecar: &Value,
                                policy: &Value,
                                expected_digest: &str| {
                replay_agentic_corpus_provenance(case_doc, sidecar, policy, expected_digest).valid
            },
            verify_commitment_signatures:
                |commitment: &Value, policy: &Value, expected_digest: &str| {
                    let res = verify_agentic_corpus_allocation_commitment_signatures_value(
                        commitment,
                        policy,
                        expected_digest,
                    );
                    AgenticCorpusAllocationCommitmentSignatureResult {
                        valid: res.valid,
                        principals_distinct: res.principals_distinct,
                    }
                },
        };
        let replayed = assertledger_core::corpus::replay_agentic_corpus_experiment_artifact(
            &input,
            Some(deps),
        );
        Ok(parse_agentic_corpus_experiment_replay_result(&replayed)?)
    }

    pub fn replay_corpus_allocation_commitment(
        &self,
        input: &AgenticCorpusAllocationCommitmentReplayInput<'_>,
    ) -> SdkResult<Value> {
        let replayed = replay_agentic_corpus_allocation_commitment(
            input,
            Some(
                |commitment: &Value, policy: &Value, expected_digest: &str| {
                    let res = verify_agentic_corpus_allocation_commitment_signatures_value(
                        commitment,
                        policy,
                        expected_digest,
                    );
                    AgenticCorpusAllocationCommitmentSignatureResult {
                        valid: res.valid,
                        principals_distinct: res.principals_distinct,
                    }
                },
            ),
        );
        Ok(parse_agentic_corpus_allocation_commitment_replay_result(
            &replayed,
        )?)
    }

    // ---- Proof Planner ----

    pub fn plan_assurance(&self, input: &PlanAssuranceInput) -> SdkResult<AssurancePlan> {
        Ok(plan_assurance(input)?)
    }

    pub fn plan_assurance_value(&self, input: &Value) -> SdkResult<AssurancePlan> {
        Ok(assertledger_proof_planner::plan::plan_assurance_value(
            input,
        )?)
    }

    pub fn carry_over_evidence(
        &self,
        previous: &AssurancePlan,
        next: &AssurancePlan,
    ) -> EvidenceCarryOver {
        carry_over_evidence(previous, next)
    }

    pub fn render_assurance_plan(&self, plan: &AssurancePlan) -> String {
        render_assurance_plan(plan)
    }

    // ---- Schemas ----

    pub fn schema(&self, name: SchemaName) -> SdkResult<Value> {
        self.schema_by_name(name.as_str())
    }

    pub fn schema_by_name(&self, name: &str) -> SdkResult<Value> {
        match schema_by_cli_name(name) {
            Some(Ok(schema)) => Ok(schema),
            Some(Err(err)) => Err(AssertLedgerError::new(err)),
            None => Err(AssertLedgerError::with_code(
                "UNKNOWN_SCHEMA_NAME",
                format!("Unknown schema name: {name}"),
            )),
        }
    }
}
