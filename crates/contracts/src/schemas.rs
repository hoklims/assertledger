//! Embedded frozen JSON Schemas (`schemas/*.json`).
//!
//! All 67 published schemas are embedded verbatim at compile time (`include_str!`) rather than
//! synthesized dynamically so every `$id`, `$defs` layout, key order, and SHA-256 digest matches
//! the conformance-locked artifacts byte-for-byte.

use serde_json::Value;

/// One embedded schema artifact: `(filename, raw_bytes)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedSchema {
    pub filename: &'static str,
    pub raw: &'static str,
}

pub const RAW_QUALIFICATION_PLAN_V1: &str = include_str!("../schemas/qualification-plan.v1.json");
pub const RAW_QUALIFICATION_EXECUTION_REQUEST_V1: &str =
    include_str!("../schemas/qualification-execution-request.v1.json");
pub const RAW_QUALIFICATION_RECEIPT_V1: &str =
    include_str!("../schemas/qualification-receipt.v1.json");
pub const RAW_QUALIFICATION_REPLAY_RESULT_V1: &str =
    include_str!("../schemas/qualification-replay-result.v1.json");
pub const RAW_AGENTIC_CORPUS_TRUST_POLICY_V1: &str =
    include_str!("../schemas/agentic-corpus-trust-policy.v1.json");
pub const RAW_AGENTIC_CORPUS_PROVENANCE_V1: &str =
    include_str!("../schemas/agentic-corpus-provenance.v1.json");
pub const RAW_AGENTIC_BENCHMARK_REQUEST_V1: &str =
    include_str!("../schemas/agentic-benchmark-request.v1.json");
pub const RAW_AGENTIC_BENCHMARK_ARTIFACT_V1: &str =
    include_str!("../schemas/agentic-benchmark-artifact.v1.json");
pub const RAW_AGENTIC_BENCHMARK_REPLAY_RESULT_V1: &str =
    include_str!("../schemas/agentic-benchmark-replay-result.v1.json");
pub const RAW_AGENTIC_BENCHMARK_ACQUISITION_REQUEST_V1: &str =
    include_str!("../schemas/agentic-benchmark-acquisition-request.v1.json");
pub const RAW_AGENTIC_BENCHMARK_ACQUISITION_RESULT_V1: &str =
    include_str!("../schemas/agentic-benchmark-acquisition-result.v1.json");
pub const RAW_AGENTIC_BENCHMARK_ACQUISITION_REPLAY_RESULT_V1: &str =
    include_str!("../schemas/agentic-benchmark-acquisition-replay-result.v1.json");
pub const RAW_AGENTIC_PROFILE_REQUEST_V1: &str =
    include_str!("../schemas/agentic-profile-request.v1.json");
pub const RAW_AGENTIC_PROFILE_REPORT_V1: &str =
    include_str!("../schemas/agentic-profile-report.v1.json");
pub const RAW_AGENTIC_PROFILE_REPLAY_RESULT_V1: &str =
    include_str!("../schemas/agentic-profile-replay-result.v1.json");
pub const RAW_AGENTIC_PROFILE_REQUEST_V2: &str =
    include_str!("../schemas/agentic-profile-request.v2.json");
pub const RAW_AGENTIC_PROFILE_REPORT_V2: &str =
    include_str!("../schemas/agentic-profile-report.v2.json");
pub const RAW_AGENTIC_PROFILE_REPLAY_RESULT_V2: &str =
    include_str!("../schemas/agentic-profile-replay-result.v2.json");
pub const RAW_VERIFICATION_REQUEST_V1: &str =
    include_str!("../schemas/verification-request.v1.json");
pub const RAW_VERIFICATION_REQUEST_V2: &str =
    include_str!("../schemas/verification-request.v2.json");
pub const RAW_VERIFICATION_REQUEST_V3: &str =
    include_str!("../schemas/verification-request.v3.json");
pub const RAW_VERIFICATION_REQUEST_V4: &str =
    include_str!("../schemas/verification-request.v4.json");
pub const RAW_VERIFICATION_REQUEST_V5: &str =
    include_str!("../schemas/verification-request.v5.json");
pub const RAW_VERIFICATION_REQUEST_V6: &str =
    include_str!("../schemas/verification-request.v6.json");
pub const RAW_VERIFICATION_REQUEST_V7: &str =
    include_str!("../schemas/verification-request.v7.json");
pub const RAW_WITNESS_IMPORT_REQUEST_V1: &str =
    include_str!("../schemas/witness-import-request.v1.json");
pub const RAW_WITNESS_IMPORT_REQUEST_V2: &str =
    include_str!("../schemas/witness-import-request.v2.json");
pub const RAW_REPOSITORY_ANALYSIS_V1: &str = include_str!("../schemas/repository-analysis.v1.json");
pub const RAW_REPOSITORY_AUDIT_V1: &str = include_str!("../schemas/repository-audit.v1.json");
pub const RAW_REPOSITORY_AUDIT_V2: &str = include_str!("../schemas/repository-audit.v2.json");
pub const RAW_REPOSITORY_INIT_CONFIG_V1: &str =
    include_str!("../schemas/repository-init-config.v1.json");
pub const RAW_REPOSITORY_INIT_CONFIG_V2: &str =
    include_str!("../schemas/repository-init-config.v2.json");
pub const RAW_REPOSITORY_INIT_CONFIG_V4: &str =
    include_str!("../schemas/repository-init-config.v4.json");
pub const RAW_REPOSITORY_INIT_CONFIG_V5: &str =
    include_str!("../schemas/repository-init-config.v5.json");
pub const RAW_REPOSITORY_INIT_LOCK_V1: &str =
    include_str!("../schemas/repository-init-lock.v1.json");
pub const RAW_REPOSITORY_INIT_LOCK_V2: &str =
    include_str!("../schemas/repository-init-lock.v2.json");
pub const RAW_REPOSITORY_INIT_LOCK_V4: &str =
    include_str!("../schemas/repository-init-lock.v4.json");
pub const RAW_REPOSITORY_INIT_LOCK_V5: &str =
    include_str!("../schemas/repository-init-lock.v5.json");
pub const RAW_REPOSITORY_INIT_RESULT_V1: &str =
    include_str!("../schemas/repository-init-result.v1.json");
pub const RAW_REPOSITORY_INIT_RESULT_V2: &str =
    include_str!("../schemas/repository-init-result.v2.json");
pub const RAW_REPOSITORY_INIT_RESULT_V3: &str =
    include_str!("../schemas/repository-init-result.v3.json");
pub const RAW_REPOSITORY_INIT_RESULT_V4: &str =
    include_str!("../schemas/repository-init-result.v4.json");
pub const RAW_REPOSITORY_INIT_RESULT_V5: &str =
    include_str!("../schemas/repository-init-result.v5.json");
pub const RAW_EVIDENCE_MANIFEST_V1: &str = include_str!("../schemas/evidence-manifest.v1.json");
pub const RAW_EVIDENCE_MANIFEST_V2: &str = include_str!("../schemas/evidence-manifest.v2.json");
pub const RAW_EVIDENCE_MANIFEST_V3: &str = include_str!("../schemas/evidence-manifest.v3.json");
pub const RAW_EVIDENCE_MANIFEST_V4: &str = include_str!("../schemas/evidence-manifest.v4.json");
pub const RAW_EVIDENCE_MANIFEST_V5: &str = include_str!("../schemas/evidence-manifest.v5.json");
pub const RAW_EVIDENCE_MANIFEST_V6: &str = include_str!("../schemas/evidence-manifest.v6.json");
pub const RAW_EVIDENCE_MANIFEST_V7: &str = include_str!("../schemas/evidence-manifest.v7.json");
pub const RAW_REPLAY_RESULT_V1: &str = include_str!("../schemas/replay-result.v1.json");
pub const RAW_AGENTIC_CORPUS_ALLOCATION_REQUEST_V1: &str =
    include_str!("../schemas/agentic-corpus-allocation-request.v1.json");
pub const RAW_AGENTIC_CORPUS_ALLOCATION_V1: &str =
    include_str!("../schemas/agentic-corpus-allocation.v1.json");
pub const RAW_AGENTIC_CORPUS_ALLOCATION_REPLAY_RESULT_V1: &str =
    include_str!("../schemas/agentic-corpus-allocation-replay-result.v1.json");
pub const RAW_AGENTIC_CORPUS_ALLOCATION_COMMITMENT_V1: &str =
    include_str!("../schemas/agentic-corpus-allocation-commitment.v1.json");
pub const RAW_AGENTIC_CORPUS_ALLOCATION_REVEAL_V1: &str =
    include_str!("../schemas/agentic-corpus-allocation-reveal.v1.json");
pub const RAW_AGENTIC_CORPUS_ALLOCATION_COMMITMENT_REPLAY_RESULT_V1: &str =
    include_str!("../schemas/agentic-corpus-allocation-commitment-replay-result.v1.json");
pub const RAW_AGENTIC_CORPUS_EXPERIMENT_PLAN_V1: &str =
    include_str!("../schemas/agentic-corpus-experiment-plan.v1.json");
pub const RAW_AGENTIC_CORPUS_EXPERIMENT_PLAN_REPLAY_RESULT_V1: &str =
    include_str!("../schemas/agentic-corpus-experiment-plan-replay-result.v1.json");
pub const RAW_AGENTIC_CORPUS_EXPERIMENT_REQUEST_V1: &str =
    include_str!("../schemas/agentic-corpus-experiment-request.v1.json");
pub const RAW_AGENTIC_CORPUS_EXPERIMENT_ARTIFACT_V1: &str =
    include_str!("../schemas/agentic-corpus-experiment-artifact.v1.json");
pub const RAW_AGENTIC_CORPUS_EXPERIMENT_REPLAY_REQUEST_V1: &str =
    include_str!("../schemas/agentic-corpus-experiment-replay-request.v1.json");
pub const RAW_AGENTIC_CORPUS_EXPERIMENT_REPLAY_RESULT_V1: &str =
    include_str!("../schemas/agentic-corpus-experiment-replay-result.v1.json");
pub const RAW_EVIDENCE_PROVIDER_MANIFEST_V1: &str =
    include_str!("../schemas/evidence-provider-manifest.v1.json");
pub const RAW_EVIDENCE_EXPORT_REQUEST_V1: &str =
    include_str!("../schemas/evidence-export-request.v1.json");
pub const RAW_EVIDENCE_EXPORT_V1: &str = include_str!("../schemas/evidence-export.v1.json");
pub const RAW_EVIDENCE_EXPORT_REPLAY_RESULT_V1: &str =
    include_str!("../schemas/evidence-export-replay-result.v1.json");

fn parse_embedded(filename: &str, raw: &str) -> Result<Value, String> {
    serde_json::from_str(raw)
        .map_err(|err| format!("failed to parse embedded schema {filename}: {err}"))
}

macro_rules! schema_accessors {
    ($(($const_name:ident, $fn_name:ident, $filename:literal)),* $(,)?) => {
        $(
            pub fn $fn_name() -> Result<Value, String> {
                parse_embedded($filename, $const_name)
            }
        )*

        pub const ALL_EMBEDDED_SCHEMAS: &[EmbeddedSchema] = &[
            $(
                EmbeddedSchema {
                    filename: $filename,
                    raw: $const_name,
                },
            )*
        ];
    };
}

schema_accessors!(
    (
        RAW_QUALIFICATION_PLAN_V1,
        qualification_plan_json_schema,
        "qualification-plan.v1.json"
    ),
    (
        RAW_QUALIFICATION_EXECUTION_REQUEST_V1,
        qualification_execution_request_json_schema,
        "qualification-execution-request.v1.json"
    ),
    (
        RAW_QUALIFICATION_RECEIPT_V1,
        qualification_receipt_json_schema,
        "qualification-receipt.v1.json"
    ),
    (
        RAW_QUALIFICATION_REPLAY_RESULT_V1,
        qualification_replay_result_json_schema,
        "qualification-replay-result.v1.json"
    ),
    (
        RAW_AGENTIC_CORPUS_TRUST_POLICY_V1,
        agentic_corpus_trust_policy_json_schema,
        "agentic-corpus-trust-policy.v1.json"
    ),
    (
        RAW_AGENTIC_CORPUS_PROVENANCE_V1,
        agentic_corpus_provenance_json_schema,
        "agentic-corpus-provenance.v1.json"
    ),
    (
        RAW_AGENTIC_BENCHMARK_REQUEST_V1,
        agentic_benchmark_request_json_schema,
        "agentic-benchmark-request.v1.json"
    ),
    (
        RAW_AGENTIC_BENCHMARK_ARTIFACT_V1,
        agentic_benchmark_artifact_json_schema,
        "agentic-benchmark-artifact.v1.json"
    ),
    (
        RAW_AGENTIC_BENCHMARK_REPLAY_RESULT_V1,
        agentic_benchmark_replay_result_json_schema,
        "agentic-benchmark-replay-result.v1.json"
    ),
    (
        RAW_AGENTIC_BENCHMARK_ACQUISITION_REQUEST_V1,
        agentic_benchmark_acquisition_request_json_schema,
        "agentic-benchmark-acquisition-request.v1.json"
    ),
    (
        RAW_AGENTIC_BENCHMARK_ACQUISITION_RESULT_V1,
        agentic_benchmark_acquisition_result_json_schema,
        "agentic-benchmark-acquisition-result.v1.json"
    ),
    (
        RAW_AGENTIC_BENCHMARK_ACQUISITION_REPLAY_RESULT_V1,
        agentic_benchmark_acquisition_replay_result_json_schema,
        "agentic-benchmark-acquisition-replay-result.v1.json"
    ),
    (
        RAW_AGENTIC_PROFILE_REQUEST_V1,
        agentic_profile_request_json_schema,
        "agentic-profile-request.v1.json"
    ),
    (
        RAW_AGENTIC_PROFILE_REPORT_V1,
        agentic_profile_report_json_schema,
        "agentic-profile-report.v1.json"
    ),
    (
        RAW_AGENTIC_PROFILE_REPLAY_RESULT_V1,
        agentic_profile_replay_result_json_schema,
        "agentic-profile-replay-result.v1.json"
    ),
    (
        RAW_AGENTIC_PROFILE_REQUEST_V2,
        agentic_profile_request_v2_json_schema,
        "agentic-profile-request.v2.json"
    ),
    (
        RAW_AGENTIC_PROFILE_REPORT_V2,
        agentic_profile_report_v2_json_schema,
        "agentic-profile-report.v2.json"
    ),
    (
        RAW_AGENTIC_PROFILE_REPLAY_RESULT_V2,
        agentic_profile_replay_result_v2_json_schema,
        "agentic-profile-replay-result.v2.json"
    ),
    (
        RAW_VERIFICATION_REQUEST_V1,
        verification_request_json_schema,
        "verification-request.v1.json"
    ),
    (
        RAW_VERIFICATION_REQUEST_V2,
        verification_request_v2_json_schema,
        "verification-request.v2.json"
    ),
    (
        RAW_VERIFICATION_REQUEST_V3,
        verification_request_v3_json_schema,
        "verification-request.v3.json"
    ),
    (
        RAW_VERIFICATION_REQUEST_V4,
        verification_request_v4_json_schema,
        "verification-request.v4.json"
    ),
    (
        RAW_VERIFICATION_REQUEST_V5,
        verification_request_v5_json_schema,
        "verification-request.v5.json"
    ),
    (
        RAW_VERIFICATION_REQUEST_V6,
        verification_request_v6_json_schema,
        "verification-request.v6.json"
    ),
    (
        RAW_VERIFICATION_REQUEST_V7,
        verification_request_v7_json_schema,
        "verification-request.v7.json"
    ),
    (
        RAW_WITNESS_IMPORT_REQUEST_V1,
        witness_import_request_json_schema,
        "witness-import-request.v1.json"
    ),
    (
        RAW_WITNESS_IMPORT_REQUEST_V2,
        witness_import_request_v2_json_schema,
        "witness-import-request.v2.json"
    ),
    (
        RAW_REPOSITORY_ANALYSIS_V1,
        repository_analysis_json_schema,
        "repository-analysis.v1.json"
    ),
    (
        RAW_REPOSITORY_AUDIT_V1,
        repository_audit_json_schema,
        "repository-audit.v1.json"
    ),
    (
        RAW_REPOSITORY_AUDIT_V2,
        repository_audit_v2_json_schema,
        "repository-audit.v2.json"
    ),
    (
        RAW_REPOSITORY_INIT_CONFIG_V1,
        repository_init_config_json_schema,
        "repository-init-config.v1.json"
    ),
    (
        RAW_REPOSITORY_INIT_CONFIG_V2,
        repository_init_config_v2_json_schema,
        "repository-init-config.v2.json"
    ),
    (
        RAW_REPOSITORY_INIT_CONFIG_V4,
        repository_init_config_v4_json_schema,
        "repository-init-config.v4.json"
    ),
    (
        RAW_REPOSITORY_INIT_CONFIG_V5,
        repository_init_config_v5_json_schema,
        "repository-init-config.v5.json"
    ),
    (
        RAW_REPOSITORY_INIT_LOCK_V1,
        repository_init_lock_json_schema,
        "repository-init-lock.v1.json"
    ),
    (
        RAW_REPOSITORY_INIT_LOCK_V2,
        repository_init_lock_v2_json_schema,
        "repository-init-lock.v2.json"
    ),
    (
        RAW_REPOSITORY_INIT_LOCK_V4,
        repository_init_lock_v4_json_schema,
        "repository-init-lock.v4.json"
    ),
    (
        RAW_REPOSITORY_INIT_LOCK_V5,
        repository_init_lock_v5_json_schema,
        "repository-init-lock.v5.json"
    ),
    (
        RAW_REPOSITORY_INIT_RESULT_V1,
        repository_init_result_json_schema,
        "repository-init-result.v1.json"
    ),
    (
        RAW_REPOSITORY_INIT_RESULT_V2,
        repository_init_result_v2_json_schema,
        "repository-init-result.v2.json"
    ),
    (
        RAW_REPOSITORY_INIT_RESULT_V3,
        repository_init_result_v3_json_schema,
        "repository-init-result.v3.json"
    ),
    (
        RAW_REPOSITORY_INIT_RESULT_V4,
        repository_init_result_v4_json_schema,
        "repository-init-result.v4.json"
    ),
    (
        RAW_REPOSITORY_INIT_RESULT_V5,
        repository_init_result_v5_json_schema,
        "repository-init-result.v5.json"
    ),
    (
        RAW_EVIDENCE_MANIFEST_V1,
        evidence_manifest_json_schema,
        "evidence-manifest.v1.json"
    ),
    (
        RAW_EVIDENCE_MANIFEST_V2,
        evidence_manifest_v2_json_schema,
        "evidence-manifest.v2.json"
    ),
    (
        RAW_EVIDENCE_MANIFEST_V3,
        evidence_manifest_v3_json_schema,
        "evidence-manifest.v3.json"
    ),
    (
        RAW_EVIDENCE_MANIFEST_V4,
        evidence_manifest_v4_json_schema,
        "evidence-manifest.v4.json"
    ),
    (
        RAW_EVIDENCE_MANIFEST_V5,
        evidence_manifest_v5_json_schema,
        "evidence-manifest.v5.json"
    ),
    (
        RAW_EVIDENCE_MANIFEST_V6,
        evidence_manifest_v6_json_schema,
        "evidence-manifest.v6.json"
    ),
    (
        RAW_EVIDENCE_MANIFEST_V7,
        evidence_manifest_v7_json_schema,
        "evidence-manifest.v7.json"
    ),
    (
        RAW_REPLAY_RESULT_V1,
        replay_result_json_schema,
        "replay-result.v1.json"
    ),
    (
        RAW_AGENTIC_CORPUS_ALLOCATION_REQUEST_V1,
        agentic_corpus_allocation_request_json_schema,
        "agentic-corpus-allocation-request.v1.json"
    ),
    (
        RAW_AGENTIC_CORPUS_ALLOCATION_V1,
        agentic_corpus_allocation_json_schema,
        "agentic-corpus-allocation.v1.json"
    ),
    (
        RAW_AGENTIC_CORPUS_ALLOCATION_REPLAY_RESULT_V1,
        agentic_corpus_allocation_replay_result_json_schema,
        "agentic-corpus-allocation-replay-result.v1.json"
    ),
    (
        RAW_AGENTIC_CORPUS_ALLOCATION_COMMITMENT_V1,
        agentic_corpus_allocation_commitment_json_schema,
        "agentic-corpus-allocation-commitment.v1.json"
    ),
    (
        RAW_AGENTIC_CORPUS_ALLOCATION_REVEAL_V1,
        agentic_corpus_allocation_reveal_json_schema,
        "agentic-corpus-allocation-reveal.v1.json"
    ),
    (
        RAW_AGENTIC_CORPUS_ALLOCATION_COMMITMENT_REPLAY_RESULT_V1,
        agentic_corpus_allocation_commitment_replay_result_json_schema,
        "agentic-corpus-allocation-commitment-replay-result.v1.json"
    ),
    (
        RAW_AGENTIC_CORPUS_EXPERIMENT_PLAN_V1,
        agentic_corpus_experiment_plan_json_schema,
        "agentic-corpus-experiment-plan.v1.json"
    ),
    (
        RAW_AGENTIC_CORPUS_EXPERIMENT_PLAN_REPLAY_RESULT_V1,
        agentic_corpus_experiment_plan_replay_result_json_schema,
        "agentic-corpus-experiment-plan-replay-result.v1.json"
    ),
    (
        RAW_AGENTIC_CORPUS_EXPERIMENT_REQUEST_V1,
        agentic_corpus_experiment_request_json_schema,
        "agentic-corpus-experiment-request.v1.json"
    ),
    (
        RAW_AGENTIC_CORPUS_EXPERIMENT_ARTIFACT_V1,
        agentic_corpus_experiment_artifact_json_schema,
        "agentic-corpus-experiment-artifact.v1.json"
    ),
    (
        RAW_AGENTIC_CORPUS_EXPERIMENT_REPLAY_REQUEST_V1,
        agentic_corpus_experiment_replay_request_json_schema,
        "agentic-corpus-experiment-replay-request.v1.json"
    ),
    (
        RAW_AGENTIC_CORPUS_EXPERIMENT_REPLAY_RESULT_V1,
        agentic_corpus_experiment_replay_result_json_schema,
        "agentic-corpus-experiment-replay-result.v1.json"
    ),
    (
        RAW_EVIDENCE_PROVIDER_MANIFEST_V1,
        evidence_provider_manifest_json_schema,
        "evidence-provider-manifest.v1.json"
    ),
    (
        RAW_EVIDENCE_EXPORT_REQUEST_V1,
        evidence_export_request_json_schema,
        "evidence-export-request.v1.json"
    ),
    (
        RAW_EVIDENCE_EXPORT_V1,
        evidence_export_json_schema,
        "evidence-export.v1.json"
    ),
    (
        RAW_EVIDENCE_EXPORT_REPLAY_RESULT_V1,
        evidence_export_replay_result_json_schema,
        "evidence-export-replay-result.v1.json"
    ),
);

/// Look up a schema by its CLI/SDK `SchemaName` (all 63 names exposed by `assertledger schema`).
pub fn schema_by_cli_name(name: &str) -> Option<Result<Value, String>> {
    match name {
        "qualification-plan" => Some(qualification_plan_json_schema()),
        "qualification-execution-request" => Some(qualification_execution_request_json_schema()),
        "qualification-receipt" => Some(qualification_receipt_json_schema()),
        "qualification-replay-result" => Some(qualification_replay_result_json_schema()),
        "agentic-corpus-allocation-request" => {
            Some(agentic_corpus_allocation_request_json_schema())
        }
        "agentic-corpus-allocation" => Some(agentic_corpus_allocation_json_schema()),
        "agentic-corpus-allocation-replay-result" => {
            Some(agentic_corpus_allocation_replay_result_json_schema())
        }
        "agentic-corpus-allocation-commitment" => {
            Some(agentic_corpus_allocation_commitment_json_schema())
        }
        "agentic-corpus-allocation-reveal" => Some(agentic_corpus_allocation_reveal_json_schema()),
        "agentic-corpus-allocation-commitment-replay-result" => {
            Some(agentic_corpus_allocation_commitment_replay_result_json_schema())
        }
        "agentic-corpus-experiment-plan" => Some(agentic_corpus_experiment_plan_json_schema()),
        "agentic-corpus-experiment-plan-replay-result" => {
            Some(agentic_corpus_experiment_plan_replay_result_json_schema())
        }
        "agentic-corpus-experiment-request" => {
            Some(agentic_corpus_experiment_request_json_schema())
        }
        "agentic-corpus-experiment-artifact" => {
            Some(agentic_corpus_experiment_artifact_json_schema())
        }
        "agentic-corpus-experiment-replay-request" => {
            Some(agentic_corpus_experiment_replay_request_json_schema())
        }
        "agentic-corpus-experiment-replay-result" => {
            Some(agentic_corpus_experiment_replay_result_json_schema())
        }
        "agentic-benchmark-request" => Some(agentic_benchmark_request_json_schema()),
        "agentic-benchmark-artifact" => Some(agentic_benchmark_artifact_json_schema()),
        "agentic-benchmark-replay-result" => Some(agentic_benchmark_replay_result_json_schema()),
        "agentic-benchmark-acquisition-request" => {
            Some(agentic_benchmark_acquisition_request_json_schema())
        }
        "agentic-benchmark-acquisition-result" => {
            Some(agentic_benchmark_acquisition_result_json_schema())
        }
        "agentic-benchmark-acquisition-replay-result" => {
            Some(agentic_benchmark_acquisition_replay_result_json_schema())
        }
        "agentic-profile-request" => Some(agentic_profile_request_json_schema()),
        "agentic-profile-report" => Some(agentic_profile_report_json_schema()),
        "agentic-profile-replay-result" => Some(agentic_profile_replay_result_json_schema()),
        "agentic-profile-request-v2" => Some(agentic_profile_request_v2_json_schema()),
        "agentic-profile-report-v2" => Some(agentic_profile_report_v2_json_schema()),
        "agentic-profile-replay-result-v2" => Some(agentic_profile_replay_result_v2_json_schema()),
        "verification-request" => Some(verification_request_json_schema()),
        "verification-request-v2" => Some(verification_request_v2_json_schema()),
        "verification-request-v3" => Some(verification_request_v3_json_schema()),
        "verification-request-v4" => Some(verification_request_v4_json_schema()),
        "verification-request-v5" => Some(verification_request_v5_json_schema()),
        "verification-request-v6" => Some(verification_request_v6_json_schema()),
        "verification-request-v7" => Some(verification_request_v7_json_schema()),
        "repository-analysis" => Some(repository_analysis_json_schema()),
        "repository-audit" => Some(repository_audit_json_schema()),
        "repository-audit-v2" => Some(repository_audit_v2_json_schema()),
        "repository-init-config" => Some(repository_init_config_json_schema()),
        "repository-init-config-v2" => Some(repository_init_config_v2_json_schema()),
        "repository-init-config-v4" => Some(repository_init_config_v4_json_schema()),
        "repository-init-config-v5" => Some(repository_init_config_v5_json_schema()),
        "repository-init-lock" => Some(repository_init_lock_json_schema()),
        "repository-init-lock-v2" => Some(repository_init_lock_v2_json_schema()),
        "repository-init-lock-v4" => Some(repository_init_lock_v4_json_schema()),
        "repository-init-lock-v5" => Some(repository_init_lock_v5_json_schema()),
        "repository-init-result" => Some(repository_init_result_json_schema()),
        "repository-init-result-v2" => Some(repository_init_result_v2_json_schema()),
        "repository-init-result-v3" => Some(repository_init_result_v3_json_schema()),
        "repository-init-result-v4" => Some(repository_init_result_v4_json_schema()),
        "repository-init-result-v5" => Some(repository_init_result_v5_json_schema()),
        "evidence-manifest" => Some(evidence_manifest_json_schema()),
        "evidence-manifest-v2" => Some(evidence_manifest_v2_json_schema()),
        "evidence-manifest-v3" => Some(evidence_manifest_v3_json_schema()),
        "evidence-manifest-v4" => Some(evidence_manifest_v4_json_schema()),
        "evidence-manifest-v5" => Some(evidence_manifest_v5_json_schema()),
        "evidence-manifest-v6" => Some(evidence_manifest_v6_json_schema()),
        "evidence-manifest-v7" => Some(evidence_manifest_v7_json_schema()),
        "replay-result" => Some(replay_result_json_schema()),
        "evidence-provider-manifest" => Some(evidence_provider_manifest_json_schema()),
        "evidence-export-request" => Some(evidence_export_request_json_schema()),
        "evidence-export" => Some(evidence_export_json_schema()),
        "evidence-export-replay-result" => Some(evidence_export_replay_result_json_schema()),
        _ => None,
    }
}

/// Format a parsed schema value identically to Node's `JSON.stringify(value) + "\n"`
/// (matches `assertledger schema <name>` CLI output byte-for-byte).
pub fn format_schema_compact(value: &Value) -> Result<String, String> {
    let mut s = serde_json::to_string(value).map_err(|err| format!("serialize schema: {err}"))?;
    s.push('\n');
    Ok(s)
}

/// Format a parsed schema value identically to Node's `JSON.stringify(value, null, 2) + "\n"`.
pub fn format_schema_pretty(value: &Value) -> Result<String, String> {
    let mut s =
        serde_json::to_string_pretty(value).map_err(|err| format!("serialize schema: {err}"))?;
    s.push('\n');
    Ok(s)
}
