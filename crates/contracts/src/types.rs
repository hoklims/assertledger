//! Core contract types ported from `src/contracts/index.ts`.

use crate::validate::OptionalNullable;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SCHEMA_VERSION: &str = "1.0.0";
pub const POLICY_VERSION: &str = "1.0.0";
pub const VERIFICATION_SCHEMA_VERSION_V2: &str = "2.0.0";
pub const VERIFICATION_SCHEMA_VERSION_V3: &str = "3.0.0";
pub const VERIFICATION_SCHEMA_VERSION_V4: &str = "4.0.0";
pub const VERIFICATION_SCHEMA_VERSION_V5: &str = "5.0.0";
pub const VERIFICATION_SCHEMA_VERSION_V6: &str = "6.0.0";
pub const VERIFICATION_SCHEMA_VERSION_V7: &str = "7.0.0";
pub const REPOSITORY_INIT_SCHEMA_VERSION_V2: &str = "2.0.0";
pub const REPOSITORY_INIT_SCHEMA_VERSION_V4: &str = "4.0.0";
pub const REPOSITORY_INIT_SCHEMA_VERSION_V5: &str = "5.0.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ObservationOutcome {
    #[serde(rename = "PASS")]
    Pass,
    #[serde(rename = "ASSERTION_FAILURE")]
    AssertionFailure,
    #[serde(rename = "COLLECTION_FAILURE")]
    CollectionFailure,
    #[serde(rename = "COMPILE_FAILURE")]
    CompileFailure,
    #[serde(rename = "PROCESS_CRASH")]
    ProcessCrash,
    #[serde(rename = "TIMEOUT")]
    Timeout,
    #[serde(rename = "INFRA_ERROR")]
    InfraError,
    #[serde(rename = "NO_TEST_DISCOVERED")]
    NoTestDiscovered,
}

impl ObservationOutcome {
    pub const ALL: &[&str] = &[
        "PASS",
        "ASSERTION_FAILURE",
        "COLLECTION_FAILURE",
        "COMPILE_FAILURE",
        "PROCESS_CRASH",
        "TIMEOUT",
        "INFRA_ERROR",
        "NO_TEST_DISCOVERED",
    ];

    pub fn parse_value(value: &Value, path: &str) -> Result<Self, String> {
        let s = value
            .as_str()
            .ok_or_else(|| format!("{path}: Invalid input: expected string"))?;
        match s {
            "PASS" => Ok(Self::Pass),
            "ASSERTION_FAILURE" => Ok(Self::AssertionFailure),
            "COLLECTION_FAILURE" => Ok(Self::CollectionFailure),
            "COMPILE_FAILURE" => Ok(Self::CompileFailure),
            "PROCESS_CRASH" => Ok(Self::ProcessCrash),
            "TIMEOUT" => Ok(Self::Timeout),
            "INFRA_ERROR" => Ok(Self::InfraError),
            "NO_TEST_DISCOVERED" => Ok(Self::NoTestDiscovered),
            _ => Err(format!(
                "{path}: Invalid option: expected one of {}",
                Self::ALL.join("|")
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::AssertionFailure => "ASSERTION_FAILURE",
            Self::CollectionFailure => "COLLECTION_FAILURE",
            Self::CompileFailure => "COMPILE_FAILURE",
            Self::ProcessCrash => "PROCESS_CRASH",
            Self::Timeout => "TIMEOUT",
            Self::InfraError => "INFRA_ERROR",
            Self::NoTestDiscovered => "NO_TEST_DISCOVERED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WorldKind {
    #[serde(rename = "REFERENCE")]
    Reference,
    #[serde(rename = "TARGET")]
    Target,
    #[serde(rename = "NEUTRAL")]
    Neutral,
}

impl WorldKind {
    pub fn parse_value(value: &Value, path: &str) -> Result<Self, String> {
        let s = value
            .as_str()
            .ok_or_else(|| format!("{path}: Invalid input: expected string"))?;
        match s {
            "REFERENCE" => Ok(Self::Reference),
            "TARGET" => Ok(Self::Target),
            "NEUTRAL" => Ok(Self::Neutral),
            _ => Err(format!(
                "{path}: Invalid option: expected one of REFERENCE|TARGET|NEUTRAL"
            )),
        }
    }
}

/// Alias aligning with `rust/GLOSSARY.md` (`contracts::WorldRole`).
pub type WorldRole = WorldKind;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileOverlay {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct World {
    pub id: String,
    pub kind: WorldKind,
    pub required: bool,
    pub weight: i64,
    pub provenance: String,
    pub files: Vec<FileOverlay>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    pub id: String,
    pub files: Vec<FileOverlay>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesignatedTest {
    pub file: String,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesignatedCandidate {
    pub id: String,
    pub test: DesignatedTest,
    pub expected_failure: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CandidateV4 {
    Files(Candidate),
    Designated(DesignatedCandidate),
}

impl CandidateV4 {
    pub fn id(&self) -> &str {
        match self {
            Self::Files(c) => &c.id,
            Self::Designated(c) => &c.id,
        }
    }

    pub fn is_designated(&self) -> bool {
        matches!(self, Self::Designated(_))
    }

    pub fn files(&self) -> &[FileOverlay] {
        match self {
            Self::Files(c) => &c.files,
            Self::Designated(_) => &[],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeTestAdapter {
    pub kind: String,
    pub executable: String,
    pub base_test_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra_arguments: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BunTestAdapter {
    pub kind: String,
    pub executable: String,
    pub base_test_files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StructuredCommandAdapter {
    pub kind: String,
    pub executable: String,
    pub arguments: Vec<String>,
    pub protocol_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BunDesignatedTestAdapter {
    pub kind: String,
    pub executable: String,
    pub test_timeout_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedMatcherSource {
    pub path: String,
    pub matchers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BunDesignatedTestAdapterV5 {
    pub kind: String,
    pub executable: String,
    pub test_timeout_ms: Option<i64>,
    pub working_directory: String,
    pub isolate: bool,
    pub trusted_matchers: Vec<TrustedMatcherSource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Adapter {
    NodeTest(NodeTestAdapter),
    StructuredCommand(StructuredCommandAdapter),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AdapterV3 {
    NodeTest(NodeTestAdapter),
    StructuredCommand(StructuredCommandAdapter),
    BunTest(BunTestAdapter),
}

impl AdapterV3 {
    pub fn kind(&self) -> &str {
        match self {
            Self::NodeTest(_) => "node-test",
            Self::StructuredCommand(_) => "testforge-command",
            Self::BunTest(_) => "bun-test",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AdapterV4 {
    NodeTest(NodeTestAdapter),
    StructuredCommand(StructuredCommandAdapter),
    BunTest(BunTestAdapter),
    BunDesignated(BunDesignatedTestAdapter),
}

impl AdapterV4 {
    pub fn kind(&self) -> &str {
        match self {
            Self::NodeTest(_) => "node-test",
            Self::StructuredCommand(_) => "testforge-command",
            Self::BunTest(_) => "bun-test",
            Self::BunDesignated(_) => "bun-test-designated",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AdapterV5 {
    NodeTest(NodeTestAdapter),
    StructuredCommand(StructuredCommandAdapter),
    BunTest(BunTestAdapter),
    BunDesignated(BunDesignatedTestAdapterV5),
}

impl AdapterV5 {
    pub fn kind(&self) -> &str {
        match self {
            Self::NodeTest(_) => "node-test",
            Self::StructuredCommand(_) => "testforge-command",
            Self::BunTest(_) => "bun-test",
            Self::BunDesignated(_) => "bun-test-designated",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CargoTestAdapter {
    pub kind: String,
    pub executable: String,
    pub base_tests: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra_args: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VitestAdapter {
    pub kind: String,
    pub executable: String,
    pub base_test_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AdapterV6 {
    NodeTest(NodeTestAdapter),
    StructuredCommand(StructuredCommandAdapter),
    BunTest(BunTestAdapter),
    BunDesignated(BunDesignatedTestAdapterV5),
    CargoTest(CargoTestAdapter),
    Vitest(VitestAdapter),
}

impl AdapterV6 {
    pub fn kind(&self) -> &str {
        match self {
            Self::NodeTest(_) => "node-test",
            Self::StructuredCommand(_) => "testforge-command",
            Self::BunTest(_) => "bun-test",
            Self::BunDesignated(_) => "bun-test-designated",
            Self::CargoTest(_) => "cargo-test",
            Self::Vitest(_) => "vitest",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JestAdapter {
    pub kind: String,
    pub executable: String,
    pub base_test_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PytestAdapter {
    pub kind: String,
    pub executable: String,
    pub base_test_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra_args: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum AdapterV7 {
    NodeTest(NodeTestAdapter),
    StructuredCommand(StructuredCommandAdapter),
    BunTest(BunTestAdapter),
    BunDesignated(BunDesignatedTestAdapterV5),
    CargoTest(CargoTestAdapter),
    Vitest(VitestAdapter),
    Jest(JestAdapter),
    Pytest(PytestAdapter),
}

impl<'de> Deserialize<'de> for AdapterV7 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        let kind = value
            .as_object()
            .and_then(|map| map.get("kind"))
            .and_then(Value::as_str)
            .ok_or_else(|| serde::de::Error::missing_field("kind"))?;
        match kind {
            "node-test" => serde_json::from_value(value)
                .map(Self::NodeTest)
                .map_err(serde::de::Error::custom),
            "testforge-command" => serde_json::from_value(value)
                .map(Self::StructuredCommand)
                .map_err(serde::de::Error::custom),
            "bun-test" => serde_json::from_value(value)
                .map(Self::BunTest)
                .map_err(serde::de::Error::custom),
            "bun-test-designated" => serde_json::from_value(value)
                .map(Self::BunDesignated)
                .map_err(serde::de::Error::custom),
            "cargo-test" => serde_json::from_value(value)
                .map(Self::CargoTest)
                .map_err(serde::de::Error::custom),
            "vitest" => serde_json::from_value(value)
                .map(Self::Vitest)
                .map_err(serde::de::Error::custom),
            "jest" => serde_json::from_value(value)
                .map(Self::Jest)
                .map_err(serde::de::Error::custom),
            "pytest" => serde_json::from_value(value)
                .map(Self::Pytest)
                .map_err(serde::de::Error::custom),
            other => Err(serde::de::Error::custom(format!(
                "unknown AdapterV7 kind: {other}"
            ))),
        }
    }
}

impl AdapterV7 {
    pub fn kind(&self) -> &str {
        match self {
            Self::NodeTest(_) => "node-test",
            Self::StructuredCommand(_) => "testforge-command",
            Self::BunTest(_) => "bun-test",
            Self::BunDesignated(_) => "bun-test-designated",
            Self::CargoTest(_) => "cargo-test",
            Self::Vitest(_) => "vitest",
            Self::Jest(_) => "jest",
            Self::Pytest(_) => "pytest",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StructuredCommand {
    pub executable: String,
    pub arguments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedLocalIsolation {
    pub kind: String,
    pub acknowledged_unsafe_execution: bool,
    pub environment_allowlist: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsNativeIsolation {
    pub kind: String,
    pub acknowledged_unsafe_execution: bool,
    pub environment_allowlist: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerEnvironmentVariable {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerLimits {
    pub memory_bytes: i64,
    pub cpu_millicores: i64,
    pub pids: i64,
    pub temporary_directory_bytes: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerIsolation {
    pub kind: String,
    pub image: String,
    pub environment: Vec<ContainerEnvironmentVariable>,
    pub limits: ContainerLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum IsolationV2 {
    TrustedLocal(TrustedLocalIsolation),
    Container(ContainerIsolation),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum IsolationV4 {
    TrustedLocal(TrustedLocalIsolation),
    Container(ContainerIsolation),
    WindowsNative(WindowsNativeIsolation),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Budgets {
    pub maximum_candidates: i64,
    pub maximum_worlds: i64,
    pub maximum_executions: i64,
    pub maximum_repository_files: i64,
    pub maximum_repository_bytes: i64,
    pub maximum_world_overlay_bytes: i64,
    pub maximum_candidate_bytes: i64,
    pub maximum_total_candidate_bytes: i64,
    pub timeout_ms_per_execution: i64,
    pub maximum_output_bytes: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    pub policy_version: String,
    pub required_attempts: i64,
    pub minimum_target_weight_permille: i64,
    pub maximum_selected_candidates: i64,
    pub accepted_target_outcomes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryV1 {
    pub root: String,
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryV4 {
    pub root: String,
    pub exclude: Vec<String>,
    pub include_dependencies: bool,
    pub git: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryV5 {
    pub root: String,
    pub exclude: Vec<String>,
    pub include_dependencies: bool,
    pub git: String,
    pub snapshot: String,
    pub include: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationRequest {
    pub schema_version: String,
    pub repository: RepositoryV1,
    pub adapter: Adapter,
    pub isolation: TrustedLocalIsolation,
    pub candidate_roots: Vec<String>,
    pub budgets: Budgets,
    pub policy: Policy,
    pub worlds: Vec<World>,
    pub candidates: Vec<Candidate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationRequestV2 {
    pub schema_version: String,
    pub repository: RepositoryV1,
    pub adapter: Adapter,
    pub isolation: IsolationV2,
    pub candidate_roots: Vec<String>,
    pub budgets: Budgets,
    pub policy: Policy,
    pub worlds: Vec<World>,
    pub candidates: Vec<Candidate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationRequestV3 {
    pub schema_version: String,
    pub repository: RepositoryV1,
    pub adapter: AdapterV3,
    pub isolation: IsolationV2,
    pub candidate_roots: Vec<String>,
    pub budgets: Budgets,
    pub policy: Policy,
    pub worlds: Vec<World>,
    pub candidates: Vec<Candidate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationRequestV4 {
    pub schema_version: String,
    pub repository: RepositoryV4,
    pub adapter: AdapterV4,
    pub isolation: IsolationV4,
    pub candidate_roots: Vec<String>,
    pub budgets: Budgets,
    pub policy: Policy,
    pub worlds: Vec<World>,
    pub candidates: Vec<CandidateV4>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationRequestV5 {
    pub schema_version: String,
    pub repository: RepositoryV5,
    pub adapter: AdapterV5,
    pub isolation: IsolationV4,
    pub candidate_roots: Vec<String>,
    pub budgets: Budgets,
    pub policy: Policy,
    pub worlds: Vec<World>,
    pub candidates: Vec<CandidateV4>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationRequestV6 {
    pub schema_version: String,
    pub repository: RepositoryV5,
    pub adapter: AdapterV6,
    pub isolation: IsolationV4,
    pub candidate_roots: Vec<String>,
    pub budgets: Budgets,
    pub policy: Policy,
    pub worlds: Vec<World>,
    pub candidates: Vec<CandidateV4>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationRequestV7 {
    pub schema_version: String,
    pub repository: RepositoryV5,
    pub adapter: AdapterV7,
    pub isolation: IsolationV4,
    pub candidate_roots: Vec<String>,
    pub budgets: Budgets,
    pub policy: Policy,
    pub worlds: Vec<World>,
    pub candidates: Vec<CandidateV4>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionedVerificationRequest {
    V1(VerificationRequest),
    V2(VerificationRequestV2),
    V3(VerificationRequestV3),
    V4(VerificationRequestV4),
    V5(VerificationRequestV5),
    V6(VerificationRequestV6),
    V7(VerificationRequestV7),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessTarget {
    pub path: String,
    pub before_digest: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessNeutral {
    pub reason: String,
    pub files: Vec<FileOverlay>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessImportRequest {
    pub schema_version: String,
    pub provenance: String,
    pub repository: RepositoryV4,
    pub adapter: BunDesignatedTestAdapter,
    pub test: DesignatedTest,
    pub expected_failure: String,
    pub targets: Vec<WitnessTarget>,
    pub neutral: Option<WitnessNeutral>,
    pub required_attempts: i64,
    pub timeout_ms_per_execution: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessImportRequestV2 {
    pub schema_version: String,
    pub provenance: String,
    pub repository: RepositoryV5,
    pub adapter: BunDesignatedTestAdapterV5,
    pub test: DesignatedTest,
    pub expected_failure: String,
    pub targets: Vec<WitnessTarget>,
    pub neutral: Option<WitnessNeutral>,
    pub required_attempts: i64,
    pub timeout_ms_per_execution: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionedWitnessImportRequest {
    V1(WitnessImportRequest),
    V2(WitnessImportRequestV2),
}

// ---- Evidence Manifests ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceWorld {
    pub id: String,
    pub kind: WorldKind,
    pub required: bool,
    pub weight: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceContextEngine {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceContextAdapter {
    pub name: String,
    pub version: String,
    pub configuration: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceContextExecution {
    pub isolation: String,
    pub environment_allowlist: Vec<String>,
    pub budgets: Value,
    pub candidate_roots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceContextWorld {
    pub id: String,
    pub provenance: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceContext {
    pub engine: EvidenceContextEngine,
    pub adapter: EvidenceContextAdapter,
    pub execution: EvidenceContextExecution,
    pub worlds: Vec<EvidenceContextWorld>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GateResult {
    pub name: String,
    pub status: String,
    pub evidence_run_ids: Vec<String>,
    pub reason_codes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceObservation {
    pub run_id: String,
    pub candidate_id: Option<String>,
    pub world_id: String,
    pub attempt: i64,
    pub outcome: ObservationOutcome,
    pub tests_discovered: i64,
    pub candidate_tests_discovered: i64,
    pub attributed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "OptionalNullable::is_absent")]
    pub exit_code: OptionalNullable<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateAssessment {
    pub id: String,
    pub digest: String,
    pub size_bytes: i64,
    pub status: String,
    pub killed_target_ids: Vec<String>,
    pub target_weight_killed: i64,
    pub gates: Vec<GateResult>,
    pub reason_codes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestDecision {
    pub status: String,
    pub selected_candidate_ids: Vec<String>,
    pub reason_codes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum FinalAdapterSummary {
    #[serde(rename = "node-test")]
    NodeTest,
    #[serde(rename = "bun-test")]
    BunTest,
    #[serde(rename = "bun-test-designated")]
    BunTestDesignated,
    #[serde(rename = "cargo-test")]
    CargoTest,
    #[serde(rename = "vitest")]
    Vitest,
    #[serde(rename = "jest")]
    Jest,
    #[serde(rename = "pytest")]
    Pytest,
    #[serde(rename = "testforge-command", rename_all = "camelCase")]
    TestforgeCommand { protocol_version: String },
}

impl FinalAdapterSummary {
    pub fn kind(&self) -> &str {
        match self {
            Self::NodeTest => "node-test",
            Self::BunTest => "bun-test",
            Self::BunTestDesignated => "bun-test-designated",
            Self::CargoTest => "cargo-test",
            Self::Vitest => "vitest",
            Self::Jest => "jest",
            Self::Pytest => "pytest",
            Self::TestforgeCommand { .. } => "testforge-command",
        }
    }

    pub fn protocol_version(&self) -> Option<&str> {
        match self {
            Self::TestforgeCommand { protocol_version } => Some(protocol_version),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestIsolationTrustedLocal {
    pub kind: String,
    pub level: String,
    pub acknowledged_unsafe_execution: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestIsolationContainer {
    pub kind: String,
    pub level: String,
    pub runtime_command: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestIsolationWindowsNative {
    pub kind: String,
    pub level: String,
    pub acknowledged_unsafe_execution: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ManifestIsolation {
    TrustedLocal(ManifestIsolationTrustedLocal),
    Container(ManifestIsolationContainer),
    WindowsNative(ManifestIsolationWindowsNative),
}

impl ManifestIsolation {
    pub fn kind(&self) -> &str {
        match self {
            Self::TrustedLocal(i) => &i.kind,
            Self::Container(i) => &i.kind,
            Self::WindowsNative(i) => &i.kind,
        }
    }

    pub fn level(&self) -> &str {
        match self {
            Self::TrustedLocal(i) => &i.level,
            Self::Container(i) => &i.level,
            Self::WindowsNative(i) => &i.level,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerExecutionControls {
    pub network: String,
    pub root_filesystem: String,
    pub host_mounts: String,
    pub workspace: String,
    pub user: String,
    pub capabilities: String,
    pub no_new_privileges: bool,
    pub image_pull: String,
    pub log_driver: String,
    pub environment: Vec<ContainerEnvironmentVariable>,
    pub limits: ContainerLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerImageRecord {
    pub reference: String,
    pub id: String,
    pub os: String,
    pub architecture: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerRuntimeRecord {
    pub client_version: String,
    pub server_version: String,
    pub server_os: String,
    pub server_architecture: String,
    pub cgroup_version: String,
    pub security_options: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
#[expect(
    clippy::large_enum_variant,
    reason = "Public wire contract enum matching JSON schema without heap indirection"
)]
pub enum ExecutionBackendRecord {
    TrustedLocal {
        kind: String,
        level: String,
    },
    Container {
        kind: String,
        level: String,
        image: ContainerImageRecord,
        runtime: ContainerRuntimeRecord,
        controls: ContainerExecutionControls,
    },
    WindowsNative {
        kind: String,
        level: String,
        platform: String,
    },
}

impl ExecutionBackendRecord {
    pub fn kind(&self) -> &str {
        match self {
            Self::TrustedLocal { kind, .. }
            | Self::Container { kind, .. }
            | Self::WindowsNative { kind, .. } => kind,
        }
    }

    pub fn level(&self) -> &str {
        match self {
            Self::TrustedLocal { level, .. }
            | Self::Container { level, .. }
            | Self::WindowsNative { level, .. } => level,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceContextExecutionV2 {
    pub isolation: String,
    pub environment_allowlist: Vec<String>,
    pub budgets: Value,
    pub candidate_roots: Vec<String>,
    pub backend: ExecutionBackendRecord,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceContextV2 {
    pub engine: EvidenceContextEngine,
    pub adapter: EvidenceContextAdapter,
    pub execution: EvidenceContextExecutionV2,
    pub worlds: Vec<EvidenceContextWorld>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SynthesizedGitRecord {
    pub mode: String,
    pub tree_id: String,
    pub git_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositorySnapshotRecord {
    pub include_dependencies: bool,
    pub omitted_links: Vec<String>,
    pub git: Option<SynthesizedGitRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnboundedClosureEdge {
    pub file: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositorySnapshotRecordV5 {
    pub include_dependencies: bool,
    pub omitted_links: Vec<String>,
    pub git: Option<SynthesizedGitRecord>,
    pub snapshot: String,
    pub include: Vec<String>,
    pub preserved_link_count: i64,
    pub unbounded_closure_edges: Vec<UnboundedClosureEdge>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceContextV4 {
    pub engine: EvidenceContextEngine,
    pub adapter: EvidenceContextAdapter,
    pub execution: EvidenceContextExecutionV2,
    pub worlds: Vec<EvidenceContextWorld>,
    pub repository: RepositorySnapshotRecord,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceContextV5 {
    pub engine: EvidenceContextEngine,
    pub adapter: EvidenceContextAdapter,
    pub execution: EvidenceContextExecutionV2,
    pub worlds: Vec<EvidenceContextWorld>,
    pub repository: RepositorySnapshotRecordV5,
}

macro_rules! define_evidence_manifest {
    ($name:ident, $ctx:ty, $iso:ty) => {
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub struct $name {
            pub schema_version: String,
            pub repository_digest: String,
            pub evidence_context: $ctx,
            pub policy: Policy,
            pub worlds: Vec<EvidenceWorld>,
            pub candidates: Vec<CandidateAssessment>,
            pub observations: Vec<EvidenceObservation>,
            pub decision: ManifestDecision,
            pub decision_digest: String,
            pub artifact_digest: String,
            pub adapter: FinalAdapterSummary,
            pub isolation: $iso,
            pub limitations: Vec<String>,
        }
    };
}

define_evidence_manifest!(
    EvidenceManifest,
    EvidenceContext,
    ManifestIsolationTrustedLocal
);

/// Alias aligning with `rust/GLOSSARY.md` (`contracts::VerificationManifest`).
pub type VerificationManifest = EvidenceManifest;

define_evidence_manifest!(EvidenceManifestV2, EvidenceContextV2, ManifestIsolation);
define_evidence_manifest!(EvidenceManifestV3, EvidenceContextV2, ManifestIsolation);
define_evidence_manifest!(EvidenceManifestV4, EvidenceContextV4, ManifestIsolation);
define_evidence_manifest!(EvidenceManifestV5, EvidenceContextV5, ManifestIsolation);
define_evidence_manifest!(EvidenceManifestV6, EvidenceContextV5, ManifestIsolation);
define_evidence_manifest!(EvidenceManifestV7, EvidenceContextV5, ManifestIsolation);

#[derive(Debug, Clone, PartialEq)]
pub enum VersionedEvidenceManifest {
    V1(EvidenceManifest),
    V2(EvidenceManifestV2),
    V3(EvidenceManifestV3),
    V4(EvidenceManifestV4),
    V5(EvidenceManifestV5),
    V6(EvidenceManifestV6),
    V7(EvidenceManifestV7),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayResult {
    pub valid: bool,
    pub schema_valid: bool,
    pub decision_digest_valid: bool,
    pub artifact_digest_valid: bool,
    pub decision_semantics_valid: bool,
}

// ---- Repository Analysis, Audit, Init ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryLanguageCount {
    pub name: String,
    pub files: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryCapabilities {
    pub can_execute_candidates: bool,
    pub supported_adapters: Vec<String>,
    pub isolation_levels: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryAnalysis {
    pub root: String,
    pub file_count: i64,
    pub files: Vec<String>,
    pub languages: Vec<RepositoryLanguageCount>,
    pub detected_test_frameworks: Vec<String>,
    pub repository_digest: String,
    pub capabilities: RepositoryCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryAuditGit {
    pub supported: bool,
    pub head_timestamp: Option<i64>,
    pub window_days: i64,
    pub maximum_commits: i64,
    pub shallow: Option<bool>,
    pub truncated: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WeakAssertionCount {
    pub category: String,
    pub count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryAuditFile {
    pub path: String,
    pub language: Option<String>,
    pub supported: bool,
    pub bytes: i64,
    pub decision_points: Option<i64>,
    pub declared_exports: Option<Vec<String>>,
    pub no_observed_test_reference: Option<Vec<String>>,
    pub associated_tests: Vec<String>,
    pub source_changed_after_associated_test: Option<bool>,
    pub commits_in_window: Option<i64>,
    pub fix_commits_in_window: Option<i64>,
    pub weak_assertions: Option<Vec<WeakAssertionCount>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryAuditModule {
    pub path_prefix: String,
    pub rank: i64,
    pub files: i64,
    pub factual_tuple: [i64; 6],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryAuditCost {
    pub candidates: i64,
    pub worlds: i64,
    pub attempts: i64,
    pub executions: String,
    pub control_executions: String,
    pub candidate_executions: String,
    pub overlay_bytes: String,
    pub materialization_bytes: String,
    pub timeout_limit_ms: String,
    pub captured_stream_limit_bytes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryAudit {
    pub schema_version: String,
    pub root: String,
    pub repository_digest: String,
    pub file_count: i64,
    pub repository_bytes: i64,
    pub reason_codes: Vec<String>,
    pub git: RepositoryAuditGit,
    pub files: Vec<RepositoryAuditFile>,
    pub modules: Vec<RepositoryAuditModule>,
    pub cost: RepositoryAuditCost,
    pub verification_request: Option<VerificationRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppliedExcludes {
    pub source: String,
    pub entries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryAuditV2 {
    pub schema_version: String,
    pub root: String,
    pub repository_digest: String,
    pub file_count: i64,
    pub repository_bytes: i64,
    pub reason_codes: Vec<String>,
    pub git: RepositoryAuditGit,
    pub files: Vec<RepositoryAuditFile>,
    pub modules: Vec<RepositoryAuditModule>,
    pub cost: RepositoryAuditCost,
    pub verification_request: Option<VerificationRequest>,
    pub applied_excludes: AppliedExcludes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryInitEvidence {
    pub path: String,
    pub digest: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryInitDetections {
    pub package_manager: Option<String>,
    pub framework: Option<String>,
    pub test_command: Option<StructuredCommand>,
    pub ci_providers: Vec<String>,
    pub adapter_recommendation: String,
    pub reason_codes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryInitConfig {
    pub schema_version: String,
    pub repository: RepositoryV1,
    pub package_manager: String,
    pub framework: String,
    pub test_command: StructuredCommand,
    pub adapter: Adapter,
    pub candidate_roots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryInitConfigV2 {
    pub schema_version: String,
    pub repository: RepositoryV1,
    pub package_manager: String,
    pub framework: String,
    pub test_command: StructuredCommand,
    pub adapter: AdapterV3,
    pub candidate_roots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryInitConfigV4 {
    pub schema_version: String,
    pub repository: RepositoryV1,
    pub package_manager: String,
    pub framework: String,
    pub test_command: StructuredCommand,
    pub adapter: AdapterV6,
    pub candidate_roots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryInitConfigV5 {
    pub schema_version: String,
    pub repository: RepositoryV1,
    pub package_manager: String,
    pub framework: String,
    pub test_command: StructuredCommand,
    pub adapter: AdapterV7,
    pub candidate_roots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionedRepositoryInitConfig {
    V1(RepositoryInitConfig),
    V2(RepositoryInitConfigV2),
    V4(RepositoryInitConfigV4),
    V5(RepositoryInitConfigV5),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryInitDetector {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryInitLock {
    pub schema_version: String,
    pub config_digest: String,
    pub detector: RepositoryInitDetector,
    pub evidence: Vec<RepositoryInitEvidence>,
    pub detections: RepositoryInitDetections,
    pub lock_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryInitAction {
    pub kind: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryInitFile {
    pub path: String,
    pub digest: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedFrameworkEvidence {
    pub framework: String,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryInitResult {
    pub schema_version: String,
    pub status: String,
    pub reason_codes: Vec<String>,
    pub detections: RepositoryInitDetections,
    pub actions: Vec<RepositoryInitAction>,
    pub files: Vec<RepositoryInitFile>,
    pub required_operator_inputs: [String; 2],
    pub next_commands: Vec<StructuredCommand>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryInitResultV3 {
    pub schema_version: String,
    pub status: String,
    pub reason_codes: Vec<String>,
    pub detections: RepositoryInitDetections,
    pub actions: Vec<RepositoryInitAction>,
    pub files: Vec<RepositoryInitFile>,
    pub required_operator_inputs: [String; 2],
    pub next_commands: Vec<StructuredCommand>,
    pub detected_frameworks: Vec<DetectedFrameworkEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionedRepositoryInitResult {
    V1(RepositoryInitResult),
    V2(RepositoryInitResult),
    V3(RepositoryInitResultV3),
    V4(RepositoryInitResult),
    V5(RepositoryInitResult),
}
