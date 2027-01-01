//! Domain model, enums, validation helpers, and ordinal ordering for `src/proof-planner/model.ts`.

use indexmap::IndexSet;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::fmt;

pub const PROOF_PLANNER_SCHEMA_VERSION: &str = "1.0.0";

/// Structured error matching `ProofPlannerError` (`src/proof-planner/model.ts:5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofPlannerError {
    pub code: String,
    pub detail: Option<String>,
}

impl ProofPlannerError {
    pub fn new(code: impl Into<String>, detail: Option<String>) -> Self {
        let detail = detail.filter(|d| !d.is_empty());
        Self {
            code: code.into(),
            detail,
        }
    }

    pub fn with_detail(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(code, Some(detail.into()))
    }

    pub fn message(&self) -> String {
        match &self.detail {
            Some(detail) if !detail.is_empty() => format!("{}: {}", self.code, detail),
            _ => self.code.clone(),
        }
    }
}

impl fmt::Display for ProofPlannerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for ProofPlannerError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AssuranceLevel {
    P0,
    P1,
    P2,
    P3,
    P4,
    P5,
}

pub const ASSURANCE_LEVELS: [AssuranceLevel; 6] = [
    AssuranceLevel::P0,
    AssuranceLevel::P1,
    AssuranceLevel::P2,
    AssuranceLevel::P3,
    AssuranceLevel::P4,
    AssuranceLevel::P5,
];

impl AssuranceLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P0 => "P0",
            Self::P1 => "P1",
            Self::P2 => "P2",
            Self::P3 => "P3",
            Self::P4 => "P4",
            Self::P5 => "P5",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "P0" => Some(Self::P0),
            "P1" => Some(Self::P1),
            "P2" => Some(Self::P2),
            "P3" => Some(Self::P3),
            "P4" => Some(Self::P4),
            "P5" => Some(Self::P5),
            _ => None,
        }
    }
}

impl fmt::Display for AssuranceLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SurfaceRole {
    Product,
    ExecutionContext,
    Evaluation,
    Test,
    ProofInfrastructure,
    Documentation,
}

pub const SURFACE_ROLES: [SurfaceRole; 6] = [
    SurfaceRole::Product,
    SurfaceRole::ExecutionContext,
    SurfaceRole::Evaluation,
    SurfaceRole::Test,
    SurfaceRole::ProofInfrastructure,
    SurfaceRole::Documentation,
];

impl SurfaceRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Product => "product",
            Self::ExecutionContext => "execution-context",
            Self::Evaluation => "evaluation",
            Self::Test => "test",
            Self::ProofInfrastructure => "proof-infrastructure",
            Self::Documentation => "documentation",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "product" => Some(Self::Product),
            "execution-context" => Some(Self::ExecutionContext),
            "evaluation" => Some(Self::Evaluation),
            "test" => Some(Self::Test),
            "proof-infrastructure" => Some(Self::ProofInfrastructure),
            "documentation" => Some(Self::Documentation),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SurfaceReach {
    Direct,
    Transitive,
}

impl SurfaceReach {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Transitive => "transitive",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "direct" => Some(Self::Direct),
            "transitive" => Some(Self::Transitive),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SurfaceRuntime {
    None,
    Build,
    OfflineAnalysis,
    Live,
}

impl SurfaceRuntime {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Self::None),
            "build" => Some(Self::Build),
            "offline-analysis" => Some(Self::OfflineAnalysis),
            "live" => Some(Self::Live),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Boundary {
    Protocol,
    Persistence,
    Replay,
    Analysis,
    Decision,
    Admission,
    Security,
    PublicApi,
    Benchmark,
    Holdout,
}

pub const BOUNDARIES: [Boundary; 10] = [
    Boundary::Protocol,
    Boundary::Persistence,
    Boundary::Replay,
    Boundary::Analysis,
    Boundary::Decision,
    Boundary::Admission,
    Boundary::Security,
    Boundary::PublicApi,
    Boundary::Benchmark,
    Boundary::Holdout,
];

impl Boundary {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Protocol => "protocol",
            Self::Persistence => "persistence",
            Self::Replay => "replay",
            Self::Analysis => "analysis",
            Self::Decision => "decision",
            Self::Admission => "admission",
            Self::Security => "security",
            Self::PublicApi => "public-api",
            Self::Benchmark => "benchmark",
            Self::Holdout => "holdout",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "protocol" => Some(Self::Protocol),
            "persistence" => Some(Self::Persistence),
            "replay" => Some(Self::Replay),
            "analysis" => Some(Self::Analysis),
            "decision" => Some(Self::Decision),
            "admission" => Some(Self::Admission),
            "security" => Some(Self::Security),
            "public-api" => Some(Self::PublicApi),
            "benchmark" => Some(Self::Benchmark),
            "holdout" => Some(Self::Holdout),
            _ => None,
        }
    }
}

impl fmt::Display for Boundary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BehaviorChange {
    None,
    Suspected,
    Fix,
    Feature,
}

impl BehaviorChange {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Self::None),
            "suspected" => Some(Self::Suspected),
            "fix" => Some(Self::Fix),
            "feature" => Some(Self::Feature),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Coverage {
    Tested,
    Untested,
    Unknown,
}

impl Coverage {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "tested" => Some(Self::Tested),
            "untested" => Some(Self::Untested),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimKind {
    Behavior,
    Equivalence,
    Invariant,
    Compatibility,
    Empirical,
    Documentation,
}

impl ClaimKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Behavior => "behavior",
            Self::Equivalence => "equivalence",
            Self::Invariant => "invariant",
            Self::Compatibility => "compatibility",
            Self::Empirical => "empirical",
            Self::Documentation => "documentation",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "behavior" => Some(Self::Behavior),
            "equivalence" => Some(Self::Equivalence),
            "invariant" => Some(Self::Invariant),
            "compatibility" => Some(Self::Compatibility),
            "empirical" => Some(Self::Empirical),
            "documentation" => Some(Self::Documentation),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimCriticality {
    Low,
    Standard,
    High,
    Critical,
}

impl ClaimCriticality {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Standard => "standard",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "low" => Some(Self::Low),
            "standard" => Some(Self::Standard),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimScope {
    Local,
    Component,
    System,
}

impl ClaimScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Component => "component",
            Self::System => "system",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "local" => Some(Self::Local),
            "component" => Some(Self::Component),
            "system" => Some(Self::System),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProductSignal {
    UnexpectedBehavior,
    UnplannedImpact,
    UnknownDependency,
    LiveRuntimeTouched,
    CorpusDivergence,
    WitnessNotCausal,
    Regression,
}

pub const PRODUCT_SIGNALS: [ProductSignal; 7] = [
    ProductSignal::UnexpectedBehavior,
    ProductSignal::UnplannedImpact,
    ProductSignal::UnknownDependency,
    ProductSignal::LiveRuntimeTouched,
    ProductSignal::CorpusDivergence,
    ProductSignal::WitnessNotCausal,
    ProductSignal::Regression,
];

impl ProductSignal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnexpectedBehavior => "UNEXPECTED_BEHAVIOR",
            Self::UnplannedImpact => "UNPLANNED_IMPACT",
            Self::UnknownDependency => "UNKNOWN_DEPENDENCY",
            Self::LiveRuntimeTouched => "LIVE_RUNTIME_TOUCHED",
            Self::CorpusDivergence => "CORPUS_DIVERGENCE",
            Self::WitnessNotCausal => "WITNESS_NOT_CAUSAL",
            Self::Regression => "REGRESSION",
        }
    }

    pub const fn as_signal_name(self) -> SignalName {
        match self {
            Self::UnexpectedBehavior => SignalName::UnexpectedBehavior,
            Self::UnplannedImpact => SignalName::UnplannedImpact,
            Self::UnknownDependency => SignalName::UnknownDependency,
            Self::LiveRuntimeTouched => SignalName::LiveRuntimeTouched,
            Self::CorpusDivergence => SignalName::CorpusDivergence,
            Self::WitnessNotCausal => SignalName::WitnessNotCausal,
            Self::Regression => SignalName::Regression,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InfrastructureSignal {
    Timeout,
    EnvironmentFailure,
    ToolingFailure,
}

pub const INFRASTRUCTURE_SIGNALS: [InfrastructureSignal; 3] = [
    InfrastructureSignal::Timeout,
    InfrastructureSignal::EnvironmentFailure,
    InfrastructureSignal::ToolingFailure,
];

impl InfrastructureSignal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "TIMEOUT",
            Self::EnvironmentFailure => "ENVIRONMENT_FAILURE",
            Self::ToolingFailure => "TOOLING_FAILURE",
        }
    }

    pub const fn as_signal_name(self) -> SignalName {
        match self {
            Self::Timeout => SignalName::Timeout,
            Self::EnvironmentFailure => SignalName::EnvironmentFailure,
            Self::ToolingFailure => SignalName::ToolingFailure,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SignalName {
    UnexpectedBehavior,
    UnplannedImpact,
    UnknownDependency,
    LiveRuntimeTouched,
    CorpusDivergence,
    WitnessNotCausal,
    Regression,
    Timeout,
    EnvironmentFailure,
    ToolingFailure,
}

impl SignalName {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnexpectedBehavior => "UNEXPECTED_BEHAVIOR",
            Self::UnplannedImpact => "UNPLANNED_IMPACT",
            Self::UnknownDependency => "UNKNOWN_DEPENDENCY",
            Self::LiveRuntimeTouched => "LIVE_RUNTIME_TOUCHED",
            Self::CorpusDivergence => "CORPUS_DIVERGENCE",
            Self::WitnessNotCausal => "WITNESS_NOT_CAUSAL",
            Self::Regression => "REGRESSION",
            Self::Timeout => "TIMEOUT",
            Self::EnvironmentFailure => "ENVIRONMENT_FAILURE",
            Self::ToolingFailure => "TOOLING_FAILURE",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "UNEXPECTED_BEHAVIOR" => Some(Self::UnexpectedBehavior),
            "UNPLANNED_IMPACT" => Some(Self::UnplannedImpact),
            "UNKNOWN_DEPENDENCY" => Some(Self::UnknownDependency),
            "LIVE_RUNTIME_TOUCHED" => Some(Self::LiveRuntimeTouched),
            "CORPUS_DIVERGENCE" => Some(Self::CorpusDivergence),
            "WITNESS_NOT_CAUSAL" => Some(Self::WitnessNotCausal),
            "REGRESSION" => Some(Self::Regression),
            "TIMEOUT" => Some(Self::Timeout),
            "ENVIRONMENT_FAILURE" => Some(Self::EnvironmentFailure),
            "TOOLING_FAILURE" => Some(Self::ToolingFailure),
            _ => None,
        }
    }

    pub const fn as_product(self) -> Option<ProductSignal> {
        match self {
            Self::UnexpectedBehavior => Some(ProductSignal::UnexpectedBehavior),
            Self::UnplannedImpact => Some(ProductSignal::UnplannedImpact),
            Self::UnknownDependency => Some(ProductSignal::UnknownDependency),
            Self::LiveRuntimeTouched => Some(ProductSignal::LiveRuntimeTouched),
            Self::CorpusDivergence => Some(ProductSignal::CorpusDivergence),
            Self::WitnessNotCausal => Some(ProductSignal::WitnessNotCausal),
            Self::Regression => Some(ProductSignal::Regression),
            Self::Timeout | Self::EnvironmentFailure | Self::ToolingFailure => None,
        }
    }
}

impl fmt::Display for SignalName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AttributionBasis {
    ReproducesOnBaseline,
    PassesOnSameRevision,
    OutsideImpact,
    InfrastructureErrorReported,
    DeclaredEnvironmentFactor,
}

pub const ATTRIBUTION_BASES: [AttributionBasis; 5] = [
    AttributionBasis::ReproducesOnBaseline,
    AttributionBasis::PassesOnSameRevision,
    AttributionBasis::OutsideImpact,
    AttributionBasis::InfrastructureErrorReported,
    AttributionBasis::DeclaredEnvironmentFactor,
];

impl AttributionBasis {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReproducesOnBaseline => "REPRODUCES_ON_BASELINE",
            Self::PassesOnSameRevision => "PASSES_ON_SAME_REVISION",
            Self::OutsideImpact => "OUTSIDE_IMPACT",
            Self::InfrastructureErrorReported => "INFRASTRUCTURE_ERROR_REPORTED",
            Self::DeclaredEnvironmentFactor => "DECLARED_ENVIRONMENT_FACTOR",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "REPRODUCES_ON_BASELINE" => Some(Self::ReproducesOnBaseline),
            "PASSES_ON_SAME_REVISION" => Some(Self::PassesOnSameRevision),
            "OUTSIDE_IMPACT" => Some(Self::OutsideImpact),
            "INFRASTRUCTURE_ERROR_REPORTED" => Some(Self::InfrastructureErrorReported),
            "DECLARED_ENVIRONMENT_FACTOR" => Some(Self::DeclaredEnvironmentFactor),
            _ => None,
        }
    }
}

impl fmt::Display for AttributionBasis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceSubject {
    Product,
    Evaluation,
    ProofInfrastructure,
    Documentation,
}

pub const EVIDENCE_SUBJECTS: [EvidenceSubject; 4] = [
    EvidenceSubject::Product,
    EvidenceSubject::Evaluation,
    EvidenceSubject::ProofInfrastructure,
    EvidenceSubject::Documentation,
];

impl EvidenceSubject {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Product => "product",
            Self::Evaluation => "evaluation",
            Self::ProofInfrastructure => "proof-infrastructure",
            Self::Documentation => "documentation",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "product" => Some(Self::Product),
            "evaluation" => Some(Self::Evaluation),
            "proof-infrastructure" => Some(Self::ProofInfrastructure),
            "documentation" => Some(Self::Documentation),
            _ => None,
        }
    }
}

impl fmt::Display for EvidenceSubject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceWeight {
    Targeted,
    Broad,
    Ceremony,
}

impl EvidenceWeight {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Targeted => "targeted",
            Self::Broad => "broad",
            Self::Ceremony => "ceremony",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "targeted" => Some(Self::Targeted),
            "broad" => Some(Self::Broad),
            "ceremony" => Some(Self::Ceremony),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceBinding {
    ExactRevision,
    SurfaceContent,
    RuntimeTree,
}

pub const EVIDENCE_BINDINGS: [EvidenceBinding; 3] = [
    EvidenceBinding::ExactRevision,
    EvidenceBinding::SurfaceContent,
    EvidenceBinding::RuntimeTree,
];

impl EvidenceBinding {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExactRevision => "exact-revision",
            Self::SurfaceContent => "surface-content",
            Self::RuntimeTree => "runtime-tree",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "exact-revision" => Some(Self::ExactRevision),
            "surface-content" => Some(Self::SurfaceContent),
            "runtime-tree" => Some(Self::RuntimeTree),
            _ => None,
        }
    }
}

impl fmt::Display for EvidenceBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceVerification {
    Executed,
    Attested,
}

impl EvidenceVerification {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Executed => "executed",
            Self::Attested => "attested",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "executed" => Some(Self::Executed),
            "attested" => Some(Self::Attested),
            _ => None,
        }
    }
}

impl fmt::Display for EvidenceVerification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnalysisMethod {
    StaticGraph,
    Declared,
}

impl AnalysisMethod {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "static-graph" => Some(Self::StaticGraph),
            "declared" => Some(Self::Declared),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnalysisCompleteness {
    Complete,
    Partial,
    Unknown,
}

impl AnalysisCompleteness {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "complete" => Some(Self::Complete),
            "partial" => Some(Self::Partial),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnalysisUncertainty {
    Low,
    Medium,
    High,
}

impl AnalysisUncertainty {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reversibility {
    Trivial,
    Reversible,
    Costly,
    Irreversible,
}

impl Reversibility {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "trivial" => Some(Self::Trivial),
            "reversible" => Some(Self::Reversible),
            "costly" => Some(Self::Costly),
            "irreversible" => Some(Self::Irreversible),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CausalWitness {
    Available,
    Feasible,
    Infeasible,
    NotApplicable,
}

impl CausalWitness {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "available" => Some(Self::Available),
            "feasible" => Some(Self::Feasible),
            "infeasible" => Some(Self::Infeasible),
            "not-applicable" => Some(Self::NotApplicable),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExercisesImpacted {
    Yes,
    No,
    Unknown,
}

impl ExercisesImpacted {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "yes" => Some(Self::Yes),
            "no" => Some(Self::No),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Surface {
    pub id: String,
    pub role: SurfaceRole,
    pub reach: SurfaceReach,
    pub runtime: SurfaceRuntime,
    pub boundaries: Vec<Boundary>,
    pub behavior_change: BehaviorChange,
    pub coverage: Coverage,
    pub environment_sensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exercises: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactRevision {
    pub id: String,
    pub baseline: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_tree_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactUnknown {
    pub description: String,
    pub surfaces: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactAnalysis {
    pub method: AnalysisMethod,
    pub completeness: AnalysisCompleteness,
    pub uncertainty: AnalysisUncertainty,
    pub unknowns: Vec<ImpactUnknown>,
    pub omitted_surface_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeImpact {
    pub schema_version: String,
    pub revision: ImpactRevision,
    pub surfaces: Vec<Surface>,
    pub analysis: ImpactAnalysis,
    pub reversibility: Reversibility,
    pub causal_witness: CausalWitness,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssuranceClaim {
    pub id: String,
    pub statement: String,
    pub kind: ClaimKind,
    pub criticality: ClaimCriticality,
    pub scope: ClaimScope,
    pub surfaces: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofSignal {
    pub id: String,
    pub revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_tree_digest: Option<String>,
    pub signal: SignalName,
    pub surfaces: Vec<String>,
    pub exercises_impacted_surfaces: ExercisesImpacted,
    pub attribution: Vec<AttributionBasis>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceKindSpec {
    pub id: String,
    pub title: String,
    pub description: String,
    pub weight: EvidenceWeight,
    pub binding: EvidenceBinding,
    pub subjects: Vec<EvidenceSubject>,
    pub verification: EvidenceVerification,
    pub semantics_version: u32,
}

/// Port of `subjectOfRole` (`src/proof-planner/model.ts:215`).
pub const fn subject_of_role(role: SurfaceRole) -> EvidenceSubject {
    match role {
        SurfaceRole::Product | SurfaceRole::ExecutionContext => EvidenceSubject::Product,
        SurfaceRole::Evaluation => EvidenceSubject::Evaluation,
        SurfaceRole::Test | SurfaceRole::ProofInfrastructure => {
            EvidenceSubject::ProofInfrastructure
        }
        SurfaceRole::Documentation => EvidenceSubject::Documentation,
    }
}

/// Port of `levelIndex` (`src/proof-planner/model.ts:230`).
pub const fn level_index(level: AssuranceLevel) -> usize {
    match level {
        AssuranceLevel::P0 => 0,
        AssuranceLevel::P1 => 1,
        AssuranceLevel::P2 => 2,
        AssuranceLevel::P3 => 3,
        AssuranceLevel::P4 => 4,
        AssuranceLevel::P5 => 5,
    }
}

/// Port of `levelAt` (`src/proof-planner/model.ts:234`).
pub const fn level_at(index: isize) -> AssuranceLevel {
    match index {
        ..=0 => AssuranceLevel::P0,
        1 => AssuranceLevel::P1,
        2 => AssuranceLevel::P2,
        3 => AssuranceLevel::P3,
        4 => AssuranceLevel::P4,
        _ => AssuranceLevel::P5,
    }
}

/// Ordinal (UTF-16 code unit) comparison; never locale-dependent (`src/proof-planner/model.ts:240`).
pub fn compare_ordinal(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

/// Numeric `-1 | 0 | 1` form of `compareOrdinal`.
pub fn compare_ordinal_num(left: &str, right: &str) -> i32 {
    match compare_ordinal(left, right) {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

/// Port of `sortedUnique` (`src/proof-planner/model.ts:246`).
pub fn sorted_unique<I, S>(values: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut set = IndexSet::new();
    for val in values {
        set.insert(val.into());
    }
    let mut out: Vec<String> = set.into_iter().collect();
    out.sort_by(|a, b| compare_ordinal(a, b));
    out
}

/// Deduplicate and sort any Copy enum by its string representation in UTF-16 ordinal order.
pub fn sorted_unique_by_str<T, I, F>(values: I, to_str: F) -> Vec<T>
where
    T: Copy + Eq + std::hash::Hash,
    I: IntoIterator<Item = T>,
    F: Fn(T) -> &'static str,
{
    let mut set = IndexSet::new();
    for val in values {
        set.insert(val);
    }
    let mut out: Vec<T> = set.into_iter().collect();
    out.sort_by(|a, b| compare_ordinal(to_str(*a), to_str(*b)));
    out
}

// ---- Strict Zod-equivalent validators -------------------------------------------------------

pub(crate) fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn is_valid_identifier(s: &str) -> bool {
    let Some((&first, rest)) = s.as_bytes().split_first() else {
        return false;
    };
    s.len() <= 160
        && first.is_ascii_alphanumeric()
        && rest.iter().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'-')
        })
}

pub(crate) fn is_valid_text(s: &str) -> bool {
    let count = s.chars().count();
    (1..=1_024).contains(&count)
}

pub(crate) fn is_valid_revision_id(s: &str) -> bool {
    is_lower_hex(s, 40)
        || is_lower_hex(s, 64)
        || s.strip_prefix("sha256:")
            .is_some_and(|rest| is_lower_hex(rest, 64))
}

pub(crate) fn is_valid_content_digest(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|rest| is_lower_hex(rest, 64))
        || s.strip_prefix("git:")
            .is_some_and(|rest| is_lower_hex(rest, 40) || is_lower_hex(rest, 64))
}

pub(crate) fn is_valid_evidence_kind_id(s: &str) -> bool {
    let Some((&first, rest)) = s.as_bytes().split_first() else {
        return false;
    };
    s.len() <= 96
        && first.is_ascii_uppercase()
        && rest
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

pub(crate) fn parse_js_safe_int(value: &Value) -> Option<i64> {
    const MAX_SAFE: i64 = 9_007_199_254_740_991;
    const MIN_SAFE: i64 = -MAX_SAFE;
    if let Some(n) = value.as_i64() {
        return (MIN_SAFE..=MAX_SAFE).contains(&n).then_some(n);
    }
    if let Some(n) = value.as_u64() {
        return (n <= MAX_SAFE as u64).then_some(n as i64);
    }
    if let Some(f) = value.as_f64()
        && f.is_finite()
        && f.fract() == 0.0
        && (MIN_SAFE as f64..=MAX_SAFE as f64).contains(&f)
    {
        return Some(if f == 0.0 { 0 } else { f as i64 });
    }
    None
}

pub(crate) fn expect_strict_object<'a>(
    value: &'a Value,
    allowed: &[&str],
    ctx: &str,
) -> Result<&'a Map<String, Value>, String> {
    let map = value
        .as_object()
        .ok_or_else(|| format!("{ctx}: expected object"))?;
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{ctx}: unrecognized key `{key}`"));
        }
    }
    Ok(map)
}

pub(crate) fn require_field<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<&'a Value, String> {
    map.get(key)
        .ok_or_else(|| format!("{ctx}.{key}: required field missing"))
}

pub(crate) fn require_string<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<&'a str, String> {
    require_field(map, key, ctx)?
        .as_str()
        .ok_or_else(|| format!("{ctx}.{key}: expected string"))
}

pub(crate) fn require_array<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    min: usize,
    max: usize,
    ctx: &str,
) -> Result<&'a Vec<Value>, String> {
    let arr = require_field(map, key, ctx)?
        .as_array()
        .ok_or_else(|| format!("{ctx}.{key}: expected array"))?;
    if arr.len() < min || arr.len() > max {
        return Err(format!(
            "{ctx}.{key}: array length {} outside [{min}, {max}]",
            arr.len()
        ));
    }
    Ok(arr)
}

pub(crate) fn parse_identifier_value(value: &Value, ctx: &str) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{ctx}: expected string"))?;
    if !is_valid_identifier(s) {
        return Err(format!("{ctx}: invalid identifier `{s}`"));
    }
    Ok(s.to_string())
}

pub(crate) fn parse_text_value(value: &Value, ctx: &str) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{ctx}: expected string"))?;
    if !is_valid_text(s) {
        return Err(format!("{ctx}: text length outside [1, 1024]"));
    }
    Ok(s.to_string())
}

pub(crate) fn parse_revision_id_value(value: &Value, ctx: &str) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{ctx}: expected string"))?;
    if !is_valid_revision_id(s) {
        return Err(format!("{ctx}: invalid revision id `{s}`"));
    }
    Ok(s.to_string())
}

pub(crate) fn parse_content_digest_value(value: &Value, ctx: &str) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{ctx}: expected string"))?;
    if !is_valid_content_digest(s) {
        return Err(format!("{ctx}: invalid content digest `{s}`"));
    }
    Ok(s.to_string())
}

pub(crate) fn parse_evidence_kind_id_value(value: &Value, ctx: &str) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{ctx}: expected string"))?;
    if !is_valid_evidence_kind_id(s) {
        return Err(format!("{ctx}: invalid evidence kind id `{s}`"));
    }
    Ok(s.to_string())
}

pub(crate) fn parse_surface_value(value: &Value, ctx: &str) -> Result<Surface, String> {
    let map = expect_strict_object(
        value,
        &[
            "id",
            "role",
            "reach",
            "runtime",
            "boundaries",
            "behaviorChange",
            "coverage",
            "environmentSensitive",
            "contentDigest",
            "exercises",
        ],
        ctx,
    )?;
    let id = parse_identifier_value(require_field(map, "id", ctx)?, &format!("{ctx}.id"))?;
    let role_s = require_string(map, "role", ctx)?;
    let role = SurfaceRole::parse_str(role_s)
        .ok_or_else(|| format!("{ctx}.role: invalid surface role `{role_s}`"))?;
    let reach_s = require_string(map, "reach", ctx)?;
    let reach = SurfaceReach::parse_str(reach_s)
        .ok_or_else(|| format!("{ctx}.reach: invalid surface reach `{reach_s}`"))?;
    let runtime_s = require_string(map, "runtime", ctx)?;
    let runtime = SurfaceRuntime::parse_str(runtime_s)
        .ok_or_else(|| format!("{ctx}.runtime: invalid surface runtime `{runtime_s}`"))?;
    let boundaries_arr = require_array(map, "boundaries", 0, BOUNDARIES.len(), ctx)?;
    let mut boundaries = Vec::with_capacity(boundaries_arr.len());
    for (idx, item) in boundaries_arr.iter().enumerate() {
        let bs = item
            .as_str()
            .ok_or_else(|| format!("{ctx}.boundaries[{idx}]: expected string"))?;
        let b = Boundary::parse_str(bs)
            .ok_or_else(|| format!("{ctx}.boundaries[{idx}]: invalid boundary `{bs}`"))?;
        boundaries.push(b);
    }
    let behavior_s = require_string(map, "behaviorChange", ctx)?;
    let behavior_change = BehaviorChange::parse_str(behavior_s)
        .ok_or_else(|| format!("{ctx}.behaviorChange: invalid behaviorChange `{behavior_s}`"))?;
    let coverage_s = require_string(map, "coverage", ctx)?;
    let coverage = Coverage::parse_str(coverage_s)
        .ok_or_else(|| format!("{ctx}.coverage: invalid coverage `{coverage_s}`"))?;
    let environment_sensitive = require_field(map, "environmentSensitive", ctx)?
        .as_bool()
        .ok_or_else(|| format!("{ctx}.environmentSensitive: expected boolean"))?;
    let content_digest = match map.get("contentDigest") {
        None => None,
        Some(v) => Some(parse_content_digest_value(
            v,
            &format!("{ctx}.contentDigest"),
        )?),
    };
    let exercises = match map.get("exercises") {
        None => None,
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| format!("{ctx}.exercises: expected array"))?;
            if arr.len() > 512 {
                return Err(format!("{ctx}.exercises: array length {} > 512", arr.len()));
            }
            let mut ids = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                ids.push(parse_identifier_value(
                    item,
                    &format!("{ctx}.exercises[{idx}]"),
                )?);
            }
            Some(ids)
        }
    };
    Ok(Surface {
        id,
        role,
        reach,
        runtime,
        boundaries,
        behavior_change,
        coverage,
        environment_sensitive,
        content_digest,
        exercises,
    })
}

pub(crate) fn parse_change_impact_value(value: &Value) -> Result<ChangeImpact, String> {
    let map = expect_strict_object(
        value,
        &[
            "schemaVersion",
            "revision",
            "surfaces",
            "analysis",
            "reversibility",
            "causalWitness",
        ],
        "impact",
    )?;
    let sv = require_string(map, "schemaVersion", "impact")?;
    if sv != PROOF_PLANNER_SCHEMA_VERSION {
        return Err(format!(
            "impact.schemaVersion: expected `{PROOF_PLANNER_SCHEMA_VERSION}`, got `{sv}`"
        ));
    }
    let rev_map = expect_strict_object(
        require_field(map, "revision", "impact")?,
        &["id", "baseline", "runtimeTreeDigest"],
        "impact.revision",
    )?;
    let rev_id = parse_revision_id_value(
        require_field(rev_map, "id", "impact.revision")?,
        "impact.revision.id",
    )?;
    let baseline = parse_revision_id_value(
        require_field(rev_map, "baseline", "impact.revision")?,
        "impact.revision.baseline",
    )?;
    let runtime_tree_digest = match rev_map.get("runtimeTreeDigest") {
        None => None,
        Some(v) => Some(parse_content_digest_value(
            v,
            "impact.revision.runtimeTreeDigest",
        )?),
    };
    let surfaces_arr = require_array(map, "surfaces", 1, 512, "impact")?;
    let mut surfaces = Vec::with_capacity(surfaces_arr.len());
    for (idx, item) in surfaces_arr.iter().enumerate() {
        surfaces.push(parse_surface_value(
            item,
            &format!("impact.surfaces[{idx}]"),
        )?);
    }
    let analysis_map = expect_strict_object(
        require_field(map, "analysis", "impact")?,
        &[
            "method",
            "completeness",
            "uncertainty",
            "unknowns",
            "omittedSurfaceCount",
        ],
        "impact.analysis",
    )?;
    let method_s = require_string(analysis_map, "method", "impact.analysis")?;
    let method = AnalysisMethod::parse_str(method_s)
        .ok_or_else(|| format!("impact.analysis.method: invalid method `{method_s}`"))?;
    let comp_s = require_string(analysis_map, "completeness", "impact.analysis")?;
    let completeness = AnalysisCompleteness::parse_str(comp_s)
        .ok_or_else(|| format!("impact.analysis.completeness: invalid `{comp_s}`"))?;
    let unc_s = require_string(analysis_map, "uncertainty", "impact.analysis")?;
    let uncertainty = AnalysisUncertainty::parse_str(unc_s)
        .ok_or_else(|| format!("impact.analysis.uncertainty: invalid `{unc_s}`"))?;
    let unknowns_arr = require_array(analysis_map, "unknowns", 0, 64, "impact.analysis")?;
    let mut unknowns = Vec::with_capacity(unknowns_arr.len());
    for (idx, item) in unknowns_arr.iter().enumerate() {
        let uctx = format!("impact.analysis.unknowns[{idx}]");
        let umap = expect_strict_object(item, &["description", "surfaces"], &uctx)?;
        let description = parse_text_value(
            require_field(umap, "description", &uctx)?,
            &format!("{uctx}.description"),
        )?;
        let usurf = require_array(umap, "surfaces", 0, 64, &uctx)?;
        let mut s_ids = Vec::with_capacity(usurf.len());
        for (sidx, sitem) in usurf.iter().enumerate() {
            s_ids.push(parse_identifier_value(
                sitem,
                &format!("{uctx}.surfaces[{sidx}]"),
            )?);
        }
        unknowns.push(ImpactUnknown {
            description,
            surfaces: s_ids,
        });
    }
    let omitted_val = require_field(analysis_map, "omittedSurfaceCount", "impact.analysis")?;
    let omitted_int = parse_js_safe_int(omitted_val)
        .ok_or_else(|| "impact.analysis.omittedSurfaceCount: expected safe integer".to_string())?;
    if !(0..=1_000_000).contains(&omitted_int) {
        return Err(format!(
            "impact.analysis.omittedSurfaceCount: {omitted_int} outside [0, 1000000]"
        ));
    }
    let rev_s = require_string(map, "reversibility", "impact")?;
    let reversibility = Reversibility::parse_str(rev_s)
        .ok_or_else(|| format!("impact.reversibility: invalid `{rev_s}`"))?;
    let cw_s = require_string(map, "causalWitness", "impact")?;
    let causal_witness = CausalWitness::parse_str(cw_s)
        .ok_or_else(|| format!("impact.causalWitness: invalid `{cw_s}`"))?;
    Ok(ChangeImpact {
        schema_version: sv.to_string(),
        revision: ImpactRevision {
            id: rev_id,
            baseline,
            runtime_tree_digest,
        },
        surfaces,
        analysis: ImpactAnalysis {
            method,
            completeness,
            uncertainty,
            unknowns,
            omitted_surface_count: omitted_int as u32,
        },
        reversibility,
        causal_witness,
    })
}

pub(crate) fn parse_assurance_claim_value(
    value: &Value,
    ctx: &str,
) -> Result<AssuranceClaim, String> {
    let map = expect_strict_object(
        value,
        &[
            "id",
            "statement",
            "kind",
            "criticality",
            "scope",
            "surfaces",
        ],
        ctx,
    )?;
    let id = parse_identifier_value(require_field(map, "id", ctx)?, &format!("{ctx}.id"))?;
    let statement = parse_text_value(
        require_field(map, "statement", ctx)?,
        &format!("{ctx}.statement"),
    )?;
    let kind_s = require_string(map, "kind", ctx)?;
    let kind = ClaimKind::parse_str(kind_s)
        .ok_or_else(|| format!("{ctx}.kind: invalid claim kind `{kind_s}`"))?;
    let crit_s = require_string(map, "criticality", ctx)?;
    let criticality = ClaimCriticality::parse_str(crit_s)
        .ok_or_else(|| format!("{ctx}.criticality: invalid criticality `{crit_s}`"))?;
    let scope_s = require_string(map, "scope", ctx)?;
    let scope = ClaimScope::parse_str(scope_s)
        .ok_or_else(|| format!("{ctx}.scope: invalid scope `{scope_s}`"))?;
    let surfaces_arr = require_array(map, "surfaces", 1, 512, ctx)?;
    let mut surfaces = Vec::with_capacity(surfaces_arr.len());
    for (idx, item) in surfaces_arr.iter().enumerate() {
        surfaces.push(parse_identifier_value(
            item,
            &format!("{ctx}.surfaces[{idx}]"),
        )?);
    }
    Ok(AssuranceClaim {
        id,
        statement,
        kind,
        criticality,
        scope,
        surfaces,
    })
}

pub(crate) fn parse_proof_signal_value(value: &Value, ctx: &str) -> Result<ProofSignal, String> {
    let map = expect_strict_object(
        value,
        &[
            "id",
            "revision",
            "baseline",
            "runtimeTreeDigest",
            "signal",
            "surfaces",
            "exercisesImpactedSurfaces",
            "attribution",
            "detail",
        ],
        ctx,
    )?;
    let id = parse_identifier_value(require_field(map, "id", ctx)?, &format!("{ctx}.id"))?;
    let revision = parse_revision_id_value(
        require_field(map, "revision", ctx)?,
        &format!("{ctx}.revision"),
    )?;
    let baseline = match map.get("baseline") {
        None => None,
        Some(v) => Some(parse_revision_id_value(v, &format!("{ctx}.baseline"))?),
    };
    let runtime_tree_digest = match map.get("runtimeTreeDigest") {
        None => None,
        Some(v) => Some(parse_content_digest_value(
            v,
            &format!("{ctx}.runtimeTreeDigest"),
        )?),
    };
    let sig_s = require_string(map, "signal", ctx)?;
    let signal = SignalName::parse_str(sig_s)
        .ok_or_else(|| format!("{ctx}.signal: invalid signal `{sig_s}`"))?;
    let surfaces_arr = require_array(map, "surfaces", 0, 512, ctx)?;
    let mut surfaces = Vec::with_capacity(surfaces_arr.len());
    for (idx, item) in surfaces_arr.iter().enumerate() {
        surfaces.push(parse_identifier_value(
            item,
            &format!("{ctx}.surfaces[{idx}]"),
        )?);
    }
    let ex_s = require_string(map, "exercisesImpactedSurfaces", ctx)?;
    let exercises_impacted_surfaces = ExercisesImpacted::parse_str(ex_s)
        .ok_or_else(|| format!("{ctx}.exercisesImpactedSurfaces: invalid `{ex_s}`"))?;
    let attr_arr = require_array(map, "attribution", 0, ATTRIBUTION_BASES.len(), ctx)?;
    let mut attribution = Vec::with_capacity(attr_arr.len());
    for (idx, item) in attr_arr.iter().enumerate() {
        let as_str = item
            .as_str()
            .ok_or_else(|| format!("{ctx}.attribution[{idx}]: expected string"))?;
        let basis = AttributionBasis::parse_str(as_str)
            .ok_or_else(|| format!("{ctx}.attribution[{idx}]: invalid basis `{as_str}`"))?;
        attribution.push(basis);
    }
    let detail = parse_text_value(require_field(map, "detail", ctx)?, &format!("{ctx}.detail"))?;
    Ok(ProofSignal {
        id,
        revision,
        baseline,
        runtime_tree_digest,
        signal,
        surfaces,
        exercises_impacted_surfaces,
        attribution,
        detail,
    })
}

pub(crate) fn parse_evidence_kind_spec_value(
    value: &Value,
    ctx: &str,
) -> Result<EvidenceKindSpec, String> {
    let map = expect_strict_object(
        value,
        &[
            "id",
            "title",
            "description",
            "weight",
            "binding",
            "subjects",
            "verification",
            "semanticsVersion",
        ],
        ctx,
    )?;
    let id = parse_evidence_kind_id_value(require_field(map, "id", ctx)?, &format!("{ctx}.id"))?;
    let title = parse_text_value(require_field(map, "title", ctx)?, &format!("{ctx}.title"))?;
    let description = parse_text_value(
        require_field(map, "description", ctx)?,
        &format!("{ctx}.description"),
    )?;
    let weight_s = require_string(map, "weight", ctx)?;
    let weight = EvidenceWeight::parse_str(weight_s)
        .ok_or_else(|| format!("{ctx}.weight: invalid weight `{weight_s}`"))?;
    let binding_s = require_string(map, "binding", ctx)?;
    let binding = EvidenceBinding::parse_str(binding_s)
        .ok_or_else(|| format!("{ctx}.binding: invalid binding `{binding_s}`"))?;
    let subjects_arr = require_array(map, "subjects", 1, EVIDENCE_SUBJECTS.len(), ctx)?;
    let mut subjects = Vec::with_capacity(subjects_arr.len());
    for (idx, item) in subjects_arr.iter().enumerate() {
        let ss = item
            .as_str()
            .ok_or_else(|| format!("{ctx}.subjects[{idx}]: expected string"))?;
        let subj = EvidenceSubject::parse_str(ss)
            .ok_or_else(|| format!("{ctx}.subjects[{idx}]: invalid subject `{ss}`"))?;
        subjects.push(subj);
    }
    let ver_s = require_string(map, "verification", ctx)?;
    let verification = EvidenceVerification::parse_str(ver_s)
        .ok_or_else(|| format!("{ctx}.verification: invalid verification `{ver_s}`"))?;
    let sv_val = require_field(map, "semanticsVersion", ctx)?;
    let sv_int = parse_js_safe_int(sv_val)
        .ok_or_else(|| format!("{ctx}.semanticsVersion: expected safe integer"))?;
    if !(1..=1_000).contains(&sv_int) {
        return Err(format!(
            "{ctx}.semanticsVersion: {sv_int} outside [1, 1000]"
        ));
    }
    Ok(EvidenceKindSpec {
        id,
        title,
        description,
        weight,
        binding,
        subjects,
        verification,
        semantics_version: sv_int as u32,
    })
}
