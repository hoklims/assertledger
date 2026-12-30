//! Core deterministic proof planner: normalization, fact derivation, impact bound,
//! claim and signal analysis, evidence accumulation, worst-case partitioning,
//! escalation precomputation, and residual uncertainty.
//!
//! Port of `src/proof-planner/plan.ts`.

use crate::canonical::sha256_canonical_serializable;
use crate::model::{
    AnalysisCompleteness, AnalysisMethod, AnalysisUncertainty, AssuranceClaim, AssuranceLevel,
    AttributionBasis, BOUNDARIES, BehaviorChange, Boundary, CausalWitness, ChangeImpact,
    ClaimCriticality, ClaimKind, ClaimScope, Coverage, EVIDENCE_SUBJECTS, EvidenceBinding,
    EvidenceKindSpec, EvidenceSubject, EvidenceVerification, EvidenceWeight, ExercisesImpacted,
    INFRASTRUCTURE_SIGNALS, ImpactAnalysis, ImpactRevision, ImpactUnknown, PRODUCT_SIGNALS,
    PROOF_PLANNER_SCHEMA_VERSION, ProductSignal, ProofPlannerError, ProofSignal, Reversibility,
    SignalName, Surface, SurfaceReach, SurfaceRole, SurfaceRuntime, compare_ordinal, level_at,
    level_index, parse_assurance_claim_value, parse_change_impact_value, parse_proof_signal_value,
    sorted_unique, sorted_unique_by_str, subject_of_role,
};
use crate::policy::{
    AssurancePolicy, assurance_policy_digest, default_assurance_policy,
    evidence_kind_semantic_digest, parse_assurance_policy_value,
};
use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImpactBound {
    NoProductRuntime,
    BoundedConfident,
    BoundedUncertain,
    Unbounded,
}

impl ImpactBound {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoProductRuntime => "no-product-runtime",
            Self::BoundedConfident => "bounded-confident",
            Self::BoundedUncertain => "bounded-uncertain",
            Self::Unbounded => "unbounded",
        }
    }
}

impl fmt::Display for ImpactBound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PlanStatus {
    Prove,
    Hold,
    Blocked,
}

impl PlanStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prove => "PROVE",
            Self::Hold => "HOLD",
            Self::Blocked => "BLOCKED",
        }
    }
}

impl fmt::Display for PlanStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignalClassificationName {
    Product,
    ProofInfrastructure,
    Unattributed,
    PreExisting,
    Absorbed,
    OtherRevision,
}

impl SignalClassificationName {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Product => "product",
            Self::ProofInfrastructure => "proof-infrastructure",
            Self::Unattributed => "unattributed",
            Self::PreExisting => "pre-existing",
            Self::Absorbed => "absorbed",
            Self::OtherRevision => "other-revision",
        }
    }

    const fn escalation_label(self) -> &'static str {
        match self {
            Self::Product => "Evidence about the product",
            Self::ProofInfrastructure => "Evidence about the proof infrastructure",
            Self::Unattributed => "Unattributed failure",
            Self::PreExisting => "Attributed to the baseline",
            Self::Absorbed => "Absorbed by the declared impact",
            Self::OtherRevision => "Observed on another revision",
        }
    }
}

impl fmt::Display for SignalClassificationName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannerFact {
    pub id: String,
    pub subject: EvidenceSubject,
    pub surfaces: Vec<String>,
    pub refs: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceRequirement {
    pub kind: String,
    pub title: String,
    pub weight: EvidenceWeight,
    pub binding: EvidenceBinding,
    pub verification: EvidenceVerification,
    pub subjects: Vec<EvidenceSubject>,
    pub semantic_digest: String,
    pub surfaces: Vec<String>,
    pub because: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TriggerEffect {
    Require,
    Recommend,
}

impl TriggerEffect {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Require => "require",
            Self::Recommend => "recommend",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationTrigger {
    pub fact: String,
    pub effect: TriggerEffect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationBaselineSubject {
    pub subject: EvidenceSubject,
    pub level: Option<AssuranceLevel>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationBaseline {
    pub level: AssuranceLevel,
    pub subjects: Vec<ActivationBaselineSubject>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationCondition {
    pub triggers: Vec<ActivationTrigger>,
    pub baselines: Vec<ActivationBaseline>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvaluatedAgainst {
    ActualChange,
    WorstCase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotRequiredEvidence {
    pub requirement: EvidenceRequirement,
    pub rationale: String,
    pub activation: ActivationCondition,
    pub evaluated_against: EvaluatedAgainst,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UndeterminedEvidence {
    pub requirement: EvidenceRequirement,
    pub rationale: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EscalationVariant {
    Product,
    InfrastructureAttributed,
    InfrastructureUnattributed,
}

impl EscalationVariant {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Product => "product",
            Self::InfrastructureAttributed => "infrastructure-attributed",
            Self::InfrastructureUnattributed => "infrastructure-unattributed",
        }
    }
}

impl fmt::Display for EscalationVariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EscalationCondition {
    pub signal: SignalName,
    pub variant: EscalationVariant,
    pub classification: SignalClassificationName,
    pub resulting_level: AssuranceLevel,
    pub resulting_status: PlanStatus,
    pub adds_required: Vec<String>,
    pub rationale: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlannerDecisionStep {
    Impact,
    Claim,
    Signal,
    Floor,
    Raise,
    Level,
    Status,
}

impl PlannerDecisionStep {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Impact => "impact",
            Self::Claim => "claim",
            Self::Signal => "signal",
            Self::Floor => "floor",
            Self::Raise => "raise",
            Self::Level => "level",
            Self::Status => "status",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannerDecision {
    pub step: PlannerDecisionStep,
    pub subject: Option<EvidenceSubject>,
    pub fact: Option<String>,
    pub level: Option<AssuranceLevel>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Uncertainty {
    pub id: String,
    pub statement: String,
    pub mitigated_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignalClassification {
    pub id: String,
    pub revision: String,
    pub signal: SignalName,
    pub classification: SignalClassificationName,
    pub exercises: ExercisesImpacted,
    pub basis: Vec<AttributionBasis>,
    pub surfaces: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanSurface {
    pub id: String,
    pub role: SurfaceRole,
    pub reach: SurfaceReach,
    pub content_digest: Option<String>,
    pub exercises: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectLevel {
    pub subject: EvidenceSubject,
    pub level: AssuranceLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanSubject {
    pub revision: String,
    pub baseline: String,
    pub runtime_tree_digest: Option<String>,
    pub surfaces: Vec<PlanSurface>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimNote {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanPolicySummary {
    pub id: String,
    pub version: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssurancePlan {
    pub schema_version: String,
    pub status: PlanStatus,
    pub level: AssuranceLevel,
    pub level_by_subject: Vec<SubjectLevel>,
    pub impact_bound: ImpactBound,
    pub subject: PlanSubject,
    pub required_evidence: Vec<EvidenceRequirement>,
    pub recommended_evidence: Vec<EvidenceRequirement>,
    pub explicitly_not_required: Vec<NotRequiredEvidence>,
    pub undetermined_evidence: Vec<UndeterminedEvidence>,
    pub escalations: Vec<EscalationCondition>,
    pub rationale: Vec<PlannerDecision>,
    pub facts: Vec<PlannerFact>,
    pub signals: Vec<SignalClassification>,
    pub unaffected_claims: Vec<ClaimNote>,
    pub residual_uncertainty: Vec<Uncertainty>,
    pub policy: PlanPolicySummary,
    pub input_digest: String,
    pub plan_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanAssuranceInput {
    pub impact: ChangeImpact,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<Vec<AssuranceClaim>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signals: Option<Vec<ProofSignal>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<AssurancePolicy>,
}

#[derive(Clone)]
struct NormalizedInput {
    impact: ChangeImpact,
    claims: Vec<AssuranceClaim>,
    signals: Vec<ProofSignal>,
    policy: AssurancePolicy,
    policy_digest: String,
}

struct Accumulator {
    surfaces: IndexSet<String>,
    because: IndexSet<String>,
}

impl Accumulator {
    fn new() -> Self {
        Self {
            surfaces: IndexSet::new(),
            because: IndexSet::new(),
        }
    }
}

struct CoreResult {
    status: PlanStatus,
    level: AssuranceLevel,
    level_by_subject: IndexMap<EvidenceSubject, usize>,
    bound: ImpactBound,
    bound_reasons: Vec<String>,
    facts: Vec<PlannerFact>,
    fact_ids: IndexSet<String>,
    signals: Vec<SignalClassification>,
    unaffected_claims: Vec<ClaimNote>,
    claims_outside_impact: Vec<String>,
    required: IndexMap<String, Accumulator>,
    recommended: IndexMap<String, Accumulator>,
    rationale: Vec<PlannerDecision>,
}

const HYPOTHETICAL_PREFIX: &str = "hypothetical.";

const fn is_product_runtime_role(role: SurfaceRole) -> bool {
    matches!(
        role,
        SurfaceRole::Product | SurfaceRole::ExecutionContext | SurfaceRole::Evaluation
    )
}

const fn is_evaluation_boundary(boundary: Boundary) -> bool {
    matches!(boundary, Boundary::Benchmark | Boundary::Holdout)
}

const fn is_sensitive_boundary(boundary: Boundary) -> bool {
    matches!(
        boundary,
        Boundary::Security | Boundary::Admission | Boundary::Decision
    )
}

const fn is_pre_existing_capable(signal: ProductSignal) -> bool {
    matches!(
        signal,
        ProductSignal::UnexpectedBehavior
            | ProductSignal::CorpusDivergence
            | ProductSignal::Regression
    )
}

const fn signal_fact(signal: ProductSignal) -> &'static str {
    match signal {
        ProductSignal::UnexpectedBehavior => "observed:unexpected-behavior",
        ProductSignal::UnplannedImpact => "observed:unplanned-impact",
        ProductSignal::UnknownDependency => "observed:unknown-dependency",
        ProductSignal::LiveRuntimeTouched => "observed:live-runtime",
        ProductSignal::CorpusDivergence => "observed:corpus-divergence",
        ProductSignal::WitnessNotCausal => "observed:witness-not-causal",
        ProductSignal::Regression => "observed:regression",
    }
}

/// Port of `isUnresolvedSignal` (`src/proof-planner/plan.ts:845`).
pub fn is_unresolved_signal(classification: &SignalClassification) -> bool {
    classification.classification == SignalClassificationName::Product
        || (classification.classification == SignalClassificationName::Unattributed
            && classification.exercises != ExercisesImpacted::No)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InputDigestProjection<'a> {
    impact: &'a ChangeImpact,
    claims: &'a [AssuranceClaim],
    signals: &'a [ProofSignal],
    policy_digest: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AssurancePlanBody {
    schema_version: String,
    status: PlanStatus,
    level: AssuranceLevel,
    level_by_subject: Vec<SubjectLevel>,
    impact_bound: ImpactBound,
    subject: PlanSubject,
    required_evidence: Vec<EvidenceRequirement>,
    recommended_evidence: Vec<EvidenceRequirement>,
    explicitly_not_required: Vec<NotRequiredEvidence>,
    undetermined_evidence: Vec<UndeterminedEvidence>,
    escalations: Vec<EscalationCondition>,
    rationale: Vec<PlannerDecision>,
    facts: Vec<PlannerFact>,
    signals: Vec<SignalClassification>,
    unaffected_claims: Vec<ClaimNote>,
    residual_uncertainty: Vec<Uncertainty>,
    policy: PlanPolicySummary,
    input_digest: String,
}

/// Port of `planAssurance` (`src/proof-planner/plan.ts:235`) accepting typed Rust input.
pub fn plan_assurance(input: &PlanAssuranceInput) -> Result<AssurancePlan, ProofPlannerError> {
    let value = serde_json::to_value(input).map_err(|err| {
        ProofPlannerError::with_detail("PROOF_PLANNER_INPUT_INVALID", err.to_string())
    })?;
    plan_assurance_value(&value)
}

/// Port of `planAssurance` (`src/proof-planner/plan.ts:235`) accepting raw JSON `Value`.
pub fn plan_assurance_value(input: &Value) -> Result<AssurancePlan, ProofPlannerError> {
    let normalized = normalize_input_value(input)?;
    let core = plan_core(&normalized);
    let catalog = &normalized.policy.evidence;

    let required = materialize(&core.required, catalog)?;
    let mut recommended = materialize(&core.recommended, catalog)?;
    let partition = partition_catalog(&normalized, &core)?;
    let escalations = compute_escalations(&normalized, &core);
    let residual_uncertainty = compute_uncertainty(&normalized, &core, &partition.not_required);

    recommended.extend(materialize(&partition.worst_case_recommended, catalog)?);
    recommended.sort_by(|left, right| compare_ordinal(&left.kind, &right.kind));

    let level_by_subject = EVIDENCE_SUBJECTS
        .iter()
        .copied()
        .filter_map(|subject| {
            core.level_by_subject.get(&subject).map(|idx| SubjectLevel {
                subject,
                level: level_at(*idx as isize),
            })
        })
        .collect();

    let subject = PlanSubject {
        revision: normalized.impact.revision.id.clone(),
        baseline: normalized.impact.revision.baseline.clone(),
        runtime_tree_digest: normalized.impact.revision.runtime_tree_digest.clone(),
        surfaces: normalized
            .impact
            .surfaces
            .iter()
            .map(|surface| PlanSurface {
                id: surface.id.clone(),
                role: surface.role,
                reach: surface.reach,
                content_digest: surface.content_digest.clone(),
                exercises: surface.exercises.clone(),
            })
            .collect(),
    };

    let policy = PlanPolicySummary {
        id: normalized.policy.id.clone(),
        version: normalized.policy.version.clone(),
        digest: normalized.policy_digest.clone(),
    };

    let input_digest = sha256_canonical_serializable(&InputDigestProjection {
        impact: &normalized.impact,
        claims: &normalized.claims,
        signals: &normalized.signals,
        policy_digest: &normalized.policy_digest,
    })
    .map_err(|detail| {
        ProofPlannerError::with_detail("PROOF_PLANNER_INTERNAL_DIGEST_ERROR", detail)
    })?;

    let body = AssurancePlanBody {
        schema_version: PROOF_PLANNER_SCHEMA_VERSION.to_string(),
        status: core.status,
        level: core.level,
        level_by_subject,
        impact_bound: core.bound,
        subject,
        required_evidence: required,
        recommended_evidence: recommended,
        explicitly_not_required: partition.not_required,
        undetermined_evidence: partition.undetermined,
        escalations,
        rationale: core.rationale,
        facts: core.facts,
        signals: core.signals,
        unaffected_claims: core.unaffected_claims,
        residual_uncertainty,
        policy,
        input_digest,
    };

    let plan_digest = sha256_canonical_serializable(&body).map_err(|detail| {
        ProofPlannerError::with_detail("PROOF_PLANNER_INTERNAL_DIGEST_ERROR", detail)
    })?;

    Ok(AssurancePlan {
        schema_version: body.schema_version,
        status: body.status,
        level: body.level,
        level_by_subject: body.level_by_subject,
        impact_bound: body.impact_bound,
        subject: body.subject,
        required_evidence: body.required_evidence,
        recommended_evidence: body.recommended_evidence,
        explicitly_not_required: body.explicitly_not_required,
        undetermined_evidence: body.undetermined_evidence,
        escalations: body.escalations,
        rationale: body.rationale,
        facts: body.facts,
        signals: body.signals,
        unaffected_claims: body.unaffected_claims,
        residual_uncertainty: body.residual_uncertainty,
        policy: body.policy,
        input_digest: body.input_digest,
        plan_digest,
    })
}

fn parse_optional_input_list<T, F>(
    map: &serde_json::Map<String, Value>,
    field: &str,
    max_len: usize,
    parse_item: F,
) -> Result<Vec<T>, ProofPlannerError>
where
    F: Fn(&Value, &str) -> Result<T, String>,
{
    match map.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| {
                ProofPlannerError::with_detail(
                    "PROOF_PLANNER_INPUT_INVALID",
                    format!("{field}: expected array"),
                )
            })?;
            if arr.len() > max_len {
                return Err(ProofPlannerError::with_detail(
                    "PROOF_PLANNER_INPUT_INVALID",
                    format!("{field}: length {} > {max_len}", arr.len()),
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                out.push(
                    parse_item(item, &format!("{field}[{idx}]")).map_err(|detail| {
                        ProofPlannerError::with_detail("PROOF_PLANNER_INPUT_INVALID", detail)
                    })?,
                );
            }
            Ok(out)
        }
    }
}

fn normalize_change_impact(raw: ChangeImpact) -> Result<ChangeImpact, ProofPlannerError> {
    let mut surfaces: Vec<Surface> = raw
        .surfaces
        .into_iter()
        .map(|surface| Surface {
            id: surface.id,
            role: surface.role,
            reach: surface.reach,
            runtime: surface.runtime,
            boundaries: sorted_unique_by_str(surface.boundaries, Boundary::as_str),
            behavior_change: surface.behavior_change,
            coverage: surface.coverage,
            environment_sensitive: surface.environment_sensitive,
            content_digest: surface.content_digest,
            exercises: surface.exercises.map(sorted_unique),
        })
        .collect();
    surfaces.sort_by(|left, right| compare_ordinal(&left.id, &right.id));

    let mut unknowns: Vec<ImpactUnknown> = raw
        .analysis
        .unknowns
        .into_iter()
        .map(|unknown| ImpactUnknown {
            description: unknown.description,
            surfaces: sorted_unique(unknown.surfaces),
        })
        .collect();
    unknowns.sort_by(|left, right| {
        compare_ordinal(&left.description, &right.description).then_with(|| {
            compare_ordinal(
                &left.surfaces.join("\u{0000}"),
                &right.surfaces.join("\u{0000}"),
            )
        })
    });

    let impact = ChangeImpact {
        schema_version: raw.schema_version,
        revision: ImpactRevision {
            id: raw.revision.id,
            baseline: raw.revision.baseline,
            runtime_tree_digest: raw.revision.runtime_tree_digest,
        },
        surfaces,
        analysis: ImpactAnalysis {
            method: raw.analysis.method,
            completeness: raw.analysis.completeness,
            uncertainty: raw.analysis.uncertainty,
            unknowns,
            omitted_surface_count: raw.analysis.omitted_surface_count,
        },
        reversibility: raw.reversibility,
        causal_witness: raw.causal_witness,
    };
    assert_unique_ids(impact.surfaces.iter().map(|s| s.id.as_str()), "surface")?;
    Ok(impact)
}

fn normalize_input_value(input: &Value) -> Result<NormalizedInput, ProofPlannerError> {
    let map = input.as_object().ok_or_else(|| {
        ProofPlannerError::with_detail("PROOF_PLANNER_INPUT_INVALID", "input: expected object")
    })?;
    let impact_val = map.get("impact").unwrap_or(&Value::Null);
    let raw = parse_change_impact_value(impact_val)
        .map_err(|detail| ProofPlannerError::with_detail("PROOF_PLANNER_INPUT_INVALID", detail))?;

    let claims_raw = parse_optional_input_list(map, "claims", 1_024, parse_assurance_claim_value)?;
    let signals_raw = parse_optional_input_list(map, "signals", 256, parse_proof_signal_value)?;

    let policy = match map.get("policy") {
        None | Some(Value::Null) => default_assurance_policy(),
        Some(v) => parse_assurance_policy_value(v)?,
    };

    let impact = normalize_change_impact(raw)?;

    let mut claims: Vec<AssuranceClaim> = claims_raw
        .into_iter()
        .map(|mut claim| {
            claim.surfaces = sorted_unique(claim.surfaces);
            claim
        })
        .collect();
    claims.sort_by(|left, right| compare_ordinal(&left.id, &right.id));
    assert_unique_ids(claims.iter().map(|c| c.id.as_str()), "claim")?;

    let mut signals: Vec<ProofSignal> = signals_raw
        .into_iter()
        .map(|mut signal| {
            signal.surfaces = sorted_unique(signal.surfaces);
            signal.attribution = sorted_unique_by_str(signal.attribution, AttributionBasis::as_str);
            signal
        })
        .collect();
    signals.sort_by(|left, right| compare_ordinal(&left.id, &right.id));
    assert_unique_ids(signals.iter().map(|s| s.id.as_str()), "signal")?;

    for item in &impact.surfaces {
        assert_not_reserved_id(&item.id, "surface")?;
    }
    for item in &claims {
        assert_not_reserved_id(&item.id, "claim")?;
    }
    for item in &signals {
        assert_not_reserved_id(&item.id, "signal")?;
    }

    let policy_digest = assurance_policy_digest(&policy)?;
    Ok(NormalizedInput {
        impact,
        claims,
        signals,
        policy,
        policy_digest,
    })
}

fn assert_unique_ids<'a>(
    ids: impl IntoIterator<Item = &'a str>,
    label: &str,
) -> Result<(), ProofPlannerError> {
    let mut seen = IndexSet::new();
    for id in ids {
        if !seen.insert(id) {
            return Err(ProofPlannerError::with_detail(
                "PROOF_PLANNER_INPUT_INCONSISTENT",
                format!("duplicate {label} {id}"),
            ));
        }
    }
    Ok(())
}

fn assert_not_reserved_id(id: &str, label: &str) -> Result<(), ProofPlannerError> {
    if id.starts_with(HYPOTHETICAL_PREFIX) {
        return Err(ProofPlannerError::with_detail(
            "PROOF_PLANNER_INPUT_INCONSISTENT",
            format!("{label} id prefix {HYPOTHETICAL_PREFIX} is reserved: {id}"),
        ));
    }
    Ok(())
}

struct FactSet {
    facts: IndexMap<(String, EvidenceSubject), PlannerFact>,
}

impl FactSet {
    fn new() -> Self {
        Self {
            facts: IndexMap::new(),
        }
    }

    fn add<I, R>(
        &mut self,
        id: impl Into<String>,
        subject: EvidenceSubject,
        surfaces: I,
        refs: R,
        detail: impl Into<String>,
    ) where
        I: IntoIterator<Item = String>,
        R: IntoIterator<Item = String>,
    {
        let id = id.into();
        let key = (id.clone(), subject);
        if let Some(existing) = self.facts.get_mut(&key) {
            let mut merged_surfaces = existing.surfaces.clone();
            merged_surfaces.extend(surfaces);
            existing.surfaces = sorted_unique(merged_surfaces);
            let mut merged_refs = existing.refs.clone();
            merged_refs.extend(refs);
            existing.refs = sorted_unique(merged_refs);
            return;
        }
        self.facts.insert(
            key,
            PlannerFact {
                id,
                subject,
                surfaces: sorted_unique(surfaces),
                refs: sorted_unique(refs),
                detail: detail.into(),
            },
        );
    }

    fn has(&self, id: &str) -> bool {
        self.facts.values().any(|fact| fact.id == id)
    }

    fn list(&self) -> Vec<PlannerFact> {
        let mut out: Vec<PlannerFact> = self.facts.values().cloned().collect();
        out.sort_by(|left, right| {
            compare_ordinal(&left.id, &right.id)
                .then_with(|| compare_ordinal(left.subject.as_str(), right.subject.as_str()))
        });
        out
    }
}

fn ids_of(surfaces: &[&Surface]) -> Vec<String> {
    surfaces.iter().map(|surface| surface.id.clone()).collect()
}

fn describe_surfaces(surfaces: &[&Surface], what: &str) -> String {
    format!("{}: {what}", ids_of(surfaces).join(", "))
}

fn add_surface_fact(
    facts: &mut FactSet,
    id: &str,
    subject: EvidenceSubject,
    surfaces: &[&Surface],
    what: &str,
) {
    if !surfaces.is_empty() {
        facts.add(
            id,
            subject,
            ids_of(surfaces),
            Vec::<String>::new(),
            describe_surfaces(surfaces, what),
        );
    }
}

fn derive_product_behavior_facts(product: &[&Surface], impact: &ChangeImpact, facts: &mut FactSet) {
    if !product.is_empty()
        && product
            .iter()
            .all(|surface| surface.behavior_change == BehaviorChange::None)
    {
        add_surface_fact(
            facts,
            "product:refactor",
            EvidenceSubject::Product,
            product,
            "product changed without declared behavior change",
        );
    }
    let behavioral: Vec<&Surface> = product
        .iter()
        .copied()
        .filter(|surface| surface.behavior_change != BehaviorChange::None)
        .collect();
    add_surface_fact(
        facts,
        "product:behavior-change",
        EvidenceSubject::Product,
        &behavioral,
        "product behavior may change",
    );
    let suspected: Vec<&Surface> = product
        .iter()
        .copied()
        .filter(|surface| surface.behavior_change == BehaviorChange::Suspected)
        .collect();
    add_surface_fact(
        facts,
        "product:behavior-suspected",
        EvidenceSubject::Product,
        &suspected,
        "behavior may change without intent",
    );
    let fixes: Vec<&Surface> = product
        .iter()
        .copied()
        .filter(|surface| surface.behavior_change == BehaviorChange::Fix)
        .collect();
    if impact.causal_witness == CausalWitness::Infeasible {
        add_surface_fact(
            facts,
            "witness:infeasible",
            EvidenceSubject::Product,
            &fixes,
            "fix declared without a reproducible witness",
        );
    } else {
        add_surface_fact(
            facts,
            "product:fix",
            EvidenceSubject::Product,
            &fixes,
            "behavioral fix",
        );
    }
    let features: Vec<&Surface> = product
        .iter()
        .copied()
        .filter(|surface| surface.behavior_change == BehaviorChange::Feature)
        .collect();
    add_surface_fact(
        facts,
        "product:new-behavior",
        EvidenceSubject::Product,
        &features,
        "new behavior",
    );

    let missing_coverage: Vec<&Surface> = product
        .iter()
        .copied()
        .filter(|surface| {
            surface.coverage == Coverage::Untested
                || (surface.coverage == Coverage::Unknown
                    && surface.behavior_change != BehaviorChange::None)
        })
        .collect();
    add_surface_fact(
        facts,
        "coverage:missing",
        EvidenceSubject::Product,
        &missing_coverage,
        "no test covers a changed product surface",
    );

    let env_sensitive: Vec<&Surface> = product
        .iter()
        .copied()
        .filter(|surface| {
            surface.environment_sensitive
                && surface.behavior_change != BehaviorChange::None
                && (surface.runtime == SurfaceRuntime::OfflineAnalysis
                    || surface.runtime == SurfaceRuntime::Live)
        })
        .collect();
    add_surface_fact(
        facts,
        "environment:sensitive",
        EvidenceSubject::Product,
        &env_sensitive,
        "environment-sensitive behavior may change",
    );
}

fn derive_boundary_facts(impact: &ChangeImpact, facts: &mut FactSet) {
    for boundary in BOUNDARIES {
        let evaluation_boundary = is_evaluation_boundary(boundary);
        let with_boundary: Vec<&Surface> = impact
            .surfaces
            .iter()
            .filter(|surface| {
                surface.boundaries.contains(&boundary)
                    && (is_product_runtime_role(surface.role)
                        || (is_sensitive_boundary(boundary)
                            && (surface.role == SurfaceRole::ProofInfrastructure
                                || (surface.role == SurfaceRole::Test
                                    && surface.behavior_change != BehaviorChange::None))))
            })
            .collect();
        let by_subject = |facts: &mut FactSet, id: &str, surfaces: &[&Surface], what: &str| {
            for subject in EVIDENCE_SUBJECTS {
                let matching: Vec<&Surface> = surfaces
                    .iter()
                    .copied()
                    .filter(|surface| {
                        let mapped = if evaluation_boundary {
                            EvidenceSubject::Evaluation
                        } else {
                            subject_of_role(surface.role)
                        };
                        mapped == subject
                    })
                    .collect();
                add_surface_fact(facts, id, subject, &matching, what);
            }
        };
        let b_str = boundary.as_str();
        let touched: Vec<&Surface> = with_boundary
            .iter()
            .copied()
            .filter(|surface| surface.reach == SurfaceReach::Direct)
            .collect();
        by_subject(
            facts,
            &format!("boundary:{b_str}:touched"),
            &touched,
            &format!("{b_str} boundary changed"),
        );
        let behavior: Vec<&Surface> = with_boundary
            .iter()
            .copied()
            .filter(|surface| {
                surface.behavior_change != BehaviorChange::None
                    && (surface.reach == SurfaceReach::Direct || !evaluation_boundary)
            })
            .collect();
        by_subject(
            facts,
            &format!("boundary:{b_str}:behavior"),
            &behavior,
            &format!("{b_str} behavior may change"),
        );
        let transitive: Vec<&Surface> = with_boundary
            .iter()
            .copied()
            .filter(|surface| {
                surface.reach == SurfaceReach::Transitive
                    && (surface.behavior_change == BehaviorChange::None || evaluation_boundary)
            })
            .collect();
        by_subject(
            facts,
            &format!("boundary:{b_str}:transitive"),
            &transitive,
            &format!("{b_str} boundary reached transitively"),
        );
    }
}

fn derive_live_and_reversibility_facts(
    impact: &ChangeImpact,
    runtime: &[&Surface],
    direct_runtime: &[&Surface],
    facts: &mut FactSet,
) {
    let live_capable: Vec<&Surface> = impact
        .surfaces
        .iter()
        .filter(|surface| {
            (surface.role == SurfaceRole::Product || surface.role == SurfaceRole::ExecutionContext)
                && surface.runtime == SurfaceRuntime::Live
        })
        .collect();
    let live_touched: Vec<&Surface> = live_capable
        .iter()
        .copied()
        .filter(|surface| surface.reach == SurfaceReach::Direct)
        .collect();
    add_surface_fact(
        facts,
        "runtime:live:touched",
        EvidenceSubject::Product,
        &live_touched,
        "live runtime surface changed",
    );
    let live_behavior: Vec<&Surface> = live_capable
        .iter()
        .copied()
        .filter(|surface| surface.behavior_change != BehaviorChange::None)
        .collect();
    add_surface_fact(
        facts,
        "runtime:live:behavior",
        EvidenceSubject::Product,
        &live_behavior,
        "live runtime behavior may change",
    );

    let reversibility_scope = if !direct_runtime.is_empty() {
        direct_runtime
    } else {
        runtime
    };
    if impact.reversibility == Reversibility::Costly {
        add_surface_fact(
            facts,
            "reversibility:costly",
            EvidenceSubject::Product,
            reversibility_scope,
            "the change is costly to reverse",
        );
    }
    if impact.reversibility == Reversibility::Irreversible {
        add_surface_fact(
            facts,
            "reversibility:irreversible",
            EvidenceSubject::Product,
            reversibility_scope,
            "the change is irreversible",
        );
    }
}

fn derive_surface_facts(impact: &ChangeImpact, facts: &mut FactSet) {
    let direct: Vec<&Surface> = impact
        .surfaces
        .iter()
        .filter(|surface| surface.reach == SurfaceReach::Direct)
        .collect();
    let direct_of = |role: SurfaceRole| -> Vec<&Surface> {
        direct
            .iter()
            .copied()
            .filter(|surface| surface.role == role)
            .collect()
    };

    let runtime: Vec<&Surface> = impact
        .surfaces
        .iter()
        .filter(|surface| is_product_runtime_role(surface.role))
        .collect();
    let direct_runtime: Vec<&Surface> = runtime
        .iter()
        .copied()
        .filter(|surface| surface.reach == SurfaceReach::Direct)
        .collect();
    let direct_runtime_ids: IndexSet<&str> = direct_runtime.iter().map(|s| s.id.as_str()).collect();

    add_surface_fact(
        facts,
        "documentation:changed",
        EvidenceSubject::Documentation,
        &direct_of(SurfaceRole::Documentation),
        "documentation changed",
    );
    let tests_changed: Vec<&Surface> = direct_of(SurfaceRole::Test)
        .into_iter()
        .filter(|surface| {
            !surface.exercises.as_ref().is_some_and(|list| {
                list.iter()
                    .any(|id| direct_runtime_ids.contains(id.as_str()))
            })
        })
        .collect();
    add_surface_fact(
        facts,
        "tests:changed",
        EvidenceSubject::ProofInfrastructure,
        &tests_changed,
        "tests changed that the product evidence does not run",
    );
    let oracle_changed: Vec<&Surface> = direct_of(SurfaceRole::Test)
        .into_iter()
        .filter(|surface| surface.behavior_change != BehaviorChange::None)
        .collect();
    add_surface_fact(
        facts,
        "oracle:changed",
        EvidenceSubject::ProofInfrastructure,
        &oracle_changed,
        "an existing test oracle, budget or selection changed",
    );
    add_surface_fact(
        facts,
        "proof-infrastructure:changed",
        EvidenceSubject::ProofInfrastructure,
        &direct_of(SurfaceRole::ProofInfrastructure),
        "proof infrastructure changed",
    );
    add_surface_fact(
        facts,
        "execution-context:changed",
        EvidenceSubject::Product,
        &direct_of(SurfaceRole::ExecutionContext),
        "execution context (dependencies, build or runtime configuration) changed",
    );
    add_surface_fact(
        facts,
        "evaluation:touched",
        EvidenceSubject::Evaluation,
        &direct_of(SurfaceRole::Evaluation),
        "evaluation surface changed",
    );

    let product = direct_of(SurfaceRole::Product);
    derive_product_behavior_facts(&product, impact, facts);
    derive_boundary_facts(impact, facts);
    derive_live_and_reversibility_facts(impact, &runtime, &direct_runtime, facts);
}

struct SignalOutcome<'a> {
    source: &'a ProofSignal,
    classification: SignalClassification,
    facts: Vec<PlannerFact>,
}

fn observed_same_product(signal: &ProofSignal, impact: &ChangeImpact) -> bool {
    signal.baseline.as_deref() == Some(impact.revision.baseline.as_str())
        && signal.runtime_tree_digest.is_some()
        && signal.runtime_tree_digest == impact.revision.runtime_tree_digest
}

fn other_revision(signal: &ProofSignal, reason: String) -> SignalClassification {
    SignalClassification {
        id: signal.id.clone(),
        revision: signal.revision.clone(),
        signal: signal.signal,
        classification: SignalClassificationName::OtherRevision,
        exercises: signal.exercises_impacted_surfaces,
        basis: Vec::new(),
        surfaces: signal.surfaces.clone(),
        reason,
    }
}

fn observed_fact(
    id: &str,
    subject: EvidenceSubject,
    signal: &ProofSignal,
    detail: String,
) -> PlannerFact {
    PlannerFact {
        id: id.to_string(),
        subject,
        surfaces: signal.surfaces.clone(),
        refs: vec![signal.id.clone()],
        detail,
    }
}

fn classify_product_signal<'a>(
    signal: &'a ProofSignal,
    name: ProductSignal,
    impact: &ChangeImpact,
) -> SignalOutcome<'a> {
    if is_pre_existing_capable(name)
        && signal
            .attribution
            .contains(&AttributionBasis::ReproducesOnBaseline)
    {
        return SignalOutcome {
            source: signal,
            classification: SignalClassification {
                id: signal.id.clone(),
                revision: signal.revision.clone(),
                signal: name.as_signal_name(),
                classification: SignalClassificationName::PreExisting,
                exercises: signal.exercises_impacted_surfaces,
                basis: vec![AttributionBasis::ReproducesOnBaseline],
                surfaces: signal.surfaces.clone(),
                reason:
                    "reproduces on the baseline: a product defect this change did not introduce"
                        .to_string(),
            },
            facts: vec![observed_fact(
                "observed:baseline-reproduction",
                EvidenceSubject::Product,
                signal,
                format!(
                    "{} attributed to the baseline: {}",
                    name.as_str(),
                    signal.detail
                ),
            )],
        };
    }

    let by_id: IndexMap<&str, &Surface> = impact
        .surfaces
        .iter()
        .map(|surface| (surface.id.as_str(), surface))
        .collect();
    let declared: Vec<Option<&&Surface>> = signal
        .surfaces
        .iter()
        .map(|id| by_id.get(id.as_str()))
        .collect();
    let all_declared = !declared.is_empty() && declared.iter().all(|s| s.is_some());

    if name == ProductSignal::UnplannedImpact && all_declared {
        return SignalOutcome {
            source: signal,
            classification: SignalClassification {
                id: signal.id.clone(),
                revision: signal.revision.clone(),
                signal: name.as_signal_name(),
                classification: SignalClassificationName::Absorbed,
                exercises: signal.exercises_impacted_surfaces,
                basis: Vec::new(),
                surfaces: signal.surfaces.clone(),
                reason: "the impact already contains every observed surface".to_string(),
            },
            facts: Vec::new(),
        };
    }

    if name == ProductSignal::LiveRuntimeTouched
        && all_declared
        && declared.iter().all(|opt| {
            opt.is_some_and(|surface| {
                surface.runtime == SurfaceRuntime::Live
                    && (surface.role == SurfaceRole::Product
                        || surface.role == SurfaceRole::ExecutionContext)
            })
        })
    {
        return SignalOutcome {
            source: signal,
            classification: SignalClassification {
                id: signal.id.clone(),
                revision: signal.revision.clone(),
                signal: name.as_signal_name(),
                classification: SignalClassificationName::Absorbed,
                exercises: signal.exercises_impacted_surfaces,
                basis: Vec::new(),
                surfaces: signal.surfaces.clone(),
                reason: "the impact already declares every observed surface as live runtime"
                    .to_string(),
            },
            facts: Vec::new(),
        };
    }

    SignalOutcome {
        source: signal,
        classification: SignalClassification {
            id: signal.id.clone(),
            revision: signal.revision.clone(),
            signal: name.as_signal_name(),
            classification: SignalClassificationName::Product,
            exercises: signal.exercises_impacted_surfaces,
            basis: Vec::new(),
            surfaces: signal.surfaces.clone(),
            reason: "new evidence about the product".to_string(),
        },
        facts: vec![observed_fact(
            signal_fact(name),
            EvidenceSubject::Product,
            signal,
            format!("{} observed: {}", name.as_str(), signal.detail),
        )],
    }
}

fn resolve_infrastructure_exercises(
    signal: &ProofSignal,
    impact: &ChangeImpact,
    bound: ImpactBound,
) -> (ExercisesImpacted, &'static str) {
    let runtime_ids: IndexSet<&str> = impact
        .surfaces
        .iter()
        .filter(|surface| is_product_runtime_role(surface.role))
        .map(|surface| surface.id.as_str())
        .collect();
    let mut exercising_change: IndexSet<&str> = runtime_ids.clone();
    for surface in &impact.surfaces {
        if (surface.role == SurfaceRole::Test || surface.role == SurfaceRole::ProofInfrastructure)
            && match &surface.exercises {
                None => surface.role == SurfaceRole::Test && !runtime_ids.is_empty(),
                Some(list) => list.iter().any(|id| runtime_ids.contains(id.as_str())),
            }
        {
            exercising_change.insert(surface.id.as_str());
        }
    }
    let overlapping = signal
        .surfaces
        .iter()
        .any(|surface| exercising_change.contains(surface.as_str()));
    let trusts_impact = matches!(
        bound,
        ImpactBound::BoundedConfident | ImpactBound::NoProductRuntime
    );

    if overlapping {
        let note = if signal.exercises_impacted_surfaces == ExercisesImpacted::No {
            "; declared outside the impact but its surfaces exercise the change"
        } else {
            ""
        };
        (ExercisesImpacted::Yes, note)
    } else if signal.exercises_impacted_surfaces == ExercisesImpacted::No {
        if signal.surfaces.is_empty() {
            (
                ExercisesImpacted::Unknown,
                "; the failure names no surface to check against the impact",
            )
        } else if trusts_impact {
            (ExercisesImpacted::No, "")
        } else {
            (
                ExercisesImpacted::Unknown,
                "; the impact is not bounded with confidence",
            )
        }
    } else {
        (signal.exercises_impacted_surfaces, "")
    }
}

fn classify_infrastructure_signal<'a>(
    signal: &'a ProofSignal,
    input: &NormalizedInput,
    bound: ImpactBound,
) -> SignalOutcome<'a> {
    let (exercises, note) = resolve_infrastructure_exercises(signal, &input.impact, bound);

    let basis: Vec<AttributionBasis> = if exercises == ExercisesImpacted::No {
        signal
            .attribution
            .iter()
            .copied()
            .filter(|entry| {
                input
                    .policy
                    .attribution
                    .admissible_outside_impact
                    .contains(entry)
            })
            .collect()
    } else if signal
        .attribution
        .contains(&AttributionBasis::ReproducesOnBaseline)
    {
        vec![AttributionBasis::ReproducesOnBaseline]
    } else {
        Vec::new()
    };

    if !basis.is_empty() {
        let mut facts = vec![observed_fact(
            "observed:infrastructure-failure",
            EvidenceSubject::ProofInfrastructure,
            signal,
            format!(
                "{} attributed to the proof infrastructure: {}",
                signal.signal, signal.detail
            ),
        )];
        if basis
            .iter()
            .all(|entry| *entry == AttributionBasis::ReproducesOnBaseline)
        {
            facts.push(observed_fact(
                "observed:baseline-reproduction",
                EvidenceSubject::ProofInfrastructure,
                signal,
                format!(
                    "{} attributed only by a reproduction on the baseline: {}",
                    signal.signal, signal.detail
                ),
            ));
        }
        let basis_str: Vec<&str> = basis.iter().map(|b| b.as_str()).collect();
        return SignalOutcome {
            source: signal,
            classification: SignalClassification {
                id: signal.id.clone(),
                revision: signal.revision.clone(),
                signal: signal.signal,
                classification: SignalClassificationName::ProofInfrastructure,
                exercises,
                basis,
                surfaces: signal.surfaces.clone(),
                reason: format!(
                    "new evidence about the proof infrastructure ({}){note}",
                    basis_str.join(", ")
                ),
            },
            facts,
        };
    }

    let reason = if exercises == ExercisesImpacted::No {
        format!("no admissible attribution basis{note}")
    } else {
        format!(
            "the failing job may exercise the change; only REPRODUCES_ON_BASELINE can attribute it{note}"
        )
    };
    let subject = if exercises == ExercisesImpacted::No {
        EvidenceSubject::ProofInfrastructure
    } else {
        EvidenceSubject::Product
    };
    SignalOutcome {
        source: signal,
        classification: SignalClassification {
            id: signal.id.clone(),
            revision: signal.revision.clone(),
            signal: signal.signal,
            classification: SignalClassificationName::Unattributed,
            exercises,
            basis: Vec::new(),
            surfaces: signal.surfaces.clone(),
            reason,
        },
        facts: vec![observed_fact(
            "observed:unattributed-failure",
            subject,
            signal,
            format!("{} not attributed: {}", signal.signal, signal.detail),
        )],
    }
}

fn collect_unbounded_reasons(
    impact: &ChangeImpact,
    claims: &[AssuranceClaim],
    localized: &IndexSet<&str>,
    facts: &FactSet,
) -> Vec<String> {
    let analysis = &impact.analysis;
    let mut unbounded: Vec<String> = Vec::new();
    if facts.has("observed:unknown-dependency") {
        unbounded.push("an unknown dependency was observed".to_string());
    }
    if facts.has("observed:unplanned-impact") {
        unbounded.push("an impact outside the analysis was observed".to_string());
    }
    if analysis.completeness == AnalysisCompleteness::Unknown {
        unbounded.push("analysis completeness is unknown".to_string());
    }
    if analysis.omitted_surface_count > 0 {
        unbounded.push(format!(
            "{} impacted surfaces were omitted",
            analysis.omitted_surface_count
        ));
    }
    if analysis
        .unknowns
        .iter()
        .any(|unknown| unknown.surfaces.is_empty())
    {
        unbounded.push("an unknown is not localized to named surfaces".to_string());
    }
    if analysis.completeness == AnalysisCompleteness::Partial && analysis.unknowns.is_empty() {
        unbounded.push("the analysis is partial without naming what it misses".to_string());
    }
    if facts.has("execution-context:changed") {
        unbounded
            .push("the execution context changed, which static analysis cannot bound".to_string());
    }

    let mut sensitive: IndexSet<&str> = impact
        .surfaces
        .iter()
        .filter(|surface| surface.runtime == SurfaceRuntime::Live)
        .map(|surface| surface.id.as_str())
        .collect();
    for claim in claims {
        if matches!(
            claim.criticality,
            ClaimCriticality::High | ClaimCriticality::Critical
        ) {
            for surface in &claim.surfaces {
                sensitive.insert(surface.as_str());
            }
        }
    }
    if localized.iter().any(|surface| sensitive.contains(surface)) {
        unbounded.push("an unknown touches a live surface or a high or critical claim".to_string());
    }
    unbounded
}

fn compute_bound(
    input: &NormalizedInput,
    product_runtime_touched: bool,
    facts: &mut FactSet,
) -> (ImpactBound, Vec<String>) {
    let impact = &input.impact;
    let analysis = &impact.analysis;
    let analysis_subjects: Vec<EvidenceSubject> = sorted_unique_by_str(
        impact
            .surfaces
            .iter()
            .filter(|surface| {
                if product_runtime_touched {
                    is_product_runtime_role(surface.role)
                } else {
                    surface.reach == SurfaceReach::Direct
                }
            })
            .map(|surface| subject_of_role(surface.role)),
        EvidenceSubject::as_str,
    );
    let high_uncertainty = "the impact analysis reports high uncertainty";
    let localized: IndexSet<&str> = analysis
        .unknowns
        .iter()
        .flat_map(|unknown| unknown.surfaces.iter().map(String::as_str))
        .collect();

    let unbounded = collect_unbounded_reasons(impact, &input.claims, &localized, facts);
    if !unbounded.is_empty() {
        facts.add(
            "impact:unbounded",
            EvidenceSubject::Product,
            Vec::<String>::new(),
            Vec::<String>::new(),
            format!("impact not bounded: {}", unbounded.join("; ")),
        );
        if analysis.uncertainty == AnalysisUncertainty::High {
            facts.add(
                "uncertainty:high",
                EvidenceSubject::Product,
                Vec::<String>::new(),
                Vec::<String>::new(),
                high_uncertainty,
            );
        }
        return (ImpactBound::Unbounded, unbounded);
    }

    let mut uncertain: Vec<String> = Vec::new();
    if analysis.method == AnalysisMethod::Declared {
        uncertain.push("the impact is declared, not derived".to_string());
    }
    if analysis.completeness == AnalysisCompleteness::Partial {
        uncertain.push("the analysis is partial".to_string());
    }
    if analysis.uncertainty != AnalysisUncertainty::Low {
        uncertain.push(format!(
            "analysis uncertainty is {}",
            analysis.uncertainty.as_str()
        ));
    }
    if !localized.is_empty() {
        uncertain.push("localized unknowns remain".to_string());
    }
    if uncertain.is_empty() {
        return if product_runtime_touched {
            (
                ImpactBound::BoundedConfident,
                vec!["static analysis, complete, low uncertainty".to_string()],
            )
        } else {
            (
                ImpactBound::NoProductRuntime,
                vec![
                    "no product, execution-context or evaluation surface changed, per a complete static analysis".to_string(),
                ],
            )
        };
    }

    let add_analysis_fact = |facts: &mut FactSet, id: &str, surfaces: &[String], detail: &str| {
        for subject in &analysis_subjects {
            facts.add(
                id,
                *subject,
                surfaces.iter().cloned(),
                Vec::<String>::new(),
                detail,
            );
        }
    };

    if analysis.method == AnalysisMethod::Declared {
        add_analysis_fact(
            facts,
            "impact:declared",
            &[],
            "the surface list is declared by the caller; surfaces it omits are not bounded",
        );
    }
    if !localized.is_empty() {
        let sorted_localized = sorted_unique(localized.iter().copied());
        add_analysis_fact(
            facts,
            "impact:localized-unknowns",
            &sorted_localized,
            &format!("unknowns localized to {}", sorted_localized.join(", ")),
        );
    }
    if analysis.uncertainty == AnalysisUncertainty::High {
        add_analysis_fact(facts, "uncertainty:high", &[], high_uncertainty);
    }
    add_analysis_fact(
        facts,
        "impact:bounded-uncertain",
        &[],
        &format!("impact bounded with uncertainty: {}", uncertain.join("; ")),
    );
    (ImpactBound::BoundedUncertain, uncertain)
}

struct ClaimOutcome {
    unaffected: Vec<ClaimNote>,
    through_proof: Vec<ClaimNote>,
    outside_impact: Vec<String>,
}

fn derive_documentation_claim(
    claim: &AssuranceClaim,
    runtime_by_id: &IndexMap<&str, &Surface>,
    facts: &mut FactSet,
    unaffected: &mut Vec<ClaimNote>,
) {
    let stale: Vec<String> = claim
        .surfaces
        .iter()
        .filter(|id| {
            runtime_by_id
                .get(id.as_str())
                .is_some_and(|surface| surface.behavior_change != BehaviorChange::None)
        })
        .cloned()
        .collect();
    if !stale.is_empty() {
        let detail = format!(
            "documentation claim {} describes {}, whose behavior may change",
            claim.id,
            stale.join(", ")
        );
        facts.add(
            "claim:documentation",
            EvidenceSubject::Documentation,
            stale,
            vec![claim.id.clone()],
            detail,
        );
    } else {
        unaffected.push(ClaimNote {
            id: claim.id.clone(),
            reason: "no surface it documents changes behavior within the impact".to_string(),
        });
    }
}

fn record_reached_claim_facts(
    claim: &AssuranceClaim,
    reach: SurfaceReach,
    surfaces: Vec<String>,
    runtime_by_id: &IndexMap<&str, &Surface>,
    facts: &mut FactSet,
) {
    let detail = format!(
        "claim {} ({}, {}, {}) reached {}ly",
        claim.id,
        claim.criticality.as_str(),
        claim.scope.as_str(),
        claim.kind.as_str(),
        reach.as_str()
    );

    if claim.kind == ClaimKind::Empirical {
        let fact_id = if reach == SurfaceReach::Direct {
            "claim:empirical"
        } else {
            "claim:empirical:transitive"
        };
        facts.add(
            fact_id,
            EvidenceSubject::Evaluation,
            surfaces,
            vec![claim.id.clone()],
            detail,
        );
        return;
    }

    for subject in [EvidenceSubject::Product, EvidenceSubject::Evaluation] {
        let scoped: Vec<String> = surfaces
            .iter()
            .filter(|id| {
                let mapped = runtime_by_id
                    .get(id.as_str())
                    .map(|surface| subject_of_role(surface.role))
                    .unwrap_or(EvidenceSubject::Product);
                mapped == subject
            })
            .cloned()
            .collect();
        if scoped.is_empty() {
            continue;
        }
        if matches!(
            claim.criticality,
            ClaimCriticality::High | ClaimCriticality::Critical
        ) {
            facts.add(
                format!("claim:{}:{}", claim.criticality.as_str(), reach.as_str()),
                subject,
                scoped.clone(),
                vec![claim.id.clone()],
                detail.clone(),
            );
        }
        if reach == SurfaceReach::Direct && claim.scope != ClaimScope::Local {
            facts.add(
                format!("claim:scope:{}", claim.scope.as_str()),
                subject,
                scoped,
                vec![claim.id.clone()],
                detail.clone(),
            );
        }
    }
}

fn record_oracle_protection_facts<'a>(
    claim: &AssuranceClaim,
    changed_proof: &[&'a Surface],
    critical: bool,
    facts: &mut FactSet,
) -> Vec<&'a Surface> {
    let protectors: Vec<&Surface> = changed_proof
        .iter()
        .copied()
        .filter(|surface| {
            claim.surfaces.iter().any(|id| id == &surface.id)
                || surface
                    .exercises
                    .as_ref()
                    .is_some_and(|list| list.iter().any(|id| claim.surfaces.contains(id)))
        })
        .collect();
    if !protectors.is_empty() && critical {
        let fact_id = if claim.criticality == ClaimCriticality::Critical {
            "claim:critical:oracle"
        } else {
            "claim:high:oracle"
        };
        let protector_ids = ids_of(&protectors);
        let detail = format!(
            "claim {} ({}) is checked by changed proof surfaces {}",
            claim.id,
            claim.criticality.as_str(),
            protector_ids.join(", ")
        );
        facts.add(
            fact_id,
            EvidenceSubject::ProofInfrastructure,
            protector_ids,
            vec![claim.id.clone()],
            detail,
        );
    }
    protectors
}

fn derive_claim_facts(
    input: &NormalizedInput,
    bound: ImpactBound,
    facts: &mut FactSet,
) -> ClaimOutcome {
    let impact = &input.impact;
    let runtime_by_id: IndexMap<&str, &Surface> = impact
        .surfaces
        .iter()
        .filter(|surface| is_product_runtime_role(surface.role))
        .map(|surface| (surface.id.as_str(), surface))
        .collect();
    let changed_proof: Vec<&Surface> = impact
        .surfaces
        .iter()
        .filter(|surface| {
            surface.reach == SurfaceReach::Direct
                && (surface.role == SurfaceRole::Test
                    || surface.role == SurfaceRole::ProofInfrastructure)
                && surface.behavior_change != BehaviorChange::None
        })
        .collect();

    let mut unaffected: Vec<ClaimNote> = Vec::new();
    let mut through_proof: Vec<ClaimNote> = Vec::new();
    let mut outside_impact: Vec<String> = Vec::new();
    let trusts_impact = matches!(
        bound,
        ImpactBound::BoundedConfident | ImpactBound::NoProductRuntime
    );

    for claim in &input.claims {
        if claim.kind == ClaimKind::Documentation {
            derive_documentation_claim(claim, &runtime_by_id, facts, &mut unaffected);
            continue;
        }
        let critical = matches!(
            claim.criticality,
            ClaimCriticality::High | ClaimCriticality::Critical
        );
        let protectors = record_oracle_protection_facts(claim, &changed_proof, critical, facts);

        let in_impact: Vec<String> = claim
            .surfaces
            .iter()
            .filter(|id| runtime_by_id.contains_key(id.as_str()))
            .cloned()
            .collect();
        let (reach, surfaces) = if !in_impact.is_empty() {
            let reach = if in_impact.iter().any(|id| {
                runtime_by_id
                    .get(id.as_str())
                    .is_some_and(|surface| surface.reach == SurfaceReach::Direct)
            }) {
                SurfaceReach::Direct
            } else {
                SurfaceReach::Transitive
            };
            (reach, in_impact)
        } else if trusts_impact {
            if !protectors.is_empty() {
                through_proof.push(ClaimNote {
                    id: claim.id.clone(),
                    reason: format!(
                        "its runtime surfaces are unchanged; only its proof changed ({})",
                        ids_of(&protectors).join(", ")
                    ),
                });
            } else {
                unaffected.push(ClaimNote {
                    id: claim.id.clone(),
                    reason: "none of its runtime surfaces is in an impact bounded with confidence"
                        .to_string(),
                });
            }
            continue;
        } else {
            outside_impact.push(claim.id.clone());
            if bound == ImpactBound::BoundedUncertain && claim.kind != ClaimKind::Empirical {
                if critical {
                    facts.add(
                        "claim:outside-impact",
                        EvidenceSubject::Product,
                        claim.surfaces.clone(),
                        vec![claim.id.clone()],
                        format!(
                            "claim {} ({}) lies outside an impact bounded with uncertainty",
                            claim.id,
                            claim.criticality.as_str()
                        ),
                    );
                }
                continue;
            }
            (SurfaceReach::Transitive, claim.surfaces.clone())
        };

        record_reached_claim_facts(claim, reach, surfaces, &runtime_by_id, facts);
    }

    ClaimOutcome {
        unaffected,
        through_proof,
        outside_impact,
    }
}

fn subject_surfaces(
    impact: &ChangeImpact,
    facts_list: &[PlannerFact],
    subject: EvidenceSubject,
) -> Vec<String> {
    let named: IndexSet<&str> = facts_list
        .iter()
        .filter(|fact| fact.subject == subject)
        .flat_map(|fact| fact.surfaces.iter().map(String::as_str))
        .collect();
    impact
        .surfaces
        .iter()
        .filter(|surface| {
            subject_of_role(surface.role) == subject
                && (surface.reach == SurfaceReach::Direct || named.contains(surface.id.as_str()))
        })
        .map(|surface| surface.id.clone())
        .collect()
}

fn accumulate(
    target: &mut IndexMap<String, Accumulator>,
    kind: &str,
    surfaces: &[String],
    because: String,
) {
    let entry = target
        .entry(kind.to_string())
        .or_insert_with(Accumulator::new);
    for surface in surfaces {
        entry.surfaces.insert(surface.clone());
    }
    entry.because.insert(because);
}

fn record_signal_outcome(
    outcome: SignalOutcome<'_>,
    revision_id: &str,
    facts: &mut FactSet,
    classifications: &mut Vec<SignalClassification>,
) {
    let carried = outcome.source.revision != revision_id;
    if carried && !is_unresolved_signal(&outcome.classification) {
        classifications.push(other_revision(
            outcome.source,
            format!(
                "observed on revision {} and resolved there",
                outcome.source.revision
            ),
        ));
        return;
    }
    for fact in outcome.facts {
        facts.add(fact.id, fact.subject, fact.surfaces, fact.refs, fact.detail);
    }
    let mut classification = outcome.classification;
    classification.revision = outcome.source.revision.clone();
    if carried {
        classification.reason = format!(
            "carried from revision {}, same baseline and runtime tree: {}",
            outcome.source.revision, classification.reason
        );
    }
    classifications.push(classification);
}

fn derive_subject_levels(
    facts_list: &[PlannerFact],
    policy: &AssurancePolicy,
    rationale: &mut Vec<PlannerDecision>,
) -> (IndexMap<EvidenceSubject, usize>, usize) {
    let mut floors: IndexMap<EvidenceSubject, usize> = IndexMap::new();
    for fact in facts_list {
        for floor in policy.floors.iter().filter(|entry| entry.fact == fact.id) {
            let idx = level_index(floor.level);
            let current = floors.get(&fact.subject).copied().unwrap_or(0);
            floors.insert(fact.subject, current.max(idx));
            rationale.push(PlannerDecision {
                step: PlannerDecisionStep::Floor,
                subject: Some(fact.subject),
                fact: Some(fact.id.clone()),
                level: Some(floor.level),
                detail: fact.detail.clone(),
            });
        }
        floors.entry(fact.subject).or_insert(0);
    }

    let mut raised: IndexSet<EvidenceSubject> = IndexSet::new();
    for fact in facts_list {
        if policy.raises.facts.contains(&fact.id) {
            raised.insert(fact.subject);
            rationale.push(PlannerDecision {
                step: PlannerDecisionStep::Raise,
                subject: Some(fact.subject),
                fact: Some(fact.id.clone()),
                level: None,
                detail: format!(
                    "{}; raises {} by one step, capped at {}",
                    fact.detail, fact.subject, policy.raises.cap
                ),
            });
        }
    }

    let mut level_by_subject: IndexMap<EvidenceSubject, usize> = IndexMap::new();
    for subject in EVIDENCE_SUBJECTS {
        let Some(&floor) = floors.get(&subject) else {
            continue;
        };
        let is_raised = raised.contains(&subject);
        let level = if is_raised {
            floor.max(level_index(policy.raises.cap).min(floor + 1))
        } else {
            floor
        };
        level_by_subject.insert(subject, level);
        rationale.push(PlannerDecision {
            step: PlannerDecisionStep::Level,
            subject: Some(subject),
            fact: None,
            level: Some(level_at(level as isize)),
            detail: format!(
                "{}: highest floor {}{}",
                subject,
                level_at(floor as isize),
                if is_raised { ", raised" } else { "" }
            ),
        });
    }
    let overall = level_by_subject.values().copied().max().unwrap_or(0);
    (level_by_subject, overall)
}

fn collect_evidence_requirements(
    impact: &ChangeImpact,
    facts_list: &[PlannerFact],
    level_by_subject: &IndexMap<EvidenceSubject, usize>,
    policy: &AssurancePolicy,
) -> (IndexMap<String, Accumulator>, IndexMap<String, Accumulator>) {
    let mut required: IndexMap<String, Accumulator> = IndexMap::new();
    let mut recommended: IndexMap<String, Accumulator> = IndexMap::new();
    let catalog: IndexMap<&str, &EvidenceKindSpec> = policy
        .evidence
        .iter()
        .map(|spec| (spec.id.as_str(), spec))
        .collect();
    let scoped = |kind: &str, surfaces: &[String]| -> Vec<String> {
        if catalog
            .get(kind)
            .is_some_and(|spec| spec.binding == EvidenceBinding::ExactRevision)
        {
            Vec::new()
        } else {
            surfaces.to_vec()
        }
    };

    for baseline in &policy.baselines {
        let Some(spec) = catalog.get(baseline.kind.as_str()) else {
            continue;
        };
        for &subject in &spec.subjects {
            if let Some(&subject_level) = level_by_subject.get(&subject)
                && subject_level >= level_index(baseline.level)
            {
                let surfs = subject_surfaces(impact, facts_list, subject);
                let scoped_surfs = scoped(&baseline.kind, &surfs);
                accumulate(
                    &mut required,
                    &baseline.kind,
                    &scoped_surfs,
                    format!("baseline:{}:{}", baseline.level, subject),
                );
            }
        }
    }

    for fact in facts_list {
        for entry in policy
            .triggers
            .iter()
            .filter(|candidate| candidate.fact == fact.id)
        {
            for kind in &entry.require {
                let scoped_surfs = scoped(kind, &fact.surfaces);
                accumulate(&mut required, kind, &scoped_surfs, fact.id.clone());
            }
            for kind in &entry.recommend {
                let scoped_surfs = scoped(kind, &fact.surfaces);
                accumulate(&mut recommended, kind, &scoped_surfs, fact.id.clone());
            }
        }
    }
    for kind in required.keys() {
        recommended.shift_remove(kind);
    }
    (required, recommended)
}

fn derive_plan_status(
    facts_list: &[PlannerFact],
    policy: &AssurancePolicy,
    rationale: &mut Vec<PlannerDecision>,
) -> PlanStatus {
    let blocking = sorted_unique(
        facts_list
            .iter()
            .filter(|fact| policy.status.block.contains(&fact.id))
            .map(|fact| fact.id.as_str()),
    );
    let holding = sorted_unique(
        facts_list
            .iter()
            .filter(|fact| policy.status.hold.contains(&fact.id))
            .map(|fact| fact.id.as_str()),
    );
    let status = if !blocking.is_empty() {
        PlanStatus::Blocked
    } else if !holding.is_empty() {
        PlanStatus::Hold
    } else {
        PlanStatus::Prove
    };
    let status_detail = if status == PlanStatus::Prove {
        "no blocking or holding fact".to_string()
    } else {
        let combined: Vec<&str> = blocking
            .iter()
            .chain(holding.iter())
            .map(String::as_str)
            .collect();
        format!("{}: {}", status, combined.join(", "))
    };
    rationale.push(PlannerDecision {
        step: PlannerDecisionStep::Status,
        subject: None,
        fact: None,
        level: None,
        detail: status_detail,
    });
    status
}

fn plan_core(input: &NormalizedInput) -> CoreResult {
    let impact = &input.impact;
    let policy = &input.policy;
    let mut facts = FactSet::new();
    let mut rationale: Vec<PlannerDecision> = Vec::new();
    let product_runtime_touched = impact
        .surfaces
        .iter()
        .any(|surface| is_product_runtime_role(surface.role));

    derive_surface_facts(impact, &mut facts);

    let mut classifications: Vec<SignalClassification> = Vec::new();
    let mut infrastructure_signals: Vec<&ProofSignal> = Vec::new();
    for signal in &input.signals {
        if signal.revision != impact.revision.id && !observed_same_product(signal, impact) {
            classifications.push(other_revision(
                signal,
                format!(
                    "observed on revision {}, not on the planned revision",
                    signal.revision
                ),
            ));
            continue;
        }
        match signal.signal.as_product() {
            Some(product_name) => {
                let outcome = classify_product_signal(signal, product_name, impact);
                record_signal_outcome(
                    outcome,
                    &impact.revision.id,
                    &mut facts,
                    &mut classifications,
                );
            }
            None => infrastructure_signals.push(signal),
        }
    }

    let (bound, bound_reasons) = compute_bound(input, product_runtime_touched, &mut facts);
    rationale.push(PlannerDecision {
        step: PlannerDecisionStep::Impact,
        subject: None,
        fact: None,
        level: None,
        detail: if bound_reasons.is_empty() {
            bound.as_str().to_string()
        } else {
            format!("{}: {}", bound.as_str(), bound_reasons.join("; "))
        },
    });

    let claim_outcome = derive_claim_facts(input, bound, &mut facts);
    for note in claim_outcome
        .unaffected
        .iter()
        .chain(claim_outcome.through_proof.iter())
    {
        rationale.push(PlannerDecision {
            step: PlannerDecisionStep::Claim,
            subject: None,
            fact: None,
            level: None,
            detail: format!("{}: {}", note.id, note.reason),
        });
    }

    for signal in infrastructure_signals {
        let outcome = classify_infrastructure_signal(signal, input, bound);
        record_signal_outcome(
            outcome,
            &impact.revision.id,
            &mut facts,
            &mut classifications,
        );
    }
    classifications.sort_by(|left, right| compare_ordinal(&left.id, &right.id));
    for classification in &classifications {
        rationale.push(PlannerDecision {
            step: PlannerDecisionStep::Signal,
            subject: None,
            fact: None,
            level: None,
            detail: format!(
                "{} ({}) -> {}: {}",
                classification.id,
                classification.signal,
                classification.classification,
                classification.reason
            ),
        });
    }

    let facts_list = facts.list();
    let (level_by_subject, overall) = derive_subject_levels(&facts_list, policy, &mut rationale);
    let (required, recommended) =
        collect_evidence_requirements(impact, &facts_list, &level_by_subject, policy);
    let status = derive_plan_status(&facts_list, policy, &mut rationale);
    let fact_ids: IndexSet<String> = facts_list.iter().map(|fact| fact.id.clone()).collect();

    CoreResult {
        status,
        level: level_at(overall as isize),
        level_by_subject,
        bound,
        bound_reasons,
        facts: facts_list,
        fact_ids,
        signals: classifications,
        unaffected_claims: claim_outcome.unaffected,
        claims_outside_impact: claim_outcome.outside_impact,
        required,
        recommended,
        rationale,
    }
}

fn requirement_of(
    spec: &EvidenceKindSpec,
    surfaces: impl IntoIterator<Item = String>,
    because: impl IntoIterator<Item = String>,
) -> Result<EvidenceRequirement, ProofPlannerError> {
    Ok(EvidenceRequirement {
        kind: spec.id.clone(),
        title: spec.title.clone(),
        weight: spec.weight,
        binding: spec.binding,
        verification: spec.verification,
        subjects: spec.subjects.clone(),
        semantic_digest: evidence_kind_semantic_digest(spec)?,
        surfaces: sorted_unique(surfaces),
        because: sorted_unique(because),
    })
}

fn materialize(
    entries: &IndexMap<String, Accumulator>,
    catalog: &[EvidenceKindSpec],
) -> Result<Vec<EvidenceRequirement>, ProofPlannerError> {
    let mut out = Vec::new();
    for spec in catalog {
        if let Some(entry) = entries.get(&spec.id) {
            out.push(requirement_of(
                spec,
                entry.surfaces.iter().cloned(),
                entry.because.iter().cloned(),
            )?);
        }
    }
    out.sort_by(|left, right| compare_ordinal(&left.kind, &right.kind));
    Ok(out)
}

fn worst_case_input(input: &NormalizedInput) -> NormalizedInput {
    let mut cloned = input.clone();
    for surface in &mut cloned.impact.surfaces {
        if !is_product_runtime_role(surface.role) {
            continue;
        }
        surface.reach = SurfaceReach::Direct;
        if surface.behavior_change == BehaviorChange::None {
            surface.behavior_change = BehaviorChange::Suspected;
        }
        if surface.coverage == Coverage::Unknown {
            surface.coverage = Coverage::Untested;
        }
    }
    cloned
}

struct PartitionResult {
    not_required: Vec<NotRequiredEvidence>,
    undetermined: Vec<UndeterminedEvidence>,
    worst_case_recommended: IndexMap<String, Accumulator>,
}

fn partition_catalog(
    input: &NormalizedInput,
    core: &CoreResult,
) -> Result<PartitionResult, ProofPlannerError> {
    let mut selected: IndexSet<String> = core
        .required
        .keys()
        .chain(core.recommended.keys())
        .cloned()
        .collect();
    let mut worst_case_recommended: IndexMap<String, Accumulator> = IndexMap::new();
    let worst = if core.bound == ImpactBound::BoundedUncertain {
        let worst_core = plan_core(&worst_case_input(input));
        for source in [&worst_core.required, &worst_core.recommended] {
            for (kind, entry) in source {
                if selected.contains(kind) {
                    continue;
                }
                let surfs: Vec<String> = entry.surfaces.iter().cloned().collect();
                for reason in &entry.because {
                    accumulate(
                        &mut worst_case_recommended,
                        kind,
                        &surfs,
                        format!("worst-case:{reason}"),
                    );
                }
            }
        }
        for kind in worst_case_recommended.keys() {
            selected.insert(kind.clone());
        }
        Some(worst_core)
    } else {
        None
    };

    let evaluated_against = if worst.is_some() {
        EvaluatedAgainst::WorstCase
    } else {
        EvaluatedAgainst::ActualChange
    };

    let mut levels: IndexMap<EvidenceSubject, usize> = IndexMap::new();
    for subject in EVIDENCE_SUBJECTS {
        let a = core.level_by_subject.get(&subject).copied();
        let b = worst
            .as_ref()
            .and_then(|w| w.level_by_subject.get(&subject).copied());
        match (a, b) {
            (Some(x), Some(y)) => {
                levels.insert(subject, x.max(y));
            }
            (Some(x), None) | (None, Some(x)) => {
                levels.insert(subject, x);
            }
            (None, None) => {}
        }
    }

    let unbounded = if core.bound == ImpactBound::Unbounded {
        Some(format!(
            "the impact is not bounded ({})",
            core.bound_reasons.join("; ")
        ))
    } else if let Some(w) = &worst
        && w.bound == ImpactBound::Unbounded
    {
        Some(format!(
            "the worst case of the declared uncertainty is not bounded ({})",
            w.bound_reasons.join("; ")
        ))
    } else {
        None
    };

    let mut not_required: Vec<NotRequiredEvidence> = Vec::new();
    let mut undetermined: Vec<UndeterminedEvidence> = Vec::new();

    for spec in &input.policy.evidence {
        if selected.contains(&spec.id) {
            continue;
        }
        let requirement = requirement_of(spec, Vec::new(), Vec::new())?;
        if let Some(reason) = &unbounded {
            undetermined.push(UndeterminedEvidence {
                requirement,
                rationale: format!("Undetermined: {reason}, so its absence cannot be justified."),
            });
            continue;
        }
        let activation = activation_of(spec, &input.policy, &levels);
        let rationale = not_required_rationale(spec, &activation, core, evaluated_against);
        not_required.push(NotRequiredEvidence {
            requirement,
            rationale,
            activation,
            evaluated_against,
        });
    }

    not_required
        .sort_by(|left, right| compare_ordinal(&left.requirement.kind, &right.requirement.kind));
    undetermined
        .sort_by(|left, right| compare_ordinal(&left.requirement.kind, &right.requirement.kind));

    Ok(PartitionResult {
        not_required,
        undetermined,
        worst_case_recommended,
    })
}

fn activation_of(
    spec: &EvidenceKindSpec,
    policy: &AssurancePolicy,
    levels: &IndexMap<EvidenceSubject, usize>,
) -> ActivationCondition {
    let mut triggers: Vec<ActivationTrigger> = Vec::new();
    for entry in &policy.triggers {
        if entry.require.contains(&spec.id) {
            triggers.push(ActivationTrigger {
                fact: entry.fact.clone(),
                effect: TriggerEffect::Require,
            });
        }
        if entry.recommend.contains(&spec.id) {
            triggers.push(ActivationTrigger {
                fact: entry.fact.clone(),
                effect: TriggerEffect::Recommend,
            });
        }
    }
    triggers.sort_by(|left, right| {
        compare_ordinal(
            &format!("{}|{}", left.fact, left.effect.as_str()),
            &format!("{}|{}", right.fact, right.effect.as_str()),
        )
    });

    let baselines: Vec<ActivationBaseline> = policy
        .baselines
        .iter()
        .filter(|baseline| baseline.kind == spec.id)
        .map(|baseline| ActivationBaseline {
            level: baseline.level,
            subjects: spec
                .subjects
                .iter()
                .map(|&subject| ActivationBaselineSubject {
                    subject,
                    level: levels.get(&subject).map(|&idx| level_at(idx as isize)),
                })
                .collect(),
        })
        .collect();

    ActivationCondition {
        triggers,
        baselines,
    }
}

fn not_required_rationale(
    spec: &EvidenceKindSpec,
    activation: &ActivationCondition,
    core: &CoreResult,
    evaluated_against: EvaluatedAgainst,
) -> String {
    let mut conditions: Vec<String> = Vec::new();
    if !activation.triggers.is_empty() {
        let trigger_facts: Vec<&str> = activation
            .triggers
            .iter()
            .map(|entry| entry.fact.as_str())
            .collect();
        conditions.push(format!("one of [{}] holds", trigger_facts.join(", ")));
    }
    for baseline in &activation.baselines {
        let current: Vec<String> = baseline
            .subjects
            .iter()
            .map(|entry| {
                format!(
                    "{} {}",
                    entry.subject,
                    entry.level.map(AssuranceLevel::as_str).unwrap_or("absent")
                )
            })
            .collect();
        let subject_names: Vec<&str> = baseline
            .subjects
            .iter()
            .map(|entry| entry.subject.as_str())
            .collect();
        conditions.push(format!(
            "a subject among [{}] reaches {} (now {})",
            subject_names.join(", "),
            baseline.level,
            current.join(", ")
        ));
    }
    if conditions.is_empty() {
        return format!("Not required: no rule of this policy asks for {}.", spec.id);
    }
    let scope = if evaluated_against == EvaluatedAgainst::WorstCase {
        "even in the worst case of the declared uncertainty"
    } else if core.bound == ImpactBound::NoProductRuntime {
        "for this change, which touches no product, execution-context or evaluation surface"
    } else {
        "for this change, whose impact is bounded with confidence"
    };
    format!(
        "Not required: the policy asks for {} when {}; none holds {}.",
        spec.id,
        conditions.join(" or "),
        scope
    )
}

fn compute_escalations(input: &NormalizedInput, core: &CoreResult) -> Vec<EscalationCondition> {
    let direct_product: Vec<String> = input
        .impact
        .surfaces
        .iter()
        .filter(|surface| {
            surface.reach == SurfaceReach::Direct
                && subject_of_role(surface.role) == EvidenceSubject::Product
        })
        .map(|surface| surface.id.clone())
        .collect();
    let direct_all: Vec<String> = input
        .impact
        .surfaces
        .iter()
        .filter(|surface| surface.reach == SurfaceReach::Direct)
        .map(|surface| surface.id.clone())
        .collect();
    let product_surfaces = if !direct_product.is_empty() {
        direct_product
    } else {
        direct_all
    };

    let hypothetical = |signal: SignalName,
                        variant: EscalationVariant,
                        surfaces: Vec<String>,
                        attribution: Vec<AttributionBasis>|
     -> EscalationCondition {
        let synthetic_id = format!("{HYPOTHETICAL_PREFIX}{signal}");
        let synthetic = ProofSignal {
            id: synthetic_id.clone(),
            revision: input.impact.revision.id.clone(),
            baseline: None,
            runtime_tree_digest: None,
            signal,
            surfaces,
            exercises_impacted_surfaces: ExercisesImpacted::Yes,
            attribution,
            detail: "hypothetical signal used to precompute the escalation".to_string(),
        };
        let mut next_input = input.clone();
        next_input.signals.push(synthetic);
        let next = plan_core(&next_input);
        let classification = next
            .signals
            .iter()
            .find(|entry| entry.id == synthetic_id)
            .map(|entry| entry.classification)
            .unwrap_or(SignalClassificationName::Product);
        let mut adds_required: Vec<String> = next
            .required
            .keys()
            .filter(|kind| !core.required.contains_key(*kind))
            .cloned()
            .collect();
        adds_required.sort_by(|left, right| compare_ordinal(left, right));
        let level_change = if next.level == core.level {
            format!("stays {}", core.level)
        } else {
            format!("moves {} -> {}", core.level, next.level)
        };
        let adds_text = if adds_required.is_empty() {
            ", adds nothing".to_string()
        } else {
            format!(", adds {}", adds_required.join(", "))
        };
        EscalationCondition {
            signal,
            variant,
            classification,
            resulting_level: next.level,
            resulting_status: next.status,
            adds_required,
            rationale: format!(
                "{}: level {level_change}, status {}{adds_text}.",
                classification.escalation_label(),
                next.status
            ),
        }
    };

    let mut rows: Vec<EscalationCondition> = Vec::with_capacity(PRODUCT_SIGNALS.len() + 2);
    for signal in PRODUCT_SIGNALS {
        let surfaces = match signal {
            ProductSignal::UnplannedImpact => {
                vec![format!("{HYPOTHETICAL_PREFIX}unplanned-surface")]
            }
            ProductSignal::UnknownDependency => Vec::new(),
            _ => product_surfaces.clone(),
        };
        rows.push(hypothetical(
            signal.as_signal_name(),
            EscalationVariant::Product,
            surfaces,
            Vec::new(),
        ));
    }
    let infrastructure = INFRASTRUCTURE_SIGNALS[0].as_signal_name();
    rows.push(hypothetical(
        infrastructure,
        EscalationVariant::InfrastructureAttributed,
        Vec::new(),
        vec![AttributionBasis::ReproducesOnBaseline],
    ));
    rows.push(hypothetical(
        infrastructure,
        EscalationVariant::InfrastructureUnattributed,
        Vec::new(),
        Vec::new(),
    ));
    rows
}

fn append_claim_and_proof_uncertainties(
    impact: &ChangeImpact,
    core: &CoreResult,
    entries: &mut Vec<Uncertainty>,
) {
    for claim in &core.claims_outside_impact {
        entries.push(Uncertainty {
            id: format!("claim.{claim}.outside-impact"),
            statement: if core.bound == ImpactBound::Unbounded {
                format!("Claim {claim} references surfaces outside an unbounded impact; it is treated as transitively reached.")
            } else {
                format!("Claim {claim} references surfaces outside an impact bounded with uncertainty; a high or critical one earns a recommended invariant check.")
            },
            mitigated_by: if core.bound == ImpactBound::Unbounded {
                vec!["INVARIANT_CHECK".to_string()]
            } else {
                Vec::new()
            },
        });
    }
    let unnamed: Vec<&Surface> = impact
        .surfaces
        .iter()
        .filter(|surface| {
            surface.reach == SurfaceReach::Direct
                && (surface.role == SurfaceRole::Test
                    || surface.role == SurfaceRole::ProofInfrastructure)
                && surface.behavior_change != BehaviorChange::None
                && surface.exercises.is_none()
        })
        .collect();
    if !unnamed.is_empty() {
        entries.push(Uncertainty {
            id: "proof.exercises-unknown".to_string(),
            statement: format!(
                "Changed proof surfaces {} name no exercised surface; only the claims that list them are known to depend on them.",
                ids_of(&unnamed).join(", ")
            ),
            mitigated_by: vec!["GATE_DELTA_REVIEW".to_string()],
        });
    }
    if core.fact_ids.contains("claim:empirical:transitive") {
        entries.push(Uncertainty {
            id: "claim.empirical.transitive".to_string(),
            statement: "An empirical claim depends on changed code; results established before this revision may not hold for it.".to_string(),
            mitigated_by: vec!["BENCHMARK_PROTOCOL".to_string()],
        });
    }
}

fn compute_uncertainty(
    input: &NormalizedInput,
    core: &CoreResult,
    not_required: &[NotRequiredEvidence],
) -> Vec<Uncertainty> {
    let mut entries: Vec<Uncertainty> = Vec::new();
    let impact = &input.impact;
    if impact.analysis.method == AnalysisMethod::Declared {
        entries.push(Uncertainty {
            id: "impact.declared".to_string(),
            statement: "Surfaces, roles and boundaries are declared by the caller, not derived; exemptions are limited to what holds in the worst case of that declaration.".to_string(),
            mitigated_by: Vec::new(),
        });
    }
    if matches!(
        core.bound,
        ImpactBound::Unbounded | ImpactBound::BoundedUncertain
    ) {
        entries.push(Uncertainty {
            id: format!("impact.{}", core.bound),
            statement: format!("Impact {}: {}.", core.bound, core.bound_reasons.join("; ")),
            mitigated_by: if core.bound == ImpactBound::Unbounded {
                vec!["FULL_TEST_SUITE".to_string()]
            } else {
                Vec::new()
            },
        });
    }
    for (index, unknown) in impact.analysis.unknowns.iter().enumerate() {
        let suffix = if unknown.surfaces.is_empty() {
            String::new()
        } else {
            format!(" ({})", unknown.surfaces.join(", "))
        };
        entries.push(Uncertainty {
            id: format!("impact.unknown.{}", index + 1),
            statement: format!("{}{suffix}.", unknown.description),
            mitigated_by: if unknown.surfaces.is_empty() {
                vec!["FULL_TEST_SUITE".to_string()]
            } else {
                vec!["TARGETED_REGRESSION".to_string()]
            },
        });
    }
    let unknown_coverage: Vec<&Surface> = impact
        .surfaces
        .iter()
        .filter(|surface| {
            surface.role == SurfaceRole::Product
                && surface.reach == SurfaceReach::Direct
                && surface.coverage == Coverage::Unknown
                && surface.behavior_change == BehaviorChange::None
        })
        .collect();
    if !unknown_coverage.is_empty() {
        entries.push(Uncertainty {
            id: "coverage.unknown".to_string(),
            statement: format!(
                "Existing coverage of {} is unknown; a refactor there is only as safe as the tests that happen to exist.",
                ids_of(&unknown_coverage).join(", ")
            ),
            mitigated_by: vec!["AFFECTED_TESTS".to_string()],
        });
    }
    if core.fact_ids.contains("witness:infeasible") {
        entries.push(Uncertainty {
            id: "witness.infeasible".to_string(),
            statement: "The fix has no reproducible witness: the defect is not causally demonstrated, only observed through substitutes.".to_string(),
            mitigated_by: vec![
                "PRODUCTION_PATH_TEST".to_string(),
                "TARGETED_CORPUS".to_string(),
            ],
        });
    }
    append_claim_and_proof_uncertainties(impact, core, &mut entries);
    for signal in &core.signals {
        if matches!(
            signal.classification,
            SignalClassificationName::Unattributed | SignalClassificationName::PreExisting
        ) {
            entries.push(Uncertainty {
                id: format!("signal.{}.{}", signal.id, signal.classification),
                statement: format!("{} {}: {}.", signal.signal, signal.id, signal.reason),
                mitigated_by: vec!["FAILURE_ATTRIBUTION".to_string()],
            });
        }
    }
    let broad_exempted = not_required
        .iter()
        .filter(|entry| entry.requirement.weight != EvidenceWeight::Targeted)
        .count();
    if core.bound == ImpactBound::BoundedConfident && broad_exempted > 0 {
        entries.push(Uncertainty {
            id: "exemptions.rely-on-impact".to_string(),
            statement: format!(
                "{broad_exempted} broad or ceremonial kinds are not required because the impact analysis bounds the change; an UNPLANNED_IMPACT or UNKNOWN_DEPENDENCY signal reopens them."
            ),
            mitigated_by: Vec::new(),
        });
    }
    entries.sort_by(|left, right| compare_ordinal(&left.id, &right.id));
    entries
}
