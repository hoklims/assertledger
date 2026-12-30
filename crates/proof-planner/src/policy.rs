//! Closed fact vocabulary, assurance policy model, default policy, validation, and digests.
//!
//! Port of `src/proof-planner/policy.ts`.

use crate::canonical::sha256_canonical_serializable;
use crate::model::{
    ATTRIBUTION_BASES, AssuranceLevel, AttributionBasis, BOUNDARIES, Boundary, EvidenceBinding,
    EvidenceKindSpec, EvidenceSubject, EvidenceVerification, EvidenceWeight,
    PROOF_PLANNER_SCHEMA_VERSION, ProofPlannerError, compare_ordinal, expect_strict_object,
    level_index, parse_evidence_kind_id_value, parse_evidence_kind_spec_value, require_array,
    require_field, require_string,
};
use indexmap::IndexSet;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const STATIC_FACT_IDS: [&str; 45] = [
    "documentation:changed",
    "tests:changed",
    "oracle:changed",
    "proof-infrastructure:changed",
    "execution-context:changed",
    "evaluation:touched",
    "product:refactor",
    "product:behavior-change",
    "product:behavior-suspected",
    "product:fix",
    "product:new-behavior",
    "runtime:live:touched",
    "runtime:live:behavior",
    "coverage:missing",
    "witness:infeasible",
    "environment:sensitive",
    "reversibility:costly",
    "reversibility:irreversible",
    "claim:high:transitive",
    "claim:high:direct",
    "claim:critical:transitive",
    "claim:critical:direct",
    "claim:high:oracle",
    "claim:critical:oracle",
    "claim:outside-impact",
    "claim:documentation",
    "claim:scope:component",
    "claim:scope:system",
    "claim:empirical",
    "claim:empirical:transitive",
    "impact:unbounded",
    "impact:bounded-uncertain",
    "impact:declared",
    "impact:localized-unknowns",
    "uncertainty:high",
    "observed:unexpected-behavior",
    "observed:unplanned-impact",
    "observed:unknown-dependency",
    "observed:live-runtime",
    "observed:corpus-divergence",
    "observed:witness-not-causal",
    "observed:regression",
    "observed:infrastructure-failure",
    "observed:unattributed-failure",
    "observed:baseline-reproduction",
];

pub const BOUNDARY_FACT_QUALIFIERS: [&str; 3] = ["touched", "behavior", "transitive"];

/// Return the full ordered closed fact vocabulary (`FACT_IDS` in `policy.ts:72`).
pub fn fact_ids() -> Vec<String> {
    let mut ids = Vec::with_capacity(STATIC_FACT_IDS.len() + BOUNDARIES.len() * 3);
    for id in STATIC_FACT_IDS {
        ids.push(id.to_string());
    }
    for boundary in BOUNDARIES {
        for qualifier in BOUNDARY_FACT_QUALIFIERS {
            ids.push(format!("boundary:{}:{qualifier}", boundary.as_str()));
        }
    }
    ids
}

/// Port of `isFactId` (`src/proof-planner/policy.ts:80`).
pub fn is_fact_id(value: &str) -> bool {
    if STATIC_FACT_IDS.contains(&value) {
        return true;
    }
    if let Some(rest) = value.strip_prefix("boundary:")
        && let Some((boundary, qualifier)) = rest.split_once(':')
    {
        return Boundary::parse_str(boundary).is_some()
            && BOUNDARY_FACT_QUALIFIERS.contains(&qualifier);
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyBaseline {
    pub level: AssuranceLevel,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyFloor {
    pub fact: String,
    pub level: AssuranceLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRaises {
    pub facts: Vec<String>,
    pub cap: AssuranceLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyTrigger {
    pub fact: String,
    pub require: Vec<String>,
    pub recommend: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyStatus {
    pub hold: Vec<String>,
    pub block: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAttribution {
    pub admissible_outside_impact: Vec<AttributionBasis>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssurancePolicy {
    pub schema_version: String,
    pub id: String,
    pub version: String,
    pub evidence: Vec<EvidenceKindSpec>,
    pub baselines: Vec<PolicyBaseline>,
    pub floors: Vec<PolicyFloor>,
    pub raises: PolicyRaises,
    pub triggers: Vec<PolicyTrigger>,
    pub status: PolicyStatus,
    pub attribution: PolicyAttribution,
}

fn kind(
    id: &str,
    title: &str,
    description: &str,
    weight: EvidenceWeight,
    binding: EvidenceBinding,
    subjects: &[EvidenceSubject],
    verification: EvidenceVerification,
) -> EvidenceKindSpec {
    EvidenceKindSpec {
        id: id.to_string(),
        title: title.to_string(),
        description: description.to_string(),
        weight,
        binding,
        subjects: subjects.to_vec(),
        verification,
        semantics_version: 1,
    }
}

fn trigger(fact: impl Into<String>, require: &[&str], recommend: &[&str]) -> PolicyTrigger {
    PolicyTrigger {
        fact: fact.into(),
        require: require.iter().map(|s| (*s).to_string()).collect(),
        recommend: recommend.iter().map(|s| (*s).to_string()).collect(),
    }
}

fn floor(fact: impl Into<String>, level: AssuranceLevel) -> PolicyFloor {
    PolicyFloor {
        fact: fact.into(),
        level,
    }
}

fn baseline(level: AssuranceLevel, kind: &str) -> PolicyBaseline {
    PolicyBaseline {
        level,
        kind: kind.to_string(),
    }
}

const BEHAVIOR_BOUNDARIES_P3: [Boundary; 5] = [
    Boundary::Protocol,
    Boundary::Persistence,
    Boundary::Replay,
    Boundary::Analysis,
    Boundary::PublicApi,
];
const COMPATIBILITY_BOUNDARIES: [Boundary; 3] = [
    Boundary::Protocol,
    Boundary::Persistence,
    Boundary::PublicApi,
];
const EVALUATION_BOUNDARIES: [Boundary; 2] = [Boundary::Benchmark, Boundary::Holdout];

fn default_targeted_evidence_specs() -> Vec<EvidenceKindSpec> {
    use EvidenceBinding::*;
    use EvidenceSubject::*;
    use EvidenceVerification::*;
    use EvidenceWeight::*;

    vec![
        kind(
            "STATIC_CHECKS",
            "Static checks",
            "Typecheck, lint and format checks on the exact revision.",
            Targeted,
            ExactRevision,
            &[Product, Evaluation, ProofInfrastructure],
            Executed,
        ),
        kind(
            "REVISION_IDENTITY",
            "Revision identity",
            "The delivered revision is the planned revision, and every reused piece of evidence is bound to digests that the delivered revision still has.",
            Targeted,
            ExactRevision,
            &[Product, Evaluation, ProofInfrastructure],
            Executed,
        ),
        kind(
            "DOCUMENTATION_CHECK",
            "Documentation check",
            "Format, link and rendering checks on the changed documentation, and a check that documentation claims whose surfaces change behavior still describe the revision.",
            Targeted,
            SurfaceContent,
            &[Documentation],
            Executed,
        ),
        kind(
            "AFFECTED_TESTS",
            "Affected tests",
            "Existing tests of the directly changed packages or modules.",
            Targeted,
            SurfaceContent,
            &[Product, Evaluation],
            Executed,
        ),
        kind(
            "CHARACTERIZATION_TESTS",
            "Characterization tests",
            "Tests that pin the current behavior of surfaces whose behavior may change without intent or lacks coverage.",
            Targeted,
            SurfaceContent,
            &[Product],
            Executed,
        ),
        kind(
            "CAUSAL_WITNESS",
            "Causal red-to-green witness",
            "A test that fails on the baseline for the declared defect and passes on the revision (an AssertLedger TARGET/REFERENCE/NEUTRAL campaign).",
            Targeted,
            SurfaceContent,
            &[Product],
            Executed,
        ),
        kind(
            "ACCEPTANCE_TEST",
            "Acceptance test",
            "A test that specifies the new behavior, fails on the baseline and passes on the revision.",
            Targeted,
            SurfaceContent,
            &[Product],
            Executed,
        ),
        kind(
            "PRODUCTION_PATH_TEST",
            "Production-path test",
            "A test that reaches the changed surface through the real production entry point, without mocking the changed unit.",
            Targeted,
            SurfaceContent,
            &[Product],
            Executed,
        ),
        kind(
            "TARGETED_REGRESSION",
            "Targeted regression",
            "Regression tests of the changed surfaces and their direct neighbours.",
            Targeted,
            SurfaceContent,
            &[Product],
            Executed,
        ),
    ]
}

fn default_targeted_verification_evidence_specs() -> Vec<EvidenceKindSpec> {
    use EvidenceBinding::*;
    use EvidenceSubject::*;
    use EvidenceVerification::*;
    use EvidenceWeight::*;

    vec![
        kind(
            "TARGETED_INTEGRATION",
            "Targeted integration",
            "Integration across the boundary the change crosses, limited to the scoped surfaces.",
            Targeted,
            SurfaceContent,
            &[Product],
            Executed,
        ),
        kind(
            "TARGETED_CORPUS",
            "Targeted corpus slice",
            "The replay or analysis corpus cases that exercise the scoped surfaces; divergences outside the declared fix are signals.",
            Targeted,
            SurfaceContent,
            &[Product],
            Executed,
        ),
        kind(
            "BOUNDARY_COMPATIBILITY",
            "Boundary compatibility",
            "Previously written messages, records or API calls are still accepted, and round-trips hold.",
            Targeted,
            SurfaceContent,
            &[Product],
            Executed,
        ),
        kind(
            "INVARIANT_CHECK",
            "Invariant check",
            "Targeted checks of the high or critical claims the change reaches.",
            Targeted,
            SurfaceContent,
            &[Product],
            Executed,
        ),
        kind(
            "GATE_DELTA_REVIEW",
            "Gate delta review",
            "Classifies each changed gate, oracle, budget or test selection as strengthen, neutral or relax. A relax needs a bounded justification: observed durations on the same revision and a named defect still detected by a negative witness.",
            Targeted,
            SurfaceContent,
            &[ProofInfrastructure],
            Attested,
        ),
        kind(
            "AFFECTED_JOB_RERUN",
            "Affected job rerun",
            "Rerun of the jobs whose tests or gates changed or failed, in the environment where they ran.",
            Targeted,
            SurfaceContent,
            &[ProofInfrastructure],
            Executed,
        ),
        kind(
            "ORACLE_WITNESS",
            "Oracle witness",
            "The changed test or gate still detects a named violation of the high or critical claim it protects: it fails where the violation is present (an AssertLedger TARGET world) and passes on the revision.",
            Targeted,
            SurfaceContent,
            &[ProofInfrastructure],
            Executed,
        ),
        kind(
            "FAILURE_ATTRIBUTION",
            "Failure attribution",
            "Evidence that attributes a failure or an unexpected behavior to its cause, such as a reproduction on the baseline.",
            Targeted,
            SurfaceContent,
            &[Product, ProofInfrastructure],
            Executed,
        ),
        kind(
            "ROLLBACK_PLAN",
            "Rollback plan",
            "A tested way back, or forward, for a change that is costly to reverse or reaches live runtime.",
            Targeted,
            SurfaceContent,
            &[Product],
            Attested,
        ),
    ]
}

fn default_broad_and_ceremony_evidence_specs() -> Vec<EvidenceKindSpec> {
    use EvidenceBinding::*;
    use EvidenceSubject::*;
    use EvidenceVerification::*;
    use EvidenceWeight::*;

    vec![
        kind(
            "FULL_TEST_SUITE",
            "Full test suite",
            "Every test of the repository against the runtime tree.",
            Broad,
            RuntimeTree,
            &[Product],
            Executed,
        ),
        kind(
            "FULL_CORPUS",
            "Full corpus",
            "The complete replay, tactical or analysis corpus.",
            Broad,
            RuntimeTree,
            &[Product],
            Executed,
        ),
        kind(
            "INDEPENDENT_REVIEW",
            "Independent review",
            "A fresh, independent, read-only review of the scoped surfaces.",
            Broad,
            SurfaceContent,
            &[Product, Evaluation],
            Attested,
        ),
        kind(
            "MULTI_ENVIRONMENT",
            "Multi-environment run",
            "The affected tests on every supported operating system and runtime.",
            Broad,
            RuntimeTree,
            &[Product],
            Executed,
        ),
        kind(
            "LIVE_SHADOW",
            "Live shadow run",
            "The revision observed in shadow or canary on the live runtime before it decides anything.",
            Broad,
            RuntimeTree,
            &[Product],
            Executed,
        ),
        kind(
            "SYSTEM_REQUALIFICATION",
            "System requalification",
            "The full system-level qualification gate.",
            Ceremony,
            RuntimeTree,
            &[Product],
            Executed,
        ),
        kind(
            "BENCHMARK_PROTOCOL",
            "Benchmark protocol",
            "A fingerprinted benchmark with a pre-declared comparison scope.",
            Ceremony,
            RuntimeTree,
            &[Evaluation],
            Executed,
        ),
        kind(
            "PREREGISTRATION",
            "Preregistration",
            "Hypotheses, thresholds and protocol pinned by digest before any result is seen.",
            Ceremony,
            SurfaceContent,
            &[Evaluation],
            Attested,
        ),
        kind(
            "HOLDOUT_EVALUATION",
            "Holdout evaluation",
            "Evaluation on a holdout kept under independent custody.",
            Ceremony,
            RuntimeTree,
            &[Evaluation],
            Executed,
        ),
        kind(
            "CONTAMINATION_CHECK",
            "Contamination check",
            "Evidence that holdout members were not used for calibration, tuning or prompts.",
            Ceremony,
            SurfaceContent,
            &[Evaluation],
            Attested,
        ),
        kind(
            "PROVENANCE_ATTESTATION",
            "Provenance attestation",
            "Signed provenance of cases and results by distinct principals.",
            Ceremony,
            SurfaceContent,
            &[Evaluation],
            Attested,
        ),
    ]
}

fn default_policy_floors() -> Vec<PolicyFloor> {
    use AssuranceLevel::*;

    let mut floors = vec![
        floor("documentation:changed", P0),
        floor("tests:changed", P1),
        floor("oracle:changed", P1),
        floor("proof-infrastructure:changed", P1),
        floor("evaluation:touched", P1),
        floor("product:refactor", P1),
        floor("product:behavior-change", P2),
        floor("product:new-behavior", P2),
        floor("execution-context:changed", P2),
    ];
    for boundary in COMPATIBILITY_BOUNDARIES {
        floors.push(floor(format!("boundary:{}:touched", boundary.as_str()), P2));
    }
    for boundary in BEHAVIOR_BOUNDARIES_P3 {
        floors.push(floor(
            format!("boundary:{}:behavior", boundary.as_str()),
            P3,
        ));
    }
    floors.extend([
        floor("boundary:security:touched", P3),
        floor("boundary:decision:behavior", P4),
        floor("boundary:admission:behavior", P4),
        floor("boundary:security:behavior", P4),
        floor("runtime:live:touched", P3),
        floor("runtime:live:behavior", P4),
        floor("claim:high:transitive", P2),
        floor("claim:high:direct", P3),
        floor("claim:critical:transitive", P3),
        floor("claim:critical:direct", P4),
        floor("claim:high:oracle", P2),
        floor("claim:critical:oracle", P3),
        floor("claim:scope:component", P2),
        floor("claim:scope:system", P4),
        floor("claim:empirical", P5),
        floor("boundary:benchmark:behavior", P5),
        floor("boundary:holdout:behavior", P5),
        floor("reversibility:costly", P3),
        floor("reversibility:irreversible", P4),
        floor("impact:unbounded", P3),
        floor("observed:live-runtime", P4),
        floor("observed:corpus-divergence", P4),
    ]);
    floors
}

fn default_boundary_and_surface_triggers() -> Vec<PolicyTrigger> {
    let mut triggers = vec![
        trigger("documentation:changed", &["DOCUMENTATION_CHECK"], &[]),
        trigger("tests:changed", &["AFFECTED_JOB_RERUN"], &[]),
        trigger(
            "oracle:changed",
            &["GATE_DELTA_REVIEW", "AFFECTED_JOB_RERUN"],
            &[],
        ),
        trigger(
            "proof-infrastructure:changed",
            &["GATE_DELTA_REVIEW", "AFFECTED_JOB_RERUN"],
            &[],
        ),
        trigger("product:fix", &["CAUSAL_WITNESS"], &[]),
        trigger("product:new-behavior", &["ACCEPTANCE_TEST"], &[]),
        trigger(
            "product:behavior-suspected",
            &["CHARACTERIZATION_TESTS"],
            &[],
        ),
        trigger("coverage:missing", &["CHARACTERIZATION_TESTS"], &[]),
    ];
    for boundary in COMPATIBILITY_BOUNDARIES {
        triggers.push(trigger(
            format!("boundary:{}:touched", boundary.as_str()),
            &["BOUNDARY_COMPATIBILITY"],
            &[],
        ));
        triggers.push(trigger(
            format!("boundary:{}:behavior", boundary.as_str()),
            &["BOUNDARY_COMPATIBILITY"],
            &[],
        ));
    }
    triggers.push(trigger(
        "boundary:replay:behavior",
        &["TARGETED_CORPUS"],
        &[],
    ));
    triggers.push(trigger(
        "boundary:analysis:behavior",
        &["TARGETED_CORPUS"],
        &[],
    ));
    for boundary in BOUNDARIES {
        if !EVALUATION_BOUNDARIES.contains(&boundary) {
            triggers.push(trigger(
                format!("boundary:{}:transitive", boundary.as_str()),
                &[],
                &["TARGETED_INTEGRATION"],
            ));
        }
    }
    triggers
}

fn default_claim_and_observed_triggers() -> Vec<PolicyTrigger> {
    vec![
        trigger(
            "boundary:benchmark:transitive",
            &[],
            &["BENCHMARK_PROTOCOL"],
        ),
        trigger("boundary:holdout:transitive", &[], &["HOLDOUT_EVALUATION"]),
        trigger(
            "runtime:live:behavior",
            &["LIVE_SHADOW", "ROLLBACK_PLAN", "FULL_CORPUS"],
            &[],
        ),
        trigger(
            "observed:live-runtime",
            &["LIVE_SHADOW", "ROLLBACK_PLAN", "FULL_CORPUS"],
            &[],
        ),
        trigger(
            "boundary:decision:behavior",
            &["FULL_CORPUS", "SYSTEM_REQUALIFICATION"],
            &[],
        ),
        trigger(
            "boundary:admission:behavior",
            &["SYSTEM_REQUALIFICATION"],
            &[],
        ),
        trigger("boundary:security:touched", &["INDEPENDENT_REVIEW"], &[]),
        trigger("claim:high:transitive", &["INVARIANT_CHECK"], &[]),
        trigger("claim:high:direct", &["INVARIANT_CHECK"], &[]),
        trigger("claim:critical:transitive", &["INVARIANT_CHECK"], &[]),
        trigger("claim:critical:direct", &["INVARIANT_CHECK"], &[]),
        trigger("claim:high:oracle", &["ORACLE_WITNESS"], &[]),
        trigger(
            "claim:critical:oracle",
            &["ORACLE_WITNESS", "INDEPENDENT_REVIEW"],
            &[],
        ),
        trigger("claim:outside-impact", &[], &["INVARIANT_CHECK"]),
        trigger("claim:documentation", &["DOCUMENTATION_CHECK"], &[]),
        trigger("claim:scope:system", &["SYSTEM_REQUALIFICATION"], &[]),
        trigger(
            "claim:empirical",
            &[
                "BENCHMARK_PROTOCOL",
                "PREREGISTRATION",
                "PROVENANCE_ATTESTATION",
                "HOLDOUT_EVALUATION",
                "CONTAMINATION_CHECK",
            ],
            &[],
        ),
        trigger("claim:empirical:transitive", &[], &["BENCHMARK_PROTOCOL"]),
        trigger(
            "boundary:benchmark:behavior",
            &[
                "BENCHMARK_PROTOCOL",
                "PREREGISTRATION",
                "PROVENANCE_ATTESTATION",
            ],
            &[],
        ),
        trigger(
            "boundary:holdout:behavior",
            &["HOLDOUT_EVALUATION", "CONTAMINATION_CHECK"],
            &[],
        ),
        trigger(
            "impact:unbounded",
            &["FULL_TEST_SUITE"],
            &["FULL_CORPUS", "INDEPENDENT_REVIEW"],
        ),
        trigger("impact:declared", &[], &["FULL_TEST_SUITE"]),
        trigger("impact:localized-unknowns", &[], &["TARGETED_REGRESSION"]),
        trigger(
            "execution-context:changed",
            &["FULL_TEST_SUITE"],
            &["MULTI_ENVIRONMENT"],
        ),
        trigger("environment:sensitive", &["MULTI_ENVIRONMENT"], &[]),
        trigger("reversibility:costly", &["ROLLBACK_PLAN"], &[]),
        trigger("reversibility:irreversible", &["ROLLBACK_PLAN"], &[]),
        trigger(
            "witness:infeasible",
            &["PRODUCTION_PATH_TEST", "TARGETED_CORPUS"],
            &["INDEPENDENT_REVIEW"],
        ),
        trigger(
            "observed:unexpected-behavior",
            &["CHARACTERIZATION_TESTS", "FAILURE_ATTRIBUTION"],
            &[],
        ),
        trigger(
            "observed:corpus-divergence",
            &["FULL_CORPUS", "FAILURE_ATTRIBUTION"],
            &[],
        ),
        trigger("observed:witness-not-causal", &["CAUSAL_WITNESS"], &[]),
        trigger("observed:regression", &["TARGETED_REGRESSION"], &[]),
        trigger("observed:unplanned-impact", &["TARGETED_REGRESSION"], &[]),
        trigger("observed:unknown-dependency", &["TARGETED_REGRESSION"], &[]),
        trigger(
            "observed:infrastructure-failure",
            &["AFFECTED_JOB_RERUN"],
            &[],
        ),
        trigger(
            "observed:unattributed-failure",
            &["FAILURE_ATTRIBUTION"],
            &[],
        ),
        trigger(
            "observed:baseline-reproduction",
            &["FAILURE_ATTRIBUTION"],
            &[],
        ),
    ]
}

/// Port of `DEFAULT_ASSURANCE_POLICY` (`src/proof-planner/policy.ts:155`).
pub fn default_assurance_policy() -> AssurancePolicy {
    use AssuranceLevel::*;
    use AttributionBasis::*;

    let mut evidence = default_targeted_evidence_specs();
    evidence.extend(default_targeted_verification_evidence_specs());
    evidence.extend(default_broad_and_ceremony_evidence_specs());

    let baselines = vec![
        baseline(P1, "STATIC_CHECKS"),
        baseline(P1, "AFFECTED_TESTS"),
        baseline(P2, "TARGETED_REGRESSION"),
        baseline(P2, "REVISION_IDENTITY"),
        baseline(P3, "TARGETED_INTEGRATION"),
        baseline(P3, "PRODUCTION_PATH_TEST"),
        baseline(P4, "INDEPENDENT_REVIEW"),
        baseline(P5, "PREREGISTRATION"),
        baseline(P5, "PROVENANCE_ATTESTATION"),
    ];

    let floors = default_policy_floors();

    let raises = PolicyRaises {
        facts: vec![
            "uncertainty:high".to_string(),
            "witness:infeasible".to_string(),
            "observed:unexpected-behavior".to_string(),
            "observed:witness-not-causal".to_string(),
        ],
        cap: P4,
    };

    let mut triggers = default_boundary_and_surface_triggers();
    triggers.extend(default_claim_and_observed_triggers());

    let status = PolicyStatus {
        hold: vec![
            "observed:unattributed-failure".to_string(),
            "observed:unexpected-behavior".to_string(),
            "observed:witness-not-causal".to_string(),
            "observed:unplanned-impact".to_string(),
            "observed:unknown-dependency".to_string(),
        ],
        block: vec!["observed:regression".to_string()],
    };

    let attribution = PolicyAttribution {
        admissible_outside_impact: vec![
            ReproducesOnBaseline,
            PassesOnSameRevision,
            OutsideImpact,
            InfrastructureErrorReported,
            DeclaredEnvironmentFactor,
        ],
    };

    AssurancePolicy {
        schema_version: PROOF_PLANNER_SCHEMA_VERSION.to_string(),
        id: "assertledger.default-assurance".to_string(),
        version: "1.0.0".to_string(),
        evidence,
        baselines,
        floors,
        raises,
        triggers,
        status,
        attribution,
    }
}

fn is_valid_policy_id(s: &str) -> bool {
    let Some((&first, rest)) = s.as_bytes().split_first() else {
        return false;
    };
    s.len() <= 128
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && rest
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
}

fn is_valid_policy_version(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    let mut parts = s.split('.');
    let Some(a) = parts.next() else {
        return false;
    };
    let Some(b) = parts.next() else {
        return false;
    };
    let Some(c) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    !a.is_empty()
        && !b.is_empty()
        && !c.is_empty()
        && a.bytes().all(|ch| ch.is_ascii_digit())
        && b.bytes().all(|ch| ch.is_ascii_digit())
        && c.bytes().all(|ch| ch.is_ascii_digit())
}

fn parse_fact_id_value(value: &Value, ctx: &str) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{ctx}: expected string"))?;
    if !is_fact_id(s) {
        return Err(format!("{ctx}: unknown fact id `{s}`"));
    }
    Ok(s.to_string())
}

fn parse_level_value(value: &Value, ctx: &str) -> Result<AssuranceLevel, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{ctx}: expected string"))?;
    AssuranceLevel::parse_str(s).ok_or_else(|| format!("{ctx}: invalid assurance level `{s}`"))
}

fn parse_fact_id_list(
    map: &serde_json::Map<String, Value>,
    field: &str,
    max_len: usize,
    ctx: &str,
) -> Result<Vec<String>, String> {
    let arr = require_array(map, field, 0, max_len, ctx)?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        out.push(parse_fact_id_value(item, &format!("{ctx}.{field}[{idx}]"))?);
    }
    Ok(out)
}

fn parse_policy_baselines(
    map: &serde_json::Map<String, Value>,
) -> Result<Vec<PolicyBaseline>, String> {
    let baselines_arr = require_array(map, "baselines", 0, 256, "policy")?;
    let mut baselines = Vec::with_capacity(baselines_arr.len());
    for (idx, item) in baselines_arr.iter().enumerate() {
        let bctx = format!("policy.baselines[{idx}]");
        let bmap = expect_strict_object(item, &["level", "kind"], &bctx)?;
        let level = parse_level_value(
            require_field(bmap, "level", &bctx)?,
            &format!("{bctx}.level"),
        )?;
        let kind = parse_evidence_kind_id_value(
            require_field(bmap, "kind", &bctx)?,
            &format!("{bctx}.kind"),
        )?;
        baselines.push(PolicyBaseline { level, kind });
    }
    Ok(baselines)
}

fn parse_policy_floors(map: &serde_json::Map<String, Value>) -> Result<Vec<PolicyFloor>, String> {
    let floors_arr = require_array(map, "floors", 0, 512, "policy")?;
    let mut floors = Vec::with_capacity(floors_arr.len());
    for (idx, item) in floors_arr.iter().enumerate() {
        let fctx = format!("policy.floors[{idx}]");
        let fmap = expect_strict_object(item, &["fact", "level"], &fctx)?;
        let fact =
            parse_fact_id_value(require_field(fmap, "fact", &fctx)?, &format!("{fctx}.fact"))?;
        let level = parse_level_value(
            require_field(fmap, "level", &fctx)?,
            &format!("{fctx}.level"),
        )?;
        floors.push(PolicyFloor { fact, level });
    }
    Ok(floors)
}

fn parse_policy_triggers(
    map: &serde_json::Map<String, Value>,
) -> Result<Vec<PolicyTrigger>, String> {
    let triggers_arr = require_array(map, "triggers", 0, 512, "policy")?;
    let mut triggers = Vec::with_capacity(triggers_arr.len());
    for (idx, item) in triggers_arr.iter().enumerate() {
        let tctx = format!("policy.triggers[{idx}]");
        let tmap = expect_strict_object(item, &["fact", "require", "recommend"], &tctx)?;
        let fact =
            parse_fact_id_value(require_field(tmap, "fact", &tctx)?, &format!("{tctx}.fact"))?;
        let req_arr = require_array(tmap, "require", 0, 32, &tctx)?;
        let mut require = Vec::with_capacity(req_arr.len());
        for (ridx, ritem) in req_arr.iter().enumerate() {
            require.push(parse_evidence_kind_id_value(
                ritem,
                &format!("{tctx}.require[{ridx}]"),
            )?);
        }
        let rec_arr = require_array(tmap, "recommend", 0, 32, &tctx)?;
        let mut recommend = Vec::with_capacity(rec_arr.len());
        for (ridx, ritem) in rec_arr.iter().enumerate() {
            recommend.push(parse_evidence_kind_id_value(
                ritem,
                &format!("{tctx}.recommend[{ridx}]"),
            )?);
        }
        triggers.push(PolicyTrigger {
            fact,
            require,
            recommend,
        });
    }
    Ok(triggers)
}

fn parse_policy_attribution(
    map: &serde_json::Map<String, Value>,
) -> Result<PolicyAttribution, String> {
    let attr_map = expect_strict_object(
        require_field(map, "attribution", "policy")?,
        &["admissibleOutsideImpact"],
        "policy.attribution",
    )?;
    let adm_arr = require_array(
        attr_map,
        "admissibleOutsideImpact",
        0,
        ATTRIBUTION_BASES.len(),
        "policy.attribution",
    )?;
    let mut admissible_outside_impact = Vec::with_capacity(adm_arr.len());
    for (idx, item) in adm_arr.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| {
            format!("policy.attribution.admissibleOutsideImpact[{idx}]: expected string")
        })?;
        let basis = AttributionBasis::parse_str(s).ok_or_else(|| {
            format!("policy.attribution.admissibleOutsideImpact[{idx}]: invalid basis `{s}`")
        })?;
        admissible_outside_impact.push(basis);
    }
    Ok(PolicyAttribution {
        admissible_outside_impact,
    })
}

fn parse_policy_structure(value: &Value) -> Result<AssurancePolicy, String> {
    let map = expect_strict_object(
        value,
        &[
            "schemaVersion",
            "id",
            "version",
            "evidence",
            "baselines",
            "floors",
            "raises",
            "triggers",
            "status",
            "attribution",
        ],
        "policy",
    )?;
    let sv = require_string(map, "schemaVersion", "policy")?;
    if sv != PROOF_PLANNER_SCHEMA_VERSION {
        return Err(format!(
            "policy.schemaVersion: expected `{PROOF_PLANNER_SCHEMA_VERSION}`, got `{sv}`"
        ));
    }
    let id = require_string(map, "id", "policy")?;
    if !is_valid_policy_id(id) {
        return Err(format!("policy.id: invalid policy id `{id}`"));
    }
    let version = require_string(map, "version", "policy")?;
    if !is_valid_policy_version(version) {
        return Err(format!("policy.version: invalid semver `{version}`"));
    }

    let evidence_arr = require_array(map, "evidence", 1, 128, "policy")?;
    let mut evidence = Vec::with_capacity(evidence_arr.len());
    for (idx, item) in evidence_arr.iter().enumerate() {
        evidence.push(parse_evidence_kind_spec_value(
            item,
            &format!("policy.evidence[{idx}]"),
        )?);
    }

    let baselines = parse_policy_baselines(map)?;
    let floors = parse_policy_floors(map)?;

    let raises_map = expect_strict_object(
        require_field(map, "raises", "policy")?,
        &["facts", "cap"],
        "policy.raises",
    )?;
    let raises = PolicyRaises {
        facts: parse_fact_id_list(raises_map, "facts", 64, "policy.raises")?,
        cap: parse_level_value(
            require_field(raises_map, "cap", "policy.raises")?,
            "policy.raises.cap",
        )?,
    };

    let triggers = parse_policy_triggers(map)?;

    let status_map = expect_strict_object(
        require_field(map, "status", "policy")?,
        &["hold", "block"],
        "policy.status",
    )?;
    let status = PolicyStatus {
        hold: parse_fact_id_list(status_map, "hold", 64, "policy.status")?,
        block: parse_fact_id_list(status_map, "block", 64, "policy.status")?,
    };

    let attribution = parse_policy_attribution(map)?;

    Ok(AssurancePolicy {
        schema_version: sv.to_string(),
        id: id.to_string(),
        version: version.to_string(),
        evidence,
        baselines,
        floors,
        raises,
        triggers,
        status,
        attribution,
    })
}

/// Port of `parseAssurancePolicy` (`src/proof-planner/policy.ts:574`) on raw JSON `Value`.
pub fn parse_assurance_policy_value(input: &Value) -> Result<AssurancePolicy, ProofPlannerError> {
    let policy = parse_policy_structure(input)
        .map_err(|detail| ProofPlannerError::with_detail("PROOF_PLANNER_POLICY_INVALID", detail))?;
    validate_policy_semantics(&policy)?;
    Ok(policy)
}

/// Validate a typed `AssurancePolicy` identically to `parseAssurancePolicy`.
pub fn parse_assurance_policy(
    policy: &AssurancePolicy,
) -> Result<AssurancePolicy, ProofPlannerError> {
    let value = serde_json::to_value(policy).map_err(|err| {
        ProofPlannerError::with_detail("PROOF_PLANNER_POLICY_INVALID", err.to_string())
    })?;
    parse_assurance_policy_value(&value)
}

fn validate_policy_semantics(policy: &AssurancePolicy) -> Result<(), ProofPlannerError> {
    let mut kinds = IndexSet::new();
    for spec in &policy.evidence {
        if !kinds.insert(spec.id.as_str()) {
            return Err(ProofPlannerError::with_detail(
                "PROOF_PLANNER_POLICY_INVALID",
                format!("duplicate evidence kind {}", spec.id),
            ));
        }
    }
    for baseline in &policy.baselines {
        if !kinds.contains(baseline.kind.as_str()) {
            return Err(ProofPlannerError::with_detail(
                "PROOF_PLANNER_POLICY_INVALID",
                format!("unknown evidence kind {}", baseline.kind),
            ));
        }
    }
    for entry in &policy.triggers {
        for reference in entry.require.iter().chain(entry.recommend.iter()) {
            if !kinds.contains(reference.as_str()) {
                return Err(ProofPlannerError::with_detail(
                    "PROOF_PLANNER_POLICY_INVALID",
                    format!("unknown evidence kind {reference}"),
                ));
            }
        }
    }
    assert_policy_minimum(policy)
}

fn assert_policy_minimum(policy: &AssurancePolicy) -> Result<(), ProofPlannerError> {
    let reference = default_assurance_policy();
    let mut violations: Vec<String> = Vec::new();
    for expected in &reference.evidence {
        let Some(actual) = policy.evidence.iter().find(|spec| spec.id == expected.id) else {
            violations.push(format!("kind {} is missing", expected.id));
            continue;
        };
        if expected.verification == EvidenceVerification::Executed
            && actual.verification != EvidenceVerification::Executed
        {
            violations.push(format!(
                "kind {} verification weakened to {}",
                expected.id, actual.verification
            ));
        }
        if actual.binding != expected.binding && actual.binding != EvidenceBinding::ExactRevision {
            violations.push(format!(
                "kind {} binding weakened to {}",
                expected.id, actual.binding
            ));
        }
        let lost: Vec<&str> = expected
            .subjects
            .iter()
            .filter(|subject| !actual.subjects.contains(subject))
            .map(|subject| subject.as_str())
            .collect();
        if !lost.is_empty() {
            violations.push(format!(
                "kind {} subjects narrowed ({})",
                expected.id,
                lost.join(", ")
            ));
        }
    }
    for expected in &reference.baselines {
        let present = policy.baselines.iter().any(|entry| {
            entry.kind == expected.kind && level_index(entry.level) <= level_index(expected.level)
        });
        if !present {
            violations.push(format!("baseline {}@{}", expected.kind, expected.level));
        }
    }
    for expected in &reference.floors {
        let max_floor = policy
            .floors
            .iter()
            .filter(|entry| entry.fact == expected.fact)
            .map(|entry| level_index(entry.level) as isize)
            .max()
            .unwrap_or(-1);
        if max_floor < level_index(expected.level) as isize {
            violations.push(format!("floor {} >= {}", expected.fact, expected.level));
        }
    }
    for expected in &reference.triggers {
        let entries: Vec<&PolicyTrigger> = policy
            .triggers
            .iter()
            .filter(|entry| entry.fact == expected.fact)
            .collect();
        for kind in &expected.require {
            if !entries.iter().any(|entry| entry.require.contains(kind)) {
                violations.push(format!("trigger {} requires {kind}", expected.fact));
            }
        }
        for kind in &expected.recommend {
            if !entries
                .iter()
                .any(|entry| entry.require.contains(kind) || entry.recommend.contains(kind))
            {
                violations.push(format!("trigger {} recommends {kind}", expected.fact));
            }
        }
    }
    for fact in &reference.raises.facts {
        if !policy.raises.facts.contains(fact) {
            violations.push(format!("raise on {fact}"));
        }
    }
    if policy.raises.cap != reference.raises.cap {
        violations.push(format!("raise cap = {}", reference.raises.cap));
    }
    for fact in &reference.status.hold {
        if !policy.status.hold.contains(fact) && !policy.status.block.contains(fact) {
            violations.push(format!("status holds on {fact}"));
        }
    }
    for fact in &reference.status.block {
        if !policy.status.block.contains(fact) {
            violations.push(format!("status blocks on {fact}"));
        }
    }
    if !violations.is_empty() {
        return Err(ProofPlannerError::with_detail(
            "PROOF_PLANNER_POLICY_BELOW_MINIMUM",
            violations.join("; "),
        ));
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EvidenceKindSemanticProjection<'a> {
    id: &'a str,
    weight: EvidenceWeight,
    binding: EvidenceBinding,
    subjects: Vec<&'static str>,
    verification: EvidenceVerification,
    semantics_version: u32,
}

/// Port of `evidenceKindSemanticDigest` (`src/proof-planner/policy.ts:686`).
pub fn evidence_kind_semantic_digest(spec: &EvidenceKindSpec) -> Result<String, ProofPlannerError> {
    let mut subjects: Vec<&'static str> = spec.subjects.iter().map(|s| s.as_str()).collect();
    subjects.sort_by(|a, b| compare_ordinal(a, b));
    let proj = EvidenceKindSemanticProjection {
        id: &spec.id,
        weight: spec.weight,
        binding: spec.binding,
        subjects,
        verification: spec.verification,
        semantics_version: spec.semantics_version,
    };
    sha256_canonical_serializable(&proj).map_err(|detail| {
        ProofPlannerError::with_detail("PROOF_PLANNER_INTERNAL_DIGEST_ERROR", detail)
    })
}

/// Port of `assurancePolicyDigest` (`src/proof-planner/policy.ts:697`).
pub fn assurance_policy_digest(policy: &AssurancePolicy) -> Result<String, ProofPlannerError> {
    sha256_canonical_serializable(policy).map_err(|detail| {
        ProofPlannerError::with_detail("PROOF_PLANNER_INTERNAL_DIGEST_ERROR", detail)
    })
}
