//! Additional integration tests covering all remaining scenarios from `tests/proof-planner.test.ts`:
//! signal classification edge cases, impact bound rules, facts beyond defaults,
//! claims/boundaries/subjects, and carry-over edge cases.

#![forbid(unsafe_code)]

use assertledger_proof_planner::canonical::sha256_str;
use assertledger_proof_planner::carry_over::carry_over_evidence;
use assertledger_proof_planner::model::{
    AnalysisCompleteness, AnalysisMethod, AnalysisUncertainty, AssuranceClaim, AssuranceLevel,
    AttributionBasis, BehaviorChange, Boundary, CausalWitness, ChangeImpact, ClaimCriticality,
    ClaimKind, ClaimScope, Coverage, EvidenceSubject, ExercisesImpacted, ImpactAnalysis,
    ImpactRevision, ImpactUnknown, PROOF_PLANNER_SCHEMA_VERSION, ProofSignal, Reversibility,
    SignalName, Surface, SurfaceReach, SurfaceRole, SurfaceRuntime,
};
use assertledger_proof_planner::plan::{
    AssurancePlan, ImpactBound, PlanAssuranceInput, PlanStatus, SignalClassificationName,
    plan_assurance,
};
use assertledger_proof_planner::policy::{AssurancePolicy, default_assurance_policy};
use std::collections::BTreeSet;

fn base_rev() -> String {
    "0".repeat(40)
}
fn r1() -> String {
    "1".repeat(40)
}
fn r2() -> String {
    "2".repeat(40)
}
fn digest(label: &str) -> String {
    sha256_str(label)
}

fn surf(id: &str) -> Surface {
    Surface {
        id: id.to_string(),
        role: SurfaceRole::Product,
        reach: SurfaceReach::Direct,
        runtime: SurfaceRuntime::OfflineAnalysis,
        boundaries: Vec::new(),
        behavior_change: BehaviorChange::None,
        coverage: Coverage::Tested,
        environment_sensitive: false,
        content_digest: Some(digest(&format!("{id}@1"))),
        exercises: None,
    }
}

fn imp(surfaces: Vec<Surface>) -> ChangeImpact {
    ChangeImpact {
        schema_version: PROOF_PLANNER_SCHEMA_VERSION.to_string(),
        revision: ImpactRevision {
            id: r1(),
            baseline: base_rev(),
            runtime_tree_digest: Some(digest("tree@1")),
        },
        surfaces,
        analysis: ImpactAnalysis {
            method: AnalysisMethod::StaticGraph,
            completeness: AnalysisCompleteness::Complete,
            uncertainty: AnalysisUncertainty::Low,
            unknowns: Vec::new(),
            omitted_surface_count: 0,
        },
        reversibility: Reversibility::Reversible,
        causal_witness: CausalWitness::Available,
    }
}

fn clm(id: &str, surfaces: &[&str]) -> AssuranceClaim {
    AssuranceClaim {
        id: id.to_string(),
        statement: format!("claim {id}"),
        kind: ClaimKind::Behavior,
        criticality: ClaimCriticality::Standard,
        scope: ClaimScope::Local,
        surfaces: surfaces.iter().map(|s| (*s).to_string()).collect(),
    }
}

fn sig(id: &str, name: SignalName) -> ProofSignal {
    ProofSignal {
        id: id.to_string(),
        revision: r1(),
        baseline: None,
        runtime_tree_digest: None,
        signal: name,
        surfaces: Vec::new(),
        exercises_impacted_surfaces: ExercisesImpacted::No,
        attribution: Vec::new(),
        detail: "observed in CI".to_string(),
    }
}

fn req_kinds(plan: &AssurancePlan) -> Vec<String> {
    plan.required_evidence
        .iter()
        .map(|e| e.kind.clone())
        .collect()
}

fn rec_kinds(plan: &AssurancePlan) -> Vec<String> {
    plan.recommended_evidence
        .iter()
        .map(|e| e.kind.clone())
        .collect()
}

fn replay_surfaces() -> Vec<Surface> {
    let mut s1 = surf("channel/replay-safe-keys");
    s1.boundaries = vec![Boundary::Replay];
    s1.behavior_change = BehaviorChange::Fix;
    let mut s2 = surf("channel/replay-fold");
    s2.reach = SurfaceReach::Transitive;
    s2.boundaries = vec![Boundary::Replay, Boundary::Analysis];
    s2.behavior_change = BehaviorChange::Suspected;
    let mut s3 = surf("channel/replay-safe-keys.test");
    s3.role = SurfaceRole::Test;
    s3.runtime = SurfaceRuntime::Build;
    s3.exercises = Some(vec![
        "channel/replay-safe-keys".to_string(),
        "channel/replay-fold".to_string(),
    ]);
    let mut s4 = surf("docs/live-active-status.md");
    s4.role = SurfaceRole::Documentation;
    s4.runtime = SurfaceRuntime::None;
    vec![s1, s2, s3, s4]
}

fn replay_claims() -> Vec<AssuranceClaim> {
    let mut c3 = clm("live-decoder-pins-unchanged", &["channel/live-pins"]);
    c3.kind = ClaimKind::Invariant;
    c3.criticality = ClaimCriticality::Critical;
    c3.scope = ClaimScope::System;
    vec![
        clm("replay-keeps-carrier-epochs", &["channel/replay-safe-keys"]),
        clm("fold-decodes-achievements", &["channel/replay-fold"]),
        c3,
    ]
}

fn replay_input() -> PlanAssuranceInput {
    PlanAssuranceInput {
        impact: imp(replay_surfaces()),
        claims: Some(replay_claims()),
        signals: None,
        policy: None,
    }
}

fn bugfix_input() -> PlanAssuranceInput {
    let mut p = surf("billing/rounding");
    p.behavior_change = BehaviorChange::Fix;
    let mut t = surf("billing/rounding.test");
    t.role = SurfaceRole::Test;
    t.runtime = SurfaceRuntime::Build;
    t.exercises = Some(vec!["billing/rounding".to_string()]);
    PlanAssuranceInput {
        impact: imp(vec![p, t]),
        claims: Some(vec![clm("rounding-half-even", &["billing/rounding"])]),
        signals: None,
        policy: None,
    }
}

#[test]
fn signals_product_vs_infrastructure_and_other_revision_carry() {
    // Retried failure on changed test cannot be laundered
    let mut retried_in = replay_input();
    let mut s = sig("slow", SignalName::Timeout);
    s.surfaces = vec!["channel/replay-safe-keys.test".to_string()];
    s.exercises_impacted_surfaces = ExercisesImpacted::No;
    s.attribution = vec![
        AttributionBasis::PassesOnSameRevision,
        AttributionBasis::OutsideImpact,
        AttributionBasis::DeclaredEnvironmentFactor,
    ];
    retried_in.signals = Some(vec![s]);
    let retried = plan_assurance(&retried_in).expect("plan");
    assert_eq!(retried.signals[0].exercises, ExercisesImpacted::Yes);
    assert_eq!(
        retried.signals[0].classification,
        SignalClassificationName::Unattributed
    );
    assert_eq!(retried.status, PlanStatus::Hold);

    // Reproduces on baseline attributes to proof-infrastructure + requires FAILURE_ATTRIBUTION
    let mut repro_in = replay_input();
    let mut s = sig("slow", SignalName::Timeout);
    s.surfaces = vec!["channel/replay-safe-keys.test".to_string()];
    s.exercises_impacted_surfaces = ExercisesImpacted::Yes;
    s.attribution = vec![AttributionBasis::ReproducesOnBaseline];
    repro_in.signals = Some(vec![s]);
    let repro = plan_assurance(&repro_in).expect("plan");
    assert_eq!(
        repro.signals[0].classification,
        SignalClassificationName::ProofInfrastructure
    );
    assert_eq!(repro.status, PlanStatus::Prove);
    let attr = repro
        .required_evidence
        .iter()
        .find(|e| e.kind == "FAILURE_ATTRIBUTION")
        .expect("FAILURE_ATTRIBUTION");
    assert_eq!(attr.because, vec!["observed:baseline-reproduction"]);
    assert_eq!(attr.surfaces, vec!["channel/replay-safe-keys.test"]);

    // Regression blocks unless pre-existing on baseline
    let mut reg_in = bugfix_input();
    let mut r = sig("r", SignalName::Regression);
    r.surfaces = vec!["billing/rounding".to_string()];
    reg_in.signals = Some(vec![r.clone()]);
    assert_eq!(
        plan_assurance(&reg_in).expect("plan").status,
        PlanStatus::Blocked
    );

    r.attribution = vec![AttributionBasis::ReproducesOnBaseline];
    reg_in.signals = Some(vec![r]);
    let pre = plan_assurance(&reg_in).expect("plan");
    assert_eq!(pre.status, PlanStatus::Prove);
    assert_eq!(
        pre.signals[0].classification,
        SignalClassificationName::PreExisting
    );
    assert!(
        pre.residual_uncertainty
            .iter()
            .any(|u| u.id == "signal.r.pre-existing")
    );

    // Unplanned impact absorbed once declared
    let mut abs_in = replay_input();
    let mut live_pins = surf("channel/live-pins");
    live_pins.reach = SurfaceReach::Transitive;
    live_pins.runtime = SurfaceRuntime::Live;
    abs_in.impact.surfaces.push(live_pins);
    let mut u = sig("u", SignalName::UnplannedImpact);
    u.surfaces = vec!["channel/live-pins".to_string()];
    abs_in.signals = Some(vec![u]);
    let absorbed = plan_assurance(&abs_in).expect("plan");
    assert_eq!(
        absorbed.signals[0].classification,
        SignalClassificationName::Absorbed
    );
    assert_eq!(absorbed.status, PlanStatus::Prove);

    // Other-revision carried when same baseline + runtime tree and unresolved
    let mut carried_in = bugfix_input();
    let mut old_reg = sig("old", SignalName::Regression);
    old_reg.revision = r2();
    old_reg.baseline = Some(base_rev());
    old_reg.runtime_tree_digest = Some(digest("tree@1"));
    old_reg.surfaces = vec!["billing/rounding".to_string()];
    carried_in.signals = Some(vec![old_reg]);
    let carried = plan_assurance(&carried_in).expect("plan");
    assert_eq!(carried.status, PlanStatus::Blocked);
    assert_eq!(
        carried.signals[0].classification,
        SignalClassificationName::Product
    );
    assert!(
        carried.signals[0]
            .reason
            .starts_with("carried from revision 2")
    );

    // Resolved signal from another revision stays other-revision
    let mut resolved_other = bugfix_input();
    let mut periph = sig("peripheral", SignalName::Timeout);
    periph.revision = r2();
    periph.baseline = Some(base_rev());
    periph.runtime_tree_digest = Some(digest("tree@1"));
    periph.surfaces = vec!["elsewhere/job".to_string()];
    periph.attribution = vec![AttributionBasis::OutsideImpact];
    resolved_other.signals = Some(vec![periph]);
    let res_other = plan_assurance(&resolved_other).expect("plan");
    assert_eq!(res_other.status, PlanStatus::Prove);
    assert_eq!(
        res_other.signals[0].classification,
        SignalClassificationName::OtherRevision
    );
    assert!(!req_kinds(&res_other).contains(&"AFFECTED_JOB_RERUN".to_string()));
}

#[test]
fn facts_beyond_defaults_and_claims_boundaries() {
    // Reversibility costly -> P3, irreversible -> P4 with ROLLBACK_PLAN scoped to runtime
    let mut costly = bugfix_input();
    costly.impact.reversibility = Reversibility::Costly;
    assert_eq!(
        plan_assurance(&costly).expect("plan").level,
        AssuranceLevel::P3
    );
    let mut irrev = bugfix_input();
    irrev.impact.reversibility = Reversibility::Irreversible;
    let irrev_plan = plan_assurance(&irrev).expect("plan");
    assert_eq!(irrev_plan.level, AssuranceLevel::P4);
    assert_eq!(
        irrev_plan
            .required_evidence
            .iter()
            .find(|e| e.kind == "ROLLBACK_PLAN")
            .expect("ROLLBACK_PLAN")
            .surfaces,
        vec!["billing/rounding"]
    );

    // Witness infeasible substitutes PRODUCTION_PATH_TEST + TARGETED_CORPUS
    let mut inf = bugfix_input();
    inf.impact.causal_witness = CausalWitness::Infeasible;
    let inf_plan = plan_assurance(&inf).expect("plan");
    assert_eq!(inf_plan.level, AssuranceLevel::P3);
    assert!(req_kinds(&inf_plan).contains(&"PRODUCTION_PATH_TEST".to_string()));
    assert!(req_kinds(&inf_plan).contains(&"TARGETED_CORPUS".to_string()));
    assert!(!req_kinds(&inf_plan).contains(&"CAUSAL_WITNESS".to_string()));
    assert!(rec_kinds(&inf_plan).contains(&"INDEPENDENT_REVIEW".to_string()));
    assert!(
        inf_plan
            .residual_uncertainty
            .iter()
            .any(|u| u.id == "witness.infeasible")
    );

    // Environment-sensitive behavior requires MULTI_ENVIRONMENT
    let mut env_s = surf("sched/clock");
    env_s.behavior_change = BehaviorChange::Fix;
    env_s.environment_sensitive = true;
    let env_plan = plan_assurance(&PlanAssuranceInput {
        impact: imp(vec![env_s]),
        claims: None,
        signals: None,
        policy: None,
    })
    .expect("plan");
    assert!(req_kinds(&env_plan).contains(&"MULTI_ENVIRONMENT".to_string()));

    // Critical oracle changed -> P3 proof-infrastructure + ORACLE_WITNESS + INDEPENDENT_REVIEW
    let mut pins_test = surf("channel/live-pins.test");
    pins_test.role = SurfaceRole::Test;
    pins_test.runtime = SurfaceRuntime::Build;
    pins_test.behavior_change = BehaviorChange::Fix;
    pins_test.exercises = Some(vec!["channel/live-pins".to_string()]);
    let mut pins_claim = clm("live-decoder-pins-unchanged", &["channel/live-pins"]);
    pins_claim.kind = ClaimKind::Invariant;
    pins_claim.criticality = ClaimCriticality::Critical;
    pins_claim.scope = ClaimScope::System;
    let oracle_plan = plan_assurance(&PlanAssuranceInput {
        impact: imp(vec![pins_test]),
        claims: Some(vec![pins_claim]),
        signals: None,
        policy: None,
    })
    .expect("plan");
    assert_eq!(oracle_plan.level, AssuranceLevel::P3);
    assert_eq!(
        oracle_plan.level_by_subject[0].subject,
        EvidenceSubject::ProofInfrastructure
    );
    assert_eq!(
        req_kinds(&oracle_plan),
        vec![
            "AFFECTED_JOB_RERUN",
            "GATE_DELTA_REVIEW",
            "INDEPENDENT_REVIEW",
            "ORACLE_WITNESS",
            "REVISION_IDENTITY",
            "STATIC_CHECKS",
        ]
    );
    assert!(oracle_plan.unaffected_claims.is_empty());

    // Documentation claim when documented behavior changes
    let mut readme = clm("readme-exit-code-table", &["cli/exit-codes"]);
    readme.kind = ClaimKind::Documentation;
    readme.criticality = ClaimCriticality::High;
    readme.scope = ClaimScope::System;
    let mut cli_s = surf("cli/exit-codes");
    cli_s.behavior_change = BehaviorChange::Feature;
    cli_s.boundaries = vec![Boundary::PublicApi];
    let doc_plan = plan_assurance(&PlanAssuranceInput {
        impact: imp(vec![cli_s]),
        claims: Some(vec![readme]),
        signals: None,
        policy: None,
    })
    .expect("plan");
    assert!(req_kinds(&doc_plan).contains(&"DOCUMENTATION_CHECK".to_string()));
    assert!(doc_plan.unaffected_claims.is_empty());

    // Security/admission boundaries on proof-infrastructure -> P4
    let mut rel = surf("github/workflows/release.yml");
    rel.role = SurfaceRole::ProofInfrastructure;
    rel.runtime = SurfaceRuntime::Build;
    rel.boundaries = vec![Boundary::Security, Boundary::Admission];
    rel.behavior_change = BehaviorChange::Feature;
    let rel_plan = plan_assurance(&PlanAssuranceInput {
        impact: imp(vec![rel]),
        claims: None,
        signals: None,
        policy: None,
    })
    .expect("plan");
    assert_eq!(rel_plan.level, AssuranceLevel::P4);
    assert!(req_kinds(&rel_plan).contains(&"INDEPENDENT_REVIEW".to_string()));
    assert!(req_kinds(&rel_plan).contains(&"SYSTEM_REQUALIFICATION".to_string()));
}

#[test]
fn carry_over_conservative_and_observation_key_edge_cases() {
    // Rebased -> reusable empty
    let r1_plan = plan_assurance(&replay_input()).expect("r1");
    let mut rebased_in = replay_input();
    rebased_in.impact.revision.id = r2();
    rebased_in.impact.revision.baseline = "4".repeat(40);
    let rebased_carry = carry_over_evidence(&r1_plan, &plan_assurance(&rebased_in).expect("r2"));
    assert!(rebased_carry.reusable.is_empty());

    // Missing surface digest -> "surface digest unknown"
    let mut no_dig_1 = replay_input();
    no_dig_1.impact.surfaces[0].content_digest = None;
    let mut no_dig_2 = no_dig_1.clone();
    no_dig_2.impact.revision.id = r2();
    let no_dig_carry = carry_over_evidence(
        &plan_assurance(&no_dig_1).expect("p1"),
        &plan_assurance(&no_dig_2).expect("p2"),
    );
    assert!(
        no_dig_carry
            .must_produce
            .iter()
            .any(|e| { e.kind == "CAUSAL_WITNESS" && e.reason == "surface digest unknown" })
    );

    // Unscoped failure within same revision vs different observation
    let mut with_t = replay_input();
    let mut t = sig("t", SignalName::Timeout);
    t.attribution = vec![AttributionBasis::PassesOnSameRevision];
    with_t.signals = Some(vec![t.clone()]);
    let p_t = plan_assurance(&with_t).expect("pt");

    let mut with_tu = replay_input();
    with_tu.signals = Some(vec![t, sig("u", SignalName::UnexpectedBehavior)]);
    let p_tu = plan_assurance(&with_tu).expect("ptu");
    let carry_tu = carry_over_evidence(&p_t, &p_tu);
    let fa = carry_tu
        .must_produce
        .iter()
        .find(|e| e.kind == "FAILURE_ATTRIBUTION")
        .expect("FAILURE_ATTRIBUTION");
    assert!(fa.surfaces.is_empty());
    assert!(fa.reason.contains("unresolved (u)"));
    assert!(carry_tu.reusable.iter().any(|e| e.kind == "STATIC_CHECKS"));

    // Execution-context reclassification in next plan widens previous signal
    let mut cfg_prod = surf("config/runtime.env");
    cfg_prod.runtime = SurfaceRuntime::Build;
    let mut prev_in = replay_input();
    prev_in.impact.surfaces.push(cfg_prod);
    let mut reg_sig = sig("r", SignalName::Regression);
    reg_sig.surfaces = vec!["config/runtime.env".to_string()];
    prev_in.signals = Some(vec![reg_sig]);
    let prev_plan = plan_assurance(&prev_in).expect("prev");

    let mut cfg_ec = surf("config/runtime.env");
    cfg_ec.role = SurfaceRole::ExecutionContext;
    cfg_ec.runtime = SurfaceRuntime::Build;
    let mut next_in = replay_input();
    next_in.impact.revision.id = r2();
    next_in.impact.surfaces.push(cfg_ec);
    let next_plan = plan_assurance(&next_in).expect("next");
    let widened = carry_over_evidence(&prev_plan, &next_plan);
    assert!(widened.reusable.is_empty());

    // Accounts for every required kind and surface of the next plan
    let mut partial_in = replay_input();
    partial_in.impact.analysis.completeness = AnalysisCompleteness::Partial;
    partial_in.impact.analysis.unknowns = vec![ImpactUnknown {
        description: "dynamic dispatch".to_string(),
        surfaces: vec!["channel/replay-safe-keys".to_string()],
    }];
    let p_part = plan_assurance(&partial_in).expect("partial");
    assert_eq!(p_part.impact_bound, ImpactBound::BoundedUncertain);
    let carry_self = carry_over_evidence(&p_part, &p_part);
    let all_entries: Vec<_> = carry_self
        .reusable
        .iter()
        .chain(carry_self.must_produce.iter())
        .collect();
    let entry_kinds: BTreeSet<&str> = all_entries.iter().map(|e| e.kind.as_str()).collect();
    let next_kinds: BTreeSet<&str> = p_part
        .required_evidence
        .iter()
        .map(|e| e.kind.as_str())
        .collect();
    assert_eq!(entry_kinds, next_kinds);

    // Stricter policy with runtime-tree answer checks observation key across revisions
    let mut suite_policy: AssurancePolicy = default_assurance_policy();
    suite_policy.id = "example.suite-on-infrastructure-failure".to_string();
    for trigger in &mut suite_policy.triggers {
        if trigger.fact == "observed:infrastructure-failure" {
            trigger.require.push("FULL_TEST_SUITE".to_string());
        }
    }
    let attr_at = |rev: String, sig_id: &str| {
        let mut inp = replay_input();
        inp.impact.revision.id = rev.clone();
        inp.policy = Some(suite_policy.clone());
        let mut s = sig(sig_id, SignalName::Timeout);
        s.revision = rev;
        s.surfaces = vec!["elsewhere/job".to_string()];
        s.attribution = vec![AttributionBasis::OutsideImpact];
        inp.signals = Some(vec![s]);
        plan_assurance(&inp).expect("plan")
    };
    let suite_carry = carry_over_evidence(&attr_at(r1(), "a"), &attr_at(r2(), "b"));
    let suite_entry = suite_carry
        .must_produce
        .iter()
        .find(|e| e.kind == "FULL_TEST_SUITE")
        .expect("FULL_TEST_SUITE");
    assert!(suite_entry.reason.contains("answers an observation"));
}
