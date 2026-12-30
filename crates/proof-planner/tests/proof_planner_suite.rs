//! Comprehensive behavioral test suite mirroring `tests/proof-planner.test.ts`.
//! Covers decisions A-G, product vs proof-infrastructure signals, planner properties,
//! impact bounds, claims/boundaries/subjects, evidence carry-over, policy governance,
//! input validation, and human-readable plan rendering.

#![forbid(unsafe_code)]
#![expect(
    clippy::panic,
    clippy::cognitive_complexity,
    reason = "Integration test helpers and multi-assertion scenarios"
)]

use assertledger_proof_planner::canonical::sha256_str;
use assertledger_proof_planner::carry_over::{EvidenceCarryOver, carry_over_evidence};
use assertledger_proof_planner::model::{
    AnalysisCompleteness, AnalysisMethod, AnalysisUncertainty, AssuranceClaim, AssuranceLevel,
    AttributionBasis, BehaviorChange, Boundary, CausalWitness, ChangeImpact, ClaimCriticality,
    ClaimKind, ClaimScope, Coverage, EvidenceBinding, EvidenceSubject, EvidenceVerification,
    EvidenceWeight, ExercisesImpacted, INFRASTRUCTURE_SIGNALS, ImpactAnalysis, ImpactRevision,
    ImpactUnknown, PRODUCT_SIGNALS, PROOF_PLANNER_SCHEMA_VERSION, ProofPlannerError, ProofSignal,
    Reversibility, SignalName, Surface, SurfaceReach, SurfaceRole, SurfaceRuntime, compare_ordinal,
    compare_ordinal_num, level_at, level_index, sorted_unique, subject_of_role,
};
use assertledger_proof_planner::plan::{
    AssurancePlan, EscalationVariant, EvaluatedAgainst, ImpactBound, PlanAssuranceInput,
    PlanStatus, SignalClassificationName, is_unresolved_signal, plan_assurance,
    plan_assurance_value,
};
use assertledger_proof_planner::policy::{
    AssurancePolicy, PolicyBaseline, PolicyFloor, assurance_policy_digest,
    default_assurance_policy, evidence_kind_semantic_digest, fact_ids, is_fact_id,
    parse_assurance_policy, parse_assurance_policy_value,
};
use assertledger_proof_planner::render::render_assurance_plan;
use serde_json::json;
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
fn r3() -> String {
    "3".repeat(40)
}
fn digest(label: &str) -> String {
    sha256_str(label)
}

fn make_surface(id: &str) -> Surface {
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

fn make_analysis() -> ImpactAnalysis {
    ImpactAnalysis {
        method: AnalysisMethod::StaticGraph,
        completeness: AnalysisCompleteness::Complete,
        uncertainty: AnalysisUncertainty::Low,
        unknowns: Vec::new(),
        omitted_surface_count: 0,
    }
}

fn make_impact(surfaces: Vec<Surface>) -> ChangeImpact {
    ChangeImpact {
        schema_version: PROOF_PLANNER_SCHEMA_VERSION.to_string(),
        revision: ImpactRevision {
            id: r1(),
            baseline: base_rev(),
            runtime_tree_digest: Some(digest("tree@1")),
        },
        surfaces,
        analysis: make_analysis(),
        reversibility: Reversibility::Reversible,
        causal_witness: CausalWitness::Available,
    }
}

fn make_claim(id: &str, surfaces: &[&str]) -> AssuranceClaim {
    AssuranceClaim {
        id: id.to_string(),
        statement: format!("claim {id}"),
        kind: ClaimKind::Behavior,
        criticality: ClaimCriticality::Standard,
        scope: ClaimScope::Local,
        surfaces: surfaces.iter().map(|s| (*s).to_string()).collect(),
    }
}

fn make_signal(id: &str, name: SignalName) -> ProofSignal {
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

fn not_req_kinds(plan: &AssurancePlan) -> Vec<String> {
    plan.explicitly_not_required
        .iter()
        .map(|e| e.requirement.kind.clone())
        .collect()
}

fn undet_kinds(plan: &AssurancePlan) -> Vec<String> {
    plan.undetermined_evidence
        .iter()
        .map(|e| e.requirement.kind.clone())
        .collect()
}

fn product_required(plan: &AssurancePlan) -> Vec<String> {
    plan.required_evidence
        .iter()
        .filter(|e| e.subjects.contains(&EvidenceSubject::Product))
        .map(|e| format!("{}:{}", e.kind, e.surfaces.join(",")))
        .collect()
}

fn broad_and_ceremony() -> Vec<String> {
    default_assurance_policy()
        .evidence
        .into_iter()
        .filter(|spec| spec.weight != EvidenceWeight::Targeted)
        .map(|spec| spec.id)
        .collect()
}

fn assert_includes(actual: &[String], expected: &[&str]) {
    let missing: Vec<&str> = expected
        .iter()
        .copied()
        .filter(|e| !actual.iter().any(|a| a == e))
        .collect();
    assert!(missing.is_empty(), "missing {missing:?} in {actual:?}");
}

fn assert_includes_owned(actual: &[String], expected: &[String]) {
    let refs: Vec<&str> = expected.iter().map(String::as_str).collect();
    assert_includes(actual, &refs);
}

fn assert_excludes(actual: &[String], forbidden: &[&str]) {
    let present: Vec<&str> = forbidden
        .iter()
        .copied()
        .filter(|e| actual.iter().any(|a| a == e))
        .collect();
    assert!(present.is_empty(), "unexpected {present:?} in {actual:?}");
}

fn must_produce_kinds(carry: &EvidenceCarryOver) -> Vec<String> {
    let set: BTreeSet<String> = carry.must_produce.iter().map(|e| e.kind.clone()).collect();
    set.into_iter().collect()
}

fn reusable_kinds(carry: &EvidenceCarryOver) -> Vec<String> {
    carry.reusable.iter().map(|e| e.kind.clone()).collect()
}

fn must_plan(input: &PlanAssuranceInput) -> AssurancePlan {
    match plan_assurance(input) {
        Ok(plan) => plan,
        Err(err) => panic!("plan_assurance failed unexpectedly: {err}"),
    }
}

fn docs_only() -> PlanAssuranceInput {
    let mut s = make_surface("docs/guide.md");
    s.role = SurfaceRole::Documentation;
    s.runtime = SurfaceRuntime::None;
    PlanAssuranceInput {
        impact: make_impact(vec![s]),
        claims: None,
        signals: None,
        policy: None,
    }
}

fn local_refactor() -> PlanAssuranceInput {
    let mut c = make_claim("duration-format-equivalence", &["lib/duration-format"]);
    c.kind = ClaimKind::Equivalence;
    PlanAssuranceInput {
        impact: make_impact(vec![make_surface("lib/duration-format")]),
        claims: Some(vec![c]),
        signals: None,
        policy: None,
    }
}

fn local_bugfix() -> PlanAssuranceInput {
    let mut prod = make_surface("billing/rounding");
    prod.behavior_change = BehaviorChange::Fix;
    let mut test = make_surface("billing/rounding.test");
    test.role = SurfaceRole::Test;
    test.runtime = SurfaceRuntime::Build;
    test.exercises = Some(vec!["billing/rounding".to_string()]);
    PlanAssuranceInput {
        impact: make_impact(vec![prod, test]),
        claims: Some(vec![make_claim(
            "rounding-half-even",
            &["billing/rounding"],
        )]),
        signals: None,
        policy: None,
    }
}

fn replay_fix_surfaces() -> Vec<Surface> {
    let mut s1 = make_surface("channel/replay-safe-keys");
    s1.boundaries = vec![Boundary::Replay];
    s1.behavior_change = BehaviorChange::Fix;

    let mut s2 = make_surface("channel/replay-fold");
    s2.reach = SurfaceReach::Transitive;
    s2.boundaries = vec![Boundary::Replay, Boundary::Analysis];
    s2.behavior_change = BehaviorChange::Suspected;

    let mut s3 = make_surface("channel/replay-safe-keys.test");
    s3.role = SurfaceRole::Test;
    s3.runtime = SurfaceRuntime::Build;
    s3.exercises = Some(vec![
        "channel/replay-safe-keys".to_string(),
        "channel/replay-fold".to_string(),
    ]);

    let mut s4 = make_surface("docs/live-active-status.md");
    s4.role = SurfaceRole::Documentation;
    s4.runtime = SurfaceRuntime::None;

    vec![s1, s2, s3, s4]
}

fn replay_claims() -> Vec<AssuranceClaim> {
    let mut c3 = make_claim("live-decoder-pins-unchanged", &["channel/live-pins"]);
    c3.kind = ClaimKind::Invariant;
    c3.criticality = ClaimCriticality::Critical;
    c3.scope = ClaimScope::System;
    vec![
        make_claim("replay-keeps-carrier-epochs", &["channel/replay-safe-keys"]),
        make_claim("fold-decodes-achievements", &["channel/replay-fold"]),
        c3,
    ]
}

fn replay_bounded() -> PlanAssuranceInput {
    PlanAssuranceInput {
        impact: make_impact(replay_fix_surfaces()),
        claims: Some(replay_claims()),
        signals: None,
        policy: None,
    }
}

fn live_decoder() -> PlanAssuranceInput {
    let mut s = make_surface("protocol/live-decoder");
    s.runtime = SurfaceRuntime::Live;
    s.boundaries = vec![Boundary::Protocol];
    s.behavior_change = BehaviorChange::Fix;
    PlanAssuranceInput {
        impact: make_impact(vec![s]),
        claims: None,
        signals: None,
        policy: None,
    }
}

fn tactical_decision() -> PlanAssuranceInput {
    let mut s = make_surface("decision/tactics");
    s.runtime = SurfaceRuntime::Live;
    s.boundaries = vec![Boundary::Decision];
    s.behavior_change = BehaviorChange::Feature;
    PlanAssuranceInput {
        impact: make_impact(vec![s]),
        claims: None,
        signals: None,
        policy: None,
    }
}

fn benchmark_claim() -> PlanAssuranceInput {
    let mut s = make_surface("benchmarks/holdout-evaluator");
    s.role = SurfaceRole::Evaluation;
    s.boundaries = vec![Boundary::Benchmark, Boundary::Holdout];
    s.behavior_change = BehaviorChange::Feature;
    let mut c = make_claim("detection-gain", &["benchmarks/holdout-evaluator"]);
    c.kind = ClaimKind::Empirical;
    c.criticality = ClaimCriticality::High;
    c.scope = ClaimScope::System;
    PlanAssuranceInput {
        impact: make_impact(vec![s]),
        claims: Some(vec![c]),
        signals: None,
        policy: None,
    }
}

fn ceiling_repair() -> PlanAssuranceInput {
    let mut s = make_surface("mechanics/catalog-prefix.property.test");
    s.role = SurfaceRole::Test;
    s.runtime = SurfaceRuntime::Build;
    s.behavior_change = BehaviorChange::Fix;
    s.environment_sensitive = true;
    s.exercises = Some(vec!["mechanics/catalog".to_string()]);
    PlanAssuranceInput {
        impact: make_impact(vec![s]),
        claims: None,
        signals: None,
        policy: None,
    }
}

fn all_scenarios() -> Vec<(&'static str, PlanAssuranceInput)> {
    vec![
        ("A_DOCS_ONLY", docs_only()),
        ("B_LOCAL_REFACTOR", local_refactor()),
        ("C_LOCAL_BUGFIX", local_bugfix()),
        ("D_REPLAY_BOUNDED", replay_bounded()),
        ("E_LIVE_DECODER", live_decoder()),
        ("E_TACTICAL_DECISION", tactical_decision()),
        ("F_BENCHMARK_CLAIM", benchmark_claim()),
        ("G_CEILING_REPAIR", ceiling_repair()),
    ]
}

#[test]
fn model_helpers_match_ts_semantics() {
    assert_eq!(
        subject_of_role(SurfaceRole::Product),
        EvidenceSubject::Product
    );
    assert_eq!(
        subject_of_role(SurfaceRole::ExecutionContext),
        EvidenceSubject::Product
    );
    assert_eq!(
        subject_of_role(SurfaceRole::Evaluation),
        EvidenceSubject::Evaluation
    );
    assert_eq!(
        subject_of_role(SurfaceRole::Test),
        EvidenceSubject::ProofInfrastructure
    );
    assert_eq!(
        subject_of_role(SurfaceRole::ProofInfrastructure),
        EvidenceSubject::ProofInfrastructure
    );
    assert_eq!(
        subject_of_role(SurfaceRole::Documentation),
        EvidenceSubject::Documentation
    );

    assert_eq!(level_index(AssuranceLevel::P0), 0);
    assert_eq!(level_index(AssuranceLevel::P5), 5);
    assert_eq!(level_at(-3), AssuranceLevel::P0);
    assert_eq!(level_at(0), AssuranceLevel::P0);
    assert_eq!(level_at(3), AssuranceLevel::P3);
    assert_eq!(level_at(99), AssuranceLevel::P5);

    // UTF-16 code unit ordering: astral U+1F600 (0xD83D 0xDE00) < U+E000 (0xE000)
    assert_eq!(compare_ordinal_num("\u{1F600}", "\u{E000}"), -1);
    assert_eq!(compare_ordinal_num("\u{E000}", "\u{1F600}"), 1);
    assert_eq!(compare_ordinal_num("abc", "abc"), 0);
    assert_eq!(
        sorted_unique(["b", "a", "b", "\u{E000}", "\u{1F600}"]),
        vec!["a", "b", "\u{1F600}", "\u{E000}"]
    );

    assert!(is_fact_id("documentation:changed"));
    assert!(is_fact_id("boundary:replay:behavior"));
    assert!(!is_fact_id("boundary:unknown:behavior"));
    assert!(!is_fact_id("not:a:fact"));
    assert_eq!(fact_ids().len(), 75);
}

#[test]
fn policy_default_digest_matches_pinned_sha256() {
    let policy = default_assurance_policy();
    let parsed = parse_assurance_policy(&policy).expect("default policy must be valid");
    assert_eq!(parsed, policy);
    let plan = must_plan(&docs_only());
    assert_eq!(
        plan.policy.digest,
        "sha256:c923203022390ffbc8726f2da3680a367e541b42383155b718dc95146f645073"
    );
    assert_eq!(
        assurance_policy_digest(&policy).expect("digest"),
        "sha256:c923203022390ffbc8726f2da3680a367e541b42383155b718dc95146f645073"
    );
}

#[test]
fn decisions_a_through_g() {
    // A: Docs only
    let plan_a = must_plan(&docs_only());
    assert_eq!(plan_a.level, AssuranceLevel::P0);
    assert_eq!(plan_a.status, PlanStatus::Prove);
    assert_eq!(plan_a.impact_bound, ImpactBound::NoProductRuntime);
    assert_eq!(req_kinds(&plan_a), vec!["DOCUMENTATION_CHECK"]);
    assert!(rec_kinds(&plan_a).is_empty());
    let mut bc = broad_and_ceremony();
    bc.sort_by(|a, b| compare_ordinal(a, b));
    assert_eq!(
        bc,
        vec![
            "BENCHMARK_PROTOCOL",
            "CONTAMINATION_CHECK",
            "FULL_CORPUS",
            "FULL_TEST_SUITE",
            "HOLDOUT_EVALUATION",
            "INDEPENDENT_REVIEW",
            "LIVE_SHADOW",
            "MULTI_ENVIRONMENT",
            "PREREGISTRATION",
            "PROVENANCE_ATTESTATION",
            "SYSTEM_REQUALIFICATION",
        ]
    );
    assert_includes_owned(&not_req_kinds(&plan_a), &bc);
    for entry in &plan_a.explicitly_not_required {
        assert_eq!(entry.evaluated_against, EvaluatedAgainst::ActualChange);
        assert!(entry.rationale.starts_with("Not required: "));
    }

    // B: Local refactor
    let plan_b = must_plan(&local_refactor());
    assert_eq!(plan_b.level, AssuranceLevel::P1);
    assert_eq!(req_kinds(&plan_b), vec!["AFFECTED_TESTS", "STATIC_CHECKS"]);
    assert_includes(
        &not_req_kinds(&plan_b),
        &["CAUSAL_WITNESS", "TARGETED_REGRESSION"],
    );
    assert_includes_owned(&not_req_kinds(&plan_b), &bc);

    let mut untested_input = local_refactor();
    untested_input.impact.surfaces[0].coverage = Coverage::Untested;
    let plan_b_untested = must_plan(&untested_input);
    assert_eq!(
        req_kinds(&plan_b_untested),
        vec!["AFFECTED_TESTS", "CHARACTERIZATION_TESTS", "STATIC_CHECKS"]
    );

    // C: Local bugfix
    let plan_c = must_plan(&local_bugfix());
    assert_eq!(plan_c.level, AssuranceLevel::P2);
    assert_eq!(
        req_kinds(&plan_c),
        vec![
            "AFFECTED_TESTS",
            "CAUSAL_WITNESS",
            "REVISION_IDENTITY",
            "STATIC_CHECKS",
            "TARGETED_REGRESSION",
        ]
    );
    let witness = plan_c
        .required_evidence
        .iter()
        .find(|e| e.kind == "CAUSAL_WITNESS")
        .expect("CAUSAL_WITNESS");
    assert_eq!(witness.surfaces, vec!["billing/rounding"]);
    assert_eq!(witness.because, vec!["product:fix"]);
    assert_includes(&not_req_kinds(&plan_c), &["TARGETED_INTEGRATION"]);

    // D: Replay bounded
    let plan_d = must_plan(&replay_bounded());
    assert_eq!(plan_d.level, AssuranceLevel::P3);
    assert_eq!(plan_d.impact_bound, ImpactBound::BoundedConfident);
    assert_eq!(
        req_kinds(&plan_d),
        vec![
            "AFFECTED_TESTS",
            "CAUSAL_WITNESS",
            "DOCUMENTATION_CHECK",
            "PRODUCTION_PATH_TEST",
            "REVISION_IDENTITY",
            "STATIC_CHECKS",
            "TARGETED_CORPUS",
            "TARGETED_INTEGRATION",
            "TARGETED_REGRESSION",
        ]
    );
    assert_includes_owned(&not_req_kinds(&plan_d), &bc);
    let full_corpus = plan_d
        .explicitly_not_required
        .iter()
        .find(|e| e.requirement.kind == "FULL_CORPUS")
        .expect("FULL_CORPUS");
    let trigger_facts: Vec<&str> = full_corpus
        .activation
        .triggers
        .iter()
        .map(|t| t.fact.as_str())
        .collect();
    assert_eq!(
        trigger_facts,
        vec![
            "boundary:decision:behavior",
            "impact:unbounded",
            "observed:corpus-divergence",
            "observed:live-runtime",
            "runtime:live:behavior",
        ]
    );
    assert_eq!(
        plan_d
            .unaffected_claims
            .iter()
            .map(|c| c.id.as_str())
            .collect::<Vec<_>>(),
        vec!["live-decoder-pins-unchanged"]
    );

    // D: Uncertain worst-case
    let mut d_uncertain = replay_bounded();
    d_uncertain.impact.analysis.uncertainty = AnalysisUncertainty::Medium;
    let plan_du = must_plan(&d_uncertain);
    assert_eq!(plan_du.impact_bound, ImpactBound::BoundedUncertain);
    assert_eq!(plan_du.level, AssuranceLevel::P3);
    assert_eq!(
        rec_kinds(&plan_du),
        vec!["CHARACTERIZATION_TESTS", "INVARIANT_CHECK"]
    );
    for entry in &plan_du.explicitly_not_required {
        assert_eq!(entry.evaluated_against, EvaluatedAgainst::WorstCase);
        assert!(entry.rationale.contains("worst case"));
    }

    // D: Unbounded
    let mut d_partial = replay_bounded();
    d_partial.impact.analysis.completeness = AnalysisCompleteness::Partial;
    let plan_dp = must_plan(&d_partial);
    assert_eq!(plan_dp.impact_bound, ImpactBound::Unbounded);
    assert!(not_req_kinds(&plan_dp).is_empty());
    assert_includes(
        &undet_kinds(&plan_dp),
        &["LIVE_SHADOW", "SYSTEM_REQUALIFICATION"],
    );
    assert!(plan_dp.unaffected_claims.is_empty());
    assert!(
        plan_dp
            .facts
            .iter()
            .any(|f| f.id == "claim:critical:transitive")
    );

    // E: Live decoder & tactical decision
    let plan_e1 = must_plan(&live_decoder());
    assert_eq!(plan_e1.level, AssuranceLevel::P4);
    assert_eq!(
        req_kinds(&plan_e1),
        vec![
            "AFFECTED_TESTS",
            "BOUNDARY_COMPATIBILITY",
            "CAUSAL_WITNESS",
            "FULL_CORPUS",
            "INDEPENDENT_REVIEW",
            "LIVE_SHADOW",
            "PRODUCTION_PATH_TEST",
            "REVISION_IDENTITY",
            "ROLLBACK_PLAN",
            "STATIC_CHECKS",
            "TARGETED_INTEGRATION",
            "TARGETED_REGRESSION",
        ]
    );

    let plan_e2 = must_plan(&tactical_decision());
    assert_eq!(plan_e2.level, AssuranceLevel::P4);
    assert_eq!(
        req_kinds(&plan_e2),
        vec![
            "ACCEPTANCE_TEST",
            "AFFECTED_TESTS",
            "FULL_CORPUS",
            "INDEPENDENT_REVIEW",
            "LIVE_SHADOW",
            "PRODUCTION_PATH_TEST",
            "REVISION_IDENTITY",
            "ROLLBACK_PLAN",
            "STATIC_CHECKS",
            "SYSTEM_REQUALIFICATION",
            "TARGETED_INTEGRATION",
            "TARGETED_REGRESSION",
        ]
    );

    // F: Benchmark claim (P5 evaluation)
    let plan_f = must_plan(&benchmark_claim());
    assert_eq!(plan_f.level, AssuranceLevel::P5);
    assert_eq!(plan_f.level_by_subject.len(), 1);
    assert_eq!(
        plan_f.level_by_subject[0].subject,
        EvidenceSubject::Evaluation
    );
    assert_eq!(plan_f.level_by_subject[0].level, AssuranceLevel::P5);
    assert_eq!(
        req_kinds(&plan_f),
        vec![
            "AFFECTED_TESTS",
            "BENCHMARK_PROTOCOL",
            "CONTAMINATION_CHECK",
            "HOLDOUT_EVALUATION",
            "INDEPENDENT_REVIEW",
            "PREREGISTRATION",
            "PROVENANCE_ATTESTATION",
            "REVISION_IDENTITY",
            "STATIC_CHECKS",
        ]
    );
    assert_excludes(
        &req_kinds(&plan_f),
        &[
            "CAUSAL_WITNESS",
            "INVARIANT_CHECK",
            "LIVE_SHADOW",
            "PRODUCTION_PATH_TEST",
            "SYSTEM_REQUALIFICATION",
            "TARGETED_INTEGRATION",
        ],
    );

    // G: Ceiling repair
    for role in [SurfaceRole::Test, SurfaceRole::ProofInfrastructure] {
        let mut g = ceiling_repair();
        g.impact.surfaces[0].role = role;
        let plan_g = must_plan(&g);
        assert_eq!(plan_g.level, AssuranceLevel::P1);
        assert_eq!(
            req_kinds(&plan_g),
            vec!["AFFECTED_JOB_RERUN", "GATE_DELTA_REVIEW", "STATIC_CHECKS"]
        );
    }
}

#[test]
fn properties_catalog_partition_signals_escalations_and_determinism() {
    let expected_catalog: Vec<String> = {
        let mut ids: Vec<String> = default_assurance_policy()
            .evidence
            .into_iter()
            .map(|s| s.id)
            .collect();
        ids.sort_by(|a, b| compare_ordinal(a, b));
        ids
    };

    for (name, input) in all_scenarios() {
        let mut medium = input.clone();
        medium.impact.analysis.uncertainty = AnalysisUncertainty::Medium;
        let mut unknown = input.clone();
        unknown.impact.analysis.completeness = AnalysisCompleteness::Unknown;

        for variant in [&input, &medium, &unknown] {
            let plan = must_plan(variant);
            let mut all = Vec::new();
            all.extend(req_kinds(&plan));
            all.extend(rec_kinds(&plan));
            all.extend(not_req_kinds(&plan));
            all.extend(undet_kinds(&plan));
            all.sort_by(|a, b| compare_ordinal(a, b));
            assert_eq!(
                all, expected_catalog,
                "catalog partition mismatch on {name}"
            );
        }
    }

    // Product signal monotonicity and reactivity + infrastructure isolation
    for (name, input) in all_scenarios() {
        let quiet = must_plan(&input);
        let direct: Vec<String> = input
            .impact
            .surfaces
            .iter()
            .filter(|s| s.reach == SurfaceReach::Direct)
            .map(|s| s.id.clone())
            .collect();
        for product in PRODUCT_SIGNALS {
            let mut sig = make_signal(
                &format!("probe.{}", product.as_str()),
                product.as_signal_name(),
            );
            sig.surfaces = match product {
                assertledger_proof_planner::model::ProductSignal::UnplannedImpact => {
                    vec!["probe.unplanned".to_string()]
                }
                assertledger_proof_planner::model::ProductSignal::UnknownDependency => Vec::new(),
                _ => direct.clone(),
            };
            sig.exercises_impacted_surfaces = ExercisesImpacted::Yes;
            let mut with_sig = input.clone();
            with_sig.signals = Some(vec![sig]);
            let loud = must_plan(&with_sig);
            assert!(
                loud.level >= quiet.level,
                "{name} lowered level on {product:?}"
            );
            assert_includes_owned(&req_kinds(&loud), &req_kinds(&quiet));
        }
        for infra in INFRASTRUCTURE_SIGNALS {
            for basis in [
                AttributionBasis::OutsideImpact,
                AttributionBasis::ReproducesOnBaseline,
            ] {
                let mut sig = make_signal("peripheral", infra.as_signal_name());
                sig.surfaces = vec!["elsewhere/job".to_string()];
                sig.attribution = vec![basis];
                let mut with_sig = input.clone();
                with_sig.signals = Some(vec![sig]);
                let loud = must_plan(&with_sig);
                assert_eq!(
                    loud.signals[0].classification,
                    SignalClassificationName::ProofInfrastructure,
                    "{name} {infra:?} {basis:?}"
                );
                assert_eq!(loud.level, quiet.level);
                assert_eq!(loud.status, quiet.status);
                let mut expected_prod = product_required(&quiet);
                if basis == AttributionBasis::ReproducesOnBaseline {
                    expected_prod.push("FAILURE_ATTRIBUTION:elsewhere/job".to_string());
                }
                expected_prod.sort_by(|a, b| compare_ordinal(a, b));
                let mut actual_prod = product_required(&loud);
                actual_prod.sort_by(|a, b| compare_ordinal(a, b));
                assert_eq!(actual_prod, expected_prod);
            }
        }
    }

    // Pinned escalation rows on REPLAY_BOUNDED
    let quiet = must_plan(&replay_bounded());
    let rows: Vec<_> = quiet
        .escalations
        .iter()
        .map(|e| {
            (
                e.signal,
                e.variant,
                e.classification,
                e.resulting_level,
                e.resulting_status,
                e.adds_required.clone(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            (
                SignalName::UnexpectedBehavior,
                EscalationVariant::Product,
                SignalClassificationName::Product,
                AssuranceLevel::P4,
                PlanStatus::Hold,
                vec![
                    "CHARACTERIZATION_TESTS".to_string(),
                    "FAILURE_ATTRIBUTION".to_string(),
                    "INDEPENDENT_REVIEW".to_string(),
                ],
            ),
            (
                SignalName::UnplannedImpact,
                EscalationVariant::Product,
                SignalClassificationName::Product,
                AssuranceLevel::P3,
                PlanStatus::Hold,
                vec!["FULL_TEST_SUITE".to_string(), "INVARIANT_CHECK".to_string()],
            ),
            (
                SignalName::UnknownDependency,
                EscalationVariant::Product,
                SignalClassificationName::Product,
                AssuranceLevel::P3,
                PlanStatus::Hold,
                vec!["FULL_TEST_SUITE".to_string(), "INVARIANT_CHECK".to_string()],
            ),
            (
                SignalName::LiveRuntimeTouched,
                EscalationVariant::Product,
                SignalClassificationName::Product,
                AssuranceLevel::P4,
                PlanStatus::Prove,
                vec![
                    "FULL_CORPUS".to_string(),
                    "INDEPENDENT_REVIEW".to_string(),
                    "LIVE_SHADOW".to_string(),
                    "ROLLBACK_PLAN".to_string(),
                ],
            ),
            (
                SignalName::CorpusDivergence,
                EscalationVariant::Product,
                SignalClassificationName::Product,
                AssuranceLevel::P4,
                PlanStatus::Prove,
                vec![
                    "FAILURE_ATTRIBUTION".to_string(),
                    "FULL_CORPUS".to_string(),
                    "INDEPENDENT_REVIEW".to_string(),
                ],
            ),
            (
                SignalName::WitnessNotCausal,
                EscalationVariant::Product,
                SignalClassificationName::Product,
                AssuranceLevel::P4,
                PlanStatus::Hold,
                vec!["INDEPENDENT_REVIEW".to_string()],
            ),
            (
                SignalName::Regression,
                EscalationVariant::Product,
                SignalClassificationName::Product,
                AssuranceLevel::P3,
                PlanStatus::Blocked,
                Vec::new(),
            ),
            (
                SignalName::Timeout,
                EscalationVariant::InfrastructureAttributed,
                SignalClassificationName::ProofInfrastructure,
                AssuranceLevel::P3,
                PlanStatus::Prove,
                vec![
                    "AFFECTED_JOB_RERUN".to_string(),
                    "FAILURE_ATTRIBUTION".to_string(),
                ],
            ),
            (
                SignalName::Timeout,
                EscalationVariant::InfrastructureUnattributed,
                SignalClassificationName::Unattributed,
                AssuranceLevel::P3,
                PlanStatus::Hold,
                vec!["FAILURE_ATTRIBUTION".to_string()],
            ),
        ]
    );

    // Order & duplicate insensitivity
    let mut shuffled = replay_bounded();
    shuffled.impact.surfaces.reverse();
    for s in &mut shuffled.impact.surfaces {
        let dup = s.boundaries.clone();
        s.boundaries.extend(dup);
        s.boundaries.reverse();
    }
    if let Some(claims) = &mut shuffled.claims {
        claims.reverse();
    }
    assert_eq!(must_plan(&shuffled), quiet);
    assert!(quiet.plan_digest.starts_with("sha256:"));
    assert_eq!(quiet.plan_digest.len(), 7 + 64);

    // Unknowns tie-breaking order insensitivity
    let u1 = ImpactUnknown {
        description: "dynamic dispatch".to_string(),
        surfaces: vec!["channel/replay-safe-keys".to_string()],
    };
    let u2 = ImpactUnknown {
        description: "dynamic dispatch".to_string(),
        surfaces: vec!["channel/replay-fold".to_string()],
    };
    let mut a_unk = replay_bounded();
    a_unk.impact.analysis.completeness = AnalysisCompleteness::Partial;
    a_unk.impact.analysis.unknowns = vec![u1.clone(), u2.clone()];
    let mut b_unk = replay_bounded();
    b_unk.impact.analysis.completeness = AnalysisCompleteness::Partial;
    b_unk.impact.analysis.unknowns = vec![u2, u1];
    assert_eq!(must_plan(&a_unk).plan_digest, must_plan(&b_unk).plan_digest);
}

#[test]
fn carry_over_across_revisions_signals_and_policy_semantics() {
    let mechanics_id = "mechanics/catalog-prefix.property.test";
    let decision_id = "decision/coarse-opponent.test";

    let make_ceiling = |id: &str, role: SurfaceRole, exercises: Option<Vec<&str>>| {
        let mut s = make_surface(id);
        s.role = role;
        s.runtime = SurfaceRuntime::Build;
        s.behavior_change = BehaviorChange::Fix;
        s.environment_sensitive = true;
        s.exercises = exercises.map(|v| v.into_iter().map(String::from).collect());
        s
    };

    let make_rev = |rev_id: String, extra: Vec<Surface>| {
        let mut surfaces = replay_fix_surfaces();
        surfaces.extend(extra);
        let mut imp = make_impact(surfaces);
        imp.revision.id = rev_id;
        PlanAssuranceInput {
            impact: imp,
            claims: Some(replay_claims()),
            signals: None,
            policy: None,
        }
    };

    for role in [SurfaceRole::Test, SurfaceRole::ProofInfrastructure] {
        let mechanics = make_ceiling(mechanics_id, role, Some(vec!["mechanics/catalog"]));
        let decision = make_ceiling(decision_id, role, Some(vec!["decision/coarse-opponent"]));

        let mut in1 = make_rev(r1(), Vec::new());
        let mut t1 = make_signal("t1", SignalName::Timeout);
        t1.surfaces = vec![mechanics_id.to_string()];
        t1.attribution = vec![
            AttributionBasis::PassesOnSameRevision,
            AttributionBasis::OutsideImpact,
        ];
        in1.signals = Some(vec![t1]);
        let p1 = must_plan(&in1);

        let mut in2 = make_rev(r2(), vec![mechanics.clone()]);
        let mut t2 = make_signal("t2", SignalName::Timeout);
        t2.revision = r2();
        t2.surfaces = vec![decision_id.to_string()];
        t2.attribution = vec![
            AttributionBasis::OutsideImpact,
            AttributionBasis::DeclaredEnvironmentFactor,
        ];
        in2.signals = Some(vec![t2]);
        let p2 = must_plan(&in2);

        let p3 = must_plan(&make_rev(r3(), vec![mechanics.clone(), decision.clone()]));

        let first = carry_over_evidence(&p1, &p2);
        let second = carry_over_evidence(&p2, &p3);
        let expected = vec![
            "AFFECTED_JOB_RERUN",
            "GATE_DELTA_REVIEW",
            "REVISION_IDENTITY",
            "STATIC_CHECKS",
        ];
        assert_eq!(must_produce_kinds(&first), expected);
        assert_eq!(must_produce_kinds(&second), expected);
        assert_includes(
            &reusable_kinds(&second),
            &[
                "AFFECTED_TESTS",
                "CAUSAL_WITNESS",
                "DOCUMENTATION_CHECK",
                "PRODUCTION_PATH_TEST",
                "TARGETED_CORPUS",
                "TARGETED_INTEGRATION",
                "TARGETED_REGRESSION",
            ],
        );

        let gate_must = second
            .must_produce
            .iter()
            .find(|e| e.kind == "GATE_DELTA_REVIEW")
            .expect("GATE_DELTA_REVIEW mustProduce");
        assert_eq!(gate_must.surfaces, vec![decision_id]);
        let gate_reused = second
            .reusable
            .iter()
            .find(|e| e.kind == "GATE_DELTA_REVIEW")
            .expect("GATE_DELTA_REVIEW reusable");
        assert_eq!(gate_reused.surfaces, vec![mechanics_id]);

        // Rewording vs semanticsVersion bump
        let mut reworded = default_assurance_policy();
        for spec in &mut reworded.evidence {
            if spec.id == "CAUSAL_WITNESS" {
                spec.title = "Causal witness (reworded)".to_string();
            }
        }
        let mut redefined = default_assurance_policy();
        for spec in &mut redefined.evidence {
            if spec.id == "CAUSAL_WITNESS" {
                spec.semantics_version = 2;
            }
        }
        assert_eq!(
            evidence_kind_semantic_digest(&reworded.evidence[5]).expect("digest"),
            evidence_kind_semantic_digest(&default_assurance_policy().evidence[5]).expect("digest")
        );
        let mut in2_reword = make_rev(r2(), vec![mechanics.clone()]);
        in2_reword.policy = Some(reworded);
        let mut in2_redef = make_rev(r2(), vec![mechanics]);
        in2_redef.policy = Some(redefined);
        assert!(
            reusable_kinds(&carry_over_evidence(&p1, &must_plan(&in2_reword)))
                .contains(&"CAUSAL_WITNESS".to_string())
        );
        assert!(
            must_produce_kinds(&carry_over_evidence(&p1, &must_plan(&in2_redef)))
                .contains(&"CAUSAL_WITNESS".to_string())
        );
    }

    // Ghost signal ref refuses reuse
    let mut in_div = make_rev(r1(), Vec::new());
    let mut div = make_signal("ci", SignalName::CorpusDivergence);
    div.surfaces = vec!["channel/replay-fold".to_string()];
    in_div.signals = Some(vec![div]);
    let plan = must_plan(&in_div);
    assert!(is_unresolved_signal(&plan.signals[0]));
    let mut ghost = plan.clone();
    for fact in &mut ghost.facts {
        if fact.id.starts_with("observed:") {
            fact.refs.push("ghost".to_string());
        }
    }
    assert!(carry_over_evidence(&plan, &plan).must_produce.is_empty());
    for (prev, next) in [(&ghost, &ghost), (&plan, &ghost), (&ghost, &plan)] {
        let carry = carry_over_evidence(prev, next);
        let unlisted: Vec<String> = carry
            .must_produce
            .iter()
            .filter(|e| e.reason == "an observation behind it is not in the plan")
            .map(|e| format!("{}:{}:{}", e.kind, e.binding, e.surfaces.join(",")))
            .collect();
        assert_eq!(
            unlisted,
            vec![
                "FAILURE_ATTRIBUTION:surface-content:channel/replay-fold",
                "FULL_CORPUS:runtime-tree:channel/replay-fold",
            ]
        );
    }
}

#[test]
fn policy_governance_refuses_weakening_and_accepts_stricter() {
    let base = default_assurance_policy();
    let assert_refused = |policy: &AssurancePolicy, expected_substr: &str| {
        let err = parse_assurance_policy(policy).expect_err("expected refusal");
        assert_eq!(err.code, "PROOF_PLANNER_POLICY_BELOW_MINIMUM");
        assert!(
            err.message().contains(expected_substr),
            "expected `{expected_substr}` in `{}`",
            err.message()
        );
    };

    // Missing kind, weakened verification, weakened binding, narrowed subjects
    for (idx, spec) in base.evidence.iter().enumerate() {
        let mut dropped = base.clone();
        dropped.evidence.remove(idx);
        dropped.baselines.retain(|b| b.kind != spec.id);
        for t in &mut dropped.triggers {
            t.require.retain(|k| k != &spec.id);
            t.recommend.retain(|k| k != &spec.id);
        }
        assert_refused(&dropped, &format!("kind {} is missing", spec.id));

        if spec.verification == EvidenceVerification::Executed {
            let mut weak = base.clone();
            weak.evidence[idx].verification = EvidenceVerification::Attested;
            assert_refused(&weak, &format!("kind {} verification weakened", spec.id));
        }
        for binding in [
            EvidenceBinding::SurfaceContent,
            EvidenceBinding::RuntimeTree,
        ] {
            if binding != spec.binding {
                let mut weak = base.clone();
                weak.evidence[idx].binding = binding;
                assert_refused(&weak, &format!("kind {} binding weakened", spec.id));
            }
        }
        let other = if spec.subjects.contains(&EvidenceSubject::Documentation) {
            EvidenceSubject::Product
        } else {
            EvidenceSubject::Documentation
        };
        let mut narrow = base.clone();
        narrow.evidence[idx].subjects = vec![other];
        assert_refused(&narrow, &format!("kind {} subjects narrowed", spec.id));
    }

    // Weakened raise cap
    for cap in [AssuranceLevel::P3, AssuranceLevel::P5] {
        let mut weak = base.clone();
        weak.raises.cap = cap;
        assert_refused(&weak, "raise cap = P4");
    }

    // Stricter policy accepted
    let mut stricter = base.clone();
    stricter.id = "example.stricter".to_string();
    for spec in &mut stricter.evidence {
        if spec.id == "TARGETED_REGRESSION" {
            spec.binding = EvidenceBinding::ExactRevision;
        }
    }
    for b in &mut stricter.baselines {
        if b.kind == "INDEPENDENT_REVIEW" {
            b.level = AssuranceLevel::P3;
        }
    }
    stricter.floors.push(PolicyFloor {
        fact: "documentation:changed".to_string(),
        level: AssuranceLevel::P1,
    });
    assert_eq!(
        parse_assurance_policy(&stricter).expect("stricter valid"),
        stricter
    );

    let mut docs_strict = docs_only();
    docs_strict.policy = Some(stricter);
    assert_eq!(must_plan(&docs_strict).level, AssuranceLevel::P1);

    // Unknown evidence kind in baseline
    let mut bad_ref = base;
    bad_ref.baselines = vec![PolicyBaseline {
        level: AssuranceLevel::P1,
        kind: "NOT_A_KIND".to_string(),
    }];
    let err = parse_assurance_policy(&bad_ref).expect_err("unknown kind");
    assert_eq!(err.code, "PROOF_PLANNER_POLICY_INVALID");
    assert!(err.message().contains("unknown evidence kind NOT_A_KIND"));
}

#[test]
fn rejects_malformed_and_inconsistent_inputs_with_stable_codes() {
    // Bad revision id
    let bad_rev = json!({
        "impact": {
            "schemaVersion": "1.0.0",
            "revision": { "id": "main", "baseline": base_rev() },
            "surfaces": [{
                "id": "docs/guide.md",
                "role": "documentation",
                "reach": "direct",
                "runtime": "none",
                "boundaries": [],
                "behaviorChange": "none",
                "coverage": "tested",
                "environmentSensitive": false
            }],
            "analysis": {
                "method": "static-graph",
                "completeness": "complete",
                "uncertainty": "low",
                "unknowns": [],
                "omittedSurfaceCount": 0
            },
            "reversibility": "reversible",
            "causalWitness": "available"
        }
    });
    let err: ProofPlannerError = plan_assurance_value(&bad_rev).expect_err("bad rev");
    assert_eq!(err.code, "PROOF_PLANNER_INPUT_INVALID");

    // Duplicate surface
    let dup = PlanAssuranceInput {
        impact: make_impact(vec![make_surface("a"), make_surface("a")]),
        claims: None,
        signals: None,
        policy: None,
    };
    let err = plan_assurance(&dup).expect_err("dup surface");
    assert_eq!(err.code, "PROOF_PLANNER_INPUT_INCONSISTENT");
    assert!(err.message().contains("duplicate surface a"));

    // Reserved hypothetical prefix on signal, surface, claim
    let mut bad_sig = local_bugfix();
    bad_sig.signals = Some(vec![make_signal("hypothetical.x", SignalName::Timeout)]);
    let err = plan_assurance(&bad_sig).expect_err("reserved signal");
    assert_eq!(err.code, "PROOF_PLANNER_INPUT_INCONSISTENT");
    assert!(
        err.message()
            .contains("signal id prefix hypothetical. is reserved")
    );

    let mut bad_surf = replay_fix_surfaces();
    let mut hyp_s = make_surface("hypothetical.unplanned-surface");
    hyp_s.role = SurfaceRole::Documentation;
    hyp_s.runtime = SurfaceRuntime::None;
    bad_surf.push(hyp_s);
    let err = plan_assurance(&PlanAssuranceInput {
        impact: make_impact(bad_surf),
        claims: None,
        signals: None,
        policy: None,
    })
    .expect_err("reserved surface");
    assert_eq!(err.code, "PROOF_PLANNER_INPUT_INCONSISTENT");
    assert!(
        err.message()
            .contains("surface id prefix hypothetical. is reserved")
    );

    let mut bad_claim = local_bugfix();
    bad_claim.claims = Some(vec![make_claim(
        "hypothetical.claim",
        &["billing/rounding"],
    )]);
    let err = plan_assurance(&bad_claim).expect_err("reserved claim");
    assert_eq!(err.code, "PROOF_PLANNER_INPUT_INCONSISTENT");
    assert!(
        err.message()
            .contains("claim id prefix hypothetical. is reserved")
    );

    // Zod traps: strict object rejects unknown keys, optional rejects explicit null, unicode code points
    let unknown_key_policy = json!({ "extraKey": true });
    assert_eq!(
        parse_assurance_policy_value(&unknown_key_policy)
            .expect_err("unknown key")
            .code,
        "PROOF_PLANNER_POLICY_INVALID"
    );

    let explicit_null_optional = json!({
        "impact": {
            "schemaVersion": "1.0.0",
            "revision": { "id": r1(), "baseline": base_rev(), "runtimeTreeDigest": null },
            "surfaces": [{
                "id": "docs/guide.md",
                "role": "documentation",
                "reach": "direct",
                "runtime": "none",
                "boundaries": [],
                "behaviorChange": "none",
                "coverage": "tested",
                "environmentSensitive": false
            }],
            "analysis": {
                "method": "static-graph",
                "completeness": "complete",
                "uncertainty": "low",
                "unknowns": [],
                "omittedSurfaceCount": 0
            },
            "reversibility": "reversible",
            "causalWitness": "available"
        }
    });
    assert_eq!(
        plan_assurance_value(&explicit_null_optional)
            .expect_err("explicit null on optional")
            .code,
        "PROOF_PLANNER_INPUT_INVALID"
    );

    // Astral 1024 code points (4096 UTF-8 bytes) accepted for TextSchema; 1025 rejected
    let astral_1024 = "\u{1F600}".repeat(1_024);
    let astral_1025 = "\u{1F600}".repeat(1_025);
    let mut ok_claim = local_refactor();
    ok_claim.claims = Some(vec![AssuranceClaim {
        statement: astral_1024,
        ..make_claim("unicode-ok", &["lib/duration-format"])
    }]);
    assert!(plan_assurance(&ok_claim).is_ok());

    let mut bad_unicode_claim = local_refactor();
    bad_unicode_claim.claims = Some(vec![AssuranceClaim {
        statement: astral_1025,
        ..make_claim("unicode-too-long", &["lib/duration-format"])
    }]);
    assert_eq!(
        plan_assurance(&bad_unicode_claim)
            .expect_err("1025 code points")
            .code,
        "PROOF_PLANNER_INPUT_INVALID"
    );
}

#[test]
fn render_matches_exact_documented_output() {
    let plan = must_plan(&replay_bounded());
    let text = render_assurance_plan(&plan);
    let lines: Vec<&str> = text.split('\n').collect();
    for heading in [
        "WHY",
        "REQUIRED",
        "NOT REQUIRED",
        "ESCALATE IF",
        "RESIDUAL UNCERTAINTY",
    ] {
        assert!(lines.contains(&heading), "missing heading {heading}");
    }
    assert!(text.starts_with("AssurancePlan P3 PROVE"));
    assert!(text.contains("- FULL_CORPUS: Not required: the policy asks for FULL_CORPUS when"));
    assert!(text.contains(
        "TIMEOUT (infrastructure-attributed): Evidence about the proof infrastructure: level stays P3"
    ));
    for expected in [
        "  - TARGETED_CORPUS (surface-content) [channel/replay-fold, channel/replay-safe-keys] <- boundary:analysis:behavior, boundary:replay:behavior",
        "  - CORPUS_DIVERGENCE (product): Evidence about the product: level moves P3 -> P4, status PROVE, adds FAILURE_ATTRIBUTION, FULL_CORPUS, INDEPENDENT_REVIEW.",
        "  - REGRESSION (product): Evidence about the product: level stays P3, status BLOCKED, adds nothing.",
        "  - TIMEOUT (infrastructure-attributed): Evidence about the proof infrastructure: level stays P3, status PROVE, adds AFFECTED_JOB_RERUN, FAILURE_ATTRIBUTION.",
        "  - TIMEOUT (infrastructure-unattributed): Unattributed failure: level stays P3, status HOLD, adds FAILURE_ATTRIBUTION.",
    ] {
        assert!(
            lines.contains(&expected),
            "missing rendered line: {expected}"
        );
    }
}

#[test]
fn ts_parity_golden_digests_match_byte_for_byte() {
    let mut replay_medium = replay_bounded();
    replay_medium.impact.analysis.uncertainty = AnalysisUncertainty::Medium;
    let mut replay_partial = replay_bounded();
    replay_partial.impact.analysis.completeness = AnalysisCompleteness::Partial;

    let cases: [(&str, PlanAssuranceInput, &str, &str, &str); 10] = [
        (
            "docs",
            docs_only(),
            "sha256:a2430fc01b50e4ce6e0cd7fea39e21224624cbc7fcd46acb2be191a95d03cfa9",
            "sha256:298f4d1d454b512070ebc4e38a0c66d99d24d4d8decd4f836acc7001eae497f6",
            "sha256:50587dd02d710126905da40913cd0dab60b0c80ffb796edbbc41d3eb3d52cc8d",
        ),
        (
            "refactor",
            local_refactor(),
            "sha256:a94c086d95048be180c6443b68ddcd111ba3c33dbedaa9070dafd072cc75871a",
            "sha256:3610246cfbf453fbb93bf90fb85b4257942dd595b171d2c0911d655556048ecc",
            "sha256:5489bb3232c50d4460f31da0454d32b055f2fb521e9574c562b024616d16c2bf",
        ),
        (
            "bugfix",
            local_bugfix(),
            "sha256:af75138fa1dfbc5f57a8a3331a432cbce122c534a83fa733716d57dc1c2190b4",
            "sha256:df3d55fc395779673eb470f72525ae40af638d71d8a9fd0d757106ae4047350a",
            "sha256:a2370cfdb0dbcbcfa281bba4b953680ba3effbad27d0837be8fd3fd93aaab3f4",
        ),
        (
            "replay",
            replay_bounded(),
            "sha256:971ea3f47a335732b9515217cf9bf87e65cf794354b48b377e7f1e3cc4e096f8",
            "sha256:3190420dfcb692d18f3748e3fa2e3a3a533354b976113e73d1df74b5bc443498",
            "sha256:a76947f6a3398959595f5e6f5579d18aae9ee16a820401072cfccde6e92ac478",
        ),
        (
            "replay_medium",
            replay_medium,
            "sha256:ce65a7580bb6c1553cf5e4b896de9a7de830111f96df7fe99836a0d40acc4e4c",
            "sha256:40bd61963b81b7ca5ee17588e282248362c6b5d6fc9202976b9b27afe2680efd",
            "sha256:c3d0bb4aa206c6cd29688b5d56c5234ef1c49bfe6b4ac390b529c631170fa267",
        ),
        (
            "replay_partial",
            replay_partial,
            "sha256:3f1fe8b4f3581aca713204e9a81578dcbaa0d03249f52f7500da30eb1838e490",
            "sha256:3f77d708843abf64542bfcf0ac8824f9a511b95a9168bef5ca0e90366ffa2b7d",
            "sha256:e7d9a6c1c6d07256c713eff2424c6a6ee54a148124b5adbe13e6ebccfebdca18",
        ),
        (
            "live_decoder",
            live_decoder(),
            "sha256:21ba12d132f362230834232eb413e4e5ba80fdf05199feb6eb964147b709be25",
            "sha256:75985e1f45679d0952c388bcfe59a98b7fe5a646d029a6fc503055dd2304c862",
            "sha256:8c037ca3a3829b1e664d2a8f0db20b6ec1e76707f9ff08ff1914ec70efae9a0d",
        ),
        (
            "tactical",
            tactical_decision(),
            "sha256:28fb45533726b54dd74204d9df8da9343dbb854b57d9a99cdde737fbab9f5204",
            "sha256:9f7a9e346c5a3d66a6b6b56c34a3397e9a58f28e0f171ba393f4c2a97cec33a5",
            "sha256:6774a426b83b175062d3d2f3ec4f91139e6d6a1c9a9149c43c0f7c0fe50f1fcb",
        ),
        (
            "benchmark",
            benchmark_claim(),
            "sha256:b08aa8a1787c0481c6e1b24430e1f90cbb5498d3a8d34cefa93500885925e4aa",
            "sha256:a01bc57da0d63c11432fac58398ea3cfb241e6ec76826ffc8ac8a55cedf5de50",
            "sha256:82b14c7b27d32e9827947102e0f428fa20666d38d12aa4349c1bcd38dd2a1693",
        ),
        (
            "ceiling",
            ceiling_repair(),
            "sha256:4e7fd4f886f16ed77dd8191aa9940663146181a28087153a1c8e9018db3ea51b",
            "sha256:8a3d63035304be6684ba755e39442fa18f1fcca22ccbd6b9d609a1215537a794",
            "sha256:8c5c5d651cdb7a0f89e6508f84e0af3f3ffd41431cd104c73e19f986cbd6acc0",
        ),
    ];

    for (name, input, exp_input, exp_plan, exp_render) in cases {
        let plan = must_plan(&input);
        assert_eq!(plan.input_digest, exp_input, "{name} inputDigest mismatch");
        assert_eq!(plan.plan_digest, exp_plan, "{name} planDigest mismatch");
        assert_eq!(
            sha256_str(&render_assurance_plan(&plan)),
            exp_render,
            "{name} renderAssurancePlan mismatch"
        );
    }

    let mut in1 = replay_bounded();
    let mut t1 = make_signal("t1", SignalName::Timeout);
    t1.surfaces = vec!["mechanics/catalog-prefix.property.test".to_string()];
    t1.attribution = vec![
        AttributionBasis::PassesOnSameRevision,
        AttributionBasis::OutsideImpact,
    ];
    in1.signals = Some(vec![t1]);
    let p1 = must_plan(&in1);

    let mut mech = make_surface("mechanics/catalog-prefix.property.test");
    mech.role = SurfaceRole::Test;
    mech.runtime = SurfaceRuntime::Build;
    mech.behavior_change = BehaviorChange::Fix;
    mech.environment_sensitive = true;
    mech.exercises = Some(vec!["mechanics/catalog".to_string()]);
    let mut in2 = replay_bounded();
    in2.impact.revision.id = r2();
    in2.impact.surfaces.push(mech);
    let p2 = must_plan(&in2);
    let carry = carry_over_evidence(&p1, &p2);
    let carry_json = serde_json::to_string(&carry).expect("serialize carryOver");
    assert_eq!(
        sha256_str(&carry_json),
        "sha256:bef0e1e0a337c708b4e9fe8368f2950f5da505a8bd44314a4e29fefc9b03aa05"
    );
}
