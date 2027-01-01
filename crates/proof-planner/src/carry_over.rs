//! Evidence carry-over rules between a previous and next `AssurancePlan`.
//!
//! Port of `src/proof-planner/carry-over.ts`.

use crate::model::{
    AttributionBasis, EvidenceBinding, EvidenceSubject, ExercisesImpacted, SignalName, SurfaceRole,
    compare_ordinal, sorted_unique,
};
use crate::plan::{
    AssurancePlan, EvidenceRequirement, PlanSurface, SignalClassification,
    SignalClassificationName, is_unresolved_signal,
};
use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CarryOverEntry {
    pub kind: String,
    pub binding: EvidenceBinding,
    pub surfaces: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceCarryOver {
    pub previous_revision: String,
    pub next_revision: String,
    pub reusable: Vec<CarryOverEntry>,
    pub must_produce: Vec<CarryOverEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ObservationKey {
    id: String,
    revision: String,
    signal: SignalName,
    classification: SignalClassificationName,
    exercises: ExercisesImpacted,
    basis: Vec<AttributionBasis>,
    surfaces: Vec<String>,
}

struct UnresolvedConcern {
    id: String,
    surfaces: Option<IndexSet<String>>,
}

struct CarryOverContext<'a> {
    previous: &'a AssurancePlan,
    next: &'a AssurancePlan,
    same_baseline: bool,
    same_revision: bool,
    runtime_tree: bool,
    unresolved: Vec<UnresolvedConcern>,
}

impl<'a> CarryOverContext<'a> {
    fn new(previous: &'a AssurancePlan, next: &'a AssurancePlan) -> Self {
        let same_baseline = previous.subject.baseline == next.subject.baseline;
        let same_revision = previous.subject.revision == next.subject.revision;
        let runtime_tree = same_runtime_tree(previous, next);
        let unresolved = collect_unresolved_concerns(previous, next, same_revision);
        Self {
            previous,
            next,
            same_baseline,
            same_revision,
            runtime_tree,
            unresolved,
        }
    }

    fn unresolved_on(&self, surface: Option<&str>) -> Option<String> {
        let blocking: Vec<&str> = self
            .unresolved
            .iter()
            .filter(|entry| match (surface, &entry.surfaces) {
                (None, _) | (_, None) => true,
                (Some(s), Some(set)) => set.contains(s),
            })
            .map(|entry| entry.id.as_str())
            .collect();
        if blocking.is_empty() {
            None
        } else {
            Some(format!(
                "a signal is unresolved ({})",
                sorted_unique(blocking).join(", ")
            ))
        }
    }

    fn answers_other(
        &self,
        requirement: &EvidenceRequirement,
        earlier: &EvidenceRequirement,
        surface: Option<&str>,
    ) -> Option<String> {
        let Some(seen) = observations_behind(self.previous, earlier, surface) else {
            return Some("an observation behind it is not in the plan".to_string());
        };
        let Some(behind) = observations_behind(self.next, requirement, surface) else {
            return Some("an observation behind it is not in the plan".to_string());
        };
        if behind.iter().any(|key| !seen.contains(key)) {
            Some("it answers an observation the earlier evidence did not".to_string())
        } else {
            None
        }
    }

    fn classify_requirement(
        &self,
        requirement: &EvidenceRequirement,
        reusable: &mut Vec<CarryOverEntry>,
        must_produce: &mut Vec<CarryOverEntry>,
    ) {
        let earlier = self.previous.required_evidence.iter().find(|candidate| {
            candidate.kind == requirement.kind
                && candidate.semantic_digest == requirement.semantic_digest
        });
        let make_entry = |surfaces: Vec<String>, reason: String| CarryOverEntry {
            kind: requirement.kind.clone(),
            binding: requirement.binding,
            surfaces: sorted_unique(surfaces),
            reason,
        };
        let Some(earlier) = earlier else {
            must_produce.push(make_entry(
                requirement.surfaces.clone(),
                "not required with the same meaning before".to_string(),
            ));
            return;
        };
        if !self.same_baseline {
            must_produce.push(make_entry(
                requirement.surfaces.clone(),
                "the merge-base changed".to_string(),
            ));
            return;
        }
        if requirement.binding == EvidenceBinding::RuntimeTree {
            let blocker = if self.runtime_tree {
                self.unresolved_on(None)
                    .or_else(|| self.answers_other(requirement, earlier, None))
            } else {
                Some("runtime tree changed or unknown".to_string())
            };
            match blocker {
                None => reusable.push(make_entry(
                    requirement.surfaces.clone(),
                    "runtime tree unchanged".to_string(),
                )),
                Some(reason) => must_produce.push(make_entry(requirement.surfaces.clone(), reason)),
            }
            return;
        }
        if requirement.binding == EvidenceBinding::ExactRevision || requirement.surfaces.is_empty()
        {
            let blocker = if !self.same_revision {
                Some("bound to the exact revision".to_string())
            } else if requirement.binding == EvidenceBinding::ExactRevision {
                None
            } else {
                self.unresolved_on(None)
                    .or_else(|| self.answers_other(requirement, earlier, None))
            };
            match blocker {
                None => reusable.push(make_entry(
                    requirement.surfaces.clone(),
                    "same revision".to_string(),
                )),
                Some(reason) => must_produce.push(make_entry(requirement.surfaces.clone(), reason)),
            }
            return;
        }
        let mut kept: Vec<String> = Vec::new();
        let mut changed: IndexMap<String, Vec<String>> = IndexMap::new();
        for surface in &requirement.surfaces {
            let reason = surface_reuse_blocker(
                self.previous,
                self.next,
                requirement,
                earlier,
                surface,
                self.runtime_tree,
            )
            .or_else(|| self.unresolved_on(Some(surface.as_str())))
            .or_else(|| self.answers_other(requirement, earlier, Some(surface.as_str())));
            match reason {
                None => kept.push(surface.clone()),
                Some(reason) => changed.entry(reason).or_default().push(surface.clone()),
            }
        }
        if !kept.is_empty() {
            reusable.push(make_entry(
                kept,
                "scoped surfaces and their tests unchanged".to_string(),
            ));
        }
        for (reason, surfaces) in changed {
            must_produce.push(make_entry(surfaces, reason));
        }
    }
}

fn collect_unresolved_concerns(
    previous: &AssurancePlan,
    next: &AssurancePlan,
    same_revision: bool,
) -> Vec<UnresolvedConcern> {
    let previous_unresolved: Vec<&SignalClassification> = previous
        .signals
        .iter()
        .filter(|signal| is_unresolved_signal(signal))
        .collect();
    let answered: IndexSet<ObservationKey> = previous_unresolved
        .iter()
        .map(|signal| observation_key(signal))
        .collect();

    let mut unresolved: Vec<UnresolvedConcern> = Vec::new();
    if !same_revision {
        for signal in &previous_unresolved {
            unresolved.push(UnresolvedConcern {
                id: signal.id.clone(),
                surfaces: concerned_in_either(previous, next, signal),
            });
        }
    }
    for signal in &next.signals {
        if is_unresolved_signal(signal)
            && !(same_revision && answered.contains(&observation_key(signal)))
        {
            unresolved.push(UnresolvedConcern {
                id: signal.id.clone(),
                surfaces: concerned_in_either(previous, next, signal),
            });
        }
    }
    unresolved
}

/// Port of `carryOverEvidence` (`src/proof-planner/carry-over.ts:29`).
pub fn carry_over_evidence(previous: &AssurancePlan, next: &AssurancePlan) -> EvidenceCarryOver {
    let ctx = CarryOverContext::new(previous, next);
    let mut reusable: Vec<CarryOverEntry> = Vec::new();
    let mut must_produce: Vec<CarryOverEntry> = Vec::new();

    for requirement in &next.required_evidence {
        ctx.classify_requirement(requirement, &mut reusable, &mut must_produce);
    }

    let order = |left: &CarryOverEntry, right: &CarryOverEntry| {
        compare_ordinal(
            &format!("{}|{}", left.kind, left.reason),
            &format!("{}|{}", right.kind, right.reason),
        )
    };
    reusable.sort_by(order);
    must_produce.sort_by(order);

    EvidenceCarryOver {
        previous_revision: previous.subject.revision.clone(),
        next_revision: next.subject.revision.clone(),
        reusable,
        must_produce,
    }
}

fn concerned_surfaces(
    plan: &AssurancePlan,
    signal: &SignalClassification,
) -> Option<IndexSet<String>> {
    if signal.surfaces.is_empty() {
        return None;
    }
    let mut concerned: IndexSet<String> = signal.surfaces.iter().cloned().collect();
    for id in &signal.surfaces {
        let known = plan.subject.surfaces.iter().find(|entry| &entry.id == id)?;
        if known.role == SurfaceRole::ExecutionContext {
            return None;
        }
        if known.role != SurfaceRole::Test && known.role != SurfaceRole::ProofInfrastructure {
            continue;
        }
        let exercises = known.exercises.as_ref()?;
        for exercised in exercises {
            concerned.insert(exercised.clone());
        }
    }
    Some(concerned)
}

fn concerned_in_either(
    previous: &AssurancePlan,
    next: &AssurancePlan,
    signal: &SignalClassification,
) -> Option<IndexSet<String>> {
    let before = concerned_surfaces(previous, signal)?;
    let after = concerned_surfaces(next, signal)?;
    let mut combined = before;
    for surface in after {
        combined.insert(surface);
    }
    Some(combined)
}

fn observation_key(signal: &SignalClassification) -> ObservationKey {
    let mut basis = signal.basis.clone();
    basis.sort_by(|a, b| compare_ordinal(a.as_str(), b.as_str()));
    let mut surfaces = signal.surfaces.clone();
    surfaces.sort_by(|a, b| compare_ordinal(a, b));
    ObservationKey {
        id: signal.id.clone(),
        revision: signal.revision.clone(),
        signal: signal.signal,
        classification: signal.classification,
        exercises: signal.exercises,
        basis,
        surfaces,
    }
}

fn observations_behind(
    plan: &AssurancePlan,
    requirement: &EvidenceRequirement,
    surface: Option<&str>,
) -> Option<IndexSet<ObservationKey>> {
    let mut keys = IndexSet::new();
    for fact in &plan.facts {
        if !fact.id.starts_with("observed:") || !requirement.because.contains(&fact.id) {
            continue;
        }
        for ref_id in &fact.refs {
            let signal = plan.signals.iter().find(|entry| &entry.id == ref_id)?;
            if let Some(s) = surface
                && !signal.surfaces.is_empty()
                && !signal.surfaces.iter().any(|entry| entry == s)
            {
                continue;
            }
            keys.insert(observation_key(signal));
        }
    }
    Some(keys)
}

fn same_runtime_tree(previous: &AssurancePlan, next: &AssurancePlan) -> bool {
    match (
        previous.subject.runtime_tree_digest.as_deref(),
        next.subject.runtime_tree_digest.as_deref(),
    ) {
        (Some(before), Some(after)) => before == after,
        _ => false,
    }
}

fn depends_on_runtime_tree(
    requirement: &EvidenceRequirement,
    before: &PlanSurface,
    after: &PlanSurface,
) -> bool {
    before.role != SurfaceRole::Documentation
        || after.role != SurfaceRole::Documentation
        || !requirement
            .subjects
            .iter()
            .all(|subject| *subject == EvidenceSubject::Documentation)
}

fn surface_reuse_blocker(
    previous: &AssurancePlan,
    next: &AssurancePlan,
    requirement: &EvidenceRequirement,
    earlier: &EvidenceRequirement,
    surface: &str,
    runtime_tree: bool,
) -> Option<String> {
    if !earlier.surfaces.iter().any(|s| s == surface) {
        return Some("surface newly in scope".to_string());
    }
    let before = previous
        .subject
        .surfaces
        .iter()
        .find(|entry| entry.id == surface);
    let after = next
        .subject
        .surfaces
        .iter()
        .find(|entry| entry.id == surface);
    let (Some(before), Some(after)) = (before, after) else {
        return Some("surface digest unknown".to_string());
    };
    let (Some(before_digest), Some(after_digest)) = (
        before.content_digest.as_deref().filter(|s| !s.is_empty()),
        after.content_digest.as_deref().filter(|s| !s.is_empty()),
    ) else {
        return Some("surface digest unknown".to_string());
    };
    if before_digest != after_digest {
        return Some("surface content changed".to_string());
    }
    if depends_on_runtime_tree(requirement, before, after) && !runtime_tree {
        return Some("runtime tree changed or unknown".to_string());
    }
    let tests_before = exercisers(&previous.subject.surfaces, surface);
    let tests_after = exercisers(&next.subject.surfaces, surface);
    let key = |tests: &[&PlanSurface]| -> String {
        tests
            .iter()
            .map(|test| {
                format!(
                    "{}={}",
                    test.id,
                    test.content_digest.as_deref().unwrap_or("unknown")
                )
            })
            .collect::<Vec<_>>()
            .join("|")
    };
    if tests_before
        .iter()
        .chain(tests_after.iter())
        .any(|test| test.content_digest.is_none())
        || key(&tests_before) != key(&tests_after)
    {
        return Some("a test or proof surface exercising the surface changed".to_string());
    }
    None
}

fn exercisers<'a>(surfaces: &'a [PlanSurface], surface: &str) -> Vec<&'a PlanSurface> {
    let mut out: Vec<&'a PlanSurface> = surfaces
        .iter()
        .filter(|entry| {
            (entry.role == SurfaceRole::Test
                && match &entry.exercises {
                    None => true,
                    Some(list) => list.iter().any(|s| s == surface),
                })
                || (entry.role == SurfaceRole::ProofInfrastructure
                    && entry
                        .exercises
                        .as_ref()
                        .is_some_and(|list| list.iter().any(|s| s == surface)))
        })
        .collect();
    out.sort_by(|left, right| compare_ordinal(&left.id, &right.id));
    out
}
