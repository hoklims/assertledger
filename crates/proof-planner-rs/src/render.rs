//! Human-readable rendering of an `AssurancePlan`.
//!
//! Port of `src/proof-planner/render.ts`.

#![forbid(unsafe_code)]

use crate::model::EvidenceWeight;
use crate::plan::{AssurancePlan, EvidenceRequirement, PlannerDecisionStep};

fn scope(requirement: &EvidenceRequirement) -> String {
    if requirement.surfaces.is_empty() {
        String::new()
    } else {
        format!(" [{}]", requirement.surfaces.join(", "))
    }
}

fn requirement_line(requirement: &EvidenceRequirement) -> String {
    format!(
        "  - {} ({}){} <- {}",
        requirement.kind,
        requirement.binding,
        scope(requirement),
        requirement.because.join(", ")
    )
}

/// Port of `renderAssurancePlan` (`src/proof-planner/render.ts:12`).
pub fn render_assurance_plan(plan: &AssurancePlan) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!(
        "AssurancePlan {} {} - revision {} (baseline {})",
        plan.level, plan.status, plan.subject.revision, plan.subject.baseline
    ));
    let subject_levels: Vec<String> = plan
        .level_by_subject
        .iter()
        .map(|entry| format!("{} {}", entry.subject, entry.level))
        .collect();
    lines.push(format!(
        "policy {}@{}; impact {}; {}",
        plan.policy.id,
        plan.policy.version,
        plan.impact_bound,
        subject_levels.join(", ")
    ));
    lines.push(String::new());
    lines.push("WHY".to_string());
    for decision in &plan.rationale {
        match decision.step {
            PlannerDecisionStep::Floor => {
                if let (Some(fact), Some(level)) = (decision.fact.as_deref(), decision.level) {
                    lines.push(format!("  - floor {level} {fact}: {}", decision.detail));
                }
            }
            PlannerDecisionStep::Raise => {
                if let Some(fact) = decision.fact.as_deref() {
                    lines.push(format!("  - raise {fact}: {}", decision.detail));
                }
            }
            step => {
                lines.push(format!("  - {}: {}", step.as_str(), decision.detail));
            }
        }
    }
    lines.push(String::new());
    lines.push("REQUIRED".to_string());
    for requirement in &plan.required_evidence {
        lines.push(requirement_line(requirement));
    }
    if !plan.recommended_evidence.is_empty() {
        lines.push(String::new());
        lines.push("RECOMMENDED".to_string());
        for requirement in &plan.recommended_evidence {
            lines.push(requirement_line(requirement));
        }
    }
    let heavy: Vec<_> = plan
        .explicitly_not_required
        .iter()
        .filter(|entry| entry.requirement.weight != EvidenceWeight::Targeted)
        .collect();
    let light: Vec<_> = plan
        .explicitly_not_required
        .iter()
        .filter(|entry| entry.requirement.weight == EvidenceWeight::Targeted)
        .collect();
    if !plan.explicitly_not_required.is_empty() {
        lines.push(String::new());
        lines.push("NOT REQUIRED".to_string());
        for entry in &heavy {
            lines.push(format!(
                "  - {}: {}",
                entry.requirement.kind, entry.rationale
            ));
        }
        if !light.is_empty() {
            let light_kinds: Vec<&str> = light
                .iter()
                .map(|entry| entry.requirement.kind.as_str())
                .collect();
            lines.push(format!(
                "  - targeted, not triggered: {}",
                light_kinds.join(", ")
            ));
        }
    }
    if !plan.undetermined_evidence.is_empty() {
        lines.push(String::new());
        lines.push("UNDETERMINED".to_string());
        for entry in &plan.undetermined_evidence {
            lines.push(format!(
                "  - {}: {}",
                entry.requirement.kind, entry.rationale
            ));
        }
    }
    lines.push(String::new());
    lines.push("ESCALATE IF".to_string());
    for escalation in &plan.escalations {
        lines.push(format!(
            "  - {} ({}): {}",
            escalation.signal, escalation.variant, escalation.rationale
        ));
    }
    if !plan.signals.is_empty() {
        lines.push(String::new());
        lines.push("SIGNALS".to_string());
        for signal in &plan.signals {
            lines.push(format!(
                "  - {} {} -> {}: {}",
                signal.id, signal.signal, signal.classification, signal.reason
            ));
        }
    }
    if !plan.residual_uncertainty.is_empty() {
        lines.push(String::new());
        lines.push("RESIDUAL UNCERTAINTY".to_string());
        for entry in &plan.residual_uncertainty {
            lines.push(format!("  - {}", entry.statement));
        }
    }
    let mut rendered = lines.join("\n");
    rendered.push('\n');
    rendered
}
