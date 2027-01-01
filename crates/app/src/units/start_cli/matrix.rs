use serde_json::Value;

use crate::units::brief::Lang;
use crate::units::tty::Style;

fn world_ids_by_kind<'a>(manifest: &'a Value, kind: &str) -> Vec<&'a str> {
    manifest
        .get("worlds")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|w| w.get("kind").and_then(Value::as_str) == Some(kind))
                .filter_map(|w| w.get("id").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default()
}

fn is_operational_error_outcome(outcome: &str) -> bool {
    matches!(
        outcome,
        "PROCESS_CRASH"
            | "TIMEOUT"
            | "COMPILE_FAILURE"
            | "COMPILE_ERROR"
            | "COLLECTION_FAILURE"
            | "COLLECTION_ERROR"
            | "INFRA_ERROR"
            | "EXECUTION_ERROR"
            | "NO_TEST_DISCOVERED"
    )
}

pub(super) fn candidate_world_outcome<'a>(
    manifest: &'a Value,
    cand_id: &str,
    world_id: Option<&str>,
    is_target: bool,
) -> Option<&'a str> {
    let wid = world_id?;
    let required_attempts = manifest
        .get("policy")
        .and_then(|p| p.get("requiredAttempts"))
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .max(1) as usize;
    let runs: Vec<&Value> = manifest
        .get("observations")
        .and_then(Value::as_array)?
        .iter()
        .filter(|o| {
            o.get("candidateId").and_then(Value::as_str) == Some(cand_id)
                && o.get("worldId").and_then(Value::as_str) == Some(wid)
        })
        .collect();
    if runs.is_empty() {
        return None;
    }

    for run in &runs {
        if let Some(out) = run.get("outcome").and_then(Value::as_str)
            && is_operational_error_outcome(out)
        {
            return Some(out);
        }
    }

    if runs.len() < required_attempts {
        return Some("INCOMPLETE");
    }

    let first_outcome = runs.first()?.get("outcome").and_then(Value::as_str)?;
    if !runs
        .iter()
        .all(|r| r.get("outcome").and_then(Value::as_str) == Some(first_outcome))
    {
        return Some("UNSTABLE");
    }

    if is_target && first_outcome == "ASSERTION_FAILURE" {
        let all_attributed = runs
            .iter()
            .all(|r| r.get("attributed").and_then(Value::as_bool) == Some(true));
        if !all_attributed {
            return Some("UNATTRIBUTED");
        }
    }

    Some(first_outcome)
}

pub(super) fn candidate_worlds_outcome<'a>(
    manifest: &'a Value,
    cand_id: &str,
    world_ids: &[&str],
    is_target: bool,
) -> Option<&'a str> {
    if world_ids.is_empty() {
        return None;
    }
    let outcomes: Vec<Option<&'a str>> = world_ids
        .iter()
        .map(|wid| candidate_world_outcome(manifest, cand_id, Some(wid), is_target))
        .collect();

    for out in outcomes.iter().flatten() {
        if is_operational_error_outcome(out) {
            return Some(out);
        }
    }
    if outcomes
        .iter()
        .any(|o| matches!(o, None | Some("INCOMPLETE")))
    {
        return Some("INCOMPLETE");
    }
    if outcomes.contains(&Some("UNSTABLE")) {
        return Some("UNSTABLE");
    }
    if is_target {
        if outcomes.contains(&Some("UNATTRIBUTED")) {
            return Some("UNATTRIBUTED");
        }
        if outcomes.contains(&Some("PASS")) {
            return Some("PASS");
        }
        if outcomes.iter().all(|o| *o == Some("ASSERTION_FAILURE")) {
            return Some("ASSERTION_FAILURE");
        }
    } else {
        if outcomes.contains(&Some("ASSERTION_FAILURE")) {
            return Some("ASSERTION_FAILURE");
        }
        if outcomes.iter().all(|o| *o == Some("PASS")) {
            return Some("PASS");
        }
    }
    outcomes.into_iter().flatten().next()
}

fn render_world_cell(outcome: Option<&str>, is_target: bool, lang: Lang, style: Style) -> String {
    match (outcome, is_target, lang) {
        (Some("PASS"), false, _) => style.bold_green("■ PASS"),
        (Some("PASS"), true, Lang::Fr) => style.bold_yellow("■ BUG MANQUE"),
        (Some("PASS"), true, Lang::En) => style.bold_yellow("■ BUG MISSED"),
        (Some("ASSERTION_FAILURE"), true, Lang::Fr) => style.bold_green("■ BUG ATTRAPE"),
        (Some("ASSERTION_FAILURE"), true, Lang::En) => style.bold_green("■ BUG CAUGHT"),
        (Some("ASSERTION_FAILURE"), false, Lang::Fr) => style.bold_red("■ ECHEC"),
        (Some("ASSERTION_FAILURE"), false, Lang::En) => style.bold_red("■ FAIL"),
        (Some("PROCESS_CRASH"), _, Lang::Fr) => style.bold_red("■ PLANTAGE"),
        (Some("PROCESS_CRASH"), _, Lang::En) => style.bold_red("■ CRASH"),
        (Some("TIMEOUT"), _, _) => style.bold_red("■ TIMEOUT"),
        (Some("UNSTABLE"), _, Lang::Fr) => style.bold_yellow("■ INSTABLE"),
        (Some("UNSTABLE"), _, Lang::En) => style.bold_yellow("■ UNSTABLE"),
        (Some("INCOMPLETE"), _, Lang::Fr) => style.bold_yellow("■ INCOMPLET"),
        (Some("INCOMPLETE"), _, Lang::En) => style.bold_yellow("■ INCOMPLETE"),
        (Some("UNATTRIBUTED"), _, Lang::Fr) => style.bold_yellow("■ NON ATTRIBUE"),
        (Some("UNATTRIBUTED"), _, Lang::En) => style.bold_yellow("■ UNATTRIBUTED"),
        (Some(other), _, _) => style.bold_red(&format!("■ {other}")),
        (None, _, _) => style.dim("· —"),
    }
}

fn render_candidate_verdict(
    cand_id: &str,
    status: &str,
    selected: &[String],
    lang: Lang,
    style: Style,
) -> String {
    if selected.iter().any(|s| s == cand_id) {
        return match lang {
            Lang::Fr => style.bold_green("● RETENU"),
            Lang::En => style.bold_green("● SELECTED"),
        };
    }
    match (status, lang) {
        ("WEAK_ORACLE", Lang::Fr) => style.bold_yellow("▲ TROP FAIBLE"),
        ("WEAK_ORACLE", Lang::En) => style.bold_yellow("▲ TOO WEAK"),
        ("INVALID", Lang::Fr) => style.bold_red("✕ REJETE"),
        ("INVALID", Lang::En) => style.bold_red("✕ REJECTED"),
        ("UNSTABLE", Lang::Fr) => style.bold_yellow("▲ INSTABLE"),
        ("UNSTABLE", Lang::En) => style.bold_yellow("▲ UNSTABLE"),
        (_, Lang::Fr) => style.dim("○ ECARTE"),
        (_, Lang::En) => style.dim("○ SKIPPED"),
    }
}

pub(crate) fn render_three_worlds_matrix(
    manifest: &Value,
    lang: Lang,
    style: Style,
) -> Vec<String> {
    let Some(candidates) = manifest.get("candidates").and_then(Value::as_array) else {
        return Vec::new();
    };
    if candidates.is_empty() {
        return Vec::new();
    }

    let ref_ids = world_ids_by_kind(manifest, "REFERENCE");
    let target_ids = world_ids_by_kind(manifest, "TARGET");
    let neutral_ids = world_ids_by_kind(manifest, "NEUTRAL");
    let selected: Vec<String> = manifest
        .get("decision")
        .and_then(|d| d.get("selectedCandidateIds"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let headers = match lang {
        Lang::Fr => ["CANDIDAT", "CODE SAIN", "BUG CONNU", "TEMOIN", "VERDICT"],
        Lang::En => ["CANDIDATE", "FIXED CODE", "KNOWN BUG", "NEUTRAL", "VERDICT"],
    };

    let mut rows: Vec<[String; 5]> = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let id = cand
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let status = cand.get("status").and_then(Value::as_str).unwrap_or("");
        let ref_cell = render_world_cell(
            candidate_worlds_outcome(manifest, &id, &ref_ids, false),
            false,
            lang,
            style,
        );
        let tgt_cell = render_world_cell(
            candidate_worlds_outcome(manifest, &id, &target_ids, true),
            true,
            lang,
            style,
        );
        let neu_cell = render_world_cell(
            candidate_worlds_outcome(manifest, &id, &neutral_ids, false),
            false,
            lang,
            style,
        );
        let verdict = render_candidate_verdict(&id, status, &selected, lang, style);
        rows.push([style.bold(&id), ref_cell, tgt_cell, neu_cell, verdict]);
    }

    let mut widths = [0usize; 5];
    for (width, header) in widths.iter_mut().zip(headers.iter()) {
        *width = header.chars().count();
    }
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row.iter()) {
            *width = (*width).max(Style::visible_len(cell));
        }
    }

    let mut lines = Vec::with_capacity(rows.len() + 2);
    let mut header_line = String::from("  ");
    let mut rule_line = String::from("  ");
    let last_col = headers.len().saturating_sub(1);
    for (i, (header, width)) in headers.iter().zip(widths.iter()).enumerate() {
        let pad = width.saturating_sub(header.chars().count());
        if i > 0 {
            header_line.push_str("  ");
            rule_line.push_str("  ");
        }
        header_line.push_str(header);
        if i < last_col {
            header_line.push_str(&" ".repeat(pad));
        }
        rule_line.push_str(&"─".repeat(*width));
    }
    lines.push(style.dim(&header_line));
    lines.push(style.dim(&rule_line));

    for row in rows {
        let mut line = String::from("  ");
        for (i, (cell, width)) in row.iter().zip(widths.iter()).enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            line.push_str(cell);
            if i < last_col {
                let pad = width.saturating_sub(Style::visible_len(cell));
                line.push_str(&" ".repeat(pad));
            }
        }
        lines.push(line);
    }

    lines
}
