//! Ultra-concise human-readable (`--brief`) rendering with FR/EN localization.
//!
//! Designed for 3-5 line outputs (< 60 tokens), zero ANSI escape sequences, zero emojis,
//! and plain-language explanations of AssertLedger reason codes.

use std::collections::HashSet;

use assertledger_engine::demo::FixtureDemoResult;
use assertledger_engine::plug::PlugResult;
use assertledger_engine::runtime_doctor::RuntimeDoctorResult;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lang {
    Fr,
    En,
}

impl Lang {
    pub(crate) fn ok_tag(self) -> &'static str {
        "[OK]"
    }

    pub(crate) fn fail_tag(self) -> &'static str {
        match self {
            Lang::Fr => "[NON]",
            Lang::En => "[FAIL]",
        }
    }

    pub(crate) fn info_tag(self) -> &'static str {
        "[INFO]"
    }
}

/// Parses an explicit `--lang` flag value (`fr` or `en`, case-insensitive).
pub(crate) fn parse_lang(raw: &str) -> Result<Lang, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "fr" => Ok(Lang::Fr),
        "en" => Ok(Lang::En),
        _ => Err(format!(
            "Invalid --lang value '{raw}': expected 'fr' or 'en'"
        )),
    }
}

/// Resolves language from explicit flag or environment (`ASSERTLEDGER_LANG`, `LC_ALL`, `LANG`).
pub(crate) fn resolve_lang(explicit: Option<Lang>) -> Lang {
    let env_al = std::env::var("ASSERTLEDGER_LANG").ok();
    let env_lc = std::env::var("LC_ALL").ok();
    let env_lang = std::env::var("LANG").ok();
    resolve_lang_from_env(
        explicit,
        env_al.as_deref(),
        env_lc.as_deref(),
        env_lang.as_deref(),
    )
}

/// Pure, testable helper for language detection.
pub(crate) fn resolve_lang_from_env(
    explicit: Option<Lang>,
    assertledger_lang: Option<&str>,
    lc_all: Option<&str>,
    lang_env: Option<&str>,
) -> Lang {
    if let Some(lang) = explicit {
        return lang;
    }
    for candidate in [assertledger_lang, lc_all, lang_env] {
        let Some(raw) = candidate.map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let lower = raw.to_ascii_lowercase();
        if lower.starts_with("fr") {
            return Lang::Fr;
        }
        return Lang::En;
    }
    Lang::En
}

pub(crate) const DEV_MODE_MANIFEST_LABEL: &str = "[DEV / 1 attempt — not release-sealed]";

/// Returns `policy.requiredAttempts` from a manifest when present.
pub(crate) fn manifest_required_attempts(manifest: &Value) -> Option<u64> {
    manifest
        .get("policy")
        .and_then(|p| p.get("requiredAttempts"))
        .and_then(Value::as_u64)
}

/// Returns true when a manifest declares `policy.requiredAttempts < 2` (dev mode).
pub(crate) fn is_dev_mode_manifest(manifest: &Value) -> bool {
    manifest_required_attempts(manifest).is_some_and(|attempts| attempts < 2)
}

/// Returns true if a reason code represents an operational/technical error
/// (which NEVER counts as a bug detection).
pub(crate) fn is_operational_error_code(code: &str) -> bool {
    matches!(
        code,
        "PROCESS_CRASH"
            | "TIMEOUT"
            | "COMPILE_ERROR"
            | "COMPILE_FAILURE"
            | "COLLECTION_ERROR"
            | "COLLECTION_FAILURE"
            | "EXECUTION_ERROR"
            | "INFRA_ERROR"
    )
}

fn translate_verification_code(code: &str, lang: Lang) -> Option<&'static str> {
    match (code, lang) {
        ("WEAK_ORACLE", Lang::Fr) => Some("trop faible : passe meme avec le bug"),
        ("WEAK_ORACLE", Lang::En) => Some("too weak: passes even with the bug"),
        ("TARGET_STRENGTH_INSUFFICIENT" | "TARGET_NOT_KILLED" | "BUG_NOT_DETECTED", Lang::Fr) => {
            Some("trop faible : ne detecte pas le bug")
        }
        ("TARGET_STRENGTH_INSUFFICIENT" | "TARGET_NOT_KILLED" | "BUG_NOT_DETECTED", Lang::En) => {
            Some("too weak: does not catch the bug")
        }
        ("PROCESS_CRASH", Lang::Fr) => Some("plantage technique"),
        ("PROCESS_CRASH", Lang::En) => Some("process crash"),
        ("TIMEOUT", Lang::Fr) => Some("delai depasse"),
        ("TIMEOUT", Lang::En) => Some("timed out"),
        ("COMPILE_ERROR" | "COMPILE_FAILURE", Lang::Fr) => Some("erreur de compilation"),
        ("COMPILE_ERROR" | "COMPILE_FAILURE", Lang::En) => Some("compile error"),
        ("COLLECTION_ERROR" | "COLLECTION_FAILURE", Lang::Fr) => {
            Some("erreur de chargement des tests")
        }
        ("COLLECTION_ERROR" | "COLLECTION_FAILURE", Lang::En) => Some("test collection error"),
        ("CANDIDATE_DISCOVERY_INVALID" | "CANDIDATE_INVALID" | "SYNTAX_ERROR", Lang::Fr) => {
            Some("plantage au chargement du test")
        }
        ("CANDIDATE_DISCOVERY_INVALID" | "CANDIDATE_INVALID" | "SYNTAX_ERROR", Lang::En) => {
            Some("test crashed during loading")
        }
        ("EXECUTION_ERROR" | "INFRA_ERROR" | "RUNTIME_ERROR" | "RUNNER_CRASH", Lang::Fr) => {
            Some("erreur technique d'execution")
        }
        ("EXECUTION_ERROR" | "INFRA_ERROR" | "RUNTIME_ERROR" | "RUNNER_CRASH", Lang::En) => {
            Some("technical execution error")
        }
        ("INVALID" | "EVIDENCE_INPUT_INVALID" | "SCHEMA_INVALID", Lang::Fr) => {
            Some("preuve invalide")
        }
        ("INVALID" | "EVIDENCE_INPUT_INVALID" | "SCHEMA_INVALID", Lang::En) => {
            Some("invalid proof")
        }
        (
            "REGRESSION" | "BASE_TEST_FAILED" | "CLEAN_WORLD_FAILED" | "BASELINE_FAILED",
            Lang::Fr,
        ) => Some("echoue sur le code sain"),
        (
            "REGRESSION" | "BASE_TEST_FAILED" | "CLEAN_WORLD_FAILED" | "BASELINE_FAILED",
            Lang::En,
        ) => Some("fails on clean code"),
        ("NEUTRAL_WORLD_FAILED" | "NEUTRAL_NOT_PASSED" | "NEUTRAL_FAILED", Lang::Fr) => {
            Some("echoue sur un changement neutre")
        }
        ("NEUTRAL_WORLD_FAILED" | "NEUTRAL_NOT_PASSED" | "NEUTRAL_FAILED", Lang::En) => {
            Some("fails on neutral change")
        }
        ("FLAKY" | "NON_DETERMINISTIC" | "INCONSISTENT_OUTCOME", Lang::Fr) => {
            Some("resultat instable")
        }
        ("FLAKY" | "NON_DETERMINISTIC" | "INCONSISTENT_OUTCOME", Lang::En) => Some("flaky result"),
        ("NO_TEST_DISCOVERED", Lang::Fr) => Some("aucun test detecte"),
        ("NO_TEST_DISCOVERED", Lang::En) => Some("no test discovered"),
        ("VERIFIED", Lang::Fr) => Some("preuve validee"),
        ("VERIFIED", Lang::En) => Some("proof verified"),
        ("POLICY_SATISFIED", Lang::Fr) => Some("criteres respectes"),
        ("POLICY_SATISFIED", Lang::En) => Some("policy satisfied"),
        ("NO_CANDIDATE_SELECTED", Lang::Fr) => Some("aucun test retenu"),
        ("NO_CANDIDATE_SELECTED", Lang::En) => Some("no test selected"),
        ("SEAL_MISMATCH" | "DIGEST_MISMATCH" | "ARTIFACT_DIGEST_MISMATCH", Lang::Fr) => {
            Some("sceau altere")
        }
        ("SEAL_MISMATCH" | "DIGEST_MISMATCH" | "ARTIFACT_DIGEST_MISMATCH", Lang::En) => {
            Some("seal mismatch")
        }
        ("TAMPERED", Lang::Fr) => Some("preuve modifiee"),
        ("TAMPERED", Lang::En) => Some("tampered proof"),
        ("DEV_PROOF_NOT_RELEASE_SEALED", Lang::Fr) => {
            Some("preuve dev (1 tentative) non scellee pour release")
        }
        ("DEV_PROOF_NOT_RELEASE_SEALED", Lang::En) => {
            Some("dev proof (1 attempt) is not release-sealed")
        }
        ("GIT_NEUTRAL_AUTO_NOT_FOUND", Lang::Fr) => {
            Some("aucun ancetre neutre disjoint trouve dans les 50 derniers commits")
        }
        ("GIT_NEUTRAL_AUTO_NOT_FOUND", Lang::En) => {
            Some("no disjoint neutral ancestor found within the last 50 commits")
        }
        _ => None,
    }
}

fn translate_setup_code(code: &str, lang: Lang) -> Option<&'static str> {
    match (code, lang) {
        ("READY", Lang::Fr) => Some("depot pret"),
        ("READY", Lang::En) => Some("repository ready"),
        ("BLOCKED", Lang::Fr) => Some("configuration bloquee"),
        ("BLOCKED", Lang::En) => Some("setup blocked"),
        ("CONFLICT", Lang::Fr) => Some("conflit avec des fichiers existants"),
        ("CONFLICT", Lang::En) => Some("conflict with existing files"),
        (
            "UNSUPPORTED_FRAMEWORK" | "NO_SUPPORTED_FRAMEWORK" | "TEST_FRAMEWORK_NOT_DETECTED",
            Lang::Fr,
        ) => Some("framework de test non detecte"),
        (
            "UNSUPPORTED_FRAMEWORK" | "NO_SUPPORTED_FRAMEWORK" | "TEST_FRAMEWORK_NOT_DETECTED",
            Lang::En,
        ) => Some("test framework not detected"),
        ("TEST_FRAMEWORK_UNSUPPORTED" | "FRAMEWORK_UNSUPPORTED", Lang::Fr) => {
            Some("framework detecte non pris en charge par l'adaptateur integre")
        }
        ("TEST_FRAMEWORK_UNSUPPORTED" | "FRAMEWORK_UNSUPPORTED", Lang::En) => {
            Some("detected framework is not supported by the built-in adapter")
        }
        ("MULTIPLE_TEST_FRAMEWORKS_DETECTED", Lang::Fr) => {
            Some("plusieurs frameworks de test detectes")
        }
        ("MULTIPLE_TEST_FRAMEWORKS_DETECTED", Lang::En) => {
            Some("multiple test frameworks detected")
        }
        (
            "UNSUPPORTED_REPOSITORY_SYMLINK"
            | "REPOSITORY_LINK_ESCAPES_ROOT"
            | "REPOSITORY_LINK_IN_TEST_CLOSURE",
            Lang::Fr,
        ) => Some("lien symbolique detecte dans le perimetre du depot"),
        (
            "UNSUPPORTED_REPOSITORY_SYMLINK"
            | "REPOSITORY_LINK_ESCAPES_ROOT"
            | "REPOSITORY_LINK_IN_TEST_CLOSURE",
            Lang::En,
        ) => Some("symbolic link detected inside repository scope"),
        ("PERMISSION_DENIED", Lang::Fr) => Some("acces refuse sur un fichier ou dossier"),
        ("PERMISSION_DENIED", Lang::En) => Some("permission denied on a file or directory"),
        ("PACKAGE_MANAGER_UNDETECTED", Lang::Fr) => Some("gestionnaire de paquets non detecte"),
        ("PACKAGE_MANAGER_UNDETECTED", Lang::En) => Some("package manager not detected"),
        ("PACKAGE_MANAGER_AMBIGUOUS", Lang::Fr) => {
            Some("plusieurs gestionnaires de paquets detectes sur ce depot")
        }
        ("PACKAGE_MANAGER_AMBIGUOUS", Lang::En) => {
            Some("multiple package managers detected in this repository")
        }
        ("FRAMEWORK_AMBIGUOUS", Lang::Fr) => {
            Some("plusieurs frameworks de test detectes sur ce depot")
        }
        ("FRAMEWORK_AMBIGUOUS", Lang::En) => {
            Some("multiple test frameworks detected in this repository")
        }
        ("FRAMEWORK_RESOLVED_BY_ROOT_AUTHORITY", Lang::Fr) => Some(
            "framework principal bun:test retenu via l'autorite racine package.json (frameworks secondaires presents)",
        ),
        ("FRAMEWORK_RESOLVED_BY_ROOT_AUTHORITY", Lang::En) => Some(
            "primary framework bun:test resolved via root package.json Bun authority (secondary frameworks also detected)",
        ),
        ("FRAMEWORK_UNDETECTED", Lang::Fr) => Some("aucun framework de test detecte"),
        ("FRAMEWORK_UNDETECTED", Lang::En) => Some("no test framework detected"),
        ("BASE_TESTS_MISSING", Lang::Fr) => Some("aucun fichier de test detecte"),
        ("BASE_TESTS_MISSING", Lang::En) => Some("no test files detected"),
        ("CONFIG_CONFLICT", Lang::Fr) => Some("conflit avec assertledger.config.json existant"),
        ("CONFIG_CONFLICT", Lang::En) => Some("conflict with existing assertledger.config.json"),
        ("LOCK_INVALID", Lang::Fr) => Some("fichier assertledger.lock.json invalide"),
        ("LOCK_INVALID", Lang::En) => Some("invalid assertledger.lock.json lockfile"),
        ("LOCK_CONFIG_MISMATCH", Lang::Fr) => {
            Some("assertledger.lock.json ne correspond plus a assertledger.config.json")
        }
        ("LOCK_CONFIG_MISMATCH", Lang::En) => {
            Some("assertledger.lock.json does not match assertledger.config.json")
        }
        ("TEST_COMMAND_REQUIRED", Lang::Fr) => Some("commande de test requise"),
        ("TEST_COMMAND_REQUIRED", Lang::En) => Some("test command required"),
        _ => None,
    }
}

/// Translates an internal AssertLedger reason code into plain FR/EN text with zero jargon.
pub(crate) fn translate_reason_code(code: &str, lang: Lang) -> String {
    if let Some(text) =
        translate_verification_code(code, lang).or_else(|| translate_setup_code(code, lang))
    {
        return text.to_string();
    }
    code.trim().to_ascii_lowercase().replace(['_', '-'], " ")
}

fn summarize_name_list(items: &[String], max_shown: usize) -> String {
    if items.len() <= max_shown {
        items.join(", ")
    } else {
        let head = items
            .iter()
            .take(max_shown)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let remaining = items.len() - max_shown;
        format!("{head} (+{remaining})")
    }
}

fn extract_candidate_reason(candidate: &Value, lang: Lang) -> String {
    if let Some(codes) = candidate.get("reasonCodes").and_then(Value::as_array) {
        // Prioritize operational errors first so they are never mislabeled as weak/detection.
        for raw in codes.iter().filter_map(Value::as_str) {
            if is_operational_error_code(raw) {
                return translate_reason_code(raw, lang);
            }
        }
        if let Some(first) = codes.iter().filter_map(Value::as_str).next() {
            return translate_reason_code(first, lang);
        }
    }
    if let Some(status) = candidate.get("status").and_then(Value::as_str) {
        return translate_reason_code(status, lang);
    }
    match lang {
        Lang::Fr => "non retenu".to_string(),
        Lang::En => "not selected".to_string(),
    }
}

fn manifest_verdict_headline(
    is_verified: bool,
    is_inconclusive: bool,
    selected_count: usize,
    total_candidates: usize,
    lang: Lang,
) -> String {
    match (is_verified, is_inconclusive, lang) {
        (true, _, Lang::Fr) => format!(
            "{} Preuve validee ({selected_count}/{total_candidates} tests retenus)",
            lang.ok_tag(),
        ),
        (true, _, Lang::En) => format!(
            "{} Proof verified ({selected_count}/{total_candidates} tests selected)",
            lang.ok_tag(),
        ),
        (false, true, Lang::Fr) => format!(
            "{} Preuve non concluante ({selected_count}/{total_candidates} tests retenus)",
            lang.info_tag(),
        ),
        (false, true, Lang::En) => format!(
            "{} Proof inconclusive ({selected_count}/{total_candidates} tests selected)",
            lang.info_tag(),
        ),
        (false, false, Lang::Fr) => format!(
            "{} Preuve refusee ({selected_count}/{total_candidates} tests retenus)",
            lang.fail_tag(),
        ),
        (false, false, Lang::En) => format!(
            "{} Proof rejected ({selected_count}/{total_candidates} tests selected)",
            lang.fail_tag(),
        ),
    }
}

/// Renders an evidence manifest (`verify`, `check`, `demo` with manifest) in 3-5 concise lines.
pub(crate) fn render_manifest_brief(
    manifest: &Value,
    lang: Lang,
    next_action_override: Option<&str>,
) -> String {
    let decision = manifest.get("decision");
    let status = decision
        .and_then(|d| d.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("INVALID");

    let selected_ids: Vec<String> = decision
        .and_then(|d| d.get("selectedCandidateIds"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let selected_set: HashSet<&str> = selected_ids.iter().map(String::as_str).collect();

    let candidates = manifest
        .get("candidates")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let total_candidates = candidates.len().max(selected_ids.len());
    let mut rejected_parts: Vec<String> = Vec::new();
    for cand in candidates {
        let Some(id) = cand.get("id").and_then(Value::as_str) else {
            continue;
        };
        if !selected_set.contains(id) {
            let reason = extract_candidate_reason(cand, lang);
            rejected_parts.push(format!("{id} ({reason})"));
        }
    }

    let is_verified = status == "VERIFIED";
    let is_inconclusive = status == "INCONCLUSIVE";
    let dev_mode = is_dev_mode_manifest(manifest);

    let mut lines = Vec::with_capacity(4);
    let mut headline = manifest_verdict_headline(
        is_verified,
        is_inconclusive,
        selected_ids.len(),
        total_candidates,
        lang,
    );
    if dev_mode {
        headline.push(' ');
        headline.push_str(DEV_MODE_MANIFEST_LABEL);
    }
    lines.push(headline);

    if !selected_ids.is_empty() {
        let names = summarize_name_list(&selected_ids, 2);
        lines.push(match lang {
            Lang::Fr => format!("Retenu : {names} — echoue sur le bug, passe sur le correctif"),
            Lang::En => format!("Selected: {names} — fails on bug, passes on fix"),
        });
    }

    if !rejected_parts.is_empty() {
        let summary = summarize_name_list(&rejected_parts, 2);
        lines.push(match lang {
            Lang::Fr => format!("Ecartes : {summary}"),
            Lang::En => format!("Rejected: {summary}"),
        });
    } else if !is_verified
        && let Some(cause) = decision
            .and_then(|d| d.get("reasonCodes"))
            .and_then(Value::as_array)
            .and_then(|arr| arr.iter().filter_map(Value::as_str).next())
            .map(|code| translate_reason_code(code, lang))
    {
        lines.push(match lang {
            Lang::Fr => format!("Cause : {cause}"),
            Lang::En => format!("Cause: {cause}"),
        });
    }

    let action = if let Some(custom) = next_action_override {
        custom.to_string()
    } else if is_verified {
        match lang {
            Lang::Fr => {
                "Action : ouvrez la preuve avec 'assertledger view <manifest.json> --open'."
                    .to_string()
            }
            Lang::En => {
                "Next: inspect with 'assertledger view <manifest.json> --open'.".to_string()
            }
        }
    } else if is_inconclusive {
        match lang {
            Lang::Fr => {
                "Action : corrigez l'erreur technique puis relancez la verification.".to_string()
            }
            Lang::En => "Next: fix the technical error and rerun verification.".to_string(),
        }
    } else {
        match lang {
            Lang::Fr => {
                "Action : renforcez le test pour qu'il echoue sur le bug et passe sur le correctif."
                    .to_string()
            }
            Lang::En => "Next: strengthen the test so it fails on the bug and passes on the fix."
                .to_string(),
        }
    };
    lines.push(action);

    format!("{}\n", lines.join("\n"))
}

/// Renders `assertledger demo --brief` output.
pub(crate) fn render_demo_brief(
    result: &FixtureDemoResult,
    manifest: Option<&Value>,
    lang: Lang,
) -> String {
    let next = match lang {
        Lang::Fr => "Action : connectez votre depot avec 'assertledger plug --dry-run'.",
        Lang::En => "Next: connect your repo with 'assertledger plug --dry-run'.",
    };
    if let Some(m) = manifest {
        return render_manifest_brief(m, lang, Some(next));
    }

    let is_ok = result.status == "VERIFIED";
    let mut lines = Vec::with_capacity(4);
    if is_ok {
        let count = result.selected_candidate_ids.len();
        lines.push(match lang {
            Lang::Fr => format!("{} Preuve validee ({count} test retenu)", lang.ok_tag()),
            Lang::En => format!("{} Proof verified ({count} test selected)", lang.ok_tag()),
        });
        if !result.selected_candidate_ids.is_empty() {
            let names = summarize_name_list(&result.selected_candidate_ids, 2);
            lines.push(match lang {
                Lang::Fr => format!("Retenu : {names} — echoue sur le bug, passe sur le correctif"),
                Lang::En => format!("Selected: {names} — fails on bug, passes on fix"),
            });
        }
    } else {
        lines.push(match lang {
            Lang::Fr => format!("{} Preuve refusee", lang.fail_tag()),
            Lang::En => format!("{} Proof rejected", lang.fail_tag()),
        });
        if let Some(code) = result.reason_codes.first() {
            let cause = translate_reason_code(code, lang);
            lines.push(match lang {
                Lang::Fr => format!("Cause : {cause}"),
                Lang::En => format!("Cause: {cause}"),
            });
        }
    }
    lines.push(next.to_string());
    format!("{}\n", lines.join("\n"))
}

/// Renders `assertledger replay --brief` (and hook replay summaries) in 3-5 concise lines.
pub(crate) fn render_replay_brief(
    manifest: &Value,
    replay_result: &Value,
    lang: Lang,
    target: Option<&str>,
) -> String {
    let valid = replay_result.get("valid").and_then(Value::as_bool) == Some(true);
    let schema_valid = replay_result.get("schemaValid").and_then(Value::as_bool) == Some(true);
    let decision_digest_valid = replay_result
        .get("decisionDigestValid")
        .and_then(Value::as_bool)
        == Some(true);
    let artifact_digest_valid = replay_result
        .get("artifactDigestValid")
        .and_then(Value::as_bool)
        == Some(true);

    if !valid {
        let cause_code = if !schema_valid {
            "INVALID"
        } else if !decision_digest_valid || !artifact_digest_valid {
            "SEAL_MISMATCH"
        } else {
            "TAMPERED"
        };
        let cause = translate_reason_code(cause_code, lang);
        let lines = match lang {
            Lang::Fr => vec![
                format!("{} Preuve invalide ou alteree", lang.fail_tag()),
                format!("Cause : {cause}"),
                "Action : regenerez la preuve avant de valider le correctif.".to_string(),
            ],
            Lang::En => vec![
                format!("{} Proof invalid or tampered", lang.fail_tag()),
                format!("Cause: {cause}"),
                "Next: regenerate the proof before accepting the fix.".to_string(),
            ],
        };
        return format!("{}\n", lines.join("\n"));
    }

    let view_target = target
        .filter(|s| !s.is_empty() && *s != "-")
        .unwrap_or("<manifest.json>");
    let next = match lang {
        Lang::Fr => format!("Action : inspectez avec 'assertledger view {view_target} --open'."),
        Lang::En => format!("Next: inspect with 'assertledger view {view_target} --open'."),
    };
    render_manifest_brief(manifest, lang, Some(&next))
}

fn doctor_static_next_action(
    is_ok: bool,
    reason_codes: &[&str],
    suggested_update_cmd: Option<&str>,
    lang: Lang,
) -> String {
    let config_issue = reason_codes.iter().any(|c| {
        matches!(
            *c,
            "CONFIG_CONFLICT" | "LOCK_INVALID" | "LOCK_CONFIG_MISMATCH"
        )
    });
    let pm_issue = reason_codes.iter().any(|c| {
        matches!(
            *c,
            "PACKAGE_MANAGER_AMBIGUOUS" | "PACKAGE_MANAGER_UNDETECTED"
        )
    });
    let fw_issue = reason_codes.iter().any(|c| {
        matches!(
            *c,
            "FRAMEWORK_AMBIGUOUS"
                | "FRAMEWORK_UNDETECTED"
                | "FRAMEWORK_UNSUPPORTED"
                | "TEST_FRAMEWORK_NOT_DETECTED"
                | "TEST_FRAMEWORK_UNSUPPORTED"
                | "MULTIPLE_TEST_FRAMEWORKS_DETECTED"
        )
    });
    let update_cmd = suggested_update_cmd.unwrap_or("assertledger init . --update");

    match (is_ok, config_issue, pm_issue, fw_issue, lang) {
        (true, _, _, _, Lang::Fr) => {
            "Action : lancez 'assertledger start --lang fr' ou 'assertledger plug . --dry-run'."
                .to_string()
        }
        (true, _, _, _, Lang::En) => {
            "Next: run 'assertledger start --lang en' or 'assertledger plug . --dry-run'."
                .to_string()
        }
        (false, true, _, _, Lang::Fr) => format!(
            "Action : lancez '{update_cmd}' (ou 'assertledger doctor . --lang fr' en mode interactif)."
        ),
        (false, true, _, _, Lang::En) => format!(
            "Next: run '{update_cmd}' (or 'assertledger doctor .' interactively)."
        ),
        (false, false, true, _, Lang::Fr) => {
            "Action : precisez le gestionnaire avec '--package-manager <bun|npm|pnpm|yarn|cargo|uv|poetry|pip>'."
                .to_string()
        }
        (false, false, true, _, Lang::En) => {
            "Next: specify the package manager with '--package-manager <bun|npm|pnpm|yarn|cargo|uv|poetry|pip>'."
                .to_string()
        }
        (false, false, false, true, Lang::Fr) => {
            "Action : indiquez votre framework avec '--framework' ou '--test-command-json'."
                .to_string()
        }
        (false, false, false, true, Lang::En) => {
            "Next: specify your framework with '--framework' or '--test-command-json'.".to_string()
        }
        (false, false, false, false, Lang::Fr) => {
            "Action : lancez 'assertledger doctor .' pour le detail complet.".to_string()
        }
        (false, false, false, false, Lang::En) => {
            "Next: run 'assertledger doctor .' for full diagnostic details.".to_string()
        }
    }
}

/// Renders `assertledger doctor --brief` with optional configuration diff lines.
pub(crate) fn render_doctor_static_brief_with_diff(
    result: &Value,
    config_diff: &[String],
    suggested_update_cmd: Option<&str>,
    lang: Lang,
) -> String {
    let status = result
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("BLOCKED");
    let is_ok = matches!(
        status,
        "READY" | "WRITTEN" | "UNCHANGED" | "DRY_RUN" | "WOULD_CREATE" | "WOULD_UPDATE"
    );
    let reason_codes: Vec<&str> = result
        .get("reasonCodes")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let mut detected_items: Vec<String> = result
        .get("detectedFrameworks")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|entry| entry.get("framework").and_then(Value::as_str))
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    if detected_items.is_empty()
        && let Some(det) = result.get("detections").and_then(Value::as_object)
    {
        if let Some(fw) = det.get("framework").and_then(Value::as_str) {
            detected_items.push(fw.to_string());
        }
        if let Some(pm) = det.get("packageManager").and_then(Value::as_str) {
            detected_items.push(pm.to_string());
        }
    }

    let mut lines = Vec::with_capacity(5);
    lines.push(match (is_ok, lang) {
        (true, Lang::Fr) => format!("{} Depot pret pour AssertLedger", lang.ok_tag()),
        (true, Lang::En) => format!("{} Repository ready for AssertLedger", lang.ok_tag()),
        (false, Lang::Fr) => format!("{} Diagnostic bloque", lang.fail_tag()),
        (false, Lang::En) => format!("{} Repository check blocked", lang.fail_tag()),
    });

    if !detected_items.is_empty() {
        let list = summarize_name_list(&detected_items, 4);
        lines.push(match lang {
            Lang::Fr => format!("Detecte : {list}"),
            Lang::En => format!("Detected: {list}"),
        });
    }

    if !is_ok && let Some(code) = reason_codes.first() {
        let cause = translate_reason_code(code, lang);
        lines.push(match lang {
            Lang::Fr => format!("Cause : {cause}"),
            Lang::En => format!("Cause: {cause}"),
        });
    }

    let config_issue = reason_codes.iter().any(|c| {
        matches!(
            *c,
            "CONFIG_CONFLICT" | "LOCK_INVALID" | "LOCK_CONFIG_MISMATCH"
        )
    });

    if !is_ok && config_issue && !config_diff.is_empty() {
        let summary = if config_diff.len() <= 2 {
            config_diff.join(" ; ")
        } else {
            let head = config_diff
                .iter()
                .take(2)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(" ; ");
            format!("{head} (+{})", config_diff.len() - 2)
        };
        lines.push(match lang {
            Lang::Fr => format!("Ecart : {summary}"),
            Lang::En => format!("Diff: {summary}"),
        });
    }

    lines.push(doctor_static_next_action(
        is_ok,
        &reason_codes,
        suggested_update_cmd,
        lang,
    ));

    format!("{}\n", lines.join("\n"))
}

/// Renders `assertledger doctor --runtime --allow-unsafe-execution --brief`.
pub(crate) fn render_doctor_runtime_brief(result: &RuntimeDoctorResult, lang: Lang) -> String {
    let is_ok = result.status == "READY";
    let passed = result
        .checks
        .iter()
        .filter(|c| c.status == "PASS" || c.status == "OK" || c.status == "READY")
        .count();
    let total = result.checks.len();

    let mut lines = Vec::with_capacity(4);
    lines.push(match (is_ok, lang) {
        (true, Lang::Fr) => format!(
            "{} Environnement d'execution pret ({passed}/{total} controles)",
            lang.ok_tag()
        ),
        (true, Lang::En) => format!(
            "{} Runtime environment ready ({passed}/{total} checks)",
            lang.ok_tag()
        ),
        (false, Lang::Fr) => format!(
            "{} Environnement d'execution bloque ({passed}/{total} controles)",
            lang.fail_tag()
        ),
        (false, Lang::En) => format!(
            "{} Runtime environment blocked ({passed}/{total} checks)",
            lang.fail_tag()
        ),
    });

    if !is_ok {
        if let Some(code) = result.reason_codes.first() {
            let cause = translate_reason_code(code, lang);
            lines.push(match lang {
                Lang::Fr => format!("Cause : {cause}"),
                Lang::En => format!("Cause: {cause}"),
            });
        }
    } else if let Some(ref adapter) = result.adapter {
        lines.push(match lang {
            Lang::Fr => format!("Adaptateur actif : {adapter}"),
            Lang::En => format!("Active adapter: {adapter}"),
        });
    }

    lines.push(match (is_ok, lang) {
        (true, Lang::Fr) => {
            "Action : lancez 'assertledger verify' ou 'assertledger check'.".to_string()
        }
        (true, Lang::En) => "Next: run 'assertledger verify' or 'assertledger check'.".to_string(),
        (false, Lang::Fr) => {
            "Action : corrigez le controle en echec puis relancez 'assertledger doctor --runtime'."
                .to_string()
        }
        (false, Lang::En) => {
            "Next: fix the failing check and rerun 'assertledger doctor --runtime'.".to_string()
        }
    });

    format!("{}\n", lines.join("\n"))
}

/// Formats every selected test, with a fallback for older single-test plans.
pub(crate) fn check_test_display(plan: &Value) -> String {
    plan.get("tests")
        .and_then(Value::as_array)
        .map(|tests| {
            tests
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_else(|| {
            plan.get("test")
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_string()
        })
}

/// Renders `assertledger check --dry-run --brief`.
pub(crate) fn render_check_dry_run_brief(plan: &Value, lang: Lang) -> String {
    let test = check_test_display(plan);
    let before = plan
        .get("before")
        .and_then(Value::as_str)
        .unwrap_or("HEAD~1");
    let after = plan.get("after").and_then(Value::as_str).unwrap_or("HEAD");
    let is_dev = plan
        .get("requiredAttempts")
        .and_then(Value::as_u64)
        .is_some_and(|n| n < 2)
        || plan.get("proofMode").and_then(Value::as_str) == Some("dev");
    let mode_suffix = if is_dev {
        format!(" {DEV_MODE_MANIFEST_LABEL}")
    } else {
        String::new()
    };

    let lines = match lang {
        Lang::Fr => vec![
            format!(
                "{} Apercu de verification (aucun test execute){mode_suffix}",
                lang.info_tag()
            ),
            format!("Test cible : {test} ({before} -> {after})"),
            "Action : relancez sans '--dry-run' avec '--container-image' ou '--allow-unsafe-execution'."
                .to_string(),
        ],
        Lang::En => vec![
            format!(
                "{} Verification preview (no tests executed){mode_suffix}",
                lang.info_tag()
            ),
            format!("Target test: {test} ({before} -> {after})"),
            "Next: rerun without '--dry-run' with '--container-image' or '--allow-unsafe-execution'."
                .to_string(),
        ],
    };
    format!("{}\n", lines.join("\n"))
}

/// Renders an advisory summary when no manifest exists (used by `hook`).
pub(crate) fn render_missing_manifest_brief(lang: Lang) -> String {
    let lines = match lang {
        Lang::Fr => vec![
            format!(
                "{} Aucune preuve AssertLedger trouvee dans ce depot.",
                lang.info_tag()
            ),
            "Action : lancez 'assertledger status' ou '/assertledger start' (ou 'assertledger check')."
                .to_string(),
        ],
        Lang::En => vec![
            format!(
                "{} No AssertLedger proof found in this repository.",
                lang.info_tag()
            ),
            "Next: run 'assertledger status' or '/assertledger start' (or 'assertledger check')."
                .to_string(),
        ],
    };
    format!("{}\n", lines.join("\n"))
}

/// One-line note for `verify` when the gate manifest cannot truthfully name `HEAD`.
pub(crate) fn render_unbound_proof_note(reason: &str, lang: Lang) -> String {
    match lang {
        Lang::Fr => format!(
            "{} Preuve non liee a HEAD ({reason}) : les hooks stricts la refuseront.",
            lang.info_tag()
        ),
        Lang::En => format!(
            "{} Proof not bound to HEAD ({reason}): strict hooks will refuse it.",
            lang.info_tag()
        ),
    }
}

/// One-line note for `verify` when the campaign runs on a commit instead of the working directory.
pub(crate) fn render_bound_proof_note(commit: &str, lang: Lang) -> String {
    let short = commit.get(..12).unwrap_or(commit);
    match lang {
        Lang::Fr => format!(
            "{} Campagne sur le contenu commite de {short} : les fichiers ignores ou non suivis n'en font pas partie.",
            lang.info_tag()
        ),
        Lang::En => format!(
            "{} Campaign on the committed content of {short}: ignored and untracked files are not part of it.",
            lang.info_tag()
        ),
    }
}

/// Turn-end note of a strict agent hook: the evidence is intact but not about this checkout.
pub(crate) fn render_deferred_proof_note(freshness: &str, lang: Lang) -> String {
    let why = match (freshness, lang) {
        ("dirty", Lang::Fr) => "des fichiers suivis sont modifies",
        ("dirty", Lang::En) => "tracked files are modified",
        ("unbound", Lang::Fr) => "elle n'est liee a aucun commit",
        ("unbound", Lang::En) => "it is not bound to a commit",
        (_, Lang::Fr) => "HEAD a change",
        (_, Lang::En) => "HEAD moved",
    };
    match lang {
        Lang::Fr => format!(
            "{} Preuve intacte, mais pas a jour ({why}). Rien a faire maintenant : `hook git --strict` exigera une preuve a jour avant le push.",
            lang.info_tag()
        ),
        Lang::En => format!(
            "{} Proof intact but not current ({why}). Nothing to do now: `hook git --strict` will require a current proof before a push.",
            lang.info_tag()
        ),
    }
}

/// Turn-end / advisory note when an intact 1-attempt dev proof is on current `HEAD`.
pub(crate) fn render_dev_proof_advisory_note(lang: Lang) -> String {
    match lang {
        Lang::Fr => format!(
            "{} Preuve intacte {DEV_MODE_MANIFEST_LABEL}. Le scellement release exige 2 tentatives (`assertledger check`, mode release par defaut) : `hook git --strict` refusera avant le push.",
            lang.info_tag()
        ),
        Lang::En => format!(
            "{} Proof intact {DEV_MODE_MANIFEST_LABEL}. Release sealing requires 2 attempts (`assertledger check`, default `--mode release`): `hook git --strict` will refuse before pushing.",
            lang.info_tag()
        ),
    }
}

/// Adds worktree guidance without changing the missing-proof status or ordinary-repo message.
pub(crate) fn render_missing_worktree_manifest_brief(lang: Lang) -> String {
    let mut message = render_missing_manifest_brief(lang);
    message.push_str(match lang {
        Lang::Fr => "Ce worktree Git partage le hook pre-push du depot principal. Lancez 'assertledger check' sur le HEAD de ce worktree pour produire sa preuve.\n",
        Lang::En => "This Git worktree shares the main repository's pre-push hook. Run 'assertledger check' on this worktree's HEAD to produce its proof.\n",
    });
    message
}

fn plug_brief_headline(
    is_unplug: bool,
    is_dry_run: bool,
    has_conflicts: bool,
    actions_len: usize,
    conflicts_len: usize,
    lang: Lang,
) -> String {
    if has_conflicts {
        match (is_unplug, lang) {
            (false, Lang::Fr) => format!(
                "{} Conflit detecte — aucun fichier ecrase ({conflicts_len})",
                lang.fail_tag(),
            ),
            (false, Lang::En) => format!(
                "{} Conflict detected — no files overwritten ({conflicts_len})",
                lang.fail_tag(),
            ),
            (true, Lang::Fr) => format!(
                "{} Retrait partiel — fichiers modifies par l'utilisateur preserves",
                lang.info_tag()
            ),
            (true, Lang::En) => format!(
                "{} Partial unplug — user-modified files preserved",
                lang.info_tag()
            ),
        }
    } else if is_dry_run {
        match (is_unplug, lang) {
            (false, Lang::Fr) => format!(
                "{} Apercu plug pret ({actions_len} fichier(s) a gerer)",
                lang.info_tag(),
            ),
            (false, Lang::En) => format!(
                "{} Plug preview ready ({actions_len} file(s) planned)",
                lang.info_tag(),
            ),
            (true, Lang::Fr) => format!(
                "{} Apercu unplug pret ({actions_len} element(s) a retirer)",
                lang.info_tag(),
            ),
            (true, Lang::En) => format!(
                "{} Unplug preview ready ({actions_len} item(s) to remove)",
                lang.info_tag(),
            ),
        }
    } else {
        match (is_unplug, lang) {
            (false, Lang::Fr) => format!(
                "{} AssertLedger branche ({actions_len} fichier(s) configures)",
                lang.ok_tag(),
            ),
            (false, Lang::En) => format!(
                "{} AssertLedger plugged ({actions_len} file(s) configured)",
                lang.ok_tag(),
            ),
            (true, Lang::Fr) => format!(
                "{} AssertLedger debranche proprement ({actions_len} element(s))",
                lang.ok_tag(),
            ),
            (true, Lang::En) => format!(
                "{} AssertLedger unplugged cleanly ({actions_len} item(s))",
                lang.ok_tag(),
            ),
        }
    }
}

/// Renders `assertledger plug --brief` or `assertledger unplug --brief` in 3-5 concise lines.
pub(crate) fn render_plug_brief(result: &PlugResult, lang: Lang) -> String {
    let is_unplug = result.operation == "unplug";
    let is_dry_run = result.mode == "dry-run";
    let has_conflicts = !result.conflicts.is_empty() || result.status == "CONFLICT";

    let mut lines = Vec::with_capacity(4);
    let harness_list = if result.harnesses.is_empty() {
        match lang {
            Lang::Fr => "aucun".to_string(),
            Lang::En => "none".to_string(),
        }
    } else {
        summarize_name_list(&result.harnesses, 4)
    };

    lines.push(plug_brief_headline(
        is_unplug,
        is_dry_run,
        has_conflicts,
        result.actions.len(),
        result.conflicts.len(),
        lang,
    ));

    if !is_unplug {
        lines.push(match lang {
            Lang::Fr => format!("Outils : {harness_list} (MCP lecture seule, hooks consultatifs)"),
            Lang::En => format!("Harnesses: {harness_list} (read-only MCP, advisory hooks)"),
        });
    } else if !result.conflicts.is_empty() {
        let skipped = summarize_name_list(&result.conflicts, 2);
        lines.push(match lang {
            Lang::Fr => format!("Conserves : {skipped}"),
            Lang::En => format!("Preserved: {skipped}"),
        });
    }

    if has_conflicts && !is_unplug {
        let conflicts = summarize_name_list(&result.conflicts, 2);
        lines.push(match lang {
            Lang::Fr => format!("Conflits : {conflicts}"),
            Lang::En => format!("Conflicts: {conflicts}"),
        });
    }

    let action = if has_conflicts {
        match lang {
            Lang::Fr => "Action : verifiez les fichiers en conflit avant de relancer.".to_string(),
            Lang::En => "Next: review conflicting files before rerunning.".to_string(),
        }
    } else if is_dry_run {
        match (is_unplug, lang) {
            (false, Lang::Fr) => "Action : appliquez avec 'assertledger plug --write'.".to_string(),
            (false, Lang::En) => "Next: apply with 'assertledger plug --write'.".to_string(),
            (true, Lang::Fr) => {
                "Action : confirmez le retrait avec 'assertledger unplug --write'.".to_string()
            }
            (true, Lang::En) => {
                "Next: confirm removal with 'assertledger unplug --write'.".to_string()
            }
        }
    } else if is_unplug {
        match lang {
            Lang::Fr => {
                "Action : rebranchez a tout moment avec 'assertledger plug --write'.".to_string()
            }
            Lang::En => "Next: reconnect anytime with 'assertledger plug --write'.".to_string(),
        }
    } else {
        match lang {
            Lang::Fr => {
                "Action : verifiez l'etat avec 'assertledger status' puis lancez '/assertledger start'."
                    .to_string()
            }
            Lang::En => {
                "Next: check 'assertledger status' and run '/assertledger start'.".to_string()
            }
        }
    };
    lines.push(action);

    format!("{}\n", lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn language_resolution_respects_priority_and_defaults_to_en() {
        assert_eq!(
            resolve_lang_from_env(Some(Lang::Fr), Some("en"), Some("en_US"), Some("en")),
            Lang::Fr
        );
        assert_eq!(
            resolve_lang_from_env(None, Some("fr"), Some("en_US"), Some("en")),
            Lang::Fr
        );
        assert_eq!(
            resolve_lang_from_env(None, None, Some("fr_FR.UTF-8"), Some("en_US")),
            Lang::Fr
        );
        assert_eq!(
            resolve_lang_from_env(None, None, None, Some("fr_CA.UTF-8")),
            Lang::Fr
        );
        assert_eq!(
            resolve_lang_from_env(None, None, None, Some("en_US.UTF-8")),
            Lang::En
        );
        assert_eq!(resolve_lang_from_env(None, None, None, None), Lang::En);
    }

    #[test]
    fn manifest_brief_is_concise_plain_text_in_fr_and_en() {
        let manifest = json!({
            "decision": {
                "status": "VERIFIED",
                "selectedCandidateIds": ["fix_regression"],
                "reasonCodes": ["POLICY_SATISFIED"]
            },
            "candidates": [
                { "id": "fix_regression", "status": "SELECTED", "reasonCodes": ["POLICY_SATISFIED"] },
                { "id": "weak_test", "status": "REJECTED", "reasonCodes": ["WEAK_ORACLE"] },
                { "id": "crash_test", "status": "REJECTED", "reasonCodes": ["PROCESS_CRASH"] }
            ]
        });

        let fr = render_manifest_brief(&manifest, Lang::Fr, None);
        assert!(!fr.contains('\x1b'));
        let fr_lines: Vec<&str> = fr.trim().lines().collect();
        assert!((3..=5).contains(&fr_lines.len()), "fr={fr}");
        assert!(fr_lines[0].starts_with("[OK] Preuve validee (1/3 tests retenus)"));
        assert!(fr.contains("fix_regression"));
        assert!(fr.contains("weak_test (trop faible : passe meme avec le bug)"));
        assert!(fr.contains("crash_test (plantage technique)"));

        let en = render_manifest_brief(&manifest, Lang::En, None);
        assert!(!en.contains('\x1b'));
        let en_lines: Vec<&str> = en.trim().lines().collect();
        assert!((3..=5).contains(&en_lines.len()), "en={en}");
        assert!(en_lines[0].starts_with("[OK] Proof verified (1/3 tests selected)"));
        assert!(en.contains("weak_test (too weak: passes even with the bug)"));
        assert!(en.contains("crash_test (process crash)"));
    }

    #[test]
    fn replay_brief_handles_tampered_manifest() {
        let manifest = json!({});
        let replay = json!({
            "valid": false,
            "schemaValid": true,
            "decisionDigestValid": false,
            "artifactDigestValid": false,
            "decisionSemanticsValid": false
        });
        let fr = render_replay_brief(&manifest, &replay, Lang::Fr, Some("preuve.json"));
        assert!(fr.starts_with("[NON]"));
        assert!(fr.contains("sceau altere"));

        let en = render_replay_brief(&manifest, &replay, Lang::En, Some("preuve.json"));
        assert!(en.starts_with("[FAIL]"));
        assert!(en.contains("seal mismatch"));
    }

    #[test]
    fn manifest_and_dry_run_brief_label_dev_mode_1_attempt() {
        let dev_manifest = json!({
            "policy": { "requiredAttempts": 1 },
            "decision": {
                "status": "VERIFIED",
                "selectedCandidateIds": ["fix_regression"],
                "reasonCodes": ["POLICY_SATISFIED"]
            },
            "candidates": [
                { "id": "fix_regression", "status": "SELECTED", "reasonCodes": ["POLICY_SATISFIED"] }
            ]
        });
        assert!(is_dev_mode_manifest(&dev_manifest));
        let en = render_manifest_brief(&dev_manifest, Lang::En, None);
        assert!(en.contains(DEV_MODE_MANIFEST_LABEL), "en={en}");
        let fr = render_manifest_brief(&dev_manifest, Lang::Fr, None);
        assert!(fr.contains(DEV_MODE_MANIFEST_LABEL), "fr={fr}");

        let dry_plan = json!({
            "before": "abc123",
            "after": "HEAD",
            "tests": ["tests/reg.test.js"],
            "proofMode": "dev",
            "requiredAttempts": 1
        });
        let dry_en = render_check_dry_run_brief(&dry_plan, Lang::En);
        assert!(dry_en.contains(DEV_MODE_MANIFEST_LABEL), "dry_en={dry_en}");
        let dry_fr = render_check_dry_run_brief(&dry_plan, Lang::Fr);
        assert!(dry_fr.contains(DEV_MODE_MANIFEST_LABEL), "dry_fr={dry_fr}");

        let rel_manifest = json!({
            "policy": { "requiredAttempts": 2 },
            "decision": {
                "status": "VERIFIED",
                "selectedCandidateIds": ["fix_regression"],
                "reasonCodes": ["POLICY_SATISFIED"]
            },
            "candidates": [
                { "id": "fix_regression", "status": "SELECTED", "reasonCodes": ["POLICY_SATISFIED"] }
            ]
        });
        assert!(!is_dev_mode_manifest(&rel_manifest));
        assert!(
            !render_manifest_brief(&rel_manifest, Lang::En, None).contains(DEV_MODE_MANIFEST_LABEL)
        );
    }
}
