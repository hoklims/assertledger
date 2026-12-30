#![forbid(unsafe_code)]

use assertledger_diagnostics::{
    DiagnosticSeverity, explain_reason_codes, quote_repository_entry_str, render_diagnostics_slice,
    render_repository_link_refusal,
};

#[test]
fn explains_known_codes_sorted_and_deduplicated() {
    let report = explain_reason_codes(&[
        "TARGET_STRENGTH_INSUFFICIENT",
        "TIMEOUT",
        "POLICY_SATISFIED",
        "TIMEOUT",
    ])
    .expect("explain known codes");
    assert_eq!(report.catalogue_version, "1.0.0");
    let codes: Vec<&str> = report.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert_eq!(
        codes,
        vec![
            "POLICY_SATISFIED",
            "TARGET_STRENGTH_INSUFFICIENT",
            "TIMEOUT"
        ]
    );
    assert_eq!(report.diagnostics[0].severity, DiagnosticSeverity::Info);
    assert!(
        report.diagnostics[1]
            .explanation
            .contains("attributed assertion")
    );
    assert!(report.diagnostics[2].next_action.contains("does not count"));
}

#[test]
fn handles_unknown_code_and_rejects_invalid_codes_or_overflow() {
    let report = explain_reason_codes(&["FUTURE_CODE", "FUTURE_CODE"]).expect("explain unknown");
    assert_eq!(report.diagnostics.len(), 1);
    assert!(!report.diagnostics[0].known);
    assert_eq!(
        report.diagnostics[0].severity,
        DiagnosticSeverity::Limitation
    );
    assert!(report.diagnostics[0].next_action.contains("version"));

    let bad = explain_reason_codes(&["SECRET=credential\nPASS"]);
    assert_eq!(bad, Err("TypeError: DIAGNOSTIC_CODES_INVALID".to_string()));

    let too_many: Vec<&str> = vec!["TIMEOUT"; 129];
    assert_eq!(
        explain_reason_codes(&too_many),
        Err("TypeError: DIAGNOSTIC_CODES_INVALID".to_string())
    );

    let max_ok: Vec<&str> = vec!["TIMEOUT"; 128];
    assert_eq!(
        explain_reason_codes(&max_ok)
            .expect("explain max")
            .diagnostics
            .len(),
        1
    );

    assert_eq!(
        explain_reason_codes(&[] as &[&str])
            .expect("explain empty")
            .diagnostics
            .len(),
        0
    );
    assert_eq!(
        render_diagnostics_slice(&[] as &[&str]).expect("render empty"),
        ""
    );
}

#[test]
fn quotes_repository_entries_matching_js_utf16_semantics() {
    assert_eq!(
        quote_repository_entry_str(".claude/skills"),
        r#"".claude/skills""#
    );

    let hostile = "a\u{001b}[31m\u{202e}\u{0085}b\n\u{1F600}é";
    assert_eq!(
        quote_repository_entry_str(hostile),
        r#""a\u001b[31m\u202e\u0085b\n\ud83d\ude00\u00e9""#
    );

    // Cut inside a surrogate pair at UTF-16 code unit 200: 199 ASCII + high surrogate of U+1F600.
    let mut boundary = "a".repeat(199);
    boundary.push('😀');
    let quoted_boundary = quote_repository_entry_str(&boundary);
    assert!(quoted_boundary.ends_with(r#"\ud83d" (truncated)"#));

    let long = quote_repository_entry_str(&"x".repeat(500));
    assert!(long.len() < 260);
    assert!(long.ends_with(" (truncated)"));

    let wide = quote_repository_entry_str(&"é".repeat(500));
    assert!(wide.len() <= 1220);
    assert!(wide.bytes().all(|b| (0x20..=0x7E).contains(&b)));
    assert!(wide.ends_with(" (truncated)"));
}

#[test]
fn renders_repository_link_refusal_only_for_link_codes_with_cause() {
    let rendered =
        render_repository_link_refusal("UNSUPPORTED_REPOSITORY_SYMLINK", Some(".claude/skills"));
    assert!(rendered.is_some());
    if let Some(text) = rendered {
        assert!(text.starts_with("Link detail: \".claude/skills\"\n"));
        assert!(text.contains("UNSUPPORTED_REPOSITORY_SYMLINK: The analyzed repository set"));
        assert!(text.contains("Next action:"));
        assert!(text.contains("--exclude to doctor or init"));
    }

    assert_eq!(
        render_repository_link_refusal("UNSUPPORTED_REPOSITORY_SYMLINK", None),
        None
    );
    assert_eq!(render_repository_link_refusal("OTHER", Some("x")), None);
}
