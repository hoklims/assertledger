//! The Rust port of `src/diagnostics.ts`.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::catalogue::{DiagnosticSeverity, lookup_diagnostic};

const MAXIMUM_QUOTED_ENTRY_LENGTH: usize = 200;
const CATALOGUE_VERSION: &str = "1.0.0";
const UNKNOWN_EXPLANATION: &str = "This code has no explanation in the installed catalogue.";
const UNKNOWN_NEXT_ACTION: &str = "Keep the original result and consult the matching package version's reference; do not infer a pass.";

const LINK_REFUSAL_CODES: &[&str] = &[
    "UNSUPPORTED_REPOSITORY_SYMLINK",
    "REPOSITORY_LINK_IN_TEST_CLOSURE",
    "REPOSITORY_LINK_ESCAPES_ROOT",
    "TEST_CLOSURE_UNBOUNDED",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticReportEntry {
    pub code: String,
    pub known: bool,
    pub severity: DiagnosticSeverity,
    pub explanation: String,
    pub next_action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticReport {
    pub catalogue_version: String,
    pub diagnostics: Vec<DiagnosticReportEntry>,
}

/// Exact match for `DiagnosticCodesSchema` item regex `/^[A-Z][A-Z0-9_]{0,95}$/`.
pub fn is_valid_diagnostic_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= 96
        && first.is_ascii_uppercase()
        && rest
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

/// Port of `explainReasonCodes` (`src/diagnostics.ts:16`).
/// Derived guidance only: never changes a verdict or either manifest digest.
pub fn explain_reason_codes<S: AsRef<str>>(codes: &[S]) -> Result<DiagnosticReport, String> {
    if codes.len() > 128 || codes.iter().any(|c| !is_valid_diagnostic_code(c.as_ref())) {
        return Err("TypeError: DIAGNOSTIC_CODES_INVALID".to_string());
    }

    let unique: BTreeSet<&str> = codes.iter().map(AsRef::as_ref).collect();
    let diagnostics = unique
        .into_iter()
        .map(|code| match lookup_diagnostic(code) {
            Some(entry) => DiagnosticReportEntry {
                code: code.to_string(),
                known: true,
                severity: entry.severity,
                explanation: entry.explanation.to_string(),
                next_action: entry.next_action.to_string(),
            },
            None => DiagnosticReportEntry {
                code: code.to_string(),
                known: false,
                severity: DiagnosticSeverity::Limitation,
                explanation: UNKNOWN_EXPLANATION.to_string(),
                next_action: UNKNOWN_NEXT_ACTION.to_string(),
            },
        })
        .collect();

    Ok(DiagnosticReport {
        catalogue_version: CATALOGUE_VERSION.to_string(),
        diagnostics,
    })
}

/// Port of `quoteRepositoryEntry` (`src/diagnostics.ts:46`), operating on a borrowed string slice.
pub fn quote_repository_entry_str(entry: &str) -> String {
    let units = crate::utf16::units(entry);
    let truncated = units.len() > MAXIMUM_QUOTED_ENTRY_LENGTH;
    let slice = crate::utf16::slice_units(&units, 0, MAXIMUM_QUOTED_ENTRY_LENGTH);

    let mut out = String::with_capacity(slice.len() + 2 + usize::from(truncated) * 12);
    out.push('"');
    for &unit in slice {
        match unit {
            0x0022 => out.push_str(r#"\""#),
            0x005C => out.push_str(r#"\\"#),
            0x0008 => out.push_str(r"\b"),
            0x000C => out.push_str(r"\f"),
            0x000A => out.push_str(r"\n"),
            0x000D => out.push_str(r"\r"),
            0x0009 => out.push_str(r"\t"),
            0x0020..=0x007E => out.push(unit as u8 as char),
            _ => {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out.push('"');
    if truncated {
        out.push_str(" (truncated)");
    }
    out
}

/// Port of `quoteRepositoryEntry` (`src/diagnostics.ts:46`).
pub fn quote_repository_entry(entry: String) -> Result<String, String> {
    Ok(quote_repository_entry_str(&entry))
}

/// Port of `renderDiagnostics` (`src/diagnostics.ts:67`), operating on any string slice.
pub fn render_diagnostics_slice<S: AsRef<str>>(codes: &[S]) -> Result<String, String> {
    let report = explain_reason_codes(codes)?;
    let mut rendered = String::new();
    for (idx, entry) in report.diagnostics.iter().enumerate() {
        if idx > 0 {
            rendered.push('\n');
        }
        let _ = write!(
            rendered,
            "{}: {}\nNext action: {}",
            entry.code, entry.explanation, entry.next_action
        );
    }
    Ok(rendered)
}

/// Port of `renderDiagnostics` (`src/diagnostics.ts:67`).
pub fn render_diagnostics(codes: Vec<String>) -> Result<String, String> {
    render_diagnostics_slice(&codes)
}

/// Port of `renderRepositoryLinkRefusal` (`src/diagnostics.ts:56`).
pub fn render_repository_link_refusal(code: &str, cause: Option<&str>) -> Option<String> {
    let link = cause?;
    if !LINK_REFUSAL_CODES.contains(&code) {
        return None;
    }
    let guidance = render_diagnostics_slice(&[code]).ok()?;
    Some(format!(
        "Link detail: {}\n{guidance}",
        quote_repository_entry_str(link)
    ))
}
