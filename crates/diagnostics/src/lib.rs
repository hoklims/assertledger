//! Diagnostic reason-code explanation and rendering for AssertLedger (`src/diagnostics.ts`).

#![forbid(unsafe_code)]

pub use assertledger_contracts::diagnostic_catalogue as catalogue;
pub mod port;
pub mod utf16;

pub use assertledger_contracts::diagnostic_catalogue::DiagnosticSeverity;
pub use port::{
    DiagnosticReport, DiagnosticReportEntry, explain_reason_codes, is_valid_diagnostic_code,
    quote_repository_entry_str, render_diagnostics_slice, render_repository_link_refusal,
};
