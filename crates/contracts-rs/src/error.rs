//! Contractual error types for AssertLedger.

#![forbid(unsafe_code)]

use crate::diagnostic_catalogue::known_diagnostic_code;
use std::fmt;

/// Port of `ContractError` (`src/contracts/index.ts:2460`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractError {
    pub code: String,
    pub detail: Option<String>,
}

impl ContractError {
    pub fn new(code: impl Into<String>, detail: Option<String>) -> Self {
        Self {
            code: code.into(),
            detail,
        }
    }

    pub fn code_only(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: None,
        }
    }

    pub fn with_detail(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: Some(detail.into()),
        }
    }

    /// Construct a `ContractError` whose code is verified against `CATALOGUE`.
    /// Mirrors `knownContractError` (`src/contracts/index.ts:2470`).
    pub fn known(code: &str, detail: Option<String>) -> Self {
        match known_diagnostic_code(code) {
            Ok(known) => Self {
                code: known.to_string(),
                detail,
            },
            Err(err) => Self {
                code: "DIAGNOSTIC_CATALOGUE_INCOMPLETE".to_string(),
                detail: Some(err.to_string()),
            },
        }
    }
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            Some(detail) if !detail.is_empty() => write!(f, "{}: {}", self.code, detail),
            _ => write!(f, "{}", self.code),
        }
    }
}

impl std::error::Error for ContractError {}
