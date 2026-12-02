//! Error types for AssertLedger's pure deterministic core (`src/core/`).

#![forbid(unsafe_code)]

use crate::contracts::error::ContractError;
use crate::contracts::qualification::QualificationError;
use std::fmt;

/// Port of `EvidenceValidationError` (`src/core/index.ts:81`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceValidationError {
    pub message: String,
    pub contract_code: Option<String>,
}

impl EvidenceValidationError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            contract_code: None,
        }
    }

    pub fn from_contract(err: ContractError) -> Self {
        let code = err.code.clone();
        Self {
            message: err.to_string(),
            contract_code: Some(code),
        }
    }
}

impl fmt::Display for EvidenceValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for EvidenceValidationError {}

impl From<ContractError> for EvidenceValidationError {
    fn from(err: ContractError) -> Self {
        Self::from_contract(err)
    }
}

/// Errors produced by `src/core/qualification.ts` entry points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QualificationCoreError {
    Contract(QualificationError),
    Message(String),
}

impl QualificationCoreError {
    pub fn message(msg: impl Into<String>) -> Self {
        Self::Message(msg.into())
    }
}

impl fmt::Display for QualificationCoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(err) => write!(f, "{err}"),
            Self::Message(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for QualificationCoreError {}

impl From<QualificationError> for QualificationCoreError {
    fn from(err: QualificationError) -> Self {
        Self::Contract(err)
    }
}
