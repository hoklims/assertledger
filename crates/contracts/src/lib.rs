//! Versioned wire contracts, canonical JSON, schemas, and strict validators for AssertLedger.

#![forbid(unsafe_code)]

pub mod canonical;
pub mod diagnostic_catalogue;
pub mod diagnostics;
pub mod error;
pub mod parsers;
pub mod port;
pub mod qualification;
pub mod runtime_doctor;
pub mod schemas;
pub mod types;
pub mod validate;
