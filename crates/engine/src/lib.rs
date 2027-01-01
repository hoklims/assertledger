//! Static analysis, lexical scanner, closure, and adapter profiles for AssertLedger (`src/engine/`).

#![forbid(unsafe_code)]

pub mod adapters;
pub mod assets;
pub mod bun_preflight;
pub mod bunfig;
pub mod common;
pub mod connection;
pub mod container;
pub mod demo;
pub mod docker_stdio;
pub mod engine;
pub mod git_regression;
pub use assertledger_core::js;
pub mod js_tokens;
pub mod plug;
pub mod port;
pub mod qualification;
pub mod runtime_doctor;
pub mod runtime_trace;
pub mod scan;
pub mod setup;
pub mod test_closure;
pub mod witness_import;
