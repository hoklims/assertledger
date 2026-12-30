//! Deterministic proof planning and carry-over engine for AssertLedger (`src/proof-planner/`).

#![forbid(unsafe_code)]

pub mod canonical;
pub mod carry_over;
pub mod model;
pub mod plan;
pub mod policy;
pub mod port;
pub mod render;
