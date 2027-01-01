//! Process-spawning execution runtime for AssertLedger (ADR-009).
//!
//! Safety invariants (AGENTS.md / ADR-006):
//! - All external commands execute strictly as executable + argument arrays via
//!   `tokio::process::Command::new`; shell-string execution is never used.
//! - Operational errors (TIMEOUT, COMPILE_FAILURE, COLLECTION_FAILURE, PROCESS_CRASH, INFRA_ERROR)
//!   NEVER count as target kills.
//! - `trusted-local` and `windows-native` remain explicitly unsandboxed and opt-in.

#![forbid(unsafe_code)]

pub mod bun_native;
pub mod bun_verify;
pub mod cargo_verify;
pub mod container;
pub mod demo;
pub mod docker_stdio;
pub mod git_regression;
mod git_regression_auto;
pub mod head_binding;
pub mod jest_verify;
pub(crate) mod js_guard;
pub mod node_test_runtime;
pub mod process;
pub(crate) mod pytest_guard;
pub mod pytest_verify;
pub mod qualification;
pub mod runtime_doctor;
pub mod verify;
pub mod vitest_verify;
pub mod witness_import;
