//! Shared wire-contract re-exports from `contracts-rs` (deduplicated post-lift).

#![forbid(unsafe_code)]

pub use contracts_rs::port::{is_init_portable_path, is_windows_reserved_device_name};
pub use contracts_rs::{diagnostic_catalogue, error, parsers, qualification, types, validate};
