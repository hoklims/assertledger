//! Shared wire-contract re-exports from `assertledger-contracts` (deduplicated post-lift).

pub use assertledger_contracts::port::{is_init_portable_path, is_windows_reserved_device_name};
pub use assertledger_contracts::{
    diagnostic_catalogue, error, parsers, qualification, types, validate,
};
