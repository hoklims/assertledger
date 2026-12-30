//! Deterministic canonical JSON serialization (UTF-16 key order + ECMA-262 numbers) and SHA-256.
//!
//! Re-exported from `assertledger-core`.

pub use assertledger_core::canonical::{
    canonicalize, canonicalize_serializable, compare_ordinal, sha256_bytes, sha256_canonical,
    sha256_canonical_serializable, sha256_hex, sha256_str, write_json_utf16,
};
