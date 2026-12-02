//! The Rust port of `src/proof-planner/`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

use crate::model;

/// Port of `compareOrdinal` (`src/proof-planner/model.ts:240`).
pub fn compare_ordinal(left: String, right: String) -> Result<f64, String> {
    Ok(f64::from(model::compare_ordinal_num(&left, &right)))
}
