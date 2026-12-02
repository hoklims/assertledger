//! Vendored runtime assets embedded inside `engine-rs` (ADR-001 & ADR-008).
//!
//! All paths stay strictly inside `rust/engine-rs/assets/` so `rust-anything gate`
//! remains self-contained with zero out-of-crate path escapes.

#![forbid(unsafe_code)]

pub const BUN_ASSERTIONS_MJS: &str = include_str!("../assets/integrations/bun/assertions.mjs");
pub const BUN_ASSERTIONS_D_MTS: &str = include_str!("../assets/integrations/bun/assertions.d.mts");
pub const BUN_PRELOAD_MJS: &str = include_str!("../assets/integrations/bun/preload.mjs");

pub const BUN_NATIVE_DRIVER_MJS: &str =
    include_str!("../assets/integrations/bun-native/driver.mjs");
pub const BUN_NATIVE_PRELOAD_MJS: &str =
    include_str!("../assets/integrations/bun-native/preload.mjs");

pub const PACKAGED_SKILL_MD: &str = include_str!("../assets/integrations/skill/SKILL.md");

pub const DEMO_NODE_TEST_REQUEST_JSON: &str =
    include_str!("../assets/examples/node-test/request.json");
pub const DEMO_NODE_TEST_PACKAGE_JSON: &str =
    include_str!("../assets/examples/node-test/repository/package.json");
pub const DEMO_NODE_TEST_IS_EVEN_JS: &str =
    include_str!("../assets/examples/node-test/repository/src/is-even.js");
pub const DEMO_NODE_TEST_BASE_TEST_JS: &str =
    include_str!("../assets/examples/node-test/repository/tests/base.test.js");
