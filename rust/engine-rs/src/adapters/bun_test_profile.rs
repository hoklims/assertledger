//! Official `bun-test` adapter profile identity (`src/engine/adapters/bun-test-profile.ts`).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

pub const BUN_TEST_PROFILE_ID: &str = "bun-test";
pub const BUN_TEST_PROFILE_VERSION: &str = "1.2.0";
pub const BUN_TEST_PINNED_VERSION: &str = "1.4.4";
pub const BUN_TEST_PINNED_REVISION: &str = "38afee6c84fcf48c0edb2466aa4b27d287a59c30";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BunTestAdapterCapabilities {
    pub assertion_source: String,
    pub attributes_per_assertion_failure: bool,
    pub detects_collection_failure: bool,
    pub detects_compile_failure: bool,
    pub reporter_transport: String,
    pub supports_container: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BunTestAdapterProfile {
    pub profile_id: String,
    pub profile_version: String,
    pub official: bool,
    pub bun_version: String,
    pub bun_revision: String,
    pub capabilities: BunTestAdapterCapabilities,
}

pub fn bun_test_adapter_profile() -> BunTestAdapterProfile {
    BunTestAdapterProfile {
        profile_id: BUN_TEST_PROFILE_ID.to_string(),
        profile_version: BUN_TEST_PROFILE_VERSION.to_string(),
        official: true,
        bun_version: BUN_TEST_PINNED_VERSION.to_string(),
        bun_revision: BUN_TEST_PINNED_REVISION.to_string(),
        capabilities: BunTestAdapterCapabilities {
            assertion_source: "assertledger-assertSame-issued-error".to_string(),
            attributes_per_assertion_failure: true,
            detects_collection_failure: false,
            detects_compile_failure: false,
            reporter_transport: "signed-preload-pipe+junit".to_string(),
            supports_container: false,
        },
    }
}
