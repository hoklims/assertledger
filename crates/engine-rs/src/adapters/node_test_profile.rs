//! Identity and capability declaration for the bundled `node:test` profile
//! (`src/engine/adapters/node-test-profile.ts`).

#![forbid(unsafe_code)]

use crate::adapters::node_test_reporter::NODE_TEST_REPORTER_SOURCE;
use crate::common::sha256_str;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdapterProfileCapabilities {
    pub detects_collection_failure: bool,
    pub detects_compile_failure: bool,
    pub attributes_per_assertion_failure: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdapterProfileIdentity {
    pub profile_id: String,
    pub profile_version: String,
    pub official: bool,
    pub reporter_digest: String,
    pub capabilities: AdapterProfileCapabilities,
}

pub fn node_test_adapter_profile() -> AdapterProfileIdentity {
    AdapterProfileIdentity {
        profile_id: "node-test".to_string(),
        profile_version: "1.0.0".to_string(),
        official: true,
        reporter_digest: sha256_str(NODE_TEST_REPORTER_SOURCE),
        capabilities: AdapterProfileCapabilities {
            detects_collection_failure: false,
            detects_compile_failure: false,
            attributes_per_assertion_failure: true,
        },
    }
}
