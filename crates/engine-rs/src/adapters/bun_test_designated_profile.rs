//! Official `bun-test-designated` adapter profiles (`src/engine/adapters/bun-test-designated-profile.ts`).

#![forbid(unsafe_code)]

use crate::adapters::bun_test_profile::{BUN_TEST_PINNED_REVISION, BUN_TEST_PINNED_VERSION};
use serde::{Deserialize, Serialize};

pub const WINDOWS_X64_BUN_143_VERSION: &str = "1.4.3";
pub const WINDOWS_X64_BUN_143_REVISION: &str = "c6da4a4d3010e5553438c60f6bd76d981976867c";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BunTestDesignatedCapabilities {
    pub assertion_source: String,
    pub attributes_per_assertion_failure: bool,
    pub control_mode: String,
    pub detects_collection_failure: bool,
    pub detects_compile_failure: bool,
    pub expected_failure_line: String,
    pub reporter_transport: String,
    pub supports_container: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BunTestDesignatedProfile {
    pub profile_id: String,
    pub profile_version: String,
    pub official: bool,
    pub bun_version: String,
    pub bun_revision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    pub capabilities: BunTestDesignatedCapabilities,
}

pub fn bun_test_designated_adapter_profile() -> BunTestDesignatedProfile {
    BunTestDesignatedProfile {
        profile_id: "bun-test-designated".to_string(),
        profile_version: "1.0.0".to_string(),
        official: true,
        bun_version: BUN_TEST_PINNED_VERSION.to_string(),
        bun_revision: BUN_TEST_PINNED_REVISION.to_string(),
        platform: None,
        arch: None,
        capabilities: BunTestDesignatedCapabilities {
            assertion_source: "bun-builtin-matcher-or-assertSame-issued-error".to_string(),
            attributes_per_assertion_failure: true,
            control_mode: "load-designated-files-without-running-tests".to_string(),
            detects_collection_failure: false,
            detects_compile_failure: false,
            expected_failure_line: "first-message-line-exact".to_string(),
            reporter_transport: "signed-preload-pipe+junit".to_string(),
            supports_container: true,
        },
    }
}

pub fn windows_x64_bun_143_designated_profile() -> BunTestDesignatedProfile {
    let mut profile = bun_test_designated_adapter_profile();
    profile.profile_version = "1.1.0".to_string();
    profile.bun_version = WINDOWS_X64_BUN_143_VERSION.to_string();
    profile.bun_revision = WINDOWS_X64_BUN_143_REVISION.to_string();
    profile.platform = Some("win32".to_string());
    profile.arch = Some("x64".to_string());
    profile.capabilities.supports_container = false;
    profile
}

pub fn permits_windows_x64_bun_143(
    adapter: &str,
    backend: &str,
    host_platform: &str,
    host_arch: &str,
) -> bool {
    adapter == "bun-test-designated"
        && backend == "windows-native"
        && host_platform == "win32"
        && host_arch == "x64"
}

pub fn is_windows_x64_bun_143(
    version: &str,
    revision: &str,
    platform: Option<&str>,
    arch: Option<&str>,
) -> bool {
    version == WINDOWS_X64_BUN_143_VERSION
        && revision == WINDOWS_X64_BUN_143_REVISION
        && platform == Some("win32")
        && arch == Some("x64")
}
