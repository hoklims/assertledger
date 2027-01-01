#![forbid(unsafe_code)]

use assertledger_engine_runtime::verify::{VerifyCampaignOptions, verify_campaign};
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

#[tokio::test]
async fn cargo_test_allows_qualified_std_type_cast_in_workspace_source() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "assertledger-std-cast-reg-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).expect("mkdir src");
    std::fs::create_dir_all(dir.join("tests")).expect("mkdir tests");

    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"castdemo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write Cargo.toml");
    let fixed_lib = "pub fn coerce(v: std::sync::Arc<u32>) -> std::sync::Arc<dyn Send> {\n    v as std::sync::Arc<dyn Send>\n}\npub fn add(a: i32, b: i32) -> i32 { a + b }\n";
    let buggy_lib = "pub fn coerce(v: std::sync::Arc<u32>) -> std::sync::Arc<dyn Send> {\n    v as std::sync::Arc<dyn Send>\n}\npub fn add(a: i32, b: i32) -> i32 { a - b }\n";
    std::fs::write(dir.join("src/lib.rs"), fixed_lib).expect("write lib.rs");
    std::fs::write(
        dir.join("tests/base.rs"),
        "#[test]\nfn base_smoke() { let _ = castdemo::coerce(std::sync::Arc::new(1)); }\n",
    )
    .expect("write base.rs");

    let env_allow = [
        "PATH",
        "PATHEXT",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "INCLUDE",
        "LIB",
        "LIBPATH",
    ];
    let req = json!({
        "schemaVersion": "6.0.0",
        "repository": {
            "root": dir.to_string_lossy(),
            "exclude": ["target"],
            "includeDependencies": false,
            "git": "excluded",
            "snapshot": "repository",
            "include": []
        },
        "adapter": {
            "kind": "cargo-test",
            "executable": "cargo",
            "baseTests": ["base_smoke"]
        },
        "isolation": {
            "kind": "trusted-local",
            "acknowledgedUnsafeExecution": true,
            "environmentAllowlist": env_allow
        },
        "candidateRoots": ["tests"],
        "budgets": {
            "maximumCandidates": 2,
            "maximumWorlds": 4,
            "maximumExecutions": 24,
            "maximumRepositoryFiles": 1000,
            "maximumRepositoryBytes": 10000000,
            "maximumWorldOverlayBytes": 1000000,
            "maximumCandidateBytes": 100000,
            "maximumTotalCandidateBytes": 200000,
            "timeoutMsPerExecution": 60000,
            "maximumOutputBytes": 1048576
        },
        "policy": {
            "policyVersion": "1.0.0",
            "requiredAttempts": 1,
            "minimumTargetWeightPermille": 1000,
            "maximumSelectedCandidates": 1,
            "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
        },
        "worlds": [
            { "id": "fixed", "kind": "REFERENCE", "required": true, "weight": 0, "provenance": "fixed", "files": [] },
            { "id": "bug", "kind": "TARGET", "required": true, "weight": 1000, "provenance": "bug", "files": [{ "path": "src/lib.rs", "content": buggy_lib }] },
            { "id": "neutral", "kind": "NEUTRAL", "required": true, "weight": 0, "provenance": "neutral", "files": [] }
        ],
        "candidates": [
            {
                "id": "cand",
                "files": [{
                    "path": "tests/reg.rs",
                    "content": "#[test]\nfn reg_add() { assert_eq!(castdemo::add(2, 3), 5); }\n"
                }]
            }
        ]
    });

    let manifest = verify_campaign(req, &VerifyCampaignOptions::default())
        .await
        .expect("verify_campaign runs");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        manifest["decision"]["status"].as_str(),
        Some("VERIFIED"),
        "qualified `as std::...` type cast must not cause false-positive macroShadowed rejection: {manifest}"
    );
}
