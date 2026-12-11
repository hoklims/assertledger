//! Regression tests for Cargo workspace scoping with explicit feature flags
//! and non-test candidate helper overlays across workspace packages.

#![forbid(unsafe_code)]

use engine_runtime_rs::cargo_verify::{CargoVerifyConfig, execute_cargo_test_observation};
use indexmap::IndexMap;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

#[tokio::test]
async fn explicit_features_extra_arg_preserves_workspace_feature_resolution() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-features-arg-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_a/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_b/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg_a\", \"crates/pkg_b\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_a/Cargo.toml"),
        "[package]\nname = \"pkg_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_a/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_b/Cargo.toml"),
        "[package]\nname = \"pkg_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[features]\nflag = []\n",
    )
    .unwrap();
    std::fs::write(dir.join("crates/pkg_b/src/lib.rs"), "pub fn ok() {}\n").unwrap();

    let run_dir = dir.join("_run");
    std::fs::create_dir_all(&run_dir).unwrap();
    let mut env_map = IndexMap::new();
    for key in [
        "PATH",
        "Path",
        "HOME",
        "USERPROFILE",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "SystemRoot",
        "WINDIR",
        "TEMP",
        "TMP",
    ] {
        if let Ok(val) = std::env::var(key) {
            env_map.insert(key.to_string(), val);
        }
    }
    let base_tests = vec!["base_smoke".to_string()];
    let extra_args = vec!["--features".to_string(), "pkg_b/flag".to_string()];
    let cfg = CargoVerifyConfig {
        executable: "cargo",
        base_tests: &base_tests,
        package: None,
        test_target: None,
        extra_args: &extra_args,
        shared_target_dir: None,
    };

    let obs = execute_cargo_test_observation(
        &cfg,
        &[],
        false,
        &dir,
        &run_dir,
        &env_map,
        60_000,
        256 * 1024,
    )
    .await
    .expect("workspace-qualified features observation");

    assert_eq!(
        obs.outcome, "PASS",
        "workspace-qualified --features pkg_b/flag must not fail from -p pkg_a narrowing; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(obs.tests_discovered, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn candidate_helper_overlay_in_sibling_package_is_compiled_in_pass1() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-cand-helper-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_a/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_a/tests")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_b/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg_a\", \"crates/pkg_b\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_a/Cargo.toml"),
        "[package]\nname = \"pkg_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_a/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    let cand_test = "#[test]\nfn detects_cand() { assert_eq!(1, 2); }\n";
    std::fs::write(dir.join("crates/pkg_a/tests/regression.rs"), cand_test).unwrap();

    std::fs::write(
        dir.join("crates/pkg_b/Cargo.toml"),
        "[package]\nname = \"pkg_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("crates/pkg_b/src/lib.rs"), "pub mod helper;\n").unwrap();
    let broken_helper = "pub const BAD: usize = \"compile_error_in_candidate_helper\";\n";
    std::fs::write(dir.join("crates/pkg_b/src/helper.rs"), broken_helper).unwrap();

    let run_dir = dir.join("_run");
    std::fs::create_dir_all(&run_dir).unwrap();
    let mut env_map = IndexMap::new();
    for key in [
        "PATH",
        "Path",
        "HOME",
        "USERPROFILE",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "SystemRoot",
        "WINDIR",
        "TEMP",
        "TMP",
    ] {
        if let Ok(val) = std::env::var(key) {
            env_map.insert(key.to_string(), val);
        }
    }
    let base_tests = vec!["base_smoke".to_string()];
    let cfg = CargoVerifyConfig {
        executable: "cargo",
        base_tests: &base_tests,
        package: None,
        test_target: None,
        extra_args: &[],
        shared_target_dir: None,
    };
    let cand_files = vec![
        serde_json::json!({
            "path": "crates/pkg_a/tests/regression.rs",
            "content": cand_test,
        }),
        serde_json::json!({
            "path": "crates/pkg_b/src/helper.rs",
            "content": broken_helper,
        }),
    ];

    let obs = execute_cargo_test_observation(
        &cfg,
        &cand_files,
        true,
        &dir,
        &run_dir,
        &env_map,
        60_000,
        256 * 1024,
    )
    .await
    .expect("candidate helper overlay observation");

    assert_eq!(
        obs.outcome, "COMPILE_FAILURE",
        "broken candidate helper overlay in pkg_b must be compiled in Pass 1 and never yield attributed ASSERTION_FAILURE; diag={:?}",
        obs.diagnostic
    );
    assert!(!obs.attributed);

    let _ = std::fs::remove_dir_all(&dir);
}
