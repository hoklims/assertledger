//! Regression tests proving multi-crate Cargo workspaces scope Pass 1 and Pass 2
//! builds to only the affected workspace packages without compiling unrelated crates.

#![forbid(unsafe_code)]

use engine_runtime_rs::cargo_verify::{CargoVerifyConfig, execute_cargo_test_observation};
use indexmap::IndexMap;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

#[tokio::test]
async fn multi_crate_workspace_scopes_builds_to_affected_packages_only() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-scope-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_base/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_cand/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_cand/tests")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();
    std::fs::create_dir_all(dir.join("fixtures/non_member/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg_base\", \"crates/pkg_cand\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_base/Cargo.toml"),
        "[package]\nname = \"pkg_base\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_base/src/lib.rs"),
        "pub fn base_ok() -> bool { true }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn base_smoke() { assert!(super::base_ok()); }\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_cand/Cargo.toml"),
        "[package]\nname = \"pkg_cand\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_cand/src/lib.rs"),
        "pub fn value() -> i32 { 1 }\n",
    )
    .unwrap();
    let cand_content =
        "#[test]\nfn detects_value_bug() {\n    assert_eq!(pkg_cand::value(), 2);\n}\n";
    std::fs::write(
        dir.join("crates/pkg_cand/tests/regression.rs"),
        cand_content,
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "compile_error!(\"unrelated workspace member must not be built\");\n",
    )
    .unwrap();
    // Non-member nested crate with the same base test name MUST NOT pollute Pass 1.
    std::fs::write(
        dir.join("fixtures/non_member/Cargo.toml"),
        "[package]\nname = \"non_member\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("fixtures/non_member/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();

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

    // 1. Control run (`has_candidate == false`) MUST scope to `-p pkg_base --lib` and pass
    //    without compiling `broken_unused` or attempting `-p non_member`.
    let ctrl = execute_cargo_test_observation(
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
    .expect("control observation");
    assert_eq!(ctrl.outcome, "PASS", "control diag: {:?}", ctrl.diagnostic);
    assert_eq!(ctrl.tests_discovered, 1);

    // 2. Candidate run on buggy code MUST scope Pass 1 to `pkg_base` and Pass 2 to `pkg_cand`
    //    and produce an attributed `ASSERTION_FAILURE` without compiling `broken_unused`.
    let cand_files = vec![serde_json::json!({
        "path": "crates/pkg_cand/tests/regression.rs",
        "content": cand_content,
    })];
    let bug_res = execute_cargo_test_observation(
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
    .expect("bug observation");
    assert_eq!(
        bug_res.outcome, "ASSERTION_FAILURE",
        "bug diag: {:?}",
        bug_res.diagnostic
    );
    assert!(
        bug_res.attributed,
        "candidate assertion failure must be attributed"
    );

    // 3. Candidate run on fixed code MUST pass without compiling `broken_unused`.
    std::fs::write(
        dir.join("crates/pkg_cand/src/lib.rs"),
        "pub fn value() -> i32 { 2 }\n",
    )
    .unwrap();
    let fix_res = execute_cargo_test_observation(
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
    .expect("fix observation");
    assert_eq!(
        fix_res.outcome, "PASS",
        "fix diag: {:?}",
        fix_res.diagnostic
    );

    // 4. Explicit `-p` / `--package=` in `extra_args` MUST NOT duplicate `-p` flags.
    for extra in [
        vec!["-p".to_string(), "pkg_base".to_string()],
        vec!["--package=pkg_base".to_string()],
    ] {
        let explicit_cfg = CargoVerifyConfig {
            executable: "cargo",
            base_tests: &base_tests,
            package: None,
            test_target: None,
            extra_args: &extra,
            shared_target_dir: None,
        };
        let explicit_res = execute_cargo_test_observation(
            &explicit_cfg,
            &[],
            false,
            &dir,
            &run_dir,
            &env_map,
            60_000,
            256 * 1024,
        )
        .await
        .expect("explicit extra_args observation");
        assert_eq!(
            explicit_res.outcome, "PASS",
            "explicit extra_args {:?} diag: {:?}",
            extra, explicit_res.diagnostic
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn macro_generated_baseline_test_in_sibling_package_is_never_skipped() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-macro-gen-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_literal/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_macro_gen/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg_literal\", \"crates/pkg_macro_gen\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_literal/Cargo.toml"),
        "[package]\nname = \"pkg_literal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_literal/src/lib.rs"),
        "#[cfg(test)]\nmod tests {\n    #[test]\n    fn base_smoke() { assert!(true); }\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_macro_gen/Cargo.toml"),
        "[package]\nname = \"pkg_macro_gen\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    // Macro-generated failing test sharing `base_smoke` — static literal discovery only sees
    // `pkg_literal::tests::base_smoke`, so Pass 1 MUST still execute `pkg_macro_gen` and fail!
    std::fs::write(
        dir.join("crates/pkg_macro_gen/src/lib.rs"),
        "macro_rules! make_failing_test {\n    ($name:ident) => {\n        #[test]\n        fn $name() { assert_eq!(1, 2); }\n    };\n}\nmake_failing_test!(base_smoke);\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "compile_error!(\"unrelated pure crate must still not be compiled\");\n",
    )
    .unwrap();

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
    .expect("macro-generated baseline observation");

    assert_ne!(
        obs.outcome, "PASS",
        "failing macro-generated baseline test in sibling package must never be skipped; diag={:?}",
        obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "pure unrelated crate broken_unused must still not be compiled; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(
        obs.tests_discovered, 2,
        "both literal and macro-generated tests must run"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn workspace_member_beneath_non_member_crate_is_never_skipped() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-nested-member-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_literal/src")).unwrap();
    std::fs::create_dir_all(dir.join("fixtures/container/src")).unwrap();
    std::fs::create_dir_all(dir.join("fixtures/container/member/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg_literal\", \"fixtures/container/member\", \"crates/broken_unused\"]\nexclude = [\"fixtures/container\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_literal/Cargo.toml"),
        "[package]\nname = \"pkg_literal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_literal/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    // Non-member parent container crate
    std::fs::write(
        dir.join("fixtures/container/Cargo.toml"),
        "[package]\nname = \"container\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("fixtures/container/src/lib.rs"),
        "compile_error!(\"non-member container must not be built\");\n",
    )
    .unwrap();
    // Workspace member nested beneath the non-member container with a failing baseline test!
    std::fs::write(
        dir.join("fixtures/container/member/Cargo.toml"),
        "[package]\nname = \"nested_member\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("fixtures/container/member/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert_eq!(1, 2); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "compile_error!(\"unrelated pure crate must still not be built\");\n",
    )
    .unwrap();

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
    .expect("nested workspace member observation");

    assert_ne!(
        obs.outcome, "PASS",
        "failing baseline test in workspace member nested under non-member dir must run; diag={:?}",
        obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "non-member container and unrelated broken_unused must not be built; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(obs.tests_discovered, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn multiline_test_attribute_in_sibling_package_is_never_skipped() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-multiline-attr-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_literal/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_multiline/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg_literal\", \"crates/pkg_multiline\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_literal/Cargo.toml"),
        "[package]\nname = \"pkg_literal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_literal/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_multiline/Cargo.toml"),
        "[package]\nname = \"pkg_multiline\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_multiline/src/lib.rs"),
        "#[\n    test\n]\nfn base_smoke() { assert_eq!(1, 2); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "compile_error!(\"unrelated pure crate must still not be built\");\n",
    )
    .unwrap();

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
    .expect("multiline test attribute observation");

    assert_ne!(
        obs.outcome, "PASS",
        "failing multiline #[test] in sibling package must never be skipped; diag={:?}",
        obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "unrelated broken_unused must still not be built; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(obs.tests_discovered, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn quoted_toml_test_target_is_resolved_via_cargo_metadata() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-quoted-toml-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_quoted/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_quoted/tests")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg_quoted\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    // Quoted TOML keys on custom `[[test]]` target MUST be resolved from `cargo metadata`,
    // NOT mis-derived from the filename (`failing`)!
    std::fs::write(
        dir.join("crates/pkg_quoted/Cargo.toml"),
        "[package]\nname = \"pkg_quoted\"\nversion = \"0.1.0\"\nedition = \"2021\"\nautotests = false\n\n[[test]]\n\"name\" = \"suite\"\n\"path\" = \"tests/failing.rs\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("crates/pkg_quoted/src/lib.rs"), "").unwrap();
    std::fs::write(
        dir.join("crates/pkg_quoted/tests/failing.rs"),
        "#[test]\nfn base_smoke() { assert_eq!(1, 2); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "compile_error!(\"unrelated pure crate must still not be built\");\n",
    )
    .unwrap();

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
    .expect("quoted TOML test target observation");

    assert_ne!(
        obs.outcome, "PASS",
        "failing test in quoted [[test]] target must run and fail; diag={:?}",
        obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "unrelated broken_unused must not be built; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(obs.tests_discovered, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn shared_src_module_owned_by_both_lib_and_bin_runs_both_targets() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-shared-mod-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_dual/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg_dual\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_dual/Cargo.toml"),
        "[package]\nname = \"pkg_dual\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    // Both `src/lib.rs` (OK = true) and `src/main.rs` (OK = false) declare `mod shared;`.
    // Pass 1 MUST NOT restrict `pkg_dual` to `--lib` only, or the failing `--bin` test would be missed!
    std::fs::write(
        dir.join("crates/pkg_dual/src/lib.rs"),
        "pub const OK: bool = true;\nmod shared;\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_dual/src/main.rs"),
        "const OK: bool = false;\nmod shared;\nfn main() {}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_dual/src/shared.rs"),
        "#[test]\nfn base_smoke() { assert!(crate::OK); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "compile_error!(\"unrelated pure crate must still not be built\");\n",
    )
    .unwrap();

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
    .expect("shared lib+bin module observation");

    assert_ne!(
        obs.outcome, "PASS",
        "failing bin target sharing src/shared.rs with lib must run and fail; diag={:?}",
        obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "unrelated broken_unused must not be built; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(obs.tests_discovered, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn doctest_in_sibling_package_is_never_skipped() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-doctest-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_literal/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_doctest/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg_literal\", \"crates/pkg_doctest\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_literal/Cargo.toml"),
        "[package]\nname = \"pkg_literal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_literal/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_doctest/Cargo.toml"),
        "[package]\nname = \"pkg_doctest\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    // Failing doctest sharing `base_smoke` — has no `#[test]` attribute, only `///` doc comments!
    std::fs::write(
        dir.join("crates/pkg_doctest/src/lib.rs"),
        "/// ```\n/// assert_eq!(1, 2);\n/// ```\npub fn base_smoke() {}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "compile_error!(\"unrelated pure crate must still not be built\");\n",
    )
    .unwrap();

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
    .expect("doctest sibling observation");

    assert_ne!(
        obs.outcome, "PASS",
        "failing doctest in sibling package must never be skipped; diag={:?}",
        obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "unrelated broken_unused must still not be built; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(obs.tests_discovered, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn custom_harness_false_in_sibling_package_is_never_skipped() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-harness-false-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_literal/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_harness/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_harness/tests")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg_literal\", \"crates/pkg_harness\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_literal/Cargo.toml"),
        "[package]\nname = \"pkg_literal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_literal/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_harness/Cargo.toml"),
        "[package]\nname = \"pkg_harness\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[test]]\nname = \"custom\"\npath = \"tests/custom.rs\"\nharness = false\n",
    )
    .unwrap();
    std::fs::write(dir.join("crates/pkg_harness/src/lib.rs"), "").unwrap();
    std::fs::write(
        dir.join("crates/pkg_harness/tests/custom.rs"),
        "fn main() { std::process::exit(1); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "compile_error!(\"unrelated pure crate must still not be built\");\n",
    )
    .unwrap();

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
    .expect("custom harness observation");

    assert_ne!(
        obs.outcome, "PASS",
        "failing harness=false target in sibling package must never be skipped; diag={:?}",
        obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "unrelated broken_unused must still not be built; diag={:?}",
        obs.diagnostic
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn workspace_default_members_excludes_non_default_sibling_from_baseline() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-default-members-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_default/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_non_default/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg_default\", \"crates/pkg_non_default\"]\ndefault-members = [\"crates/pkg_default\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_default/Cargo.toml"),
        "[package]\nname = \"pkg_default\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_default/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_non_default/Cargo.toml"),
        "[package]\nname = \"pkg_non_default\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_non_default/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert_eq!(1, 2); }\n",
    )
    .unwrap();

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
    .expect("default-members observation");

    assert_eq!(
        obs.outcome, "PASS",
        "non-default workspace member must not be forced into Pass 1; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(obs.tests_discovered, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn custom_bin_path_shared_module_and_disabled_lib_test_false_honor_cargo_semantics() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-bin-disabled-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/tool/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/tool/tests")).unwrap();
    std::fs::create_dir_all(dir.join("crates/disabled_lib/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/disabled_lib/tests")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/tool\", \"crates/disabled_lib\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    // 1. Binary-only crate with custom `[[bin]] path = "src/cli.rs"` declaring `mod shared;`
    std::fs::write(
        dir.join("crates/tool/Cargo.toml"),
        "[package]\nname = \"tool\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"tool\"\npath = \"src/cli.rs\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/tool/src/cli.rs"),
        "mod shared;\nfn main() {}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/tool/src/shared.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    let cand_content = "#[test]\nfn detects_cand() { assert_eq!(1, 2); }\n";
    std::fs::write(dir.join("crates/tool/tests/regression.rs"), cand_content).unwrap();

    // 2. Crate with `[lib] test = false, doctest = false` containing a failing `base_smoke`
    //    that Cargo itself skips, plus an enabled `tests/base.rs` passing `base_smoke`.
    std::fs::write(
        dir.join("crates/disabled_lib/Cargo.toml"),
        "[package]\nname = \"disabled_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ntest = false\ndoctest = false\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/disabled_lib/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert_eq!(1, 2); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/disabled_lib/tests/base.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();

    // 3. Unrelated broken crate must never be compiled.
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "compile_error!(\"unrelated pure crate must still not be built\");\n",
    )
    .unwrap();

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

    // Control run (`has_candidate == false`) must pass both `tool` (custom bin root) and
    // `disabled_lib` (skipping disabled `[lib]`), without building `broken_unused`.
    let ctrl = execute_cargo_test_observation(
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
    .expect("control observation");
    assert_eq!(ctrl.outcome, "PASS", "control diag: {:?}", ctrl.diagnostic);
    assert_eq!(ctrl.tests_discovered, 2);

    // Candidate run inside `tool` (same package as custom bin root!) must ALSO scope Pass 1 to
    // `--bin tool` (never `--lib`), skip disabled `[lib]` in `disabled_lib`, and attribute the
    // candidate assertion failure cleanly without building `broken_unused`.
    let cand_files = vec![serde_json::json!({
        "path": "crates/tool/tests/regression.rs",
        "content": cand_content,
    })];
    let cand_res = execute_cargo_test_observation(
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
    .expect("candidate observation");
    assert_eq!(
        cand_res.outcome, "ASSERTION_FAILURE",
        "cand diag: {:?}",
        cand_res.diagnostic
    );
    assert!(cand_res.attributed);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn non_rs_cargo_target_source_is_never_skipped() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-non-rs-target-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_literal/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_odd_ext/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_odd_ext/tests")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg_literal\", \"crates/pkg_odd_ext\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_literal/Cargo.toml"),
        "[package]\nname = \"pkg_literal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_literal/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_odd_ext/Cargo.toml"),
        "[package]\nname = \"pkg_odd_ext\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[test]]\nname = \"odd_target\"\npath = \"tests/odd_target.txt\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("crates/pkg_odd_ext/src/lib.rs"), "").unwrap();
    std::fs::write(
        dir.join("crates/pkg_odd_ext/tests/odd_target.txt"),
        "#[test]\nfn base_smoke() { assert_eq!(1, 2); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "compile_error!(\"unrelated pure crate must still not be built\");\n",
    )
    .unwrap();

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
    .expect("non-rs target observation");

    assert_ne!(
        obs.outcome, "PASS",
        "failing non-.rs [[test]] target in sibling package must never be skipped; diag={:?}",
        obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "unrelated broken_unused must still not be built; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(obs.tests_discovered, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn enclosing_member_module_beneath_nested_manifest_is_never_skipped() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-nested-mod-manifest-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_literal/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_hidden/src/embedded")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg_literal\", \"crates/pkg_hidden\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_literal/Cargo.toml"),
        "[package]\nname = \"pkg_literal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_literal/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_hidden/Cargo.toml"),
        "[package]\nname = \"pkg_hidden\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("crates/pkg_hidden/src/lib.rs"), "mod embedded;\n").unwrap();
    // Separate Cargo.toml sitting right next to `mod.rs` inside `pkg_hidden/src/embedded/`!
    std::fs::write(
        dir.join("crates/pkg_hidden/src/embedded/Cargo.toml"),
        "[package]\nname = \"embedded_decoy\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_hidden/src/embedded/mod.rs"),
        "#[test]\nfn base_smoke() { assert_eq!(1, 2); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "compile_error!(\"unrelated pure crate must still not be built\");\n",
    )
    .unwrap();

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
    .expect("enclosing member nested manifest observation");

    assert_ne!(
        obs.outcome, "PASS",
        "failing module beneath nested manifest inside enclosing member must run; diag={:?}",
        obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "unrelated broken_unused must still not be built; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(obs.tests_discovered, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn non_alphabetical_tests_preserve_workspace_scoping() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-nonalph-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/active/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/unrelated/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/active\", \"crates/unrelated\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/active/Cargo.toml"),
        "[package]\nname = \"active\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/active/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    // Unrelated crate declares ordinary tests in reverse alphabetical order (`zebra` before
    // `alpha`) plus a non-macro type error so any false unscoped fallback would fail compilation.
    std::fs::write(
        dir.join("crates/unrelated/Cargo.toml"),
        "[package]\nname = \"unrelated\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/unrelated/src/lib.rs"),
        "const _BROKEN: usize = \"must_not_compile\";\n#[test]\nfn zebra() {}\n#[test]\nfn alpha() {}\n",
    )
    .unwrap();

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
    .expect("non-alphabetical scoping observation");

    assert_eq!(
        obs.outcome, "PASS",
        "ordinary non-alphabetical tests in unrelated crate must not mark it unscoped; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(obs.tests_discovered, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cross_package_candidate_same_name_does_not_skip_other_package_baseline() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-cross-skip-{}-{}",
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
    // Simulate a baseline in pkg_a that was broken by the candidate overlay.
    std::fs::write(
        dir.join("crates/pkg_a/src/lib.rs"),
        "mod tests {\n    #[test]\n    fn base_smoke() {\n        assert_eq!(1, 2);\n    }\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_b/Cargo.toml"),
        "[package]\nname = \"pkg_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    // Candidate in pkg_b reuses the exact same `(Lib, tests::base_smoke)` name.
    let cand_content =
        "mod tests {\n    #[test]\n    fn base_smoke() {\n        assert_eq!(2, 3);\n    }\n}\n";
    std::fs::write(dir.join("crates/pkg_b/src/lib.rs"), cand_content).unwrap();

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
    let cand_files = vec![serde_json::json!({
        "path": "crates/pkg_b/src/lib.rs",
        "content": cand_content,
    })];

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
    .expect("cross-package skip scoping observation");

    assert!(
        !obs.attributed,
        "candidate --skip from pkg_b must never suppress pkg_a's failing baseline tests::base_smoke; outcome={} diag={:?}",
        obs.outcome, obs.diagnostic
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn explicit_examples_extra_arg_never_skips_sibling_example_target() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-examples-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_a/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_a/examples")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_b/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_b/examples")).unwrap();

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
        "#[test]\nfn smoke() { assert!(true); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_a/examples/demo_a.rs"),
        "fn main() {}\n#[test]\nfn smoke() { assert!(true); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_b/Cargo.toml"),
        "[package]\nname = \"pkg_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("crates/pkg_b/src/lib.rs"), "pub fn ok() {}\n").unwrap();
    std::fs::write(
        dir.join("crates/pkg_b/examples/demo_b.rs"),
        "fn main() {}\n#[test]\nfn smoke() { assert_eq!(1, 2); }\n",
    )
    .unwrap();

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
    let base_tests = vec!["smoke".to_string()];
    let extra_args = vec!["--examples".to_string()];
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
    .expect("explicit --examples observation");

    assert_ne!(
        obs.outcome, "PASS",
        "explicit --examples must run failing example in pkg_b; diag={:?}",
        obs.diagnostic
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn nested_manifest_in_direct_tests_root_keeps_member_unscoped() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-direct-tests-toml-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/literal/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/hidden/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/hidden/tests")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/literal\", \"crates/hidden\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/literal/Cargo.toml"),
        "[package]\nname = \"literal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/literal/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/hidden/Cargo.toml"),
        "[package]\nname = \"hidden\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("crates/hidden/src/lib.rs"), "pub fn ok() {}\n").unwrap();
    // Stray `Cargo.toml` placed directly inside `crates/hidden/tests/` must still keep `hidden`
    // unscoped so Cargo executes `crates/hidden/tests/base.rs`.
    std::fs::write(
        dir.join("crates/hidden/tests/Cargo.toml"),
        "[package]\nname = \"decoy\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/hidden/tests/base.rs"),
        "#[test]\nfn base_smoke() { assert_eq!(1, 2); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "const _BROKEN: usize = \"must_not_compile\";\n",
    )
    .unwrap();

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
    .expect("direct tests root manifest observation");

    assert_ne!(
        obs.outcome, "PASS",
        "stray Cargo.toml in direct tests/ root must not hide failing test in hidden; diag={:?}",
        obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "unrelated broken_unused must still not be built; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(obs.tests_discovered, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn build_script_generated_test_in_sibling_package_is_never_skipped() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-build-rs-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/literal/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/generated_pkg/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/literal\", \"crates/generated_pkg\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/literal/Cargo.toml"),
        "[package]\nname = \"literal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/literal/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    // Package with a `build.rs` that writes `src/gen_test.rs` at build time (referenced via a
    // plain `mod gen_test;` without any macro call in `src/lib.rs`).
    std::fs::write(
        dir.join("crates/generated_pkg/Cargo.toml"),
        "[package]\nname = \"generated_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/generated_pkg/build.rs"),
        "fn main() {\n    let out = std::path::Path::new(\"src/gen_test.rs\");\n    std::fs::write(out, \"#[test]\\nfn base_smoke() { assert_eq!(1, 2); }\\n\").unwrap();\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/generated_pkg/src/lib.rs"),
        "#[cfg(test)]\nmod gen_test;\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "const _BROKEN: usize = \"must_not_compile\";\n",
    )
    .unwrap();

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
    .expect("build.rs generated test observation");

    assert_ne!(
        obs.outcome, "PASS",
        "failing build.rs-generated test in sibling package must never be skipped; diag={:?}",
        obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "unrelated broken_unused must still not be built; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(obs.tests_discovered, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn required_features_target_in_candidate_package_is_not_forced_in_pass1() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-req-feat-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg/bin")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg/tests")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg/Cargo.toml"),
        "[package]\nname = \"pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[features]\nextra = []\n\n[[bin]]\nname = \"tool\"\npath = \"bin/tool.rs\"\nrequired-features = [\"extra\"]\n",
    )
    .unwrap();
    std::fs::write(dir.join("crates/pkg/src/lib.rs"), "pub fn ok() {}\n").unwrap();
    std::fs::write(
        dir.join("crates/pkg/bin/tool.rs"),
        "fn main() {}\n#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg/tests/base.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    let cand_content = "#[test]\nfn detects_cand() { assert_eq!(1, 2); }\n";
    std::fs::write(dir.join("crates/pkg/tests/regression.rs"), cand_content).unwrap();

    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "const _BROKEN: usize = \"must_not_compile\";\n",
    )
    .unwrap();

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
    let cand_files = vec![serde_json::json!({
        "path": "crates/pkg/tests/regression.rs",
        "content": cand_content,
    })];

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
    .expect("required-features observation");

    assert_eq!(
        obs.outcome, "ASSERTION_FAILURE",
        "Pass 1 must not force --bin tool when feature `extra` is inactive; diag={:?}",
        obs.diagnostic
    );
    assert!(obs.attributed);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn explicit_test_target_retains_non_candidate_packages_in_pass1() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-test-target-noncand-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg_a/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_a/tests")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_b/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg_b/tests")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg_a\", \"crates/pkg_b\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_a/Cargo.toml"),
        "[package]\nname = \"pkg_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("crates/pkg_a/src/lib.rs"), "pub fn a() {}\n").unwrap();
    std::fs::write(
        dir.join("crates/pkg_a/tests/base.rs"),
        "#[test]\nfn base_smoke() { assert_eq!(1, 2); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg_b/Cargo.toml"),
        "[package]\nname = \"pkg_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("crates/pkg_b/src/lib.rs"), "pub fn b() {}\n").unwrap();
    let cand_content = "#[test]\nfn base_smoke() { assert!(true); }\n#[test]\nfn detects_cand() { assert_eq!(2, 3); }\n";
    std::fs::write(dir.join("crates/pkg_b/tests/base.rs"), cand_content).unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "const _BROKEN: usize = \"must_not_compile\";\n",
    )
    .unwrap();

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
        test_target: Some("base"),
        extra_args: &[],
        shared_target_dir: None,
    };
    let cand_files = vec![serde_json::json!({
        "path": "crates/pkg_b/tests/base.rs",
        "content": cand_content,
    })];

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
    .expect("explicit test_target observation");

    assert_eq!(
        obs.outcome, "PROCESS_CRASH",
        "non-candidate baseline failure in pkg_a must normalize to unattributed PROCESS_CRASH; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(
        obs.candidate_tests_discovered, 2,
        "candidate tests in pkg_b/tests/base.rs must be discovered; diag={:?}",
        obs.diagnostic
    );
    assert!(
        !obs.attributed,
        "explicit test_target=\"base\" must still execute pkg_a's failing tests/base.rs::base_smoke; outcome={} diag={:?}",
        obs.outcome, obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "unrelated broken_unused must still not be built; diag={:?}",
        obs.diagnostic
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn unscoped_macro_package_refuses_candidate_skip_in_pass1() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-unscoped-skip-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/pkg/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/pkg/tests")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/pkg\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/pkg/Cargo.toml"),
        "[package]\nname = \"pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    // Package contains both a literal passing baseline (`base_literal`) and a parameterized
    // macro-generated failing baseline (`generated::base_x`) that static extraction cannot see
    // and whose name contains the candidate test name `base_x`.
    std::fs::write(
        dir.join("crates/pkg/src/lib.rs"),
        "macro_rules! gen_base {\n    ($name:ident) => {\n        mod generated {\n            #[test]\n            fn $name() { assert_eq!(1, 2); }\n        }\n    };\n}\ngen_base!(base_x);\n#[test]\nfn base_literal() { assert!(true); }\n",
    )
    .unwrap();
    let cand_content = "#[test]\nfn base_x() { assert_eq!(2, 3); }\n";
    std::fs::write(dir.join("crates/pkg/tests/regression.rs"), cand_content).unwrap();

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
    let base_tests = vec!["base_".to_string()];
    let cfg = CargoVerifyConfig {
        executable: "cargo",
        base_tests: &base_tests,
        package: None,
        test_target: None,
        extra_args: &[],
        shared_target_dir: None,
    };
    let cand_files = vec![serde_json::json!({
        "path": "crates/pkg/tests/regression.rs",
        "content": cand_content,
    })];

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
    .expect("unscoped macro skip refusal observation");

    assert_eq!(
        obs.outcome, "PROCESS_CRASH",
        "unskipped generated::base_x baseline failure must normalize to unattributed PROCESS_CRASH; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(
        obs.candidate_tests_discovered, 1,
        "candidate test base_x must be discovered; diag={:?}",
        obs.diagnostic
    );
    assert!(
        !obs.attributed,
        "Pass 1 must not emit --skip base_x for unscoped macro package and hide generated::base_x; outcome={} diag={:?}",
        obs.outcome, obs.diagnostic
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn escaped_toml_harness_key_in_sibling_package_is_never_skipped() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-escaped-harness-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/literal/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/escaped_harness/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/escaped_harness/tests")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/literal\", \"crates/escaped_harness\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/literal/Cargo.toml"),
        "[package]\nname = \"literal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/literal/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    // Custom harness declared using a TOML unicode-escaped basic-string key (`"har\u006eess"`).
    std::fs::write(
        dir.join("crates/escaped_harness/Cargo.toml"),
        "[package]\nname = \"escaped_harness\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[test]]\nname = \"custom\"\n\"har\\u006eess\" = false\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/escaped_harness/src/lib.rs"),
        "pub fn ok() {}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/escaped_harness/tests/custom.rs"),
        "fn main() { std::process::exit(1); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "const _BROKEN: usize = \"must_not_compile\";\n",
    )
    .unwrap();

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
    .expect("escaped harness key observation");

    assert_ne!(
        obs.outcome, "PASS",
        "failing custom harness with escaped TOML key must never be skipped; diag={:?}",
        obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "unrelated broken_unused must still not be built; diag={:?}",
        obs.diagnostic
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn pruned_node_modules_rust_module_in_sibling_package_is_never_skipped() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-node-modules-mod-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/literal/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/hidden/src/node_modules")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/literal\", \"crates/hidden\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/literal/Cargo.toml"),
        "[package]\nname = \"literal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/literal/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/hidden/Cargo.toml"),
        "[package]\nname = \"hidden\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("crates/hidden/src/lib.rs"), "mod node_modules;\n").unwrap();
    std::fs::write(
        dir.join("crates/hidden/src/node_modules/mod.rs"),
        "#[test]\nfn base_smoke() { assert_eq!(1, 2); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "const _BROKEN: usize = \"must_not_compile\";\n",
    )
    .unwrap();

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
    .expect("pruned node_modules module observation");

    assert_ne!(
        obs.outcome, "PASS",
        "failing baseline inside mod node_modules must never be skipped; diag={:?}",
        obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "unrelated broken_unused must still not be built; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(obs.tests_discovered, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn custom_root_target_module_with_cachedir_tag_is_never_skipped() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-custom-target-mod-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/literal/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/hidden/code/target")).unwrap();
    std::fs::create_dir_all(dir.join("crates/broken_unused/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/literal\", \"crates/hidden\", \"crates/broken_unused\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/literal/Cargo.toml"),
        "[package]\nname = \"literal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/literal/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    // Custom `[lib] path = "code/lib.rs"` outside `src/`/`tests/`, with `code/target.rs` loading
    // `code/target/hidden.rs` alongside a `CACHEDIR.TAG` marker (no `mod.rs`).
    std::fs::write(
        dir.join("crates/hidden/Cargo.toml"),
        "[package]\nname = \"hidden\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\npath = \"code/lib.rs\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("crates/hidden/code/lib.rs"), "mod target;\n").unwrap();
    std::fs::write(dir.join("crates/hidden/code/target.rs"), "mod hidden;\n").unwrap();
    std::fs::write(
        dir.join("crates/hidden/code/target/CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/hidden/code/target/hidden.rs"),
        "#[test]\nfn base_smoke() { assert_eq!(1, 2); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/Cargo.toml"),
        "[package]\nname = \"broken_unused\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/broken_unused/src/lib.rs"),
        "const _BROKEN: usize = \"must_not_compile\";\n",
    )
    .unwrap();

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
    .expect("custom root target module observation");

    assert_ne!(
        obs.outcome, "PASS",
        "failing baseline inside custom-root code/target/hidden.rs must never be skipped; diag={:?}",
        obs.diagnostic
    );
    assert_ne!(
        obs.outcome, "COMPILE_FAILURE",
        "unrelated broken_unused must still not be built; diag={:?}",
        obs.diagnostic
    );
    assert_eq!(obs.tests_discovered, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cargo_config_toml_in_workspace_keeps_pass1_unscoped() {
    let dir = std::env::temp_dir().join(format!(
        "al-cargo-ws-config-toml-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".cargo")).unwrap();
    std::fs::create_dir_all(dir.join("crates/literal/src")).unwrap();
    std::fs::create_dir_all(dir.join("crates/other/src")).unwrap();

    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/literal\", \"crates/other\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(dir.join(".cargo/config.toml"), "[build]\nrustflags = []\n").unwrap();
    std::fs::write(
        dir.join("crates/literal/Cargo.toml"),
        "[package]\nname = \"literal\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/literal/src/lib.rs"),
        "#[test]\nfn base_smoke() { assert!(true); }\n",
    )
    .unwrap();
    // With `.cargo/config.toml` present, automatic narrowing is disabled so `other` is built
    // as part of the unscoped Cargo baseline run rather than skipped.
    std::fs::write(
        dir.join("crates/other/Cargo.toml"),
        "[package]\nname = \"other\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/other/src/lib.rs"),
        "const _BROKEN: usize = \"must_compile_when_unscoped\";\n",
    )
    .unwrap();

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
    .expect("cargo config observation");

    assert_eq!(
        obs.outcome, "COMPILE_FAILURE",
        "workspace .cargo/config.toml must disable automatic package narrowing; diag={:?}",
        obs.diagnostic
    );

    let _ = std::fs::remove_dir_all(&dir);
}
