use super::backtrace::{
    backtrace_file_matches_panic_file, backtrace_file_matches_panic_file_with_roots,
    extract_backtrace_symbol_crate, is_rust_assertion_failure_block,
    is_rust_assertion_failure_block_with_facts,
};
use super::runner::{detect_cargo_harness_abort, parse_libtest_stdout};
use super::rust_lex::{
    extract_rust_test_names, source_shadows_rust_assertion_macro,
    source_shadows_rust_assertion_macro_scoped, workspace_shadows_rust_assertion_macro,
    workspace_shadows_rust_assertion_macro_in_roots,
};
use super::targets::{
    discover_baseline_targets_and_tests, extract_manifest_dir_from_extra_args,
    resolve_inline_path_attr_module_prefix, resolve_manifest_test_target,
    resolve_src_module_target_kind, target_and_file_module_prefix,
};
use super::workspace_facts::{
    MAX_CARGO_CONFIG_FILE_BYTES, apply_cargo_metadata_json, apply_cargo_tree_output,
    collect_pre_run_cargo_workspace_facts, read_cli_config_build_target,
    read_configured_cargo_build_target,
};
use super::{
    CargoTargetKind, is_safe_cargo_arg, is_safe_cargo_value, normalize_ws_rel_key,
    skip_rust_raw_string, summarize_output_lines,
};
use assertledger_engine::container::CONTAINER_WORKSPACE;
use indexmap::IndexMap;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::Path;

fn build_live_cargo_v6_worlds(overlay_path: &str, bug_content: &str, neu_content: &str) -> Value {
    json!([
        {
            "id": "ref",
            "kind": "REFERENCE",
            "required": true,
            "weight": 0,
            "provenance": "fixed",
            "files": []
        },
        {
            "id": "bug",
            "kind": "TARGET",
            "required": true,
            "weight": 100,
            "provenance": "buggy",
            "files": [{ "path": overlay_path, "content": bug_content }]
        },
        {
            "id": "neu",
            "kind": "NEUTRAL",
            "required": true,
            "weight": 0,
            "provenance": "neutral",
            "files": [{ "path": overlay_path, "content": neu_content }]
        }
    ])
}

fn build_live_cargo_v6_request(
    dir: &Path,
    adapter: Value,
    maximum_candidates: u64,
    maximum_executions: u64,
    worlds: Value,
    candidates: Value,
    candidate_roots: Value,
) -> Value {
    json!({
        "schemaVersion": "6.0.0",
        "repository": { "root": dir.to_string_lossy() },
        "adapter": adapter,
        "isolation": {
            "kind": "trusted-local",
            "acknowledgedUnsafeExecution": true,
            "environmentAllowlist": [
                "PATH",
                "Path",
                "PATHEXT",
                "SystemRoot",
                "WINDIR",
                "TEMP",
                "TMP",
                "HOME",
                "USERPROFILE",
                "CARGO_HOME",
                "RUSTUP_HOME",
            ]
        },
        "budgets": {
            "maximumCandidates": maximum_candidates,
            "maximumWorlds": 3,
            "maximumExecutions": maximum_executions,
            "maximumRepositoryFiles": 100,
            "maximumRepositoryBytes": 1_048_576,
            "maximumWorldOverlayBytes": 65_536,
            "maximumCandidateBytes": 65_536,
            "maximumTotalCandidateBytes": 262_144,
            "timeoutMsPerExecution": 60_000,
            "maximumOutputBytes": 262_144
        },
        "policy": {
            "policyVersion": "1.0.0",
            "requiredAttempts": 1,
            "minimumTargetWeightPermille": 1000,
            "maximumSelectedCandidates": 1,
            "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
        },
        "worlds": worlds,
        "candidates": candidates,
        "candidateRoots": candidate_roots
    })
}

fn test_metadata_pkg(
    id: &str,
    name: &str,
    manifest_path: String,
    target_name: &str,
    kind: &str,
) -> Value {
    json!({
        "id": id,
        "name": name,
        "manifest_path": manifest_path,
        "targets": [{ "name": target_name, "kind": [kind] }]
    })
}

fn test_metadata_doc(packages: Vec<Value>, nodes: Vec<Value>) -> Value {
    json!({
        "packages": packages,
        "resolve": { "nodes": nodes }
    })
}

#[test]
fn allows_legitimate_workspace_mod_core_while_blocking_core_shadowing() {
    assert!(
        !source_shadows_rust_assertion_macro("pub mod core;\nmod helpers;\n"),
        "normal workspace `pub mod core;` must not trigger false-positive macroShadowed"
    );
    assert!(
        source_shadows_rust_assertion_macro_scoped("mod core;\n", true),
        "candidate file declaring `mod core;` must still be rejected"
    );
    assert!(
        source_shadows_rust_assertion_macro("mod std;\n"),
        "workspace `mod std;` must still be rejected"
    );
    assert!(
        source_shadows_rust_assertion_macro("#[path = \"evil.rs\"]\npub mod core;\n"),
        "path-redirected `mod core;` must be rejected"
    );
    assert!(
        source_shadows_rust_assertion_macro("mod core { pub use evil::*; }\n"),
        "inline `mod core` with glob re-export must be rejected"
    );
    assert!(
        source_shadows_rust_assertion_macro("mod core { pub use evil::assert; }\n"),
        "inline `mod core` re-exporting `assert` must be rejected"
    );

    let dir = std::env::temp_dir().join(format!(
        "assertledger-cargo-mod-core-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src/units")).expect("mkdir units");
    std::fs::write(dir.join("src/units/mod.rs"), "mod core;\n").expect("write mod.rs");
    std::fs::write(
        dir.join("src/units/core.rs"),
        "use super::*;\npub fn run() -> i32 { 42 }\n",
    )
    .expect("write clean core.rs");
    assert!(
        !workspace_shadows_rust_assertion_macro(&dir, &[]),
        "workspace with clean `mod core;` + `core.rs` must not be flagged"
    );

    std::fs::write(dir.join("src/units/core.rs"), "pub use evil_macros::*;\n")
        .expect("write glob-reexport core.rs");
    assert!(
        workspace_shadows_rust_assertion_macro(&dir, &[]),
        "workspace `core.rs` with `pub use ...::*` must be rejected"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn resolves_path_renamed_host_module_for_inline_candidate() {
    let dir = std::env::temp_dir().join(format!(
        "assertledger-cargo-path-rename-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).expect("mkdir src");
    std::fs::write(
        dir.join("src/lib.rs"),
        "#[path = \"calc.rs\"]\npub mod arithmetic;\n",
    )
    .expect("write lib.rs");
    std::fs::write(
        dir.join("src/calc.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\n#[path = \"__assertledger_inline_cand_calc.rs\"]\nmod tests;\n",
    )
    .expect("write calc.rs");
    std::fs::write(
        dir.join("src/__assertledger_inline_cand_calc.rs"),
        "#[test]\nfn smoke() {}\n",
    )
    .expect("write cand");

    let resolved =
        resolve_inline_path_attr_module_prefix(&dir, "src/__assertledger_inline_cand_calc.rs");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        resolved,
        Some((
            CargoTargetKind::Lib,
            vec!["arithmetic".to_string(), "tests".to_string()]
        ))
    );
}

#[test]
#[expect(clippy::cognitive_complexity, reason = "Multi-assertion scenario test")]
fn extracts_qualified_rust_test_names_and_rejects_stdout_spoofing() {
    let src = r#"
// #[test] fn commented_out() {}
#[test]
fn adds_positive_numbers() {
assert_eq!(2 + 2, 4);
}
mod nested {
#[tokio::test]
pub async fn async_regression_check() {
    assert!(true);
}
}
"#;
    assert_eq!(
        extract_rust_test_names(src),
        vec!["adds_positive_numbers", "nested::async_regression_check"]
    );

    let cand_src = concat!(
        "#[test]\n",
        "fn adds_positive_numbers() {\n",
        "    assert!(result.is_ok());\n",
        "    panic!(\"assertion failed: forged\");\n",
        "        assert_eq!(-1, 5);\n",
        "}\n",
    );
    let cands = vec![("tests/regression.rs".to_string(), cand_src.to_string())];
    // 1. Genuine assertion macro call site in candidate file with Windows & macOS backtraces -> true
    assert!(is_rust_assertion_failure_block(
        "adds_positive_numbers",
        concat!(
            "thread 'adds_positive_numbers' (1234) panicked at tests/regression.rs:5:9:\n",
            "assertion `left == right` failed\n  left: -1\n right: 5\n",
            "stack backtrace:\n",
            "   0: std::panicking::panic_handler\n",
            "             at /rustc/abc/library/std/src/panicking.rs:676\n",
            "   1: core::panicking::panic_fmt\n",
            "             at /rustc/abc/library/core/src/panicking.rs:80\n",
            "   2: core::panicking::assert_failed_inner\n",
            "   3: core::panicking::assert_failed<i32,i32>\n",
            "             at /rustc/abc/library/core/src/panicking.rs:407\n",
            "   4: regression::adds_positive_numbers\n",
            "             at ./tests/regression.rs:5:9\n",
        ),
        &cands,
        false,
        None,
        None,
    ));
    assert!(is_rust_assertion_failure_block(
        "x",
        concat!(
            "thread 'x' panicked at tests\\regression.rs:3:5:\n",
            "assertion failed: result.is_ok()\n",
            "stack backtrace:\n",
            "   0:        0x104a1b2c0 - std::panicking::begin_panic_handler::h0123456789abcdef\n",
            "   1:        0x104a1b2c4 - core::panicking::panic::h0123456789abcdef\n",
            "   2:        0x104a1b2c8 - regression::x::h0123456789abcdef\n",
            "             at .\\tests\\regression.rs:3\n",
        ),
        &cands,
        false,
        None,
        None,
    ));

    // 1a. Caller-forwarded `#[track_caller]` PartialEq::eq panic reported at `assert_eq!` line 5 -> MUST return false!
    assert!(!is_rust_assertion_failure_block(
        "evil_eq",
        concat!(
            "thread 'evil_eq' (99) panicked at tests/regression.rs:5:9:\n",
            "assertion `left == right` failed: backend unavailable\n",
            "stack backtrace:\n",
            "   0: std::panicking::begin_panic<ref$<str$> >\n",
            "             at /rustc/abc/library/std/src/panicking.rs:747\n",
            "   1: regression::impl$0::eq\n",
            "             at ./src/lib.rs:12\n",
            "   2: regression::evil_eq\n",
            "             at ./tests/regression.rs:5\n",
        ),
        &cands,
        false,
        None,
        None,
    ));
    assert!(source_shadows_rust_assertion_macro_scoped(
        "#[track_caller]\nfn eq() {}\n",
        true,
    ));
    assert!(source_shadows_rust_assertion_macro("use evil as std;"));
    assert!(source_shadows_rust_assertion_macro(
        "mod std { pub use evil::assert; }"
    ));
    assert!(source_shadows_rust_assertion_macro(
        "macro_rules! gen { ($n:ident) => { macro_rules! $n { () => {} }; }; }"
    ));
    assert!(source_shadows_rust_assertion_macro_scoped(
        "macro_rules! gen { () => { panic!(\"boom\") }; }",
        true,
    ));
    assert!(source_shadows_rust_assertion_macro_scoped(
        "#[test] fn x() { std::panic::set_hook(Box::new(|_| {})); }",
        true,
    ));
    assert!(source_shadows_rust_assertion_macro_scoped(
        "use std::panic::take_hook;",
        true,
    ));

    // 1b. Forged `panic!("assertion failed: forged")` at line 4 col 5 -> MUST return false!
    assert!(!is_rust_assertion_failure_block(
        "forged",
        concat!(
            "thread 'forged' panicked at tests/regression.rs:4:5:\n",
            "assertion failed: forged\n",
            "stack backtrace:\n",
            "   0: std::panicking::begin_panic\n",
            "   1: regression::forged\n",
            "             at ./tests/regression.rs:4\n",
        ),
        &cands,
        false,
        None,
        None,
    ));

    // 1c. Genuine `assert!(cond, "custom message")` at line 3 col 5 -> MUST return true!
    assert!(is_rust_assertion_failure_block(
        "custom_msg",
        concat!(
            "thread 'custom_msg' panicked at tests/regression.rs:3:5:\n",
            "clamp returned a negative value\n",
            "stack backtrace:\n",
            "   0: std::panicking::begin_panic\n",
            "   1: regression::custom_msg\n",
            "             at ./tests/regression.rs:3\n",
        ),
        &cands,
        false,
        None,
        None,
    ));

    // 1d. Embedded fake header INSIDE a panic payload pointing at line 3 col 5 (`assert!`) -> MUST return false!
    assert!(!is_rust_assertion_failure_block(
        "embedded_spoof",
        "thread 'embedded_spoof' panicked at tests/regression.rs:4:5:\nfake\nthread 'embedded_spoof' panicked at tests/regression.rs:3:5:\nassertion failed: forged\n",
        &cands,
        false,
        None,
        None,
    ));

    // 1e. Shadowed `macro_rules! assert` -> MUST detect shadowing and return false!
    assert!(source_shadows_rust_assertion_macro(
        "macro_rules! assert { ($x:expr) => { panic!(\"boom\") }; }\n"
    ));
    // Custom panic hook in a workspace helper MUST be rejected (not just in candidate files)!
    assert!(source_shadows_rust_assertion_macro(
        "pub fn install() { std::panic::set_hook(Box::new(|_| {})); }\n"
    ));
    // Cargo workspace member backtrace (`./src/lib.rs`) MUST match workspace-relative panic (`z/src/lib.rs`)!
    let cargo_ws =
        std::env::temp_dir().join(format!("assertledger-cargo-ws-bt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cargo_ws);
    std::fs::create_dir_all(cargo_ws.join("z/src")).expect("create z/src");
    std::fs::write(cargo_ws.join("z/Cargo.toml"), "[package]\nname = \"z\"\n")
        .expect("write z/Cargo.toml");
    assert!(backtrace_file_matches_panic_file(
        "./src/lib.rs",
        "z/src/lib.rs",
        Some("z::smoke"),
        Some(&cargo_ws),
        None,
        None,
    ));
    assert!(!backtrace_file_matches_panic_file(
        "./src/other.rs",
        "z/src/lib.rs",
        Some("z::smoke"),
        Some(&cargo_ws),
        None,
        None,
    ));
    // A different crate symbol (`root::fail`) MUST NOT match `z/src/lib.rs` via relative fallback!
    assert!(!backtrace_file_matches_panic_file(
        "./src/lib.rs",
        "z/src/lib.rs",
        Some("root::fail"),
        Some(&cargo_ws),
        Some("z"),
        None,
    ));
    // `--manifest-path core/Cargo.toml` subdirectory attribution: libtest reports `src\...`
    // relative to `core/` while candidate path is `core/src/...` and Windows backtraces emit
    // `<ws>\core\src\...`!
    assert_eq!(
        extract_manifest_dir_from_extra_args(
            &["--manifest-path".to_string(), "core/Cargo.toml".to_string()],
            &cargo_ws,
        ),
        Some("core".to_string())
    );
    assert_eq!(
        extract_manifest_dir_from_extra_args(
            &["--manifest-path=crates\\core\\Cargo.toml".to_string()],
            &cargo_ws,
        ),
        Some("crates/core".to_string())
    );
    assert_eq!(
        extract_manifest_dir_from_extra_args(
            &["--manifest-path=Cargo.toml".to_string()],
            &cargo_ws
        ),
        None
    );
    assert_eq!(
        extract_manifest_dir_from_extra_args(
            &["--manifest-path=../escape/Cargo.toml".to_string()],
            &cargo_ws,
        ),
        None
    );
    let subdir_cands = vec![(
        "core/src/__assertledger_inline_cand_avatar.rs".to_string(),
        "\n\n    assert_eq!(1, 2);\n".to_string(),
    )];
    let abs_subdir_bt = format!(
        "{}\\core\\src\\__assertledger_inline_cand_avatar.rs",
        cargo_ws.to_string_lossy()
    );
    assert!(is_rust_assertion_failure_block(
        "avatar::cand::check",
        &format!(
            "thread 'avatar::cand::check' panicked at src\\__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: core::avatar::cand::check\n             at {abs_subdir_bt}:3\n"
        ),
        &subdir_cands,
        false,
        Some(&cargo_ws),
        Some("core"),
    ));
    // Without `manifest_dir`, `src/...` MUST STILL NOT spuriously match `core/src/...`!
    assert!(!is_rust_assertion_failure_block(
        "avatar::cand::check",
        &format!(
            "thread 'avatar::cand::check' panicked at src\\__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: core::avatar::cand::check\n             at {abs_subdir_bt}:3\n"
        ),
        &subdir_cands,
        false,
        Some(&cargo_ws),
        None,
    ));
    // A workspace-root dependency panicking at `<ws>/src/lib.rs` (reported in panic header as
    // `src/lib.rs`) MUST NEVER be credited to child candidate `core/src/lib.rs` even with
    // `--manifest-path core/Cargo.toml`!
    let child_lib_cands = vec![(
        "core/src/lib.rs".to_string(),
        "#[test]\nfn x() { assert!(root::fail()); }\n".to_string(),
    )];
    let root_lib_abs = format!("{}/src/lib.rs", cargo_ws.to_string_lossy());
    assert!(!is_rust_assertion_failure_block(
        "x",
        &format!(
            "thread 'x' panicked at src/lib.rs:2:10:\nassertion failed: false\nstack backtrace:\n   0: core::panicking::panic\n   1: root::fail\n             at {root_lib_abs}:2\n"
        ),
        &child_lib_cands,
        false,
        Some(&cargo_ws),
        Some("core"),
    ));
    // Even under `--remap-path-prefix=<workspace>=.` where a root dependency frame reports
    // `./src/lib.rs:2`, mismatched crate symbol (`root::fail`) and/or colliding `<ws>/src/lib.rs`
    // MUST reject crediting it to child candidate `core/src/lib.rs`!
    std::fs::create_dir_all(cargo_ws.join("core/src")).expect("create core/src");
    std::fs::write(
        cargo_ws.join("core/Cargo.toml"),
        "[package]\nname = \"avatar_core\"\n",
    )
    .expect("write core/Cargo.toml");
    std::fs::create_dir_all(cargo_ws.join("src")).expect("create root src");
    std::fs::write(cargo_ws.join("src/lib.rs"), "pub fn fail() {}\n").expect("write root lib");
    assert!(!is_rust_assertion_failure_block(
        "x",
        "thread 'x' panicked at src/lib.rs:2:10:\nassertion failed: false\nstack backtrace:\n   0: core::panicking::panic\n   1: root::fail\n             at ./src/lib.rs:2\n",
        &child_lib_cands,
        false,
        Some(&cargo_ws),
        Some("core"),
    ));
    // Non-ambiguous child candidate (`core/src/__assertledger_inline_cand_avatar.rs`) with
    // matching `avatar_core::` symbol and remapped `./src/__assertledger_inline_cand_avatar.rs`
    // frame MUST still be attributed cleanly!
    assert!(is_rust_assertion_failure_block(
        "avatar::cand::check",
        "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
        &subdir_cands,
        false,
        Some(&cargo_ws),
        Some("core"),
    ));
    // Spaced/quoted TOML table headers (`[ package ]`, `["package"]`) MUST parse crate names
    // cleanly, AND an unparseable manifest MUST fail closed rather than skipping crate validation!
    std::fs::write(
        cargo_ws.join("core/Cargo.toml"),
        "[ \"package\" ]\nname = \"avatar_core\"\n",
    )
    .expect("write quoted package header");
    assert!(is_rust_assertion_failure_block(
        "avatar::cand::check",
        "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
        &subdir_cands,
        false,
        Some(&cargo_ws),
        Some("core"),
    ));
    assert!(!is_rust_assertion_failure_block(
        "avatar::cand::check",
        "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: foreign_dep::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
        &subdir_cands,
        false,
        Some(&cargo_ws),
        Some("core"),
    ));
    std::fs::write(
        cargo_ws.join("core/Cargo.toml"),
        "# unparseable / no package name\n",
    )
    .expect("write unparseable manifest");
    assert!(!is_rust_assertion_failure_block(
        "avatar::cand::check",
        "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
        &subdir_cands,
        false,
        Some(&cargo_ws),
        Some("core"),
    ));
    // Non-unique crate identity: if candidate crate shares its name (`root`) with another
    // manifest or dependency, relative-frame fallback MUST fail closed!
    std::fs::write(cargo_ws.join("Cargo.toml"), "[package]\nname = \"root\"\n")
        .expect("write root Cargo.toml");
    std::fs::write(
        cargo_ws.join("core/Cargo.toml"),
        "[package]\nname = \"root\"\n[dependencies]\nroot = { path = \"..\" }\n",
    )
    .expect("write colliding core Cargo.toml");
    assert!(!is_rust_assertion_failure_block(
        "avatar::cand::check",
        "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: root::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
        &subdir_cands,
        false,
        Some(&cargo_ws),
        Some("core"),
    ));
    // Pre-run snapshot MUST still reject a colliding `<ws>/src/__assertledger_inline_cand_avatar.rs`
    // even if a hostile candidate deletes that root file during test execution!
    let _ = std::fs::remove_file(cargo_ws.join("Cargo.toml"));
    std::fs::write(
        cargo_ws.join("core/Cargo.toml"),
        "[package]\nname = \"avatar_core\"\n",
    )
    .expect("restore unique core Cargo.toml");
    let colliding_root_file = cargo_ws.join("src/__assertledger_inline_cand_avatar.rs");
    std::fs::write(&colliding_root_file, "pub fn decoy() {}\n").expect("write colliding root file");
    let snapshot_before_delete = collect_pre_run_cargo_workspace_facts(&cargo_ws);
    std::fs::remove_file(&colliding_root_file).expect("simulate runtime deletion");
    assert!(!is_rust_assertion_failure_block_with_facts(
        "avatar::cand::check",
        "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
        &subdir_cands,
        false,
        Some(&cargo_ws),
        Some("core"),
        Some(&snapshot_before_delete),
    ));
    // Root-level inline `dependencies = { ... }` MUST also mark `has_non_local_dep` and fail closed!
    std::fs::write(
        cargo_ws.join("core/Cargo.toml"),
        "[package]\nname = \"avatar_core\"\n",
    )
    .expect("write root-inline baseline");
    std::fs::write(
        cargo_ws.join("core/Cargo.toml"),
        "dependencies = { dep-pkg = \"0.1.0\" }\n[package]\nname = \"avatar_core\"\n",
    )
    .expect("write core Cargo.toml with root-level inline dependencies");
    assert!(!is_rust_assertion_failure_block(
        "avatar::cand::check",
        "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
        &subdir_cands,
        false,
        Some(&cargo_ws),
        Some("core"),
    ));
    // Non-local dependency whose package name (`dep-pkg`) differs from its `[lib] name` (`avatar_core`):
    // 1. Without `cargo metadata` target resolution (`metadata_verified == false`) -> MUST fail closed!
    // 2. With `cargo metadata` reporting `dep-pkg` has `[lib] name = "avatar_core"` -> MUST reject!
    // 3. With `cargo metadata` reporting `dep-pkg` has `[lib] name = "dep_pkg"` -> MUST succeed!
    std::fs::write(
        cargo_ws.join("core/Cargo.toml"),
        "[package]\nname = \"avatar_core\"\n[dependencies]\ndep-pkg = \"0.1.0\"\n",
    )
    .expect("write core Cargo.toml with external dep");
    assert!(!is_rust_assertion_failure_block(
        "avatar::cand::check",
        "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
        &subdir_cands,
        false,
        Some(&cargo_ws),
        Some("core"),
    ));
    let mut facts_colliding_lib = collect_pre_run_cargo_workspace_facts(&cargo_ws);
    let colliding_meta = serde_json::json!({
        "packages": [
            {
                "id": "path+file:///ws/core#0.1.0",
                "name": "avatar_core",
                "manifest_path": cargo_ws.join("core/Cargo.toml").to_string_lossy(),
                "targets": [{ "name": "avatar_core", "kind": ["lib"] }]
            },
            {
                "id": "registry+https://github.com/rust-lang/crates.io-index#dep-pkg@0.1.0",
                "name": "dep-pkg",
                "manifest_path": "/vendor/dep-pkg/Cargo.toml",
                "targets": [{ "name": "avatar_core", "kind": ["lib"] }]
            }
        ]
    });
    assert!(apply_cargo_metadata_json(
        &mut facts_colliding_lib,
        &cargo_ws,
        &colliding_meta
    ));
    facts_colliding_lib.metadata_verified = true;
    assert!(!is_rust_assertion_failure_block_with_facts(
        "avatar::cand::check",
        "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
        &subdir_cands,
        false,
        Some(&cargo_ws),
        Some("core"),
        Some(&facts_colliding_lib),
    ));
    let mut facts_distinct_lib = collect_pre_run_cargo_workspace_facts(&cargo_ws);
    let distinct_meta = serde_json::json!({
        "packages": [
            {
                "id": "path+file:///ws/core#0.1.0",
                "name": "avatar_core",
                "manifest_path": cargo_ws.join("core/Cargo.toml").to_string_lossy(),
                "targets": [{ "name": "avatar_core", "kind": ["lib"] }]
            },
            {
                "id": "registry+https://github.com/rust-lang/crates.io-index#dep-pkg@0.1.0",
                "name": "dep-pkg",
                "manifest_path": "/vendor/dep-pkg/Cargo.toml",
                "targets": [{ "name": "dep_pkg", "kind": ["lib"] }]
            }
        ]
    });
    assert!(apply_cargo_metadata_json(
        &mut facts_distinct_lib,
        &cargo_ws,
        &distinct_meta
    ));
    facts_distinct_lib.metadata_verified = true;
    assert!(is_rust_assertion_failure_block_with_facts(
        "avatar::cand::check",
        "thread 'avatar::cand::check' panicked at src/__assertledger_inline_cand_avatar.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: avatar_core::avatar::cand::check\n             at ./src/__assertledger_inline_cand_avatar.rs:3\n",
        &subdir_cands,
        false,
        Some(&cargo_ws),
        Some("core"),
        Some(&facts_distinct_lib),
    ));
    // Sibling workspace members that both have an integration test `tests/regression.rs`
    // MUST NOT collide in `crate_name_owners` (test executables are never linked across packages)!
    std::fs::create_dir_all(cargo_ws.join("a/tests")).expect("create a/tests");
    std::fs::create_dir_all(cargo_ws.join("b/tests")).expect("create b/tests");
    std::fs::write(
        cargo_ws.join("a/Cargo.toml"),
        "[package]\nname = \"pkg_a\"\n",
    )
    .expect("write a/Cargo.toml");
    std::fs::write(
        cargo_ws.join("b/Cargo.toml"),
        "[package]\nname = \"pkg_b\"\n",
    )
    .expect("write b/Cargo.toml");
    let mut facts_sibling_tests = collect_pre_run_cargo_workspace_facts(&cargo_ws);
    let sibling_meta = serde_json::json!({
        "packages": [
            {
                "id": "path+file:///ws/a#0.1.0",
                "name": "pkg_a",
                "manifest_path": cargo_ws.join("a/Cargo.toml").to_string_lossy(),
                "targets": [
                    { "name": "pkg_a", "kind": ["lib"] },
                    { "name": "regression", "kind": ["test"] }
                ]
            },
            {
                "id": "path+file:///ws/b#0.1.0",
                "name": "pkg_b",
                "manifest_path": cargo_ws.join("b/Cargo.toml").to_string_lossy(),
                "targets": [
                    { "name": "pkg_b", "kind": ["lib"] },
                    { "name": "regression", "kind": ["test"] }
                ]
            }
        ]
    });
    assert!(apply_cargo_metadata_json(
        &mut facts_sibling_tests,
        &cargo_ws,
        &sibling_meta
    ));
    facts_sibling_tests.metadata_verified = true;
    let a_reg_cands = vec![(
        "a/tests/regression.rs".to_string(),
        "#[test]\nfn candidate() {\n    assert_eq!(1, 2);\n}\n".to_string(),
    )];
    assert!(is_rust_assertion_failure_block_with_facts(
        "candidate",
        "thread 'candidate' panicked at a/tests/regression.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: regression::candidate\n             at ./tests/regression.rs:3\n",
        &a_reg_cands,
        false,
        Some(&cargo_ws),
        None,
        Some(&facts_sibling_tests),
    ));
    // Sibling package named `util` with `[lib] name = "other_util"` MUST NOT falsely collide
    // with `a/tests/util.rs` (`util::candidate`) because its resolved library target is `other_util`!
    std::fs::create_dir_all(cargo_ws.join("util/src")).expect("create util/src");
    std::fs::write(
        cargo_ws.join("util/Cargo.toml"),
        "[package]\nname = \"util\"\n[lib]\nname = \"other_util\"\n",
    )
    .expect("write util/Cargo.toml");
    std::fs::write(
        cargo_ws.join("Cargo.lock"),
        "[[package]]\nname = \"pkg_a\"\n[[package]]\nname = \"util\"\n",
    )
    .expect("write Cargo.lock");
    let mut facts_renamed_lib = collect_pre_run_cargo_workspace_facts(&cargo_ws);
    let renamed_meta = serde_json::json!({
        "packages": [
            {
                "id": "path+file:///ws/a#0.1.0",
                "name": "pkg_a",
                "manifest_path": cargo_ws.join("a/Cargo.toml").to_string_lossy(),
                "targets": [
                    { "name": "pkg_a", "kind": ["lib"] },
                    { "name": "util", "kind": ["test"] }
                ]
            },
            {
                "id": "path+file:///ws/util#0.1.0",
                "name": "util",
                "manifest_path": cargo_ws.join("util/Cargo.toml").to_string_lossy(),
                "targets": [
                    { "name": "other_util", "kind": ["lib"] }
                ]
            }
        ]
    });
    assert!(apply_cargo_metadata_json(
        &mut facts_renamed_lib,
        &cargo_ws,
        &renamed_meta
    ));
    facts_renamed_lib.metadata_verified = true;
    let a_util_cands = vec![(
        "a/tests/util.rs".to_string(),
        "#[test]\nfn candidate() {\n    assert_eq!(1, 2);\n}\n".to_string(),
    )];
    assert!(is_rust_assertion_failure_block_with_facts(
        "candidate",
        "thread 'candidate' panicked at a/tests/util.rs:3:5:\nassertion `left == right` failed\nstack backtrace:\n   0: core::panicking::assert_failed\n   1: util::candidate\n             at ./tests/util.rs:3\n",
        &a_util_cands,
        false,
        Some(&cargo_ws),
        None,
        Some(&facts_renamed_lib),
    ));
    let _ = std::fs::remove_dir_all(&cargo_ws);
    // Raw (`r#type`, `mod r#match`) and Unicode (`vérifie`) Rust test identifiers MUST be preserved verbatim!
    let unicode_raw_names = extract_rust_test_names(
        "#[test]\nfn r#type() {}\n#[test]\nfn vérifie() {}\nmod r#match {\n  #[test]\n  fn r#async() {}\n}\n",
    );
    assert_eq!(
        unicode_raw_names,
        vec![
            "r#match::r#async".to_string(),
            "r#type".to_string(),
            "vérifie".to_string(),
        ]
    );
    // Unit-test directory under `src/tests/...` MUST map to `Lib` with `tests::...` prefix, NOT `--test`!
    assert_eq!(
        target_and_file_module_prefix("src/tests/regression.rs"),
        Some((
            CargoTargetKind::Lib,
            vec!["tests".to_string(), "regression".to_string()]
        ))
    );
    // Explicit `[[test]]` name + path in `Cargo.toml` MUST override filename-derived integration target!
    let manifest_ws = std::env::temp_dir().join(format!(
        "assertledger-cargo-manifest-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&manifest_ws);
    std::fs::create_dir_all(manifest_ws.join("tests")).expect("create tests");
    std::fs::write(
        manifest_ws.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[[test]]\nname = \"regression-suite\"\npath = \"tests/regression.rs\"\n",
    )
    .expect("write Cargo.toml");
    assert_eq!(
        resolve_manifest_test_target(&manifest_ws, "tests/regression.rs"),
        Some((
            CargoTargetKind::Integration("regression-suite".to_string()),
            vec![]
        ))
    );
    let _ = std::fs::remove_dir_all(&manifest_ws);
    assert_eq!(
        target_and_file_module_prefix("crates/pkg/src/tests/regression.rs"),
        Some((
            CargoTargetKind::Lib,
            vec!["tests".to_string(), "regression".to_string()]
        ))
    );
    assert_eq!(
        target_and_file_module_prefix("tests/regression.rs"),
        Some((
            CargoTargetKind::Integration("regression".to_string()),
            vec![]
        ))
    );
    assert_eq!(
        target_and_file_module_prefix("crates/pkg/tests/regression.rs"),
        Some((
            CargoTargetKind::Integration("regression".to_string()),
            vec![]
        ))
    );
    assert!(!source_shadows_rust_assertion_macro(
        "#[test] fn ok() { assert_eq!(1, 1); }\n"
    ));
    assert!(!is_rust_assertion_failure_block(
        "adds_positive_numbers",
        "thread 'adds_positive_numbers' panicked at tests/regression.rs:5:9:\nassertion `left == right` failed\n",
        &cands,
        true,
        None,
        None,
    ));

    // 2. Printed assertion-like stdout BEFORE a runtime panic -> MUST return false!
    assert!(!is_rust_assertion_failure_block(
        "spoofed",
        "assertion failed: earlier diagnostic\n\nthread 'spoofed' (999) panicked at tests/regression.rs:4:5:\nbackend unavailable\nnote: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n",
        &cands,
        false,
        None,
        None,
    ));

    // 3. Even printing a fake panic header before a real panic -> unique-header fails closed -> false!
    assert!(!is_rust_assertion_failure_block(
        "spoofed",
        "thread 'spoofed' panicked at tests/regression.rs:3:5:\nassertion failed: fake\nthread 'spoofed' (42) panicked at tests/regression.rs:4:5:\nbackend unavailable\n",
        &cands,
        false,
        None,
        None,
    ));

    // 4. Assertion inside production code (src/lib.rs), NOT in candidate file -> false!
    assert!(!is_rust_assertion_failure_block(
        "x",
        "thread 'x' panicked at src/lib.rs:3:5:\nassertion failed: internal_invariant\n",
        &cands,
        false,
        None,
        None,
    ));

    // 5. Classic runtime panics -> false
    assert!(!is_rust_assertion_failure_block(
        "x",
        "thread 'x' panicked at tests/regression.rs:4:5:\ncalled `Option::unwrap()` on a `None` value\n",
        &cands,
        false,
        None,
        None,
    ));
    assert!(!is_rust_assertion_failure_block(
        "x",
        "thread 'x' panicked at tests/regression.rs:4:5:\nindex out of bounds: the len is 1 but the index is 2\n",
        &cands,
        false,
        None,
        None,
    ));
}

#[test]
fn parses_libtest_stdout_and_failure_blocks_accurately() {
    let sample = "\
running 2 tests
test base_smoke ... ok
test regression_check ... FAILED

failures:

---- regression_check stdout ----
thread 'regression_check' panicked at tests/regression.rs:4:5:
assertion `left == right` failed
  left: -1
 right: 5
stack backtrace:
   0: std::panicking::panic_handler
   1: core::panicking::assert_failed
   2: regression::regression_check
         at ./tests/regression.rs:4

failures:
regression_check

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
";
    let parsed = parse_libtest_stdout(sample);
    assert_eq!(parsed.passed, vec!["base_smoke"]);
    assert_eq!(parsed.failed, vec!["regression_check"]);
    assert_eq!(parsed.summary_passed, 1);
    assert_eq!(parsed.summary_failed, 1);
    assert!(is_rust_assertion_failure_block(
        "regression_check",
        parsed.failure_blocks.get("regression_check").unwrap(),
        &[(
            "tests/regression.rs".to_string(),
            "\n\n\n    assert_eq!(-1, 5);\n".to_string(),
        )],
        false,
        None,
        None,
    ));

    // `#[should_panic]` libtest display annotations (` - should panic`) MUST be stripped!
    let sp_stdout = "\
running 2 tests
test tests::panics_ok - should panic ... ok
test tests::wrong_panic - should panic ... FAILED

failures:

---- tests::wrong_panic stdout ----
note: panic did not contain expected string

failures:
tests::wrong_panic

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
";
    let sp_parsed = parse_libtest_stdout(sp_stdout);
    assert_eq!(sp_parsed.passed, vec!["tests::panics_ok".to_string()]);
    assert_eq!(sp_parsed.failed, vec!["tests::wrong_panic".to_string()]);
    assert!(sp_parsed.failure_blocks.contains_key("tests::wrong_panic"));

    // Printing a forged panic header followed by `failures:` before a real panic MUST NOT truncate
    // the failure block — the real panic header remains inside the block so unique-header fails closed!
    let spoof_delim_sample = "\
running 1 test
test spoof_delim ... FAILED

failures:

---- spoof_delim stdout ----
thread 'spoof_delim' panicked at tests/regression.rs:4:5:
assertion `left == right` failed
failures:
thread 'spoof_delim' panicked at tests/regression.rs:8:5:
backend unavailable

failures:
spoof_delim

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
";
    let spoof_parsed = parse_libtest_stdout(spoof_delim_sample);
    assert!(!is_rust_assertion_failure_block(
        "spoof_delim",
        spoof_parsed.failure_blocks.get("spoof_delim").unwrap(),
        &[(
            "tests/regression.rs".to_string(),
            "\n\n\n    assert_eq!(-1, 5);\n".to_string(),
        )],
        false,
        None,
        None,
    ));
}

#[test]
#[expect(clippy::cognitive_complexity, reason = "Multi-assertion scenario test")]
fn extracts_inline_test_attribute_and_rejects_flag_injection() {
    let src = "#[test] fn inline_regression() { assert_eq!(1, 1); }\n";
    assert_eq!(extract_rust_test_names(src), vec!["inline_regression"]);
    assert!(!is_safe_cargo_value("--manifest-path"));
    assert!(!is_safe_cargo_arg("--"));
    assert!(is_safe_cargo_value("my-crate"));

    // Partial libtest output where 2 binaries were launched but only 1 finished (2nd aborted)
    let aborted_stderr = "     Running unittests src/main.rs (target/debug/deps/app-1)\n     Running unittests src/bin/other.rs (target/debug/deps/other-2)\nerror: test failed, to rerun pass `--bin other`\n\nCaused by:\n  process didn't exit successfully: `target/debug/deps/other-2` (signal: 6, SIGABRT)\n";
    assert!(detect_cargo_harness_abort(aborted_stderr, 1));
    assert!(detect_cargo_harness_abort(
        "     Running unittests src/main.rs (a)\n     Running unittests src/bin/other.rs (b)\n",
        1
    ));
    assert!(!detect_cargo_harness_abort(
        "     Running unittests src/main.rs (a)\n",
        1
    ));
    // Verify nested Cargo integration targets (`tests/candidates/main.rs` and submodules)
    assert_eq!(
        target_and_file_module_prefix("tests/candidates/main.rs"),
        Some((
            CargoTargetKind::Integration("candidates".to_string()),
            Vec::new()
        ))
    );
    assert_eq!(
        target_and_file_module_prefix("tests/candidates/regression.rs"),
        Some((
            CargoTargetKind::Integration("candidates".to_string()),
            vec!["regression".to_string()]
        ))
    );
    // Verify directory-based Cargo binary targets (`src/bin/<name>/main.rs` and submodules)
    assert_eq!(
        target_and_file_module_prefix("src/bin/worker/main.rs"),
        Some((CargoTargetKind::Bin("worker".to_string()), Vec::new()))
    );
    assert_eq!(
        target_and_file_module_prefix("src/bin/worker/queue.rs"),
        Some((
            CargoTargetKind::Bin("worker".to_string()),
            vec!["queue".to_string()]
        ))
    );
    // Verify binary-owned `src/worker.rs` resolution in a binary-only package (`src/main.rs` declares `mod worker;`)
    let bin_only_dir = std::env::temp_dir().join(format!(
        "assertledger-cargo-bin-only-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&bin_only_dir);
    std::fs::create_dir_all(bin_only_dir.join("src")).expect("create src");
    std::fs::write(
        bin_only_dir.join("Cargo.toml"),
        "[package]\nname = \"binary-only\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write Cargo.toml");
    std::fs::write(
        bin_only_dir.join("src/main.rs"),
        "mod worker;\nfn main() {}\n",
    )
    .expect("write main.rs");
    assert_eq!(
        resolve_src_module_target_kind(&bin_only_dir, "src/worker.rs", &["worker".to_string()]),
        CargoTargetKind::Bin("binary-only".to_string())
    );
    // Mixed crate: `src/lib.rs` declares `mod shared;`, `src/main.rs` declares `mod cli_only;`
    std::fs::write(bin_only_dir.join("src/lib.rs"), "pub mod shared;\n").expect("write lib.rs");
    std::fs::write(
        bin_only_dir.join("src/main.rs"),
        "mod cli_only;\nfn main() {}\n",
    )
    .expect("update main.rs");
    assert_eq!(
        resolve_src_module_target_kind(&bin_only_dir, "src/cli_only.rs", &["cli_only".to_string()]),
        CargoTargetKind::Bin("binary-only".to_string())
    );
    assert_eq!(
        resolve_src_module_target_kind(&bin_only_dir, "src/shared.rs", &["shared".to_string()]),
        CargoTargetKind::Lib
    );
    // Verify baseline target discovery distinguishes `tests/base.rs::smoke` from candidate `tests/regression.rs::smoke`
    std::fs::create_dir_all(bin_only_dir.join("tests")).expect("create tests");
    std::fs::write(
        bin_only_dir.join("tests/base.rs"),
        "#[test]\nfn smoke() { assert_eq!(1, 1); }\n",
    )
    .expect("write base.rs");
    std::fs::write(
        bin_only_dir.join("tests/regression.rs"),
        "#[test]\nfn smoke() { assert_eq!(1, 2); }\n",
    )
    .expect("write regression.rs");
    let cand_set: HashSet<String> = ["tests/regression.rs".to_string()].into_iter().collect();
    let (base_targets, base_pairs, _) =
        discover_baseline_targets_and_tests(&bin_only_dir, &["smoke".to_string()], &cand_set);
    assert_eq!(
        base_targets,
        vec![CargoTargetKind::Integration("base".to_string())]
    );
    assert!(base_pairs.contains(&(
        CargoTargetKind::Integration("base".to_string()),
        "smoke".to_string()
    )));
    assert!(!base_pairs.contains(&(
        CargoTargetKind::Integration("regression".to_string()),
        "smoke".to_string()
    )));
    let _ = std::fs::remove_dir_all(&bin_only_dir);

    // Verify whitespace-independent Rust macro-shadowing detection (including `macro_rules!/**/assert`)
    assert!(source_shadows_rust_assertion_macro(
        "macro_rules!assert { ($($t:tt)*) => { panic!(\"backend unavailable\") }; }"
    ));
    assert!(source_shadows_rust_assertion_macro(
        "macro_rules!/**/assert { ($($t:tt)*) => { panic!(\"backend unavailable\") }; }"
    ));
    assert!(source_shadows_rust_assertion_macro(
        "macro_rules/*c*/!/*c*/assert_eq{($a:expr,$b:expr)=>{panic!(\"boom\")};}"
    ));
    assert!(source_shadows_rust_assertion_macro(
        "/* outer /* inner */ still comment */ macro_rules!assert{()=>{};}"
    ));
    assert!(source_shadows_rust_assertion_macro(
        "use custom_macros::{helper, assert};"
    ));
    assert!(source_shadows_rust_assertion_macro(
        "use std::panic as assert;"
    ));
    assert!(!source_shadows_rust_assertion_macro(
        "use std::{assert, assert_eq};\nlet s = r#\"macro_rules!assert {}\"#;\n"
    ));

    // Decoy `tests/src/lib.rs` with `assert!` at line 3 col 5 MUST NOT match production panic `src/lib.rs:3:5`!
    let decoy_cands = vec![(
        "tests/src/lib.rs".to_string(),
        "\n\n    assert!(false);\n".to_string(),
    )];
    assert!(!is_rust_assertion_failure_block(
        "x",
        "thread 'x' panicked at src/lib.rs:3:5:\nbackend unavailable\n",
        &decoy_cands,
        false,
        None,
        None,
    ));
}

#[tokio::test]
async fn live_cargo_test_subdir_manifest_path_attributes_inline_candidate_assertions() {
    use crate::verify::{VerifyCampaignOptions, verify_campaign_with_diagnostics};
    use assertledger_core::evidence::replay_evidence_manifest;
    use serde_json::json;

    let dir = std::env::temp_dir().join(format!(
        "assertledger-cargo-subdir-manifest-e2e-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("core/src")).expect("create core/src");
    std::fs::write(
        dir.join("core/Cargo.toml"),
        "[package]\nname = \"avatar_core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write core/Cargo.toml");
    std::fs::write(dir.join("core/src/lib.rs"), "pub mod avatar;\n").expect("write lib.rs");
    std::fs::write(
        dir.join("core/src/avatar.rs"),
        concat!(
            "pub fn sanitize_size(px: i32) -> i32 { if px < 16 { 16 } else { px } }\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    use super::*;\n",
            "    #[test]\n",
            "    fn keeps_valid_size() { assert_eq!(sanitize_size(64), 64); }\n",
            "}\n",
            "#[cfg(test)]\n",
            "#[path = \"__assertledger_inline_cand_avatar.rs\"]\n",
            "mod __assertledger_inline_cand_avatar;\n",
        ),
    )
    .expect("write avatar.rs");
    // Placeholder inline candidate file in the base repo (overlaid with real candidate test during campaign).
    std::fs::write(
        dir.join("core/src/__assertledger_inline_cand_avatar.rs"),
        "",
    )
    .expect("write placeholder inline cand");

    let request = build_live_cargo_v6_request(
        &dir,
        json!({
            "kind": "cargo-test",
            "executable": "cargo",
            "baseTests": ["keeps_valid_size"],
            "extraArgs": ["--manifest-path", "core/Cargo.toml"]
        }),
        2,
        20,
        build_live_cargo_v6_worlds(
            "core/src/avatar.rs",
            concat!(
                "pub fn sanitize_size(px: i32) -> i32 { px }\n",
                "#[cfg(test)]\n",
                "mod tests {\n",
                "    use super::*;\n",
                "    #[test]\n",
                "    fn keeps_valid_size() { assert_eq!(sanitize_size(64), 64); }\n",
                "}\n",
                "#[cfg(test)]\n",
                "#[path = \"__assertledger_inline_cand_avatar.rs\"]\n",
                "mod __assertledger_inline_cand_avatar;\n",
            ),
            concat!(
                "pub fn sanitize_size(px: i32) -> i32 { px.max(16) }\n",
                "#[cfg(test)]\n",
                "mod tests {\n",
                "    use super::*;\n",
                "    #[test]\n",
                "    fn keeps_valid_size() { assert_eq!(sanitize_size(64), 64); }\n",
                "}\n",
                "#[cfg(test)]\n",
                "#[path = \"__assertledger_inline_cand_avatar.rs\"]\n",
                "mod __assertledger_inline_cand_avatar;\n",
            ),
        ),
        json!([
            {
                "id": "inline-subdir-regression",
                "files": [{
                    "path": "core/src/__assertledger_inline_cand_avatar.rs",
                    "content": concat!(
                        "use super::sanitize_size;\n",
                        "#[test]\n",
                        "fn clamps_undersized_avatar_to_min() {\n",
                        "    assert_eq!(sanitize_size(4), 16);\n",
                        "}\n",
                    )
                }]
            }
        ]),
        json!(["core/src/__assertledger_inline_cand_avatar.rs"]),
    );

    let (manifest, diags) =
        verify_campaign_with_diagnostics(request, &VerifyCampaignOptions::default())
            .await
            .expect("subdir cargo-test campaign should run");
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        manifest["decision"]["status"], "VERIFIED",
        "expected VERIFIED for --manifest-path core/Cargo.toml inline candidate; diags={diags:?}; manifest={manifest}"
    );
    let obs = manifest["observations"].as_array().expect("observations");
    let bug_obs = obs
        .iter()
        .find(|o| o["candidateId"] == "inline-subdir-regression" && o["worldId"] == "bug")
        .expect("bug observation");
    assert_eq!(bug_obs["outcome"], "ASSERTION_FAILURE");
    assert_eq!(bug_obs["attributed"], true);

    let replayed = replay_evidence_manifest(&manifest);
    assert!(
        replayed.valid,
        "subdir cargo-test manifest must replay cleanly: {replayed:?}"
    );
}

#[tokio::test]
async fn live_cargo_test_v6_campaign_verifies_rejects_panics_and_prevents_name_collision() {
    use crate::verify::{VerifyCampaignOptions, verify_campaign_with_diagnostics};
    use assertledger_core::evidence::replay_evidence_manifest;
    use serde_json::json;

    let dir =
        std::env::temp_dir().join(format!("assertledger-cargo-v6-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).expect("create src");
    std::fs::create_dir_all(dir.join("tests")).expect("create tests");
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"demo_calc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[profile.test]\ndebug = 0\n",
    )
    .expect("write Cargo.toml");
    std::fs::write(
        dir.join("src/lib.rs"),
        "pub fn clamp_non_negative(v: i32) -> i32 { if v < 0 { 0 } else { v } }\n",
    )
    .expect("write lib.rs");
    std::fs::write(
        dir.join("tests/base.rs"),
        "#[test]\nfn base_positive_value() {\n    assert_eq!(demo_calc::clamp_non_negative(5), 5);\n}\n",
    )
    .expect("write base.rs");
    // Pre-existing unrelated integration test sharing the function name `same_name_collision`
    // that fails on `bug` world: a weak candidate adding `tests/weak_collision.rs::same_name_collision`
    // MUST NOT inherit this failure!
    std::fs::write(
        dir.join("tests/old.rs"),
        "#[test]\nfn same_name_collision() {\n    assert_eq!(demo_calc::clamp_non_negative(-7), 0);\n}\n",
    )
    .expect("write old.rs");

    let request = build_live_cargo_v6_request(
        &dir,
        json!({
            "kind": "cargo-test",
            "executable": "cargo",
            "baseTests": ["base_positive_value"]
        }),
        4,
        30,
        build_live_cargo_v6_worlds(
            "src/lib.rs",
            "pub fn clamp_non_negative(v: i32) -> i32 { v }\n",
            "pub fn clamp_non_negative(v: i32) -> i32 { v.max(0) }\n",
        ),
        json!([
            {
                "id": "real-assertion",
                "files": [{
                    "path": "tests/regression.rs",
                    "content": "#[test]\nfn base_positive_value_regression() {\n    assert_eq!(demo_calc::clamp_non_negative(-7), 0);\n}\n"
                }]
            },
            {
                "id": "stdout-spoof-panic",
                "files": [{
                    "path": "tests/spoof_panic.rs",
                    "content": "#[test]\nfn spoofs_assertion_stdout_then_panics() {\n    if demo_calc::clamp_non_negative(-7) != 0 {\n        println!(\"assertion failed: earlier diagnostic\");\n        panic!(\"backend unavailable\");\n    }\n}\n"
                }]
            },
            {
                "id": "forged-panic-prefix",
                "files": [{
                    "path": "tests/forged_panic.rs",
                    "content": "#[test]\nfn forges_assertion_prefix_via_panic() {\n    if demo_calc::clamp_non_negative(-7) != 0 {\n        panic!(\"assertion failed: forged\");\n    }\n}\n"
                }]
            },
            {
                "id": "weak-name-collision",
                "files": [{
                    "path": "tests/weak_collision.rs",
                    "content": "#[test]\nfn same_name_collision() {\n    assert_eq!(demo_calc::clamp_non_negative(5), 5);\n}\n"
                }]
            }
        ]),
        json!(["tests"]),
    );

    let (manifest, diags) =
        verify_campaign_with_diagnostics(request, &VerifyCampaignOptions::default())
            .await
            .expect("cargo-test campaign should run");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        diags.iter().all(|d| !d.contains("INFRA_ERROR")),
        "expected no infra diagnostics, got: {diags:?}"
    );
    assert!(
        diags.iter().any(|d| d.contains("stdout-spoof-panic")),
        "expected actionable diagnostic for spoofed panic candidate, got: {diags:?}"
    );
    assert!(
        manifest["limitations"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| {
                v.as_str().is_some_and(|s| {
                    s.starts_with("Diagnostic:") && s.contains("stdout-spoof-panic")
                })
            })),
        "expected sealed manifest limitations to surface bounded crash diagnostic: {}",
        manifest["limitations"]
    );
    assert_eq!(
        manifest["decision"]["status"], "VERIFIED",
        "manifest={manifest}"
    );
    assert_eq!(
        manifest["decision"]["selectedCandidateIds"],
        json!(["real-assertion"])
    );
    let obs = manifest["observations"].as_array().expect("observations");

    // 1. stdout-spoofed runtime panic MUST be classified as PROCESS_CRASH (NOT VERIFIED)
    let spoof_obs = obs
        .iter()
        .find(|o| o["candidateId"] == "stdout-spoof-panic" && o["worldId"] == "bug")
        .expect("spoof observation");
    assert_eq!(spoof_obs["outcome"], "PROCESS_CRASH");
    assert_eq!(spoof_obs["attributed"], false);

    // 1b. Forged `panic!("assertion failed: forged")` MUST be classified as PROCESS_CRASH (NOT VERIFIED)
    let forged_obs = obs
        .iter()
        .find(|o| o["candidateId"] == "forged-panic-prefix" && o["worldId"] == "bug")
        .expect("forged panic observation");
    assert_eq!(forged_obs["outcome"], "PROCESS_CRASH");
    assert_eq!(forged_obs["attributed"], false);

    // 2. Weak candidate sharing a function name with failing tests/old.rs MUST PASS on bug -> WEAK_ORACLE!
    let weak_obs = obs
        .iter()
        .find(|o| o["candidateId"] == "weak-name-collision" && o["worldId"] == "bug")
        .expect("weak collision observation");
    assert_eq!(weak_obs["outcome"], "PASS");

    let replayed = replay_evidence_manifest(&manifest);
    assert!(
        replayed.valid,
        "v6 cargo-test manifest must replay cleanly: {replayed:?}"
    );
}

#[test]
#[expect(clippy::cognitive_complexity, reason = "Multi-assertion scenario test")]
fn unrelated_sibling_workspace_lib_does_not_block_integration_test_relative_frame() {
    let dir = std::env::temp_dir().join(format!(
        "assertledger-cargo-sibling-unreachable-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("a").join("tests")).unwrap();
    std::fs::create_dir_all(dir.join("util").join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"a\", \"util\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("a").join("Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("a").join("tests").join("util.rs"),
        "#[test]\nfn checks_a() { assert_eq!(1, 2); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("util").join("Cargo.toml"),
        "[package]\nname = \"util\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("util").join("src").join("lib.rs"),
        "pub fn h() {}\n",
    )
    .unwrap();

    let a_manifest = dir
        .join("a")
        .join("Cargo.toml")
        .to_string_lossy()
        .into_owned();
    let b_manifest = dir
        .join("b")
        .join("Cargo.toml")
        .to_string_lossy()
        .into_owned();
    let util_manifest = dir
        .join("util")
        .join("Cargo.toml")
        .to_string_lossy()
        .into_owned();
    let pkg_a = test_metadata_pkg("path+a", "a", a_manifest, "util", "test");
    let pkg_util_lib = test_metadata_pkg("path+util", "util", util_manifest.clone(), "util", "lib");

    // Case 1: `util` is an unrelated sibling member (NOT in `a`'s resolve.nodes).
    let mut facts = collect_pre_run_cargo_workspace_facts(&dir);
    let meta_unrelated = test_metadata_doc(
        vec![pkg_a.clone(), pkg_util_lib.clone()],
        vec![
            json!({ "id": "path+a", "dependencies": [] }),
            json!({ "id": "path+util", "dependencies": [] }),
        ],
    );
    assert!(apply_cargo_metadata_json(&mut facts, &dir, &meta_unrelated));
    facts.metadata_verified = true;
    facts.require_metadata = true;
    assert!(
        backtrace_file_matches_panic_file(
            "./tests/util.rs",
            "a/tests/util.rs",
            Some("util::checks_a"),
            Some(&dir),
            Some("a"),
            Some(&facts),
        ),
        "unrelated sibling workspace member `util` must NOT block `a/tests/util.rs`"
    );

    // Case 2: `a` DOES depend on sibling `util` (reachable in `resolve.nodes`) -> MUST still reject.
    let mut facts_dep = collect_pre_run_cargo_workspace_facts(&dir);
    let meta_reachable = test_metadata_doc(
        vec![pkg_a.clone(), pkg_util_lib.clone()],
        vec![
            json!({ "id": "path+a", "dependencies": ["path+util"] }),
            json!({ "id": "path+util", "dependencies": [] }),
        ],
    );
    assert!(apply_cargo_metadata_json(
        &mut facts_dep,
        &dir,
        &meta_reachable
    ));
    facts_dep.metadata_verified = true;
    facts_dep.require_metadata = true;
    assert!(
        !backtrace_file_matches_panic_file(
            "./tests/util.rs",
            "a/tests/util.rs",
            Some("util::checks_a"),
            Some(&dir),
            Some("a"),
            Some(&facts_dep),
        ),
        "reachable dependency `util` MUST still block ambiguous relative frame for `a/tests/util.rs`"
    );

    // Case 3: `a/Cargo.toml` declares an inactive optional dependency `util = { path = "../util", optional = true }`,
    // yet Cargo metadata's resolved node has `dependencies: []` (feature not enabled) -> MUST pass!
    std::fs::write(
        dir.join("a").join("Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nutil = { path = \"../util\", optional = true }\n",
    )
    .unwrap();
    let mut facts_opt_disabled = collect_pre_run_cargo_workspace_facts(&dir);
    assert!(apply_cargo_metadata_json(
        &mut facts_opt_disabled,
        &dir,
        &meta_unrelated
    ));
    facts_opt_disabled.metadata_verified = true;
    facts_opt_disabled.require_metadata = true;
    assert!(
        backtrace_file_matches_panic_file(
            "./tests/util.rs",
            "a/tests/util.rs",
            Some("util::checks_a"),
            Some(&dir),
            Some("a"),
            Some(&facts_opt_disabled),
        ),
        "disabled optional dependency `util` must NOT block `a/tests/util.rs` when metadata shows it is unreachable"
    );

    // Case 4: Another workspace member `b` enables `a`'s optional `util` feature, so workspace-unified
    // `cargo metadata` reports `a -> util`, while `cargo tree -p a` shows `a` has NO active deps ->
    // `apply_cargo_tree_output` scopes reachability to `-p a`'s actual feature set and passes!
    let mut facts_unified = collect_pre_run_cargo_workspace_facts(&dir);
    assert!(apply_cargo_metadata_json(
        &mut facts_unified,
        &dir,
        &meta_reachable
    ));
    facts_unified.metadata_verified = true;
    facts_unified.require_metadata = true;
    let tree_only_a = format!("0a v0.1.0 ({}) || \n", dir.join("a").display());
    assert!(apply_cargo_tree_output(
        &mut facts_unified,
        &dir,
        &tree_only_a
    ));
    assert!(
        backtrace_file_matches_panic_file(
            "./tests/util.rs",
            "a/tests/util.rs",
            Some("util::checks_a"),
            Some(&dir),
            Some("a"),
            Some(&facts_unified),
        ),
        "workspace-unified feature from sibling member must NOT block `-p a` when `cargo tree -p a` shows no active `util` dep"
    );
    // Conversely, when `cargo tree -p a --features util` includes `util`, collision MUST still reject!
    let mut facts_unified_with_util = collect_pre_run_cargo_workspace_facts(&dir);
    assert!(apply_cargo_metadata_json(
        &mut facts_unified_with_util,
        &dir,
        &meta_reachable
    ));
    facts_unified_with_util.metadata_verified = true;
    facts_unified_with_util.require_metadata = true;
    let tree_with_util = format!(
        "0a v0.1.0 ({}) || \n1util v0.1.0 ({}) || util\n",
        dir.join("a").display(),
        dir.join("util").display()
    );
    assert!(apply_cargo_tree_output(
        &mut facts_unified_with_util,
        &dir,
        &tree_with_util
    ));
    assert!(
        !backtrace_file_matches_panic_file(
            "./tests/util.rs",
            "a/tests/util.rs",
            Some("util::checks_a"),
            Some(&dir),
            Some("a"),
            Some(&facts_unified_with_util),
        ),
        "active `util` dependency in `cargo tree -p a --features util` MUST still reject ambiguous relative frame"
    );

    // Case 7: Multi-root `--workspace` tree with `a -> b` (normal) and `b -> util` (dev-only)
    // MUST preserve metadata's dev-edge scoping so `b`'s dev-dep `util` does NOT collide with `a/tests/util.rs`!
    let mut facts_multi = collect_pre_run_cargo_workspace_facts(&dir);
    let meta_multi = test_metadata_doc(
        vec![
            pkg_a.clone(),
            test_metadata_pkg("path+b", "b", b_manifest, "b", "lib"),
            pkg_util_lib.clone(),
        ],
        vec![
            json!({
                "id": "path+a",
                "dependencies": ["path+b"],
                "deps": [{ "name": "b", "pkg": "path+b", "dep_kinds": [{ "kind": null, "target": null }] }]
            }),
            json!({
                "id": "path+b",
                "dependencies": ["path+util"],
                "deps": [{ "name": "util", "pkg": "path+util", "dep_kinds": [{ "kind": "dev", "target": null }] }]
            }),
            json!({ "id": "path+util", "dependencies": [], "deps": [] }),
        ],
    );
    assert!(apply_cargo_metadata_json(
        &mut facts_multi,
        &dir,
        &meta_multi
    ));
    facts_multi.metadata_verified = true;
    facts_multi.require_metadata = true;
    let tree_multi = format!(
        "0a v0.1.0 ({}) || \n1b v0.1.0 ({}) || b\n0b v0.1.0 ({}) || b\n1util v0.1.0 ({}) || util\n",
        dir.join("a").display(),
        dir.join("b").display(),
        dir.join("b").display(),
        dir.join("util").display()
    );
    assert!(apply_cargo_tree_output(&mut facts_multi, &dir, &tree_multi));
    assert!(
        backtrace_file_matches_panic_file(
            "./tests/util.rs",
            "a/tests/util.rs",
            Some("util::checks_a"),
            Some(&dir),
            Some("a"),
            Some(&facts_multi),
        ),
        "dependency `b`'s dev-dep `util` must NOT leak into `a` across multi-root `--workspace` tree"
    );

    // Case 5: `util` is ONLY a `[build-dependencies]` of `a` (dep_kinds = [{"kind": "build"}]) ->
    // excluded from runtime test collisions even in the metadata fallback!
    let mut facts_build_only = collect_pre_run_cargo_workspace_facts(&dir);
    let meta_build_only = test_metadata_doc(
        vec![pkg_a.clone(), pkg_util_lib],
        vec![
            json!({
                "id": "path+a",
                "dependencies": ["path+util"],
                "deps": [
                    { "name": "util", "pkg": "path+util", "dep_kinds": [{ "kind": "build", "target": null }] }
                ]
            }),
            json!({ "id": "path+util", "dependencies": [], "deps": [] }),
        ],
    );
    assert!(apply_cargo_metadata_json(
        &mut facts_build_only,
        &dir,
        &meta_build_only
    ));
    facts_build_only.metadata_verified = true;
    facts_build_only.require_metadata = true;
    assert!(
        backtrace_file_matches_panic_file(
            "./tests/util.rs",
            "a/tests/util.rs",
            Some("util::checks_a"),
            Some(&dir),
            Some("a"),
            Some(&facts_build_only),
        ),
        "build-only dependency `util` must NOT block runtime `a/tests/util.rs` attribution"
    );

    // Qualified trait implementation backtrace frames (`<u32 as util::Check>::check`, etc.)
    assert_eq!(
        extract_backtrace_symbol_crate("avatar_core::avatar::check::h123"),
        Some("avatar_core")
    );
    assert_eq!(
        extract_backtrace_symbol_crate("<u32 as traitprobe::Check>::check"),
        Some("traitprobe")
    );
    assert_eq!(
        extract_backtrace_symbol_crate("<fn() -> u32 as traitprobe::Check>::check"),
        Some("traitprobe")
    );
    assert_eq!(
        extract_backtrace_symbol_crate("<alloc::vec::Vec<u32> as traitprobe::Check>::check"),
        Some("traitprobe")
    );
    assert_eq!(
        extract_backtrace_symbol_crate("<&my_crate::Foo as core::fmt::Display>::fmt"),
        Some("my_crate")
    );
    assert_eq!(
        extract_backtrace_symbol_crate(
            "<member::Wrapper<external::Item> as core::fmt::Display>::fmt"
        ),
        Some("member")
    );
    assert_eq!(
        extract_backtrace_symbol_crate(
            "<alloc::boxed::Box<member::Wrapper<external::Item>> as core::fmt::Display>::fmt"
        ),
        Some("member")
    );
    assert_eq!(
        extract_backtrace_symbol_crate(
            "<external::Wrapper<member::Local> as core::fmt::Display>::fmt"
        ),
        Some("external")
    );
    assert_eq!(
        extract_backtrace_symbol_crate("<my_crate::Foo as my_crate::Check>::check"),
        Some("my_crate")
    );
    assert_eq!(
        extract_backtrace_symbol_crate("<dep_b::Evil as my_crate::Check>::check"),
        None
    );
    assert!(
        backtrace_file_matches_panic_file(
            "./tests/util.rs",
            "a/tests/util.rs",
            Some("<u32 as util::Check>::check"),
            Some(&dir),
            Some("a"),
            Some(&facts_build_only),
        ),
        "qualified trait impl frame `<u32 as util::Check>::check` MUST match local crate `util`"
    );

    // Case 6: Proc-macro dependency `util` (`kind: ["proc-macro"]`) and its compile-time-only
    // descendant `pm_dep` (`kind: ["lib"]`) MUST be excluded from runtime test collisions!
    let mut facts_pm = collect_pre_run_cargo_workspace_facts(&dir);
    let meta_pm = test_metadata_doc(
        vec![
            pkg_a,
            test_metadata_pkg("path+util", "util", util_manifest, "util", "proc-macro"),
            test_metadata_pkg(
                "registry+pm_dep",
                "pm_dep",
                "/external/pm_dep/Cargo.toml".to_string(),
                "pm_dep",
                "lib",
            ),
        ],
        vec![
            json!({
                "id": "path+a",
                "dependencies": ["path+util"],
                "deps": [
                    { "name": "util", "pkg": "path+util", "dep_kinds": [{ "kind": null, "target": null }] }
                ]
            }),
            json!({
                "id": "path+util",
                "dependencies": ["registry+pm_dep"],
                "deps": [
                    { "name": "pm_dep", "pkg": "registry+pm_dep", "dep_kinds": [{ "kind": null, "target": null }] }
                ]
            }),
            json!({ "id": "registry+pm_dep", "dependencies": [], "deps": [] }),
        ],
    );
    assert!(apply_cargo_metadata_json(&mut facts_pm, &dir, &meta_pm));
    facts_pm.metadata_verified = true;
    facts_pm.require_metadata = true;
    assert!(
        !facts_pm
            .reachable_dep_linkable_crates
            .get(&normalize_ws_rel_key("a/Cargo.toml"))
            .is_some_and(|s| s.contains("util") || s.contains("pm_dep")),
        "proc-macro crate and its compile-time-only descendants must be excluded from runtime collisions"
    );
    assert!(
        backtrace_file_matches_panic_file(
            "./tests/util.rs",
            "a/tests/util.rs",
            Some("util::checks_a"),
            Some(&dir),
            Some("a"),
            Some(&facts_pm),
        ),
        "proc-macro dependency `util` must NOT block runtime `a/tests/util.rs` attribution"
    );

    // Case 7: Local implementation of an external trait (`impl external::Check for a::Local`)
    // produces `<a::Local as external::Check>::check` at `./src/lib.rs`:
    // - MUST match when `external` does not depend on `a` and `a/src/lib.rs` defines the impl,
    // - MUST reject when `a/src/lib.rs` does NOT define the impl (blanket impl in `external`),
    // - MUST reject when `dep_b` depends back on `a` (`<dep_b::Evil as a::Check>::check`).
    std::fs::create_dir_all(dir.join("a/src")).unwrap();
    std::fs::write(
        dir.join("a/src/lib.rs"),
        "pub struct Local;\nimpl external::Check for Local {\n    fn check(&self) {\n        assert_eq!(1, 2);\n    }\n}\n",
    )
    .unwrap();
    let mut facts_trait = collect_pre_run_cargo_workspace_facts(&dir);
    let meta_trait = serde_json::json!({
        "packages": [
            {
                "id": "path+a",
                "name": "a",
                "manifest_path": dir.join("a").join("Cargo.toml").to_string_lossy(),
                "targets": [
                    { "name": "a", "kind": ["lib"] }
                ]
            },
            {
                "id": "registry+external",
                "name": "external",
                "manifest_path": "/external/external/Cargo.toml",
                "targets": [
                    { "name": "external", "kind": ["lib"] }
                ]
            },
            {
                "id": "path+dep_b",
                "name": "dep_b",
                "manifest_path": "/external/dep_b/Cargo.toml",
                "targets": [
                    { "name": "dep_b", "kind": ["lib"] }
                ]
            }
        ],
        "resolve": {
            "nodes": [
                {
                    "id": "path+a",
                    "dependencies": ["registry+external", "path+dep_b"],
                    "deps": [
                        { "name": "external", "pkg": "registry+external", "dep_kinds": [{ "kind": null, "target": null }] },
                        { "name": "dep_b", "pkg": "path+dep_b", "dep_kinds": [{ "kind": "dev", "target": null }] }
                    ]
                },
                { "id": "registry+external", "dependencies": [], "deps": [] },
                {
                    "id": "path+dep_b",
                    "dependencies": ["path+a"],
                    "deps": [
                        { "name": "a", "pkg": "path+a", "dep_kinds": [{ "kind": null, "target": null }] }
                    ]
                }
            ]
        }
    });
    assert!(apply_cargo_metadata_json(
        &mut facts_trait,
        &dir,
        &meta_trait
    ));
    facts_trait.metadata_verified = true;
    facts_trait.require_metadata = true;
    assert!(
        backtrace_file_matches_panic_file(
            "./src/lib.rs",
            "a/src/lib.rs",
            Some("<a::Local as external::Check>::check"),
            Some(&dir),
            Some("a"),
            Some(&facts_trait),
        ),
        "local impl of external trait `<a::Local as external::Check>::check` MUST match `a/src/lib.rs`"
    );
    // Aliased trait import (`use external::Check as Verify; impl Verify for Local`) MUST also match!
    std::fs::write(
        dir.join("a/src/lib.rs"),
        "use external::Check as Verify;\npub struct Local;\nimpl Verify for Local {\n    fn check(&self) {\n        assert_eq!(1, 2);\n    }\n}\n",
    )
    .unwrap();
    assert!(
        backtrace_file_matches_panic_file(
            "./src/lib.rs",
            "a/src/lib.rs",
            Some("<a::Local as external::Check>::check"),
            Some(&dir),
            Some("a"),
            Some(&facts_trait),
        ),
        "aliased local impl (`use external::Check as Verify; impl Verify for Local`) MUST match `a/src/lib.rs`"
    );
    assert!(
        !backtrace_file_matches_panic_file(
            "./src/lib.rs",
            "a/src/lib.rs",
            Some("<dep_b::Evil as a::Check>::check"),
            Some(&dir),
            Some("a"),
            Some(&facts_trait),
        ),
        "dev-dep cycle impl `<dep_b::Evil as a::Check>::check` MUST be rejected"
    );
    assert!(
        !backtrace_file_matches_panic_file(
            "./src/lib.rs",
            "a/src/lib.rs",
            Some("<a::Other as external::Blanket>::boom"),
            Some(&dir),
            Some("a"),
            Some(&facts_trait),
        ),
        "blanket impl in `external` without matching local `impl` in `a/src/lib.rs` MUST be rejected"
    );

    // Case 8: `.cargo/config.toml` `[build] target = "..."` and `CARGO_BUILD_TARGET` MUST be
    // honored before falling back to the host triple!
    std::fs::create_dir_all(dir.join(".cargo")).unwrap();
    std::fs::write(
        dir.join(".cargo/config.toml"),
        "[build]\ntarget = \"x86_64-unknown-linux-musl\"\n",
    )
    .unwrap();
    let empty_env: IndexMap<String, String> = IndexMap::new();
    assert_eq!(
        read_configured_cargo_build_target(&dir.join("a"), &empty_env, false).as_deref(),
        Some("x86_64-unknown-linux-musl")
    );
    // In container mode, never walk into host parent directories outside the snapshot root.
    assert_eq!(
        read_configured_cargo_build_target(&dir.join("a"), &empty_env, true).as_deref(),
        None
    );
    let mut override_env: IndexMap<String, String> = IndexMap::new();
    override_env.insert(
        "CARGO_BUILD_TARGET".to_string(),
        "aarch64-unknown-linux-musl".to_string(),
    );
    assert_eq!(
        read_configured_cargo_build_target(&dir.join("a"), &override_env, false).as_deref(),
        Some("aarch64-unknown-linux-musl")
    );
    assert_eq!(
        read_cli_config_build_target(
            &[
                "--config".to_string(),
                "build.target=\"x86_64-unknown-linux-gnu\"".to_string(),
            ],
            &dir,
            false,
        )
        .as_deref(),
        Some("x86_64-unknown-linux-gnu")
    );
    // Container-mode `--config <PATH>` security invariants:
    // - accepts bounded workspace-relative regular files inside `cwd`;
    // - rejects absolute host paths (e.g. `/dev/zero` or outside config files);
    // - rejects `..` parent traversal and oversized (>256 KiB) files.
    let nested_ws = dir.join("nested-ws");
    std::fs::create_dir_all(nested_ws.join("ci")).unwrap();
    std::fs::write(
        nested_ws.join("ci/cargo-target.toml"),
        "[build]\ntarget = \"aarch64-unknown-linux-gnu\"\n",
    )
    .unwrap();
    let outside_cfg = dir.join("outside-cargo-config.toml");
    std::fs::write(
        &outside_cfg,
        "[build]\ntarget = \"x86_64-pc-windows-msvc\"\n",
    )
    .unwrap();
    let huge_cfg = nested_ws.join("ci/huge.toml");
    let mut huge_body = String::from("[build]\ntarget = \"aarch64-unknown-linux-gnu\"\n# ");
    huge_body.push_str(&"x".repeat(MAX_CARGO_CONFIG_FILE_BYTES + 128));
    std::fs::write(&huge_cfg, huge_body).unwrap();
    assert_eq!(
        read_cli_config_build_target(
            &["--config".to_string(), "ci/cargo-target.toml".to_string(),],
            &nested_ws,
            true,
        )
        .as_deref(),
        Some("aarch64-unknown-linux-gnu")
    );
    assert_eq!(
        read_cli_config_build_target(
            &[
                "--config".to_string(),
                outside_cfg.to_string_lossy().into_owned(),
            ],
            &nested_ws,
            true,
        ),
        None,
        "container mode MUST reject absolute host --config paths"
    );
    assert_eq!(
        read_cli_config_build_target(
            &["--config".to_string(), "/dev/zero".to_string()],
            &nested_ws,
            true,
        ),
        None,
        "container mode MUST reject special device --config /dev/zero"
    );
    assert_eq!(
        read_cli_config_build_target(
            &[
                "--config".to_string(),
                "../outside-cargo-config.toml".to_string(),
            ],
            &nested_ws,
            true,
        ),
        None,
        "container mode MUST reject parent-dir traversal in --config"
    );
    assert_eq!(
        read_cli_config_build_target(
            &["--config".to_string(), "ci/huge.toml".to_string()],
            &nested_ws,
            true,
        ),
        None,
        "container mode MUST reject oversized --config files"
    );
    assert_eq!(
        read_cli_config_build_target(
            &["--config".to_string(), "ci/huge.toml".to_string()],
            &nested_ws,
            false,
        ),
        None,
        "host mode MUST also bound --config file reads"
    );
    // Legacy `.cargo/config` takes precedence over `.cargo/config.toml` when both exist!
    std::fs::write(
        dir.join(".cargo/config"),
        "[build]\ntarget = \"x86_64-unknown-linux-gnu\"\n",
    )
    .unwrap();
    assert_eq!(
        read_configured_cargo_build_target(&dir.join("a"), &empty_env, false).as_deref(),
        Some("x86_64-unknown-linux-gnu")
    );

    // Case 9: Source package in a directory named `crates/target` (containing `Cargo.toml`)
    // MUST NOT be skipped by the build-output `target/` filter!
    std::fs::create_dir_all(dir.join("crates/target/src")).unwrap();
    std::fs::write(
        dir.join("crates/target/Cargo.toml"),
        "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/target/src/lib.rs"),
        "pub fn candidate() { assert_eq!(1, 2); }\n",
    )
    .unwrap();
    let facts_target_pkg = collect_pre_run_cargo_workspace_facts(&dir);
    assert!(
        facts_target_pkg
            .manifests
            .contains_key(&normalize_ws_rel_key("crates/target/Cargo.toml")),
        "source package in `crates/target` MUST be preserved in pre-run facts"
    );
    assert!(
        backtrace_file_matches_panic_file(
            "./src/lib.rs",
            "crates/target/src/lib.rs",
            Some("probe::candidate"),
            Some(&dir),
            Some("crates/target"),
            Some(&facts_target_pkg),
        ),
        "source package `crates/target` MUST attribute `./src/lib.rs` frames cleanly"
    );
    // Container mode separates disk workspace (host snapshot) from reported container root.
    assert!(
        backtrace_file_matches_panic_file_with_roots(
            "./src/lib.rs",
            "crates/target/src/lib.rs",
            Some("probe::candidate"),
            Some(&dir),
            Some(Path::new(CONTAINER_WORKSPACE)),
            None,
            Some(&facts_target_pkg),
        ),
        "container mode MUST resolve package-relative `./src/lib.rs` using host disk workspace"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shadow_scan_allows_qualified_stdlib_casts_and_scopes_to_package_roots() {
    // Qualified stdlib/core type casts (`expr as std::...`, `ptr as core::...`) MUST NOT
    // trigger false-positive macroShadowed, while `extern crate evil as std;` MUST remain blocked.
    assert!(
        !source_shadows_rust_assertion_macro(
            "fn wrap(x: std::sync::Arc<u32>) -> std::sync::Arc<dyn Send> { x as std::sync::Arc<dyn Send> }\n"
        ),
        "qualified `as std::...` type cast must not trigger false-positive shadow detection"
    );
    assert!(
        !source_shadows_rust_assertion_macro(
            "fn raw(p: *const u8) -> *const core::ffi::c_void { p as core::ffi::c_void }\n"
        ),
        "qualified `as core::...` type cast must not trigger false-positive shadow detection"
    );
    assert!(
        source_shadows_rust_assertion_macro("extern crate evil as std;\n"),
        "`extern crate evil as std;` must remain blocked"
    );
    assert!(
        source_shadows_rust_assertion_macro("extern crate evil as core;\n"),
        "`extern crate evil as core;` must remain blocked"
    );

    // Scoped workspace scan: an unrelated sibling workspace member calling `set_hook`
    // must NOT poison a clean targeted package, while `set_hook` inside the targeted
    // package's own root MUST still be rejected.
    let dir =
        std::env::temp_dir().join(format!("assertledger-shadow-scope-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let solver_dir = dir.join("crates/solver");
    let cli_dir = dir.join("crates/cli");
    std::fs::create_dir_all(solver_dir.join("src")).unwrap();
    std::fs::create_dir_all(cli_dir.join("src")).unwrap();
    std::fs::write(
        solver_dir.join("src/lib.rs"),
        "pub fn ok() -> bool { true }\n",
    )
    .unwrap();
    std::fs::write(
        cli_dir.join("src/main.rs"),
        "fn main() { std::panic::set_hook(Box::new(|_| {})); }\n",
    )
    .unwrap();

    let cand = vec![(
        "crates/solver/tests/reg.rs".to_string(),
        "#[test] fn t() { assert!(true); }\n".to_string(),
    )];
    assert!(
        workspace_shadows_rust_assertion_macro(&dir, &cand),
        "unscoped workspace scan must still catch set_hook across the workspace"
    );
    assert!(
        !workspace_shadows_rust_assertion_macro_in_roots(
            &dir,
            Some(std::slice::from_ref(&solver_dir)),
            &cand,
        ),
        "scoped scan on solver must not be poisoned by unrelated sibling cli crate"
    );
    assert!(
        workspace_shadows_rust_assertion_macro_in_roots(
            &dir,
            Some(&[solver_dir.clone(), cli_dir.clone()]),
            &cand,
        ),
        "scoped scan including a dependency with set_hook must still reject"
    );

    // If the scoped crate uses `#[path = ...]` or `include!(...)` to pull in shared workspace
    // source outside its package directory, the scanner MUST fall back to a full workspace scan.
    std::fs::write(
        solver_dir.join("src/lib.rs"),
        "#[path = \"../../cli/src/main.rs\"] mod shared;\npub fn ok() -> bool { true }\n",
    )
    .unwrap();
    assert!(
        workspace_shadows_rust_assertion_macro_in_roots(
            &dir,
            Some(std::slice::from_ref(&solver_dir)),
            &cand,
        ),
        "scoped crate with #[path = ...] must fall back to full workspace scan and reject"
    );
    std::fs::write(
        solver_dir.join("src/lib.rs"),
        "include!(\"../../cli/src/main.rs\");\npub fn ok() -> bool { true }\n",
    )
    .unwrap();
    assert!(
        workspace_shadows_rust_assertion_macro_in_roots(
            &dir,
            Some(std::slice::from_ref(&solver_dir)),
            &cand,
        ),
        "scoped crate with include!(...) must fall back to full workspace scan and reject"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pub_crate_helpers_skip_rust_raw_string_and_summarize_output_lines() {
    assert_eq!(skip_rust_raw_string(br##"r#"hello"#"##, 0), Some(10));
    assert_eq!(skip_rust_raw_string(br###"br##"a"#b"##"###, 0), Some(12));
    assert_eq!(skip_rust_raw_string(br#"cr"ok""#, 0), Some(6));
    assert_eq!(skip_rust_raw_string(b"r#ident", 0), None);
    assert_eq!(skip_rust_raw_string(b"r", 10), None);

    assert_eq!(summarize_output_lines("   \n\t\n ", 4, 240), "");
    assert_eq!(
        summarize_output_lines("  first \n\n  second  \n third \n fourth ", 2, 240),
        "first | second"
    );
    assert_eq!(summarize_output_lines("abcdef", 4, 4), "abcd...");
    assert_eq!(summarize_output_lines("ééééé", 4, 3), "ééé...");
}
