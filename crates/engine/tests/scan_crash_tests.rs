//! Real-world crash-test suite for `assertledger_engine::scan` (`inspect_repository_universal` &
//! `walk_files_resilient`).
//!
//! Covers `.venv`, `target/`, nested `.gitignore`, non-Git folders with `.gitignore`,
//! `.assertledgerignore`, symlinks (Unix & Windows), `PermissionDenied` subtrees, large binary
//! files, and multi-language ecosystems (Python, Rust, Go, TypeScript/Vitest, .NET).

#![forbid(unsafe_code)]
#![expect(
    clippy::expect_used,
    reason = "Integration test TempRepo fixture helper"
)]

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use assertledger_engine::scan::{
    RepositoryScanOptions, inspect_repository_universal, walk_files_resilient,
};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempRepo {
    path: PathBuf,
}

impl TempRepo {
    fn new(label: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "assertledger-scan-crash-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir temp repo");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn crash_test_python_repo_with_venv_gitignore_and_large_binary() {
    let repo = TempRepo::new("python-venv-binary");
    fs::write(repo.path().join(".gitignore"), "ignored_cache/\n*.bin\n").expect("gitignore");
    fs::write(
        repo.path().join("pyproject.toml"),
        "[project]\nname = \"bot\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .expect("pyproject");
    fs::write(repo.path().join("uv.lock"), "version = 1\n").expect("uv.lock");
    fs::create_dir_all(repo.path().join("src")).expect("src");
    fs::write(repo.path().join("src/bot.py"), "def fight(): return 42\n").expect("bot.py");
    fs::create_dir_all(repo.path().join("tests")).expect("tests");
    fs::write(
        repo.path().join("tests/test_bot.py"),
        "import pytest\ndef test_fight(): assert 42 == 42\n",
    )
    .expect("test_bot.py");

    // Noisy .venv + ignored cache + 2 MiB binary file
    fs::create_dir_all(repo.path().join(".venv/Scripts")).expect(".venv");
    fs::write(
        repo.path().join(".venv/Scripts/fake.py"),
        "print('noise')\n",
    )
    .expect("venv file");
    fs::create_dir_all(repo.path().join("ignored_cache/deep")).expect("ignored_cache");
    fs::write(
        repo.path().join("ignored_cache/deep/secret.py"),
        "import unittest\n",
    )
    .expect("ignored file");
    let big_bin = vec![0u8; 2 * 1024 * 1024];
    fs::write(repo.path().join("assets_model.dat"), &big_bin).expect("binary");

    // Works EVEN WITHOUT `.git/` (`require_git(false)`)!
    let report =
        inspect_repository_universal(repo.path(), &RepositoryScanOptions::default()).expect("scan");
    assert!(!report.has_git);
    assert!(report.has_gitignore);
    assert!(
        report
            .detected_test_frameworks
            .iter()
            .any(|f| f == "pytest"),
        "must detect pytest: {:?}",
        report.detected_test_frameworks
    );
    assert!(
        !report
            .detected_test_frameworks
            .iter()
            .any(|f| f == "unittest"),
        "must NOT inspect files inside .gitignore-excluded dir: {:?}",
        report.detected_test_frameworks
    );
    assert!(
        report.detected_package_managers.iter().any(|m| m == "uv"),
        "must detect uv: {:?}",
        report.detected_package_managers
    );
    assert!(
        !report.files.iter().any(|f| f.starts_with(".venv/")),
        ".venv must be pruned: {:?}",
        report.files
    );
    assert!(
        !report.files.iter().any(|f| f.starts_with("ignored_cache/")),
        ".gitignore directory must be skipped: {:?}",
        report.files
    );
    assert_eq!(report.source_file_count, 1);
    assert_eq!(report.test_file_count, 1);
    assert_eq!(
        report.languages.first().map(|l| l.name.as_str()),
        Some("Python")
    );
    assert!(
        report.skipped_noisy_dirs.iter().any(|d| d == ".venv"),
        "should disclose pruned noisy dir .venv: {:?}",
        report.skipped_noisy_dirs
    );

    // Doctor resilient walk also succeeds cleanly
    let doc = walk_files_resilient(repo.path(), &HashSet::new()).expect("doctor walk");
    assert!(!doc.files.iter().any(|f| f.starts_with(".venv/")));
    assert!(!doc.files.iter().any(|f| f.starts_with("ignored_cache/")));
}

#[test]
fn crash_test_respects_nested_gitignore_and_assertledgerignore() {
    let repo = TempRepo::new("nested-ignore");
    fs::write(repo.path().join(".assertledgerignore"), "scratch_data/\n").expect("al ignore");
    fs::create_dir_all(repo.path().join("scratch_data")).expect("scratch");
    fs::write(repo.path().join("scratch_data/dump.py"), "x = 1\n").expect("dump");

    fs::create_dir_all(repo.path().join("sub/generated")).expect("sub");
    fs::write(repo.path().join("sub/.gitignore"), "generated/\n").expect("nested gitignore");
    fs::write(repo.path().join("sub/app.go"), "package main\n").expect("app.go");
    fs::write(repo.path().join("sub/generated/gen.go"), "package gen\n").expect("gen.go");
    fs::write(repo.path().join("go.mod"), "module example.com/demo\n").expect("go.mod");
    fs::write(
        repo.path().join("sub/app_test.go"),
        "package main\nimport \"testing\"\nfunc TestX(t *testing.T) {}\n",
    )
    .expect("app_test.go");

    let report =
        inspect_repository_universal(repo.path(), &RepositoryScanOptions::default()).expect("scan");
    assert!(
        !report.files.iter().any(|f| f.starts_with("scratch_data/")),
        ".assertledgerignore must be honored: {:?}",
        report.files
    );
    assert!(
        !report.files.iter().any(|f| f.starts_with("sub/generated/")),
        "nested .gitignore must be honored: {:?}",
        report.files
    );
    assert!(
        report
            .detected_test_frameworks
            .contains(&"go test".to_string())
    );
    assert_eq!(report.source_file_count, 1);
    assert_eq!(report.test_file_count, 1);
}

#[test]
fn crash_test_multi_language_rust_vitest_and_dotnet_detection() {
    // Rust with inline #[cfg(test)] and noisy target/
    let rust_repo = TempRepo::new("rust-inline-tests");
    fs::write(
        rust_repo.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .expect("cargo.toml");
    fs::create_dir_all(rust_repo.path().join("src")).expect("src");
    fs::write(
        rust_repo.path().join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod tests { #[test] fn ok() {} }\n",
    )
    .expect("lib.rs");
    fs::create_dir_all(rust_repo.path().join("target/debug")).expect("target");
    fs::write(rust_repo.path().join("target/debug/junk.rs"), "fn j() {}\n").expect("junk");

    let rust_rep =
        inspect_repository_universal(rust_repo.path(), &RepositoryScanOptions::default())
            .expect("rust scan");
    assert!(
        rust_rep
            .detected_test_frameworks
            .contains(&"cargo test".to_string())
    );
    assert!(rust_rep.test_file_count >= 1);
    assert!(!rust_rep.files.iter().any(|f| f.starts_with("target/")));

    // TypeScript + Vitest + .csproj xUnit polyglot
    let poly = TempRepo::new("polyglot-vitest-dotnet");
    fs::write(
        poly.path().join("package.json"),
        r#"{"name":"web","devDependencies":{"vitest":"^3.0.0"}}"#,
    )
    .expect("pkg");
    fs::write(
        poly.path().join("Service.Tests.csproj"),
        "<Project><ItemGroup><PackageReference Include=\"xunit\" /></ItemGroup></Project>",
    )
    .expect("csproj");
    fs::create_dir_all(poly.path().join("src")).expect("src");
    fs::write(
        poly.path().join("src/app.test.ts"),
        "import { test } from 'vitest';\n",
    )
    .expect("app.test.ts");

    let poly_rep = inspect_repository_universal(poly.path(), &RepositoryScanOptions::default())
        .expect("poly scan");
    assert!(
        poly_rep
            .detected_test_frameworks
            .contains(&"vitest".to_string())
    );
    assert!(
        poly_rep
            .detected_test_frameworks
            .contains(&"xunit".to_string())
    );
}

#[test]
fn crash_test_symlinks_are_isolated_and_reported_without_crashing() {
    let repo = TempRepo::new("symlinks-isolated");
    fs::write(repo.path().join("package.json"), r#"{"name":"sym"}"#).expect("pkg");
    fs::create_dir_all(repo.path().join("src")).expect("src");
    fs::write(repo.path().join("src/index.js"), "export const x = 1;\n").expect("index.js");

    let target = repo.path().join("src/index.js");
    let link = repo.path().join("src/alias.js");
    #[cfg(unix)]
    let created_link = std::os::unix::fs::symlink(&target, &link).is_ok();
    #[cfg(windows)]
    let created_link = std::os::windows::fs::symlink_file(&target, &link).is_ok();

    let report =
        inspect_repository_universal(repo.path(), &RepositoryScanOptions::default()).expect("scan");
    assert!(report.files.contains(&"src/index.js".to_string()));
    if created_link {
        assert!(
            report
                .skipped_symlinks
                .contains(&"src/alias.js".to_string()),
            "symlink must be isolated with exact relative path: {:?}",
            report.skipped_symlinks
        );
        assert!(
            !report.files.contains(&"src/alias.js".to_string()),
            "symlink must not be treated as a normal file"
        );
    }
}

#[test]
fn crash_test_explicit_file_excludes_and_custom_named_test_js() {
    let repo = TempRepo::new("excludes-and-test-js");
    fs::write(repo.path().join("package.json"), r#"{"name":"custom"}"#).expect("pkg");
    fs::write(
        repo.path().join("test.js"),
        "import test from 'node:test';\ntest('ok', () => {});\n",
    )
    .expect("test.js");
    fs::write(
        repo.path().join("legacy_jest.js"),
        "import { test } from '@jest/globals';\n",
    )
    .expect("legacy_jest.js");

    let mut excludes = HashSet::new();
    excludes.insert("legacy_jest.js".to_string());
    let doc = walk_files_resilient(repo.path(), &excludes).expect("doctor walk");
    assert!(
        !doc.files.contains(&"legacy_jest.js".to_string()),
        "explicit file exclude must omit regular files too: {:?}",
        doc.files
    );

    let opts = RepositoryScanOptions {
        extra_excludes: vec!["legacy_jest.js".to_string()],
        ..RepositoryScanOptions::default()
    };
    let report = inspect_repository_universal(repo.path(), &opts).expect("scan");
    assert!(
        report
            .detected_test_frameworks
            .contains(&"node:test".to_string()),
        "root-level test.js importing node:test must be detected: {:?}",
        report.detected_test_frameworks
    );
    assert!(
        !report
            .detected_test_frameworks
            .contains(&"jest".to_string()),
        "excluded legacy_jest.js must not contribute jest: {:?}",
        report.detected_test_frameworks
    );
}

#[cfg(unix)]
#[test]
fn crash_test_permission_denied_dir_is_isolated_without_aborting_scan() {
    use std::os::unix::fs::PermissionsExt;

    let repo = TempRepo::new("perm-denied");
    fs::create_dir_all(repo.path().join("src")).expect("src");
    fs::write(repo.path().join("src/ok.py"), "x = 1\n").expect("ok.py");
    let locked = repo.path().join("locked_dir");
    fs::create_dir_all(&locked).expect("locked");
    fs::write(locked.join("hidden.py"), "y = 2\n").expect("hidden");

    let mut perms = fs::metadata(&locked).expect("meta").permissions();
    perms.set_mode(0o000);
    fs::set_permissions(&locked, perms).expect("chmod 000");

    let report = inspect_repository_universal(repo.path(), &RepositoryScanOptions::default());

    // Always restore permissions before assertions so Drop cleans up cleanly.
    let mut restore = fs::metadata(&locked).expect("meta").permissions();
    restore.set_mode(0o755);
    let _ = fs::set_permissions(&locked, restore);

    let report = report.expect("scan must succeed despite locked_dir");
    assert!(report.files.contains(&"src/ok.py".to_string()));
    // Note: when running as root in some containers, chmod 000 may still be readable; only assert
    // unreadable_paths when hidden.py was not read.
    if !report.files.contains(&"locked_dir/hidden.py".to_string()) {
        assert!(
            report
                .unreadable_paths
                .iter()
                .any(|u| u.path == "locked_dir" && u.reason == "PERMISSION_DENIED"),
            "locked_dir must be reported as PERMISSION_DENIED: {:?}",
            report.unreadable_paths
        );
    }
}
