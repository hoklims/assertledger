#![forbid(unsafe_code)]

use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct Repo(PathBuf);

impl Repo {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "assertledger-multi-worktree-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        let repo = Self(path);
        repo.git(&["init", "-q"]);
        repo
    }

    fn write(&self, path: &str, content: &str) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.0)
            .args(args)
            .env("GIT_AUTHOR_NAME", "AssertLedger Test")
            .env("GIT_AUTHOR_EMAIL", "test@assertledger.local")
            .env("GIT_COMMITTER_NAME", "AssertLedger Test")
            .env("GIT_COMMITTER_EMAIL", "test@assertledger.local")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }

    fn commit(&self) {
        self.git(&["add", "-A"]);
        self.git(&["-c", "commit.gpgsign=false", "commit", "-qm", "fixture"]);
    }

    fn check(&self, tests: &[&str], rest: &[&str]) -> Output {
        let mut args = vec![
            "check",
            ".",
            "--neutral",
            "HEAD",
            "--neutral-reason",
            "fixed control",
        ];
        for test in tests {
            args.extend(["--test", test]);
        }
        args.extend_from_slice(rest);
        cli(&self.0, &args)
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cli(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_assertledger"))
        .current_dir(root)
        .args(args)
        .env_remove("ASSERTLEDGER_CONTAINER_IMAGE")
        .env_remove("ASSERTLEDGER_CONTAINER_RUNTIME")
        .env_remove("ASSERTLEDGER_LANG")
        .env_remove("LC_ALL")
        .env_remove("LANG")
        .output()
        .unwrap()
}

fn output_json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"))
}

const JS_TESTS: [&str; 2] = ["tests/first.test.js", "tests/second.test.js"];

fn js_repo() -> Repo {
    let repo = Repo::new();
    repo.write(
        "calc.cjs",
        "exports.first = () => 1; exports.second = () => 0;\n",
    );
    repo.write(
        "tests/base.test.js",
        "const {test} = require('node:test'); test('base', () => {});\n",
    );
    for path in JS_TESTS {
        repo.write(
            path,
            "const {test} = require('node:test'); test('old', () => {});\n",
        );
    }
    repo.write(
        "assertledger.config.json",
        &json!({"adapter": {
            "kind": "node-test", "baseTestFiles": [
                "tests/base.test.js", JS_TESTS[0], JS_TESTS[1]
            ]
        }})
        .to_string(),
    );
    repo.commit();
    repo.write(
        "calc.cjs",
        "exports.first = () => 1; exports.second = () => 2;\n",
    );
    for (path, name, expected) in [(JS_TESTS[0], "first", 1), (JS_TESTS[1], "second", 2)] {
        repo.write(path, &format!(
            "const {{test}} = require('node:test'); const assert = require('node:assert/strict'); const calc = require('../calc.cjs'); test('{name}', () => assert.equal(calc.{name}(), {expected}));\n"
        ));
    }
    repo.commit();
    repo
}

#[test]
fn multiple_tests_dry_run_excludes_all_candidates_and_renders_all_formats() {
    let repo = js_repo();
    let out = repo.check(&JS_TESTS, &["--dry-run", "--json"]);
    assert!(out.status.success(), "multi-test dry run: {out:?}");
    let plan = output_json(&out);
    assert_eq!(plan["test"], JS_TESTS[0]);
    assert_eq!(plan["tests"], json!(JS_TESTS));
    assert_eq!(plan["baseTests"], json!(["tests/base.test.js"]));
    for flags in [
        vec!["--dry-run"],
        vec!["--dry-run", "--brief", "--lang", "en"],
        vec!["--dry-run", "--brief", "--lang", "fr"],
    ] {
        let out = repo.check(&JS_TESTS, &flags);
        assert!(out.status.success(), "{out:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        for test in JS_TESTS {
            assert!(text.contains(test), "missing {test}: {text}");
        }
    }
    repo.write(JS_TESTS[1], "import { test } from 'bun:test';\n");
    let out = repo.check(&JS_TESTS, &["--dry-run", "--json"]);
    assert!(
        out.status.success(),
        "dirty checkout changed committed adapters: {out:?}"
    );
    assert_eq!(output_json(&out)["adapter"], "node-test");
    let no_config = js_repo();
    fs::remove_file(no_config.0.join("assertledger.config.json")).unwrap();
    no_config.write(JS_TESTS[0], "import { test } from 'bun:test';\n");
    let out = no_config.check(&JS_TESTS, &["--dry-run", "--json"]);
    assert!(
        out.status.success(),
        "dirty first candidate changed base discovery: {out:?}"
    );
    let plan = output_json(&out);
    assert_eq!(plan["adapter"], "node-test");
    assert_eq!(plan["baseTests"], json!(["tests/base.test.js"]));
}

#[test]
fn multiple_tests_validate_paths_duplicates_adapter_and_baseline_overlap() {
    let repo = js_repo();
    repo.write("tests/bun.test.js", "import { test } from 'bun:test';\n");
    repo.write("tests/vitest.test.js", "import { test } from 'vitest';\n");
    repo.commit();
    for (tests, expected) in [
        (
            vec![JS_TESTS[0], "tests\\FIRST.test.js"],
            "GIT_REGRESSION_TESTS_INVALID",
        ),
        (
            vec![JS_TESTS[0], "tests/second.rs"],
            "GIT_REGRESSION_TEST_ADAPTER_MISMATCH",
        ),
        (
            vec![JS_TESTS[0], "tests/bun.test.js"],
            "GIT_REGRESSION_TEST_ADAPTER_MISMATCH",
        ),
        (
            vec![JS_TESTS[0], "tests/vitest.test.js"],
            "GIT_REGRESSION_TEST_ADAPTER_MISMATCH",
        ),
        (
            vec![JS_TESTS[0], "tests/second.txt"],
            "GIT_REGRESSION_TEST_TYPE_UNSUPPORTED",
        ),
        (vec![JS_TESTS[0], "../outside.js"], "Path"),
        (vec![JS_TESTS[0], "/absolute.js"], "Absolute paths"),
    ] {
        let out = repo.check(
            &tests,
            &["--dry-run", "--json", "--base-test", "tests/base.test.js"],
        );
        assert!(!out.status.success(), "accepted invalid tests: {tests:?}");
        let reason = output_json(&out)["reasonCode"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(reason.contains(expected), "{tests:?}: {reason}");
    }
    let out = repo.check(
        &JS_TESTS,
        &[
            "--dry-run",
            "--json",
            "--base-test",
            "tests\\SECOND.test.js",
        ],
    );
    assert!(!out.status.success());
    assert_eq!(
        output_json(&out)["reasonCode"],
        "GIT_REGRESSION_BASE_TESTS_INVALID"
    );
}

#[test]
fn multiple_tests_reject_adapter_mismatch_with_base_tests() {
    let repo = js_repo();
    repo.write("tests/vitest.test.js", "import { test } from 'vitest';\n");
    repo.write("tests/bun.test.js", "import { test } from 'bun:test';\n");
    repo.commit();
    for tests in [JS_TESTS.to_vec(), vec![JS_TESTS[0]]] {
        for base in ["tests/vitest.test.js", "tests/bun.test.js"] {
            for mode in ["--dry-run", "--allow-unsafe-execution"] {
                let out = repo.check(&tests, &[mode, "--json", "--base-test", base]);
                assert!(!out.status.success(), "accepted mixed adapters: {out:?}");
                assert_eq!(
                    output_json(&out)["reasonCode"],
                    "GIT_REGRESSION_TEST_ADAPTER_MISMATCH",
                    "{out:?}"
                );
                assert!(!repo.0.join(".assertledger/check-evidence").exists());
            }
        }
    }
    repo.write(
        "assertledger.config.json",
        r#"{"adapter":{"kind":"vitest"}}"#,
    );
    let out = repo.check(
        &JS_TESTS[..1],
        &["--dry-run", "--json", "--base-test", "tests/vitest.test.js"],
    );
    assert!(
        !out.status.success(),
        "configuration masked Node imports: {out:?}"
    );
    assert_eq!(
        output_json(&out)["reasonCode"],
        "GIT_REGRESSION_TEST_ADAPTER_MISMATCH"
    );
    repo.write(
        "tests/vitest.test.js",
        "const {test} = require('node:test'); test('local edit', () => {});\n",
    );
    let out = repo.check(
        &JS_TESTS[..1],
        &["--dry-run", "--json", "--base-test", "tests/vitest.test.js"],
    );
    assert!(
        !out.status.success(),
        "dirty baseline masked committed adapters: {out:?}"
    );
    assert_eq!(
        output_json(&out)["reasonCode"],
        "GIT_REGRESSION_TEST_ADAPTER_MISMATCH"
    );
    let runtime_repo = js_repo();
    runtime_repo.write("tests/base.test.js", "import { test } from 'vitest';\n");
    runtime_repo.write(
        "calc.cjs",
        "exports.first = () => 1; exports.second = () => 0;\n",
    );
    runtime_repo.commit();
    runtime_repo.write(
        "calc.cjs",
        "exports.first = () => 1; exports.second = () => 2;\n",
    );
    runtime_repo.commit();
    let options = engine_rs::git_regression::GitRegressionOptions {
        repository: runtime_repo.0.to_string_lossy().into_owned(),
        before: "HEAD~1".to_string(),
        after: Some("HEAD".to_string()),
        neutral: "HEAD".to_string(),
        neutral_reason: "fixed control".to_string(),
        test: JS_TESTS[0].to_string(),
        base_tests: vec!["tests/base.test.js".to_string()],
        out: ".assertledger/runtime-evidence".to_string(),
        allow_unsafe_execution: true,
        container: None,
    };
    let result = tokio::runtime::Runtime::new().unwrap().block_on(
        engine_runtime_rs::git_regression::qualify_git_regression(&options),
    );
    assert_eq!(result.unwrap_err(), "GIT_REGRESSION_TEST_ADAPTER_MISMATCH");
    assert!(
        !runtime_repo
            .0
            .join(".assertledger/runtime-evidence")
            .exists()
    );
}

#[test]
fn multiple_changed_tests_remain_ambiguous_without_explicit_selection() {
    let repo = js_repo();
    let out = repo.check(&[], &["--dry-run", "--json"]);
    assert!(!out.status.success());
    let result = output_json(&out);
    assert!(
        result["reasonCode"]
            .as_str()
            .unwrap()
            .starts_with("GIT_REGRESSION_TEST_AMBIGUOUS")
    );
    assert!(
        result["nextAction"]
            .as_str()
            .unwrap()
            .contains("one or more")
    );
}

fn assert_campaign(repo: &Repo, tests: &[&str], expected_roots: &[&str]) {
    let out = repo.check(
        tests,
        &[
            "--allow-unsafe-execution",
            "--json",
            "--timeout-ms",
            "120000",
            "--base-test",
            "tests/base.rs",
        ],
    );
    assert!(out.status.success(), "multi-test campaign: {out:?}");
    let manifest = output_json(&out);
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_observations(&manifest);
    let request: Value = serde_json::from_slice(
        &fs::read(
            repo.0
                .join(".assertledger/check-evidence/executed-request.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(request["candidateRoots"], json!(expected_roots));
    let summary =
        fs::read_to_string(repo.0.join(".assertledger/check-evidence/summary.md")).unwrap();
    for path in expected_roots {
        assert!(summary.contains(path), "summary missing {path}: {summary}");
    }
    let replay = cli(
        &repo.0,
        &[
            "replay",
            ".assertledger/check-evidence/manifest.json",
            "--json",
        ],
    );
    assert!(replay.status.success(), "{replay:?}");
    assert_eq!(output_json(&replay)["valid"], true);
}

fn assert_observations(manifest: &Value) {
    let observations = manifest["observations"].as_array().unwrap();
    for world in ["fixed", "known-bug", "neutral"] {
        for candidate in [false, true] {
            let obs: Vec<_> = observations
                .iter()
                .filter(|o| o["worldId"] == world && !o["candidateId"].is_null() == candidate)
                .collect();
            assert_eq!(
                obs.len(),
                2,
                "{world} candidate={candidate}: {observations:?}"
            );
            for o in obs {
                assert_eq!(
                    o["outcome"],
                    if candidate && world == "known-bug" {
                        "ASSERTION_FAILURE"
                    } else {
                        "PASS"
                    }
                );
                if candidate && world != "known-bug" {
                    assert!(o["candidateTestsDiscovered"].as_u64().unwrap() >= 2, "{o}");
                }
            }
        }
    }
}

#[test]
fn multiple_tests_execute_both_node_files_in_three_worlds() {
    let repo = js_repo();
    let out = repo.check(&JS_TESTS, &["--allow-unsafe-execution", "--json"]);
    assert!(out.status.success(), "multi-test campaign: {out:?}");
    let manifest = output_json(&out);
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_observations(&manifest);
    assert!(
        fs::read_to_string(repo.0.join(".assertledger/check-evidence/summary.md"))
            .unwrap()
            .contains(JS_TESTS[1])
    );
}

fn rust_repo(inline: bool) -> (Repo, Vec<&'static str>, Vec<&'static str>) {
    let repo = Repo::new();
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"multi_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/lib.rs", "pub mod first; pub mod second;\n");
    repo.write(
        "tests/base.rs",
        "#[test] fn baseline() { assert_eq!(2 + 2, 4); }\n",
    );
    repo.write("src/first.rs", "pub fn value() -> i32 { 1 }\n");
    repo.write("src/second.rs", "pub fn value() -> i32 { 0 }\n");
    if !inline {
        repo.write("tests/first.rs", "#[test] fn old_first() {}\n");
        repo.write("tests/second.rs", "#[test] fn old_second() {}\n");
    }
    repo.commit();
    repo.write("src/second.rs", "pub fn value() -> i32 { 2 }\n");
    let (tests, roots) = if inline {
        for (path, expected) in [("src/first.rs", 1), ("src/second.rs", 2)] {
            repo.write(path, &format!("pub fn value() -> i32 {{ {expected} }}\n#[cfg(test)] mod tests {{ #[test] fn regression() {{ assert_eq!(super::value(), {expected}); }} }}\n"));
        }
        (
            vec!["src/first.rs", "src/second.rs"],
            vec![
                "src/__assertledger_inline_cand_first.rs",
                "src/__assertledger_inline_cand_second.rs",
            ],
        )
    } else {
        for (name, expected) in [("first", 1), ("second", 2)] {
            repo.write(&format!("tests/{name}.rs"), &format!("#[test] fn regression_{name}() {{ assert_eq!(multi_fixture::{name}::value(), {expected}); }}\n"));
        }
        (
            vec!["tests/first.rs", "tests/second.rs"],
            vec!["tests/first.rs", "tests/second.rs"],
        )
    };
    repo.commit();
    (repo, tests, roots)
}

#[test]
fn multiple_tests_execute_both_rust_integration_files_in_three_worlds() {
    let (repo, tests, roots) = rust_repo(false);
    assert_campaign(&repo, &tests, &roots);
}

#[test]
fn multiple_tests_execute_both_rust_inline_modules_in_three_worlds() {
    let (repo, tests, roots) = rust_repo(true);
    assert_campaign(&repo, &tests, &roots);
}

#[test]
fn multiple_tests_reject_unexecuted_rust_files_instead_of_masking_them() {
    for (path, source) in [
        (
            "tests/common.rs",
            "#[test] fn unassigned() { assert!(false); }\n",
        ),
        ("tests/common.rs", "pub fn helper() {}\n"),
        ("src/helper.rs", "pub fn helper() {}\n"),
        (
            "tests/first.rs",
            "#[cfg(any())]\n#[test] fn disabled() { assert!(false); }\n",
        ),
        (
            "tests/first.rs",
            "#[test]\n#[ignore]\nfn ignored() { assert!(false); }\n",
        ),
    ] {
        let (repo, _, _) = rust_repo(false);
        repo.write(path, source);
        repo.commit();
        let out = repo.check(
            &["tests/second.rs", path],
            &[
                "--before",
                "HEAD~2",
                "--base-test",
                "tests/base.rs",
                "--allow-unsafe-execution",
                "--json",
                "--timeout-ms",
                "120000",
            ],
        );
        assert!(!out.status.success(), "masked {path}: {out:?}");
        assert_eq!(
            output_json(&out)["reasonCode"],
            "CARGO_CANDIDATE_TESTS_NOT_DISCOVERED",
            "{path}: {out:?}"
        );
        assert!(
            !repo
                .0
                .join(".assertledger/check-evidence/manifest.json")
                .exists()
        );
    }
}

#[test]
fn multiple_tests_execute_inline_lib_and_main_without_path_collision() {
    let repo = Repo::new();
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"multi_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/lib.rs", "pub fn value() -> i32 { 0 }\n");
    repo.write("src/main.rs", "fn value() -> i32 { 0 }\nfn main() {}\n");
    repo.write("tests/base.rs", "#[test] fn baseline() {}\n");
    repo.commit();
    for (path, main) in [("src/lib.rs", ""), ("src/main.rs", "fn main() {}\n")] {
        repo.write(path, &format!("pub fn value() -> i32 {{ 2 }}\n{main}#[cfg(test)] mod tests {{ #[test] fn regression() {{ assert_eq!(super::value(), 2); }} }}\n"));
    }
    repo.commit();
    assert_campaign(
        &repo,
        &["src/lib.rs", "src/main.rs"],
        &[
            "src/__assertledger_inline_cand.rs",
            "src/__assertledger_inline_cand__file_1.rs",
        ],
    );
}

#[test]
fn multiple_tests_allow_selected_topology_changes_but_refuse_other_changes() {
    let repo = js_repo();
    repo.git(&["rm", JS_TESTS[0], JS_TESTS[1]]);
    repo.commit();
    repo.write(
        JS_TESTS[0],
        "const {test} = require('node:test'); test('one', () => {});\n",
    );
    repo.write(JS_TESTS[1], "const {test} = require('node:test'); const assert = require('node:assert/strict'); test('two', () => assert.equal(require('../calc.cjs').second(), 2));\n");
    repo.write(
        "calc.cjs",
        "exports.first = () => 1; exports.second = () => 2;\n",
    );
    repo.commit();
    let out = repo.check(&JS_TESTS, &["--allow-unsafe-execution", "--json"]);
    assert_ne!(
        output_json(&out)["reasonCode"],
        "GIT_UNSUPPORTED_TOPOLOGY_DRIFT",
        "{out:?}"
    );
    assert!(output_json(&out).get("decision").is_some(), "{out:?}");
    repo.write("unselected.txt", "unexpected topology change");
    repo.commit();
    let out = repo.check(
        &JS_TESTS,
        &["--allow-unsafe-execution", "--json", "--overwrite"],
    );
    assert!(!out.status.success());
    assert_eq!(
        output_json(&out)["reasonCode"],
        "GIT_UNSUPPORTED_TOPOLOGY_DRIFT"
    );
}

#[test]
fn worktree_missing_proof_blocks_with_shared_hook_and_head_guidance_fr() {
    assert_worktree_missing("fr", "partage", "preuve");
}

#[test]
fn worktree_missing_proof_blocks_with_shared_hook_and_head_guidance_en() {
    assert_worktree_missing("en", "shares", "proof");
}

fn assert_worktree_missing(lang: &str, shared: &str, proof: &str) {
    let repo = Repo::new();
    repo.write("tracked.txt", "fixture");
    repo.commit();
    repo.git(&["worktree", "add", "-q", "--detach", "child", "HEAD"]);
    let out = cli(
        &repo.0.join("child"),
        &["hook", "git", "--strict", "--lang", lang],
    );
    assert_eq!(out.status.code(), Some(1));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for required in [
        "worktree",
        "pre-push",
        "HEAD",
        shared,
        proof,
        "assertledger status",
    ] {
        assert!(text.contains(required), "missing {required}: {text}");
    }
    assert!(!text.contains("--allow-unsafe-execution"));
    assert!(!text.contains("--no-verify"));
}

#[test]
fn standard_repo_missing_proof_message_is_unchanged_in_both_languages() {
    let repo = Repo::new();
    for (lang, expected) in [
        (
            "fr",
            "[INFO] Aucune preuve AssertLedger trouvee dans ce depot.\nAction : lancez 'assertledger status' ou '/assertledger start' (ou 'assertledger check').",
        ),
        (
            "en",
            "[INFO] No AssertLedger proof found in this repository.\nNext: run 'assertledger status' or '/assertledger start' (or 'assertledger check').",
        ),
    ] {
        let out = cli(&repo.0, &["hook", "git", "--strict", "--lang", lang]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expected);
    }
}

#[test]
fn multiple_tests_reject_empty_js_candidate_file_instead_of_masking_it() {
    let repo = Repo::new();
    repo.write(
        "package.json",
        r#"{"name":"js-empty-cand","version":"1.0.0"}"#,
    );
    repo.write("calc.cjs", "exports.add = (a, b) => a - b;\n");
    repo.write(
        "tests/base.test.cjs",
        "const {test} = require('node:test'); const assert = require('node:assert/strict'); test('base', () => assert.equal(1, 1));\n",
    );
    repo.commit();
    repo.write("calc.cjs", "exports.add = (a, b) => a + b;\n");
    repo.write(
        "tests/real.test.cjs",
        "const {test} = require('node:test'); const assert = require('node:assert/strict'); const {add} = require('../calc.cjs'); test('real', () => assert.equal(add(2, 3), 5));\n",
    );
    repo.write(
        "tests/empty.test.cjs",
        "const {test} = require('node:test'); void test;\n",
    );
    repo.commit();
    let out = repo.check(
        &["tests/real.test.cjs", "tests/empty.test.cjs"],
        &["--allow-unsafe-execution", "--json"],
    );
    assert!(
        !out.status.success(),
        "empty JS candidate must not verify: {out:?}"
    );
    let json = output_json(&out);
    assert_ne!(json["decision"]["status"], "VERIFIED", "{json}");
}

#[test]
fn vitest_globals_baseline_remains_compatible_with_explicit_vitest_import() {
    let repo = Repo::new();
    repo.write(
        "package.json",
        r#"{"name":"vitest-globals","version":"1.0.0"}"#,
    );
    repo.write(
        "src/calc.ts",
        "export const add = (a: number, b: number) => a - b;\n",
    );
    repo.write(
        "tests/base.test.ts",
        "test('base uses vitest globals', () => { expect(1 + 1).toBe(2); });\n",
    );
    repo.commit();
    repo.write(
        "src/calc.ts",
        "export const add = (a: number, b: number) => a + b;\n",
    );
    repo.write(
        "tests/reg.test.ts",
        "import { expect, test } from 'vitest';\nimport { add } from '../src/calc';\ntest('reg', () => { expect(add(2, 3)).toBe(5); });\n",
    );
    repo.commit();
    let out = repo.check(
        &["tests/reg.test.ts"],
        &["--base-test", "tests/base.test.ts", "--dry-run", "--json"],
    );
    assert!(
        out.status.success(),
        "globals base + vitest test must be compatible: {out:?}"
    );
    let json = output_json(&out);
    assert_eq!(json["adapter"], "vitest", "{json}");
}

#[test]
fn inline_rust_mutually_exclusive_cfg_modules_still_verify() {
    let repo = Repo::new();
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"inline_cfg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write("src/lib.rs", "pub fn val() -> i32 { 0 }\n");
    repo.write(
        "tests/base.rs",
        "#[test]\nfn base_passes() { assert_eq!(1 + 1, 2); }\n",
    );
    repo.commit();
    repo.write(
        "src/lib.rs",
        concat!(
            "pub fn val() -> i32 { 42 }\n",
            "#[cfg(unix)]\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn platform_val() { assert_eq!(super::val(), 42); }\n}\n",
            "#[cfg(not(unix))]\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn platform_val() { assert_eq!(super::val(), 42); }\n}\n",
        ),
    );
    repo.commit();
    let out = repo.check(&["src/lib.rs"], &["--allow-unsafe-execution", "--json"]);
    assert!(
        out.status.success(),
        "mutually exclusive #[cfg] inline modules must verify: {out:?}"
    );
    let json = output_json(&out);
    assert_eq!(json["decision"]["status"], "VERIFIED", "{json}");
}
