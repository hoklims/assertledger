//! End-to-end tests for `HOK-1434` zero-friction daily proof loop:
//! - `assertledger check --changed` & `--base <REF|auto>`
//! - Fail-closed `--neutral auto` (disjoint ancestor projection, overlap, lockfiles, binaries)
//! - `--mode <dev|release>` + `[DEV / 1 attempt — not release-sealed]` labeling
//! - Strict `hook git --strict` refusal (`DEV_PROOF_NOT_RELEASE_SEALED`) & advisory `Stop` hooks
//! - Zero-config `action.yml` sanity & security-guard retention

#![forbid(unsafe_code)]
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "Integration test fixture helpers"
)]
#![allow(clippy::cognitive_complexity)]

use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct Repo(PathBuf);

impl Repo {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "assertledger-daily-loop-{label}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        let repo = Self(path);
        repo.git(&["init", "-q", "-b", "main"]);
        repo.git(&["config", "core.autocrlf", "false"]);
        repo
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.0.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(full, content).unwrap();
    }

    fn write_bytes(&self, rel: &str, content: &[u8]) {
        let full = self.0.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(full, content).unwrap();
    }

    fn git(&self, args: &[&str]) -> String {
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
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn commit(&self, msg: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["-c", "commit.gpgsign=false", "commit", "-qm", msg]);
        self.head()
    }

    fn head(&self) -> String {
        self.git(&["rev-parse", "HEAD"])
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cli(root: &Path, args: &[&str], stdin_data: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_assertledger"));
    cmd.current_dir(root)
        .args(args)
        .env_remove("ASSERTLEDGER_CONTAINER_IMAGE")
        .env_remove("ASSERTLEDGER_CONTAINER_RUNTIME")
        .env_remove("ASSERTLEDGER_CONTAINER_TRANSPORT")
        .env_remove("ASSERTLEDGER_LANG")
        .env_remove("LC_ALL")
        .env_remove("LANG")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn assertledger");
    if let Some(bytes) = stdin_data
        && let Some(mut handle) = child.stdin.take()
    {
        let _ = handle.write_all(bytes);
    }
    child.wait_with_output().expect("wait assertledger")
}

fn output_json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "expected JSON stdout ({e}): status={:?}\nstdout={}\nstderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

/// Creates a repo with clean history:
/// - C0: initial buggy `calc.cjs`, `tests/base.test.js`, `docs/a.md`
/// - C1 (`neutral_oid`): disjoint commit editing `docs/a.md`
/// - C2 (`before_oid` on `main`): disjoint commit adding `docs/b.md`
/// - branch `feat/fix` -> C3 (`after_oid`): fixes `calc.cjs` + adds `tests/reg.test.js`
fn disjoint_single_test_repo(label: &str) -> (Repo, String, String, String) {
    let repo = Repo::new(label);
    repo.write("calc.cjs", "exports.sum = (a, b) => a - b;\n");
    repo.write(
        "tests/base.test.js",
        "const { test } = require('node:test'); const assert = require('node:assert/strict'); test('base', () => assert.equal(1 + 1, 2));\n",
    );
    repo.write("docs/a.md", "v1\n");
    repo.commit("initial");

    repo.write("docs/a.md", "v2\n");
    let neutral_oid = repo.commit("unrelated docs a");

    repo.write("docs/b.md", "unrelated b\n");
    let before_oid = repo.commit("unrelated docs b");

    repo.git(&["checkout", "-q", "-b", "feat/fix"]);
    repo.write("calc.cjs", "exports.sum = (a, b) => a + b;\n");
    repo.write(
        "tests/reg.test.js",
        "const { test } = require('node:test'); const assert = require('node:assert/strict'); const { sum } = require('../calc.cjs'); test('sum adds', () => assert.equal(sum(2, 3), 5));\n",
    );
    let after_oid = repo.commit("fix sum with regression test");

    (repo, neutral_oid, before_oid, after_oid)
}

#[test]
fn changed_single_test_auto_resolves_base_neutral_and_verifies_end_to_end() {
    let (repo, neutral_oid, before_oid, after_oid) = disjoint_single_test_repo("single");

    // 1. Dry-run preview with zero plumbing flags
    let dry = cli(
        &repo.0,
        &["check", "--changed", "--dry-run", "--json"],
        None,
    );
    assert_eq!(dry.status.code(), Some(0), "{dry:?}");
    let plan = output_json(&dry);
    assert_eq!(plan["status"], "DRY_RUN");
    assert_eq!(plan["changed"], true);
    assert_eq!(plan["proofMode"], "release");
    assert_eq!(plan["requiredAttempts"], 2);
    assert_eq!(plan["before"], before_oid);
    assert_eq!(plan["after"], "HEAD");
    assert_eq!(plan["neutral"], neutral_oid);
    assert_eq!(plan["neutralAutoSelected"], true);
    assert_eq!(plan["test"], "tests/reg.test.js");
    assert_eq!(plan["baseTests"], json!(["tests/base.test.js"]));
    let reason = plan["neutralReason"].as_str().unwrap();
    assert!(
        reason.starts_with("Auto-selected disjoint ancestor ")
            && reason.contains("projected onto")
            && reason.contains("zero file overlap with"),
        "unexpected auto neutralReason: {reason}"
    );

    // 2. Full live execution (--changed, default release mode)
    let run = cli(
        &repo.0,
        &["check", "--changed", "--allow-unsafe-execution", "--json"],
        None,
    );
    assert_eq!(run.status.code(), Some(0), "{run:?}");
    let manifest = output_json(&run);
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_eq!(manifest["policy"]["requiredAttempts"], 2);
    assert_eq!(manifest["observations"].as_array().unwrap().len(), 12);

    // Neutral provenance records disjoint-ancestor projection & commit SHA
    let neutral_ctx = manifest["evidenceContext"]["worlds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["id"] == "neutral")
        .unwrap();
    let prov: Value = serde_json::from_str(neutral_ctx["provenance"].as_str().unwrap()).unwrap();
    assert_eq!(prov["commit"], neutral_oid);
    assert_eq!(prov["projection"], "DISJOINT_ANCESTOR_PROJECTED_ONTO_FIXED");
    let fixed_ctx = manifest["evidenceContext"]["worlds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["id"] == "fixed")
        .unwrap();
    let fixed_prov: Value =
        serde_json::from_str(fixed_ctx["provenance"].as_str().unwrap()).unwrap();
    assert_eq!(fixed_prov["commit"], after_oid);

    // Offline cryptographic replay succeeds
    let replay = cli(
        &repo.0,
        &[
            "replay",
            ".assertledger/check-evidence/manifest.json",
            "--json",
        ],
        None,
    );
    assert_eq!(replay.status.code(), Some(0), "{replay:?}");
    assert_eq!(output_json(&replay)["valid"], true);

    // Strict Git hook accepts release-sealed manifest on clean HEAD
    let git_hook = cli(
        &repo.0,
        &["hook", "git", "--root", ".", "--strict", "--lang", "en"],
        None,
    );
    assert_eq!(git_hook.status.code(), Some(0), "{git_hook:?}");

    // Status reports release-sealed 2-attempt manifest
    let status = cli(&repo.0, &["status", ".", "--json"], None);
    let status_json = output_json(&status);
    assert_eq!(status_json["proofDevMode"], false);
    assert_eq!(status_json["proofSummary"]["requiredAttempts"], 2);
    assert_eq!(status_json["proofSummary"]["releaseSealed"], true);
}

#[test]
fn changed_multi_test_succeeds_while_non_changed_stays_ambiguous_and_zero_tests_fails_closed() {
    let (repo, _, _, _) = disjoint_single_test_repo("multi");
    repo.write(
        "tests/reg2.test.js",
        "const { test } = require('node:test'); const assert = require('node:assert/strict'); const { sum } = require('../calc.cjs'); test('sum zeros', () => assert.equal(sum(4, 1), 5));\n",
    );
    repo.commit("add second regression test");

    // Without --changed: multiple changed tests MUST remain ambiguous (backwards-compatible)
    let ambig = cli(
        &repo.0,
        &[
            "check",
            "--before",
            "main",
            "--neutral",
            "HEAD",
            "--neutral-reason",
            "control",
            "--dry-run",
            "--json",
        ],
        None,
    );
    assert_eq!(ambig.status.code(), Some(4));
    assert!(
        output_json(&ambig)["reasonCode"]
            .as_str()
            .unwrap()
            .starts_with("GIT_REGRESSION_TEST_AMBIGUOUS")
    );

    // With --changed: multiple changed regression tests are auto-selected cleanly and verified!
    let dry = cli(
        &repo.0,
        &["check", "--changed", "--dry-run", "--json"],
        None,
    );
    assert_eq!(dry.status.code(), Some(0), "{dry:?}");
    let plan = output_json(&dry);
    assert_eq!(
        plan["tests"],
        json!(["tests/reg.test.js", "tests/reg2.test.js"])
    );

    let live = cli(
        &repo.0,
        &["check", "--changed", "--allow-unsafe-execution", "--json"],
        None,
    );
    assert_eq!(live.status.code(), Some(0), "{live:?}");
    let manifest = output_json(&live);
    assert_eq!(manifest["decision"]["status"], "VERIFIED");

    // 0 changed test files -> fails closed with MISSING_TEST (exit 4)
    repo.git(&["checkout", "-q", "main"]);
    repo.git(&["checkout", "-q", "-b", "feat/docs-only"]);
    repo.write("docs/readme.md", "just docs\n");
    repo.commit("docs only");
    let missing = cli(
        &repo.0,
        &["check", "--changed", "--dry-run", "--json"],
        None,
    );
    assert_eq!(missing.status.code(), Some(4));
    assert_eq!(output_json(&missing)["reasonCode"], "MISSING_TEST");
}

#[test]
fn base_resolution_covers_upstream_closest_merge_base_head_fallback_explicit_and_conflict() {
    let (repo, _, main_oid, _) = disjoint_single_test_repo("base-res");

    // 1. Conflicting --before + --base fails closed with GIT_BASE_BEFORE_CONFLICT (exit 4)
    let conflict = cli(
        &repo.0,
        &[
            "check",
            "--before",
            "HEAD~1",
            "--base",
            "auto",
            "--neutral",
            "HEAD",
            "--neutral-reason",
            "x",
            "--dry-run",
            "--json",
        ],
        None,
    );
    assert_eq!(conflict.status.code(), Some(4));
    assert_eq!(
        output_json(&conflict)["reasonCode"],
        "GIT_BASE_BEFORE_CONFLICT"
    );

    // 2. Closest merge-base: create origin/main older (main~1) and origin/develop closer (main)
    let older_oid = repo.git(&["rev-parse", "main~1"]);
    repo.git(&["update-ref", "refs/remotes/origin/main", &older_oid]);
    repo.git(&["update-ref", "refs/remotes/origin/develop", &main_oid]);
    let closest = cli(
        &repo.0,
        &["check", "--changed", "--dry-run", "--json"],
        None,
    );
    assert_eq!(closest.status.code(), Some(0), "{closest:?}");
    let closest_plan = output_json(&closest);
    assert_eq!(closest_plan["before"], main_oid);
    assert_eq!(
        closest_plan["baseResolvedFrom"],
        "merge-base(origin/develop)"
    );

    // 3. @{upstream} when set and diverged from HEAD takes precedence over origin/develop
    let feat_base_oid = repo.head();
    repo.git(&[
        "config",
        "remote.origin.url",
        "https://example.invalid/repo.git",
    ]);
    repo.git(&[
        "config",
        "remote.origin.fetch",
        "+refs/heads/*:refs/remotes/origin/*",
    ]);
    repo.git(&["update-ref", "refs/remotes/origin/feat/fix", &feat_base_oid]);
    repo.git(&["config", "branch.feat/fix.remote", "origin"]);
    repo.git(&["config", "branch.feat/fix.merge", "refs/heads/feat/fix"]);
    assert_eq!(repo.git(&["rev-parse", "@{upstream}"]), feat_base_oid);
    repo.write("calc.cjs", "exports.sum = (a, b) => a + b + 0;\n");
    repo.write(
        "tests/upstream.test.js",
        "const { test } = require('node:test'); const assert = require('node:assert/strict'); const { sum } = require('../calc.cjs'); test('up', () => assert.equal(sum(1, 2), 3));\n",
    );
    repo.commit("ahead of upstream");
    let up = cli(
        &repo.0,
        &[
            "check",
            "--base",
            "auto",
            "--neutral",
            "HEAD",
            "--neutral-reason",
            "control",
            "--dry-run",
            "--json",
        ],
        None,
    );
    assert_eq!(up.status.code(), Some(0), "{up:?}");
    let up_plan = output_json(&up);
    assert_eq!(up_plan["before"], feat_base_oid);
    assert_eq!(up_plan["baseResolvedFrom"], "@{upstream}");

    // 4. Explicit --base main resolves merge-base(main, HEAD) even when main advances
    repo.git(&["checkout", "-q", "main"]);
    repo.write("docs/main-advance.md", "main moved\n");
    repo.commit("advance main");
    repo.git(&["checkout", "-q", "feat/fix"]);
    let explicit_base = cli(
        &repo.0,
        &[
            "check",
            "--base",
            "main",
            "--neutral",
            "HEAD",
            "--neutral-reason",
            "control",
            "--test",
            "tests/reg.test.js",
            "--dry-run",
            "--json",
        ],
        None,
    );
    assert_eq!(explicit_base.status.code(), Some(0), "{explicit_base:?}");
    assert_eq!(output_json(&explicit_base)["before"], main_oid);

    // 5. When HEAD equals main (no diverged upstream or remote), --base auto falls back to HEAD~1
    let main_repo = Repo::new("base-head-fallback");
    main_repo.write("calc.cjs", "exports.sum = (a, b) => a - b;\n");
    main_repo.write(
        "tests/base.test.js",
        "const { test } = require('node:test'); test('base', () => {});\n",
    );
    main_repo.write("docs/a.md", "v1\n");
    main_repo.commit("c0");
    main_repo.write("docs/b.md", "v2\n");
    let parent_oid = main_repo.commit("c1");
    main_repo.write("calc.cjs", "exports.sum = (a, b) => a + b;\n");
    main_repo.write(
        "tests/reg.test.js",
        "const { test } = require('node:test'); const assert = require('node:assert/strict'); test('sum', () => assert.equal(require('../calc.cjs').sum(1, 2), 3));\n",
    );
    main_repo.commit("c2");
    let fallback = cli(
        &main_repo.0,
        &["check", "--changed", "--dry-run", "--json"],
        None,
    );
    assert_eq!(fallback.status.code(), Some(0), "{fallback:?}");
    let fb_plan = output_json(&fallback);
    assert_eq!(fb_plan["before"], parent_oid);
    assert_eq!(fb_plan["baseResolvedFrom"], "HEAD~1");
}

#[test]
fn neutral_auto_fails_closed_on_overlap_own_commit_overlap_lockfiles_and_binaries() {
    // A. Overlap in N..before -> GIT_NEUTRAL_AUTO_NOT_FOUND (exit 4)
    let overlap = Repo::new("neutral-overlap");
    overlap.write("calc.cjs", "exports.v = () => 0;\n");
    overlap.write(
        "tests/base.test.js",
        "const { test } = require('node:test'); test('base', () => {});\n",
    );
    overlap.commit("c0");
    overlap.write("calc.cjs", "exports.v = () => 1;\n");
    overlap.commit("c1 touches calc");
    overlap.write("calc.cjs", "exports.v = () => 2;\n");
    overlap.write(
        "tests/reg.test.js",
        "const { test } = require('node:test'); const assert = require('node:assert/strict'); test('v', () => assert.equal(require('../calc.cjs').v(), 2));\n",
    );
    overlap.commit("c2 fixes calc");
    let res = cli(
        &overlap.0,
        &["check", "--changed", "--dry-run", "--json"],
        None,
    );
    assert_eq!(res.status.code(), Some(4));
    assert_eq!(
        output_json(&res)["reasonCode"],
        "GIT_NEUTRAL_AUTO_NOT_FOUND"
    );

    // B. Overlap in N~1..N (N..before touches docs, N~1..N touched calc.cjs) -> skipped & fails closed!
    let own_overlap = Repo::new("neutral-own-overlap");
    own_overlap.write("calc.cjs", "exports.v = () => 0;\n");
    own_overlap.write(
        "tests/base.test.js",
        "const { test } = require('node:test'); test('base', () => {});\n",
    );
    own_overlap.commit("c0");
    own_overlap.write("calc.cjs", "exports.v = () => 1;\n");
    own_overlap.commit("c1 (N) touches calc");
    own_overlap.write("docs/unrelated.md", "note\n");
    own_overlap.commit("c2 (before) unrelated");
    own_overlap.write("calc.cjs", "exports.v = () => 2;\n");
    own_overlap.write(
        "tests/reg.test.js",
        "const { test } = require('node:test'); const assert = require('node:assert/strict'); test('v', () => assert.equal(require('../calc.cjs').v(), 2));\n",
    );
    own_overlap.commit("c3 (after) fixes calc");
    let res_own = cli(
        &own_overlap.0,
        &["check", "--changed", "--dry-run", "--json"],
        None,
    );
    assert_eq!(res_own.status.code(), Some(4));
    assert_eq!(
        output_json(&res_own)["reasonCode"],
        "GIT_NEUTRAL_AUTO_NOT_FOUND"
    );

    // C. Manifest / lockfile exclusion for every forbidden build/manifest/lockfile
    for manifest_file in [
        "package.json",
        "Cargo.toml",
        "Cargo.lock",
        "pyproject.toml",
        "pnpm-lock.yaml",
        "bun.lock",
        "package-lock.json",
        "yarn.lock",
    ] {
        let lock_repo = Repo::new("neutral-lockfile");
        lock_repo.write("calc.cjs", "exports.v = () => 0;\n");
        lock_repo.write(
            "tests/base.test.js",
            "const { test } = require('node:test'); test('base', () => {});\n",
        );
        lock_repo.commit("c0");
        lock_repo.write(manifest_file, "{\"v\":1}\n");
        lock_repo.commit("c1 touches manifest");
        lock_repo.write("calc.cjs", "exports.v = () => 2;\n");
        lock_repo.write(
            "tests/reg.test.js",
            "const { test } = require('node:test'); const assert = require('node:assert/strict'); test('v', () => assert.equal(require('../calc.cjs').v(), 2));\n",
        );
        lock_repo.commit("c2 fixes calc");
        let out = cli(
            &lock_repo.0,
            &["check", "--changed", "--dry-run", "--json"],
            None,
        );
        assert_eq!(
            out.status.code(),
            Some(4),
            "{manifest_file} must fail closed"
        );
        assert_eq!(
            output_json(&out)["reasonCode"],
            "GIT_NEUTRAL_AUTO_NOT_FOUND",
            "{manifest_file}"
        );
    }

    // D. Binary file (NUL byte) in N..before -> skipped fail-closed -> GIT_NEUTRAL_AUTO_NOT_FOUND
    let bin_repo = Repo::new("neutral-binary");
    bin_repo.write("calc.cjs", "exports.v = () => 0;\n");
    bin_repo.write(
        "tests/base.test.js",
        "const { test } = require('node:test'); test('base', () => {});\n",
    );
    bin_repo.commit("c0");
    bin_repo.write_bytes("assets/blob.bin", &[0x00, 0x01, 0xff]);
    bin_repo.commit("c1 adds binary");
    bin_repo.write("calc.cjs", "exports.v = () => 2;\n");
    bin_repo.write(
        "tests/reg.test.js",
        "const { test } = require('node:test'); const assert = require('node:assert/strict'); test('v', () => assert.equal(require('../calc.cjs').v(), 2));\n",
    );
    bin_repo.commit("c2 fixes calc");
    let bin_out = cli(
        &bin_repo.0,
        &["check", "--changed", "--dry-run", "--json"],
        None,
    );
    assert_eq!(bin_out.status.code(), Some(4));
    assert_eq!(
        output_json(&bin_out)["reasonCode"],
        "GIT_NEUTRAL_AUTO_NOT_FOUND"
    );

    // E. Projected neutral catches brittle tests coupled to unrelated files changed in N..before!
    let (brittle_repo, _, _, _) = disjoint_single_test_repo("neutral-brittle");
    brittle_repo.write(
        "tests/reg.test.js",
        "const { test } = require('node:test'); const assert = require('node:assert/strict'); const fs = require('node:fs'); const { sum } = require('../calc.cjs'); test('brittle', () => { assert.equal(sum(2, 3), 5); assert.ok(fs.existsSync('docs/b.md')); });\n",
    );
    brittle_repo.commit("make test brittle against docs/b.md");
    let brittle = cli(
        &brittle_repo.0,
        &["check", "--changed", "--allow-unsafe-execution", "--json"],
        None,
    );
    assert_eq!(brittle.status.code(), Some(2), "{brittle:?}");
    let brittle_manifest = output_json(&brittle);
    assert_eq!(brittle_manifest["decision"]["status"], "REJECTED");
    assert!(
        brittle_manifest["candidates"][0]["reasonCodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "NEUTRAL_NOT_GREEN"),
        "{brittle_manifest}"
    );

    // F. Explicit --neutral auto with custom --neutral-reason preserves custom reason
    let (custom_repo, _, _, _) = disjoint_single_test_repo("neutral-custom-reason");
    let custom = cli(
        &custom_repo.0,
        &[
            "check",
            "--base",
            "auto",
            "--neutral",
            "auto",
            "--neutral-reason",
            "explicit custom reason",
            "--dry-run",
            "--json",
        ],
        None,
    );
    assert_eq!(custom.status.code(), Some(0), "{custom:?}");
    assert_eq!(
        output_json(&custom)["neutralReason"],
        "explicit custom reason"
    );

    // G. Diagnostic catalogue knows both new reason codes via `assertledger explain`
    let explain = cli(
        &custom_repo.0,
        &[
            "explain",
            "GIT_NEUTRAL_AUTO_NOT_FOUND",
            "DEV_PROOF_NOT_RELEASE_SEALED",
            "--json",
        ],
        None,
    );
    assert_eq!(explain.status.code(), Some(0), "{explain:?}");
    let report = output_json(&explain);
    let diags = report["diagnostics"].as_array().unwrap();
    assert_eq!(diags.len(), 2);
    assert!(diags.iter().all(|d| d["known"] == true), "{report}");
}

#[test]
fn mode_dev_labels_outputs_refuses_strict_git_hook_and_advises_agent_stop_hooks() {
    let (repo, _, _, _) = disjoint_single_test_repo("mode-dev");

    // 1. Invalid --mode fails closed with GIT_REGRESSION_MODE_INVALID (exit 4)
    let bad_mode = cli(
        &repo.0,
        &[
            "check",
            "--changed",
            "--mode",
            "turbo",
            "--dry-run",
            "--json",
        ],
        None,
    );
    assert_eq!(bad_mode.status.code(), Some(4));
    assert_eq!(
        output_json(&bad_mode)["reasonCode"],
        "GIT_REGRESSION_MODE_INVALID"
    );

    // 2. Dry-run with --mode dev labels JSON, human, and brief FR/EN
    let dry_json = cli(
        &repo.0,
        &["check", "--changed", "--mode", "dev", "--dry-run", "--json"],
        None,
    );
    assert_eq!(dry_json.status.code(), Some(0), "{dry_json:?}");
    let plan = output_json(&dry_json);
    assert_eq!(plan["proofMode"], "dev");
    assert_eq!(plan["requiredAttempts"], 1);
    assert_eq!(
        plan["modeWarning"],
        "[DEV / 1 attempt — not release-sealed]"
    );

    for args in [
        vec!["check", "--changed", "--mode=dev", "--dry-run"],
        vec![
            "check",
            "--changed",
            "--mode",
            "dev",
            "--dry-run",
            "--brief",
            "--lang",
            "en",
        ],
        vec![
            "check",
            "--changed",
            "--mode",
            "dev",
            "--dry-run",
            "--brief",
            "--lang",
            "fr",
        ],
    ] {
        let out = cli(&repo.0, &args, None);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {out:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("[DEV / 1 attempt — not release-sealed]"),
            "{args:?} missing dev label: {text}"
        );
    }

    // 3. Live --mode dev produces valid 1-attempt manifest labeled in brief, replay, summary, status
    let dev_run = cli(
        &repo.0,
        &[
            "check",
            "--changed",
            "--mode",
            "dev",
            "--allow-unsafe-execution",
            "--brief",
            "--lang",
            "en",
        ],
        None,
    );
    assert_eq!(dev_run.status.code(), Some(0), "{dev_run:?}");
    let dev_brief = String::from_utf8_lossy(&dev_run.stdout);
    assert!(
        dev_brief.contains("[DEV / 1 attempt — not release-sealed]"),
        "check --brief missing dev label: {dev_brief}"
    );

    let manifest: Value =
        serde_json::from_slice(&fs::read(repo.0.join(".assertledger/last-manifest.json")).unwrap())
            .unwrap();
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_eq!(manifest["policy"]["requiredAttempts"], 1);
    assert_eq!(manifest["observations"].as_array().unwrap().len(), 6);

    let summary =
        fs::read_to_string(repo.0.join(".assertledger/check-evidence/summary.md")).unwrap();
    assert!(
        summary.contains("[DEV / 1 attempt — not release-sealed]"),
        "summary.md missing dev label: {summary}"
    );

    let replay_json = cli(
        &repo.0,
        &["replay", ".assertledger/last-manifest.json", "--json"],
        None,
    );
    assert_eq!(replay_json.status.code(), Some(0));
    assert_eq!(output_json(&replay_json)["valid"], true);

    let replay_brief = cli(
        &repo.0,
        &[
            "replay",
            ".assertledger/last-manifest.json",
            "--brief",
            "--lang",
            "en",
        ],
        None,
    );
    assert_eq!(replay_brief.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&replay_brief.stdout)
            .contains("[DEV / 1 attempt — not release-sealed]")
    );

    // Status clearly labels dev proof and does NOT claim release-sealed 5/5
    let status_human = cli(&repo.0, &["status", ".", "--lang", "en"], None);
    assert_eq!(status_human.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&status_human.stdout)
            .contains("[DEV / 1 attempt — not release-sealed]")
    );
    let status_json_out = cli(&repo.0, &["status", ".", "--json"], None);
    assert_eq!(status_json_out.status.code(), Some(1));
    let status_json = output_json(&status_json_out);
    assert_eq!(status_json["labeled"], false);
    assert_eq!(status_json["proofDevMode"], true);
    assert_eq!(status_json["proofSummary"]["requiredAttempts"], 1);
    assert_eq!(status_json["proofSummary"]["devMode"], true);
    assert_eq!(status_json["proofSummary"]["releaseSealed"], false);

    // 4. `hook git --strict` MUST REFUSE 1-attempt dev manifest with DEV_PROOF_NOT_RELEASE_SEALED
    for lang in ["en", "fr"] {
        let git_strict = cli(
            &repo.0,
            &["hook", "git", "--root", ".", "--strict", "--lang", lang],
            None,
        );
        assert_eq!(
            git_strict.status.code(),
            Some(1),
            "hook git --strict must refuse dev manifest ({lang})"
        );
        let text = String::from_utf8_lossy(&git_strict.stdout);
        assert!(text.contains("DEV_PROOF_NOT_RELEASE_SEALED"), "{text}");
        assert!(
            text.contains("[DEV / 1 attempt — not release-sealed]"),
            "{text}"
        );
        assert!(text.contains("assertledger check"), "{text}");
    }

    // 5. Agent Stop hooks treat intact 1-attempt dev manifest on current HEAD as advisory (exit 0)
    let root_str = repo.0.to_string_lossy().into_owned();
    for harness in ["claude-code", "cursor", "codex"] {
        let payload = json!({
            "cwd": root_str,
            "hook_event_name": "Stop",
            "session_id": format!("dev-stop-{harness}"),
            "stop_hook_active": false
        });
        let stop_out = cli(
            &repo.0,
            &["hook", harness, "--strict", "--lang", "en"],
            Some(payload.to_string().as_bytes()),
        );
        assert_eq!(
            stop_out.status.code(),
            Some(0),
            "{harness} Stop hook must stay non-blocking on intact dev manifest: {stop_out:?}"
        );
        let text = String::from_utf8_lossy(&stop_out.stdout);
        assert!(
            !text.contains("\"continue\":false"),
            "{harness} Stop hook must not set continue:false: {text}"
        );
        assert!(
            text.contains("[DEV / 1 attempt — not release-sealed]") && text.contains("2 attempts"),
            "{harness} Stop hook must warn about 2-attempt release sealing: {text}"
        );
    }

    // Non-Stop strict agent hook (e.g. PostToolUse) still refuses dev proof
    let post_tool = cli(
        &repo.0,
        &["hook", "claude-code", "--strict", "--lang", "en"],
        Some(
            json!({
                "cwd": root_str,
                "hook_event_name": "PostToolUse",
                "session_id": "non-stop"
            })
            .to_string()
            .as_bytes(),
        ),
    );
    assert_eq!(post_tool.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&post_tool.stdout).contains("DEV_PROOF_NOT_RELEASE_SEALED"));

    // 6. Sealing with default `--mode release` unblocks `hook git --strict`!
    let release_run = cli(
        &repo.0,
        &[
            "check",
            "--changed",
            "--overwrite",
            "--allow-unsafe-execution",
            "--json",
        ],
        None,
    );
    assert_eq!(release_run.status.code(), Some(0), "{release_run:?}");
    let rel_manifest = output_json(&release_run);
    assert_eq!(rel_manifest["policy"]["requiredAttempts"], 2);
    let git_after = cli(
        &repo.0,
        &["hook", "git", "--root", ".", "--strict", "--lang", "en"],
        None,
    );
    assert_eq!(git_after.status.code(), Some(0), "{git_after:?}");
}

#[test]
fn action_yml_supports_zero_config_neutral_auto_mode_and_preserves_security_guard() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let action_path = repo_root.join("action.yml");
    let raw = fs::read_to_string(&action_path).expect("read action.yml");

    // Clean UTF-8 / LF / zero hard tabs
    assert!(!raw.starts_with('\u{feff}'), "action.yml must have no BOM");
    assert!(!raw.contains('\t'), "action.yml YAML must not contain tabs");

    // Required inputs & defaults
    assert!(raw.contains("\n  mode:\n"), "missing mode input");
    assert!(
        raw.contains("default: \"release\""),
        "mode must default to release"
    );
    assert!(
        raw.contains("INPUT_MODE: ${{ inputs.mode }}"),
        "missing INPUT_MODE env binding"
    );
    assert!(
        raw.contains("EFFECTIVE_NEUTRAL=\"auto\""),
        "missing pull_request auto neutral default"
    );
    assert!(
        raw.contains("\"--mode\" \"${MODE_VAL}\""),
        "check invocation must forward --mode"
    );
    assert!(
        raw.contains("\"--neutral\" \"${EFFECTIVE_NEUTRAL}\""),
        "check invocation must forward --neutral"
    );

    // Security guard refusing comment-on-pr + allow-unsafe-execution MUST remain intact!
    assert!(
        raw.contains("if [[ \"${INPUT_COMMENT_ON_PR}\" == \"true\" && \"${INPUT_ALLOW_UNSAFE}\" == \"true\" ]]; then"),
        "security guard refusing comment-on-pr + allow-unsafe-execution missing"
    );
    assert!(
        raw.contains("inputs.comment-on-pr == 'true' && inputs.allow-unsafe-execution != 'true'"),
        "PR comment step guard missing"
    );
}
