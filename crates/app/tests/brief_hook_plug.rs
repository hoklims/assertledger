//! End-to-end CLI tests for Pillars 2, 3, and 4:
//! - `--brief` and `--lang fr|en` across `demo`, `replay`, `doctor`, `plug`, `unplug`
//! - `assertledger hook <claude-code|cursor|codex|git>` (valid, tampered, missing, `--strict`)
//! - `assertledger plug` / `assertledger unplug` (dry-run, write, brief, json)

#![forbid(unsafe_code)]
#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cognitive_complexity,
    reason = "Integration test fixture helpers and multi-assertion CLI scenarios"
)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use assertledger_core::canonical::sha256_canonical;
use assertledger_core::contracts::parsers::manifest::parse_versioned_evidence_manifest;
use assertledger_core::evidence::{
    decide_evidence, replay_evidence_manifest, seal_manifest_artifact,
};
use serde_json::{Value, json};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_assertledger")
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "assertledger-cli-e2e-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_cli(args: &[&str], stdin_data: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args)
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

    let mut child = cmd.spawn().expect("spawn assertledger binary");
    if let Some(bytes) = stdin_data
        && let Some(mut handle) = child.stdin.take()
    {
        let _ = handle.write_all(bytes);
    }
    child.wait_with_output().expect("wait assertledger binary")
}

fn fixture_digest(label: &str) -> String {
    sha256_canonical(&json!({ "fixture": label })).unwrap_or_default()
}

fn make_observation(
    candidate_id: Option<&str>,
    world_id: &str,
    attempt: i64,
    outcome: &str,
    candidate_tests_discovered: i64,
    attributed: bool,
) -> Value {
    let label = candidate_id.unwrap_or("control");
    json!({
        "runId": format!("{label}:{world_id}:{attempt}"),
        "candidateId": candidate_id,
        "worldId": world_id,
        "attempt": attempt,
        "outcome": outcome,
        "testsDiscovered": if candidate_id.is_none() { 1 } else { 2 },
        "candidateTestsDiscovered": candidate_tests_discovered,
        "attributed": attributed,
        "durationMs": 12 + attempt,
        "exitCode": if outcome == "PASS" { 0 } else { 1 },
        "stdoutDigest": fixture_digest(&format!("stdout:{label}:{world_id}:{attempt}")),
        "stderrDigest": fixture_digest(&format!("stderr:{label}:{world_id}:{attempt}")),
    })
}

/// Builds a genuine, cryptographically sealed, replay-valid manifest with:
/// - `strong_test`: selected (kills bug, passes on reference & neutral)
/// - `weak_test`: rejected (`WEAK_ORACLE` / passes on bug)
/// - `crash_test`: rejected (`PROCESS_CRASH` operational error — never counts as detection)
fn build_sealed_manifest() -> Value {
    let worlds = vec![
        json!({ "id": "reference", "kind": "REFERENCE", "required": true, "weight": 0 }),
        json!({ "id": "bug-target", "kind": "TARGET", "required": true, "weight": 3 }),
        json!({ "id": "neutral-change", "kind": "NEUTRAL", "required": true, "weight": 0 }),
    ];

    let mut observations = Vec::new();
    for w in &worlds {
        let wid = w["id"].as_str().unwrap();
        observations.push(make_observation(None, wid, 1, "PASS", 0, false));
        observations.push(make_observation(None, wid, 2, "PASS", 0, false));
    }

    // strong_test: PASS on reference & neutral, ASSERTION_FAILURE on bug-target
    for w in &worlds {
        let wid = w["id"].as_str().unwrap();
        let outcome = if wid == "bug-target" {
            "ASSERTION_FAILURE"
        } else {
            "PASS"
        };
        observations.push(make_observation(
            Some("strong_test"),
            wid,
            1,
            outcome,
            1,
            true,
        ));
        observations.push(make_observation(
            Some("strong_test"),
            wid,
            2,
            outcome,
            1,
            true,
        ));
    }

    // weak_test: PASS everywhere (never catches bug)
    for w in &worlds {
        let wid = w["id"].as_str().unwrap();
        observations.push(make_observation(Some("weak_test"), wid, 1, "PASS", 1, true));
        observations.push(make_observation(Some("weak_test"), wid, 2, "PASS", 1, true));
    }

    // crash_test: PROCESS_CRASH on bug-target (must NEVER count as bug detection)
    for w in &worlds {
        let wid = w["id"].as_str().unwrap();
        if wid == "bug-target" {
            for attempt in [1, 2] {
                observations.push(json!({
                    "runId": format!("crash_test:{wid}:{attempt}"),
                    "candidateId": "crash_test",
                    "worldId": wid,
                    "attempt": attempt,
                    "outcome": "PROCESS_CRASH",
                    "testsDiscovered": 0,
                    "candidateTestsDiscovered": 0,
                    "attributed": false,
                    "durationMs": 12 + attempt,
                    "exitCode": Value::Null,
                    "stdoutDigest": fixture_digest(&format!("stdout:crash_test:{wid}:{attempt}")),
                    "stderrDigest": fixture_digest(&format!("stderr:crash_test:{wid}:{attempt}")),
                }));
            }
        } else {
            observations.push(make_observation(
                Some("crash_test"),
                wid,
                1,
                "PASS",
                1,
                true,
            ));
            observations.push(make_observation(
                Some("crash_test"),
                wid,
                2,
                "PASS",
                1,
                true,
            ));
        }
    }

    let ctx_worlds: Vec<Value> = worlds
        .iter()
        .map(|w| {
            let wid = w["id"].as_str().unwrap();
            json!({
                "id": wid,
                "provenance": format!("fixture:{wid}"),
                "digest": fixture_digest(&format!("world:{wid}")),
            })
        })
        .collect();

    let input = json!({
        "schemaVersion": "1.0.0",
        "repositoryDigest": fixture_digest("repo"),
        "evidenceContext": {
            "engine": { "name": "testforge", "version": "3.2.0" },
            "adapter": {
                "name": "node-test",
                "version": "22.0.0",
                "configuration": { "kind": "node-test", "executable": "/usr/bin/node", "arguments": ["--test"] },
            },
            "execution": {
                "isolation": "UNSANDBOXED",
                "environmentAllowlist": ["PATH"],
                "budgets": { "timeoutMsPerExecution": 5000, "maximumOutputBytes": 65536 },
                "candidateRoots": ["tests/candidates"],
            },
            "worlds": ctx_worlds,
        },
        "policy": {
            "policyVersion": "1.0.0",
            "requiredAttempts": 2,
            "minimumTargetWeightPermille": 600,
            "maximumSelectedCandidates": 1,
            "acceptedTargetOutcomes": ["ASSERTION_FAILURE"],
        },
        "worlds": worlds,
        "candidates": [
            { "id": "strong_test", "digest": fixture_digest("c:strong"), "sizeBytes": 120 },
            { "id": "weak_test", "digest": fixture_digest("c:weak"), "sizeBytes": 100 },
            { "id": "crash_test", "digest": fixture_digest("c:crash"), "sizeBytes": 110 },
        ],
        "observations": observations,
    });

    let mut manifest = decide_evidence(&input);
    if let Some(obj) = manifest.as_object_mut() {
        obj.shift_remove("artifactDigest");
        obj.insert("adapter".to_string(), json!({ "kind": "node-test" }));
        obj.insert(
            "isolation".to_string(),
            json!({
                "kind": "trusted-local",
                "level": "UNSANDBOXED",
                "acknowledgedUnsafeExecution": true,
            }),
        );
        obj.insert(
            "limitations".to_string(),
            json!(["Synthetic test fixture manifest."]),
        );
    }
    let manifest = seal_manifest_artifact(&manifest).expect("seal manifest");
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_eq!(
        manifest["decision"]["selectedCandidateIds"],
        json!(["strong_test"])
    );
    parse_versioned_evidence_manifest(&manifest).expect("manifest matches v1 schema");
    assert!(replay_evidence_manifest(&manifest).valid);
    manifest
}

#[test]
fn demo_brief_in_fr_and_en_and_rejects_brief_with_json() {
    let fr = run_cli(
        &[
            "demo",
            "--allow-unsafe-execution",
            "--brief",
            "--lang",
            "fr",
        ],
        None,
    );
    assert_eq!(
        fr.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&fr.stderr)
    );
    let fr_out = String::from_utf8_lossy(&fr.stdout);
    assert!(!fr_out.contains('\x1b'));
    let fr_lines: Vec<&str> = fr_out.trim().lines().collect();
    assert!((3..=5).contains(&fr_lines.len()), "fr_out={fr_out}");
    assert!(
        fr_lines[0].starts_with("[OK] Preuve validee"),
        "fr_out={fr_out}"
    );

    let en = run_cli(
        &[
            "demo",
            "--allow-unsafe-execution",
            "--brief",
            "--lang",
            "en",
        ],
        None,
    );
    assert_eq!(
        en.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&en.stderr)
    );
    let en_out = String::from_utf8_lossy(&en.stdout);
    assert!(!en_out.contains('\x1b'));
    let en_lines: Vec<&str> = en_out.trim().lines().collect();
    assert!((3..=5).contains(&en_lines.len()), "en_out={en_out}");
    assert!(
        en_lines[0].starts_with("[OK] Proof verified"),
        "en_out={en_out}"
    );

    let conflict = run_cli(
        &["demo", "--allow-unsafe-execution", "--brief", "--json"],
        None,
    );
    assert_eq!(conflict.status.code(), Some(64));
}

#[test]
fn replay_brief_valid_tampered_and_flag_conflict() {
    let tmp = TempDir::new("replay-brief");
    let manifest = build_sealed_manifest();
    let valid_path = tmp.path().join("preuve.json");
    fs::write(
        &valid_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let valid_str = valid_path.to_string_lossy().into_owned();

    let fr = run_cli(&["replay", &valid_str, "--brief", "--lang", "fr"], None);
    assert_eq!(
        fr.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&fr.stderr)
    );
    let fr_out = String::from_utf8_lossy(&fr.stdout);
    assert!(!fr_out.contains('\x1b'));
    assert!(
        fr_out.starts_with("[OK] Preuve validee (1/3 tests retenus)"),
        "fr_out={fr_out}"
    );
    assert!(fr_out.contains("strong_test"), "fr_out={fr_out}");
    assert!(fr_out.contains("weak_test"), "fr_out={fr_out}");
    assert!(fr_out.contains("crash_test"), "fr_out={fr_out}");

    let en = run_cli(&["replay", &valid_str, "--brief", "--lang", "en"], None);
    assert_eq!(en.status.code(), Some(0));
    let en_out = String::from_utf8_lossy(&en.stdout);
    assert!(
        en_out.starts_with("[OK] Proof verified (1/3 tests selected)"),
        "en_out={en_out}"
    );

    // Tamper artifactDigest
    let mut tampered = manifest.clone();
    tampered["artifactDigest"] = Value::String(
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string(),
    );
    let tampered_path = tmp.path().join("tampered.json");
    fs::write(
        &tampered_path,
        serde_json::to_string_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let tampered_str = tampered_path.to_string_lossy().into_owned();

    let bad = run_cli(&["replay", &tampered_str, "--brief", "--lang", "fr"], None);
    assert_eq!(bad.status.code(), Some(4));
    let bad_out = String::from_utf8_lossy(&bad.stdout);
    assert!(bad_out.starts_with("[NON]"), "bad_out={bad_out}");
    assert!(bad_out.contains("sceau altere"), "bad_out={bad_out}");

    // --brief + --json => exit 64
    let conflict = run_cli(&["replay", &valid_str, "--brief", "--json"], None);
    assert_eq!(conflict.status.code(), Some(64));
}

#[test]
fn doctor_brief_in_fr_and_en_and_flag_conflict() {
    let tmp = TempDir::new("doctor-brief");
    fs::write(
        tmp.path().join("package.json"),
        r#"{"name":"sample","type":"module","scripts":{"test":"node --test"}}"#,
    )
    .unwrap();
    fs::write(tmp.path().join("package-lock.json"), "{}\n").unwrap();
    fs::create_dir_all(tmp.path().join("tests")).unwrap();
    fs::write(
        tmp.path().join("tests/sample.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('ok', () => assert.equal(1, 1));\n",
    )
    .unwrap();
    let root_str = tmp.path().to_string_lossy().into_owned();

    let fr = run_cli(&["doctor", &root_str, "--brief", "--lang", "fr"], None);
    assert_eq!(
        fr.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&fr.stderr)
    );
    let fr_out = String::from_utf8_lossy(&fr.stdout);
    assert!(!fr_out.contains('\x1b'));
    assert!(fr_out.starts_with("[OK]"), "fr_out={fr_out}");

    let en = run_cli(&["doctor", &root_str, "--brief", "--lang", "en"], None);
    assert_eq!(en.status.code(), Some(0));
    let en_out = String::from_utf8_lossy(&en.stdout);
    assert!(en_out.starts_with("[OK]"), "en_out={en_out}");

    let conflict = run_cli(&["doctor", &root_str, "--brief", "--json"], None);
    assert_eq!(conflict.status.code(), Some(64));
}

#[test]
fn hooks_for_claude_code_cursor_codex_and_git() {
    let tmp = TempDir::new("hooks-e2e");
    let root_str = tmp.path().to_string_lossy().into_owned();

    // 1. Missing manifest -> advisory, exit 0 for all harnesses
    let claude_missing = run_cli(
        &["hook", "claude-code", "--lang", "en"],
        Some(
            json!({
                "cwd": root_str,
                "hook_event_name": "Stop"
            })
            .to_string()
            .as_bytes(),
        ),
    );
    assert_eq!(claude_missing.status.code(), Some(0));
    let cm_json: Value = serde_json::from_slice(&claude_missing.stdout).expect("claude json");
    assert_eq!(cm_json["continue"], true);
    assert!(cm_json["systemMessage"].as_str().is_some());
    assert!(
        cm_json.get("hookSpecificOutput").is_none(),
        "advisory Stop hook must not emit hookSpecificOutput.additionalContext"
    );

    let codex_missing = run_cli(
        &["hook", "codex", "--root", &root_str, "--lang", "en"],
        None,
    );
    assert_eq!(codex_missing.status.code(), Some(0));
    let cx_missing: Value = serde_json::from_slice(&codex_missing.stdout).expect("codex json");
    assert_eq!(cx_missing["status"], "missing");

    // 2. Valid manifest auto-discovered in `.assertledger/last-manifest.json`
    let manifest = build_sealed_manifest();
    fs::create_dir_all(tmp.path().join(".assertledger")).unwrap();
    fs::write(
        tmp.path().join(".assertledger/last-manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let claude_ok = run_cli(
        &["hook", "claude-code", "--lang", "fr"],
        Some(
            json!({
                "cwd": root_str,
                "hook_event_name": "PostToolUse"
            })
            .to_string()
            .as_bytes(),
        ),
    );
    assert_eq!(claude_ok.status.code(), Some(0));
    let co_json: Value = serde_json::from_slice(&claude_ok.stdout).expect("claude ok json");
    assert_eq!(co_json["continue"], true);
    assert_eq!(
        co_json["hookSpecificOutput"]["hookEventName"],
        "PostToolUse"
    );
    assert!(
        co_json["systemMessage"]
            .as_str()
            .unwrap()
            .starts_with("[OK] Preuve validee")
    );

    let cursor_ok = run_cli(
        &["hook", "cursor", "--root", &root_str, "--lang", "en"],
        None,
    );
    assert_eq!(cursor_ok.status.code(), Some(0));
    let cu_json: Value = serde_json::from_slice(&cursor_ok.stdout).expect("cursor ok json");
    assert_eq!(cu_json["continue"], true);
    assert!(
        cu_json["userMessage"]
            .as_str()
            .unwrap()
            .starts_with("[OK] Proof verified")
    );
    assert_eq!(cu_json["userMessage"], cu_json["agentMessage"]);

    let codex_ok = run_cli(
        &["hook", "codex", "--root", &root_str, "--lang", "en"],
        None,
    );
    assert_eq!(codex_ok.status.code(), Some(0));
    let cx_json: Value = serde_json::from_slice(&codex_ok.stdout).expect("codex ok json");
    assert_eq!(cx_json["status"], "ok");
    assert!(
        cx_json["summary"]
            .as_str()
            .unwrap()
            .starts_with("[OK] Proof verified")
    );

    let git_ok = run_cli(&["hook", "git", "--root", &root_str, "--lang", "fr"], None);
    assert_eq!(git_ok.status.code(), Some(0));
    let git_text = String::from_utf8_lossy(&git_ok.stdout);
    assert!(
        git_text.starts_with("[OK] Preuve validee"),
        "git_text={git_text}"
    );

    // 3. Tampered manifest -> non-strict still advisory (exit 0), --strict blocks!
    let mut tampered = manifest;
    tampered["decisionDigest"] = Value::String(
        "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string(),
    );
    fs::write(
        tmp.path().join(".assertledger/last-manifest.json"),
        serde_json::to_string_pretty(&tampered).unwrap(),
    )
    .unwrap();

    // Claude non-strict: continue true, exit 0
    let claude_adv = run_cli(
        &["hook", "claude-code", "--root", &root_str, "--lang", "en"],
        Some(b"not-json-stdin"),
    );
    assert_eq!(claude_adv.status.code(), Some(0));
    let ca_json: Value = serde_json::from_slice(&claude_adv.stdout).expect("claude adv json");
    assert_eq!(ca_json["continue"], true);
    assert!(
        ca_json["systemMessage"]
            .as_str()
            .unwrap()
            .starts_with("[FAIL]")
    );

    // Claude --strict: continue false, exit 2
    let claude_strict = run_cli(
        &[
            "hook",
            "claude-code",
            "--root",
            &root_str,
            "--strict",
            "--lang",
            "fr",
        ],
        None,
    );
    assert_eq!(claude_strict.status.code(), Some(2));
    let cs_json: Value = serde_json::from_slice(&claude_strict.stdout).expect("claude strict json");
    assert_eq!(cs_json["continue"], false);
    assert!(
        cs_json["systemMessage"]
            .as_str()
            .unwrap()
            .starts_with("[NON]")
    );

    // Cursor --strict: continue false, exit 2
    let cursor_strict = run_cli(
        &[
            "hook", "cursor", "--root", &root_str, "--strict", "--lang", "en",
        ],
        None,
    );
    assert_eq!(cursor_strict.status.code(), Some(2));
    let cus_json: Value =
        serde_json::from_slice(&cursor_strict.stdout).expect("cursor strict json");
    assert_eq!(cus_json["continue"], false);

    // Codex --strict: status failed, exit 1
    let codex_strict = run_cli(
        &[
            "hook", "codex", "--root", &root_str, "--strict", "--lang", "en",
        ],
        None,
    );
    assert_eq!(codex_strict.status.code(), Some(1));
    let cxs_json: Value = serde_json::from_slice(&codex_strict.stdout).expect("codex strict json");
    assert_eq!(cxs_json["status"], "failed");

    // Git --strict: plain text, exit 1
    let git_strict = run_cli(
        &[
            "hook", "git", "--root", &root_str, "--strict", "--lang", "en",
        ],
        None,
    );
    assert_eq!(git_strict.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&git_strict.stdout).starts_with("[FAIL]"));
}

#[test]
fn plug_and_unplug_cli_end_to_end() {
    let tmp = TempDir::new("plug-cli");
    fs::create_dir_all(tmp.path().join(".claude")).unwrap();
    fs::create_dir_all(tmp.path().join(".git/hooks")).unwrap();
    let root_str = tmp.path().to_string_lossy().into_owned();

    // Dry-run JSON
    let dry = run_cli(&["plug", &root_str, "--dry-run", "--json"], None);
    assert_eq!(
        dry.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry.stdout).expect("plug dry json");
    assert_eq!(dry_json["status"], "DRY_RUN");
    assert_eq!(dry_json["mode"], "dry-run");
    assert!(!tmp.path().join(".mcp.json").exists());

    // Write + --brief FR
    let write_fr = run_cli(
        &["plug", &root_str, "--write", "--brief", "--lang", "fr"],
        None,
    );
    assert_eq!(
        write_fr.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&write_fr.stderr)
    );
    let write_out = String::from_utf8_lossy(&write_fr.stdout);
    assert!(
        write_out.starts_with("[OK] AssertLedger branche"),
        "write_out={write_out}"
    );
    assert!(tmp.path().join(".mcp.json").is_file());
    assert!(tmp.path().join(".claude/settings.json").is_file());
    assert!(
        tmp.path()
            .join(".agents/skills/assertledger/SKILL.md")
            .is_file()
    );
    assert!(tmp.path().join(".git/hooks/pre-push").is_file());
    assert!(tmp.path().join(".assertledger/plug.lock.json").is_file());

    // Unplug --write --brief EN
    let unplug_en = run_cli(
        &["unplug", &root_str, "--write", "--brief", "--lang", "en"],
        None,
    );
    assert_eq!(
        unplug_en.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&unplug_en.stderr)
    );
    let unplug_out = String::from_utf8_lossy(&unplug_en.stdout);
    assert!(
        unplug_out.starts_with("[OK] AssertLedger unplugged cleanly"),
        "unplug_out={unplug_out}"
    );
    assert!(!tmp.path().join(".mcp.json").exists());
    assert!(!tmp.path().join(".claude/settings.json").exists());
    assert!(
        !tmp.path()
            .join(".agents/skills/assertledger/SKILL.md")
            .exists()
    );
    assert!(!tmp.path().join(".git/hooks/pre-push").exists());
    assert!(!tmp.path().join(".assertledger/plug.lock.json").exists());
}
