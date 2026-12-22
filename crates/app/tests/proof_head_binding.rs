//! End-to-end contract between `assertledger verify --out .assertledger/last-manifest.json`
//! and the strict hooks:
//! - a proof produced from a clean checkout is bound to `HEAD` and satisfies `hook git --strict`;
//! - a proof whose binding would be false is never bound, and says why;
//! - writing or committing the evidence itself never invalidates it, anything else does;
//! - strict turn-end (`Stop`) hooks block on broken evidence, not on work in progress.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

const GATE_MANIFEST: &str = ".assertledger/last-manifest.json";
const SOURCE: &str = "export function isEven(value) {\n  return value % 2 === 0;\n}\n";
const BASE_TEST: &str = "import assert from \"node:assert/strict\";\nimport test from \"node:test\";\nimport { isEven } from \"../src/is-even.js\";\ntest(\"returns a boolean\", () => assert.equal(typeof isEven(1), \"boolean\"));\n";
const CANDIDATE: &str = "import assert from \"node:assert/strict\";\nimport test from \"node:test\";\nimport { isEven } from \"../../src/is-even.js\";\ntest(\"two is even\", () => assert.equal(isEven(2), true));\n";

struct Repo {
    path: PathBuf,
}

impl Repo {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "assertledger-head-binding-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp repo");
        let repo = Self { path };
        repo.git(&["init", "-q"]);
        repo.git(&["config", "core.autocrlf", "false"]);
        repo.write("package.json", "{ \"type\": \"module\" }\n");
        repo.write("src/is-even.js", SOURCE);
        repo.write("tests/base.test.js", BASE_TEST);
        repo.commit("initial");
        repo
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(&self.path)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn head(&self) -> String {
        let out = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&self.path)
            .output()
            .expect("spawn git");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.path.join(rel);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, content).expect("write");
    }

    fn commit(&self, message: &str) {
        self.git(&["add", "-A", "-f"]);
        self.git(&["commit", "-q", "-m", message]);
    }

    fn root(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }

    fn manifest(&self) -> Value {
        serde_json::from_slice(&fs::read(self.path.join(GATE_MANIFEST)).expect("read manifest"))
            .expect("manifest json")
    }

    fn reference_provenance(&self, manifest: &Value) -> String {
        manifest["evidenceContext"]["worlds"]
            .as_array()
            .expect("context worlds")
            .iter()
            .find(|w| w["id"] == "reference")
            .and_then(|w| w["provenance"].as_str())
            .expect("reference provenance")
            .to_string()
    }

    fn verify(&self, out: &str, reference_files: Value) -> Output {
        let output = self.run_verify(out, reference_files, CANDIDATE);
        assert_eq!(
            output.status.code(),
            Some(0),
            "verify must succeed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    fn run_verify(&self, out: &str, reference_files: Value, candidate: &str) -> Output {
        let request = json!({
            "schemaVersion": "1.0.0",
            "repository": { "root": self.root(), "exclude": [".git", "node_modules"] },
            "adapter": { "kind": "node-test", "executable": "node", "baseTestFiles": ["tests/base.test.js"] },
            "isolation": {
                "kind": "trusted-local",
                "acknowledgedUnsafeExecution": true,
                "environmentAllowlist": ["PATH", "SystemRoot", "WINDIR", "TEMP", "TMP"]
            },
            "candidateRoots": ["tests/candidates"],
            "budgets": {
                "maximumCandidates": 1, "maximumWorlds": 3, "maximumExecutions": 12,
                "maximumRepositoryFiles": 1000, "maximumRepositoryBytes": 10_000_000,
                "maximumWorldOverlayBytes": 100_000, "maximumCandidateBytes": 16_384,
                "maximumTotalCandidateBytes": 65_536, "timeoutMsPerExecution": 60_000,
                "maximumOutputBytes": 65_536
            },
            "policy": {
                "policyVersion": "1.0.0", "requiredAttempts": 2, "minimumTargetWeightPermille": 1000,
                "maximumSelectedCandidates": 1, "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
            },
            "worlds": [
                { "id": "reference", "kind": "REFERENCE", "required": true, "weight": 0,
                  "provenance": "declared by the author", "files": reference_files },
                { "id": "inverted", "kind": "TARGET", "required": true, "weight": 1, "provenance": "known fault",
                  "files": [{ "path": "src/is-even.js", "content": "export function isEven(value) {\n  return value % 2 === 1;\n}\n" }] },
                { "id": "bitwise", "kind": "NEUTRAL", "required": true, "weight": 0, "provenance": "equivalent",
                  "files": [{ "path": "src/is-even.js", "content": "export function isEven(value) {\n  return (value & 1) === 0;\n}\n" }] }
            ],
            "candidates": [{ "id": "strong", "files": [{ "path": "tests/candidates/strong.test.js", "content": candidate }] }]
        });
        let out_path = self.path.join(out);
        run_cli(
            &[
                "verify",
                "-",
                "--allow-unsafe-execution",
                "--out",
                &out_path.to_string_lossy(),
                "--brief",
                "--lang",
                "en",
            ],
            Some(request.to_string().as_bytes()),
        )
    }

    fn push_gate(&self) -> Option<i32> {
        run_cli(
            &[
                "hook",
                "git",
                "--root",
                &self.root(),
                "--strict",
                "--lang",
                "en",
            ],
            None,
        )
        .status
        .code()
    }

    fn agent_hook(&self, harness: &str, event: &str, session: &str) -> Output {
        let stdin = json!({ "cwd": self.root(), "hook_event_name": event, "session_id": session, "stop_hook_active": false });
        run_cli(
            &["hook", harness, "--strict", "--lang", "en"],
            Some(stdin.to_string().as_bytes()),
        )
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_cli(args: &[&str], stdin_data: Option<&[u8]>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_assertledger"))
        .args(args)
        .env_remove("ASSERTLEDGER_LANG")
        .env_remove("LC_ALL")
        .env_remove("LANG")
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn assertledger binary");
    if let Some(bytes) = stdin_data
        && let Some(mut handle) = child.stdin.take()
    {
        let _ = handle.write_all(bytes);
    }
    child.wait_with_output().expect("wait assertledger binary")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_manifest_file(path: &Path) {
    assert!(path.is_file(), "missing manifest: {}", path.display());
}

#[test]
fn verify_out_to_the_gate_manifest_binds_a_clean_head_and_satisfies_the_push_gate() {
    let repo = Repo::new("clean");
    repo.verify(GATE_MANIFEST, json!([]));

    let provenance: Value = serde_json::from_str(&repo.reference_provenance(&repo.manifest()))
        .expect("bound provenance must be structured");
    assert_eq!(provenance["commit"], repo.head());
    assert_eq!(provenance["declared"], "declared by the author");
    assert_eq!(repo.push_gate(), Some(0), "bound proof must pass the gate");

    // A reference overlay identical to HEAD does not change the reference tree.
    repo.verify(
        GATE_MANIFEST,
        json!([{ "path": "src/is-even.js", "content": SOURCE }]),
    );
    assert_eq!(repo.push_gate(), Some(0));
}

#[test]
fn verify_never_claims_head_when_the_reference_world_is_not_head() {
    type Prepare = fn(&Repo) -> Value;
    let cases: [(&str, &str, Prepare); 3] = [
        ("dirty", "src/is-even.js", |repo| {
            repo.write("src/is-even.js", &format!("{SOURCE}// local edit\n"));
            json!([])
        }),
        ("untracked", "src/helper.js", |repo| {
            repo.write("src/helper.js", "export const helper = 1;\n");
            json!([])
        }),
        (
            "overlay",
            "src/is-even.js",
            |_| json!([{ "path": "src/is-even.js", "content": format!("{SOURCE}// not at HEAD\n") }]),
        ),
    ];
    for (label, offending, prepare) in cases {
        let repo = Repo::new(label);
        let overlay = prepare(&repo);
        let output = repo.verify(GATE_MANIFEST, overlay);
        assert_eq!(
            repo.reference_provenance(&repo.manifest()),
            "declared by the author",
            "{label}: must keep the declared provenance"
        );
        let stderr = stderr_of(&output);
        assert!(
            stderr.contains("not bound to HEAD") && stderr.contains(offending),
            "{label}: must say why the proof is unbound, got: {stderr}"
        );
        // Even after restoring a clean checkout, the proof stays refused.
        repo.git(&["stash", "-q", "--include-untracked", "--", "src"]);
        assert_eq!(repo.push_gate(), Some(1), "{label}: gate must still block");
    }
}

#[test]
fn verify_refuses_to_seal_a_binding_when_the_checkout_changes_during_the_campaign() {
    let repo = Repo::new("moving");
    // Stands in for someone editing the checkout while the campaign runs.
    let late = serde_json::to_string(&repo.path.join("src/late.js")).expect("js string");
    let candidate = format!(
        "import {{ writeFileSync }} from \"node:fs\";\nwriteFileSync({late}, \"export {{}};\");\n{CANDIDATE}"
    );
    let output = repo.run_verify(GATE_MANIFEST, json!([]), &candidate);
    assert!(
        repo.path.join("src/late.js").is_file(),
        "the edit must happen"
    );
    assert_ne!(output.status.code(), Some(0));
    assert!(stderr_of(&output).contains("VERIFY_HEAD_CHANGED_DURING_CAMPAIGN"));
    assert!(
        !repo.path.join(GATE_MANIFEST).exists(),
        "a claim that no longer holds must not reach the gate"
    );
}

#[test]
fn verify_to_another_path_is_left_unbound_and_untouched() {
    let repo = Repo::new("elsewhere");
    let output = repo.verify("proof-out/custom.json", json!([]));
    let path = repo.path.join("proof-out/custom.json");
    assert_manifest_file(&path);
    let manifest: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        repo.reference_provenance(&manifest),
        "declared by the author"
    );
    assert!(!stderr_of(&output).contains("not bound to HEAD"));
}

#[test]
fn evidence_outputs_never_invalidate_the_proof_but_any_other_change_does() {
    let repo = Repo::new("tracked-evidence");
    // The evidence file is tracked, as in repositories that commit their proof.
    repo.write(GATE_MANIFEST, "{}\n");
    repo.write(".assertledger/report.html", "old\n");
    repo.commit("track evidence");

    repo.verify(GATE_MANIFEST, json!([]));
    assert_eq!(repo.push_gate(), Some(0), "rewriting tracked evidence");
    repo.write(".assertledger/report.html", "new\n");
    repo.commit("refresh evidence");
    assert_eq!(repo.push_gate(), Some(0), "committing only evidence");

    // A lookalike next to the evidence is ordinary content.
    repo.write(".assertledger/last-manifest.json.js", "export {};\n");
    repo.git(&["add", "-f", ".assertledger/last-manifest.json.js"]);
    assert_eq!(repo.push_gate(), Some(1), "staged lookalike");
    repo.commit("lookalike");
    assert_eq!(repo.push_gate(), Some(1), "committed lookalike");
    repo.git(&["reset", "-q", "--hard", "HEAD~1"]);
    assert_eq!(repo.push_gate(), Some(0), "back to the proven content");

    // Product code hidden behind a rename onto an evidence path must still count.
    repo.git(&["mv", "-f", "src/is-even.js", ".assertledger/report.html"]);
    assert_eq!(repo.push_gate(), Some(1), "staged rename from product code");
    repo.commit("rename product code away");
    assert_eq!(
        repo.push_gate(),
        Some(1),
        "committed rename from product code"
    );
    repo.git(&["reset", "-q", "--hard", "HEAD~1"]);

    repo.write("src/is-even.js", &format!("{SOURCE}// change\n"));
    assert_eq!(repo.push_gate(), Some(1), "uncommitted product change");
    repo.commit("product change");
    assert_eq!(repo.push_gate(), Some(1), "committed product change");
}

#[test]
fn strict_stop_hooks_block_broken_evidence_but_not_work_in_progress() {
    let repo = Repo::new("stop");
    repo.verify(GATE_MANIFEST, json!([]));
    // An agent is in the middle of an edit when its turn ends.
    repo.write("src/is-even.js", &format!("{SOURCE}// in progress\n"));

    for harness in ["claude-code", "cursor", "codex"] {
        let first = repo.agent_hook(harness, "Stop", harness);
        assert_eq!(
            first.status.code(),
            Some(0),
            "{harness}: Stop must not block"
        );
        let text = String::from_utf8_lossy(&first.stdout).into_owned();
        assert!(
            text.contains("push"),
            "{harness}: must say what is still gated: {text}"
        );
        assert!(!text.contains("\"continue\":false"), "{harness}: {text}");
    }
    let again = repo.agent_hook("claude-code", "Stop", "claude-code");
    assert_eq!(again.status.code(), Some(0));
    let again = repo.agent_hook("claude-code", "Stop", "claude-code");
    assert!(
        again.stdout.is_empty(),
        "an unchanged state is reported once per session"
    );

    // Outside turn end the strict contract is unchanged.
    assert_eq!(
        repo.agent_hook("claude-code", "PostToolUse", "s")
            .status
            .code(),
        Some(2)
    );
    assert_eq!(repo.push_gate(), Some(1));

    // Broken evidence still blocks at turn end.
    let mut tampered = repo.manifest();
    tampered["decisionDigest"] = Value::String(format!("sha256:{}", "f".repeat(64)));
    repo.write(GATE_MANIFEST, &tampered.to_string());
    assert_eq!(
        repo.agent_hook("claude-code", "Stop", "s").status.code(),
        Some(2),
        "tampered evidence"
    );
    fs::remove_file(repo.path.join(GATE_MANIFEST)).expect("remove manifest");
    assert_eq!(
        repo.agent_hook("claude-code", "Stop", "s").status.code(),
        Some(2),
        "missing evidence"
    );
}
