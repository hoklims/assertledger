//! End-to-end contract between `assertledger verify --out .assertledger/last-manifest.json`
//! and the strict hooks:
//! - a proof produced from a clean checkout is bound to `HEAD` and satisfies `hook git --strict`;
//! - a proof whose binding would be false is never bound, and says why;
//! - writing or committing the evidence itself never invalidates it, anything else does;
//! - strict turn-end (`Stop`) hooks block on broken evidence, not on work in progress.

#![forbid(unsafe_code)]
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "Integration test fixture helpers"
)]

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
        // macOS keeps its temporary directory behind a symbolic link, which `--out` refuses.
        #[cfg(unix)]
        let path = fs::canonicalize(path).expect("real temp repo");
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
        self.run_request(out, self.request(reference_files, candidate))
    }

    fn request(&self, reference_files: Value, candidate: &str) -> Value {
        json!({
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
        })
    }

    fn run_request(&self, out: &str, request: Value) -> Output {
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

    // Untracked files are not part of the commit, nor of the campaign.
    repo.write("tests/broken.test.js", "throw new Error('untracked');\n");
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
    let cases: [(&str, &str, Prepare); 2] = [
        ("dirty", "uncommitted changes", |repo| {
            repo.write("src/is-even.js", &format!("{SOURCE}// local edit\n"));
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
fn an_edit_during_the_campaign_does_not_invalidate_the_proof_of_the_commit() {
    let repo = Repo::new("moving");
    // Stands in for someone breaking the checkout while the campaign runs.
    let source = serde_json::to_string(&repo.path.join("src/is-even.js")).expect("js string");
    let candidate = format!(
        "import {{ writeFileSync }} from \"node:fs\";\nwriteFileSync({source}, \"export const broken = 1;\");\n{CANDIDATE}"
    );
    let output = repo.run_verify(GATE_MANIFEST, json!([]), &candidate);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert!(
        fs::read_to_string(repo.path.join("src/is-even.js"))
            .expect("read")
            .contains("broken"),
        "the edit must happen"
    );
    assert_eq!(repo.push_gate(), Some(1), "the checkout is modified");
    repo.git(&["checkout", "-q", "--", "src"]);
    assert_eq!(repo.push_gate(), Some(0), "the commit itself is proven");
}

#[test]
fn a_cargo_campaign_is_bound_to_its_commit() {
    let library = |body: &str| {
        format!(
            "pub fn clamp(px: i32) -> i32 {{ {body} }}\n#[cfg(test)]\nmod tests {{\n    #[test]\n    fn keeps() {{ assert_eq!(super::clamp(64), 64); }}\n}}\n"
        )
    };
    let repo = Repo::new("cargo");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo.write(
        "Cargo.lock",
        "version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    repo.write("src/lib.rs", &library("px.max(16)"));
    repo.commit("cargo package");
    // Cargo's own output is untracked and must not matter.
    repo.write("target/debug/leftover.txt", "build output\n");

    let mut request = repo.request(json!([]), CANDIDATE);
    request["schemaVersion"] = json!("6.0.0");
    request["repository"] = json!({
        "root": repo.root(), "exclude": [], "includeDependencies": false, "git": "excluded",
        "snapshot": "repository", "include": []
    });
    request["adapter"] =
        json!({ "kind": "cargo-test", "executable": "cargo", "baseTests": ["tests::keeps"] });
    request["isolation"]["environmentAllowlist"] = json!([
        "PATH",
        "SystemRoot",
        "WINDIR",
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
        "CARGO_HOME",
        "RUSTUP_HOME"
    ]);
    request["candidateRoots"] = json!(["tests"]);
    request["budgets"]["timeoutMsPerExecution"] = json!(120_000);
    request["worlds"][1]["files"] = json!([{ "path": "src/lib.rs", "content": library("px") }]);
    request["worlds"][2]["files"] =
        json!([{ "path": "src/lib.rs", "content": library("if px < 16 { 16 } else { px }") }]);
    request["candidates"][0]["files"] = json!([{
        "path": "tests/clamp.rs",
        "content": "#[test]\nfn clamps_small_sizes() { assert_eq!(demo::clamp(4), 16); }\n"
    }]);
    let output = repo.run_request(GATE_MANIFEST, request);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        stderr_of(&output)
    );
    assert_eq!(repo.push_gate(), Some(0));
}

/// Runs `request`, restores a clean checkout, and requires that the push gate refuses the result
/// after `verify` said `expected`.
fn assert_never_accepted(repo: &Repo, label: &str, expected: &str, request: Value) {
    let output = repo.run_request(GATE_MANIFEST, request);
    let stderr = stderr_of(&output);
    assert!(stderr.contains(expected), "{label}: {stderr}");
    repo.git(&["reset", "-q", "--hard"]);
    assert_eq!(
        repo.push_gate(),
        Some(1),
        "{label}: a proof that is not about HEAD must be refused"
    );
}

#[test]
fn a_campaign_on_part_of_the_checkout_is_not_a_proof_of_head() {
    // A verified toy project inside an ignored location of an otherwise clean checkout.
    for location in [".assertledger/scratch", "ignored/scratch"] {
        let repo = Repo::new("nested-root");
        repo.write(".gitignore", "ignored/\n");
        repo.commit("ignore");
        for (rel, content) in [
            ("package.json", "{ \"type\": \"module\" }\n"),
            ("src/is-even.js", SOURCE),
            ("tests/base.test.js", BASE_TEST),
        ] {
            repo.write(&format!("{location}/{rel}"), content);
        }
        let mut request = repo.request(json!([]), CANDIDATE);
        request["repository"]["root"] = json!(repo.path.join(location).to_string_lossy());
        assert_never_accepted(&repo, location, "not this whole repository", request);
    }

    // A tracked file is left out of the snapshot, by request or by a built-in exclusion.
    let repo = Repo::new("excluded");
    repo.write(
        "tests/broken-setup.js",
        "throw new Error('broken at HEAD');\n",
    );
    repo.commit("tracked file the campaign would rather not see");
    let mut request = repo.request(json!([]), CANDIDATE);
    request["repository"]["exclude"] = json!([".git", "broken-setup.js"]);
    assert_never_accepted(
        &repo,
        "exclude",
        "leaves out the committed file tests/broken-setup.js",
        request,
    );

    let repo = Repo::new("heavy-exclude");
    repo.write("target/tracked.txt", "tracked\n");
    repo.commit("tracked file under a default exclusion");
    let request = repo.request(json!([]), CANDIDATE);
    assert_never_accepted(
        &repo,
        "default exclusion",
        "leaves out the committed file target/tracked.txt",
        request,
    );
}

#[test]
fn a_reference_that_only_works_in_this_working_directory_is_not_a_proof_of_head() {
    let depends_on_helper = format!("import \"./generated.js\";\n{SOURCE}");
    let repo = Repo::new("ignored-module");
    repo.write(".gitignore", "generated.js\n");
    repo.write("src/is-even.js", &depends_on_helper);
    repo.commit("import a generated module");
    repo.write("src/generated.js", "export {};\n");
    let request = repo.request(json!([]), CANDIDATE);
    // It runs on the commit, where the module does not exist: the reference itself fails.
    assert_never_accepted(&repo, "ignored module", "committed content of", request);

    // The checkout is clean for Git, but its bytes are not the committed ones.
    let repo = Repo::new("filtered-bytes");
    let base = BASE_TEST.replace(
        "test(\"returns",
        "import { readFileSync } from \"node:fs\";\ntest(\"has CRLF\", () => assert.ok(readFileSync(\"src/is-even.js\", \"utf8\").includes(\"\\r\\n\")));\ntest(\"returns",
    );
    repo.write("tests/base.test.js", &base);
    repo.commit("byte-sensitive control");
    repo.git(&["config", "core.autocrlf", "true"]);
    fs::remove_file(repo.path.join("src/is-even.js")).expect("remove");
    repo.git(&["checkout", "-q", "--", "src/is-even.js"]);
    assert!(
        fs::read_to_string(repo.path.join("src/is-even.js"))
            .expect("read")
            .contains("\r\n"),
        "the working copy must hold converted bytes"
    );
    let request = repo.request(json!([]), CANDIDATE);
    assert_never_accepted(&repo, "converted bytes", "committed content of", request);
}

#[test]
fn a_commit_declared_by_the_request_author_is_not_a_binding() {
    let repo = Repo::new("declared-commit");
    repo.write("src/is-even.js", &format!("{SOURCE}// never committed\n"));
    for format in [
        "assertledger-git-regression/1",
        "assertledger-head-binding/1",
        "x",
    ] {
        let mut request = repo.request(json!([]), CANDIDATE);
        request["worlds"][0]["provenance"] =
            json!(json!({ "format": format, "commit": repo.head() }).to_string());
        let output = repo.run_request(GATE_MANIFEST, request);
        assert!(stderr_of(&output).contains("VERIFY_DECLARED_COMMIT_UNVERIFIED"));
        assert!(!repo.path.join(GATE_MANIFEST).exists(), "{format}");
        repo.git(&["stash", "-q"]);
        assert_eq!(repo.push_gate(), Some(1), "{format}");
        repo.git(&["stash", "pop", "-q"]);
    }
}

#[test]
fn a_submodule_bump_is_a_change_even_when_the_repository_hides_it() {
    let repo = Repo::new("submodule");
    let bump = |oid: char| {
        let info = format!("160000,{},vendor/lib", oid.to_string().repeat(40));
        repo.git(&["update-index", "--add", "--cacheinfo", &info]);
    };
    repo.verify(GATE_MANIFEST, json!([]));
    repo.write(
        ".gitmodules",
        "[submodule \"lib\"]\n\tpath = vendor/lib\n\turl = ./lib\n\tignore = all\n",
    );
    repo.git(&["add", ".gitmodules"]);
    bump('1');
    repo.git(&["commit", "-q", "-m", "add submodule"]);
    // Point the proof at this commit: only the freshness rule is under test.
    let bound = repo.head();
    bump('2');
    repo.git(&["commit", "-q", "-m", "bump submodule"]);
    let out = Command::new("git")
        .args(["diff-tree", "-r", "--name-only", &bound, &repo.head()])
        .current_dir(&repo.path)
        .output()
        .expect("spawn git");
    assert!(
        out.stdout.is_empty(),
        "the repository setting must hide the bump for this witness to mean anything"
    );
    assert!(
        !assertledger_engine_runtime::head_binding::commits_differ_only_by_evidence(
            &repo.path,
            &bound,
            &repo.head()
        ),
        "a hidden submodule bump is still a content change"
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

    // Outside an explicit turn end the strict contract is unchanged.
    for (harness, code) in [("claude-code", 2), ("cursor", 2), ("codex", 1)] {
        let other_event = repo.agent_hook(harness, "PostToolUse", "s");
        assert_eq!(other_event.status.code(), Some(code), "{harness}");
        let root = repo.root();
        let no_event = run_cli(&["hook", harness, "--root", &root, "--strict"], Some(b"{"));
        assert_eq!(
            no_event.status.code(),
            Some(code),
            "{harness} without event"
        );
    }
    assert_eq!(repo.push_gate(), Some(1));

    // Unbound and stale evidence is reported the same way as a dirty checkout.
    repo.verify(GATE_MANIFEST, json!([]));
    let unbound = repo.agent_hook("claude-code", "Stop", "unbound");
    assert_eq!(unbound.status.code(), Some(0), "unbound");
    repo.git(&["checkout", "-q", "--", "src"]);
    repo.verify(GATE_MANIFEST, json!([]));
    repo.write("src/is-even.js", &format!("{SOURCE}// next commit\n"));
    repo.commit("move on");
    let stale = repo.agent_hook("claude-code", "Stop", "stale");
    assert_eq!(stale.status.code(), Some(0), "stale");
    assert!(String::from_utf8_lossy(&stale.stdout).contains("HEAD moved"));

    // Broken evidence still blocks at turn end, and so does an intact refusal to verify.
    let weak = CANDIDATE.replace("assert.equal(isEven(2), true)", "assert.ok(true)");
    let refused = repo.run_verify(GATE_MANIFEST, json!([]), &weak);
    assert_ne!(refused.status.code(), Some(0));
    assert_ne!(repo.manifest()["decision"]["status"], "VERIFIED");
    assert_eq!(
        repo.agent_hook("claude-code", "Stop", "s").status.code(),
        Some(2),
        "evidence that is not VERIFIED"
    );
    repo.verify(GATE_MANIFEST, json!([]));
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

#[test]
fn dev_one_attempt_proof_is_refused_by_push_gate_and_advisory_on_stop_hooks() {
    let repo = Repo::new("dev-one-attempt");
    let mut request = repo.request(json!([]), CANDIDATE);
    request["policy"]["requiredAttempts"] = json!(1);
    let output = repo.run_request(GATE_MANIFEST, request);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        stderr_of(&output)
    );
    assert_eq!(repo.manifest()["policy"]["requiredAttempts"], 1);

    let git_out = run_cli(
        &[
            "hook",
            "git",
            "--root",
            &repo.root(),
            "--strict",
            "--lang",
            "en",
        ],
        None,
    );
    assert_eq!(
        git_out.status.code(),
        Some(1),
        "push gate must refuse dev proof"
    );
    let git_text = String::from_utf8_lossy(&git_out.stdout);
    assert!(
        git_text.contains("DEV_PROOF_NOT_RELEASE_SEALED"),
        "{git_text}"
    );

    for harness in ["claude-code", "cursor", "codex"] {
        let stop = repo.agent_hook(harness, "Stop", &format!("dev-{harness}"));
        assert_eq!(
            stop.status.code(),
            Some(0),
            "{harness}: Stop must stay advisory on intact 1-attempt dev proof"
        );
        let text = String::from_utf8_lossy(&stop.stdout);
        assert!(
            text.contains("[DEV / 1 attempt — not release-sealed]") && text.contains("2 attempts"),
            "{harness}: Stop must warn about 2-attempt release sealing: {text}"
        );
        assert!(!text.contains("\"continue\":false"), "{harness}: {text}");
    }
}
