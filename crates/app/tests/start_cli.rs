#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_assertledger"))
}

fn temp_repo(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "assertledger-start-test-{label}-{}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp repo");
    dir
}

#[test]
fn start_defaults_to_safe_read_only_modernization_dashboard_in_fr_and_en() {
    let dir = temp_repo("preview");
    fs::write(dir.join("package.json"), r#"{"name":"demo"}"#).expect("write package.json");

    let out_fr = Command::new(bin())
        .args(["start", ".", "--lang", "fr"])
        .current_dir(&dir)
        .output()
        .expect("run start fr");
    assert!(out_fr.status.success());
    let text_fr = String::from_utf8_lossy(&out_fr.stdout);
    // Piped stdout must never emit ANSI codes
    assert!(!text_fr.contains('\x1b'), "{text_fr}");
    assert!(text_fr.contains("Score de maturite"), "{text_fr}");
    assert!(
        text_fr.contains("[1/3] Doctor & Modernisation"),
        "{text_fr}"
    );
    assert!(
        text_fr.contains("[2/3] Passe de verification (nouveau projet)"),
        "{text_fr}"
    );
    assert!(
        text_fr.contains("[3/3] Prochaine passe recommandee"),
        "{text_fr}"
    );
    assert!(
        text_fr.contains("--write --allow-unsafe-execution --open"),
        "{text_fr}"
    );
    // Zero files modified without --write
    assert!(!dir.join(".agents").exists());
    assert!(!dir.join(".mcp.json").exists());

    let out_en = Command::new(bin())
        .args(["start", ".", "--lang", "en"])
        .current_dir(&dir)
        .output()
        .expect("run start en");
    assert!(out_en.status.success());
    let text_en = String::from_utf8_lossy(&out_en.stdout);
    assert!(text_en.contains("Maturity score"), "{text_en}");
    assert!(
        text_en.contains("[1/3] Doctor & Modernization"),
        "{text_en}"
    );
    assert!(text_en.contains("[3/3] Recommended Next Pass"), "{text_en}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn start_write_demo_gate_matrix_and_shell_safe_quoting() {
    let dir = temp_repo("full");
    fs::create_dir_all(dir.join(".git/hooks")).expect("create .git/hooks");
    fs::write(dir.join("package.json"), r#"{"name":"demo"}"#).expect("write package.json");
    let report = dir.join("rapport.html");

    // Full onboarding: plug + run fixture demo + write Simple View HTML + JSON output
    let out = Command::new(bin())
        .args([
            "start",
            ".",
            "--write",
            "--allow-unsafe-execution",
            "--out",
            report.to_str().expect("utf8 path"),
            "--json",
        ])
        .current_dir(&dir)
        .output()
        .expect("run start full json");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: Value = serde_json::from_slice(&out.stdout).expect("pure json output");
    assert_eq!(parsed["schemaVersion"], "1.0.0");
    assert_eq!(parsed["step1Doctor"]["status"], "OK");
    assert!(parsed["step1Doctor"]["error"].is_null());
    assert_eq!(parsed["step1Doctor"]["gateEnabled"], false);
    assert_eq!(parsed["maturity"]["maxScore"], 5);
    assert_eq!(parsed["step2Plug"]["mode"], "write");
    assert_eq!(parsed["step2Plug"]["status"], "WRITTEN");
    assert_eq!(parsed["step2Plug"]["gate"], false);
    assert_eq!(parsed["step3Proof"]["mode"], "fixture-demo");
    assert_eq!(parsed["step3Proof"]["isolation"], "UNSANDBOXED");
    assert_eq!(parsed["step3Proof"]["scope"], "SHIPPED_FIXTURE_ONLY");
    assert_eq!(parsed["step3Proof"]["valid"], true);
    assert_eq!(
        parsed["maturity"]["checks"]["validProofPresent"], false,
        "shipped fixture demo must stay separate from repository proof readiness"
    );
    assert!(report.is_file(), "Simple View HTML report must be written");
    assert!(dir.join(".agents/skills/assertledger/SKILL.md").is_file());
    assert!(dir.join(".mcp.json").is_file());

    // Promote hooks to blocking --gate via `start --write --gate`
    let gated = Command::new(bin())
        .args(["start", ".", "--write", "--gate", "--json"])
        .current_dir(&dir)
        .output()
        .expect("run start --write --gate");
    assert!(gated.status.success());
    let gated_json: Value = serde_json::from_slice(&gated.stdout).expect("gated json");
    assert_eq!(gated_json["step1Doctor"]["gateEnabled"], true);
    assert_eq!(
        gated_json["maturity"]["checks"]["blockingGateEnabled"],
        true
    );
    assert!(
        fs::read_to_string(dir.join(".git/hooks/pre-push"))
            .unwrap()
            .contains("--strict")
    );

    // Running start with an explicit repository path containing spaces preserves shell-safe single
    // quotes in follow-up commands and renders the 3-Worlds terminal matrix on fixture demo.
    let other_dir = temp_repo("caller-cwd");
    let explicit_repo = temp_repo("explicit target");
    fs::write(explicit_repo.join("package.json"), r#"{"name":"target"}"#).expect("write pkg");
    let explicit_str = explicit_repo.to_string_lossy().into_owned();
    let cross_dir = Command::new(bin())
        .args(["start", &explicit_str, "--lang", "en"])
        .current_dir(&other_dir)
        .output()
        .expect("run start from another dir");
    assert!(cross_dir.status.success());
    let cross_text = String::from_utf8_lossy(&cross_dir.stdout);
    assert!(
        cross_text.contains(&format!("assertledger start '{explicit_str}' --write")),
        "follow-up command must preserve shell-safe quoted target repo path: {cross_text}"
    );

    let human_demo = Command::new(bin())
        .args([
            "start",
            &explicit_str,
            "--allow-unsafe-execution",
            "--lang",
            "en",
        ])
        .current_dir(&other_dir)
        .output()
        .expect("run human demo");
    assert!(human_demo.status.success());
    let human_text = String::from_utf8_lossy(&human_demo.stdout);
    assert!(
        human_text.contains("UNSANDBOXED"),
        "human fixture demo output must disclose UNSANDBOXED: {human_text}"
    );
    assert!(
        human_text.contains("[2/3] 3-Worlds Matrix"),
        "human demo must render the 3-Worlds terminal matrix: {human_text}"
    );
    assert!(
        human_text.contains("● SELECTED"),
        "matrix must highlight selected candidate: {human_text}"
    );

    let _ = fs::remove_dir_all(&other_dir);
    let _ = fs::remove_dir_all(&explicit_repo);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn start_help_gate_without_write_and_invalid_flags_return_expected_exit_codes() {
    let help = Command::new(bin())
        .args(["start", "--help"])
        .output()
        .expect("run start --help");
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage: assertledger start"));

    let gate_no_write = Command::new(bin())
        .args(["start", "--gate"])
        .output()
        .expect("run start --gate");
    assert_eq!(gate_no_write.status.code(), Some(64));

    let bad = Command::new(bin())
        .args(["start", "--bogus-flag"])
        .output()
        .expect("run start --bogus-flag");
    assert_eq!(bad.status.code(), Some(64));
}

#[test]
fn start_ignores_config_file_uses_container_flags_and_handles_proof_errors() {
    let dir = temp_repo("codex-regressions");
    fs::create_dir_all(dir.join(".git/hooks")).expect("mkdir .git/hooks");
    fs::write(dir.join("package.json"), r#"{"name":"regress"}"#).expect("write pkg");
    // Config file must NOT be suggested as a verification campaign
    fs::write(
        dir.join("assertledger.config.json"),
        r#"{"schemaVersion":"1.0.0","defaultProfile":"strict"}"#,
    )
    .expect("write config");

    let cfg_only = Command::new(bin())
        .args(["start", "--json", "--lang", "en"])
        .current_dir(&dir)
        .output()
        .expect("run start with config only");
    assert!(cfg_only.status.success());
    let cfg_json: Value = serde_json::from_slice(&cfg_only.stdout).expect("parse json");
    assert!(
        cfg_json["step1Doctor"]["campaignFile"].is_null(),
        "assertledger.config.json must not be treated as a campaign file: {cfg_json}"
    );

    // Container campaign must NOT recommend --allow-unsafe-execution
    fs::write(
        dir.join("request.json"),
        r#"{"worlds":[],"candidates":[],"isolation":{"kind":"container","image":"node:22"}}"#,
    )
    .expect("write container request");
    let container_run = Command::new(bin())
        .args(["start", "--json", "--lang", "en"])
        .current_dir(&dir)
        .output()
        .expect("run start with container campaign");
    assert!(container_run.status.success());
    let container_json: Value = serde_json::from_slice(&container_run.stdout).expect("parse json");
    assert_eq!(
        container_json["step1Doctor"]["campaignFile"],
        "request.json"
    );
    let cmds: Vec<String> = container_json["nextCommands"]
        .as_array()
        .expect("nextCommands")
        .iter()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect();
    assert!(
        cmds.iter()
            .any(|c| c == "assertledger verify request.json --json > manifest.json"),
        "container campaign should omit --allow-unsafe-execution and save manifest.json: {cmds:?}"
    );

    // Cross-directory invocation must cd into the inspected repo before running verify
    let caller = temp_repo("verify-cross-cwd");
    let cross_verify = Command::new(bin())
        .args([
            "start",
            dir.to_str().expect("utf8"),
            "--json",
            "--lang",
            "en",
        ])
        .current_dir(&caller)
        .output()
        .expect("cross-dir start with campaign");
    assert!(cross_verify.status.success());
    let cross_json: Value = serde_json::from_slice(&cross_verify.stdout).expect("parse json");
    let cross_cmds: Vec<String> = cross_json["nextCommands"]
        .as_array()
        .expect("nextCommands")
        .iter()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect();
    assert!(
        cross_cmds.iter().any(|c| c.starts_with("cd ")
            && c.ends_with("&& assertledger verify request.json --json > manifest.json")),
        "cross-dir campaign command must run from inspected repo: {cross_cmds:?}"
    );
    let _ = fs::remove_dir_all(&caller);

    // Plug with --gate, then place a corrupt manifest: must NOT claim hardened!
    let plug_gate = Command::new(bin())
        .args(["start", "--write", "--gate", "--lang", "en"])
        .current_dir(&dir)
        .output()
        .expect("plug with gate");
    assert!(plug_gate.status.success());

    fs::write(dir.join("preuve.json"), "{not valid json").expect("write corrupt proof");
    let err_run = Command::new(bin())
        .args(["start", "--lang", "en"])
        .current_dir(&dir)
        .output()
        .expect("run start with corrupt proof");
    assert_eq!(err_run.status.code(), Some(2));
    let err_text = String::from_utf8_lossy(&err_run.stdout);
    assert!(
        !err_text.contains("Repository hardened"),
        "must never claim Repository hardened on proof error: {err_text}"
    );
    assert!(
        err_text.contains("Fix the error reported above"),
        "must render error recovery guidance: {err_text}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn start_and_doctor_survive_real_world_python_repo_with_venv_gitignore_and_binary() {
    let dir = temp_repo("real-world-crash-test");
    fs::create_dir_all(dir.join(".git/hooks")).expect("mkdir .git/hooks");
    fs::write(dir.join(".gitignore"), ".venv/\ncache_dir/\n").expect("write .gitignore");
    fs::write(
        dir.join("pyproject.toml"),
        "[project]\nname = \"battlebot\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .expect("pyproject");
    fs::create_dir_all(dir.join("src")).expect("src");
    fs::write(dir.join("src/engine.py"), "def step(): return 1\n").expect("engine.py");
    fs::create_dir_all(dir.join("tests")).expect("tests");
    fs::write(
        dir.join("tests/test_engine.py"),
        "import pytest\ndef test_step(): assert True\n",
    )
    .expect("test_engine.py");

    // Simulate noisy .venv + ignored cache + binary asset
    fs::create_dir_all(dir.join(".venv/Scripts")).expect(".venv");
    fs::write(dir.join(".venv/Scripts/python.exe"), [0u8; 4096]).expect("fake exe");
    fs::create_dir_all(dir.join("cache_dir")).expect("cache_dir");
    fs::write(dir.join("cache_dir/blob.bin"), [0u8; 512 * 1024]).expect("blob");

    // 1. `assertledger start --lang fr` MUST succeed and detect Python + pytest cleanly
    let start_fr = Command::new(bin())
        .args(["start", "--lang", "fr"])
        .current_dir(&dir)
        .output()
        .expect("run start fr");
    assert!(
        start_fr.status.success(),
        "start must never fail on real-world python repo: stdout={} stderr={}",
        String::from_utf8_lossy(&start_fr.stdout),
        String::from_utf8_lossy(&start_fr.stderr)
    );
    let text_fr = String::from_utf8_lossy(&start_fr.stdout);
    assert!(text_fr.contains("pytest"), "must detect pytest: {text_fr}");
    assert!(text_fr.contains("Python"), "must display Python: {text_fr}");
    assert!(
        !text_fr.contains("UNSUPPORTED_REPOSITORY_SYMLINK"),
        "must never crash with raw symlink error: {text_fr}"
    );

    // 2. `assertledger start --json` must expose languages + frameworks + zero errors
    let start_json = Command::new(bin())
        .args(["start", "--json", "--lang", "fr"])
        .current_dir(&dir)
        .output()
        .expect("run start json");
    assert!(start_json.status.success());
    let parsed: Value = serde_json::from_slice(&start_json.stdout).expect("parse json");
    assert_eq!(parsed["step1Doctor"]["status"], "OK");
    assert_eq!(parsed["step1Doctor"]["sourceFileCount"], 1);
    assert_eq!(parsed["step1Doctor"]["testFileCount"], 1);
    assert_eq!(parsed["step1Doctor"]["hasGitignore"], true);

    // 3. `assertledger doctor . --brief --lang fr` must NEVER fail with os error 5
    let doctor_fr = Command::new(bin())
        .args(["doctor", ".", "--brief", "--lang", "fr"])
        .current_dir(&dir)
        .output()
        .expect("run doctor brief fr");
    let doc_out = String::from_utf8_lossy(&doctor_fr.stdout);
    let doc_err = String::from_utf8_lossy(&doctor_fr.stderr);
    assert!(
        !doc_err.contains("os error 5"),
        "doctor must not fail with os error 5: stderr={doc_err}"
    );
    assert!(
        doc_out.contains("[INFO]") || doc_out.contains("[OK]") || doc_out.contains("[NON]"),
        "doctor --brief must emit readable French summary: stdout={doc_out} stderr={doc_err}"
    );
    assert!(
        !doc_out.contains("package manager undetected"),
        "doctor --brief --lang fr must translate PACKAGE_MANAGER_UNDETECTED: stdout={doc_out}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn start_and_doctor_handle_existing_git_hook_and_polyglot_disambiguation() {
    let dir = temp_repo("polyglot-existing-hook");
    fs::create_dir_all(dir.join(".git/hooks")).expect("mkdir .git/hooks");
    let custom_hook = "#!/bin/sh\necho custom-husky-pre-push\n";
    fs::write(dir.join(".git/hooks/pre-push"), custom_hook).expect("write custom pre-push");
    fs::write(
        dir.join("package.json"),
        r#"{"name":"poly","scripts":{"test":"bun test"}}"#,
    )
    .expect("pkg");
    fs::write(dir.join("bun.lock"), "").expect("bun.lock");
    fs::write(dir.join("uv.lock"), "version = 1\n").expect("uv.lock");
    fs::create_dir_all(dir.join("tests")).expect("tests");
    fs::write(
        dir.join("tests/app.test.ts"),
        "import { test, expect } from 'bun:test';\ntest('ok', () => expect(1).toBe(1));\n",
    )
    .expect("app.test.ts");

    // 1. `assertledger start --lang fr` must NOT abort on pre-existing pre-push hook!
    let start_fr = Command::new(bin())
        .args(["start", "--lang", "fr"])
        .current_dir(&dir)
        .output()
        .expect("run start fr");
    assert!(
        start_fr.status.success(),
        "start must stay unblocked when pre-push hook already exists: stdout={} stderr={}",
        String::from_utf8_lossy(&start_fr.stdout),
        String::from_utf8_lossy(&start_fr.stderr)
    );
    let start_text = String::from_utf8_lossy(&start_fr.stdout);
    assert!(
        start_text.contains("Hook Git pre-push"),
        "start must inform user that existing pre-push hook is preserved: {start_text}"
    );
    assert!(
        !start_text.contains("Inspecter les conflits"),
        "start must not treat existing pre-push as a blocking conflict: {start_text}"
    );

    // 2. `assertledger doctor . --brief --lang fr` reports polyglot ambiguity in plain French
    let doc_ambig = Command::new(bin())
        .args(["doctor", ".", "--brief", "--lang", "fr"])
        .current_dir(&dir)
        .output()
        .expect("doctor ambiguous");
    let ambig_text = String::from_utf8_lossy(&doc_ambig.stdout);
    assert!(
        ambig_text.contains("plusieurs gestionnaires de paquets"),
        "doctor --brief must explain package manager ambiguity in FR: {ambig_text}"
    );
    assert!(
        ambig_text.contains("--package-manager"),
        "doctor --brief must suggest --package-manager: {ambig_text}"
    );

    // 3. Passing `--package-manager bun` disambiguates the polyglot repo cleanly!
    let doc_ok = Command::new(bin())
        .args([
            "doctor",
            ".",
            "--package-manager",
            "bun",
            "--brief",
            "--lang",
            "fr",
        ])
        .current_dir(&dir)
        .output()
        .expect("doctor disambiguated");
    assert!(
        doc_ok.status.success(),
        "doctor --package-manager bun must succeed on polyglot repo: stdout={} stderr={}",
        String::from_utf8_lossy(&doc_ok.stdout),
        String::from_utf8_lossy(&doc_ok.stderr)
    );
    let ok_text = String::from_utf8_lossy(&doc_ok.stdout);
    assert!(
        ok_text.contains("[OK] Depot pret pour AssertLedger"),
        "{ok_text}"
    );
    assert!(
        ok_text.contains("Detecte : bun:test, bun"),
        "doctor --brief must display detected framework & package manager: {ok_text}"
    );

    // Custom pre-push hook must remain untouched
    assert_eq!(
        fs::read_to_string(dir.join(".git/hooks/pre-push")).unwrap(),
        custom_hook
    );

    let _ = fs::remove_dir_all(&dir);
}
