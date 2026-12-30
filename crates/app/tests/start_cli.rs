#![forbid(unsafe_code)]
#![expect(
    clippy::expect_used,
    clippy::cognitive_complexity,
    reason = "Integration test fixture helpers and multi-assertion CLI scenarios"
)]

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

#[test]
fn outdated_config_shows_diff_recommends_update_and_updates_cleanly_across_start_doctor_init() {
    let dir = temp_repo("outdated-config-update");
    fs::write(
        dir.join("package.json"),
        r#"{"name":"outdated-demo","scripts":{"test":"bun test"}}"#,
    )
    .expect("package.json");
    fs::write(dir.join("bun.lock"), "").expect("bun.lock");
    fs::create_dir_all(dir.join("tests")).expect("tests");
    fs::write(
        dir.join("tests/first.test.ts"),
        "import { test, expect } from 'bun:test';\ntest('first', () => expect(1).toBe(1));\n",
    )
    .expect("first.test.ts");

    // 1. Initial `assertledger init .` creates config + lockfile cleanly.
    let init1 = Command::new(bin())
        .args(["init", "."])
        .current_dir(&dir)
        .output()
        .expect("init1");
    assert!(
        init1.status.success(),
        "initial init must succeed: {}",
        String::from_utf8_lossy(&init1.stderr)
    );
    let initial_cfg = fs::read_to_string(dir.join("assertledger.config.json")).unwrap();

    // 2. Add a new test file so assertledger.config.json becomes outdated.
    fs::write(
        dir.join("tests/extra.test.ts"),
        "import { test, expect } from 'bun:test';\ntest('extra', () => expect(2).toBe(2));\n",
    )
    .expect("extra.test.ts");

    // 3. `assertledger start --lang fr` surfaces outdated local config + update command.
    let start_fr = Command::new(bin())
        .args(["start", "--lang", "fr"])
        .current_dir(&dir)
        .output()
        .expect("start fr");
    assert!(start_fr.status.success());
    let start_fr_text = String::from_utf8_lossy(&start_fr.stdout);
    assert!(
        start_fr_text.contains("Configuration locale")
            && start_fr_text.contains("n'est plus a jour"),
        "start should warn about outdated config: {start_fr_text}"
    );
    assert!(
        start_fr_text.contains("assertledger init . --update"),
        "start should recommend 'assertledger init . --update': {start_fr_text}"
    );

    let start_json_out = Command::new(bin())
        .args(["start", "--json"])
        .current_dir(&dir)
        .output()
        .expect("start json");
    assert!(start_json_out.status.success());
    let start_json: Value =
        serde_json::from_slice(&start_json_out.stdout).expect("parse start json");
    assert_eq!(start_json["step1Doctor"]["localConfigStatus"], "OUTDATED");
    assert!(
        !start_json["step1Doctor"]["localConfigDiff"]
            .as_array()
            .expect("localConfigDiff")
            .is_empty()
    );

    // 4. `assertledger doctor . --brief --lang fr` shows diff + direct update command (never hangs).
    let doc_brief = Command::new(bin())
        .args(["doctor", ".", "--brief", "--lang", "fr"])
        .current_dir(&dir)
        .output()
        .expect("doctor brief");
    assert_eq!(doc_brief.status.code(), Some(4));
    let brief_text = String::from_utf8_lossy(&doc_brief.stdout);
    assert!(
        brief_text.contains("Ecart :") && brief_text.contains("tests/extra.test.ts"),
        "brief must show config diff: {brief_text}"
    );
    assert!(
        brief_text.contains("assertledger init . --update"),
        "brief must recommend init --update: {brief_text}"
    );

    // 5. `assertledger doctor .` in non-TTY shows diff and Next safe action without blocking stdin.
    let doc_full = Command::new(bin())
        .args(["doctor", "."])
        .current_dir(&dir)
        .output()
        .expect("doctor full");
    assert_eq!(doc_full.status.code(), Some(4));
    let full_text = String::from_utf8_lossy(&doc_full.stdout);
    assert!(
        full_text.contains("Configuration differences:")
            && full_text.contains("tests/extra.test.ts"),
        "doctor text must print configuration differences: {full_text}"
    );
    assert!(
        full_text.contains("Next safe action: assertledger init . --update"),
        "doctor text must point to init --update: {full_text}"
    );

    // 6. `assertledger init .` WITHOUT `--update` keeps strict CONFIG_CONFLICT protection.
    let init_conflict = Command::new(bin())
        .args(["init", "."])
        .current_dir(&dir)
        .output()
        .expect("init conflict");
    assert_eq!(init_conflict.status.code(), Some(4));
    assert_eq!(
        fs::read_to_string(dir.join("assertledger.config.json")).unwrap(),
        initial_cfg
    );

    // 7. `assertledger init . --dry-run --update` previews update without modifying disk.
    let init_dry = Command::new(bin())
        .args(["init", ".", "--dry-run", "--update"])
        .current_dir(&dir)
        .output()
        .expect("init dry update");
    assert!(init_dry.status.success());
    let dry_json: Value = serde_json::from_slice(&init_dry.stdout).expect("parse dry json");
    assert_eq!(dry_json["status"], "WOULD_CREATE");
    assert_eq!(
        fs::read_to_string(dir.join("assertledger.config.json")).unwrap(),
        initial_cfg
    );

    // 8. `assertledger init . --update` atomically updates config + lockfile.
    let init_update = Command::new(bin())
        .args(["init", ".", "--update"])
        .current_dir(&dir)
        .output()
        .expect("init update");
    assert!(
        init_update.status.success(),
        "init --update failed: stdout={} stderr={}",
        String::from_utf8_lossy(&init_update.stdout),
        String::from_utf8_lossy(&init_update.stderr)
    );
    let upd_json: Value = serde_json::from_slice(&init_update.stdout).expect("parse upd json");
    assert_eq!(upd_json["status"], "CREATED");
    let updated_cfg = fs::read_to_string(dir.join("assertledger.config.json")).unwrap();
    assert!(updated_cfg.contains("tests/extra.test.ts"));

    // 9. Subsequent `doctor --brief --lang fr`, `doctor . --lang fr`, and `start --json` report UP_TO_DATE / OK!
    let doc_ok = Command::new(bin())
        .args(["doctor", ".", "--brief", "--lang", "fr"])
        .current_dir(&dir)
        .output()
        .expect("doctor ok");
    assert!(doc_ok.status.success());
    assert!(String::from_utf8_lossy(&doc_ok.stdout).contains("[OK] Depot pret pour AssertLedger"));

    let doc_fr_full = Command::new(bin())
        .args(["doctor", ".", "--lang", "fr"])
        .current_dir(&dir)
        .output()
        .expect("doctor fr full");
    assert!(doc_fr_full.status.success());
    let doc_fr_text = String::from_utf8_lossy(&doc_fr_full.stdout);
    assert!(
        doc_fr_text.contains("Statut : UNCHANGED")
            && doc_fr_text.contains("Pret : bun:test (bun · 2 fichier(s) de test de reference)")
            && doc_fr_text.contains("Et ensuite ?")
            && doc_fr_text.contains("assertledger start --write --lang fr")
            && doc_fr_text.contains(
                "assertledger doctor . --runtime --allow-unsafe-execution --brief --lang fr"
            )
            && !doc_fr_text.contains("audit . --json"),
        "human doctor --lang fr must guide the user instead of dead-ending on audit --json: {doc_fr_text}"
    );

    let start_after = Command::new(bin())
        .args(["start", "--json"])
        .current_dir(&dir)
        .output()
        .expect("start after");
    assert!(start_after.status.success());
    let after_json: Value =
        serde_json::from_slice(&start_after.stdout).expect("parse start after json");
    assert_eq!(after_json["step1Doctor"]["localConfigStatus"], "UP_TO_DATE");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_and_engine_subcommands_handle_help_flags_cleanly() {
    for (subcmd, expected) in [
        ("check", "Usage: assertledger check"),
        ("doctor", "Usage: assertledger doctor"),
        ("init", "Usage: assertledger init"),
        ("demo", "Usage: assertledger demo"),
        ("verify", "Usage: assertledger verify"),
        ("replay", "Usage: assertledger <command>"),
    ] {
        for flag in ["--help", "-h"] {
            let out = Command::new(bin())
                .args([subcmd, flag])
                .output()
                .expect("run subcommand help");
            assert!(
                out.status.success(),
                "{subcmd} {flag} must exit 0; stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stdout.contains(expected),
                "{subcmd} {flag} stdout missing '{expected}': {stdout}"
            );
            assert!(
                !stderr.contains("Refusing trusted-local execution"),
                "{subcmd} {flag} must never refuse execution: {stderr}"
            );
        }
    }
}

#[test]
fn start_human_tone_test_hygiene_and_saved_prefs_override() {
    let dir = temp_repo("human-tone-hygiene");
    let prefs_dir = temp_repo("human-tone-prefs");
    fs::create_dir_all(dir.join("tests")).expect("mkdir tests");
    fs::write(
        dir.join("package.json"),
        r#"{"name":"vibecoder","scripts":{"test":"bun test"}}"#,
    )
    .expect("pkg");
    fs::write(
        dir.join("tests/sample.test.ts"),
        "import { test, expect } from 'bun:test';\ntest.skip('todo later', () => {});\ntest('tautology', () => expect(true).toBe(true));\n",
    )
    .expect("sample test");

    // 1. Explicit --tone human --lang fr renders warm French checkup with concrete hygiene findings
    let human_fr = Command::new(bin())
        .args(["start", ".", "--tone", "human", "--lang", "fr"])
        .current_dir(&dir)
        .output()
        .expect("run start human fr");
    assert!(human_fr.status.success());
    let text_fr = String::from_utf8_lossy(&human_fr.stdout);
    assert!(text_fr.contains("Label AssertLedger"), "{text_fr}");
    assert!(text_fr.contains("[1/3] Bilan de ton projet"), "{text_fr}");
    assert!(text_fr.contains("Points a renforcer"), "{text_fr}");
    assert!(text_fr.contains("tests/sample.test.ts"), "{text_fr}");
    assert!(
        text_fr.contains("Objectif 5/5 — Label AssertLedger"),
        "{text_fr}"
    );
    assert!(
        !text_fr.contains("Choisis ton style"),
        "piped non-TTY start must never prompt: {text_fr}"
    );

    // 2. JSON output exposes tone and testHygiene summary
    let json_out = Command::new(bin())
        .args(["start", ".", "--tone", "human", "--json"])
        .current_dir(&dir)
        .output()
        .expect("run start json");
    assert!(json_out.status.success());
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("parse json");
    assert_eq!(parsed["tone"], "human");
    assert_eq!(parsed["step1Doctor"]["testHygiene"]["scannedTestFiles"], 1);
    assert_eq!(parsed["step1Doctor"]["testHygiene"]["skippedTests"], 1);
    assert_eq!(parsed["step1Doctor"]["testHygiene"]["trivialAssertions"], 1);
    assert_eq!(parsed["step1Doctor"]["testHygiene"]["emptyTestFiles"], 0);

    // 3. Saved preferences via ASSERTLEDGER_CONFIG_DIR apply when flags are omitted,
    //    and explicit CLI flags override saved preferences cleanly.
    fs::write(
        prefs_dir.join("preferences.json"),
        r#"{"schemaVersion":"1.0.0","tone":"human","lang":"fr"}"#,
    )
    .expect("write prefs");
    let from_prefs = Command::new(bin())
        .args(["start", "."])
        .current_dir(&dir)
        .env("ASSERTLEDGER_CONFIG_DIR", &prefs_dir)
        .env_remove("ASSERTLEDGER_LANG")
        .env_remove("ASSERTLEDGER_TONE")
        .output()
        .expect("run start with saved prefs");
    assert!(from_prefs.status.success());
    let prefs_text = String::from_utf8_lossy(&from_prefs.stdout);
    assert!(prefs_text.contains("Label AssertLedger"), "{prefs_text}");
    assert!(
        prefs_text.contains("[1/3] Bilan de ton projet"),
        "{prefs_text}"
    );

    let overridden = Command::new(bin())
        .args(["start", ".", "--tone", "dev", "--lang", "en"])
        .current_dir(&dir)
        .env("ASSERTLEDGER_CONFIG_DIR", &prefs_dir)
        .output()
        .expect("run start overriding prefs");
    assert!(overridden.status.success());
    let over_text = String::from_utf8_lossy(&overridden.stdout);
    assert!(over_text.contains("Maturity score"), "{over_text}");
    assert!(
        over_text.contains("[1/3] Doctor & Modernization"),
        "{over_text}"
    );

    let _ = fs::remove_dir_all(&prefs_dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn doctor_and_check_dry_run_support_cargo_and_vitest_natively() {
    // 1. Rust Cargo workspace -> doctor recommends cargo-test & check --dry-run detects cargo-test
    let cargo_dir = temp_repo("cargo-native-support");
    fs::create_dir_all(cargo_dir.join("src")).expect("src");
    fs::create_dir_all(cargo_dir.join("tests")).expect("tests");
    fs::write(
        cargo_dir.join("Cargo.toml"),
        "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("Cargo.toml");
    fs::write(
        cargo_dir.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .expect("lib.rs");
    fs::write(
        cargo_dir.join("tests/base.rs"),
        "#[test]\nfn base_adds() { assert_eq!(sample::add(1, 2), 3); }\n",
    )
    .expect("base.rs");
    fs::write(
        cargo_dir.join("tests/regression.rs"),
        "#[test]\nfn regression_adds() { assert_eq!(sample::add(-1, 1), 0); }\n",
    )
    .expect("regression.rs");

    let doc_cargo = Command::new(bin())
        .args(["doctor", ".", "--json"])
        .current_dir(&cargo_dir)
        .output()
        .expect("doctor cargo");
    assert!(
        doc_cargo.status.success(),
        "doctor on Cargo repo should succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&doc_cargo.stdout),
        String::from_utf8_lossy(&doc_cargo.stderr)
    );
    let cargo_json: Value =
        serde_json::from_slice(&doc_cargo.stdout).expect("parse doctor cargo json");
    assert_eq!(cargo_json["schemaVersion"], "4.0.0");
    assert_eq!(cargo_json["status"], "WOULD_CREATE");
    assert_eq!(cargo_json["detections"]["packageManager"], "cargo");
    assert_eq!(cargo_json["detections"]["framework"], "cargo:test");
    assert_eq!(
        cargo_json["detections"]["adapterRecommendation"],
        "cargo-test"
    );
    assertledger_contracts::parsers::repository::parse_versioned_repository_init_result(
        &cargo_json,
    )
    .expect("Cargo doctor output must round-trip through repository init result contract");
    for file in cargo_json["files"].as_array().expect("planned files") {
        let content: Value =
            serde_json::from_str(file["content"].as_str().expect("content")).expect("json");
        match file["path"].as_str().expect("path") {
            "assertledger.config.json" => {
                assertledger_contracts::parsers::repository::parse_versioned_repository_init_config(&content)
                    .expect("Cargo init config must validate cleanly");
            }
            "assertledger.lock.json" => {
                assertledger_contracts::parsers::repository::parse_versioned_repository_init_lock(
                    &content,
                )
                .expect("Cargo init lock must validate cleanly");
            }
            other => panic!("unexpected init file: {other}"),
        }
    }

    let check_cargo = Command::new(bin())
        .args([
            "check",
            ".",
            "--neutral",
            "HEAD",
            "--neutral-reason",
            "neutral control",
            "--test",
            "tests/regression.rs",
            "--base-test",
            "tests/base.rs",
            "--dry-run",
            "--json",
        ])
        .current_dir(&cargo_dir)
        .output()
        .expect("check dry-run cargo");
    assert!(
        check_cargo.status.success(),
        "check --dry-run on .rs should succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&check_cargo.stdout),
        String::from_utf8_lossy(&check_cargo.stderr)
    );
    let check_cargo_json: Value =
        serde_json::from_slice(&check_cargo.stdout).expect("parse check cargo json");
    assert_eq!(check_cargo_json["adapter"], "cargo-test");

    // 1b. After `init .`, `assertledger check` WITHOUT `--base-test` auto-detects `tests/base.rs`!
    let init_cargo = Command::new(bin())
        .args(["init", ".", "--json"])
        .current_dir(&cargo_dir)
        .output()
        .expect("init cargo");
    assert!(
        init_cargo.status.success(),
        "init on Cargo repo should succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&init_cargo.stdout),
        String::from_utf8_lossy(&init_cargo.stderr)
    );
    let check_cargo_auto = Command::new(bin())
        .args([
            "check",
            ".",
            "--neutral",
            "HEAD",
            "--neutral-reason",
            "neutral control",
            "--test",
            "tests/regression.rs",
            "--dry-run",
            "--json",
        ])
        .current_dir(&cargo_dir)
        .output()
        .expect("check auto-base cargo");
    assert!(
        check_cargo_auto.status.success(),
        "check --dry-run without --base-test on initialized Cargo repo must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&check_cargo_auto.stdout),
        String::from_utf8_lossy(&check_cargo_auto.stderr)
    );
    let check_cargo_auto_json: Value =
        serde_json::from_slice(&check_cargo_auto.stdout).expect("parse auto check cargo json");
    assert_eq!(check_cargo_auto_json["adapter"], "cargo-test");
    assert_eq!(
        check_cargo_auto_json["baseTests"],
        serde_json::json!(["tests/base.rs"])
    );

    // 2. Vitest repo -> doctor recommends vitest & check --dry-run detects vitest
    let vitest_dir = temp_repo("vitest-native-support");
    fs::create_dir_all(vitest_dir.join("tests")).expect("tests");
    fs::write(
        vitest_dir.join("package.json"),
        r#"{"name":"vsample","devDependencies":{"vitest":"^3.0.0"},"scripts":{"test":"vitest run"}}"#,
    )
    .expect("pkg");
    fs::write(
        vitest_dir.join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\n",
    )
    .expect("pnpm-lock");
    fs::write(
        vitest_dir.join("tests/base.test.ts"),
        "import { test, expect } from 'vitest';\ntest('ok', () => expect(1).toBe(1));\n",
    )
    .expect("base.test.ts");
    fs::write(
        vitest_dir.join("tests/reg.test.ts"),
        "import { test, expect } from 'vitest';\ntest('reg', () => expect(2).toBe(2));\n",
    )
    .expect("reg.test.ts");

    let doc_vitest = Command::new(bin())
        .args(["doctor", ".", "--json"])
        .current_dir(&vitest_dir)
        .output()
        .expect("doctor vitest");
    assert!(
        doc_vitest.status.success(),
        "doctor on Vitest repo should succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&doc_vitest.stdout),
        String::from_utf8_lossy(&doc_vitest.stderr)
    );
    let vitest_json: Value =
        serde_json::from_slice(&doc_vitest.stdout).expect("parse doctor vitest json");
    assert_eq!(vitest_json["schemaVersion"], "4.0.0");
    assert_eq!(vitest_json["status"], "WOULD_CREATE");
    assert_eq!(vitest_json["detections"]["packageManager"], "pnpm");
    assert_eq!(vitest_json["detections"]["framework"], "vitest");
    assert_eq!(vitest_json["detections"]["adapterRecommendation"], "vitest");
    assertledger_contracts::parsers::repository::parse_versioned_repository_init_result(
        &vitest_json,
    )
    .expect("Vitest doctor output must round-trip through repository init result contract");
    for file in vitest_json["files"].as_array().expect("planned files") {
        let content: Value =
            serde_json::from_str(file["content"].as_str().expect("content")).expect("json");
        match file["path"].as_str().expect("path") {
            "assertledger.config.json" => {
                assertledger_contracts::parsers::repository::parse_versioned_repository_init_config(&content)
                    .expect("Vitest init config must validate cleanly");
            }
            "assertledger.lock.json" => {
                assertledger_contracts::parsers::repository::parse_versioned_repository_init_lock(
                    &content,
                )
                .expect("Vitest init lock must validate cleanly");
            }
            other => panic!("unexpected init file: {other}"),
        }
    }

    let check_vitest = Command::new(bin())
        .args([
            "check",
            ".",
            "--neutral",
            "HEAD",
            "--neutral-reason",
            "neutral control",
            "--test",
            "tests/reg.test.ts",
            "--base-test",
            "tests/base.test.ts",
            "--dry-run",
            "--json",
        ])
        .current_dir(&vitest_dir)
        .output()
        .expect("check dry-run vitest");
    assert!(
        check_vitest.status.success(),
        "check --dry-run on vitest should succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&check_vitest.stdout),
        String::from_utf8_lossy(&check_vitest.stderr)
    );
    let check_vitest_json: Value =
        serde_json::from_slice(&check_vitest.stdout).expect("parse check vitest json");
    assert_eq!(check_vitest_json["adapter"], "vitest");

    let _ = fs::remove_dir_all(&cargo_dir);
    let _ = fs::remove_dir_all(&vitest_dir);
}

#[test]
fn check_one_command_auto_discovers_test_syncs_manifest_and_safe_overwrites() {
    let repo = temp_repo("check-one-command-e2e");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_git(&["init"]);
    fs::write(
        repo.join("package.json"),
        r#"{"name":"one-cmd-sample","type":"module"}"#,
    )
    .expect("package.json");
    // Commit 1 (neutral): fixed behavior + base test + neutral readme
    fs::write(
        repo.join("src/math.mjs"),
        "export function double(n) { return n * 2; }\n",
    )
    .expect("math v1");
    fs::write(
        repo.join("tests/base.test.mjs"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('smoke', () => assert.equal(1 + 1, 2));\n",
    )
    .expect("base test");
    fs::write(repo.join("README.md"), "neutral v1\n").expect("readme v1");
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "neutral baseline"]);

    // Commit 2 (before/buggy): introduces bug in double()
    fs::write(
        repo.join("src/math.mjs"),
        "export function double(n) { return n + 1; }\n",
    )
    .expect("math buggy");
    run_git(&["add", "src/math.mjs"]);
    run_git(&["commit", "-m", "introduce bug"]);

    // Commit 3 (after/fixed): fixes double() and adds 1 regression test
    fs::write(
        repo.join("src/math.mjs"),
        "export function double(n) { return n * 2; }\n",
    )
    .expect("math fixed");
    fs::write(
        repo.join("tests/double-regression.test.mjs"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { double } from '../src/math.mjs';\ntest('double catches n+1 regression', () => assert.equal(double(5), 10));\n",
    )
    .expect("regression test");
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "fix double with regression test"]);

    // 1. Dry-run WITHOUT --test and WITHOUT --base-test auto-detects both!
    let dry = Command::new(bin())
        .args([
            "check",
            ".",
            "--neutral",
            "HEAD~2",
            "--neutral-reason",
            "unrelated baseline",
            "--dry-run",
            "--json",
        ])
        .current_dir(&repo)
        .output()
        .expect("check dry-run auto");
    assert!(
        dry.status.success(),
        "auto dry-run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&dry.stdout),
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry.stdout).expect("dry json");
    assert_eq!(dry_json["test"], "tests/double-regression.test.mjs");
    assert_eq!(dry_json["testAutoSelected"], true);
    assert_eq!(
        dry_json["baseTests"],
        serde_json::json!(["tests/base.test.mjs"])
    );

    // 2. Live 1-command check WITHOUT --test and WITHOUT --base-test produces VERIFIED
    //    AND auto-syncs `.assertledger/last-manifest.json` so `status` is immediately fresh!
    let live = Command::new(bin())
        .args([
            "check",
            ".",
            "--neutral",
            "HEAD~2",
            "--neutral-reason",
            "unrelated baseline",
            "--allow-unsafe-execution",
            "--json",
        ])
        .current_dir(&repo)
        .output()
        .expect("check live auto");
    assert!(
        live.status.success(),
        "live 1-command check failed: stdout={} stderr={}",
        String::from_utf8_lossy(&live.stdout),
        String::from_utf8_lossy(&live.stderr)
    );
    let live_json: Value = serde_json::from_slice(&live.stdout).expect("live json");
    assert_eq!(live_json["decision"]["status"], "VERIFIED");
    assert!(
        repo.join(".assertledger/last-manifest.json").is_file(),
        "verified check must auto-sync .assertledger/last-manifest.json"
    );

    let status_out = Command::new(bin())
        .args(["status", ".", "--json"])
        .current_dir(&repo)
        .output()
        .expect("status after check");
    let status_json: Value = serde_json::from_slice(&status_out.stdout).expect("status json");
    assert_eq!(status_json["checks"]["proofVerified"], true);
    assert_eq!(status_json["proofFreshness"], "fresh");
    assert_eq!(status_json["proofStale"], false);

    // 3. Re-running without --overwrite fails with GIT_REGRESSION_OUTPUT_EXISTS;
    //    re-running WITH --overwrite succeeds cleanly!
    let rerun_no_ow = Command::new(bin())
        .args([
            "check",
            ".",
            "--neutral",
            "HEAD~2",
            "--neutral-reason",
            "unrelated baseline",
            "--allow-unsafe-execution",
            "--json",
        ])
        .current_dir(&repo)
        .output()
        .expect("rerun without overwrite");
    assert!(!rerun_no_ow.status.success());
    let no_ow_json: Value = serde_json::from_slice(&rerun_no_ow.stdout).expect("no-ow json");
    assert_eq!(no_ow_json["reasonCode"], "GIT_REGRESSION_OUTPUT_EXISTS");

    let rerun_ow = Command::new(bin())
        .args([
            "check",
            ".",
            "--neutral",
            "HEAD~2",
            "--neutral-reason",
            "unrelated baseline",
            "--overwrite",
            "--allow-unsafe-execution",
            "--json",
        ])
        .current_dir(&repo)
        .output()
        .expect("rerun with overwrite");
    assert!(
        rerun_ow.status.success(),
        "rerun with --overwrite should succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&rerun_ow.stdout),
        String::from_utf8_lossy(&rerun_ow.stderr)
    );

    // 4. --overwrite targeting a non-managed directory (`src`) MUST fail closed and preserve `src`!
    let bad_ow = Command::new(bin())
        .args([
            "check",
            ".",
            "--neutral",
            "HEAD~2",
            "--neutral-reason",
            "unrelated baseline",
            "--out",
            "src",
            "--overwrite",
            "--allow-unsafe-execution",
            "--json",
        ])
        .current_dir(&repo)
        .output()
        .expect("bad overwrite src");
    assert!(!bad_ow.status.success());
    let bad_ow_json: Value = serde_json::from_slice(&bad_ow.stdout).expect("bad-ow json");
    assert_eq!(
        bad_ow_json["reasonCode"],
        "GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED"
    );
    assert!(
        repo.join("src/math.mjs").is_file(),
        "refused --overwrite must never delete user source files"
    );

    // 4b. --overwrite targeting a user docs directory containing ONLY `summary.md` (no valid
    //     AssertLedger manifest.json) MUST ALSO fail closed and preserve user docs!
    fs::create_dir_all(repo.join("docs")).expect("mkdir docs");
    fs::write(repo.join("docs/summary.md"), "# My real documentation\n")
        .expect("write docs summary");
    let bad_docs_ow = Command::new(bin())
        .args([
            "check",
            ".",
            "--neutral",
            "HEAD~2",
            "--neutral-reason",
            "unrelated baseline",
            "--out",
            "docs",
            "--overwrite",
            "--allow-unsafe-execution",
            "--json",
        ])
        .current_dir(&repo)
        .output()
        .expect("bad overwrite docs");
    assert!(!bad_docs_ow.status.success());
    let bad_docs_json: Value = serde_json::from_slice(&bad_docs_ow.stdout).expect("bad-docs json");
    assert_eq!(
        bad_docs_json["reasonCode"],
        "GIT_REGRESSION_OUTPUT_OVERWRITE_REFUSED"
    );
    assert_eq!(
        fs::read_to_string(repo.join("docs/summary.md")).expect("read docs summary"),
        "# My real documentation\n"
    );

    // 4c. Adding a Bun test file OR an untracked Node scratch test file in an unconfigured repo
    //     must NOT pull either into a `node:test` regression's auto-selected baseTests!
    fs::write(
        repo.join("tests/other.bun.test.ts"),
        "import { test, expect } from 'bun:test';\ntest('bun', () => expect(1).toBe(1));\n",
    )
    .expect("write bun test");
    fs::write(
        repo.join("tests/scratch.test.mjs"),
        "import test from 'node:test';\ntest('scratch untracked', () => {});\n",
    )
    .expect("write untracked node scratch test");
    let mixed_dry = Command::new(bin())
        .args([
            "check",
            ".",
            "--neutral",
            "HEAD~2",
            "--neutral-reason",
            "unrelated baseline",
            "--dry-run",
            "--json",
        ])
        .current_dir(&repo)
        .output()
        .expect("mixed dry-run");
    assert!(mixed_dry.status.success());
    let mixed_json: Value = serde_json::from_slice(&mixed_dry.stdout).expect("mixed json");
    assert_eq!(mixed_json["adapter"], "node-test");
    assert_eq!(
        mixed_json["baseTests"],
        serde_json::json!(["tests/base.test.mjs"]),
        "fallback baselines must filter by matching adapter AND common committed Git snapshots"
    );
    let _ = fs::remove_file(repo.join("tests/other.bun.test.ts"));
    let _ = fs::remove_file(repo.join("tests/scratch.test.mjs"));
    let _ = fs::remove_dir_all(repo.join("docs"));

    // 5. Commit modifying TWO test files without --test MUST fail closed with GIT_REGRESSION_TEST_AMBIGUOUS
    fs::write(
        repo.join("tests/second.test.mjs"),
        "import test from 'node:test';\ntest('b', () => {});\n",
    )
    .expect("second test");
    fs::write(
        repo.join("tests/double-regression.test.mjs"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { double } from '../src/math.mjs';\ntest('double catches n+1 regression v2', () => assert.equal(double(6), 12));\n",
    )
    .expect("edit first test");
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "touch two tests"]);

    let ambig = Command::new(bin())
        .args([
            "check",
            ".",
            "--neutral",
            "HEAD~3",
            "--neutral-reason",
            "unrelated baseline",
            "--dry-run",
            "--json",
        ])
        .current_dir(&repo)
        .output()
        .expect("ambiguous test diff");
    assert!(!ambig.status.success());
    let ambig_json: Value = serde_json::from_slice(&ambig.stdout).expect("ambig json");
    let rc = ambig_json["reasonCode"].as_str().unwrap_or("");
    assert!(
        rc.starts_with("GIT_REGRESSION_TEST_AMBIGUOUS"),
        "expected GIT_REGRESSION_TEST_AMBIGUOUS, got {rc}"
    );
    assert!(rc.contains("tests/double-regression.test.mjs"));
    assert!(rc.contains("tests/second.test.mjs"));

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn check_cli_supports_inline_rust_cfg_test_and_timeout_ms() {
    let repo = temp_repo("check-inline-rust");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_git(&["init"]);
    run_git(&["config", "user.name", "AssertLedger Test"]);
    run_git(&["config", "user.email", "test@example.com"]);

    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"inline_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("Cargo.toml");
    fs::write(
        repo.join("src/lib.rs"),
        "pub mod base_mod;\npub mod calc;\n",
    )
    .expect("src/lib.rs");
    fs::write(
        repo.join("src/base_mod.rs"),
        concat!(
            "pub fn identity(x: i32) -> i32 { x }\n\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    use super::*;\n",
            "    #[test]\n",
            "    fn base_smoke() {\n",
            "        assert_eq!(identity(7), 7);\n",
            "    }\n",
            "}\n",
        ),
    )
    .expect("src/base_mod.rs");
    // Source-relative fixture in `src/` AND out-of-line child module `src/calc/first/fixtures.rs`
    // to verify BOTH `include_str!("expected.txt")` AND `mod fixtures;` resolve identically!
    fs::write(repo.join("src/expected.txt"), "0").expect("src/expected.txt");
    fs::create_dir_all(repo.join("src/calc/first")).expect("mkdir src/calc/first");
    fs::write(
        repo.join("src/calc/first/fixtures.rs"),
        "pub fn sample_negative() -> i32 { -5 }\n",
    )
    .expect("write child fixture mod");
    // Commit 1 (neutral): unrelated comment / correct clamp
    fs::write(
        repo.join("src/calc.rs"),
        "// neutral baseline\npub fn clamp_non_negative(v: i32) -> i32 {\n    if v < 0 { 0 } else { v }\n}\n",
    )
    .expect("src/calc.rs neutral");
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "neutral baseline"]);

    // Commit 2 (before/bug): buggy clamp_non_negative, no inline tests yet
    fs::write(
        repo.join("src/calc.rs"),
        "pub fn clamp_non_negative(v: i32) -> i32 {\n    v\n}\n",
    )
    .expect("src/calc.rs bug");
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "introduce clamp bug"]);

    // Commit 3 (after/fix): fix clamp_non_negative + sibling `#[cfg(test)] pub(crate) mod support`
    // referenced via `use super::support;` + out-of-line `mod fixtures;` + TWO inline `#[cfg(test)]`
    // modules sharing `fn smoke()` AND referencing `include_str!("expected.txt")` in `src/`!
    fs::write(
        repo.join("src/calc.rs"),
        concat!(
            "pub fn clamp_non_negative(v: i32) -> i32 {\n",
            "    if v < 0 { 0 } else { v }\n",
            "}\n\n",
            "#[cfg(test)]\n",
            "pub(crate) mod support {\n",
            "    pub fn expected_zero() -> i32 {\n",
            "        include_str!(\"expected.txt\").trim().parse().unwrap()\n",
            "    }\n",
            "}\n\n",
            "#[cfg(test)]\n",
            "#[allow(clippy::all)]\n",
            "mod first {\n",
            "    mod fixtures;\n",
            "    use super::*;\n",
            "    use super::support;\n",
            "    #[test]\n",
            "    fn smoke() {\n",
            "        assert_eq!(clamp_non_negative(fixtures::sample_negative()), support::expected_zero());\n",
            "    }\n",
            "}\n\n",
            "#[cfg(test)]\n",
            "#[allow(dead_code)]\n",
            "mod second {\n",
            "    use super::*;\n",
            "    #[test]\n",
            "    fn smoke() {\n",
            "        assert_eq!(clamp_non_negative(9), 9);\n",
            "    }\n",
            "}\n",
        ),
    )
    .expect("src/calc.rs fix");
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "fix clamp bug with inline unit test"]);

    // 1. Out-of-range --timeout-ms fails closed with INVALID_TIMEOUT_MS
    let bad_timeout = Command::new(bin())
        .args([
            "check",
            ".",
            "--neutral",
            "HEAD~2",
            "--neutral-reason",
            "unrelated baseline",
            "--timeout-ms",
            "50",
            "--dry-run",
            "--json",
        ])
        .current_dir(&repo)
        .output()
        .expect("bad timeout");
    assert!(!bad_timeout.status.success());
    let bad_timeout_json: Value =
        serde_json::from_slice(&bad_timeout.stdout).expect("bad timeout json");
    assert_eq!(bad_timeout_json["reasonCode"], "INVALID_TIMEOUT_MS");

    // 2. Live check auto-discovers BOTH inline src/calc.rs AND baseline src/base_mod.rs and VERIFIES!
    let live = Command::new(bin())
        .args([
            "check",
            ".",
            "--neutral",
            "HEAD~2",
            "--neutral-reason",
            "unrelated baseline",
            "--timeout-ms",
            "120000",
            "--allow-unsafe-execution",
            "--json",
        ])
        .current_dir(&repo)
        .output()
        .expect("live inline rust check");
    assert!(
        live.status.success(),
        "inline Rust check failed: stdout={} stderr={}",
        String::from_utf8_lossy(&live.stdout),
        String::from_utf8_lossy(&live.stderr)
    );
    let manifest: Value = serde_json::from_slice(&live.stdout).expect("manifest json");
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_eq!(
        manifest["decision"]["selectedCandidateIds"],
        serde_json::json!(["git-regression-candidate"])
    );
    let obs = manifest["observations"].as_array().expect("observations");
    let bug_cand_obs: Vec<&Value> = obs
        .iter()
        .filter(|o| o["worldId"] == "known-bug" && o["candidateId"] == "git-regression-candidate")
        .collect();
    assert_eq!(bug_cand_obs.len(), 2);
    for o in bug_cand_obs {
        assert_eq!(o["outcome"], "ASSERTION_FAILURE");
        assert_eq!(o["attributed"], true);
    }

    let _ = fs::remove_dir_all(&repo);
}
