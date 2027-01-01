//! Unit tests for `engine_cli`.

use super::*;

fn s_args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn demo_refusal_and_invalid_flag_match_src_cli() {
    let mut cache = None;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = handle_command(
        "demo",
        &s_args(&["demo"]),
        Path::new("."),
        &mut cache,
        &mut out,
        &mut err,
    );
    assert_eq!(code, Some(ExitCode::from(4)));
    assert!(out.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&err),
        "Refusing UNSANDBOXED fixture execution without --allow-unsafe-execution.\n"
    );

    let mut out_json = Vec::new();
    let mut err_json = Vec::new();
    let code_json = handle_command(
        "demo",
        &s_args(&["demo", "--json"]),
        Path::new("."),
        &mut cache,
        &mut out_json,
        &mut err_json,
    );
    assert_eq!(code_json, Some(ExitCode::from(4)));
    assert!(err_json.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out_json),
        "{\"schemaVersion\":\"1.0.0\",\"status\":\"REFUSED\",\"reasonCodes\":[\"UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED\"],\"scope\":\"SHIPPED_FIXTURE_ONLY\",\"requiredFlag\":\"--allow-unsafe-execution\",\"execution\":\"UNSANDBOXED\"}\n"
    );

    let mut out_dup = Vec::new();
    let mut err_dup = Vec::new();
    let code_dup = handle_command(
        "demo",
        &s_args(&["demo", "--json", "--json"]),
        Path::new("."),
        &mut cache,
        &mut out_dup,
        &mut err_dup,
    );
    assert_eq!(code_dup, Some(ExitCode::from(64)));
    assert!(err_dup.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out_dup),
        "{\"schemaVersion\":\"1.0.0\",\"status\":\"REFUSED\",\"scope\":\"SHIPPED_FIXTURE_ONLY\",\"reasonCodes\":[\"DEMO_ARGUMENT_INVALID\"],\"nextActions\":[\"Remove unsupported or duplicate demo flags, then rerun demo.\"],\"execution\":\"NOT_STARTED\"}\n"
    );
}

#[test]
fn check_and_verify_refusals_and_isolation_conflicts_match_src_cli() {
    let mut cache = Some(b"{\"isolation\":{\"kind\":\"trusted-local\"}}".to_vec());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = handle_command(
        "verify",
        &s_args(&["verify", "-"]),
        Path::new("."),
        &mut cache,
        &mut out,
        &mut err,
    );
    assert_eq!(code, Some(ExitCode::from(4)));
    assert!(out.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&err),
        "Refusing trusted-local execution without --allow-unsafe-execution.\n"
    );

    let mut cache_iso = Some(b"{\"isolation\":{\"kind\":\"container\"}}".to_vec());
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let code2 = handle_command(
        "verify",
        &s_args(&["verify", "-", "--allow-unsafe-execution"]),
        Path::new("."),
        &mut cache_iso,
        &mut out2,
        &mut err2,
    );
    assert_eq!(code2, Some(ExitCode::from(4)));
    assert!(out2.is_empty());
    let err2_str = String::from_utf8_lossy(&err2);
    assert!(err2_str.starts_with("ISOLATION_MODE_CONFLICT\nISOLATION_MODE_CONFLICT:"));
}

#[test]
fn setup_invalid_arguments_emit_structured_report() {
    let mut cache = None;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = handle_command(
        "setup",
        &s_args(&["setup", ".", "--json"]),
        Path::new("."),
        &mut cache,
        &mut out,
        &mut err,
    );
    assert_eq!(code, Some(ExitCode::from(64)));
    assert!(err.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out),
        "{\"status\":\"BLOCKED\",\"code\":\"SETUP_ARGUMENT_INVALID\",\"artifacts\":[],\"rollback\":{\"status\":\"NOT_REQUIRED\",\"removed\":[],\"unresolved\":[]},\"reasonCodes\":[\"SETUP_ARGUMENT_INVALID\"],\"diagnosticPaths\":[],\"nextActions\":[\"Correct the setup arguments and rerun setup.\"],\"limitations\":[]}\n"
    );
}

#[test]
fn check_invalid_container_image_emits_diagnostic() {
    let mut cache = None;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = handle_command(
        "check",
        &s_args(&[
            "check",
            ".",
            "--before",
            "BEFORE",
            "--after",
            "AFTER",
            "--neutral",
            "NEUTRAL",
            "--neutral-reason",
            "reason",
            "--test",
            "tests/regression.test.js",
            "--base-test",
            "tests/base.test.js",
            "--out",
            ".assertledger/evidence",
            "--container-image",
            "node@sha256:DIGEST",
        ]),
        Path::new("."),
        &mut cache,
        &mut out,
        &mut err,
    );
    assert_eq!(code, Some(ExitCode::from(4)));
    assert!(out.is_empty());
    let err_text = String::from_utf8_lossy(&err);
    assert!(err_text.starts_with("CONTAINER_IMAGE_REFERENCE_INVALID\n"));
    assert!(err_text.contains("Next action:"));
}

#[test]
fn connect_mcp_defaults_to_current_exe_without_node_wrapper() {
    let mut cache = None;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let cwd = std::env::current_dir().expect("cwd");
    let code = handle_command(
        "connect",
        &s_args(&["connect", ".", "--client", "mcp"]),
        &cwd,
        &mut cache,
        &mut out,
        &mut err,
    );
    assert_eq!(code, Some(ExitCode::SUCCESS));
    assert!(
        err.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&err)
    );
    let descriptor: Value = serde_json::from_slice(&out).expect("valid mcp descriptor json");
    let expected_exe = resolve_assertledger_executable()
        .expect("current exe")
        .to_string_lossy()
        .into_owned();
    let expected_root = node_realpath(&cwd)
        .expect("realpath cwd")
        .to_string_lossy()
        .into_owned();
    assert_eq!(descriptor["transport"], "stdio");
    assert_eq!(descriptor["command"], expected_exe);
    assert_eq!(descriptor["args"], json!(["mcp", "--root", expected_root]));
    assert_eq!(descriptor["cwd"], expected_root);
}

fn temp_cli_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "assertledger-cli-test-{label}-{}-{}",
        std::process::id(),
        INIT_WRITE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn cli_connect_setup_disconnect_support_mcp_json_cursor_and_vscode() {
    let repo = temp_cli_dir("connectors");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("package.json"),
        r#"{"name":"sample","type":"module","scripts":{"test":"node --test"}}"#,
    )
    .unwrap();
    fs::write(repo.join("package-lock.json"), "{}\n").unwrap();
    fs::write(repo.join("src/index.js"), "export const x = 1;\n").unwrap();
    fs::write(
        repo.join("tests/base.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('ok', () => { assert.equal(1, 1); });\n",
    )
    .unwrap();

    let repo_arg = repo.to_string_lossy().into_owned();
    let cases = [
        ("mcp-json", ".mcp.json", "mcpServers", false),
        ("cursor", ".cursor/mcp.json", "mcpServers", false),
        ("vscode", ".vscode/mcp.json", "servers", true),
    ];

    for (client, rel_path, top_key, has_type) in cases {
        let target = repo.join(rel_path);
        let mut cache = None;

        // Dry-run connect emits without writing.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = handle_command(
            "connect",
            &s_args(&["connect", &repo_arg, "--client", client]),
            &repo,
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code, Some(ExitCode::SUCCESS));
        assert!(err.is_empty());
        assert!(!target.exists());
        let emitted = String::from_utf8_lossy(&out);
        assert!(emitted.contains("EMITTED:"));
        assert!(!emitted.contains("--allow-unsafe-execution"));

        // Write connect creates read-only file.
        out.clear();
        err.clear();
        let code_w = handle_command(
            "connect",
            &s_args(&["connect", &repo_arg, "--client", client, "--write"]),
            &repo,
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code_w, Some(ExitCode::SUCCESS));
        assert!(err.is_empty());
        assert!(target.is_file());
        let content = fs::read_to_string(&target).unwrap();
        assert!(!content.contains("--allow-unsafe-execution"));
        let parsed: Value = serde_json::from_str(&content).expect("valid connector json");
        let server = &parsed[top_key]["assertledger"];
        assert!(server["command"].as_str().is_some());
        assert_eq!(server["args"][0], "mcp");
        assert_eq!(server["args"][1], "--root");
        if has_type {
            assert_eq!(server["type"], "stdio");
        } else {
            assert!(server.get("type").is_none());
        }

        // Conflict protection on connect and disconnect.
        fs::write(&target, "{\"custom\":true}\n").unwrap();
        out.clear();
        err.clear();
        let code_conf = handle_command(
            "connect",
            &s_args(&["connect", &repo_arg, "--client", client, "--write"]),
            &repo,
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code_conf, Some(ExitCode::from(4)));
        assert!(String::from_utf8_lossy(&err).contains("CONFLICT:"));

        out.clear();
        err.clear();
        let code_dconf = handle_command(
            "disconnect",
            &s_args(&["disconnect", &repo_arg, "--client", client, "--write"]),
            &repo,
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code_dconf, Some(ExitCode::from(4)));
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"custom\":true}\n");

        // Restore exact content and disconnect cleanly.
        fs::write(&target, &content).unwrap();
        out.clear();
        err.clear();
        let code_disc = handle_command(
            "disconnect",
            &s_args(&["disconnect", &repo_arg, "--client", client, "--write"]),
            &repo,
            &mut cache,
            &mut out,
            &mut err,
        );
        assert_eq!(code_disc, Some(ExitCode::SUCCESS));
        assert!(!target.exists());

        // Setup dry-run & write with --json purity even on colored TTY.
        out.clear();
        err.clear();
        let code_setup = handle_command_with_tty(
            "setup",
            &s_args(&[
                "setup",
                &repo_arg,
                "--client",
                client,
                "--dry-run",
                "--json",
            ]),
            &repo,
            &mut cache,
            &mut out,
            &mut err,
            true,
            true,
        );
        assert_eq!(code_setup, Some(ExitCode::SUCCESS));
        assert!(err.is_empty());
        let setup_text = String::from_utf8_lossy(&out);
        assert!(!setup_text.contains('\x1b'));
        let setup_json: Value = serde_json::from_str(setup_text.trim()).expect("pure json");
        assert_eq!(setup_json["client"], client);
        assert_eq!(setup_json["status"], "WOULD_CREATE");
        assert!(!target.exists());
    }

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn check_dry_run_supports_smart_defaults_and_real_run_still_refuses_without_opt_in() {
    let repo = temp_cli_dir("check-dry-run");
    fs::write(
        repo.join(INIT_CONFIG_FILE),
        serde_json::to_string(&json!({
            "adapter": {
                "kind": "node-test",
                "executable": "node",
                "baseTestFiles": ["tests/base.test.js", "tests/regression.test.js"]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let repo_arg = repo.to_string_lossy().into_owned();
    let mut cache = None;

    // 1. Real execution without --allow-unsafe-execution / --container-image MUST still refuse (exit 4).
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code_refuse = handle_command(
        "check",
        &s_args(&[
            "check",
            &repo_arg,
            "--neutral",
            "HEAD",
            "--neutral-reason",
            "unrelated refactor",
            "--test",
            "tests/regression.test.js",
        ]),
        &repo,
        &mut cache,
        &mut out,
        &mut err,
    );
    assert_eq!(code_refuse, Some(ExitCode::from(4)));
    assert!(out.is_empty());
    assert!(
        String::from_utf8_lossy(&err)
            .contains("Refusing trusted-local execution without --allow-unsafe-execution.")
    );

    // 2. --dry-run --json resolves smart defaults (--before HEAD~1, --after HEAD, --out .assertledger/check-evidence, auto base-test) and emits pure JSON (no ANSI even on colored TTY).
    out.clear();
    err.clear();
    let code_json = handle_command_with_tty(
        "check",
        &s_args(&[
            "check",
            &repo_arg,
            "--neutral",
            "NEUTRAL_REF",
            "--neutral-reason",
            "neutral control",
            "--test",
            "tests/regression.test.js",
            "--dry-run",
            "--json",
        ]),
        &repo,
        &mut cache,
        &mut out,
        &mut err,
        true,
        true,
    );
    assert_eq!(code_json, Some(ExitCode::SUCCESS));
    assert!(err.is_empty());
    let json_str = String::from_utf8_lossy(&out);
    assert!(!json_str.contains('\x1b'));
    let plan: Value = serde_json::from_str(json_str.trim()).expect("valid dry-run json");
    assert_eq!(plan["status"], "DRY_RUN");
    assert_eq!(plan["before"], "HEAD~1");
    assert_eq!(plan["after"], "HEAD");
    assert_eq!(plan["neutral"], "NEUTRAL_REF");
    assert_eq!(plan["neutralReason"], "neutral control");
    assert_eq!(plan["test"], "tests/regression.test.js");
    assert_eq!(plan["baseTests"], json!(["tests/base.test.js"]));
    assert_eq!(plan["out"], ".assertledger/check-evidence");
    assert_eq!(plan["executionMode"], "not-authorized");

    // 3. --dry-run human output has crisp header and zero ANSI when color=false.
    out.clear();
    err.clear();
    let code_human = handle_command_with_tty(
        "check",
        &s_args(&[
            "check",
            &repo_arg,
            "--neutral",
            "NEUTRAL_REF",
            "--neutral-reason",
            "neutral control",
            "--test",
            "tests/regression.test.js",
            "--dry-run",
        ]),
        &repo,
        &mut cache,
        &mut out,
        &mut err,
        false,
        false,
    );
    assert_eq!(code_human, Some(ExitCode::SUCCESS));
    let human_str = String::from_utf8_lossy(&out);
    assert!(!human_str.contains('\x1b'));
    assert!(human_str.contains("AssertLedger check  [DRY_RUN]"));
    assert!(human_str.contains("HEAD~1"));
    assert!(human_str.contains(".assertledger/check-evidence"));
    assert!(human_str.contains("No tests executed."));

    // 4. --neutral remains strictly required even with --dry-run.
    out.clear();
    err.clear();
    let code_missing_neutral = handle_command(
        "check",
        &s_args(&[
            "check",
            &repo_arg,
            "--neutral-reason",
            "reason",
            "--test",
            "tests/regression.test.js",
            "--dry-run",
        ]),
        &repo,
        &mut cache,
        &mut out,
        &mut err,
    );
    assert_eq!(code_missing_neutral, Some(ExitCode::from(4)));
    assert_eq!(String::from_utf8_lossy(&err).trim(), "MISSING_NEUTRAL");

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn verify_human_renderer_and_doctor_json_purity() {
    let sample_manifest = json!({
        "decision": {
            "status": "VERIFIED",
            "selectedCandidateIds": ["cand-1"],
            "reasonCodes": []
        },
        "candidates": [
            { "id": "cand-1", "files": [{ "path": "tests/regression.test.js" }] }
        ],
        "worlds": [
            { "id": "reference", "kind": "reference", "required": true },
            { "id": "target-1", "kind": "target", "required": true },
            { "id": "neutral-1", "kind": "neutral", "required": true }
        ],
        "decisionDigest": "sha256:aaaa",
        "artifactDigest": "sha256:bbbb"
    });
    let plain = render_verify_human(&sample_manifest, false, None);
    assert!(!plain.contains('\x1b'));
    assert!(plain.contains("AssertLedger verify  [VERIFIED]"));
    assert!(plain.contains("cand-1"));
    assert!(plain.contains("SELECTED"));
    assert!(plain.contains("sha256:bbbb"));
    assert!(plain.contains("Tip: run 'assertledger view <manifest.json> --open'"));

    let colored = render_verify_human(&sample_manifest, true, Some(Path::new("out/report.html")));
    assert!(colored.contains("\x1b[1;32mVERIFIED\x1b[0m"));
    assert!(colored.contains("Proof Explorer HTML:"));

    // Doctor --json stays 100% pure JSON even when is_tty=true and use_color=true.
    let repo = temp_cli_dir("doctor-json-purity");
    fs::write(
        repo.join("package.json"),
        r#"{"name":"sample","type":"module","scripts":{"test":"node --test"}}"#,
    )
    .unwrap();
    fs::write(repo.join("package-lock.json"), "{}\n").unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/a.test.js"),
        "import test from 'node:test';\ntest('ok', () => {});\n",
    )
    .unwrap();
    let mut cache = None;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = handle_command_with_tty(
        "doctor",
        &s_args(&["doctor", &repo.to_string_lossy(), "--json"]),
        &repo,
        &mut cache,
        &mut out,
        &mut err,
        true,
        true,
    );
    assert_eq!(code, Some(ExitCode::SUCCESS));
    assert!(err.is_empty());
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains('\x1b'));
    let parsed: Value = serde_json::from_str(text.trim()).expect("pure doctor json");
    assert_eq!(parsed["status"], "WOULD_CREATE");
    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn demo_report_html_validation_and_generation_preserve_json_purity() {
    let mut cache = None;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let bad = handle_command(
        "demo",
        &s_args(&["demo", "--allow-unsafe-execution", "--report-html"]),
        Path::new("."),
        &mut cache,
        &mut out,
        &mut err,
    );
    assert_eq!(bad, Some(ExitCode::from(64)));

    let tmp = temp_cli_dir("demo-report-html");
    let report_path = tmp.join("demo-report.html");
    out.clear();
    err.clear();
    let code = handle_command_with_tty(
        "demo",
        &s_args(&[
            "demo",
            "--allow-unsafe-execution",
            "--json",
            "--report-html",
            &report_path.to_string_lossy(),
        ]),
        &tmp,
        &mut cache,
        &mut out,
        &mut err,
        true,
        true,
    );
    assert_eq!(
        code,
        Some(ExitCode::SUCCESS),
        "demo stderr: {}",
        String::from_utf8_lossy(&err)
    );
    assert!(err.is_empty());
    let stdout_text = String::from_utf8_lossy(&out);
    assert!(!stdout_text.contains('\x1b'));
    let parsed: Value = serde_json::from_str(stdout_text.trim()).expect("pure demo json");
    assert_eq!(parsed["status"], "VERIFIED");
    assert!(report_path.is_file());
    let html = fs::read_to_string(&report_path).unwrap();
    assert!(html.contains("<!doctype html>") || html.contains("<!DOCTYPE html>"));
    assert!(
        html.contains(parsed["artifactDigest"].as_str().unwrap()),
        "report HTML should embed the verified manifest digest"
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn summarize_config_diff_reports_nested_and_array_changes_and_invalid_json() {
    let old = json!({
        "schemaVersion": "1.0.0",
        "framework": "node:test",
        "adapter": {
            "kind": "node-test",
            "baseTestFiles": ["test/a.test.js"]
        }
    })
    .to_string();
    let new = json!({
        "schemaVersion": "2.0.0",
        "framework": "bun:test",
        "adapter": {
            "kind": "bun-test",
            "baseTestFiles": ["test/a.test.js", "test/b.test.ts"]
        }
    })
    .to_string();
    let diff = summarize_config_diff(&old, &new);
    assert!(
        diff.iter()
            .any(|l| l.contains("schemaVersion: \"1.0.0\" -> \"2.0.0\"")),
        "diff={diff:?}"
    );
    assert!(
        diff.iter().any(
            |l| l.contains("adapter.baseTestFiles: 1 -> 2 entries (+1 added (test/b.test.ts))")
        ),
        "diff={diff:?}"
    );

    let bad_diff = summarize_config_diff("{ not valid json", &new);
    assert_eq!(bad_diff.len(), 1);
    assert!(bad_diff[0].contains("invalid JSON"));
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn interactive_config_update_prompt_respects_default_no_and_applies_on_affirmative() {
    let repo = temp_cli_dir("interactive-config-update");
    fs::write(
        repo.join("package.json"),
        r#"{"name":"demo","scripts":{"test":"bun test"}}"#,
    )
    .unwrap();
    fs::write(repo.join("bun.lock"), "").unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/one.test.ts"),
        "import { test, expect } from 'bun:test';\ntest('1', () => expect(1).toBe(1));\n",
    )
    .unwrap();

    let root_str = repo.to_string_lossy().into_owned();
    let init_opts = CliInitOptions {
        dry_run: false,
        update: false,
        ..CliInitOptions::default()
    };
    let (created, _) = initialize_repository_cli(&root_str, &init_opts, &mut Vec::new()).unwrap();
    assert_eq!(created["status"], "CREATED");
    let original_cfg = fs::read_to_string(repo.join(INIT_CONFIG_FILE)).unwrap();

    // Drift the repository by adding a second test file.
    fs::write(
        repo.join("tests/two.test.ts"),
        "import { test, expect } from 'bun:test';\ntest('2', () => expect(2).toBe(2));\n",
    )
    .unwrap();

    let check_opts = CliInitOptions {
        dry_run: true,
        update: false,
        ..CliInitOptions::default()
    };
    let mut diff = Vec::new();
    let (conflict, _) = initialize_repository_cli(&root_str, &check_opts, &mut diff).unwrap();
    assert_eq!(conflict["status"], "CONFLICT");
    assert!(
        assertledger_contracts::parsers::repository::parse_versioned_repository_init_result(
            &conflict
        )
        .is_ok(),
        "CONFLICT result must stay schema-valid: {conflict}"
    );
    assert!(
        diff.iter().any(|line| line.contains("tests/two.test.ts")),
        "diff should mention added test file: {diff:?}"
    );
    let reasons = result_updatable_conflict_reasons(&conflict);
    assert_eq!(reasons, vec!["CONFIG_CONFLICT".to_string()]);

    // 1. Default empty answer (Enter) -> No, file stays untouched.
    let mut empty_in = io::Cursor::new(b"\n");
    let mut out_no = Vec::new();
    let applied_no = run_interactive_config_update_prompt(
        &root_str,
        ".",
        &check_opts,
        None,
        &reasons,
        Lang::Fr,
        Style::new(false),
        &mut empty_in,
        &mut out_no,
    )
    .unwrap();
    assert!(!applied_no);
    assert_eq!(
        fs::read_to_string(repo.join(INIT_CONFIG_FILE)).unwrap(),
        original_cfg
    );
    let text_no = String::from_utf8_lossy(&out_no);
    assert!(text_no.contains("Voulez-vous le mettre a jour maintenant ? [o/N]"));
    assert!(text_no.contains("assertledger init . --update"));

    // 2. Affirmative French answer ("o") -> updates config + lockfile cleanly!
    let mut yes_in = io::Cursor::new(b"o\n");
    let mut out_yes = Vec::new();
    let applied_yes = run_interactive_config_update_prompt(
        &root_str,
        ".",
        &check_opts,
        None,
        &reasons,
        Lang::Fr,
        Style::new(false),
        &mut yes_in,
        &mut out_yes,
    )
    .unwrap();
    assert!(applied_yes);
    let updated_cfg = fs::read_to_string(repo.join(INIT_CONFIG_FILE)).unwrap();
    assert_ne!(updated_cfg, original_cfg);
    assert!(updated_cfg.contains("tests/two.test.ts"));
    let text_yes = String::from_utf8_lossy(&out_yes);
    assert!(text_yes.contains("[OK] Configuration mise a jour"));
    assert!(
        text_yes.contains("Pret : bun:test (bun · 2 fichier(s) de test de reference)"),
        "post-update output must summarize ready config: {text_yes}"
    );
    assert!(
        text_yes.contains("Et ensuite ?")
            && text_yes.contains("assertledger start --write --lang fr")
            && text_yes.contains(
                "assertledger doctor . --runtime --allow-unsafe-execution --brief --lang fr"
            )
            && text_yes.contains("Prouve mes derniers correctifs avec AssertLedger"),
        "post-update output must guide user to concrete next steps: {text_yes}"
    );

    // 3. Subsequent doctor check must be UNCHANGED!
    let mut after_diff = Vec::new();
    let (after, _) = initialize_repository_cli(&root_str, &check_opts, &mut after_diff).unwrap();
    assert_eq!(after["status"], "UNCHANGED");
    assert!(after_diff.is_empty());

    // 4. Lock-only drift (evidence changes while config stays identical) must be detected as Outdated
    //    in BOTH `start` and `doctor`, while fresh repos (creating config) are NOT treated as lock drift!
    fs::write(repo.join("bun.lock"), "# updated lockfile content\n").unwrap();
    let (lock_drift_res, _) =
        initialize_repository_cli(&root_str, &check_opts, &mut Vec::new()).unwrap();
    assert_eq!(lock_drift_res["status"], "WOULD_CREATE");
    assert_eq!(
        result_updatable_conflict_reasons(&lock_drift_res),
        vec!["LOCK_DRIFT".to_string()],
        "doctor must also recognize lock-only drift as updatable"
    );
    let fresh_would_create = json!({
        "status": "WOULD_CREATE",
        "actions": [
            { "kind": "CREATE", "path": "assertledger.config.json" },
            { "kind": "CREATE", "path": "assertledger.lock.json" }
        ]
    });
    assert!(
        result_updatable_conflict_reasons(&fresh_would_create).is_empty(),
        "fresh initialization must never trigger update prompt"
    );
    match check_existing_config_status(&repo, ".") {
        Some(ExistingConfigStatus::Outdated {
            reason_code, diff, ..
        }) => {
            assert_eq!(reason_code, "LOCK_DRIFT");
            assert!(
                diff.iter().any(|l| l.contains(INIT_LOCK_FILE)),
                "lock drift diff should reference lockfile: {diff:?}"
            );
        }
        other => panic!("expected Outdated(LOCK_DRIFT), got {other:?}"),
    }

    // 5. Operator-supplied `--test-command-json` must NOT be falsely flagged as Outdated when unchanged,
    //    and interactive update on later test drift must PRESERVE the custom test command!
    let custom_cmd = json!({ "executable": "bun", "arguments": ["test", "--bail"] });
    let custom_opts = CliInitOptions {
        dry_run: false,
        update: true,
        test_command: Some(custom_cmd),
        ..CliInitOptions::default()
    };
    let (custom_created, _) =
        initialize_repository_cli(&root_str, &custom_opts, &mut Vec::new()).unwrap();
    assert_eq!(custom_created["status"], "CREATED");
    assert_eq!(
        check_existing_config_status(&repo, "."),
        Some(ExistingConfigStatus::UpToDate),
        "unchanged repo with custom --test-command-json must be UpToDate"
    );
    // Add a third test file and run interactive update with default `check_opts` (no --test-command-json flag):
    fs::write(
        repo.join("tests/three.test.ts"),
        "import { test, expect } from 'bun:test';\ntest('3', () => expect(3).toBe(3));\n",
    )
    .unwrap();
    let mut yes_preserve = io::Cursor::new(b"y\n");
    let mut out_preserve = Vec::new();
    let preserved = run_interactive_config_update_prompt(
        &root_str,
        ".",
        &check_opts,
        None,
        &["CONFIG_CONFLICT".to_string()],
        Lang::En,
        Style::new(false),
        &mut yes_preserve,
        &mut out_preserve,
    )
    .unwrap();
    assert!(preserved);
    let preserved_cfg = fs::read_to_string(repo.join(INIT_CONFIG_FILE)).unwrap();
    assert!(
        preserved_cfg.contains("--bail") && preserved_cfg.contains("tests/three.test.ts"),
        "interactive update must keep custom testCommand AND add new test file: {preserved_cfg}"
    );

    // Explicit `init . --update` via CLI handler must also preserve recorded custom testCommand
    // even after an unrelated package.json edit (e.g., version bump)!
    fs::write(
        repo.join("package.json"),
        r#"{"name":"demo","version":"1.0.1","scripts":{"test":"bun test"}}"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/four.test.ts"),
        "import { test, expect } from 'bun:test';\ntest('4', () => expect(4).toBe(4));\n",
    )
    .unwrap();
    let mut init_cache = None;
    let mut init_out = Vec::new();
    let mut init_err = Vec::new();
    let init_code = handle_command(
        "init",
        &s_args(&["init", &root_str, "--update"]),
        &repo,
        &mut init_cache,
        &mut init_out,
        &mut init_err,
    );
    assert_eq!(init_code, Some(ExitCode::SUCCESS));
    let cli_updated_cfg = fs::read_to_string(repo.join(INIT_CONFIG_FILE)).unwrap();
    assert!(
        cli_updated_cfg.contains("--bail") && cli_updated_cfg.contains("tests/four.test.ts"),
        "CLI init --update must preserve recorded testCommand AND add new test file: {cli_updated_cfg}"
    );

    // Even if assertledger.lock.json is deleted or corrupted, marker-verified custom testCommand
    // is still preserved when repairing via `init --update`!
    fs::write(repo.join(INIT_LOCK_FILE), "{ broken lock").unwrap();
    init_out.clear();
    init_err.clear();
    let repair_code = handle_command(
        "init",
        &s_args(&["init", &root_str, "--update"]),
        &repo,
        &mut init_cache,
        &mut init_out,
        &mut init_err,
    );
    assert_eq!(repair_code, Some(ExitCode::SUCCESS));
    let repaired_cfg = fs::read_to_string(repo.join(INIT_CONFIG_FILE)).unwrap();
    assert!(
        repaired_cfg.contains("--bail"),
        "repairing invalid lock must preserve marker-verified custom testCommand: {repaired_cfg}"
    );

    // 5b. Lockfile-less repository initialized with `--package-manager npm` must NOT be reported as Absent!
    let no_lock_repo = temp_cli_dir("no-lockfile-npm");
    fs::write(
        no_lock_repo.join("package.json"),
        r#"{"name":"nolock","scripts":{"test":"node --test"}}"#,
    )
    .unwrap();
    fs::create_dir_all(no_lock_repo.join("test")).unwrap();
    fs::write(
        no_lock_repo.join("test/a.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('a', () => assert.equal(1, 1));\n",
    )
    .unwrap();
    let no_lock_str = no_lock_repo.to_string_lossy().into_owned();
    let npm_opts = CliInitOptions {
        dry_run: false,
        update: false,
        package_manager: Some("npm".to_string()),
        ..CliInitOptions::default()
    };
    let (npm_created, _) =
        initialize_repository_cli(&no_lock_str, &npm_opts, &mut Vec::new()).unwrap();
    assert_eq!(npm_created["status"], "CREATED", "{npm_created}");
    assert_eq!(
        check_existing_config_status(&no_lock_repo, "."),
        Some(ExistingConfigStatus::UpToDate),
        "lockfile-less repo with recorded packageManager must be UpToDate"
    );
    fs::write(
        no_lock_repo.join("test/b.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('b', () => assert.equal(2, 2));\n",
    )
    .unwrap();
    match check_existing_config_status(&no_lock_repo, ".") {
        Some(ExistingConfigStatus::Outdated { update_command, .. }) => {
            assert!(
                update_command.contains("--package-manager npm"),
                "update command should preserve --package-manager npm: {update_command}"
            );
        }
        other => panic!("expected Outdated with --package-manager npm, got {other:?}"),
    }
    let _ = fs::remove_dir_all(&no_lock_repo);

    // 5c. Changing `scripts.test` on a default (non-override) repo MUST be detected as drift
    //     and `init --update` MUST adopt the new `scripts.test` instead of preserving the stale command!
    let script_drift_repo = temp_cli_dir("script-drift-default");
    fs::write(
        script_drift_repo.join("package.json"),
        r#"{"name":"script-drift","scripts":{"test":"node --test"}}"#,
    )
    .unwrap();
    fs::write(script_drift_repo.join("package-lock.json"), "{}").unwrap();
    fs::create_dir_all(script_drift_repo.join("test")).unwrap();
    fs::write(
        script_drift_repo.join("test/a.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('a', () => assert.equal(1, 1));\n",
    )
    .unwrap();
    let sd_str = script_drift_repo.to_string_lossy().into_owned();
    let (sd_init, _) = initialize_repository_cli(
        &sd_str,
        &CliInitOptions {
            dry_run: false,
            ..CliInitOptions::default()
        },
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(sd_init["status"], "CREATED", "{sd_init}");
    fs::write(
        script_drift_repo.join("package.json"),
        r#"{"name":"script-drift","scripts":{"test":"node --test --test-concurrency=1"}}"#,
    )
    .unwrap();
    match check_existing_config_status(&script_drift_repo, ".") {
        Some(ExistingConfigStatus::Outdated { reason_code, .. }) => {
            assert_eq!(reason_code, "CONFIG_CONFLICT");
        }
        other => {
            panic!("expected Outdated(CONFIG_CONFLICT) on scripts.test change, got {other:?}")
        }
    }
    let mut sd_cache = None;
    let mut sd_out = Vec::new();
    let mut sd_err = Vec::new();
    let sd_code = handle_command(
        "init",
        &s_args(&["init", &sd_str, "--update"]),
        &script_drift_repo,
        &mut sd_cache,
        &mut sd_out,
        &mut sd_err,
    );
    assert_eq!(sd_code, Some(ExitCode::SUCCESS));
    let sd_cfg = fs::read_to_string(script_drift_repo.join(INIT_CONFIG_FILE)).unwrap();
    assert!(
        sd_cfg.contains("--test-concurrency=1"),
        "init --update must adopt updated scripts.test on non-override repo: {sd_cfg}"
    );
    // Verify streaming SHA-256 matches in-memory sha256_bytes across multiple 16 KiB chunks.
    let chunk_file = script_drift_repo.join("multi-chunk.bin");
    let payload = vec![0x5Au8; 40 * 1024 + 17];
    fs::write(&chunk_file, &payload).unwrap();
    assert_eq!(
        sha256_file_streaming(&chunk_file).unwrap(),
        sha256_bytes(&payload)
    );
    let _ = fs::remove_dir_all(&script_drift_repo);

    // 6. Operator-supplied `--adapter-config` must NOT be falsely flagged as Outdated when unchanged,
    //    and if drifted must preserve `--adapter-config` in the suggested update command!
    let adapter_file = repo.join("custom-adapter.json");
    fs::write(
        &adapter_file,
        json!({
            "kind": "testforge-command",
            "executable": "bun",
            "arguments": ["test", "tests/one.test.ts"]
        })
        .to_string(),
    )
    .unwrap();
    let adapter_opts = CliInitOptions {
        dry_run: false,
        update: true,
        adapter_config_path: Some("custom-adapter.json".to_string()),
        ..CliInitOptions::default()
    };
    let (adapter_created, _) =
        initialize_repository_cli(&root_str, &adapter_opts, &mut Vec::new()).unwrap();
    assert_eq!(adapter_created["status"], "CREATED", "{adapter_created}");
    assert_eq!(
        check_existing_config_status(&repo, "."),
        Some(ExistingConfigStatus::UpToDate),
        "unchanged repo with --adapter-config must be UpToDate"
    );
    // Deleting the lockfile and repairing via `init --update` must preserve the custom adapter!
    let _ = fs::remove_file(repo.join(INIT_LOCK_FILE));
    let mut ad_cache = None;
    let mut ad_out = Vec::new();
    let mut ad_err = Vec::new();
    let ad_repair = handle_command(
        "init",
        &s_args(&["init", &root_str, "--update"]),
        &repo,
        &mut ad_cache,
        &mut ad_out,
        &mut ad_err,
    );
    assert_eq!(ad_repair, Some(ExitCode::SUCCESS));
    assert!(
        fs::read_to_string(repo.join(INIT_CONFIG_FILE))
            .unwrap()
            .contains("testforge-command"),
        "lock repair via init --update must preserve custom --adapter-config"
    );
    fs::write(
        &adapter_file,
        json!({
            "kind": "testforge-command",
            "executable": "bun",
            "arguments": ["test", "tests/one.test.ts", "tests/two.test.ts"]
        })
        .to_string(),
    )
    .unwrap();
    match check_existing_config_status(&repo, ".") {
        Some(ExistingConfigStatus::Outdated { update_command, .. }) => {
            assert!(
                update_command.contains("--adapter-config custom-adapter.json"),
                "update command should preserve --adapter-config: {update_command}"
            );
        }
        other => panic!("expected Outdated with --adapter-config preserved, got {other:?}"),
    }

    // 7. CI env detector suppresses prompts on truthy values and allows false/0/empty.
    assert!(is_ci_env_value(Some("true")));
    assert!(is_ci_env_value(Some("1")));
    assert!(is_ci_env_value(Some("YES")));
    assert!(!is_ci_env_value(None));
    assert!(!is_ci_env_value(Some("")));
    assert!(!is_ci_env_value(Some("false")));
    assert!(!is_ci_env_value(Some("0")));
    assert!(!is_ci_env_value(Some("no")));

    // When blocking gate is already active and a new assistant has a MERGE-only settings file,
    // guidance must detect the pending MERGE and preserve `--gate` in `start --write --gate`!
    fs::create_dir_all(repo.join(".git/hooks")).unwrap();
    let _ = plug_repository_with_gate(&repo, HarnessSelection::Auto, true, true).unwrap();
    assert!(read_plug_gate_status(&repo));
    fs::create_dir_all(repo.join(".claude")).unwrap();
    fs::write(
        repo.join(".claude/settings.json"),
        r#"{"permissions":{"allow":[]}}"#,
    )
    .unwrap();
    let gated_lines =
        render_doctor_post_ready_guidance(&repo, ".", &created, None, Lang::Fr, Style::new(false));
    let gated_text = gated_lines.join("\n");
    assert!(
        gated_text.contains("assertledger start --write --gate --lang fr"),
        "guidance must count MERGE actions and preserve active --gate: {gated_text}"
    );

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn v3_11_check_dry_run_json_errors_proximity_base_tests_audit_and_subpath_excludes() {
    let repo = temp_cli_dir("v3-11-field-report");
    fs::create_dir_all(repo.join("packages/channel/src")).unwrap();
    fs::create_dir_all(repo.join("packages/arena/src")).unwrap();
    fs::create_dir_all(repo.join("rust/target")).unwrap();
    fs::write(repo.join("package.json"), r#"{"name":"mono"}"#).unwrap();
    fs::write(repo.join("rust/target/big.bin"), "ignored").unwrap();
    fs::write(
        repo.join("packages/channel/src/target.test.ts"),
        "import { test, expect } from \"bun:test\"; test(\"x\", () => expect(1).toBe(1));\n",
    )
    .unwrap();

    // 1. Subpath exclude skips rust/target cleanly
    let ex = assertledger_engine::engine::effective_excludes(&["rust/target".to_string()]).unwrap();
    let inv = assertledger_engine::engine::walk_files(&repo, &ex, false, None).unwrap();
    assert!(
        !inv.files.iter().any(|f| f.contains("rust/target")),
        "subpath exclude must skip rust/target: {:?}",
        inv.files
    );

    // 2. audit --emit-verification-request --no-git on uninitialized repo never exits silently
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut stdin = None;
    let code = handle_command(
        "audit",
        &s_args(&[
            "audit",
            &repo.to_string_lossy(),
            "--emit-verification-request",
            "--no-git",
        ]),
        &repo,
        &mut stdin,
        &mut out,
        &mut err,
    );
    assert_eq!(code, Some(ExitCode::from(3)));
    let err_text = String::from_utf8_lossy(&err);
    let err_json: Value = serde_json::from_str(err_text.trim())
        .unwrap_or_else(|e| panic!("audit stderr must be structured JSON ({e}): {err_text}"));
    assert_eq!(err_json["status"].as_str(), Some("ERROR"));
    assert_eq!(err_json["reasonCode"].as_str(), Some("INIT_REQUIRED"));

    // 3. Configure 12 base tests across two packages; check --dry-run --json must:
    //    - accept .test.ts and detect adapter="bun-test"
    //    - cap auto-selected baseTests to 5 nearest (same package first!)
    let mut base_files = Vec::new();
    for i in 0..8 {
        base_files.push(format!("packages/arena/src/a{i}.test.ts"));
    }
    for i in 0..4 {
        base_files.push(format!("packages/channel/src/c{i}.test.ts"));
    }
    fs::write(
        repo.join(INIT_CONFIG_FILE),
        json!({
            "adapter": {
                "kind": "bun-test",
                "executable": "bun",
                "baseTestFiles": base_files
            }
        })
        .to_string(),
    )
    .unwrap();

    let mut dry_out = Vec::new();
    let mut dry_err = Vec::new();
    let dry_code = handle_command(
        "check",
        &s_args(&[
            "check",
            &repo.to_string_lossy(),
            "--neutral",
            "HEAD~2",
            "--neutral-reason",
            "refactor",
            "--test",
            "packages/channel/src/target.test.ts",
            "--dry-run",
            "--json",
        ]),
        &repo,
        &mut stdin,
        &mut dry_out,
        &mut dry_err,
    );
    assert_eq!(
        dry_code,
        Some(ExitCode::SUCCESS),
        "stderr={}",
        String::from_utf8_lossy(&dry_err)
    );
    let plan: Value = serde_json::from_slice(&dry_out).expect("dry-run JSON");
    assert_eq!(plan["adapter"].as_str(), Some("bun-test"));
    let selected: Vec<&str> = plan["baseTests"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(selected.len(), MAX_AUTO_BASE_TESTS);
    assert!(
        selected
            .iter()
            .take(4)
            .all(|p| p.starts_with("packages/channel/")),
        "nearest package tests must be selected first: {selected:?}"
    );
    assert!(
        plan["baseTestSelectionNote"]
            .as_str()
            .is_some_and(|s| s.contains("out of 12")),
        "plan={plan}"
    );

    // 4. Unsupported extension (.rb) fails early EVEN on --dry-run, with structured JSON when --json is passed!
    let mut bad_out = Vec::new();
    let mut bad_err = Vec::new();
    let bad_code = handle_command(
        "check",
        &s_args(&[
            "check",
            &repo.to_string_lossy(),
            "--neutral",
            "HEAD~2",
            "--neutral-reason",
            "refactor",
            "--test",
            "tests/foo.rb",
            "--dry-run",
            "--json",
        ]),
        &repo,
        &mut stdin,
        &mut bad_out,
        &mut bad_err,
    );
    assert_eq!(bad_code, Some(ExitCode::from(4)));
    let bad_json: Value = serde_json::from_slice(&bad_out).expect("structured error JSON");
    assert_eq!(bad_json["status"].as_str(), Some("ERROR"));
    assert_eq!(
        bad_json["reasonCode"].as_str(),
        Some("GIT_REGRESSION_TEST_TYPE_UNSUPPORTED")
    );
    assert!(bad_json["nextAction"].as_str().is_some());

    // 5. Mixing a Python (.py) regression test with JS/TS repo base tests fails closed with adapter mismatch.
    let mut mix_out = Vec::new();
    let mut mix_err = Vec::new();
    let mix_code = handle_command(
        "check",
        &s_args(&[
            "check",
            &repo.to_string_lossy(),
            "--neutral",
            "HEAD~2",
            "--neutral-reason",
            "refactor",
            "--test",
            "tests/foo.py",
            "--dry-run",
            "--json",
        ]),
        &repo,
        &mut stdin,
        &mut mix_out,
        &mut mix_err,
    );
    assert_eq!(mix_code, Some(ExitCode::from(4)));
    let mix_json: Value = serde_json::from_slice(&mix_out).expect("structured mismatch JSON");
    assert_eq!(
        mix_json["reasonCode"].as_str(),
        Some("GIT_REGRESSION_TEST_ADAPTER_MISMATCH")
    );

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn bun_monorepo_root_authority_resolves_primary_framework_and_keeps_ambiguous_repos_fail_closed() {
    // 1. Synthetic Bun TypeScript monorepo with `packageManager: "bun@1.4.4"`, `engines.bun`,
    //    `workspaces.catalog` + subpackage `vitest` test, helper `node:test`, and primary `bun:test`.
    let repo = temp_cli_dir("acme-bun-monorepo");
    fs::create_dir_all(repo.join("packages/core/src")).unwrap();
    fs::create_dir_all(repo.join("packages/ui/src")).unwrap();
    fs::create_dir_all(repo.join("scripts")).unwrap();
    fs::write(
        repo.join("package.json"),
        serde_json::to_string_pretty(&json!({
            "name": "acme-monorepo",
            "private": true,
            "packageManager": "bun@1.4.4",
            "engines": { "bun": "1.4.4" },
            "workspaces": {
                "packages": ["packages/*"],
                "catalog": { "vitest": "^3.0.0" }
            },
            "devDependencies": { "vitest": "^3.0.0" },
            "scripts": { "test": "bun test" }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(repo.join("bun.lock"), "").unwrap();
    fs::write(
        repo.join("packages/core/src/calc.test.ts"),
        "import { test, expect } from 'bun:test';\ntest('add', () => expect(1 + 1).toBe(2));\n",
    )
    .unwrap();
    fs::write(
        repo.join("packages/ui/src/widget.test.ts"),
        "import { describe, it, expect } from 'vitest';\ndescribe('ui', () => it('ok', () => expect(true).toBe(true)));\n",
    )
    .unwrap();
    fs::write(
        repo.join("scripts/helper.test.mjs"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('helper', () => assert.equal(2, 2));\n",
    )
    .unwrap();

    let root_str = repo.to_string_lossy().into_owned();
    let doctor_opts = CliInitOptions {
        dry_run: true,
        ..CliInitOptions::default()
    };
    let (doc_res, _) =
        initialize_repository_cli(&root_str, &doctor_opts, &mut Vec::new()).expect("doctor ok");
    assert_eq!(doc_res["status"], "WOULD_CREATE", "doc_res={doc_res}");
    assert_eq!(doc_res["detections"]["packageManager"], "bun");
    assert_eq!(doc_res["detections"]["framework"], "bun:test");
    assert_eq!(doc_res["detections"]["adapterRecommendation"], "bun-test");
    assert_eq!(
        doc_res["reasonCodes"],
        json!(["FRAMEWORK_RESOLVED_BY_ROOT_AUTHORITY"])
    );
    assert!(
        assertledger_contracts::parsers::repository::parse_versioned_repository_init_result(
            &doc_res
        )
        .is_ok(),
        "Bun monorepo doctor result must be strictly schema-valid: {doc_res}"
    );

    // Init writes config + lockfile cleanly, and subsequent doctor returns UNCHANGED (no lock drift).
    let init_opts = CliInitOptions {
        dry_run: false,
        ..CliInitOptions::default()
    };
    let (init_res, _) =
        initialize_repository_cli(&root_str, &init_opts, &mut Vec::new()).expect("init ok");
    assert_eq!(init_res["status"], "CREATED", "init_res={init_res}");
    let (after_res, _) =
        initialize_repository_cli(&root_str, &doctor_opts, &mut Vec::new()).expect("doctor 2");
    assert_eq!(after_res["status"], "UNCHANGED", "after_res={after_res}");

    // Explicit `--framework vitest` override is still respected!
    let vitest_opts = CliInitOptions {
        dry_run: true,
        framework: Some("vitest".to_string()),
        ..CliInitOptions::default()
    };
    let (vitest_res, _) =
        initialize_repository_cli(&root_str, &vitest_opts, &mut Vec::new()).expect("vitest opt");
    assert_eq!(vitest_res["detections"]["framework"], "vitest");
    assert_eq!(vitest_res["detections"]["adapterRecommendation"], "vitest");

    // 2. Genuinely ambiguous repo (pnpm + vitest + jest) MUST stay fail-closed CONFLICT.
    let pnpm_repo = temp_cli_dir("acme-ambiguous-pnpm");
    fs::create_dir_all(pnpm_repo.join("tests")).unwrap();
    fs::write(
        pnpm_repo.join("package.json"),
        r#"{"name":"acme-pnpm","packageManager":"pnpm@9.0.0","devDependencies":{"vitest":"^3.0.0","jest":"^29.0.0"}}"#,
    )
    .unwrap();
    fs::write(pnpm_repo.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
    fs::write(
        pnpm_repo.join("tests/a.test.ts"),
        "import { test, expect } from 'vitest';\ntest('a', () => expect(1).toBe(1));\n",
    )
    .unwrap();
    fs::write(
        pnpm_repo.join("tests/b.test.ts"),
        "import { test, expect } from '@jest/globals';\ntest('b', () => expect(1).toBe(1));\n",
    )
    .unwrap();
    let (pnpm_res, _) =
        initialize_repository_cli(&pnpm_repo.to_string_lossy(), &doctor_opts, &mut Vec::new())
            .expect("pnpm doctor");
    assert_eq!(pnpm_res["status"], "CONFLICT");
    assert_eq!(pnpm_res["reasonCodes"], json!(["FRAMEWORK_AMBIGUOUS"]));

    // 3. Mixed-language repo (bun + bun:test + pytest) MUST stay fail-closed CONFLICT.
    let poly_repo = temp_cli_dir("acme-polyglot-bun-py");
    fs::create_dir_all(poly_repo.join("tests")).unwrap();
    fs::write(
        poly_repo.join("package.json"),
        r#"{"name":"acme-poly","packageManager":"bun@1.4.4","scripts":{"test":"bun test"}}"#,
    )
    .unwrap();
    fs::write(poly_repo.join("bun.lock"), "").unwrap();
    fs::write(
        poly_repo.join("tests/app.test.ts"),
        "import { test, expect } from 'bun:test';\ntest('ok', () => expect(1).toBe(1));\n",
    )
    .unwrap();
    fs::write(
        poly_repo.join("tests/test_py.py"),
        "import pytest\ndef test_ok():\n    assert 1 == 1\n",
    )
    .unwrap();
    let (poly_res, _) =
        initialize_repository_cli(&poly_repo.to_string_lossy(), &doctor_opts, &mut Vec::new())
            .expect("poly doctor");
    assert_eq!(poly_res["status"], "CONFLICT");
    assert_eq!(poly_res["reasonCodes"], json!(["FRAMEWORK_AMBIGUOUS"]));

    // 4. Bun-managed repo whose root `scripts.test` explicitly runs `node --no-warnings --test`
    //    MUST stay fail-closed CONFLICT even though `packageManager` is `bun@1.4.4`.
    let node_flags_repo = temp_cli_dir("acme-bun-node-flags-conflict");
    fs::create_dir_all(node_flags_repo.join("tests")).unwrap();
    fs::write(
        node_flags_repo.join("package.json"),
        r#"{"name":"acme-node-flags","packageManager":"bun@1.4.4","scripts":{"test":"node --no-warnings --test"}}"#,
    )
    .unwrap();
    fs::write(node_flags_repo.join("bun.lock"), "").unwrap();
    fs::write(
        node_flags_repo.join("tests/bun.test.ts"),
        "import { test, expect } from 'bun:test';\ntest('bun', () => expect(1).toBe(1));\n",
    )
    .unwrap();
    fs::write(
        node_flags_repo.join("tests/node.test.mjs"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('node', () => assert.equal(1, 1));\n",
    )
    .unwrap();
    let (node_flags_res, _) = initialize_repository_cli(
        &node_flags_repo.to_string_lossy(),
        &doctor_opts,
        &mut Vec::new(),
    )
    .expect("node flags doctor");
    assert_eq!(node_flags_res["status"], "CONFLICT", "res={node_flags_res}");
    assert_eq!(
        node_flags_res["reasonCodes"],
        json!(["FRAMEWORK_AMBIGUOUS"])
    );

    let _ = fs::remove_dir_all(&repo);
    let _ = fs::remove_dir_all(&pnpm_repo);
    let _ = fs::remove_dir_all(&poly_repo);
    let _ = fs::remove_dir_all(&node_flags_repo);
}

#[test]
fn jest_doctor_init_v5_and_vitest_conflict_fail_closed() {
    // 1. Clean Jest repo (including `.test.jsx` and non-test `__tests__/helper.js`) initializes
    //    cleanly to v5.0.0 with native `jest` adapter and satisfies strict v5 config/lock/result parsers.
    let jest_repo = temp_cli_dir("jest-init-v5");
    fs::create_dir_all(jest_repo.join("tests")).unwrap();
    fs::create_dir_all(jest_repo.join("__tests__")).unwrap();
    fs::write(
        jest_repo.join("package.json"),
        r#"{"name":"jest-demo","devDependencies":{"jest":"^29.7.0"},"scripts":{"test":"jest"}}"#,
    )
    .unwrap();
    fs::write(jest_repo.join("package-lock.json"), "{}\n").unwrap();
    fs::write(
        jest_repo.join("tests/base.test.js"),
        "test('base', () => expect(1 + 1).toBe(2));\n",
    )
    .unwrap();
    fs::write(
        jest_repo.join("tests/app.test.jsx"),
        "test('jsx', () => expect(2 + 2).toBe(4));\n",
    )
    .unwrap();
    fs::write(
        jest_repo.join("tests/test.js"),
        "test('default test.js', () => expect(3 + 3).toBe(6));\n",
    )
    .unwrap();
    fs::write(
        jest_repo.join("__tests__/helper.js"),
        "module.exports.answer = 42;\n",
    )
    .unwrap();
    let root_str = jest_repo.to_string_lossy().to_string();
    let doctor_opts = CliInitOptions {
        dry_run: true,
        ..CliInitOptions::default()
    };
    let (doc_res, _) =
        initialize_repository_cli(&root_str, &doctor_opts, &mut Vec::new()).expect("jest doctor");
    assert_eq!(doc_res["schemaVersion"], "5.0.0", "doc_res={doc_res}");
    assert_eq!(doc_res["status"], "WOULD_CREATE");
    assert_eq!(doc_res["detections"]["framework"], "jest");
    assert_eq!(doc_res["detections"]["adapterRecommendation"], "jest");
    assertledger_contracts::parsers::repository::parse_repository_init_result_v5(&doc_res)
        .expect("jest doctor result must satisfy v5 schema");

    let (init_res, _) =
        initialize_repository_cli(&root_str, &CliInitOptions::default(), &mut Vec::new())
            .expect("jest init");
    assert_eq!(init_res["schemaVersion"], "5.0.0");
    assert_eq!(init_res["status"], "CREATED");
    assertledger_contracts::parsers::repository::parse_repository_init_result_v5(&init_res)
        .expect("jest init result must satisfy v5 schema");

    let cfg_raw = fs::read_to_string(jest_repo.join(INIT_CONFIG_FILE)).expect("read config");
    let cfg_val: Value = serde_json::from_str(&cfg_raw).expect("parse config");
    assertledger_contracts::parsers::repository::parse_repository_init_config_v5(&cfg_val)
        .expect("jest config must satisfy v5 schema");
    assert_eq!(cfg_val["schemaVersion"], "5.0.0");
    assert_eq!(cfg_val["adapter"]["kind"], "jest");
    assert_eq!(cfg_val["adapter"]["executable"], "jest");
    assert_eq!(
        cfg_val["adapter"]["baseTestFiles"],
        json!(["tests/app.test.jsx", "tests/base.test.js", "tests/test.js"])
    );

    let lock_raw = fs::read_to_string(jest_repo.join(INIT_LOCK_FILE)).expect("read lock");
    let lock_val: Value = serde_json::from_str(&lock_raw).expect("parse lock");
    assertledger_contracts::parsers::repository::parse_repository_init_lock_v5(&lock_val)
        .expect("jest lock must satisfy v5 schema");
    let evidence_paths: Vec<&str> = lock_val["evidence"]
        .as_array()
        .expect("evidence array")
        .iter()
        .filter_map(|e| e["path"].as_str())
        .collect();
    assert!(
        evidence_paths.contains(&"tests/app.test.jsx"),
        "tests/app.test.jsx must be recorded in v5 lock evidence: {evidence_paths:?}"
    );
    assert!(
        !evidence_paths.contains(&"__tests__/helper.js"),
        "non-.test/.spec __tests__/helper.js must not be misclassified as TEST_SOURCE: {evidence_paths:?}"
    );

    assert_eq!(
        detect_check_adapter_kind(&jest_repo, "tests/base.test.js"),
        "jest"
    );

    // 2. Repo with BOTH `vitest` and `jest` MUST still fail closed with CONFLICT
    let conflict_repo = temp_cli_dir("jest-vitest-conflict");
    fs::create_dir_all(conflict_repo.join("tests")).unwrap();
    fs::write(
        conflict_repo.join("package.json"),
        r#"{"name":"both","devDependencies":{"jest":"^29.7.0","vitest":"^3.0.0"}}"#,
    )
    .unwrap();
    fs::write(conflict_repo.join("package-lock.json"), "{}\n").unwrap();
    fs::write(
        conflict_repo.join("tests/a.test.js"),
        "test('a', () => expect(1).toBe(1));\n",
    )
    .unwrap();
    let (conflict_res, _) = initialize_repository_cli(
        &conflict_repo.to_string_lossy(),
        &doctor_opts,
        &mut Vec::new(),
    )
    .expect("conflict doctor");
    assert_eq!(conflict_res["status"], "CONFLICT");
    assert_eq!(conflict_res["reasonCodes"], json!(["FRAMEWORK_AMBIGUOUS"]));

    let _ = fs::remove_dir_all(&jest_repo);
    let _ = fs::remove_dir_all(&conflict_repo);
}
