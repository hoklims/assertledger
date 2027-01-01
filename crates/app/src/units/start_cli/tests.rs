use std::fs;
use std::io;
use std::path::PathBuf;

use assertledger_engine::plug::{
    Harness, HarnessSelection, plug_repository_with_gate, read_plug_gate_status,
};
use serde_json::json;

use crate::units::brief::Lang;
use crate::units::cli_common::quote_cli_display_arg as quote_cli_arg;
use crate::units::prefs::{self, Tone, UserPreferences};

use super::interactive::parse_harness_selection_input;
use super::matrix::{candidate_world_outcome, candidate_worlds_outcome};
use super::{
    cached_verified_fixture_manifest, parse_start_args, run_start_interactive, run_start_with_style,
};

fn setup_fr_human_repo(
    tag: &str,
    pkg_name: &str,
    test_rel: &str,
    test_src: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let base =
        std::env::temp_dir().join(format!("assertledger-start-{tag}-{}", std::process::id()));
    let repo = base.join("repo");
    let prefs_dir = base.join("prefs");
    fs::create_dir_all(repo.join(".git/hooks")).expect("mkdir .git/hooks");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
    fs::create_dir_all(&prefs_dir).expect("mkdir prefs");
    prefs::save_user_preferences_to_dir(
        &prefs_dir,
        &UserPreferences {
            tone: Some(Tone::Human),
            lang: Some(Lang::Fr),
            provider: None,
        },
    )
    .expect("save prefs");
    fs::write(
        repo.join("package.json"),
        format!(r#"{{"name":"{pkg_name}","scripts":{{"test":"bun test"}}}}"#),
    )
    .expect("pkg");
    fs::write(repo.join(test_rel), test_src).expect("test");
    (base, repo, prefs_dir)
}

#[test]
fn parses_start_flags_and_rejects_unknown_or_duplicate() {
    let ok = parse_start_args(&[
        ".".to_string(),
        "--write".to_string(),
        "--gate".to_string(),
        "--allow-unsafe-execution".to_string(),
        "--open".to_string(),
        "--lang".to_string(),
        "fr".to_string(),
    ])
    .expect("valid start args");
    assert!(ok.write);
    assert!(ok.gate);
    assert!(ok.allow_unsafe_execution);
    assert!(ok.open);
    assert_eq!(ok.lang, Some(Lang::Fr));
    assert_eq!(ok.repository, Some(PathBuf::from(".")));

    assert!(parse_start_args(&["--unknown".to_string()]).is_err());
    assert!(parse_start_args(&["--lang".to_string(), "de".to_string()]).is_err());
    assert!(parse_start_args(&["--out".to_string()]).is_err());
}

#[test]
fn quote_cli_arg_protects_spaces_and_shell_expansions() {
    assert_eq!(quote_cli_arg("."), ".");
    assert_eq!(quote_cli_arg("preuve.json"), "preuve.json");
    assert_eq!(quote_cli_arg("my project"), "'my project'");
    assert_eq!(quote_cli_arg("/tmp/project-$USER"), "'/tmp/project-$USER'");
    assert_eq!(quote_cli_arg("a`id`b"), "'a`id`b'");
    #[cfg(windows)]
    assert_eq!(
        quote_cli_arg(r"C:\Users\O'Brien\project"),
        r"'C:\Users\O''Brien\project'"
    );
    #[cfg(not(windows))]
    assert_eq!(quote_cli_arg("it's"), "'it'\\''s'");
}

#[test]
fn colored_start_output_emits_ansi_and_plain_emits_zero_ansi() {
    let dir = std::env::temp_dir().join(format!(
        "assertledger-start-tty-unit-{}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("mkdir");
    fs::write(dir.join("package.json"), r#"{"name":"x"}"#).expect("write");

    let mut plain_out = Vec::new();
    let mut plain_err = Vec::new();
    let code = run_start_with_style(
        &[".".to_string(), "--lang".to_string(), "fr".to_string()],
        &dir,
        false,
        &mut plain_out,
        &mut plain_err,
    );
    assert_eq!(code, 0);
    let plain = String::from_utf8_lossy(&plain_out);
    assert!(!plain.contains('\x1b'), "plain output must have zero ANSI");
    assert!(plain.contains("Score de maturite"), "{plain}");
    assert!(plain.contains("[1/3] Doctor & Modernisation"), "{plain}");

    let mut color_out = Vec::new();
    let mut color_err = Vec::new();
    let code2 = run_start_with_style(
        &[".".to_string(), "--lang".to_string(), "fr".to_string()],
        &dir,
        true,
        &mut color_out,
        &mut color_err,
    );
    assert_eq!(code2, 0);
    let colored = String::from_utf8_lossy(&color_out);
    assert!(
        colored.contains('\x1b'),
        "TTY output must include ANSI colors"
    );
    assert!(
        colored.contains("╭─"),
        "TTY output must include Metrology box"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn matrix_target_outcome_requires_all_attributed_attempts_and_never_masks_timeout() {
    let mixed_timeout = json!({
        "policy": { "requiredAttempts": 2 },
        "observations": [
            { "candidateId": "c1", "worldId": "w-bug", "outcome": "ASSERTION_FAILURE", "attributed": true },
            { "candidateId": "c1", "worldId": "w-bug", "outcome": "TIMEOUT", "attributed": false }
        ]
    });
    assert_eq!(
        candidate_world_outcome(&mixed_timeout, "c1", Some("w-bug"), true),
        Some("TIMEOUT")
    );

    let unattributed = json!({
        "policy": { "requiredAttempts": 1 },
        "observations": [
            { "candidateId": "c1", "worldId": "w-bug", "outcome": "ASSERTION_FAILURE", "attributed": false }
        ]
    });
    assert_eq!(
        candidate_world_outcome(&unattributed, "c1", Some("w-bug"), true),
        Some("UNATTRIBUTED")
    );

    let incomplete = json!({
        "policy": { "requiredAttempts": 2 },
        "observations": [
            { "candidateId": "c1", "worldId": "w-bug", "outcome": "ASSERTION_FAILURE", "attributed": true }
        ]
    });
    assert_eq!(
        candidate_world_outcome(&incomplete, "c1", Some("w-bug"), true),
        Some("INCOMPLETE")
    );

    let valid_kill = json!({
        "policy": { "requiredAttempts": 2 },
        "observations": [
            { "candidateId": "c1", "worldId": "w-bug", "outcome": "ASSERTION_FAILURE", "attributed": true },
            { "candidateId": "c1", "worldId": "w-bug", "outcome": "ASSERTION_FAILURE", "attributed": true }
        ]
    });
    assert_eq!(
        candidate_world_outcome(&valid_kill, "c1", Some("w-bug"), true),
        Some("ASSERTION_FAILURE")
    );

    let multi_world = json!({
        "policy": { "requiredAttempts": 1 },
        "worlds": [
            { "id": "t1", "kind": "TARGET" },
            { "id": "t2", "kind": "TARGET" },
            { "id": "n1", "kind": "NEUTRAL" },
            { "id": "n2", "kind": "NEUTRAL" }
        ],
        "observations": [
            { "candidateId": "c1", "worldId": "t1", "outcome": "ASSERTION_FAILURE", "attributed": true },
            { "candidateId": "c1", "worldId": "t2", "outcome": "TIMEOUT", "attributed": false },
            { "candidateId": "c1", "worldId": "n1", "outcome": "PASS", "attributed": true },
            { "candidateId": "c1", "worldId": "n2", "outcome": "ASSERTION_FAILURE", "attributed": true }
        ]
    });
    assert_eq!(
        candidate_worlds_outcome(&multi_world, "c1", &["t1", "t2"], true),
        Some("TIMEOUT")
    );
    assert_eq!(
        candidate_worlds_outcome(&multi_world, "c1", &["n1", "n2"], false),
        Some("ASSERTION_FAILURE")
    );
}

#[test]
fn parses_tone_flag_and_rejects_duplicate_or_invalid() {
    let ok = parse_start_args(&["--tone".to_string(), "human".to_string()]).unwrap();
    assert_eq!(ok.tone, Some(Tone::Human));
    let ok2 = parse_start_args(&["--tone=dev".to_string()]).unwrap();
    assert_eq!(ok2.tone, Some(Tone::Dev));
    assert!(parse_start_args(&["--tone".to_string(), "robot".to_string()]).is_err());
    assert!(
        parse_start_args(&[
            "--tone".to_string(),
            "human".to_string(),
            "--tone".to_string(),
            "dev".to_string()
        ])
        .is_err()
    );
}

#[test]
fn interactive_first_run_saves_preferences_and_guides_repo_install() {
    let base = std::env::temp_dir().join(format!(
        "assertledger-start-interactive-{}",
        std::process::id()
    ));
    let repo = base.join("repo");
    let prefs_dir = base.join("prefs");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
    fs::create_dir_all(&prefs_dir).expect("mkdir prefs");
    fs::write(
        repo.join("package.json"),
        r#"{"name":"vibedemo","scripts":{"test":"bun test"}}"#,
    )
    .expect("pkg");
    fs::write(
        repo.join("tests/feature.test.ts"),
        "import { test, expect } from 'bun:test';\ntest.skip('wip', () => {});\ntest('weak', () => expect(true).toBe(true));\n",
    )
    .expect("test file");

    let mut stdin1 = io::Cursor::new(b"1\nn\nn\n".as_slice());
    let mut out1 = Vec::new();
    let mut err1 = Vec::new();
    let code1 = run_start_interactive(
        &[".".to_string()],
        &repo,
        false,
        true,
        Some(&prefs_dir),
        &mut stdin1,
        &mut out1,
        &mut err1,
    );
    assert_eq!(code1, 0, "stderr={}", String::from_utf8_lossy(&err1));
    let text1 = String::from_utf8_lossy(&out1);
    assert!(text1.contains("Choisis ton style"), "{text1}");
    assert!(text1.contains("Label AssertLedger"), "{text1}");
    assert!(text1.contains("[1/3] Bilan de ton projet"), "{text1}");
    assert!(text1.contains("Points a renforcer"), "{text1}");
    assert!(text1.contains("tests/feature.test.ts"), "{text1}");
    assert!(
        text1.contains("preparer le prompt cible pour ton assistant IA"),
        "{text1}"
    );
    assert!(
        text1.contains("Veux-tu installer AssertLedger sur ton repo"),
        "{text1}"
    );
    assert!(
        !repo.join(".mcp.json").exists(),
        "declined install must not write"
    );

    let saved = prefs::load_user_preferences_from_dir(&prefs_dir);
    assert_eq!(saved.tone, Some(Tone::Human));
    assert_eq!(saved.lang, Some(Lang::Fr));

    let mut stdin2 = io::Cursor::new(b"n\no\n1,3\n".as_slice());
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let code2 = run_start_interactive(
        &[".".to_string()],
        &repo,
        false,
        true,
        Some(&prefs_dir),
        &mut stdin2,
        &mut out2,
        &mut err2,
    );
    assert_eq!(code2, 0, "stderr={}", String::from_utf8_lossy(&err2));
    let text2 = String::from_utf8_lossy(&out2);
    assert!(
        !text2.contains("Choisis ton style"),
        "must not re-prompt style once saved: {text2}"
    );
    assert!(
        text2.contains("Voici exactement ce qui va etre configure"),
        "{text2}"
    );
    assert!(
        text2.contains("[OK] C'est configure sur ton repo"),
        "{text2}"
    );
    assert!(text2.contains("Note : 3/5 (60 %)"), "{text2}");
    assert!(
        repo.join(".mcp.json").is_file(),
        "install must write .mcp.json"
    );
    assert!(repo.join(".agents/skills/assertledger/SKILL.md").is_file());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn interactive_start_promotes_verified_repo_to_five_out_of_five_label() {
    let (base, repo, prefs_dir) = setup_fr_human_repo(
        "gate-5of5",
        "labeled",
        "tests/app.test.ts",
        "import { test, expect } from 'bun:test';\ntest('real', () => expect(2 + 2).toBe(4));\n",
    );

    plug_repository_with_gate(&repo, HarnessSelection::Auto, true, false).expect("plug");

    let manifest = cached_verified_fixture_manifest();
    fs::write(
        repo.join("preuve.json"),
        serde_json::to_string_pretty(manifest).unwrap(),
    )
    .expect("write preuve.json");

    let mut stdin = io::Cursor::new(b"o\n1,2,6\n".as_slice());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_start_interactive(
        &[".".to_string()],
        &repo,
        false,
        true,
        Some(&prefs_dir),
        &mut stdin,
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("4/5"), "{text}");
    assert!(
        text.contains("maintenir ce Label AssertLedger automatiquement"),
        "{text}"
    );
    assert!(
        text.contains("Voici exactement ce qui va etre configure"),
        "{text}"
    );
    assert!(
        text.contains("C'est configure ! Ton projet est labellise AssertLedger (5/5)"),
        "{text}"
    );
    assert!(text.contains("Tu n'as plus rien a faire"), "{text}");
    assert!(read_plug_gate_status(&repo), "gate must now be enabled");
    assert!(
        fs::read_to_string(repo.join(".claude/settings.json"))
            .unwrap()
            .contains("assertledger hook claude-code --strict")
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn interactive_gate_prompt_does_not_claim_5_of_5_when_custom_git_hook_kept_untouched() {
    let (base, repo, prefs_dir) = setup_fr_human_repo(
        "custom-hook-gate",
        "custom-hook",
        "tests/app.test.ts",
        "import { test, expect } from 'bun:test';\ntest('real', () => expect(2 + 2).toBe(4));\n",
    );
    let custom_hook = "#!/bin/sh\necho user-owned-pre-push\n";
    fs::write(repo.join(".git/hooks/pre-push"), custom_hook).expect("write custom hook");

    plug_repository_with_gate(&repo, HarnessSelection::Auto, true, false).expect("plug");

    let manifest = cached_verified_fixture_manifest();
    fs::write(
        repo.join("preuve.json"),
        serde_json::to_string_pretty(manifest).unwrap(),
    )
    .expect("write preuve.json");

    let mut stdin = io::Cursor::new(b"o\n1,6\n".as_slice());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_start_interactive(
        &[".".to_string()],
        &repo,
        false,
        true,
        Some(&prefs_dir),
        &mut stdin,
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("labellise AssertLedger (5/5)"),
        "must NOT claim 5/5 when custom pre-push hook prevented gate activation: {text}"
    );
    assert!(
        text.contains("assertledger hook git --strict"),
        "must explain how to chain the strict git hook: {text}"
    );
    assert!(!read_plug_gate_status(&repo), "gate must still be false");
    assert_eq!(
        fs::read_to_string(repo.join(".git/hooks/pre-push")).unwrap(),
        custom_hook,
        "user-owned pre-push hook must remain untouched"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn interactive_unix_handoff_delta_watch_and_no_prompt_flag() {
    let (base, repo, prefs_dir) = setup_fr_human_repo(
        "unix-handoff",
        "wizard",
        "tests/check.test.ts",
        "import { test, expect } from 'bun:test';\ntest.skip('wip', () => {});\n",
    );

    let mut stdin_np = io::Cursor::new(b"o\n".as_slice());
    let mut out_np = Vec::new();
    let mut err_np = Vec::new();
    let code_np = run_start_interactive(
        &[".".to_string(), "--no-prompt".to_string()],
        &repo,
        false,
        true,
        Some(&prefs_dir),
        &mut stdin_np,
        &mut out_np,
        &mut err_np,
    );
    assert_eq!(code_np, 0);
    let text_np = String::from_utf8_lossy(&out_np);
    assert!(
        !text_np.contains("preparer le prompt cible"),
        "--no-prompt must not ask interactive prompt: {text_np}"
    );

    let mut stdin = io::Cursor::new(b"o\n\n3\n1,3,4\n".as_slice());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_start_interactive(
        &[".".to_string()],
        &repo,
        false,
        true,
        Some(&prefs_dir),
        &mut stdin,
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("Prompt cible AssertLedger"), "{text}");
    assert!(
        text.contains("assertledger prompt | codex exec -"),
        "{text}"
    );
    assert!(text.contains("Bilan avant / apres la passe"), "{text}");
    assert!(text.contains("Que veux-tu faire maintenant ?"), "{text}");
    assert!(text.contains("assertledger watch"), "{text}");
    assert!(text.contains("Sur quel(s) fournisseur(s)"), "{text}");
    assert!(repo.join(".mcp.json").is_file());
    assert!(repo.join(".cursor/mcp.json").is_file());
    assert!(repo.join(".cursor/hooks.json").is_file());

    assert_eq!(
        parse_harness_selection_input("1,2,3,6", &[Harness::Codex]),
        vec![
            Harness::Codex,
            Harness::ClaudeCode,
            Harness::Antigravity,
            Harness::Git
        ]
    );
    assert_eq!(
        parse_harness_selection_input("tous", &[Harness::Codex]),
        Harness::all().to_vec()
    );
    assert_eq!(
        parse_harness_selection_input("", &[Harness::Antigravity]),
        vec![Harness::Antigravity]
    );

    let _ = fs::remove_dir_all(&base);
}
