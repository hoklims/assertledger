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
fn start_defaults_to_safe_read_only_preview_in_fr_and_en() {
    let dir = temp_repo("preview");
    fs::write(dir.join("package.json"), r#"{"name":"demo"}"#).expect("write package.json");

    let out_fr = Command::new(bin())
        .args(["start", ".", "--lang", "fr"])
        .current_dir(&dir)
        .output()
        .expect("run start fr");
    assert!(out_fr.status.success());
    let text_fr = String::from_utf8_lossy(&out_fr.stdout);
    assert!(text_fr.contains("[1/3] Etat des lieux"), "{text_fr}");
    assert!(text_fr.contains("[2/3] Branchement"), "{text_fr}");
    assert!(text_fr.contains("[3/3] Premiere preuve"), "{text_fr}");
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
    assert!(text_en.contains("[1/3] Repository Check"), "{text_en}");
    assert!(text_en.contains("Recommended next step:"), "{text_en}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn start_write_and_allow_unsafe_execution_plugs_runs_demo_and_writes_html_report() {
    let dir = temp_repo("full");
    fs::create_dir_all(dir.join(".git")).expect("create .git marker");
    fs::write(dir.join("package.json"), r#"{"name":"demo"}"#).expect("write package.json");
    let report = dir.join("rapport.html");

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
    assert_eq!(parsed["step2Plug"]["mode"], "write");
    assert_eq!(parsed["step2Plug"]["status"], "WRITTEN");
    assert_eq!(parsed["step3Proof"]["mode"], "fixture-demo");
    assert_eq!(parsed["step3Proof"]["isolation"], "UNSANDBOXED");
    assert_eq!(parsed["step3Proof"]["scope"], "SHIPPED_FIXTURE_ONLY");
    assert_eq!(parsed["step3Proof"]["valid"], true);
    assert!(report.is_file(), "Simple View HTML report must be written");
    assert!(dir.join(".agents/skills/assertledger/SKILL.md").is_file());
    assert!(dir.join(".mcp.json").is_file());

    // Running start with an explicit repository path from another directory preserves that path
    // in recommended follow-up commands and discloses UNSANDBOXED on fixture execution.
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
        cross_text.contains(&format!("assertledger start \"{explicit_str}\" --write")),
        "follow-up command must preserve quoted target repo path: {cross_text}"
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
    let _ = fs::remove_dir_all(&other_dir);
    let _ = fs::remove_dir_all(&explicit_repo);

    // Running start again without --write now sees everything already plugged cleanly
    let again = Command::new(bin())
        .args(["start", ".", "--lang", "fr"])
        .current_dir(&dir)
        .output()
        .expect("run start again");
    assert!(again.status.success());
    let again_text = String::from_utf8_lossy(&again.stdout);
    assert!(
        again_text.contains("Deja branche proprement"),
        "{again_text}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn start_help_and_invalid_flags_return_expected_exit_codes() {
    let help = Command::new(bin())
        .args(["start", "--help"])
        .output()
        .expect("run start --help");
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage: assertledger start"));

    let bad = Command::new(bin())
        .args(["start", "--bogus-flag"])
        .output()
        .expect("run start --bogus-flag");
    assert_eq!(bad.status.code(), Some(64));
}
