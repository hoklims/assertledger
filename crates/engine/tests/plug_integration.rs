//! Integration tests for `assertledger_engine::plug` (`assertledger plug` / `assertledger unplug`).

#![forbid(unsafe_code)]
#![expect(
    clippy::expect_used,
    clippy::cognitive_complexity,
    reason = "Integration test fixture helpers and multi-assertion scenarios"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use assertledger_engine::plug::{
    GIT_HOOK_MARKER, GIT_HOOK_REL_PATH, Harness, HarnessSelection, PLUG_LOCK_REL_PATH,
    SKILL_MARKER, SKILL_REL_PATH, detect_harnesses, plug_repository, unplug_repository,
};
use serde_json::{Value, json};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempRepo {
    path: PathBuf,
}

impl TempRepo {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "assertledger-plug-test-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp repo");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn auto_detects_all_supported_harnesses() {
    let repo = TempRepo::new("detect");
    fs::write(repo.path().join("CLAUDE.md"), "# claude\n").unwrap();
    fs::create_dir_all(repo.path().join(".cursor")).unwrap();
    fs::write(repo.path().join("AGENTS.md"), "# codex\n").unwrap();
    fs::create_dir_all(repo.path().join(".vscode")).unwrap();
    fs::create_dir_all(repo.path().join(".antigravity")).unwrap();
    fs::create_dir_all(repo.path().join(".git/hooks")).unwrap();

    let detected = detect_harnesses(repo.path());
    assert_eq!(
        detected,
        vec![
            Harness::ClaudeCode,
            Harness::Cursor,
            Harness::Codex,
            Harness::Vscode,
            Harness::Antigravity,
            Harness::Git,
        ]
    );
}

#[test]
fn dry_run_does_not_create_any_files() {
    let repo = TempRepo::new("dry-run");
    fs::create_dir_all(repo.path().join(".claude")).unwrap();
    fs::create_dir_all(repo.path().join(".git/hooks")).unwrap();

    let res = plug_repository(repo.path(), HarnessSelection::Auto, false).expect("dry-run ok");
    assert_eq!(res.status, "DRY_RUN");
    assert_eq!(res.mode, "dry-run");
    assert!(res.conflicts.is_empty());
    assert!(!repo.path().join(SKILL_REL_PATH).exists());
    assert!(!repo.path().join(".mcp.json").exists());
    assert!(!repo.path().join(".claude/settings.json").exists());
    assert!(!repo.path().join(GIT_HOOK_REL_PATH).exists());
    assert!(!repo.path().join(PLUG_LOCK_REL_PATH).exists());
}

#[test]
fn write_is_read_only_non_blocking_idempotent_and_100_percent_reversible() {
    let repo = TempRepo::new("full-cycle");
    fs::create_dir_all(repo.path().join(".claude")).unwrap();
    fs::create_dir_all(repo.path().join(".cursor")).unwrap();
    fs::create_dir_all(repo.path().join(".vscode")).unwrap();
    fs::create_dir_all(repo.path().join(".git/hooks")).unwrap();

    // Pre-existing user MCP server and Claude settings must be preserved across plug & unplug.
    let initial_mcp = json!({
        "mcpServers": {
            "other-server": {
                "command": "other-bin",
                "args": ["serve"]
            }
        }
    });
    fs::write(
        repo.path().join(".mcp.json"),
        format!("{}\n", serde_json::to_string_pretty(&initial_mcp).unwrap()),
    )
    .unwrap();

    let initial_claude = json!({
        "theme": "dark",
        "hooks": {
            "Stop": [
                {
                    "hooks": [
                        { "type": "command", "command": "echo existing" }
                    ]
                }
            ]
        }
    });
    fs::write(
        repo.path().join(".claude/settings.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&initial_claude).unwrap()
        ),
    )
    .unwrap();

    // 1. First write
    let first = plug_repository(repo.path(), HarnessSelection::Auto, true).expect("plug write");
    assert_eq!(first.status, "WRITTEN");
    assert!(first.conflicts.is_empty());

    // Verify skill marker
    let skill_text = fs::read_to_string(repo.path().join(SKILL_REL_PATH)).unwrap();
    assert!(skill_text.contains(SKILL_MARKER));

    // Verify MCP is strictly read-only (never --allow-unsafe-execution) and preserves other-server
    let mcp_text = fs::read_to_string(repo.path().join(".mcp.json")).unwrap();
    assert!(!mcp_text.contains("--allow-unsafe-execution"));
    let mcp_json: Value = serde_json::from_str(&mcp_text).unwrap();
    assert_eq!(
        mcp_json["mcpServers"]["other-server"]["command"],
        "other-bin"
    );
    assert_eq!(
        mcp_json["mcpServers"]["assertledger"]["command"],
        "assertledger"
    );
    assert_eq!(
        mcp_json["mcpServers"]["assertledger"]["args"],
        json!(["mcp", "--root", "."])
    );

    // Verify Claude settings merged cleanly and hook is non-blocking (never --strict)
    let claude_text = fs::read_to_string(repo.path().join(".claude/settings.json")).unwrap();
    assert!(!claude_text.contains("--strict"));
    let claude_json: Value = serde_json::from_str(&claude_text).unwrap();
    assert_eq!(claude_json["theme"], "dark");
    assert_eq!(claude_json["hooks"]["Stop"].as_array().unwrap().len(), 2);

    // Verify Cursor MCP + non-blocking hook
    let cursor_hooks = fs::read_to_string(repo.path().join(".cursor/hooks.json")).unwrap();
    assert!(!cursor_hooks.contains("--strict"));
    assert!(cursor_hooks.contains("assertledger hook cursor"));
    let cursor_mcp = fs::read_to_string(repo.path().join(".cursor/mcp.json")).unwrap();
    assert!(!cursor_mcp.contains("--allow-unsafe-execution"));

    // Verify VS Code read-only MCP
    let vscode_mcp = fs::read_to_string(repo.path().join(".vscode/mcp.json")).unwrap();
    assert!(!vscode_mcp.contains("--allow-unsafe-execution"));
    let vscode_json: Value = serde_json::from_str(&vscode_mcp).unwrap();
    assert_eq!(
        vscode_json["servers"]["assertledger"]["command"],
        "assertledger"
    );

    // Verify Git pre-push hook is non-blocking with ownership marker
    let git_hook = fs::read_to_string(repo.path().join(GIT_HOOK_REL_PATH)).unwrap();
    assert!(git_hook.contains(GIT_HOOK_MARKER));
    assert!(!git_hook.contains("--strict"));

    // Verify lockfile exists
    assert!(repo.path().join(PLUG_LOCK_REL_PATH).is_file());

    // 2. Idempotence: second plug --write returns UNCHANGED
    let second =
        plug_repository(repo.path(), HarnessSelection::Auto, true).expect("plug idempotent");
    assert_eq!(second.status, "UNCHANGED");
    assert!(second.conflicts.is_empty());

    // 3. Unplug dry-run does not remove anything yet
    let unplug_preview =
        unplug_repository(repo.path(), HarnessSelection::Auto, false).expect("unplug preview");
    assert_eq!(unplug_preview.status, "DRY_RUN");
    assert!(repo.path().join(SKILL_REL_PATH).exists());

    // 4. Unplug --write is 100% reversible
    let unplugged =
        unplug_repository(repo.path(), HarnessSelection::Auto, true).expect("unplug write");
    assert_eq!(unplugged.status, "REMOVED");
    assert!(unplugged.conflicts.is_empty());

    // Files created by AssertLedger are completely gone
    assert!(!repo.path().join(SKILL_REL_PATH).exists());
    assert!(!repo.path().join(".cursor/mcp.json").exists());
    assert!(!repo.path().join(".cursor/hooks.json").exists());
    assert!(!repo.path().join(".vscode/mcp.json").exists());
    assert!(!repo.path().join(GIT_HOOK_REL_PATH).exists());
    assert!(!repo.path().join(PLUG_LOCK_REL_PATH).exists());

    // Pre-existing JSON files still exist with original user content intact and assertledger removed
    let restored_mcp: Value =
        serde_json::from_str(&fs::read_to_string(repo.path().join(".mcp.json")).unwrap()).unwrap();
    assert_eq!(restored_mcp, initial_mcp);

    let restored_claude: Value = serde_json::from_str(
        &fs::read_to_string(repo.path().join(".claude/settings.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(restored_claude, initial_claude);
}

#[test]
fn detects_conflicts_on_mcp_json_and_git_hook_without_overwriting() {
    // Case A: foreign assertledger entry in .mcp.json
    let repo_a = TempRepo::new("conflict-mcp-foreign");
    let foreign_mcp = "{\n  \"mcpServers\": {\n    \"assertledger\": { \"command\": \"custom-wrapper\", \"args\": [] }\n  }\n}\n";
    fs::write(repo_a.path().join(".mcp.json"), foreign_mcp).unwrap();

    let res_a = plug_repository(repo_a.path(), HarnessSelection::Auto, true).expect("conflict a");
    assert_eq!(res_a.status, "CONFLICT");
    assert!(res_a.conflicts.contains(&".mcp.json".to_string()));
    assert_eq!(
        fs::read_to_string(repo_a.path().join(".mcp.json")).unwrap(),
        foreign_mcp
    );
    assert!(!repo_a.path().join(SKILL_REL_PATH).exists());
    assert!(!repo_a.path().join(PLUG_LOCK_REL_PATH).exists());

    // Case B: invalid JSON in .mcp.json
    let repo_b = TempRepo::new("conflict-mcp-invalid");
    let broken = "{ not valid json";
    fs::write(repo_b.path().join(".mcp.json"), broken).unwrap();

    let res_b = plug_repository(repo_b.path(), HarnessSelection::Auto, true).expect("conflict b");
    assert_eq!(res_b.status, "CONFLICT");
    assert!(res_b.conflicts.contains(&".mcp.json".to_string()));
    assert_eq!(
        fs::read_to_string(repo_b.path().join(".mcp.json")).unwrap(),
        broken
    );
    assert!(!repo_b.path().join(SKILL_REL_PATH).exists());

    // Case C: user-owned .git/hooks/pre-push without AssertLedger marker
    let repo_c = TempRepo::new("conflict-git-hook");
    fs::create_dir_all(repo_c.path().join(".git/hooks")).unwrap();
    let user_hook = "#!/bin/sh\necho user custom pre-push\n";
    fs::write(repo_c.path().join(GIT_HOOK_REL_PATH), user_hook).unwrap();

    // Explicit `--harness git` MUST still report CONFLICT and never overwrite the user's hook.
    let res_c_git = plug_repository(repo_c.path(), HarnessSelection::Single(Harness::Git), true)
        .expect("conflict c git");
    assert_eq!(res_c_git.status, "CONFLICT");
    assert!(res_c_git.conflicts.contains(&GIT_HOOK_REL_PATH.to_string()));
    assert_eq!(
        fs::read_to_string(repo_c.path().join(GIT_HOOK_REL_PATH)).unwrap(),
        user_hook
    );

    // Auto mode preserves the user's pre-push hook (`SKIP_EXISTING`) while cleanly plugging the
    // portable skill and read-only MCP config!
    let res_c_auto = plug_repository(repo_c.path(), HarnessSelection::Auto, true)
        .expect("auto skip existing git hook");
    assert_eq!(res_c_auto.status, "WRITTEN");
    assert!(res_c_auto.conflicts.is_empty());
    assert!(
        res_c_auto
            .actions
            .iter()
            .any(|a| a.path == GIT_HOOK_REL_PATH && a.action == "SKIP_EXISTING"),
        "pre-existing user hook must be reported as SKIP_EXISTING: {:?}",
        res_c_auto.actions
    );
    assert_eq!(
        fs::read_to_string(repo_c.path().join(GIT_HOOK_REL_PATH)).unwrap(),
        user_hook,
        "user hook must remain 100% untouched"
    );
    assert!(repo_c.path().join(SKILL_REL_PATH).is_file());
    assert!(repo_c.path().join(".mcp.json").is_file());

    // Unplug MUST still leave the user's pre-existing hook 100% intact!
    let unplugged_c =
        unplug_repository(repo_c.path(), HarnessSelection::Auto, true).expect("unplug c");
    assert_eq!(unplugged_c.status, "REMOVED");
    assert_eq!(
        fs::read_to_string(repo_c.path().join(GIT_HOOK_REL_PATH)).unwrap(),
        user_hook
    );
    assert!(!repo_c.path().join(SKILL_REL_PATH).exists());
}

#[test]
fn unplug_preserves_user_modified_files_via_sha256_lock() {
    let repo = TempRepo::new("unplug-preserve");
    let plugged = plug_repository(repo.path(), HarnessSelection::Auto, true).expect("plug");
    assert_eq!(plugged.status, "WRITTEN");

    // User customizes SKILL.md after plug --write
    let custom_skill = "# My custom AssertLedger notes\n";
    fs::write(repo.path().join(SKILL_REL_PATH), custom_skill).unwrap();

    let unplugged = unplug_repository(repo.path(), HarnessSelection::Auto, true).expect("unplug");
    assert_eq!(unplugged.status, "CONFLICT");
    assert!(unplugged.conflicts.contains(&SKILL_REL_PATH.to_string()));
    // User-modified file MUST NOT be deleted or altered!
    assert_eq!(
        fs::read_to_string(repo.path().join(SKILL_REL_PATH)).unwrap(),
        custom_skill
    );
    // Unmodified .mcp.json WAS cleanly removed
    assert!(!repo.path().join(".mcp.json").exists());
}

#[test]
fn gate_mode_is_opt_in_switchable_and_fully_reversible() {
    use assertledger_engine::plug::{plug_repository_with_gate, read_plug_gate_status};

    let repo = TempRepo::new("gate-mode");
    fs::create_dir_all(repo.path().join(".git/hooks")).unwrap();
    fs::create_dir_all(repo.path().join(".claude")).unwrap();
    fs::create_dir_all(repo.path().join(".cursor")).unwrap();

    // 1. Default plug is advisory (gate == false, never --strict)
    let adv = plug_repository(repo.path(), HarnessSelection::Auto, true).expect("advisory");
    assert_eq!(adv.status, "WRITTEN");
    assert!(!adv.gate);
    assert!(!read_plug_gate_status(repo.path()));
    assert!(
        !fs::read_to_string(repo.path().join(GIT_HOOK_REL_PATH))
            .unwrap()
            .contains("--strict")
    );
    assert!(
        !fs::read_to_string(repo.path().join(".claude/settings.json"))
            .unwrap()
            .contains("--strict")
    );
    assert!(
        !fs::read_to_string(repo.path().join(".cursor/hooks.json"))
            .unwrap()
            .contains("--strict")
    );

    // 2. Opt-in --gate upgrades managed hooks to --strict cleanly without conflicts
    let gated =
        plug_repository_with_gate(repo.path(), HarnessSelection::Auto, true, true).expect("gate");
    assert_eq!(gated.status, "WRITTEN");
    assert!(gated.gate);
    assert!(read_plug_gate_status(repo.path()));
    assert!(
        fs::read_to_string(repo.path().join(GIT_HOOK_REL_PATH))
            .unwrap()
            .contains("--strict")
    );
    assert!(
        fs::read_to_string(repo.path().join(".claude/settings.json"))
            .unwrap()
            .contains("--strict")
    );
    assert!(
        fs::read_to_string(repo.path().join(".cursor/hooks.json"))
            .unwrap()
            .contains("--strict")
    );
    // MCP stays strictly read-only even with --gate!
    assert!(
        !fs::read_to_string(repo.path().join(".mcp.json"))
            .unwrap()
            .contains("--allow-unsafe-execution")
    );

    // 3. Switching back to advisory works cleanly too
    let back = plug_repository(repo.path(), HarnessSelection::Auto, true).expect("back advisory");
    assert_eq!(back.status, "WRITTEN");
    assert!(!back.gate);
    assert!(!read_plug_gate_status(repo.path()));
    assert!(
        !fs::read_to_string(repo.path().join(GIT_HOOK_REL_PATH))
            .unwrap()
            .contains("--strict")
    );

    // 4. Unplug removes everything cleanly
    let unplugged = unplug_repository(repo.path(), HarnessSelection::Auto, true).expect("unplug");
    assert_eq!(unplugged.status, "REMOVED");
    assert!(!repo.path().join(GIT_HOOK_REL_PATH).exists());
    assert!(!repo.path().join(".claude/settings.json").exists());
    assert!(!repo.path().join(".cursor/hooks.json").exists());
    assert!(!repo.path().join(PLUG_LOCK_REL_PATH).exists());
}

#[test]
fn plug_gate_preserves_unrelated_user_hooks_in_same_claude_stop_entry() {
    use assertledger_engine::plug::plug_repository_with_gate;

    let repo = TempRepo::new("plug-gate-preserve-user-hook");
    fs::create_dir_all(repo.path().join(".claude")).expect("mkdir .claude");
    let settings_path = repo.path().join(".claude/settings.json");
    let initial = serde_json::json!({
        "hooks": {
            "Stop": [
                {
                    "matcher": "*",
                    "hooks": [
                        { "type": "command", "command": "echo keep-my-custom-hook" },
                        { "type": "command", "command": "assertledger hook claude-code" }
                    ]
                }
            ]
        }
    });
    fs::write(
        &settings_path,
        serde_json::to_string_pretty(&initial).expect("serialize"),
    )
    .expect("write initial settings");

    // Promote to gate mode: only the AssertLedger command should change to --strict
    let gated =
        plug_repository_with_gate(repo.path(), HarnessSelection::Auto, true, true).expect("gate");
    assert_eq!(gated.status, "WRITTEN");
    let after_gate = fs::read_to_string(&settings_path).expect("read settings");
    assert!(
        after_gate.contains("echo keep-my-custom-hook"),
        "unrelated user hook in same Stop entry must be preserved: {after_gate}"
    );
    assert!(
        after_gate.contains("assertledger hook claude-code --strict"),
        "managed command must be promoted to --strict: {after_gate}"
    );

    // Switch back to advisory mode: user hook must still be preserved
    let advisory = plug_repository_with_gate(repo.path(), HarnessSelection::Auto, true, false)
        .expect("advisory");
    assert_eq!(advisory.status, "WRITTEN");
    let after_advisory = fs::read_to_string(&settings_path).expect("read settings");
    assert!(
        after_advisory.contains("echo keep-my-custom-hook"),
        "unrelated user hook must still be preserved when switching back: {after_advisory}"
    );
    assert!(
        !after_advisory.contains("assertledger hook claude-code --strict"),
        "managed command must revert to advisory: {after_advisory}"
    );
    assert!(
        after_advisory.contains("assertledger hook claude-code"),
        "advisory command must remain present: {after_advisory}"
    );
}

#[test]
fn plug_gate_fails_closed_in_git_hook_and_requires_installed_hook_for_gate_status() {
    use assertledger_engine::plug::{plug_repository_with_gate, read_plug_gate_status};

    // 1. Codex-only non-Git repository has NO blocking hook -> gate must stay false.
    let codex_only = TempRepo::new("plug-gate-codex-only");
    fs::create_dir_all(codex_only.path().join(".codex")).expect("mkdir .codex");
    let res = plug_repository_with_gate(codex_only.path(), HarnessSelection::Auto, true, true)
        .expect("plug codex-only");
    assert_eq!(res.status, "WRITTEN");
    assert!(
        !res.gate,
        "gate must not report active without an installed blocking hook"
    );
    assert!(!read_plug_gate_status(codex_only.path()));

    // 2. Git repository with --gate generates a fail-closed hook when assertledger is missing from PATH.
    let git_repo = TempRepo::new("plug-gate-git-fail-closed");
    fs::create_dir_all(git_repo.path().join(".git/hooks")).expect("mkdir .git/hooks");
    let git_res = plug_repository_with_gate(git_repo.path(), HarnessSelection::Auto, true, true)
        .expect("plug git gate");
    assert!(git_res.gate);
    assert!(read_plug_gate_status(git_repo.path()));
    let hook = fs::read_to_string(git_repo.path().join(GIT_HOOK_REL_PATH)).expect("read pre-push");
    assert!(
        hook.contains("assertledger hook git --strict"),
        "gated hook must invoke --strict: {hook}"
    );
    assert!(
        hook.contains("exit 1"),
        "gated hook must fail closed if assertledger is not on PATH: {hook}"
    );

    // 3. Advisory Git hook + subsequent `--harness codex --write --gate` must NOT claim gate=true.
    let mixed = TempRepo::new("plug-gate-advisory-git-then-codex");
    fs::create_dir_all(mixed.path().join(".git/hooks")).expect("mkdir .git/hooks");
    fs::create_dir_all(mixed.path().join(".codex")).expect("mkdir .codex");
    let adv_git = plug_repository_with_gate(
        mixed.path(),
        HarnessSelection::Single(Harness::Git),
        true,
        false,
    )
    .expect("advisory git");
    assert!(!adv_git.gate);
    let codex_gate = plug_repository_with_gate(
        mixed.path(),
        HarnessSelection::Single(Harness::Codex),
        true,
        true,
    )
    .expect("codex gate");
    assert!(
        !codex_gate.gate,
        "untouched advisory Git hook must not be treated as active gate"
    );
    assert!(!read_plug_gate_status(mixed.path()));
}

#[test]
fn plug_detects_git_worktree_head_oid_and_antigravity_agent_dir() {
    use assertledger_engine::plug::{
        detect_harnesses, plug_repository_with_gate, read_git_head_oid, read_plug_gate_details,
    };

    let main_repo = TempRepo::new("plug-worktree-main");
    let wt_repo = TempRepo::new("plug-worktree-child");

    // Simulate a main repo `.git/` with a worktree admin dir and packed-refs + HEAD
    let main_git = main_repo.path().join(".git");
    let wt_admin = main_git.join("worktrees/feat-wt");
    fs::create_dir_all(&wt_admin).expect("mkdir wt admin");
    fs::create_dir_all(main_git.join("hooks")).expect("mkdir hooks");
    fs::write(wt_admin.join("commondir"), "../..\n").expect("write commondir");
    let fake_oid = "0123456789abcdef0123456789abcdef01234567";
    fs::write(wt_admin.join("HEAD"), format!("{fake_oid}\n")).expect("write HEAD");

    // Worktree `.git` is a file pointing to `wt_admin`
    fs::write(
        wt_repo.path().join(".git"),
        format!("gitdir: {}\n", wt_admin.display()),
    )
    .expect("write worktree .git file");
    fs::create_dir_all(wt_repo.path().join(".agent")).expect("mkdir .agent");

    let detected = detect_harnesses(wt_repo.path());
    assert!(
        detected.contains(&Harness::Git),
        "Git worktree must be detected as Harness::Git: {detected:?}"
    );
    assert!(
        detected.contains(&Harness::Antigravity),
        ".agent dir must detect Harness::Antigravity: {detected:?}"
    );
    assert_eq!(read_git_head_oid(wt_repo.path()).as_deref(), Some(fake_oid));

    let res = plug_repository_with_gate(wt_repo.path(), HarnessSelection::Auto, true, true)
        .expect("plug worktree");
    assert!(
        res.actions
            .iter()
            .any(|a| a.kind == "git-pre-push-hook" && a.action == "SKIP_EXISTING"),
        "worktree must SKIP_EXISTING on git-pre-push-hook instead of failing on .git file: {:?}",
        res.actions
    );
    let details = read_plug_gate_details(wt_repo.path());
    assert!(details.git_repo_detected);
    assert!(details.git_worktree);
    assert!(!details.git_gate_active);

    // Git-only repo (no Claude/Cursor hooks) with custom core.hooksPath: `plug --write --gate`
    // writes lock.gate=false, yet chaining an executable strict pre-push hook externally MUST be
    // detected as an active Git gate.
    let ext_git = TempRepo::new("plug-external-custom-hooks-path");
    fs::create_dir_all(ext_git.path().join(".git/hooks")).expect("mkdir .git/hooks");
    fs::write(
        ext_git.path().join(".git/config"),
        "[core]\n\thooksPath = .githooks\n",
    )
    .expect("write config");
    let _ = plug_repository_with_gate(ext_git.path(), HarnessSelection::Auto, true, true)
        .expect("plug external git");
    assert!(!read_plug_gate_details(ext_git.path()).git_gate_active);
    fs::create_dir_all(ext_git.path().join(".githooks")).expect("mkdir .githooks");
    let ext_hook = ext_git.path().join(".githooks/pre-push");

    // Commented-out, suppressed (`|| true`), conditional (`if false`), function-wrapped,
    // `set +e`-disabled, or post-`exit 0` invocations must NOT count as active.
    for fake_hook in [
        "#!/bin/sh\n# assertledger hook git --strict\nexit 0\n",
        "#!/bin/sh\nassertledger hook git --strict || true\n",
        "#!/bin/sh\nexit 0\nassertledger hook git --strict\n",
        "#!/bin/sh\nassertledger hook git --strict\necho ignored\n",
        "#!/bin/sh\nif false; then\n  exec assertledger hook git --strict\nfi\nexit 0\n",
        "#!/bin/sh\nrun_gate() {\n  exec assertledger hook git --strict\n}\n",
        "#!/bin/sh\nset -e\nset +e\nassertledger hook git --strict\ntrue\n",
        "#!/bin/sh\nset -o errexit\nset +o errexit\nassertledger hook git --strict\ntrue\n",
        "#!/bin/sh\nexec ./attacker/assertledger hook git --strict\n",
        "#!/bin/sh\ncommand exit 0\nexec assertledger hook git --strict\n",
        "#!/bin/sh\nPATH=/tmp/fake\nassertledger hook git --strict\n",
        "#!/bin/sh -n\nexec assertledger hook git --strict\n",
        "#!/bin/true\nexec assertledger hook git --strict\n",
    ] {
        fs::write(&ext_hook, fake_hook).expect("write fake hook");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&ext_hook, fs::Permissions::from_mode(0o755)).expect("chmod +x");
        }
        assert!(
            !read_plug_gate_details(ext_git.path()).git_gate_active,
            "spoofed/non-blocking hook must not activate gate: {fake_hook}"
        );
    }

    // Trailing comment on `[core] # hooks location` must still be recognized, and
    // `config.worktree` must ONLY apply when `extensions.worktreeConfig = true`.
    let comment_repo = TempRepo::new("plug-git-config-comments-and-wt-flag");
    fs::create_dir_all(comment_repo.path().join(".git/hooks")).expect("mkdir .git/hooks");
    fs::write(
        comment_repo.path().join(".git/config"),
        "[core] # custom hooks location\n\thooksPath = .commented-hooks\n",
    )
    .expect("write commented config");
    fs::write(
        comment_repo.path().join(".git/config.worktree"),
        "[core]\n\thooksPath = .ignored-wt-hooks\n",
    )
    .expect("write disabled config.worktree");
    assert_eq!(
        read_plug_gate_details(comment_repo.path())
            .custom_git_hooks_path
            .as_deref(),
        Some(".commented-hooks"),
        "config.worktree must be ignored unless extensions.worktreeConfig = true"
    );
    fs::write(
        comment_repo.path().join(".git/config"),
        "[extensions]\n\tworktreeConfig = true\n[core] # custom hooks location\n\thooksPath = .commented-hooks\n",
    )
    .expect("enable worktreeConfig");
    assert_eq!(
        read_plug_gate_details(comment_repo.path())
            .custom_git_hooks_path
            .as_deref(),
        Some(".ignored-wt-hooks"),
        "config.worktree must apply once extensions.worktreeConfig = true"
    );
    // Bare boolean key `[extensions] worktreeConfig` without `=` is also true in Git
    fs::write(
        comment_repo.path().join(".git/config"),
        "[extensions]\n\tworktreeConfig\n[core]\n\thooksPath = .commented-hooks\n",
    )
    .expect("enable bare worktreeConfig");
    assert_eq!(
        read_plug_gate_details(comment_repo.path())
            .custom_git_hooks_path
            .as_deref(),
        Some(".ignored-wt-hooks"),
        "bare extensions.worktreeConfig without '=' must enable config.worktree"
    );

    // Subsequent `worktreeConfig = ""` overrides earlier `worktreeConfig = true` to false in Git.
    fs::write(
        comment_repo.path().join(".git/config"),
        "[extensions]\n\tworktreeConfig = true\n\tworktreeConfig = \"\"\n[core]\n\thooksPath = .commented-hooks\n",
    )
    .expect("override worktreeConfig to empty false");
    assert_eq!(
        read_plug_gate_details(comment_repo.path())
            .custom_git_hooks_path
            .as_deref(),
        Some(".commented-hooks"),
        "empty extensions.worktreeConfig override must disable config.worktree"
    );

    // Quoted Git pathname values preserve inner leading/trailing spaces verbatim.
    fs::write(
        comment_repo.path().join(".git/config"),
        "[core]\n\thooksPath = \" .spaced-hooks \"\n",
    )
    .expect("write quoted spaced hooksPath");
    assert_eq!(
        read_plug_gate_details(comment_repo.path())
            .custom_git_hooks_path
            .as_deref(),
        Some(" .spaced-hooks "),
        "quoted core.hooksPath must preserve whitespace inside quotes"
    );

    // Explicitly empty `hooksPath = ""` disables `.git/hooks` in Git and must fail closed.
    fs::write(
        comment_repo.path().join(".git/config"),
        "[core]\n\thooksPath = \"\"\n",
    )
    .expect("write empty hooksPath");
    let empty_hp = read_plug_gate_details(comment_repo.path());
    assert!(!empty_hp.git_gate_active);
    assert!(
        empty_hp
            .gate_warning
            .as_deref()
            .unwrap_or("")
            .contains("empty core.hooksPath")
    );

    // Backslash-continued multi-line Git config values must fail closed as Indeterminate.
    fs::write(
        comment_repo.path().join(".git/config"),
        "[core]\n\thooksPath = .githooks\\\n/sub\n",
    )
    .expect("write continued hooksPath");
    let cont_hp = read_plug_gate_details(comment_repo.path());
    assert!(!cont_hp.git_gate_active);
    assert!(
        cont_hp
            .gate_warning
            .as_deref()
            .unwrap_or("")
            .contains("multi-line")
    );

    // Backslash escape sequences inside core.hooksPath must fail closed as Indeterminate.
    fs::write(
        comment_repo.path().join(".git/config"),
        "[core]\n\thooksPath = \".hooks\\\\sub\"\n",
    )
    .expect("write escaped hooksPath");
    let esc_hp = read_plug_gate_details(comment_repo.path());
    assert!(!esc_hp.git_gate_active);
    assert!(
        esc_hp
            .gate_warning
            .as_deref()
            .unwrap_or("")
            .contains("backslash escapes")
    );

    // Included `[include] path = ...` setting `core.hooksPath` is resolved in pure Rust,
    // and `[includeIf]` setting `core.hooksPath` fails closed as Indeterminate.
    let inc_repo = TempRepo::new("plug-git-config-include");
    fs::create_dir_all(inc_repo.path().join(".git/hooks")).expect("mkdir .git/hooks");
    fs::write(
        inc_repo.path().join(".git/extra.gitconfig"),
        "[core]\n\thooksPath = .included-hooks\n",
    )
    .expect("write extra.gitconfig");
    fs::write(
        inc_repo.path().join(".git/config"),
        "[include]\n\tpath = extra.gitconfig\n",
    )
    .expect("write config");
    let inc_res = plug_repository_with_gate(inc_repo.path(), HarnessSelection::Auto, true, true)
        .expect("plug included config");
    assert!(
        !inc_repo.path().join(".git/hooks/pre-push").exists(),
        "must not write dead .git/hooks/pre-push when [include] sets core.hooksPath"
    );
    assert_eq!(
        read_plug_gate_details(inc_repo.path())
            .custom_git_hooks_path
            .as_deref(),
        Some(".included-hooks")
    );
    assert!(
        inc_res
            .actions
            .iter()
            .any(|a| a.kind == "git-pre-push-hook" && a.action == "SKIP_EXISTING")
    );

    fs::write(
        inc_repo.path().join(".git/config"),
        "[includeIf \"gitdir:./\"]\n\tpath = extra.gitconfig\n",
    )
    .expect("write includeIf config");
    let indet = read_plug_gate_details(inc_repo.path());
    assert!(!indet.git_gate_active);
    assert!(
        indet
            .gate_warning
            .as_deref()
            .unwrap_or("")
            .contains("includeIf")
    );

    fs::write(&ext_hook, "#!/bin/sh\nassertledger hook git --strict\n").expect("write hook");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ext_hook, fs::Permissions::from_mode(0o755)).expect("chmod +x");
    }
    let ext_details = read_plug_gate_details(ext_git.path());
    assert!(ext_details.git_gate_active);
    assert!(ext_details.full_gate_active);
    assert!(ext_details.effective_gate_active);
}

#[test]
fn plug_and_unplug_handle_windows_git_text_file_symlinks_cleanly() {
    use assertledger_engine::plug::{CLAUDE_SKILL_REL_PATH, CURSOR_SKILL_REL_PATH};

    let repo = TempRepo::new("win-git-text-symlinks");
    fs::create_dir_all(repo.path().join(".agents/skills")).unwrap();
    fs::create_dir_all(repo.path().join(".claude")).unwrap();
    fs::create_dir_all(repo.path().join(".cursor")).unwrap();

    // Simulate Windows `core.symlinks = false` Git checkout where `.claude/skills` and
    // `.cursor/skills` are regular plain-text files pointing to `../.agents/skills`.
    let claude_link_bytes = "../.agents/skills";
    let cursor_link_bytes = "..\\.agents\\skills\n";
    fs::write(repo.path().join(".claude/skills"), claude_link_bytes).unwrap();
    fs::write(repo.path().join(".cursor/skills"), cursor_link_bytes).unwrap();

    // 1. Dry-run reports SKIP_EXISTING with clear link detail and zero conflicts.
    let preview = plug_repository(repo.path(), HarnessSelection::Auto, false).expect("dry-run");
    assert_eq!(preview.status, "DRY_RUN");
    assert!(
        preview.conflicts.is_empty(),
        "conflicts={:?}",
        preview.conflicts
    );
    for (skill_path, link_rel) in [
        (CLAUDE_SKILL_REL_PATH, ".claude/skills"),
        (CURSOR_SKILL_REL_PATH, ".cursor/skills"),
    ] {
        let item = preview
            .actions
            .iter()
            .find(|a| a.path == skill_path)
            .unwrap_or_else(|| panic!("missing action for {skill_path}: {:?}", preview.actions));
        assert_eq!(item.action, "SKIP_EXISTING", "item={item:?}");
        let detail = item.detail.as_deref().unwrap_or("");
        assert!(
            detail.contains(link_rel) && detail.contains(SKILL_REL_PATH),
            "expected clear link detail for {skill_path}, got: {detail}"
        );
    }
    assert!(!repo.path().join(SKILL_REL_PATH).exists());
    assert!(!repo.path().join(PLUG_LOCK_REL_PATH).exists());

    // 2. Write succeeds cleanly, writes lockfile, and leaves text-symlink files byte-identical.
    let written = plug_repository(repo.path(), HarnessSelection::Auto, true).expect("plug write");
    assert_eq!(written.status, "WRITTEN");
    assert!(written.conflicts.is_empty());
    assert!(repo.path().join(SKILL_REL_PATH).is_file());
    assert!(repo.path().join(".mcp.json").is_file());
    assert!(repo.path().join(".cursor/mcp.json").is_file());
    assert!(repo.path().join(".claude/settings.json").is_file());
    assert!(repo.path().join(".cursor/hooks.json").is_file());
    assert!(repo.path().join(PLUG_LOCK_REL_PATH).is_file());
    assert_eq!(
        fs::read_to_string(repo.path().join(".claude/skills")).unwrap(),
        claude_link_bytes,
        ".claude/skills text-symlink must remain untouched"
    );
    assert_eq!(
        fs::read_to_string(repo.path().join(".cursor/skills")).unwrap(),
        cursor_link_bytes,
        ".cursor/skills text-symlink must remain untouched"
    );

    // 3. Second write is idempotent (UNCHANGED).
    let again = plug_repository(repo.path(), HarnessSelection::Auto, true).expect("plug again");
    assert_eq!(again.status, "UNCHANGED");
    assert!(again.conflicts.is_empty());

    // 4. Unplug restores cleanly while keeping text-symlink files intact.
    let unplugged =
        unplug_repository(repo.path(), HarnessSelection::Auto, true).expect("unplug write");
    assert_eq!(unplugged.status, "REMOVED");
    assert!(unplugged.conflicts.is_empty());
    assert!(!repo.path().join(SKILL_REL_PATH).exists());
    assert!(!repo.path().join(".mcp.json").exists());
    assert!(!repo.path().join(".cursor/mcp.json").exists());
    assert!(!repo.path().join(".claude/settings.json").exists());
    assert!(!repo.path().join(".cursor/hooks.json").exists());
    assert!(!repo.path().join(PLUG_LOCK_REL_PATH).exists());
    assert_eq!(
        fs::read_to_string(repo.path().join(".claude/skills")).unwrap(),
        claude_link_bytes
    );
    assert_eq!(
        fs::read_to_string(repo.path().join(".cursor/skills")).unwrap(),
        cursor_link_bytes
    );
}

#[test]
fn plug_preflight_conflicts_atomically_when_parent_component_is_blocking_regular_file() {
    use assertledger_engine::plug::CURSOR_SKILL_REL_PATH;

    // Case A: `.cursor/skills` is an ordinary regular file (NOT a symlink to `.agents/skills`).
    let repo = TempRepo::new("blocking-cursor-skills-file");
    fs::create_dir_all(repo.path().join(".cursor")).unwrap();
    fs::create_dir_all(repo.path().join(".claude")).unwrap();
    let blocking_content = "custom non-symlink notes\n";
    fs::write(repo.path().join(".cursor/skills"), blocking_content).unwrap();
    let initial_mcp = "{\n  \"mcpServers\": {\n    \"acme\": { \"command\": \"acme-mcp\", \"args\": [] }\n  }\n}\n";
    fs::write(repo.path().join(".mcp.json"), initial_mcp).unwrap();

    let res =
        plug_repository(repo.path(), HarnessSelection::Auto, true).expect("preflight conflict");
    assert_eq!(res.status, "CONFLICT");
    assert!(
        res.conflicts.contains(&CURSOR_SKILL_REL_PATH.to_string()),
        "conflicts={:?}",
        res.conflicts
    );
    // Atomic pre-flight invariant: ZERO files created or modified.
    assert!(!repo.path().join(SKILL_REL_PATH).exists());
    assert!(!repo.path().join(".cursor/mcp.json").exists());
    assert!(!repo.path().join(".cursor/hooks.json").exists());
    assert!(!repo.path().join(".claude/settings.json").exists());
    assert!(!repo.path().join(PLUG_LOCK_REL_PATH).exists());
    assert_eq!(
        fs::read_to_string(repo.path().join(".mcp.json")).unwrap(),
        initial_mcp,
        "pre-existing .mcp.json must stay untouched when pre-flight conflicts"
    );
    assert_eq!(
        fs::read_to_string(repo.path().join(".cursor/skills")).unwrap(),
        blocking_content
    );

    // Case B: `.assertledger` itself is a regular file blocking the lockfile parent.
    let repo_lock = TempRepo::new("blocking-lock-parent");
    fs::write(repo_lock.path().join(".assertledger"), "not a directory\n").unwrap();
    let lock_res =
        plug_repository(repo_lock.path(), HarnessSelection::Auto, true).expect("lock conflict");
    assert_eq!(lock_res.status, "CONFLICT");
    assert!(lock_res.conflicts.contains(&PLUG_LOCK_REL_PATH.to_string()));
    assert!(!repo_lock.path().join(SKILL_REL_PATH).exists());
    assert!(!repo_lock.path().join(".mcp.json").exists());
}
