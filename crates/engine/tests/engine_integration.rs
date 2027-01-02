//! Comprehensive integration tests for `assertledger-engine` covering adapters, container/docker-stdio,
//! runtime trace safety, git regression, witness import, qualification, connection, setup,
//! runtime doctor, preflight, demo, static analyze/audit/init, and campaign verification.

#![expect(clippy::expect_used, reason = "Integration test fixture helper")]

use assertledger_engine::adapters::bun_test_designated_profile::{
    bun_test_designated_adapter_profile, is_windows_x64_bun_143, permits_windows_x64_bun_143,
    windows_x64_bun_143_designated_profile,
};
use assertledger_engine::adapters::bun_test_profile::bun_test_adapter_profile;
use assertledger_engine::adapters::node_test_profile::node_test_adapter_profile;
use assertledger_engine::adapters::runtime_facts::{
    RUNTIME_FACTS_VERSION, RuntimeFacts, RuntimeOutcome, normalize_runtime_facts,
};
use assertledger_engine::bun_preflight::{BunPreflightRefusal, render_bun_preflight_refusal};
use assertledger_engine::common::sha256_bytes;
use assertledger_engine::connection::{
    connect_client, create_codex_project_config, disconnect_client, plan_client_connection,
};
use assertledger_engine::container::{
    ArchiveFileEntry, ContainerAsset, build_compressed_upload_archive, build_upload_archive,
    build_upload_archive_from_entries, parse_container_runtime_command, parse_container_transport,
    read_container_result_archive,
};
use assertledger_engine::demo::run_fixture_demo_with;
use assertledger_engine::docker_stdio::build_docker_create_request;
use assertledger_engine::engine::{
    RepositoryAuditOptions, RepositoryInitOptions, analyze_repository, audit_ast, audit_repository,
    benchmark_cache_directory_key, initialize_repository,
};
use assertledger_engine::git_regression::{
    batch_output_limit_for_testing, decode_git_text_for_testing, parse_git_tree_for_testing,
};
use assertledger_engine::js;
use assertledger_engine::qualification::{
    qualification_binding, qualification_file_digest, qualification_repository_digest,
    qualification_tool_digest, qualify_orchestration,
};
use assertledger_engine::runtime_doctor::{
    InitConfigurationSummary, run_bun_runtime_doctor_checks, run_runtime_doctor_checks,
};
use assertledger_engine::runtime_trace::{RuntimeTraceQueue, safe_destination};
use assertledger_engine::setup::setup_repository_with;
use assertledger_engine::witness_import::{WitnessImportIsolation, witness_verification_request};
use serde_json::json;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "assertledger-engine-test-{label}-{}-{}",
        std::process::id(),
        TEST_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn adapter_profiles_and_runtime_facts_never_credit_operational_errors() {
    let node_prof = node_test_adapter_profile();
    assert_eq!(node_prof.profile_id, "node-test");
    assert!(node_prof.reporter_digest.starts_with("sha256:"));
    assert_eq!(node_prof.reporter_digest.len(), 7 + 64);

    let bun_prof = bun_test_adapter_profile();
    assert_eq!(bun_prof.bun_version, "1.4.4");
    assert!(!bun_prof.capabilities.supports_container);

    let desig = bun_test_designated_adapter_profile();
    assert!(desig.capabilities.supports_container);
    let win143 = windows_x64_bun_143_designated_profile();
    assert_eq!(win143.bun_version, "1.4.3");
    assert!(!win143.capabilities.supports_container);
    assert!(permits_windows_x64_bun_143(
        "bun-test-designated",
        "windows-native",
        "win32",
        "x64"
    ));
    assert!(!permits_windows_x64_bun_143(
        "bun-test-designated",
        "trusted-local",
        "win32",
        "x64"
    ));
    assert!(is_windows_x64_bun_143(
        "1.4.3",
        "c6da4a4d3010e5553438c60f6bd76d981976867c",
        Some("win32"),
        Some("x64")
    ));

    // Attributed assertion failure -> ASSERTION_FAILURE + attributed = true.
    let kill = normalize_runtime_facts(&RuntimeFacts {
        facts_version: RUNTIME_FACTS_VERSION.to_string(),
        report_valid: true,
        has_candidate: true,
        process_exited_zero: false,
        candidate_tests_discovered: 1.0,
        non_candidate_failure_count: 0.0,
        candidate_collection_failure_count: 0.0,
        candidate_compile_failure_count: 0.0,
        candidate_failure_count: 1.0,
        candidate_failures_all_assertions: true,
    })
    .expect("normalize assertion");
    assert_eq!(kill.outcome, RuntimeOutcome::AssertionFailure);
    assert!(kill.attributed);

    // Non-assertion crash -> PROCESS_CRASH + attributed = false (NEVER a kill!).
    let crash = normalize_runtime_facts(&RuntimeFacts {
        facts_version: RUNTIME_FACTS_VERSION.to_string(),
        report_valid: true,
        has_candidate: true,
        process_exited_zero: false,
        candidate_tests_discovered: 1.0,
        non_candidate_failure_count: 0.0,
        candidate_collection_failure_count: 0.0,
        candidate_compile_failure_count: 0.0,
        candidate_failure_count: 1.0,
        candidate_failures_all_assertions: false,
    })
    .expect("normalize crash");
    assert_eq!(crash.outcome, RuntimeOutcome::ProcessCrash);
    assert!(!crash.attributed);

    // Compile error -> COMPILE_FAILURE + attributed = false (NEVER a kill!).
    let compile = normalize_runtime_facts(&RuntimeFacts {
        facts_version: RUNTIME_FACTS_VERSION.to_string(),
        report_valid: true,
        has_candidate: true,
        process_exited_zero: false,
        candidate_tests_discovered: 0.0,
        non_candidate_failure_count: 0.0,
        candidate_collection_failure_count: 0.0,
        candidate_compile_failure_count: 1.0,
        candidate_failure_count: 0.0,
        candidate_failures_all_assertions: true,
    })
    .expect("normalize compile");
    assert_eq!(compile.outcome, RuntimeOutcome::CompileFailure);
    assert!(!compile.attributed);

    // Invalid report -> INFRA_ERROR + attributed = false.
    let infra = normalize_runtime_facts(&RuntimeFacts {
        facts_version: RUNTIME_FACTS_VERSION.to_string(),
        report_valid: false,
        has_candidate: true,
        process_exited_zero: false,
        candidate_tests_discovered: 1.0,
        non_candidate_failure_count: 0.0,
        candidate_collection_failure_count: 0.0,
        candidate_compile_failure_count: 0.0,
        candidate_failure_count: 1.0,
        candidate_failures_all_assertions: true,
    })
    .expect("normalize infra");
    assert_eq!(infra.outcome, RuntimeOutcome::InfraError);
    assert!(!infra.attributed);
}

#[test]
fn container_transport_command_docker_create_and_tar_archive_roundtrip() {
    assert_eq!(parse_container_transport(&js::undefined()).unwrap(), "auto");
    assert_eq!(parse_container_transport(&json!("cli")).unwrap(), "cli");
    assert_eq!(parse_container_transport(&json!("stdio")).unwrap(), "stdio");
    assert!(parse_container_transport(&json!(null)).is_err());
    assert!(parse_container_transport(&json!("http")).is_err());

    assert_eq!(
        parse_container_runtime_command(&json!(["docker"])).unwrap(),
        vec!["docker"]
    );
    assert_eq!(
        parse_container_runtime_command(&json!(r#"["docker","--context","ci"]"#)).unwrap(),
        vec!["docker", "--context", "ci"]
    );
    assert!(parse_container_runtime_command(&json!("docker")).is_err());
    assert!(parse_container_runtime_command(&json!([])).is_err());

    let digest = "a".repeat(64);
    let image = format!("node@sha256:{digest}");
    let args: Vec<String> = vec![
        "create",
        "--pull=never",
        "--name=assertledger-run-1",
        "--label=assertledger.execution=assertledger-run-1",
        "--network=none",
        "--read-only",
        "--mount=type=volume,target=/assertledger",
        "--tmpfs=/tmp:rw,nosuid,nodev,size=67108864",
        "--user=65534:65534",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=256",
        "--memory=1073741824",
        "--memory-swap=1073741824",
        "--cpus=2.5",
        "--log-driver=none",
        "--workdir=/assertledger/repository",
        "--env=NODE_ENV=test",
        "--entrypoint=node",
        &image,
        "--test",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    let payload = build_docker_create_request(&args).expect("hardened docker create request");
    assert_eq!(payload["HostConfig"]["NetworkMode"], "none");
    assert_eq!(payload["HostConfig"]["ReadonlyRootfs"], true);
    assert_eq!(payload["HostConfig"]["NanoCpus"], 2_500_000_000u64);
    assert_eq!(
        payload["HostConfig"]["Tmpfs"]["/tmp"],
        "rw,nosuid,nodev,size=67108864"
    );
    assert_eq!(payload["Cmd"], json!(["--test"]));

    // Optional `noexec` hardening on `/tmp` tmpfs MUST be accepted and preserved, while unsafe
    // tmpfs flags such as `exec` or `suid` MUST still be refused.
    let noexec_args: Vec<String> = args
        .iter()
        .map(|arg| {
            if arg.starts_with("--tmpfs=") {
                "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=67108864".to_string()
            } else {
                arg.clone()
            }
        })
        .collect();
    let noexec_payload =
        build_docker_create_request(&noexec_args).expect("noexec tmpfs docker create request");
    assert_eq!(
        noexec_payload["HostConfig"]["Tmpfs"]["/tmp"],
        "rw,nosuid,nodev,noexec,size=67108864"
    );
    let unsafe_tmpfs_args: Vec<String> = args
        .iter()
        .map(|arg| {
            if arg.starts_with("--tmpfs=") {
                "--tmpfs=/tmp:rw,nosuid,nodev,exec,size=67108864".to_string()
            } else {
                arg.clone()
            }
        })
        .collect();
    assert!(build_docker_create_request(&unsafe_tmpfs_args).is_err());

    // Removing --read-only or adding unknown flag MUST be refused!
    let mut tampered = args.clone();
    tampered.insert(1, "--privileged".to_string());
    assert!(build_docker_create_request(&tampered).is_err());

    // Build a valid single-file result.json tar archive and verify strict reader.
    let mut tar = vec![0u8; 512 * 4];
    let body = br#"{"ok":true}"#;
    tar[..11].copy_from_slice(b"result.json");
    tar[100..108].copy_from_slice(b"0000644\0");
    tar[108..116].copy_from_slice(b"0000000\0");
    tar[116..124].copy_from_slice(b"0000000\0");
    tar[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
    tar[136..148].copy_from_slice(b"00000000000\0");
    tar[148..156].fill(0x20);
    tar[156] = b'0';
    tar[257..263].copy_from_slice(b"ustar\0");
    tar[263..265].copy_from_slice(b"00");
    let csum: u64 = tar[..512].iter().map(|&b| u64::from(b)).sum();
    tar[148..156].copy_from_slice(format!("{csum:06o}\0 ").as_bytes());
    tar[512..512 + body.len()].copy_from_slice(body);
    assert_eq!(
        read_container_result_archive(&tar, 1024).as_deref(),
        Some(&body[..])
    );
    assert_eq!(read_container_result_archive(&tar, 4), None);

    let ws = temp_dir("upload");
    std::fs::write(ws.join("index.js"), "export const x = 1;\n").unwrap();
    let gz =
        build_compressed_upload_archive(&ws, Some("export default async function*() {}\n"), &[])
            .expect("build compressed upload");
    assert!(gz.starts_with(&[0x1f, 0x8b]));
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn in_memory_upload_archive_matches_disk_archive_and_rejects_invalid_paths() {
    let ws = temp_dir("upload-mem-parity");
    std::fs::create_dir_all(ws.join("src/nested")).unwrap();
    std::fs::create_dir_all(ws.join("tests")).unwrap();
    let long_rel = format!("src/nested/{}.js", "a".repeat(110));
    std::fs::write(ws.join("package.json"), "{\"type\":\"module\"}\n").unwrap();
    std::fs::write(
        ws.join("src/sum.js"),
        "export const add = (a, b) => a + b;\n",
    )
    .unwrap();
    std::fs::write(ws.join(&long_rel), "export default 42;\n").unwrap();
    std::fs::write(ws.join("tests/base.test.js"), "export {};\n").unwrap();

    let assets = vec![ContainerAsset {
        name: "bun-preload.mjs".to_string(),
        content: "export const ready = true;\n".to_string(),
    }];
    let disk_raw = build_upload_archive(
        &ws,
        Some("export default async function*() {}\n"),
        &assets,
        false,
    )
    .expect("build disk raw tar");
    let entries = vec![
        ArchiveFileEntry {
            path: "tests/base.test.js",
            bytes: b"export {};\n",
        },
        ArchiveFileEntry {
            path: long_rel.as_str(),
            bytes: b"export default 42;\n",
        },
        ArchiveFileEntry {
            path: "src/sum.js",
            bytes: b"export const add = (a, b) => a + b;\n",
        },
        ArchiveFileEntry {
            path: "package.json",
            bytes: b"{\"type\":\"module\"}\n",
        },
    ];
    let mem_raw = build_upload_archive_from_entries(
        &entries,
        Some("export default async function*() {}\n"),
        &assets,
        false,
    )
    .expect("build in-memory raw tar");
    assert_eq!(mem_raw, disk_raw);

    let mem_gz = build_upload_archive_from_entries(
        &entries,
        Some("export default async function*() {}\n"),
        &assets,
        true,
    )
    .expect("build in-memory gzipped tar");
    assert!(mem_gz.starts_with(&[0x1f, 0x8b]));

    for bad_path in [
        "../escape.js",
        "/abs.js",
        "a\\b.js",
        "a//b.js",
        "a/\0b.js",
        "",
    ] {
        assert_eq!(
            build_upload_archive_from_entries(
                &[ArchiveFileEntry {
                    path: bad_path,
                    bytes: b"x",
                }],
                None,
                &[],
                false,
            )
            .unwrap_err(),
            "CONTAINER_WORKSPACE_ENTRY_UNSUPPORTED"
        );
    }

    assert_eq!(
        build_upload_archive_from_entries(
            &[
                ArchiveFileEntry {
                    path: "src/a.js",
                    bytes: b"1",
                },
                ArchiveFileEntry {
                    path: "src/a.js",
                    bytes: b"2",
                },
            ],
            None,
            &[],
            false,
        )
        .unwrap_err(),
        "CONTAINER_WORKSPACE_ENTRY_UNSUPPORTED"
    );

    assert_eq!(
        build_upload_archive_from_entries(
            &[
                ArchiveFileEntry {
                    path: "src",
                    bytes: b"1",
                },
                ArchiveFileEntry {
                    path: "src/a.js",
                    bytes: b"2",
                },
            ],
            None,
            &[],
            false,
        )
        .unwrap_err(),
        "CONTAINER_WORKSPACE_ENTRY_UNSUPPORTED"
    );

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn git_regression_helpers_and_runtime_trace_safety() {
    // Valid UTF-8 including BOM preserved verbatim.
    let bom = b"\xEF\xBB\xBFhello";
    assert_eq!(decode_git_text_for_testing(bom).unwrap(), "\u{FEFF}hello");
    assert!(decode_git_text_for_testing(&[0xFF, 0xFE]).is_err());

    let oid = "1".repeat(40);
    let raw_tree = format!("100644 blob {oid}\tsrc/a.js\0100644 blob {oid}\ttests/a.test.js\0");
    let parsed = parse_git_tree_for_testing(raw_tree.as_bytes()).expect("parse valid git tree");
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed["src/a.js"].oid, oid);

    // Portable path collision (case-insensitive) refused.
    let collide = format!("100644 blob {oid}\tsrc/A.js\0100644 blob {oid}\tsrc/a.js\0");
    assert_eq!(
        parse_git_tree_for_testing(collide.as_bytes()).unwrap_err(),
        "PORTABLE_PATH_COLLISION"
    );

    // Symlink mode (120000) refused.
    let symlink_tree = format!("120000 blob {oid}\tlink.js\0");
    assert_eq!(
        parse_git_tree_for_testing(symlink_tree.as_bytes()).unwrap_err(),
        "GIT_UNSUPPORTED_ENTRY_MODE"
    );

    // Batch output limit math + overflow refusal.
    assert_eq!(
        batch_output_limit_for_testing(&[10.0, 20.0], 40.0).unwrap(),
        140.0
    );
    assert!(batch_output_limit_for_testing(&[9_007_199_254_740_991.0], 40.0).is_err());

    // Runtime trace queue enforces 512 pending slots and 4096-byte record ceiling.
    let published = Arc::new(AtomicUsize::new(0));
    let pub_clone = Arc::clone(&published);
    let queue = RuntimeTraceQueue::new(move |_| {
        pub_clone.fetch_add(1, Ordering::Relaxed);
        Ok(())
    });
    queue.enqueue("x".repeat(4097));
    assert_eq!(published.load(Ordering::Relaxed), 0);
    for _ in 0..600 {
        queue.enqueue("{\"ok\":true}\n".to_string());
    }
    assert_eq!(published.load(Ordering::Relaxed), 512);
    queue.acknowledge();
    assert_eq!(queue.pending_count(), 511);

    // Safe destination refuses paths inside forbidden roots.
    let root = temp_dir("trace-root");
    let inside = root.join("trace.jsonl");
    assert!(
        safe_destination(
            &inside.to_string_lossy(),
            &[root.to_string_lossy().into_owned()]
        )
        .is_err()
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn static_analyze_init_audit_connection_setup_doctor_demo_and_witness() {
    let repo = temp_dir("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("tests")).unwrap();
    std::fs::write(
        repo.join("package.json"),
        r#"{"name":"sample","type":"module","scripts":{"test":"node --test"}}"#,
    )
    .unwrap();
    std::fs::write(
        repo.join("src/math.js"),
        "export function add(a, b) { if (a > 0) return a + b; return b; }\nexport const unused = 42;\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("tests/math.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { add } from '../src/math.js';\ntest('add', () => { assert.ok(add(1, 2)); assert.equal(add(1, 2), 3); });\n",
    )
    .unwrap();

    // 1. Static analyze (no target execution, no writes).
    let analyzed = analyze_repository(&repo.to_string_lossy(), None)
        .await
        .expect("analyze repo");
    assert_eq!(analyzed["fileCount"], 3);
    assert_eq!(analyzed["detectedTestFrameworks"], json!(["node:test"]));

    // 2. Static audit AST + repository audit.
    let ast = audit_ast(
        "export function f(x) { return x ? 1 : 0; }\nassert.ok(true);\n",
        "src/f.js",
    )
    .expect("audit_ast");
    assert_eq!(ast.decision_points, 1);
    assert_eq!(ast.exports, vec!["f"]);
    assert_eq!(ast.weak.get("TRUTHINESS_ONLY"), Some(&1));

    let audited = audit_repository(
        &repo.to_string_lossy(),
        &RepositoryAuditOptions {
            no_git: true,
            excludes: None,
        },
    )
    .await
    .expect("audit repo");
    assert_eq!(audited["schemaVersion"], "2.0.0");
    assert_eq!(audited["fileCount"], 3);

    // 3. Static init dry-run MUST NOT write files!
    let init_dry = initialize_repository(
        &repo.to_string_lossy(),
        &RepositoryInitOptions {
            dry_run: true,
            excludes: None,
        },
    )
    .await
    .expect("init dry-run");
    assert_eq!(init_dry["status"], "WOULD_CREATE");
    assert!(!repo.join("assertledger.config.json").exists());
    assert!(!repo.join("assertledger.lock.json").exists());

    // 4. Static init write creates config + lock; second run is UNCHANGED.
    let init_write = initialize_repository(
        &repo.to_string_lossy(),
        &RepositoryInitOptions {
            dry_run: false,
            excludes: None,
        },
    )
    .await
    .expect("init write");
    assert_eq!(init_write["status"], "CREATED");
    assert!(repo.join("assertledger.config.json").is_file());
    assert!(repo.join("assertledger.lock.json").is_file());

    let init_again = initialize_repository(
        &repo.to_string_lossy(),
        &RepositoryInitOptions {
            dry_run: true,
            excludes: None,
        },
    )
    .await
    .expect("init unchanged");
    assert_eq!(init_again["status"], "UNCHANGED");

    // 5. Connection & disconnect lifecycle (standalone AssertLedger binary).
    let pkg = temp_dir("pkg");
    std::fs::create_dir_all(pkg.join("bin")).unwrap();
    let cli_bin = pkg.join("bin/assertledger");
    std::fs::write(&cli_bin, "binary-placeholder\n").unwrap();

    let codex_emit =
        create_codex_project_config(&repo.to_string_lossy(), &cli_bin.to_string_lossy(), false)
            .await
            .expect("codex dry-run");
    assert_eq!(codex_emit.status, "EMITTED");
    assert!(codex_emit.content.contains("args = [\"mcp\", \"--root\","));
    assert!(!repo.join(".codex/config.toml").exists());

    let plan = plan_client_connection(&repo.to_string_lossy(), &cli_bin.to_string_lossy(), "codex")
        .await
        .expect("plan codex");
    assert_eq!(plan.result.status, "EMITTED");

    let connected = connect_client(
        &repo.to_string_lossy(),
        &cli_bin.to_string_lossy(),
        "codex",
        true,
    )
    .await
    .expect("connect codex");
    assert_eq!(connected.status, "CREATED");
    assert!(repo.join(".codex/config.toml").is_file());
    let codex_toml = std::fs::read_to_string(repo.join(".codex/config.toml")).unwrap();
    assert!(codex_toml.contains("args = [\"mcp\", \"--root\","));

    let disconnected = disconnect_client(
        &repo.to_string_lossy(),
        &cli_bin.to_string_lossy(),
        "codex",
        true,
    )
    .await
    .expect("disconnect codex");
    assert_eq!(disconnected.status, "REMOVED");
    assert!(!repo.join(".codex/config.toml").exists());

    // 6. Setup dry-run + write (defaulting to current_exe() when cli_entry is empty).
    let repo_str = repo.to_string_lossy().into_owned();
    let setup_dry = setup_repository_with(
        &repo_str,
        "",
        "codex",
        false,
        |r| async move {
            initialize_repository(
                &r,
                &RepositoryInitOptions {
                    dry_run: true,
                    excludes: None,
                },
            )
            .await
        },
        |r| async move {
            initialize_repository(
                &r,
                &RepositoryInitOptions {
                    dry_run: false,
                    excludes: None,
                },
            )
            .await
        },
    )
    .await;
    assert_eq!(setup_dry.status, "WOULD_CREATE");

    // 7. Runtime doctor refuses without explicit opt-in.
    let doc_blocked = run_runtime_doctor_checks(
        &repo_str,
        false,
        || async {
            Ok(InitConfigurationSummary {
                status: "UNCHANGED".to_string(),
                framework: Some("node:test".to_string()),
                adapter_recommendation: "node-test".to_string(),
            })
        },
        || async { Ok("22.15.0".to_string()) },
        || async { Ok(()) },
        || async { Ok(()) },
        || async { Ok(()) },
    )
    .await;
    assert_eq!(doc_blocked.status, "BLOCKED");
    assert_eq!(
        doc_blocked.reason_codes,
        vec!["RUNTIME_EXECUTION_NOT_AUTHORIZED"]
    );

    let bun_ready = run_bun_runtime_doctor_checks(
        &repo_str,
        &InitConfigurationSummary {
            status: "UNCHANGED".to_string(),
            framework: Some("bun:test".to_string()),
            adapter_recommendation: "bun-test".to_string(),
        },
        || async { Ok("1.4.4".to_string()) },
        || async { Ok(()) },
        || async { Ok(()) },
        || async { Ok(()) },
    )
    .await;
    assert_eq!(bun_ready.status, "READY");
    assert_eq!(bun_ready.bun_version.as_deref(), Some("1.4.4"));

    // 8. Bun preflight refusal rendering.
    let refusal = render_bun_preflight_refusal(&BunPreflightRefusal {
        profile: "bun-test".to_string(),
        probe: "assertion".to_string(),
        failure: "OUTCOME_MISMATCH".to_string(),
        expected: json!("ASSERTION_FAILURE"),
        observed: json!("PROCESS_CRASH"),
        process: None,
        detail: Some(json!("unexpected")),
    })
    .expect("render refusal");
    assert!(refusal.contains("profile=bun-test, probe=assertion, failure=OUTCOME_MISMATCH"));

    // 9. Demo refuses without allow_unsafe_execution and cleans up workspace on run.
    let demo_refused = run_fixture_demo_with(None, false, |_| async { Ok(json!({})) }).await;
    assert_eq!(
        demo_refused.unwrap_err(),
        "UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED"
    );
    let demo_ok = run_fixture_demo_with(None, true, |_req| async {
        Ok(json!({
            "decision": {
                "status": "VERIFIED",
                "selectedCandidateIds": ["c1"],
                "reasonCodes": []
            },
            "artifactDigest": format!("sha256:{}", "0".repeat(64))
        }))
    })
    .await
    .expect("demo ok");
    assert_eq!(demo_ok.status, "VERIFIED");
    assert!(demo_ok.temporary_workspace_removed);

    // 10. Witness verification request checks base digest & rejects unchanged target.
    let base_bytes = std::fs::read(repo.join("src/math.js")).unwrap();
    let witness_req = json!({
        "schemaVersion": "1.0.0",
        "provenance": "unit-test",
        "repository": {
            "root": repo_str,
            "exclude": [],
            "includeDependencies": false,
            "git": "excluded"
        },
        "adapter": {
            "kind": "bun-test-designated",
            "executable": "bun",
            "testTimeoutMs": 5000
        },
        "requiredAttempts": 2,
        "timeoutMsPerExecution": 5000,
        "test": { "file": "tests/math.test.js", "path": ["add"] },
        "expectedFailure": "boom",
        "neutral": null,
        "targets": [{
            "path": "src/math.js",
            "beforeDigest": sha256_bytes(&base_bytes),
            "content": "export function add(a, b) { return a - b; }\n"
        }]
    });
    let camp = witness_verification_request(
        &witness_req,
        &WitnessImportIsolation::TrustedLocal {
            environment_allowlist: vec!["PATH".to_string()],
        },
    )
    .await
    .expect("witness verification request");
    assert_eq!(camp["schemaVersion"], "4.0.0");
    assert_eq!(camp["worlds"].as_array().unwrap().len(), 3);

    // 11. Qualification digests & authorization refusal.
    let f_digest = qualification_file_digest(&repo.join("src/math.js").to_string_lossy())
        .await
        .expect("file digest");
    assert_eq!(f_digest, sha256_bytes(&base_bytes));
    let t_digest = qualification_tool_digest(&repo.join("src/math.js").to_string_lossy())
        .await
        .expect("tool digest");
    assert_eq!(t_digest, f_digest);
    let r_digest = qualification_repository_digest(&repo_str)
        .await
        .expect("repo digest");
    assert!(r_digest.starts_with("sha256:"));
    let bind = qualification_binding("sha256:a", "sha256:b", "ref", 1, "act").unwrap();
    assert!(bind.starts_with("sha256:"));
    let qual_refused = qualify_orchestration(json!({}), None).await;
    assert_eq!(
        qual_refused.unwrap_err(),
        "QUALIFICATION_UNSAFE_EXECUTION_NOT_AUTHORIZED"
    );

    // 12. Benchmark cache key edge cases.
    assert_eq!(
        benchmark_cache_directory_key("c1", 1.0, "COLD", 2.0),
        "subject-000001-cold-000002"
    );
    assert_eq!(
        benchmark_cache_directory_key("c1", 12.0, "WARM", 99.0),
        "subject-000012-warm"
    );
    assert_eq!(
        benchmark_cache_directory_key("c1", -1.0, "COLD", f64::NAN),
        "subject-0000-1-cold-000NaN"
    );

    let _ = std::fs::remove_dir_all(&repo);
    let _ = std::fs::remove_dir_all(&pkg);
}

#[tokio::test]
async fn universal_mcp_connectors_support_mcp_json_cursor_and_vscode_lifecycle() {
    let repo = temp_dir("universal-mcp-repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("tests")).unwrap();
    std::fs::write(
        repo.join("package.json"),
        r#"{"name":"sample","type":"module","scripts":{"test":"node --test"}}"#,
    )
    .unwrap();
    std::fs::write(repo.join("package-lock.json"), "{}\n").unwrap();
    std::fs::write(
        repo.join("src/math.js"),
        "export const add = (a, b) => a + b;\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("tests/math.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('ok', () => { assert.equal(1, 1); });\n",
    )
    .unwrap();

    let pkg = temp_dir("universal-mcp-pkg");
    std::fs::create_dir_all(pkg.join("bin")).unwrap();
    let cli_bin = pkg.join("bin/assertledger");
    std::fs::write(&cli_bin, "binary-placeholder\n").unwrap();

    let repo_str = repo.to_string_lossy().into_owned();
    let bin_str = cli_bin.to_string_lossy().into_owned();
    let real_repo = assertledger_engine::common::node_realpath(&repo)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let real_bin = assertledger_engine::common::node_realpath(&cli_bin)
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let cases: &[(&str, &str, &str, bool)] = &[
        ("mcp-json", ".mcp.json", "mcpServers", false),
        ("cursor", ".cursor/mcp.json", "mcpServers", false),
        ("vscode", ".vscode/mcp.json", "servers", true),
    ];

    for &(client, rel_path, top_key, expects_stdio_type) in cases {
        let target = repo.join(rel_path);
        assert!(
            !target.exists(),
            "{client} target should not exist initially"
        );

        // 1. Dry-run emits exact read-only config without touching disk.
        let dry = connect_client(&repo_str, &bin_str, client, false)
            .await
            .expect("connect dry-run");
        assert_eq!(dry.status, "EMITTED");
        assert_eq!(dry.artifacts.len(), 1);
        assert!(!target.exists(), "{client} dry-run must not write files");
        assert!(
            !dry.artifacts[0]
                .content
                .contains("--allow-unsafe-execution"),
            "{client} connector must be read-only by default"
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&dry.artifacts[0].content).expect("valid json");
        let server = &parsed[top_key]["assertledger"];
        assert_eq!(server["command"], real_bin);
        assert_eq!(server["args"], json!(["mcp", "--root", real_repo]));
        if expects_stdio_type {
            assert_eq!(server["type"], "stdio");
        } else {
            assert!(server.get("type").is_none());
        }

        // 2. Write creates the file; second write is UNCHANGED.
        let created = connect_client(&repo_str, &bin_str, client, true)
            .await
            .expect("connect write");
        assert_eq!(created.status, "CREATED");
        assert!(target.is_file(), "{client} file should be created");
        assert!(
            !repo.join(".claude").exists(),
            "{client} must not create .claude/"
        );
        assert!(
            !repo.join(".agents").exists(),
            "{client} must not create .agents/"
        );

        let unchanged = connect_client(&repo_str, &bin_str, client, true)
            .await
            .expect("connect unchanged");
        assert_eq!(unchanged.status, "UNCHANGED");

        // 3. Conflict detection on connect and ownership protection on disconnect.
        let original = std::fs::read_to_string(&target).unwrap();
        std::fs::write(&target, "{\"operatorOwned\":true}\n").unwrap();

        let connect_conflict = connect_client(&repo_str, &bin_str, client, true)
            .await
            .expect("connect conflict");
        assert_eq!(connect_conflict.status, "CONFLICT");
        assert_eq!(
            connect_conflict.reason_codes,
            Some(vec!["CONNECTION_CONTENT_CONFLICT".to_string()])
        );

        let disconnect_conflict = disconnect_client(&repo_str, &bin_str, client, true)
            .await
            .expect("disconnect conflict");
        assert_eq!(disconnect_conflict.status, "CONFLICT");
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "{\"operatorOwned\":true}\n",
            "{client} disconnect must not delete operator-owned file"
        );

        // 4. Restore byte-identical content -> disconnect dry-run & write cleanup.
        std::fs::write(&target, &original).unwrap();
        let disc_dry = disconnect_client(&repo_str, &bin_str, client, false)
            .await
            .expect("disconnect dry-run");
        assert_eq!(disc_dry.status, "EMITTED");
        assert!(target.is_file());

        let disc_write = disconnect_client(&repo_str, &bin_str, client, true)
            .await
            .expect("disconnect write");
        assert_eq!(disc_write.status, "REMOVED");
        assert!(!target.exists());

        let disc_absent = disconnect_client(&repo_str, &bin_str, client, true)
            .await
            .expect("disconnect absent");
        assert_eq!(disc_absent.status, "ABSENT");

        // 5. Setup dry-run & write lifecycle for the client.
        let setup_dry = setup_repository_with(
            &repo_str,
            &bin_str,
            client,
            false,
            |r| async move {
                initialize_repository(
                    &r,
                    &RepositoryInitOptions {
                        dry_run: true,
                        excludes: None,
                    },
                )
                .await
            },
            |r| async move {
                initialize_repository(
                    &r,
                    &RepositoryInitOptions {
                        dry_run: false,
                        excludes: None,
                    },
                )
                .await
            },
        )
        .await;
        assert_eq!(setup_dry.status, "WOULD_CREATE");
        assert!(!target.exists());

        let setup_write = setup_repository_with(
            &repo_str,
            &bin_str,
            client,
            true,
            |r| async move {
                initialize_repository(
                    &r,
                    &RepositoryInitOptions {
                        dry_run: true,
                        excludes: None,
                    },
                )
                .await
            },
            |r| async move {
                initialize_repository(
                    &r,
                    &RepositoryInitOptions {
                        dry_run: false,
                        excludes: None,
                    },
                )
                .await
            },
        )
        .await;
        assert_eq!(setup_write.status, "CREATED");
        assert!(target.is_file());

        // Cleanup before next client case (remove client file so .mcp.json doesn't conflict).
        let _ = disconnect_client(&repo_str, &bin_str, client, true).await;
    }

    // Verify claude-code remains 100% backwards-compatible (writes .mcp.json with type=stdio + .claude/skills/...).
    let cc = connect_client(&repo_str, &bin_str, "claude-code", true)
        .await
        .expect("connect claude-code");
    assert_eq!(cc.status, "CREATED");
    assert_eq!(cc.artifacts.len(), 2);
    let cc_mcp: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(repo.join(".mcp.json")).unwrap()).unwrap();
    assert_eq!(cc_mcp["mcpServers"]["assertledger"]["type"], "stdio");
    assert!(repo.join(".claude/skills/assertledger/SKILL.md").is_file());

    // Connecting mcp-json while claude-code's .mcp.json exists detects conflict safely without overwriting.
    let conflict_with_cc = connect_client(&repo_str, &bin_str, "mcp-json", true)
        .await
        .expect("mcp-json conflicts with claude-code .mcp.json");
    assert_eq!(conflict_with_cc.status, "CONFLICT");

    let _ = std::fs::remove_dir_all(&repo);
    let _ = std::fs::remove_dir_all(&pkg);
}

#[tokio::test]
async fn audit_and_analyze_ignore_gitignored_and_local_excluded_files_deterministically() {
    let repo = temp_dir("gitignore-audit");
    std::fs::create_dir_all(repo.join("src/sub")).unwrap();
    std::fs::create_dir_all(repo.join("tests")).unwrap();
    std::fs::create_dir_all(repo.join("gen/out")).unwrap();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);

    std::fs::write(repo.join(".gitignore"), ".semctx/\n*.log\n!keep.log\n").unwrap();
    std::fs::write(repo.join("src/sub/.gitignore"), "*.tmp\n").unwrap();
    std::fs::create_dir_all(repo.join(".git/info")).unwrap();
    std::fs::write(repo.join(".git/info/exclude"), "local.secret\n").unwrap();
    std::fs::write(repo.join(".assertledgerignore"), "scratch.dat\n").unwrap();
    std::fs::write(
        repo.join("src/math.js"),
        "export function add(a, b) { return a + b; }\n",
    )
    .unwrap();
    std::fs::write(repo.join("src/sub/helper.js"), "export const ONE = 1;\n").unwrap();
    std::fs::write(
        repo.join("tests/math.test.js"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { add } from '../src/math.js';\ntest('add', () => assert.equal(add(1, 2), 3));\n",
    )
    .unwrap();
    std::fs::write(repo.join("keep.log"), "kept\n").unwrap();
    std::fs::write(repo.join("gen/out/generated.js"), "export const G = 0;\n").unwrap();
    run_git(&["add", "src/math.js", "tests/math.test.js"]);
    run_git(&["commit", "-q", "-m", "init"]);

    let repo_str = repo.to_string_lossy().into_owned();
    let base_audit = audit_repository(
        &repo_str,
        &RepositoryAuditOptions {
            no_git: false,
            excludes: Some(vec!["gen/out".to_string()]),
        },
    )
    .await
    .expect("baseline audit");
    let base_analyze = analyze_repository(&repo_str, Some(&["gen/out".to_string()]))
        .await
        .expect("baseline analyze");

    assert_eq!(
        base_audit["repositoryDigest"],
        base_analyze["repositoryDigest"]
    );
    assert_eq!(base_audit["fileCount"], base_analyze["fileCount"]);
    let base_paths: Vec<&str> = base_analyze["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        base_paths.contains(&"keep.log"),
        "negated !keep.log must be included"
    );
    assert!(
        !base_paths.contains(&"gen/out/generated.js"),
        "explicit nested exclude gen/out must be excluded"
    );

    // Populate Git-ignored, .git/info/exclude, nested .gitignore, and .assertledgerignore files
    // (including the exact issue #75 case `.semctx/semctx.db`).
    std::fs::create_dir_all(repo.join(".semctx")).unwrap();
    std::fs::write(repo.join(".semctx/semctx.db"), vec![0u8; 4096]).unwrap();
    std::fs::write(repo.join("debug.log"), "ignored log\n").unwrap();
    std::fs::write(repo.join("src/sub/cache.tmp"), "nested ignored\n").unwrap();
    std::fs::write(repo.join("local.secret"), "git info excluded\n").unwrap();
    std::fs::write(repo.join("scratch.dat"), "assertledgerignore excluded\n").unwrap();

    let after_audit = audit_repository(
        &repo_str,
        &RepositoryAuditOptions {
            no_git: false,
            excludes: Some(vec!["gen/out".to_string()]),
        },
    )
    .await
    .expect("audit with ignored files");
    let after_analyze = analyze_repository(&repo_str, Some(&["gen/out".to_string()]))
        .await
        .expect("analyze with ignored files");

    assert_eq!(
        after_audit["repositoryDigest"], base_audit["repositoryDigest"],
        "Git-ignored files must not change audit repositoryDigest"
    );
    assert_eq!(
        after_audit["fileCount"], base_audit["fileCount"],
        "Git-ignored files must not change audit fileCount"
    );
    assert_eq!(
        after_audit["repositoryBytes"], base_audit["repositoryBytes"],
        "Git-ignored files must not change audit repositoryBytes"
    );
    assert_eq!(
        after_analyze["repositoryDigest"], base_analyze["repositoryDigest"],
        "Git-ignored files must not change analyze repositoryDigest"
    );
    assert_eq!(after_analyze["files"], base_analyze["files"]);

    // When `--no-git` (`no_git: true`) is requested, disk inventory MUST be retained so
    // `.gitignore` rules can never hide disk files from an explicit disk audit.
    let disk_audit = audit_repository(
        &repo_str,
        &RepositoryAuditOptions {
            no_git: true,
            excludes: Some(vec!["gen/out".to_string()]),
        },
    )
    .await
    .expect("no-git disk audit");
    assert!(
        disk_audit["fileCount"].as_u64().unwrap() > base_audit["fileCount"].as_u64().unwrap(),
        "--no-git must retain disk files instead of hiding them behind .gitignore"
    );

    // Verify symlinks inside an ignored directory do NOT abort Git-aware audit, while a
    // non-ignored symlink or symlinked `.gitignore` still fails closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(
            repo.join("src/math.js"),
            repo.join(".semctx/ignored-link.js"),
        )
        .unwrap();
        let with_ignored_link = audit_repository(
            &repo_str,
            &RepositoryAuditOptions {
                no_git: false,
                excludes: Some(vec!["gen/out".to_string()]),
            },
        )
        .await
        .expect("symlink inside gitignored dir must be ignored");
        assert_eq!(
            with_ignored_link["repositoryDigest"],
            base_audit["repositoryDigest"]
        );

        symlink(repo.join("src/math.js"), repo.join("src/active-link.js")).unwrap();
        let err = audit_repository(
            &repo_str,
            &RepositoryAuditOptions {
                no_git: false,
                excludes: Some(vec!["gen/out".to_string()]),
            },
        )
        .await
        .expect_err("non-ignored symlink must fail closed");
        assert_eq!(err, "UNSUPPORTED_REPOSITORY_SYMLINK");
        let _ = std::fs::remove_file(repo.join("src/active-link.js"));

        // A symlinked `.gitignore` MUST fail closed before `ignore::WalkBuilder` can read it.
        std::fs::remove_file(repo.join(".gitignore")).unwrap();
        symlink(repo.join("src/math.js"), repo.join(".gitignore")).unwrap();
        let sym_gi_err = audit_repository(
            &repo_str,
            &RepositoryAuditOptions {
                no_git: false,
                excludes: None,
            },
        )
        .await
        .expect_err("symlinked .gitignore must fail closed");
        assert_eq!(sym_gi_err, "UNSUPPORTED_REPOSITORY_SYMLINK");
    }

    let _ = std::fs::remove_dir_all(&repo);
}

#[tokio::test]
async fn audit_retains_git_tracked_files_matching_gitignore_while_excluding_untracked() {
    let repo = temp_dir("gitignore-tracked-audit");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("generated")).unwrap();

    // Initialize a real Git repo and commit a file inside `generated/` BEFORE ignoring `generated/`.
    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);

    std::fs::write(repo.join("src/app.js"), "export const x = 1;\n").unwrap();
    std::fs::write(repo.join("generated/tracked.js"), "export const v = 1;\n").unwrap();
    run_git(&["add", "src/app.js", "generated/tracked.js"]);
    run_git(&["commit", "-q", "-m", "init"]);

    // Now ignore `generated/` and `.semctx/`.
    std::fs::write(repo.join(".gitignore"), "generated/\n.semctx/\n").unwrap();

    let repo_str = repo.to_string_lossy().into_owned();
    let audit_1 = audit_repository(
        &repo_str,
        &RepositoryAuditOptions {
            no_git: false,
            excludes: None,
        },
    )
    .await
    .expect("audit with tracked file matching gitignore");
    let analyze_1 = analyze_repository(&repo_str, None)
        .await
        .expect("analyze with tracked file matching gitignore");

    let paths_1: Vec<&str> = analyze_1["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        paths_1.contains(&"generated/tracked.js"),
        "tracked file matching .gitignore must remain in inventory: {paths_1:?}"
    );
    assert_eq!(audit_1["repositoryDigest"], analyze_1["repositoryDigest"]);

    // Adding untracked files inside `generated/` and `.semctx/` must NOT change digest or count.
    std::fs::write(repo.join("generated/untracked.js"), "export const u = 9;\n").unwrap();
    std::fs::create_dir_all(repo.join(".semctx")).unwrap();
    std::fs::write(repo.join(".semctx/semctx.db"), vec![1u8; 2048]).unwrap();

    let audit_2 = audit_repository(
        &repo_str,
        &RepositoryAuditOptions {
            no_git: false,
            excludes: None,
        },
    )
    .await
    .expect("audit with ignored untracked files");
    assert_eq!(audit_2["repositoryDigest"], audit_1["repositoryDigest"]);
    assert_eq!(audit_2["fileCount"], audit_1["fileCount"]);

    // Modifying the tracked file inside `generated/` MUST change `repositoryDigest`.
    std::fs::write(repo.join("generated/tracked.js"), "export const v = 2;\n").unwrap();
    let audit_3 = audit_repository(
        &repo_str,
        &RepositoryAuditOptions {
            no_git: false,
            excludes: None,
        },
    )
    .await
    .expect("audit after editing tracked ignored file");
    assert_ne!(
        audit_3["repositoryDigest"], audit_1["repositoryDigest"],
        "editing a tracked file matching .gitignore must update repositoryDigest"
    );

    // Split-index repositories (`git update-index --split-index`) store tracked entries in a
    // shared index referenced by the `link` extension. The static parser MUST reject split
    // indexes so `audit` falls back to complete disk inventory instead of silently dropping
    // tracked files matching `.gitignore`.
    run_git(&["update-index", "--split-index"]);
    let audit_split = audit_repository(
        &repo_str,
        &RepositoryAuditOptions {
            no_git: false,
            excludes: None,
        },
    )
    .await
    .expect("split-index audit falls back to complete disk inventory");
    let split_files: Vec<&str> = audit_split["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.get("path").and_then(|p| p.as_str()))
        .collect();
    assert!(
        split_files.contains(&"generated/tracked.js"),
        "split-index fallback must never drop tracked files: {split_files:?}"
    );
    // Restore standard non-split index before subsequent assertions.
    run_git(&["update-index", "--no-split-index"]);

    // Git index version 4 compresses pathnames at the byte level, which can split a multi-byte
    // UTF-8 sequence across adjacent entries (`src/é.js` and `src/ê.js`). Verify v4 parsing
    // reconstructs the full byte path before decoding UTF-8 so ignored files stay excluded.
    std::fs::write(repo.join("src/é.js"), "export const e1 = 1;\n").unwrap();
    std::fs::write(repo.join("src/ê.js"), "export const e2 = 2;\n").unwrap();
    run_git(&["add", "src/é.js", "src/ê.js"]);
    run_git(&["update-index", "--index-version", "4"]);
    let audit_v4 = audit_repository(
        &repo_str,
        &RepositoryAuditOptions {
            no_git: false,
            excludes: None,
        },
    )
    .await
    .expect("v4 index with unicode filenames");
    let v4_files: Vec<&str> = audit_v4["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.get("path").and_then(|p| p.as_str()))
        .collect();
    assert!(v4_files.contains(&"generated/tracked.js"));
    assert!(
        !v4_files.contains(&".semctx/semctx.db"),
        "v4 index must keep untracked .semctx/semctx.db excluded: {v4_files:?}"
    );
    run_git(&["update-index", "--index-version", "2"]);

    // Unstaged directory-to-file replacement: replacing tracked directory `generated/` with a
    // regular file `generated` must treat deleted tracked descendants cleanly (never fail with
    // `NotADirectory`).
    std::fs::remove_dir_all(repo.join("generated")).unwrap();
    std::fs::write(repo.join("generated"), "replacement file\n").unwrap();
    let audit_replaced = audit_repository(
        &repo_str,
        &RepositoryAuditOptions {
            no_git: false,
            excludes: None,
        },
    )
    .await
    .expect("directory-to-file replacement must remain auditable");
    let replaced_files: Vec<&str> = audit_replaced["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.get("path").and_then(|p| p.as_str()))
        .collect();
    assert!(
        !replaced_files.contains(&"generated/tracked.js"),
        "deleted descendant under replaced dir must be omitted"
    );
    // Restore `generated/` directory before Linux collision test.
    std::fs::remove_file(repo.join("generated")).unwrap();
    std::fs::create_dir_all(repo.join("generated")).unwrap();
    std::fs::write(repo.join("generated/tracked.js"), "export const v = 2;\n").unwrap();

    // On case-sensitive filesystems, tracked files under case-colliding directories beneath an
    // ignored directory (`generated/A/one.js` and `generated/a/two.js`) must still fail closed
    // with `PORTABLE_PATH_COLLISION`.
    #[cfg(target_os = "linux")]
    {
        std::fs::create_dir_all(repo.join("generated/A")).unwrap();
        std::fs::create_dir_all(repo.join("generated/a")).unwrap();
        std::fs::write(repo.join("generated/A/one.js"), "export const a = 1;\n").unwrap();
        std::fs::write(repo.join("generated/a/two.js"), "export const b = 2;\n").unwrap();
        run_git(&["add", "-f", "generated/A/one.js", "generated/a/two.js"]);
        let col_err = audit_repository(
            &repo_str,
            &RepositoryAuditOptions {
                no_git: false,
                excludes: None,
            },
        )
        .await
        .expect_err("case-colliding tracked ancestor dirs must fail closed");
        assert_eq!(col_err, "PORTABLE_PATH_COLLISION");
    }

    let _ = std::fs::remove_dir_all(&repo);
}

#[tokio::test]
async fn audit_falls_back_cleanly_on_non_regular_ignore_files() {
    let repo = temp_dir("non-regular-ignore");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("sub/.assertledgerignore")).unwrap();

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);

    std::fs::write(repo.join(".gitignore"), "*.log\n").unwrap();
    std::fs::write(repo.join("src/index.js"), "export const x = 1;\n").unwrap();
    std::fs::write(repo.join("untracked.log"), "debug\n").unwrap();
    std::fs::write(repo.join("sub/helper.js"), "export const y = 2;\n").unwrap();
    run_git(&["add", "src/index.js", ".gitignore"]);
    run_git(&["commit", "-q", "-m", "init"]);

    let repo_str = repo.to_string_lossy().into_owned();
    // Nested non-regular ignore entry (`sub/.assertledgerignore` directory) must trigger safe
    // fallback to disk `walk_files` instead of opening non-regular ignore files.
    let audit = audit_repository(
        &repo_str,
        &RepositoryAuditOptions {
            no_git: false,
            excludes: None,
        },
    )
    .await
    .expect("nested non-regular ignore file must remain auditable");
    let paths: Vec<&str> = audit["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.get("path").and_then(|p| p.as_str()))
        .collect();
    assert!(
        paths.contains(&"untracked.log"),
        "non-regular nested ignore file must fall back to full disk walk; got {paths:?}"
    );
    assert!(paths.contains(&"src/index.js"));
    assert!(paths.contains(&"sub/helper.js"));

    // Root non-regular ignore entry (`/.assertledgerignore` directory) must also fall back cleanly.
    std::fs::remove_dir_all(repo.join("sub/.assertledgerignore")).unwrap();
    std::fs::create_dir_all(repo.join(".assertledgerignore")).unwrap();
    let root_audit = audit_repository(
        &repo_str,
        &RepositoryAuditOptions {
            no_git: false,
            excludes: None,
        },
    )
    .await
    .expect("root non-regular ignore file must remain auditable");
    let root_paths: Vec<&str> = root_audit["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.get("path").and_then(|p| p.as_str()))
        .collect();
    assert!(
        root_paths.contains(&"untracked.log"),
        "non-regular root ignore file must fall back to full disk walk; got {root_paths:?}"
    );

    // On Unix, verify a real FIFO named `.gitignore` or nested `sub/.gitignore` never blocks.
    #[cfg(unix)]
    {
        let _ = std::fs::remove_dir_all(repo.join(".assertledgerignore"));
        let _ = std::fs::remove_file(repo.join(".gitignore"));
        let fifo_out = std::process::Command::new("mkfifo")
            .arg(repo.join(".gitignore"))
            .output()
            .expect("spawn mkfifo");
        assert!(fifo_out.status.success(), "mkfifo failed");
        let fifo_audit = audit_repository(
            &repo_str,
            &RepositoryAuditOptions {
                no_git: false,
                excludes: None,
            },
        )
        .await
        .expect("FIFO .gitignore must never hang audit");
        let fifo_paths: Vec<&str> = fifo_audit["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.get("path").and_then(|p| p.as_str()))
            .collect();
        assert!(fifo_paths.contains(&"src/index.js"));
    }

    // On case-sensitive filesystems with `core.ignorecase=true`, renaming a tracked file by
    // ASCII case only into a `.gitignore` pattern (`Generated/file.js` -> `generated/file.js`)
    // must still reconcile the on-disk spelling and reflect byte edits in `repositoryDigest`.
    #[cfg(target_os = "linux")]
    {
        let case_repo = temp_dir("case-rename-tracked");
        std::fs::create_dir_all(case_repo.join("Generated")).unwrap();
        let run_case_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(&case_repo)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(out.status.success(), "git {:?} failed", args);
        };
        run_case_git(&["init", "-q"]);
        run_case_git(&["config", "user.email", "test@example.com"]);
        run_case_git(&["config", "user.name", "Test"]);
        run_case_git(&["config", "core.ignorecase", "true"]);
        std::fs::write(case_repo.join(".gitignore"), "generated/\n").unwrap();
        std::fs::write(case_repo.join("Generated/file.js"), "export const v = 1;\n").unwrap();
        run_case_git(&["add", "-f", ".gitignore", "Generated/file.js"]);
        run_case_git(&["commit", "-q", "-m", "init"]);
        std::fs::rename(case_repo.join("Generated"), case_repo.join("generated")).unwrap();

        let case_str = case_repo.to_string_lossy().into_owned();
        let a1 = audit_repository(
            &case_str,
            &RepositoryAuditOptions {
                no_git: false,
                excludes: None,
            },
        )
        .await
        .expect("case-renamed tracked audit 1");
        let f1: Vec<&str> = a1["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.get("path").and_then(|p| p.as_str()))
            .collect();
        assert!(
            f1.contains(&"generated/file.js"),
            "case-renamed tracked file matching .gitignore must remain included: {f1:?}"
        );
        std::fs::write(
            case_repo.join("generated/file.js"),
            "export const v = 999;\n",
        )
        .unwrap();
        let a2 = audit_repository(
            &case_str,
            &RepositoryAuditOptions {
                no_git: false,
                excludes: None,
            },
        )
        .await
        .expect("case-renamed tracked audit 2");
        assert_ne!(
            a1["repositoryDigest"], a2["repositoryDigest"],
            "editing case-renamed tracked file must change repositoryDigest"
        );
        let _ = std::fs::remove_dir_all(&case_repo);

        // Conversely, with `core.ignorecase=false`, deleting tracked `Tracked.js` and creating
        // an untracked ignored `tracked.js` must NOT restore `tracked.js` as tracked.
        let cs_repo = temp_dir("case-sensitive-deleted-tracked");
        std::fs::create_dir_all(&cs_repo).unwrap();
        let run_cs_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(&cs_repo)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(out.status.success(), "git {:?} failed", args);
        };
        run_cs_git(&["init", "-q"]);
        run_cs_git(&["config", "user.email", "test@example.com"]);
        run_cs_git(&["config", "user.name", "Test"]);
        run_cs_git(&["config", "core.ignorecase", "false"]);
        std::fs::write(cs_repo.join(".gitignore"), "tracked.js\n").unwrap();
        std::fs::write(cs_repo.join("Tracked.js"), "export const v = 1;\n").unwrap();
        run_cs_git(&["add", ".gitignore", "Tracked.js"]);
        run_cs_git(&["commit", "-q", "-m", "init"]);
        std::fs::remove_file(cs_repo.join("Tracked.js")).unwrap();
        std::fs::write(cs_repo.join("tracked.js"), "export const untracked = 2;\n").unwrap();

        let cs_str = cs_repo.to_string_lossy().into_owned();
        let cs_audit = audit_repository(
            &cs_str,
            &RepositoryAuditOptions {
                no_git: false,
                excludes: None,
            },
        )
        .await
        .expect("case-sensitive audit");
        let cs_files: Vec<&str> = cs_audit["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.get("path").and_then(|p| p.as_str()))
            .collect();
        assert!(
            !cs_files.contains(&"tracked.js"),
            "with core.ignorecase=false, ignored untracked replacement must stay excluded: {cs_files:?}"
        );
        let _ = std::fs::remove_dir_all(&cs_repo);
    }

    // Cross-platform (including case-insensitive Windows/macOS): with `core.ignorecase=true`,
    // renaming an ignored tracked file by case only (`generated/File.js` -> `generated/file.js`)
    // must report the actual on-disk spelling and update `repositoryDigest`.
    {
        let ic_repo = temp_dir("ignorecase-disk-spelling");
        std::fs::create_dir_all(ic_repo.join("generated")).unwrap();
        let run_ic_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(&ic_repo)
                .args(args)
                .output()
                .expect("spawn git");
            assert!(out.status.success(), "git {:?} failed", args);
        };
        run_ic_git(&["init", "-q"]);
        run_ic_git(&["config", "user.email", "test@example.com"]);
        run_ic_git(&["config", "user.name", "Test"]);
        run_ic_git(&["config", "core.ignorecase", "true"]);
        std::fs::write(ic_repo.join(".gitignore"), "generated/\n").unwrap();
        std::fs::write(ic_repo.join("generated/File.js"), "export const v = 1;\n").unwrap();
        run_ic_git(&["add", "-f", ".gitignore", "generated/File.js"]);
        run_ic_git(&["commit", "-q", "-m", "init"]);

        let ic_str = ic_repo.to_string_lossy().into_owned();
        let before = audit_repository(
            &ic_str,
            &RepositoryAuditOptions {
                no_git: false,
                excludes: None,
            },
        )
        .await
        .expect("audit before case rename");
        // Two-step rename ensures Windows/macOS updates the on-disk directory entry casing.
        std::fs::rename(
            ic_repo.join("generated/File.js"),
            ic_repo.join("generated/file_tmp.js"),
        )
        .unwrap();
        std::fs::rename(
            ic_repo.join("generated/file_tmp.js"),
            ic_repo.join("generated/file.js"),
        )
        .unwrap();
        let after = audit_repository(
            &ic_str,
            &RepositoryAuditOptions {
                no_git: false,
                excludes: None,
            },
        )
        .await
        .expect("audit after case rename");
        let after_files: Vec<&str> = after["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.get("path").and_then(|p| p.as_str()))
            .collect();
        assert!(
            after_files.contains(&"generated/file.js"),
            "on-disk spelling must be reconciled when core.ignorecase=true: {after_files:?}"
        );
        assert!(
            !after_files.contains(&"generated/File.js"),
            "stale index spelling must not remain after case rename: {after_files:?}"
        );
        assert_ne!(
            before["repositoryDigest"], after["repositoryDigest"],
            "case-only rename on disk must update repositoryDigest"
        );

        // Non-ASCII case differences (`É.js` vs `é.js`) must NOT be treated as interchangeable
        // under Git's ASCII-only `core.ignorecase` reconciliation.
        std::fs::write(ic_repo.join(".gitignore"), "generated/\né.js\n").unwrap();
        std::fs::write(ic_repo.join("É.js"), "export const upper = 1;\n").unwrap();
        run_ic_git(&["add", "-f", ".gitignore", "É.js"]);
        run_ic_git(&["commit", "-q", "-m", "add non-ascii"]);
        std::fs::remove_file(ic_repo.join("É.js")).unwrap();
        std::fs::write(ic_repo.join("é.js"), "export const lower = 2;\n").unwrap();
        let unicode_audit = audit_repository(
            &ic_str,
            &RepositoryAuditOptions {
                no_git: false,
                excludes: None,
            },
        )
        .await
        .expect("audit after non-ascii replace");
        let unicode_files: Vec<&str> = unicode_audit["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.get("path").and_then(|p| p.as_str()))
            .collect();
        assert!(
            !unicode_files.contains(&"é.js"),
            "non-ASCII case variant é.js must not be restored for deleted tracked É.js: {unicode_files:?}"
        );

        // With `core.ignorecase=true`, `.gitignore` rule `cache/` must also exclude untracked
        // differently-cased `CACHE/generated.js`.
        std::fs::write(ic_repo.join(".gitignore"), "generated/\né.js\ncache/\n").unwrap();
        std::fs::create_dir_all(ic_repo.join("CACHE")).unwrap();
        std::fs::write(
            ic_repo.join("CACHE/generated.js"),
            "export const ignored = true;\n",
        )
        .unwrap();
        let ic_cache_audit = audit_repository(
            &ic_str,
            &RepositoryAuditOptions {
                no_git: false,
                excludes: None,
            },
        )
        .await
        .expect("audit with core.ignorecase=true and CACHE/generated.js");
        let ic_cache_files: Vec<&str> = ic_cache_audit["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.get("path").and_then(|p| p.as_str()))
            .collect();
        assert!(
            !ic_cache_files.contains(&"CACHE/generated.js"),
            "cache/ must ignore untracked CACHE/generated.js when core.ignorecase=true: {ic_cache_files:?}"
        );
        let _ = std::fs::remove_dir_all(&ic_repo);
    }

    let _ = std::fs::remove_dir_all(&repo);
}
