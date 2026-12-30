use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use assertledger_engine::common::{sha256_canonical, sha256_file_streaming};
use assertledger_engine::container::{
    DEFAULT_CONTAINER_RUNTIME_COMMAND, parse_container_runtime_command,
};
use assertledger_engine::engine::RepositoryLinkAssessment;
use assertledger_engine::runtime_doctor::InitConfigurationSummary;
use assertledger_engine_runtime::container::probe_container_runtime;
use assertledger_engine_runtime::runtime_doctor::doctor_repository_runtime_with_summary;
use assertledger_mcp::static_doctor::{
    INIT_CONFIG_FILE, INIT_LOCK_FILE, MAX_INIT_MANIFEST_BYTES, StaticInitOptions, UnreadablePolicy,
    configured_repository_excludes, init_json_bytes, is_init_framework, is_init_package_manager,
    parse_init_script, plan_repository_init, read_bounded_utf8, safe_init_command,
};
use serde_json::{Value, json};

use super::*;

const INIT_STATE_DIR: &str = ".assertledger";
const INIT_STATE_FILE: &str = "init-state.json";
const MAX_INIT_TEST_SOURCE_BYTES: u64 = 256 * 1024;

pub(super) static INIT_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default)]
pub(super) struct CliInitOptions {
    pub(super) dry_run: bool,
    pub(super) update: bool,
    pub(super) max_test_source_bytes: Option<u64>,
    pub(super) exclude: Option<Vec<String>>,
    pub(super) framework: Option<String>,
    pub(super) package_manager: Option<String>,
    pub(super) adapter_config_path: Option<String>,
    pub(super) test_command: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExistingConfigStatus {
    UpToDate,
    Outdated {
        reason_code: String,
        diff: Vec<String>,
        update_command: String,
    },
}

pub(super) fn build_init_args(
    root_display: &str,
    options: &CliInitOptions,
    test_command_path: Option<&str>,
    include_update: bool,
) -> Vec<String> {
    let mut args = vec!["init".to_string(), root_display.to_string()];
    if let Some(ref fw) = options.framework {
        args.push("--framework".to_string());
        args.push(fw.clone());
    }
    if let Some(ref pm) = options.package_manager {
        args.push("--package-manager".to_string());
        args.push(pm.clone());
    }
    if let Some(ref ac) = options.adapter_config_path {
        args.push("--adapter-config".to_string());
        args.push(ac.clone());
    }
    if let Some(tcp) = test_command_path {
        args.push("--test-command-json".to_string());
        args.push(tcp.to_string());
    }
    if let Some(ref excludes) = options.exclude {
        for ex in excludes {
            args.push("--exclude".to_string());
            args.push(ex.clone());
        }
    }
    if include_update {
        args.push("--update".to_string());
    }
    args
}

pub(super) fn format_init_command(
    root_display: &str,
    options: &CliInitOptions,
    test_command_path: Option<&str>,
    include_update: bool,
) -> String {
    let args = build_init_args(root_display, options, test_command_path, include_update);
    let rendered: Vec<String> = args.iter().map(|a| quote_cli_display_arg(a)).collect();
    format!("assertledger {}", rendered.join(" "))
}

pub(super) fn format_init_update_command(
    root_display: &str,
    options: &CliInitOptions,
    test_command_path: Option<&str>,
) -> String {
    format_init_command(root_display, options, test_command_path, true)
}

pub(super) fn is_affirmative_answer(answer: &str) -> bool {
    matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "o" | "oui" | "y" | "yes"
    )
}

fn is_updatable_config_reason(code: &str) -> bool {
    matches!(
        code,
        "CONFIG_CONFLICT" | "LOCK_INVALID" | "LOCK_CONFIG_MISMATCH"
    )
}

pub(super) fn result_updatable_conflict_reasons(result: &Value) -> Vec<String> {
    match result.get("status").and_then(Value::as_str) {
        Some("CONFLICT") => {
            let codes: Vec<String> = result
                .get("reasonCodes")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            if codes.iter().any(|c| c == "INIT_MANAGED_PATH_UNSAFE") {
                return Vec::new();
            }
            codes
                .into_iter()
                .filter(|c| is_updatable_config_reason(c))
                .collect()
        }
        Some("WOULD_CREATE") => {
            let actions = result
                .get("actions")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let lock_only_drift = !actions.is_empty()
                && actions.iter().all(|a| {
                    a.get("path").and_then(Value::as_str) == Some(INIT_LOCK_FILE)
                        && matches!(
                            a.get("kind").and_then(Value::as_str),
                            Some("REGENERATE" | "CREATE")
                        )
                });
            if lock_only_drift {
                vec!["LOCK_DRIFT".to_string()]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

struct InitOperatorMarker {
    explicit_test_command: bool,
    adapter_config_path: Option<String>,
}

fn read_init_operator_marker(
    root: &Path,
    expected_config_digest: &str,
) -> Option<InitOperatorMarker> {
    let state_dir = root.join(INIT_STATE_DIR);
    let dir_meta = fs::symlink_metadata(&state_dir).ok()?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return None;
    }
    let state_path = state_dir.join(INIT_STATE_FILE);
    let meta = fs::symlink_metadata(&state_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 64 * 1024 {
        return None;
    }
    let raw = fs::read_to_string(&state_path).ok()?;
    let val = serde_json::from_str::<Value>(&raw).ok()?;
    if val.get("configDigest").and_then(Value::as_str) != Some(expected_config_digest) {
        return None;
    }
    let explicit_test_command =
        val.get("explicitTestCommand").and_then(Value::as_bool) == Some(true);
    let adapter_config_path = val
        .get("adapterConfigPath")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from);
    Some(InitOperatorMarker {
        explicit_test_command,
        adapter_config_path,
    })
}

fn sync_init_operator_marker(
    root: &Path,
    config_digest: &str,
    explicit_test_command: bool,
    adapter_config_path: Option<&str>,
) {
    let state_dir = root.join(INIT_STATE_DIR);
    let state_path = state_dir.join(INIT_STATE_FILE);
    if let Ok(meta) = fs::symlink_metadata(&state_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return;
        }
    } else if (!explicit_test_command && adapter_config_path.is_none())
        || fs::create_dir_all(&state_dir).is_err()
    {
        return;
    }
    if !explicit_test_command && adapter_config_path.is_none() {
        if let Ok(meta) = fs::symlink_metadata(&state_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            let _ = fs::remove_file(&state_path);
        }
        return;
    }
    if let Ok(meta) = fs::symlink_metadata(&state_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return;
    }
    let payload = json!({
        "schemaVersion": "1.0.0",
        "configDigest": config_digest,
        "explicitTestCommand": explicit_test_command,
        "adapterConfigPath": adapter_config_path,
    });
    if let Ok(text) = init_json_bytes(&payload) {
        let tmp = state_dir.join(format!(
            ".init-state-{}-{}.tmp",
            std::process::id(),
            INIT_WRITE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        if fs::write(&tmp, text.as_bytes()).is_ok() && fs::rename(&tmp, &state_path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
}

pub(super) fn recover_operator_init_options(root: &Path) -> CliInitOptions {
    let mut opts = CliInitOptions {
        dry_run: true,
        update: false,
        ..CliInitOptions::default()
    };

    let Ok(cfg_raw) = fs::read_to_string(root.join(INIT_CONFIG_FILE)) else {
        return opts;
    };
    let Ok(cfg_val) = serde_json::from_str::<Value>(&cfg_raw) else {
        return opts;
    };
    let Some(cfg_obj) = cfg_val.as_object() else {
        return opts;
    };

    let lock_val = fs::read_to_string(root.join(INIT_LOCK_FILE))
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
    let cfg_digest = sha256_canonical(&cfg_val).ok();
    let marker = cfg_digest
        .as_deref()
        .and_then(|d| read_init_operator_marker(root, d));
    let lock_matches_config = lock_val
        .as_ref()
        .and_then(|v| v.get("configDigest"))
        .and_then(Value::as_str)
        .is_some_and(|expected| cfg_digest.as_deref() == Some(expected));

    if let Some(path) = marker.as_ref().and_then(|m| m.adapter_config_path.clone()) {
        opts.adapter_config_path = Some(path);
    } else if lock_matches_config
        && let Some(evidence) = lock_val
            .as_ref()
            .and_then(|v| v.get("evidence"))
            .and_then(Value::as_array)
    {
        for entry in evidence {
            if entry.get("kind").and_then(Value::as_str) == Some("ADAPTER_CONFIG")
                && let Some(path) = entry.get("path").and_then(Value::as_str)
                && !path.is_empty()
            {
                opts.adapter_config_path = Some(path.to_string());
                break;
            }
        }
    }

    if let Some(cfg_cmd) = cfg_obj.get("testCommand")
        && let Some(parsed_cfg_cmd) = safe_init_command(cfg_cmd)
    {
        let explicitly_recorded = marker.as_ref().is_some_and(|m| m.explicit_test_command);
        let legacy_unchanged_override = if explicitly_recorded || !lock_matches_config {
            false
        } else {
            let pkg_evidence_unchanged = lock_val
                .as_ref()
                .and_then(|v| v.get("evidence"))
                .and_then(Value::as_array)
                .is_none_or(|ev| {
                    ev.iter()
                        .find(|e| e.get("path").and_then(Value::as_str) == Some("package.json"))
                        .is_none_or(|e| {
                            let expected = e.get("digest").and_then(Value::as_str);
                            let actual = sha256_file_streaming(&root.join("package.json")).ok();
                            expected.is_some() && expected == actual.as_deref()
                        })
                });
            let pkg_script_cmd =
                read_bounded_utf8(&root.join("package.json"), MAX_INIT_MANIFEST_BYTES)
                    .ok()
                    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                    .and_then(|v| {
                        v.get("scripts")
                            .and_then(|s| s.get("test"))
                            .and_then(Value::as_str)
                            .and_then(parse_init_script)
                    });
            pkg_evidence_unchanged && pkg_script_cmd.as_ref() != Some(&parsed_cfg_cmd)
        };

        if explicitly_recorded || legacy_unchanged_override {
            opts.test_command = Some(cfg_cmd.clone());
        }
    }

    opts
}

fn resolve_existing_config_init_options(
    root: &Path,
) -> Option<(CliInitOptions, Value, Vec<String>)> {
    if !root.join(INIT_CONFIG_FILE).is_file() {
        return None;
    }
    let root_str = root.to_string_lossy().into_owned();
    let mut opts = recover_operator_init_options(root);
    opts.max_test_source_bytes = Some(MAX_INIT_TEST_SOURCE_BYTES);
    let mut diff = Vec::new();
    let Ok((mut result, _)) = initialize_repository_cli(&root_str, &opts, &mut diff) else {
        return None;
    };

    if let Ok(cfg_raw) = fs::read_to_string(root.join(INIT_CONFIG_FILE))
        && let Ok(Value::Object(cfg_obj)) = serde_json::from_str::<Value>(&cfg_raw)
    {
        for _ in 0..2 {
            let current_reasons: Vec<String> = result
                .get("reasonCodes")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let needs_pm_replay = opts.package_manager.is_none()
                && current_reasons.iter().any(|c| {
                    matches!(
                        c.as_str(),
                        "PACKAGE_MANAGER_AMBIGUOUS" | "PACKAGE_MANAGER_UNDETECTED"
                    )
                });
            let needs_fw_replay = opts.framework.is_none()
                && current_reasons
                    .iter()
                    .any(|c| matches!(c.as_str(), "FRAMEWORK_AMBIGUOUS" | "FRAMEWORK_UNDETECTED"));
            let mut retried = false;
            if needs_pm_replay
                && let Some(pm) = cfg_obj.get("packageManager").and_then(Value::as_str)
                && is_init_package_manager(pm, true)
            {
                opts.package_manager = Some(pm.to_string());
                retried = true;
            }
            if needs_fw_replay
                && let Some(fw) = cfg_obj.get("framework").and_then(Value::as_str)
                && is_init_framework(fw, true)
            {
                opts.framework = Some(fw.to_string());
                retried = true;
            }
            if !retried {
                break;
            }
            diff.clear();
            match initialize_repository_cli(&root_str, &opts, &mut diff) {
                Ok((res2, _)) => result = res2,
                Err(_) => break,
            }
        }
    }

    Some((opts, result, diff))
}

pub(crate) fn check_existing_config_status(
    root: &Path,
    repo_display: &str,
) -> Option<ExistingConfigStatus> {
    let (opts, result, mut diff) = resolve_existing_config_init_options(root)?;
    let status = result.get("status").and_then(Value::as_str)?;
    if status == "UNCHANGED" {
        return Some(ExistingConfigStatus::UpToDate);
    }
    let update_command = format_init_update_command(repo_display, &opts, None);
    if status == "WOULD_CREATE" {
        if diff.is_empty() {
            diff.push(format!(
                "{INIT_LOCK_FILE}: repository evidence changed -> regenerate lockfile"
            ));
        }
        return Some(ExistingConfigStatus::Outdated {
            reason_code: "LOCK_DRIFT".to_string(),
            diff,
            update_command,
        });
    }
    let reasons = result_updatable_conflict_reasons(&result);
    if let Some(first_reason) = reasons.into_iter().next() {
        return Some(ExistingConfigStatus::Outdated {
            reason_code: first_reason,
            diff,
            update_command,
        });
    }
    None
}

pub(crate) fn apply_existing_config_update(root: &Path) -> Result<bool, String> {
    let Some((mut opts, _, _)) = resolve_existing_config_init_options(root) else {
        return Ok(false);
    };
    opts.dry_run = false;
    opts.update = true;
    opts.max_test_source_bytes = Some(MAX_INIT_TEST_SOURCE_BYTES);
    let root_str = root.to_string_lossy().into_owned();
    let mut diff = Vec::new();
    let (updated, _) = initialize_repository_cli(&root_str, &opts, &mut diff)?;
    let status = updated.get("status").and_then(Value::as_str).unwrap_or("");
    Ok(matches!(status, "CREATED" | "UPDATED" | "UNCHANGED"))
}

fn write_atomic_managed_file(
    root: &Path,
    filename: &str,
    prefix: &str,
    content: &str,
) -> Result<(), String> {
    let tmp = root.join(format!(
        "{prefix}-{}-{}.tmp",
        std::process::id(),
        INIT_WRITE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&tmp, content.as_bytes()).map_err(|e| e.to_string())?;
    if let Err(err) = fs::rename(&tmp, root.join(filename)) {
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    Ok(())
}

pub(super) fn initialize_repository_cli(
    requested_root: &str,
    options: &CliInitOptions,
    config_diff_out: &mut Vec<String>,
) -> Result<(Value, Option<RepositoryLinkAssessment>), String> {
    let plan = plan_repository_init(
        requested_root,
        &StaticInitOptions {
            exclude: options.exclude.clone(),
            framework: options.framework.clone(),
            package_manager: options.package_manager.clone(),
            test_command: options.test_command.clone(),
            adapter_config_path: options.adapter_config_path.clone(),
            update: options.update,
            allow_v4_ecosystems: true,
            include_links_in_closure_roots: false,
            unreadable_policy: if options.dry_run {
                UnreadablePolicy::SkipWithStderrNote
            } else {
                UnreadablePolicy::Fail
            },
            max_test_source_bytes: options.max_test_source_bytes,
            collect_config_diff: true,
        },
    )?;

    config_diff_out.extend(plan.config_diff);
    let mut result = plan.result;

    if !options.dry_run
        && let Some(writes) = plan.pending_writes
    {
        if writes.existing_config.is_none() {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(writes.root.join(INIT_CONFIG_FILE))
                .map_err(|e| e.to_string())?;
            f.write_all(writes.config_content.as_bytes())
                .map_err(|e| e.to_string())?;
        } else if writes.existing_config.as_deref() != Some(writes.config_content.as_str()) {
            write_atomic_managed_file(
                &writes.root,
                INIT_CONFIG_FILE,
                ".assertledger-config",
                &writes.config_content,
            )?;
        }
        if writes.existing_lock.as_deref() != Some(writes.lock_content.as_str()) {
            write_atomic_managed_file(
                &writes.root,
                INIT_LOCK_FILE,
                ".assertledger-lock",
                &writes.lock_content,
            )?;
        }
        sync_init_operator_marker(
            &writes.root,
            &writes.config_digest,
            options.test_command.is_some(),
            writes.adapter_evidence_path.as_deref(),
        );
        if let Some(obj) = result.as_object_mut() {
            obj.insert("status".to_string(), Value::String("CREATED".to_string()));
        }
    }

    Ok((result, plan.link_assessment))
}

struct ParsedDoctorFlags<'a> {
    root_argument: Option<&'a str>,
    explicit_lang: Option<Lang>,
    runtime: bool,
    container_probe: bool,
    allow_unsafe: bool,
    brief_mode: bool,
    json_mode: bool,
}

fn parse_doctor_flags(argv: &[String]) -> Option<ParsedDoctorFlags<'_>> {
    let boolean_flags = [
        "--json",
        "--brief",
        "--runtime",
        "--container",
        "--allow-unsafe-execution",
    ];
    let override_flags = [
        "--framework",
        "--package-manager",
        "--test-command-json",
        "--adapter-config",
        "--container-runtime",
        "--container-image",
    ];
    let mut seen_flags: HashSet<&str> = HashSet::new();
    let mut root_argument: Option<&str> = None;
    let mut explicit_lang: Option<Lang> = None;
    let mut index = 1;
    while let Some(argument) = argv.get(index).map(String::as_str) {
        if argument == "--lang" {
            let value = argv.get(index + 1).map(String::as_str);
            if seen_flags.contains("--lang") {
                return None;
            }
            let v = value.filter(|v| !v.starts_with('-'))?;
            explicit_lang = Some(brief::parse_lang(v).ok()?);
            seen_flags.insert("--lang");
            index += 2;
        } else if let Some(val) = argument.strip_prefix("--lang=") {
            if seen_flags.contains("--lang") {
                return None;
            }
            explicit_lang = Some(brief::parse_lang(val).ok()?);
            seen_flags.insert("--lang");
            index += 1;
        } else if argument == "--exclude" || override_flags.contains(&argument) {
            let value = argv.get(index + 1).map(String::as_str);
            let shared = argument != "--exclude";
            let bad = value.is_none()
                || value.is_some_and(|v| v.starts_with(if shared { "--" } else { "-" }))
                || (argument != "--exclude" && seen_flags.contains(argument));
            if bad {
                return None;
            }
            seen_flags.insert(argument);
            index += 2;
        } else if boolean_flags.contains(&argument) {
            if seen_flags.contains(argument) {
                return None;
            }
            seen_flags.insert(argument);
            index += 1;
        } else if argument.starts_with('-') || root_argument.is_some() {
            return None;
        } else {
            root_argument = Some(argument);
            index += 1;
        }
    }
    let brief_mode = seen_flags.contains("--brief");
    let json_mode = seen_flags.contains("--json");
    if brief_mode && json_mode {
        return None;
    }
    Some(ParsedDoctorFlags {
        root_argument,
        explicit_lang,
        runtime: seen_flags.contains("--runtime"),
        container_probe: seen_flags.contains("--container"),
        allow_unsafe: seen_flags.contains("--allow-unsafe-execution"),
        brief_mode,
        json_mode,
    })
}

fn handle_doctor_container_probe<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
    container_runtime_flag: Option<String>,
    container_image_flag: Option<String>,
    json_mode: bool,
    brief_mode: bool,
) -> Option<ExitCode> {
    let effective_runtime =
        container_runtime_flag.or_else(|| operator_env_opt("ASSERTLEDGER_CONTAINER_RUNTIME"));
    let effective_image =
        container_image_flag.or_else(|| operator_env_opt("ASSERTLEDGER_CONTAINER_IMAGE"));
    let runtime_cmd = match effective_runtime {
        None => DEFAULT_CONTAINER_RUNTIME_COMMAND
            .iter()
            .map(|s| (*s).to_string())
            .collect::<Vec<_>>(),
        Some(raw) => match parse_container_runtime_command(&Value::String(raw)) {
            Ok(cmd) => cmd,
            Err(code) => {
                return Some(emit_check_error(&code, json_mode, ctx.stdout, ctx.stderr));
            }
        },
    };
    let cwd_str = ctx.cwd.to_string_lossy().into_owned();
    let probe_res = match block_on_future(probe_container_runtime(
        &runtime_cmd,
        effective_image.as_deref(),
        &cwd_str,
    )) {
        Some(r) => r,
        None => {
            return Some(emit_check_error(
                "CONTAINER_RUNTIME_UNAVAILABLE",
                json_mode,
                ctx.stdout,
                ctx.stderr,
            ));
        }
    };
    match probe_res {
        Ok(probe) => {
            if json_mode {
                let payload = json!({
                    "schemaVersion": "1.0.0",
                    "status": "READY",
                    "runtimeCommand": probe.runtime_command,
                    "runtime": probe.runtime,
                    "image": probe.image,
                });
                return Some(write_json_value(ctx.stdout, &payload));
            }
            let _ = writeln!(
                ctx.stdout,
                "[OK] Container runtime ready (client {}, server {}, {}/{}, cgroup v{})",
                probe.runtime.client_version,
                probe.runtime.server_version,
                probe.runtime.server_os,
                probe.runtime.server_architecture,
                if probe.runtime.cgroup_version.is_empty() {
                    "unknown"
                } else {
                    probe.runtime.cgroup_version.as_str()
                }
            );
            if let Some(img) = &probe.image {
                let _ = writeln!(
                    ctx.stdout,
                    "     Pinned image verified: {} ({}/{})",
                    img.reference, img.os, img.architecture
                );
            } else if !brief_mode {
                let _ = writeln!(
                    ctx.stdout,
                    "     Next: pull a digest-pinned Linux image (e.g. 'docker pull node:22-slim' then inspect RepoDigests) and pass --container-image NAME@sha256:DIGEST (or set ASSERTLEDGER_CONTAINER_IMAGE)."
                );
            }
            Some(ExitCode::SUCCESS)
        }
        Err(code) => Some(emit_check_error(&code, json_mode, ctx.stdout, ctx.stderr)),
    }
}

fn summarize_static_doctor_for_runtime(
    root: &Path,
    root_str: &str,
) -> (InitConfigurationSummary, Option<String>) {
    let configured_excludes = configured_repository_excludes(root);
    let mut rt_opts = CliInitOptions {
        dry_run: true,
        update: false,
        max_test_source_bytes: None,
        exclude: if configured_excludes.is_empty() {
            None
        } else {
            Some(configured_excludes)
        },
        ..CliInitOptions::default()
    };
    if root.join(INIT_CONFIG_FILE).is_file() {
        let recovered = recover_operator_init_options(root);
        rt_opts.adapter_config_path = recovered.adapter_config_path;
        rt_opts.test_command = recovered.test_command;
    }
    match initialize_repository_cli(root_str, &rt_opts, &mut Vec::new()) {
        Ok((static_doc, _)) => {
            let status = static_doc
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("CONFLICT")
                .to_string();
            let framework = static_doc
                .get("detections")
                .and_then(|d| d.get("framework"))
                .and_then(Value::as_str)
                .map(String::from);
            let adapter_recommendation = static_doc
                .get("detections")
                .and_then(|d| d.get("adapterRecommendation"))
                .and_then(Value::as_str)
                .unwrap_or("unavailable")
                .to_string();
            let reasons: Vec<String> = static_doc
                .get("reasonCodes")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let detail = if status != "UNCHANGED" {
                let missing_cfg = !root.join(INIT_CONFIG_FILE).is_file();
                let mut parts = vec![format!("static doctor status={status}")];
                if missing_cfg {
                    parts.push(
                        "assertledger.config.json not materialized — run 'assertledger init' first"
                            .to_string(),
                    );
                }
                if !reasons.is_empty() {
                    parts.push(format!("reasonCodes=[{}]", reasons.join(", ")));
                }
                Some(parts.join("; "))
            } else {
                None
            };
            (
                InitConfigurationSummary {
                    status,
                    framework,
                    adapter_recommendation,
                },
                detail,
            )
        }
        Err(err) => (
            InitConfigurationSummary {
                status: "CONFLICT".to_string(),
                framework: None,
                adapter_recommendation: "unavailable".to_string(),
            },
            Some(format!("static inspection failed: {err}")),
        ),
    }
}

fn handle_doctor_runtime<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
    root: &Path,
    root_str: &str,
    allow_unsafe: bool,
    json_mode: bool,
    brief_mode: bool,
    lang: Lang,
) -> Option<ExitCode> {
    let outcome = if !allow_unsafe {
        match block_on_future(doctor_repository_runtime_with_summary(
            root_str,
            false,
            InitConfigurationSummary {
                status: "CONFLICT".to_string(),
                framework: None,
                adapter_recommendation: "unavailable".to_string(),
            },
            None,
        ))? {
            Ok(res) => res,
            Err(err) => return Some(emit_engine_error(&err, ctx.stderr)),
        }
    } else {
        let (summary, detail) = summarize_static_doctor_for_runtime(root, root_str);
        match block_on_future(doctor_repository_runtime_with_summary(
            root_str, true, summary, detail,
        ))? {
            Ok(res) => res,
            Err(err) => return Some(emit_engine_error(&err, ctx.stderr)),
        }
    };
    let is_ready = outcome.status() == "READY";
    if json_mode {
        match outcome.to_json_value() {
            Ok(val) => {
                let _ = write_json_value(ctx.stdout, &val);
            }
            Err(_) => return None,
        }
    } else {
        let render_res = outcome.into_render_result();
        if brief_mode {
            let rendered = brief::render_doctor_runtime_brief(&render_res, lang);
            let _ = ctx.stdout.write_all(rendered.as_bytes());
        } else {
            render_runtime_doctor_text(&render_res, ctx.stdout, ctx.use_color);
        }
    }
    Some(if is_ready {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    })
}

struct DoctorStaticInputs<'a> {
    root: &'a Path,
    root_display: &'a str,
    root_str: &'a str,
    command_path: Option<String>,
    opts: CliInitOptions,
    json_mode: bool,
    brief_mode: bool,
    lang: Lang,
}

fn handle_doctor_static<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
    mut inputs: DoctorStaticInputs<'_>,
) -> Option<ExitCode> {
    if !inputs.json_mode && inputs.root.join(INIT_CONFIG_FILE).is_file() {
        let recovered = recover_operator_init_options(inputs.root);
        if inputs.opts.adapter_config_path.is_none() {
            inputs.opts.adapter_config_path = recovered.adapter_config_path;
        }
        if inputs.opts.test_command.is_none() {
            inputs.opts.test_command = recovered.test_command;
        }
    }
    let effective_test_cmd_path = inputs.command_path.as_deref();
    let mut config_diff = Vec::new();
    let (result, link_assessment) =
        match initialize_repository_cli(inputs.root_str, &inputs.opts, &mut config_diff) {
            Ok(pair) => pair,
            Err(err) => return Some(emit_engine_error(&err, ctx.stderr)),
        };
    if let Some(detail) = render_link_assessment(link_assessment.as_ref()) {
        let _ = writeln!(ctx.stderr, "{detail}");
    }
    let updatable_reasons = result_updatable_conflict_reasons(&result);
    if config_diff.is_empty() && updatable_reasons.iter().any(|c| c == "LOCK_DRIFT") {
        config_diff.push(format!(
            "{INIT_LOCK_FILE}: repository evidence changed -> regenerate lockfile"
        ));
    }
    let suggested_update_cmd = if !updatable_reasons.is_empty() {
        Some(format_init_update_command(
            inputs.root_display,
            &inputs.opts,
            effective_test_cmd_path,
        ))
    } else {
        None
    };
    if inputs.json_mode {
        let _ = write_json_value(ctx.stdout, &result);
    } else if inputs.brief_mode {
        let rendered = brief::render_doctor_static_brief_with_diff(
            &result,
            &config_diff,
            suggested_update_cmd.as_deref(),
            inputs.lang,
        );
        let _ = ctx.stdout.write_all(rendered.as_bytes());
    } else {
        let init_create_cmd = format_init_command(
            inputs.root_display,
            &inputs.opts,
            effective_test_cmd_path,
            false,
        );
        render_static_doctor_text(
            inputs.root,
            inputs.root_display,
            &result,
            &config_diff,
            Some(&init_create_cmd),
            suggested_update_cmd.as_deref(),
            inputs.lang,
            ctx.stdout,
            ctx.use_color,
        );
    }
    let status = result.get("status").and_then(Value::as_str);
    if !inputs.json_mode
        && !inputs.brief_mode
        && ctx.is_tty
        && io::stdin().is_terminal()
        && !is_ci_or_non_interactive_env()
        && !updatable_reasons.is_empty()
    {
        let mut stdin_lock = io::stdin().lock();
        return match run_interactive_config_update_prompt(
            inputs.root_str,
            inputs.root_display,
            &inputs.opts,
            effective_test_cmd_path,
            &updatable_reasons,
            inputs.lang,
            Style::new(ctx.use_color),
            &mut stdin_lock,
            ctx.stdout,
        ) {
            Ok(true) => Some(ExitCode::SUCCESS),
            Ok(false) => Some(if status == Some("CONFLICT") {
                ExitCode::from(4)
            } else {
                ExitCode::SUCCESS
            }),
            Err(err) => Some(emit_engine_error(&err, ctx.stderr)),
        };
    }
    Some(match status {
        Some("BLOCKED") => ExitCode::from(3),
        Some("CONFLICT") => ExitCode::from(4),
        _ => ExitCode::SUCCESS,
    })
}

pub(super) fn handle_doctor_command<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
) -> Option<ExitCode> {
    let Some(flags) = parse_doctor_flags(ctx.argv) else {
        let _ = ctx.stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    };
    let saved_prefs = prefs::load_user_preferences_for_session(ctx.is_tty);
    let lang = prefs::resolve_lang_with_prefs(flags.explicit_lang, saved_prefs.lang);
    let exclude = repeated_flag_values(ctx.argv, "--exclude");
    let opt = |name: &str, err: &mut WErr| {
        optional_flag_str(ctx.argv, name, None).map_err(|code| emit_engine_error(&code, err))
    };
    let framework = match opt("--framework", ctx.stderr) {
        Ok(v) => v,
        Err(code) => return Some(code),
    };
    let package_manager = match opt("--package-manager", ctx.stderr) {
        Ok(v) => v,
        Err(code) => return Some(code),
    };
    let command_path = match opt("--test-command-json", ctx.stderr) {
        Ok(v) => v,
        Err(code) => return Some(code),
    };
    let adapter_config_path = match opt("--adapter-config", ctx.stderr) {
        Ok(v) => v,
        Err(code) => return Some(code),
    };
    let container_runtime_flag = match opt("--container-runtime", ctx.stderr) {
        Ok(v) => v,
        Err(code) => return Some(code),
    };
    let container_image_flag = match opt("--container-image", ctx.stderr) {
        Ok(v) => v,
        Err(code) => return Some(code),
    };

    let has_container_opts = container_runtime_flag.is_some() || container_image_flag.is_some();
    let invalid_combo = (flags.allow_unsafe && !flags.runtime)
        || (flags.container_probe && flags.runtime)
        || (has_container_opts && !flags.container_probe)
        || ((flags.runtime || flags.container_probe)
            && (!exclude.is_empty()
                || framework.is_some()
                || package_manager.is_some()
                || command_path.is_some()
                || adapter_config_path.is_some()));
    if invalid_combo {
        let _ = ctx.stderr.write_all(USAGE.as_bytes());
        return Some(ExitCode::from(64));
    }

    if flags.container_probe {
        return handle_doctor_container_probe(
            ctx,
            container_runtime_flag,
            container_image_flag,
            flags.json_mode,
            flags.brief_mode,
        );
    }

    let root_display = flags.root_argument.unwrap_or(".");
    let root = resolve_path_like_node(ctx.cwd, root_display);
    let root_str = root.to_string_lossy().into_owned();
    if flags.runtime {
        return handle_doctor_runtime(
            ctx,
            &root,
            &root_str,
            flags.allow_unsafe,
            flags.json_mode,
            flags.brief_mode,
            lang,
        );
    }

    let test_command = match command_path {
        None => None,
        Some(ref cp) => match read_json_input(Some(cp), ctx.cwd, ctx.stdin_cache, ctx.stderr) {
            InputOutcome::Value(v) => Some(v),
            InputOutcome::Exit(code) => return Some(code),
        },
    };
    let opts = CliInitOptions {
        dry_run: true,
        update: false,
        max_test_source_bytes: None,
        exclude: if exclude.is_empty() {
            None
        } else {
            Some(exclude)
        },
        framework,
        package_manager,
        adapter_config_path,
        test_command,
    };
    handle_doctor_static(
        ctx,
        DoctorStaticInputs {
            root: &root,
            root_display,
            root_str: &root_str,
            command_path,
            opts,
            json_mode: flags.json_mode,
            brief_mode: flags.brief_mode,
            lang,
        },
    )
}

pub(super) fn handle_init_command<WOut: Write, WErr: Write>(
    ctx: &mut EngineExecCtx<'_, WOut, WErr>,
) -> Option<ExitCode> {
    let value_flags = [
        "--adapter-config",
        "--package-manager",
        "--framework",
        "--test-command-json",
        "--exclude",
    ];
    let boolean_flags = ["--dry-run", "--json", "--update"];
    let mut root_argument = ".".to_string();
    let mut root_seen = false;
    let mut index = 1;
    while let Some(argument) = ctx.argv.get(index).map(String::as_str) {
        if value_flags.contains(&argument) {
            let value = ctx.argv.get(index + 1).map(String::as_str);
            if value.is_none() || value.is_some_and(|v| v.starts_with("--")) {
                let _ = ctx.stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            }
            index += 2;
        } else if !boolean_flags.contains(&argument) {
            if !argument.starts_with("--") && !root_seen {
                root_argument = argument.to_string();
                root_seen = true;
                index += 1;
            } else {
                let _ = ctx.stderr.write_all(USAGE.as_bytes());
                return Some(ExitCode::from(64));
            }
        } else {
            index += 1;
        }
    }
    let root = resolve_path_like_node(ctx.cwd, &root_argument);
    let root_str = root.to_string_lossy().into_owned();
    let opt = |name: &str, err: &mut WErr| {
        optional_flag_str(ctx.argv, name, None).map_err(|code| emit_engine_error(&code, err))
    };
    let command_path = match opt("--test-command-json", ctx.stderr) {
        Ok(v) => v,
        Err(code) => return Some(code),
    };
    let adapter_config_path = match opt("--adapter-config", ctx.stderr) {
        Ok(v) => v,
        Err(code) => return Some(code),
    };
    let package_manager = match opt("--package-manager", ctx.stderr) {
        Ok(v) => v,
        Err(code) => return Some(code),
    };
    let framework = match opt("--framework", ctx.stderr) {
        Ok(v) => v,
        Err(code) => return Some(code),
    };
    let exclude = repeated_flag_values(ctx.argv, "--exclude");
    let test_command = match command_path {
        None => None,
        Some(ref cp) => match read_json_input(Some(cp), ctx.cwd, ctx.stdin_cache, ctx.stderr) {
            InputOutcome::Value(v) => Some(v),
            InputOutcome::Exit(code) => return Some(code),
        },
    };
    let mut opts = CliInitOptions {
        dry_run: ctx.has_flag("--dry-run"),
        update: ctx.has_flag("--update"),
        max_test_source_bytes: None,
        exclude: if exclude.is_empty() {
            None
        } else {
            Some(exclude)
        },
        framework,
        package_manager,
        adapter_config_path,
        test_command,
    };
    if opts.update && root.join(INIT_CONFIG_FILE).is_file() {
        let recovered = recover_operator_init_options(&root);
        if opts.adapter_config_path.is_none() {
            opts.adapter_config_path = recovered.adapter_config_path;
        }
        if opts.test_command.is_none() {
            opts.test_command = recovered.test_command;
        }
    }
    let (result, _) = match initialize_repository_cli(&root_str, &opts, &mut Vec::new()) {
        Ok(pair) => pair,
        Err(err) => return Some(emit_engine_error(&err, ctx.stderr)),
    };
    let _ = write_json_value(ctx.stdout, &result);
    let status = result.get("status").and_then(Value::as_str);
    Some(match status {
        Some("BLOCKED") => ExitCode::from(3),
        Some("CONFLICT") => ExitCode::from(4),
        _ => ExitCode::SUCCESS,
    })
}
