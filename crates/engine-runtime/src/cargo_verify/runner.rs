use super::backtrace::{BacktraceWorkspaceContext, is_rust_assertion_failure_block_with_ctx};
use super::rust_lex::{
    extract_rust_qualified_tests, extract_rust_test_names,
    workspace_shadows_rust_assertion_macro_in_roots,
};
use super::targets::{
    discover_baseline_targets_and_tests, extract_manifest_dir_from_extra_args,
    resolve_default_bin_name, resolve_inline_path_attr_host_and_prefix,
    resolve_manifest_test_target, resolve_src_module_target_kind, target_and_file_module_prefix,
};
use super::workspace_facts::{
    CargoMetadataExecCtx, PreRunCargoWorkspaceFacts, augment_pre_run_facts_with_cargo_metadata,
    collect_pre_run_cargo_workspace_facts, resolve_shadow_scan_roots,
};
use super::{
    CargoTargetKind, CargoVerifyConfig, CargoVerifyOutcome, is_safe_cargo_arg, is_safe_cargo_value,
    summarize_text,
};
use crate::container::{ContainerBackend, ContainerExecution, run_container_execution};
use crate::process::{CapturedOutput, ProcessInput, ProcessOutcome, ProcessResult, run_process};
use assertledger_engine::adapters::runtime_facts::{
    RUNTIME_FACTS_VERSION, RuntimeFacts, normalize_runtime_facts,
};
use assertledger_engine::common::sha256_bytes;
use assertledger_engine::container::{CONTAINER_OUT_DIR, CONTAINER_WORKSPACE};
use indexmap::IndexMap;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

fn detect_cargo_compile_failure(stderr: &str) -> bool {
    stderr.contains("error: could not compile ")
        || stderr.contains("error[E")
        || stderr.contains("error: failed to parse manifest")
        || stderr.contains("error: failed to select a version")
        || stderr.contains("error: no test target named")
        || stderr.contains("error: no lib target")
        || stderr.contains("error: no bin target")
}

fn count_launched_cargo_harnesses(stderr: &str) -> u64 {
    stderr
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("Running ") || l.starts_with("Doc-tests "))
        .count() as u64
}

pub(super) fn detect_cargo_harness_abort(stderr: &str, summary_count: u64) -> bool {
    if stderr.contains("process didn't exit successfully:") {
        return true;
    }
    let launched = count_launched_cargo_harnesses(stderr);
    launched > 0 && summary_count < launched
}

fn is_windows_transient_linker_lock(proc_res: &ProcessResult) -> bool {
    cfg!(windows)
        && proc_res.outcome != ProcessOutcome::Timeout
        && proc_res.outcome != ProcessOutcome::InfraError
        && proc_res.exit_code != Some(0)
        && (proc_res.stderr.text.contains("LNK1104")
            || proc_res
                .stderr
                .text
                .contains("linking with `link.exe` failed: exit code: 1104"))
}

pub(super) async fn run_cargo_exec(
    input: ProcessInput,
    container_backend: Option<&ContainerBackend>,
    workspace: &Path,
    run_dir: &Path,
) -> Result<ProcessResult, String> {
    if let Some(backend) = container_backend {
        let exec = ContainerExecution {
            workspace: workspace.to_string_lossy().into_owned(),
            reporter_source: None,
            assets: Vec::new(),
            executable: input.executable,
            args: input.args,
            environment: input.environment,
            timeout_ms: input.timeout_ms,
            maximum_output_bytes: input.maximum_output_bytes,
            result_maximum_bytes: None,
            result_files: Vec::new(),
            readonly_workspace: false,
            out_assets: Vec::new(),
        };
        let res = run_container_execution(backend, &exec, &run_dir.to_string_lossy()).await?;
        Ok(res.process)
    } else {
        run_process(input).await
    }
}

async fn run_cargo_process_with_retry(
    mut input: ProcessInput,
    fallback_target_dir: &Path,
    container_backend: Option<&ContainerBackend>,
    workspace: &Path,
    run_dir: &Path,
) -> Result<ProcessResult, String> {
    if container_backend.is_some() {
        return run_cargo_exec(input, container_backend, workspace, run_dir).await;
    }
    let mut attempt = 0u32;
    loop {
        let res = run_process(input.clone()).await?;
        if is_windows_transient_linker_lock(&res) && attempt < 2 {
            attempt += 1;
            if attempt == 2 {
                // Windows Defender can hold a scan lock on the previous attempt's linked `.exe`/`.pdb`
                // in the shared target dir; fall back to a fresh per-run target directory.
                input.environment.insert(
                    "CARGO_TARGET_DIR".to_string(),
                    fallback_target_dir.to_string_lossy().into_owned(),
                );
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(1_000)).await;
            }
            continue;
        }
        return Ok(res);
    }
}

fn extract_cargo_compile_diagnostic(stderr: &str, phase: &str) -> String {
    let lines: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let preferred = lines
        .iter()
        .find(|l| l.starts_with("error[E"))
        .or_else(|| {
            lines.iter().find(|l| {
                l.starts_with("error:")
                    && !l.starts_with("error: could not compile ")
                    && !l.starts_with("error: aborting due to")
            })
        })
        .or_else(|| lines.iter().find(|l| l.starts_with("error:")))
        .copied();
    let detail = match preferred {
        Some(line) => summarize_text(line),
        None => summarize_text(stderr),
    };
    if detail.is_empty() {
        format!("cargo-test {phase} failed to compile")
    } else {
        format!("cargo-test {phase} compile failure: {detail}")
    }
}

fn extract_cargo_crash_diagnostic(proc_res: &ProcessResult, phase: &str) -> String {
    let panic_line = proc_res
        .stderr
        .text
        .lines()
        .chain(proc_res.stdout.text.lines())
        .map(str::trim)
        .find(|l| {
            l.contains("panicked at ")
                || l.contains("process didn't exit successfully:")
                || l.contains("fatal runtime error:")
        });
    let detail = panic_line
        .map(summarize_text)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| summarize_text(&proc_res.stderr.text));
    if detail.is_empty() {
        format!(
            "cargo-test {phase} crashed (exitCode={:?}, signal={:?})",
            proc_res.exit_code, proc_res.signal
        )
    } else {
        format!(
            "cargo-test {phase} crashed (exitCode={:?}, signal={:?}): {detail}",
            proc_res.exit_code, proc_res.signal
        )
    }
}

#[derive(Debug, Default)]
pub(super) struct ParsedCargoTestOutput {
    pub(super) passed: Vec<String>,
    pub(super) failed: Vec<String>,
    pub(super) ignored: Vec<String>,
    pub(super) failure_blocks: HashMap<String, String>,
    pub(super) summary_passed: u64,
    pub(super) summary_failed: u64,
    pub(super) summary_count: u64,
}

/// Checks whether `lines[idx]` is the genuine trailing libtest `failures:` summary list
/// (i.e. `failures:` followed exclusively by indented `    <test_name>` lines, optional blank
/// lines, and a `test result: ` line), rather than a user-printed `println!("failures:")` inside
/// captured test stdout.
fn is_trailing_failures_summary_section(lines: &[&str], idx: usize) -> bool {
    if lines.get(idx).copied() != Some("failures:") {
        return false;
    }
    let Some(after) = lines.get(idx + 1..) else {
        return false;
    };
    let mut saw_indented_name = false;
    for &line in after {
        if line.starts_with("test result: ") {
            return saw_indented_name;
        }
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("    ")
            && !rest.trim().is_empty()
            && !rest.trim().contains(' ')
        {
            saw_indented_name = true;
            continue;
        }
        return false;
    }
    false
}

pub(super) fn parse_libtest_stdout(stdout: &str) -> ParsedCargoTestOutput {
    let mut out = ParsedCargoTestOutput::default();
    let lines: Vec<&str> = stdout.lines().map(|l| l.trim_end_matches('\r')).collect();
    let mut current_failure_test: Option<String> = None;
    let mut current_failure_buf = String::new();

    for (idx, &trimmed) in lines.iter().enumerate() {
        if let Some(rest) = trimmed.strip_prefix("---- ")
            && let Some(name) = rest.strip_suffix(" stdout ----")
        {
            if let Some(prev) = current_failure_test.take() {
                out.failure_blocks
                    .insert(prev, std::mem::take(&mut current_failure_buf));
            }
            current_failure_test = Some(name.trim().to_string());
            continue;
        }
        if current_failure_test.is_some() {
            if trimmed.starts_with("test result: ")
                || is_trailing_failures_summary_section(&lines, idx)
            {
                if let Some(prev) = current_failure_test.take() {
                    out.failure_blocks
                        .insert(prev, std::mem::take(&mut current_failure_buf));
                }
            } else {
                current_failure_buf.push_str(trimmed);
                current_failure_buf.push('\n');
                continue;
            }
        }

        if let Some(rest) = trimmed.strip_prefix("test ") {
            if let Some(name) = rest.strip_suffix(" ... ok") {
                let clean = name.trim();
                let clean = clean.strip_suffix(" - should panic").unwrap_or(clean);
                out.passed.push(clean.to_string());
                continue;
            }
            if let Some(name) = rest.strip_suffix(" ... FAILED") {
                let clean = name.trim();
                let clean = clean.strip_suffix(" - should panic").unwrap_or(clean);
                out.failed.push(clean.to_string());
                continue;
            }
            if let Some((name, status)) = rest.rsplit_once(" ... ")
                && status.starts_with("ignored")
            {
                let clean = name.trim();
                let clean = clean.strip_suffix(" - should panic").unwrap_or(clean);
                out.ignored.push(clean.to_string());
                continue;
            }
        }

        if let Some(rest) = trimmed.strip_prefix("test result: ")
            && let Some((_, stats)) = rest.split_once(". ")
        {
            out.summary_count += 1;
            for part in stats.split(';') {
                let p = part.trim();
                if let Some(num) = p.strip_suffix(" passed")
                    && let Ok(v) = num.trim().parse::<u64>()
                {
                    out.summary_passed = out.summary_passed.saturating_add(v);
                } else if let Some(num) = p.strip_suffix(" failed")
                    && let Ok(v) = num.trim().parse::<u64>()
                {
                    out.summary_failed = out.summary_failed.saturating_add(v);
                }
            }
        }
    }

    if let Some(prev) = current_failure_test.take() {
        out.failure_blocks.insert(prev, current_failure_buf);
    }
    out
}

fn push_common_cargo_args(
    args: &mut Vec<String>,
    cfg: &CargoVerifyConfig<'_>,
) -> Result<(), String> {
    if let Some(pkg) = cfg.package {
        if !is_safe_cargo_value(pkg) {
            return Err("CARGO_PACKAGE_INVALID".to_string());
        }
        args.push("-p".to_string());
        args.push(pkg.to_string());
    }
    for extra in cfg.extra_args {
        if !is_safe_cargo_arg(extra) {
            return Err("CARGO_EXTRA_ARG_INVALID".to_string());
        }
        args.push(extra.clone());
    }
    Ok(())
}

fn push_target_kind_args(args: &mut Vec<String>, target_kind: &CargoTargetKind) {
    match target_kind {
        CargoTargetKind::Integration(stem) => {
            args.push("--test".to_string());
            args.push(stem.clone());
        }
        CargoTargetKind::Lib => {
            args.push("--lib".to_string());
        }
        CargoTargetKind::Bin(stem) => {
            args.push("--bin".to_string());
            args.push(stem.clone());
        }
        CargoTargetKind::Bins => {
            args.push("--bins".to_string());
        }
    }
}

fn build_cargo_env(
    cfg: &CargoVerifyConfig<'_>,
    env_map: &IndexMap<String, String>,
    run_dir: &Path,
    container_backend: Option<&ContainerBackend>,
) -> IndexMap<String, String> {
    let mut env = if let Some(backend) = container_backend {
        let mut container_env = IndexMap::new();
        let declared_env_names: HashSet<&str> = backend
            .isolation
            .environment
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        for (k, v) in [
            ("HOME", "/tmp"),
            ("TMPDIR", "/tmp"),
            ("CARGO_BUILD_JOBS", "2"),
        ] {
            if !declared_env_names.contains(k) {
                container_env.insert(k.to_string(), v.to_string());
            }
        }
        container_env.insert(
            "CARGO_TARGET_DIR".to_string(),
            format!("{CONTAINER_OUT_DIR}/cargo-target"),
        );
        container_env.insert("CARGO_NET_OFFLINE".to_string(), "true".to_string());
        container_env
    } else {
        let run_target_dir = cfg
            .shared_target_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(|| run_dir.join("cargo-target"));
        let mut local_env = env_map.clone();
        local_env.insert(
            "CARGO_TARGET_DIR".to_string(),
            run_target_dir.to_string_lossy().into_owned(),
        );
        local_env
    };
    env.insert("CARGO_INCREMENTAL".to_string(), "0".to_string());
    env.insert("CARGO_TERM_COLOR".to_string(), "never".to_string());
    env.insert("RUST_BACKTRACE".to_string(), "1".to_string());
    env.insert("CARGO_PROFILE_TEST_DEBUG".to_string(), "2".to_string());
    env.insert("CARGO_PROFILE_TEST_STRIP".to_string(), "none".to_string());
    env
}

#[derive(Default)]
struct CandidateTargetGroup {
    exact_names: Vec<String>,
    sources: Vec<(String, String)>,
    source_test_names: BTreeMap<String, Vec<String>>,
}

#[derive(Default)]
struct CandidatePlan {
    discovered_base_targets: Vec<CargoTargetKind>,
    target_groups: BTreeMap<CargoTargetKind, CandidateTargetGroup>,
    cand_sources: Vec<(String, String)>,
    cand_skip_names: Vec<String>,
}

fn resolve_candidate_file_target(
    cfg: &CargoVerifyConfig<'_>,
    canonical_workspace: &Path,
    rel_path: &str,
) -> Option<(String, CargoTargetKind, Vec<String>)> {
    let manifest_resolved = resolve_manifest_test_target(canonical_workspace, rel_path);
    let inline_resolved = if manifest_resolved.is_none() {
        resolve_inline_path_attr_host_and_prefix(canonical_workspace, rel_path)
    } else {
        None
    };
    let group_key = inline_resolved
        .as_ref()
        .map(|(host, _, _)| host.clone())
        .unwrap_or_else(|| rel_path.replace('\\', "/"));
    let (mut target_kind, file_prefix) = manifest_resolved
        .clone()
        .or_else(|| inline_resolved.map(|(_, kind, prefix)| (kind, prefix)))
        .or_else(|| target_and_file_module_prefix(rel_path))?;
    if manifest_resolved.is_none()
        && matches!(target_kind, CargoTargetKind::Integration(_))
        && let Some(configured_target) = cfg.test_target
        && is_safe_cargo_value(configured_target)
    {
        target_kind = CargoTargetKind::Integration(configured_target.to_string());
    } else if target_kind == CargoTargetKind::Bins
        && let Some(bin_name) = resolve_default_bin_name(canonical_workspace, rel_path)
    {
        target_kind = CargoTargetKind::Bin(bin_name);
    } else if target_kind == CargoTargetKind::Lib && !file_prefix.is_empty() {
        target_kind = resolve_src_module_target_kind(canonical_workspace, rel_path, &file_prefix);
    }
    Some((group_key, target_kind, file_prefix))
}

fn collect_candidate_plan(
    cfg: &CargoVerifyConfig<'_>,
    cand_files: &[Value],
    canonical_workspace: &Path,
    is_container: bool,
) -> Result<CandidatePlan, String> {
    let mut plan = CandidatePlan::default();
    let mut cand_rel_set: HashSet<String> = HashSet::new();
    for f in cand_files {
        if let Some(rel_path) = f.get("path").and_then(Value::as_str) {
            let norm = rel_path.replace('\\', "/");
            let norm = norm.trim_start_matches("./").to_string();
            cand_rel_set.insert(if !is_container && cfg!(windows) {
                norm.to_ascii_lowercase()
            } else {
                norm
            });
        }
    }
    let (discovered_base_targets, baseline_target_tests, _) =
        discover_baseline_targets_and_tests(canonical_workspace, cfg.base_tests, &cand_rel_set);
    plan.discovered_base_targets = discovered_base_targets;

    for f in cand_files {
        let Some(rel_path) = f.get("path").and_then(Value::as_str) else {
            continue;
        };
        let Some(content) = f.get("content").and_then(Value::as_str) else {
            continue;
        };
        plan.cand_sources
            .push((rel_path.to_string(), content.to_string()));
        let Some((group_key, target_kind, file_prefix)) =
            resolve_candidate_file_target(cfg, canonical_workspace, rel_path)
        else {
            if !extract_rust_test_names(content).is_empty() {
                return Err("CARGO_CANDIDATE_TESTS_NOT_DISCOVERED".to_string());
            }
            continue;
        };
        let qualified = extract_rust_qualified_tests(&file_prefix, content);
        let group = plan.target_groups.entry(target_kind.clone()).or_default();
        group
            .sources
            .push((rel_path.to_string(), content.to_string()));
        let mut source_test_names = Vec::new();
        for qname in qualified {
            if !baseline_target_tests.contains(&(target_kind.clone(), qname.clone())) {
                if group.exact_names.contains(&qname) {
                    let same_host_group = group
                        .source_test_names
                        .get(&group_key)
                        .is_some_and(|names| names.contains(&qname))
                        || source_test_names.contains(&qname);
                    if !same_host_group {
                        return Err("CARGO_CANDIDATE_TESTS_NOT_DISCOVERED".to_string());
                    }
                    if !source_test_names.contains(&qname) {
                        source_test_names.push(qname);
                    }
                    continue;
                }
                group.exact_names.push(qname.clone());
                source_test_names.push(qname.clone());
                if !cfg.base_tests.iter().any(|b| b.contains(&qname))
                    && !plan.cand_skip_names.contains(&qname)
                {
                    plan.cand_skip_names.push(qname);
                }
            }
        }
        if !extract_rust_test_names(content).is_empty() {
            if source_test_names.is_empty() {
                return Err("CARGO_CANDIDATE_TESTS_NOT_DISCOVERED".to_string());
            }
            let entry = group.source_test_names.entry(group_key).or_default();
            for name in source_test_names {
                if !entry.contains(&name) {
                    entry.push(name);
                }
            }
        }
    }
    plan.cand_skip_names.sort();
    Ok(plan)
}

#[derive(Clone, Copy)]
enum CargoPassKind {
    Base,
    Candidate,
}

struct CombinedRunState {
    total_duration_ms: u64,
    combined_stdout: Vec<u8>,
    combined_stderr: Vec<u8>,
}

impl CombinedRunState {
    fn outcome(
        &self,
        outcome: &str,
        tests_discovered: u64,
        candidate_tests_discovered: u64,
        exit_code: Option<i32>,
        diagnostic: String,
    ) -> CargoVerifyOutcome {
        CargoVerifyOutcome {
            outcome: outcome.to_string(),
            tests_discovered,
            candidate_tests_discovered,
            attributed: false,
            duration_ms: self.total_duration_ms,
            exit_code,
            stdout_digest: sha256_bytes(&self.combined_stdout),
            stderr_digest: sha256_bytes(&self.combined_stderr),
            diagnostic: Some(diagnostic),
        }
    }
}

enum PassParseResult {
    Parsed(ParsedCargoTestOutput),
    Early(Box<CargoVerifyOutcome>),
}

fn parse_and_validate_cargo_pass(
    pass: CargoPassKind,
    executable: &str,
    timeout_ms: u64,
    proc_res: &ProcessResult,
    state: &CombinedRunState,
    discovered: (u64, u64),
) -> PassParseResult {
    let (tests_discovered, candidate_tests_discovered) = discovered;
    let (run_label, harness_label) = match pass {
        CargoPassKind::Base => ("base run", "base harness"),
        CargoPassKind::Candidate => ("candidate run", "candidate harness"),
    };
    if proc_res.outcome == ProcessOutcome::Timeout {
        return PassParseResult::Early(Box::new(state.outcome(
            "TIMEOUT",
            tests_discovered,
            candidate_tests_discovered,
            proc_res.exit_code,
            format!(
                "cargo-test {run_label} timed out after {timeout_ms}ms (pass --timeout-ms or increase budgets.timeoutMsPerExecution)"
            ),
        )));
    }
    if proc_res.outcome == ProcessOutcome::InfraError {
        let reason = proc_res
            .error
            .clone()
            .unwrap_or_else(|| "process spawn failed".to_string());
        let diag = match pass {
            CargoPassKind::Base => format!(
                "cargo-test failed to launch '{executable}': {reason} (check executable and PATH/CARGO_HOME/RUSTUP_HOME in environmentAllowlist)"
            ),
            CargoPassKind::Candidate => {
                format!("cargo-test candidate run failed to launch: {reason}")
            }
        };
        return PassParseResult::Early(Box::new(state.outcome(
            "INFRA_ERROR",
            tests_discovered,
            candidate_tests_discovered,
            proc_res.exit_code,
            diag,
        )));
    }
    if proc_res.signal.is_some() || proc_res.exit_code.is_none() {
        return PassParseResult::Early(Box::new(state.outcome(
            "PROCESS_CRASH",
            tests_discovered,
            candidate_tests_discovered,
            proc_res.exit_code,
            extract_cargo_crash_diagnostic(proc_res, run_label),
        )));
    }
    if proc_res.exit_code != Some(0) && detect_cargo_compile_failure(&proc_res.stderr.text) {
        return PassParseResult::Early(Box::new(state.outcome(
            "COMPILE_FAILURE",
            0,
            0,
            proc_res.exit_code,
            extract_cargo_compile_diagnostic(&proc_res.stderr.text, run_label),
        )));
    }
    let parsed = parse_libtest_stdout(&proc_res.stdout.text);
    if detect_cargo_harness_abort(&proc_res.stderr.text, parsed.summary_count) {
        return PassParseResult::Early(Box::new(state.outcome(
            "PROCESS_CRASH",
            tests_discovered,
            candidate_tests_discovered,
            proc_res.exit_code,
            extract_cargo_crash_diagnostic(proc_res, harness_label),
        )));
    }
    if parsed.summary_count == 0
        || (parsed.passed.len() as u64) != parsed.summary_passed
        || (parsed.failed.len() as u64) != parsed.summary_failed
    {
        let stderr_hint = summarize_text(&proc_res.stderr.text);
        let diag = match pass {
            CargoPassKind::Base if stderr_hint.is_empty() => format!(
                "cargo-test base run produced invalid/truncated libtest output (exitCode={:?})",
                proc_res.exit_code
            ),
            CargoPassKind::Base => format!(
                "cargo-test base run produced invalid/truncated libtest output (exitCode={:?}); stderr: {stderr_hint}",
                proc_res.exit_code
            ),
            CargoPassKind::Candidate => format!(
                "cargo-test candidate run produced invalid/truncated libtest output (exitCode={:?}; stderr={stderr_hint})",
                proc_res.exit_code
            ),
        };
        return PassParseResult::Early(Box::new(state.outcome(
            "INFRA_ERROR",
            tests_discovered,
            candidate_tests_discovered,
            proc_res.exit_code,
            diag,
        )));
    }
    PassParseResult::Parsed(parsed)
}

struct CandidatePassSummary {
    candidate_tests_discovered: u64,
    candidate_failure_count: u64,
    candidate_owned_failures: u64,
    macro_shadowed: bool,
}

struct CargoPassContext<'a> {
    cfg: &'a CargoVerifyConfig<'a>,
    cwd: &'a str,
    env: &'a IndexMap<String, String>,
    timeout_ms: u64,
    max_output_bytes: usize,
    container_backend: Option<&'a ContainerBackend>,
    canonical_workspace: &'a Path,
    attribution_workspace: &'a Path,
    run_dir: &'a Path,
    manifest_dir: Option<&'a str>,
    pre_run_facts: Option<&'a PreRunCargoWorkspaceFacts>,
}

enum CandidatePassOutcome {
    Summary(CandidatePassSummary),
    Early(Box<CargoVerifyOutcome>),
}

async fn execute_candidate_pass(
    ctx: &CargoPassContext<'_>,
    plan: CandidatePlan,
    base_executed: u64,
    state: &mut CombinedRunState,
    final_exit_code: &mut Option<i32>,
) -> Result<CandidatePassOutcome, String> {
    let shadow_scan_roots =
        resolve_shadow_scan_roots(ctx.cfg, ctx.canonical_workspace, ctx.pre_run_facts);
    let macro_shadowed = workspace_shadows_rust_assertion_macro_in_roots(
        ctx.canonical_workspace,
        shadow_scan_roots.as_deref(),
        &plan.cand_sources,
    );
    let mut summary = CandidatePassSummary {
        candidate_tests_discovered: 0,
        candidate_failure_count: 0,
        candidate_owned_failures: 0,
        macro_shadowed,
    };

    for (
        target_kind,
        CandidateTargetGroup {
            mut exact_names,
            sources: target_sources,
            source_test_names,
        },
    ) in plan.target_groups
    {
        exact_names.sort();
        exact_names.dedup();
        if exact_names.is_empty() {
            continue;
        }
        let mut cand_args: Vec<String> = vec!["test".to_string(), "--no-fail-fast".to_string()];
        push_common_cargo_args(&mut cand_args, ctx.cfg)?;
        push_target_kind_args(&mut cand_args, &target_kind);
        cand_args.push("--".to_string());
        cand_args.push("--test-threads=1".to_string());
        cand_args.push("--exact".to_string());
        cand_args.extend(exact_names.iter().cloned());

        let fallback_cand_target = ctx.run_dir.join("cargo-target-cand-unlocked");
        let cand_proc = run_cargo_process_with_retry(
            ProcessInput {
                executable: ctx.cfg.executable.to_string(),
                args: cand_args,
                cwd: ctx.cwd.to_string(),
                environment: ctx.env.clone(),
                timeout_ms: ctx.timeout_ms,
                maximum_output_bytes: ctx.max_output_bytes,
            },
            &fallback_cand_target,
            ctx.container_backend,
            ctx.canonical_workspace,
            ctx.run_dir,
        )
        .await?;

        state.total_duration_ms = state
            .total_duration_ms
            .saturating_add(cand_proc.duration_ms);
        state
            .combined_stdout
            .extend_from_slice(cand_proc.stdout.text.as_bytes());
        state
            .combined_stderr
            .extend_from_slice(cand_proc.stderr.text.as_bytes());
        if *final_exit_code == Some(0) && cand_proc.exit_code != Some(0) {
            *final_exit_code = cand_proc.exit_code;
        }

        let cand_parsed = match parse_and_validate_cargo_pass(
            CargoPassKind::Candidate,
            ctx.cfg.executable,
            ctx.timeout_ms,
            &cand_proc,
            state,
            (
                base_executed + summary.candidate_tests_discovered,
                summary.candidate_tests_discovered,
            ),
        ) {
            PassParseResult::Parsed(parsed) => parsed,
            PassParseResult::Early(early_outcome) => {
                return Ok(CandidatePassOutcome::Early(early_outcome));
            }
        };

        if source_test_names.values().any(|names| {
            !names
                .iter()
                .any(|name| cand_parsed.passed.contains(name) || cand_parsed.failed.contains(name))
        }) {
            return Err("CARGO_CANDIDATE_TESTS_NOT_DISCOVERED".to_string());
        }
        let exact_set: HashSet<&str> = exact_names.iter().map(String::as_str).collect();
        for name in &cand_parsed.passed {
            if exact_set.contains(name.as_str()) {
                summary.candidate_tests_discovered += 1;
            }
        }
        for name in &cand_parsed.failed {
            if exact_set.contains(name.as_str()) {
                summary.candidate_tests_discovered += 1;
                summary.candidate_failure_count += 1;
                if let Some(block) = cand_parsed.failure_blocks.get(name)
                    && is_rust_assertion_failure_block_with_ctx(
                        name,
                        block,
                        &target_sources,
                        macro_shadowed,
                        &BacktraceWorkspaceContext {
                            disk_workspace: Some(ctx.canonical_workspace),
                            report_workspace: Some(ctx.attribution_workspace),
                            manifest_dir: ctx.manifest_dir,
                            pre_run_facts: ctx.pre_run_facts,
                        },
                    )
                {
                    summary.candidate_owned_failures += 1;
                }
            } else {
                summary.candidate_failure_count += 1;
            }
        }
    }
    Ok(CandidatePassOutcome::Summary(summary))
}

fn finalize_cargo_outcome(
    has_candidate: bool,
    base_counts: (u64, u64),
    cand_summary: CandidatePassSummary,
    final_exit_code: Option<i32>,
    state: &CombinedRunState,
) -> Result<CargoVerifyOutcome, String> {
    let (base_executed, non_candidate_failure_count) = base_counts;
    let total_executed = base_executed + cand_summary.candidate_tests_discovered;
    let candidate_failures_all_assertions = cand_summary.candidate_failure_count > 0
        && cand_summary.candidate_owned_failures == cand_summary.candidate_failure_count;

    let facts = RuntimeFacts {
        facts_version: RUNTIME_FACTS_VERSION.to_string(),
        report_valid: true,
        has_candidate,
        process_exited_zero: final_exit_code == Some(0),
        candidate_tests_discovered: cand_summary.candidate_tests_discovered as f64,
        non_candidate_failure_count: non_candidate_failure_count as f64,
        candidate_collection_failure_count: 0.0,
        candidate_compile_failure_count: 0.0,
        candidate_failure_count: cand_summary.candidate_failure_count as f64,
        candidate_failures_all_assertions,
    };
    let normalized = normalize_runtime_facts(&facts)?;

    Ok(CargoVerifyOutcome {
        outcome: normalized.outcome.as_str().to_string(),
        tests_discovered: total_executed,
        candidate_tests_discovered: cand_summary.candidate_tests_discovered,
        attributed: normalized.attributed,
        duration_ms: state.total_duration_ms,
        exit_code: final_exit_code,
        stdout_digest: sha256_bytes(&state.combined_stdout),
        stderr_digest: sha256_bytes(&state.combined_stderr),
        diagnostic: if normalized.outcome.as_str() == "INFRA_ERROR" {
            Some(format!(
                "cargo-test normalized to INFRA_ERROR (exitCode={:?}, tests={total_executed}, candTests={})",
                final_exit_code, cand_summary.candidate_tests_discovered
            ))
        } else if normalized.outcome.as_str() == "PROCESS_CRASH"
            && cand_summary.candidate_failure_count > 0
            && !candidate_failures_all_assertions
        {
            Some(format!(
                "cargo-test candidate failure was not attributed to a candidate assertion macro (macroShadowed={}, candidateFailures={}, ownedAssertions={})",
                cand_summary.macro_shadowed,
                cand_summary.candidate_failure_count,
                cand_summary.candidate_owned_failures
            ))
        } else {
            None
        },
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "Preserves public execute_cargo_test_observation API signature"
)]
pub async fn execute_cargo_test_observation(
    cfg: &CargoVerifyConfig<'_>,
    cand_files: &[Value],
    has_candidate: bool,
    workspace: &Path,
    run_dir: &Path,
    env_map: &IndexMap<String, String>,
    timeout_ms: u64,
    max_output_bytes: usize,
) -> Result<CargoVerifyOutcome, String> {
    execute_cargo_test_observation_with_backend(
        cfg,
        cand_files,
        has_candidate,
        workspace,
        run_dir,
        env_map,
        timeout_ms,
        max_output_bytes,
        None,
    )
    .await
}

fn build_base_pass_args(
    cfg: &CargoVerifyConfig<'_>,
    has_candidate: bool,
    plan: &CandidatePlan,
) -> Result<Vec<String>, String> {
    let mut base_args: Vec<String> = vec!["test".to_string(), "--no-fail-fast".to_string()];
    push_common_cargo_args(&mut base_args, cfg)?;
    if let Some(target) = cfg.test_target {
        if !is_safe_cargo_value(target) {
            return Err("CARGO_TEST_TARGET_INVALID".to_string());
        }
        base_args.push("--test".to_string());
        base_args.push(target.to_string());
    } else if has_candidate && !plan.discovered_base_targets.is_empty() {
        for base_target in &plan.discovered_base_targets {
            push_target_kind_args(&mut base_args, base_target);
        }
    }
    base_args.push("--".to_string());
    base_args.push("--test-threads=1".to_string());
    for skip_name in &plan.cand_skip_names {
        base_args.push("--skip".to_string());
        base_args.push(skip_name.clone());
    }
    base_args.extend(cfg.base_tests.iter().cloned());
    Ok(base_args)
}

async fn collect_or_reuse_pre_run_facts(
    ctx: &CargoMetadataExecCtx<'_>,
) -> Result<Option<PreRunCargoWorkspaceFacts>, String> {
    if ctx.cfg.precomputed_workspace_facts.is_some() {
        return Ok(None);
    }
    let mut facts = collect_pre_run_cargo_workspace_facts(ctx.canonical_workspace);
    augment_pre_run_facts_with_cargo_metadata(&mut facts, ctx).await?;
    Ok(Some(facts))
}

struct BasePassOutput {
    base_executed: u64,
    non_candidate_failure_count: u64,
    final_exit_code: Option<i32>,
    state: CombinedRunState,
}

enum BasePassOutcome {
    Passed(BasePassOutput),
    Early(Box<CargoVerifyOutcome>),
}

async fn execute_base_pass(
    ctx: &CargoPassContext<'_>,
    has_candidate: bool,
    plan: &CandidatePlan,
) -> Result<BasePassOutcome, String> {
    let base_args = build_base_pass_args(ctx.cfg, has_candidate, plan)?;
    let fallback_base_target = ctx.run_dir.join("cargo-target-base-unlocked");
    let base_proc = run_cargo_process_with_retry(
        ProcessInput {
            executable: ctx.cfg.executable.to_string(),
            args: base_args,
            cwd: ctx.cwd.to_string(),
            environment: ctx.env.clone(),
            timeout_ms: ctx.timeout_ms,
            maximum_output_bytes: ctx.max_output_bytes,
        },
        &fallback_base_target,
        ctx.container_backend,
        ctx.canonical_workspace,
        ctx.run_dir,
    )
    .await?;

    let state = CombinedRunState {
        total_duration_ms: base_proc.duration_ms,
        combined_stdout: base_proc.stdout.text.as_bytes().to_vec(),
        combined_stderr: base_proc.stderr.text.as_bytes().to_vec(),
    };
    let base_parsed = match parse_and_validate_cargo_pass(
        CargoPassKind::Base,
        ctx.cfg.executable,
        ctx.timeout_ms,
        &base_proc,
        &state,
        (0, 0),
    ) {
        PassParseResult::Parsed(parsed) => parsed,
        PassParseResult::Early(early_outcome) => return Ok(BasePassOutcome::Early(early_outcome)),
    };

    Ok(BasePassOutcome::Passed(BasePassOutput {
        base_executed: (base_parsed.passed.len() + base_parsed.failed.len()) as u64,
        non_candidate_failure_count: base_parsed.failed.len() as u64,
        final_exit_code: base_proc.exit_code,
        state,
    }))
}

#[expect(
    clippy::too_many_arguments,
    reason = "Preserves public execute_cargo_test_observation_with_backend API signature"
)]
pub async fn execute_cargo_test_observation_with_backend(
    cfg: &CargoVerifyConfig<'_>,
    cand_files: &[Value],
    has_candidate: bool,
    workspace: &Path,
    run_dir: &Path,
    env_map: &IndexMap<String, String>,
    timeout_ms: u64,
    max_output_bytes: usize,
    container_backend: Option<&ContainerBackend>,
) -> Result<CargoVerifyOutcome, String> {
    if cfg.base_tests.is_empty() {
        return Ok(CargoVerifyOutcome {
            outcome: "NO_TEST_DISCOVERED".to_string(),
            tests_discovered: 0,
            candidate_tests_discovered: 0,
            attributed: false,
            duration_ms: 0,
            exit_code: Some(0),
            stdout_digest: CapturedOutput::empty().digest,
            stderr_digest: CapturedOutput::empty().digest,
            diagnostic: None,
        });
    }

    let is_container = container_backend.is_some();
    let env = build_cargo_env(cfg, env_map, run_dir, container_backend);
    let canonical_workspace = assertledger_engine::common::node_realpath(workspace)
        .unwrap_or_else(|_| workspace.to_path_buf());
    let attribution_workspace: &Path = if is_container {
        Path::new(CONTAINER_WORKSPACE)
    } else {
        &canonical_workspace
    };
    let cwd = canonical_workspace.to_string_lossy().into_owned();
    let manifest_dir = extract_manifest_dir_from_extra_args(cfg.extra_args, &canonical_workspace);
    let owned_pre_run_facts = if has_candidate {
        let meta_ctx = CargoMetadataExecCtx {
            cfg,
            canonical_workspace: &canonical_workspace,
            attribution_workspace,
            cwd: &cwd,
            env: &env,
            timeout_ms,
            container_backend,
            run_dir,
        };
        collect_or_reuse_pre_run_facts(&meta_ctx).await?
    } else {
        None
    };
    let pre_run_facts = if has_candidate {
        cfg.precomputed_workspace_facts
            .or(owned_pre_run_facts.as_ref())
    } else {
        None
    };

    let plan = if has_candidate {
        collect_candidate_plan(cfg, cand_files, &canonical_workspace, is_container)?
    } else {
        CandidatePlan::default()
    };

    let pass_ctx = CargoPassContext {
        cfg,
        cwd: &cwd,
        env: &env,
        timeout_ms,
        max_output_bytes,
        container_backend,
        canonical_workspace: &canonical_workspace,
        attribution_workspace,
        run_dir,
        manifest_dir: manifest_dir.as_deref(),
        pre_run_facts,
    };

    let BasePassOutput {
        base_executed,
        non_candidate_failure_count,
        mut final_exit_code,
        mut state,
    } = match execute_base_pass(&pass_ctx, has_candidate, &plan).await? {
        BasePassOutcome::Passed(out) => out,
        BasePassOutcome::Early(early_outcome) => return Ok(*early_outcome),
    };

    let cand_summary = if has_candidate {
        match execute_candidate_pass(
            &pass_ctx,
            plan,
            base_executed,
            &mut state,
            &mut final_exit_code,
        )
        .await?
        {
            CandidatePassOutcome::Summary(summary) => summary,
            CandidatePassOutcome::Early(early_outcome) => return Ok(*early_outcome),
        }
    } else {
        CandidatePassSummary {
            candidate_tests_discovered: 0,
            candidate_failure_count: 0,
            candidate_owned_failures: 0,
            macro_shadowed: false,
        }
    };

    finalize_cargo_outcome(
        has_candidate,
        (base_executed, non_candidate_failure_count),
        cand_summary,
        final_exit_code,
        &state,
    )
}
