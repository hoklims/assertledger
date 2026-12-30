//! Live orchestration qualification runner + standalone Rust mechanism digest
//! (`src/engine/qualification.ts:70-802`).

use crate::bun_native::collect_bun_native;
use crate::process::{ProcessInput, ProcessResult, run_process};
use assertledger_engine::adapters::bun_native::BunNativeInput;
use assertledger_engine::adapters::node_test_reporter::NODE_TEST_REPORTER_SOURCE;
use assertledger_engine::assets::{BUN_NATIVE_DRIVER_MJS, BUN_NATIVE_PRELOAD_MJS};
use assertledger_engine::common::{
    canonicalize, compare_ordinal, is_safe_integer, node_realpath, sha256_bytes, sha256_canonical,
    sha256_str,
};
use assertledger_engine::qualification::{
    ASSERTLEDGER_VERSION, QUALIFICATION_ADAPTER_VERSIONS, QUALIFICATION_SNAPSHOT_EXCLUDES,
    qualification_binding, qualification_file_digest, qualification_repository_digest,
    qualification_tool_digest, snapshot_inputs_from_root, validate_qualification_execution_request,
};
use indexmap::IndexMap;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use url::Url;

static QUAL_SEQ: AtomicU64 = AtomicU64::new(1);

const COMMAND_TERMINAL_OBSERVER: &str = r#"import { writeFileSync } from 'node:fs';
const output = process.env.ASSERTLEDGER_QUALIFICATION_TERMINAL_FILE;
const nonce = process.env.ASSERTLEDGER_QUALIFICATION_NONCE;
const runtime = process.versions.bun ? 'bun' : 'node';
const runtimeVersion = process.versions.bun || process.versions.node;
let exceptional = false, natural = false, explicit = false, code = null;
const persist = () => writeFileSync(output, JSON.stringify({exceptional,exitCode:code,explicit,natural,nonce,protocolVersion:'1.0.0',ready:true,runtime,runtimeVersion})+'\n');
process.on('uncaughtExceptionMonitor', () => { exceptional = true; persist(); });
process.on('beforeExit', () => { natural = true; });
process.on('exit', value => { code = value; persist(); });
const originalExit = process.exit.bind(process);
process.exit = value => { explicit = true; return originalExit(value); };
persist();
"#;

const CI_PARSER: &str = r#"
import { readFile } from "node:fs/promises";
const value = Bun.YAML.parse(await readFile(process.argv[2], "utf8"));
if (!value || typeof value !== "object" || !value.pipelines) throw new Error("CI_PIPELINES_MISSING");
const routes = {};
function object(value) { return value !== null && typeof value === "object" && !Array.isArray(value); }
function keys(value, allowed) {
  if (!object(value) || Object.keys(value).some(key => !allowed.includes(key))) throw new Error("CI_EXECUTION_FIELD_UNSUPPORTED");
}
keys(value, ["definitions", "pipelines"]);
function configuration(value, allowed) {
  keys(value, allowed);
  if (value.trigger !== undefined && !["automatic", "manual"].includes(value.trigger)) throw new Error("CI_TRIGGER_UNSUPPORTED");
  if (value.condition !== undefined && !object(value.condition)) throw new Error("CI_CONDITION_INVALID");
  const { script, steps, ...rest } = value;
  return { ...rest, condition: value.condition ?? null, trigger: value.trigger ?? "automatic" };
}
function steps(items, ancestry) {
  if (!Array.isArray(items)) throw new Error("CI_ROUTE_INVALID");
  const result = [];
  for (const [index, item] of items.entries()) {
    keys(item, ["step", "parallel", "stage"]);
    if (Object.keys(item).length !== 1) throw new Error("CI_STEP_AMBIGUOUS");
    if (item.step) {
      if (!Array.isArray(item.step.script) || !item.step.script.every(x => typeof x === "string")) throw new Error("CI_STEP_INVALID");
      const config = configuration(item.step, ["name", "script", "condition", "trigger"]);
      result.push({ name: item.step.name ?? "", commands: item.step.script, ancestry: [...ancestry, {kind: "step", index, configuration: config}] });
    } else if (item.parallel) {
      const group = Array.isArray(item.parallel) ? { steps: item.parallel } : item.parallel;
      const config = configuration(group, ["steps", "fail-fast", "condition", "trigger"]);
      result.push(...steps(group.steps, [...ancestry, {kind: "parallel", index, configuration: config}]));
    } else if (item.stage) {
      const config = configuration(item.stage, ["name", "steps", "condition", "trigger"]);
      result.push(...steps(item.stage.steps, [...ancestry, {kind: "stage", index, configuration: config}]));
    }
    else throw new Error("CI_STEP_UNSUPPORTED");
  }
  return result;
}
for (const [kind, entries] of Object.entries(value.pipelines)) {
  if (!["default", "branches", "pull-requests", "tags", "custom"].includes(kind)) throw new Error("CI_PIPELINE_KIND_UNSUPPORTED");
  if (Array.isArray(entries)) {
    if (kind !== "default") throw new Error("CI_ROUTE_KIND_INVALID");
    routes[kind] = steps(entries, [{kind: "route", route: kind}]);
  }
  else {
    if (kind === "default") throw new Error("CI_ROUTE_KIND_INVALID");
    if (!object(entries)) throw new Error("CI_ROUTE_INVALID");
    for (const [selector, items] of Object.entries(entries)) {
      const route = kind + ":" + selector;
      routes[route] = steps(items, [{kind: "route", route}]);
    }
  }
}
console.log(JSON.stringify({ ciRoutes: routes }));
"#;

const NODE_SUITE_REPORTER: &str = r#"
import path from "node:path";
import baseReporter from "./node-base.mjs";
export default async function* reporter(source) {
  const files = new Set();
  const assertionFailureFiles = new Set();
  async function* observed() {
    for await (const event of source) {
      const data = event?.data;
      if (event?.type === "test:dequeue" && data?.type === "test" && typeof data.file === "string" &&
          (typeof data.name !== "string" || path.resolve(data.name) !== path.resolve(data.file))) {
        files.add(path.relative(process.env.ASSERTLEDGER_QUALIFICATION_WORKSPACE, data.file).split(path.sep).join("/"));
      }
      if (event?.type === "test:fail" && typeof data?.file === "string" &&
          data.details?.error?.failureType === "testCodeFailure" &&
          data.details.error.cause?.code === "ERR_ASSERTION") {
        assertionFailureFiles.add(path.relative(process.env.ASSERTLEDGER_QUALIFICATION_WORKSPACE, data.file).split(path.sep).join("/"));
      }
      yield event;
    }
  }
  for await (const chunk of baseReporter(observed())) {
    yield JSON.stringify({ ...JSON.parse(chunk), testFiles: [...files].sort(), assertionFailureFiles: [...assertionFailureFiles].sort() }) + "\n";
  }
}
"#;

/// Standalone Rust mechanism digest: hashes the running executable binary + embedded adapter assets.
pub async fn qualification_mechanism_digest() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_real = node_realpath(&exe).map_err(|e| e.to_string())?;
    let identities = vec![
        json!({
            "path": "engine-rust-binary",
            "digest": qualification_file_digest(&exe_real.to_string_lossy()).await?,
        }),
        json!({
            "path": "node-test-reporter",
            "digest": sha256_str(NODE_TEST_REPORTER_SOURCE),
        }),
        json!({
            "path": "bun-native-driver",
            "digest": sha256_str(BUN_NATIVE_DRIVER_MJS),
        }),
        json!({
            "path": "bun-native-preload",
            "digest": sha256_str(BUN_NATIVE_PRELOAD_MJS),
        }),
    ];
    sha256_canonical(&Value::Array(identities))
}

fn confined_path(root: &Path, relative: &str) -> Result<PathBuf, String> {
    if relative.is_empty()
        || relative.contains('\\')
        || relative.starts_with('/')
        || relative.contains(':')
    {
        return Err("QUALIFICATION_PATH_INVALID".to_string());
    }
    let mut out = root.to_path_buf();
    for part in relative.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err("QUALIFICATION_PATH_INVALID".to_string());
        }
        out.push(part);
    }
    Ok(out)
}

fn bounded_file(file: &Path, limit: usize) -> Result<String, String> {
    let meta =
        std::fs::symlink_metadata(file).map_err(|_| "QUALIFICATION_REPORT_INVALID".to_string())?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() || (meta.len() as usize) > limit
    {
        return Err("QUALIFICATION_REPORT_INVALID".to_string());
    }
    std::fs::read_to_string(file).map_err(|_| "QUALIFICATION_REPORT_INVALID".to_string())
}

fn completed_state(result: &ProcessResult) -> &'static str {
    if result.timed_out {
        "TIMEOUT"
    } else if result.error.is_some() {
        "INFRA_ERROR"
    } else if result.signal.is_some() || result.exit_code.is_none() {
        "CRASH"
    } else {
        "COMPLETED"
    }
}

fn overlay_bytes(root: &Path, files: &[(String, Vec<u8>)]) -> Result<(), String> {
    for (rel, content) in files {
        let target = confined_path(root, rel)?;
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(&target, content).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn read_trace(
    file: &Path,
    nonce: &str,
    maximum_bytes: usize,
) -> Result<Map<String, Value>, String> {
    let text = bounded_file(file, maximum_bytes)?;
    let mut rows: Vec<(String, String)> = Vec::new();
    if !text.is_empty() {
        if !text.ends_with('\n') {
            return Err("QUALIFICATION_TRACE_INCOMPLETE".to_string());
        }
        for line in text.trim_end_matches('\n').split('\n') {
            let parsed: Value = serde_json::from_str(line)
                .map_err(|_| "QUALIFICATION_TRACE_INVALID".to_string())?;
            let obj = parsed
                .as_object()
                .ok_or_else(|| "QUALIFICATION_TRACE_INVALID".to_string())?;
            let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
            keys.sort_unstable();
            let row_nonce = obj.get("nonce").and_then(Value::as_str);
            let task = obj.get("task").and_then(Value::as_str);
            let event = obj.get("event").and_then(Value::as_str);
            if keys != ["event", "nonce", "task"]
                || row_nonce != Some(nonce)
                || task.is_none()
                || event.is_none()
            {
                return Err("QUALIFICATION_TRACE_INVALID".to_string());
            }
            if let (Some(t), Some(e)) = (task, event) {
                rows.push((t.to_string(), e.to_string()));
            }
        }
    }
    let mut executed_tasks: Vec<String> = rows
        .iter()
        .filter(|(_, e)| e == "start")
        .map(|(t, _)| t.clone())
        .collect();
    executed_tasks.sort_by(|a, b| compare_ordinal(a, b));
    let events: Vec<Value> = rows
        .iter()
        .map(|(t, e)| Value::String(format!("{t}:{e}")))
        .collect();
    let mut out = Map::new();
    out.insert(
        "executedTasks".to_string(),
        Value::Array(executed_tasks.into_iter().map(Value::String).collect()),
    );
    out.insert("events".to_string(), Value::Array(events));
    out.insert("traceDigest".to_string(), Value::String(sha256_str(&text)));
    Ok(out)
}

fn turbo_facts(root: &Path, maximum_bytes: usize) -> Result<Map<String, Value>, String> {
    let dir = root.join(".turbo").join("runs");
    let mut files: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(&dir)
        .map_err(|_| "QUALIFICATION_TURBO_SUMMARY_MISSING_OR_AMBIGUOUS".to_string())?
    {
        let entry = entry.map_err(|_| "QUALIFICATION_TURBO_SUMMARY_INVALID".to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".json") {
            files.push(name);
        }
    }
    let [summary_file] = files.as_slice() else {
        return Err("QUALIFICATION_TURBO_SUMMARY_MISSING_OR_AMBIGUOUS".to_string());
    };
    let text = bounded_file(&dir.join(summary_file), maximum_bytes)?;
    let summary: Value = serde_json::from_str(&text)
        .map_err(|_| "QUALIFICATION_TURBO_SUMMARY_INVALID".to_string())?;
    let tasks = summary
        .get("tasks")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| "QUALIFICATION_TURBO_NO_TASKS".to_string())?;

    let mut selected_tasks: Vec<String> = Vec::new();
    let mut task_hashes = Map::new();
    let mut cache = Map::new();
    for entry in tasks {
        let obj = entry
            .as_object()
            .ok_or_else(|| "QUALIFICATION_TURBO_SUMMARY_INVALID".to_string())?;
        let task_id = obj
            .get("taskId")
            .and_then(Value::as_str)
            .ok_or_else(|| "QUALIFICATION_TURBO_SUMMARY_INVALID".to_string())?;
        let hash = obj
            .get("hash")
            .and_then(Value::as_str)
            .ok_or_else(|| "QUALIFICATION_TURBO_SUMMARY_INVALID".to_string())?;
        let cache_status = obj
            .get("cache")
            .and_then(Value::as_object)
            .and_then(|c| c.get("status"))
            .and_then(Value::as_str)
            .ok_or_else(|| "QUALIFICATION_TURBO_SUMMARY_INVALID".to_string())?;
        if selected_tasks.iter().any(|t| t == task_id) {
            return Err("QUALIFICATION_TURBO_SUMMARY_INVALID".to_string());
        }
        selected_tasks.push(task_id.to_string());
        task_hashes.insert(task_id.to_string(), Value::String(hash.to_string()));
        cache.insert(task_id.to_string(), Value::String(cache_status.to_string()));
    }
    selected_tasks.sort_by(|a, b| compare_ordinal(a, b));
    let mut out = Map::new();
    out.insert(
        "selectedTasks".to_string(),
        Value::Array(selected_tasks.into_iter().map(Value::String).collect()),
    );
    out.insert("taskHashes".to_string(), Value::Object(task_hashes));
    out.insert("cache".to_string(), Value::Object(cache));
    out.insert(
        "summaryDigest".to_string(),
        Value::String(sha256_str(&text)),
    );
    Ok(out)
}

enum AdapterPrep {
    OpaqueCommand,
    Ready {
        args: Vec<String>,
        node_report: Option<PathBuf>,
        tap_report: Option<PathBuf>,
    },
}

struct ActionPaths {
    nonce: String,
    trace_path: PathBuf,
    structured_result: PathBuf,
    terminal_result: PathBuf,
}

fn prepare_action_workspace(action: &Value, root: &Path) -> Result<(), String> {
    if let Some(prep) = action.get("prepareFiles").and_then(Value::as_array) {
        let mut pairs = Vec::with_capacity(prep.len());
        for f in prep {
            let p = f
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| "QUALIFICATION_PATH_INVALID".to_string())?;
            let c = f
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(|| "QUALIFICATION_PATH_INVALID".to_string())?;
            pairs.push((p.to_string(), c.as_bytes().to_vec()));
        }
        overlay_bytes(root, &pairs)?;
    }
    if let Some(rem) = action.get("removePaths").and_then(Value::as_array) {
        for r in rem.iter().filter_map(Value::as_str) {
            let target = confined_path(root, r)?;
            if target.is_dir() {
                let _ = std::fs::remove_dir_all(&target);
            } else {
                let _ = std::fs::remove_file(&target);
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn prepare_adapter_invocation(
    adapter: &str,
    executable: &str,
    raw_args: &[String],
    mut args: Vec<String>,
    root: &Path,
    control: &Path,
    paths: &ActionPaths,
    environment: &mut IndexMap<String, String>,
    timeout_ms: u64,
    max_output_bytes: usize,
) -> Result<AdapterPrep, String> {
    let root_str = root.to_string_lossy().into_owned();
    let mut node_report: Option<PathBuf> = None;
    let mut tap_report: Option<PathBuf> = None;

    if adapter == "command" {
        let probe = run_process(ProcessInput {
            executable: executable.to_string(),
            args: vec![
                "-e".to_string(),
                "console.log(JSON.stringify({runtime:process.versions.bun?'bun':'node'}))"
                    .to_string(),
            ],
            cwd: root_str,
            environment: IndexMap::new(),
            timeout_ms,
            maximum_output_bytes: max_output_bytes,
        })
        .await?;
        let runtime_name = serde_json::from_str::<Value>(&probe.stdout.text)
            .ok()
            .and_then(|v| v.get("runtime").and_then(Value::as_str).map(String::from));
        if completed_state(&probe) != "COMPLETED"
            || probe.exit_code != Some(0)
            || probe.stdout.truncated
            || probe.stderr.truncated
            || !matches!(runtime_name.as_deref(), Some("node" | "bun"))
        {
            return Ok(AdapterPrep::OpaqueCommand);
        }
        let observer = control.join("command-terminal.mjs");
        std::fs::write(&observer, COMMAND_TERMINAL_OBSERVER).map_err(|e| e.to_string())?;
        environment.insert(
            "ASSERTLEDGER_QUALIFICATION_TERMINAL_FILE".to_string(),
            paths.terminal_result.to_string_lossy().into_owned(),
        );
        let is_node = runtime_name.as_deref() == Some("node");
        let mut prefixed = vec![
            if is_node { "--import" } else { "--preload" }.to_string(),
            if is_node {
                Url::from_file_path(&observer)
                    .map_err(|_| "QUALIFICATION_PATH_INVALID".to_string())?
                    .to_string()
            } else {
                observer.to_string_lossy().into_owned()
            },
        ];
        prefixed.extend(args);
        args = prefixed;
    } else if adapter == "node-test" {
        let rep_path = control.join(format!("{}.node.json", paths.nonce));
        let tap_path = control.join(format!("{}.tap", paths.nonce));
        let reporter = control.join("node-reporter.mjs");
        std::fs::write(control.join("node-base.mjs"), NODE_TEST_REPORTER_SOURCE)
            .map_err(|e| e.to_string())?;
        std::fs::write(&reporter, NODE_SUITE_REPORTER).map_err(|e| e.to_string())?;
        let cand_files: Vec<String> = raw_args
            .iter()
            .map(|f| confined_path(root, f).map(|p| p.to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>, _>>()?;
        environment.insert(
            "TESTFORGE_NODE_CANDIDATE_FILES".to_string(),
            serde_json::to_string(&cand_files).map_err(|e| e.to_string())?,
        );
        let rep_url = Url::from_file_path(&reporter)
            .map_err(|_| "QUALIFICATION_PATH_INVALID".to_string())?
            .to_string();
        let mut node_args = vec![
            "--test".to_string(),
            format!("--test-reporter={rep_url}"),
            format!("--test-reporter-destination={}", rep_path.display()),
            "--test-reporter=tap".to_string(),
            format!("--test-reporter-destination={}", tap_path.display()),
            "--".to_string(),
        ];
        node_args.extend(raw_args.iter().cloned());
        args = node_args;
        node_report = Some(rep_path);
        tap_report = Some(tap_path);
    } else if adapter == "ci-config" {
        let parser = control.join("ci-parser.mjs");
        std::fs::write(&parser, CI_PARSER).map_err(|e| e.to_string())?;
        let mut ci_args = vec![parser.to_string_lossy().into_owned()];
        ci_args.extend(args);
        args = ci_args;
    } else if adapter == "turbo" {
        validate_turbo_args(root, raw_args)?;
    }

    Ok(AdapterPrep::Ready {
        args,
        node_report,
        tap_report,
    })
}

fn validate_turbo_args(root: &Path, raw_args: &[String]) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(root.join(".turbo").join("runs"));
    let declared = raw_args.split(|a| a == "--").next().unwrap_or(&[]);
    let dir_flags: Vec<&String> = declared
        .iter()
        .filter(|v| *v == "--cache-dir" || v.starts_with("--cache-dir="))
        .collect();
    let cache_flags: Vec<&String> = declared
        .iter()
        .filter(|v| *v == "--cache" || v.starts_with("--cache="))
        .collect();
    let summary_flags: Vec<&String> = declared
        .iter()
        .filter(|v| *v == "--summarize" || v.starts_with("--summarize="))
        .collect();
    let dir_idx = declared.iter().position(|v| v == "--cache-dir");
    let controlled_dir = declared.iter().any(|v| v == "--cache-dir={cache}")
        || dir_idx.is_some_and(|i| declared.get(i + 1).map(String::as_str) == Some("{cache}"));
    if !matches!(summary_flags.as_slice(), [s] if s.as_str() == "--summarize")
        || dir_flags.len() != 1
        || !controlled_dir
        || !matches!(cache_flags.as_slice(), [c] if c.as_str() == "--cache=local:rw")
    {
        return Err("QUALIFICATION_TURBO_CACHE_NOT_CONTROLLED".to_string());
    }
    Ok(())
}

fn collect_node_test_facts(
    rep_path: &Path,
    tap_report: Option<&Path>,
    raw_args: &[String],
    proc_exit_code: Option<i32>,
    max_output_bytes: usize,
    state: &mut String,
    facts: &mut Map<String, Value>,
) -> Result<(), String> {
    let raw = bounded_file(rep_path, max_output_bytes)?;
    let doc: Value =
        serde_json::from_str(&raw).map_err(|_| "QUALIFICATION_NODE_REPORT_INVALID".to_string())?;
    let doc_obj = doc
        .as_object()
        .ok_or_else(|| "QUALIFICATION_NODE_REPORT_INVALID".to_string())?;
    let cand_disc = doc_obj
        .get("candidateTestsDiscovered")
        .and_then(Value::as_f64)
        .filter(|&n| is_safe_integer(n) && n >= 0.0)
        .ok_or_else(|| "QUALIFICATION_NODE_REPORT_INVALID".to_string())?;
    let cand_fail = doc_obj
        .get("candidateFailureCount")
        .and_then(Value::as_f64)
        .filter(|&n| is_safe_integer(n) && n >= 0.0)
        .ok_or_else(|| "QUALIFICATION_NODE_REPORT_INVALID".to_string())?;
    let non_cand_fail = doc_obj
        .get("nonCandidateFailureCount")
        .and_then(Value::as_f64)
        .filter(|&n| is_safe_integer(n) && n >= 0.0)
        .ok_or_else(|| "QUALIFICATION_NODE_REPORT_INVALID".to_string())?;
    let all_asserts = doc_obj
        .get("candidateFailuresAllAssertions")
        .and_then(Value::as_bool)
        .ok_or_else(|| "QUALIFICATION_NODE_REPORT_INVALID".to_string())?;
    let test_files: Vec<String> = doc_obj
        .get("testFiles")
        .and_then(Value::as_array)
        .ok_or_else(|| "QUALIFICATION_NODE_FILE_REPORT_INVALID".to_string())?
        .iter()
        .map(|v| {
            v.as_str()
                .map(String::from)
                .ok_or_else(|| "QUALIFICATION_NODE_FILE_REPORT_INVALID".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let assertion_files: Vec<String> = doc_obj
        .get("assertionFailureFiles")
        .and_then(Value::as_array)
        .ok_or_else(|| "QUALIFICATION_NODE_ASSERTION_FILE_REPORT_INVALID".to_string())?
        .iter()
        .map(|v| {
            v.as_str()
                .map(String::from)
                .ok_or_else(|| "QUALIFICATION_NODE_ASSERTION_FILE_REPORT_INVALID".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    facts.insert(
        "testFiles".to_string(),
        Value::Array(test_files.iter().cloned().map(Value::String).collect()),
    );
    facts.insert(
        "assertionFailureFiles".to_string(),
        Value::Array(assertion_files.iter().cloned().map(Value::String).collect()),
    );
    facts.insert("testsDiscovered".to_string(), Value::from(cand_disc as u64));
    if raw_args.iter().any(|f| !test_files.contains(f)) {
        *state = "NO_TESTS".to_string();
    }
    facts.insert(
        "attributed".to_string(),
        Value::Bool(cand_fail > 0.0 && non_cand_fail == 0.0 && all_asserts),
    );
    if let Some(tp) = tap_report {
        let tap = bounded_file(tp, max_output_bytes)?;
        for name in ["skipped", "cancelled", "todo"] {
            let prefix = format!("# {name} ");
            let matches: Vec<&str> = tap
                .lines()
                .filter_map(|l| l.strip_prefix(&prefix))
                .collect();
            let [only_match] = matches.as_slice() else {
                return Err("QUALIFICATION_NODE_SUMMARY_INVALID".to_string());
            };
            let count: u64 = only_match
                .trim()
                .parse()
                .map_err(|_| "QUALIFICATION_NODE_SUMMARY_INVALID".to_string())?;
            facts.insert(format!("{name}Tests"), Value::from(count));
            if count != 0 {
                *state = "COLLECTION_ERROR".to_string();
            }
        }
    }
    let test_outcome = if non_cand_fail > 0.0 || !all_asserts {
        "PROCESS_CRASH"
    } else if cand_fail > 0.0 {
        "ASSERTION_FAILURE"
    } else {
        "PASS"
    };
    facts.insert(
        "testOutcome".to_string(),
        Value::String(test_outcome.to_string()),
    );
    if cand_disc == 0.0 {
        *state = "NO_TESTS".to_string();
    } else if test_outcome == "PROCESS_CRASH"
        || (test_outcome == "PASS") != (proc_exit_code == Some(0))
    {
        *state = "COLLECTION_ERROR".to_string();
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_post_action_facts(
    adapter: &str,
    root: &Path,
    paths: &ActionPaths,
    obs_trace: bool,
    obs_report: Option<&str>,
    obs_outputs: &[String],
    max_output_bytes: usize,
    facts: &mut Map<String, Value>,
) -> Result<(), String> {
    if adapter == "command" {
        let terminal_raw = bounded_file(&paths.terminal_result, max_output_bytes)?;
        let terminal: Value = serde_json::from_str(&terminal_raw)
            .map_err(|_| "QUALIFICATION_COMMAND_TERMINAL_INVALID".to_string())?;
        if terminal_raw != format!("{}\n", canonicalize(&terminal)?)
            || terminal.get("nonce").and_then(Value::as_str) != Some(paths.nonce.as_str())
            || terminal.get("ready").and_then(Value::as_bool) != Some(true)
            || terminal.get("exceptional").and_then(Value::as_bool) != Some(false)
            || (terminal.get("natural").and_then(Value::as_bool) != Some(true)
                && terminal.get("explicit").and_then(Value::as_bool) != Some(true))
            || terminal.get("exitCode") != facts.get("exitCode")
        {
            return Err("QUALIFICATION_COMMAND_TERMINAL_INVALID".to_string());
        }
        facts.insert("terminal".to_string(), terminal);
        facts.insert(
            "terminalDigest".to_string(),
            Value::String(sha256_str(&terminal_raw)),
        );
        facts.insert(
            "terminalProvenance".to_string(),
            Value::String("ENGINE_LIFECYCLE_OBSERVED".to_string()),
        );
    }
    let exit_is_zero = facts.get("exitCode").and_then(Value::as_i64) == Some(0);
    if obs_report.is_some() || (adapter == "command" && !exit_is_zero) {
        let raw = bounded_file(&paths.structured_result, max_output_bytes)?;
        let doc: Value = serde_json::from_str(&raw)
            .map_err(|_| "QUALIFICATION_STRUCTURED_REPORT_INVALID".to_string())?;
        let doc_obj = doc
            .as_object()
            .ok_or_else(|| "QUALIFICATION_STRUCTURED_REPORT_INVALID".to_string())?;
        let mut keys: Vec<&str> = doc_obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        if raw != format!("{}\n", canonicalize(&doc)?)
            || keys != ["facts", "nonce", "protocolVersion"]
            || doc_obj.get("protocolVersion").and_then(Value::as_str) != Some("1.0.0")
            || doc_obj.get("nonce").and_then(Value::as_str) != Some(paths.nonce.as_str())
            || !doc_obj.get("facts").is_some_and(Value::is_object)
        {
            return Err("QUALIFICATION_STRUCTURED_REPORT_INVALID".to_string());
        }
        if let Some(doc_facts) = doc_obj.get("facts") {
            facts.insert("report".to_string(), doc_facts.clone());
            if adapter == "command"
                && let Some(comp) = doc_facts.as_object()
            {
                let expected_outcome = if exit_is_zero {
                    "PASS"
                } else {
                    "EXPECTED_FAILURE"
                };
                if (!exit_is_zero
                    || comp.contains_key("exitCode")
                    || comp.contains_key("commandOutcome"))
                    && (comp.get("commandOutcome").and_then(Value::as_str)
                        != Some(expected_outcome)
                        || comp.get("exitCode") != facts.get("exitCode"))
                {
                    return Err("QUALIFICATION_COMMAND_COMPLETION_INVALID".to_string());
                }
                facts.insert(
                    "commandOutcome".to_string(),
                    Value::String(expected_outcome.to_string()),
                );
            }
        }
        facts.insert(
            "reportNonce".to_string(),
            Value::String(paths.nonce.clone()),
        );
        facts.insert("reportDigest".to_string(), Value::String(sha256_str(&raw)));
        facts.insert(
            "reportProvenance".to_string(),
            Value::String("STRUCTURED_ADAPTER_REPORTED".to_string()),
        );
    }
    if obs_trace {
        let trace_facts = read_trace(&paths.trace_path, &paths.nonce, max_output_bytes)?;
        for (k, v) in trace_facts {
            facts.insert(k, v);
        }
    }
    let mut outputs = Map::new();
    for file in obs_outputs {
        let target = confined_path(root, file)?;
        match std::fs::symlink_metadata(&target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                outputs.insert(file.clone(), Value::Null);
            }
            Err(e) => return Err(e.to_string()),
            Ok(meta) => {
                if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                    return Err("INVALID_OUTPUT".to_string());
                }
                let bytes = std::fs::read(&target).map_err(|e| e.to_string())?;
                outputs.insert(file.clone(), Value::String(sha256_bytes(&bytes)));
            }
        }
    }
    facts.insert("outputs".to_string(), Value::Object(outputs));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn execute_process_action(
    adapter: &str,
    executable: &str,
    raw_args: &[String],
    substituted_args: Vec<String>,
    root: &Path,
    control: &Path,
    paths: &ActionPaths,
    environment: &mut IndexMap<String, String>,
    obs_trace: bool,
    obs_report: Option<&str>,
    obs_outputs: &[String],
    timeout_ms: u64,
    max_output_bytes: usize,
) -> Result<(String, Map<String, Value>, bool), String> {
    let mut facts = Map::new();
    let (args, node_report, tap_report, opaque_command) = match prepare_adapter_invocation(
        adapter,
        executable,
        raw_args,
        substituted_args.clone(),
        root,
        control,
        paths,
        environment,
        timeout_ms,
        max_output_bytes,
    )
    .await?
    {
        AdapterPrep::OpaqueCommand => {
            if obs_trace || !obs_outputs.is_empty() || obs_report.is_some() {
                facts.insert(
                    "terminalOutcome".to_string(),
                    Value::String("UNSUPPORTED_OBSERVATION".to_string()),
                );
                return Ok(("COLLECTION_ERROR".to_string(), facts, true));
            }
            (substituted_args, None, None, true)
        }
        AdapterPrep::Ready {
            args,
            node_report,
            tap_report,
        } => (args, node_report, tap_report, false),
    };

    let proc_res = run_process(ProcessInput {
        executable: executable.to_string(),
        args,
        cwd: root.to_string_lossy().into_owned(),
        environment: environment.clone(),
        timeout_ms,
        maximum_output_bytes: max_output_bytes,
    })
    .await?;
    let mut state = completed_state(&proc_res).to_string();
    facts.insert(
        "exitCode".to_string(),
        proc_res.exit_code.map(Value::from).unwrap_or(Value::Null),
    );
    facts.insert(
        "stdoutDigest".to_string(),
        Value::String(proc_res.stdout.digest.clone()),
    );
    facts.insert(
        "stderrDigest".to_string(),
        Value::String(proc_res.stderr.digest.clone()),
    );
    if adapter == "command" && state == "COMPLETED" && proc_res.exit_code == Some(0) {
        facts.insert(
            "commandOutcome".to_string(),
            Value::String("PASS".to_string()),
        );
    }
    if proc_res.stdout.truncated || proc_res.stderr.truncated {
        state = "COLLECTION_ERROR".to_string();
    }
    if opaque_command {
        if state == "COMPLETED" && proc_res.exit_code == Some(0) {
            facts.insert(
                "terminalProvenance".to_string(),
                Value::String("PROCESS_EXIT_ZERO".to_string()),
            );
            return Ok((state, facts, true));
        }
        let final_state = if state == "COMPLETED" {
            "COLLECTION_ERROR".to_string()
        } else {
            state
        };
        return Ok((final_state, facts, true));
    }

    if state == "COMPLETED" {
        let collect_res: Result<(), String> = if let Some(ref rep_path) = node_report {
            collect_node_test_facts(
                rep_path,
                tap_report.as_deref(),
                raw_args,
                proc_res.exit_code,
                max_output_bytes,
                &mut state,
                &mut facts,
            )
        } else if adapter == "ci-config" {
            if proc_res.exit_code != Some(0) {
                state = "COLLECTION_ERROR".to_string();
            } else if let Ok(Value::Object(ci_map)) =
                serde_json::from_str::<Value>(&proc_res.stdout.text)
            {
                for (k, v) in ci_map {
                    facts.insert(k, v);
                }
            } else {
                state = "COLLECTION_ERROR".to_string();
            }
            Ok(())
        } else if adapter == "turbo" {
            match turbo_facts(root, max_output_bytes.max(1024 * 1024)) {
                Ok(tf) => {
                    for (k, v) in tf {
                        facts.insert(k, v);
                    }
                    if proc_res.exit_code != Some(0) {
                        state = "COLLECTION_ERROR".to_string();
                    }
                    Ok(())
                }
                Err(e) => Err(e),
            }
        } else {
            Ok(())
        };
        if collect_res.is_err() {
            state = "COLLECTION_ERROR".to_string();
        }
    }

    Ok((state, facts, false))
}

async fn execute_action(
    action: &Value,
    root: &Path,
    control: &Path,
    cache: &Path,
    timeout_ms: u64,
    max_output_bytes: usize,
) -> Result<(String, Map<String, Value>), String> {
    prepare_action_workspace(action, root)?;

    let nonce = format!(
        "nonce-{}-{}",
        std::process::id(),
        QUAL_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let paths = ActionPaths {
        trace_path: control.join(format!("{nonce}.jsonl")),
        structured_result: control.join(format!("{nonce}.result.json")),
        terminal_result: control.join(format!("{nonce}.terminal.json")),
        nonce,
    };
    std::fs::write(&paths.trace_path, "").map_err(|e| e.to_string())?;

    let root_str = root.to_string_lossy().into_owned();
    let cache_str = cache.to_string_lossy().into_owned();
    let trace_str = paths.trace_path.to_string_lossy().into_owned();
    let replace_vars = |value: &str| -> String {
        value
            .replace("{cache}", &cache_str)
            .replace("{workspace}", &root_str)
            .replace("{trace}", &trace_str)
            .replace("{nonce}", &paths.nonce)
    };

    let mut environment = IndexMap::new();
    if let Some(env_obj) = action.get("environment").and_then(Value::as_object) {
        for (k, v) in env_obj {
            if let Some(vs) = v.as_str() {
                environment.insert(k.clone(), replace_vars(vs));
            }
        }
    }
    environment.insert(
        "ASSERTLEDGER_QUALIFICATION_WORKSPACE".to_string(),
        root_str.clone(),
    );
    environment.insert(
        "ASSERTLEDGER_QUALIFICATION_TRACE".to_string(),
        trace_str.clone(),
    );
    environment.insert(
        "ASSERTLEDGER_QUALIFICATION_NONCE".to_string(),
        paths.nonce.clone(),
    );
    environment.insert(
        "ASSERTLEDGER_QUALIFICATION_CACHE".to_string(),
        cache_str.clone(),
    );
    environment.insert(
        "ASSERTLEDGER_QUALIFICATION_RESULT_FILE".to_string(),
        paths.structured_result.to_string_lossy().into_owned(),
    );

    let adapter = action
        .get("adapter")
        .and_then(Value::as_str)
        .unwrap_or("command");
    let executable = action
        .get("executable")
        .and_then(Value::as_str)
        .unwrap_or("");
    let raw_args: Vec<String> = action
        .get("arguments")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let observe = action.get("observe").and_then(Value::as_object);
    let obs_trace = observe
        .and_then(|o| o.get("trace"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let obs_report = observe
        .and_then(|o| o.get("report"))
        .and_then(Value::as_str);
    let obs_outputs: Vec<String> = observe
        .and_then(|o| o.get("outputs"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let (mut state, mut facts) = if adapter == "bun-native" {
        let collected = collect_bun_native(BunNativeInput {
            executable: executable.to_string(),
            files: raw_args,
            cwd: root_str,
            environment,
            timeout_ms,
            maximum_output_bytes: max_output_bytes,
        })
        .await;
        let mut facts = match serde_json::to_value(&collected.facts) {
            Ok(Value::Object(f)) => f,
            _ => Map::new(),
        };
        if let Ok(rt) = serde_json::to_value(&collected.runtime) {
            facts.insert("adapterRuntime".to_string(), rt);
        }
        (collected.state, facts)
    } else {
        let substituted_args: Vec<String> = raw_args.iter().map(|a| replace_vars(a)).collect();
        let (st, f, early_return) = execute_process_action(
            adapter,
            executable,
            &raw_args,
            substituted_args,
            root,
            control,
            &paths,
            &mut environment,
            obs_trace,
            obs_report,
            &obs_outputs,
            timeout_ms,
            max_output_bytes,
        )
        .await?;
        if early_return {
            return Ok((st, f));
        }
        (st, f)
    };

    if state == "COMPLETED"
        && collect_post_action_facts(
            adapter,
            root,
            &paths,
            obs_trace,
            obs_report,
            &obs_outputs,
            max_output_bytes,
            &mut facts,
        )
        .is_err()
    {
        state = "COLLECTION_ERROR".to_string();
    }

    Ok((state, facts))
}

fn field_value<'a>(facts: &'a Map<String, Value>, field: &str) -> Option<&'a Value> {
    if let Some(direct) = facts.get(field) {
        return Some(direct);
    }
    let mut parts = field.split('.');
    let first = parts.next()?;
    let mut cur = facts.get(first)?;
    for part in parts {
        cur = cur.as_object()?.get(part)?;
    }
    Some(cur)
}

fn assess_obligation(
    obligation: &Value,
    worlds: &[Value],
    observations: &[Value],
    required_attempts: u64,
) -> (Value, String, bool, &'static str) {
    let obl_id = obligation
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let obl_kind = obligation
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let required = obligation
        .get("required")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let mut reasons: Vec<String> = Vec::new();
    let mut mismatches: HashSet<String> = HashSet::new();
    let mut rejected = false;

    if obl_kind == "ci-live" {
        reasons.push("LIVE_CI_OBSERVATION_MISSING".to_string());
    } else {
        let checks = obligation
            .get("checks")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for world in worlds {
            let wid = world.get("id").and_then(Value::as_str).unwrap_or("");
            let wkind = world.get("kind").and_then(Value::as_str).unwrap_or("");
            let disc = world
                .get("discriminants")
                .and_then(Value::as_array)
                .and_then(|arr| {
                    arr.iter().find(|d| {
                        d.get("obligationId").and_then(Value::as_str) == Some(obl_id.as_str())
                    })
                });
            if wkind == "TARGET" && disc.is_none() {
                continue;
            }
            for attempt in 1..=required_attempts {
                for check in &checks {
                    let cid = check.get("id").and_then(Value::as_str).unwrap_or("");
                    let aid = check.get("actionId").and_then(Value::as_str).unwrap_or("");
                    let field = check.get("field").and_then(Value::as_str).unwrap_or("");
                    let expected = check.get("expected").unwrap_or(&Value::Null);
                    let obs = observations.iter().find(|o| {
                        o.get("worldId").and_then(Value::as_str) == Some(wid)
                            && o.get("attempt").and_then(Value::as_u64) == Some(attempt)
                            && o.get("actionId").and_then(Value::as_str) == Some(aid)
                    });
                    let Some(obs) = obs else {
                        reasons.push(format!("MISSING_OBSERVATION:{wid}:{attempt}:{aid}"));
                        continue;
                    };
                    let st = obs.get("state").and_then(Value::as_str).unwrap_or("");
                    if st != "COMPLETED" {
                        reasons.push(format!("OPERATIONAL_STATE:{wid}:{attempt}:{aid}:{st}"));
                        continue;
                    }
                    let facts = obs.get("facts").and_then(Value::as_object);
                    let actual = facts.and_then(|f| field_value(f, field));
                    let matched =
                        actual.is_some_and(|a| canonicalize(a).ok() == canonicalize(expected).ok());
                    if wkind != "TARGET" && !matched {
                        rejected = true;
                        mismatches.insert(cid.to_string());
                        reasons.push(format!("BASELINE_MISMATCH:{wid}:{attempt}:{cid}"));
                    }
                }
            }
        }
    }

    reasons.sort_by(|a, b| compare_ordinal(a, b));
    reasons.dedup();
    let mut mismatch_list: Vec<String> = mismatches.into_iter().collect();
    mismatch_list.sort_by(|a, b| compare_ordinal(a, b));

    let status = if rejected {
        "REJECTED"
    } else if !reasons.is_empty() {
        "OPEN"
    } else {
        "COVERED"
    };

    let assessment = json!({
        "obligationId": obl_id,
        "kind": obl_kind,
        "required": required,
        "status": status,
        "reasons": reasons,
        "mismatchCheckIds": mismatch_list,
    });
    (assessment, obl_id, required, status)
}

fn build_qualification_receipt(
    plan: &Value,
    plan_digest: &str,
    candidate_digest: &str,
    observations: Vec<Value>,
    provenance: Value,
) -> Result<Value, String> {
    let required_attempts = plan
        .get("requiredAttempts")
        .and_then(Value::as_u64)
        .unwrap_or(2);
    let obligations = plan
        .get("obligations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let worlds = plan
        .get("worlds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut assessments = Vec::with_capacity(obligations.len());
    let mut covered_ids = Vec::new();
    let mut open_ids = Vec::new();
    let mut any_rejected = false;
    let mut any_required_open = false;

    for obligation in &obligations {
        let (assessment, obl_id, required, status) =
            assess_obligation(obligation, &worlds, &observations, required_attempts);
        match status {
            "REJECTED" => any_rejected = true,
            "OPEN" => {
                if required {
                    any_required_open = true;
                }
                open_ids.push(obl_id);
            }
            _ => covered_ids.push(obl_id),
        }
        assessments.push(assessment);
    }

    let decision = if any_rejected {
        "REJECTED"
    } else if any_required_open {
        "OPEN"
    } else {
        "QUALIFIED"
    };

    let decision_digest = sha256_canonical(&json!({
        "planDigest": plan_digest,
        "candidateDigest": candidate_digest,
        "decision": decision,
        "coveredGuaranteeIds": covered_ids,
        "openGuaranteeIds": open_ids,
        "assessments": assessments,
    }))?;

    let mut receipt = json!({
        "schemaVersion": "1.0.0",
        "plan": plan,
        "planDigest": plan_digest,
        "candidateDigest": candidate_digest,
        "observations": observations,
        "provenance": provenance,
        "externalCi": Value::Null,
        "assessments": assessments,
        "coveredGuaranteeIds": covered_ids,
        "openGuaranteeIds": open_ids,
        "decision": decision,
        "decisionDigest": decision_digest,
    });
    let artifact_digest = sha256_canonical(&receipt)?;
    if let Some(obj) = receipt.as_object_mut() {
        obj.insert("artifactDigest".to_string(), Value::String(artifact_digest));
    }
    Ok(receipt)
}

async fn verify_qualification_tools(
    root: &Path,
    actions: &[Value],
    tools: &[Value],
) -> Result<Map<String, Value>, String> {
    let mut action_executables: HashMap<String, String> = HashMap::new();
    for action in actions {
        let exec = action
            .get("executable")
            .and_then(Value::as_str)
            .ok_or_else(|| "QUALIFICATION_EXECUTABLE_NOT_ABSOLUTE".to_string())?;
        if action_executables.contains_key(exec) {
            continue;
        }
        if !Path::new(exec).is_absolute() {
            return Err("QUALIFICATION_EXECUTABLE_NOT_ABSOLUTE".to_string());
        }
        let real_exec = node_realpath(Path::new(exec)).map_err(|e| e.to_string())?;
        let digest = qualification_file_digest(&real_exec.to_string_lossy()).await?;
        let known = tools
            .iter()
            .any(|t| t.get("digest").and_then(Value::as_str) == Some(digest.as_str()));
        if !known {
            return Err("QUALIFICATION_TOOL_DIGEST_MISMATCH".to_string());
        }
        action_executables.insert(exec.to_string(), digest);
    }

    let mut executable_facts = Map::new();
    for tool in tools {
        let tool_id = tool.get("id").and_then(Value::as_str).unwrap_or("");
        let tool_digest = tool.get("digest").and_then(Value::as_str).unwrap_or("");
        let tool_version = tool.get("version").and_then(Value::as_str).unwrap_or("");
        let inferred = action_executables
            .iter()
            .find(|(_, d)| d.as_str() == tool_digest)
            .map(|(k, _)| k.clone());
        let identity_path = tool
            .get("identityPath")
            .and_then(Value::as_str)
            .map(String::from)
            .or_else(|| inferred.clone())
            .ok_or_else(|| "QUALIFICATION_TOOL_IDENTITY_MISSING".to_string())?;
        if !Path::new(&identity_path).is_absolute() {
            return Err("QUALIFICATION_TOOL_IDENTITY_MISSING".to_string());
        }
        let actual_digest = qualification_tool_digest(&identity_path).await?;
        if actual_digest != tool_digest {
            return Err("QUALIFICATION_TOOL_DIGEST_MISMATCH".to_string());
        }
        let vc = tool.get("versionCommand").and_then(Value::as_object);
        let executable = vc
            .and_then(|v| v.get("executable"))
            .and_then(Value::as_str)
            .map(String::from)
            .or(inferred)
            .ok_or_else(|| "QUALIFICATION_TOOL_PROBE_UNBOUND".to_string())?;
        if !Path::new(&executable).is_absolute() || !action_executables.contains_key(&executable) {
            return Err("QUALIFICATION_TOOL_PROBE_UNBOUND".to_string());
        }
        let args: Vec<String> = vc
            .and_then(|v| v.get("arguments"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_else(|| vec!["--version".to_string()]);
        let mut probe_env = IndexMap::new();
        if let Some(act_env) = actions
            .iter()
            .find(|a| a.get("executable").and_then(Value::as_str) == Some(executable.as_str()))
            .and_then(|a| a.get("environment"))
            .and_then(Value::as_object)
        {
            for (k, v) in act_env {
                if let Some(s) = v.as_str() {
                    probe_env.insert(k.clone(), s.to_string());
                }
            }
        }
        let probe = run_process(ProcessInput {
            executable: executable.clone(),
            args: args.clone(),
            cwd: root.to_string_lossy().into_owned(),
            environment: probe_env,
            timeout_ms: 5_000,
            maximum_output_bytes: 65_536,
        })
        .await?;
        let trimmed = probe.stdout.text.trim().trim_start_matches('v');
        if probe.exit_code != Some(0)
            || probe.timed_out
            || probe.stdout.truncated
            || trimmed != tool_version
        {
            return Err("QUALIFICATION_TOOL_VERSION_MISMATCH".to_string());
        }
        executable_facts.insert(
            tool_id.to_string(),
            json!({
                "executable": executable,
                "identityPath": identity_path,
                "digest": actual_digest,
                "version": tool_version,
                "versionArguments": args,
            }),
        );
    }
    Ok(executable_facts)
}

#[allow(clippy::too_many_arguments)]
async fn execute_qualification_worlds(
    plan: &Value,
    plan_digest: &str,
    candidate_digest: &str,
    root: &Path,
    temp_real: &Path,
    input_digest: &str,
    mechanism_digest: &str,
    input_pairs: &[(String, Vec<u8>)],
    cand_pairs: &[(String, Vec<u8>)],
    actions: &[Value],
    executable_facts: Map<String, Value>,
) -> Result<Value, String> {
    let timeout_ms = plan
        .get("timeoutMs")
        .and_then(Value::as_u64)
        .unwrap_or(30_000);
    let max_output_bytes = plan
        .get("maximumOutputBytes")
        .and_then(Value::as_u64)
        .unwrap_or(1_048_576) as usize;
    let required_attempts = plan
        .get("requiredAttempts")
        .and_then(Value::as_u64)
        .unwrap_or(2);
    let worlds = plan
        .get("worlds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut observations = Vec::new();
    for world in &worlds {
        let wid = world.get("id").and_then(Value::as_str).unwrap_or("");
        let world_pairs: Vec<(String, Vec<u8>)> = world
            .get("files")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|f| {
                        let p = f.get("path")?.as_str()?;
                        let c = f.get("content")?.as_str()?;
                        Some((p.to_string(), c.as_bytes().to_vec()))
                    })
                    .collect()
            })
            .unwrap_or_default();

        for attempt in 1..=required_attempts {
            let domain = temp_real.join(format!("{wid}-{attempt}"));
            let workspace = domain.join("workspace");
            let control = domain.join("control");
            let cache = domain.join("cache");
            std::fs::create_dir_all(&workspace).map_err(|e| e.to_string())?;
            std::fs::create_dir_all(&control).map_err(|e| e.to_string())?;
            std::fs::create_dir_all(&cache).map_err(|e| e.to_string())?;
            overlay_bytes(&workspace, input_pairs)?;
            overlay_bytes(&workspace, cand_pairs)?;
            overlay_bytes(&workspace, &world_pairs)?;

            for action in actions {
                let aid = action.get("id").and_then(Value::as_str).unwrap_or("");
                let (state, facts) = execute_action(
                    action,
                    &workspace,
                    &control,
                    &cache,
                    timeout_ms,
                    max_output_bytes,
                )
                .await?;
                let binding =
                    qualification_binding(plan_digest, candidate_digest, wid, attempt, aid)?;
                observations.push(json!({
                    "worldId": wid,
                    "attempt": attempt,
                    "actionId": aid,
                    "state": state,
                    "facts": Value::Object(facts),
                    "bindingDigest": binding,
                }));
            }
        }
    }

    if qualification_repository_digest(&root.to_string_lossy()).await? != input_digest {
        return Err("QUALIFICATION_INPUT_DIGEST_CHANGED".to_string());
    }
    if qualification_mechanism_digest().await? != mechanism_digest {
        return Err("QUALIFICATION_MECHANISM_CHANGED".to_string());
    }
    for fact in executable_facts.values() {
        let ip = fact
            .get("identityPath")
            .and_then(Value::as_str)
            .unwrap_or("");
        let dg = fact.get("digest").and_then(Value::as_str).unwrap_or("");
        if qualification_tool_digest(ip).await? != dg {
            return Err("QUALIFICATION_TOOL_DIGEST_CHANGED".to_string());
        }
    }

    let collector_digest = sha256_canonical(&json!({
        "ciParser": CI_PARSER,
        "nodeReporter": NODE_TEST_REPORTER_SOURCE,
        "commandTerminalObserver": COMMAND_TERMINAL_OBSERVER,
    }))?;
    let mut adapter_versions = Map::new();
    for &(k, v) in QUALIFICATION_ADAPTER_VERSIONS {
        adapter_versions.insert(k.to_string(), Value::String(v.to_string()));
    }
    let provenance = json!({
        "engineVersion": ASSERTLEDGER_VERSION,
        "adapterVersions": Value::Object(adapter_versions),
        "runtime": {
            "mechanismDigest": mechanism_digest,
            "platform": if cfg!(windows) { "win32" } else if cfg!(target_os = "macos") { "darwin" } else { "linux" },
            "architecture": if cfg!(target_arch = "x86_64") { "x64" } else if cfg!(target_arch = "aarch64") { "arm64" } else { std::env::consts::ARCH },
            "node": "22.0.0",
            "tools": Value::Object(executable_facts),
            "collectorDigest": collector_digest,
            "snapshotExcludes": QUALIFICATION_SNAPSHOT_EXCLUDES,
            "dependencySnapshot": "EXCLUDED_NODE_MODULES",
        },
        "executionTrust": "TRUSTED_LOCAL_UNSANDBOXED",
    });

    build_qualification_receipt(
        plan,
        plan_digest,
        candidate_digest,
        observations,
        provenance,
    )
}

/// Full live orchestration qualification runner (`src/engine/qualification.ts:648`).
pub async fn qualify_orchestration(value: Value, options: Option<Value>) -> Result<Value, String> {
    let allow_unsafe = options
        .as_ref()
        .and_then(Value::as_object)
        .and_then(|o| o.get("allowUnsafeExecution"))
        .and_then(Value::as_bool)
        == Some(true);
    if !allow_unsafe {
        return Err("QUALIFICATION_UNSAFE_EXECUTION_NOT_AUTHORIZED".to_string());
    }
    validate_qualification_execution_request(&value)?;

    let plan = value
        .get("plan")
        .ok_or_else(|| "Invalid plan".to_string())?;
    let plan_digest = value
        .get("planDigest")
        .and_then(Value::as_str)
        .ok_or_else(|| "Invalid planDigest".to_string())?;
    if sha256_canonical(plan)? != plan_digest {
        return Err("QUALIFICATION_PLAN_DIGEST_MISMATCH".to_string());
    }

    let cand_files = value
        .get("candidate")
        .and_then(|c| c.get("files"))
        .and_then(Value::as_array)
        .ok_or_else(|| "Invalid candidate".to_string())?;
    let candidate_digest = sha256_canonical(&Value::Array(cand_files.clone()))?;
    let expected_cand = plan
        .get("subject")
        .and_then(|s| s.get("candidateDigest"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if candidate_digest != expected_cand {
        return Err("QUALIFICATION_CANDIDATE_DIGEST_MISMATCH".to_string());
    }

    let allowed_paths: Vec<&str> = plan
        .get("allowedCandidatePaths")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    for f in cand_files {
        let p = f.get("path").and_then(Value::as_str).unwrap_or("");
        if !allowed_paths.contains(&p) {
            return Err("QUALIFICATION_CANDIDATE_SCOPE".to_string());
        }
    }

    let raw_root = value
        .get("root")
        .and_then(Value::as_str)
        .ok_or_else(|| "Invalid root".to_string())?;
    let root = node_realpath(Path::new(raw_root)).map_err(|e| e.to_string())?;
    let inputs = snapshot_inputs_from_root(&root)?;
    let input_entries: Vec<Value> = inputs
        .iter()
        .map(|f| json!({ "path": f.path, "digest": f.digest }))
        .collect();
    let input_digest = sha256_canonical(&Value::Array(input_entries))?;
    let expected_input = plan
        .get("subject")
        .and_then(|s| s.get("inputDigest"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if input_digest != expected_input {
        return Err("QUALIFICATION_INPUT_DIGEST_MISMATCH".to_string());
    }

    let actions = plan
        .get("actions")
        .and_then(Value::as_array)
        .ok_or_else(|| "Invalid actions".to_string())?;
    let tools = plan
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(|| "Invalid tools".to_string())?;

    let executable_facts = verify_qualification_tools(&root, actions, tools).await?;

    let seq = QUAL_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_dir = std::env::temp_dir().join(format!(
        "assertledger-orchestration-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir(&temp_dir).map_err(|e| e.to_string())?;
    let temp_real = node_realpath(&temp_dir).map_err(|e| e.to_string())?;
    let mechanism_digest = qualification_mechanism_digest().await?;

    let input_pairs: Vec<(String, Vec<u8>)> = inputs
        .iter()
        .map(|f| (f.path.clone(), f.content.clone()))
        .collect();
    let cand_pairs: Vec<(String, Vec<u8>)> = cand_files
        .iter()
        .filter_map(|f| {
            let p = f.get("path")?.as_str()?;
            let c = f.get("content")?.as_str()?;
            Some((p.to_string(), c.as_bytes().to_vec()))
        })
        .collect();

    let run_res = execute_qualification_worlds(
        plan,
        plan_digest,
        &candidate_digest,
        &root,
        &temp_real,
        &input_digest,
        &mechanism_digest,
        &input_pairs,
        &cand_pairs,
        actions,
        executable_facts,
    )
    .await;

    let _ = std::fs::remove_dir_all(&temp_real);
    run_res
}
