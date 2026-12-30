#![forbid(unsafe_code)]
#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "Integration test fixture helpers"
)]

use assertledger_core::evidence::replay_evidence_manifest;
use assertledger_engine::container::read_container_named_file_archive;
use assertledger_engine::git_regression::{GitRegressionContainerOptions, GitRegressionOptions};
use assertledger_engine_runtime::container::probe_container_runtime;
use assertledger_engine_runtime::git_regression::{
    GitRegressionExecOptions, qualify_git_regression_v2_with_exec,
};
use assertledger_engine_runtime::verify::{
    VerifyCampaignOptions, verify_campaign_with_diagnostics,
};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

const PINNED_DIGEST: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const PINNED_IMAGE: &str =
    "oven/bun@sha256:1111111111111111111111111111111111111111111111111111111111111111";

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "assertledger-container-iso-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(&p, content).expect("write file");
}

fn git_ok(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "AssertLedger Test")
        .env("GIT_AUTHOR_EMAIL", "test@assertledger.local")
        .env("GIT_COMMITTER_NAME", "AssertLedger Test")
        .env("GIT_COMMITTER_EMAIL", "test@assertledger.local")
        .output()
        .expect("spawn git");
    assert!(
        output.status.success(),
        "git {:?} failed: stdout={}, stderr={}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn build_single_entry_tar(name: &str, entry_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 512];
    let nb = name.as_bytes();
    header[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
    let mode = b"0000644\0";
    header[100..108].copy_from_slice(mode);
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", payload.len());
    header[124..136].copy_from_slice(size_oct.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].fill(0x20);
    header[156] = entry_type;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let chk: u64 = header.iter().map(|&b| u64::from(b)).sum();
    let chk_str = format!("{chk:06o}\0 ");
    header[148..156].copy_from_slice(&chk_str.as_bytes()[..8]);

    let mut out = Vec::new();
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    let pad = (512 - (payload.len() % 512)) % 512;
    out.extend(std::iter::repeat_n(0u8, pad));
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

/// Writes a deterministic cross-platform fake Docker CLI driven by Node.js that records every
/// container lifecycle call, validates hardened OCI flags, unpacks the uploaded `.tar.gz`
/// archive, and emits genuine HMAC-SHA256 signed `bun-events.jsonl` + JUnit XML outputs.
fn write_fake_docker_script(dir: &Path, mode: &str) -> PathBuf {
    let script_path = dir.join("fake-docker.mjs");
    let state_dir = dir.join("fake-state");
    std::fs::create_dir_all(&state_dir).expect("create fake state dir");
    let script = format!(
        r#"import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const MODE = {mode_json};
const STATE_DIR = {state_dir_json};
const EXPECTED_DIGEST = {digest_json};
const args = process.argv.slice(2);
const cmd = args[0] || "";

function tarSingleFile(name, dataBuf, entryType = "0") {{
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, Math.min(name.length, 100), "utf8");
  header.write("0000644\0", 100, 8, "ascii");
  header.write("0000000\0", 108, 8, "ascii");
  header.write("0000000\0", 116, 8, "ascii");
  header.write(dataBuf.length.toString(8).padStart(11, "0") + "\0", 124, 12, "ascii");
  header.write("00000000000\0", 136, 12, "ascii");
  header.fill(0x20, 148, 156);
  header.write(entryType, 156, 1, "ascii");
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += header[i];
  header.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "ascii");
  const pad = (512 - (dataBuf.length % 512)) % 512;
  return Buffer.concat([header, dataBuf, Buffer.alloc(pad, 0), Buffer.alloc(1024, 0)]);
}}

function parseTarGz(gzBuf) {{
  const raw = zlib.gunzipSync(gzBuf);
  const files = new Map();
  let offset = 0;
  let paxPath = null;
  while (offset + 512 <= raw.length) {{
    const hdr = raw.subarray(offset, offset + 512);
    if (hdr.every((b) => b === 0)) break;
    const sizeStr = hdr.subarray(124, 136).toString("ascii").replace(/\0.*$/, "").trim();
    const size = parseInt(sizeStr || "0", 8);
    const entryType = String.fromCharCode(hdr[156]);
    const data = raw.subarray(offset + 512, offset + 512 + size);
    const pad = (512 - (size % 512)) % 512;
    offset += 512 + size + pad;
    if (entryType === "x") {{
      const txt = data.toString("utf8");
      for (const line of txt.split("\n")) {{
        const sp = line.indexOf(" ");
        if (sp > 0) {{
          const kv = line.slice(sp + 1);
          const eq = kv.indexOf("=");
          if (eq > 0 && kv.slice(0, eq) === "path") paxPath = kv.slice(eq + 1);
        }}
      }}
      continue;
    }}
    const shortName = hdr.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
    const name = paxPath || shortName;
    paxPath = null;
    if (entryType === "0" || entryType === "\0") {{
      const modeStr = hdr.subarray(100, 108).toString("ascii").replace(/\0.*$/, "").trim();
      const uidStr = hdr.subarray(108, 116).toString("ascii").replace(/\0.*$/, "").trim();
      files.set(name, {{ content: data.toString("utf8"), mode: parseInt(modeStr, 8), uid: parseInt(uidStr, 8) }});
    }}
  }}
  return files;
}}

if (cmd === "version") {{
  if (MODE === "daemon-stopped") {{
    process.stderr.write("Cannot connect to the Docker daemon at unix:///var/run/docker.sock.\n");
    process.exit(1);
  }}
  const serverOs = MODE === "windows-daemon" ? "windows" : "linux";
  process.stdout.write(JSON.stringify({{
    Client: {{ Version: "27.3.1" }},
    Server: {{ Version: "27.3.1", Os: serverOs, Arch: "amd64" }},
  }}));
  process.exit(0);
}}

if (cmd === "info") {{
  process.stdout.write(JSON.stringify({{
    CgroupVersion: "2",
    SecurityOptions: ["name=seccomp,profile=builtin"],
  }}));
  process.exit(0);
}}

if (cmd === "image" && args[1] === "inspect") {{
  if (MODE === "image-missing") {{
    process.stderr.write("Error: No such image\n");
    process.exit(1);
  }}
  const imgOs = MODE === "windows-image" ? "windows" : "linux";
  const digest = MODE === "digest-mismatch"
    ? "sha256:9999999999999999999999999999999999999999999999999999999999999999"
    : EXPECTED_DIGEST;
  process.stdout.write(JSON.stringify({{
    Id: digest,
    Os: imgOs,
    Architecture: "amd64",
    RepoDigests: ["oven/bun@" + digest],
  }}));
  process.exit(0);
}}

if (cmd === "create") {{
  let name = "";
  const env = {{}};
  const requiredFlags = [
    "--pull=never",
    "--network=none",
    "--read-only",
    "--user=65534:65534",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--log-driver=none",
  ];
  for (const rf of requiredFlags) {{
    if (!args.includes(rf)) {{
      process.stderr.write("missing hardened flag: " + rf + "\n");
      process.exit(2);
    }}
  }}
  for (const a of args) {{
    if (a.startsWith("--name=")) name = a.slice("--name=".length);
    if (a.startsWith("--env=")) {{
      const kv = a.slice("--env=".length);
      const eq = kv.indexOf("=");
      if (eq > 0) env[kv.slice(0, eq)] = kv.slice(eq + 1);
    }}
  }}
  const imgIdx = args.findIndex((a) => a.includes("@sha256:"));
  const containerArgs = imgIdx >= 0 ? args.slice(imgIdx + 1) : [];
  fs.writeFileSync(path.join(STATE_DIR, name + ".json"), JSON.stringify({{ name, env, containerArgs }}));
  process.stdout.write(name + "\n");
  process.exit(0);
}}

if (cmd === "cp") {{
  if (args[1] === "--archive" && args[2] === "-") {{
    const target = args[3] || "";
    const name = target.split(":")[0];
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    const files = parseTarGz(Buffer.concat(chunks));
    if (MODE.startsWith("cargo")) {{
      const rep = files.get("repository/Cargo.toml");
      if (!rep) {{
        process.stderr.write("missing Cargo.toml in upload\n");
        process.exit(3);
      }}
    }} else if (MODE === "vitest" || MODE === "vitest-symlink-meta") {{
      const rep = files.get("reporter/assertledger-vitest-reporter.mjs");
      const pre = files.get("reporter/assertledger-vitest-preload.mjs");
      if (!rep || rep.mode !== 0o444 || rep.uid !== 0 || !pre || pre.mode !== 0o444 || pre.uid !== 0) {{
        process.stderr.write("invalid vitest reporter/preload asset permissions\n");
        process.exit(3);
      }}
    }} else if (MODE !== "cargo") {{
      // Verify read-only preload assets were uploaded with mode 0o444 and uid 0
      const preload = files.get("reporter/bun-preload.mjs");
      const assertions = files.get("reporter/bun-assertions.mjs");
      if (!preload || preload.mode !== 0o444 || preload.uid !== 0) {{
        process.stderr.write("invalid preload asset permissions\n");
        process.exit(3);
      }}
      if (!assertions || assertions.mode !== 0o444 || assertions.uid !== 0) {{
        process.stderr.write("invalid assertions asset permissions\n");
        process.exit(3);
      }}
    }}
    const stateFile = path.join(STATE_DIR, name + ".json");
    const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
    state.files = Object.fromEntries([...files.entries()].map(([k, v]) => [k, v.content]));
    fs.writeFileSync(stateFile, JSON.stringify(state));
    process.exit(0);
  }}
  // Download: cp NAME:/assertledger/out/FILE -
  const src = args[1] || "";
  const colon = src.indexOf(":");
  const name = src.slice(0, colon);
  const fullPath = src.slice(colon + 1);
  const baseName = path.posix.basename(fullPath);
  const outPath = path.join(STATE_DIR, name + "__out__" + baseName);
  if (!fs.existsSync(outPath)) {{
    process.stderr.write("No such container:path\n");
    process.exit(1);
  }}
  const data = fs.readFileSync(outPath);
  const entryType =
    (MODE === "symlink-junit" && baseName === "bun-junit.xml") ||
    (MODE === "vitest-symlink-meta" && baseName === "vitest-meta.json")
      ? "2"
      : "0";
  process.stdout.write(tarSingleFile(baseName, data, entryType));
  process.exit(0);
}}

if (cmd === "start") {{
  const name = args[args.length - 1];
  const stateFile = path.join(STATE_DIR, name + ".json");
  const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  const files = state.files || {{}};

  if (MODE === "vitest" || MODE === "vitest-symlink-meta") {{
    if (!String(state.env.NODE_OPTIONS || "").includes("--import=file:///assertledger/reporter/assertledger-vitest-preload.mjs")) {{
      process.stderr.write("missing NODE_OPTIONS preload import\n");
      process.exit(4);
    }}
    const srcCalc = files["repository/src/calc.js"] || "";
    const isBuggy = srcCalc.includes("a - b");
    const testArgs = (state.containerArgs || []).filter((a) => !a.startsWith("-") && a !== "run");
    const testResults = [];
    const failedByFile = {{}};
    let anyFailed = false;
    for (const tf of testArgs) {{
      const abs = "/assertledger/repository/" + tf.replace(/^\.\//, "");
      const isCand = tf.includes("regression");
      if (isCand && isBuggy) {{
        anyFailed = true;
        testResults.push({{
          name: abs,
          status: "failed",
          message: "",
          assertionResults: [{{
            fullName: "reg catches bug",
            status: "failed",
            failureMessages: ["AssertionError: expected -1 to be 5"],
          }}],
        }});
        failedByFile[abs] = [{{
          allStructuredAssertions: true,
          allHaveUserFrames: true,
          frameLocations: [{{ file: abs, line: 3, column: 22 }}],
        }}];
      }} else {{
        testResults.push({{
          name: abs,
          status: "passed",
          message: "",
          assertionResults: [{{
            fullName: isCand ? "reg catches bug" : "base passes",
            status: "passed",
            failureMessages: [],
          }}],
        }});
      }}
    }}
    const report = {{ success: !anyFailed, testResults, unhandledErrors: [] }};
    const meta = {{ reporterRan: true, unhandledErrorCount: 0, failedByFile }};
    fs.writeFileSync(path.join(STATE_DIR, name + "__out__vitest-report.json"), JSON.stringify(report), "utf8");
    fs.writeFileSync(path.join(STATE_DIR, name + "__out__vitest-meta.json"), JSON.stringify(meta), "utf8");
    const exitCode = anyFailed ? 1 : 0;
    state.exitCode = exitCode;
    fs.writeFileSync(stateFile, JSON.stringify(state));
    process.exit(exitCode);
  }}

  if (MODE.startsWith("cargo")) {{
    const cargs = state.containerArgs || [];
    const sub = cargs[0] || "";
    if (sub === "test" && (state.env.CARGO_TARGET_DIR !== "/assertledger/out/cargo-target" || state.env.CARGO_NET_OFFLINE !== "true")) {{
      process.stderr.write("missing container cargo env vars\n");
      process.exit(4);
    }}
    let exitCode = 0;
    if (sub === "-vV") {{
      process.stdout.write("rustc 1.85.0\nhost: x86_64-unknown-linux-gnu\n");
    }} else if (sub === "metadata") {{
      if (MODE === "cargo-env-target") {{
        fs.writeFileSync(path.join(STATE_DIR, "metadata-args.txt"), cargs.join(" "), "utf8");
      }}
      if (MODE === "cargo-reject-host-config") {{
        fs.writeFileSync(path.join(STATE_DIR, "metadata-ran.flag"), cargs.join(" "), "utf8");
        if (cargs.includes("sparc64-unknown-hostleak")) {{
          fs.writeFileSync(path.join(STATE_DIR, "host-config-leaked.flag"), "leaked", "utf8");
          process.stderr.write("host --config file outside workspace was read by host process\n");
          state.exitCode = 99;
          fs.writeFileSync(stateFile, JSON.stringify(state));
          process.exit(99);
        }}
      }}
      if (MODE === "cargo-workspace") {{
        process.stdout.write(JSON.stringify({{
          packages: [
            {{
              id: "path+file:///assertledger/repository#root_pkg@0.1.0",
              name: "root_pkg",
              manifest_path: "/assertledger/repository/Cargo.toml",
              targets: [{{ name: "root_pkg", kind: ["lib"] }}],
            }},
            {{
              id: "path+file:///assertledger/repository/crates/member_pkg#member_pkg@0.1.0",
              name: "member_pkg",
              manifest_path: "/assertledger/repository/crates/member_pkg/Cargo.toml",
              targets: [{{ name: "member_pkg", kind: ["lib"] }}],
            }},
          ],
          workspace_members: [
            "path+file:///assertledger/repository#root_pkg@0.1.0",
            "path+file:///assertledger/repository/crates/member_pkg#member_pkg@0.1.0",
          ],
          resolve: {{ nodes: [
            {{ id: "path+file:///assertledger/repository#root_pkg@0.1.0", deps: [] }},
            {{ id: "path+file:///assertledger/repository/crates/member_pkg#member_pkg@0.1.0", deps: [] }},
          ] }},
        }}));
      }} else {{
        process.stdout.write(JSON.stringify({{
          packages: [{{
            id: "path+file:///assertledger/repository#demo_crate@0.1.0",
            name: "demo_crate",
            manifest_path: "/assertledger/repository/Cargo.toml",
            targets: [{{ name: "demo_crate", kind: ["lib"] }}],
          }}],
          workspace_members: ["path+file:///assertledger/repository#demo_crate@0.1.0"],
          resolve: {{ nodes: [{{ id: "path+file:///assertledger/repository#demo_crate@0.1.0", deps: [] }}] }},
        }}));
      }}
    }} else if (sub === "tree") {{
      if (MODE === "cargo-env-target") {{
        fs.writeFileSync(path.join(STATE_DIR, "tree-args.txt"), cargs.join(" "), "utf8");
      }}
      if (MODE === "cargo-workspace") {{
        process.stdout.write("0member_pkg v0.1.0 (/assertledger/repository/crates/member_pkg) || member_pkg\n");
      }} else {{
        process.stdout.write("0demo_crate v0.1.0 (/assertledger/repository) || demo_crate\n");
      }}
    }} else if (sub === "test") {{
      if (MODE === "cargo-workspace") {{
        const pIdx = cargs.indexOf("-p");
        if (pIdx < 0 || cargs[pIdx + 1] !== "member_pkg") {{
          process.stderr.write("error: no test target named `base` in default-run packages\n");
          state.exitCode = 101;
          fs.writeFileSync(stateFile, JSON.stringify(state));
          process.exit(101);
        }}
      }}
      const srcLib = MODE === "cargo-workspace"
        ? (files["repository/crates/member_pkg/src/lib.rs"] || "")
        : (files["repository/src/lib.rs"] || "");
      const panicFileRel = MODE === "cargo-workspace"
        ? "crates/member_pkg/tests/regression.rs"
        : "tests/regression.rs";
      const isBuggy = srcLib.includes("a - b");
      const isExactCand = cargs.includes("--exact") && cargs.includes("reg_add");
      if (isExactCand) {{
        if (isBuggy) {{
          exitCode = 101;
          process.stdout.write(
            "running 1 test\n" +
            "test reg_add ... FAILED\n\n" +
            "failures:\n\n" +
            "---- reg_add stdout ----\n" +
            "thread 'reg_add' panicked at " + panicFileRel + ":3:5:\n" +
            "assertion `left == right` failed\n" +
            "  left: -1\n" +
            " right: 5\n" +
            "stack backtrace:\n" +
            "   0: core::panicking::assert_failed\n" +
            "   1: regression::reg_add\n" +
            "             at /assertledger/repository/" + panicFileRel + ":3:5\n\n" +
            "failures:\n" +
            "    reg_add\n\n" +
            "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
          );
        }} else {{
          process.stdout.write(
            "running 1 test\n" +
            "test reg_add ... ok\n\n" +
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
          );
        }}
      }} else {{
        process.stdout.write(
          "running 1 test\n" +
          "test base_double ... ok\n\n" +
          "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        );
      }}
    }}
    state.exitCode = exitCode;
    fs.writeFileSync(stateFile, JSON.stringify(state));
    process.exit(exitCode);
  }}

  const key = Buffer.from(state.env.ASSERTLEDGER_BUN_HMAC_KEY || "", "hex");
  const root = state.env.ASSERTLEDGER_BUN_ROOT || "/assertledger/repository";
  const sign = (evt) => {{
    const payload = JSON.stringify(evt);
    const mac = crypto.createHmac("sha256", key).update(payload).digest("hex");
    return JSON.stringify({{ payload, mac }});
  }};

  const srcCalc = files["repository/src/calc.js"] || "";
  const isBuggy = srcCalc.includes("a - b");
  const testArgs = (state.containerArgs || []).filter((a) => a.startsWith("./"));
  const events = [sign({{ kind: "ready" }})];
  let failures = 0;
  let totalTests = 0;

  for (const tf of testArgs) {{
    const rel = tf.replace(/^\.\//, "");
    const absInContainer = root + "/" + rel;
    const isCand = rel.includes("regression");
    const id = "id-" + totalTests;
    totalTests += 1;
    events.push(sign({{ kind: "found", id, file: absInContainer }}));
    if (isCand && isBuggy) {{
      failures += 1;
      events.push(sign({{ kind: "end", id, status: "fail", owned: true }}));
    }} else {{
      events.push(sign({{ kind: "end", id, status: "pass" }}));
    }}
  }}

  const junit = `<?xml version="1.0" encoding="UTF-8"?>\n<testsuites tests="${{totalTests}}" failures="${{failures}}" skipped="0">\n<testsuite name="bun" tests="${{totalTests}}" failures="${{failures}}" skipped="0"></testsuite>\n</testsuites>\n`;
  fs.writeFileSync(path.join(STATE_DIR, name + "__out__bun-junit.xml"), junit, "utf8");
  fs.writeFileSync(path.join(STATE_DIR, name + "__out__bun-events.jsonl"), events.join("\n") + "\n", "utf8");

  const exitCode = failures > 0 ? 1 : 0;
  state.exitCode = exitCode;
  fs.writeFileSync(stateFile, JSON.stringify(state));
  process.exit(exitCode);
}}

if (cmd === "inspect") {{
  const name = args[args.length - 1];
  const state = JSON.parse(fs.readFileSync(path.join(STATE_DIR, name + ".json"), "utf8"));
  process.stdout.write(JSON.stringify({{
    Status: "exited",
    ExitCode: state.exitCode ?? 0,
    Error: "",
    StartedAt: "2026-12-11T12:00:00Z",
  }}));
  process.exit(0);
}}

if (cmd === "rm" || cmd === "kill") {{
  if (cmd === "rm" && MODE === "cargo-metadata-cleanup-fail") {{
    const name = args[args.length - 1];
    const sf = path.join(STATE_DIR, name + ".json");
    if (fs.existsSync(sf)) {{
      const st = JSON.parse(fs.readFileSync(sf, "utf8"));
      if ((st.containerArgs || [])[0] === "metadata") {{
        process.stderr.write("simulated cleanup failure on metadata probe container\n");
        process.exit(1);
      }}
    }}
  }}
  process.exit(0);
}}

process.stderr.write("unexpected fake-docker command: " + args.join(" ") + "\n");
process.exit(1);
"#,
        mode_json = serde_json::to_string(mode).unwrap(),
        state_dir_json = serde_json::to_string(&state_dir.to_string_lossy().into_owned()).unwrap(),
        digest_json = serde_json::to_string(PINNED_DIGEST).unwrap(),
    );
    std::fs::write(&script_path, script).expect("write fake-docker.mjs");
    script_path
}

#[test]
fn read_container_named_file_archive_enforces_name_type_and_bounds() {
    let valid = build_single_entry_tar("bun-junit.xml", b'0', b"<testsuites/>");
    assert_eq!(
        read_container_named_file_archive(&valid, "bun-junit.xml", 1024).as_deref(),
        Some(b"<testsuites/>".as_slice())
    );
    // Wrong filename must fail closed
    assert_eq!(
        read_container_named_file_archive(&valid, "bun-events.jsonl", 1024),
        None
    );
    // Oversized file must fail closed
    assert_eq!(
        read_container_named_file_archive(&valid, "bun-junit.xml", 4),
        None
    );
    // Symlink entry must fail closed
    let symlink_tar = build_single_entry_tar("bun-junit.xml", b'2', b"");
    assert_eq!(
        read_container_named_file_archive(&symlink_tar, "bun-junit.xml", 1024),
        None
    );
    // Invalid expected name must fail closed
    assert_eq!(
        read_container_named_file_archive(&valid, "../bun-junit.xml", 1024),
        None
    );
}

#[tokio::test]
async fn probe_container_runtime_reports_ready_and_all_failure_codes() {
    let dir = temp_dir("probe");
    let cwd = dir.to_string_lossy().into_owned();

    // Missing executable -> CONTAINER_RUNTIME_NOT_FOUND
    let err = probe_container_runtime(
        &["assertledger-nonexistent-runtime-xyz-9999".to_string()],
        None,
        &cwd,
    )
    .await
    .expect_err("missing runtime should fail");
    assert_eq!(err, "CONTAINER_RUNTIME_NOT_FOUND");

    // Daemon stopped -> CONTAINER_RUNTIME_UNAVAILABLE
    let stopped = write_fake_docker_script(&dir.join("stopped"), "daemon-stopped");
    let err = probe_container_runtime(
        &["node".to_string(), stopped.to_string_lossy().into_owned()],
        None,
        &cwd,
    )
    .await
    .expect_err("stopped daemon should fail");
    assert_eq!(err, "CONTAINER_RUNTIME_UNAVAILABLE");

    // Windows container daemon -> CONTAINER_RUNTIME_PLATFORM_UNSUPPORTED
    let win_daemon = write_fake_docker_script(&dir.join("win-daemon"), "windows-daemon");
    let err = probe_container_runtime(
        &[
            "node".to_string(),
            win_daemon.to_string_lossy().into_owned(),
        ],
        None,
        &cwd,
    )
    .await
    .expect_err("windows daemon should fail");
    assert_eq!(err, "CONTAINER_RUNTIME_PLATFORM_UNSUPPORTED");

    // Unpinned image reference -> CONTAINER_IMAGE_REFERENCE_INVALID
    let ok_script = write_fake_docker_script(&dir.join("ok"), "ok");
    let ok_cmd = vec!["node".to_string(), ok_script.to_string_lossy().into_owned()];
    let err = probe_container_runtime(&ok_cmd, Some("oven/bun:latest"), &cwd)
        .await
        .expect_err("unpinned tag should fail");
    assert_eq!(err, "CONTAINER_IMAGE_REFERENCE_INVALID");

    // Absent image -> CONTAINER_IMAGE_NOT_PRESENT
    let missing_img = write_fake_docker_script(&dir.join("missing-img"), "image-missing");
    let err = probe_container_runtime(
        &[
            "node".to_string(),
            missing_img.to_string_lossy().into_owned(),
        ],
        Some(PINNED_IMAGE),
        &cwd,
    )
    .await
    .expect_err("missing image should fail");
    assert_eq!(err, "CONTAINER_IMAGE_NOT_PRESENT");

    // Digest mismatch -> CONTAINER_IMAGE_DIGEST_MISMATCH
    let mismatch = write_fake_docker_script(&dir.join("mismatch"), "digest-mismatch");
    let err = probe_container_runtime(
        &["node".to_string(), mismatch.to_string_lossy().into_owned()],
        Some(PINNED_IMAGE),
        &cwd,
    )
    .await
    .expect_err("digest mismatch should fail");
    assert_eq!(err, "CONTAINER_IMAGE_DIGEST_MISMATCH");

    // Windows image -> CONTAINER_IMAGE_PLATFORM_UNSUPPORTED
    let win_img = write_fake_docker_script(&dir.join("win-img"), "windows-image");
    let err = probe_container_runtime(
        &["node".to_string(), win_img.to_string_lossy().into_owned()],
        Some(PINNED_IMAGE),
        &cwd,
    )
    .await
    .expect_err("windows image should fail");
    assert_eq!(err, "CONTAINER_IMAGE_PLATFORM_UNSUPPORTED");

    // Happy path with pinned image
    let probe = probe_container_runtime(&ok_cmd, Some(PINNED_IMAGE), &cwd)
        .await
        .expect("healthy fake docker should pass");
    assert_eq!(probe.runtime.server_os, "linux");
    assert_eq!(probe.runtime.server_version, "27.3.1");
    assert_eq!(
        probe.image.as_ref().map(|i| i.reference.as_str()),
        Some(PINNED_IMAGE)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bun_test_v6_container_campaign_verifies_replays_and_rejects_symlink_output() {
    let dir = temp_dir("bun-v6");
    let repo = dir.join("repo");
    write_file(
        &repo,
        "package.json",
        "{\n  \"name\": \"bun-container-demo\",\n  \"type\": \"module\"\n}\n",
    );
    write_file(
        &repo,
        "src/calc.js",
        "export function add(a, b) { return a + b; }\n",
    );
    write_file(
        &repo,
        "tests/base.test.ts",
        "import { test, expect } from \"bun:test\";\ntest(\"base\", () => { expect(1).toBe(1); });\n",
    );

    let fake_docker = write_fake_docker_script(&dir.join("docker-ok"), "ok");
    let request = json!({
        "schemaVersion": "6.0.0",
        "repository": {
            "root": repo.to_string_lossy(),
            "exclude": [".git", "node_modules", ".assertledger"],
            "includeDependencies": false,
            "git": "excluded",
            "snapshot": "repository",
            "include": []
        },
        "adapter": {
            "kind": "bun-test",
            "executable": "bun",
            "baseTestFiles": ["tests/base.test.ts"]
        },
        "isolation": {
            "kind": "container",
            "image": PINNED_IMAGE,
            "environment": [{ "name": "TZ", "value": "UTC" }],
            "limits": {
                "memoryBytes": 1073741824,
                "cpuMillicores": 2000,
                "pids": 256,
                "temporaryDirectoryBytes": 67108864
            }
        },
        "candidateRoots": ["tests/regression.test.ts"],
        "budgets": {
            "maximumCandidates": 1,
            "maximumWorlds": 3,
            "maximumExecutions": 12,
            "maximumRepositoryFiles": 1000,
            "maximumRepositoryBytes": 10485760,
            "maximumWorldOverlayBytes": 1048576,
            "maximumCandidateBytes": 1048576,
            "maximumTotalCandidateBytes": 1048576,
            "timeoutMsPerExecution": 30000,
            "maximumOutputBytes": 65536
        },
        "policy": {
            "policyVersion": "1.0.0",
            "requiredAttempts": 2,
            "minimumTargetWeightPermille": 1000,
            "maximumSelectedCandidates": 1,
            "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
        },
        "worlds": [
            {
                "id": "fixed",
                "kind": "REFERENCE",
                "required": true,
                "weight": 0,
                "provenance": "fixed reference",
                "files": []
            },
            {
                "id": "bug",
                "kind": "TARGET",
                "required": true,
                "weight": 1,
                "provenance": "known bug target",
                "files": [{ "path": "src/calc.js", "content": "export function add(a, b) { return a - b; }\n" }]
            },
            {
                "id": "neutral",
                "kind": "NEUTRAL",
                "required": true,
                "weight": 0,
                "provenance": "neutral control",
                "files": []
            }
        ],
        "candidates": [
            {
                "id": "cand-1",
                "files": [{
                    "path": "tests/regression.test.ts",
                    "content": "import { test, expect } from \"bun:test\";\nimport { add } from \"../src/calc.js\";\ntest(\"reg\", () => { expect(add(2, 3)).toBe(5); });\n"
                }]
            }
        ]
    });

    // Ensure v6 request parser itself accepts bun-test + container without schema changes
    assertledger_contracts::parsers::verification::parse_verification_request_v6(&request)
        .expect("v6 parser should accept bun-test with container isolation");

    let opts = VerifyCampaignOptions {
        container_runtime_command: Some(vec![
            "node".to_string(),
            fake_docker.to_string_lossy().into_owned(),
        ]),
        container_transport: Some("cli".to_string()),
        vitest_dependency_root: None,
    };
    let (manifest, diags) = verify_campaign_with_diagnostics(request.clone(), &opts)
        .await
        .expect("bun-test container campaign should succeed");
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_eq!(manifest["isolation"]["kind"], "container");
    assert_eq!(manifest["isolation"]["level"], "CONTAINER");
    assert_eq!(
        manifest["evidenceContext"]["execution"]["backend"]["kind"],
        "container"
    );
    assertledger_contracts::parsers::manifest::parse_evidence_manifest_v6(&manifest)
        .expect("v6 container manifest should satisfy strict schema and consistency rules");
    let replay = replay_evidence_manifest(&manifest);
    assert!(replay.valid, "replay failed: {replay:?}");
    assert!(replay.decision_digest_valid);
    assert!(replay.artifact_digest_valid);
    assert!(replay.decision_semantics_valid);

    // Hostile symlink attack on bun-junit.xml must fail closed as INCONCLUSIVE/INFRA_ERROR
    let symlink_docker = write_fake_docker_script(&dir.join("docker-symlink"), "symlink-junit");
    let hostile_opts = VerifyCampaignOptions {
        container_runtime_command: Some(vec![
            "node".to_string(),
            symlink_docker.to_string_lossy().into_owned(),
        ]),
        container_transport: Some("cli".to_string()),
        vitest_dependency_root: None,
    };
    let (hostile_manifest, _) = verify_campaign_with_diagnostics(request, &hostile_opts)
        .await
        .expect("hostile campaign returns fail-closed manifest");
    assert_ne!(
        hostile_manifest["decision"]["status"], "VERIFIED",
        "symlinked JUnit archive must never be credited as VERIFIED"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn git_regression_check_bun_test_in_container_verifies_and_replays() {
    let dir = temp_dir("bun-git-check");
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");
    git_ok(&repo, &["init", "-q"]);
    git_ok(&repo, &["config", "user.name", "AssertLedger Test"]);
    git_ok(&repo, &["config", "user.email", "test@assertledger.local"]);
    git_ok(&repo, &["config", "commit.gpgsign", "false"]);

    write_file(
        &repo,
        "package.json",
        "{\n  \"name\": \"bun-git-demo\",\n  \"type\": \"module\"\n}\n",
    );
    write_file(
        &repo,
        "src/calc.js",
        "export function add(a, b) { return a - b; }\n",
    );
    write_file(
        &repo,
        "tests/base.test.ts",
        "import { test, expect } from \"bun:test\";\ntest(\"base\", () => { expect(1).toBe(1); });\n",
    );
    git_ok(&repo, &["add", "-A"]);
    git_ok(&repo, &["commit", "-q", "-m", "buggy"]);
    let before = git_ok(&repo, &["rev-parse", "HEAD"]);

    write_file(
        &repo,
        "src/calc.js",
        "export function add(a, b) { return a + b; }\n",
    );
    write_file(
        &repo,
        "tests/regression.test.ts",
        "import { test, expect } from \"bun:test\";\nimport { add } from \"../src/calc.js\";\ntest(\"reg\", () => { expect(add(2, 3)).toBe(5); });\n",
    );
    git_ok(&repo, &["add", "-A"]);
    git_ok(&repo, &["commit", "-q", "-m", "fix"]);
    let after = git_ok(&repo, &["rev-parse", "HEAD"]);

    let fake_docker = write_fake_docker_script(&dir.join("docker-ok"), "ok");
    let opts = GitRegressionOptions {
        repository: repo.to_string_lossy().into_owned(),
        before,
        after: Some(after.clone()),
        neutral: after,
        neutral_reason: "fixed head".to_string(),
        test: "tests/regression.test.ts".to_string(),
        base_tests: vec!["tests/base.test.ts".to_string()],
        out: ".assertledger/out".to_string(),
        allow_unsafe_execution: false,
        container: Some(GitRegressionContainerOptions {
            image: PINNED_IMAGE.to_string(),
            runtime_command: Some(vec![
                "node".to_string(),
                fake_docker.to_string_lossy().into_owned(),
            ]),
            transport: Some("cli".to_string()),
        }),
    };
    let exec = GitRegressionExecOptions {
        timeout_ms: Some(30_000),
        overwrite: true,
        sync_last_manifest: false,
        ..Default::default()
    };
    let manifest = qualify_git_regression_v2_with_exec(&opts, exec)
        .await
        .expect("git regression check in container for bun:test should verify");
    assert_eq!(manifest["schemaVersion"], "6.0.0");
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_eq!(manifest["adapter"]["kind"], "bun-test");
    assert_eq!(manifest["isolation"]["kind"], "container");
    assert_eq!(manifest["isolation"]["level"], "CONTAINER");

    let replay = replay_evidence_manifest(&manifest);
    assert!(replay.valid, "replay failed: {replay:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn vitest_v6_container_campaign_verifies_replays_and_rejects_symlink_meta() {
    let dir = temp_dir("vitest-v6");
    let repo = dir.join("repo");
    write_file(
        &repo,
        "package.json",
        "{\n  \"name\": \"vitest-container-demo\",\n  \"type\": \"module\"\n}\n",
    );
    write_file(
        &repo,
        "src/calc.js",
        "export function add(a, b) { return a + b; }\n",
    );
    write_file(
        &repo,
        "tests/base.test.ts",
        "import { test, expect } from \"vitest\";\ntest(\"base\", () => { expect(1).toBe(1); });\n",
    );

    let fake_docker = write_fake_docker_script(&dir.join("docker-vitest"), "vitest");
    let request = json!({
        "schemaVersion": "6.0.0",
        "repository": {
            "root": repo.to_string_lossy(),
            "exclude": [".git", "node_modules", ".assertledger"],
            "includeDependencies": false,
            "git": "excluded",
            "snapshot": "repository",
            "include": []
        },
        "adapter": {
            "kind": "vitest",
            "executable": "vitest",
            "baseTestFiles": ["tests/base.test.ts"]
        },
        "isolation": {
            "kind": "container",
            "image": PINNED_IMAGE,
            "environment": [{ "name": "TZ", "value": "UTC" }],
            "limits": {
                "memoryBytes": 1073741824,
                "cpuMillicores": 2000,
                "pids": 256,
                "temporaryDirectoryBytes": 67108864
            }
        },
        "candidateRoots": ["tests/regression.test.ts"],
        "budgets": {
            "maximumCandidates": 1,
            "maximumWorlds": 3,
            "maximumExecutions": 12,
            "maximumRepositoryFiles": 1000,
            "maximumRepositoryBytes": 10485760,
            "maximumWorldOverlayBytes": 1048576,
            "maximumCandidateBytes": 1048576,
            "maximumTotalCandidateBytes": 1048576,
            "timeoutMsPerExecution": 30000,
            "maximumOutputBytes": 65536
        },
        "policy": {
            "policyVersion": "1.0.0",
            "requiredAttempts": 2,
            "minimumTargetWeightPermille": 1000,
            "maximumSelectedCandidates": 1,
            "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
        },
        "worlds": [
            {
                "id": "fixed",
                "kind": "REFERENCE",
                "required": true,
                "weight": 0,
                "provenance": "fixed reference",
                "files": []
            },
            {
                "id": "bug",
                "kind": "TARGET",
                "required": true,
                "weight": 1,
                "provenance": "known bug target",
                "files": [{ "path": "src/calc.js", "content": "export function add(a, b) { return a - b; }\n" }]
            },
            {
                "id": "neutral",
                "kind": "NEUTRAL",
                "required": true,
                "weight": 0,
                "provenance": "neutral control",
                "files": []
            }
        ],
        "candidates": [
            {
                "id": "cand-1",
                "files": [{
                    "path": "tests/regression.test.ts",
                    "content": "import { test, expect } from \"vitest\";\nimport { add } from \"../src/calc.js\";\ntest(\"reg\", () => { expect(add(2, 3)).toBe(5); });\n"
                }]
            }
        ]
    });

    let parsed_v6 =
        assertledger_contracts::parsers::verification::parse_verification_request_v6(&request);
    assert!(
        parsed_v6.is_ok(),
        "v6 parser should accept vitest with container isolation: {:?}",
        parsed_v6.err()
    );

    let opts = VerifyCampaignOptions {
        container_runtime_command: Some(vec![
            "node".to_string(),
            fake_docker.to_string_lossy().into_owned(),
        ]),
        container_transport: Some("cli".to_string()),
        vitest_dependency_root: None,
    };
    let (manifest, diags) = verify_campaign_with_diagnostics(request.clone(), &opts)
        .await
        .expect("vitest container campaign should succeed");
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_eq!(manifest["adapter"]["kind"], "vitest");
    assert_eq!(manifest["isolation"]["kind"], "container");
    assert_eq!(manifest["isolation"]["level"], "CONTAINER");
    assertledger_contracts::parsers::manifest::parse_evidence_manifest_v6(&manifest)
        .expect("vitest container manifest should satisfy v6 schema");
    let replay = replay_evidence_manifest(&manifest);
    assert!(replay.valid, "vitest container replay failed: {replay:?}");

    // Symlinked vitest-meta.json must fail closed
    let hostile_docker =
        write_fake_docker_script(&dir.join("docker-vitest-symlink"), "vitest-symlink-meta");
    let hostile_opts = VerifyCampaignOptions {
        container_runtime_command: Some(vec![
            "node".to_string(),
            hostile_docker.to_string_lossy().into_owned(),
        ]),
        container_transport: Some("cli".to_string()),
        vitest_dependency_root: None,
    };
    let (hostile_manifest, _) = verify_campaign_with_diagnostics(request, &hostile_opts)
        .await
        .expect("hostile vitest campaign returns fail-closed manifest");
    assert_ne!(
        hostile_manifest["decision"]["status"], "VERIFIED",
        "symlinked vitest-meta.json must never be credited as VERIFIED"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cargo_test_git_check_in_container_verifies_and_replays_without_host_cargo() {
    let dir = temp_dir("cargo-git-check");
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");
    git_ok(&repo, &["init", "-q"]);
    git_ok(&repo, &["config", "user.name", "AssertLedger Test"]);
    git_ok(&repo, &["config", "user.email", "test@assertledger.local"]);
    git_ok(&repo, &["config", "commit.gpgsign", "false"]);

    write_file(
        &repo,
        "Cargo.toml",
        "[package]\nname = \"demo_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &repo,
        "src/lib.rs",
        "pub fn double(x: i32) -> i32 { x * 2 }\npub fn add(a: i32, b: i32) -> i32 { a - b }\n",
    );
    write_file(
        &repo,
        "tests/base.rs",
        "#[test]\nfn base_double() {\n    assert_eq!(demo_crate::double(4), 8);\n}\n",
    );
    git_ok(&repo, &["add", "-A"]);
    git_ok(&repo, &["commit", "-q", "-m", "buggy"]);
    let before = git_ok(&repo, &["rev-parse", "HEAD"]);

    write_file(
        &repo,
        "src/lib.rs",
        "pub fn double(x: i32) -> i32 { x * 2 }\npub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    write_file(
        &repo,
        "tests/regression.rs",
        "#[test]\nfn reg_add() {\n    assert_eq!(demo_crate::add(2, 3), 5);\n}\n",
    );
    git_ok(&repo, &["add", "-A"]);
    git_ok(&repo, &["commit", "-q", "-m", "fix"]);
    let after = git_ok(&repo, &["rev-parse", "HEAD"]);

    let fake_docker = write_fake_docker_script(&dir.join("docker-cargo"), "cargo");
    let opts = GitRegressionOptions {
        repository: repo.to_string_lossy().into_owned(),
        before,
        after: Some(after.clone()),
        neutral: after,
        neutral_reason: "fixed head".to_string(),
        test: "tests/regression.rs".to_string(),
        base_tests: vec!["tests/base.rs".to_string()],
        out: ".assertledger/out".to_string(),
        allow_unsafe_execution: false,
        container: Some(GitRegressionContainerOptions {
            image: PINNED_IMAGE.to_string(),
            runtime_command: Some(vec![
                "node".to_string(),
                fake_docker.to_string_lossy().into_owned(),
            ]),
            transport: Some("cli".to_string()),
        }),
    };
    let exec = GitRegressionExecOptions {
        timeout_ms: Some(30_000),
        overwrite: true,
        sync_last_manifest: false,
        extra_tests: Vec::new(),
    };
    let res = qualify_git_regression_v2_with_exec(&opts, exec).await;
    assert!(
        res.is_ok(),
        "cargo-test git regression check in container should verify: {:?}",
        res.as_ref().err()
    );
    let manifest = res.unwrap();
    assert_eq!(manifest["schemaVersion"], "6.0.0");
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_eq!(manifest["adapter"]["kind"], "cargo-test");
    assert_eq!(manifest["isolation"]["kind"], "container");
    assert_eq!(manifest["isolation"]["level"], "CONTAINER");
    assertledger_contracts::parsers::manifest::parse_evidence_manifest_v6(&manifest)
        .expect("cargo-test container manifest should satisfy v6 schema");
    let replay = replay_evidence_manifest(&manifest);
    assert!(
        replay.valid,
        "cargo-test container replay failed: {replay:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cargo_workspace_non_default_member_infers_package_inside_container() {
    let dir = temp_dir("cargo-ws-container");
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");
    git_ok(&repo, &["init", "-q"]);
    git_ok(&repo, &["config", "user.name", "AssertLedger Test"]);
    git_ok(&repo, &["config", "user.email", "test@assertledger.local"]);
    git_ok(&repo, &["config", "commit.gpgsign", "false"]);

    write_file(
        &repo,
        "Cargo.toml",
        "[package]\nname = \"root_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\nmembers = [\"crates/member_pkg\"]\n",
    );
    write_file(&repo, "src/lib.rs", "pub fn root_ok() -> bool { true }\n");
    write_file(
        &repo,
        "crates/member_pkg/Cargo.toml",
        "[package]\nname = \"member_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &repo,
        "crates/member_pkg/src/lib.rs",
        "pub fn double(x: i32) -> i32 { x * 2 }\npub fn add(a: i32, b: i32) -> i32 { a - b }\n",
    );
    write_file(
        &repo,
        "crates/member_pkg/tests/base.rs",
        "#[test]\nfn base_double() {\n    assert_eq!(member_pkg::double(4), 8);\n}\n",
    );
    git_ok(&repo, &["add", "-A"]);
    git_ok(&repo, &["commit", "-q", "-m", "buggy member"]);
    let before = git_ok(&repo, &["rev-parse", "HEAD"]);

    write_file(
        &repo,
        "crates/member_pkg/src/lib.rs",
        "pub fn double(x: i32) -> i32 { x * 2 }\npub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    write_file(
        &repo,
        "crates/member_pkg/tests/regression.rs",
        "#[test]\nfn reg_add() {\n    assert_eq!(member_pkg::add(2, 3), 5);\n}\n",
    );
    git_ok(&repo, &["add", "-A"]);
    git_ok(&repo, &["commit", "-q", "-m", "fix member"]);
    let after = git_ok(&repo, &["rev-parse", "HEAD"]);

    let fake_docker = write_fake_docker_script(&dir.join("docker-ws"), "cargo-workspace");
    let opts = GitRegressionOptions {
        repository: repo.to_string_lossy().into_owned(),
        before,
        after: Some(after.clone()),
        neutral: after,
        neutral_reason: "fixed head".to_string(),
        test: "crates/member_pkg/tests/regression.rs".to_string(),
        base_tests: vec!["crates/member_pkg/tests/base.rs".to_string()],
        out: ".assertledger/out".to_string(),
        allow_unsafe_execution: false,
        container: Some(GitRegressionContainerOptions {
            image: PINNED_IMAGE.to_string(),
            runtime_command: Some(vec![
                "node".to_string(),
                fake_docker.to_string_lossy().into_owned(),
            ]),
            transport: Some("cli".to_string()),
        }),
    };
    let exec = GitRegressionExecOptions {
        timeout_ms: Some(30_000),
        overwrite: true,
        sync_last_manifest: false,
        extra_tests: Vec::new(),
    };
    let res = qualify_git_regression_v2_with_exec(&opts, exec).await;
    assert!(
        res.is_ok(),
        "non-default workspace member check in container must infer -p member_pkg inside container: {:?}",
        res.as_ref().err()
    );
    let manifest = res.unwrap();
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_eq!(
        manifest["evidenceContext"]["adapter"]["configuration"]["package"],
        "member_pkg"
    );
    assert_eq!(manifest["isolation"]["level"], "CONTAINER");
    let replay = replay_evidence_manifest(&manifest);
    assert!(replay.valid, "replay failed: {replay:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cargo_container_honors_isolation_env_build_target_and_aborts_on_probe_cleanup_failure() {
    let dir = temp_dir("cargo-env-target-and-cleanup");
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");

    write_file(
        &repo,
        "Cargo.toml",
        "[package]\nname = \"demo_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &repo,
        "src/lib.rs",
        "pub fn double(x: i32) -> i32 { x * 2 }\npub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    write_file(
        &repo,
        "tests/base.rs",
        "#[test]\nfn base_double() {\n    assert_eq!(demo_crate::double(4), 8);\n}\n",
    );

    let request = json!({
        "schemaVersion": "6.0.0",
        "repository": {
            "root": repo.to_string_lossy(),
            "exclude": [".git", "target", ".assertledger"],
            "includeDependencies": false,
            "git": "excluded",
            "snapshot": "repository",
            "include": []
        },
        "adapter": {
            "kind": "cargo-test",
            "executable": "cargo",
            "baseTests": ["tests/base.rs"]
        },
        "isolation": {
            "kind": "container",
            "image": PINNED_IMAGE,
            "environment": [
                { "name": "TZ", "value": "UTC" },
                { "name": "CARGO_BUILD_TARGET", "value": "x86_64-unknown-linux-musl" }
            ],
            "limits": {
                "memoryBytes": 1073741824,
                "cpuMillicores": 2000,
                "pids": 256,
                "temporaryDirectoryBytes": 67108864
            }
        },
        "candidateRoots": ["tests/regression.rs"],
        "budgets": {
            "maximumCandidates": 1,
            "maximumWorlds": 3,
            "maximumExecutions": 12,
            "maximumRepositoryFiles": 1000,
            "maximumRepositoryBytes": 10485760,
            "maximumWorldOverlayBytes": 1048576,
            "maximumCandidateBytes": 1048576,
            "maximumTotalCandidateBytes": 1048576,
            "timeoutMsPerExecution": 30000,
            "maximumOutputBytes": 65536
        },
        "policy": {
            "policyVersion": "1.0.0",
            "requiredAttempts": 2,
            "minimumTargetWeightPermille": 1000,
            "maximumSelectedCandidates": 1,
            "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
        },
        "worlds": [
            {
                "id": "fixed",
                "kind": "REFERENCE",
                "required": true,
                "weight": 0,
                "provenance": "fixed reference",
                "files": []
            },
            {
                "id": "bug",
                "kind": "TARGET",
                "required": true,
                "weight": 1,
                "provenance": "known bug target",
                "files": [{
                    "path": "src/lib.rs",
                    "content": "pub fn double(x: i32) -> i32 { x * 2 }\npub fn add(a: i32, b: i32) -> i32 { a - b }\n"
                }]
            },
            {
                "id": "neutral",
                "kind": "NEUTRAL",
                "required": true,
                "weight": 0,
                "provenance": "neutral control",
                "files": []
            }
        ],
        "candidates": [
            {
                "id": "cand-1",
                "files": [{
                    "path": "tests/regression.rs",
                    "content": "#[test]\nfn reg_add() {\n    assert_eq!(demo_crate::add(2, 3), 5);\n}\n"
                }]
            }
        ]
    });

    // Part A: declared isolation.environment CARGO_BUILD_TARGET must flow into metadata & tree probes.
    let fake_docker_env =
        write_fake_docker_script(&dir.join("docker-env-target"), "cargo-env-target");
    let opts_env = VerifyCampaignOptions {
        container_runtime_command: Some(vec![
            "node".to_string(),
            fake_docker_env.to_string_lossy().into_owned(),
        ]),
        container_transport: Some("cli".to_string()),
        vitest_dependency_root: None,
    };
    let (manifest, diags) = verify_campaign_with_diagnostics(request.clone(), &opts_env)
        .await
        .expect("cargo-test container campaign with declared CARGO_BUILD_TARGET should succeed");
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    let env_state = dir.join("docker-env-target").join("fake-state");
    let meta_args = std::fs::read_to_string(env_state.join("metadata-args.txt"))
        .expect("metadata probe args recorded");
    assert!(
        meta_args.contains("--filter-platform x86_64-unknown-linux-musl"),
        "expected cargo metadata to honor declared isolation.environment CARGO_BUILD_TARGET, got: {meta_args}"
    );
    let tree_args =
        std::fs::read_to_string(env_state.join("tree-args.txt")).expect("tree probe args recorded");
    assert!(
        tree_args.contains("--target x86_64-unknown-linux-musl"),
        "expected cargo tree to honor declared isolation.environment CARGO_BUILD_TARGET, got: {tree_args}"
    );
    let replay = replay_evidence_manifest(&manifest);
    assert!(replay.valid, "replay failed: {replay:?}");

    // Part B: cleanup failure on a pre-run cargo metadata probe MUST abort fail-closed.
    let fake_docker_cleanup = write_fake_docker_script(
        &dir.join("docker-cleanup-fail"),
        "cargo-metadata-cleanup-fail",
    );
    let opts_cleanup = VerifyCampaignOptions {
        container_runtime_command: Some(vec![
            "node".to_string(),
            fake_docker_cleanup.to_string_lossy().into_owned(),
        ]),
        container_transport: Some("cli".to_string()),
        vitest_dependency_root: None,
    };
    let err = verify_campaign_with_diagnostics(request, &opts_cleanup)
        .await
        .expect_err("metadata probe CONTAINER_CLEANUP_FAILED must abort campaign fail-closed");
    assert!(
        err.contains("CONTAINER_CLEANUP_FAILED"),
        "expected CONTAINER_CLEANUP_FAILED, got: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cargo_container_extra_args_config_never_reads_host_outside_files() {
    let dir = temp_dir("cargo-container-config-escape");
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");

    write_file(
        &repo,
        "Cargo.toml",
        "[package]\nname = \"demo_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &repo,
        "src/lib.rs",
        "pub fn double(x: i32) -> i32 { x * 2 }\npub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    write_file(
        &repo,
        "tests/base.rs",
        "#[test]\nfn base_double() {\n    assert_eq!(demo_crate::double(4), 8);\n}\n",
    );

    // Host file strictly outside the repository snapshot; container mode MUST NEVER read it.
    let outside_host_cfg = dir.join("host-outside-cargo-config.toml");
    std::fs::write(
        &outside_host_cfg,
        "[build]\ntarget = \"sparc64-unknown-hostleak\"\n",
    )
    .expect("write outside host config");

    let fake_docker =
        write_fake_docker_script(&dir.join("docker-cargo-cfg"), "cargo-reject-host-config");
    let request = json!({
        "schemaVersion": "6.0.0",
        "repository": {
            "root": repo.to_string_lossy(),
            "exclude": [".git", "target", ".assertledger"],
            "includeDependencies": false,
            "git": "excluded",
            "snapshot": "repository",
            "include": []
        },
        "adapter": {
            "kind": "cargo-test",
            "executable": "cargo",
            "baseTests": ["tests/base.rs"],
            "extraArgs": ["--config", outside_host_cfg.to_string_lossy()]
        },
        "isolation": {
            "kind": "container",
            "image": PINNED_IMAGE,
            "environment": [{ "name": "TZ", "value": "UTC" }],
            "limits": {
                "memoryBytes": 1073741824,
                "cpuMillicores": 2000,
                "pids": 256,
                "temporaryDirectoryBytes": 67108864
            }
        },
        "candidateRoots": ["tests/regression.rs"],
        "budgets": {
            "maximumCandidates": 1,
            "maximumWorlds": 3,
            "maximumExecutions": 12,
            "maximumRepositoryFiles": 1000,
            "maximumRepositoryBytes": 10485760,
            "maximumWorldOverlayBytes": 1048576,
            "maximumCandidateBytes": 1048576,
            "maximumTotalCandidateBytes": 1048576,
            "timeoutMsPerExecution": 30000,
            "maximumOutputBytes": 65536
        },
        "policy": {
            "policyVersion": "1.0.0",
            "requiredAttempts": 2,
            "minimumTargetWeightPermille": 1000,
            "maximumSelectedCandidates": 1,
            "acceptedTargetOutcomes": ["ASSERTION_FAILURE"]
        },
        "worlds": [
            {
                "id": "fixed",
                "kind": "REFERENCE",
                "required": true,
                "weight": 0,
                "provenance": "fixed reference",
                "files": []
            },
            {
                "id": "bug",
                "kind": "TARGET",
                "required": true,
                "weight": 1,
                "provenance": "known bug target",
                "files": [{
                    "path": "src/lib.rs",
                    "content": "pub fn double(x: i32) -> i32 { x * 2 }\npub fn add(a: i32, b: i32) -> i32 { a - b }\n"
                }]
            },
            {
                "id": "neutral",
                "kind": "NEUTRAL",
                "required": true,
                "weight": 0,
                "provenance": "neutral control",
                "files": []
            }
        ],
        "candidates": [
            {
                "id": "cand-1",
                "files": [{
                    "path": "tests/regression.rs",
                    "content": "#[test]\nfn reg_add() {\n    assert_eq!(demo_crate::add(2, 3), 5);\n}\n"
                }]
            }
        ]
    });

    let opts = VerifyCampaignOptions {
        container_runtime_command: Some(vec![
            "node".to_string(),
            fake_docker.to_string_lossy().into_owned(),
        ]),
        container_transport: Some("cli".to_string()),
        vitest_dependency_root: None,
    };
    let (manifest, diags) = verify_campaign_with_diagnostics(request, &opts)
        .await
        .expect("cargo-test container campaign should complete");
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    let fake_state = dir.join("docker-cargo-cfg").join("fake-state");
    assert!(
        fake_state.join("metadata-ran.flag").exists(),
        "expected container cargo metadata probe to execute"
    );
    assert!(
        !fake_state.join("host-config-leaked.flag").exists(),
        "container mode MUST NOT read host --config files outside workspace or leak their target to cargo metadata"
    );
    assert_eq!(
        manifest["decision"]["status"], "VERIFIED",
        "container mode must ignore absolute host --config path and verify using container rustc triple; manifest={manifest}"
    );
    assert_eq!(manifest["isolation"]["level"], "CONTAINER");
    let replay = replay_evidence_manifest(&manifest);
    assert!(replay.valid, "replay failed: {replay:?}");

    let _ = std::fs::remove_dir_all(&dir);
}
