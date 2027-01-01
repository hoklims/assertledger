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
    }} else if (MODE === "jest" || MODE === "jest-symlink-meta") {{
      const rep = files.get("reporter/assertledger-jest-reporter.cjs");
      const pre = files.get("reporter/assertledger-jest-freeze.cjs");
      if (!rep || rep.mode !== 0o444 || rep.uid !== 0 || !pre || pre.mode !== 0o444 || pre.uid !== 0) {{
        process.stderr.write("invalid jest reporter/preload asset permissions\n");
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
    (MODE === "vitest-symlink-meta" && baseName === "vitest-meta.json") ||
    (MODE === "jest-symlink-meta" && baseName === "jest-meta.json")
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

  if (MODE === "jest" || MODE === "jest-symlink-meta") {{
    if (!String(state.env.NODE_OPTIONS || "").includes("--require=/assertledger/reporter/assertledger-jest-freeze.cjs")) {{
      process.stderr.write("missing NODE_OPTIONS jest freeze require\n");
      process.exit(4);
    }}
    if (!String(state.env.NODE_OPTIONS || "").includes("--no-enable-source-maps")) {{
      process.stderr.write("missing NODE_OPTIONS --no-enable-source-maps\n");
      process.exit(4);
    }}
    if (!String(state.env.NODE_OPTIONS || "").includes("--disable-sigusr1")) {{
      process.stderr.write("missing NODE_OPTIONS --disable-sigusr1\n");
      process.exit(4);
    }}
    if (state.env.ASSERTLEDGER_JEST_META_FILE !== "/assertledger/out/jest-meta.json") {{
      process.stderr.write("missing ASSERTLEDGER_JEST_META_FILE\n");
      process.exit(4);
    }}
    if (state.env.ASSERTLEDGER_JEST_HMAC_KEY !== undefined) {{
      process.stderr.write("ASSERTLEDGER_JEST_HMAC_KEY must never be passed via container env\n");
      process.exit(4);
    }}
    if (state.env.ASSERTLEDGER_JEST_KEY_FILE !== "/assertledger/out/jest-hmac.key") {{
      process.stderr.write("missing ASSERTLEDGER_JEST_KEY_FILE\n");
      process.exit(4);
    }}
    if (state.env.ASSERTLEDGER_JEST_REQUIRE_SANDBOX_WORKER !== "1") {{
      process.stderr.write("missing ASSERTLEDGER_JEST_REQUIRE_SANDBOX_WORKER=1\n");
      process.exit(4);
    }}
    const cargsCheck = state.containerArgs || [];
    if (
      !cargsCheck.includes("--maxWorkers=1") ||
      !cargsCheck.includes("--workerThreads=false") ||
      cargsCheck.includes("--runInBand")
    ) {{
      process.stderr.write("jest container must use --maxWorkers=1 --workerThreads=false (not --runInBand)\n");
      process.exit(4);
    }}
    const hmacKeyHex = String(files["out/jest-hmac.key"] || "").trim();
    if (!/^[0-9a-f]{{64}}$/.test(hmacKeyHex)) {{
      process.stderr.write("missing staged out/jest-hmac.key\n");
      process.exit(4);
    }}
    const srcCalc = files["repository/src/calc.js"] || "";
    const isBuggy = srcCalc.includes("a - b");
    const cargs = state.containerArgs || [];
    const testArgs = cargs.filter((a, i) => !a.startsWith("-") && cargs[i - 1] !== "--config");
    const testResults = [];
    const suitesByFile = {{}};
    let anyFailed = false;
    for (const tf of testArgs) {{
      const abs = "/assertledger/repository/" + tf.replace(/^\.\//, "");
      const isCand = tf.includes("regression");
      if (isCand && isBuggy) {{
        anyFailed = true;
        const failMsg = "Error: expect(received).toBe(expected)\n\nExpected: 5\nReceived: -1";
        const failDigest = crypto.createHash("sha256").update(failMsg, "utf8").digest("hex");
        testResults.push({{
          name: abs,
          status: "failed",
          message: "FAIL tests/regression.test.js",
          assertionResults: [{{
            fullName: "reg catches bug",
            status: "failed",
            failureMessages: [failMsg],
          }}],
        }});
        suitesByFile[abs] = {{
          hasTestExecError: false,
          testExecErrorMessage: "",
          leaks: false,
          openHandleCount: 0,
          passedTests: 0,
          totalTests: 1,
          failedTests: [{{
            allStructuredAssertions: true,
            allHaveUserFrames: true,
            frameLocations: [{{ file: abs, line: 3, column: 22 }}],
            failureMessagesDigest: failDigest,
          }}],
        }};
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
        suitesByFile[abs] = {{
          hasTestExecError: false,
          testExecErrorMessage: "",
          leaks: false,
          openHandleCount: 0,
          passedTests: 1,
          totalTests: 1,
          failedTests: [],
        }};
      }}
    }}
    const report = {{ success: !anyFailed, numRuntimeErrorTestSuites: 0, testResults }};
    const metaPayload = JSON.stringify({{
      reporterRan: true,
      reportSuccess: !anyFailed,
      wasInterrupted: false,
      numRuntimeErrorTestSuites: 0,
      openHandleCount: 0,
      suitesByFile,
    }});
    const metaMac = crypto
      .createHmac("sha256", Buffer.from(hmacKeyHex, "hex"))
      .update(metaPayload, "utf8")
      .digest("hex");
    fs.writeFileSync(path.join(STATE_DIR, name + "__out__jest-report.json"), JSON.stringify(report), "utf8");
    fs.writeFileSync(path.join(STATE_DIR, name + "__out__jest-meta.json"), JSON.stringify({{ payload: metaPayload, mac: metaMac }}), "utf8");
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
        ..Default::default()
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
        ..Default::default()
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

fn write_fake_stdio_docker_script(dir: &Path, mode: &str) -> PathBuf {
    let script_path = dir.join("fake-stdio-docker.mjs");
    let state_dir = dir.join("fake-state");
    std::fs::create_dir_all(&state_dir).expect("create fake stdio state dir");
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

function parseTarMaybeGz(buf) {{
  const raw = buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b ? zlib.gunzipSync(buf) : buf;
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
      for (const line of data.toString("utf8").split("\n")) {{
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

function dockerFrame(streamType, text) {{
  const payload = Buffer.from(text, "utf8");
  const hdr = Buffer.alloc(8, 0);
  hdr[0] = streamType;
  hdr.writeUInt32BE(payload.length, 4);
  return Buffer.concat([hdr, payload]);
}}

function runBunSimulation(name, state) {{
  const files = state.files || {{}};
  const env = state.env || {{}};
  const key = Buffer.from(env.ASSERTLEDGER_BUN_HMAC_KEY || "", "hex");
  const sign = (ev) => {{
    const payload = JSON.stringify(ev);
    const mac = crypto.createHmac("sha256", key).update(payload).digest("hex");
    return JSON.stringify({{ payload, mac }});
  }};
  const cargs = state.cmd || [];
  const hasCand = cargs.some((a) => a.includes("regression.test.js"));
  const sumSrc = files["repository/src/sum.js"] || "";
  const isBuggy = sumSrc.includes("a - b");

  if (MODE === "stdio-missing-junit-404" && hasCand) {{
    return {{ exitCode: 2, stdout: "", stderr: "crashed before junit\n" }};
  }}

  const events = [sign({{ kind: "ready" }})];
  events.push(sign({{ kind: "found", id: "t-base", file: "/assertledger/repository/tests/base.test.js" }}));
  events.push(sign({{ kind: "end", id: "t-base", status: "pass" }}));
  let tests = 1;
  let failures = 0;
  if (hasCand) {{
    tests += 1;
    events.push(sign({{ kind: "found", id: "t-cand", file: "/assertledger/repository/tests/regression.test.js" }}));
    if (isBuggy) {{
      failures += 1;
      events.push(sign({{ kind: "end", id: "t-cand", status: "fail", owned: true }}));
    }} else {{
      events.push(sign({{ kind: "end", id: "t-cand", status: "pass" }}));
    }}
  }}
  const junit = `<?xml version="1.0" encoding="UTF-8"?><testsuites tests="${{tests}}" failures="${{failures}}" skipped="0"></testsuites>`;
  fs.writeFileSync(path.join(STATE_DIR, name + "__out__bun-junit.xml"), junit, "utf8");
  fs.writeFileSync(path.join(STATE_DIR, name + "__out__bun-events.jsonl"), events.join("\n") + "\n", "utf8");
  return {{ exitCode: failures > 0 ? 1 : 0, stdout: "bun test ok\n", stderr: "" }};
}}

if (cmd === "system" && args[1] === "dial-stdio") {{
  if (MODE === "stdio-unavailable") {{
    process.stderr.write("dial-stdio unsupported\n");
    process.exit(1);
  }}
  let buf = Buffer.alloc(0);
  const send = (status, statusText, bodyBuf, contentType) => {{
    let hdr = `HTTP/1.1 ${{status}} ${{statusText}}\r\n`;
    if (contentType) hdr += `Content-Type: ${{contentType}}\r\n`;
    if (status !== 204 && bodyBuf !== null) hdr += `Content-Length: ${{bodyBuf.length}}\r\n`;
    hdr += "\r\n";
    process.stdout.write(hdr);
    if (status !== 204 && bodyBuf !== null && bodyBuf.length > 0) process.stdout.write(bodyBuf);
  }};
  const sendChunkedWithTrailers = (status, statusText, bodyBuf, contentType) => {{
    let hdr = `HTTP/1.1 ${{status}} ${{statusText}}\r\n`;
    if (contentType) hdr += `Content-Type: ${{contentType}}\r\n`;
    hdr += "Transfer-Encoding: chunked\r\n\r\n";
    const mid = Math.floor(bodyBuf.length / 2);
    const parts = [Buffer.from(hdr, "ascii")];
    for (const slice of [bodyBuf.subarray(0, mid), bodyBuf.subarray(mid)]) {{
      if (slice.length > 0) {{
        parts.push(Buffer.from(slice.length.toString(16) + "\r\n", "ascii"));
        parts.push(slice);
        parts.push(Buffer.from("\r\n", "ascii"));
      }}
    }}
    parts.push(Buffer.from("0\r\nX-Docker-Trailer: one\r\nX-Extra: two\r\n\r\n", "ascii"));
    process.stdout.write(Buffer.concat(parts));
  }};

  const handleRequest = (method, target, body) => {{
    const [pathname, queryStr = ""] = target.split("?");
    const params = new URLSearchParams(queryStr);

    if (method === "GET" && pathname === "/version") {{
      if (MODE === "stdio-hang-secondary") {{
        const marker = path.join(STATE_DIR, "first-version-done");
        if (fs.existsSync(marker)) {{
          setTimeout(() => {{}}, 60_000);
          return true;
        }}
        fs.writeFileSync(marker, "1");
      }}
      send(200, "OK", Buffer.from(JSON.stringify({{
        Version: "27.3.1",
        ApiVersion: "1.45",
        Os: "linux",
        Arch: "amd64",
      }})), "application/json");
      return false;
    }}
    if (method === "GET" && pathname === "/v1.45/info") {{
      send(200, "OK", Buffer.from(JSON.stringify({{
        OSType: "linux",
        CgroupVersion: "2",
        SecurityOptions: ["name=seccomp,profile=builtin"],
      }})), "application/json");
      return false;
    }}
    if (method === "GET" && pathname.startsWith("/v1.45/images/") && pathname.endsWith("/json")) {{
      send(200, "OK", Buffer.from(JSON.stringify({{
        Id: EXPECTED_DIGEST,
        Os: "linux",
        Architecture: "amd64",
        RepoDigests: ["oven/bun@" + EXPECTED_DIGEST],
      }})), "application/json");
      return false;
    }}
    if (method === "POST" && pathname === "/v1.45/containers/create") {{
      const name = params.get("name") || "";
      const payload = JSON.parse(body.toString("utf8"));
      const hc = payload.HostConfig || {{}};
      if (
        hc.NetworkMode !== "none" ||
        hc.ReadonlyRootfs !== true ||
        !(hc.CapDrop || []).includes("ALL") ||
        !(hc.SecurityOpt || []).includes("no-new-privileges") ||
        (hc.LogConfig || {{}}).Type !== "none" ||
        payload.User !== "65534:65534" ||
        !(hc.Mounts || []).some((m) => m.Type === "volume" && m.Target === "/assertledger") ||
        !(hc.Tmpfs || {{}})["/tmp"]
      ) {{
        send(400, "Bad Request", Buffer.from("missing hardened host config"), "text/plain");
        return false;
      }}
      const env = {{}};
      for (const kv of payload.Env || []) {{
        const eq = kv.indexOf("=");
        if (eq > 0) env[kv.slice(0, eq)] = kv.slice(eq + 1);
      }}
      fs.writeFileSync(
        path.join(STATE_DIR, name + ".json"),
        JSON.stringify({{ name, env, cmd: payload.Cmd || [] }}),
      );
      fs.appendFileSync(path.join(STATE_DIR, "stdio-creates.log"), name + "\n");
      send(201, "Created", Buffer.from(JSON.stringify({{ Id: "a".repeat(64) }})), "application/json");
      return false;
    }}
    const archMatch = pathname.match(/^\/v1\.45\/containers\/([^/]+)\/archive$/);
    if (method === "PUT" && archMatch) {{
      const name = decodeURIComponent(archMatch[1]);
      const files = parseTarMaybeGz(body);
      const preload = files.get("reporter/bun-preload.mjs");
      const assertions = files.get("reporter/bun-assertions.mjs");
      if (!preload || preload.mode !== 0o444 || preload.uid !== 0 || !assertions || assertions.mode !== 0o444 || assertions.uid !== 0) {{
        send(400, "Bad Request", Buffer.from("bad preload permissions"), "text/plain");
        return false;
      }}
      const stateFile = path.join(STATE_DIR, name + ".json");
      const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
      state.files = Object.fromEntries([...files.entries()].map(([k, v]) => [k, v.content]));
      fs.writeFileSync(stateFile, JSON.stringify(state));
      send(200, "OK", Buffer.alloc(0), "text/plain");
      return false;
    }}
    if (method === "GET" && archMatch) {{
      const name = decodeURIComponent(archMatch[1]);
      const p = params.get("path") || "";
      const baseName = path.posix.basename(p);
      const outPath = path.join(STATE_DIR, name + "__out__" + baseName);
      if (!fs.existsSync(outPath)) {{
        send(404, "Not Found", Buffer.from(JSON.stringify({{ message: "not found" }})), "application/json");
        return false;
      }}
      const data = fs.readFileSync(outPath);
      const entryType = MODE === "stdio-symlink-junit" && baseName === "bun-junit.xml" ? "2" : "0";
      const archive = tarSingleFile(baseName, data, entryType);
      if (MODE === "stdio-chunked-trailers") {{
        sendChunkedWithTrailers(200, "OK", archive, "application/x-tar");
      }} else {{
        send(200, "OK", archive, "application/x-tar");
      }}
      return false;
    }}
    const attachMatch = pathname.match(/^\/v1\.45\/containers\/([^/]+)\/attach$/);
    if (method === "POST" && attachMatch) {{
      const name = decodeURIComponent(attachMatch[1]);
      process.stdout.write(
        "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n",
      );
      const startedPath = path.join(STATE_DIR, name + ".started");
      const timer = setInterval(() => {{
        if (!fs.existsSync(startedPath)) return;
        const info = JSON.parse(fs.readFileSync(startedPath, "utf8"));
        clearInterval(timer);
        if (MODE === "stdio-timeout" && info.hasCand) {{
          return;
        }}
        if (MODE === "stdio-malformed-frame" && info.hasCand) {{
          const bad = Buffer.from([1, 9, 0, 0, 0, 0, 0, 2, 0x6f, 0x6b]);
          process.stdout.write(bad, () => process.exit(0));
          return;
        }}
        if (MODE === "stdio-unknown-stream-type" && info.hasCand) {{
          const sysErr = dockerFrame(3, "daemon system error");
          process.stdout.write(sysErr, () => process.exit(0));
          return;
        }}
        if (MODE === "stdio-huge-multiplexed-output") {{
          const chunks = [];
          const outChunk = "A".repeat(32768);
          const errChunk = "E".repeat(32768);
          for (let i = 0; i < 8; i++) {{
            chunks.push(dockerFrame(1, outChunk));
            chunks.push(dockerFrame(2, errChunk));
          }}
          process.stdout.write(Buffer.concat(chunks), () => process.exit(0));
          return;
        }}
        const chunks = [];
        if (info.stdout) chunks.push(dockerFrame(1, info.stdout));
        if (info.stderr) chunks.push(dockerFrame(2, info.stderr));
        process.stdout.write(Buffer.concat(chunks), () => process.exit(0));
      }}, 5);
      return true;
    }}
    const startMatch = pathname.match(/^\/v1\.45\/containers\/([^/]+)\/start$/);
    if (method === "POST" && startMatch) {{
      const name = decodeURIComponent(startMatch[1]);
      const stateFile = path.join(STATE_DIR, name + ".json");
      const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
      const hasCand = (state.cmd || []).some((a) => a.includes("regression.test.js"));
      const sim = runBunSimulation(name, state);
      state.exitCode = sim.exitCode;
      state.hasCand = hasCand;
      state.status = (MODE === "stdio-timeout" || MODE === "stdio-wait-timeout") && hasCand ? "running" : "exited";
      fs.writeFileSync(stateFile, JSON.stringify(state));
      fs.writeFileSync(
        path.join(STATE_DIR, name + ".started"),
        JSON.stringify({{ hasCand, stdout: sim.stdout, stderr: sim.stderr }}),
      );
      send(204, "No Content", null, null);
      return false;
    }}
    const waitMatch = pathname.match(/^\/v1\.45\/containers\/([^/]+)\/wait$/);
    if (method === "POST" && waitMatch) {{
      const name = decodeURIComponent(waitMatch[1]);
      const stateFile = path.join(STATE_DIR, name + ".json");
      const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
      if (MODE === "stdio-wait-timeout" && state.hasCand) {{
        setTimeout(() => {{}}, 60_000);
        return true;
      }}
      const body = Buffer.from(JSON.stringify({{ StatusCode: state.exitCode ?? 0 }}));
      if (MODE === "stdio-connection-close-and-eof-body") {{
        process.stdout.write(
          "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
        );
        process.stdout.write(body, () => process.exit(0));
        return true;
      }}
      send(200, "OK", body, "application/json");
      return false;
    }}
    const inspectMatch = pathname.match(/^\/v1\.45\/containers\/([^/]+)\/json$/);
    if (method === "GET" && inspectMatch) {{
      const name = decodeURIComponent(inspectMatch[1]);
      const stateFile = path.join(STATE_DIR, name + ".json");
      const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
      const body = Buffer.from(JSON.stringify({{
        State: {{
          Status: state.status || "exited",
          ExitCode: state.exitCode ?? 0,
          Error: "",
          StartedAt: "2026-01-01T00:00:00Z",
        }},
      }}));
      if (MODE === "stdio-unframed-keepalive") {{
        process.stdout.write(
          "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
        );
        process.stdout.write(body);
        return false;
      }}
      if (MODE === "stdio-chunked-trailers") {{
        sendChunkedWithTrailers(200, "OK", body, "application/json");
      }} else {{
        send(200, "OK", body, "application/json");
      }}
      return false;
    }}
    const killMatch = pathname.match(/^\/v1\.45\/containers\/([^/]+)\/kill$/);
    if (method === "POST" && killMatch) {{
      const name = decodeURIComponent(killMatch[1]);
      fs.appendFileSync(path.join(STATE_DIR, "stdio-kills.log"), name + "\n");
      const stateFile = path.join(STATE_DIR, name + ".json");
      if (fs.existsSync(stateFile)) {{
        const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
        state.status = "exited";
        fs.writeFileSync(stateFile, JSON.stringify(state));
      }}
      send(204, "No Content", null, null);
      return false;
    }}
    const rmMatch = pathname.match(/^\/v1\.45\/containers\/([^/]+)$/);
    if (method === "DELETE" && rmMatch) {{
      const name = decodeURIComponent(rmMatch[1]);
      fs.rmSync(path.join(STATE_DIR, name + ".json"), {{ force: true }});
      fs.rmSync(path.join(STATE_DIR, name + ".started"), {{ force: true }});
      fs.appendFileSync(path.join(STATE_DIR, "stdio-removes.log"), name + "\n");
      send(204, "No Content", null, null);
      return false;
    }}
    send(404, "Not Found", Buffer.from("unknown route"), "text/plain");
    return false;
  }};

  let upgraded = false;
  process.stdin.on("data", (chunk) => {{
    if (upgraded) return;
    buf = Buffer.concat([buf, chunk]);
    while (!upgraded) {{
      const hdrEnd = buf.indexOf("\r\n\r\n");
      if (hdrEnd < 0) return;
      const head = buf.subarray(0, hdrEnd).toString("utf8");
      const lines = head.split("\r\n");
      const [method, target] = lines[0].split(" ");
      let contentLength = 0;
      for (const line of lines.slice(1)) {{
        const idx = line.indexOf(":");
        if (idx > 0 && line.slice(0, idx).trim().toLowerCase() === "content-length") {{
          contentLength = parseInt(line.slice(idx + 1).trim(), 10) || 0;
        }}
      }}
      const totalLen = hdrEnd + 4 + contentLength;
      if (buf.length < totalLen) return;
      const body = buf.subarray(hdrEnd + 4, totalLen);
      buf = buf.subarray(totalLen);
      upgraded = handleRequest(method, target, body);
    }}
  }});
  process.stdin.resume();
}} else {{
  fs.appendFileSync(path.join(STATE_DIR, "cli-calls.log"), cmd + "\n");
  if (cmd === "version") {{
    process.stdout.write(JSON.stringify({{
      Client: {{ Version: "27.3.1" }},
      Server: {{ Version: "27.3.1", Os: "linux", Arch: "amd64" }},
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
    process.stdout.write(JSON.stringify({{
      Id: EXPECTED_DIGEST,
      Os: "linux",
      Architecture: "amd64",
      RepoDigests: ["oven/bun@" + EXPECTED_DIGEST],
    }}));
    process.exit(0);
  }}
  if (cmd === "create") {{
    let name = "";
    const env = {{}};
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
    fs.writeFileSync(path.join(STATE_DIR, name + ".json"), JSON.stringify({{ name, env, cmd: containerArgs }}));
    process.stdout.write(name + "\n");
    process.exit(0);
  }}
  if (cmd === "cp") {{
    if (args[1] === "--archive" && args[2] === "-") {{
      const name = (args[3] || "").split(":")[0];
      const chunks = [];
      for await (const chunk of process.stdin) chunks.push(chunk);
      const files = parseTarMaybeGz(Buffer.concat(chunks));
      const stateFile = path.join(STATE_DIR, name + ".json");
      const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
      state.files = Object.fromEntries([...files.entries()].map(([k, v]) => [k, v.content]));
      fs.writeFileSync(stateFile, JSON.stringify(state));
      process.exit(0);
    }}
    const src = args[1] || "";
    const colon = src.indexOf(":");
    const name = src.slice(0, colon);
    const baseName = path.posix.basename(src.slice(colon + 1));
    const outPath = path.join(STATE_DIR, name + "__out__" + baseName);
    if (!fs.existsSync(outPath)) process.exit(1);
    process.stdout.write(tarSingleFile(baseName, fs.readFileSync(outPath), "0"));
    process.exit(0);
  }}
  if (cmd === "start") {{
    const name = args[args.length - 1];
    const stateFile = path.join(STATE_DIR, name + ".json");
    const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
    const sim = runBunSimulation(name, state);
    state.exitCode = sim.exitCode;
    fs.writeFileSync(stateFile, JSON.stringify(state));
    process.exit(sim.exitCode);
  }}
  if (cmd === "inspect") {{
    const name = args[args.length - 1];
    const state = JSON.parse(fs.readFileSync(path.join(STATE_DIR, name + ".json"), "utf8"));
    process.stdout.write(JSON.stringify({{
      Status: "exited",
      ExitCode: state.exitCode ?? 0,
      Error: "",
      StartedAt: "2026-01-01T00:00:00Z",
    }}));
    process.exit(0);
  }}
  if (cmd === "rm") {{
    const name = args[args.length - 1];
    fs.rmSync(path.join(STATE_DIR, name + ".json"), {{ force: true }});
    process.exit(0);
  }}
  process.exit(1);
}}
"#,
        mode_json = serde_json::to_string(mode).unwrap(),
        state_dir_json = serde_json::to_string(&state_dir.to_string_lossy()).unwrap(),
        digest_json = serde_json::to_string(PINNED_DIGEST).unwrap(),
    );
    std::fs::write(&script_path, script).expect("write fake stdio docker script");
    script_path
}

fn make_bun_v6_container_request(repo: &Path, timeout_ms: u64) -> serde_json::Value {
    json!({
        "schemaVersion": "6.0.0",
        "repository": {
            "root": repo.to_string_lossy(),
            "exclude": [".git", "node_modules", ".assertledger"],
            "includeDependencies": false,
            "git": "excluded",
            "snapshot": "test-closure",
            "include": []
        },
        "adapter": {
            "kind": "bun-test",
            "executable": "bun",
            "baseTestFiles": ["tests/base.test.js"]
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
        "candidateRoots": ["tests/regression.test.js"],
        "budgets": {
            "maximumCandidates": 1,
            "maximumWorlds": 3,
            "maximumExecutions": 12,
            "maximumRepositoryFiles": 1000,
            "maximumRepositoryBytes": 10485760,
            "maximumWorldOverlayBytes": 1048576,
            "maximumCandidateBytes": 1048576,
            "maximumTotalCandidateBytes": 1048576,
            "timeoutMsPerExecution": timeout_ms,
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
                "provenance": "sum",
                "files": []
            },
            {
                "id": "bug",
                "kind": "TARGET",
                "required": true,
                "weight": 1,
                "provenance": "wrong op",
                "files": [{
                    "path": "src/sum.js",
                    "content": "export const add = (a, b) => a - b;\n"
                }]
            },
            {
                "id": "neutral",
                "kind": "NEUTRAL",
                "required": true,
                "weight": 0,
                "provenance": "eq",
                "files": [{
                    "path": "src/sum.js",
                    "content": "export const add = (a, b) => b + a;\n"
                }]
            }
        ],
        "candidates": [
            {
                "id": "cand-1",
                "files": [{
                    "path": "tests/regression.test.js",
                    "content": "import { expect, test } from \"bun:test\";\nimport { add } from \"../src/sum.js\";\ntest(\"adds\", () => expect(add(2, 3)).toBe(5));\n"
                }]
            }
        ]
    })
}

async fn run_fake_stdio_bun_mode(
    dir: &Path,
    repo: &Path,
    label: &str,
    mode: &str,
    timeout_ms: u64,
) -> (serde_json::Value, PathBuf) {
    let sub = dir.join(label);
    let fake = write_fake_stdio_docker_script(&sub, mode);
    let req = make_bun_v6_container_request(repo, timeout_ms);
    let opts = VerifyCampaignOptions {
        container_runtime_command: Some(vec![
            "node".to_string(),
            fake.to_string_lossy().into_owned(),
        ]),
        container_transport: Some("stdio".to_string()),
        vitest_dependency_root: None,
    };
    let (manifest, _diags) = verify_campaign_with_diagnostics(req, &opts)
        .await
        .expect("campaign should complete");
    (manifest, sub.join("fake-state"))
}

#[tokio::test]
async fn bun_container_stdio_transport_verifies_without_per_container_cli_spawns() {
    let dir = temp_dir("bun-stdio-ok");
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");
    write_file(&repo, "package.json", "{\"type\":\"module\"}\n");
    write_file(&repo, "src/sum.js", "export const add = (a, b) => a + b;\n");
    write_file(
        &repo,
        "tests/base.test.js",
        "import { expect, test } from \"bun:test\";\ntest(\"base\", () => expect(1).toBe(1));\n",
    );

    let request = make_bun_v6_container_request(&repo, 30_000);
    let stdio_dir = dir.join("stdio-runtime");
    let fake_stdio = write_fake_stdio_docker_script(&stdio_dir, "ok");
    let stdio_opts = VerifyCampaignOptions {
        container_runtime_command: Some(vec![
            "node".to_string(),
            fake_stdio.to_string_lossy().into_owned(),
        ]),
        container_transport: Some("stdio".to_string()),
        vitest_dependency_root: None,
    };
    let (stdio_manifest, diags) = verify_campaign_with_diagnostics(request.clone(), &stdio_opts)
        .await
        .expect("stdio bun-test campaign should verify");
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    assert_eq!(stdio_manifest["decision"]["status"], "VERIFIED");
    assert_eq!(
        stdio_manifest["observations"].as_array().map(Vec::len),
        Some(12)
    );
    let replay = replay_evidence_manifest(&stdio_manifest);
    assert!(replay.valid, "replay failed: {replay:?}");

    let state = stdio_dir.join("fake-state");
    let cli_calls: Vec<String> = std::fs::read_to_string(state.join("cli-calls.log"))
        .expect("cli-calls.log")
        .lines()
        .map(String::from)
        .collect();
    assert!(
        cli_calls
            .iter()
            .all(|c| matches!(c.as_str(), "version" | "info" | "image")),
        "expected zero per-container CLI invocations under stdio transport, got: {cli_calls:?}"
    );
    let creates = std::fs::read_to_string(state.join("stdio-creates.log"))
        .expect("stdio-creates.log")
        .lines()
        .count();
    let removes = std::fs::read_to_string(state.join("stdio-removes.log"))
        .expect("stdio-removes.log")
        .lines()
        .count();
    assert_eq!(creates, 12);
    assert_eq!(removes, 12);

    let cli_dir = dir.join("cli-runtime");
    let fake_cli = write_fake_stdio_docker_script(&cli_dir, "ok");
    let cli_opts = VerifyCampaignOptions {
        container_runtime_command: Some(vec![
            "node".to_string(),
            fake_cli.to_string_lossy().into_owned(),
        ]),
        container_transport: Some("cli".to_string()),
        vitest_dependency_root: None,
    };
    let (cli_manifest, _) = verify_campaign_with_diagnostics(request, &cli_opts)
        .await
        .expect("cli bun-test campaign should verify");
    assert_eq!(
        stdio_manifest["evidenceContext"],
        cli_manifest["evidenceContext"]
    );
    assert_eq!(stdio_manifest["decision"], cli_manifest["decision"]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn container_transport_stdio_fails_closed_and_auto_falls_back_to_cli() {
    let dir = temp_dir("bun-stdio-fallback");
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");
    write_file(&repo, "package.json", "{\"type\":\"module\"}\n");
    write_file(&repo, "src/sum.js", "export const add = (a, b) => a + b;\n");
    write_file(
        &repo,
        "tests/base.test.js",
        "import { expect, test } from \"bun:test\";\ntest(\"base\", () => expect(1).toBe(1));\n",
    );

    let request = make_bun_v6_container_request(&repo, 30_000);
    let fake_docker = write_fake_stdio_docker_script(&dir.join("docker"), "stdio-unavailable");
    let runtime_cmd = vec![
        "node".to_string(),
        fake_docker.to_string_lossy().into_owned(),
    ];

    let stdio_err = verify_campaign_with_diagnostics(
        request.clone(),
        &VerifyCampaignOptions {
            container_runtime_command: Some(runtime_cmd.clone()),
            container_transport: Some("stdio".to_string()),
            vitest_dependency_root: None,
        },
    )
    .await
    .expect_err("stdio transport must fail closed when dial-stdio is unavailable");
    assert_eq!(stdio_err, "CONTAINER_STDIO_UNAVAILABLE");

    let (auto_manifest, diags) = verify_campaign_with_diagnostics(
        request,
        &VerifyCampaignOptions {
            container_runtime_command: Some(runtime_cmd),
            container_transport: Some("auto".to_string()),
            vitest_dependency_root: None,
        },
    )
    .await
    .expect("auto transport must fall back to CLI when dial-stdio is unavailable");
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    assert_eq!(auto_manifest["decision"]["status"], "VERIFIED");
    assert!(replay_evidence_manifest(&auto_manifest).valid);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::cognitive_complexity)]
async fn bun_container_stdio_handles_404_timeout_symlink_and_malformed_frames_fail_closed() {
    let dir = temp_dir("bun-stdio-edge-cases");
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");
    write_file(&repo, "package.json", "{\"type\":\"module\"}\n");
    write_file(&repo, "src/sum.js", "export const add = (a, b) => a + b;\n");
    write_file(
        &repo,
        "tests/base.test.js",
        "import { expect, test } from \"bun:test\";\ntest(\"base\", () => expect(1).toBe(1));\n",
    );

    let (m404, s404) =
        run_fake_stdio_bun_mode(&dir, &repo, "case-404", "stdio-missing-junit-404", 30_000).await;
    assert_ne!(m404["decision"]["status"], "VERIFIED");
    let obs404 = m404["observations"].as_array().expect("observations");
    assert!(
        obs404
            .iter()
            .filter(|o| o["candidateId"].is_null())
            .all(|o| o["outcome"] == "PASS"),
        "HTTP 404 on candidate report download must not poison stdio for control runs"
    );
    assert!(
        obs404
            .iter()
            .filter(|o| !o["candidateId"].is_null())
            .all(|o| o["outcome"] == "INFRA_ERROR")
    );
    assert_eq!(
        std::fs::read_to_string(s404.join("stdio-removes.log"))
            .unwrap()
            .lines()
            .count(),
        12
    );

    let (mto, sto) =
        run_fake_stdio_bun_mode(&dir, &repo, "case-timeout", "stdio-timeout", 250).await;
    assert_ne!(mto["decision"]["status"], "VERIFIED");
    let obsto = mto["observations"].as_array().expect("observations");
    assert!(
        obsto
            .iter()
            .filter(|o| !o["candidateId"].is_null())
            .all(|o| o["outcome"] == "TIMEOUT"),
        "expected TIMEOUT on all candidate runs, got: {obsto:?}"
    );
    assert!(
        std::fs::read_to_string(sto.join("stdio-kills.log"))
            .unwrap_or_default()
            .lines()
            .count()
            >= 6,
        "timed-out containers must be killed via stdio"
    );
    assert_eq!(
        std::fs::read_to_string(sto.join("stdio-removes.log"))
            .unwrap()
            .lines()
            .count(),
        12
    );

    let (mwait_to, swait_to) =
        run_fake_stdio_bun_mode(&dir, &repo, "case-wait-timeout", "stdio-wait-timeout", 250).await;
    assert_ne!(mwait_to["decision"]["status"], "VERIFIED");
    let obswait = mwait_to["observations"].as_array().expect("observations");
    assert!(
        obswait
            .iter()
            .filter(|o| !o["candidateId"].is_null())
            .all(|o| o["outcome"] == "TIMEOUT"),
        "early stdio EOF followed by hanging /wait must classify as TIMEOUT (not INFRA_ERROR): {obswait:?}"
    );
    assert!(
        std::fs::read_to_string(swait_to.join("stdio-kills.log"))
            .unwrap_or_default()
            .lines()
            .count()
            >= 6,
        "wait-timed-out containers must be killed via stdio"
    );
    assert_eq!(
        std::fs::read_to_string(swait_to.join("stdio-removes.log"))
            .unwrap()
            .lines()
            .count(),
        12
    );

    let (msym, ssym) =
        run_fake_stdio_bun_mode(&dir, &repo, "case-symlink", "stdio-symlink-junit", 30_000).await;
    assert_ne!(msym["decision"]["status"], "VERIFIED");
    assert!(
        msym["observations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["outcome"] == "INFRA_ERROR")
    );
    assert_eq!(
        std::fs::read_to_string(ssym.join("stdio-removes.log"))
            .unwrap()
            .lines()
            .count(),
        12
    );

    let (mbad, sbad) = run_fake_stdio_bun_mode(
        &dir,
        &repo,
        "case-malformed",
        "stdio-malformed-frame",
        30_000,
    )
    .await;
    assert_ne!(mbad["decision"]["status"], "VERIFIED");
    assert!(
        mbad["observations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| !o["candidateId"].is_null())
            .all(|o| o["outcome"] == "INFRA_ERROR")
    );
    assert_eq!(
        std::fs::read_to_string(sbad.join("stdio-removes.log"))
            .unwrap()
            .lines()
            .count(),
        12
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::cognitive_complexity)]
async fn bun_container_stdio_protocol_hardening_trailers_close_stream_type_and_large_output() {
    let dir = temp_dir("bun-stdio-hardening");
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).expect("create repo");
    write_file(&repo, "package.json", "{\"type\":\"module\"}\n");
    write_file(&repo, "src/sum.js", "export const add = (a, b) => a + b;\n");
    write_file(
        &repo,
        "tests/base.test.js",
        "import { expect, test } from \"bun:test\";\ntest(\"base\", () => expect(1).toBe(1));\n",
    );

    let (m_trailers, s_trailers) = run_fake_stdio_bun_mode(
        &dir,
        &repo,
        "chunked-trailers",
        "stdio-chunked-trailers",
        30_000,
    )
    .await;
    assert_eq!(m_trailers["decision"]["status"], "VERIFIED");
    assert!(replay_evidence_manifest(&m_trailers).valid);
    assert_eq!(
        std::fs::read_to_string(s_trailers.join("stdio-removes.log"))
            .unwrap()
            .lines()
            .count(),
        12
    );

    let (m_close, s_close) = run_fake_stdio_bun_mode(
        &dir,
        &repo,
        "conn-close",
        "stdio-connection-close-and-eof-body",
        30_000,
    )
    .await;
    assert_eq!(m_close["decision"]["status"], "VERIFIED");
    assert!(replay_evidence_manifest(&m_close).valid);
    assert_eq!(
        std::fs::read_to_string(s_close.join("stdio-removes.log"))
            .unwrap()
            .lines()
            .count(),
        12
    );

    let (m_unframed, s_unframed) =
        run_fake_stdio_bun_mode(&dir, &repo, "unframed", "stdio-unframed-keepalive", 30_000).await;
    assert_ne!(m_unframed["decision"]["status"], "VERIFIED");
    assert!(
        m_unframed["observations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["outcome"] == "INFRA_ERROR")
    );
    assert_eq!(
        std::fs::read_to_string(s_unframed.join("stdio-removes.log"))
            .unwrap()
            .lines()
            .count(),
        12
    );

    let (m_stream, s_stream) = run_fake_stdio_bun_mode(
        &dir,
        &repo,
        "unknown-stream",
        "stdio-unknown-stream-type",
        30_000,
    )
    .await;
    assert_ne!(m_stream["decision"]["status"], "VERIFIED");
    let obs_stream = m_stream["observations"].as_array().unwrap();
    assert!(
        obs_stream
            .iter()
            .filter(|o| o["candidateId"].is_null())
            .all(|o| o["outcome"] == "PASS")
    );
    assert!(
        obs_stream
            .iter()
            .filter(|o| !o["candidateId"].is_null())
            .all(|o| o["outcome"] == "INFRA_ERROR")
    );
    assert_eq!(
        std::fs::read_to_string(s_stream.join("stdio-removes.log"))
            .unwrap()
            .lines()
            .count(),
        12
    );

    let (m_huge, s_huge) = run_fake_stdio_bun_mode(
        &dir,
        &repo,
        "huge-output",
        "stdio-huge-multiplexed-output",
        30_000,
    )
    .await;
    assert_eq!(m_huge["decision"]["status"], "VERIFIED");
    assert!(replay_evidence_manifest(&m_huge).valid);
    let expected_stdout_digest = format!(
        "sha256:{}",
        assertledger_engine::common::sha256_hex(&vec![b'A'; 32768 * 8])
    );
    let expected_stderr_digest = format!(
        "sha256:{}",
        assertledger_engine::common::sha256_hex(&vec![b'E'; 32768 * 8])
    );
    for obs in m_huge["observations"].as_array().unwrap() {
        assert_eq!(obs["stdoutDigest"], expected_stdout_digest);
        assert_eq!(obs["stderrDigest"], expected_stderr_digest);
    }
    assert_eq!(
        std::fs::read_to_string(s_huge.join("stdio-removes.log"))
            .unwrap()
            .lines()
            .count(),
        12
    );

    let sub_hang = dir.join("hang-secondary");
    let fake_hang = write_fake_stdio_docker_script(&sub_hang, "stdio-hang-secondary");
    let expected = assertledger_engine::docker_stdio::ExpectedContainerIdentity {
        image_reference: PINNED_IMAGE.to_string(),
        image_id: PINNED_DIGEST.to_string(),
        image_os: "linux".to_string(),
        image_architecture: "amd64".to_string(),
        server_version: "27.3.1".to_string(),
        server_os: "linux".to_string(),
        server_architecture: "amd64".to_string(),
        cgroup_version: "2".to_string(),
        security_options: vec!["name=seccomp,profile=builtin".to_string()],
    };
    let runtime_cmd = vec!["node".to_string(), fake_hang.to_string_lossy().into_owned()];
    let ctrl = assertledger_engine_runtime::docker_stdio::DockerStdioControl::open_with_pool_size(
        &runtime_cmd,
        &dir.to_string_lossy(),
        &expected,
        2,
    )
    .await
    .expect("primary slot should open");
    let started = std::time::Instant::now();
    let make_rm_input = |name: &str| assertledger_engine_runtime::process::ProcessInput {
        executable: runtime_cmd[0].clone(),
        args: vec![
            runtime_cmd[1].clone(),
            "rm".to_string(),
            "--force".to_string(),
            "--volumes".to_string(),
            name.to_string(),
        ],
        cwd: dir.to_string_lossy().into_owned(),
        environment: indexmap::IndexMap::new(),
        timeout_ms: 300,
        maximum_output_bytes: 65_536,
    };
    let slow_wait_input = assertledger_engine_runtime::process::ProcessInput {
        executable: runtime_cmd[0].clone(),
        args: vec![
            runtime_cmd[1].clone(),
            "inspect".to_string(),
            "--type=container".to_string(),
            "--format={{json .State}}".to_string(),
            "assertledger-1-1".to_string(),
        ],
        cwd: dir.to_string_lossy().into_owned(),
        environment: indexmap::IndexMap::new(),
        timeout_ms: 300,
        maximum_output_bytes: 65_536,
    };
    let _ = ctrl.run(&slow_wait_input, None).await;
    let t0 = std::time::Instant::now();
    let res = ctrl.run(&make_rm_input("assertledger-1-2"), None).await;
    let elapsed = t0.elapsed();
    assert_eq!(
        res.process.outcome,
        assertledger_engine_runtime::process::ProcessOutcome::InfraError
    );
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "secondary slot handshake must respect caller timeout_ms (300ms), took {elapsed:?} (total {:?})",
        started.elapsed()
    );
    ctrl.close().await;

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn jest_v7_container_campaign_verifies_replays_and_rejects_symlink_meta() {
    let dir = temp_dir("jest-container");
    let repo = dir.join("repo");
    write_file(&repo, "package.json", r#"{"name":"jest-container-demo"}"#);
    write_file(
        &repo,
        "src/calc.js",
        "module.exports.add = function add(a, b) { return a + b; };\n",
    );
    write_file(
        &repo,
        "tests/base.test.js",
        "test(\"base\", () => { expect(1).toBe(1); });\n",
    );

    let fake_docker = write_fake_docker_script(&dir.join("docker-jest"), "jest");
    let request = json!({
        "schemaVersion": "7.0.0",
        "repository": {
            "root": repo.to_string_lossy(),
            "exclude": [".git", "node_modules", ".assertledger"],
            "includeDependencies": false,
            "git": "excluded",
            "snapshot": "repository",
            "include": []
        },
        "adapter": {
            "kind": "jest",
            "executable": "jest",
            "baseTestFiles": ["tests/base.test.js"]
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
        "candidateRoots": ["tests/regression.test.js"],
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
                "files": [{ "path": "src/calc.js", "content": "module.exports.add = function add(a, b) { return a - b; };\n" }]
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
                    "path": "tests/regression.test.js",
                    "content": "const { test, expect } = require(\"@jest/globals\");\nconst { add } = require(\"../src/calc.js\");\ntest(\"reg\", () => { expect(add(2, 3)).toBe(5); });\n"
                }]
            }
        ]
    });

    assertledger_contracts::parsers::verification::parse_verification_request_v7(&request)
        .expect("v7 parser should accept jest with container isolation");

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
        .expect("jest container campaign should succeed");
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    assert_eq!(manifest["schemaVersion"], "7.0.0");
    assert_eq!(manifest["decision"]["status"], "VERIFIED");
    assert_eq!(manifest["adapter"]["kind"], "jest");
    assert_eq!(manifest["isolation"]["kind"], "container");
    assert_eq!(manifest["isolation"]["level"], "CONTAINER");
    assertledger_contracts::parsers::manifest::parse_evidence_manifest_v7(&manifest)
        .expect("jest container manifest should satisfy v7 schema");
    let replay = replay_evidence_manifest(&manifest);
    assert!(replay.valid, "jest container replay failed: {replay:?}");

    let hostile_docker =
        write_fake_docker_script(&dir.join("docker-jest-symlink"), "jest-symlink-meta");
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
        .expect("hostile jest campaign returns fail-closed manifest");
    assert_ne!(
        hostile_manifest["decision"]["status"], "VERIFIED",
        "symlinked jest-meta.json must never be credited as VERIFIED"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
