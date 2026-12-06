#!/usr/bin/env node
// Generates zero-postinstall npm binary-wrapper packages for AssertLedger:
// - Meta-package: assertledger (optionalDependencies + ~25-line bin/assertledger.js shim)
// - Platform packages: @assertledger/cli-{linux-x64,linux-arm64,darwin-arm64,win32-x64}

import { chmodSync, copyFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const REPO_URL = "https://github.com/hoklims/assertledger";
const HOMEPAGE = "https://hoklims.github.io/assertledger/";

const PLATFORMS = [
  {
    pkg: "@assertledger/cli-linux-x64",
    dir: "cli-linux-x64",
    os: "linux",
    cpu: "x64",
    target: "x86_64-unknown-linux-gnu",
    bin: "assertledger",
  },
  {
    pkg: "@assertledger/cli-linux-arm64",
    dir: "cli-linux-arm64",
    os: "linux",
    cpu: "arm64",
    target: "aarch64-unknown-linux-gnu",
    bin: "assertledger",
  },
  {
    pkg: "@assertledger/cli-darwin-arm64",
    dir: "cli-darwin-arm64",
    os: "darwin",
    cpu: "arm64",
    target: "aarch64-apple-darwin",
    bin: "assertledger",
  },
  {
    pkg: "@assertledger/cli-win32-x64",
    dir: "cli-win32-x64",
    os: "win32",
    cpu: "x64",
    target: "x86_64-pc-windows-msvc",
    bin: "assertledger.exe",
  },
];

function parseArgs(argv) {
  const opts = { version: "3.15.0", out: "dist-npm", artifactsDir: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--version" && argv[i + 1]) {
      opts.version = argv[++i].replace(/^v/, "");
    } else if (arg === "--out" && argv[i + 1]) {
      opts.out = argv[++i];
    } else if (arg === "--artifacts-dir" && argv[i + 1]) {
      opts.artifactsDir = argv[++i];
    } else if (arg === "-h" || arg === "--help") {
      console.log(
        "Usage: node packaging/npm/generate.mjs [--version 3.15.0] [--out dist-npm] [--artifacts-dir path]"
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return opts;
}

const SHIM_SOURCE = `#!/usr/bin/env node
"use strict";
const { spawnSync } = require("node:child_process");

const PACKAGES = {
  "linux-x64": ["@assertledger/cli-linux-x64", "bin/assertledger"],
  "linux-arm64": ["@assertledger/cli-linux-arm64", "bin/assertledger"],
  "darwin-arm64": ["@assertledger/cli-darwin-arm64", "bin/assertledger"],
  "win32-x64": ["@assertledger/cli-win32-x64", "bin/assertledger.exe"],
};

const key = process.platform + "-" + process.arch;
const entry = PACKAGES[key];
if (!entry) {
  console.error("Unsupported platform for AssertLedger npm wrapper: " + key);
  process.exit(1);
}

let binPath;
try {
  binPath = require.resolve(entry[0] + "/" + entry[1]);
} catch {
  console.error("Missing platform binary package " + entry[0] + ". Reinstall without omitting optionalDependencies.");
  process.exit(1);
}

const result = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });
if (result.error) throw result.error;
process.exit(result.status === null ? 1 : result.status);
`;

function writeJson(filePath, value) {
  writeFileSync(filePath, JSON.stringify(value, null, 2) + "\n", "utf8");
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const outRoot = resolve(opts.out);
  mkdirSync(outRoot, { recursive: true });

  const optionalDependencies = {};

  for (const p of PLATFORMS) {
    optionalDependencies[p.pkg] = opts.version;
    const pkgDir = join(outRoot, p.dir);
    const binDir = join(pkgDir, "bin");
    mkdirSync(binDir, { recursive: true });

    writeJson(join(pkgDir, "package.json"), {
      name: p.pkg,
      version: opts.version,
      description: `AssertLedger native Rust binary for ${p.os}-${p.cpu} (${p.target})`,
      homepage: HOMEPAGE,
      repository: { type: "git", url: `git+${REPO_URL}.git` },
      license: "MIT",
      os: [p.os],
      cpu: [p.cpu],
      files: [`bin/${p.bin}`, "README.md"],
      publishConfig: { access: "public" },
    });

    writeFileSync(
      join(pkgDir, "README.md"),
      `# ${p.pkg}\n\nPlatform binary package for [AssertLedger](${HOMEPAGE}) (\`${p.target}\`). Install the \`assertledger\` meta-package instead of depending on this package directly.\n`,
      "utf8"
    );

    if (opts.artifactsDir) {
      const srcBin = resolve(opts.artifactsDir, p.target, p.bin);
      if (!existsSync(srcBin)) {
        throw new Error(`Missing expected binary artifact: ${srcBin}`);
      }
      const destBin = join(binDir, p.bin);
      copyFileSync(srcBin, destBin);
      if (p.os !== "win32") {
        chmodSync(destBin, 0o755);
      }
    }
  }

  const metaDir = join(outRoot, "assertledger");
  const metaBinDir = join(metaDir, "bin");
  mkdirSync(metaBinDir, { recursive: true });

  writeJson(join(metaDir, "package.json"), {
    name: "assertledger",
    version: opts.version,
    description: "Fail-closed, cryptographically replayable proof engine for AI-generated tests",
    homepage: HOMEPAGE,
    repository: { type: "git", url: `git+${REPO_URL}.git` },
    license: "MIT",
    bin: {
      assertledger: "./bin/assertledger.js",
      testforge: "./bin/assertledger.js",
    },
    files: ["bin/assertledger.js", "README.md"],
    optionalDependencies,
    engines: { node: ">=18" },
    publishConfig: { access: "public" },
  });

  const shimPath = join(metaBinDir, "assertledger.js");
  writeFileSync(shimPath, SHIM_SOURCE, "utf8");
  chmodSync(shimPath, 0o755);

  writeFileSync(
    join(metaDir, "README.md"),
    `# assertledger\n\nZero-postinstall npm binary wrapper for [AssertLedger](${HOMEPAGE}) v${opts.version}.\n`,
    "utf8"
  );

  console.log(`Generated assertledger v${opts.version} npm packages in ${outRoot}`);
}

main();
