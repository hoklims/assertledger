//! Per-subcommand `--help` usage text and help-flag detection.

use super::*;

pub(super) const CHECK_USAGE: &str = "\
Usage: assertledger check [repository] [options]

Prove that a regression test catches a real bug across 3 Git worlds:
  1. FIXED CODE  (--after REF, default HEAD)   : your test must PASS
  2. KNOWN BUG   (--before REF, default HEAD~1): your test must CATCH the bug
  3. NEUTRAL     (--neutral REF|auto)          : unrelated code must stay PASS

Daily zero-plumbing loop:
  --changed                      Auto-resolve base (--base auto), changed regression test(s),
                                 and fail-closed disjoint neutral ancestor (--neutral auto)
  --base <git-ref|auto>          Resolve buggy base via merge-base or auto (@{upstream} / default branch / HEAD~1)
  --mode <release|dev>           Proof sealing mode: release (default, 2 attempts) or dev (1 attempt, refused by hook git --strict)

Neutral control (required unless --changed is passed):
  --neutral <git-ref|auto>       Neutral Git commit/ref unrelated to the bug, or 'auto' (fail-closed disjoint ancestor)
  --neutral-reason <text>        Short explanation of why the neutral ref is unrelated (optional with --neutral auto)

Execution mode (choose one):
  --dry-run                      Preview the 3-world plan without running any code
  --container-image <img@sha256> Run inside an isolated container image (recommended)
  --allow-unsafe-execution       Run locally (UNSANDBOXED) on reviewed code only

Additional options:
  --test <path>                  Regression test file (repeatable; auto-detected if 1 changed, or multiple with --changed;
                                 supports JS/TS test files, Rust tests/*.rs, inline Rust #[cfg(test)] in src/*.rs, and Python pytest .py files)
  --before <git-ref>             Buggy commit ref (defaults to HEAD~1; conflicts with --base)
  --after <git-ref>              Fixed commit ref (defaults to HEAD)
  --base-test <path>             Optional baseline test file (auto-detected if omitted, repeatable)
  --timeout-ms <ms>              Per-execution timeout in ms (1000..600000; default 120000 for Cargo, 30000 for Vitest/Jest/pytest)
  --out <relative-dir>           Directory inside the repo to save proof artifacts
  --overwrite                    Replace a previous AssertLedger output directory safely
  --brief | --json               Compact summary or machine-readable JSON output
  --lang <fr|en>                 Output language
  -h, --help                     Show this help message

Verified runs automatically refresh '.assertledger/last-manifest.json'.
Cargo campaigns default to single-worker execution (override with ASSERTLEDGER_CONCURRENCY=<N>).

Examples:
  assertledger check --changed --dry-run
  assertledger check --changed --mode dev --allow-unsafe-execution
  assertledger check . --neutral HEAD~2 --neutral-reason \"unrelated commit\" --dry-run
";

pub(super) const DOCTOR_USAGE: &str = "\
Usage: assertledger doctor [repository] [options]

Inspect static repository readiness without modifying files (or run controlled
runtime probes with --runtime --allow-unsafe-execution).

Options:
  --framework <id>               Explicit test framework override
  --package-manager <id>         Explicit package manager override (bun, npm, pnpm, yarn, ...)
  --test-command-json <path>     Custom test command JSON file
  --adapter-config <path>        Custom adapter configuration path
  --exclude <name>               Additional directory/file name to exclude (repeatable)
  --runtime                      Run controlled runtime runner probes
  --allow-unsafe-execution       Authorize UNSANDBOXED local runtime probes (with --runtime)
  --brief | --json               Compact summary or machine-readable JSON output
  --lang <fr|en>                 Output language
  -h, --help                     Show this help message
";

pub(super) const INIT_USAGE: &str = "\
Usage: assertledger init [repository] [options]

Detect and write (or update) portable AssertLedger initialization files
(assertledger.config.json and assertledger.lock.json).

Options:
  --dry-run                      Preview initialization without writing files
  --update                       Atomically update existing config & lockfile in place
  --framework <id>               Explicit test framework override
  --package-manager <id>         Explicit package manager override
  --test-command-json <path>     Custom test command JSON file
  --adapter-config <path>        Custom adapter configuration path
  --exclude <name>               Additional directory/file name to exclude (repeatable)
  --json                         Emit machine-readable JSON output
  -h, --help                     Show this help message
";

pub(super) const DEMO_USAGE: &str = "\
Usage: assertledger demo --allow-unsafe-execution [options]

Run the built-in 3-world fixture in a disposable temporary workspace (UNSANDBOXED)
to see how AssertLedger separates a strong regression test from a weak one.

Options:
  --allow-unsafe-execution       Explicitly authorize local fixture execution
  --report-html <path>           Write an interactive Proof Explorer HTML report
  --brief | --json               Compact summary or machine-readable JSON output
  --lang <fr|en>                 Output language
  -h, --help                     Show this help message
";

pub(super) const VERIFY_USAGE: &str = "\
Usage: assertledger verify [request.json|-] [options]

Execute a v2-v7 verification campaign and emit a cryptographically sealed
evidence manifest.

Options:
  --out <path>                   Write the JSON manifest directly to a UTF-8 file (no BOM).
                                 With .assertledger/last-manifest.json and no uncommitted tracked
                                 change, runs on the committed content of HEAD and names that
                                 commit, as the strict hooks require
  --container-runtime <json>     Container runtime argv JSON
  --container-transport <mode>   Container transport mode
  --allow-unsafe-execution       Authorize UNSANDBOXED trusted-local execution
  --allow-windows-native-execution
                                 Authorize declared Windows-native execution
  --report-html <path>           Write an interactive Proof Explorer HTML report
  --brief | --json               Compact summary or machine-readable JSON output
  --lang <fr|en>                 Output language
  -h, --help                     Show this help message

Adapters:
  Official: node-test, bun-test, cargo-test, vitest, jest, pytest
  Custom:   testforge-command (protocolVersion \"1.0.0\")

cargo-test notes:
  - Runs with concurrency=1 by default so rustc does not oversubscribe RAM/CPU (override via ASSERTLEDGER_CONCURRENCY).
  - For crates in a subdirectory, pass \"extraArgs\": [\"--manifest-path\", \"subcrate/Cargo.toml\"] in adapter config.
  - Note: AssertLedger spawns child `cargo test` processes sequentially in isolated temp workspaces;
    avoid running AssertLedger inside an outer watchdog that kills sibling `cargo` processes.

testforge-command 1.0.0 contract:
  Environment variables passed to your command:
    TESTFORGE_RESULT_FILE      Absolute path where your command MUST write JSON
    TESTFORGE_CANDIDATE_FILES  JSON array of candidate relative paths ([] on control runs)

  Required JSON written to TESTFORGE_RESULT_FILE:
    {
      \"protocolVersion\": \"1.0.0\",
      \"outcome\": \"PASS\" | \"ASSERTION_FAILURE\" | \"COMPILE_FAILURE\" | \"COLLECTION_FAILURE\"
                 | \"PROCESS_CRASH\" | \"TIMEOUT\" | \"INFRA_ERROR\" | \"NO_TEST_DISCOVERED\",
      \"testsDiscovered\": <integer >= 0>,
      \"candidateTestsDiscovered\": <integer >= 0, <= testsDiscovered>,
      \"attributed\": <boolean>
    }

  Fail-closed rules:
    - Control runs (TESTFORGE_CANDIDATE_FILES == \"[]\"): attributed MUST be false,
      candidateTestsDiscovered MUST be 0.
    - PASS with candidate: exit code MUST be 0, candidateTestsDiscovered >= 1, attributed: true.
    - ASSERTION_FAILURE with candidate: exit code MUST be non-zero (never 0) and attributed: true.
    - Operational errors (COMPILE_FAILURE, PROCESS_CRASH, TIMEOUT, etc.) never count as bug detection.
";

pub(super) const IMPORT_WITNESS_USAGE: &str = "\
Usage: assertledger import-witness [request.json|-] --out DIRECTORY [options]

Replay a recorded red/green witness and emit a sealed evidence bundle (manifest.json + summary.md).

Options:
  --out <dir>                    Target directory for the witness bundle (required)
  --container-image <ref>        Container image pinned by digest (NAME@sha256:DIGEST)
  --container-runtime <json>     Container runtime argv JSON
  --container-transport <mode>   Container transport mode
  --allow-unsafe-execution       Authorize UNSANDBOXED trusted-local execution
  --allow-windows-native-execution
                                 Authorize declared Windows-native execution
  --env <NAME>                   Allowlist an environment variable (repeatable)
  --json                         Emit machine-readable JSON result
  -h, --help                     Show this help message
";

pub(super) const QUALIFY_USAGE: &str = "\
Usage: assertledger qualify [request.json|-] --allow-unsafe-execution [--json]

Execute a scoped UNSANDBOXED qualification orchestration and emit a sealed receipt.

Options:
  --allow-unsafe-execution       Explicitly authorize UNSANDBOXED local qualification (required)
  --json                         Emit machine-readable JSON receipt
  -h, --help                     Show this help message

Related commands:
  assertledger qualification-plan --help
  assertledger qualification-replay --help
  assertledger qualification-ci --help
";

pub(super) fn is_subcommand_help_request(argv: &[String]) -> bool {
    let mut index = 1;
    while let Some(arg) = argv.get(index).map(String::as_str) {
        if arg == "--" {
            break;
        }
        if matches!(arg, "-h" | "--help") {
            return true;
        }
        if matches!(
            arg,
            "--before"
                | "--base"
                | "--after"
                | "--neutral"
                | "--neutral-reason"
                | "--mode"
                | "--test"
                | "--base-test"
                | "--out"
                | "--timeout-ms"
                | "--container-image"
                | "--container-runtime"
                | "--container-transport"
                | "--framework"
                | "--package-manager"
                | "--test-command-json"
                | "--adapter-config"
                | "--exclude"
                | "--lang"
                | "--client"
                | "--report-html"
                | "--verification-request"
                | "--env"
        ) {
            index += 2;
        } else {
            index += 1;
        }
    }
    false
}

pub(super) fn subcommand_help_text(command: &str) -> &'static str {
    match command {
        "check" => CHECK_USAGE,
        "doctor" => DOCTOR_USAGE,
        "init" => INIT_USAGE,
        "demo" => DEMO_USAGE,
        "verify" => VERIFY_USAGE,
        "import-witness" => IMPORT_WITNESS_USAGE,
        "qualify" => QUALIFY_USAGE,
        _ => USAGE,
    }
}
