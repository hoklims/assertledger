//! Port of `src/contracts/diagnostic-catalogue.ts`.
//! Every diagnostic code, explanation, nextAction, and severity matches the TS catalogue verbatim.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiagnosticSeverity {
    Info,
    Blocking,
    Limitation,
}

impl DiagnosticSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Blocking => "blocking",
            Self::Limitation => "limitation",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticCatalogueEntry {
    pub code: &'static str,
    pub explanation: &'static str,
    pub next_action: &'static str,
    pub severity: DiagnosticSeverity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownDiagnosticCodeError {
    pub unknown_code: String,
}

impl fmt::Display for UnknownDiagnosticCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DIAGNOSTIC_CATALOGUE_INCOMPLETE: {}", self.unknown_code)
    }
}

impl std::error::Error for UnknownDiagnosticCodeError {}

pub const CATALOGUE: &[DiagnosticCatalogueEntry] = &[
    DiagnosticCatalogueEntry {
        code: "TEST_COMMAND_INDIRECT",
        explanation: "The test command is indirect without an explicit test path, or changes its working directory or workspace selection. Tests were found, but no reliable package-relative baseline can be derived from this command.",
        next_action: "Run doctor on the intended workspace package, or use --test-command-json to declare a direct runner with test paths relative to the inspected package and no directory or workspace redirection.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "PACKAGE_MANAGER_FROM_WORKSPACE_ROOT",
        explanation: "The package declares no manager of its own; pnpm was inherited from the pnpm-workspace.yaml that selects it, within the same repository. The evidence lock records files under the package only, so a later change at the workspace root is not detected by the lock.",
        next_action: "No action is required. Pass --package-manager to pin the manager from the package itself, and rerun init after the workspace root changes its package manager.",
        severity: DiagnosticSeverity::Info,
    },
    DiagnosticCatalogueEntry {
        code: "DIAGNOSTIC_CATALOGUE_INCOMPLETE",
        explanation: "A producer attempted to emit a diagnostic code without catalogue guidance.",
        next_action: "Retain the operation and error details, then report the missing diagnostic with the installed version.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "BUN_TEST_CONFIG_MISSING",
        explanation: "The Bun initialization result does not contain its expected configuration.",
        next_action: "Retain the result and report the inconsistency with the installed version.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "MISSING_FRAMEWORK",
        explanation: "The --framework option was supplied without a value.",
        next_action: "Provide a framework name such as node:test or bun:test.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "MISSING_VERIFICATION_REQUEST",
        explanation: "The --verification-request option was supplied without a path.",
        next_action: "Provide the request file path, or use - to read the request from stdin.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "JSON_INPUT_TOO_LARGE",
        explanation: "The JSON input exceeds the 16 MiB input limit.",
        next_action: "Provide a smaller request or input document within the published limit.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_AUDIT_EXCLUSIONS_INCONSISTENT",
        explanation: "The audit exclusion source and entries disagree with the recorded request.",
        next_action: "Retain the request and audit and report the inconsistency with the installed version.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "EVIDENCE_EXPORT_REQUEST_INVALID",
        explanation: "The evidence export request is invalid or contains duplicate obligations.",
        next_action: "Inspect the request and give each obligation a distinct identifier.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "EVIDENCE_EXPORT_INCONSISTENT",
        explanation: "The exported evidence contains inconsistent or duplicate identifiers.",
        next_action: "Retain the evidence and report the inconsistency with the installed version.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_ANALYSIS_INVALID",
        explanation: "The repository analysis does not match its schema.",
        next_action: "Retain the input and output and report the failure with the installed version.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_ANALYSIS_INCONSISTENT",
        explanation: "The repository analysis file count disagrees with its inventory.",
        next_action: "Retain the input and output and report the inconsistency with the installed version.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_AUDIT_INVALID",
        explanation: "The repository audit does not match its declared schema.",
        next_action: "Retain the input and output and report the failure with the installed version.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_AUDIT_RANKS_INVALID",
        explanation: "The audit module ranks are inconsistent.",
        next_action: "Retain the audit and report the inconsistency with the installed version.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_AUDIT_INVENTORY_INCONSISTENT",
        explanation: "The audit inventory facts disagree.",
        next_action: "Retain the audit and report the inconsistency with the installed version.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_AUDIT_FILES_INVALID",
        explanation: "The audit file inventory contains invalid or conflicting paths.",
        next_action: "Retain the audit and report the invalid inventory with the installed version.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_AUDIT_FILE_FACTS_INVALID",
        explanation: "The audit file facts are inconsistent.",
        next_action: "Retain the audit and report the inconsistent facts with the installed version.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_AUDIT_GIT_FACTS_INVALID",
        explanation: "The audit Git facts are inconsistent.",
        next_action: "Retain the audit and report the inconsistent Git facts with the installed version.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_AUDIT_MODULES_INCONSISTENT",
        explanation: "The audit module facts are inconsistent.",
        next_action: "Retain the audit and report the inconsistent module facts with the installed version.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_AUDIT_VERIFICATION_INCONSISTENT",
        explanation: "The audit verification request and projected facts disagree.",
        next_action: "Retain the request and audit and report the inconsistency with the installed version.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "TEST_CLOSURE_UNSUPPORTED",
        explanation: "The test closure cannot be determined for this adapter.",
        next_action: "Use a supported adapter with a bounded test closure, or remove the repository link.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "DUPLICATE_WORLD_ID",
        explanation: "Two worlds use the same identifier.",
        next_action: "Give each world a distinct id and resubmit the request.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "DUPLICATE_CANDIDATE_ID",
        explanation: "Two candidates use the same identifier.",
        next_action: "Give each candidate a distinct id and resubmit the request.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REFERENCE_WORLD_REQUIRED",
        explanation: "The request has no required reference world.",
        next_action: "Declare a required reference world representing the corrected behavior.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "TARGET_WORLD_REQUIRED",
        explanation: "The request has no required target world.",
        next_action: "Declare a required target world representing the defect to detect.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "NEUTRAL_WORLD_REQUIRED",
        explanation: "The request has no required neutral world.",
        next_action: "Declare a required neutral control world.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "TARGET_WEIGHT_REQUIRED",
        explanation: "A target world has no positive weight.",
        next_action: "Assign a positive weight to each target world.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "NON_TARGET_WEIGHT_FORBIDDEN",
        explanation: "A reference or neutral world has a nonzero weight.",
        next_action: "Set the weight of every non-target world to zero.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CANDIDATE_BYTES_EXCEEDED",
        explanation: "A candidate exceeds its declared byte budget.",
        next_action: "Reduce the candidate bytes or adjust the budget to the intended scope.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "TOTAL_CANDIDATE_BYTES_EXCEEDED",
        explanation: "The candidates exceed their total byte budget.",
        next_action: "Reduce the candidate batch or adjust the budget to the intended scope.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "WORLD_OVERLAY_BYTES_EXCEEDED",
        explanation: "The world overlays exceed their byte budget.",
        next_action: "Review overlay sizes and the declared budget without omitting required worlds.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "UNSAFE_TARGET_OUTCOME",
        explanation: "The request admits a target outcome that does not establish an attributed assertion failure.",
        next_action: "Use ASSERTION_FAILURE as the accepted target outcome.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "UNSAFE_NODE_TEST_ARGUMENT",
        explanation: "The node:test adapter contains unsupported extra arguments.",
        next_action: "Remove extra arguments that could alter the test evidence.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "UNSAFE_PYTEST_ARGUMENT",
        explanation: "The pytest adapter contains an extra argument that could alter plugin loading, configuration, collection, or test evidence.",
        next_action: "Remove flag-injecting or configuration-overriding pytest arguments (such as -p, -o, --override-ini, -c, --rootdir, --confcutdir, --import-mode, --basetemp, --pythonpath, or @file) and resubmit the request.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "UNSAFE_JEST_CONFIG_PATH",
        explanation: "The jest adapter config path is not a safe portable repository-relative path.",
        next_action: "Declare jest.config as a repository-relative path without path traversal, drive prefixes, backslashes, or leading dashes.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "UNSAFE_ADAPTER_TEST_PATH",
        explanation: "An adapter baseTestFiles entry is not a safe portable repository-relative path.",
        next_action: "Declare every baseTestFiles path as a repository-relative path without path traversal, drive prefixes, backslashes, or leading dashes.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "DUPLICATE_BASE_TEST_FILE",
        explanation: "An adapter declares the same base test file more than once under portable path rules.",
        next_action: "Declare each base test file once and resubmit the request.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RESERVED_ENVIRONMENT_VARIABLE",
        explanation: "The request includes a reserved environment variable.",
        next_action: "Remove the reserved variable from the execution environment declaration.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "SCHEMA_VERSION_UNSUPPORTED",
        explanation: "The request declares a schema version that this operation does not support.",
        next_action: "Inspect the supported schema with assertledger schema verification-request and supply a compatible request.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REQUEST_SCHEMA_INVALID",
        explanation: "The verification request does not match the declared request schema.",
        next_action: "Inspect the validation details and the schema from assertledger schema verification-request, then correct the request.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "INVALID_REPOSITORY_ROOT",
        explanation: "The repository root does not resolve to an accessible directory.",
        next_action: "Pass an existing accessible repository directory to analyze or audit.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "VERIFICATION_REQUEST_REPOSITORY_MISMATCH",
        explanation: "The verification request names a different repository root.",
        next_action: "Supply a request bound to the audited repository and rerun audit.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_CHANGED_DURING_AUDIT",
        explanation: "The repository inventory changed while the audit was running.",
        next_action: "Stop concurrent changes and rerun audit on a stable repository.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_BUN_VERSION_UNSUPPORTED",
        explanation: "The configured Bun version is unsupported by the official adapter.",
        next_action: "Install the Bun version supported by this AssertLedger release and rerun runtime doctor.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_BUN_EXECUTABLE_UNAVAILABLE",
        explanation: "The configured Bun executable could not be resolved or run.",
        next_action: "Check the configured executable and its availability, then rerun runtime doctor.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_BUN_DEPENDENCY_UNAVAILABLE",
        explanation: "The bun:test dependency could not be loaded.",
        next_action: "Check the Bun installation and rerun runtime doctor.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_BUN_PREFLIGHT_FAILED",
        explanation: "The synthetic Bun preflight did not pass.",
        next_action: "Inspect runtime doctor checks and repair the Bun environment before running verification.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "GIT_DISABLED",
        explanation: "Git history was disabled for this audit.",
        next_action: "Rerun audit without --no-git to include available Git history.",
        severity: DiagnosticSeverity::Limitation,
    },
    DiagnosticCatalogueEntry {
        code: "GIT_UNAVAILABLE",
        explanation: "Git could not identify a worktree at the audited root.",
        next_action: "Check Git availability and audit a Git worktree to include history.",
        severity: DiagnosticSeverity::Limitation,
    },
    DiagnosticCatalogueEntry {
        code: "GIT_HEAD_UNAVAILABLE",
        explanation: "Git HEAD or the shallow-repository state could not be read.",
        next_action: "Check the repository and its HEAD, then rerun audit.",
        severity: DiagnosticSeverity::Limitation,
    },
    DiagnosticCatalogueEntry {
        code: "GIT_HISTORY_SHALLOW",
        explanation: "The repository has shallow Git history.",
        next_action: "Fetch complete history and rerun audit if history measurements are needed.",
        severity: DiagnosticSeverity::Limitation,
    },
    DiagnosticCatalogueEntry {
        code: "GIT_HISTORY_TRUNCATED",
        explanation: "Git history exceeds the audit's 1,000-commit limit.",
        next_action: "Treat history measurements as unavailable; consult Git directly for the full history.",
        severity: DiagnosticSeverity::Limitation,
    },
    DiagnosticCatalogueEntry {
        code: "GIT_HISTORY_UNAVAILABLE",
        explanation: "Git history for the audit window could not be read.",
        next_action: "Check repository access and Git history, then rerun audit.",
        severity: DiagnosticSeverity::Limitation,
    },
    DiagnosticCatalogueEntry {
        code: "GIT_INDEX_UNAVAILABLE",
        explanation: "The Git index could not be read.",
        next_action: "Check repository access and the Git index, then rerun audit.",
        severity: DiagnosticSeverity::Limitation,
    },
    DiagnosticCatalogueEntry {
        code: "GIT_LATEST_HISTORY_UNAVAILABLE",
        explanation: "The latest Git history could not be read.",
        next_action: "Check repository access and Git history, then rerun audit.",
        severity: DiagnosticSeverity::Limitation,
    },
    DiagnosticCatalogueEntry {
        code: "VERIFICATION_REQUEST_UNAVAILABLE",
        explanation: "No verification request is available; worlds and candidates require operator or harness input.",
        next_action: "Describe worlds and candidates using assertledger schema verification-request, then supply a valid request to audit with --verification-request.",
        severity: DiagnosticSeverity::Limitation,
    },
    DiagnosticCatalogueEntry {
        code: "JAVASCRIPT_TOKENIZATION_FAILED",
        explanation: "JavaScript/TypeScript lexical scanning could not make bounded progress; the refusal names the file and offset.",
        next_action: "Inspect the named source file and report the lexical failure with a minimal reproduction. Audit does not return partial facts for that file.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_ROOT_INVALID",
        explanation: "The initialization root does not resolve to an accessible directory.",
        next_action: "Pass an existing repository directory to init or doctor and check its access permissions.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "PACKAGE_MANIFEST_INVALID",
        explanation: "The repository package.json is not a valid JSON object.",
        next_action: "Repair package.json and rerun static doctor before applying initialization.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "PACKAGE_MANAGER_INVALID",
        explanation: "The packageManager field names an unsupported package manager.",
        next_action: "Use pnpm, npm, yarn, bun, uv, poetry or pip in the package manifest, matching the repository toolchain.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "PACKAGE_MANAGER_OVERRIDE_INVALID",
        explanation: "The explicit package-manager choice is unsupported.",
        next_action: "Select pnpm, npm, yarn, bun, uv, poetry or pip with --package-manager.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "PACKAGE_MANAGER_AMBIGUOUS",
        explanation: "The detected package managers conflict or disagree with the explicit choice.",
        next_action: "Inspect the packageManager field and lockfiles, then choose the intended manager with --package-manager.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "PACKAGE_MANAGER_UNDETECTED",
        explanation: "No supported package manager was detected.",
        next_action: "Declare the intended package manager with --package-manager or add its package metadata or lockfile.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "FRAMEWORK_AMBIGUOUS",
        explanation: "Multiple test frameworks were detected, or the explicit choice disagrees with the detected frameworks.",
        next_action: "Inspect the detected frameworks and their files, then choose a detected framework with --framework (node:test, bun:test, vitest, jest or pytest).",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "FRAMEWORK_RESOLVED_BY_ROOT_AUTHORITY",
        explanation: "Multiple JS/TS test frameworks were detected, and root package.json Bun authority resolved the primary framework to bun:test while preserving visibility of secondary frameworks.",
        next_action: "No action is required when bun:test is your intended primary runner; pass --framework to pin a secondary framework explicitly.",
        severity: DiagnosticSeverity::Info,
    },
    DiagnosticCatalogueEntry {
        code: "FRAMEWORK_UNDETECTED",
        explanation: "No supported test framework was detected.",
        next_action: "Declare the intended runner with --framework or add its test imports, dependency or test script.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "FRAMEWORK_OVERRIDE_INVALID",
        explanation: "The explicit framework choice is unsupported.",
        next_action: "Select node:test, bun:test, vitest, jest or pytest with --framework.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "TEST_COMMAND_INVALID",
        explanation: "The explicit test command is not a safe bounded executable and argument array.",
        next_action: "Pass --test-command-json with a relative executable name and at most 100 arguments; avoid shell syntax, absolute paths and control characters.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "TEST_COMMAND_UNSAFE_OR_AMBIGUOUS",
        explanation: "The package test script cannot be interpreted as one safe executable and argument array.",
        next_action: "Review the runner command and declare it through --test-command-json; initialization does not execute shell scripts.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "BASE_TEST_FILES_UNAVAILABLE",
        explanation: "No base test files were found for the selected built-in adapter and test command.",
        next_action: "Check the test paths and runner selection, then rerun doctor with the intended framework and test command.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "BASE_TEST_FILES_LIMIT_EXCEEDED",
        explanation: "The selected built-in adapter inventory contains more than the 1,000 base test files allowed by the contract.",
        next_action: "Scope the test command to an operator-reviewed suite of at most 1,000 base tests, or declare exclusions only for files the campaign does not need; a bun-test-designated campaign runs only its designated tests and has no base inventory. Initialization never truncates the inventory.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "INIT_EVIDENCE_PATH_LIMIT_EXCEEDED",
        explanation: "An inventoried evidence path exceeds the initialization lock limit of 1,024 characters.",
        next_action: "Shorten the repository-relative path, or exclude only evidence the intended campaign does not need, then rerun static doctor.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "INIT_FILE_CONTENT_LIMIT_EXCEEDED",
        explanation: "A generated configuration or evidence lock exceeds the planned-file limit of 16,777,216 characters.",
        next_action: "Review the inventory and narrow initialization to the intended repository scope; exclude only irrelevant files. No managed file has been written for this plan.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "OFFICIAL_ADAPTER_UNAVAILABLE",
        explanation: "The detected framework has no built-in initialization adapter.",
        next_action: "Supply a supported structured-command adapter with --adapter-config and validate its attribution protocol before running a campaign.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_INIT_CONFIG_INVALID",
        explanation: "The generated initialization configuration does not satisfy its versioned schema.",
        next_action: "Inspect the adapter, test command and inventory limits; rerun static doctor after correcting the inputs and report a reproducible generated-config failure.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_INIT_CONFIG_INCONSISTENT",
        explanation: "Initialization configuration fields do not satisfy their semantic consistency rules.",
        next_action: "Check portable paths, framework and adapter agreement, then validate the configuration before applying it.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_INIT_LOCK_INVALID",
        explanation: "The initialization evidence lock does not satisfy its versioned schema.",
        next_action: "Inspect evidence paths and the lock schema; preserve configuration and regenerate the lock through init after correcting the inputs.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_INIT_LOCK_INCONSISTENT",
        explanation: "The initialization lock evidence, detections or digests are inconsistent.",
        next_action: "Restore stable repository evidence and regenerate the lock through init; do not repair its digest by hand.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_INIT_RESULT_INVALID",
        explanation: "The initialization result does not satisfy its versioned output schema.",
        next_action: "Inspect the reported plan and generated-file size limits; retain a reproduction and report the output-contract failure.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_INIT_RESULT_INCONSISTENT",
        explanation: "The initialization result, planned files and actions disagree.",
        next_action: "Preserve managed files, rerun static doctor on a stable repository and report a reproducible inconsistent plan.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_INIT_CANONICAL_INVALID",
        explanation: "Initialization could not canonicalize a contract value safely.",
        next_action: "Use schema-valid JSON inputs and retain a reproduction if generated initialization values still fail canonicalization.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "PORTABLE_PATH_COLLISION",
        explanation: "Repository paths collide under the portable case and Unicode normalization rules.",
        next_action: "Rename the conflicting entries so their portable paths are distinct before rerunning doctor or init.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "INIT_EVIDENCE_SNAPSHOT_INCONSISTENT",
        explanation: "An initialization evidence file has no matching captured bytes.",
        next_action: "Keep repository files stable and rerun static doctor; report a reproducible snapshot mismatch.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "INIT_PLAN_INCONSISTENT",
        explanation: "An initialization write action has no matching planned file.",
        next_action: "Preserve existing configuration and report the inconsistent plan before retrying initialization.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "INIT_WRITE_FAILED",
        explanation: "Initialization could not install a managed file atomically.",
        next_action: "Inspect permissions and the reported installed paths and temporary cleanup state; preserve partial files and rerun static doctor before retrying.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "INVALID_REPOSITORY_EXCLUDE",
        explanation: "A repository exclusion is malformed.",
        next_action: "For init and doctor, declare bare file or directory names without separators, at most 1,000 including the defaults; a verification request needs an array of strings. Every entry with an excluded name is skipped at any depth. Retain every source and base test required by the declared campaign.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "UNSUPPORTED_REPOSITORY_SYMLINK",
        explanation: "The analyzed repository set contains a symbolic link; AssertLedger neither follows nor copies links.",
        next_action: "Replace the link with a regular file or directory, or declare the name of the entry that contains it when no campaign needs it: pass --exclude to doctor or init, and init records it in assertledger.config.json for analyze and audit without a request to honor. Audit with a verification request uses only that request's exclusions plus defaults, matching the campaign copy; configuration cannot hide campaign files. Never exclude sources or tests the campaign requires.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "EXECUTION_BUDGET_EXCEEDED",
        explanation: "The complete declared campaign exceeds the execution budget.",
        next_action: "Reduce the candidate batch while preserving required worlds and attempts; inspect the projected cost before retrying.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CANDIDATE_BUDGET_EXCEEDED",
        explanation: "The candidate batch exceeds the declared limit.",
        next_action: "Submit a smaller candidate batch and retain the original evidence policy.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "WORLD_BUDGET_EXCEEDED",
        explanation: "The declared worlds exceed the campaign limit.",
        next_action: "Review the intended campaign scope and its budget; do not remove required controls to obtain a favorable verdict.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_BYTES_BUDGET_EXCEEDED",
        explanation: "The repository snapshot exceeds its byte budget.",
        next_action: "Inspect large generated files and exclude only irrelevant artifacts; required source and controls must remain included.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_FILE_BUDGET_EXCEEDED",
        explanation: "The repository snapshot exceeds its file-count budget.",
        next_action: "Inspect generated directories and narrow only irrelevant input; keep required source and controls.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "UNSUPPORTED_ISOLATION",
        explanation: "The requested isolation backend is unsupported.",
        next_action: "Keep the case unqualified unless a supported execution boundary is available. Trusted-local requires reviewed code and explicit consent; it is not a sandbox.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_EXECUTION_NOT_AUTHORIZED",
        explanation: "Runtime probes have no explicit operator capability.",
        next_action: "Review the local trust boundary before explicitly permitting runtime probes.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_CONFIGURATION_STALE",
        explanation: "Configuration or its evidence lock does not match the repository.",
        next_action: "Run static doctor and review the initialization plan before applying it.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_CONFIGURATION_BLOCKED",
        explanation: "Configuration inspection reports a blocking conflict.",
        next_action: "Run static doctor and resolve its precise configuration reasons.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_CONFIGURATION_UNAVAILABLE",
        explanation: "Configuration could not be inspected safely.",
        next_action: "Check the repository path and its managed configuration files with static doctor.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_ADAPTER_UNSUPPORTED",
        explanation: "The runtime diagnostic does not support this adapter.",
        next_action: "Use the supported generated node:test adapter; detection does not establish qualification.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_DEPENDENCY_UNAVAILABLE",
        explanation: "The controlled Node runtime cannot load its built-in test dependency.",
        next_action: "Repair the Node installation and rerun the runtime diagnostic.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_EXECUTABLE_UNAVAILABLE",
        explanation: "The Node executable cannot establish a stable supported identity.",
        next_action: "Check the installed executable and permissions, then rerun runtime doctor.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_NODE_VERSION_UNSUPPORTED",
        explanation: "The selected Node version is unsupported.",
        next_action: "Use Node 22.15 or later and rerun runtime doctor.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_PREFLIGHT_FAILED",
        explanation: "The controlled reporter, discovery or attribution probes failed.",
        next_action: "Check Node and AssertLedger installation, then repeat the probes; do not count this as regression evidence.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_TEMPORARY_WORKSPACE_UNAVAILABLE",
        explanation: "A disposable workspace could not be created, written or removed.",
        next_action: "Check access to the operating-system temporary directory and rerun the diagnostic.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "RUNTIME_REPOSITORY_TESTS_NOT_EXECUTED",
        explanation: "Runtime doctor checks synthetic probes without executing repository tests.",
        next_action: "Use an explicitly authorized check or verify campaign to assess the declared regression.",
        severity: DiagnosticSeverity::Limitation,
    },
    DiagnosticCatalogueEntry {
        code: "POLICY_SATISFIED",
        explanation: "The observations satisfy the declared policy.",
        next_action: "Replay the manifest and review the declared worlds and limitations before relying on it.",
        severity: DiagnosticSeverity::Info,
    },
    DiagnosticCatalogueEntry {
        code: "TARGET_STRENGTH_INSUFFICIENT",
        explanation: "The candidate did not detect enough declared bugs through an attributed assertion failure.",
        next_action: "Assert the corrected behavior, then rerun the same candidate against the declared buggy and control revisions.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "NO_ELIGIBLE_CANDIDATE",
        explanation: "No candidate passed all required evidence gates.",
        next_action: "Read the candidate reasons and fix the first failed gate before rerunning.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REFERENCE_NOT_GREEN",
        explanation: "The candidate fails on a required corrected reference.",
        next_action: "Check the expected behavior and make the test pass on the corrected revision first.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "NEUTRAL_NOT_GREEN",
        explanation: "The candidate fails on a declared neutral control.",
        next_action: "Check that the control preserves the intended behavior and inspect the failed assertion.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "OBSERVATIONS_DIVERGE",
        explanation: "Repeated observations disagree.",
        next_action: "Remove nondeterministic inputs and rerun every required attempt; do not select the convenient observation.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CANDIDATE_DISCOVERY_INVALID",
        explanation: "The runner did not discover and identify the expected candidate test.",
        next_action: "Check the committed test path, title and runner selection; ensure exactly the intended test is discovered.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CANDIDATE_EVIDENCE_INCOMPLETE",
        explanation: "Required observations are missing.",
        next_action: "Resolve execution or budget failures and run the complete declared campaign again.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CANDIDATE_EXECUTION_INCONCLUSIVE",
        explanation: "An operational failure prevents a conclusion about this candidate.",
        next_action: "Fix the timeout or infrastructure failure and rerun; operational errors do not prove bug detection.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CANDIDATE_EVIDENCE_INCONCLUSIVE",
        explanation: "At least one candidate has unstable or incomplete evidence.",
        next_action: "Inspect candidate reasons and complete stable observations before accepting evidence.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CONTROL_EVIDENCE_INVALID",
        explanation: "The base controls do not establish a valid campaign baseline.",
        next_action: "Fix the base tests or runner configuration on every declared world before testing the candidate.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "EVIDENCE_INPUT_INVALID",
        explanation: "The evidence does not satisfy the input contract.",
        next_action: "Validate the input with this package version's published schema and regenerate it from the original observations.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "PREREQUISITE_GATE_FAILED",
        explanation: "An earlier gate failed, so this gate was not evaluated.",
        next_action: "Resolve the first failed gate; an unrun gate is not a pass.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "TIMEOUT",
        explanation: "Execution exceeded its allowed duration.",
        next_action: "Diagnose the slow or stuck process and rerun; a timeout does not count as bug detection.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "PROCESS_CRASH",
        explanation: "The process failed without an attributable candidate assertion.",
        next_action: "Fix the runtime error and rerun; a generic throw does not count as bug detection.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "INFRA_ERROR",
        explanation: "The execution environment failed.",
        next_action: "Restore the required runtime and permissions, then repeat the campaign.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "NO_TEST_DISCOVERED",
        explanation: "The runner did not discover the required test.",
        next_action: "Check file selection and test registration before rerunning.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "COMPILE_FAILURE",
        explanation: "Compilation failed before valid assertion evidence was produced.",
        next_action: "Fix compilation and rerun; compiler errors do not count as bug detection.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "COLLECTION_FAILURE",
        explanation: "Test collection failed before valid assertion evidence was produced.",
        next_action: "Fix imports and test discovery, then rerun.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "UNSAFE_LOCAL_EXECUTION_NOT_ACKNOWLEDGED",
        explanation: "Local execution has not been authorized by the operator.",
        next_action: "Review the code and trust boundary. Use the explicit execution capability only for a trusted repository.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "GIT_REGRESSION_UNSAFE_EXECUTION_NOT_ALLOWED",
        explanation: "Git qualification requires an isolated container or explicit operator authorization for local code execution.",
        next_action: "Prefer a digest-pinned container image. Authorize UNSANDBOXED trusted-local execution only for reviewed code.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "ISOLATION_MODE_CONFLICT",
        explanation: "Container isolation and trusted-local authorization were requested together.",
        next_action: "Choose one execution mode: a container image for isolation, or trusted-local authorization for reviewed code only.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CONTAINER_RUNTIME_COMMAND_INVALID",
        explanation: "The container runtime command is not a non-empty JSON argv array.",
        next_action: "Pass the executable and its arguments as a JSON array, for example [\"docker\"]; shell strings are never executed.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CONTAINER_TRANSPORT_INVALID",
        explanation: "The operator selected an unknown container control transport.",
        next_action: "Use --container-transport auto, cli or stdio. Requests cannot select the runtime or its transport.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CONTAINER_STDIO_UNAVAILABLE",
        explanation: "The runtime could not establish a compatible, identity-checked Docker control connection over standard input/output; no campaign container was started.",
        next_action: "Check that the configured runtime supports docker system dial-stdio, or select --container-transport cli. No Docker host endpoint or WSL shell is required.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CONTAINER_RUNTIME_NOT_FOUND",
        explanation: "The configured container runtime command could not be started; nothing was executed.",
        next_action: "Install a Docker-compatible CLI or pass its argv explicitly, for example [\"wsl.exe\",\"-d\",\"Ubuntu\",\"--exec\",\"docker\"].",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CONTAINER_RUNTIME_UNAVAILABLE",
        explanation: "The container runtime did not report a reachable daemon; nothing was executed.",
        next_action: "Start or repair the container daemon, confirm the runtime version command succeeds, then rerun.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CONTAINER_RUNTIME_PLATFORM_UNSUPPORTED",
        explanation: "The container daemon does not run Linux containers.",
        next_action: "Use a daemon that runs Linux containers; Windows containers are unsupported.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CONTAINER_IMAGE_REFERENCE_INVALID",
        explanation: "The container image is not pinned by a sha256 digest.",
        next_action: "Use NAME@sha256:DIGEST; mutable tags cannot identify the execution environment.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CONTAINER_IMAGE_NOT_PRESENT",
        explanation: "The digest-pinned image is not present locally, and AssertLedger never pulls images.",
        next_action: "Review the image, pull it by the same digest with the runtime, for example docker pull NAME@sha256:DIGEST, then rerun.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CONTAINER_IMAGE_DIGEST_MISMATCH",
        explanation: "The local image does not carry the pinned digest.",
        next_action: "Pull the exact digest again or correct the reference; do not substitute a mutable tag.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CONTAINER_IMAGE_PLATFORM_UNSUPPORTED",
        explanation: "The pinned image is not a Linux image.",
        next_action: "Select a Linux image that provides the adapter executable.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CONTAINER_CLEANUP_FAILED",
        explanation: "A finished container could not be removed, so no campaign result was produced.",
        next_action: "Remove containers labeled assertledger.execution with the runtime, check the daemon, then rerun.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "MCP_REPOSITORY_ROOT_FORBIDDEN",
        explanation: "The requested repository is outside this server's allowed roots.",
        next_action: "Use the intended project root or ask the operator to configure a server for that trusted project.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "GIT_RUNTIME_DEPENDENCIES_UNSUPPORTED",
        explanation: "This Git qualification path does not transport runtime dependencies.",
        next_action: "Use a dependency-free JavaScript node:test case with built-in or relative imports; keep other cases unqualified.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "GIT_PACKAGE_IDENTITY_DRIFT_UNSUPPORTED",
        explanation: "Dependency or package identity differs between the declared revisions.",
        next_action: "Choose compatible revisions for this supported path; do not conceal dependency changes.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "GIT_REGRESSION_OUTPUT_EXISTS",
        explanation: "The evidence directory already exists.",
        next_action: "Choose a new output directory so existing evidence stays intact.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "GIT_REGRESSION_BASE_TESTS_INVALID",
        explanation: "The base-test selection does not satisfy the supported Git contract.",
        next_action: "Declare existing JavaScript base tests whose bytes remain identical across the three revisions.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "NODE_TEST_VERSION_UNSUPPORTED",
        explanation: "The selected Node runtime is outside the supported range.",
        next_action: "Use Node 22.15 or later and rerun the runtime diagnostic.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "NODE_TEST_EXECUTABLE_PROBE_FAILED",
        explanation: "The selected executable could not establish its Node identity.",
        next_action: "Check the installed Node executable and its permissions, then rerun the runtime diagnostic.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "NODE_TEST_REPORTER_MISSING",
        explanation: "The package's controlled Node reporter is unavailable.",
        next_action: "Reinstall the complete published package and rerun the runtime diagnostic.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "NODE_TEST_PROFILE_PREFLIGHT_FAILED",
        explanation: "Controlled reporter discovery or attribution did not match the supported protocol.",
        next_action: "Check the package and Node versions, then reinstall and rerun the diagnostic; keep the evidence unqualified.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "BUN_TEST_VERSION_UNSUPPORTED",
        explanation: "The selected Bun runtime is outside the qualified version and revision.",
        next_action: "Install Bun 1.4.4 and rerun the controlled runtime preflight.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "BUN_TEST_EXECUTABLE_PROBE_FAILED",
        explanation: "The selected executable could not establish a stable Bun identity.",
        next_action: "Check the Bun executable and its permissions, then rerun the runtime diagnostic.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "BUN_TEST_PROFILE_PREFLIGHT_FAILED",
        explanation: "A controlled Bun probe did not match its expected outcome, attribution or discovered-test counts, or produced no valid report. The campaign remains unqualified.",
        next_action: "Read the named probe and its expected/observed results on stderr or with --json. Null observed fields mean no valid driver report; inspect the process outcome, exit code, signal and deadline or runtime transport. For a mismatching report, check the pinned Bun version and AssertLedger installation. Repair the cause and rerun the complete preflight; never skip a failing probe.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "BUN_TEST_CONTAINER_UNSUPPORTED",
        explanation: "The Bun file-candidate profile has not been qualified in the container backend.",
        next_action: "Use explicitly authorized trusted-local execution for the qualified Bun version, or a v4 campaign with the bun-test-designated adapter, which runs in the container backend.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "BUN_TEST_ASSET_CHANGED_DURING_CAMPAIGN",
        explanation: "The bundled Bun driver, preload or assertion helper changed during the campaign.",
        next_action: "Restore a stable installation and run the complete campaign again.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "INIT_MANAGED_PATH_UNSAFE",
        explanation: "A managed configuration path is a link or a nonregular file.",
        next_action: "Inspect the path manually and use regular project-local files; existing content is preserved.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "CONFIG_CONFLICT",
        explanation: "Existing configuration differs from the detected initialization plan.",
        next_action: "Review the proposed configuration alongside your existing file and resolve the difference explicitly.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "LOCK_INVALID",
        explanation: "The initialization lock does not satisfy the contract.",
        next_action: "Inspect the lock and regenerate it through initialization after preserving your configuration.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "LOCK_CONFIG_MISMATCH",
        explanation: "The lock refers to different configuration bytes.",
        next_action: "Review the configuration change, then regenerate its lock through initialization.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_CHANGED_DURING_INIT",
        explanation: "Repository evidence changed while the initialization plan was being prepared.",
        next_action: "Wait until the repository is stable and rerun the diagnostic.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "ADAPTER_CONFIG_INVALID",
        explanation: "The adapter configuration is invalid.",
        next_action: "Validate it against the published schema and use the supported node:test adapter.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "ADAPTER_FRAMEWORK_INCOMPATIBLE",
        explanation: "The adapter and detected test framework do not match.",
        next_action: "Select the adapter matching the test runner; detection alone does not establish official support.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_LINK_IN_TEST_CLOSURE",
        explanation: "A symbolic link is on the module closure of a test that would run, or a runner discovering tests could reach one through it; requests before version 5.0.0 neither follow nor copy links.",
        next_action: "Replace the named link with a regular file or directory, or submit a version 5.0.0 request or a version 2.0.0 witness, which reproduces links that stay in the repository; excluding it would remove code the test needs.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_LINK_ESCAPES_ROOT",
        explanation: "A symbolic link resolves, or would resolve, outside the repository root.",
        next_action: "Remove the named link or replace it with repository content; a link out of the repository is never admitted.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "TEST_CLOSURE_UNBOUNDED",
        explanation: "A test module imports a computed or absolute specifier, so the files it can load are not statically bounded.",
        next_action: "A campaign refuses repository links in that case; replace the links, or make the named imports literal and repository-relative.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_LINK_OUTSIDE_TEST_CLOSURE",
        explanation: "Every repository link lies outside the module closure of the tests that would run; v4 campaigns leave such links out of the snapshot and record them.",
        next_action: "No action is required; v1 to v3 campaigns and analyze still refuse any link, so declare the entry's name with --exclude when they must run.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "WINDOWS_NATIVE_EXECUTION_NOT_ACKNOWLEDGED",
        explanation: "Windows-native execution was requested without the operator acknowledgement.",
        next_action: "Run it only for trusted code, with --allow-windows-native-execution or acknowledgedUnsafeExecution set; the manifest then records WINDOWS_NATIVE_UNSANDBOXED.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "WINDOWS_NATIVE_HOST_REQUIRED",
        explanation: "Windows-native execution was requested on a host that is not Windows.",
        next_action: "Use the container backend for Linux-runnable tests, or run the campaign on Windows.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "DESIGNATED_CANDIDATE_REQUIRED",
        explanation: "The bun-test-designated adapter runs only designated tests, and a candidate declares files instead.",
        next_action: "Name each candidate's existing test by file and describe path, or use the bun-test adapter for candidate files.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "DESIGNATED_CANDIDATE_ADAPTER_MISMATCH",
        explanation: "A designated test candidate was given to an adapter that runs candidate files.",
        next_action: "Use the bun-test-designated adapter for designated tests.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "DESIGNATED_TEST_OVERLAID",
        explanation: "A world rewrites the designated test file, so the test under verification would differ between worlds.",
        next_action: "Keep the designated test identical in every world and mutate only the code it covers.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "DESIGNATED_TEST_FILE_MISSING",
        explanation: "A designated test file is absent from the repository snapshot.",
        next_action: "Check the file path against the repository and its declared exclusions.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "DESIGNATED_TEST_TIMEOUT_EXCEEDS_EXECUTION",
        explanation: "Bun's per-test timeout is not shorter than the execution timeout, so it could never be observed.",
        next_action: "Declare a per-test timeout below timeoutMsPerExecution, or null for Bun's default.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "BUNFIG_TEST_PRELOAD_UNSUPPORTED",
        explanation: "The working directory's bunfig.toml is not a regular file, or declares its test preloads in a form AssertLedger cannot rewrite, so AssertLedger's preload could not be guaranteed to run first.",
        next_action: "Declare [test] preload as one string or one array of string literals; AssertLedger never runs a designated test with a configuration it could not rewrite.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "DESIGNATED_WORKING_DIRECTORY_MIXED",
        explanation: "The designated tests of one campaign belong to different packages, so no single package working directory serves them all.",
        next_action: "Split the campaign so that every designated test belongs to one package, or use the repository-root working directory.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "TRUSTED_MATCHER_PATH_INVALID",
        explanation: "A trusted matcher source is not a portable repository-relative path.",
        next_action: "Name the module or package directory that registers the matchers by its path from the repository root.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "TRUSTED_MATCHER_PATH_MISSING",
        explanation: "A trusted matcher source is absent from the campaign snapshot.",
        next_action: "Check the path against the repository and its exclusions; a dependency path requires includeDependencies.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_INCLUDE_INVALID",
        explanation: "A repository include entry is not a portable repository-relative path.",
        next_action: "Name each additional file or directory by its path from the repository root.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_INCLUDE_MISSING",
        explanation: "A repository include entry is absent from the repository, or removed by its exclusions.",
        next_action: "Remove the entry, or check its path against the repository and the declared exclusions.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "TEST_CLOSURE_PACKAGE_IMPORT_UNSUPPORTED",
        explanation: "A package import alias cannot be resolved completely into repository files.",
        next_action: "Check the nearest package imports mapping and its targets; use supported repository-relative targets.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "TEST_CLOSURE_TSCONFIG_EXTENDS_UNSUPPORTED",
        explanation: "An inherited compiler configuration cannot be resolved from the repository inventory.",
        next_action: "Check the extends path and dependency installation; use an existing config file or package tsconfig.json.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "TEST_CLOSURE_BUNFIG_JSX_UNSUPPORTED",
        explanation: "The top-level Bun JSX import source cannot be read as a supported literal string.",
        next_action: "Set jsxImportSource to a quoted package name before preparing the campaign snapshot.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_INCLUDE_REQUIRES_TEST_CLOSURE",
        explanation: "Repository include entries extend a test-closure snapshot, but the request copies the whole repository.",
        next_action: "Remove the include entries, or set repository.snapshot to test-closure.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "DUPLICATE_REPOSITORY_INCLUDE",
        explanation: "A repository include entry is declared more than once.",
        next_action: "Declare each additional path once.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_SNAPSHOT_LINKS_CHANGED",
        explanation: "The repository links copied into the campaign snapshot differ from the links planned before the copy, so the repository changed during the campaign.",
        next_action: "Wait until the repository is stable, for example after a dependency installation, then rerun the campaign.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_LINK_LIMIT_EXCEEDED",
        explanation: "The campaign snapshot would omit more than 10,000 repository links outside the test closure.",
        next_action: "Declare as exclusions the local-only directories that hold those links, or reduce the installed dependencies.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_DEPENDENCIES_EXCLUDED",
        explanation: "The request includes dependency directories but also excludes node_modules.",
        next_action: "Remove node_modules from the exclusions, or set includeDependencies to false.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "REPOSITORY_GIT_SYNTHESIS_FAILED",
        explanation: "The synthesized Git repository of the snapshot could not be created.",
        next_action: "Check that git is installed and runnable, or set repository.git to excluded when the tests do not need Git.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "WITNESS_IMPORT_REQUEST_INVALID",
        explanation: "The witness import request does not satisfy its published schema.",
        next_action: "Validate it against witness-import-request.v1.json.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "WITNESS_TARGET_BASE_MISMATCH",
        explanation: "A witness target is missing or no longer holds the bytes the witness recorded as its base.",
        next_action: "Replay the witness on the exact revision it was recorded against.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "WITNESS_TARGET_UNCHANGED",
        explanation: "A witness target's mutated content equals the repository's bytes, so it would not inject a fault.",
        next_action: "Check the recorded mutation.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "WITNESS_OUTPUT_EXISTS",
        explanation: "The witness import output directory already exists.",
        next_action: "Choose a new directory; an import never overwrites earlier evidence.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "WITNESS_OUTPUT_INSIDE_REPOSITORY",
        explanation: "The witness import output directory is inside the repository it replays.",
        next_action: "Choose a directory outside the repository so the evidence cannot change the snapshot.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "GIT_NEUTRAL_AUTO_NOT_FOUND",
        explanation: "No disjoint first-parent ancestor within the last 50 commits before the base revision had zero path overlap with the change without touching build, manifest, or lockfiles.",
        next_action: "Supply an explicit --neutral <git-ref> and --neutral-reason <text> naming a commit unrelated to the fix.",
        severity: DiagnosticSeverity::Blocking,
    },
    DiagnosticCatalogueEntry {
        code: "DEV_PROOF_NOT_RELEASE_SEALED",
        explanation: "The current proof manifest was produced with requiredAttempts < 2 (dev mode) and is not release-sealed.",
        next_action: "Run 'assertledger check' (default --mode release, 2 attempts) on a clean checkout before pushing.",
        severity: DiagnosticSeverity::Blocking,
    },
];

pub fn lookup_diagnostic(code: &str) -> Option<&'static DiagnosticCatalogueEntry> {
    CATALOGUE.iter().find(|entry| entry.code == code)
}

pub fn is_known_diagnostic_code(code: &str) -> bool {
    lookup_diagnostic(code).is_some()
}

pub fn assert_known_diagnostic_codes(codes: &[&str]) -> Result<(), UnknownDiagnosticCodeError> {
    for &code in codes {
        if !is_known_diagnostic_code(code) {
            return Err(UnknownDiagnosticCodeError {
                unknown_code: code.to_string(),
            });
        }
    }
    Ok(())
}

pub fn known_diagnostic_code(code: &str) -> Result<&'static str, UnknownDiagnosticCodeError> {
    lookup_diagnostic(code)
        .map(|entry| entry.code)
        .ok_or_else(|| UnknownDiagnosticCodeError {
            unknown_code: code.to_string(),
        })
}
