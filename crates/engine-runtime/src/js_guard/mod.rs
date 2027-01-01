//! Pure-Rust AST & semantic guard for JavaScript / TypeScript test attribution.
//!
//! Replaces the legacy handcrafted lexical scanner in `vitest_verify.rs` with an
//! Oxc-backed AST + lexical scope analyzer (`oxc_parser` + `oxc_semantic`),
//! structured to be reused directly by future JS/TS runners (e.g. Jest).

pub(crate) mod callsite;
pub(crate) mod imports;
pub(crate) mod parse;
pub(crate) mod policy;
pub(crate) mod workspace;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::Path;

/// Runner-specific policy profile for JS/TS assertion-attribution guards.
///
/// Designed so adding Jest (or other JS/TS test runners) only requires adding a
/// new profile variant without duplicating AST/semantic security rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsGuardProfile {
    Vitest,
    Jest,
}

impl JsGuardProfile {
    /// Primary test-runner utility namespace (`vi` for Vitest, `jest` for Jest).
    pub(crate) fn runner_helper_name(self) -> &'static str {
        match self {
            Self::Vitest => "vi",
            Self::Jest => "jest",
        }
    }

    /// Primary test-runner module specifier (`vitest` for Vitest, `@jest/globals` for Jest).
    pub(crate) fn primary_runner_module(self) -> &'static str {
        match self {
            Self::Vitest => "vitest",
            Self::Jest => "@jest/globals",
        }
    }

    /// Exact module specifiers considered trusted assertion libraries for this runner.
    pub(crate) fn trusted_assertion_modules(self) -> &'static [&'static str] {
        match self {
            Self::Vitest => &[
                "vitest",
                "@vitest/expect",
                "chai",
                "node:assert",
                "node:assert/strict",
                "assert",
                "assert/strict",
            ],
            Self::Jest => &[
                "@jest/globals",
                "node:assert",
                "node:assert/strict",
                "assert",
                "assert/strict",
            ],
        }
    }

    /// Runner module exports that are non-assertion test/lifecycle/type helpers.
    pub(crate) fn allowed_runner_non_assertion_exports(self) -> &'static [&'static str] {
        match self {
            Self::Vitest => &[
                "describe",
                "it",
                "test",
                "suite",
                "bench",
                "beforeEach",
                "afterEach",
                "beforeAll",
                "afterAll",
                "onTestFailed",
                "onTestFinished",
                "inject",
                "expectTypeOf",
                "assertType",
                "Mock",
                "Mocked",
                "MockedFunction",
                "MockedObject",
                "MockInstance",
                "SpyInstance",
                "TestContext",
                "TaskContext",
            ],
            Self::Jest => &[
                "describe",
                "it",
                "test",
                "xdescribe",
                "xit",
                "xtest",
                "fdescribe",
                "fit",
                "beforeEach",
                "afterEach",
                "beforeAll",
                "afterAll",
            ],
        }
    }

    /// Lifecycle hooks whose concise arrow callback return value is discarded by the runner.
    pub(crate) fn lifecycle_hook_names(self) -> &'static [&'static str] {
        match self {
            Self::Vitest => &[
                "beforeEach",
                "afterEach",
                "beforeAll",
                "afterAll",
                "onTestFailed",
                "onTestFinished",
            ],
            Self::Jest => &["beforeEach", "afterEach", "beforeAll", "afterAll"],
        }
    }

    pub(crate) fn is_trusted_assertion_module(self, spec: &str) -> bool {
        self.trusted_assertion_modules().contains(&spec)
    }

    pub(crate) fn is_assertion_module_subpath_or_query(self, spec: &str) -> bool {
        let base = spec.split(['?', '#']).next().unwrap_or(spec);
        if self.is_trusted_assertion_module(spec) {
            return false;
        }
        let common = self.is_trusted_assertion_module(base)
            || base.starts_with("node:assert/")
            || base.starts_with("assert/")
            || base.starts_with("vitest/")
            || base.starts_with("@vitest/")
            || base.starts_with("chai/")
            || base.contains("/node_modules/vitest")
            || base.contains("/node_modules/chai")
            || base.contains("/node_modules/@vitest");
        match self {
            Self::Vitest => common,
            Self::Jest => {
                common
                    || base == "jest"
                    || base.starts_with("jest/")
                    || base.starts_with("jest-")
                    || base.starts_with("@jest/")
                    || base == "expect"
                    || base.starts_with("expect/")
                    || base.contains("/node_modules/@jest")
                    || base.contains("/node_modules/jest")
                    || base.contains("/node_modules/expect")
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn source_site_is_js_assertion_call(source: &str, line: usize, column: usize) -> bool {
    callsite::source_site_is_js_assertion_call(source, None, line, column)
}

pub(crate) fn source_site_is_js_assertion_call_for_path(
    source: &str,
    path: Option<&Path>,
    line: usize,
    column: usize,
) -> bool {
    callsite::source_site_is_js_assertion_call(source, path, line, column)
}

pub(crate) fn source_site_is_js_promise_assertion_call_for_path(
    source: &str,
    path: Option<&Path>,
    line: usize,
    column: usize,
) -> bool {
    callsite::source_site_is_js_promise_assertion_call(source, path, line, column)
}

#[cfg(test)]
pub(crate) fn source_patches_global_js_assertion_api(source: &str) -> bool {
    policy::source_patches_global_js_assertion_api(source, None, JsGuardProfile::Vitest)
}

#[cfg(test)]
pub(crate) fn source_patches_global_js_assertion_api_with_profile(
    source: &str,
    profile: JsGuardProfile,
) -> bool {
    policy::source_patches_global_js_assertion_api(source, None, profile)
}

#[cfg(test)]
pub(crate) fn source_shadows_js_assertion_api(source: &str) -> bool {
    policy::source_shadows_js_assertion_api(source, None, JsGuardProfile::Vitest)
}

#[cfg(test)]
pub(crate) fn source_shadows_js_assertion_api_with_profile(
    source: &str,
    profile: JsGuardProfile,
) -> bool {
    policy::source_shadows_js_assertion_api(source, None, profile)
}

pub(crate) fn workspace_shadows_js_assertion_api(
    workspace: &Path,
    cand_sources: &HashMap<String, String>,
) -> bool {
    workspace::workspace_shadows_js_assertion_api(workspace, cand_sources, JsGuardProfile::Vitest)
}

pub(crate) fn workspace_shadows_js_assertion_api_with_profile(
    workspace: &Path,
    cand_sources: &HashMap<String, String>,
    profile: JsGuardProfile,
) -> bool {
    workspace::workspace_shadows_js_assertion_api(workspace, cand_sources, profile)
}
