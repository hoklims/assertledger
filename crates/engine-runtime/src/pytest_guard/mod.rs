//! Pure-Rust lexical and static integrity guard for Python (`pytest`) test attribution.
//!
//! Zero external parser crates, `#![forbid(unsafe_code)]`, zero panics/slicing.
//! Authenticates candidate failure call sites against declared `.py` test files and audits
//! workspace `.py` files (including `conftest.py`) against assertion-API shadowing, runtime
//! builtin/pytest mutation, and pytest lifecycle hook hijacking.

pub(crate) mod callsite;
pub(crate) mod lex;
pub(crate) mod policy;
pub(crate) mod workspace;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::Path;

/// Standard `unittest.TestCase` assertion method names accepted on `self.<method>(...)`
/// and protected against shadowing/redefinition in workspace `.py` files.
pub(crate) const UNITTEST_ASSERT_METHODS: &[&str] = &[
    "assertEqual",
    "assertNotEqual",
    "assertTrue",
    "assertFalse",
    "assertIs",
    "assertIsNot",
    "assertIsNone",
    "assertIsNotNone",
    "assertIn",
    "assertNotIn",
    "assertIsInstance",
    "assertNotIsInstance",
    "assertHasAttr",
    "assertNotHasAttr",
    "assertIsSubclass",
    "assertNotIsSubclass",
    "assertStartsWith",
    "assertNotStartsWith",
    "assertEndsWith",
    "assertNotEndsWith",
    "assertRaises",
    "assertRaisesRegex",
    "assertWarns",
    "assertWarnsRegex",
    "assertLogs",
    "assertNoLogs",
    "assertAlmostEqual",
    "assertNotAlmostEqual",
    "assertGreater",
    "assertGreaterEqual",
    "assertLess",
    "assertLessEqual",
    "assertRegex",
    "assertNotRegex",
    "assertCountEqual",
    "assertMultiLineEqual",
    "assertSequenceEqual",
    "assertListEqual",
    "assertTupleEqual",
    "assertSetEqual",
    "assertDictEqual",
    "assertEquals",
    "assertNotEquals",
    "assertAlmostEquals",
    "assertNotAlmostEquals",
    "assertRegexpMatches",
    "assertNotRegexpMatches",
    "assertRaisesRegexp",
    "assert_",
];

/// Returns `true` when `path` has a Python test module filename (`.py`, NOT `conftest.py`,
/// `__init__.py`, or `setup.py`, and matching `test.py`, `test_*.py`, `*_test.py`, or
/// CamelCase/numeric `test[A-Z0-9]*.py` / `Test[A-Z0-9]*.py` such as `testCalculator.py`).
/// Rejects ordinary production modules such as `src/calc.py` or `src/testimonial.py` and
/// helper modules such as `tests/helpers.py`.
pub fn is_python_test_filename(path: &Path) -> bool {
    let raw = path.to_string_lossy().replace('\\', "/");
    let Some(orig_name) = raw.rsplit('/').next() else {
        return false;
    };
    let lower_name = orig_name.to_ascii_lowercase();
    let Some(lower_stem) = lower_name.strip_suffix(".py") else {
        return false;
    };
    if matches!(
        lower_name.as_str(),
        "conftest.py" | "__init__.py" | "setup.py"
    ) {
        return false;
    }
    if lower_stem == "test" || lower_stem.starts_with("test_") || lower_stem.ends_with("_test") {
        return true;
    }
    let orig_stem = orig_name
        .get(..orig_name.len().saturating_sub(3))
        .unwrap_or("");
    orig_stem
        .strip_prefix("test")
        .or_else(|| orig_stem.strip_prefix("Test"))
        .and_then(|rest| rest.chars().next())
        .is_some_and(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// Returns `true` when `path` is a candidate Python test file (`.py`, NOT `conftest.py`,
/// `__init__.py`, or `setup.py`, and either matching [`is_python_test_filename`] or located
/// under a standard test directory segment such as `tests/` or `test/`).
/// Production files (e.g. `src/calc.py`, `app/service.py`, `src/testimonial.py`) return `false`.
pub fn is_python_test_path(path: &Path) -> bool {
    if is_python_test_filename(path) {
        return true;
    }
    let raw = path.to_string_lossy().replace('\\', "/");
    let lower = raw.to_ascii_lowercase();
    let Some(file_name) = lower.rsplit('/').next() else {
        return false;
    };
    if !file_name.ends_with(".py") {
        return false;
    }
    if matches!(file_name, "conftest.py" | "__init__.py" | "setup.py") {
        return false;
    }
    let segments: Vec<&str> = lower.split('/').collect();
    let dir_segments = segments.split_last().map_or(&[][..], |(_, dirs)| dirs);
    dir_segments
        .iter()
        .any(|seg| matches!(*seg, "test" | "tests" | "testing" | "__tests__"))
}

/// Verifies that `line` (1-indexed) in `source` (optionally checked for test-file path) is a
/// genuine Python test assertion site (`assert <expr>`, `pytest.raises(...)`, `pytest.fail(...)`,
/// `pytest.approx(...)`, or `unittest.TestCase` `self.assert*` call), rejecting `raise ...`,
/// dynamic execution (`exec`/`eval`/`compile`/`__import__`), forged generator `.throw(...)`,
/// and production files.
pub(crate) fn source_site_is_python_assertion_for_path(
    source: &str,
    path: Option<&Path>,
    line: usize,
) -> bool {
    callsite::source_site_is_python_assertion_for_path(source, path, line)
}

#[cfg(test)]
pub(crate) fn source_site_is_python_assertion(source: &str, line: usize) -> bool {
    callsite::source_site_is_python_assertion_for_path(source, None, line)
}

#[cfg(test)]
pub(crate) fn source_shadows_python_assertion_api(
    source: &str,
    is_conftest: bool,
    is_candidate: bool,
) -> bool {
    policy::source_shadows_python_assertion_api(source, is_conftest, is_candidate)
}

/// Scans candidate `.py` sources and workspace `.py` files (including `conftest.py` at any depth)
/// and fails closed (`true`) if any assertion-API shadowing, builtin/pytest mutation, lifecycle
/// hook hijack, exit tampering, or forbidden shadow module file is present.
#[cfg(test)]
pub(crate) fn workspace_shadows_python_assertion_api(
    workspace: &Path,
    candidate_paths: &[String],
    candidate_sources: &HashMap<String, String>,
) -> bool {
    workspace::workspace_shadows_python_assertion_api(workspace, candidate_paths, candidate_sources)
}

pub(crate) fn workspace_shadows_python_assertion_api_with_options(
    workspace: &Path,
    candidate_paths: &[String],
    candidate_sources: &HashMap<String, String>,
    scan_root_venvs: bool,
) -> bool {
    workspace::workspace_shadows_python_assertion_api_with_options(
        workspace,
        candidate_paths,
        candidate_sources,
        scan_root_venvs,
    )
}
