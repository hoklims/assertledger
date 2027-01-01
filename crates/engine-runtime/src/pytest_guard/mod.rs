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

/// Returns `true` when `path` is a candidate Python test file (`.py`, NOT `conftest.py`,
/// NOT `__init__.py`, and either matching `test_*.py` / `*_test.py` or located under a
/// standard test directory segment such as `tests/` or `test/`).
/// Production files (e.g. `src/calc.py`, `app/service.py`) return `false`.
pub(crate) fn is_python_test_path(path: &Path) -> bool {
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
    if file_name.starts_with("test_") || file_name.ends_with("_test.py") {
        return true;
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
pub(crate) fn workspace_shadows_python_assertion_api(
    workspace: &Path,
    candidate_paths: &[String],
    candidate_sources: &HashMap<String, String>,
) -> bool {
    workspace::workspace_shadows_python_assertion_api(workspace, candidate_paths, candidate_sources)
}
