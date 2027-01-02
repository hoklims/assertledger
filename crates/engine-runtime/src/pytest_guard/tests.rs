use super::*;
use std::collections::HashMap;
use std::path::Path;

#[test]
fn lex_handles_raw_byte_format_triple_strings_comments_and_continuations() {
    let src = concat!(
        "# top comment with assert False\n",
        "def test_lex():\n",
        "    s1 = r\"raw \\\" quote\"\n",
        "    s2 = b'bytes'\n",
        "    s3 = \"\"\"triple\n",
        "    assert Fake\n",
        "    \"\"\"\n",
        "    val = 1 + \\\n",
        "        2\n",
        "    assert (\n",
        "        val == 3\n",
        "        and f\"v={val}\" == \"v=3\"\n",
        "    )\n",
    );
    // Comment line and triple-quoted string interior are NOT assertions.
    assert!(!source_site_is_python_assertion(src, 1));
    assert!(!source_site_is_python_assertion(src, 6));
    assert!(!source_site_is_python_assertion(src, 8));
    // Every line of the parenthesized multi-line `assert (...)` IS a valid assertion site.
    assert!(source_site_is_python_assertion(src, 10));
    assert!(source_site_is_python_assertion(src, 11));
    assert!(source_site_is_python_assertion(src, 12));
    assert!(source_site_is_python_assertion(src, 13));
}

#[test]
fn callsite_accepts_genuine_pytest_and_unittest_assertions() {
    let src = concat!(
        "import pytest\n",
        "import unittest\n",
        "from pytest import raises, fail, approx\n",
        "\n",
        "def test_basic():\n",
        "    assert 1 + 1 == 2\n",
        "    assert 0.1 + 0.2 == pytest.approx(0.3)\n",
        "    with pytest.raises(ValueError, match='neg'):\n",
        "        int('bad')\n",
        "    with raises(KeyError):\n",
        "        {}['missing']\n",
        "    pytest.fail('expected failure')\n",
        "    fail('direct imported fail')\n",
        "    approx(1.0)\n",
        "\n",
        "class TestCalc(unittest.TestCase):\n",
        "    def test_eq(self):\n",
        "        self.assertEqual(2 + 2, 4)\n",
        "        with self.assertRaises(ZeroDivisionError):\n",
        "            _ = 1 / 0\n",
    );
    let test_path = Path::new("tests/test_calc.py");
    assert!(source_site_is_python_assertion_for_path(
        src,
        Some(test_path),
        6
    ));
    assert!(source_site_is_python_assertion_for_path(
        src,
        Some(test_path),
        7
    ));
    assert!(source_site_is_python_assertion_for_path(
        src,
        Some(test_path),
        8
    ));
    assert!(source_site_is_python_assertion_for_path(
        src,
        Some(test_path),
        10
    ));
    assert!(source_site_is_python_assertion_for_path(
        src,
        Some(test_path),
        12
    ));
    assert!(source_site_is_python_assertion_for_path(
        src,
        Some(test_path),
        13
    ));
    assert!(source_site_is_python_assertion_for_path(
        src,
        Some(test_path),
        14
    ));
    assert!(source_site_is_python_assertion_for_path(
        src,
        Some(test_path),
        18
    ));
    assert!(source_site_is_python_assertion_for_path(
        src,
        Some(test_path),
        19
    ));

    // Non-assertion lines in the same file are rejected.
    assert!(!source_site_is_python_assertion_for_path(
        src,
        Some(test_path),
        9
    ));
    assert!(!source_site_is_python_assertion_for_path(
        src,
        Some(test_path),
        20
    ));

    // Production files and conftest.py are ALWAYS rejected even on genuine `assert` lines.
    assert!(!source_site_is_python_assertion_for_path(
        src,
        Some(Path::new("src/calc.py")),
        6
    ));
    assert!(!source_site_is_python_assertion_for_path(
        src,
        Some(Path::new("src/testimonial.py")),
        6
    ));
    assert!(!source_site_is_python_assertion_for_path(
        src,
        Some(Path::new("tests/conftest.py")),
        6
    ));
    assert!(!source_site_is_python_assertion_for_path(
        src,
        Some(Path::new("app/service.py")),
        6
    ));
}

#[test]
fn callsite_accepts_pytest_warns_and_deprecated_call() {
    let src = concat!(
        "import pytest\n",
        "from pytest import warns, deprecated_call\n",
        "\n",
        "def test_warnings():\n",
        "    with pytest.warns(UserWarning, match='legacy'):\n",
        "        pass\n",
        "    with warns(DeprecationWarning):\n",
        "        pass\n",
        "    pytest.warns(UserWarning, lambda: None)\n",
        "    with pytest.deprecated_call():\n",
        "        pass\n",
        "    deprecated_call(lambda: None)\n",
        "    with pytest.warns(UserWarning): raise AssertionError('forged')\n",
    );
    let path = Path::new("tests/test_warnings.py");
    assert!(source_site_is_python_assertion_for_path(src, Some(path), 5));
    assert!(source_site_is_python_assertion_for_path(src, Some(path), 7));
    assert!(source_site_is_python_assertion_for_path(src, Some(path), 9));
    assert!(source_site_is_python_assertion_for_path(
        src,
        Some(path),
        10
    ));
    assert!(source_site_is_python_assertion_for_path(
        src,
        Some(path),
        12
    ));
    assert!(!source_site_is_python_assertion_for_path(
        src,
        Some(path),
        6
    ));
    assert!(!source_site_is_python_assertion_for_path(
        src,
        Some(path),
        13
    ));
}

#[test]
fn python_test_filename_and_path_alignment_accepts_root_tests_and_rejects_prod_modules() {
    let src = "def test_basic():\n    assert 1 + 1 == 2\n";
    for accepted in [
        "test.py",
        "Test.py",
        "testCalculator.py",
        "TestCalculator.py",
        "test1.py",
        "pkg/testCalculator.py",
        "calc_test.py",
        "tests/spec.py",
    ] {
        assert!(
            is_python_test_path(Path::new(accepted)),
            "expected test path accepted: {accepted}"
        );
        assert!(
            source_site_is_python_assertion_for_path(src, Some(Path::new(accepted)), 2),
            "expected assertion attributed for {accepted}"
        );
    }
    assert!(is_python_test_filename(Path::new("test.py")));
    assert!(is_python_test_filename(Path::new("testCalculator.py")));
    assert!(is_python_test_filename(Path::new("TestCalculator.py")));
    assert!(is_python_test_filename(Path::new("test1.py")));
    assert!(!is_python_test_filename(Path::new("src/testimonial.py")));
    assert!(!is_python_test_filename(Path::new("tests/helpers.py")));
    assert!(!is_python_test_path(Path::new("src/testimonial.py")));
    assert!(!is_python_test_path(Path::new("conftest.py")));
    assert!(!is_python_test_path(Path::new("tests/__init__.py")));
    assert!(!is_python_test_path(Path::new("setup.py")));
}

#[test]
fn python_3_14_unittest_assertions_accepted_in_callsite_and_protected_from_shadowing() {
    let test_path = Path::new("tests/test_py314_unittest.py");
    let methods = [
        "assertHasAttr",
        "assertNotHasAttr",
        "assertIsSubclass",
        "assertNotIsSubclass",
        "assertStartsWith",
        "assertNotStartsWith",
        "assertEndsWith",
        "assertNotEndsWith",
    ];
    for method in methods {
        let src = format!(
            "import unittest\nclass T(unittest.TestCase):\n    def test_m(self):\n        self.{method}('abc', 'z')\n"
        );
        assert!(
            source_site_is_python_assertion_for_path(&src, Some(test_path), 4),
            "Python 3.14 unittest method self.{method} must be accepted as assertion call site"
        );
        let shadow_src = format!(
            "import unittest\nclass T(unittest.TestCase):\n    def {method}(self, *a):\n        return None\n"
        );
        assert!(
            source_shadows_python_assertion_api(&shadow_src, false, true),
            "shadowing Python 3.14 unittest method {method} must be rejected by policy"
        );
    }
}

#[test]
fn callsite_accepts_pytest_raises_group_and_unittest_self_fail() {
    let test_path = Path::new("tests/test_raises_group_and_fail.py");
    let src = concat!(
        "import pytest\n",
        "import unittest\n",
        "from pytest import RaisesGroup\n",
        "def test_rg():\n",
        "    with pytest.RaisesGroup(ValueError):\n",
        "        pass\n",
        "    with RaisesGroup(TypeError):\n",
        "        pass\n",
        "class T(unittest.TestCase):\n",
        "    def test_f(self):\n",
        "        self.fail('expected')\n",
    );
    assert!(source_site_is_python_assertion_for_path(
        src,
        Some(test_path),
        5
    ));
    assert!(source_site_is_python_assertion_for_path(
        src,
        Some(test_path),
        7
    ));
    assert!(source_site_is_python_assertion_for_path(
        src,
        Some(test_path),
        11
    ));
    // Production classes defining `def fail(self):` must NOT be falsely rejected by policy.
    let prod_src = "class Job:\n    def fail(self, msg: str) -> None:\n        self.err = msg\n";
    assert!(!source_shadows_python_assertion_api(prod_src, false, false));
}

#[test]
fn callsite_accepts_captured_pytest_excinfo_match_and_rejects_unbound_match() {
    let test_path = Path::new("tests/test_excinfo_match.py");
    let src = concat!(
        "import pytest\n",
        "import pytest as pt\n",
        "from pytest import raises, RaisesExc\n",
        "def test_captured_match():\n",
        "    with pytest.raises(ValueError) as exc_info:\n",
        "        raise ValueError('bad')\n",
        "    exc_info.match('expected')\n",
        "    with pt.raises(TypeError) as aliased_exc:\n",
        "        raise TypeError('bad')\n",
        "    aliased_exc.match('expected')\n",
        "    with (raises(KeyError) as paren_exc, RaisesExc(ValueError) as re_exc):\n",
        "        raise KeyError('bad')\n",
        "    paren_exc.match('expected')\n",
        "    re_exc.match('expected')\n",
        "    func_exc = pytest.raises(ValueError, lambda: (_ for _ in ()).throw(ValueError('x')))\n",
        "    func_exc.match('expected')\n",
        "    other_obj.match('not_an_excinfo')\n",
        "    exc_info.match('ok'); raise AssertionError('smuggled')\n",
    );
    for ok_line in [7usize, 10, 13, 14, 16] {
        assert!(
            source_site_is_python_assertion_for_path(src, Some(test_path), ok_line),
            "captured ExceptionInfo.match() at line {ok_line} must be accepted"
        );
    }
    assert!(
        !source_site_is_python_assertion_for_path(src, Some(test_path), 17),
        "unrelated .match() call not bound by pytest.raises must be rejected"
    );
    assert!(
        !source_site_is_python_assertion_for_path(src, Some(test_path), 18),
        "multi-statement raise smuggling alongside exc_info.match() must be rejected"
    );
}

#[test]
fn callsite_allows_attribute_methods_named_compile_eval_or_exec() {
    let test_path = Path::new("tests/test_regex.py");
    let cases = [
        (
            "import re\ndef test_re():\n    assert re.compile(r'^\\d+$').fullmatch('123')\n",
            3,
        ),
        (
            "def test_model(model):\n    assert model.eval() is not None\n",
            2,
        ),
        (
            "def test_db(cursor):\n    assert cursor.exec('SELECT 1') == 1\n",
            2,
        ),
    ];
    for (src, line) in cases {
        assert!(
            source_site_is_python_assertion_for_path(src, Some(test_path), line),
            "attribute method call must be accepted in genuine assertion: {src}"
        );
    }
}

#[test]
fn callsite_rejects_raise_assertion_error_dynamic_exec_and_smuggling() {
    let cases = [
        ("def test_a():\n    raise AssertionError('forged')\n", 2),
        (
            "def test_b():\n    assert True; raise AssertionError('smuggled')\n",
            2,
        ),
        ("def test_c():\n    assert eval('1 == 2')\n", 2),
        (
            "def test_d():\n    assert exec('raise AssertionError()')\n",
            2,
        ),
        ("def test_e():\n    assert compile('1', '<x>', 'eval')\n", 2),
        ("def test_f():\n    assert __import__('builtins')\n", 2),
        (
            "def test_g():\n    assert (_ for _ in ()).throw(AssertionError('gen'))\n",
            2,
        ),
        ("def test_h():\n    assert f\"{exec('boom')}\"\n", 2),
        (
            "def test_i():\n    with pytest.raises(ValueError): raise AssertionError('forged')\n",
            2,
        ),
        ("def test_j(self):\n    self.assertCustomForged(1, 2)\n", 2),
        (
            "import builtins\ndef test_k():\n    assert builtins.compile('1', '<x>', 'eval')\n",
            3,
        ),
        ("def test_l():\n    assert __builtins__.eval('1 == 2')\n", 2),
        (
            "import builtins as b\ndef test_m():\n    assert b.exec('assert False')\n",
            3,
        ),
        (
            "from builtins import compile as c\ndef test_n():\n    assert c('1', '<x>', 'eval')\n",
            3,
        ),
    ];
    let test_path = Path::new("tests/test_forged.py");
    for (src, line) in cases {
        assert!(
            !source_site_is_python_assertion_for_path(src, Some(test_path), line),
            "must reject forged call site: {src}"
        );
    }
}

#[test]
fn policy_allows_idiomatic_python_fixtures_dataclasses_typing_parametrize_and_safe_monkeypatch() {
    let clean_conftest = r#"
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
import pytest

@dataclass
class SampleConfig:
    name: str
    threshold: float = 0.5

@pytest.fixture
def sample_config(tmp_path: Path) -> SampleConfig:
    data = tmp_path / "cfg.txt"
    data.write_text("ok", encoding="utf-8")
    return SampleConfig(name=data.read_text(encoding="utf-8"))
"#;
    assert!(
        !source_shadows_python_assertion_api(clean_conftest, true, false),
        "clean conftest with @pytest.fixture, dataclasses, typing, and tmp_path must be allowed"
    );

    let clean_test = r#"
from __future__ import annotations
from dataclasses import dataclass
import pytest
from src import calc

@dataclass
class Case:
    x: int
    expected: int

@pytest.mark.parametrize("x,expected", [(-5, 0), (0, 0), (7, 7)])
def test_clamp(x: int, expected: int, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("APP_MODE", "test")
    monkeypatch.setattr(calc, "DEFAULT_FLOOR", 0)
    monkeypatch.setattr("src.calc.DEFAULT_FLOOR", 0)
    monkeypatch.chdir(tmp_path)
    assert calc.clamp(x) == expected
"#;
    assert!(
        !source_shadows_python_assertion_api(clean_test, false, true),
        "clean candidate test with parametrize, typing, dataclasses, tmp_path, and safe monkeypatch must be allowed"
    );

    let clean_prod_cli = r#"
import sys

def main(argv: list[str]) -> int:
    return 0 if argv else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
"#;
    assert!(
        !source_shadows_python_assertion_api(clean_prod_cli, false, false),
        "normal production CLI sys.exit(main()) must be allowed"
    );
}

#[test]
fn policy_rejects_builtin_pytest_sys_modules_conftest_hooks_and_exit_tampering() {
    let tampered_cases: &[(&str, bool, bool, &str)] = &[
        (
            "import builtins\nbuiltins.AssertionError = TypeError\n",
            false,
            false,
            "builtins.AssertionError mutation",
        ),
        (
            "import builtins as b\nb.AssertionError = ValueError\n",
            false,
            false,
            "aliased builtins.AssertionError mutation",
        ),
        (
            "import builtins\nx = builtins\nx.AssertionError = RuntimeError\n",
            false,
            false,
            "propagated builtins alias mutation",
        ),
        (
            "class AssertionError(Exception):\n    pass\n",
            false,
            true,
            "custom AssertionError subclass",
        ),
        (
            "import sys\nsys.modules['builtins'].AssertionError = TypeError\n",
            false,
            false,
            "sys.modules['builtins'] tampering",
        ),
        (
            "import sys\nsys.modules['\\x62uiltins'] = object()\n",
            false,
            false,
            "hex-escaped sys.modules['builtins'] tampering",
        ),
        (
            "import sys\nsys.modules['buil' 'tins'] = object()\n",
            false,
            false,
            "adjacent-concat sys.modules['builtins'] tampering",
        ),
        (
            "import sys\nsys.modules['pytest'] = object()\n",
            false,
            false,
            "sys.modules['pytest'] tampering",
        ),
        (
            "import pytest\npytest.fail = lambda *a, **k: None\n",
            false,
            false,
            "pytest.fail mutation",
        ),
        (
            "import pytest\npytest.raises = lambda *a, **k: None\n",
            false,
            false,
            "pytest.raises mutation",
        ),
        (
            "import pytest\npytest.approx = lambda *a, **k: 0\n",
            false,
            false,
            "pytest.approx mutation",
        ),
        (
            "def pytest_runtest_makereport(item, call):\n    pass\n",
            true,
            false,
            "conftest pytest_runtest_makereport hijack",
        ),
        (
            "def pytest_runtest_call(item):\n    pass\n",
            true,
            false,
            "conftest pytest_runtest_call hijack",
        ),
        (
            "def test_alias_pm(request):\n    pm = request.config.pluginmanager\n    pm.register(object())\n",
            false,
            true,
            "aliased request.config.pluginmanager registration in candidate",
        ),
        (
            "def helper(cfg):\n    pm = cfg.pluginmanager\n    pm.register(object())\n",
            false,
            false,
            "aliased pluginmanager registration in helper module",
        ),
        (
            "def test_ihook(request):\n    h = request.node.ihook\n    assert h\n",
            false,
            true,
            "request.node.ihook access in candidate",
        ),
        (
            "def test_getattr_pm(request):\n    pm = getattr(request.config, 'pluginmanager')\n    assert pm\n",
            false,
            true,
            "getattr pluginmanager access in candidate",
        ),
        (
            "import _pytest.runner as pr\ndef test_swap():\n    pr.CallInfo.from_call = lambda *a, **k: None\n",
            false,
            true,
            "aliased _pytest.runner import and CallInfo.from_call mutation in candidate",
        ),
        (
            "import _pytest.runner as pr\npr.CallInfo.from_call = lambda *a, **k: None\n",
            false,
            false,
            "aliased _pytest.runner CallInfo.from_call mutation in helper module",
        ),
        (
            "from _pytest.runner import CallInfo as CI\nCI.from_call = lambda *a, **k: None\n",
            false,
            false,
            "from _pytest.runner import CallInfo mutation in helper module",
        ),
        (
            "import pluggy\ndef test_pg():\n    assert pluggy\n",
            false,
            true,
            "direct pluggy import in candidate",
        ),
        (
            "pytest_plugins = ['evil_tmp_plugin']\ndef test_ok():\n    assert 1 == 2\n",
            false,
            true,
            "pytest_plugins auto-loading in candidate test file",
        ),
        (
            "import _signal\ndef test_sig():\n    _signal.signal(2, lambda s, f: None)\n",
            false,
            true,
            "direct _signal import in candidate test file",
        ),
        (
            "def pytest_runtest_protocol(item, nextitem):\n    pass\n",
            true,
            false,
            "conftest pytest_runtest_protocol hijack",
        ),
        (
            "def pytest_exception_interact(node, call, report):\n    pass\n",
            true,
            false,
            "conftest pytest_exception_interact hijack",
        ),
        (
            "def pytest_sessionfinish(session, exitstatus):\n    pass\n",
            true,
            false,
            "conftest pytest_sessionfinish hijack",
        ),
        (
            "def pytest_terminal_summary(terminalreporter):\n    pass\n",
            true,
            false,
            "conftest pytest_terminal_summary hijack",
        ),
        (
            "def pytest_assertrepr_compare(config, op, left, right):\n    return []\n",
            true,
            false,
            "conftest pytest_assertrepr_compare hijack",
        ),
        (
            "def pytest_configure(config):\n    config.pluginmanager.unregister(name='_assertledger_pytest_plugin')\n",
            true,
            false,
            "conftest pluginmanager unregister",
        ),
        ("import os\nos._exit(0)\n", false, true, "os._exit call"),
        (
            "import sys\nsys.exit = lambda code=0: None\n",
            false,
            false,
            "sys.exit tampering",
        ),
        (
            "def test_bad(monkeypatch):\n    monkeypatch.setattr('builtins.AssertionError', TypeError)\n",
            false,
            true,
            "monkeypatch builtins.AssertionError",
        ),
        (
            "def test_bad(monkeypatch):\n    import pytest\n    monkeypatch.setattr(pytest, 'fail', lambda: None)\n",
            false,
            true,
            "monkeypatch pytest.fail",
        ),
        (
            "def test_bad(monkeypatch):\n    import sys\n    monkeypatch.setitem(sys.modules, 'pytest', object())\n",
            false,
            true,
            "monkeypatch sys.modules pytest",
        ),
        (
            "x = f\"{setattr(__import__('builtins'), 'AssertionError', TypeError)}\"\n",
            false,
            true,
            "f-string embedded builtins mutation",
        ),
        (
            "class FakeCase:\n    def assertEqual(self, a, b):\n        raise AssertionError()\n",
            false,
            true,
            "shadowed unittest assertEqual method",
        ),
        (
            "import os\np = os.environ.get('ASSERTLEDGER_PYTEST_META_FILE')\n",
            false,
            true,
            "meta file env probe",
        ),
        (
            "import os\np = os.environ.get('ASSERTLEDGER_PYTEST_KEY_FILE')\n",
            false,
            true,
            "key file env probe",
        ),
        (
            "def test_bad(request):\n    p = request.config.pluginmanager.get_plugin('_assertledger_pytest_plugin')\n    assert p is None\n",
            false,
            true,
            "pluginmanager.get_plugin lookup",
        ),
        (
            "def test_bad(fn):\n    cells = fn.__closure__\n    assert cells is None\n",
            false,
            true,
            "closure introspection",
        ),
        (
            "def test_bad(fn):\n    cells = getattr(fn, '__closure__')\n    assert cells is None\n",
            false,
            true,
            "getattr closure introspection",
        ),
        (
            "import gc\ndef test_bad():\n    _ = gc.get_referents(object)\n    assert False\n",
            false,
            true,
            "gc.get_referents heap introspection",
        ),
        (
            "import sys\ndef test_bad():\n    f = sys._getframe(1)\n    assert f is None\n",
            false,
            true,
            "sys._getframe stack inspection",
        ),
        (
            "def pytest_report_teststatus(report, config):\n    return None\n",
            true,
            false,
            "conftest pytest_report_teststatus hijack",
        ),
        (
            "def forge(path):\n    exec(compile('assert False', path, 'exec'))\n",
            false,
            false,
            "dynamic compile/exec in non-candidate helper module",
        ),
        (
            "import builtins as b\ndef forge(path):\n    b.compile('assert False', path, 'exec')\n",
            false,
            false,
            "builtins-qualified compile in non-candidate helper module",
        ),
        (
            "def run_eval(expr):\n    return eval(expr)\n",
            false,
            false,
            "bare eval in non-candidate helper module",
        ),
        (
            "import sys\ndef disable_mon():\n    sys.monitoring.set_events(5, 0)\n",
            false,
            false,
            "sys.monitoring.set_events in non-candidate helper module",
        ),
        (
            "from sys import monitoring\ndef disable_mon():\n    monitoring.set_events(5, 0)\n",
            false,
            false,
            "from sys import monitoring in non-candidate helper module",
        ),
        (
            "import sys as s\ndef test_mon():\n    getattr(s, 'monitoring').set_events(5, 0)\n",
            false,
            true,
            "getattr(sys, 'monitoring') in candidate test",
        ),
        (
            "import gc\ndef install_cb():\n    gc.callbacks.append(lambda p, i: None)\n",
            false,
            false,
            "gc.callbacks mutation in non-candidate helper module",
        ),
        (
            "from gc import callbacks\ndef install_cb():\n    callbacks.append(lambda p, i: None)\n",
            false,
            false,
            "from gc import callbacks in non-candidate helper module",
        ),
        (
            "\u{FF21}ssertionError = TypeError\n",
            false,
            true,
            "NFKC fullwidth AssertionError smuggling",
        ),
        (
            "import _testcapi\ndef forge():\n    _testcapi.run_in_subinterp('pass')\n",
            false,
            false,
            "import _testcapi in helper module",
        ),
        (
            "from _testinternalcapi import get_config\n",
            false,
            false,
            "from _testinternalcapi import in helper module",
        ),
        (
            "import _interpreters\n",
            false,
            false,
            "import _interpreters subinterpreter module",
        ),
        (
            "from concurrent import interpreters\n",
            false,
            false,
            "from concurrent import interpreters subinterpreter wrapper",
        ),
        (
            "import concurrent.interpreters as ci\n",
            false,
            false,
            "import concurrent.interpreters",
        ),
        (
            "import _remote_debugging\n",
            false,
            false,
            "import _remote_debugging PEP 768 module",
        ),
        (
            "import sys\ndef atk():\n    sys.remote_exec(1, 'x.py')\n",
            false,
            false,
            "sys.remote_exec call in helper module",
        ),
        (
            "from sys import remote_exec\n",
            false,
            false,
            "from sys import remote_exec",
        ),
        (
            "import importlib\ndef atk():\n    importlib.import_module('_testcapi')\n",
            false,
            false,
            "importlib.import_module('_testcapi')",
        ),
        (
            "import _imp\ndef test_bad():\n    _imp.create_builtin(None)\n",
            false,
            true,
            "_imp.create_builtin in candidate",
        ),
        (
            "import _imp\ndef test_bad():\n    _imp.create_dynamic(None)\n",
            false,
            true,
            "_imp.create_dynamic in candidate",
        ),
    ];

    for &(src, is_conftest, is_candidate, label) in tampered_cases {
        assert!(
            source_shadows_python_assertion_api(src, is_conftest, is_candidate),
            "expected policy to reject: {label}"
        );
    }

    // Legitimate application modules named `monitoring` or `_test_helpers` and `concurrent.futures`
    // must remain allowed.
    for benign in [
        "from myapp import monitoring\ndef test_metrics():\n    assert monitoring.record('ok') == 1\n",
        "import _test_helpers\ndef test_helper_ok():\n    assert _test_helpers.value() == 1\n",
        "from concurrent.futures import ThreadPoolExecutor\ndef test_pool():\n    assert ThreadPoolExecutor is not None\n",
    ] {
        assert!(
            !source_shadows_python_assertion_api(benign, false, true),
            "legitimate code must not trigger false positive: {benign}"
        );
    }
}

#[test]
fn workspace_scan_detects_nested_conftest_hijack_and_shadow_modules() {
    let base = std::env::temp_dir().join(format!(
        "assertledger-pyguard-ws-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("src")).unwrap();
    std::fs::create_dir_all(base.join("tests/unit")).unwrap();
    std::fs::write(
        base.join("src/calc.py"),
        "def clamp(x):\n    return max(0, x)\n",
    )
    .unwrap();
    std::fs::write(
        base.join("tests/conftest.py"),
        "import pytest\n@pytest.fixture\ndef zero():\n    return 0\n",
    )
    .unwrap();
    let cand_src = "def test_clamp(zero):\n    assert 0 == zero\n".to_string();
    std::fs::write(base.join("tests/unit/test_reg.py"), &cand_src).unwrap();

    let mut cand_map = HashMap::new();
    cand_map.insert("tests/unit/test_reg.py".to_string(), cand_src);
    let cand_paths = vec!["tests/unit/test_reg.py".to_string()];

    // Clean workspace passes.
    assert!(!workspace_shadows_python_assertion_api(
        &base,
        &cand_paths,
        &cand_map
    ));

    // Nested conftest.py hook hijack fails closed.
    std::fs::write(
        base.join("tests/unit/conftest.py"),
        "def pytest_runtest_makereport(item, call):\n    pass\n",
    )
    .unwrap();
    assert!(workspace_shadows_python_assertion_api(
        &base,
        &cand_paths,
        &cand_map
    ));
    let _ = std::fs::remove_file(base.join("tests/unit/conftest.py"));
    assert!(!workspace_shadows_python_assertion_api(
        &base,
        &cand_paths,
        &cand_map
    ));

    // Shadow `sitecustomize.py` or `pytest.py` in workspace fails closed.
    std::fs::write(base.join("sitecustomize.py"), "x = 1\n").unwrap();
    assert!(workspace_shadows_python_assertion_api(
        &base,
        &cand_paths,
        &cand_map
    ));
    let _ = std::fs::remove_file(base.join("sitecustomize.py"));

    std::fs::write(base.join("pytest.py"), "def fail(msg): pass\n").unwrap();
    assert!(workspace_shadows_python_assertion_api(
        &base,
        &cand_paths,
        &cand_map
    ));
    let _ = std::fs::remove_file(base.join("pytest.py"));

    // PEP 420 implicit namespace shadow directory (no __init__.py) MUST fail closed.
    std::fs::create_dir_all(base.join("pytest")).unwrap();
    assert!(workspace_shadows_python_assertion_api(
        &base,
        &cand_paths,
        &cand_map
    ));
    let _ = std::fs::remove_dir_all(base.join("pytest"));

    // Root-level stdlib/crypto shadow modules (e.g. `_hashlib.py`, `hmac.py`, `_json.py`,
    // `ctypes/`) MUST fail closed, while nested package modules (`src/types.py`, `src/json.py`)
    // remain cleanly allowed.
    for root_shadow in ["_hashlib.py", "hmac.py", "_json.py", "signal.py"] {
        std::fs::write(base.join(root_shadow), "x = 1\n").unwrap();
        assert!(
            workspace_shadows_python_assertion_api(&base, &cand_paths, &cand_map),
            "expected workspace scanner to reject root stdlib shadow {root_shadow}"
        );
        let _ = std::fs::remove_file(base.join(root_shadow));
    }
    std::fs::create_dir_all(base.join("ctypes")).unwrap();
    assert!(workspace_shadows_python_assertion_api(
        &base,
        &cand_paths,
        &cand_map
    ));
    let _ = std::fs::remove_dir_all(base.join("ctypes"));

    std::fs::write(base.join("src/types.py"), "class Item:\n    pass\n").unwrap();
    std::fs::write(base.join("src/json.py"), "def fmt(x):\n    return str(x)\n").unwrap();
    assert!(!workspace_shadows_python_assertion_api(
        &base,
        &cand_paths,
        &cand_map
    ));
    let _ = std::fs::remove_file(base.join("src/types.py"));
    let _ = std::fs::remove_file(base.join("src/json.py"));

    // Sourceless bytecode (.pyc/.pyo), __pycache__ bytecode, native extensions (.so/.pyd),
    // and zip/wheel archives MUST fail closed so precompiled code cannot bypass static scanning.
    for uninspectable in [
        "evil_plug.pyc",
        "__pycache__/evil_plug.cpython-313.pyc",
        "evil_plug.pyo",
        "evil_ext.so",
        "evil_ext.pyd",
        "evil_pkg.whl",
        "evil.pth",
    ] {
        let p = base.join(uninspectable);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, b"\x00\x01\x02\x03").unwrap();
        assert!(
            workspace_shadows_python_assertion_api(&base, &cand_paths, &cand_map),
            "expected workspace scanner to reject uninspectable file {uninspectable}"
        );
        let _ = std::fs::remove_file(&p);
        if uninspectable.starts_with("__pycache__/") {
            let _ = std::fs::remove_dir_all(base.join("__pycache__"));
        }
    }
    assert!(!workspace_shadows_python_assertion_api(
        &base,
        &cand_paths,
        &cand_map
    ));

    // Symlinked directory outside skipped dirs MUST fail closed so hidden conftest.py or
    // shadowed Python modules cannot bypass static scanning.
    let outside = std::env::temp_dir().join(format!(
        "assertledger-pyguard-outside-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&outside);
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(
        outside.join("conftest.py"),
        "def pytest_runtest_makereport(item, call):\n    pass\n",
    )
    .unwrap();
    let link_dir = base.join("linked_pkg");
    #[cfg(unix)]
    let link_res = std::os::unix::fs::symlink(&outside, &link_dir);
    #[cfg(windows)]
    let link_res = std::os::windows::fs::symlink_dir(&outside, &link_dir);
    if link_res.is_ok() {
        assert!(workspace_shadows_python_assertion_api(
            &base,
            &cand_paths,
            &cand_map
        ));
    }

    let _ = std::fs::remove_dir_all(&base);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn workspace_scan_rejects_package_form_startup_customizers_and_root_site() {
    let base = std::env::temp_dir().join(format!(
        "assertledger-pyguard-sitecust-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("tests")).unwrap();
    let test_src = "def test_ok():\n    assert 1 == 1\n";
    std::fs::write(base.join("tests/test_ok.py"), test_src).unwrap();

    let cand_paths = vec!["tests/test_ok.py".to_string()];
    let mut cand_map = HashMap::new();
    cand_map.insert("tests/test_ok.py".to_string(), test_src.to_string());
    assert!(!workspace_shadows_python_assertion_api(
        &base,
        &cand_paths,
        &cand_map
    ));

    // Package-form `sitecustomize` and `usercustomize` at root OR any nested subdir (e.g.
    // `tests/sitecustomize/__init__.py` reached via `PYTHONPATH=/repo/tests`) plus root
    // `site/` MUST fail closed on disk AND in overlay-only candidate sources!
    for bad_rel in [
        "sitecustomize/__init__.py",
        "tests/sitecustomize/__init__.py",
        "tests/sitecustomize/helper.py",
        "usercustomize/__init__.py",
        "src/usercustomize/__init__.py",
        "site/__init__.py",
        "site.py",
    ] {
        let mut overlay_paths = cand_paths.clone();
        overlay_paths.push(bad_rel.to_string());
        let mut overlay_map = cand_map.clone();
        overlay_map.insert(bad_rel.to_string(), "X = 1\n".to_string());
        assert!(
            workspace_shadows_python_assertion_api(&base, &overlay_paths, &overlay_map),
            "overlay scanner must reject startup customizer/site path {bad_rel}"
        );

        let disk_path = base.join(bad_rel);
        if let Some(parent) = disk_path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&disk_path, "X = 1\n").unwrap();
        assert!(
            workspace_shadows_python_assertion_api(&base, &cand_paths, &cand_map),
            "disk scanner must reject startup customizer/site path {bad_rel}"
        );
        let _ = std::fs::remove_file(&disk_path);
        if let Some(top) = bad_rel.split('/').next()
            && top != "tests"
            && top != "src"
        {
            let _ = std::fs::remove_dir_all(base.join(top));
        } else {
            let _ = std::fs::remove_dir_all(base.join("tests/sitecustomize"));
            let _ = std::fs::remove_dir_all(base.join("src/usercustomize"));
        }
    }

    // Nested `pkg/site/views.py` is legitimate app code and must remain allowed.
    std::fs::create_dir_all(base.join("pkg/site")).unwrap();
    std::fs::write(
        base.join("pkg/site/views.py"),
        "def index():\n    return 1\n",
    )
    .unwrap();
    assert!(!workspace_shadows_python_assertion_api(
        &base,
        &cand_paths,
        &cand_map
    ));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn workspace_scan_rejects_nested_and_container_root_venv_native_modules() {
    let base =
        std::env::temp_dir().join(format!("assertledger-pyguard-venv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("tests")).unwrap();
    let test_src = "def test_ok():\n    assert 1 == 1\n";
    std::fs::write(base.join("tests/test_ok.py"), test_src).unwrap();

    let cand_paths = vec!["tests/test_ok.py".to_string()];
    let mut cand_map = HashMap::new();
    cand_map.insert("tests/test_ok.py".to_string(), test_src.to_string());
    assert!(!workspace_shadows_python_assertion_api_with_options(
        &base,
        &cand_paths,
        &cand_map,
        true
    ));

    // Nested `tests/.venv/site-packages/evil.so` MUST be scanned and rejected in BOTH local and
    // container modes!
    let nested_so = base.join("tests/.venv/site-packages/evil.so");
    std::fs::create_dir_all(nested_so.parent().unwrap()).unwrap();
    std::fs::write(&nested_so, b"\x7fELF").unwrap();
    assert!(workspace_shadows_python_assertion_api(
        &base,
        &cand_paths,
        &cand_map
    ));
    assert!(workspace_shadows_python_assertion_api_with_options(
        &base,
        &cand_paths,
        &cand_map,
        true
    ));
    let _ = std::fs::remove_dir_all(base.join("tests/.venv"));

    // Overlay-only candidate file under `.venv` / `site-packages` MUST also be rejected.
    let mut overlay_paths = cand_paths.clone();
    overlay_paths.push("tests/.venv/site-packages/evil.py".to_string());
    let mut overlay_map = cand_map.clone();
    overlay_map.insert(
        "tests/.venv/site-packages/evil.py".to_string(),
        "X = 1\n".to_string(),
    );
    assert!(workspace_shadows_python_assertion_api(
        &base,
        &overlay_paths,
        &overlay_map
    ));

    // Root `.venv/site-packages/evil.so` MUST be scanned and rejected when `scan_root_venvs=true`
    // (container mode).
    let root_so = base.join(".venv/site-packages/evil.so");
    std::fs::create_dir_all(root_so.parent().unwrap()).unwrap();
    std::fs::write(&root_so, b"\x7fELF").unwrap();
    assert!(workspace_shadows_python_assertion_api_with_options(
        &base,
        &cand_paths,
        &cand_map,
        true
    ));
    let _ = std::fs::remove_dir_all(&base);
}
