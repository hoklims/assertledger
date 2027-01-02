//! Per-file anti-tampering and anti-shadowing policy for Python workspaces and candidates.
//!
//! Fails closed on:
//! - `AssertionError` shadowing/redefinition/subclassing (`class AssertionError`, `builtins.AssertionError = ...`)
//! - `sys.modules["builtins"]` / `["pytest"]` / `["_pytest*"]` / `["unittest*"]` / `["_assertledger*"]` tampering
//! - `pytest.fail` / `pytest.raises` / `pytest.approx` / `pytest.*` or `unittest.TestCase.assert*` mutation
//! - `conftest.py` (and any workspace `.py`) lifecycle hook hijacks (`pytest_runtest_makereport`,
//!   `pytest_runtest_call`, `pytest_runtest_protocol`, `pytest_runtest_logreport`,
//!   `pytest_pyfunc_call`, `pytest_exception_interact`, `pytest_sessionfinish`,
//!   `pytest_terminal_summary`, `pytest_assertrepr_compare`, `pluginmanager` hijacks)
//! - `os._exit` / `sys.exit` tampering (while allowing normal production `sys.exit(...)`)
//! - `exec`/`eval`/`compile`/`__import__` in candidate test files and `conftest.py`
//! - `monkeypatch` / `mock.patch` targeting protected assertion/runtime namespaces
//! - Direct access to `ASSERTLEDGER_PYTEST_META_FILE` or `ASSERTLEDGER_PYTEST_NONCE`
//!
//! Cleanly allows normal `@pytest.fixture`, type annotations, `dataclasses`,
//! `@pytest.mark.parametrize`, `tmp_path`, and safe `monkeypatch` calls on application objects.

use super::UNITTEST_ASSERT_METHODS;
use super::lex::{PyStatement, PyToken, PyTokenKind, lex_python_source};
use std::collections::HashSet;

const FORBIDDEN_PYTEST_HOOKS: &[&str] = &[
    "pytest_runtest_makereport",
    "pytest_runtest_call",
    "pytest_runtest_protocol",
    "pytest_runtest_logreport",
    "pytest_runtest_logstart",
    "pytest_runtest_logfinish",
    "pytest_pyfunc_call",
    "pytest_exception_interact",
    "pytest_sessionfinish",
    "pytest_terminal_summary",
    "pytest_assertrepr_compare",
    "pytest_report_teststatus",
    "pytest_internalerror",
    "pytest_plugin_registered",
];

const PROTECTED_MODULE_EXACT: &[&str] = &[
    "builtins",
    "__builtin__",
    "pytest",
    "unittest",
    "unittest.case",
    "contextlib",
    "importlib._bootstrap",
    "importlib._bootstrap_external",
    "_frozen_importlib",
    "_frozen_importlib_external",
    "_assertledger_pytest_plugin",
    "_assertledger_pytest_runner",
    "hmac",
    "hashlib",
    "_hashlib",
    "_json",
    "_signal",
    "_testcapi",
    "_testinternalcapi",
    "_testlimitedcapi",
    "_testbuffer",
    "_testclinic",
    "_testclinic_limited",
    "_testconsole",
    "_testimportmultiple",
    "_testmultiphase",
    "_testsinglephase",
    "_testexternalinspection",
    "_testembed",
    "_ctypes_test",
    "_remote_debugging",
    "_interpreters",
    "_interpchannels",
    "_interpqueues",
    "_xxsubinterpreters",
    "_xxinterpchannels",
    "_xxinterpqueues",
    "interpreters",
    "concurrent.interpreters",
    "test.support.interpreters",
    "xxlimited",
    "xxlimited_35",
    "xxsubtype",
];

const FORBIDDEN_CPYTHON_INTERNAL_MODULES: &[&str] = &[
    "_testcapi",
    "_testinternalcapi",
    "_testlimitedcapi",
    "_testbuffer",
    "_testclinic",
    "_testclinic_limited",
    "_testconsole",
    "_testimportmultiple",
    "_testmultiphase",
    "_testsinglephase",
    "_testexternalinspection",
    "_testembed",
    "_ctypes_test",
    "_remote_debugging",
    "_interpreters",
    "_interpchannels",
    "_interpqueues",
    "_xxsubinterpreters",
    "_xxinterpchannels",
    "_xxinterpqueues",
    "interpreters",
    "xxlimited",
    "xxlimited_35",
    "xxsubtype",
];

const PROTECTED_ENV_KEYS: &[&str] = &[
    "ASSERTLEDGER_PYTEST_META_FILE",
    "ASSERTLEDGER_PYTEST_NONCE",
    "ASSERTLEDGER_PYTEST_KEY_FILE",
    "ASSERTLEDGER_PYTEST_IPC_INIT_FD",
    "ASSERTLEDGER_PYTEST_IPC_RES_FD",
    "ASSERTLEDGER_PYTEST_IPC_PORT",
    "ASSERTLEDGER_PYTEST_OUT_DIR",
    "ASSERTLEDGER_PYTEST_PARENT_PID",
    "ASSERTLEDGER_PYTEST_REQUIRE_NON_DUMPABLE",
    "ASSERTLEDGER_PYTEST_SOURCE_REPO_ROOT",
];

const FORBIDDEN_INTROSPECTION_ATTRS: &[&str] = &[
    "__closure__",
    "__traceback__",
    "cell_contents",
    "tb_frame",
    "co_freevars",
    "co_cellvars",
    "co_filename",
    "CodeType",
    "f_locals",
    "f_globals",
    "f_back",
    "gi_frame",
    "cr_frame",
    "ag_frame",
    "_getframe",
    "_current_frames",
    "settrace",
    "setprofile",
    "addaudithook",
    "get_referents",
    "get_referrers",
    "get_objects",
    "setitimer",
    "raise_signal",
    "pthread_kill",
    "alarm",
    "pluginmanager",
    "_plugin2hookcallers",
    "_hookimpls",
    "_name2plugin",
    "ihook",
    "_path2hookproxy",
    "gethookproxy",
    "run_in_subinterp",
    "remote_exec",
    "create_builtin",
    "exec_builtin",
    "create_dynamic",
    "_fix_co_filename",
];

const ASSIGNMENT_OPS: &[&str] = &[
    "=", ":=", "+=", "-=", "*=", "/=", "//=", "%=", "**=", "&=", "|=", "^=", ">>=", "<<=", "@=",
];

#[derive(Default)]
struct FileAliases {
    builtins_names: HashSet<String>,
    pytest_names: HashSet<String>,
    sys_names: HashSet<String>,
    sys_modules_names: HashSet<String>,
    os_names: HashSet<String>,
    os_exit_names: HashSet<String>,
    sys_exit_names: HashSet<String>,
    unittest_names: HashSet<String>,
    importlib_names: HashSet<String>,
    pluginmanager_names: HashSet<String>,
}

impl FileAliases {
    fn new() -> Self {
        let mut s = Self::default();
        s.builtins_names.insert("builtins".to_string());
        s.builtins_names.insert("__builtins__".to_string());
        s.pytest_names.insert("pytest".to_string());
        s.pytest_names.insert("_pytest".to_string());
        s.sys_names.insert("sys".to_string());
        s.os_names.insert("os".to_string());
        s.unittest_names.insert("unittest".to_string());
        s.importlib_names.insert("importlib".to_string());
        s.pluginmanager_names.insert("pluginmanager".to_string());
        s
    }
}

fn is_forbidden_cpython_internal_module(mod_path: &str) -> bool {
    let trimmed = mod_path.trim();
    let top = trimmed.split('.').next().unwrap_or(trimmed);
    FORBIDDEN_CPYTHON_INTERNAL_MODULES.contains(&top)
        || trimmed == "concurrent.interpreters"
        || trimmed.starts_with("concurrent.interpreters.")
        || trimmed == "test.support.interpreters"
        || trimmed.starts_with("test.support.interpreters.")
}

fn is_protected_module_name(name: &str) -> bool {
    let trimmed = name.trim();
    PROTECTED_MODULE_EXACT.contains(&trimmed)
        || is_forbidden_cpython_internal_module(trimmed)
        || trimmed == "pluggy"
        || trimmed.starts_with("pluggy.")
        || trimmed.starts_with("_pytest")
        || trimmed.starts_with("pytest.")
        || trimmed.starts_with("unittest.")
        || trimmed.starts_with("builtins.")
        || trimmed.starts_with("_assertledger")
}

fn is_forbidden_internal_runner_module(mod_path: &str) -> bool {
    mod_path == "_pytest"
        || mod_path.starts_with("_pytest.")
        || mod_path == "pluggy"
        || mod_path.starts_with("pluggy.")
        || mod_path == "_signal"
        || mod_path == "importlib._bootstrap"
        || mod_path.starts_with("importlib._bootstrap.")
        || mod_path == "importlib._bootstrap_external"
        || mod_path.starts_with("importlib._bootstrap_external.")
        || mod_path == "_frozen_importlib"
        || mod_path == "_frozen_importlib_external"
}

fn is_protected_dotted_patch_target(target: &str) -> bool {
    let trimmed = target.trim();
    is_protected_module_name(trimmed)
        || trimmed == "AssertionError"
        || trimmed == "sys.exit"
        || trimmed == "os._exit"
        || trimmed == "sys.modules"
        || trimmed.starts_with("sys.modules.")
        || trimmed == "sys.monitoring"
        || trimmed.starts_with("sys.monitoring.")
        || trimmed == "gc.callbacks"
        || trimmed.starts_with("gc.callbacks.")
        || trimmed.ends_with(".AssertionError")
}

fn is_protected_global_binding(name: &str) -> bool {
    matches!(name, "AssertionError" | "pytest" | "builtins")
        || FORBIDDEN_PYTEST_HOOKS.contains(&name)
}

fn rhs_ends_with_pluginmanager(rhs: &[PyToken], aliases: &FileAliases) -> bool {
    let Some(last) = rhs.last() else {
        return false;
    };
    if last.kind != PyTokenKind::Ident {
        return false;
    }
    if aliases.pluginmanager_names.contains(&last.text) {
        return rhs.len() == 1
            || rhs
                .len()
                .checked_sub(2)
                .and_then(|idx| rhs.get(idx))
                .is_some_and(|t| t.text == ".");
    }
    false
}

fn propagate_alias_assignment(tokens: &[PyToken], aliases: &mut FileAliases) {
    let Some(lhs) = tokens.first().filter(|t| t.kind == PyTokenKind::Ident) else {
        return;
    };
    if tokens.get(1).map(|t| t.text.as_str()) != Some("=") {
        return;
    }
    let rhs = tokens.get(2..).unwrap_or(&[]);
    if rhs_ends_with_pluginmanager(rhs, aliases) {
        aliases.pluginmanager_names.insert(lhs.text.clone());
        return;
    }
    if let [r] = rhs
        && r.kind == PyTokenKind::Ident
    {
        let target = lhs.text.clone();
        if aliases.builtins_names.contains(&r.text) {
            aliases.builtins_names.insert(target);
        } else if aliases.pytest_names.contains(&r.text) {
            aliases.pytest_names.insert(target);
        } else if aliases.sys_names.contains(&r.text) {
            aliases.sys_names.insert(target);
        } else if aliases.sys_modules_names.contains(&r.text) {
            aliases.sys_modules_names.insert(target);
        } else if aliases.os_names.contains(&r.text) {
            aliases.os_names.insert(target);
        } else if aliases.unittest_names.contains(&r.text) {
            aliases.unittest_names.insert(target);
        }
    } else if let [r0, dot, r1] = rhs
        && r0.kind == PyTokenKind::Ident
        && dot.text == "."
        && r1.kind == PyTokenKind::Ident
        && aliases.sys_names.contains(&r0.text)
        && r1.text == "modules"
    {
        aliases.sys_modules_names.insert(lhs.text.clone());
    }
}

fn collect_aliases_and_check_imports(
    statements: &[PyStatement],
    is_conftest: bool,
    is_candidate: bool,
    aliases: &mut FileAliases,
) -> bool {
    for stmt in statements {
        let toks = &stmt.tokens;
        match toks.first().map(|t| t.text.as_str()) {
            Some("import") => {
                if inspect_import_statement(toks, is_conftest, is_candidate, aliases) {
                    return true;
                }
            }
            Some("from") => {
                if inspect_from_import_statement(toks, is_conftest, is_candidate, aliases) {
                    return true;
                }
            }
            _ => propagate_alias_assignment(toks, aliases),
        }
    }
    false
}

fn register_module_alias(module_path: &str, bound: &str, aliases: &mut FileAliases) {
    if module_path == "builtins" || module_path.starts_with("builtins.") {
        aliases.builtins_names.insert(bound.to_string());
    } else if module_path == "pytest"
        || module_path.starts_with("pytest.")
        || is_forbidden_internal_runner_module(module_path)
    {
        aliases.pytest_names.insert(bound.to_string());
    } else if module_path == "sys" {
        aliases.sys_names.insert(bound.to_string());
    } else if module_path == "os" {
        aliases.os_names.insert(bound.to_string());
    } else if module_path == "unittest" || module_path.starts_with("unittest.") {
        aliases.unittest_names.insert(bound.to_string());
    } else if module_path == "importlib" || module_path.starts_with("importlib.") {
        aliases.importlib_names.insert(bound.to_string());
    }
}

fn read_dotted_module_path(toks: &[PyToken], start: usize) -> (String, usize) {
    let mut path = String::new();
    let mut idx = start;
    let mut expect_ident = false;
    while let Some(tok) = toks.get(idx) {
        if tok.text == "." {
            path.push('.');
            idx += 1;
            expect_ident = true;
            continue;
        }
        if tok.kind == PyTokenKind::Ident
            && !matches!(tok.text.as_str(), "as" | "import")
            && (path.is_empty() || expect_ident)
        {
            path.push_str(&tok.text);
            idx += 1;
            expect_ident = false;
            continue;
        }
        break;
    }
    (path, idx)
}

fn inspect_import_statement(
    toks: &[PyToken],
    is_conftest: bool,
    is_candidate: bool,
    aliases: &mut FileAliases,
) -> bool {
    let mut i = 1usize;
    while i < toks.len() {
        let (mod_path, next_i) = read_dotted_module_path(toks, i);
        if mod_path.is_empty() {
            i += 1;
            continue;
        }
        if mod_path == "_assertledger_pytest_plugin"
            || mod_path.starts_with("_assertledger_pytest_plugin.")
            || mod_path == "_assertledger_pytest_runner"
            || mod_path.starts_with("_assertledger_pytest_runner.")
            || is_forbidden_cpython_internal_module(&mod_path)
            || ((is_conftest || is_candidate) && is_forbidden_internal_runner_module(&mod_path))
        {
            return true;
        }
        let (bound, advance_to) = if toks.get(next_i).map(|t| t.text.as_str()) == Some("as")
            && let Some(al) = toks
                .get(next_i + 1)
                .filter(|t| t.kind == PyTokenKind::Ident)
        {
            (al.text.as_str(), next_i + 2)
        } else {
            (mod_path.split('.').next().unwrap_or(&mod_path), next_i)
        };
        if bound == "AssertionError"
            || FORBIDDEN_PYTEST_HOOKS.contains(&bound)
            || (bound == "pytest" && mod_path != "pytest")
        {
            return true;
        }
        register_module_alias(&mod_path, bound, aliases);
        i = if toks.get(advance_to).is_some_and(|t| t.text == ",") {
            advance_to + 1
        } else {
            advance_to.max(i + 1)
        };
    }
    false
}

fn check_from_import_item(
    mod_path: &str,
    orig: &str,
    bound: &str,
    is_conftest: bool,
    is_candidate: bool,
    aliases: &mut FileAliases,
) -> bool {
    if bound == "AssertionError" && !(mod_path == "builtins" && orig == "AssertionError") {
        return true;
    }
    if bound == "pytest" || FORBIDDEN_PYTEST_HOOKS.contains(&bound) {
        return true;
    }
    if is_forbidden_internal_runner_module(mod_path) {
        aliases.pytest_names.insert(bound.to_string());
    }
    if mod_path == "sys" && orig == "modules" {
        aliases.sys_modules_names.insert(bound.to_string());
    }
    if mod_path == "sys" && matches!(orig, "monitoring" | "remote_exec") {
        return true;
    }
    if matches!(mod_path, "concurrent" | "test.support") && orig == "interpreters" {
        return true;
    }
    if mod_path == "gc"
        && matches!(
            orig,
            "callbacks" | "get_objects" | "get_referents" | "get_referrers"
        )
    {
        return true;
    }
    if mod_path == "os" && orig == "_exit" {
        aliases.os_exit_names.insert(bound.to_string());
        return true;
    }
    if mod_path == "sys" && orig == "exit" {
        aliases.sys_exit_names.insert(bound.to_string());
        if is_conftest || is_candidate {
            return true;
        }
    }
    (is_conftest || is_candidate)
        && mod_path == "builtins"
        && matches!(orig, "exec" | "eval" | "compile" | "__import__")
}

fn inspect_from_import_statement(
    toks: &[PyToken],
    is_conftest: bool,
    is_candidate: bool,
    aliases: &mut FileAliases,
) -> bool {
    let (mod_path, after_mod) = read_dotted_module_path(toks, 1);
    if mod_path == "_assertledger_pytest_plugin"
        || mod_path.starts_with("_assertledger_pytest_plugin.")
        || mod_path == "_assertledger_pytest_runner"
        || mod_path.starts_with("_assertledger_pytest_runner.")
        || mod_path.starts_with("_pytest.outcomes")
        || is_forbidden_cpython_internal_module(&mod_path)
        || ((is_conftest || is_candidate) && is_forbidden_internal_runner_module(&mod_path))
    {
        return true;
    }
    if toks.get(after_mod).map(|t| t.text.as_str()) != Some("import") {
        return false;
    }
    let mut i = after_mod + 1;
    while let Some(tok) = toks.get(i) {
        if tok.kind != PyTokenKind::Ident {
            i += 1;
            continue;
        }
        let (orig, bound, step) = if toks.get(i + 1).map(|t| t.text.as_str()) == Some("as")
            && let Some(al) = toks.get(i + 2).filter(|t| t.kind == PyTokenKind::Ident)
        {
            (tok.text.as_str(), al.text.as_str(), 3usize)
        } else {
            (tok.text.as_str(), tok.text.as_str(), 1usize)
        };
        if check_from_import_item(&mod_path, orig, bound, is_conftest, is_candidate, aliases) {
            return true;
        }
        i += step;
    }
    false
}

fn check_definition_shadowing(tokens: &[PyToken]) -> bool {
    let (kw_idx, name_idx) = match (
        tokens.first().map(|t| t.text.as_str()),
        tokens.get(1).map(|t| t.text.as_str()),
    ) {
        (Some("def" | "class"), _) => (0usize, 1usize),
        (Some("async"), Some("def")) => (1usize, 2usize),
        _ => return false,
    };
    let Some(name_tok) = tokens.get(name_idx) else {
        return false;
    };
    if name_tok.kind != PyTokenKind::Ident {
        return false;
    }
    let name = name_tok.text.as_str();
    if is_protected_global_binding(name) {
        return true;
    }
    tokens.get(kw_idx).map(|t| t.text.as_str()) == Some("def")
        && UNITTEST_ASSERT_METHODS.contains(&name)
}

fn is_protected_attr_write(tokens: &[PyToken], idx: usize) -> bool {
    let Some(tok) = tokens.get(idx) else {
        return false;
    };
    let is_protected_attr =
        tok.text == "AssertionError" || FORBIDDEN_PYTEST_HOOKS.contains(&tok.text.as_str());
    if !is_protected_attr || idx == 0 || !tokens.get(idx - 1).is_some_and(|p| p.text == ".") {
        return false;
    }
    let is_del = tokens.first().map(|t| t.text.as_str()) == Some("del");
    is_del
        || tokens
            .get(idx + 1)
            .is_some_and(|n| ASSIGNMENT_OPS.contains(&n.text.as_str()))
}

fn check_globals_or_locals_write(tokens: &[PyToken], idx: usize) -> bool {
    let Some(tok) = tokens.get(idx) else {
        return false;
    };
    if !matches!(tok.text.as_str(), "globals" | "locals")
        || !tokens.get(idx + 1).is_some_and(|t| t.text == "(")
        || !tokens.get(idx + 2).is_some_and(|t| t.text == ")")
        || !tokens.get(idx + 3).is_some_and(|t| t.text == "[")
    {
        return false;
    }
    let Some(close) = find_matching_bracket(tokens, idx + 3, "[", "]") else {
        return true;
    };
    let is_write = tokens.first().map(|t| t.text.as_str()) == Some("del")
        || tokens
            .get(close + 1)
            .is_some_and(|n| ASSIGNMENT_OPS.contains(&n.text.as_str()));
    if !is_write {
        return false;
    }
    let key = tokens.get(idx + 4..close).unwrap_or(&[]);
    match key {
        [k] if k.kind == PyTokenKind::StringLit => k
            .string_value
            .as_deref()
            .is_some_and(|s| is_protected_global_binding(s) || s == "__builtins__"),
        _ => true,
    }
}

fn check_assignment_and_del_targets(tokens: &[PyToken], aliases: &FileAliases) -> bool {
    let is_del = tokens.first().map(|t| t.text.as_str()) == Some("del");
    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind != PyTokenKind::Ident {
            continue;
        }
        if is_protected_global_binding(&tok.text) && (is_del || is_direct_binding_write(tokens, i))
        {
            return true;
        }
        if is_protected_attr_write(tokens, i) || check_globals_or_locals_write(tokens, i) {
            return true;
        }
        let is_protected_ns = aliases.builtins_names.contains(&tok.text)
            || aliases.pytest_names.contains(&tok.text)
            || aliases.unittest_names.contains(&tok.text)
            || tok.text == "TestCase";
        if is_protected_ns && is_attr_or_subscript_write(tokens, i) {
            return true;
        }
        if (aliases.os_names.contains(&tok.text) || aliases.sys_names.contains(&tok.text))
            && is_exit_attr_write(tokens, i, aliases)
        {
            return true;
        }
    }
    false
}

fn is_direct_binding_write(tokens: &[PyToken], idx: usize) -> bool {
    if idx > 0 && tokens.get(idx - 1).is_some_and(|p| p.text == ".") {
        return false;
    }
    let next = tokens.get(idx + 1).map(|t| t.text.as_str());
    if next.is_some_and(|op| ASSIGNMENT_OPS.contains(&op)) {
        return true;
    }
    if next == Some(":") {
        let mut j = idx + 2;
        let mut depth = 0usize;
        while let Some(t) = tokens.get(j) {
            if matches!(t.text.as_str(), "(" | "[" | "{") {
                depth += 1;
            } else if matches!(t.text.as_str(), ")" | "]" | "}") {
                depth = depth.saturating_sub(1);
            } else if depth == 0 && t.text == "=" {
                return true;
            }
            j += 1;
        }
    }
    false
}

fn is_attr_or_subscript_write(tokens: &[PyToken], base_idx: usize) -> bool {
    if base_idx > 0 && tokens.get(base_idx - 1).is_some_and(|p| p.text == ".") {
        return false;
    }
    let is_del = tokens.first().map(|t| t.text.as_str()) == Some("del");
    let mut j = base_idx + 1;
    let mut saw_member = false;
    while let Some(t) = tokens.get(j) {
        if t.text == "."
            && tokens
                .get(j + 1)
                .is_some_and(|n| n.kind == PyTokenKind::Ident)
        {
            saw_member = true;
            j += 2;
            continue;
        }
        if t.text == "[" {
            saw_member = true;
            let Some(close) = find_matching_bracket(tokens, j, "[", "]") else {
                return true;
            };
            j = close + 1;
            continue;
        }
        break;
    }
    saw_member
        && (is_del
            || tokens
                .get(j)
                .is_some_and(|t| ASSIGNMENT_OPS.contains(&t.text.as_str())))
}

fn is_exit_attr_write(tokens: &[PyToken], base_idx: usize, aliases: &FileAliases) -> bool {
    let Some(base) = tokens.get(base_idx) else {
        return false;
    };
    if base_idx > 0 && tokens.get(base_idx - 1).is_some_and(|p| p.text == ".") {
        return false;
    }
    let expected_attr = if aliases.os_names.contains(&base.text) {
        "_exit"
    } else if aliases.sys_names.contains(&base.text) {
        "exit"
    } else {
        return false;
    };
    let is_target = tokens.get(base_idx + 1).is_some_and(|t| t.text == ".")
        && tokens
            .get(base_idx + 2)
            .is_some_and(|t| t.text == expected_attr);
    if !is_target {
        return false;
    }
    let is_del = tokens.first().map(|t| t.text.as_str()) == Some("del");
    is_del
        || tokens
            .get(base_idx + 3)
            .is_some_and(|t| ASSIGNMENT_OPS.contains(&t.text.as_str()))
}

fn find_matching_bracket(
    tokens: &[PyToken],
    open_idx: usize,
    open: &str,
    close: &str,
) -> Option<usize> {
    if tokens.get(open_idx)?.text != open {
        return None;
    }
    let mut depth = 1usize;
    let mut i = open_idx + 1;
    while let Some(tok) = tokens.get(i) {
        if tok.text == open {
            depth += 1;
        } else if tok.text == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn split_call_args(tokens: &[PyToken], lparen_idx: usize) -> Option<Vec<&[PyToken]>> {
    let rparen = find_matching_bracket(tokens, lparen_idx, "(", ")")?;
    let inner = tokens.get(lparen_idx + 1..rparen)?;
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut args = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    for (idx, tok) in inner.iter().enumerate() {
        if matches!(tok.text.as_str(), "(" | "[" | "{") {
            depth += 1;
        } else if matches!(tok.text.as_str(), ")" | "]" | "}") {
            depth = depth.saturating_sub(1);
        } else if tok.text == "," && depth == 0 {
            if let Some(arg) = inner.get(start..idx)
                && !arg.is_empty()
            {
                args.push(arg);
            }
            start = idx + 1;
        }
    }
    if let Some(last) = inner.get(start..)
        && !last.is_empty()
    {
        args.push(last);
    }
    Some(args)
}

fn is_sys_modules_arg(arg: &[PyToken], aliases: &FileAliases) -> bool {
    match arg {
        [t] if t.kind == PyTokenKind::Ident => aliases.sys_modules_names.contains(&t.text),
        [s, dot, m] if s.kind == PyTokenKind::Ident && dot.text == "." && m.text == "modules" => {
            aliases.sys_names.contains(&s.text)
        }
        _ => false,
    }
}

fn arg_references_protected_root(arg: &[PyToken], aliases: &FileAliases) -> bool {
    if let [tok] = arg
        && tok.kind == PyTokenKind::StringLit
        && let Some(val) = tok.string_value.as_deref()
    {
        return is_protected_dotted_patch_target(val);
    }
    if is_sys_modules_arg(arg, aliases) {
        return true;
    }
    if let Some(first) = arg.first()
        && first.kind == PyTokenKind::Ident
    {
        if aliases.builtins_names.contains(&first.text)
            || aliases.pytest_names.contains(&first.text)
            || aliases.unittest_names.contains(&first.text)
            || first.text == "TestCase"
        {
            return true;
        }
        if aliases.sys_names.contains(&first.text)
            && arg.get(1).is_some_and(|t| t.text == ".")
            && arg
                .get(2)
                .is_some_and(|t| matches!(t.text.as_str(), "modules" | "monitoring" | "exit"))
        {
            return true;
        }
        if aliases.os_names.contains(&first.text)
            && arg.get(1).is_some_and(|t| t.text == ".")
            && arg.get(2).is_some_and(|t| t.text == "_exit")
        {
            return true;
        }
    }
    false
}

fn check_sys_modules_access(tokens: &[PyToken], aliases: &FileAliases) -> bool {
    for (i, tok) in tokens.iter().enumerate() {
        let modules_end = if tok.kind == PyTokenKind::Ident
            && aliases.sys_names.contains(&tok.text)
            && tokens.get(i + 1).is_some_and(|t| t.text == ".")
            && tokens.get(i + 2).is_some_and(|t| t.text == "modules")
        {
            Some(i + 3)
        } else if tok.kind == PyTokenKind::Ident && aliases.sys_modules_names.contains(&tok.text) {
            Some(i + 1)
        } else {
            None
        };
        if let Some(next_i) = modules_end
            && check_sys_modules_op_at(tokens, next_i)
        {
            return true;
        }
    }
    false
}

fn check_sys_modules_op_at(tokens: &[PyToken], next_i: usize) -> bool {
    let Some(next) = tokens.get(next_i) else {
        return false;
    };
    if next.text == "[" {
        let Some(close) = find_matching_bracket(tokens, next_i, "[", "]") else {
            return true;
        };
        let key_tokens = tokens.get(next_i + 1..close).unwrap_or(&[]);
        let is_write = tokens.first().map(|t| t.text.as_str()) == Some("del")
            || tokens
                .get(close + 1)
                .is_some_and(|t| ASSIGNMENT_OPS.contains(&t.text.as_str()));
        return match key_tokens {
            [k] if k.kind == PyTokenKind::StringLit => k
                .string_value
                .as_deref()
                .is_some_and(is_protected_module_name),
            _ => is_write,
        };
    }
    if next.text == "."
        && let Some(method) = tokens
            .get(next_i + 1)
            .filter(|t| t.kind == PyTokenKind::Ident)
        && tokens.get(next_i + 2).is_some_and(|t| t.text == "(")
    {
        if matches!(method.text.as_str(), "update" | "clear") {
            return true;
        }
        if matches!(method.text.as_str(), "pop" | "setdefault" | "get") {
            let Some(args) = split_call_args(tokens, next_i + 2) else {
                return true;
            };
            let Some(first_arg) = args.first() else {
                return true;
            };
            return match *first_arg {
                [k] if k.kind == PyTokenKind::StringLit => k
                    .string_value
                    .as_deref()
                    .is_some_and(is_protected_module_name),
                _ => method.text != "get",
            };
        }
    }
    false
}

fn check_setattr_delattr_and_monkeypatch(tokens: &[PyToken], aliases: &FileAliases) -> bool {
    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind != PyTokenKind::Ident || !tokens.get(i + 1).is_some_and(|n| n.text == "(") {
            continue;
        }
        let is_method = i > 0 && tokens.get(i - 1).is_some_and(|p| p.text == ".");
        if !is_method && matches!(tok.text.as_str(), "setattr" | "delattr" | "vars") {
            if inspect_setattr_or_vars_call(tokens, i, aliases) {
                return true;
            }
            continue;
        }
        if is_method
            && matches!(
                tok.text.as_str(),
                "setattr" | "delattr" | "setitem" | "delitem"
            )
        {
            if inspect_monkeypatch_call(tokens, i, aliases) {
                return true;
            }
            continue;
        }
        if (tok.text == "patch" || (is_method && matches!(tok.text.as_str(), "object" | "dict")))
            && inspect_mock_patch_call(tokens, i, aliases)
        {
            return true;
        }
        if is_method
            && matches!(
                tok.text.as_str(),
                "unregister"
                    | "set_blocked"
                    | "register"
                    | "add_hookspecs"
                    | "get_plugin"
                    | "get_plugins"
                    | "list_name_plugin"
            )
            && i >= 2
            && tokens
                .get(i - 2)
                .is_some_and(|p| aliases.pluginmanager_names.contains(&p.text))
        {
            return true;
        }
        if !is_method && tok.text == "getattr" && inspect_getattr_call(tokens, i, aliases) {
            return true;
        }
    }
    false
}

fn inspect_getattr_call(tokens: &[PyToken], fn_idx: usize, aliases: &FileAliases) -> bool {
    let Some(args) = split_call_args(tokens, fn_idx + 1) else {
        return true;
    };
    let Some(attr_arg) = args.get(1) else {
        return false;
    };
    if let [a] = *attr_arg
        && a.kind == PyTokenKind::StringLit
        && let Some(val) = a.string_value.as_deref()
        && (FORBIDDEN_INTROSPECTION_ATTRS.contains(&val)
            || val == "pluginmanager"
            || val == "_name2plugin"
            || matches!(
                val,
                "monitoring"
                    | "set_events"
                    | "set_local_events"
                    | "use_tool_id"
                    | "free_tool_id"
                    | "clear_tool_id"
                    | "restart_events"
            )
            || is_protected_global_binding(val))
    {
        return true;
    }
    args.first()
        .is_some_and(|target| arg_references_protected_root(target, aliases))
        && !matches!(*attr_arg, [a] if a.kind == PyTokenKind::StringLit)
}

fn inspect_setattr_or_vars_call(tokens: &[PyToken], fn_idx: usize, aliases: &FileAliases) -> bool {
    let Some(args) = split_call_args(tokens, fn_idx + 1) else {
        return true;
    };
    let Some(target) = args.first() else {
        return false;
    };
    if arg_references_protected_root(target, aliases) {
        return true;
    }
    if tokens.get(fn_idx).is_some_and(|t| t.text == "vars") {
        return false;
    }
    if let [tok] = *target
        && tok.kind == PyTokenKind::Ident
        && (aliases.os_names.contains(&tok.text) || aliases.sys_names.contains(&tok.text))
        && let Some(attr_arg) = args.get(1)
    {
        return match *attr_arg {
            [a] if a.kind == PyTokenKind::StringLit => {
                matches!(
                    a.string_value.as_deref(),
                    Some("_exit" | "exit" | "modules" | "monitoring")
                )
            }
            _ => true,
        };
    }
    false
}

fn inspect_monkeypatch_call(tokens: &[PyToken], method_idx: usize, aliases: &FileAliases) -> bool {
    let Some(args) = split_call_args(tokens, method_idx + 1) else {
        return true;
    };
    let Some(target) = args.first() else {
        return false;
    };
    if is_sys_modules_arg(target, aliases) {
        return match args.get(1) {
            Some([k]) if k.kind == PyTokenKind::StringLit => k
                .string_value
                .as_deref()
                .is_some_and(is_protected_module_name),
            _ => true,
        };
    }
    if arg_references_protected_root(target, aliases) {
        return true;
    }
    if let [tok] = *target
        && tok.kind == PyTokenKind::Ident
        && (aliases.os_names.contains(&tok.text) || aliases.sys_names.contains(&tok.text))
        && let Some(attr_arg) = args.get(1)
    {
        return match *attr_arg {
            [a] if a.kind == PyTokenKind::StringLit => {
                matches!(
                    a.string_value.as_deref(),
                    Some("_exit" | "exit" | "modules" | "monitoring")
                )
            }
            _ => true,
        };
    }
    false
}

fn inspect_mock_patch_call(tokens: &[PyToken], method_idx: usize, aliases: &FileAliases) -> bool {
    let is_mock_patch = tokens.get(method_idx).is_some_and(|t| t.text == "patch")
        || (method_idx >= 2
            && tokens
                .get(method_idx - 2)
                .is_some_and(|p| p.text == "patch"));
    if !is_mock_patch {
        return false;
    }
    let Some(args) = split_call_args(tokens, method_idx + 1) else {
        return true;
    };
    args.first()
        .is_some_and(|target| arg_references_protected_root(target, aliases))
}

fn is_forbidden_exit_call_at(
    tokens: &[PyToken],
    i: usize,
    is_conftest: bool,
    is_candidate: bool,
    aliases: &FileAliases,
) -> bool {
    let Some(tok) = tokens.get(i) else {
        return false;
    };
    if tok.text == "_exit" {
        let via_os = i >= 2
            && tokens.get(i - 1).is_some_and(|p| p.text == ".")
            && tokens
                .get(i - 2)
                .is_some_and(|p| aliases.os_names.contains(&p.text));
        return via_os || aliases.os_exit_names.contains(&tok.text);
    }
    if (is_conftest || is_candidate)
        && tok.text == "exit"
        && tokens.get(i + 1).is_some_and(|n| n.text == "(")
    {
        let via_sys_or_pytest = i >= 2
            && tokens.get(i - 1).is_some_and(|p| p.text == ".")
            && tokens.get(i - 2).is_some_and(|p| {
                aliases.sys_names.contains(&p.text) || aliases.pytest_names.contains(&p.text)
            });
        return via_sys_or_pytest || aliases.sys_exit_names.contains(&tok.text);
    }
    false
}

fn is_forbidden_dynamic_exec_at(
    tokens: &[PyToken],
    i: usize,
    is_conftest: bool,
    is_candidate: bool,
    aliases: &FileAliases,
) -> bool {
    let Some(tok) = tokens.get(i) else {
        return false;
    };
    if matches!(
        tok.text.as_str(),
        "exec" | "eval" | "compile" | "__import__"
    ) && tokens.get(i + 1).is_some_and(|n| n.text == "(")
    {
        let bare_call = !(i > 0 && tokens.get(i - 1).is_some_and(|p| p.text == "."));
        let via_builtins = i >= 2
            && tokens.get(i - 1).is_some_and(|p| p.text == ".")
            && tokens
                .get(i - 2)
                .is_some_and(|p| aliases.builtins_names.contains(&p.text));
        if bare_call || via_builtins {
            return true;
        }
    }
    if tok.text == "import_module"
        && i >= 2
        && tokens.get(i - 1).is_some_and(|p| p.text == ".")
        && tokens
            .get(i - 2)
            .is_some_and(|p| aliases.importlib_names.contains(&p.text))
        && tokens.get(i + 1).is_some_and(|n| n.text == "(")
        && let Some(args) = split_call_args(tokens, i + 1)
        && let Some(first) = args.first()
    {
        return match *first {
            [k] if k.kind == PyTokenKind::StringLit => k
                .string_value
                .as_deref()
                .is_some_and(is_protected_module_name),
            _ => is_conftest || is_candidate,
        };
    }
    if (is_conftest || is_candidate)
        && (FORBIDDEN_INTROSPECTION_ATTRS.contains(&tok.text.as_str())
            || matches!(tok.text.as_str(), "_name2plugin" | "pythonapi")
            || (is_candidate && tok.text == "pytest_plugins"))
    {
        return true;
    }
    (is_conftest || is_candidate)
        && matches!(tok.text.as_str(), "pythonapi" | "get_objects")
        && i >= 2
        && tokens.get(i - 1).is_some_and(|p| p.text == ".")
        && tokens
            .get(i - 2)
            .is_some_and(|p| matches!(p.text.as_str(), "ctypes" | "gc"))
}

fn check_exit_and_dynamic_calls(
    tokens: &[PyToken],
    is_conftest: bool,
    is_candidate: bool,
    aliases: &FileAliases,
) -> bool {
    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind == PyTokenKind::StringLit
            && tok
                .string_value
                .as_deref()
                .is_some_and(|s| PROTECTED_ENV_KEYS.contains(&s))
        {
            return true;
        }
        if tok.kind != PyTokenKind::Ident {
            continue;
        }
        if matches!(
            tok.text.as_str(),
            "_assertledger_pytest_plugin" | "_assertledger_pytest_runner"
        ) || is_forbidden_exit_call_at(tokens, i, is_conftest, is_candidate, aliases)
            || is_forbidden_dynamic_exec_at(tokens, i, is_conftest, is_candidate, aliases)
        {
            return true;
        }
    }
    false
}

fn check_sys_monitoring_access(tokens: &[PyToken], aliases: &FileAliases) -> bool {
    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind != PyTokenKind::Ident {
            continue;
        }
        if aliases.sys_names.contains(&tok.text)
            && tokens.get(i + 1).is_some_and(|t| t.text == ".")
            && tokens.get(i + 2).is_some_and(|t| {
                t.kind == PyTokenKind::Ident
                    && matches!(t.text.as_str(), "monitoring" | "remote_exec")
            })
        {
            return true;
        }
        if matches!(
            tok.text.as_str(),
            "set_local_events"
                | "use_tool_id"
                | "free_tool_id"
                | "clear_tool_id"
                | "restart_events"
        ) {
            return true;
        }
        if tok.text == "gc"
            && tokens.get(i + 1).is_some_and(|t| t.text == ".")
            && tokens.get(i + 2).is_some_and(|t| {
                t.kind == PyTokenKind::Ident
                    && matches!(
                        t.text.as_str(),
                        "callbacks" | "get_objects" | "get_referents" | "get_referrers"
                    )
            })
        {
            return true;
        }
    }
    false
}

fn check_token_slice(
    tokens: &[PyToken],
    is_conftest: bool,
    is_candidate: bool,
    aliases: &FileAliases,
) -> bool {
    check_definition_shadowing(tokens)
        || check_assignment_and_del_targets(tokens, aliases)
        || check_sys_modules_access(tokens, aliases)
        || check_sys_monitoring_access(tokens, aliases)
        || check_setattr_delattr_and_monkeypatch(tokens, aliases)
        || check_exit_and_dynamic_calls(tokens, is_conftest, is_candidate, aliases)
}

/// Returns `true` if `source` attempts to shadow, mutate, or hijack Python/pytest assertion
/// mechanics, lifecycle hooks, or exit semantics (or fails to lex cleanly).
pub(crate) fn source_shadows_python_assertion_api(
    source: &str,
    is_conftest: bool,
    is_candidate: bool,
) -> bool {
    let Ok(lexed) = lex_python_source(source) else {
        return true;
    };
    if lexed.has_nfkc_compat_ident {
        return true;
    }
    let mut aliases = FileAliases::new();
    if collect_aliases_and_check_imports(&lexed.statements, is_conftest, is_candidate, &mut aliases)
    {
        return true;
    }
    for stmt in &lexed.statements {
        if check_token_slice(&stmt.tokens, is_conftest, is_candidate, &aliases) {
            return true;
        }
        for emb in &stmt.embedded_exprs {
            if check_token_slice(emb, is_conftest, is_candidate, &aliases) {
                return true;
            }
        }
    }
    false
}
