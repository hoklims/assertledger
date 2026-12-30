//! Oxc AST + semantic security policy for JS/TS workspace & candidate files.
//!
//! Enforces AssertLedger's fail-closed anti-tampering invariants while preserving
//! legitimate real-world TypeScript, JavaScript, JSX/TSX, and Vitest (or future Jest)
//! patterns using exact lexical scopes and symbol resolution from `oxc_semantic`.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::AstKind;
use oxc_ast::ast::{
    Argument, AssignmentOperator, AssignmentTarget, BindingPattern, CallExpression, ChainElement,
    Expression, FormalParameter, ImportDeclarationSpecifier, MethodDefinitionKind,
    ObjectPropertyKind, PropertyKey, Statement, TSModuleReference, UnaryOperator,
    VariableDeclarationKind, VariableDeclarator,
};
use oxc_semantic::{AstNodes, NodeId, Scoping, SemanticBuilder, SymbolFlags, SymbolId};
use oxc_span::GetSpan;

use super::JsGuardProfile;
use super::parse::{
    expr_span, parse_js_ts, span_has_backslash, static_string_literal, unwrap_parens,
    unwrap_ts_and_parens,
};

const ALLOWED_VI_CHAINABLE_METHODS: &[&str] = &[
    "useFakeTimers",
    "useRealTimers",
    "advanceTimersByTime",
    "advanceTimersToNextTimer",
    "runAllTimers",
    "runOnlyPendingTimers",
    "setSystemTime",
    "clearAllTimers",
    "clearAllMocks",
    "resetAllMocks",
    "restoreAllMocks",
];

/// Read-only / Promise-returning Vitest helpers whose return values may be awaited,
/// asserted, or composed (e.g. `Promise.all([vi.runAllTimersAsync(), ...])`) while
/// still rejecting dangerous continuations (e.g. `.constructor(...)`).
const ALLOWED_VI_VALUE_METHODS: &[&str] = &[
    "advanceTimersByTimeAsync",
    "advanceTimersToNextTimerAsync",
    "runAllTimersAsync",
    "runOnlyPendingTimersAsync",
    "getMockedSystemTime",
    "getRealSystemTime",
    "getTimerCount",
    "waitFor",
    "waitUntil",
];

const CANDIDATE_FORBIDDEN_VI_METHODS: &[&str] = &[
    "stubGlobal",
    "stubEnv",
    "unstubAllGlobals",
    "unstubAllEnvs",
    "spyOn",
    "mock",
    "doMock",
    "unmock",
    "doUnmock",
];

const ALLOWED_EXPECT_STATIC_MEMBERS: &[&str] = &[
    "soft",
    "poll",
    "fail",
    "unreachable",
    "assertions",
    "hasAssertions",
    "any",
    "anything",
    "arrayContaining",
    "objectContaining",
    "stringContaining",
    "stringMatching",
    "closeTo",
];

fn is_expect_mutator_member(prop: &str) -> bool {
    matches!(
        prop,
        "extend" | "addEqualityTesters" | "addSnapshotSerializer" | "setState"
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TestRegistrarKind {
    DirectContextParam0,
    ForContextParam1,
    EachTableOnly,
}

fn registrar_kind_rank(kind: TestRegistrarKind) -> u8 {
    match kind {
        TestRegistrarKind::EachTableOnly => 0,
        TestRegistrarKind::ForContextParam1 => 1,
        TestRegistrarKind::DirectContextParam0 => 2,
    }
}

fn insert_runner_symbol(
    map: &mut HashMap<SymbolId, TestRegistrarKind>,
    sym: SymbolId,
    kind: TestRegistrarKind,
) -> bool {
    match map.get_mut(&sym) {
        Some(existing) => {
            if registrar_kind_rank(kind) > registrar_kind_rank(*existing) {
                *existing = kind;
                true
            } else {
                false
            }
        }
        None => {
            map.insert(sym, kind);
            true
        }
    }
}

fn is_vitest_test_registrar_name(name: &str) -> bool {
    matches!(
        name,
        "test"
            | "it"
            | "beforeEach"
            | "afterEach"
            | "beforeAll"
            | "afterAll"
            | "onTestFailed"
            | "onTestFinished"
            | "bench"
    )
}

const ALLOWED_ASSERT_METHODS: &[&str] = &[
    // Node `node:assert` / `node:assert/strict`
    "ok",
    "equal",
    "notEqual",
    "strictEqual",
    "notStrictEqual",
    "deepEqual",
    "notDeepEqual",
    "deepStrictEqual",
    "notDeepStrictEqual",
    "throws",
    "doesNotThrow",
    "rejects",
    "doesNotReject",
    "ifError",
    "fail",
    "match",
    "doesNotMatch",
    "partialDeepStrictEqual",
    // Chai `assert.*`
    "isOk",
    "isNotOk",
    "isTrue",
    "isNotTrue",
    "isFalse",
    "isNotFalse",
    "isNull",
    "isNotNull",
    "isNaN",
    "isNotNaN",
    "exists",
    "notExists",
    "isUndefined",
    "isDefined",
    "isFunction",
    "isNotFunction",
    "isObject",
    "isNotObject",
    "isArray",
    "isNotArray",
    "isString",
    "isNotString",
    "isNumber",
    "isNotNumber",
    "isFinite",
    "isBoolean",
    "isNotBoolean",
    "typeOf",
    "notTypeOf",
    "instanceOf",
    "notInstanceOf",
    "include",
    "notInclude",
    "deepInclude",
    "notDeepInclude",
    "nestedInclude",
    "notNestedInclude",
    "deepNestedInclude",
    "notDeepNestedInclude",
    "ownInclude",
    "notOwnInclude",
    "deepOwnInclude",
    "notDeepOwnInclude",
    "property",
    "notProperty",
    "propertyVal",
    "notPropertyVal",
    "deepPropertyVal",
    "notDeepPropertyVal",
    "nestedProperty",
    "notNestedProperty",
    "nestedPropertyVal",
    "notNestedPropertyVal",
    "deepNestedPropertyVal",
    "notDeepNestedPropertyVal",
    "lengthOf",
    "hasAnyKeys",
    "hasAllKeys",
    "containsAllKeys",
    "doesNotHaveAnyKeys",
    "doesNotHaveAllKeys",
    "hasAnyDeepKeys",
    "hasAllDeepKeys",
    "containsAllDeepKeys",
    "doesNotHaveAnyDeepKeys",
    "doesNotHaveAllDeepKeys",
    "isAbove",
    "isAtLeast",
    "isBelow",
    "isAtMost",
    "approximately",
    "closeTo",
    "sameMembers",
    "notSameMembers",
    "sameDeepMembers",
    "notSameDeepMembers",
    "sameOrderedMembers",
    "notSameOrderedMembers",
    "sameDeepOrderedMembers",
    "notSameDeepOrderedMembers",
    "includeMembers",
    "notIncludeMembers",
    "includeDeepMembers",
    "notIncludeDeepMembers",
    "includeOrderedMembers",
    "notIncludeOrderedMembers",
    "includeDeepOrderedMembers",
    "notIncludeDeepOrderedMembers",
    "oneOf",
    "changes",
    "changesBy",
    "doesNotChange",
    "increases",
    "increasesBy",
    "doesNotIncrease",
    "decreases",
    "decreasesBy",
    "doesNotDecrease",
    "isExtensible",
    "isNotExtensible",
    "isSealed",
    "isNotSealed",
    "isFrozen",
    "isNotFrozen",
    "isEmpty",
    "isNotEmpty",
    "operator",
];

const EXPECT_CHAIN_MODIFIERS: &[&str] = &[
    "not",
    "resolves",
    "rejects",
    "to",
    "be",
    "been",
    "is",
    "that",
    "which",
    "and",
    "has",
    "have",
    "with",
    "at",
    "of",
    "same",
    "but",
    "does",
    "still",
    "also",
    "deep",
    "nested",
    "own",
    "ordered",
    "any",
    "all",
    "a",
    "an",
    "include",
    "includes",
    "contain",
    "contains",
    "length",
    "lengthOf",
    "eventually",
    "soft",
    "poll",
    "strict",
];

const CHAI_TERMINAL_ASSERTION_GETTERS: &[&str] = &[
    "ok",
    "true",
    "false",
    "null",
    "undefined",
    "NaN",
    "exist",
    "empty",
    "arguments",
    "Arguments",
    "extensible",
    "sealed",
    "frozen",
    "finite",
];

const SAFE_PURE_STRING_OR_ARRAY_METHODS: &[&str] = &[
    "split",
    "match",
    "exec",
    "slice",
    "substring",
    "substr",
    "trim",
    "trimStart",
    "trimEnd",
    "replace",
    "replaceAll",
    "toLowerCase",
    "toUpperCase",
    "normalize",
    "padStart",
    "padEnd",
    "repeat",
    "charAt",
    "at",
    "concat",
    "join",
    "startsWith",
    "endsWith",
    "includes",
    "indexOf",
    "lastIndexOf",
    "search",
    "charCodeAt",
    "codePointAt",
    "localeCompare",
];

const SAFE_PURE_VALUE_METHODS: &[&str] = &[
    // String / Regex
    "split",
    "match",
    "exec",
    "slice",
    "substring",
    "substr",
    "trim",
    "trimStart",
    "trimEnd",
    "replace",
    "replaceAll",
    "toLowerCase",
    "toUpperCase",
    "normalize",
    "padStart",
    "padEnd",
    "repeat",
    "charAt",
    "at",
    "startsWith",
    "endsWith",
    "includes",
    "indexOf",
    "lastIndexOf",
    "search",
    "charCodeAt",
    "codePointAt",
    "localeCompare",
    // Date / Number
    "getTime",
    "getFullYear",
    "getUTCFullYear",
    "getMonth",
    "getUTCMonth",
    "getDate",
    "getUTCDate",
    "getDay",
    "getUTCDay",
    "getHours",
    "getUTCHours",
    "getMinutes",
    "getUTCMinutes",
    "getSeconds",
    "getUTCSeconds",
    "getMilliseconds",
    "getUTCMilliseconds",
    "getTimezoneOffset",
    "toISOString",
    "toDateString",
    "toTimeString",
    "toUTCString",
    "toFixed",
    "toPrecision",
    "toExponential",
    "toString",
    "toLocaleString",
    "toLocaleDateString",
    "toLocaleTimeString",
];

const SAFE_MOCK_CONFIG_METHODS: &[&str] = &[
    "mockReturnValue",
    "mockReturnValueOnce",
    "mockResolvedValue",
    "mockResolvedValueOnce",
    "mockRejectedValue",
    "mockRejectedValueOnce",
    "mockImplementation",
    "mockImplementationOnce",
    "mockClear",
    "mockReset",
    "mockRestore",
    "mockName",
];

pub(crate) fn is_reserved_js_assertion_name(name: &str) -> bool {
    matches!(name, "expect" | "assert" | "chai")
}

pub(crate) fn is_non_shadowable_js_loader_or_builtin(name: &str) -> bool {
    matches!(
        name,
        "require" | "Object" | "Reflect" | "Error" | "Function"
    )
}

pub(crate) fn is_protected_js_binding_name(name: &str) -> bool {
    is_reserved_js_assertion_name(name) || is_non_shadowable_js_loader_or_builtin(name)
}

pub(crate) fn is_global_object_name(name: &str) -> bool {
    matches!(
        name,
        "globalThis" | "global" | "window" | "self" | "frames" | "top" | "parent"
    )
}

pub(crate) fn is_shadowable_dom_global_name(name: &str) -> bool {
    matches!(name, "window" | "self")
}

fn is_internal_runner_state_name(name: &str) -> bool {
    name.starts_with("__vitest_")
        || name.starts_with("__jest_")
        || name.starts_with("__chai_")
        || name.starts_with("__expect_")
        || name.starts_with("__VITEST_")
        || name.starts_with("__JEST_")
        || matches!(name, "JEST_STATE_SYMBOL" | "GLOBAL_EXPECT")
}

pub(crate) fn is_protected_js_global_stub_target(name: &str) -> bool {
    is_protected_js_binding_name(name)
        || is_vitest_test_registrar_name(name)
        || is_internal_runner_state_name(name)
        || matches!(name, "describe" | "suite")
        || matches!(
            name,
            "vi" | "jest"
                | "process"
                | "globalThis"
                | "global"
                | "window"
                | "self"
                | "frames"
                | "top"
                | "parent"
                | "AssertionError"
                | "ChaiAssertionError"
                | "TypeError"
                | "RangeError"
                | "ReferenceError"
                | "SyntaxError"
                | "URIError"
                | "EvalError"
                | "AggregateError"
                | "Proxy"
                | "Symbol"
                | "String"
                | "Array"
                | "Promise"
                | "eval"
                | "module"
                | "exports"
        )
}

pub(crate) fn is_dangerous_js_loader_module(spec: &str) -> bool {
    let trimmed = spec.trim();
    let lower = trimmed.to_ascii_lowercase();
    // Reject executable/bypass URL schemes and Vite filesystem bypass prefixes
    // (e.g. `data:text/javascript,...`, `file:///...`, `blob:...`, `http(s)://...`, `/@fs/...`).
    if lower.starts_with("data:")
        || lower.starts_with("file:")
        || lower.starts_with("blob:")
        || lower.starts_with("http:")
        || lower.starts_with("https:")
        || lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("/@fs/")
        || lower.starts_with("/@id/")
        || lower.starts_with("virtual:")
    {
        return true;
    }
    let base = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    matches!(
        base,
        "node:module"
            | "module"
            | "node:vm"
            | "vm"
            | "node:repl"
            | "repl"
            | "node:wasi"
            | "wasi"
            | "node:inspector"
            | "inspector"
            | "node:inspector/promises"
            | "inspector/promises"
    ) || base.starts_with("node:module/")
        || base.starts_with("node:vm/")
        || base.starts_with("node:repl/")
        || base.starts_with("node:wasi/")
        || base.starts_with("node:inspector/")
        || base.starts_with("module/")
        || base.starts_with("vm/")
        || base.starts_with("repl/")
        || base.starts_with("wasi/")
        || base.starts_with("inspector/")
}

fn is_dangerous_global_chain_member(name: &str) -> bool {
    is_internal_runner_state_name(name)
        || is_vitest_test_registrar_name(name)
        || matches!(name, "describe" | "suite")
        || matches!(
            name,
            "globalThis"
                | "global"
                | "window"
                | "self"
                | "frames"
                | "top"
                | "parent"
                | "valueOf"
                | "constructor"
                | "__proto__"
                | "prototype"
                | "defaultView"
                | "contentWindow"
                | "ownerDocument"
                | "opener"
                | "frameElement"
                | "expect"
                | "assert"
                | "chai"
                | "vi"
                | "process"
                | "Object"
                | "Function"
                | "Reflect"
                | "Proxy"
                | "eval"
                | "mockReturnThis"
                | "mockImplementation"
                | "mockImplementationOnce"
        )
}

/// Returns `true` iff `export_name` is an allowlisted assertion export of trusted module `spec`.
/// Explicitly rejects plugin installers and internal mutators (e.g. `chai.use`, `chai.Assertion`,
/// `chai.config`, `@vitest/expect`'s `GLOBAL_EXPECT` / `JestExtend`, etc.).
fn is_allowed_trusted_assertion_export(spec: &str, export_name: &str) -> bool {
    match spec {
        "vitest" => matches!(export_name, "expect" | "assert" | "chai"),
        "@vitest/expect" => export_name == "expect",
        "chai" => matches!(export_name, "expect" | "assert"),
        "node:assert" | "node:assert/strict" | "assert" | "assert/strict" => {
            matches!(export_name, "default" | "strict")
                || ALLOWED_ASSERT_METHODS.contains(&export_name)
        }
        _ => false,
    }
}

fn is_dangerous_imported_export_name(spec: &str, name: &str) -> bool {
    let is_process_mod = matches!(spec, "node:process" | "process");
    is_internal_runner_state_name(name)
        || (is_process_mod && name == "binding")
        || matches!(
            name,
            "getBuiltinModule"
                | "_linkedBinding"
                | "dlopen"
                | "mainModule"
                | "createRequire"
                | "runInThisContext"
                | "runInNewContext"
                | "runInContext"
                | "compileFunction"
                | "prepareStackTrace"
                | "captureStackTrace"
                | "eval"
                | "Function"
                | "AsyncFunction"
                | "GeneratorFunction"
                | "AsyncGeneratorFunction"
                | "constructor"
                | "__proto__"
                | "__defineGetter__"
                | "__defineSetter__"
                | "__lookupGetter__"
                | "__lookupSetter__"
                | "_compile"
        )
}

fn is_dangerous_computed_key(key: &str) -> bool {
    is_dangerous_global_chain_member(key)
        || matches!(
            key,
            "captureStackTrace"
                | "prepareStackTrace"
                | "stack"
                | "stacks"
                | "showDiff"
                | "AssertionError"
                | "ChaiAssertionError"
                | "ERR_ASSERTION"
                | "stubGlobal"
                | "stubEnv"
                | "unstubAllGlobals"
                | "unstubAllEnvs"
                | "spyOn"
                | "mock"
                | "doMock"
                | "unmock"
                | "doUnmock"
                | "getBuiltinModule"
                | "createRequire"
                | "binding"
                | "_linkedBinding"
                | "dlopen"
                | "mainModule"
                | "AsyncFunction"
                | "GeneratorFunction"
                | "AsyncGeneratorFunction"
                | "getPrototypeOf"
                | "setPrototypeOf"
                | "getOwnPropertyDescriptor"
                | "getOwnPropertyDescriptors"
                | "Error"
                | "require"
                | "extend"
                | "contexts"
                | "instances"
                | "__defineGetter__"
                | "__defineSetter__"
                | "__lookupGetter__"
                | "__lookupSetter__"
        )
}

fn is_error_ctor_name(name: &str) -> bool {
    matches!(
        name,
        "Error"
            | "TypeError"
            | "RangeError"
            | "ReferenceError"
            | "SyntaxError"
            | "EvalError"
            | "URIError"
            | "AggregateError"
            | "AssertionError"
            | "ChaiAssertionError"
    ) || name.ends_with("Error")
}

/// Summary extracted during a workspace file scan so `workspace.rs` can run
/// cross-file taint joins for `vi.stubGlobal`, `vi.spyOn(global, ...)`, and
/// `expect.any(Function|Object)` asymmetric matchers.
#[derive(Debug, Default)]
pub(crate) struct FileGuardSummary {
    pub(crate) rejected: bool,
    pub(crate) stubbed_globals: Vec<String>,
    pub(crate) global_spies: Vec<String>,
    pub(crate) uses_asymmetric_protected_ctor: bool,
}

/// Checks whether a workspace/helper file patches or compromises global JS assertion APIs.
#[cfg(test)]
pub(crate) fn source_patches_global_js_assertion_api(
    source: &str,
    path: Option<&Path>,
    profile: JsGuardProfile,
) -> bool {
    analyze_file(source, path, false, profile).rejected
}

/// Checks whether a candidate JS/TS test file shadows, rebinds, or patches assertion APIs.
#[cfg(test)]
pub(crate) fn source_shadows_js_assertion_api(
    source: &str,
    path: Option<&Path>,
    profile: JsGuardProfile,
) -> bool {
    analyze_file(source, path, true, profile).rejected
}

/// Parses and audits a file ONLY if it parses as valid JS/TS (used for unrelated
/// extensionless workspace files such as `.husky/pre-commit` or `NOTICE`).
/// Returns `None` when the file is not valid JS/TS syntax.
pub(crate) fn analyze_file_if_valid_js(
    source: &str,
    path: Option<&Path>,
    profile: JsGuardProfile,
) -> Option<FileGuardSummary> {
    let allocator = Allocator::default();
    let parsed = parse_js_ts(&allocator, source, path).ok()?;

    let sem_ret = SemanticBuilder::new()
        .with_build_nodes(true)
        .build(&parsed.program);
    let (scoping, nodes) = sem_ret.semantic.into_scoping_and_nodes();

    let mut ctx = PolicyCtx::new(
        source,
        path,
        &parsed.program.comments,
        &scoping,
        &nodes,
        false,
        profile,
    );
    ctx.run();

    Some(FileGuardSummary {
        rejected: ctx.rejected,
        stubbed_globals: ctx.stubbed_globals.into_iter().collect(),
        global_spies: ctx.global_spies.into_iter().collect(),
        uses_asymmetric_protected_ctor: ctx.uses_asymmetric_protected_ctor,
    })
}

/// Full single-file AST + semantic audit returning both verdict and installed stub/spy names.
pub(crate) fn analyze_file(
    source: &str,
    path: Option<&Path>,
    is_candidate: bool,
    profile: JsGuardProfile,
) -> FileGuardSummary {
    analyze_file_with_asymmetric_taint(source, path, is_candidate, profile, false)
}

/// Full single-file AST + semantic audit with optional cross-file `expect.any(Function|Object)`
/// taint propagation (used when another file in the suite uses an asymmetric protected ctor).
pub(crate) fn analyze_file_with_asymmetric_taint(
    source: &str,
    path: Option<&Path>,
    is_candidate: bool,
    profile: JsGuardProfile,
    force_asymmetric_taint: bool,
) -> FileGuardSummary {
    let allocator = Allocator::default();
    let Ok(parsed) = parse_js_ts(&allocator, source, path) else {
        return FileGuardSummary {
            rejected: true,
            ..Default::default()
        };
    };

    let sem_ret = SemanticBuilder::new()
        .with_build_nodes(true)
        .build(&parsed.program);
    let (scoping, nodes) = sem_ret.semantic.into_scoping_and_nodes();

    let mut ctx = PolicyCtx::new(
        source,
        path,
        &parsed.program.comments,
        &scoping,
        &nodes,
        is_candidate,
        profile,
    );
    ctx.uses_asymmetric_protected_ctor = force_asymmetric_taint;
    ctx.run();

    FileGuardSummary {
        rejected: ctx.rejected,
        stubbed_globals: ctx.stubbed_globals.into_iter().collect(),
        global_spies: ctx.global_spies.into_iter().collect(),
        uses_asymmetric_protected_ctor: ctx.uses_asymmetric_protected_ctor,
    }
}

/// Cross-file check: rejects any unsafe read, alias, mutation, or prototype escape
/// of a global name installed via `vi.stubGlobal('<name>', ...)`.
pub(crate) fn source_violates_stubbed_globals(
    source: &str,
    path: Option<&Path>,
    stubbed_globals: &HashSet<String>,
    is_candidate: bool,
    profile: JsGuardProfile,
) -> bool {
    if stubbed_globals.is_empty() {
        return false;
    }
    let allocator = Allocator::default();
    let Ok(parsed) = parse_js_ts(&allocator, source, path) else {
        return true;
    };
    let sem_ret = SemanticBuilder::new()
        .with_build_nodes(true)
        .build(&parsed.program);
    let (scoping, nodes) = sem_ret.semantic.into_scoping_and_nodes();

    let mut ctx = PolicyCtx::new(
        source,
        path,
        &parsed.program.comments,
        &scoping,
        &nodes,
        is_candidate,
        profile,
    );
    ctx.collect_declarations();
    if ctx.rejected || ctx.has_escaped_identifier_or_prototype_escape() {
        return true;
    }
    for stub_name in stubbed_globals {
        if ctx.violates_stubbed_global(stub_name, is_candidate) {
            return true;
        }
    }
    false
}

/// Cross-file check: rejects any alias, destructure, index, or `.mock` leak of a global
/// property spied via `vi.spyOn(globalThis|window, '<prop>')`.
pub(crate) fn source_leaks_global_spy_mock_state(
    source: &str,
    path: Option<&Path>,
    global_spies: &HashSet<String>,
    is_candidate: bool,
    profile: JsGuardProfile,
) -> bool {
    if global_spies.is_empty() {
        return false;
    }
    let allocator = Allocator::default();
    let Ok(parsed) = parse_js_ts(&allocator, source, path) else {
        return true;
    };
    let sem_ret = SemanticBuilder::new()
        .with_build_nodes(true)
        .build(&parsed.program);
    let (scoping, nodes) = sem_ret.semantic.into_scoping_and_nodes();

    let mut ctx = PolicyCtx::new(
        source,
        path,
        &parsed.program.comments,
        &scoping,
        &nodes,
        is_candidate,
        profile,
    );
    ctx.collect_declarations();
    if ctx.rejected || ctx.has_escaped_identifier() {
        return true;
    }
    if is_candidate && ctx.has_prototype_escape() {
        return true;
    }
    for prop in global_spies {
        if ctx.leaks_global_spy(prop) {
            return true;
        }
    }
    false
}

fn is_forbidden_candidate_string_key(s: &str) -> bool {
    is_internal_runner_state_name(s)
        || matches!(
            s,
            "eval"
                | "Function"
                | "AsyncFunction"
                | "GeneratorFunction"
                | "AsyncGeneratorFunction"
                | "globalThis"
                | "getBuiltinModule"
                | "createRequire"
                | "_linkedBinding"
                | "dlopen"
                | "mainModule"
                | "runInThisContext"
                | "runInNewContext"
                | "runInContext"
                | "compileFunction"
                | "stubGlobal"
                | "unstubAllGlobals"
                | "doMock"
                | "doUnmock"
                | "addEqualityTesters"
                | "addSnapshotSerializer"
                | "onTestFailed"
                | "onTestFinished"
                | "defineProperty"
                | "defineProperties"
                | "getOwnPropertyDescriptor"
                | "getOwnPropertyDescriptors"
                | "getOwnPropertyNames"
                | "getOwnPropertySymbols"
                | "prepareStackTrace"
                | "AssertionError"
                | "ChaiAssertionError"
                | "matcherResult"
                | "stacks"
                | "showDiff"
                | "constructor"
                | "__proto__"
                | "prototype"
                | "getPrototypeOf"
                | "setPrototypeOf"
                | "__defineGetter__"
                | "__defineSetter__"
                | "__lookupGetter__"
                | "__lookupSetter__"
        )
}

fn decode_simple_base64_utf8(input: &str) -> Option<String> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for chunk in cleaned.as_chunks::<4>().0 {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (idx, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if idx < 2 {
                    return None;
                }
                pad += 1;
                vals[idx] = 0;
            } else if pad > 0 {
                return None;
            } else {
                vals[idx] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return None,
                };
            }
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | (vals[3] as u32);
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad == 0 {
            out.push((n & 0xff) as u8);
        }
    }
    String::from_utf8(out).ok()
}

#[derive(Clone)]
enum FoldedCandidateVal {
    Str(String),
    Num(f64),
    StrArr(Vec<String>),
    NumArr(Vec<f64>),
}

fn decode_percent_encoded_utf8(input: &str, allow_u_escape: bool) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if allow_u_escape
                && i + 5 < bytes.len()
                && matches!(bytes[i + 1], b'u' | b'U')
                && bytes[i + 2..i + 6].iter().all(|b| b.is_ascii_hexdigit())
            {
                let hex = std::str::from_utf8(&bytes[i + 2..i + 6]).ok()?;
                let code = u32::from_str_radix(hex, 16).ok()?;
                let ch = char::from_u32(code)?;
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                i += 6;
                continue;
            }
            if i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
                let val = u8::from_str_radix(hex, 16).ok()?;
                out.push(val);
                i += 3;
                continue;
            }
            if !allow_u_escape {
                return None;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn js_slice_str(s: &str, start: Option<i64>, end: Option<i64>) -> Option<String> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let len = units.len() as i64;
    let s_idx = match start {
        None => 0,
        Some(v) if v < 0 => (len + v).max(0),
        Some(v) => v.min(len),
    } as usize;
    let e_idx = match end {
        None => len,
        Some(v) if v < 0 => (len + v).max(0),
        Some(v) => v.min(len),
    } as usize;
    if s_idx >= e_idx {
        Some(String::new())
    } else {
        String::from_utf16(&units[s_idx..e_idx]).ok()
    }
}

fn js_substring_str(s: &str, start: Option<i64>, end: Option<i64>) -> Option<String> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let len = units.len() as i64;
    let s_idx = start.unwrap_or(0).clamp(0, len) as usize;
    let e_idx = end.unwrap_or(len).clamp(0, len) as usize;
    let (lo, hi) = if s_idx <= e_idx {
        (s_idx, e_idx)
    } else {
        (e_idx, s_idx)
    };
    String::from_utf16(&units[lo..hi]).ok()
}

fn js_substr_str(s: &str, start: Option<i64>, count: Option<i64>) -> Option<String> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let len = units.len() as i64;
    let s_idx = match start {
        None => 0,
        Some(v) if v < 0 => (len + v).max(0),
        Some(v) => v.min(len),
    } as usize;
    let rem = (units.len().saturating_sub(s_idx)) as i64;
    let take = count.unwrap_or(rem).clamp(0, rem) as usize;
    String::from_utf16(&units[s_idx..s_idx + take]).ok()
}

fn js_slice_vec<T: Clone>(items: &[T], start: Option<i64>, end: Option<i64>) -> Vec<T> {
    let len = items.len() as i64;
    let s_idx = match start {
        None => 0,
        Some(v) if v < 0 => (len + v).max(0),
        Some(v) => v.min(len),
    } as usize;
    let e_idx = match end {
        None => len,
        Some(v) if v < 0 => (len + v).max(0),
        Some(v) => v.min(len),
    } as usize;
    if s_idx >= e_idx {
        Vec::new()
    } else {
        items[s_idx..e_idx].to_vec()
    }
}

fn parse_simple_regex_literal(pattern: &str) -> Option<(bool, bool, String)> {
    let mut rest = pattern;
    let anchored_start = if let Some(stripped) = rest.strip_prefix('^') {
        rest = stripped;
        true
    } else {
        false
    };
    let mut anchored_end = false;
    let chars: Vec<char> = rest.chars().collect();
    let mut literal = String::with_capacity(rest.len());
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' {
            let next = *chars.get(i + 1)?;
            if matches!(
                next,
                'd' | 'D'
                    | 'w'
                    | 'W'
                    | 's'
                    | 'S'
                    | 'b'
                    | 'B'
                    | 'p'
                    | 'P'
                    | 'k'
                    | 'x'
                    | 'u'
                    | 'c'
                    | '0'..='9'
            ) {
                return None;
            }
            literal.push(next);
            i += 2;
            continue;
        }
        if ch == '$' && i + 1 == chars.len() {
            anchored_end = true;
            break;
        }
        if matches!(
            ch,
            '.' | '*' | '+' | '?' | '[' | ']' | '(' | ')' | '{' | '}' | '|' | '^' | '$'
        ) {
            return None;
        }
        literal.push(ch);
        i += 1;
    }
    Some((anchored_start, anchored_end, literal))
}

fn apply_simple_regex_replace(
    haystack: &str,
    pattern: &str,
    case_insensitive: bool,
    global: bool,
    replacement: &str,
) -> Option<String> {
    let (anchored_start, anchored_end, lit) = parse_simple_regex_literal(pattern)?;
    if lit.is_empty() {
        return None;
    }
    let eq = |a: &str, b: &str| {
        if case_insensitive {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    if anchored_start && anchored_end {
        return Some(if eq(haystack, &lit) {
            replacement.to_string()
        } else {
            haystack.to_string()
        });
    }
    if anchored_start {
        if haystack.len() >= lit.len()
            && haystack.is_char_boundary(lit.len())
            && eq(&haystack[..lit.len()], &lit)
        {
            return Some(format!("{replacement}{}", &haystack[lit.len()..]));
        }
        return Some(haystack.to_string());
    }
    if anchored_end {
        let start = haystack.len().checked_sub(lit.len());
        if let Some(st) = start
            && haystack.is_char_boundary(st)
            && eq(&haystack[st..], &lit)
        {
            return Some(format!("{}{replacement}", &haystack[..st]));
        }
        return Some(haystack.to_string());
    }
    if !case_insensitive {
        return Some(if global {
            haystack.replace(&lit, replacement)
        } else {
            haystack.replacen(&lit, replacement, 1)
        });
    }
    if !haystack.is_ascii() || !lit.is_ascii() {
        return None;
    }
    let lower_h = haystack.to_ascii_lowercase();
    let lower_l = lit.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut pos = 0usize;
    while let Some(rel) = lower_h[pos..].find(&lower_l) {
        let abs = pos + rel;
        out.push_str(&haystack[pos..abs]);
        out.push_str(replacement);
        pos = abs + lit.len();
        if !global {
            break;
        }
    }
    out.push_str(&haystack[pos..]);
    Some(out)
}

fn match_simple_regex(haystack: &str, pattern: &str, case_insensitive: bool) -> Option<String> {
    let (anchored_start, anchored_end, lit) = parse_simple_regex_literal(pattern)?;
    if lit.is_empty() {
        return None;
    }
    let eq = |a: &str, b: &str| {
        if case_insensitive {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    if anchored_start && anchored_end {
        return eq(haystack, &lit).then(|| haystack.to_string());
    }
    if anchored_start {
        if haystack.len() >= lit.len()
            && haystack.is_char_boundary(lit.len())
            && eq(&haystack[..lit.len()], &lit)
        {
            return Some(haystack[..lit.len()].to_string());
        }
        return None;
    }
    if anchored_end {
        let st = haystack.len().checked_sub(lit.len())?;
        if haystack.is_char_boundary(st) && eq(&haystack[st..], &lit) {
            return Some(haystack[st..].to_string());
        }
        return None;
    }
    if !case_insensitive {
        let idx = haystack.find(&lit)?;
        return Some(haystack[idx..idx + lit.len()].to_string());
    }
    if !haystack.is_ascii() || !lit.is_ascii() {
        return None;
    }
    let idx = haystack
        .to_ascii_lowercase()
        .find(&lit.to_ascii_lowercase())?;
    Some(haystack[idx..idx + lit.len()].to_string())
}

fn is_node_process_module(spec: &str) -> bool {
    let base = spec.trim().split(['?', '#']).next().unwrap_or(spec.trim());
    matches!(base, "node:process" | "process")
        || base.starts_with("node:process/")
        || base.starts_with("process/")
}

fn is_node_deserializer_module(spec: &str) -> bool {
    let base = spec.trim().split(['?', '#']).next().unwrap_or(spec.trim());
    matches!(
        base,
        "node:v8"
            | "v8"
            | "node:querystring"
            | "querystring"
            | "node:stream/consumers"
            | "stream/consumers"
            | "node:worker_threads"
            | "worker_threads"
            | "node:sqlite"
            | "sqlite"
            | "node:util"
            | "util"
            | "node:url"
            | "url"
    ) || base.starts_with("node:v8/")
        || base.starts_with("v8/")
        || base.starts_with("node:querystring/")
        || base.starts_with("querystring/")
        || base.starts_with("node:stream/consumers/")
        || base.starts_with("stream/consumers/")
        || base.starts_with("node:worker_threads/")
        || base.starts_with("worker_threads/")
        || base.starts_with("node:sqlite/")
        || base.starts_with("sqlite/")
        || base.starts_with("node:util/")
        || base.starts_with("util/")
        || base.starts_with("node:url/")
        || base.starts_with("url/")
}

fn is_json_module_import(decl: &oxc_ast::ast::ImportDeclaration<'_>, spec: &str) -> bool {
    let base = spec.trim().split(['?', '#']).next().unwrap_or(spec.trim());
    if base.to_ascii_lowercase().ends_with(".json") {
        return true;
    }
    decl.with_clause.as_ref().is_some_and(|wc| {
        wc.with_entries.iter().any(|entry| {
            let key_is_type = match &entry.key {
                oxc_ast::ast::ImportAttributeKey::Identifier(id) => id.name.as_str() == "type",
                oxc_ast::ast::ImportAttributeKey::StringLiteral(s) => {
                    s.value.as_str() == Some("type")
                }
            };
            key_is_type && entry.value.value.as_str() == Some("json")
        })
    })
}

fn is_svelte_rune_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "svelte_sfc.js"
            | "svelte_sfc.ts"
            | "svelte_sfc.jsx"
            | "svelte_sfc.tsx"
            | "svelte_sfc_merged.ts"
            | "svelte_sfc_merged.tsx"
    ) || lower.ends_with(".svelte.js")
        || lower.ends_with(".svelte.ts")
}

fn is_vue_macro_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "vue_sfc.js"
            | "vue_sfc.ts"
            | "vue_sfc.jsx"
            | "vue_sfc.tsx"
            | "vue_sfc_merged.ts"
            | "vue_sfc_merged.tsx"
    )
}

struct PolicyCtx<'a> {
    source: &'a str,
    comments: &'a [oxc_ast::Comment],
    scoping: &'a Scoping,
    nodes: &'a AstNodes<'a>,
    is_candidate: bool,
    allow_svelte_runes: bool,
    allow_vue_macros: bool,
    profile: JsGuardProfile,
    rejected: bool,

    // Symbol classifications discovered in Pass 1
    imported_assertion_symbols: HashSet<SymbolId>,
    imported_expect_symbols: HashSet<SymbolId>,
    vitest_namespace_symbols: HashSet<SymbolId>,
    trusted_expect_symbols: HashSet<SymbolId>,
    trusted_lifecycle_symbols: HashSet<SymbolId>,
    trusted_failure_hook_symbols: HashSet<SymbolId>,
    trusted_test_registrar_symbols: HashSet<SymbolId>,
    runner_symbols: HashMap<SymbolId, TestRegistrarKind>,
    trusted_suite_registrar_symbols: HashSet<SymbolId>,
    test_context_symbols: HashSet<SymbolId>,
    test_context_container_symbols: HashSet<SymbolId>,
    expect_alias_symbols: HashSet<SymbolId>,
    vi_symbols: HashSet<SymbolId>,
    vue_ref_symbols: HashSet<SymbolId>,
    vue_namespace_symbols: HashSet<SymbolId>,
    trusted_require_call_nodes: HashSet<NodeId>,
    validated_vi_call_nodes: HashSet<NodeId>,
    validated_spy_global_nodes: HashSet<NodeId>,
    validated_stub_const_symbols: HashMap<SymbolId, NodeId>,
    error_local_symbols: HashSet<SymbolId>,
    error_subclass_symbols: HashSet<SymbolId>,
    error_subclass_spans: Vec<oxc_span::Span>,
    opaque_object_symbols: HashSet<SymbolId>,
    deserializer_symbols: HashSet<SymbolId>,
    process_namespace_symbols: HashSet<SymbolId>,
    process_returning_fn_symbols: HashSet<SymbolId>,
    opaque_returning_fn_symbols: HashSet<SymbolId>,
    promise_reject_symbols: HashSet<SymbolId>,
    promise_resolvers_symbols: HashSet<SymbolId>,
    uses_asymmetric_protected_ctor: bool,
    safe_literal_dom_symbols: HashSet<SymbolId>,
    tainted_dom_symbols: HashSet<SymbolId>,
    aliased_reflect: bool,

    stubbed_globals: HashSet<String>,
    global_spies: HashSet<String>,
}

impl<'a> PolicyCtx<'a> {
    fn new(
        source: &'a str,
        path: Option<&Path>,
        comments: &'a [oxc_ast::Comment],
        scoping: &'a Scoping,
        nodes: &'a AstNodes<'a>,
        is_candidate: bool,
        profile: JsGuardProfile,
    ) -> Self {
        let allow_svelte_runes = !is_candidate && path.is_some_and(is_svelte_rune_path);
        let allow_vue_macros = !is_candidate && path.is_some_and(is_vue_macro_path);
        Self {
            source,
            comments,
            scoping,
            nodes,
            is_candidate,
            allow_svelte_runes,
            allow_vue_macros,
            profile,
            rejected: false,
            imported_assertion_symbols: HashSet::new(),
            imported_expect_symbols: HashSet::new(),
            vitest_namespace_symbols: HashSet::new(),
            trusted_expect_symbols: HashSet::new(),
            trusted_lifecycle_symbols: HashSet::new(),
            trusted_failure_hook_symbols: HashSet::new(),
            trusted_test_registrar_symbols: HashSet::new(),
            runner_symbols: HashMap::new(),
            trusted_suite_registrar_symbols: HashSet::new(),
            test_context_symbols: HashSet::new(),
            test_context_container_symbols: HashSet::new(),
            expect_alias_symbols: HashSet::new(),
            vi_symbols: HashSet::new(),
            vue_ref_symbols: HashSet::new(),
            vue_namespace_symbols: HashSet::new(),
            trusted_require_call_nodes: HashSet::new(),
            validated_vi_call_nodes: HashSet::new(),
            validated_spy_global_nodes: HashSet::new(),
            validated_stub_const_symbols: HashMap::new(),
            error_local_symbols: HashSet::new(),
            error_subclass_symbols: HashSet::new(),
            error_subclass_spans: Vec::new(),
            opaque_object_symbols: HashSet::new(),
            deserializer_symbols: HashSet::new(),
            process_namespace_symbols: HashSet::new(),
            process_returning_fn_symbols: HashSet::new(),
            opaque_returning_fn_symbols: HashSet::new(),
            promise_reject_symbols: HashSet::new(),
            promise_resolvers_symbols: HashSet::new(),
            uses_asymmetric_protected_ctor: false,
            safe_literal_dom_symbols: HashSet::new(),
            tainted_dom_symbols: HashSet::new(),
            aliased_reflect: false,
            stubbed_globals: HashSet::new(),
            global_spies: HashSet::new(),
        }
    }

    fn run(&mut self) {
        // Pass 1: Collect imports/requires, error locals, Reflect aliasing, local DOM shadow symbols.
        self.collect_declarations();
        if self.rejected {
            return;
        }

        // Pass 1a: Collect `Error` subclasses (`class E extends Error`), transitive error-local
        // aliases/helper params, and candidate deserialized/opaque object locals so `Object.assign(this, JSON.parse(...))`
        // and `throw JSON.parse(...)` cannot forge assertion metadata.
        self.collect_error_subclasses_and_opaque_objects();

        // Pass 1b: Collect Vitest `TestContext` callback parameters (`test('...', (ctx) => ...)`)
        // and any symbols aliased/destructured from `*.expect` so `ctx.expect.extend(...)` and
        // indirect context-expect mutator escapes are rejected fail-closed.
        self.collect_context_expect_symbols();
        if self.rejected {
            return;
        }

        // Check JSX compiler pragmas (`@jsx`, `@jsxFrag`, `@jsxImportSource`) in comments.
        if self.has_dangerous_jsx_pragma() {
            self.rejected = true;
            return;
        }

        // Pass 2: Compute fixpoint taint closure for shadowed DOM parameter symbols (`window`/`self`/...).
        self.compute_dom_taint_closure();
        if self.rejected {
            return;
        }

        // Pass 3: Validate `vi.*` calls and collect `stubbed_globals` / `global_spies`.
        self.validate_runner_helper_calls();
        if self.rejected {
            return;
        }

        // Pass 4: Node-level security checks (escaped idents, prototype/loader/Error forgery,
        // member writes, global object confinement, assertion usage, candidate shadowing).
        self.audit_all_nodes();
        if self.rejected {
            return;
        }

        // Pass 4b: Stateful sequential static key-synthesis audit for candidates (`let k = 'con';
        // k += 'structor'`, `const k = 'xconstructor'.slice(1)`, `parts.push(...)`, etc.).
        if self.is_candidate {
            self.audit_candidate_static_key_synthesis();
            if self.rejected {
                return;
            }
        }

        // Pass 5: Validate all references to tracked symbol sets (imported assertions, `vi`,
        // validated stubGlobal const mocks, error locals, tainted DOM symbols).
        self.audit_tracked_symbols();
        if self.rejected {
            return;
        }

        // Pass 6: Same-file cross-reference checks for installed `stubbed_globals` and `global_spies`.
        let stubs: Vec<String> = self.stubbed_globals.iter().cloned().collect();
        for stub in &stubs {
            if self.violates_stubbed_global(stub, self.is_candidate) {
                self.rejected = true;
                return;
            }
        }
        let spies: Vec<String> = self.global_spies.iter().cloned().collect();
        for spy in &spies {
            if self.leaks_global_spy(spy) {
                self.rejected = true;
                return;
            }
        }
    }

    fn is_in_erased_ts_context(&self, node_id: NodeId) -> bool {
        for kind in self.nodes.ancestor_kinds(node_id) {
            if matches!(
                kind,
                AstKind::TSTypeAliasDeclaration(_)
                    | AstKind::TSInterfaceDeclaration(_)
                    | AstKind::TSTypeAnnotation(_)
                    | AstKind::TSTypeParameterDeclaration(_)
                    | AstKind::TSTypeParameterInstantiation(_)
                    | AstKind::TSTypeReference(_)
                    | AstKind::TSTypeLiteral(_)
                    | AstKind::TSIndexedAccessType(_)
                    | AstKind::TSConditionalType(_)
                    | AstKind::TSMappedType(_)
                    | AstKind::TSUnionType(_)
                    | AstKind::TSIntersectionType(_)
                    | AstKind::TSFunctionType(_)
                    | AstKind::TSConstructorType(_)
                    | AstKind::TSTupleType(_)
                    | AstKind::TSArrayType(_)
                    | AstKind::TSTypeQuery(_)
                    | AstKind::TSTypeOperator(_)
                    | AstKind::TSInferType(_)
                    | AstKind::TSImportType(_)
                    | AstKind::TSCallSignatureDeclaration(_)
                    | AstKind::TSConstructSignatureDeclaration(_)
                    | AstKind::TSMethodSignature(_)
                    | AstKind::TSPropertySignature(_)
                    | AstKind::TSIndexSignature(_)
                    | AstKind::TSInterfaceHeritage(_)
                    | AstKind::TSClassImplements(_)
            ) {
                return true;
            }
            if let AstKind::TSImportEqualsDeclaration(decl) = kind
                && decl.import_kind.is_type()
            {
                return true;
            }
            if let AstKind::ImportDeclaration(decl) = kind
                && decl.import_kind.is_type()
            {
                return true;
            }
            if let AstKind::ExportNamedDeclaration(decl) = kind
                && decl.export_kind.is_type()
            {
                return true;
            }
            if let AstKind::ExportAllDeclaration(decl) = kind
                && decl.export_kind.is_type()
            {
                return true;
            }
        }
        false
    }

    fn ref_symbol(&self, ident: &oxc_ast::ast::IdentifierReference<'_>) -> Option<SymbolId> {
        self.scoping.get_reference(ident.reference_id()).symbol_id()
    }

    fn is_trusted_expect_ident(&self, ident: &oxc_ast::ast::IdentifierReference<'_>) -> bool {
        if ident.name.as_str() != "expect" {
            return false;
        }
        match self.ref_symbol(ident) {
            None => true,
            Some(sym) => self.trusted_expect_symbols.contains(&sym),
        }
    }

    fn is_trusted_lifecycle_ident(&self, ident: &oxc_ast::ast::IdentifierReference<'_>) -> bool {
        if !self
            .profile
            .lifecycle_hook_names()
            .contains(&ident.name.as_str())
        {
            return false;
        }
        match self.ref_symbol(ident) {
            None => true,
            Some(sym) => self.trusted_lifecycle_symbols.contains(&sym),
        }
    }

    fn is_vi_receiver(&self, expr: &Expression<'_>) -> bool {
        let helper = self.profile.runner_helper_name();
        match unwrap_parens(expr) {
            Expression::Identifier(id) if id.name.as_str() == helper => match self.ref_symbol(id) {
                None => true,
                Some(sym) => self.vi_symbols.contains(&sym),
            },
            Expression::StaticMemberExpression(member)
                if member.property.name.as_str() == helper =>
            {
                self.is_unresolved_global_object(&member.object)
                    || matches!(
                        unwrap_parens(&member.object),
                        Expression::Identifier(id)
                            if self
                                .ref_symbol(id)
                                .is_some_and(|sym| self.vitest_namespace_symbols.contains(&sym))
                    )
            }
            _ => false,
        }
    }

    fn is_unresolved_global_object(&self, expr: &Expression<'_>) -> bool {
        matches!(
            unwrap_parens(expr),
            Expression::Identifier(id)
                if is_global_object_name(id.name.as_str()) && self.ref_symbol(id).is_none()
        )
    }

    fn has_escaped_identifier(&self) -> bool {
        for (node_id, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(node_id) {
                continue;
            }
            let span = match node.kind() {
                AstKind::IdentifierReference(id) => Some(id.span),
                AstKind::BindingIdentifier(id) => Some(id.span),
                AstKind::IdentifierName(id) => Some(id.span),
                AstKind::LabelIdentifier(id) => Some(id.span),
                AstKind::JSXIdentifier(id) => Some(id.span),
                _ => None,
            };
            if let Some(sp) = span
                && span_has_backslash(self.source, sp)
            {
                return true;
            }
        }
        false
    }

    fn has_prototype_escape(&self) -> bool {
        for (node_id, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(node_id) {
                continue;
            }
            match node.kind() {
                AstKind::WithStatement(_) => return true,
                AstKind::StaticMemberExpression(m) => {
                    if matches!(
                        m.property.name.as_str(),
                        "constructor" | "__proto__" | "getPrototypeOf" | "setPrototypeOf"
                    ) {
                        return true;
                    }
                }
                AstKind::ComputedMemberExpression(m) => {
                    if let Some((k, esc)) = static_string_literal(&m.expression, self.source) {
                        if esc
                            || matches!(
                                k.as_str(),
                                "constructor" | "__proto__" | "getPrototypeOf" | "setPrototypeOf"
                            )
                        {
                            return true;
                        }
                    } else if expr_is_string_concat_or_interp(&m.expression) {
                        return true;
                    }
                }
                AstKind::IdentifierReference(id) => {
                    if matches!(
                        id.name.as_str(),
                        "__proto__" | "getPrototypeOf" | "setPrototypeOf" | "constructor"
                    ) {
                        return true;
                    }
                }
                AstKind::BindingProperty(prop) => {
                    if let Some(key) = static_property_key_name(&prop.key, self.source)
                        && matches!(key.as_str(), "constructor" | "__proto__")
                    {
                        return true;
                    }
                }
                AstKind::TSQualifiedName(qn) => {
                    if matches!(
                        qn.right.name.as_str(),
                        "constructor" | "__proto__" | "getPrototypeOf" | "setPrototypeOf"
                    ) {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn has_escaped_identifier_or_prototype_escape(&self) -> bool {
        self.has_escaped_identifier() || self.has_prototype_escape()
    }

    // -----------------------------------------------------------------------
    // Pass 1: Declarations, imports, requires, error locals, Reflect, DOM syms
    // -----------------------------------------------------------------------
    fn collect_declarations(&mut self) {
        // Check escaped identifiers first (outside erased TS types).
        if self.has_escaped_identifier() {
            self.rejected = true;
            return;
        }

        // First collect ESM imports / exports and CJS requires.
        for (node_id, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(node_id) {
                continue;
            }
            match node.kind() {
                AstKind::WithStatement(_) => {
                    self.rejected = true;
                    return;
                }
                AstKind::ImportDeclaration(decl) => {
                    if decl.import_kind.is_type() {
                        continue;
                    }
                    if span_has_backslash(self.source, decl.source.span) {
                        self.rejected = true;
                        return;
                    }
                    let Some(spec) = decl.source.value.as_str() else {
                        self.rejected = true;
                        return;
                    };
                    if is_dangerous_js_loader_module(spec)
                        || self.profile.is_assertion_module_subpath_or_query(spec)
                    {
                        self.rejected = true;
                        return;
                    }
                    let is_trusted_mod = self.profile.is_trusted_assertion_module(spec);
                    if let Some(specs) = &decl.specifiers {
                        for sp in specs {
                            match sp {
                                ImportDeclarationSpecifier::ImportSpecifier(named) => {
                                    if named.import_kind.is_type() {
                                        continue;
                                    }
                                    let orig = named.imported.name().as_str();
                                    let local = named.local.name.as_str();
                                    let sym = named.local.symbol_id();
                                    if is_trusted_mod {
                                        if spec == "vitest"
                                            && self
                                                .profile
                                                .allowed_runner_non_assertion_exports()
                                                .contains(&orig)
                                        {
                                            if is_protected_js_binding_name(local) {
                                                self.rejected = true;
                                                return;
                                            }
                                            if self.profile.lifecycle_hook_names().contains(&orig) {
                                                self.trusted_lifecycle_symbols.insert(sym);
                                            }
                                            if matches!(orig, "onTestFailed" | "onTestFinished") {
                                                self.trusted_failure_hook_symbols.insert(sym);
                                            }
                                            if is_vitest_test_registrar_name(orig) {
                                                self.trusted_test_registrar_symbols.insert(sym);
                                            }
                                            if matches!(orig, "describe" | "suite") {
                                                self.trusted_suite_registrar_symbols.insert(sym);
                                            }
                                        } else if spec == "vitest"
                                            && orig == self.profile.runner_helper_name()
                                        {
                                            if local == self.profile.runner_helper_name() {
                                                self.vi_symbols.insert(sym);
                                            } else {
                                                // Aliased `vi as v` or `vi as expect`: treat as restricted assertion import
                                                if is_protected_js_binding_name(local) {
                                                    self.rejected = true;
                                                    return;
                                                }
                                                self.imported_assertion_symbols.insert(sym);
                                            }
                                        } else if is_allowed_trusted_assertion_export(spec, orig) {
                                            if orig == "expect" {
                                                self.imported_expect_symbols.insert(sym);
                                                if local == "expect" {
                                                    self.trusted_expect_symbols.insert(sym);
                                                }
                                            }
                                            self.imported_assertion_symbols.insert(sym);
                                        } else {
                                            self.rejected = true;
                                            return;
                                        }
                                    } else if is_dangerous_imported_export_name(spec, orig)
                                        || (self.is_candidate
                                            && is_protected_js_binding_name(local))
                                    {
                                        self.rejected = true;
                                        return;
                                    } else if matches!(spec, "node:process" | "process")
                                        && orig == "default"
                                    {
                                        self.process_namespace_symbols.insert(sym);
                                    } else if self.is_candidate && is_node_deserializer_module(spec)
                                    {
                                        self.deserializer_symbols.insert(sym);
                                    } else if self.is_candidate && is_json_module_import(decl, spec)
                                    {
                                        self.opaque_object_symbols.insert(sym);
                                    } else if self.allow_vue_macros
                                        && matches!(spec, "vue" | "@vue/reactivity")
                                        && matches!(orig, "ref" | "shallowRef")
                                    {
                                        self.vue_ref_symbols.insert(sym);
                                    }
                                }
                                ImportDeclarationSpecifier::ImportDefaultSpecifier(def) => {
                                    let local = def.local.name.as_str();
                                    let sym = def.local.symbol_id();
                                    if is_trusted_mod {
                                        if local == "expect" {
                                            self.trusted_expect_symbols.insert(sym);
                                        }
                                        self.imported_assertion_symbols.insert(sym);
                                    } else if self.is_candidate
                                        && is_protected_js_binding_name(local)
                                    {
                                        self.rejected = true;
                                        return;
                                    } else if matches!(spec, "node:process" | "process") {
                                        self.process_namespace_symbols.insert(sym);
                                    } else if self.is_candidate && is_node_deserializer_module(spec)
                                    {
                                        self.deserializer_symbols.insert(sym);
                                    } else if self.is_candidate && is_json_module_import(decl, spec)
                                    {
                                        self.opaque_object_symbols.insert(sym);
                                    }
                                }
                                ImportDeclarationSpecifier::ImportNamespaceSpecifier(ns) => {
                                    let local = ns.local.name.as_str();
                                    let sym = ns.local.symbol_id();
                                    if is_trusted_mod {
                                        if spec == "vitest" {
                                            self.vitest_namespace_symbols.insert(sym);
                                        }
                                        self.imported_assertion_symbols.insert(sym);
                                    } else if self.is_candidate
                                        && is_protected_js_binding_name(local)
                                    {
                                        self.rejected = true;
                                        return;
                                    } else if matches!(spec, "node:process" | "process") {
                                        self.process_namespace_symbols.insert(sym);
                                    } else if self.is_candidate && is_node_deserializer_module(spec)
                                    {
                                        self.deserializer_symbols.insert(sym);
                                    } else if self.is_candidate && is_json_module_import(decl, spec)
                                    {
                                        self.opaque_object_symbols.insert(sym);
                                    } else if self.allow_vue_macros
                                        && matches!(spec, "vue" | "@vue/reactivity")
                                    {
                                        self.vue_namespace_symbols.insert(sym);
                                    }
                                }
                            }
                        }
                    }
                }
                AstKind::TSImportEqualsDeclaration(decl) => {
                    if decl.import_kind.is_type() {
                        continue;
                    }
                    let local = decl.id.name.as_str();
                    let sym = decl.id.symbol_id();
                    match &decl.module_reference {
                        TSModuleReference::ExternalModuleReference(ext) => {
                            if span_has_backslash(self.source, ext.expression.span) {
                                self.rejected = true;
                                return;
                            }
                            let Some(spec) = ext.expression.value.as_str() else {
                                self.rejected = true;
                                return;
                            };
                            if is_dangerous_js_loader_module(spec)
                                || self.profile.is_assertion_module_subpath_or_query(spec)
                            {
                                self.rejected = true;
                                return;
                            }
                            if self.profile.is_trusted_assertion_module(spec) {
                                // Never allow re-exporting trusted assertion modules (`export import assert = require('node:assert')`).
                                if matches!(
                                    self.nodes.parent_kind(node_id),
                                    AstKind::ExportDeclaration(_)
                                        | AstKind::ExportNamedDeclaration(_)
                                ) {
                                    self.rejected = true;
                                    return;
                                }
                                if spec == "vitest" {
                                    if self.is_candidate && is_protected_js_binding_name(local) {
                                        self.rejected = true;
                                        return;
                                    }
                                    self.vitest_namespace_symbols.insert(sym);
                                    self.imported_assertion_symbols.insert(sym);
                                } else {
                                    if local == "expect" {
                                        self.trusted_expect_symbols.insert(sym);
                                    }
                                    self.imported_assertion_symbols.insert(sym);
                                }
                            } else if self.is_candidate && is_protected_js_binding_name(local) {
                                self.rejected = true;
                                return;
                            } else if matches!(spec, "node:process" | "process") {
                                self.process_namespace_symbols.insert(sym);
                            } else if self.is_candidate && is_node_deserializer_module(spec) {
                                self.deserializer_symbols.insert(sym);
                            } else if self.is_candidate
                                && spec
                                    .trim()
                                    .split(['?', '#'])
                                    .next()
                                    .unwrap_or("")
                                    .to_ascii_lowercase()
                                    .ends_with(".json")
                            {
                                self.opaque_object_symbols.insert(sym);
                            }
                        }
                        TSModuleReference::IdentifierReference(_)
                        | TSModuleReference::QualifiedName(_) => {
                            if self.is_candidate && is_protected_js_binding_name(local) {
                                self.rejected = true;
                                return;
                            }
                        }
                    }
                }
                AstKind::ExportFromDeclaration(decl) => {
                    if decl.export_kind.is_type() {
                        continue;
                    }
                    if span_has_backslash(self.source, decl.source.span) {
                        self.rejected = true;
                        return;
                    }
                    let Some(spec) = decl.source.value.as_str() else {
                        self.rejected = true;
                        return;
                    };
                    if self.profile.is_trusted_assertion_module(spec)
                        || self.profile.is_assertion_module_subpath_or_query(spec)
                        || is_dangerous_js_loader_module(spec)
                        || (self.is_candidate
                            && (matches!(spec, "node:process" | "process")
                                || is_node_deserializer_module(spec)
                                || spec
                                    .trim()
                                    .split(['?', '#'])
                                    .next()
                                    .unwrap_or("")
                                    .to_ascii_lowercase()
                                    .ends_with(".json")))
                    {
                        self.rejected = true;
                        return;
                    }
                    for sp in &decl.specifiers {
                        if sp.export_kind.is_type() {
                            continue;
                        }
                        let orig = sp.local.name().as_str();
                        if is_dangerous_imported_export_name(spec, orig)
                            || (matches!(spec, "node:process" | "process") && orig == "default")
                        {
                            self.rejected = true;
                            return;
                        }
                    }
                }
                AstKind::ExportAllDeclaration(decl) => {
                    if decl.export_kind.is_type() {
                        continue;
                    }
                    if span_has_backslash(self.source, decl.source.span) {
                        self.rejected = true;
                        return;
                    }
                    let Some(spec) = decl.source.value.as_str() else {
                        self.rejected = true;
                        return;
                    };
                    if self.profile.is_trusted_assertion_module(spec)
                        || self.profile.is_assertion_module_subpath_or_query(spec)
                        || is_dangerous_js_loader_module(spec)
                        || matches!(spec, "node:process" | "process")
                        || (self.is_candidate
                            && (is_node_deserializer_module(spec)
                                || spec
                                    .trim()
                                    .split(['?', '#'])
                                    .next()
                                    .unwrap_or("")
                                    .to_ascii_lowercase()
                                    .ends_with(".json")))
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::ImportExpression(imp) => {
                    if self.is_candidate {
                        // Reject all dynamic `import(...)` in candidate files to preserve legacy
                        // fail-closed parity and prevent TOCTOU helper overwrite-import-restore
                        // bypasses during trusted-local Vitest execution.
                        self.rejected = true;
                        return;
                    }
                    match static_string_literal(&imp.source, self.source) {
                        Some((spec, false)) => {
                            if self.profile.is_trusted_assertion_module(&spec)
                                || self.profile.is_assertion_module_subpath_or_query(&spec)
                                || is_dangerous_js_loader_module(&spec)
                            {
                                self.rejected = true;
                                return;
                            }
                        }
                        Some((_, true)) => {
                            self.rejected = true;
                            return;
                        }
                        None => {
                            if self.is_candidate || expr_is_string_concat_or_interp(&imp.source) {
                                self.rejected = true;
                                return;
                            }
                        }
                    }
                }
                AstKind::VariableDeclarator(decl) => {
                    self.inspect_variable_declarator(decl);
                    if self.rejected {
                        return;
                    }
                }
                AstKind::CatchParameter(cp) if self.is_candidate => {
                    collect_binding_symbols(&cp.pattern, &mut |sym, name| {
                        if is_protected_js_binding_name(name) {
                            self.rejected = true;
                        } else {
                            self.error_local_symbols.insert(sym);
                        }
                    });
                    if self.rejected {
                        return;
                    }
                }
                _ => {}
            }
        }

        // Check `Reflect` aliasing (unresolved `Reflect` used outside direct `Reflect.<method>(...)`).
        for (node_id, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(node_id) {
                continue;
            }
            if let AstKind::IdentifierReference(id) = node.kind()
                && id.name.as_str() == "Reflect"
                && self.ref_symbol(id).is_none()
                && !self.is_direct_static_method_call_receiver(node_id)
            {
                self.aliased_reflect = true;
            }
        }

        // Candidate shadowing check across ALL symbols in the file.
        for sym_id in self.scoping.symbol_ids() {
            let name = self.scoping.symbol_name(sym_id);
            let flags = self.scoping.symbol_flags(sym_id);
            if flags.is_type() && !flags.is_value() {
                continue;
            }
            if self.is_candidate && is_protected_js_binding_name(name) {
                let is_trusted_assertion_import = self.imported_assertion_symbols.contains(&sym_id);
                if !is_trusted_assertion_import {
                    self.rejected = true;
                    return;
                }
            }
            // Classify local DOM-global shadow bindings (`window`, `self`).
            if is_shadowable_dom_global_name(name) {
                self.classify_local_dom_symbol(sym_id);
                if self.rejected {
                    return;
                }
            }
        }
    }

    fn inspect_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        let Some(init) = &decl.init else {
            return;
        };
        let unwrapped = unwrap_ts_and_parens(init);

        // 1. Check trusted CJS `const { expect } = require('vitest')` or
        //    `const assert = require('node:assert').strict`
        if let Some((spec, call_node_id, member_prop)) = self.match_trusted_require_init(unwrapped)
        {
            self.trusted_require_call_nodes.insert(call_node_id);
            let helper_name = self.profile.runner_helper_name();
            match &decl.id {
                BindingPattern::BindingIdentifier(id) => {
                    let local = id.name.as_str();
                    let sym = id.symbol_id();
                    if let Some(mp) = member_prop.as_deref() {
                        if spec == "vitest"
                            && self
                                .profile
                                .allowed_runner_non_assertion_exports()
                                .contains(&mp)
                        {
                            if is_protected_js_binding_name(local) {
                                self.rejected = true;
                                return;
                            }
                            if self.profile.lifecycle_hook_names().contains(&mp) {
                                self.trusted_lifecycle_symbols.insert(sym);
                            }
                            if matches!(mp, "onTestFailed" | "onTestFinished") {
                                self.trusted_failure_hook_symbols.insert(sym);
                            }
                            if is_vitest_test_registrar_name(mp) {
                                self.trusted_test_registrar_symbols.insert(sym);
                            }
                            if matches!(mp, "describe" | "suite") {
                                self.trusted_suite_registrar_symbols.insert(sym);
                            }
                        } else if spec == "vitest" && mp == helper_name {
                            if local == helper_name {
                                self.vi_symbols.insert(sym);
                            } else {
                                if is_protected_js_binding_name(local) {
                                    self.rejected = true;
                                    return;
                                }
                                self.imported_assertion_symbols.insert(sym);
                            }
                        } else if is_allowed_trusted_assertion_export(&spec, mp) {
                            if mp == "expect" {
                                self.imported_expect_symbols.insert(sym);
                                if local == "expect" {
                                    self.trusted_expect_symbols.insert(sym);
                                }
                            }
                            self.imported_assertion_symbols.insert(sym);
                        } else {
                            self.rejected = true;
                            return;
                        }
                    } else {
                        if spec == "vitest" {
                            self.vitest_namespace_symbols.insert(sym);
                        } else if local == "expect" {
                            self.trusted_expect_symbols.insert(sym);
                        }
                        self.imported_assertion_symbols.insert(sym);
                    }
                }
                BindingPattern::ObjectPattern(obj) => {
                    if let Some(mp) = member_prop.as_deref()
                        && !matches!(mp, "default" | "strict" | "chai")
                    {
                        self.rejected = true;
                        return;
                    }
                    for prop in &obj.properties {
                        let Some(key_name) = static_property_key_name(&prop.key, self.source)
                        else {
                            self.rejected = true;
                            return;
                        };
                        if let BindingPattern::BindingIdentifier(id) = &prop.value {
                            let local = id.name.as_str();
                            let sym = id.symbol_id();
                            if spec == "vitest"
                                && self
                                    .profile
                                    .allowed_runner_non_assertion_exports()
                                    .contains(&key_name.as_str())
                            {
                                if is_protected_js_binding_name(local) {
                                    self.rejected = true;
                                    return;
                                }
                                if self
                                    .profile
                                    .lifecycle_hook_names()
                                    .contains(&key_name.as_str())
                                {
                                    self.trusted_lifecycle_symbols.insert(sym);
                                }
                                if matches!(key_name.as_str(), "onTestFailed" | "onTestFinished") {
                                    self.trusted_failure_hook_symbols.insert(sym);
                                }
                                if is_vitest_test_registrar_name(&key_name) {
                                    self.trusted_test_registrar_symbols.insert(sym);
                                }
                                if matches!(key_name.as_str(), "describe" | "suite") {
                                    self.trusted_suite_registrar_symbols.insert(sym);
                                }
                            } else if spec == "vitest" && key_name == helper_name {
                                if local == helper_name {
                                    self.vi_symbols.insert(sym);
                                } else {
                                    if is_protected_js_binding_name(local) {
                                        self.rejected = true;
                                        return;
                                    }
                                    self.imported_assertion_symbols.insert(sym);
                                }
                            } else if is_allowed_trusted_assertion_export(&spec, &key_name) {
                                if key_name == "expect" {
                                    self.imported_expect_symbols.insert(sym);
                                    if local == "expect" {
                                        self.trusted_expect_symbols.insert(sym);
                                    }
                                }
                                self.imported_assertion_symbols.insert(sym);
                            } else {
                                self.rejected = true;
                                return;
                            }
                        } else {
                            self.rejected = true;
                            return;
                        }
                    }
                    if obj.rest.is_some() {
                        self.rejected = true;
                        return;
                    }
                }
                _ => {
                    self.rejected = true;
                    return;
                }
            }
            return;
        }

        // 2. Track candidate error locals (`const e = new TypeError(...)` / `const e = Error(...)`)
        if self.is_candidate {
            let is_error_init = match unwrapped {
                Expression::NewExpression(ne) => matches!(
                    unwrap_ts_and_parens(&ne.callee),
                    Expression::Identifier(id) if is_error_ctor_name(id.name.as_str())
                ),
                Expression::CallExpression(ce) => matches!(
                    unwrap_ts_and_parens(&ce.callee),
                    Expression::Identifier(id) if is_error_ctor_name(id.name.as_str())
                ),
                _ => false,
            };
            if is_error_init && let BindingPattern::BindingIdentifier(id) = &decl.id {
                self.error_local_symbols.insert(id.symbol_id());
            }
        }
    }

    fn match_trusted_require_init(
        &self,
        expr: &Expression<'a>,
    ) -> Option<(String, NodeId, Option<String>)> {
        match expr {
            Expression::CallExpression(call) => {
                let spec = self.trusted_require_spec(call)?;
                Some((spec, call.node_id(), None))
            }
            Expression::StaticMemberExpression(member) => {
                if let Expression::CallExpression(call) = unwrap_ts_and_parens(&member.object) {
                    let spec = self.trusted_require_spec(call)?;
                    let prop = member.property.name.as_str();
                    if prop == "strict" || prop == "expect" || prop == "assert" || prop == "chai" {
                        return Some((spec, call.node_id(), Some(prop.to_string())));
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn trusted_require_spec(&self, call: &CallExpression<'_>) -> Option<String> {
        let Expression::Identifier(callee) = unwrap_parens(&call.callee) else {
            return None;
        };
        if callee.name.as_str() != "require" || self.ref_symbol(callee).is_some() {
            return None;
        }
        if call.arguments.len() != 1 {
            return None;
        }
        let arg = call.arguments[0].as_expression()?;
        let (spec, escaped) = static_string_literal(arg, self.source)?;
        if escaped {
            return None;
        }
        if self.profile.is_trusted_assertion_module(&spec) {
            Some(spec)
        } else {
            None
        }
    }

    fn classify_local_dom_symbol(&mut self, sym_id: SymbolId) {
        let decl_node_id = self.scoping.symbol_declaration(sym_id);

        // Check if this symbol is ever reassigned (outside its declaration / `for` update).
        // Permit direct assignment of a proven-literal RHS (e.g. `window = 'world'` on a
        // Svelte 5 `$state('hello')` variable), while failing closed on any opaque reassignment.
        let mut has_non_literal_reassign = false;
        for reference in self.scoping.get_resolved_references(sym_id) {
            if reference.is_write() {
                let ref_node = reference.node_id();
                let is_for_update = self
                    .nodes
                    .ancestor_kinds(ref_node)
                    .any(|k| matches!(k, AstKind::UpdateExpression(_)));
                if is_for_update {
                    continue;
                }
                let is_direct_literal_assign = matches!(
                    self.nodes.parent_kind(ref_node),
                    AstKind::AssignmentExpression(assign)
                        if assign.operator == oxc_ast::ast::AssignmentOperator::Assign
                            && matches!(
                                &assign.left,
                                AssignmentTarget::AssignmentTargetIdentifier(lhs)
                                    if lhs.span == self.nodes.kind(ref_node).span()
                            )
                            && self.expr_has_proven_literal_provenance(&assign.right)
                );
                if !is_direct_literal_assign {
                    has_non_literal_reassign = true;
                    break;
                }
            }
        }
        if has_non_literal_reassign {
            self.rejected = true;
            return;
        }

        // Check declaration kind via ancestor walk from `decl_node_id`.
        let mut is_param = false;
        let mut is_for_in_of = false;
        let mut var_decl: Option<(&VariableDeclarator<'a>, VariableDeclarationKind)> = None;

        for anc in std::iter::once(self.nodes.get_node(decl_node_id))
            .chain(self.nodes.ancestors(decl_node_id))
        {
            match anc.kind() {
                AstKind::FormalParameter(_) => {
                    is_param = true;
                    break;
                }
                AstKind::ForOfStatement(_) | AstKind::ForInStatement(_) => {
                    is_for_in_of = true;
                    break;
                }
                AstKind::VariableDeclarator(vd) => {
                    // Check if this `VariableDeclarator` is the loop binding of `for (const window of ...)`
                    let is_loop_lhs = self.nodes.ancestor_kinds(anc.id()).take(3).any(|k| {
                        matches!(k, AstKind::ForOfStatement(_) | AstKind::ForInStatement(_))
                    });
                    if is_loop_lhs {
                        is_for_in_of = true;
                        break;
                    }
                    // Find VariableDeclaration kind
                    let kind = self
                        .nodes
                        .ancestor_kinds(anc.id())
                        .find_map(|k| match k {
                            AstKind::VariableDeclaration(d) => Some(d.kind),
                            _ => None,
                        })
                        .unwrap_or(VariableDeclarationKind::Var);
                    var_decl = Some((vd, kind));
                    break;
                }
                AstKind::Function(_) | AstKind::Class(_) | AstKind::ImportDeclaration(_) => {
                    // Function/class/import named `window`/`self`
                    self.tainted_dom_symbols.insert(sym_id);
                    return;
                }
                _ => {}
            }
        }

        if is_param {
            // Parameter default value (if any) will be audited normally; reject global/opaque defaults.
            self.tainted_dom_symbols.insert(sym_id);
            return;
        }

        if is_for_in_of {
            // Check if inside `for (const window of windows)` — safe iterable binding, still confined.
            self.tainted_dom_symbols.insert(sym_id);
            return;
        }

        if let Some((vd, kind)) = var_decl {
            let Some(init) = &vd.init else {
                self.rejected = true;
                return;
            };
            if matches!(
                kind,
                VariableDeclarationKind::Const | VariableDeclarationKind::Let
            ) {
                let has_non_literal_binding_default =
                    self.binding_pattern_has_non_literal_default_for_sym(&vd.id, sym_id);
                if !has_non_literal_binding_default && self.expr_has_proven_literal_provenance(init)
                {
                    self.safe_literal_dom_symbols.insert(sym_id);
                    return;
                }
                if self.is_sfc_prop_or_model_macro_init(init) {
                    self.tainted_dom_symbols.insert(sym_id);
                    return;
                }
            }
            // Non-literal initializer for `const window = ...` (e.g. `const window = x`,
            // `const window = getOpaque()`, `const window = document.defaultView`,
            // `const window = new Date()`): fail closed!
            self.rejected = true;
        }
    }

    fn binding_pattern_contains_sym(pat: &BindingPattern<'_>, sym_id: SymbolId) -> bool {
        match pat {
            BindingPattern::BindingIdentifier(id) => id.symbol_id.get() == Some(sym_id),
            BindingPattern::AssignmentPattern(ap) => {
                Self::binding_pattern_contains_sym(&ap.left, sym_id)
            }
            BindingPattern::ObjectPattern(obj) => {
                obj.properties
                    .iter()
                    .any(|p| Self::binding_pattern_contains_sym(&p.value, sym_id))
                    || obj
                        .rest
                        .as_ref()
                        .is_some_and(|r| Self::binding_pattern_contains_sym(&r.argument, sym_id))
            }
            BindingPattern::ArrayPattern(arr) => {
                arr.elements.iter().any(|e| {
                    e.as_binding_pattern()
                        .is_some_and(|el| Self::binding_pattern_contains_sym(el, sym_id))
                }) || arr
                    .rest
                    .as_ref()
                    .is_some_and(|r| Self::binding_pattern_contains_sym(&r.argument, sym_id))
            }
        }
    }

    fn binding_pattern_has_non_literal_default_for_sym(
        &self,
        pat: &BindingPattern<'_>,
        sym_id: SymbolId,
    ) -> bool {
        match pat {
            BindingPattern::BindingIdentifier(_) => false,
            BindingPattern::AssignmentPattern(ap) => {
                (Self::binding_pattern_contains_sym(&ap.left, sym_id)
                    && !self.expr_has_proven_literal_provenance(&ap.right))
                    || self.binding_pattern_has_non_literal_default_for_sym(&ap.left, sym_id)
            }
            BindingPattern::ObjectPattern(obj) => {
                obj.properties
                    .iter()
                    .any(|p| self.binding_pattern_has_non_literal_default_for_sym(&p.value, sym_id))
                    || obj.rest.as_ref().is_some_and(|r| {
                        self.binding_pattern_has_non_literal_default_for_sym(&r.argument, sym_id)
                    })
            }
            BindingPattern::ArrayPattern(arr) => {
                arr.elements.iter().any(|e| {
                    e.as_binding_pattern().is_some_and(|el| {
                        self.binding_pattern_has_non_literal_default_for_sym(el, sym_id)
                    })
                }) || arr.rest.as_ref().is_some_and(|r| {
                    self.binding_pattern_has_non_literal_default_for_sym(&r.argument, sym_id)
                })
            }
        }
    }

    fn collect_context_expect_symbols(&mut self) {
        // 1. Seed with trusted Vitest registrar imports and discover custom test runners created
        //    via `const myTest = test.extend(...)` / `it.extend(...)`, plus local aliases of
        //    parameterized builders (`const cases = test.each([...])`, `const rows = test.for([...])`)
        //    and lifecycle / failure hooks (`const f = onTestFailed`, `const { onTestFailed: f } = v`).
        let mut runner_symbols: HashMap<SymbolId, TestRegistrarKind> = self
            .trusted_test_registrar_symbols
            .iter()
            .map(|&s| (s, TestRegistrarKind::DirectContextParam0))
            .collect();
        loop {
            let mut changed = false;
            for node in self.nodes.iter() {
                match node.kind() {
                    AstKind::VariableDeclarator(vd) => {
                        let Some(init) = &vd.init else {
                            continue;
                        };
                        if let BindingPattern::BindingIdentifier(id) = &vd.id
                            && let Some(sym) = id.symbol_id.get()
                        {
                            let reg = self.callee_test_registrar_kind(init, &runner_symbols);
                            if let Some((reg_kind, is_lc)) = reg {
                                changed |= insert_runner_symbol(&mut runner_symbols, sym, reg_kind);
                                if is_lc {
                                    changed |= self.trusted_lifecycle_symbols.insert(sym);
                                }
                            } else if let Some(ext_kind) =
                                self.expr_test_runner_extension_kind(init, &runner_symbols)
                            {
                                changed |= insert_runner_symbol(&mut runner_symbols, sym, ext_kind);
                            }
                            if self.expr_is_failure_hook_ref(init) {
                                changed |= self.trusted_failure_hook_symbols.insert(sym);
                                changed |= self.trusted_lifecycle_symbols.insert(sym);
                                changed |= insert_runner_symbol(
                                    &mut runner_symbols,
                                    sym,
                                    TestRegistrarKind::DirectContextParam0,
                                );
                            }
                        } else if let BindingPattern::ObjectPattern(obj) = &vd.id
                            && let Expression::Identifier(ns_id) = unwrap_ts_and_parens(init)
                            && self
                                .ref_symbol(ns_id)
                                .is_some_and(|s| self.vitest_namespace_symbols.contains(&s))
                        {
                            for prop in &obj.properties {
                                if let Some(key) = static_property_key_name(&prop.key, self.source)
                                    && let BindingPattern::BindingIdentifier(bid) = &prop.value
                                    && let Some(sym) = bid.symbol_id.get()
                                {
                                    if is_vitest_test_registrar_name(&key) {
                                        changed |= insert_runner_symbol(
                                            &mut runner_symbols,
                                            sym,
                                            TestRegistrarKind::DirectContextParam0,
                                        );
                                    }
                                    if self.profile.lifecycle_hook_names().contains(&key.as_str()) {
                                        changed |= self.trusted_lifecycle_symbols.insert(sym);
                                    }
                                    if matches!(key.as_str(), "onTestFailed" | "onTestFinished") {
                                        changed |= self.trusted_failure_hook_symbols.insert(sym);
                                    }
                                }
                            }
                        }
                    }
                    AstKind::AssignmentExpression(assign) => {
                        if let AssignmentTarget::AssignmentTargetIdentifier(lhs_id) = &assign.left
                            && let Some(sym) = self.ref_symbol(lhs_id)
                        {
                            let reg =
                                self.callee_test_registrar_kind(&assign.right, &runner_symbols);
                            if let Some((reg_kind, is_lc)) = reg {
                                changed |= insert_runner_symbol(&mut runner_symbols, sym, reg_kind);
                                if is_lc {
                                    changed |= self.trusted_lifecycle_symbols.insert(sym);
                                }
                            } else if let Some(ext_kind) =
                                self.expr_test_runner_extension_kind(&assign.right, &runner_symbols)
                            {
                                changed |= insert_runner_symbol(&mut runner_symbols, sym, ext_kind);
                            }
                            if self.expr_is_failure_hook_ref(&assign.right) {
                                changed |= self.trusted_failure_hook_symbols.insert(sym);
                                changed |= self.trusted_lifecycle_symbols.insert(sym);
                                changed |= insert_runner_symbol(
                                    &mut runner_symbols,
                                    sym,
                                    TestRegistrarKind::DirectContextParam0,
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
            if !changed {
                break;
            }
        }
        self.runner_symbols = runner_symbols.clone();

        // 2. Collect Vitest `TestContext` callback parameters from `test`/`it`/lifecycle calls
        //    (inline arrow/function callbacks, local named functions, AND wrapper/factory calls
        //    such as `test('x', wrap(ctx => ...))` or `test('x', makeCb())`).
        //    Distinguish `test('...', (ctx) => ...)` (param 0), `test.for([...])('...', (row, ctx) => ...)`
        //    (param 1), and `test.each([...])('...', (row) => ...)` (table values only — no context param).
        let mut callback_fn_syms: HashSet<(SymbolId, usize)> = HashSet::new();
        let mut factory_call_syms: HashSet<(SymbolId, usize)> = HashSet::new();
        for node in self.nodes.iter() {
            let AstKind::CallExpression(call) = node.kind() else {
                continue;
            };
            let Some((reg_kind, is_lifecycle_hook)) =
                self.callee_test_registrar_kind(&call.callee, &runner_symbols)
            else {
                continue;
            };
            let Some(ctx_param_idx) = (match reg_kind {
                TestRegistrarKind::DirectContextParam0 => Some(0usize),
                TestRegistrarKind::ForContextParam1 => Some(1usize),
                TestRegistrarKind::EachTableOnly => None,
            }) else {
                continue;
            };
            let Some(cb_arg) = self.select_test_registrar_callback_arg(call, is_lifecycle_hook)
            else {
                continue;
            };
            if Self::is_obviously_non_callback_arg(cb_arg) {
                continue;
            }
            let resolved = self.register_callback_expr_for_context(
                cb_arg,
                ctx_param_idx,
                &mut callback_fn_syms,
                &mut factory_call_syms,
                0,
            );
            if self.is_candidate && !resolved {
                self.rejected = true;
                return;
            }
        }

        // Fixed-point resolution over named callback symbols and local factory/wrapper callees.
        let mut processed_cb_syms: HashSet<(SymbolId, usize)> = HashSet::new();
        let mut processed_factory_syms: HashSet<(SymbolId, usize)> = HashSet::new();
        for _ in 0..8 {
            let pending_cbs: Vec<(SymbolId, usize)> = callback_fn_syms
                .iter()
                .filter(|pair| !processed_cb_syms.contains(*pair))
                .copied()
                .collect();
            let pending_factories: Vec<(SymbolId, usize)> = factory_call_syms
                .iter()
                .filter(|pair| !processed_factory_syms.contains(*pair))
                .copied()
                .collect();
            if pending_cbs.is_empty() && pending_factories.is_empty() {
                break;
            }
            for (sym, ctx_idx) in pending_cbs {
                processed_cb_syms.insert((sym, ctx_idx));
                let resolved = self.resolve_named_callback_symbol(
                    sym,
                    ctx_idx,
                    &mut callback_fn_syms,
                    &mut factory_call_syms,
                );
                if self.is_candidate && !resolved {
                    self.rejected = true;
                    return;
                }
            }
            for (sym, ctx_idx) in pending_factories {
                processed_factory_syms.insert((sym, ctx_idx));
                let resolved = self.resolve_factory_callback_symbol(
                    sym,
                    ctx_idx,
                    &mut callback_fn_syms,
                    &mut factory_call_syms,
                );
                if self.is_candidate && !resolved {
                    self.rejected = true;
                    return;
                }
            }
        }

        // 3. Collect `{ expect: alias }` / `{ ['expect']: alias }` destructured bindings when
        //    the destructured source may carry a real assertion/context object (e.g. `function h({ expect: e })`,
        //    `const { expect: e } = ctx`, `const { expect: e } = { expect }`), while preserving
        //    ordinary local fixture objects like `const fixture = { expect: [1] }; const { expect: expected } = fixture;`.
        for (nid, node) in self.nodes.iter_enumerated() {
            if let AstKind::BindingProperty(bp) = node.kind()
                && self.binding_property_static_key(bp).as_deref() == Some("expect")
                && self.binding_property_expect_source_may_be_real_assertion(nid, &runner_symbols)
            {
                collect_binding_symbols(&bp.value, &mut |sym, _| {
                    self.expect_alias_symbols.insert(sym);
                });
            }
        }

        // 4. Fixed-point propagation across `const`/`let`/assignments/member stores/containers
        //    for `test_context_symbols`, `test_context_container_symbols`, and `expect_alias_symbols`
        //    (e.g. `const c = ctx; holder.ctx = ctx; const { ctx: c2 } = holder;`).
        for _ in 0..8 {
            let mut changed = false;
            for node in self.nodes.iter() {
                match node.kind() {
                    AstKind::VariableDeclarator(vd) => {
                        let Some(init) = &vd.init else {
                            continue;
                        };
                        if self.expr_is_test_context(init) {
                            changed |= self.propagate_test_context_pattern(&vd.id);
                        } else if self.expr_carries_test_context(init, 0) {
                            match &vd.id {
                                BindingPattern::BindingIdentifier(id) => {
                                    if let Some(sym) = id.symbol_id.get() {
                                        changed |= self.test_context_container_symbols.insert(sym);
                                    }
                                }
                                _ => {
                                    collect_binding_symbols(&vd.id, &mut |sym, _| {
                                        changed |= self.test_context_symbols.insert(sym);
                                    });
                                }
                            }
                        } else if self.expr_is_expect_like(init) {
                            collect_binding_symbols(&vd.id, &mut |sym, _| {
                                if self.expect_alias_symbols.insert(sym) {
                                    changed = true;
                                }
                            });
                        }
                    }
                    AstKind::AssignmentExpression(assign) => match &assign.left {
                        AssignmentTarget::AssignmentTargetIdentifier(lhs_id) => {
                            if let Some(sym) = self.ref_symbol(lhs_id) {
                                if self.expr_is_test_context(&assign.right) {
                                    changed |= self.test_context_symbols.insert(sym);
                                } else if self.expr_carries_test_context(&assign.right, 0) {
                                    changed |= self.test_context_container_symbols.insert(sym);
                                } else if self.expr_is_expect_like(&assign.right) {
                                    changed |= self.expect_alias_symbols.insert(sym);
                                }
                            }
                        }
                        AssignmentTarget::StaticMemberExpression(m) => {
                            if self.expr_carries_test_context(&assign.right, 0)
                                && let Some(root_sym) = self.expr_root_ident_symbol(&m.object)
                            {
                                changed |= self.test_context_container_symbols.insert(root_sym);
                            }
                        }
                        AssignmentTarget::ComputedMemberExpression(m) => {
                            if self.expr_carries_test_context(&assign.right, 0)
                                && let Some(root_sym) = self.expr_root_ident_symbol(&m.object)
                            {
                                changed |= self.test_context_container_symbols.insert(root_sym);
                            }
                        }
                        _ => {}
                    },
                    AstKind::CallExpression(call) => {
                        // Propagate `test_context_symbols` into container mutator calls
                        // (`arr.push(ctx)`, `map.set('k', ctx)`) and local helper parameters
                        // (`afterEach(ctx => walk(ctx))`) so laundering cannot evade checks.
                        if let Expression::StaticMemberExpression(m) =
                            unwrap_ts_and_parens(&call.callee)
                            && call.arguments.iter().any(|arg| {
                                arg.as_expression()
                                    .is_some_and(|e| self.expr_carries_test_context(e, 0))
                            })
                            && let Some(root_sym) = self.expr_root_ident_symbol(&m.object)
                        {
                            changed |= self.test_context_container_symbols.insert(root_sym);
                        }
                        if let Expression::Identifier(callee_id) =
                            unwrap_ts_and_parens(&call.callee)
                            && let Some(callee_sym) = self.ref_symbol(callee_id)
                        {
                            let decl_node = self.scoping.symbol_declaration(callee_sym);
                            let params_opt: Option<&[FormalParameter<'_>]> =
                                match self.nodes.kind(decl_node) {
                                    AstKind::Function(f) => Some(&f.params.items),
                                    AstKind::VariableDeclarator(vd) => vd.init.as_ref().and_then(
                                        |init| match unwrap_ts_and_parens(init) {
                                            Expression::ArrowFunctionExpression(a) => {
                                                Some(a.params.items.as_slice())
                                            }
                                            Expression::FunctionExpression(f) => {
                                                Some(f.params.items.as_slice())
                                            }
                                            _ => None,
                                        },
                                    ),
                                    _ => None,
                                };
                            if let Some(params) = params_opt {
                                for (idx, arg) in call.arguments.iter().enumerate() {
                                    let Some(arg_expr) = arg.as_expression() else {
                                        continue;
                                    };
                                    if let Some(param) = params.get(idx) {
                                        if self.expr_is_test_context(arg_expr) {
                                            changed |=
                                                self.propagate_test_context_pattern(&param.pattern);
                                        } else if self.expr_carries_test_context(arg_expr, 0) {
                                            collect_binding_symbols(
                                                &param.pattern,
                                                &mut |sym, _| {
                                                    changed |= self
                                                        .test_context_container_symbols
                                                        .insert(sym);
                                                },
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    AstKind::TaggedTemplateExpression(tt) => {
                        // Propagate `test_context_symbols` across tagged-template substitutions
                        // (e.g. `` stash`${ctx}` ``) into tag parameters (param 0 is the strings array,
                        // substitutions start at param 1) or rest parameters.
                        if let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&tt.tag)
                            && tt
                                .quasi
                                .expressions
                                .iter()
                                .any(|e| self.expr_carries_test_context(e, 0))
                            && let Some(root_sym) = self.expr_root_ident_symbol(&m.object)
                        {
                            changed |= self.test_context_container_symbols.insert(root_sym);
                        }
                        if let Expression::Identifier(tag_id) = unwrap_ts_and_parens(&tt.tag)
                            && let Some(tag_sym) = self.ref_symbol(tag_id)
                        {
                            let decl_node = self.scoping.symbol_declaration(tag_sym);
                            let fp_opt: Option<&oxc_ast::ast::FormalParameters<'_>> =
                                match self.nodes.kind(decl_node) {
                                    AstKind::Function(f) => Some(f.params.as_ref()),
                                    AstKind::VariableDeclarator(vd) => vd.init.as_ref().and_then(
                                        |init| match unwrap_ts_and_parens(init) {
                                            Expression::ArrowFunctionExpression(a) => {
                                                Some(a.params.as_ref())
                                            }
                                            Expression::FunctionExpression(f) => {
                                                Some(f.params.as_ref())
                                            }
                                            _ => None,
                                        },
                                    ),
                                    _ => None,
                                };
                            if let Some(fp) = fp_opt {
                                for (idx, sub) in tt.quasi.expressions.iter().enumerate() {
                                    let param_idx = idx + 1;
                                    if let Some(param) = fp.items.get(param_idx) {
                                        if self.expr_is_test_context(sub) {
                                            changed |=
                                                self.propagate_test_context_pattern(&param.pattern);
                                        } else if self.expr_carries_test_context(sub, 0) {
                                            collect_binding_symbols(
                                                &param.pattern,
                                                &mut |sym, _| {
                                                    changed |= self
                                                        .test_context_container_symbols
                                                        .insert(sym);
                                                },
                                            );
                                        }
                                    } else if let Some(rest) = &fp.rest
                                        && self.expr_carries_test_context(sub, 0)
                                    {
                                        collect_binding_symbols(
                                            &rest.rest.argument,
                                            &mut |sym, _| {
                                                changed |=
                                                    self.test_context_container_symbols.insert(sym);
                                            },
                                        );
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            if !changed {
                break;
            }
        }
    }

    fn callee_test_registrar_kind(
        &self,
        callee: &Expression<'_>,
        runner_symbols: &HashMap<SymbolId, TestRegistrarKind>,
    ) -> Option<(TestRegistrarKind, bool)> {
        let mut cur = unwrap_ts_and_parens(callee);
        let mut saw_each = false;
        let mut saw_for = false;
        let mut saw_non_registration = false;
        let mut required_curried_calls = 0usize;
        let mut curried_calls = 0usize;
        for _ in 0..8 {
            match cur {
                Expression::Identifier(id) => {
                    let resolved = self.ref_symbol(id);
                    let base_kind = match resolved {
                        Some(sym) => *runner_symbols.get(&sym)?,
                        None => {
                            if !is_vitest_test_registrar_name(id.name.as_str()) {
                                return None;
                            }
                            TestRegistrarKind::DirectContextParam0
                        }
                    };
                    if saw_non_registration || curried_calls < required_curried_calls {
                        return None;
                    }
                    let is_lifecycle = resolved
                        .is_some_and(|s| self.trusted_lifecycle_symbols.contains(&s))
                        || self
                            .profile
                            .lifecycle_hook_names()
                            .contains(&id.name.as_str());
                    let kind = if saw_each {
                        TestRegistrarKind::EachTableOnly
                    } else if saw_for {
                        TestRegistrarKind::ForContextParam1
                    } else {
                        base_kind
                    };
                    return Some((kind, is_lifecycle));
                }
                Expression::StaticMemberExpression(m) => {
                    let prop = m.property.name.as_str();
                    if let Expression::Identifier(ns_id) = unwrap_ts_and_parens(&m.object)
                        && self
                            .ref_symbol(ns_id)
                            .is_some_and(|s| self.vitest_namespace_symbols.contains(&s))
                        && is_vitest_test_registrar_name(prop)
                    {
                        if saw_non_registration || curried_calls < required_curried_calls {
                            return None;
                        }
                        let is_lifecycle = self.profile.lifecycle_hook_names().contains(&prop);
                        let kind = if saw_each {
                            TestRegistrarKind::EachTableOnly
                        } else if saw_for {
                            TestRegistrarKind::ForContextParam1
                        } else {
                            TestRegistrarKind::DirectContextParam0
                        };
                        return Some((kind, is_lifecycle));
                    }
                    match prop {
                        "each" => saw_each = true,
                        "for" => {
                            saw_for = true;
                            required_curried_calls += 1;
                        }
                        "skipIf" | "runIf" => {
                            required_curried_calls += 1;
                        }
                        "extend" | "scoped" => saw_non_registration = true,
                        _ => {}
                    }
                    cur = unwrap_ts_and_parens(&m.object);
                }
                Expression::CallExpression(inner) => {
                    // Handles curried builders such as `test.skipIf(cond)('name', fn)`,
                    // `test.runIf(cond)('name', fn)`, `test.each([...])('name', fn)`,
                    // and `test.for([...])('name', (row, ctx) => ...)`.
                    curried_calls += 1;
                    cur = unwrap_ts_and_parens(&inner.callee);
                }
                _ => return None,
            }
        }
        None
    }

    fn expr_test_runner_extension_kind(
        &self,
        expr: &Expression<'_>,
        runner_symbols: &HashMap<SymbolId, TestRegistrarKind>,
    ) -> Option<TestRegistrarKind> {
        let Expression::CallExpression(call) = unwrap_ts_and_parens(expr) else {
            return None;
        };
        let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&call.callee) else {
            return None;
        };
        if !matches!(m.property.name.as_str(), "extend" | "skipIf" | "runIf") {
            return None;
        }
        self.callee_test_registrar_kind(&m.object, runner_symbols)
            .map(|(k, _)| k)
    }

    fn select_test_registrar_callback_arg<'b>(
        &self,
        call: &'b CallExpression<'b>,
        is_lifecycle_hook: bool,
    ) -> Option<&'b Expression<'b>> {
        if is_lifecycle_hook {
            return call.arguments.first().and_then(|a| a.as_expression());
        }
        match call.arguments.len() {
            0 | 1 => None,
            2 => call.arguments[1].as_expression(),
            _ => {
                let arg1 = call.arguments[1].as_expression();
                let arg2 = call.arguments[2].as_expression();
                // Distinguish `test(name, options, body)` from `test(name, body, timeout)` using
                // both direct syntax and resolved local declarations (e.g. `const timeout = 1000;
                // function check() {} test('case', check, timeout)`).
                if let Some(a2) = arg2
                    && self.expr_resolves_to_callable(a2)
                {
                    return Some(a2);
                }
                if let Some(a1) = arg1
                    && self.expr_resolves_to_callable(a1)
                {
                    return Some(a1);
                }
                if let Some(a2) = arg2
                    && self.expr_resolves_to_numeric_timeout(a2)
                {
                    return arg1;
                }
                if let Some(a1) = arg1
                    && self.expr_resolves_to_options_object(a1)
                {
                    return arg2;
                }
                arg2.or(arg1)
            }
        }
    }

    fn expr_resolves_to_callable(&self, expr: &'a Expression<'a>) -> bool {
        self.expr_resolves_to_callable_inner(expr, 0)
    }

    fn expr_resolves_to_callable_inner(&self, expr: &'a Expression<'a>, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => true,
            Expression::ConditionalExpression(c) => {
                self.expr_resolves_to_callable_inner(&c.consequent, depth + 1)
                    || self.expr_resolves_to_callable_inner(&c.alternate, depth + 1)
            }
            Expression::LogicalExpression(l) => {
                self.expr_resolves_to_callable_inner(&l.left, depth + 1)
                    || self.expr_resolves_to_callable_inner(&l.right, depth + 1)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .is_some_and(|e| self.expr_resolves_to_callable_inner(e, depth + 1)),
            Expression::CallExpression(call) => {
                if let Some(target) = Self::callee_bind_target(&call.callee, self.source) {
                    return self.expr_resolves_to_callable_inner(target, depth + 1);
                }
                if let Some(forwarded) = self.wrapper_forwarded_param_indices(&call.callee)
                    && forwarded.into_iter().any(|idx| {
                        call.arguments
                            .get(idx)
                            .and_then(|a| a.as_expression())
                            .is_some_and(|arg| self.expr_resolves_to_callable_inner(arg, depth + 1))
                    })
                {
                    return true;
                }
                self.callee_expr_returns_callable(&call.callee, depth + 1)
            }
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => {
                self.resolve_unmutated_class_static_method(expr).is_some()
                    || self
                        .resolve_local_member_init(expr, 0)
                        .is_some_and(|val| self.expr_resolves_to_callable_inner(val, depth + 1))
            }
            Expression::Identifier(id) => self.ref_symbol(id).is_some_and(|sym| {
                let decl = self.scoping.symbol_declaration(sym);
                match self.nodes.kind(decl) {
                    AstKind::Function(_) => true,
                    AstKind::VariableDeclarator(vd) => vd.init.as_ref().is_some_and(|init| {
                        self.resolve_binding_init_method(&vd.id, init, sym)
                            .is_some()
                            || self
                                .resolve_binding_init_expr(&vd.id, init, sym)
                                .is_some_and(|e| self.expr_resolves_to_callable_inner(e, depth + 1))
                    }),
                    _ => false,
                }
            }),
            _ => false,
        }
    }

    fn callee_expr_returns_callable(&self, callee: &'a Expression<'a>, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        match unwrap_ts_and_parens(callee) {
            Expression::FunctionExpression(f) => f
                .body
                .as_deref()
                .is_some_and(|b| self.fn_body_returns_callable(b, depth + 1)),
            Expression::ArrowFunctionExpression(a) => match &a.body {
                oxc_ast::ast::ArrowFunctionBody::FunctionBody(b) => {
                    self.fn_body_returns_callable(b, depth + 1)
                }
                _ => a
                    .body
                    .as_expression()
                    .is_some_and(|e| self.expr_resolves_to_callable_inner(e, depth + 1)),
            },
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => {
                if let Some(f) = self.resolve_unmutated_class_static_method(callee) {
                    return f
                        .body
                        .as_deref()
                        .is_some_and(|b| self.fn_body_returns_callable(b, depth + 1));
                }
                self.resolve_local_member_init(callee, 0)
                    .is_some_and(|val| self.callee_expr_returns_callable(val, depth + 1))
            }
            Expression::Identifier(id) => self.ref_symbol(id).is_some_and(|sym| {
                let decl = self.scoping.symbol_declaration(sym);
                match self.nodes.kind(decl) {
                    AstKind::Function(f) => f
                        .body
                        .as_deref()
                        .is_some_and(|b| self.fn_body_returns_callable(b, depth + 1)),
                    AstKind::VariableDeclarator(vd) => vd.init.as_ref().is_some_and(|init| {
                        if let Some(f) = self.resolve_binding_init_method(&vd.id, init, sym) {
                            return f
                                .body
                                .as_deref()
                                .is_some_and(|b| self.fn_body_returns_callable(b, depth + 1));
                        }
                        self.resolve_binding_init_expr(&vd.id, init, sym)
                            .is_some_and(|e| self.callee_expr_returns_callable(e, depth + 1))
                    }),
                    _ => false,
                }
            }),
            _ => false,
        }
    }

    fn fn_body_returns_callable(
        &self,
        body: &'a oxc_ast::ast::FunctionBody<'a>,
        depth: usize,
    ) -> bool {
        if depth > 8 {
            return false;
        }
        body.statements
            .iter()
            .any(|stmt| self.stmt_returns_callable(stmt, depth + 1))
    }

    fn stmt_returns_callable(&self, stmt: &'a Statement<'a>, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        match stmt {
            Statement::ReturnStatement(ret) => ret
                .argument
                .as_ref()
                .is_some_and(|arg| self.expr_resolves_to_callable_inner(arg, depth + 1)),
            Statement::BlockStatement(b) => b
                .body
                .iter()
                .any(|s| self.stmt_returns_callable(s, depth + 1)),
            Statement::IfStatement(i) => {
                self.stmt_returns_callable(&i.consequent, depth + 1)
                    || i.alternate
                        .as_ref()
                        .is_some_and(|alt| self.stmt_returns_callable(alt, depth + 1))
            }
            Statement::SwitchStatement(sw) => sw.cases.iter().any(|c| {
                c.consequent
                    .iter()
                    .any(|s| self.stmt_returns_callable(s, depth + 1))
            }),
            Statement::TryStatement(t) => {
                t.block
                    .body
                    .iter()
                    .any(|s| self.stmt_returns_callable(s, depth + 1))
                    || t.handler.as_ref().is_some_and(|h| {
                        h.body
                            .body
                            .iter()
                            .any(|s| self.stmt_returns_callable(s, depth + 1))
                    })
                    || t.finalizer.as_ref().is_some_and(|f| {
                        f.body
                            .iter()
                            .any(|s| self.stmt_returns_callable(s, depth + 1))
                    })
            }
            Statement::ForStatement(f) => self.stmt_returns_callable(&f.body, depth + 1),
            Statement::ForInStatement(f) => self.stmt_returns_callable(&f.body, depth + 1),
            Statement::ForOfStatement(f) => self.stmt_returns_callable(&f.body, depth + 1),
            Statement::WhileStatement(w) => self.stmt_returns_callable(&w.body, depth + 1),
            Statement::DoWhileStatement(d) => self.stmt_returns_callable(&d.body, depth + 1),
            Statement::LabeledStatement(l) => self.stmt_returns_callable(&l.body, depth + 1),
            _ => false,
        }
    }

    fn callee_bind_target<'b>(
        callee: &'b Expression<'b>,
        source: &str,
    ) -> Option<&'b Expression<'b>> {
        match unwrap_ts_and_parens(callee) {
            Expression::StaticMemberExpression(m) if m.property.name.as_str() == "bind" => {
                Some(&m.object)
            }
            Expression::ComputedMemberExpression(m)
                if static_string_literal(&m.expression, source)
                    .is_some_and(|(k, _)| k == "bind") =>
            {
                Some(&m.object)
            }
            _ => None,
        }
    }

    fn bind_target_has_unmutated_bind(&self, target: &Expression<'_>) -> bool {
        let target_sym = match unwrap_ts_and_parens(target) {
            Expression::Identifier(id) => self.ref_symbol(id),
            _ => None,
        };
        let Some(sym) = target_sym else {
            return true;
        };
        if self
            .scoping
            .get_resolved_references(sym)
            .any(|r| r.is_write())
        {
            return false;
        }
        // Build the transitive alias set for `sym` (e.g. `const alias = check;` or `const f = check;`)
        // so unrelated `.bind` assignments on other objects (like `options.bind = 'value'`) do not
        // reject `check.bind(null)`, while `check.bind = ...` and `alias.bind = ...` are rejected.
        let mut alias_syms: HashSet<SymbolId> = HashSet::new();
        alias_syms.insert(sym);
        for _ in 0..8 {
            let mut changed = false;
            for node in self.nodes.iter() {
                match node.kind() {
                    AstKind::VariableDeclarator(vd) => {
                        let Some(init) = &vd.init else {
                            continue;
                        };
                        let BindingPattern::BindingIdentifier(lhs_id) = &vd.id else {
                            continue;
                        };
                        let Some(lhs_sym) = lhs_id.symbol_id.get() else {
                            continue;
                        };
                        if let Expression::Identifier(rhs_id) = unwrap_ts_and_parens(init)
                            && let Some(rhs_sym) = self.ref_symbol(rhs_id)
                        {
                            if alias_syms.contains(&rhs_sym) {
                                changed |= alias_syms.insert(lhs_sym);
                            } else if alias_syms.contains(&lhs_sym) {
                                changed |= alias_syms.insert(rhs_sym);
                            }
                        }
                    }
                    AstKind::AssignmentExpression(assign) => {
                        if let AssignmentTarget::AssignmentTargetIdentifier(lhs_id) = &assign.left
                            && let Some(lhs_sym) = self.ref_symbol(lhs_id)
                            && let Expression::Identifier(rhs_id) =
                                unwrap_ts_and_parens(&assign.right)
                            && let Some(rhs_sym) = self.ref_symbol(rhs_id)
                        {
                            if alias_syms.contains(&rhs_sym) {
                                changed |= alias_syms.insert(lhs_sym);
                            } else if alias_syms.contains(&lhs_sym) {
                                changed |= alias_syms.insert(rhs_sym);
                            }
                        }
                    }
                    _ => {}
                }
            }
            if !changed {
                break;
            }
        }
        // Detect whether any alias of `sym` escapes into a container/helper (e.g. `const box = { fn: check }`),
        // in which case a non-identifier `.bind` assignment like `box.fn.bind = evil` must fail closed.
        let mut escaped_to_container = false;
        for &a_sym in &alias_syms {
            for reference in self.scoping.get_resolved_references(a_sym) {
                let ref_node_id = reference.node_id();
                let parent_id = self.nodes.parent_id(ref_node_id);
                let is_safe_use = match self.nodes.kind(parent_id) {
                    AstKind::StaticMemberExpression(m) => m.property.name.as_str() == "bind",
                    AstKind::ComputedMemberExpression(m) => {
                        static_string_literal(&m.expression, self.source)
                            .is_some_and(|(k, _)| k == "bind")
                    }
                    AstKind::CallExpression(call) => {
                        matches!(
                            unwrap_ts_and_parens(&call.callee),
                            Expression::Identifier(cid) if self.ref_symbol(cid) == Some(a_sym)
                        )
                    }
                    AstKind::VariableDeclarator(vd) => {
                        matches!(
                            &vd.id,
                            BindingPattern::BindingIdentifier(bid)
                                if bid.symbol_id.get().is_some_and(|s| alias_syms.contains(&s))
                        )
                    }
                    _ => false,
                };
                if !is_safe_use {
                    escaped_to_container = true;
                    break;
                }
            }
            if escaped_to_container {
                break;
            }
        }

        for node in self.nodes.iter() {
            match node.kind() {
                AstKind::AssignmentExpression(assign) => {
                    if self.assignment_target_mutates_bind(
                        &assign.left,
                        &alias_syms,
                        escaped_to_container,
                    ) {
                        return false;
                    }
                }
                AstKind::ForInStatement(fi) => {
                    if let Some(at) = fi.left.as_assignment_target()
                        && self.assignment_target_mutates_bind(
                            at,
                            &alias_syms,
                            escaped_to_container,
                        )
                    {
                        return false;
                    }
                }
                AstKind::ForOfStatement(fo) => {
                    if let Some(at) = fo.left.as_assignment_target()
                        && self.assignment_target_mutates_bind(
                            at,
                            &alias_syms,
                            escaped_to_container,
                        )
                    {
                        return false;
                    }
                }
                AstKind::CallExpression(call) => {
                    if let Expression::StaticMemberExpression(m) =
                        unwrap_ts_and_parens(&call.callee)
                        && m.property.name.as_str() == "assign"
                        && call
                            .arguments
                            .first()
                            .and_then(|a| a.as_expression())
                            .is_some_and(|arg0| {
                                self.receiver_may_alias_bind_target(
                                    arg0,
                                    &alias_syms,
                                    escaped_to_container,
                                )
                            })
                    {
                        return false;
                    }
                }
                _ => {}
            }
        }
        true
    }

    fn receiver_may_alias_bind_target(
        &self,
        receiver: &Expression<'_>,
        alias_syms: &HashSet<SymbolId>,
        escaped_to_container: bool,
    ) -> bool {
        match unwrap_ts_and_parens(receiver) {
            Expression::Identifier(id) => {
                self.ref_symbol(id).is_some_and(|s| alias_syms.contains(&s))
            }
            Expression::ConditionalExpression(c) => {
                self.receiver_may_alias_bind_target(&c.consequent, alias_syms, escaped_to_container)
                    || self.receiver_may_alias_bind_target(
                        &c.alternate,
                        alias_syms,
                        escaped_to_container,
                    )
            }
            Expression::LogicalExpression(l) => {
                self.receiver_may_alias_bind_target(&l.left, alias_syms, escaped_to_container)
                    || self.receiver_may_alias_bind_target(
                        &l.right,
                        alias_syms,
                        escaped_to_container,
                    )
            }
            Expression::SequenceExpression(s) => s.expressions.last().is_some_and(|last| {
                self.receiver_may_alias_bind_target(last, alias_syms, escaped_to_container)
            }),
            _ => escaped_to_container,
        }
    }

    fn expr_target_mutates_bind(
        &self,
        expr: &Expression<'_>,
        alias_syms: &HashSet<SymbolId>,
        escaped_to_container: bool,
    ) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::StaticMemberExpression(m) => {
                m.property.name.as_str() == "bind"
                    && self.receiver_may_alias_bind_target(
                        &m.object,
                        alias_syms,
                        escaped_to_container,
                    )
            }
            Expression::ComputedMemberExpression(m) => {
                let receiver_matches = self.receiver_may_alias_bind_target(
                    &m.object,
                    alias_syms,
                    escaped_to_container,
                );
                if !receiver_matches {
                    return false;
                }
                if let Some((k, _)) = static_string_literal(&m.expression, self.source) {
                    return k == "bind";
                }
                true
            }
            _ => false,
        }
    }

    fn assignment_target_mutates_bind(
        &self,
        target: &AssignmentTarget<'_>,
        alias_syms: &HashSet<SymbolId>,
        escaped_to_container: bool,
    ) -> bool {
        match target {
            AssignmentTarget::StaticMemberExpression(m) => {
                m.property.name.as_str() == "bind"
                    && self.receiver_may_alias_bind_target(
                        &m.object,
                        alias_syms,
                        escaped_to_container,
                    )
            }
            AssignmentTarget::ComputedMemberExpression(m) => {
                let receiver_matches = self.receiver_may_alias_bind_target(
                    &m.object,
                    alias_syms,
                    escaped_to_container,
                );
                if !receiver_matches {
                    return false;
                }
                if let Some((k, _)) = static_string_literal(&m.expression, self.source) {
                    return k == "bind";
                }
                true
            }
            AssignmentTarget::TSAsExpression(ts) => {
                self.expr_target_mutates_bind(&ts.expression, alias_syms, escaped_to_container)
            }
            AssignmentTarget::TSSatisfiesExpression(ts) => {
                self.expr_target_mutates_bind(&ts.expression, alias_syms, escaped_to_container)
            }
            AssignmentTarget::TSNonNullExpression(ts) => {
                self.expr_target_mutates_bind(&ts.expression, alias_syms, escaped_to_container)
            }
            AssignmentTarget::TSTypeAssertion(ts) => {
                self.expr_target_mutates_bind(&ts.expression, alias_syms, escaped_to_container)
            }
            AssignmentTarget::ArrayAssignmentTarget(arr) => {
                arr.elements
                    .iter()
                    .filter_map(|e| e.as_assignment_target_maybe_default())
                    .any(|el| {
                        let inner = match el {
                            oxc_ast::ast::AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(
                                d,
                            ) => Some(&d.binding),
                            other => other.as_assignment_target(),
                        };
                        inner.is_some_and(|at| {
                            self.assignment_target_mutates_bind(
                                at,
                                alias_syms,
                                escaped_to_container,
                            )
                        })
                    })
                    || arr.rest.as_ref().is_some_and(|r| {
                        self.assignment_target_mutates_bind(
                            &r.target,
                            alias_syms,
                            escaped_to_container,
                        )
                    })
            }
            AssignmentTarget::ObjectAssignmentTarget(obj) => {
                obj.properties.iter().any(|prop| match prop {
                    oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyProperty(p) => {
                        let inner = match &p.binding {
                            oxc_ast::ast::AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(
                                d,
                            ) => Some(&d.binding),
                            other => other.as_assignment_target(),
                        };
                        inner.is_some_and(|at| {
                            self.assignment_target_mutates_bind(
                                at,
                                alias_syms,
                                escaped_to_container,
                            )
                        })
                    }
                    oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(
                        _,
                    ) => false,
                }) || obj.rest.as_ref().is_some_and(|r| {
                    self.assignment_target_mutates_bind(&r.target, alias_syms, escaped_to_container)
                })
            }
            _ => false,
        }
    }

    fn member_chain_is_mutated_or_escaped(&self, member_node_id: NodeId) -> bool {
        let mut cur = member_node_id;
        loop {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return false;
            }
            match self.nodes.kind(p) {
                AstKind::ParenthesizedExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSTypeAssertion(_)
                | AstKind::TSNonNullExpression(_)
                | AstKind::ChainExpression(_) => {
                    cur = p;
                }
                AstKind::StaticMemberExpression(m)
                    if expr_span(&m.object) == self.nodes.kind(cur).span() =>
                {
                    cur = p;
                }
                AstKind::ComputedMemberExpression(m)
                    if expr_span(&m.object) == self.nodes.kind(cur).span() =>
                {
                    cur = p;
                }
                AstKind::AssignmentExpression(a) => {
                    return expr_span(&a.right) != self.nodes.kind(cur).span();
                }
                AstKind::UpdateExpression(_)
                | AstKind::AssignmentTargetPropertyIdentifier(_)
                | AstKind::AssignmentTargetPropertyProperty(_)
                | AstKind::ObjectAssignmentTarget(_)
                | AstKind::ArrayAssignmentTarget(_)
                | AstKind::AssignmentTargetRest(_) => return true,
                AstKind::AssignmentTargetWithDefault(d) => {
                    return expr_span(&d.init) != self.nodes.kind(cur).span();
                }
                AstKind::UnaryExpression(u) => {
                    return u.operator == UnaryOperator::Delete;
                }
                AstKind::ForInStatement(f) => {
                    return f
                        .left
                        .span()
                        .contains_inclusive(self.nodes.kind(cur).span());
                }
                AstKind::ForOfStatement(f) => {
                    return f
                        .left
                        .span()
                        .contains_inclusive(self.nodes.kind(cur).span());
                }
                AstKind::CallExpression(call) => {
                    if call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .is_some_and(|a0| expr_span(a0) == self.nodes.kind(cur).span())
                        && let Expression::StaticMemberExpression(cm) =
                            unwrap_ts_and_parens(&call.callee)
                        && matches!(
                            cm.property.name.as_str(),
                            "assign"
                                | "defineProperty"
                                | "defineProperties"
                                | "set"
                                | "deleteProperty"
                                | "setPrototypeOf"
                        )
                    {
                        return true;
                    }
                    return false;
                }
                _ => return false,
            }
        }
    }

    fn local_object_symbol_is_strictly_unmutated(&self, sym: SymbolId) -> bool {
        for r in self.scoping.get_resolved_references(sym) {
            if r.is_write() {
                return false;
            }
            let mut cur = r.node_id();
            loop {
                let p = self.nodes.parent_id(cur);
                if p == cur {
                    return false;
                }
                match self.nodes.kind(p) {
                    AstKind::ParenthesizedExpression(_)
                    | AstKind::TSAsExpression(_)
                    | AstKind::TSSatisfiesExpression(_)
                    | AstKind::TSTypeAssertion(_)
                    | AstKind::TSNonNullExpression(_)
                    | AstKind::ChainExpression(_) => {
                        cur = p;
                    }
                    AstKind::StaticMemberExpression(m)
                        if expr_span(&m.object) == self.nodes.kind(cur).span() =>
                    {
                        if self.member_chain_is_mutated_or_escaped(p) {
                            return false;
                        }
                        break;
                    }
                    AstKind::ComputedMemberExpression(m)
                        if expr_span(&m.object) == self.nodes.kind(cur).span() =>
                    {
                        if self.member_chain_is_mutated_or_escaped(p) {
                            return false;
                        }
                        break;
                    }
                    AstKind::VariableDeclarator(vd)
                        if vd
                            .init
                            .as_ref()
                            .is_some_and(|e| expr_span(e) == self.nodes.kind(cur).span())
                            && matches!(
                                vd.id,
                                BindingPattern::ObjectPattern(_) | BindingPattern::ArrayPattern(_)
                            ) =>
                    {
                        break;
                    }
                    _ => return false,
                }
            }
        }
        true
    }

    fn resolve_unmutated_object_expr(
        &self,
        expr: &'a Expression<'a>,
        depth: usize,
    ) -> Option<&'a oxc_ast::ast::ObjectExpression<'a>> {
        if depth > 4 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ObjectExpression(obj) => Some(obj.as_ref()),
            Expression::Identifier(id) => self.ref_symbol(id).and_then(|sym| {
                if !self.local_object_symbol_is_strictly_unmutated(sym) {
                    return None;
                }
                let decl = self.scoping.symbol_declaration(sym);
                match self.nodes.kind(decl) {
                    AstKind::VariableDeclarator(vd) => vd.init.as_ref().and_then(|init| {
                        self.resolve_binding_init_expr(&vd.id, init, sym)
                            .and_then(|e| self.resolve_unmutated_object_expr(e, depth + 1))
                    }),
                    _ => None,
                }
            }),
            other => self
                .resolve_local_member_init(other, depth + 1)
                .and_then(|init| self.resolve_unmutated_object_expr(init, depth + 1)),
        }
    }

    fn resolve_unmutated_array_expr(
        &self,
        expr: &'a Expression<'a>,
        depth: usize,
    ) -> Option<&'a oxc_ast::ast::ArrayExpression<'a>> {
        if depth > 4 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ArrayExpression(arr) => Some(arr.as_ref()),
            Expression::Identifier(id) => self.ref_symbol(id).and_then(|sym| {
                if !self.local_object_symbol_is_strictly_unmutated(sym) {
                    return None;
                }
                let decl = self.scoping.symbol_declaration(sym);
                match self.nodes.kind(decl) {
                    AstKind::VariableDeclarator(vd) => vd.init.as_ref().and_then(|init| {
                        self.resolve_binding_init_expr(&vd.id, init, sym)
                            .and_then(|e| self.resolve_unmutated_array_expr(e, depth + 1))
                    }),
                    _ => None,
                }
            }),
            other => self
                .resolve_local_member_init(other, depth + 1)
                .and_then(|init| self.resolve_unmutated_array_expr(init, depth + 1)),
        }
    }

    fn object_literal_unique_prop_init(
        &self,
        obj_expr: &'a oxc_ast::ast::ObjectExpression<'a>,
        prop_name: &str,
    ) -> Option<&'a Expression<'a>> {
        // Fail closed if the object literal contains any spread or computed property that could
        // dynamically override `prop_name`, or if `prop_name` is duplicated or non-init (method/getter/setter).
        let mut matched: Option<&'a Expression<'a>> = None;
        for p in &obj_expr.properties {
            match p {
                ObjectPropertyKind::SpreadProperty(_) => return None,
                ObjectPropertyKind::MethodProperty(mp) => {
                    if mp.key.is_computed()
                        || static_property_key_name(&mp.key, self.source).as_deref()
                            == Some(prop_name)
                    {
                        return None;
                    }
                }
                ObjectPropertyKind::ObjectProperty(prop) => {
                    if prop.key.is_computed() {
                        return None;
                    }
                    if static_property_key_name(&prop.key, self.source).as_deref()
                        == Some(prop_name)
                    {
                        if matched.is_some() {
                            return None;
                        }
                        matched = Some(&prop.value);
                    }
                }
            }
        }
        matched
    }

    fn object_literal_unique_method(
        &self,
        obj_expr: &'a oxc_ast::ast::ObjectExpression<'a>,
        prop_name: &str,
    ) -> Option<&'a oxc_ast::ast::Function<'a>> {
        let mut matched: Option<&'a oxc_ast::ast::Function<'a>> = None;
        for p in &obj_expr.properties {
            match p {
                ObjectPropertyKind::SpreadProperty(_) => return None,
                ObjectPropertyKind::ObjectProperty(prop) => {
                    if prop.key.is_computed()
                        || static_property_key_name(&prop.key, self.source).as_deref()
                            == Some(prop_name)
                    {
                        return None;
                    }
                }
                ObjectPropertyKind::MethodProperty(mp) => {
                    if mp.key.is_computed() {
                        return None;
                    }
                    if static_property_key_name(&mp.key, self.source).as_deref() == Some(prop_name)
                    {
                        if !matches!(mp.kind, oxc_ast::ast::ObjectMethodKind::Method)
                            || matched.is_some()
                        {
                            return None;
                        }
                        matched = Some(mp.value.as_ref());
                    }
                }
            }
        }
        matched
    }

    fn array_literal_elem_init<'b>(
        arr_expr: &'b oxc_ast::ast::ArrayExpression<'b>,
        index: usize,
    ) -> Option<&'b Expression<'b>> {
        if arr_expr
            .elements
            .iter()
            .any(|el| matches!(el, oxc_ast::ast::ArrayExpressionElement::SpreadElement(_)))
        {
            return None;
        }
        arr_expr.elements.get(index)?.as_expression()
    }

    fn resolve_unmutated_class_static_prop(
        &self,
        obj: &'a Expression<'a>,
        prop_name: &str,
    ) -> Option<&'a Expression<'a>> {
        let Expression::Identifier(id) = unwrap_ts_and_parens(obj) else {
            return None;
        };
        let sym = self.ref_symbol(id)?;
        if !self.local_object_symbol_is_strictly_unmutated(sym) {
            return None;
        }
        let decl = self.scoping.symbol_declaration(sym);
        let AstKind::Class(class) = self.nodes.kind(decl) else {
            return None;
        };
        let mut matched: Option<&'a Expression<'a>> = None;
        for el in &class.body.body {
            match el {
                oxc_ast::ast::ClassElement::PropertyDefinition(p) if p.r#static => {
                    if p.key.is_computed() {
                        return None;
                    }
                    if static_property_key_name(&p.key, self.source).as_deref() == Some(prop_name) {
                        if matched.is_some() {
                            return None;
                        }
                        matched = p.value.as_ref();
                    }
                }
                _ => {}
            }
        }
        matched
    }

    fn resolve_unmutated_class_static_method(
        &self,
        expr: &'a Expression<'a>,
    ) -> Option<&'a oxc_ast::ast::Function<'a>> {
        let (obj, prop_name) = match unwrap_ts_and_parens(expr) {
            Expression::StaticMemberExpression(m) => {
                (&m.object, m.property.name.as_str().to_string())
            }
            Expression::ComputedMemberExpression(m) => {
                let (k, _) = static_string_literal(&m.expression, self.source)?;
                (&m.object, k)
            }
            _ => return None,
        };
        if let Some(obj_expr) = self.resolve_unmutated_object_expr(obj, 0) {
            return self.object_literal_unique_method(obj_expr, &prop_name);
        }
        let Expression::Identifier(id) = unwrap_ts_and_parens(obj) else {
            return None;
        };
        let sym = self.ref_symbol(id)?;
        if !self.local_object_symbol_is_strictly_unmutated(sym) {
            return None;
        }
        let decl = self.scoping.symbol_declaration(sym);
        let AstKind::Class(class) = self.nodes.kind(decl) else {
            return None;
        };
        let mut matched: Option<&'a oxc_ast::ast::Function<'a>> = None;
        for el in &class.body.body {
            if let oxc_ast::ast::ClassElement::MethodDefinition(md) = el
                && md.r#static
            {
                if md.key.is_computed() {
                    return None;
                }
                if static_property_key_name(&md.key, self.source).as_deref()
                    == Some(prop_name.as_str())
                {
                    if !matches!(md.kind, MethodDefinitionKind::Method) || matched.is_some() {
                        return None;
                    }
                    matched = Some(md.value.as_ref());
                }
            }
        }
        matched
    }

    fn resolve_local_member_init(
        &self,
        expr: &'a Expression<'a>,
        depth: usize,
    ) -> Option<&'a Expression<'a>> {
        if depth > 4 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::StaticMemberExpression(m) => {
                let prop_name = m.property.name.as_str();
                if let Some(obj_expr) = self.resolve_unmutated_object_expr(&m.object, depth + 1) {
                    return self.object_literal_unique_prop_init(obj_expr, prop_name);
                }
                self.resolve_unmutated_class_static_prop(&m.object, prop_name)
            }
            Expression::ComputedMemberExpression(m) => {
                if let Some((prop_name, _)) = static_string_literal(&m.expression, self.source) {
                    if let Some(obj_expr) = self.resolve_unmutated_object_expr(&m.object, depth + 1)
                    {
                        return self.object_literal_unique_prop_init(obj_expr, &prop_name);
                    }
                    return self.resolve_unmutated_class_static_prop(&m.object, &prop_name);
                }
                if let Expression::NumericLiteral(n) = unwrap_ts_and_parens(&m.expression)
                    && n.value.is_finite()
                    && n.value >= 0.0
                    && n.value.fract() == 0.0
                    && let Some(arr_expr) = self.resolve_unmutated_array_expr(&m.object, depth + 1)
                {
                    return Self::array_literal_elem_init(arr_expr, n.value as usize);
                }
                None
            }
            _ => None,
        }
    }

    fn resolve_binding_init_expr(
        &self,
        pat: &'a BindingPattern<'a>,
        init: &'a Expression<'a>,
        target_sym: SymbolId,
    ) -> Option<&'a Expression<'a>> {
        match pat {
            BindingPattern::BindingIdentifier(id) => {
                (id.symbol_id.get() == Some(target_sym)).then_some(init)
            }
            BindingPattern::ObjectPattern(obj_pat) => {
                let obj_expr = self.resolve_unmutated_object_expr(init, 0)?;
                for prop in &obj_pat.properties {
                    if prop.key.is_computed() {
                        continue;
                    }
                    let Some(key) = static_property_key_name(&prop.key, self.source) else {
                        continue;
                    };
                    if let Some(val) = self.object_literal_unique_prop_init(obj_expr, &key)
                        && let Some(found) =
                            self.resolve_binding_init_expr(&prop.value, val, target_sym)
                    {
                        return Some(found);
                    }
                }
                None
            }
            BindingPattern::ArrayPattern(arr_pat) => {
                let arr_expr = self.resolve_unmutated_array_expr(init, 0)?;
                for (idx, elem) in arr_pat.elements.iter().enumerate() {
                    let Some(el_pat) = elem.as_binding_pattern() else {
                        continue;
                    };
                    if let Some(val) = Self::array_literal_elem_init(arr_expr, idx)
                        && let Some(found) = self.resolve_binding_init_expr(el_pat, val, target_sym)
                    {
                        return Some(found);
                    }
                }
                None
            }
            BindingPattern::AssignmentPattern(_) => None,
        }
    }

    fn resolve_binding_init_method(
        &self,
        pat: &'a BindingPattern<'a>,
        init: &'a Expression<'a>,
        target_sym: SymbolId,
    ) -> Option<&'a oxc_ast::ast::Function<'a>> {
        match pat {
            BindingPattern::BindingIdentifier(id) => (id.symbol_id.get() == Some(target_sym))
                .then(|| self.resolve_unmutated_class_static_method(init))
                .flatten(),
            BindingPattern::ObjectPattern(obj_pat) => {
                let obj_expr = self.resolve_unmutated_object_expr(init, 0)?;
                for prop in &obj_pat.properties {
                    if prop.key.is_computed() {
                        continue;
                    }
                    let Some(key) = static_property_key_name(&prop.key, self.source) else {
                        continue;
                    };
                    if let BindingPattern::BindingIdentifier(id) = &prop.value
                        && id.symbol_id.get() == Some(target_sym)
                        && let Some(func) = self.object_literal_unique_method(obj_expr, &key)
                    {
                        return Some(func);
                    }
                    if let Some(val) = self.object_literal_unique_prop_init(obj_expr, &key)
                        && let Some(found) =
                            self.resolve_binding_init_method(&prop.value, val, target_sym)
                    {
                        return Some(found);
                    }
                }
                None
            }
            BindingPattern::ArrayPattern(arr_pat) => {
                let arr_expr = self.resolve_unmutated_array_expr(init, 0)?;
                for (idx, elem) in arr_pat.elements.iter().enumerate() {
                    let Some(el_pat) = elem.as_binding_pattern() else {
                        continue;
                    };
                    if let Some(val) = Self::array_literal_elem_init(arr_expr, idx)
                        && let Some(found) =
                            self.resolve_binding_init_method(el_pat, val, target_sym)
                    {
                        return Some(found);
                    }
                }
                None
            }
            BindingPattern::AssignmentPattern(_) => None,
        }
    }

    fn expr_resolves_to_numeric_timeout(&self, expr: &'a Expression<'a>) -> bool {
        self.expr_resolves_to_numeric_timeout_inner(expr, 0)
    }

    fn expr_resolves_to_numeric_timeout_inner(
        &self,
        expr: &'a Expression<'a>,
        depth: usize,
    ) -> bool {
        if depth > 6 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::NumericLiteral(_)
            | Expression::UnaryExpression(_)
            | Expression::BinaryExpression(_) => true,
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => self
                .resolve_local_member_init(expr, 0)
                .is_some_and(|val| self.expr_resolves_to_numeric_timeout_inner(val, depth + 1)),
            Expression::Identifier(id) => self.ref_symbol(id).is_some_and(|sym| {
                let decl = self.scoping.symbol_declaration(sym);
                matches!(
                    self.nodes.kind(decl),
                    AstKind::VariableDeclarator(vd)
                        if vd.init.as_ref().is_some_and(|init| {
                            self.resolve_binding_init_expr(&vd.id, init, sym)
                                .is_some_and(|e| {
                                    self.expr_resolves_to_numeric_timeout_inner(e, depth + 1)
                                })
                        })
                )
            }),
            _ => false,
        }
    }

    fn expr_resolves_to_options_object(&self, expr: &'a Expression<'a>) -> bool {
        self.expr_resolves_to_options_object_inner(expr, 0)
    }

    fn expr_resolves_to_options_object_inner(
        &self,
        expr: &'a Expression<'a>,
        depth: usize,
    ) -> bool {
        if depth > 6 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ObjectExpression(_) => true,
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => self
                .resolve_local_member_init(expr, 0)
                .is_some_and(|val| self.expr_resolves_to_options_object_inner(val, depth + 1)),
            Expression::Identifier(id) => self.ref_symbol(id).is_some_and(|sym| {
                let decl = self.scoping.symbol_declaration(sym);
                matches!(
                    self.nodes.kind(decl),
                    AstKind::VariableDeclarator(vd)
                        if vd.init.as_ref().is_some_and(|init| {
                            self.resolve_binding_init_expr(&vd.id, init, sym)
                                .is_some_and(|e| {
                                    self.expr_resolves_to_options_object_inner(e, depth + 1)
                                })
                        })
                )
            }),
            _ => false,
        }
    }

    fn is_obviously_non_callback_arg(expr: &Expression<'_>) -> bool {
        matches!(
            unwrap_ts_and_parens(expr),
            Expression::StringLiteral(_)
                | Expression::TemplateLiteral(_)
                | Expression::NumericLiteral(_)
                | Expression::BooleanLiteral(_)
                | Expression::NullLiteral(_)
                | Expression::ObjectExpression(_)
                | Expression::ArrayExpression(_)
        )
    }

    fn symbol_has_local_fn_or_var_decl(&self, sym: SymbolId) -> bool {
        let decl_node = self.scoping.symbol_declaration(sym);
        matches!(
            self.nodes.kind(decl_node),
            AstKind::Function(_) | AstKind::VariableDeclarator(_)
        )
    }

    fn register_callback_expr_for_context(
        &mut self,
        expr: &'a Expression<'a>,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
        depth: usize,
    ) -> bool {
        if depth > 8 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ArrowFunctionExpression(arrow) => {
                self.register_test_callback_context_param(&arrow.params.items, ctx_param_idx);
                true
            }
            Expression::FunctionExpression(func) => {
                self.register_test_callback_context_param(&func.params.items, ctx_param_idx);
                true
            }
            Expression::Identifier(id) => {
                let Some(sym) = self.ref_symbol(id) else {
                    return false;
                };
                callback_fn_syms.insert((sym, ctx_param_idx));
                self.symbol_has_local_fn_or_var_decl(sym)
            }
            Expression::ConditionalExpression(cond) => {
                let a = self.register_callback_expr_for_context(
                    &cond.consequent,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth + 1,
                );
                let b = self.register_callback_expr_for_context(
                    &cond.alternate,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth + 1,
                );
                a && b
            }
            Expression::LogicalExpression(log) => {
                let a = self.register_callback_expr_for_context(
                    &log.left,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth + 1,
                );
                let b = self.register_callback_expr_for_context(
                    &log.right,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth + 1,
                );
                a && b
            }
            Expression::SequenceExpression(seq) => seq.expressions.last().is_some_and(|last| {
                self.register_callback_expr_for_context(
                    last,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth + 1,
                )
            }),
            Expression::CallExpression(wrapper_call) => {
                // Resolve `fn.bind(thisArg, ...boundArgs)` on locally declared callables:
                // bound positional arguments (`arguments[1..]`) shift the `TestContext`
                // parameter index. Reject spreads or mutated `.bind` properties fail-closed.
                if let Some(bind_target) =
                    Self::callee_bind_target(&wrapper_call.callee, self.source)
                {
                    if wrapper_call
                        .arguments
                        .iter()
                        .any(|a| matches!(a, Argument::SpreadElement(_)))
                    {
                        return false;
                    }
                    if !self.bind_target_has_unmutated_bind(bind_target) {
                        return false;
                    }
                    let bound_arg_count = wrapper_call.arguments.len().saturating_sub(1);
                    return self.register_callback_expr_for_context(
                        bind_target,
                        ctx_param_idx.saturating_add(bound_arg_count),
                        callback_fn_syms,
                        factory_call_syms,
                        depth + 1,
                    );
                }
                // Propagate context tracking into callback-bearing arguments passed into a
                // wrapper call (e.g. `test('x', wrap(ctx => id(ctx.expect).extend(...)))`), while
                // excluding ordinary configuration/data arguments (e.g. `const options = {};
                // wrap(options, () => ...)`), AND resolve returned callbacks from local wrappers.
                let forwarded_indices = self.wrapper_forwarded_param_indices(&wrapper_call.callee);
                for (arg_idx, warg) in wrapper_call.arguments.iter().enumerate() {
                    let Some(we) = warg.as_expression() else {
                        continue;
                    };
                    if Self::is_obviously_non_callback_arg(we) {
                        continue;
                    }
                    let is_forwarded = forwarded_indices
                        .as_ref()
                        .is_some_and(|set| set.contains(&arg_idx));
                    if is_forwarded || self.expr_is_wrapper_callback_arg(we) {
                        let resolved = self.register_callback_expr_for_context(
                            we,
                            ctx_param_idx,
                            callback_fn_syms,
                            factory_call_syms,
                            depth + 1,
                        );
                        if is_forwarded && !resolved {
                            return false;
                        }
                    }
                }
                match unwrap_ts_and_parens(&wrapper_call.callee) {
                    Expression::Identifier(callee_id) => {
                        if let Some(sym) = self.ref_symbol(callee_id)
                            && self.symbol_has_local_fn_or_var_decl(sym)
                        {
                            factory_call_syms.insert((sym, ctx_param_idx));
                            return true;
                        }
                        false
                    }
                    _ => {
                        let mut visited = HashSet::new();
                        self.resolve_factory_callee_expr(
                            &wrapper_call.callee,
                            ctx_param_idx,
                            callback_fn_syms,
                            factory_call_syms,
                            &mut visited,
                            depth + 1,
                        )
                    }
                }
            }
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => {
                if let Some(func) = self.resolve_unmutated_class_static_method(expr) {
                    self.register_test_callback_context_param(&func.params.items, ctx_param_idx);
                    return true;
                }
                self.resolve_local_member_init(expr, 0).is_some_and(|val| {
                    self.register_callback_expr_for_context(
                        val,
                        ctx_param_idx,
                        callback_fn_syms,
                        factory_call_syms,
                        depth + 1,
                    )
                })
            }
            _ => false,
        }
    }

    fn expr_is_wrapper_callback_arg(&self, expr: &'a Expression<'a>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => true,
            Expression::Identifier(_)
            | Expression::CallExpression(_)
            | Expression::StaticMemberExpression(_)
            | Expression::ComputedMemberExpression(_) => self.expr_resolves_to_callable(expr),
            Expression::ConditionalExpression(c) => {
                self.expr_is_wrapper_callback_arg(&c.consequent)
                    || self.expr_is_wrapper_callback_arg(&c.alternate)
            }
            Expression::LogicalExpression(l) => {
                self.expr_is_wrapper_callback_arg(&l.left)
                    || self.expr_is_wrapper_callback_arg(&l.right)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .is_some_and(|last| self.expr_is_wrapper_callback_arg(last)),
            _ => false,
        }
    }

    fn wrapper_forwarded_param_indices(
        &self,
        callee: &'a Expression<'a>,
    ) -> Option<HashSet<usize>> {
        let mut visited = HashSet::new();
        self.wrapper_forwarded_param_indices_inner(callee, &mut visited, 0)
    }

    fn wrapper_forwarded_param_indices_inner(
        &self,
        callee: &'a Expression<'a>,
        visited: &mut HashSet<SymbolId>,
        depth: usize,
    ) -> Option<HashSet<usize>> {
        if depth > 8 {
            return None;
        }
        let mut indices = HashSet::new();
        let collect_from_arrow = |arrow: &oxc_ast::ast::ArrowFunctionExpression<'_>,
                                  out: &mut HashSet<usize>| {
            let mut param_map: HashMap<SymbolId, usize> = HashMap::new();
            for (idx, p) in arrow.params.items.iter().enumerate() {
                if let BindingPattern::BindingIdentifier(id) = &p.pattern
                    && let Some(sym) = id.symbol_id.get()
                {
                    param_map.insert(sym, idx);
                }
            }
            if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &arrow.body {
                self.collect_returned_param_indices_in_body(body, &param_map, out);
            } else if let Some(expr) = arrow.body.as_expression()
                && let Expression::Identifier(id) = unwrap_ts_and_parens(expr)
                && let Some(sym) = self.ref_symbol(id)
                && let Some(&idx) = param_map.get(&sym)
            {
                out.insert(idx);
            }
        };
        let collect_from_fn = |func: &oxc_ast::ast::Function<'_>, out: &mut HashSet<usize>| {
            let Some(body) = &func.body else {
                return;
            };
            let mut param_map: HashMap<SymbolId, usize> = HashMap::new();
            for (idx, p) in func.params.items.iter().enumerate() {
                if let BindingPattern::BindingIdentifier(id) = &p.pattern
                    && let Some(sym) = id.symbol_id.get()
                {
                    param_map.insert(sym, idx);
                }
            }
            self.collect_returned_param_indices_in_body(body, &param_map, out);
        };
        match unwrap_ts_and_parens(callee) {
            Expression::ArrowFunctionExpression(arrow) => collect_from_arrow(arrow, &mut indices),
            Expression::FunctionExpression(func) => collect_from_fn(func, &mut indices),
            Expression::Identifier(id) => {
                let sym = self.ref_symbol(id)?;
                if self.symbol_is_reassigned(sym) || !visited.insert(sym) {
                    return None;
                }
                let decl = self.scoping.symbol_declaration(sym);
                match self.nodes.kind(decl) {
                    AstKind::Function(f) => collect_from_fn(f, &mut indices),
                    AstKind::VariableDeclarator(vd) => {
                        let init = vd.init.as_ref()?;
                        if let Some(f) = self.resolve_binding_init_method(&vd.id, init, sym) {
                            collect_from_fn(f, &mut indices);
                        } else {
                            let bound_expr = self.resolve_binding_init_expr(&vd.id, init, sym)?;
                            return self.wrapper_forwarded_param_indices_inner(
                                bound_expr,
                                visited,
                                depth + 1,
                            );
                        }
                    }
                    _ => return None,
                }
            }
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => {
                if let Some(func) = self.resolve_unmutated_class_static_method(callee) {
                    collect_from_fn(func, &mut indices);
                } else {
                    let member_init = self.resolve_local_member_init(callee, 0)?;
                    return self.wrapper_forwarded_param_indices_inner(
                        member_init,
                        visited,
                        depth + 1,
                    );
                }
            }
            _ => return None,
        }
        Some(indices)
    }

    fn collect_returned_param_indices_in_body(
        &self,
        body: &oxc_ast::ast::FunctionBody<'_>,
        param_map: &HashMap<SymbolId, usize>,
        out: &mut HashSet<usize>,
    ) {
        for stmt in &body.statements {
            self.collect_returned_param_indices_in_stmt(stmt, param_map, out);
        }
    }

    fn collect_returned_param_indices_in_stmt(
        &self,
        stmt: &Statement<'_>,
        param_map: &HashMap<SymbolId, usize>,
        out: &mut HashSet<usize>,
    ) {
        match stmt {
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument
                    && let Expression::Identifier(id) = unwrap_ts_and_parens(arg)
                    && let Some(sym) = self.ref_symbol(id)
                    && let Some(&idx) = param_map.get(&sym)
                {
                    out.insert(idx);
                }
            }
            Statement::BlockStatement(b) => {
                for s in &b.body {
                    self.collect_returned_param_indices_in_stmt(s, param_map, out);
                }
            }
            Statement::IfStatement(ifs) => {
                self.collect_returned_param_indices_in_stmt(&ifs.consequent, param_map, out);
                if let Some(alt) = &ifs.alternate {
                    self.collect_returned_param_indices_in_stmt(alt, param_map, out);
                }
            }
            Statement::TryStatement(ts) => {
                for s in &ts.block.body {
                    self.collect_returned_param_indices_in_stmt(s, param_map, out);
                }
                if let Some(h) = &ts.handler {
                    for s in &h.body.body {
                        self.collect_returned_param_indices_in_stmt(s, param_map, out);
                    }
                }
                if let Some(f) = &ts.finalizer {
                    for s in &f.body {
                        self.collect_returned_param_indices_in_stmt(s, param_map, out);
                    }
                }
            }
            Statement::SwitchStatement(sw) => {
                for c in &sw.cases {
                    for s in &c.consequent {
                        self.collect_returned_param_indices_in_stmt(s, param_map, out);
                    }
                }
            }
            Statement::LabeledStatement(ls) => {
                self.collect_returned_param_indices_in_stmt(&ls.body, param_map, out);
            }
            _ => {}
        }
    }

    fn symbol_is_reassigned(&self, sym: SymbolId) -> bool {
        self.scoping
            .get_resolved_references(sym)
            .any(|r| r.is_write())
    }

    fn resolve_named_callback_symbol(
        &mut self,
        sym: SymbolId,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
    ) -> bool {
        if self.symbol_is_reassigned(sym) {
            return false;
        }
        let decl_node = self.scoping.symbol_declaration(sym);
        match self.nodes.kind(decl_node) {
            AstKind::Function(f) => {
                self.register_test_callback_context_param(&f.params.items, ctx_param_idx);
                true
            }
            AstKind::VariableDeclarator(vd) => {
                let Some(init) = &vd.init else {
                    return false;
                };
                if let Some(func) = self.resolve_binding_init_method(&vd.id, init, sym) {
                    self.register_test_callback_context_param(&func.params.items, ctx_param_idx);
                    return true;
                }
                let Some(bound_expr) = self.resolve_binding_init_expr(&vd.id, init, sym) else {
                    return false;
                };
                self.register_callback_expr_for_context(
                    bound_expr,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    1,
                )
            }
            _ => false,
        }
    }

    fn collect_unmodified_param_symbols(
        &self,
        params: &oxc_ast::ast::FormalParameters<'_>,
    ) -> HashSet<SymbolId> {
        let mut out = HashSet::new();
        for p in &params.items {
            collect_binding_symbols(&p.pattern, &mut |sym, _| {
                if !self
                    .scoping
                    .get_resolved_references(sym)
                    .any(|r| r.is_write())
                {
                    out.insert(sym);
                }
            });
        }
        if let Some(rest) = &params.rest {
            collect_binding_symbols(&rest.rest.argument, &mut |sym, _| {
                if !self
                    .scoping
                    .get_resolved_references(sym)
                    .any(|r| r.is_write())
                {
                    out.insert(sym);
                }
            });
        }
        out
    }

    fn resolve_factory_callback_symbol(
        &mut self,
        sym: SymbolId,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
    ) -> bool {
        let mut visited = HashSet::new();
        self.resolve_factory_symbol_with_visited(
            sym,
            ctx_param_idx,
            callback_fn_syms,
            factory_call_syms,
            &mut visited,
            1,
        )
    }

    fn resolve_factory_symbol_with_visited(
        &mut self,
        sym: SymbolId,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
        visited: &mut HashSet<SymbolId>,
        depth: usize,
    ) -> bool {
        if depth > 8 || self.symbol_is_reassigned(sym) || !visited.insert(sym) {
            return false;
        }
        let decl_node = self.scoping.symbol_declaration(sym);
        match self.nodes.kind(decl_node) {
            AstKind::Function(f) => {
                let forwarded = self.collect_unmodified_param_symbols(&f.params);
                self.register_returned_callbacks_from_fn_body(
                    f.body.as_deref(),
                    Some(&forwarded),
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth,
                )
            }
            AstKind::VariableDeclarator(vd) => {
                let Some(init) = &vd.init else {
                    return false;
                };
                if let Some(func) = self.resolve_binding_init_method(&vd.id, init, sym) {
                    let forwarded = self.collect_unmodified_param_symbols(&func.params);
                    return self.register_returned_callbacks_from_fn_body(
                        func.body.as_deref(),
                        Some(&forwarded),
                        ctx_param_idx,
                        callback_fn_syms,
                        factory_call_syms,
                        depth + 1,
                    );
                }
                let Some(bound_expr) = self.resolve_binding_init_expr(&vd.id, init, sym) else {
                    return false;
                };
                self.resolve_factory_callee_expr(
                    bound_expr,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    visited,
                    depth + 1,
                )
            }
            _ => false,
        }
    }

    fn resolve_factory_callee_expr(
        &mut self,
        expr: &'a Expression<'a>,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
        visited: &mut HashSet<SymbolId>,
        depth: usize,
    ) -> bool {
        if depth > 8 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ArrowFunctionExpression(arrow) => self
                .register_returned_callbacks_from_arrow(
                    arrow,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth,
                ),
            Expression::FunctionExpression(func) => {
                let forwarded = self.collect_unmodified_param_symbols(&func.params);
                self.register_returned_callbacks_from_fn_body(
                    func.body.as_deref(),
                    Some(&forwarded),
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth,
                )
            }
            Expression::Identifier(id) => {
                let Some(next_sym) = self.ref_symbol(id) else {
                    return false;
                };
                self.resolve_factory_symbol_with_visited(
                    next_sym,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    visited,
                    depth + 1,
                )
            }
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => {
                if let Some(func) = self.resolve_unmutated_class_static_method(expr) {
                    let forwarded = self.collect_unmodified_param_symbols(&func.params);
                    return self.register_returned_callbacks_from_fn_body(
                        func.body.as_deref(),
                        Some(&forwarded),
                        ctx_param_idx,
                        callback_fn_syms,
                        factory_call_syms,
                        depth,
                    );
                }
                let Some(member_init) = self.resolve_local_member_init(expr, 0) else {
                    return false;
                };
                self.resolve_factory_callee_expr(
                    member_init,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    visited,
                    depth + 1,
                )
            }
            Expression::CallExpression(call) => {
                if let Some(bind_target) = Self::callee_bind_target(&call.callee, self.source) {
                    if call
                        .arguments
                        .iter()
                        .any(|a| matches!(a, Argument::SpreadElement(_)))
                        || !self.bind_target_has_unmutated_bind(bind_target)
                    {
                        return false;
                    }
                    return self.resolve_factory_callee_expr(
                        bind_target,
                        ctx_param_idx,
                        callback_fn_syms,
                        factory_call_syms,
                        visited,
                        depth + 1,
                    );
                }
                false
            }
            Expression::ConditionalExpression(cond) => {
                let mut visited_a = visited.clone();
                let a = self.resolve_factory_callee_expr(
                    &cond.consequent,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    &mut visited_a,
                    depth + 1,
                );
                let mut visited_b = visited.clone();
                let b = self.resolve_factory_callee_expr(
                    &cond.alternate,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    &mut visited_b,
                    depth + 1,
                );
                a && b
            }
            _ => false,
        }
    }

    fn register_returned_callbacks_from_arrow(
        &mut self,
        arrow: &'a oxc_ast::ast::ArrowFunctionExpression<'a>,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
        depth: usize,
    ) -> bool {
        let forwarded = self.collect_unmodified_param_symbols(&arrow.params);
        if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &arrow.body {
            return self.register_returned_callbacks_from_fn_body(
                Some(body),
                Some(&forwarded),
                ctx_param_idx,
                callback_fn_syms,
                factory_call_syms,
                depth,
            );
        }
        let Some(expr) = arrow.body.as_expression() else {
            return false;
        };
        // If the wrapper directly returns one of its own unmodified parameters
        // (e.g. `const wrap = fn => fn`), we already propagated context into the wrapper's call arguments!
        if let Expression::Identifier(id) = unwrap_ts_and_parens(expr)
            && self.ref_symbol(id).is_some_and(|s| forwarded.contains(&s))
        {
            return true;
        }
        self.register_callback_expr_for_context(
            expr,
            ctx_param_idx,
            callback_fn_syms,
            factory_call_syms,
            depth + 1,
        )
    }

    fn register_returned_callbacks_from_fn_body(
        &mut self,
        body: Option<&'a oxc_ast::ast::FunctionBody<'a>>,
        forwarded_params: Option<&HashSet<SymbolId>>,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
        depth: usize,
    ) -> bool {
        let Some(body) = body else {
            return false;
        };
        let mut saw_return = false;
        let mut all_resolved = true;
        for stmt in &body.statements {
            self.visit_stmt_for_returned_callbacks(
                stmt,
                forwarded_params,
                ctx_param_idx,
                callback_fn_syms,
                factory_call_syms,
                depth,
                &mut saw_return,
                &mut all_resolved,
            );
        }
        saw_return && all_resolved
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_stmt_for_returned_callbacks(
        &mut self,
        stmt: &'a Statement<'a>,
        forwarded_params: Option<&HashSet<SymbolId>>,
        ctx_param_idx: usize,
        callback_fn_syms: &mut HashSet<(SymbolId, usize)>,
        factory_call_syms: &mut HashSet<(SymbolId, usize)>,
        depth: usize,
        saw_return: &mut bool,
        all_resolved: &mut bool,
    ) {
        match stmt {
            Statement::ReturnStatement(ret) => {
                *saw_return = true;
                let Some(arg) = &ret.argument else {
                    *all_resolved = false;
                    return;
                };
                if let Some(fps) = forwarded_params
                    && let Expression::Identifier(id) = unwrap_ts_and_parens(arg)
                    && self.ref_symbol(id).is_some_and(|s| fps.contains(&s))
                {
                    return;
                }
                if !self.register_callback_expr_for_context(
                    arg,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth + 1,
                ) {
                    *all_resolved = false;
                }
            }
            Statement::BlockStatement(b) => {
                for s in &b.body {
                    self.visit_stmt_for_returned_callbacks(
                        s,
                        forwarded_params,
                        ctx_param_idx,
                        callback_fn_syms,
                        factory_call_syms,
                        depth,
                        saw_return,
                        all_resolved,
                    );
                }
            }
            Statement::IfStatement(ifs) => {
                self.visit_stmt_for_returned_callbacks(
                    &ifs.consequent,
                    forwarded_params,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth,
                    saw_return,
                    all_resolved,
                );
                if let Some(alt) = &ifs.alternate {
                    self.visit_stmt_for_returned_callbacks(
                        alt,
                        forwarded_params,
                        ctx_param_idx,
                        callback_fn_syms,
                        factory_call_syms,
                        depth,
                        saw_return,
                        all_resolved,
                    );
                }
            }
            Statement::TryStatement(ts) => {
                for s in &ts.block.body {
                    self.visit_stmt_for_returned_callbacks(
                        s,
                        forwarded_params,
                        ctx_param_idx,
                        callback_fn_syms,
                        factory_call_syms,
                        depth,
                        saw_return,
                        all_resolved,
                    );
                }
                if let Some(h) = &ts.handler {
                    for s in &h.body.body {
                        self.visit_stmt_for_returned_callbacks(
                            s,
                            forwarded_params,
                            ctx_param_idx,
                            callback_fn_syms,
                            factory_call_syms,
                            depth,
                            saw_return,
                            all_resolved,
                        );
                    }
                }
                if let Some(f) = &ts.finalizer {
                    for s in &f.body {
                        self.visit_stmt_for_returned_callbacks(
                            s,
                            forwarded_params,
                            ctx_param_idx,
                            callback_fn_syms,
                            factory_call_syms,
                            depth,
                            saw_return,
                            all_resolved,
                        );
                    }
                }
            }
            Statement::SwitchStatement(sw) => {
                for c in &sw.cases {
                    for s in &c.consequent {
                        self.visit_stmt_for_returned_callbacks(
                            s,
                            forwarded_params,
                            ctx_param_idx,
                            callback_fn_syms,
                            factory_call_syms,
                            depth,
                            saw_return,
                            all_resolved,
                        );
                    }
                }
            }
            Statement::LabeledStatement(ls) => {
                self.visit_stmt_for_returned_callbacks(
                    &ls.body,
                    forwarded_params,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth,
                    saw_return,
                    all_resolved,
                );
            }
            Statement::ForStatement(fs) => {
                self.visit_stmt_for_returned_callbacks(
                    &fs.body,
                    forwarded_params,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth,
                    saw_return,
                    all_resolved,
                );
            }
            Statement::ForInStatement(fi) => {
                self.visit_stmt_for_returned_callbacks(
                    &fi.body,
                    forwarded_params,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth,
                    saw_return,
                    all_resolved,
                );
            }
            Statement::ForOfStatement(fo) => {
                self.visit_stmt_for_returned_callbacks(
                    &fo.body,
                    forwarded_params,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth,
                    saw_return,
                    all_resolved,
                );
            }
            Statement::WhileStatement(ws) => {
                self.visit_stmt_for_returned_callbacks(
                    &ws.body,
                    forwarded_params,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth,
                    saw_return,
                    all_resolved,
                );
            }
            Statement::DoWhileStatement(dw) => {
                self.visit_stmt_for_returned_callbacks(
                    &dw.body,
                    forwarded_params,
                    ctx_param_idx,
                    callback_fn_syms,
                    factory_call_syms,
                    depth,
                    saw_return,
                    all_resolved,
                );
            }
            _ => {}
        }
    }

    fn register_test_callback_context_param(
        &mut self,
        params: &[FormalParameter<'_>],
        ctx_param_idx: usize,
    ) {
        if let Some(param) = params.get(ctx_param_idx) {
            self.propagate_test_context_pattern(&param.pattern);
        }
    }

    fn propagate_test_context_pattern(&mut self, pat: &BindingPattern<'_>) -> bool {
        let mut changed = false;
        match pat {
            BindingPattern::BindingIdentifier(id) => {
                if let Some(sym) = id.symbol_id.get()
                    && self.test_context_symbols.insert(sym)
                {
                    changed = true;
                }
            }
            BindingPattern::ObjectPattern(obj) => {
                for prop in &obj.properties {
                    if self.binding_property_static_key(prop).as_deref() == Some("expect") {
                        collect_binding_symbols(&prop.value, &mut |sym, _| {
                            if self.imported_expect_symbols.insert(sym) {
                                changed = true;
                            }
                            if self.imported_assertion_symbols.insert(sym) {
                                changed = true;
                            }
                            if self.expect_alias_symbols.insert(sym) {
                                changed = true;
                            }
                        });
                    }
                }
                if let Some(rest) = &obj.rest {
                    collect_binding_symbols(&rest.argument, &mut |sym, _| {
                        if self.test_context_symbols.insert(sym) {
                            changed = true;
                        }
                    });
                }
            }
            BindingPattern::AssignmentPattern(ap) => {
                changed |= self.propagate_test_context_pattern(&ap.left);
            }
            BindingPattern::ArrayPattern(_) => {}
        }
        changed
    }

    fn expr_root_ident_symbol(&self, expr: &Expression<'_>) -> Option<SymbolId> {
        let mut cur = unwrap_ts_and_parens(expr);
        for _ in 0..8 {
            match cur {
                Expression::Identifier(id) => return self.ref_symbol(id),
                Expression::StaticMemberExpression(m) => cur = unwrap_ts_and_parens(&m.object),
                Expression::ComputedMemberExpression(m) => cur = unwrap_ts_and_parens(&m.object),
                _ => return None,
            }
        }
        None
    }

    fn expr_carries_test_context(&self, expr: &Expression<'_>, depth: usize) -> bool {
        if depth > 6 {
            return false;
        }
        if self.expr_is_test_context_inner(expr, depth) {
            return true;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|s| self.test_context_container_symbols.contains(&s)),
            Expression::StaticMemberExpression(m) => {
                self.expr_carries_test_context(&m.object, depth + 1)
            }
            Expression::ComputedMemberExpression(m) => {
                self.expr_carries_test_context(&m.object, depth + 1)
            }
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| match p {
                oxc_ast::ast::ObjectPropertyKind::ObjectProperty(op) => {
                    self.expr_carries_test_context(&op.value, depth + 1)
                }
                oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => false,
                oxc_ast::ast::ObjectPropertyKind::SpreadProperty(sp) => {
                    self.expr_carries_test_context(&sp.argument, depth + 1)
                }
            }),
            Expression::ArrayExpression(arr) => arr.elements.iter().any(|el| match el {
                oxc_ast::ast::ArrayExpressionElement::SpreadElement(sp) => {
                    self.expr_carries_test_context(&sp.argument, depth + 1)
                }
                other => other
                    .as_expression()
                    .is_some_and(|e| self.expr_carries_test_context(e, depth + 1)),
            }),
            Expression::NewExpression(ne) => ne.arguments.iter().any(|arg| {
                arg.as_expression()
                    .is_some_and(|e| self.expr_carries_test_context(e, depth + 1))
            }),
            Expression::TaggedTemplateExpression(tt) => tt
                .quasi
                .expressions
                .iter()
                .any(|e| self.expr_carries_test_context(e, depth + 1)),
            Expression::ConditionalExpression(c) => {
                self.expr_carries_test_context(&c.consequent, depth + 1)
                    || self.expr_carries_test_context(&c.alternate, depth + 1)
            }
            Expression::LogicalExpression(l) => {
                self.expr_carries_test_context(&l.left, depth + 1)
                    || self.expr_carries_test_context(&l.right, depth + 1)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .is_some_and(|last| self.expr_carries_test_context(last, depth + 1)),
            _ => false,
        }
    }

    fn expr_is_test_context(&self, expr: &Expression<'_>) -> bool {
        self.expr_is_test_context_inner(expr, 0)
    }

    fn expr_is_test_context_inner(&self, expr: &Expression<'_>, depth: usize) -> bool {
        if depth > 6 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|s| self.test_context_symbols.contains(&s)),
            Expression::StaticMemberExpression(m) => self
                .expr_root_ident_symbol(&m.object)
                .is_some_and(|s| self.test_context_container_symbols.contains(&s)),
            Expression::ComputedMemberExpression(m) => self
                .expr_root_ident_symbol(&m.object)
                .is_some_and(|s| self.test_context_container_symbols.contains(&s)),
            Expression::CallExpression(ce) => match unwrap_ts_and_parens(&ce.callee) {
                Expression::StaticMemberExpression(m) => self
                    .expr_root_ident_symbol(&m.object)
                    .is_some_and(|s| self.test_context_container_symbols.contains(&s)),
                Expression::ComputedMemberExpression(m) => self
                    .expr_root_ident_symbol(&m.object)
                    .is_some_and(|s| self.test_context_container_symbols.contains(&s)),
                _ => false,
            },
            Expression::ObjectExpression(obj) if self.uses_asymmetric_protected_ctor => {
                obj.properties.iter().any(|p| match p {
                    oxc_ast::ast::ObjectPropertyKind::SpreadProperty(sp) => {
                        self.expr_is_test_context_inner(&sp.argument, depth + 1)
                    }
                    oxc_ast::ast::ObjectPropertyKind::ObjectProperty(_)
                    | oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => false,
                })
            }
            Expression::ConditionalExpression(c) => {
                self.expr_is_test_context_inner(&c.consequent, depth + 1)
                    || self.expr_is_test_context_inner(&c.alternate, depth + 1)
            }
            Expression::LogicalExpression(l) => {
                self.expr_is_test_context_inner(&l.left, depth + 1)
                    || self.expr_is_test_context_inner(&l.right, depth + 1)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .is_some_and(|last| self.expr_is_test_context_inner(last, depth + 1)),
            _ => false,
        }
    }

    /// Returns `true` if a `{ expect: alias }` destructuring binding could plausibly receive a real
    /// `expect` function or Vitest `TestContext`, and `false` only when provenance statically proves
    /// the destructured source is an unmodified plain fixture/table object whose `expect` property
    /// is ordinary data (e.g. `const fixture = { expect: [1] }; const { expect: expected } = fixture;`).
    fn binding_property_expect_source_may_be_real_assertion(
        &self,
        bp_node_id: NodeId,
        runner_symbols: &HashMap<SymbolId, TestRegistrarKind>,
    ) -> bool {
        let mut cur = bp_node_id;
        for _ in 0..8 {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return true;
            }
            match self.nodes.kind(p) {
                AstKind::ObjectPattern(_)
                | AstKind::AssignmentPattern(_)
                | AstKind::BindingRestElement(_) => {
                    cur = p;
                }
                AstKind::VariableDeclarator(vd) => {
                    let Some(init) = &vd.init else {
                        return true;
                    };
                    return self.expr_may_carry_real_expect_prop(init, 0);
                }
                AstKind::FormalParameter(_) => {
                    // Check for `test.each([{ expect: [1] }])('case', ({ expect: expected }) => ...)`
                    // where every row in the table literal is a plain object with non-expect data.
                    let mut anc = p;
                    for _ in 0..6 {
                        let gp = self.nodes.parent_id(anc);
                        if gp == anc {
                            break;
                        }
                        if let AstKind::CallExpression(outer_call) = self.nodes.kind(gp)
                            && let Some((TestRegistrarKind::EachTableOnly, false)) =
                                self.callee_test_registrar_kind(&outer_call.callee, runner_symbols)
                        {
                            let each_call_opt = match unwrap_ts_and_parens(&outer_call.callee) {
                                Expression::CallExpression(each_call) => Some(each_call),
                                Expression::Identifier(alias_id) => {
                                    self.ref_symbol(alias_id).and_then(|sym| {
                                        if let AstKind::VariableDeclarator(vd) =
                                            self.nodes.kind(self.scoping.symbol_declaration(sym))
                                            && let Some(init) = &vd.init
                                            && let Expression::CallExpression(each_call) =
                                                unwrap_ts_and_parens(init)
                                        {
                                            Some(each_call)
                                        } else {
                                            None
                                        }
                                    })
                                }
                                _ => None,
                            };
                            if let Some(each_call) = each_call_opt
                                && let Some(table_arg) =
                                    each_call.arguments.first().and_then(|a| a.as_expression())
                                && let Expression::ArrayExpression(arr) =
                                    unwrap_ts_and_parens(table_arg)
                                && arr.elements.iter().all(|el| {
                                    el.as_expression().is_some_and(|e| {
                                        !self.expr_may_carry_real_expect_prop(e, 0)
                                    })
                                })
                            {
                                return false;
                            }
                        }
                        anc = gp;
                    }
                    return true;
                }
                _ => return true,
            }
        }
        true
    }

    fn expr_may_carry_real_expect_prop(&self, expr: &Expression<'_>, depth: usize) -> bool {
        if depth > 6 {
            return true;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    match prop {
                        oxc_ast::ast::ObjectPropertyKind::SpreadProperty(_) => return true,
                        oxc_ast::ast::ObjectPropertyKind::ObjectProperty(op) => {
                            if op.key.is_computed() {
                                return true;
                            }
                            if static_property_key_name(&op.key, self.source).as_deref()
                                == Some("expect")
                                && self.value_may_be_real_expect(&op.value)
                            {
                                return true;
                            }
                        }
                        oxc_ast::ast::ObjectPropertyKind::MethodProperty(mp) => {
                            if mp.key.is_computed()
                                || static_property_key_name(&mp.key, self.source).as_deref()
                                    == Some("expect")
                            {
                                return true;
                            }
                        }
                    }
                }
                false
            }
            Expression::Identifier(id) => {
                let Some(sym) = self.ref_symbol(id) else {
                    return true;
                };
                if self.test_context_symbols.contains(&sym)
                    || self.vitest_namespace_symbols.contains(&sym)
                    || self.imported_assertion_symbols.contains(&sym)
                {
                    return true;
                }
                if self
                    .scoping
                    .get_resolved_references(sym)
                    .any(|r| r.is_write())
                {
                    return true;
                }
                let decl = self.scoping.symbol_declaration(sym);
                let AstKind::VariableDeclarator(vd) = self.nodes.kind(decl) else {
                    return true;
                };
                let Some(init) = &vd.init else {
                    return true;
                };
                self.expr_may_carry_real_expect_prop(init, depth + 1)
            }
            _ => true,
        }
    }

    fn value_may_be_real_expect(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::NumericLiteral(_)
            | Expression::StringLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::RegExpLiteral(_)
            | Expression::TemplateLiteral(_) => false,
            Expression::ArrayExpression(arr) => arr.elements.iter().any(|el| {
                el.as_expression()
                    .is_none_or(|e| self.value_may_be_real_expect(e))
            }),
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| match p {
                oxc_ast::ast::ObjectPropertyKind::SpreadProperty(_)
                | oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => true,
                oxc_ast::ast::ObjectPropertyKind::ObjectProperty(op) => {
                    self.value_may_be_real_expect(&op.value)
                }
            }),
            _ => true,
        }
    }

    fn expr_is_expect_like(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => {
                id.name.as_str() == "expect"
                    || self.ref_symbol(id).is_some_and(|s| {
                        self.imported_expect_symbols.contains(&s)
                            || self.expect_alias_symbols.contains(&s)
                    })
            }
            Expression::StaticMemberExpression(m) => m.property.name.as_str() == "expect",
            Expression::ComputedMemberExpression(m) => {
                static_string_literal(&m.expression, self.source)
                    .is_some_and(|(k, _)| k == "expect")
            }
            _ => false,
        }
    }

    fn binding_property_static_key(
        &self,
        bp: &oxc_ast::ast::BindingProperty<'_>,
    ) -> Option<String> {
        if bp.key.is_computed() {
            bp.key
                .as_expression()
                .and_then(|e| static_string_literal(e, self.source))
                .map(|(k, _)| k)
        } else {
            static_property_key_name(&bp.key, self.source)
        }
    }

    fn assign_target_property_static_key(
        &self,
        ap: &oxc_ast::ast::AssignmentTargetPropertyProperty<'_>,
    ) -> Option<String> {
        if ap.name.is_computed() {
            ap.name
                .as_expression()
                .and_then(|e| static_string_literal(e, self.source))
                .map(|(k, _)| k)
        } else {
            static_property_key_name(&ap.name, self.source)
        }
    }

    fn destructure_parent_is_expect_like(&self, prop_node_id: NodeId) -> bool {
        let mut cur = self.nodes.parent_id(prop_node_id);
        for _ in 0..4 {
            match self.nodes.kind(cur) {
                AstKind::ObjectPattern(_) | AstKind::AssignmentPattern(_) => {
                    let parent = self.nodes.parent_id(cur);
                    if parent == cur {
                        return false;
                    }
                    cur = parent;
                }
                AstKind::VariableDeclarator(vd) => {
                    return vd
                        .init
                        .as_ref()
                        .is_some_and(|init| self.expr_is_expect_like(init));
                }
                _ => return false,
            }
        }
        false
    }

    fn assign_destructure_parent_is_expect_like(&self, prop_node_id: NodeId) -> bool {
        let mut cur = self.nodes.parent_id(prop_node_id);
        for _ in 0..4 {
            match self.nodes.kind(cur) {
                AstKind::ObjectAssignmentTarget(_) => {
                    let parent = self.nodes.parent_id(cur);
                    if parent == cur {
                        return false;
                    }
                    cur = parent;
                }
                AstKind::AssignmentExpression(assign) => {
                    return self.expr_is_expect_like(&assign.right);
                }
                _ => return false,
            }
        }
        false
    }

    /// Returns `true` ONLY when `expr` is provably a pure non-global literal value
    /// (primitive literal, unresolved `undefined`, or plain object/array of literals).
    fn expr_has_proven_literal_provenance(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::StringLiteral(_)
            | Expression::RegExpLiteral(_) => true,
            Expression::Identifier(id) => {
                id.name.as_str() == "undefined" && self.ref_symbol(id).is_none()
            }
            Expression::TemplateLiteral(tpl) => tpl
                .expressions
                .iter()
                .all(|e| self.expr_has_proven_literal_provenance(e)),
            Expression::UnaryExpression(u) => {
                matches!(
                    u.operator,
                    UnaryOperator::UnaryPlus
                        | UnaryOperator::UnaryNegation
                        | UnaryOperator::LogicalNot
                        | UnaryOperator::BitwiseNot
                        | UnaryOperator::Void
                        | UnaryOperator::Typeof
                ) && self.expr_has_proven_literal_provenance(&u.argument)
            }
            Expression::BinaryExpression(b) => {
                self.expr_has_proven_literal_provenance(&b.left)
                    && self.expr_has_proven_literal_provenance(&b.right)
            }
            Expression::ArrayExpression(arr) => arr.elements.iter().all(|el| match el {
                oxc_ast::ast::ArrayExpressionElement::Elision(_) => true,
                oxc_ast::ast::ArrayExpressionElement::SpreadElement(_) => false,
                other => other
                    .as_expression()
                    .is_some_and(|e| self.expr_has_proven_literal_provenance(e)),
            }),
            Expression::ObjectExpression(obj) => obj.properties.iter().all(|prop| match prop {
                ObjectPropertyKind::SpreadProperty(_) | ObjectPropertyKind::MethodProperty(_) => {
                    false
                }
                ObjectPropertyKind::ObjectProperty(p) => {
                    !p.key.is_computed() && self.expr_has_proven_literal_provenance(&p.value)
                }
            }),
            Expression::CallExpression(call) if !call.optional => {
                self.call_has_proven_sfc_literal_provenance(call)
            }
            _ => false,
        }
    }

    /// Recognizes Svelte 5 compiler-provided value runes (`$state`, `$state.raw`, `$state.snapshot`,
    /// `$derived`, `$derived.by`, `$bindable`, `$props.id`) and Vue 3 `ref`/`shallowRef` imported
    /// from `vue`/`@vue/reactivity` ONLY in non-candidate Svelte/Vue contexts when initialized with
    /// proven literal provenance (or empty `undefined`).
    fn call_has_proven_sfc_literal_provenance(&self, call: &CallExpression<'_>) -> bool {
        if self.allow_svelte_runes {
            match unwrap_parens(&call.callee) {
                Expression::Identifier(id) if self.ref_symbol(id).is_none() => {
                    match id.name.as_str() {
                        "$state" | "$bindable" => {
                            return call.arguments.is_empty()
                                || (call.arguments.len() == 1
                                    && call.arguments[0].as_expression().is_some_and(|e| {
                                        self.expr_has_proven_literal_provenance(e)
                                    }));
                        }
                        "$derived" => {
                            return call.arguments.len() == 1
                                && call.arguments[0]
                                    .as_expression()
                                    .is_some_and(|e| self.expr_has_proven_literal_provenance(e));
                        }
                        _ => {}
                    }
                }
                Expression::StaticMemberExpression(m) if !m.optional => {
                    if let Expression::Identifier(obj) = unwrap_parens(&m.object)
                        && self.ref_symbol(obj).is_none()
                    {
                        match (obj.name.as_str(), m.property.name.as_str()) {
                            ("$state", "raw") => {
                                return call.arguments.is_empty()
                                    || (call.arguments.len() == 1
                                        && call.arguments[0].as_expression().is_some_and(|e| {
                                            self.expr_has_proven_literal_provenance(e)
                                        }));
                            }
                            ("$state", "snapshot") => {
                                return call.arguments.len() == 1
                                    && call.arguments[0].as_expression().is_some_and(|e| {
                                        self.expr_has_proven_literal_provenance(e)
                                    });
                            }
                            ("$props", "id") => {
                                return call.arguments.is_empty();
                            }
                            ("$derived", "by") => {
                                return call.arguments.len() == 1
                                    && call.arguments[0].as_expression().is_some_and(|e| {
                                        if let Expression::ArrowFunctionExpression(arrow) =
                                            unwrap_ts_and_parens(e)
                                            && !arrow.r#async
                                            && arrow.params.items.is_empty()
                                            && arrow.params.rest.is_none()
                                        {
                                            if let Some(body_expr) = arrow.body.as_expression() {
                                                return self
                                                    .expr_has_proven_literal_provenance(body_expr);
                                            }
                                            if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(
                                                body,
                                            ) = &arrow.body
                                                && body.statements.len() == 1
                                                && let Statement::ReturnStatement(ret) =
                                                    &body.statements[0]
                                                && let Some(arg) = &ret.argument
                                            {
                                                return self
                                                    .expr_has_proven_literal_provenance(arg);
                                            }
                                        }
                                        false
                                    });
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        if self.allow_vue_macros {
            let is_vue_ref_call = match unwrap_parens(&call.callee) {
                Expression::Identifier(id) => self
                    .ref_symbol(id)
                    .is_some_and(|s| self.vue_ref_symbols.contains(&s)),
                Expression::StaticMemberExpression(m) if !m.optional => {
                    matches!(m.property.name.as_str(), "ref" | "shallowRef")
                        && matches!(
                            unwrap_parens(&m.object),
                            Expression::Identifier(obj)
                                if self
                                    .ref_symbol(obj)
                                    .is_some_and(|s| self.vue_namespace_symbols.contains(&s))
                        )
                }
                _ => false,
            };
            if is_vue_ref_call {
                return call.arguments.is_empty()
                    || (call.arguments.len() == 1
                        && call.arguments[0]
                            .as_expression()
                            .is_some_and(|e| self.expr_has_proven_literal_provenance(e)));
            }
        }
        false
    }

    /// Recognizes Svelte 5 `$props()` and Vue 3 `<script setup>` `defineProps(...)` /
    /// `withDefaults(defineProps(...), ...)` / `defineModel(...)` initializers so local
    /// DOM-shadowing props (`let { window } = $props()`) are classified as `tainted_dom_symbols`
    /// (allowed for template rendering & confined reads, rejected on any mutation or escape).
    fn is_sfc_prop_or_model_macro_init(&self, init: &Expression<'_>) -> bool {
        let Expression::CallExpression(call) = unwrap_ts_and_parens(init) else {
            return false;
        };
        if call.optional {
            return false;
        }
        let Expression::Identifier(callee) = unwrap_parens(&call.callee) else {
            return false;
        };
        if self.ref_symbol(callee).is_some() {
            return false;
        }
        if self.allow_svelte_runes && callee.name.as_str() == "$props" && call.arguments.is_empty()
        {
            return true;
        }
        if self.allow_vue_macros {
            match callee.name.as_str() {
                "defineProps" | "defineModel" => return true,
                "withDefaults" => {
                    return call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .is_some_and(|first| {
                            matches!(
                                unwrap_ts_and_parens(first),
                                Expression::CallExpression(inner)
                                    if !inner.optional
                                        && matches!(
                                            unwrap_parens(&inner.callee),
                                            Expression::Identifier(id)
                                                if id.name.as_str() == "defineProps"
                                                    && self.ref_symbol(id).is_none()
                                        )
                            )
                        });
                }
                _ => {}
            }
        }
        false
    }

    // -----------------------------------------------------------------------
    // Pass 2: Fixpoint taint closure for derived aliases of local DOM params
    // -----------------------------------------------------------------------
    fn compute_dom_taint_closure(&mut self) {
        if self.tainted_dom_symbols.is_empty() {
            return;
        }
        loop {
            let mut added = false;
            for (node_id, node) in self.nodes.iter_enumerated() {
                if self.is_in_erased_ts_context(node_id) {
                    continue;
                }
                match node.kind() {
                    AstKind::VariableDeclarator(vd) => {
                        let Some(init) = &vd.init else {
                            continue;
                        };
                        if self.expr_references_tainted_dom(init)
                            && !self.expr_is_pure_scalar_result(init)
                        {
                            collect_binding_symbols(&vd.id, &mut |sym, _| {
                                if self.tainted_dom_symbols.insert(sym) {
                                    added = true;
                                }
                            });
                        }
                    }
                    AstKind::AssignmentPattern(ap) => {
                        if self.expr_references_tainted_dom(&ap.right)
                            && !self.expr_is_pure_scalar_result(&ap.right)
                        {
                            collect_binding_symbols(&ap.left, &mut |sym, _| {
                                if self.tainted_dom_symbols.insert(sym) {
                                    added = true;
                                }
                            });
                        }
                    }
                    AstKind::AssignmentExpression(assign) => {
                        if self.expr_references_tainted_dom(&assign.right)
                            && !self.expr_is_pure_scalar_result(&assign.right)
                            && let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left
                            && let Some(sym) = self.ref_symbol(id)
                            && self.tainted_dom_symbols.insert(sym)
                        {
                            added = true;
                        }
                    }
                    _ => {}
                }
            }
            if !added {
                break;
            }
        }
    }

    fn expr_references_tainted_dom(&self, expr: &Expression<'_>) -> bool {
        match expr {
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|sym| self.tainted_dom_symbols.contains(&sym)),
            Expression::ParenthesizedExpression(p) => {
                self.expr_references_tainted_dom(&p.expression)
            }
            Expression::TSAsExpression(e) => self.expr_references_tainted_dom(&e.expression),
            Expression::TSSatisfiesExpression(e) => self.expr_references_tainted_dom(&e.expression),
            Expression::TSTypeAssertion(e) => self.expr_references_tainted_dom(&e.expression),
            Expression::TSNonNullExpression(e) => self.expr_references_tainted_dom(&e.expression),
            Expression::TSInstantiationExpression(e) => {
                self.expr_references_tainted_dom(&e.expression)
            }
            Expression::StaticMemberExpression(m) => self.expr_references_tainted_dom(&m.object),
            Expression::ComputedMemberExpression(m) => {
                self.expr_references_tainted_dom(&m.object)
                    || self.expr_references_tainted_dom(&m.expression)
            }
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::StaticMemberExpression(m) => {
                    self.expr_references_tainted_dom(&m.object)
                }
                ChainElement::ComputedMemberExpression(m) => {
                    self.expr_references_tainted_dom(&m.object)
                        || self.expr_references_tainted_dom(&m.expression)
                }
                ChainElement::CallExpression(call) => {
                    self.expr_references_tainted_dom(&call.callee)
                        || call
                            .arguments
                            .iter()
                            .any(|a| self.arg_references_tainted_dom(a))
                }
                ChainElement::TSNonNullExpression(e) => {
                    self.expr_references_tainted_dom(&e.expression)
                }
                ChainElement::PrivateFieldExpression(m) => {
                    self.expr_references_tainted_dom(&m.object)
                }
            },
            Expression::CallExpression(call) => {
                self.expr_references_tainted_dom(&call.callee)
                    || call
                        .arguments
                        .iter()
                        .any(|a| self.arg_references_tainted_dom(a))
            }
            Expression::BinaryExpression(b) => {
                self.expr_references_tainted_dom(&b.left)
                    || self.expr_references_tainted_dom(&b.right)
            }
            Expression::LogicalExpression(l) => {
                self.expr_references_tainted_dom(&l.left)
                    || self.expr_references_tainted_dom(&l.right)
            }
            Expression::ConditionalExpression(c) => {
                self.expr_references_tainted_dom(&c.test)
                    || self.expr_references_tainted_dom(&c.consequent)
                    || self.expr_references_tainted_dom(&c.alternate)
            }
            Expression::UnaryExpression(u) => self.expr_references_tainted_dom(&u.argument),
            Expression::AssignmentExpression(a) => self.expr_references_tainted_dom(&a.right),
            Expression::AwaitExpression(a) => self.expr_references_tainted_dom(&a.argument),
            Expression::SequenceExpression(s) => s
                .expressions
                .iter()
                .any(|e| self.expr_references_tainted_dom(e)),
            Expression::ArrayExpression(arr) => arr.elements.iter().any(|el| {
                el.as_expression()
                    .is_some_and(|e| self.expr_references_tainted_dom(e))
            }),
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| match p {
                ObjectPropertyKind::ObjectProperty(op) => {
                    self.expr_references_tainted_dom(&op.value)
                }
                ObjectPropertyKind::MethodProperty(_) => false,
                ObjectPropertyKind::SpreadProperty(sp) => {
                    self.expr_references_tainted_dom(&sp.argument)
                }
            }),
            _ => false,
        }
    }

    fn arg_references_tainted_dom(&self, arg: &Argument<'_>) -> bool {
        match arg {
            Argument::SpreadElement(sp) => self.expr_references_tainted_dom(&sp.argument),
            other => other
                .as_expression()
                .is_some_and(|e| self.expr_references_tainted_dom(e)),
        }
    }

    /// Returns `true` when `expr` is guaranteed to evaluate to a scalar primitive
    /// (number/boolean/string) without leaking any tainted object reference.
    fn expr_is_pure_scalar_result(&self, expr: &Expression<'_>) -> bool {
        match unwrap_parens(expr) {
            Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::StringLiteral(_) => true,
            Expression::BinaryExpression(_) => true,
            Expression::UnaryExpression(u) => matches!(
                u.operator,
                UnaryOperator::UnaryPlus
                    | UnaryOperator::UnaryNegation
                    | UnaryOperator::LogicalNot
                    | UnaryOperator::BitwiseNot
                    | UnaryOperator::Typeof
                    | UnaryOperator::Void
            ),
            Expression::ConditionalExpression(c) => {
                // Only pure scalar if BOTH branches are pure scalars (blocks `d === null ? g : g`)
                self.expr_is_pure_scalar_result(&c.consequent)
                    && self.expr_is_pure_scalar_result(&c.alternate)
            }
            Expression::LogicalExpression(l) => {
                // Only pure scalar if BOTH sides are pure scalars (blocks `d !== null && g`)
                self.expr_is_pure_scalar_result(&l.left)
                    && self.expr_is_pure_scalar_result(&l.right)
            }
            Expression::CallExpression(call) => self.call_returns_guaranteed_scalar(call),
            _ => false,
        }
    }

    fn call_returns_guaranteed_scalar(&self, call: &CallExpression<'_>) -> bool {
        match unwrap_parens(&call.callee) {
            Expression::StaticMemberExpression(member) => {
                // `Math.max(...)`, `Math.min(...)`, `Date.parse(...)` (unshadowed global)
                if let Expression::Identifier(obj) = unwrap_parens(&member.object)
                    && self.ref_symbol(obj).is_none()
                    && matches!(obj.name.as_str(), "Math" | "Number" | "Date")
                {
                    return true;
                }
                // Pure value methods (`s.getTime()`, `p.startsWith(prefix)`, etc.)
                SAFE_PURE_VALUE_METHODS.contains(&member.property.name.as_str())
            }
            Expression::Identifier(id) => {
                self.ref_symbol(id).is_none()
                    && matches!(
                        id.name.as_str(),
                        "Number"
                            | "String"
                            | "Boolean"
                            | "parseInt"
                            | "parseFloat"
                            | "isNaN"
                            | "isFinite"
                    )
            }
            _ => false,
        }
    }

    // -----------------------------------------------------------------------
    // Pass 3: Validate `vi.*` calls and register stubbed globals / spies
    // -----------------------------------------------------------------------
    fn validate_runner_helper_calls(&mut self) {
        let helper_name = self.profile.runner_helper_name();

        for (node_id, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(node_id) {
                continue;
            }
            let AstKind::CallExpression(call) = node.kind() else {
                continue;
            };
            let Expression::StaticMemberExpression(member) = unwrap_parens(&call.callee) else {
                continue;
            };
            let method = member.property.name.as_str();

            // Block `<anything>.mock('<assertion-or-loader-module>', ...)` everywhere (e.g. `jest.mock('vitest', ...)`).
            if matches!(method, "mock" | "doMock" | "unmock" | "doUnmock")
                && let Some(first_arg) = call.arguments.first().and_then(|a| a.as_expression())
                && let Some((spec, _)) = static_string_literal(first_arg, self.source)
                && (self.profile.is_trusted_assertion_module(&spec)
                    || self.profile.is_assertion_module_subpath_or_query(&spec)
                    || is_dangerous_js_loader_module(&spec))
            {
                self.rejected = true;
                return;
            }

            // Check if receiver is `vi`, `globalThis.vi`, `window.vi`, or fluent chain from `vi.<safeMethod>()`.
            let is_direct_vi = self.is_vi_receiver(&member.object);
            let is_fluent_vi = !is_direct_vi && self.is_fluent_chainable_vi_expr(&member.object);

            if !is_direct_vi && !is_fluent_vi {
                continue;
            }

            // In candidates, forbidden `vi.*` mutation methods are strictly rejected.
            if self.is_candidate && CANDIDATE_FORBIDDEN_VI_METHODS.contains(&method) {
                self.rejected = true;
                return;
            }

            // Fluent chaining is ONLY allowed between safe chainable methods (`vi.useFakeTimers().setSystemTime(0)`),
            // or terminated by a value/Promise-returning helper (`vi.useFakeTimers().advanceTimersByTimeAsync(100)`,
            // `vi.useFakeTimers().getTimerCount()`), NEVER into `.stubGlobal`, `.mock`, `.spyOn`, `.fn`, etc.
            if is_fluent_vi
                && !ALLOWED_VI_CHAINABLE_METHODS.contains(&method)
                && !ALLOWED_VI_VALUE_METHODS.contains(&method)
            {
                self.rejected = true;
                return;
            }

            // Validate each `vi.<method>(...)` category.
            if method == "fn" {
                if self.vi_chain_has_dangerous_continuation(node_id, true) {
                    self.rejected = true;
                    return;
                }
                self.validated_vi_call_nodes.insert(node_id);
                continue;
            }

            if ALLOWED_VI_VALUE_METHODS.contains(&method) {
                if self.vi_chain_has_dangerous_continuation(node_id, false) {
                    self.rejected = true;
                    return;
                }
                self.validated_vi_call_nodes.insert(node_id);
                continue;
            }

            if ALLOWED_VI_CHAINABLE_METHODS.contains(&method) {
                // Must be in discarded statement position (or continued ONLY by another chainable `vi` method
                // whose outermost call is in discarded statement position).
                if !self.vi_chainable_call_is_unescaped(node_id) {
                    self.rejected = true;
                    return;
                }
                self.validated_vi_call_nodes.insert(node_id);
                continue;
            }

            if method == "stubEnv" {
                if !self.call_is_unescaped_statement(node_id) {
                    self.rejected = true;
                    return;
                }
                // All arguments to `vi.stubEnv` must be non-evaluative constants/literals/simple idents.
                if call.arguments.len() < 2
                    || !call.arguments.iter().all(|a| {
                        a.as_expression()
                            .is_some_and(|e| self.expr_is_safe_non_evaluative_arg(e))
                    })
                {
                    self.rejected = true;
                    return;
                }
                self.validated_vi_call_nodes.insert(node_id);
                continue;
            }

            if matches!(method, "unstubAllGlobals" | "unstubAllEnvs") {
                if !self.call_is_unescaped_statement(node_id) {
                    self.rejected = true;
                    return;
                }
                self.validated_vi_call_nodes.insert(node_id);
                continue;
            }

            if matches!(method, "mock" | "doMock" | "unmock" | "doUnmock") {
                if !self.call_is_unescaped_statement(node_id) {
                    self.rejected = true;
                    return;
                }
                let Some(first_arg) = call.arguments.first().and_then(|a| a.as_expression()) else {
                    self.rejected = true;
                    return;
                };
                let Some((spec, escaped)) = static_string_literal(first_arg, self.source) else {
                    self.rejected = true;
                    return;
                };
                if escaped
                    || self.profile.is_trusted_assertion_module(&spec)
                    || self.profile.is_assertion_module_subpath_or_query(&spec)
                    || is_dangerous_js_loader_module(&spec)
                {
                    self.rejected = true;
                    return;
                }
                self.validated_vi_call_nodes.insert(node_id);
                continue;
            }

            if method == "mocked" {
                if !self.validate_vi_mocked_call(node_id, call) {
                    self.rejected = true;
                    return;
                }
                self.validated_vi_call_nodes.insert(node_id);
                continue;
            }

            if method == "spyOn" {
                if !self.validate_vi_spy_on_call(node_id, call) {
                    self.rejected = true;
                    return;
                }
                self.validated_vi_call_nodes.insert(node_id);
                continue;
            }

            if method == "stubGlobal" {
                if !self.validate_vi_stub_global_call(node_id, call) {
                    self.rejected = true;
                    return;
                }
                self.validated_vi_call_nodes.insert(node_id);
                continue;
            }

            // Any other `vi.<unknown>(...)` (e.g. `vi.hoisted(...)`, `vi.isFakeTimers().constructor(...)`,
            // `vi.resetModules(...)`, etc.): fail closed!
            let _ = helper_name;
            self.rejected = true;
            return;
        }
    }

    fn is_fluent_chainable_vi_expr(&self, expr: &Expression<'_>) -> bool {
        let Expression::CallExpression(call) = unwrap_parens(expr) else {
            return false;
        };
        let Expression::StaticMemberExpression(member) = unwrap_parens(&call.callee) else {
            return false;
        };
        if !ALLOWED_VI_CHAINABLE_METHODS.contains(&member.property.name.as_str()) {
            return false;
        }
        self.is_vi_receiver(&member.object) || self.is_fluent_chainable_vi_expr(&member.object)
    }

    /// Walks up from a chainable `vi.<method>()` call: allows fluent chaining into other
    /// `ALLOWED_VI_CHAINABLE_METHODS`, then requires the outermost call to be unescaped.
    fn vi_chainable_call_is_unescaped(&self, call_node_id: NodeId) -> bool {
        let mut cur = call_node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_) => {
                    cur = parent_id;
                }
                AstKind::StaticMemberExpression(m) => {
                    let prop = m.property.name.as_str();
                    let gp = self.nodes.parent_id(parent_id);
                    let is_direct_call = gp != parent_id
                        && matches!(
                            self.nodes.kind(gp),
                            AstKind::CallExpression(call)
                                if expr_span(unwrap_parens(&call.callee)) == m.span
                        );
                    if is_direct_call && ALLOWED_VI_CHAINABLE_METHODS.contains(&prop) {
                        cur = gp;
                        continue;
                    }
                    // A terminal value/Promise-returning helper (e.g. `vi.useFakeTimers().advanceTimersByTimeAsync(100)`
                    // or `vi.useFakeTimers().getTimerCount()`) consumes the `vi` namespace without returning it;
                    // its own continuation is validated by the `ALLOWED_VI_VALUE_METHODS` branch.
                    if is_direct_call && ALLOWED_VI_VALUE_METHODS.contains(&prop) {
                        return true;
                    }
                    return false;
                }
                _ => return self.call_is_unescaped_statement(cur),
            }
        }
    }

    /// Returns `true` ONLY if the expression at `node_id` has its return value discarded:
    /// - directly in an `ExpressionStatement` (optionally wrapped in parens, `void`, or `await`), OR
    /// - directly as the concise body of an arrow passed as arg 0 to a trusted lifecycle hook
    ///   (`beforeEach(() => vi.clearAllMocks(), 1000)`).
    fn call_is_unescaped_statement(&self, node_id: NodeId) -> bool {
        let mut cur = node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_) | AstKind::AwaitExpression(_) => {
                    cur = parent_id;
                }
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Void => {
                    cur = parent_id;
                }
                AstKind::ExpressionStatement(_) => return true,
                AstKind::ArrowFunctionExpression(arrow) => {
                    // Concise arrow expression body (`() => vi.clearAllMocks()`)
                    if arrow.body.as_expression().is_some() {
                        return self.arrow_is_trusted_lifecycle_hook_arg(parent_id);
                    }
                    return false;
                }
                _ => return false,
            }
        }
    }

    fn arrow_is_trusted_lifecycle_hook_arg(&self, arrow_node_id: NodeId) -> bool {
        let mut cur = arrow_node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_) => cur = parent_id,
                AstKind::CallExpression(call) => {
                    // Arrow must be the first argument of a trusted lifecycle hook call
                    // AND that lifecycle hook call itself must be a statement (not `const v = beforeEach(...)`)!
                    let is_first_arg = call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .is_some_and(|e| expr_span(e) == self.nodes.kind(cur).span());
                    if !is_first_arg {
                        return false;
                    }
                    let is_trusted_hook = match unwrap_parens(&call.callee) {
                        Expression::Identifier(id) => self.is_trusted_lifecycle_ident(id),
                        Expression::StaticMemberExpression(m) => {
                            self.profile
                                .lifecycle_hook_names()
                                .contains(&m.property.name.as_str())
                                && matches!(
                                    unwrap_parens(&m.object),
                                    Expression::Identifier(id)
                                        if self
                                            .ref_symbol(id)
                                            .is_some_and(|sym| {
                                                self.vitest_namespace_symbols.contains(&sym)
                                            })
                                )
                        }
                        _ => false,
                    };
                    return is_trusted_hook && self.call_is_unescaped_statement(parent_id);
                }
                _ => return false,
            }
        }
    }

    fn vi_chain_has_dangerous_continuation(
        &self,
        start_node_id: NodeId,
        allow_local_mock_impl: bool,
    ) -> bool {
        let mut cur = start_node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSTypeAssertion(_)
                | AstKind::TSNonNullExpression(_)
                | AstKind::ChainExpression(_) => {
                    cur = parent_id;
                }
                AstKind::StaticMemberExpression(m) => {
                    if expr_span(&m.object) != self.nodes.kind(cur).span() {
                        return false;
                    }
                    let prop = m.property.name.as_str();
                    let is_allowed_local_mock = allow_local_mock_impl
                        && matches!(
                            prop,
                            "mockReturnThis"
                                | "mockImplementation"
                                | "mockImplementationOnce"
                                | "mockResolvedValue"
                                | "mockResolvedValueOnce"
                                | "mockReturnValue"
                                | "mockReturnValueOnce"
                                | "mockRejectedValue"
                                | "mockRejectedValueOnce"
                                | "mockClear"
                                | "mockReset"
                                | "mockRestore"
                                | "mockName"
                                | "mock"
                        );
                    if !is_allowed_local_mock
                        && (is_dangerous_global_chain_member(prop)
                            || matches!(
                                prop,
                                "stubGlobal"
                                    | "stubEnv"
                                    | "unstubAllGlobals"
                                    | "unstubAllEnvs"
                                    | "spyOn"
                                    | "mock"
                                    | "doMock"
                                    | "unmock"
                                    | "doUnmock"
                            ))
                    {
                        return true;
                    }
                    cur = parent_id;
                }
                AstKind::ComputedMemberExpression(m) => {
                    if expr_span(&m.object) != self.nodes.kind(cur).span() {
                        return false;
                    }
                    // Reject any computed indexing on `vi.*` results
                    return true;
                }
                AstKind::CallExpression(call) => {
                    if expr_span(&call.callee) != self.nodes.kind(cur).span() {
                        return false;
                    }
                    cur = parent_id;
                }
                _ => return false,
            }
        }
    }

    fn expr_is_safe_non_evaluative_arg(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::StringLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::BigIntLiteral(_) => true,
            Expression::Identifier(id) => !is_global_object_name(id.name.as_str()),
            Expression::TemplateLiteral(tpl) => tpl
                .expressions
                .iter()
                .all(|e| self.expr_is_safe_non_evaluative_arg(e)),
            Expression::ObjectExpression(obj) => obj.properties.iter().all(|p| match p {
                ObjectPropertyKind::ObjectProperty(op) => {
                    !op.key.is_computed() && self.expr_is_safe_non_evaluative_arg(&op.value)
                }
                ObjectPropertyKind::MethodProperty(_) | ObjectPropertyKind::SpreadProperty(_) => {
                    false
                }
            }),
            _ => false,
        }
    }

    fn validate_vi_mocked_call(&mut self, node_id: NodeId, call: &CallExpression<'a>) -> bool {
        if call.arguments.is_empty() || call.arguments.len() > 2 {
            return false;
        }
        let Some(target) = call.arguments[0].as_expression() else {
            return false;
        };
        // Target must be a plain identifier or safe static dot-member chain (e.g. `api.fetchUser`),
        // never a global object, protected binding, tainted DOM alias, or dangerous member.
        let Some(target_spy_key) = self.safe_vi_mocked_target_key(target) else {
            return false;
        };
        // Optional 2nd arg (options) must be non-evaluative (e.g. `{ deep: true }` or `true`).
        if let Some(opt_arg) = call.arguments.get(1) {
            let Some(opt_expr) = opt_arg.as_expression() else {
                return false;
            };
            if !self.expr_is_safe_non_evaluative_arg(opt_expr) {
                return false;
            }
        }

        // Check how `vi.mocked(target)` is consumed by its parent:
        // Case 1: `vi.mocked(f).<SAFE_MOCK_CONFIG_METHOD>(...)` (without dangerous continuation!)
        // Case 2: `expect(vi.mocked(f)).<matcher>(...)` or `expect(vi.mocked(f).mock.calls[.length]).<matcher>(...)`
        let parent_id = self.nodes.parent_id(node_id);
        match self.nodes.kind(parent_id) {
            AstKind::StaticMemberExpression(m) => {
                let prop = m.property.name.as_str();
                if prop == "mock" {
                    // Only allowed inside trusted `expect(vi.mocked(f).mock.calls[.length]).<matcher>(...)`
                    return self.vi_mocked_dot_mock_is_inside_trusted_expect(parent_id);
                }
                if SAFE_MOCK_CONFIG_METHODS.contains(&prop) || prop == "mockReturnThis" {
                    let gp_id = self.nodes.parent_id(parent_id);
                    if let AstKind::CallExpression(cfg_call) = self.nodes.kind(gp_id) {
                        // Block `.mockReturnThis()` / unsafe `.mockImplementation` on global spies!
                        if target_spy_key
                            .as_deref()
                            .is_some_and(|k| self.global_spies.contains(k))
                            && (prop == "mockReturnThis"
                                || !self.mock_config_call_is_safe_for_global(prop, cfg_call))
                        {
                            return false;
                        }
                        return !self.vi_chain_has_dangerous_continuation(gp_id, false);
                    }
                }
                false
            }
            AstKind::CallExpression(parent_call) => {
                self.is_trusted_expect_call_with_arg(parent_id, parent_call, node_id)
            }
            _ => false,
        }
    }

    fn vi_mocked_dot_mock_is_inside_trusted_expect(&self, dot_mock_node_id: NodeId) -> bool {
        // Expect `.calls` / `.results` / `.lastCall` (optionally `.length`), then directly arg 0 of trusted `expect(...)` with matcher!
        let p1 = self.nodes.parent_id(dot_mock_node_id);
        let AstKind::StaticMemberExpression(m1) = self.nodes.kind(p1) else {
            return false;
        };
        if !matches!(m1.property.name.as_str(), "calls" | "results" | "lastCall") {
            return false;
        }
        let mut cur = p1;
        let p2 = self.nodes.parent_id(cur);
        if let AstKind::StaticMemberExpression(m2) = self.nodes.kind(p2) {
            if m2.property.name.as_str() == "length" {
                cur = p2;
            } else {
                return false;
            }
        }
        let expect_call_id = self.nodes.parent_id(cur);
        if let AstKind::CallExpression(call) = self.nodes.kind(expect_call_id) {
            return self.is_trusted_expect_call_with_arg(expect_call_id, call, cur);
        }
        false
    }

    /// Returns `true` iff `call` is a trusted `expect(<arg>)` whose result is directly chained
    /// into an assertion matcher call (NOT `const e = expect(...)` and NOT `.constructor(...)`).
    fn is_trusted_expect_call_with_arg(
        &self,
        call_node_id: NodeId,
        call: &CallExpression<'_>,
        arg_node_id: NodeId,
    ) -> bool {
        let Expression::Identifier(callee) = unwrap_parens(&call.callee) else {
            return false;
        };
        if !self.is_trusted_expect_ident(callee) {
            return false;
        }
        let arg_span = self.nodes.kind(arg_node_id).span();
        if !call
            .arguments
            .first()
            .and_then(|a| a.as_expression())
            .is_some_and(|e| expr_span(e) == arg_span)
        {
            return false;
        }
        self.expect_call_ends_in_safe_matcher(call_node_id)
    }

    fn expect_call_ends_in_safe_matcher(&self, expect_call_node_id: NodeId) -> bool {
        let mut cur = expect_call_node_id;
        let mut steps = 0usize;
        while steps < 12 {
            steps += 1;
            let parent_id = self.nodes.parent_id(cur);
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_) => cur = parent_id,
                AstKind::StaticMemberExpression(m) => {
                    let prop = m.property.name.as_str();
                    if is_dangerous_global_chain_member(prop) || prop == "extend" {
                        return false;
                    }
                    // Check for terminal matcher invocation BEFORE advancing as a chain modifier
                    // so dual-purpose Chai matchers like `.to.be.a('string')` / `.an('object')` work!
                    let gp_id = self.nodes.parent_id(parent_id);
                    if gp_id != parent_id
                        && let AstKind::CallExpression(call) = self.nodes.kind(gp_id)
                        && expr_span(&call.callee) == self.nodes.kind(parent_id).span()
                    {
                        return !self.vi_chain_has_dangerous_continuation(gp_id, false);
                    }
                    if EXPECT_CHAIN_MODIFIERS.contains(&prop) {
                        cur = parent_id;
                        continue;
                    }
                    if CHAI_TERMINAL_ASSERTION_GETTERS.contains(&prop) {
                        // Allow chaining further through Chai modifiers (e.g. `.to.exist.and.to.equal(1)`).
                        if gp_id != parent_id
                            && let AstKind::StaticMemberExpression(next_m) = self.nodes.kind(gp_id)
                            && expr_span(unwrap_parens(&next_m.object)) == m.span
                            && EXPECT_CHAIN_MODIFIERS.contains(&next_m.property.name.as_str())
                        {
                            cur = parent_id;
                            continue;
                        }
                        // Otherwise the getter must terminate an unescaped assertion statement
                        // (e.g. `expect(val).to.be.true;` or `test('ok', () => expect(val).to.be.empty)`).
                        return self.chai_getter_is_unescaped(parent_id);
                    }
                    return false;
                }
                _ => return false,
            }
        }
        false
    }

    fn chai_getter_is_unescaped(&self, getter_node_id: NodeId) -> bool {
        let mut cur = getter_node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_) | AstKind::AwaitExpression(_) => {
                    cur = parent_id;
                }
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Void => {
                    cur = parent_id;
                }
                AstKind::ExpressionStatement(_) => return true,
                AstKind::ArrowFunctionExpression(arrow) => {
                    if arrow.body.as_expression().is_some() {
                        return self.arrow_is_trusted_lifecycle_hook_arg(parent_id)
                            || self.arrow_is_trusted_test_callback_arg(parent_id);
                    }
                    return false;
                }
                _ => return false,
            }
        }
    }

    fn arrow_is_trusted_test_callback_arg(&self, arrow_node_id: NodeId) -> bool {
        let mut cur = arrow_node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_) => cur = parent_id,
                AstKind::CallExpression(call) => {
                    let is_arg = call
                        .arguments
                        .iter()
                        .filter_map(|a| a.as_expression())
                        .any(|e| expr_span(e) == self.nodes.kind(cur).span());
                    if !is_arg {
                        return false;
                    }
                    let is_test_call = self
                        .callee_test_registrar_kind(&call.callee, &self.runner_symbols)
                        .is_some();
                    return is_test_call && self.call_is_unescaped_statement(parent_id);
                }
                _ => return false,
            }
        }
    }

    fn validate_vi_spy_on_call(&mut self, node_id: NodeId, call: &CallExpression<'a>) -> bool {
        if call.arguments.len() < 2 || call.arguments.len() > 3 {
            return false;
        }
        let Some(target) = call.arguments[0].as_expression() else {
            return false;
        };
        let Some(prop_expr) = call.arguments[1].as_expression() else {
            return false;
        };
        let Some((prop_name, escaped)) = static_string_literal(prop_expr, self.source) else {
            return false;
        };
        if escaped || prop_name.is_empty() || is_protected_js_global_stub_target(&prop_name) {
            return false;
        }
        if is_dangerous_computed_key(&prop_name) {
            return false;
        }
        // Optional 3rd arg (`'get'` | `'set'`) must be a plain string literal (no IIFE!).
        if let Some(acc) = call.arguments.get(2) {
            let Some(acc_expr) = acc.as_expression() else {
                return false;
            };
            let Some((acc_str, acc_esc)) = static_string_literal(acc_expr, self.source) else {
                return false;
            };
            if acc_esc || !matches!(acc_str.as_str(), "get" | "set") {
                return false;
            }
        }

        let is_global_target = self.is_unresolved_global_object(target);
        if is_global_target {
            // Mark the target node so Pass 4 doesn't flag `window` / `globalThis` inside `vi.spyOn(window, ...)`.
            if let Expression::Identifier(id) = unwrap_parens(target) {
                self.validated_spy_global_nodes.insert(id.node_id());
            }
            self.global_spies.insert(prop_name);
        }

        // Check continuation of `vi.spyOn(...)`:
        // - Never `.constructor(...)` or computed bracket!
        // - Must end in discarded statement position (optionally after safe mock config calls).
        let mut cur = node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_) => cur = parent_id,
                AstKind::StaticMemberExpression(m) => {
                    let prop = m.property.name.as_str();
                    if prop == "mockReturnThis" && is_global_target {
                        return false;
                    }
                    if !SAFE_MOCK_CONFIG_METHODS.contains(&prop)
                        && !(prop == "mockReturnThis" && !is_global_target)
                    {
                        return false;
                    }
                    let gp_id = self.nodes.parent_id(parent_id);
                    let AstKind::CallExpression(cfg_call) = self.nodes.kind(gp_id) else {
                        return false;
                    };
                    if is_global_target && !self.mock_config_call_is_safe_for_global(prop, cfg_call)
                    {
                        return false;
                    }
                    cur = gp_id;
                }
                _ => return self.call_is_unescaped_statement(cur),
            }
        }
    }

    fn validate_vi_stub_global_call(&mut self, node_id: NodeId, call: &CallExpression<'a>) -> bool {
        if !self.call_is_unescaped_statement(node_id) {
            return false;
        }
        if call.arguments.len() != 2 {
            return false;
        }
        let Some(name_expr) = call.arguments[0].as_expression() else {
            return false;
        };
        let Some((stub_name, escaped)) = static_string_literal(name_expr, self.source) else {
            return false;
        };
        if escaped || stub_name.is_empty() || is_protected_js_global_stub_target(&stub_name) {
            return false;
        }
        let Some(val_expr) = call.arguments[1].as_expression() else {
            return false;
        };

        if !self.validate_stub_global_value(val_expr) {
            return false;
        }

        self.stubbed_globals.insert(stub_name);
        true
    }

    fn validate_stub_global_value(&mut self, expr: &Expression<'a>) -> bool {
        let unwrapped = unwrap_ts_and_parens(expr);
        // Case A: local non-exported `const` mock variable (e.g. `const mockFetch = vi.fn(); vi.stubGlobal('fetch', mockFetch);`)
        if let Expression::Identifier(id) = unwrapped {
            if id.name.as_str() == "undefined" && self.ref_symbol(id).is_none() {
                return true;
            }
            let Some(sym) = self.ref_symbol(id) else {
                return false;
            };
            return self.validate_stub_global_const_symbol(sym);
        }
        self.expr_is_safe_stub_global_inline(unwrapped)
    }

    fn validate_stub_global_const_symbol(&mut self, sym: SymbolId) -> bool {
        if self.validated_stub_const_symbols.contains_key(&sym) {
            return true;
        }
        let flags = self.scoping.symbol_flags(sym);
        // Must be a `const` variable (never parameter, import, function, let, var).
        if !flags.contains(SymbolFlags::ConstVariable) {
            return false;
        }
        let decl_node_id = self.scoping.symbol_declaration(sym);

        // Must NOT be exported (`export const f = vi.fn();`, `export { f };`, or `export default f;`).
        for kind in self.nodes.ancestor_kinds(decl_node_id) {
            match kind {
                AstKind::ExportDeclaration(_)
                | AstKind::ExportNamedDeclaration(_)
                | AstKind::ExportDefaultDeclaration(_) => return false,
                AstKind::Function(_) | AstKind::ArrowFunctionExpression(_) => break,
                _ => {}
            }
        }
        let sym_name = self.scoping.symbol_name(sym);
        for (nid, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(nid) {
                continue;
            }
            if let AstKind::ExportNamedDeclaration(exp) = node.kind()
                && !exp.export_kind.is_type()
                && exp
                    .specifiers
                    .iter()
                    .any(|sp| !sp.export_kind.is_type() && sp.local.name().as_str() == sym_name)
            {
                return false;
            }
        }

        // Find the `VariableDeclarator` and verify its initializer is a safe inline stub value.
        let declarator = std::iter::once(self.nodes.get_node(decl_node_id))
            .chain(self.nodes.ancestors(decl_node_id))
            .find_map(|n| match n.kind() {
                AstKind::VariableDeclarator(vd) => Some((n.id(), vd)),
                _ => None,
            });
        let Some((vd_node_id, vd)) = declarator else {
            return false;
        };
        let Some(init) = &vd.init else {
            return false;
        };
        if !self.expr_is_safe_stub_global_inline(unwrap_ts_and_parens(init)) {
            return false;
        }
        self.validated_stub_const_symbols.insert(sym, vd_node_id);
        true
    }

    fn expr_is_safe_stub_global_inline(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::StringLiteral(_) => true,
            Expression::Identifier(id) => {
                // Only unresolved global `undefined` is allowed; shadowed `undefined` is rejected!
                id.name.as_str() == "undefined" && self.ref_symbol(id).is_none()
            }
            Expression::TemplateLiteral(tpl) => tpl
                .expressions
                .iter()
                .all(|e| self.expr_is_safe_stub_global_inline(e)),
            Expression::UnaryExpression(u) => {
                matches!(
                    u.operator,
                    UnaryOperator::UnaryPlus
                        | UnaryOperator::UnaryNegation
                        | UnaryOperator::LogicalNot
                        | UnaryOperator::BitwiseNot
                        | UnaryOperator::Void
                ) && self.expr_is_safe_stub_global_inline(&u.argument)
            }
            Expression::BinaryExpression(b) => {
                self.expr_is_safe_stub_global_inline(&b.left)
                    && self.expr_is_safe_stub_global_inline(&b.right)
            }
            Expression::ArrayExpression(arr) => arr.elements.iter().all(|el| match el {
                oxc_ast::ast::ArrayExpressionElement::Elision(_) => true,
                oxc_ast::ast::ArrayExpressionElement::SpreadElement(_) => false,
                other => other
                    .as_expression()
                    .is_some_and(|e| self.expr_is_safe_stub_global_inline(e)),
            }),
            Expression::ObjectExpression(obj) => obj.properties.iter().all(|p| match p {
                ObjectPropertyKind::SpreadProperty(_) | ObjectPropertyKind::MethodProperty(_) => {
                    false
                }
                ObjectPropertyKind::ObjectProperty(op) => {
                    !op.key.is_computed() && self.expr_is_safe_stub_global_inline(&op.value)
                }
            }),
            Expression::ArrowFunctionExpression(arrow) => self.arrow_is_pure_constant_stub(arrow),
            Expression::CallExpression(call) => self.call_is_safe_stub_vi_fn_chain(call),
            // Reject `FunctionExpression` (`function() { return this; }`), arbitrary calls, variables, etc.
            _ => false,
        }
    }

    /// Validates that an arrow function installed into `vi.stubGlobal` or a global spy:
    /// - has non-evaluative parameters (no default values!),
    /// - NEVER references its own parameters, `this`, `arguments`, or globals,
    /// - only returns pure constant expressions (or has an empty block body `{}`).
    fn arrow_is_pure_constant_stub(
        &self,
        arrow: &oxc_ast::ast::ArrowFunctionExpression<'_>,
    ) -> bool {
        // Reject any default parameter initializers (`(x, y = box.push(x)) => 0`) or computed keys.
        for param in &arrow.params.items {
            if param_has_default_or_computed(param) {
                return false;
            }
        }
        if let Some(rest) = &arrow.params.rest
            && matches!(rest.rest.argument, BindingPattern::AssignmentPattern(_))
        {
            return false;
        }

        match &arrow.body {
            oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) => {
                // Block body: allow empty `{}` or single `return <safe_const>;`
                if body.statements.is_empty() {
                    return true;
                }
                if body.statements.len() == 1
                    && let Statement::ReturnStatement(ret) = &body.statements[0]
                {
                    return ret
                        .argument
                        .as_ref()
                        .is_none_or(|arg| self.expr_is_safe_stub_global_inline(arg));
                }
                false
            }
            other => other
                .as_expression()
                .is_some_and(|e| self.expr_is_safe_stub_global_inline(e)),
        }
    }

    fn call_is_safe_stub_vi_fn_chain(&self, call: &CallExpression<'_>) -> bool {
        let Expression::StaticMemberExpression(member) = unwrap_parens(&call.callee) else {
            return false;
        };
        let prop = member.property.name.as_str();
        if prop == "fn" && self.is_vi_receiver(&member.object) {
            return call.arguments.is_empty()
                || (call.arguments.len() == 1
                    && call.arguments[0]
                        .as_expression()
                        .is_some_and(|e| self.expr_is_safe_stub_global_inline(e)));
        }
        if SAFE_MOCK_CONFIG_METHODS.contains(&prop)
            && self.mock_config_call_is_safe_for_global(prop, call)
            && let Expression::CallExpression(prev_call) = unwrap_parens(&member.object)
        {
            return self.call_is_safe_stub_vi_fn_chain(prev_call);
        }
        false
    }

    fn mock_config_call_is_safe_for_global(&self, method: &str, call: &CallExpression<'_>) -> bool {
        match method {
            "mockClear" | "mockReset" | "mockRestore" => call.arguments.is_empty(),
            "mockName" => {
                call.arguments.len() == 1
                    && call.arguments[0]
                        .as_expression()
                        .and_then(|e| static_string_literal(e, self.source))
                        .is_some_and(|(_, esc)| !esc)
            }
            "mockReturnValue"
            | "mockReturnValueOnce"
            | "mockResolvedValue"
            | "mockResolvedValueOnce"
            | "mockRejectedValue"
            | "mockRejectedValueOnce" => {
                call.arguments.is_empty()
                    || (call.arguments.len() == 1
                        && call.arguments[0]
                            .as_expression()
                            .is_some_and(|e| self.expr_is_safe_stub_global_inline(e)))
            }
            "mockImplementation" | "mockImplementationOnce" => {
                call.arguments.len() == 1
                    && call.arguments[0].as_expression().is_some_and(
                        |e| match unwrap_ts_and_parens(e) {
                            Expression::ArrowFunctionExpression(arrow) => {
                                self.arrow_is_pure_constant_stub(arrow)
                            }
                            _ => false,
                        },
                    )
            }
            _ => false,
        }
    }

    // -----------------------------------------------------------------------
    // Pass 4: Node-level security checks
    // -----------------------------------------------------------------------
    fn audit_all_nodes(&mut self) {
        for (node_id, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(node_id) {
                continue;
            }
            match node.kind() {
                AstKind::WithStatement(_) => {
                    self.rejected = true;
                    return;
                }
                AstKind::StaticMemberExpression(m) => {
                    let prop = m.property.name.as_str();
                    // 1. Prototype/constructor/codegen/loader/DOM-window/V8-stack/runner-state escapes everywhere.
                    if is_internal_runner_state_name(prop)
                        || matches!(
                            prop,
                            "constructor"
                                | "__proto__"
                                | "__defineGetter__"
                                | "__defineSetter__"
                                | "__lookupGetter__"
                                | "__lookupSetter__"
                                | "defaultView"
                                | "contentWindow"
                                | "captureStackTrace"
                                | "prepareStackTrace"
                                | "eval"
                                | "Function"
                                | "AsyncFunction"
                                | "GeneratorFunction"
                                | "AsyncGeneratorFunction"
                                | "require"
                                | "_compile"
                        )
                    {
                        self.rejected = true;
                        return;
                    }
                    // 1b. Reject dangerous/global property reads on `this` outside strict ES6 class bodies
                    //     (e.g. sloppy CommonJS `(function(){ return this.process })()`, `this.globalThis`, `this.Object`).
                    if matches!(
                        unwrap_ts_and_parens(&m.object),
                        Expression::ThisExpression(_)
                    ) && !self.is_inside_class_body(node_id)
                        && (is_protected_js_binding_name(prop)
                            || is_global_object_name(prop)
                            || is_dangerous_global_chain_member(prop)
                            || is_dangerous_computed_key(prop))
                    {
                        self.rejected = true;
                        return;
                    }
                    // 2. Candidate `.mock.contexts` / `.mock.instances` ban.
                    if self.is_candidate
                        && matches!(prop, "contexts" | "instances")
                        && matches!(
                            unwrap_ts_and_parens(&m.object),
                            Expression::StaticMemberExpression(inner)
                                if inner.property.name.as_str() == "mock"
                        )
                    {
                        self.rejected = true;
                        return;
                    }
                    // 3. Node loader / native binding / prototype primitives (`process.getBuiltinModule`,
                    //    `process.binding`, `process._linkedBinding`, `process.dlopen`, `process.mainModule`,
                    //    `createRequire`, `Object.getPrototypeOf`, `Object.setPrototypeOf`).
                    if matches!(
                        prop,
                        "getBuiltinModule"
                            | "getPrototypeOf"
                            | "setPrototypeOf"
                            | "createRequire"
                            | "_linkedBinding"
                            | "dlopen"
                            | "mainModule"
                    ) {
                        self.rejected = true;
                        return;
                    }
                    // In candidates, reject aliasing or `.call`/`.apply`/`.bind` on `Promise.reject`
                    // or `resolvers.reject` so every Promise rejection goes through direct payload
                    // allowlist validation.
                    if self.is_candidate
                        && prop == "reject"
                        && self.expr_is_promise_or_resolvers(&m.object)
                        && !self.is_direct_call_callee(node_id)
                    {
                        self.rejected = true;
                        return;
                    }
                    if prop == "binding"
                        && (self.is_candidate || self.expr_is_process_object(&m.object, 0))
                    {
                        self.rejected = true;
                        return;
                    }
                    if self.is_candidate
                        && self.expr_is_process_object(&m.object, 0)
                        && matches!(
                            prop,
                            "on" | "once"
                                | "off"
                                | "addListener"
                                | "prependListener"
                                | "prependOnceListener"
                                | "removeListener"
                                | "removeAllListeners"
                                | "setMaxListeners"
                                | "emit"
                                | "listeners"
                                | "rawListeners"
                                | "setUncaughtExceptionCaptureCallback"
                                | "valueOf"
                        )
                    {
                        self.rejected = true;
                        return;
                    }
                    if (self.is_candidate || self.uses_asymmetric_protected_ctor)
                        && matches!(prop, "onTestFailed" | "onTestFinished")
                    {
                        self.rejected = true;
                        return;
                    }
                    // 3b. Block aliasing/reading reflective `Object` methods (`const f = Object.getOwnPropertyDescriptor`,
                    //     `const f = Object.defineProperty`, `Object.prototype`, etc.) — not just direct calls!
                    if matches!(
                        prop,
                        "getOwnPropertyDescriptor"
                            | "getOwnPropertyDescriptors"
                            | "defineProperty"
                            | "defineProperties"
                    ) {
                        if self.is_candidate {
                            self.rejected = true;
                            return;
                        }
                        // In workspace, only allow direct call position (validated by `call_is_forbidden`).
                        let p = self.nodes.parent_id(node_id);
                        let is_direct_call = matches!(
                            self.nodes.kind(p),
                            AstKind::CallExpression(c) if expr_span(&c.callee) == m.span
                        );
                        if !is_direct_call {
                            self.rejected = true;
                            return;
                        }
                    }
                    // 3c. In candidates, reject reading `.prototype` on protected built-ins (`Object.prototype`,
                    //     `Error.prototype`, `Function.prototype`, `Array.prototype`).
                    if self.is_candidate
                        && prop == "prototype"
                        && matches!(
                            unwrap_ts_and_parens(&m.object),
                            Expression::Identifier(id)
                                if matches!(id.name.as_str(), "Object" | "Error" | "Function" | "Array")
                        )
                    {
                        self.rejected = true;
                        return;
                    }
                    // 4. `expect` mutators (`extend`, `addEqualityTesters`, `addSnapshotSerializer`,
                    //    `setState`) on `expect`, imported/aliased `expect`, or ANY `*.expect` /
                    //    `*['expect']` receiver (blocking `ctx.expect.extend(...)` etc.) everywhere.
                    if is_expect_mutator_member(prop) && self.expr_is_expect_like(&m.object) {
                        self.rejected = true;
                        return;
                    }
                    // 4b. On Vitest `TestContext` parameters (`ctx.expect`), enforce the exact same
                    //     read-only call / allowed-static-member contract as top-level `expect`
                    //     (blocking `ctx.expect.extend`, `sneak(ctx.expect)`, `const e = ctx.expect`).
                    if prop == "expect"
                        && self.expr_is_test_context(&m.object)
                        && !self.assertion_reference_is_safe_with_sym(node_id, "expect", None)
                    {
                        self.rejected = true;
                        return;
                    }
                    // 4c. When `expect.any(Function)` / `expect.any(Object)` is used in the file,
                    //     block extracting `.sample`, reading `err.expected`, or reading `ctx.task`
                    //     so a caught assertion failure can never recover the constructor.
                    if self.uses_asymmetric_protected_ctor
                        && (prop == "sample"
                            || matches!(prop, "onTestFailed" | "onTestFinished")
                            || (prop == "expected"
                                && self.expr_is_error_instance_or_local(&m.object))
                            || (prop == "task" && self.expr_is_test_context(&m.object)))
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::JSXMemberExpression(jm) => {
                    // Apply dangerous-member and protected-receiver rules to JSX tag members
                    // (blocks `(<probe.constructor />).type`, `<Object.getOwnPropertyDescriptor />`,
                    // `<globalThis.expect />`, `<window.document.defaultView />`, etc.).
                    let prop = jm.property.name.as_str();
                    if is_dangerous_global_chain_member(prop)
                        || is_dangerous_computed_key(prop)
                        || (prop == "binding" && self.is_candidate)
                    {
                        self.rejected = true;
                        return;
                    }
                    if let oxc_ast::ast::JSXMemberExpressionObject::IdentifierReference(root) =
                        &jm.object
                    {
                        let rname = root.name.as_str();
                        if is_protected_js_binding_name(rname)
                            || (is_global_object_name(rname) && self.ref_symbol(root).is_none())
                            || matches!(
                                rname,
                                "eval"
                                    | "process"
                                    | "vi"
                                    | "Proxy"
                                    | "AsyncFunction"
                                    | "GeneratorFunction"
                                    | "AsyncGeneratorFunction"
                            )
                        {
                            self.rejected = true;
                            return;
                        }
                    }
                }
                AstKind::JSXOpeningElement(el) => {
                    if let oxc_ast::ast::JSXElementName::IdentifierReference(id) = &el.name {
                        let name = id.name.as_str();
                        if self.ref_symbol(id).is_none()
                            && (is_protected_js_binding_name(name)
                                || is_global_object_name(name)
                                || matches!(
                                    name,
                                    "eval"
                                        | "Proxy"
                                        | "process"
                                        | "vi"
                                        | "AsyncFunction"
                                        | "GeneratorFunction"
                                        | "AsyncGeneratorFunction"
                                ))
                        {
                            self.rejected = true;
                            return;
                        }
                    }
                    if self.jsx_opening_element_forges_error(node_id, el) {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::ComputedMemberExpression(m) => {
                    if self.is_candidate {
                        // In candidates, reject ALL arbitrary variable/computed member keys
                        // (`function get(o, k) { return o[k]; }`, `o[String.fromCharCode(...)]`, etc.):
                        // allow ONLY numeric literals, safe unescaped static string literals,
                        // provably numeric `for`-loop counters, and ternaries thereof.
                        if !self.candidate_computed_key_is_safe(&m.expression) {
                            self.rejected = true;
                            return;
                        }
                    } else if let Some((key, _escaped)) =
                        static_string_literal(&m.expression, self.source)
                    {
                        if is_dangerous_computed_key(&key) {
                            self.rejected = true;
                            return;
                        }
                    } else if expr_is_string_concat_or_interp(&m.expression) {
                        self.rejected = true;
                        return;
                    }
                    // Block `Object[...]` / `Function[...]` / `Error[...]` / `Reflect[...]` / `process[...]`
                    // as well as computed access on imported/required `node:process` namespaces/defaults.
                    if self.expr_is_process_object(&m.object, 0)
                        || matches!(
                            unwrap_ts_and_parens(&m.object),
                            Expression::Identifier(obj)
                                if matches!(
                                    obj.name.as_str(),
                                    "Object" | "Function" | "Error" | "Reflect" | "process" | "vi"
                                )
                        )
                    {
                        self.rejected = true;
                        return;
                    }
                    // Block computed access on `expect` / `*.expect` / `expect`-aliases for mutators
                    // (e.g. `ctx.expect['extend']`, `ctx['expect']`, `e['addEqualityTesters']`).
                    if self.expr_is_test_context(&m.object) {
                        if let Some((key, _)) = static_string_literal(&m.expression, self.source) {
                            if key == "expect" {
                                self.rejected = true;
                                return;
                            }
                        } else if self.is_candidate {
                            self.rejected = true;
                            return;
                        }
                    }
                    if self.expr_is_expect_like(&m.object) {
                        if let Some((key, _)) = static_string_literal(&m.expression, self.source) {
                            if is_expect_mutator_member(&key) {
                                self.rejected = true;
                                return;
                            }
                        } else if self.is_candidate {
                            self.rejected = true;
                            return;
                        }
                    }
                    if self.uses_asymmetric_protected_ctor
                        && let Some((key, _)) = static_string_literal(&m.expression, self.source)
                        && (key == "sample"
                            || matches!(key.as_str(), "onTestFailed" | "onTestFinished")
                            || (key == "expected"
                                && self.expr_is_error_instance_or_local(&m.object))
                            || (key == "task" && self.expr_is_test_context(&m.object)))
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::AssignmentExpression(assign) => {
                    if self.uses_asymmetric_protected_ctor
                        && self.expr_carries_test_context(&assign.right, 0)
                    {
                        self.rejected = true;
                        return;
                    }
                    if self.assignment_is_forbidden(&assign.left, &assign.right, assign.operator) {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::ForInStatement(fi) => {
                    if self.expr_touches_protected_or_global(&fi.right) {
                        self.rejected = true;
                        return;
                    }
                    if let Some(at) = fi.left.as_assignment_target()
                        && self.assignment_target_is_forbidden(at, false)
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::ForOfStatement(fo) => {
                    if let Some(at) = fo.left.as_assignment_target() {
                        let rhs_forged = self.expr_contains_forged_assertion_str(&fo.right, 0);
                        if self.assignment_target_is_forbidden(at, rhs_forged) {
                            self.rejected = true;
                            return;
                        }
                    }
                }
                AstKind::UpdateExpression(up) => {
                    if self.simple_assignment_target_is_forbidden(&up.argument, false) {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Delete => {
                    if self.delete_is_forbidden(&u.argument) {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::ObjectExpression(obj) => {
                    if self.uses_asymmetric_protected_ctor
                        && obj.properties.iter().any(|p| match p {
                            oxc_ast::ast::ObjectPropertyKind::ObjectProperty(op) => {
                                self.expr_carries_test_context(&op.value, 0)
                            }
                            oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => false,
                            oxc_ast::ast::ObjectPropertyKind::SpreadProperty(sp) => {
                                self.expr_carries_test_context(&sp.argument, 0)
                            }
                        })
                    {
                        self.rejected = true;
                        return;
                    }
                    if self.object_literal_forges_error(node_id, obj) {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::ArrayExpression(arr) => {
                    if self.uses_asymmetric_protected_ctor
                        && arr.elements.iter().any(|el| match el {
                            oxc_ast::ast::ArrayExpressionElement::SpreadElement(sp) => {
                                self.expr_carries_test_context(&sp.argument, 0)
                            }
                            other => other
                                .as_expression()
                                .is_some_and(|e| self.expr_carries_test_context(e, 0)),
                        })
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::CallExpression(call) => {
                    if self.call_is_forbidden(node_id, call) {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::BindingProperty(bp) => {
                    // Reject destructuring prototype/DOM-window/loader escape properties
                    // (e.g. `const { defaultView } = window.document`, `const { constructor } = []`,
                    // `const { ['con'+'structor']: F } = []`, and in candidates `const { [k]: v } = o`).
                    if bp.key.is_computed() {
                        if let Some(expr) = bp.key.as_expression() {
                            if self.is_candidate {
                                if !self.candidate_computed_key_is_safe(expr) {
                                    self.rejected = true;
                                    return;
                                }
                            } else if let Some((k, _)) = static_string_literal(expr, self.source) {
                                if is_dangerous_destructure_key(&k)
                                    || is_dangerous_imported_export_name("", &k)
                                {
                                    self.rejected = true;
                                    return;
                                }
                            } else if expr_is_string_concat_or_interp(expr) {
                                self.rejected = true;
                                return;
                            }
                        }
                    } else if let Some(key) = static_property_key_name(&bp.key, self.source)
                        && (is_dangerous_destructure_key(&key)
                            || is_dangerous_imported_export_name("", &key))
                    {
                        self.rejected = true;
                        return;
                    }
                    // Reject destructuring `expect` mutators (`const { extend } = ctx.expect` /
                    // `const { ['extend']: f } = e`) from any expect-like source.
                    if let Some(key) = self.binding_property_static_key(bp) {
                        if is_expect_mutator_member(&key)
                            && self.destructure_parent_is_expect_like(node_id)
                        {
                            self.rejected = true;
                            return;
                        }
                        if (self.is_candidate || self.uses_asymmetric_protected_ctor)
                            && (matches!(key.as_str(), "onTestFailed" | "onTestFinished")
                                || (key.as_str() == "task"
                                    && self.destructure_source_may_leak_asymmetric_ctor(node_id)))
                        {
                            self.rejected = true;
                            return;
                        }
                        if self.uses_asymmetric_protected_ctor
                            && matches!(key.as_str(), "sample" | "expected")
                            && self.destructure_source_may_leak_asymmetric_ctor(node_id)
                        {
                            self.rejected = true;
                            return;
                        }
                    }
                }
                AstKind::AssignmentTargetPropertyIdentifier(ap) => {
                    if is_expect_mutator_member(ap.binding.name.as_str())
                        && self.assign_destructure_parent_is_expect_like(node_id)
                    {
                        self.rejected = true;
                        return;
                    }
                    if (self.is_candidate || self.uses_asymmetric_protected_ctor)
                        && (matches!(ap.binding.name.as_str(), "onTestFailed" | "onTestFinished")
                            || (ap.binding.name.as_str() == "task"
                                && self
                                    .assign_destructure_source_may_leak_asymmetric_ctor(node_id)))
                    {
                        self.rejected = true;
                        return;
                    }
                    if self.uses_asymmetric_protected_ctor
                        && matches!(ap.binding.name.as_str(), "sample" | "expected")
                        && self.assign_destructure_source_may_leak_asymmetric_ctor(node_id)
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::AssignmentTargetPropertyProperty(ap) => {
                    if ap.name.is_computed() {
                        if let Some(expr) = ap.name.as_expression() {
                            if self.is_candidate {
                                if !self.candidate_computed_key_is_safe(expr) {
                                    self.rejected = true;
                                    return;
                                }
                            } else if let Some((k, _)) = static_string_literal(expr, self.source) {
                                if is_dangerous_destructure_key(&k) {
                                    self.rejected = true;
                                    return;
                                }
                            } else if expr_is_string_concat_or_interp(expr) {
                                self.rejected = true;
                                return;
                            }
                        }
                    } else if let Some(key) = static_property_key_name(&ap.name, self.source)
                        && is_dangerous_destructure_key(&key)
                    {
                        self.rejected = true;
                        return;
                    }
                    if let Some(key) = self.assign_target_property_static_key(ap) {
                        if is_expect_mutator_member(&key)
                            && self.assign_destructure_parent_is_expect_like(node_id)
                        {
                            self.rejected = true;
                            return;
                        }
                        if (self.is_candidate || self.uses_asymmetric_protected_ctor)
                            && (matches!(key.as_str(), "onTestFailed" | "onTestFinished")
                                || (key.as_str() == "task"
                                    && self.assign_destructure_source_may_leak_asymmetric_ctor(
                                        node_id,
                                    )))
                        {
                            self.rejected = true;
                            return;
                        }
                        if self.uses_asymmetric_protected_ctor
                            && matches!(key.as_str(), "sample" | "expected")
                            && self.assign_destructure_source_may_leak_asymmetric_ctor(node_id)
                        {
                            self.rejected = true;
                            return;
                        }
                    }
                }
                AstKind::TaggedTemplateExpression(tt) => {
                    // Block `` Function`return this`() `` and `` eval`...` ``.
                    if matches!(
                        unwrap_ts_and_parens(&tt.tag),
                        Expression::Identifier(id) if matches!(id.name.as_str(), "eval" | "Function")
                    ) {
                        self.rejected = true;
                        return;
                    }
                    if (self.is_candidate || self.uses_asymmetric_protected_ctor)
                        && tt
                            .quasi
                            .expressions
                            .iter()
                            .any(|e| self.expr_carries_test_context(e, 0))
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::NewExpression(ne) => {
                    if matches!(
                        unwrap_ts_and_parens(&ne.callee),
                        Expression::Identifier(id) if id.name.as_str() == "Function"
                    ) {
                        self.rejected = true;
                        return;
                    }
                    if (self.is_candidate || self.uses_asymmetric_protected_ctor)
                        && ne.arguments.iter().any(|arg| {
                            arg.as_expression()
                                .is_some_and(|e| self.expr_carries_test_context(e, 0))
                        })
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::ExportNamedDeclaration(exp) => {
                    if !exp.export_kind.is_type() {
                        for sp in &exp.specifiers {
                            if sp.export_kind.is_type() {
                                continue;
                            }
                            let local_name = sp.local.name().as_str();
                            let reexports_protected =
                                self.process_namespace_symbols
                                    .iter()
                                    .any(|&s| self.scoping.symbol_name(s) == local_name)
                                    || self
                                        .vitest_namespace_symbols
                                        .iter()
                                        .any(|&s| self.scoping.symbol_name(s) == local_name)
                                    || self
                                        .imported_assertion_symbols
                                        .iter()
                                        .any(|&s| self.scoping.symbol_name(s) == local_name)
                                    || self
                                        .vi_symbols
                                        .iter()
                                        .any(|&s| self.scoping.symbol_name(s) == local_name)
                                    || (self.is_candidate
                                        && (self
                                            .deserializer_symbols
                                            .iter()
                                            .any(|&s| self.scoping.symbol_name(s) == local_name)
                                            || self.opaque_object_symbols.iter().any(|&s| {
                                                self.scoping.symbol_name(s) == local_name
                                            })
                                            || self.trusted_failure_hook_symbols.iter().any(
                                                |&s| self.scoping.symbol_name(s) == local_name,
                                            )));
                            if reexports_protected {
                                self.rejected = true;
                                return;
                            }
                        }
                    }
                }
                AstKind::ExportDefaultDeclaration(exp) => {
                    if let Some(expr) = exp.declaration.as_expression()
                        && (self.expr_touches_protected_or_global(expr)
                            || (self.is_candidate
                                && (self.expr_is_deserializer_source(expr)
                                    || self.expr_is_opaque_deserialized_object(expr, 0))))
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::ThrowStatement(ts) => {
                    if self.is_candidate
                        && !self.expr_is_safe_candidate_throw_payload(&ts.argument, 0)
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::BindingIdentifier(id) => {
                    if matches!(
                        id.name.as_str(),
                        "constructor" | "__proto__" | "getPrototypeOf" | "setPrototypeOf"
                    ) {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::IdentifierReference(id) => {
                    if is_internal_runner_state_name(id.name.as_str())
                        || matches!(
                            id.name.as_str(),
                            "constructor" | "__proto__" | "getPrototypeOf" | "setPrototypeOf"
                        )
                    {
                        self.rejected = true;
                        return;
                    }
                    if self.is_candidate || self.uses_asymmetric_protected_ctor {
                        if matches!(id.name.as_str(), "onTestFailed" | "onTestFinished")
                            || self
                                .ref_symbol(id)
                                .is_some_and(|s| self.trusted_failure_hook_symbols.contains(&s))
                        {
                            self.rejected = true;
                            return;
                        }
                        if self.ref_symbol(id).is_some_and(|s| {
                            self.test_context_symbols.contains(&s)
                                || self.test_context_container_symbols.contains(&s)
                        }) && !self.test_context_ref_is_confined(node_id)
                        {
                            self.rejected = true;
                            return;
                        }
                    }
                    if self.identifier_reference_is_forbidden(node_id, id) {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::TSQualifiedName(qn) => {
                    // Only reached outside erased TS type contexts (e.g. runtime `import x = A.B`).
                    if is_dangerous_computed_key(qn.right.name.as_str()) {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::StringLiteral(s) => {
                    if self.is_candidate
                        && s.value
                            .as_str()
                            .is_some_and(is_forbidden_candidate_string_key)
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::TemplateLiteral(tpl) => {
                    if self.is_candidate
                        && self
                            .fold_candidate_static_template_string(tpl, 0)
                            .as_deref()
                            .is_some_and(is_forbidden_candidate_string_key)
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::BinaryExpression(b) => {
                    if self.is_candidate
                        && b.operator == oxc_ast::ast::BinaryOperator::Addition
                        && self
                            .fold_candidate_static_binary_string(b, 0)
                            .as_deref()
                            .is_some_and(is_forbidden_candidate_string_key)
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::ThisExpression(_) => {
                    // In candidates, reject `this` outside strict ES6 class bodies so sloppy CommonJS
                    // cannot recover the global object via `(function () { return this; })()`.
                    if self.is_candidate && !self.is_inside_class_body(node_id) {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::PropertyDefinition(pd) => {
                    let is_ambient = pd.declare
                        || (self.is_in_ambient_declaration(node_id) && pd.value.is_none());
                    if !is_ambient
                        && self.class_member_forges_error(
                            node_id,
                            &pd.key,
                            pd.key.is_computed(),
                            pd.value.as_ref(),
                        )
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::AccessorProperty(ap) => {
                    let is_ambient = self.is_in_ambient_declaration(node_id) && ap.value.is_none();
                    if !is_ambient
                        && self.class_member_forges_error(
                            node_id,
                            &ap.key,
                            ap.key.is_computed(),
                            ap.value.as_ref(),
                        )
                    {
                        self.rejected = true;
                        return;
                    }
                }
                AstKind::MethodDefinition(md) => {
                    let is_ambient =
                        self.is_in_ambient_declaration(node_id) && md.value.body.is_none();
                    if !is_ambient
                        && !matches!(md.kind, MethodDefinitionKind::Constructor)
                        && self.class_member_forges_error(
                            node_id,
                            &md.key,
                            md.key.is_computed(),
                            None,
                        )
                    {
                        self.rejected = true;
                        return;
                    }
                    // Reject getters returning forged AssertionError strings (`get name() { return 'AssertionError'; }`).
                    if !is_ambient
                        && matches!(md.kind, MethodDefinitionKind::Get)
                        && self.function_returns_forged_assertion_str(&md.value)
                    {
                        self.rejected = true;
                        return;
                    }
                }
                _ => {}
            }
        }
    }

    fn is_inside_class_body(&self, node_id: NodeId) -> bool {
        self.nodes
            .ancestor_kinds(node_id)
            .any(|k| matches!(k, AstKind::ClassBody(_)))
    }

    fn is_in_ambient_declaration(&self, node_id: NodeId) -> bool {
        for kind in self.nodes.ancestor_kinds(node_id) {
            match kind {
                AstKind::Class(c) if c.declare => return true,
                AstKind::TSNamespaceDeclaration(ns) if ns.declare => return true,
                AstKind::TSExternalModuleDeclaration(m) if m.declare => return true,
                AstKind::TSGlobalDeclaration(g) if g.declare => return true,
                _ => {}
            }
        }
        false
    }

    fn candidate_computed_key_is_safe(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::NumericLiteral(_) => true,
            Expression::StringLiteral(_) | Expression::TemplateLiteral(_) => {
                static_string_literal(expr, self.source)
                    .is_some_and(|(k, escaped)| !escaped && !is_dangerous_computed_key(&k))
            }
            Expression::ConditionalExpression(c) => {
                self.candidate_computed_key_is_safe(&c.consequent)
                    && self.candidate_computed_key_is_safe(&c.alternate)
            }
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|sym| self.symbol_is_provably_numeric_loop_counter(sym)),
            _ => false,
        }
    }

    fn symbol_is_provably_numeric_loop_counter(&self, sym: SymbolId) -> bool {
        let decl_node_id = self.scoping.symbol_declaration(sym);
        let vd = std::iter::once(self.nodes.get_node(decl_node_id))
            .chain(self.nodes.ancestors(decl_node_id))
            .find_map(|n| match n.kind() {
                AstKind::VariableDeclarator(vd) => Some((n.id(), vd)),
                _ => None,
            });
        let Some((vd_id, vd)) = vd else {
            return false;
        };
        if !vd
            .init
            .as_ref()
            .is_some_and(|e| matches!(unwrap_ts_and_parens(e), Expression::NumericLiteral(_)))
        {
            return false;
        }
        let in_for_init = self
            .nodes
            .ancestor_kinds(vd_id)
            .take(3)
            .any(|k| matches!(k, AstKind::ForStatement(_)));
        if !in_for_init {
            return false;
        }
        // Every write to this counter must be a numeric `++`/`--` UpdateExpression.
        self.scoping.get_resolved_references(sym).all(|r| {
            !r.is_write()
                || matches!(
                    self.nodes.parent_kind(r.node_id()),
                    AstKind::UpdateExpression(_)
                )
        })
    }

    fn expr_contains_forged_assertion_str(&self, expr: &Expression<'_>, depth: usize) -> bool {
        if depth > 6 {
            return false;
        }
        if matches!(
            static_string_literal(expr, self.source),
            Some((ref s, _)) if matches!(s.as_str(), "AssertionError" | "ChaiAssertionError" | "ERR_ASSERTION")
        ) {
            return true;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ArrayExpression(arr) => arr.elements.iter().any(|el| {
                el.as_expression()
                    .is_some_and(|e| self.expr_contains_forged_assertion_str(e, depth + 1))
            }),
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| match p {
                oxc_ast::ast::ObjectPropertyKind::ObjectProperty(op) => {
                    self.expr_contains_forged_assertion_str(&op.value, depth + 1)
                }
                oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => false,
                oxc_ast::ast::ObjectPropertyKind::SpreadProperty(sp) => {
                    self.expr_contains_forged_assertion_str(&sp.argument, depth + 1)
                }
            }),
            Expression::ConditionalExpression(cond) => {
                self.expr_contains_forged_assertion_str(&cond.consequent, depth + 1)
                    || self.expr_contains_forged_assertion_str(&cond.alternate, depth + 1)
            }
            Expression::LogicalExpression(log) => {
                self.expr_contains_forged_assertion_str(&log.left, depth + 1)
                    || self.expr_contains_forged_assertion_str(&log.right, depth + 1)
            }
            Expression::SequenceExpression(seq) => seq
                .expressions
                .last()
                .is_some_and(|last| self.expr_contains_forged_assertion_str(last, depth + 1)),
            _ => false,
        }
    }

    fn static_member_write_is_forbidden(
        &self,
        m: &oxc_ast::ast::StaticMemberExpression<'_>,
        rhs_is_forged_assertion_str: bool,
    ) -> bool {
        let prop = m.property.name.as_str();
        if rhs_is_forged_assertion_str
            || matches!(
                prop,
                "stack" | "stacks" | "showDiff" | "expect" | "assert" | "chai"
            )
        {
            return true;
        }
        self.member_chain_writes_protected_or_prototype(&m.object, Some(prop))
    }

    fn computed_member_write_is_forbidden(
        &self,
        m: &oxc_ast::ast::ComputedMemberExpression<'_>,
        rhs_is_forged_assertion_str: bool,
    ) -> bool {
        if rhs_is_forged_assertion_str {
            return true;
        }
        if let Some((k, _)) = static_string_literal(&m.expression, self.source)
            && matches!(
                k.as_str(),
                "stack" | "stacks" | "showDiff" | "expect" | "assert" | "chai"
            )
        {
            return true;
        }
        self.member_chain_writes_protected_or_prototype(&m.object, None)
    }

    fn ident_write_is_forbidden(&self, id: &oxc_ast::ast::IdentifierReference<'_>) -> bool {
        let name = id.name.as_str();
        if self.is_candidate && is_protected_js_binding_name(name) {
            return true;
        }
        if (is_reserved_js_assertion_name(name)
            || is_vitest_test_registrar_name(name)
            || matches!(name, "describe" | "suite"))
            && self.ref_symbol(id).is_none()
        {
            return true;
        }
        if let Some(sym) = self.ref_symbol(id)
            && (self.imported_assertion_symbols.contains(&sym)
                || self.vi_symbols.contains(&sym)
                || self.trusted_test_registrar_symbols.contains(&sym)
                || self.trusted_suite_registrar_symbols.contains(&sym)
                || self.trusted_lifecycle_symbols.contains(&sym)
                || self.vitest_namespace_symbols.contains(&sym))
        {
            return true;
        }
        false
    }

    fn expr_write_target_is_forbidden(
        &self,
        expr: &Expression<'_>,
        rhs_is_forged_assertion_str: bool,
    ) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::StaticMemberExpression(m) => {
                self.static_member_write_is_forbidden(m, rhs_is_forged_assertion_str)
            }
            Expression::ComputedMemberExpression(m) => {
                self.computed_member_write_is_forbidden(m, rhs_is_forged_assertion_str)
            }
            Expression::Identifier(id) => self.ident_write_is_forbidden(id),
            _ => false,
        }
    }

    fn simple_assignment_target_is_forbidden(
        &self,
        target: &oxc_ast::ast::SimpleAssignmentTarget<'_>,
        rhs_is_forged_assertion_str: bool,
    ) -> bool {
        match target {
            oxc_ast::ast::SimpleAssignmentTarget::StaticMemberExpression(m) => {
                self.static_member_write_is_forbidden(m, rhs_is_forged_assertion_str)
            }
            oxc_ast::ast::SimpleAssignmentTarget::ComputedMemberExpression(m) => {
                self.computed_member_write_is_forbidden(m, rhs_is_forged_assertion_str)
            }
            oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                self.ident_write_is_forbidden(id)
            }
            oxc_ast::ast::SimpleAssignmentTarget::TSAsExpression(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            oxc_ast::ast::SimpleAssignmentTarget::TSSatisfiesExpression(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            oxc_ast::ast::SimpleAssignmentTarget::TSNonNullExpression(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            oxc_ast::ast::SimpleAssignmentTarget::TSTypeAssertion(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            _ => false,
        }
    }

    fn maybe_default_assignment_target_is_forbidden(
        &self,
        target: &oxc_ast::ast::AssignmentTargetMaybeDefault<'_>,
        rhs_is_forged_assertion_str: bool,
    ) -> bool {
        match target {
            oxc_ast::ast::AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(d) => {
                let init_forged = self.expr_contains_forged_assertion_str(&d.init, 0);
                self.assignment_target_is_forbidden(
                    &d.binding,
                    rhs_is_forged_assertion_str || init_forged,
                )
            }
            other => other.as_assignment_target().is_some_and(|at| {
                self.assignment_target_is_forbidden(at, rhs_is_forged_assertion_str)
            }),
        }
    }

    fn assignment_target_is_forbidden(
        &self,
        left: &AssignmentTarget<'_>,
        rhs_is_forged_assertion_str: bool,
    ) -> bool {
        match left {
            AssignmentTarget::StaticMemberExpression(m) => {
                self.static_member_write_is_forbidden(m, rhs_is_forged_assertion_str)
            }
            AssignmentTarget::ComputedMemberExpression(m) => {
                self.computed_member_write_is_forbidden(m, rhs_is_forged_assertion_str)
            }
            AssignmentTarget::AssignmentTargetIdentifier(id) => self.ident_write_is_forbidden(id),
            AssignmentTarget::TSAsExpression(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            AssignmentTarget::TSSatisfiesExpression(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            AssignmentTarget::TSNonNullExpression(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            AssignmentTarget::TSTypeAssertion(ts) => {
                self.expr_write_target_is_forbidden(&ts.expression, rhs_is_forged_assertion_str)
            }
            AssignmentTarget::ObjectAssignmentTarget(obj) => {
                for prop in &obj.properties {
                    match prop {
                        oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(
                            p,
                        ) => {
                            if self.ident_write_is_forbidden(&p.binding) {
                                return true;
                            }
                        }
                        oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyProperty(
                            p,
                        ) => {
                            if self.maybe_default_assignment_target_is_forbidden(
                                &p.binding,
                                rhs_is_forged_assertion_str,
                            ) {
                                return true;
                            }
                        }
                    }
                }
                obj.rest.as_ref().is_some_and(|r| {
                    self.assignment_target_is_forbidden(&r.target, rhs_is_forged_assertion_str)
                })
            }
            AssignmentTarget::ArrayAssignmentTarget(arr) => {
                arr.elements
                    .iter()
                    .filter_map(|e| e.as_assignment_target_maybe_default())
                    .any(|el| {
                        self.maybe_default_assignment_target_is_forbidden(
                            el,
                            rhs_is_forged_assertion_str,
                        )
                    })
                    || arr.rest.as_ref().is_some_and(|r| {
                        self.assignment_target_is_forbidden(&r.target, rhs_is_forged_assertion_str)
                    })
            }
            _ => false,
        }
    }

    fn assignment_is_forbidden(
        &self,
        left: &AssignmentTarget<'_>,
        right: &Expression<'_>,
        _op: AssignmentOperator,
    ) -> bool {
        let rhs_is_forged_assertion_str = self.expr_contains_forged_assertion_str(right, 0);
        // Allow idiomatic `this.name = 'MyAppError'` inside an `Error` subclass when the RHS is
        // a plain, non-forged static string literal.
        if !rhs_is_forged_assertion_str
            && let AssignmentTarget::StaticMemberExpression(m) = left
            && m.property.name.as_str() == "name"
            && let Expression::ThisExpression(te) = unwrap_ts_and_parens(&m.object)
            && self.span_is_inside_error_subclass(te.span)
            && matches!(static_string_literal(right, self.source), Some((_, false)))
        {
            return false;
        }
        self.assignment_target_is_forbidden(left, rhs_is_forged_assertion_str)
    }

    fn delete_is_forbidden(&self, arg: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(arg) {
            Expression::StaticMemberExpression(m) => {
                let prop = m.property.name.as_str();
                matches!(
                    prop,
                    "stack" | "stacks" | "showDiff" | "expect" | "assert" | "chai"
                ) || self.member_chain_writes_protected_or_prototype(&m.object, Some(prop))
            }
            Expression::ComputedMemberExpression(m) => {
                self.member_chain_writes_protected_or_prototype(&m.object, None)
            }
            _ => false,
        }
    }

    fn member_chain_writes_protected_or_prototype(
        &self,
        root_obj: &Expression<'_>,
        final_prop: Option<&str>,
    ) -> bool {
        let mut cur = unwrap_ts_and_parens(root_obj);
        let mut saw_computed = false;
        let mut intermediate_props: Vec<&str> = Vec::new();
        loop {
            match cur {
                Expression::Identifier(id) => {
                    let name = id.name.as_str();
                    if is_protected_js_binding_name(name) {
                        return true;
                    }
                    if is_global_object_name(name) && self.ref_symbol(id).is_none() {
                        if self.is_candidate || saw_computed {
                            return true;
                        }
                        let Some(fp) = final_prop else {
                            return true;
                        };
                        if is_protected_js_global_stub_target(fp)
                            || is_dangerous_computed_key(fp)
                            || is_dangerous_global_chain_member(fp)
                            || self.stubbed_globals.contains(fp)
                        {
                            return true;
                        }
                        if intermediate_props.iter().any(|p| {
                            is_protected_js_global_stub_target(p)
                                || is_dangerous_computed_key(p)
                                || is_dangerous_global_chain_member(p)
                                || self.stubbed_globals.contains(*p)
                        }) {
                            return true;
                        }
                        return false;
                    }
                    if (is_vitest_test_registrar_name(name) || matches!(name, "describe" | "suite"))
                        && self.ref_symbol(id).is_none()
                    {
                        return true;
                    }
                    if let Some(sym) = self.ref_symbol(id)
                        && (self.imported_assertion_symbols.contains(&sym)
                            || self.vi_symbols.contains(&sym)
                            || self.trusted_test_registrar_symbols.contains(&sym)
                            || self.trusted_suite_registrar_symbols.contains(&sym)
                            || self.trusted_lifecycle_symbols.contains(&sym)
                            || self.vitest_namespace_symbols.contains(&sym)
                            || self.error_local_symbols.contains(&sym)
                            || self.tainted_dom_symbols.contains(&sym))
                    {
                        return true;
                    }
                    return false;
                }
                Expression::ThisExpression(te) if self.span_is_inside_error_subclass(te.span) => {
                    let Some(fp) = final_prop else {
                        return true;
                    };
                    return matches!(
                        fp,
                        "stack"
                            | "stacks"
                            | "showDiff"
                            | "code"
                            | "actual"
                            | "expected"
                            | "operator"
                            | "expect"
                            | "assert"
                            | "chai"
                    ) || (self.is_candidate && fp == "name");
                }
                Expression::StaticMemberExpression(m) => {
                    let prop = m.property.name.as_str();
                    if prop == "prototype" {
                        return true;
                    }
                    intermediate_props.push(prop);
                    cur = unwrap_ts_and_parens(&m.object);
                }
                Expression::ComputedMemberExpression(m) => {
                    saw_computed = true;
                    cur = unwrap_ts_and_parens(&m.object);
                }
                _ => return false,
            }
        }
    }

    fn class_member_forges_error(
        &self,
        member_node_id: NodeId,
        key: &PropertyKey<'_>,
        computed: bool,
        value: Option<&Expression<'_>>,
    ) -> bool {
        if computed && let Some(expr) = key.as_expression() {
            if self.is_candidate {
                if !self.candidate_computed_key_is_safe(expr) {
                    return true;
                }
            } else if let Some((k, _)) = static_string_literal(expr, self.source) {
                if is_dangerous_computed_key(&k) {
                    return true;
                }
            } else if expr_is_string_concat_or_interp(expr) {
                return true;
            }
        }
        if let Some(val) = value
            && let Some((s, _)) = static_string_literal(val, self.source)
            && matches!(
                s.as_str(),
                "AssertionError" | "ChaiAssertionError" | "ERR_ASSERTION"
            )
        {
            return true;
        }
        if let Some(k) = static_property_key_name(key, self.source) {
            if matches!(k.as_str(), "stacks" | "showDiff") {
                return true;
            }
            if k == "stack"
                && (self.is_candidate || self.enclosing_class_looks_like_error(member_node_id))
            {
                return true;
            }
        }
        false
    }

    fn enclosing_class_looks_like_error(&self, member_node_id: NodeId) -> bool {
        let Some(class) = self
            .nodes
            .ancestors(member_node_id)
            .find_map(|n| match n.kind() {
                AstKind::Class(c) => Some(c),
                _ => None,
            })
        else {
            return false;
        };
        if let Some(heritage) = &class.heritage
            && matches!(
                unwrap_ts_and_parens(&heritage.expression),
                Expression::Identifier(id) if is_error_ctor_name(id.name.as_str())
            )
        {
            return true;
        }
        for el in &class.body.body {
            let key_opt = match el {
                oxc_ast::ast::ClassElement::PropertyDefinition(p) if !p.declare => Some(&p.key),
                oxc_ast::ast::ClassElement::MethodDefinition(m) => Some(&m.key),
                oxc_ast::ast::ClassElement::AccessorProperty(a) => Some(&a.key),
                _ => None,
            };
            if let Some(k) = key_opt.and_then(|k| static_property_key_name(k, self.source))
                && matches!(
                    k.as_str(),
                    "name" | "code" | "message" | "actual" | "expected" | "operator"
                )
            {
                return true;
            }
        }
        false
    }

    fn function_returns_forged_assertion_str(&self, func: &oxc_ast::ast::Function<'_>) -> bool {
        let Some(body) = &func.body else {
            return false;
        };
        let span = body.span;
        for (nid, node) in self.nodes.iter_enumerated() {
            let ns = node.span();
            if ns.start < span.start || ns.end > span.end || self.is_in_erased_ts_context(nid) {
                continue;
            }
            if let AstKind::ReturnStatement(ret) = node.kind()
                && let Some(arg) = &ret.argument
                && let Some((s, _)) = static_string_literal(arg, self.source)
                && matches!(
                    s.as_str(),
                    "AssertionError" | "ChaiAssertionError" | "ERR_ASSERTION"
                )
            {
                return true;
            }
        }
        false
    }

    fn jsx_opening_element_forges_error(
        &self,
        opening_node_id: NodeId,
        el: &oxc_ast::ast::JSXOpeningElement<'_>,
    ) -> bool {
        let mut has_stack = false;
        let mut has_error_sibling = false;

        for attr_item in &el.attributes {
            let oxc_ast::ast::JSXAttributeItem::Attribute(attr) = attr_item else {
                continue;
            };
            let key = match &attr.name {
                oxc_ast::ast::JSXAttributeName::Identifier(id) => id.name.as_str(),
                oxc_ast::ast::JSXAttributeName::NamespacedName(ns) => {
                    if matches!(
                        ns.namespace.name.as_str(),
                        "__proto__" | "constructor" | "prototype"
                    ) {
                        return true;
                    }
                    ns.name.name.as_str()
                }
            };
            if matches!(
                key,
                "stacks" | "showDiff" | "__proto__" | "constructor" | "prototype"
            ) {
                return true;
            }
            if key == "stack" {
                has_stack = true;
            }
            if matches!(
                key,
                "name" | "code" | "message" | "actual" | "expected" | "operator"
            ) {
                has_error_sibling = true;
            }

            if let Some(val) = &attr.value {
                match val {
                    oxc_ast::ast::JSXAttributeValue::StringLiteral(s) => {
                        let Some(raw) = s.value.as_str() else {
                            return true;
                        };
                        let decoded = decode_jsx_numeric_entities(raw);
                        if matches!(
                            decoded.as_str(),
                            "AssertionError" | "ChaiAssertionError" | "ERR_ASSERTION"
                        ) {
                            return true;
                        }
                    }
                    oxc_ast::ast::JSXAttributeValue::ExpressionContainer(ec) => {
                        if let Some(expr) = ec.expression.as_expression()
                            && let Some((s, _)) = static_string_literal(expr, self.source)
                            && matches!(
                                s.as_str(),
                                "AssertionError" | "ChaiAssertionError" | "ERR_ASSERTION"
                            )
                        {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
        }

        if has_stack {
            if self.is_candidate || has_error_sibling {
                return true;
            }
            let jsx_el_id = self.nodes.parent_id(opening_node_id);
            if jsx_el_id != opening_node_id
                && matches!(
                    self.nodes.parent_kind(jsx_el_id),
                    AstKind::ThrowStatement(_)
                )
            {
                return true;
            }
        }
        false
    }

    fn has_dangerous_jsx_pragma(&self) -> bool {
        for comment in self.comments {
            let start = comment.span.start as usize;
            let end = comment.span.end as usize;
            let Some(mut rest) = self.source.get(start..end) else {
                continue;
            };
            while let Some(idx) = rest.find("@jsx") {
                let after = &rest[idx + 4..];
                let (tag, tail) = if let Some(t) = after.strip_prefix("ImportSource") {
                    ("jsxImportSource", t)
                } else if let Some(t) = after.strip_prefix("Frag") {
                    ("jsxFrag", t)
                } else if let Some(t) = after.strip_prefix("Runtime") {
                    ("jsxRuntime", t)
                } else {
                    ("jsx", after)
                };
                // Only treat as pragma when followed by whitespace (not an identifier like `@jsxHelper`).
                if let Some(first_ch) = tail.chars().next()
                    && first_ch.is_ascii_whitespace()
                {
                    let arg = tail
                        .trim_start()
                        .split(|c: char| c.is_ascii_whitespace() || c == '*' || c == '/')
                        .next()
                        .unwrap_or("");
                    if !arg.is_empty() {
                        if tag == "jsxImportSource" {
                            if is_dangerous_js_loader_module(arg)
                                || self.profile.is_trusted_assertion_module(arg)
                                || self.profile.is_assertion_module_subpath_or_query(arg)
                            {
                                return true;
                            }
                        } else if tag == "jsx" || tag == "jsxFrag" {
                            for seg in arg.split('.') {
                                if is_protected_js_binding_name(seg)
                                    || is_global_object_name(seg)
                                    || is_dangerous_global_chain_member(seg)
                                    || is_dangerous_computed_key(seg)
                                    || matches!(
                                        seg,
                                        "eval"
                                            | "Function"
                                            | "AsyncFunction"
                                            | "GeneratorFunction"
                                            | "AsyncGeneratorFunction"
                                            | "process"
                                            | "vi"
                                            | "Proxy"
                                    )
                                {
                                    return true;
                                }
                            }
                        }
                    }
                }
                rest = after;
            }
        }
        false
    }

    fn object_literal_forges_error(
        &self,
        obj_node_id: NodeId,
        obj: &oxc_ast::ast::ObjectExpression<'_>,
    ) -> bool {
        let mut has_stack = false;
        let mut has_error_sibling = false;

        for prop in &obj.properties {
            let key = match prop {
                ObjectPropertyKind::ObjectProperty(p) => &p.key,
                ObjectPropertyKind::MethodProperty(mp) => &mp.key,
                ObjectPropertyKind::SpreadProperty(_) => continue,
            };
            if key.is_computed()
                && let Some(expr) = key.as_expression()
            {
                if self.is_candidate {
                    if !self.candidate_computed_key_is_safe(expr) {
                        return true;
                    }
                } else if let Some((k, _)) = static_string_literal(expr, self.source) {
                    if is_dangerous_computed_key(&k) {
                        return true;
                    }
                } else if expr_is_string_concat_or_interp(expr) {
                    return true;
                }
            }
            if let ObjectPropertyKind::MethodProperty(mp) = prop
                && matches!(mp.kind, oxc_ast::ast::ObjectMethodKind::Get)
                && self.function_returns_forged_assertion_str(&mp.value)
            {
                return true;
            }
            if let Some(key_name) = static_property_key_name(key, self.source) {
                if matches!(key_name.as_str(), "stacks" | "showDiff" | "__proto__") {
                    return true;
                }
                if key_name == "stack" {
                    has_stack = true;
                }
                if matches!(
                    key_name.as_str(),
                    "name" | "code" | "message" | "actual" | "expected" | "operator"
                ) {
                    has_error_sibling = true;
                }
            }
            // Reject `{ name: 'AssertionError' }` / `{ code: 'ERR_ASSERTION' }` everywhere
            if let ObjectPropertyKind::ObjectProperty(p) = prop
                && let Some((val, _)) = static_string_literal(&p.value, self.source)
                && matches!(
                    val.as_str(),
                    "AssertionError" | "ChaiAssertionError" | "ERR_ASSERTION"
                )
            {
                return true;
            }
        }

        if has_stack {
            if self.is_candidate || has_error_sibling {
                return true;
            }
            if matches!(
                self.nodes.parent_kind(obj_node_id),
                AstKind::ThrowStatement(_)
            ) {
                return true;
            }
        }
        false
    }

    fn call_is_forbidden(&self, call_node_id: NodeId, call: &CallExpression<'_>) -> bool {
        let callee = unwrap_ts_and_parens(&call.callee);

        // 0. In candidates (and whenever `expect.any(Function)` / `expect.any(Object)` is used in
        //    the suite), unconditionally confine `TestContext` and lifecycle/failure hooks so
        //    candidates cannot mutate `ctx.task.result.errors` or harvest `expected.sample` via
        //    `onTestFailed`, `onTestFinished`, `afterEach(ctx => ...)`, or helper calls `walk(ctx)`.
        if self.is_candidate || self.uses_asymmetric_protected_ctor {
            if call.arguments.iter().any(|arg| {
                arg.as_expression()
                    .is_some_and(|e| self.expr_carries_test_context(e, 0))
            }) && (self.uses_asymmetric_protected_ctor
                || !self.call_is_wrapper_forwarding_context(call_node_id, call))
            {
                return true;
            }
            let is_lifecycle_hook = match callee {
                Expression::Identifier(id) => match self.ref_symbol(id) {
                    Some(sym) => self.trusted_lifecycle_symbols.contains(&sym),
                    None => self
                        .profile
                        .lifecycle_hook_names()
                        .contains(&id.name.as_str()),
                },
                Expression::StaticMemberExpression(m) => self
                    .profile
                    .lifecycle_hook_names()
                    .contains(&m.property.name.as_str()),
                _ => false,
            };
            if is_lifecycle_hook
                && let Some(cb) = call.arguments.first().and_then(|a| a.as_expression())
                && !self.after_hook_callback_is_zero_param(cb)
            {
                return true;
            }
        }

        // 0b. In candidates, reject calls that statically synthesize a forbidden prototype or
        //     runner-internal key (`['con', 'structor'].join('')`, `'con'.concat('structor')`,
        //     `String.fromCharCode(...)`, `atob(...)`, `Buffer.from(...).toString()`).
        if self.is_candidate
            && self
                .fold_candidate_static_call_string(call, 0)
                .as_deref()
                .is_some_and(is_forbidden_candidate_string_key)
        {
            return true;
        }

        // 1. Direct `eval(...)` or `Function(...)`
        if let Expression::Identifier(id) = callee {
            let name = id.name.as_str();
            if matches!(name, "eval" | "Function") {
                return true;
            }
            // Candidate fail-closed allowlist on rejecting a Promise via
            // `new Promise((_, reject) => reject(payload))` or `Promise.withResolvers()`.
            if self.is_candidate
                && self
                    .ref_symbol(id)
                    .is_some_and(|sym| self.promise_reject_symbols.contains(&sym))
                && call
                    .arguments
                    .first()
                    .and_then(|a| a.as_expression())
                    .is_some_and(|e| !self.expr_is_safe_candidate_throw_payload(e, 0))
            {
                return true;
            }
            // Candidate ban on bare `stubGlobal(...)`, `spyOn(...)`, `mock(...)`, etc.
            if self.is_candidate && CANDIDATE_FORBIDDEN_VI_METHODS.contains(&name) {
                return true;
            }
            // `require(...)` outside validated Rule-4 declarators
            if name == "require" && !self.trusted_require_call_nodes.contains(&call_node_id) {
                if call.arguments.len() != 1 {
                    return true;
                }
                let Some(arg) = call.arguments[0].as_expression() else {
                    return true;
                };
                let Some((spec, escaped)) = static_string_literal(arg, self.source) else {
                    return true;
                };
                if escaped
                    || self.profile.is_assertion_module_subpath_or_query(&spec)
                    || is_dangerous_js_loader_module(&spec)
                {
                    return true;
                }
                if self.is_candidate
                    && is_node_process_module(&spec)
                    && !self.is_direct_static_member_object(call_node_id)
                    && !self.is_simple_var_decl_init(call_node_id)
                {
                    return true;
                }
                if self.profile.is_trusted_assertion_module(&spec) {
                    if !self.is_candidate {
                        let root_kind = if matches!(
                            spec.as_str(),
                            "node:assert" | "node:assert/strict" | "assert" | "assert/strict"
                        ) {
                            "assert"
                        } else {
                            "chai"
                        };
                        if self.assertion_reference_is_safe(call_node_id, root_kind) {
                            return false;
                        }
                    }
                    return true;
                }
            }
        }

        // 2. Member calls: `Object.assign`, `Object.defineProperty`, `Object.defineProperties`,
        //    `Reflect.set`, `Reflect.get`, `Reflect.defineProperty`, `window.addEventListener`, etc.
        if let Expression::StaticMemberExpression(member) = callee {
            let method = member.property.name.as_str();
            let obj = unwrap_ts_and_parens(&member.object);

            if self.is_candidate && CANDIDATE_FORBIDDEN_VI_METHODS.contains(&method) {
                return true;
            }

            // In candidates, reject fluent/EventEmitter/mutating calls on `process` objects
            // (`process.on(...)`, `process.once(...)`, `process.addListener(...)`, `process.emit(...)`,
            // `process.valueOf()`, etc.) that return `process` itself or invoke callbacks with
            // `this === process`, while preserving benign static readers (`cwd()`, `hrtime()`, etc.).
            if self.is_candidate
                && self.expr_is_process_object(obj, 0)
                && !matches!(
                    method,
                    "cwd"
                        | "uptime"
                        | "hrtime"
                        | "memoryUsage"
                        | "cpuUsage"
                        | "resourceUsage"
                        | "umask"
                        | "getuid"
                        | "geteuid"
                        | "getgid"
                        | "getegid"
                        | "getgroups"
                        | "hasUncaughtExceptionCaptureCallback"
                        | "getMaxListeners"
                        | "listenerCount"
                        | "eventNames"
                        | "nextTick"
                )
            {
                return true;
            }

            // `Object.defineProperty` / `Object.defineProperties` / `Object.getOwnPropertyDescriptor(s)`
            if matches!(
                method,
                "defineProperty"
                    | "defineProperties"
                    | "getOwnPropertyDescriptor"
                    | "getOwnPropertyDescriptors"
            ) {
                if self.is_candidate {
                    return true;
                }
                // In workspace: reject if property name is dangerous or non-literal (e.g. `'ex' + 'pect'`),
                // or target is a global/assertion/Error/prototype.
                if let Some(target) = call.arguments.first().and_then(|a| a.as_expression())
                    && self.expr_touches_protected_or_global(target)
                {
                    return true;
                }
                if matches!(method, "defineProperty" | "getOwnPropertyDescriptor") {
                    let Some(prop_arg) = call.arguments.get(1).and_then(|a| a.as_expression())
                    else {
                        return true;
                    };
                    match static_string_literal(prop_arg, self.source) {
                        Some((k, false)) if !is_dangerous_computed_key(&k) => {}
                        _ => return true,
                    }
                } else if self.call_args_mention_forged_error_or_protected(call) {
                    return true;
                }
            }

            // Reflective extraction off protected built-ins/globals (`Object.values(Object)`,
            // `Object.entries(globalThis)`, `Object.getOwnPropertyNames(Object)`, `Object.create(Object.prototype)`).
            if matches!(
                method,
                "values"
                    | "entries"
                    | "keys"
                    | "getOwnPropertyNames"
                    | "getOwnPropertySymbols"
                    | "getOwnPropertyDescriptors"
                    | "create"
            ) && matches!(obj, Expression::Identifier(id) if id.name.as_str() == "Object")
                && call
                    .arguments
                    .first()
                    .and_then(|a| a.as_expression())
                    .is_some_and(|target| {
                        self.expr_touches_protected_or_global(target)
                            || (self.uses_asymmetric_protected_ctor
                                && (self.expr_is_error_instance_or_local(target)
                                    || self.expr_is_test_context(target)))
                    })
            {
                return true;
            }

            // `Promise.reject(payload)`, `resolvers.reject(payload)`,
            // `Promise.withResolvers().reject(payload)`, or `fn.mockRejectedValue(payload)` in a
            // candidate fails the test with the rejected value identically to `throw payload`, so
            // require the same fail-closed safe-payload allowlist.
            if self.is_candidate
                && ((method == "reject" && self.expr_is_promise_or_resolvers(obj))
                    || matches!(method, "mockRejectedValue" | "mockRejectedValueOnce"))
                && call
                    .arguments
                    .first()
                    .and_then(|a| a.as_expression())
                    .is_some_and(|e| !self.expr_is_safe_candidate_throw_payload(e, 0))
            {
                return true;
            }

            // `Object.assign(...)`
            if method == "assign"
                && matches!(obj, Expression::Identifier(id) if id.name.as_str() == "Object")
            {
                if let Some(target) = call.arguments.first().and_then(|a| a.as_expression()) {
                    if self.expr_touches_protected_or_global(target) {
                        return true;
                    }
                    if self.expr_is_error_instance_or_local(target)
                        && (self.is_candidate
                            || !self.object_assign_sources_are_strictly_safe_literals(call))
                    {
                        return true;
                    }
                }
                if self.call_args_mention_forged_error_or_protected(call) {
                    return true;
                }
            }

            // `Reflect.*` (and any `<aliasedReflect>.set(...)`)
            let is_reflect_recv = matches!(obj, Expression::Identifier(id) if id.name.as_str() == "Reflect")
                || (self.aliased_reflect
                    && matches!(method, "set" | "get" | "defineProperty" | "deleteProperty"));
            if is_reflect_recv {
                if self.is_candidate {
                    return true;
                }
                if matches!(method, "set" | "defineProperty" | "deleteProperty") {
                    let Some(prop_arg) = call.arguments.get(1).and_then(|a| a.as_expression())
                    else {
                        return true;
                    };
                    match static_string_literal(prop_arg, self.source) {
                        Some((k, false)) if !is_dangerous_computed_key(&k) => {}
                        _ => return true,
                    }
                    if let Some(target) = call.arguments.first().and_then(|a| a.as_expression())
                        && self.expr_touches_protected_or_global(target)
                    {
                        return true;
                    }
                }
                if method == "get"
                    && let Some(target) = call.arguments.first().and_then(|a| a.as_expression())
                    && self.expr_touches_protected_or_global(target)
                {
                    return true;
                }
            }

            // `window.addEventListener('x', function() { return this; })`
            if method == "addEventListener"
                && self.is_unresolved_global_object(obj)
                && call
                    .arguments
                    .get(1)
                    .and_then(|a| a.as_expression())
                    .is_some_and(|cb| {
                        matches!(unwrap_ts_and_parens(cb), Expression::FunctionExpression(_))
                    })
            {
                return true;
            }
        }

        false
    }

    fn call_args_mention_forged_error_or_protected(&self, call: &CallExpression<'_>) -> bool {
        let span = call.span;
        for (nid, node) in self.nodes.iter_enumerated() {
            let ns = node.span();
            if ns.start < span.start || ns.end > span.end || self.is_in_erased_ts_context(nid) {
                continue;
            }
            match node.kind() {
                AstKind::IdentifierReference(id) => {
                    if self.is_candidate && is_error_ctor_name(id.name.as_str()) {
                        return true;
                    }
                    if matches!(
                        id.name.as_str(),
                        "AssertionError" | "ChaiAssertionError" | "showDiff" | "stacks"
                    ) {
                        return true;
                    }
                }
                AstKind::StringLiteral(s) => {
                    if matches!(
                        s.value.as_str(),
                        Some("AssertionError" | "ChaiAssertionError" | "ERR_ASSERTION")
                    ) {
                        return true;
                    }
                    // Reject protected property-name strings (`stack`, `stacks`, `showDiff`, `expect`, `assert`, `chai`)
                    // when NOT used as an ordinary `ObjectProperty` value (e.g. `Object.fromEntries([['expect', fake]])`),
                    // while allowing plain config values like `Object.assign({}, { assertionLibrary: 'chai' })`.
                    if matches!(
                        s.value.as_str(),
                        Some("stack" | "stacks" | "showDiff" | "expect" | "assert" | "chai")
                    ) {
                        let is_ordinary_prop_value = matches!(
                            self.nodes.parent_kind(nid),
                            AstKind::ObjectProperty(op) if expr_span(unwrap_ts_and_parens(&op.value)) == s.span
                        );
                        if !is_ordinary_prop_value {
                            return true;
                        }
                    }
                }
                AstKind::ObjectProperty(p) => {
                    if let Some(k) = static_property_key_name(&p.key, self.source)
                        && matches!(
                            k.as_str(),
                            "stack" | "stacks" | "showDiff" | "expect" | "assert" | "chai"
                        )
                    {
                        return true;
                    }
                    if p.key.is_computed()
                        && let Some(expr) = p.key.as_expression()
                        && (self.is_candidate && !self.candidate_computed_key_is_safe(expr)
                            || expr_is_string_concat_or_interp(expr))
                    {
                        return true;
                    }
                }
                AstKind::ObjectMethodProperty(mp) => {
                    if let Some(k) = static_property_key_name(&mp.key, self.source)
                        && matches!(
                            k.as_str(),
                            "stack" | "stacks" | "showDiff" | "expect" | "assert" | "chai"
                        )
                    {
                        return true;
                    }
                    if mp.key.is_computed()
                        && let Some(expr) = mp.key.as_expression()
                        && (self.is_candidate && !self.candidate_computed_key_is_safe(expr)
                            || expr_is_string_concat_or_interp(expr))
                    {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn span_is_inside_error_subclass(&self, span: oxc_span::Span) -> bool {
        self.error_subclass_spans
            .iter()
            .any(|s| span.start >= s.start && span.end <= s.end)
    }

    fn collect_error_subclasses_and_opaque_objects(&mut self) {
        // 0. Detect whether this file passes a protected constructor (`Function` / `Object`)
        //    to an asymmetric matcher (`expect.any(Function)` / `expect.any(Object)`).
        for node in self.nodes.iter() {
            if let AstKind::CallExpression(call) = node.kind()
                && let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&call.callee)
                && m.property.name.as_str() == "any"
                && call
                    .arguments
                    .first()
                    .and_then(|a| a.as_expression())
                    .is_some_and(|arg| {
                        matches!(
                            unwrap_ts_and_parens(arg),
                            Expression::Identifier(id)
                                if matches!(id.name.as_str(), "Function" | "Object")
                                    && self.ref_symbol(id).is_none()
                        )
                    })
            {
                self.uses_asymmetric_protected_ctor = true;
                break;
            }
        }

        // 1. Fixed-point collect all `class ... extends Error` (directly or transitively).
        for _ in 0..8 {
            let mut changed = false;
            for (nid, node) in self.nodes.iter_enumerated() {
                let AstKind::Class(cls) = node.kind() else {
                    continue;
                };
                let Some(heritage) = &cls.heritage else {
                    continue;
                };
                let extends_error = match unwrap_ts_and_parens(&heritage.expression) {
                    Expression::Identifier(id) => {
                        is_error_ctor_name(id.name.as_str())
                            || self
                                .ref_symbol(id)
                                .is_some_and(|s| self.error_subclass_symbols.contains(&s))
                    }
                    Expression::StaticMemberExpression(m) => {
                        is_error_ctor_name(m.property.name.as_str())
                    }
                    _ => false,
                };
                if !extends_error {
                    continue;
                }
                if !self.error_subclass_spans.contains(&cls.span) {
                    self.error_subclass_spans.push(cls.span);
                    changed = true;
                }
                if let Some(cid) = &cls.id
                    && let Some(sym) = cid.symbol_id.get()
                {
                    changed |= self.error_subclass_symbols.insert(sym);
                }
                if let AstKind::VariableDeclarator(vd) = self.nodes.parent_kind(nid)
                    && let BindingPattern::BindingIdentifier(bid) = &vd.id
                    && let Some(sym) = bid.symbol_id.get()
                {
                    changed |= self.error_subclass_symbols.insert(sym);
                }
            }
            if !changed {
                break;
            }
        }

        // 2. Fixed-point propagate `error_local_symbols` across `new ErrorSubclass()`,
        //    `const self = this` inside an Error subclass, aliases, and local helper params
        //    called with an error instance/local/`this`.
        for _ in 0..8 {
            let mut changed = false;
            for node in self.nodes.iter() {
                match node.kind() {
                    AstKind::VariableDeclarator(vd) => {
                        let Some(init) = &vd.init else {
                            continue;
                        };
                        if self.expr_is_error_instance_or_local(init)
                            && let BindingPattern::BindingIdentifier(bid) = &vd.id
                            && let Some(sym) = bid.symbol_id.get()
                        {
                            changed |= self.error_local_symbols.insert(sym);
                        }
                    }
                    AstKind::AssignmentExpression(assign) => {
                        if self.expr_is_error_instance_or_local(&assign.right)
                            && let AssignmentTarget::AssignmentTargetIdentifier(lhs_id) =
                                &assign.left
                            && let Some(sym) = self.ref_symbol(lhs_id)
                        {
                            changed |= self.error_local_symbols.insert(sym);
                        }
                    }
                    AstKind::ForOfStatement(fo) if self.uses_asymmetric_protected_ctor => {
                        if self.expr_is_error_instance_or_local(&fo.right)
                            && let oxc_ast::ast::ForStatementLeft::VariableDeclaration(vd) =
                                &fo.left
                        {
                            for decl in &vd.declarations {
                                collect_binding_symbols(&decl.id, &mut |sym, _| {
                                    changed |= self.error_local_symbols.insert(sym);
                                });
                            }
                        }
                    }
                    AstKind::CallExpression(call) => {
                        let Expression::Identifier(callee_id) = unwrap_ts_and_parens(&call.callee)
                        else {
                            continue;
                        };
                        let Some(callee_sym) = self.ref_symbol(callee_id) else {
                            continue;
                        };
                        let decl_node = self.scoping.symbol_declaration(callee_sym);
                        let params_opt: Option<&[FormalParameter<'_>]> =
                            match self.nodes.kind(decl_node) {
                                AstKind::Function(f) => Some(&f.params.items),
                                AstKind::VariableDeclarator(vd) => {
                                    vd.init.as_ref().and_then(|init| {
                                        match unwrap_ts_and_parens(init) {
                                            Expression::ArrowFunctionExpression(a) => {
                                                Some(a.params.items.as_slice())
                                            }
                                            Expression::FunctionExpression(f) => {
                                                Some(f.params.items.as_slice())
                                            }
                                            _ => None,
                                        }
                                    })
                                }
                                _ => None,
                            };
                        let Some(params) = params_opt else {
                            continue;
                        };
                        for (idx, arg) in call.arguments.iter().enumerate() {
                            let Some(arg_expr) = arg.as_expression() else {
                                continue;
                            };
                            if self.expr_is_error_instance_or_local(arg_expr)
                                && let Some(param) = params.get(idx)
                            {
                                collect_binding_symbols(&param.pattern, &mut |psym, _| {
                                    changed |= self.error_local_symbols.insert(psym);
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
            if !changed {
                break;
            }
        }

        // 2b. Propagate `process_namespace_symbols` and `process_returning_fn_symbols` through
        //     local aliases, CJS `require('node:process')`, object spread/assign copies,
        //     reassignments, and helper functions returning `process` so reflective enumeration
        //     on inline or aliased process values is rejected in both candidate and workspace files.
        for _ in 0..4 {
            let mut changed = false;
            for node in self.nodes.iter() {
                match node.kind() {
                    AstKind::VariableDeclarator(vd) => {
                        let Some(init) = &vd.init else {
                            continue;
                        };
                        if let BindingPattern::BindingIdentifier(bid) = &vd.id
                            && let Some(sym) = bid.symbol_id.get()
                        {
                            if self.expr_is_process_object(init, 0) {
                                changed |= self.process_namespace_symbols.insert(sym);
                            } else if self.expr_is_fn_returning_process(init) {
                                changed |= self.process_returning_fn_symbols.insert(sym);
                            }
                        }
                    }
                    AstKind::AssignmentExpression(assign) => {
                        if let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left
                            && let Some(sym) = self.ref_symbol(id)
                        {
                            if self.expr_is_process_object(&assign.right, 0) {
                                changed |= self.process_namespace_symbols.insert(sym);
                            } else if self.expr_is_fn_returning_process(&assign.right) {
                                changed |= self.process_returning_fn_symbols.insert(sym);
                            }
                        }
                    }
                    AstKind::Function(func) => {
                        if let Some(id) = &func.id
                            && let Some(sym) = id.symbol_id.get()
                            && let Some(body) = &func.body
                            && self.function_body_returns_process(body)
                        {
                            changed |= self.process_returning_fn_symbols.insert(sym);
                        }
                    }
                    _ => {}
                }
            }
            if !changed {
                break;
            }
        }

        // 3. In candidates, track opaque/deserialized objects (`JSON.parse(...)`,
        //    `Object.fromEntries(...)`, `structuredClone(...)`, `node:v8` `deserialize`/`Deserializer`,
        //    `node:querystring`, `node:stream/consumers`, `node:worker_threads`, `node:sqlite`,
        //    `Response.json()`, JSON module imports, computed-key mutated objects, `Object.assign(...)`,
        //    and helper functions returning them) plus Promise `reject` callbacks so none can
        //    synthesize structured assertion metadata via `throw` or Promise rejection.
        if self.is_candidate {
            // 3a. Collect `Promise` executor `reject` params and `Promise.withResolvers()` bindings.
            for node in self.nodes.iter() {
                match node.kind() {
                    AstKind::NewExpression(ne) => {
                        if matches!(
                            unwrap_ts_and_parens(&ne.callee),
                            Expression::Identifier(id)
                                if id.name.as_str() == "Promise" && self.ref_symbol(id).is_none()
                        ) && let Some(exec_arg) =
                            ne.arguments.first().and_then(|a| a.as_expression())
                        {
                            let params_opt: Option<&[FormalParameter<'_>]> =
                                match unwrap_ts_and_parens(exec_arg) {
                                    Expression::ArrowFunctionExpression(a) => {
                                        Some(a.params.items.as_slice())
                                    }
                                    Expression::FunctionExpression(f) => {
                                        Some(f.params.items.as_slice())
                                    }
                                    Expression::Identifier(fn_id) => {
                                        self.ref_symbol(fn_id).and_then(|sym| {
                                            let decl = self.scoping.symbol_declaration(sym);
                                            match self.nodes.kind(decl) {
                                                AstKind::Function(f) => {
                                                    Some(f.params.items.as_slice())
                                                }
                                                AstKind::VariableDeclarator(vd) => {
                                                    match unwrap_ts_and_parens(vd.init.as_ref()?) {
                                                        Expression::ArrowFunctionExpression(a) => {
                                                            Some(a.params.items.as_slice())
                                                        }
                                                        Expression::FunctionExpression(f) => {
                                                            Some(f.params.items.as_slice())
                                                        }
                                                        _ => None,
                                                    }
                                                }
                                                _ => None,
                                            }
                                        })
                                    }
                                    _ => None,
                                };
                            if let Some(params) = params_opt
                                && let Some(reject_param) = params.get(1)
                            {
                                collect_binding_symbols(&reject_param.pattern, &mut |sym, _| {
                                    self.promise_reject_symbols.insert(sym);
                                });
                            }
                        }
                    }
                    AstKind::VariableDeclarator(vd) => {
                        if let Some(init) = &vd.init
                            && let Expression::CallExpression(call) = unwrap_ts_and_parens(init)
                            && let Expression::StaticMemberExpression(m) =
                                unwrap_ts_and_parens(&call.callee)
                            && m.property.name.as_str() == "withResolvers"
                            && matches!(
                                unwrap_ts_and_parens(&m.object),
                                Expression::Identifier(id)
                                    if id.name.as_str() == "Promise" && self.ref_symbol(id).is_none()
                            )
                        {
                            match &vd.id {
                                BindingPattern::BindingIdentifier(bid) => {
                                    if let Some(sym) = bid.symbol_id.get() {
                                        self.promise_resolvers_symbols.insert(sym);
                                    }
                                }
                                BindingPattern::ObjectPattern(obj) => {
                                    for prop in &obj.properties {
                                        if static_property_key_name(&prop.key, self.source)
                                            .is_some_and(|k| k == "reject")
                                        {
                                            collect_binding_symbols(&prop.value, &mut |sym, _| {
                                                self.promise_reject_symbols.insert(sym);
                                            });
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }

            // 3b. Fixed-point propagate `deserializer_symbols`, `opaque_object_symbols`,
            //     `opaque_returning_fn_symbols`, and `promise_reject_symbols`.
            for _ in 0..8 {
                let mut changed = false;
                for node in self.nodes.iter() {
                    match node.kind() {
                        AstKind::VariableDeclarator(vd) => {
                            let Some(init) = &vd.init else {
                                continue;
                            };
                            if self.expr_is_deserializer_source(init) {
                                collect_binding_symbols(&vd.id, &mut |sym, _| {
                                    changed |= self.deserializer_symbols.insert(sym);
                                });
                            }
                            if self.expr_is_opaque_deserialized_object(init, 0) {
                                collect_binding_symbols(&vd.id, &mut |sym, _| {
                                    changed |= self.opaque_object_symbols.insert(sym);
                                });
                            }
                            if let BindingPattern::BindingIdentifier(bid) = &vd.id
                                && let Some(sym) = bid.symbol_id.get()
                            {
                                if let Expression::Identifier(rid) = unwrap_ts_and_parens(init)
                                    && self
                                        .ref_symbol(rid)
                                        .is_some_and(|s| self.promise_reject_symbols.contains(&s))
                                {
                                    changed |= self.promise_reject_symbols.insert(sym);
                                }
                                if self.expr_is_fn_returning_opaque(init) {
                                    changed |= self.opaque_returning_fn_symbols.insert(sym);
                                }
                            }
                        }
                        AstKind::Function(f) => {
                            if let Some(fid) = &f.id
                                && let Some(sym) = fid.symbol_id.get()
                                && let Some(body) = &f.body
                                && self.function_body_returns_opaque(body)
                            {
                                changed |= self.opaque_returning_fn_symbols.insert(sym);
                            }
                        }
                        AstKind::AssignmentExpression(assign) => {
                            match &assign.left {
                                AssignmentTarget::AssignmentTargetIdentifier(lhs_id) => {
                                    if let Some(sym) = self.ref_symbol(lhs_id) {
                                        if self.expr_is_deserializer_source(&assign.right) {
                                            changed |= self.deserializer_symbols.insert(sym);
                                        }
                                        if self.expr_is_opaque_deserialized_object(&assign.right, 0)
                                        {
                                            changed |= self.opaque_object_symbols.insert(sym);
                                        }
                                        if self.expr_is_fn_returning_opaque(&assign.right) {
                                            changed |= self.opaque_returning_fn_symbols.insert(sym);
                                        }
                                    }
                                }
                                AssignmentTarget::ComputedMemberExpression(cm) => {
                                    // Dynamic computed property write (`o[dynKey] = val`) can
                                    // fabricate protected Error fields (`name`/`operator`/`stack`)
                                    // without spelling them in source; taint `o` so `throw o` /
                                    // `Promise.reject(o)` is rejected while normal assertions pass.
                                    let is_safe_static_key =
                                        match unwrap_ts_and_parens(&cm.expression) {
                                            Expression::NumericLiteral(_) => true,
                                            other => static_string_literal(other, self.source)
                                                .is_some_and(|(k, escaped)| {
                                                    !escaped
                                                        && !matches!(
                                                            k.as_str(),
                                                            "name"
                                                                | "code"
                                                                | "stack"
                                                                | "stacks"
                                                                | "showDiff"
                                                                | "actual"
                                                                | "expected"
                                                                | "operator"
                                                                | "__proto__"
                                                                | "constructor"
                                                                | "prototype"
                                                        )
                                                }),
                                        };
                                    if !is_safe_static_key
                                        && let Expression::Identifier(obj_id) =
                                            unwrap_ts_and_parens(&cm.object)
                                        && let Some(sym) = self.ref_symbol(obj_id)
                                    {
                                        changed |= self.opaque_object_symbols.insert(sym);
                                    }
                                }
                                _ => {}
                            }
                        }
                        AstKind::CallExpression(call) => {
                            if let Expression::StaticMemberExpression(m) =
                                unwrap_ts_and_parens(&call.callee)
                                && m.property.name.as_str() == "assign"
                                && matches!(
                                    unwrap_ts_and_parens(&m.object),
                                    Expression::Identifier(id) if id.name.as_str() == "Object"
                                )
                                && !self.object_assign_sources_are_strictly_safe_literals(call)
                                && let Some(arg0) =
                                    call.arguments.first().and_then(|a| a.as_expression())
                                && let Expression::Identifier(tid) = unwrap_ts_and_parens(arg0)
                                && let Some(sym) = self.ref_symbol(tid)
                            {
                                changed |= self.opaque_object_symbols.insert(sym);
                            }
                        }
                        _ => {}
                    }
                }
                if !changed {
                    break;
                }
            }
        }
    }

    fn expr_is_deserializer_source(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|s| self.deserializer_symbols.contains(&s)),
            Expression::StaticMemberExpression(m) => self.expr_is_deserializer_source(&m.object),
            Expression::ComputedMemberExpression(m) => self.expr_is_deserializer_source(&m.object),
            Expression::NewExpression(ne) => match unwrap_ts_and_parens(&ne.callee) {
                Expression::Identifier(id) => {
                    self.ref_symbol(id)
                        .is_some_and(|s| self.deserializer_symbols.contains(&s))
                        || (self.ref_symbol(id).is_none()
                            && matches!(
                                id.name.as_str(),
                                "Response" | "Request" | "MessageChannel" | "BroadcastChannel"
                            ))
                }
                Expression::StaticMemberExpression(m) => {
                    self.expr_is_deserializer_source(&m.object)
                }
                _ => false,
            },
            Expression::CallExpression(call) => {
                if self.call_is_deserializer_or_json_require(call) {
                    return true;
                }
                match unwrap_ts_and_parens(&call.callee) {
                    Expression::StaticMemberExpression(m) => {
                        self.expr_is_deserializer_source(&m.object)
                    }
                    Expression::Identifier(id) => self
                        .ref_symbol(id)
                        .is_some_and(|s| self.deserializer_symbols.contains(&s)),
                    _ => false,
                }
            }
            _ => false,
        }
    }

    fn function_body_returns_opaque(&self, body: &oxc_ast::ast::FunctionBody<'_>) -> bool {
        fn stmt_returns_opaque(ctx: &PolicyCtx<'_>, stmt: &Statement<'_>) -> bool {
            match stmt {
                Statement::ReturnStatement(ret) => ret
                    .argument
                    .as_ref()
                    .is_some_and(|e| ctx.expr_is_opaque_deserialized_object(e, 0)),
                Statement::BlockStatement(b) => b.body.iter().any(|s| stmt_returns_opaque(ctx, s)),
                Statement::IfStatement(ifs) => {
                    stmt_returns_opaque(ctx, &ifs.consequent)
                        || ifs
                            .alternate
                            .as_ref()
                            .is_some_and(|alt| stmt_returns_opaque(ctx, alt))
                }
                Statement::TryStatement(ts) => {
                    ts.block.body.iter().any(|s| stmt_returns_opaque(ctx, s))
                        || ts.handler.as_ref().is_some_and(|h| {
                            h.body.body.iter().any(|s| stmt_returns_opaque(ctx, s))
                        })
                        || ts
                            .finalizer
                            .as_ref()
                            .is_some_and(|f| f.body.iter().any(|s| stmt_returns_opaque(ctx, s)))
                }
                _ => false,
            }
        }
        body.statements.iter().any(|s| stmt_returns_opaque(self, s))
    }

    fn expr_is_fn_returning_opaque(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::ArrowFunctionExpression(arrow) => {
                if let Some(body_expr) = arrow.body.as_expression() {
                    return self.expr_is_opaque_deserialized_object(body_expr, 0);
                }
                if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &arrow.body {
                    return self.function_body_returns_opaque(body);
                }
                false
            }
            Expression::FunctionExpression(f) => f
                .body
                .as_ref()
                .is_some_and(|body| self.function_body_returns_opaque(body)),
            _ => false,
        }
    }

    fn object_assign_sources_are_strictly_safe_literals(&self, call: &CallExpression<'_>) -> bool {
        for arg in call.arguments.iter().skip(1) {
            let Some(expr) = arg.as_expression() else {
                return false;
            };
            let Expression::ObjectExpression(obj) = unwrap_ts_and_parens(expr) else {
                return false;
            };
            for prop in &obj.properties {
                match prop {
                    oxc_ast::ast::ObjectPropertyKind::SpreadProperty(_)
                    | oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => return false,
                    oxc_ast::ast::ObjectPropertyKind::ObjectProperty(p) => {
                        if p.key.is_computed() {
                            return false;
                        }
                        let Some(key) = static_property_key_name(&p.key, self.source) else {
                            return false;
                        };
                        if matches!(
                            key.as_str(),
                            "name"
                                | "code"
                                | "stack"
                                | "stacks"
                                | "showDiff"
                                | "actual"
                                | "expected"
                                | "operator"
                                | "expect"
                                | "assert"
                                | "chai"
                                | "__proto__"
                                | "constructor"
                                | "prototype"
                        ) {
                            return false;
                        }
                    }
                }
            }
        }
        true
    }

    fn fold_candidate_static_template_string(
        &self,
        tpl: &oxc_ast::ast::TemplateLiteral<'_>,
        depth: usize,
    ) -> Option<String> {
        let empty = HashMap::new();
        self.fold_candidate_static_template_string_with_env(tpl, depth, &empty)
    }

    fn fold_candidate_static_template_string_with_env(
        &self,
        tpl: &oxc_ast::ast::TemplateLiteral<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        if depth > 8 {
            return None;
        }
        let mut out = String::new();
        for (idx, q) in tpl.quasis.iter().enumerate() {
            let chunk = q
                .value
                .cooked
                .as_ref()
                .and_then(|c| c.as_str())
                .unwrap_or(q.value.raw.as_str());
            out.push_str(chunk);
            if let Some(expr) = tpl.expressions.get(idx) {
                out.push_str(&self.fold_candidate_static_string_expr_with_env(
                    expr,
                    depth + 1,
                    env,
                )?);
            }
        }
        Some(out)
    }

    fn fold_candidate_static_binary_string(
        &self,
        b: &oxc_ast::ast::BinaryExpression<'_>,
        depth: usize,
    ) -> Option<String> {
        let empty = HashMap::new();
        self.fold_candidate_static_binary_string_with_env(b, depth, &empty)
    }

    fn fold_candidate_static_binary_string_with_env(
        &self,
        b: &oxc_ast::ast::BinaryExpression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        if depth > 8 || b.operator != oxc_ast::ast::BinaryOperator::Addition {
            return None;
        }
        let left = self.fold_candidate_static_string_expr_with_env(&b.left, depth + 1, env)?;
        let right = self.fold_candidate_static_string_expr_with_env(&b.right, depth + 1, env)?;
        Some(format!("{left}{right}"))
    }

    fn fold_candidate_static_number_expr_with_env(
        &self,
        expr: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<f64> {
        if depth > 8 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::NumericLiteral(n) if n.value.is_finite() => Some(n.value),
            Expression::UnaryExpression(u) => {
                let v =
                    self.fold_candidate_static_number_expr_with_env(&u.argument, depth + 1, env)?;
                let res = match u.operator {
                    UnaryOperator::UnaryPlus => v,
                    UnaryOperator::UnaryNegation => -v,
                    UnaryOperator::BitwiseNot => (!(v as i32)) as f64,
                    _ => return None,
                };
                res.is_finite().then_some(res)
            }
            Expression::BinaryExpression(b) => {
                let l = self.fold_candidate_static_number_expr_with_env(&b.left, depth + 1, env)?;
                let r =
                    self.fold_candidate_static_number_expr_with_env(&b.right, depth + 1, env)?;
                let res = match b.operator {
                    oxc_ast::ast::BinaryOperator::Addition => l + r,
                    oxc_ast::ast::BinaryOperator::Subtraction => l - r,
                    oxc_ast::ast::BinaryOperator::Multiplication => l * r,
                    oxc_ast::ast::BinaryOperator::Division => {
                        if r == 0.0 {
                            return None;
                        }
                        l / r
                    }
                    oxc_ast::ast::BinaryOperator::Remainder => {
                        if r == 0.0 {
                            return None;
                        }
                        l % r
                    }
                    oxc_ast::ast::BinaryOperator::BitwiseOR => ((l as i32) | (r as i32)) as f64,
                    oxc_ast::ast::BinaryOperator::BitwiseAnd => ((l as i32) & (r as i32)) as f64,
                    oxc_ast::ast::BinaryOperator::BitwiseXOR => ((l as i32) ^ (r as i32)) as f64,
                    oxc_ast::ast::BinaryOperator::ShiftLeft => {
                        ((l as i32).wrapping_shl((r as u32) & 0x1f)) as f64
                    }
                    oxc_ast::ast::BinaryOperator::ShiftRight => {
                        ((l as i32).wrapping_shr((r as u32) & 0x1f)) as f64
                    }
                    oxc_ast::ast::BinaryOperator::ShiftRightZeroFill => {
                        (((l as i32) as u32).wrapping_shr((r as u32) & 0x1f)) as f64
                    }
                    _ => return None,
                };
                res.is_finite().then_some(res)
            }
            Expression::StaticMemberExpression(m)
                if !m.optional && m.property.name.as_str() == "length" =>
            {
                if let Some(s) =
                    self.fold_candidate_static_string_expr_with_env(&m.object, depth + 1, env)
                {
                    return Some(s.encode_utf16().count() as f64);
                }
                if let Some(arr) =
                    self.fold_candidate_static_string_array_with_env(&m.object, depth + 1, env)
                {
                    return Some(arr.len() as f64);
                }
                if let Some(arr) =
                    self.fold_candidate_static_number_array_with_env(&m.object, depth + 1, env)
                {
                    return Some(arr.len() as f64);
                }
                None
            }
            Expression::Identifier(id) => {
                let sym = self.ref_symbol(id)?;
                if let Some(FoldedCandidateVal::Num(n)) = env.get(&sym) {
                    return Some(*n);
                }
                if self.symbol_is_reassigned(sym) {
                    return None;
                }
                let decl = self.scoping.symbol_declaration(sym);
                let AstKind::VariableDeclarator(vd) = self.nodes.kind(decl) else {
                    return None;
                };
                if !matches!(&vd.id, BindingPattern::BindingIdentifier(bid) if bid.symbol_id.get() == Some(sym))
                {
                    return None;
                }
                self.fold_candidate_static_number_expr_with_env(vd.init.as_ref()?, depth + 1, env)
            }
            _ => None,
        }
    }

    fn fold_candidate_static_int_expr_with_env(
        &self,
        expr: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<i64> {
        let v = self.fold_candidate_static_number_expr_with_env(expr, depth, env)?;
        if !v.is_finite() || v.fract() != 0.0 || v.abs() > 1_000_000.0 {
            return None;
        }
        Some(v as i64)
    }

    fn fold_candidate_static_number_array_with_env(
        &self,
        expr: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<Vec<f64>> {
        if depth > 8 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ArrayExpression(arr) => {
                if arr.elements.len() > 256 {
                    return None;
                }
                let mut out = Vec::with_capacity(arr.elements.len());
                for el in &arr.elements {
                    match el {
                        oxc_ast::ast::ArrayExpressionElement::SpreadElement(sp) => {
                            let sub = self.fold_candidate_static_number_array_with_env(
                                &sp.argument,
                                depth + 1,
                                env,
                            )?;
                            out.extend(sub);
                        }
                        _ => {
                            let e = el.as_expression()?;
                            out.push(self.fold_candidate_static_number_expr_with_env(
                                e,
                                depth + 1,
                                env,
                            )?);
                        }
                    }
                    if out.len() > 256 {
                        return None;
                    }
                }
                Some(out)
            }
            Expression::Identifier(id) => {
                let sym = self.ref_symbol(id)?;
                if let Some(FoldedCandidateVal::NumArr(arr)) = env.get(&sym) {
                    return Some(arr.clone());
                }
                if self.symbol_is_reassigned(sym) {
                    return None;
                }
                let decl = self.scoping.symbol_declaration(sym);
                let AstKind::VariableDeclarator(vd) = self.nodes.kind(decl) else {
                    return None;
                };
                if !matches!(&vd.id, BindingPattern::BindingIdentifier(bid) if bid.symbol_id.get() == Some(sym))
                {
                    return None;
                }
                self.fold_candidate_static_number_array_with_env(vd.init.as_ref()?, depth + 1, env)
            }
            Expression::NewExpression(ne) => {
                let Expression::Identifier(id) = unwrap_ts_and_parens(&ne.callee) else {
                    return None;
                };
                if id.name.as_str() != "Uint8Array" || self.ref_symbol(id).is_some() {
                    return None;
                }
                let arg0 = ne.arguments.first()?.as_expression()?;
                self.fold_candidate_static_number_array_with_env(arg0, depth + 1, env)
            }
            Expression::CallExpression(call) if !call.optional => {
                let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&call.callee)
                else {
                    return None;
                };
                if m.optional {
                    return None;
                }
                let prop = m.property.name.as_str();
                match (unwrap_ts_and_parens(&m.object), prop) {
                    (Expression::Identifier(id), "from")
                        if id.name.as_str() == "Uint8Array" && self.ref_symbol(id).is_none() =>
                    {
                        let arg0 = call.arguments.first()?.as_expression()?;
                        self.fold_candidate_static_number_array_with_env(arg0, depth + 1, env)
                    }
                    (Expression::Identifier(id), "of")
                        if id.name.as_str() == "Uint8Array" && self.ref_symbol(id).is_none() =>
                    {
                        let mut out = Vec::with_capacity(call.arguments.len());
                        for arg in &call.arguments {
                            out.push(self.fold_candidate_static_number_expr_with_env(
                                arg.as_expression()?,
                                depth + 1,
                                env,
                            )?);
                        }
                        Some(out)
                    }
                    (recv, "reverse") => {
                        let mut arr =
                            self.fold_candidate_static_number_array_with_env(recv, depth + 1, env)?;
                        arr.reverse();
                        Some(arr)
                    }
                    (recv, "slice") => {
                        let arr =
                            self.fold_candidate_static_number_array_with_env(recv, depth + 1, env)?;
                        let start = match call.arguments.first() {
                            None => None,
                            Some(a) => Some(self.fold_candidate_static_int_expr_with_env(
                                a.as_expression()?,
                                depth + 1,
                                env,
                            )?),
                        };
                        let end = match call.arguments.get(1) {
                            None => None,
                            Some(a) => Some(self.fold_candidate_static_int_expr_with_env(
                                a.as_expression()?,
                                depth + 1,
                                env,
                            )?),
                        };
                        Some(js_slice_vec(&arr, start, end))
                    }
                    (recv, "concat") => {
                        let mut out =
                            self.fold_candidate_static_number_array_with_env(recv, depth + 1, env)?;
                        for arg in &call.arguments {
                            let e = arg.as_expression()?;
                            if let Some(sub) =
                                self.fold_candidate_static_number_array_with_env(e, depth + 1, env)
                            {
                                out.extend(sub);
                            } else {
                                out.push(self.fold_candidate_static_number_expr_with_env(
                                    e,
                                    depth + 1,
                                    env,
                                )?);
                            }
                            if out.len() > 256 {
                                return None;
                            }
                        }
                        Some(out)
                    }
                    (recv, "map") => {
                        let arr =
                            self.fold_candidate_static_number_array_with_env(recv, depth + 1, env)?;
                        let cb = call.arguments.first()?.as_expression()?;
                        let (params, body_expr) = Self::extract_inline_single_expr_fn(cb)?;
                        if params.is_empty() || params.len() > 2 {
                            return None;
                        }
                        let mut out = Vec::with_capacity(arr.len());
                        let mut child_env = env.clone();
                        for (idx, val) in arr.into_iter().enumerate() {
                            child_env.insert(params[0], FoldedCandidateVal::Num(val));
                            if let Some(&idx_sym) = params.get(1) {
                                child_env.insert(idx_sym, FoldedCandidateVal::Num(idx as f64));
                            }
                            out.push(self.fold_candidate_static_number_expr_with_env(
                                body_expr,
                                depth + 1,
                                &child_env,
                            )?);
                        }
                        Some(out)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn fold_candidate_static_string_array_with_env(
        &self,
        expr: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<Vec<String>> {
        if depth > 8 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ArrayExpression(arr) => {
                if arr.elements.len() > 256 {
                    return None;
                }
                let mut out = Vec::with_capacity(arr.elements.len());
                for el in &arr.elements {
                    match el {
                        oxc_ast::ast::ArrayExpressionElement::SpreadElement(sp) => {
                            if let Some(sub) = self.fold_candidate_static_string_array_with_env(
                                &sp.argument,
                                depth + 1,
                                env,
                            ) {
                                out.extend(sub);
                            } else {
                                let s = self.fold_candidate_static_string_expr_with_env(
                                    &sp.argument,
                                    depth + 1,
                                    env,
                                )?;
                                out.extend(s.chars().map(|c| c.to_string()));
                            }
                        }
                        _ => {
                            let e = el.as_expression()?;
                            out.push(self.fold_candidate_static_string_expr_with_env(
                                e,
                                depth + 1,
                                env,
                            )?);
                        }
                    }
                    if out.len() > 256 {
                        return None;
                    }
                }
                Some(out)
            }
            Expression::Identifier(id) => {
                let sym = self.ref_symbol(id)?;
                if let Some(FoldedCandidateVal::StrArr(arr)) = env.get(&sym) {
                    return Some(arr.clone());
                }
                if self.symbol_is_reassigned(sym) {
                    return None;
                }
                let decl = self.scoping.symbol_declaration(sym);
                let AstKind::VariableDeclarator(vd) = self.nodes.kind(decl) else {
                    return None;
                };
                if !matches!(&vd.id, BindingPattern::BindingIdentifier(bid) if bid.symbol_id.get() == Some(sym))
                {
                    return None;
                }
                self.fold_candidate_static_string_array_with_env(vd.init.as_ref()?, depth + 1, env)
            }
            Expression::CallExpression(call) if !call.optional => {
                let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&call.callee)
                else {
                    return None;
                };
                if m.optional {
                    return None;
                }
                let prop = m.property.name.as_str();
                match (unwrap_ts_and_parens(&m.object), prop) {
                    (Expression::Identifier(id), "keys" | "values")
                        if id.name.as_str() == "Object" && self.ref_symbol(id).is_none() =>
                    {
                        let arg0 = call.arguments.first()?.as_expression()?;
                        let obj_lit = self.resolve_static_object_literal(arg0)?;
                        let mut out = Vec::with_capacity(obj_lit.properties.len());
                        for p in &obj_lit.properties {
                            let ObjectPropertyKind::ObjectProperty(op) = p else {
                                return None;
                            };
                            if op.key.is_computed() {
                                return None;
                            }
                            if prop == "keys" {
                                out.push(static_property_key_name(&op.key, self.source)?);
                            } else {
                                out.push(self.fold_candidate_static_string_expr_with_env(
                                    &op.value,
                                    depth + 1,
                                    env,
                                )?);
                            }
                        }
                        Some(out)
                    }
                    (Expression::Identifier(id), "from")
                        if id.name.as_str() == "Array" && self.ref_symbol(id).is_none() =>
                    {
                        let arg0 = call.arguments.first()?.as_expression()?;
                        let base = if let Some(s) =
                            self.fold_candidate_static_string_expr_with_env(arg0, depth + 1, env)
                        {
                            s.chars().map(|c| c.to_string()).collect::<Vec<_>>()
                        } else {
                            self.fold_candidate_static_string_array_with_env(arg0, depth + 1, env)?
                        };
                        if let Some(cb_arg) = call.arguments.get(1) {
                            let cb = cb_arg.as_expression()?;
                            let (params, body_expr) = Self::extract_inline_single_expr_fn(cb)?;
                            if params.is_empty() || params.len() > 2 {
                                return None;
                            }
                            let mut out = Vec::with_capacity(base.len());
                            let mut child_env = env.clone();
                            for (idx, item) in base.into_iter().enumerate() {
                                child_env.insert(params[0], FoldedCandidateVal::Str(item));
                                if let Some(&idx_sym) = params.get(1) {
                                    child_env.insert(idx_sym, FoldedCandidateVal::Num(idx as f64));
                                }
                                out.push(self.fold_candidate_static_string_expr_with_env(
                                    body_expr,
                                    depth + 1,
                                    &child_env,
                                )?);
                            }
                            return Some(out);
                        }
                        Some(base)
                    }
                    (recv, "split") => {
                        let s =
                            self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                        let Some(arg0) = call.arguments.first() else {
                            return Some(vec![s]);
                        };
                        let sep = self.fold_candidate_static_string_expr_with_env(
                            arg0.as_expression()?,
                            depth + 1,
                            env,
                        )?;
                        let parts: Vec<String> = if sep.is_empty() {
                            s.chars().map(|c| c.to_string()).collect()
                        } else {
                            s.split(&sep).map(str::to_string).collect()
                        };
                        Some(parts)
                    }
                    (recv, "match") => {
                        let s =
                            self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                        let arg0 = call.arguments.first()?.as_expression()?;
                        let Expression::RegExpLiteral(re) = unwrap_ts_and_parens(arg0) else {
                            return None;
                        };
                        let flags = re.regex.flags.to_string();
                        let matched = match_simple_regex(
                            &s,
                            re.regex.pattern.text.as_str(),
                            flags.contains('i'),
                        )?;
                        Some(vec![matched])
                    }
                    (Expression::RegExpLiteral(re), "exec") => {
                        let arg0 = call.arguments.first()?.as_expression()?;
                        let s =
                            self.fold_candidate_static_string_expr_with_env(arg0, depth + 1, env)?;
                        let flags = re.regex.flags.to_string();
                        let matched = match_simple_regex(
                            &s,
                            re.regex.pattern.text.as_str(),
                            flags.contains('i'),
                        )?;
                        Some(vec![matched])
                    }
                    (recv, "reverse") => {
                        let mut arr =
                            self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)?;
                        arr.reverse();
                        Some(arr)
                    }
                    (recv, "slice") => {
                        let arr =
                            self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)?;
                        let start = match call.arguments.first() {
                            None => None,
                            Some(a) => Some(self.fold_candidate_static_int_expr_with_env(
                                a.as_expression()?,
                                depth + 1,
                                env,
                            )?),
                        };
                        let end = match call.arguments.get(1) {
                            None => None,
                            Some(a) => Some(self.fold_candidate_static_int_expr_with_env(
                                a.as_expression()?,
                                depth + 1,
                                env,
                            )?),
                        };
                        Some(js_slice_vec(&arr, start, end))
                    }
                    (recv, "concat") => {
                        let mut out =
                            self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)?;
                        for arg in &call.arguments {
                            let e = arg.as_expression()?;
                            if let Some(sub) =
                                self.fold_candidate_static_string_array_with_env(e, depth + 1, env)
                            {
                                out.extend(sub);
                            } else {
                                out.push(self.fold_candidate_static_string_expr_with_env(
                                    e,
                                    depth + 1,
                                    env,
                                )?);
                            }
                            if out.len() > 256 {
                                return None;
                            }
                        }
                        Some(out)
                    }
                    (recv, "map") => {
                        let cb = call.arguments.first()?.as_expression()?;
                        let (params, body_expr) = Self::extract_inline_single_expr_fn(cb)?;
                        if params.is_empty() || params.len() > 2 {
                            return None;
                        }
                        if let Some(arr) =
                            self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)
                        {
                            let mut out = Vec::with_capacity(arr.len());
                            let mut child_env = env.clone();
                            for (idx, val) in arr.into_iter().enumerate() {
                                child_env.insert(params[0], FoldedCandidateVal::Str(val));
                                if let Some(&idx_sym) = params.get(1) {
                                    child_env.insert(idx_sym, FoldedCandidateVal::Num(idx as f64));
                                }
                                out.push(self.fold_candidate_static_string_expr_with_env(
                                    body_expr,
                                    depth + 1,
                                    &child_env,
                                )?);
                            }
                            return Some(out);
                        }
                        if let Some(arr) =
                            self.fold_candidate_static_number_array_with_env(recv, depth + 1, env)
                        {
                            let mut out = Vec::with_capacity(arr.len());
                            let mut child_env = env.clone();
                            for (idx, val) in arr.into_iter().enumerate() {
                                child_env.insert(params[0], FoldedCandidateVal::Num(val));
                                if let Some(&idx_sym) = params.get(1) {
                                    child_env.insert(idx_sym, FoldedCandidateVal::Num(idx as f64));
                                }
                                out.push(self.fold_candidate_static_string_expr_with_env(
                                    body_expr,
                                    depth + 1,
                                    &child_env,
                                )?);
                            }
                            return Some(out);
                        }
                        None
                    }
                    (recv, "filter") => {
                        let arr =
                            self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)?;
                        let cb = call.arguments.first()?.as_expression()?;
                        let (params, body_expr) = Self::extract_inline_single_expr_fn(cb)?;
                        if params.is_empty() || params.len() > 2 {
                            return None;
                        }
                        let mut out = Vec::with_capacity(arr.len());
                        let mut child_env = env.clone();
                        for (idx, val) in arr.into_iter().enumerate() {
                            child_env.insert(params[0], FoldedCandidateVal::Str(val.clone()));
                            if let Some(&idx_sym) = params.get(1) {
                                child_env.insert(idx_sym, FoldedCandidateVal::Num(idx as f64));
                            }
                            if self.fold_candidate_static_bool_expr_with_env(
                                body_expr,
                                depth + 1,
                                &child_env,
                            )? {
                                out.push(val);
                            }
                        }
                        Some(out)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn fold_candidate_static_bool_expr_with_env(
        &self,
        expr: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<bool> {
        if depth > 8 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::BooleanLiteral(b) => Some(b.value),
            Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
                Some(!self.fold_candidate_static_bool_expr_with_env(&u.argument, depth + 1, env)?)
            }
            Expression::BinaryExpression(b) => {
                if let (Some(l), Some(r)) = (
                    self.fold_candidate_static_number_expr_with_env(&b.left, depth + 1, env),
                    self.fold_candidate_static_number_expr_with_env(&b.right, depth + 1, env),
                ) {
                    return match b.operator {
                        oxc_ast::ast::BinaryOperator::StrictEquality
                        | oxc_ast::ast::BinaryOperator::Equality => Some(l == r),
                        oxc_ast::ast::BinaryOperator::StrictInequality
                        | oxc_ast::ast::BinaryOperator::Inequality => Some(l != r),
                        oxc_ast::ast::BinaryOperator::LessThan => Some(l < r),
                        oxc_ast::ast::BinaryOperator::LessEqualThan => Some(l <= r),
                        oxc_ast::ast::BinaryOperator::GreaterThan => Some(l > r),
                        oxc_ast::ast::BinaryOperator::GreaterEqualThan => Some(l >= r),
                        _ => None,
                    };
                }
                if let (Some(l), Some(r)) = (
                    self.fold_candidate_static_string_expr_with_env(&b.left, depth + 1, env),
                    self.fold_candidate_static_string_expr_with_env(&b.right, depth + 1, env),
                ) {
                    return match b.operator {
                        oxc_ast::ast::BinaryOperator::StrictEquality
                        | oxc_ast::ast::BinaryOperator::Equality => Some(l == r),
                        oxc_ast::ast::BinaryOperator::StrictInequality
                        | oxc_ast::ast::BinaryOperator::Inequality => Some(l != r),
                        _ => None,
                    };
                }
                None
            }
            _ => None,
        }
    }

    fn extract_inline_single_expr_fn<'b>(
        expr: &'b Expression<'b>,
    ) -> Option<(Vec<SymbolId>, &'b Expression<'b>)> {
        match unwrap_ts_and_parens(expr) {
            Expression::ArrowFunctionExpression(af) => {
                if af.params.rest.is_some() || af.params.items.len() > 6 {
                    return None;
                }
                let mut params = Vec::with_capacity(af.params.items.len());
                for p in &af.params.items {
                    let BindingPattern::BindingIdentifier(bid) = &p.pattern else {
                        return None;
                    };
                    params.push(bid.symbol_id.get()?);
                }
                if let Some(body_expr) = af.body.as_expression() {
                    return Some((params, body_expr));
                }
                if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &af.body
                    && body.statements.len() == 1
                    && let Statement::ReturnStatement(ret) = &body.statements[0]
                {
                    return Some((params, ret.argument.as_ref()?));
                }
                None
            }
            Expression::FunctionExpression(func) => {
                if func.params.rest.is_some() || func.params.items.len() > 6 {
                    return None;
                }
                let mut params = Vec::with_capacity(func.params.items.len());
                for p in &func.params.items {
                    let BindingPattern::BindingIdentifier(bid) = &p.pattern else {
                        return None;
                    };
                    params.push(bid.symbol_id.get()?);
                }
                let body = func.body.as_ref()?;
                if body.statements.len() == 1
                    && let Statement::ReturnStatement(ret) = &body.statements[0]
                {
                    return Some((params, ret.argument.as_ref()?));
                }
                None
            }
            _ => None,
        }
    }

    fn resolve_local_single_expr_helper(
        &self,
        sym: SymbolId,
    ) -> Option<(Vec<SymbolId>, &'a Expression<'a>)> {
        if self.symbol_is_reassigned(sym) {
            return None;
        }
        let decl = self.scoping.symbol_declaration(sym);
        match self.nodes.kind(decl) {
            AstKind::Function(func) => {
                if func.params.rest.is_some() || func.params.items.len() > 6 {
                    return None;
                }
                let mut params = Vec::with_capacity(func.params.items.len());
                for p in &func.params.items {
                    let BindingPattern::BindingIdentifier(bid) = &p.pattern else {
                        return None;
                    };
                    params.push(bid.symbol_id.get()?);
                }
                let body = func.body.as_ref()?;
                if body.statements.len() == 1
                    && let Statement::ReturnStatement(ret) = &body.statements[0]
                {
                    return Some((params, ret.argument.as_ref()?));
                }
                None
            }
            AstKind::VariableDeclarator(vd) => {
                if !matches!(&vd.id, BindingPattern::BindingIdentifier(bid) if bid.symbol_id.get() == Some(sym))
                {
                    return None;
                }
                Self::extract_inline_single_expr_fn(vd.init.as_ref()?)
            }
            _ => None,
        }
    }

    fn fold_candidate_val_with_env(
        &self,
        expr: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<FoldedCandidateVal> {
        if let Some(s) = self.fold_candidate_static_string_expr_with_env(expr, depth, env) {
            return Some(FoldedCandidateVal::Str(s));
        }
        if let Some(n) = self.fold_candidate_static_number_expr_with_env(expr, depth, env) {
            return Some(FoldedCandidateVal::Num(n));
        }
        if let Some(arr) = self.fold_candidate_static_string_array_with_env(expr, depth, env) {
            return Some(FoldedCandidateVal::StrArr(arr));
        }
        if let Some(arr) = self.fold_candidate_static_number_array_with_env(expr, depth, env) {
            return Some(FoldedCandidateVal::NumArr(arr));
        }
        None
    }

    fn fold_candidate_static_call_string(
        &self,
        call: &CallExpression<'_>,
        depth: usize,
    ) -> Option<String> {
        let empty = HashMap::new();
        self.fold_candidate_static_call_string_with_env(call, depth, &empty)
    }

    fn fold_candidate_static_call_string_with_env(
        &self,
        call: &CallExpression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        if depth > 8 || call.optional {
            return None;
        }
        match unwrap_ts_and_parens(&call.callee) {
            Expression::Identifier(id) if self.ref_symbol(id).is_none() => match id.name.as_str() {
                "atob" => {
                    let arg0 = call.arguments.first()?.as_expression()?;
                    let raw =
                        self.fold_candidate_static_string_expr_with_env(arg0, depth + 1, env)?;
                    decode_simple_base64_utf8(&raw)
                }
                "decodeURI" | "decodeURIComponent" => {
                    let arg0 = call.arguments.first()?.as_expression()?;
                    let raw =
                        self.fold_candidate_static_string_expr_with_env(arg0, depth + 1, env)?;
                    decode_percent_encoded_utf8(&raw, false)
                }
                "unescape" => {
                    let arg0 = call.arguments.first()?.as_expression()?;
                    let raw =
                        self.fold_candidate_static_string_expr_with_env(arg0, depth + 1, env)?;
                    decode_percent_encoded_utf8(&raw, true)
                }
                "String" => {
                    let arg0 = call.arguments.first()?.as_expression()?;
                    self.fold_candidate_static_string_expr_with_env(arg0, depth + 1, env)
                }
                _ => None,
            },
            Expression::Identifier(id) => {
                // Local single-expression helper call (`const f = (s) => s.slice(1); f('xconstructor')`).
                let sym = self.ref_symbol(id)?;
                let (params, body_expr) = self.resolve_local_single_expr_helper(sym)?;
                if call.arguments.len() > params.len() {
                    return None;
                }
                let mut child_env = env.clone();
                for (param_sym, arg) in params.iter().zip(call.arguments.iter()) {
                    let arg_expr = arg.as_expression()?;
                    let val = self.fold_candidate_val_with_env(arg_expr, depth + 1, env)?;
                    child_env.insert(*param_sym, val);
                }
                self.fold_candidate_static_string_expr_with_env(body_expr, depth + 1, &child_env)
            }
            Expression::StaticMemberExpression(m) if !m.optional => {
                let prop = m.property.name.as_str();
                match (unwrap_ts_and_parens(&m.object), prop) {
                    (Expression::Identifier(id), "fromCharCode" | "fromCodePoint")
                        if id.name.as_str() == "String" && self.ref_symbol(id).is_none() =>
                    {
                        let mut codes = Vec::new();
                        for arg in &call.arguments {
                            match arg {
                                Argument::SpreadElement(sp) => {
                                    let sub = self.fold_candidate_static_number_array_with_env(
                                        &sp.argument,
                                        depth + 1,
                                        env,
                                    )?;
                                    codes.extend(sub);
                                }
                                _ => {
                                    let n = self.fold_candidate_static_number_expr_with_env(
                                        arg.as_expression()?,
                                        depth + 1,
                                        env,
                                    )?;
                                    codes.push(n);
                                }
                            }
                            if codes.len() > 256 {
                                return None;
                            }
                        }
                        let mut out = String::with_capacity(codes.len());
                        for n in codes {
                            if !n.is_finite() || n < 0.0 || n.fract() != 0.0 || n > 0x10_FFFF as f64
                            {
                                return None;
                            }
                            let ch = char::from_u32(n as u32)?;
                            out.push(ch);
                        }
                        Some(out)
                    }
                    (Expression::Identifier(id), "parse")
                        if id.name.as_str() == "JSON" && self.ref_symbol(id).is_none() =>
                    {
                        let arg0 = call.arguments.first()?.as_expression()?;
                        let raw =
                            self.fold_candidate_static_string_expr_with_env(arg0, depth + 1, env)?;
                        serde_json::from_str::<String>(&raw).ok()
                    }
                    (Expression::NewExpression(ne), "decode") => {
                        let Expression::Identifier(td_id) = unwrap_ts_and_parens(&ne.callee) else {
                            return None;
                        };
                        if td_id.name.as_str() != "TextDecoder" || self.ref_symbol(td_id).is_some()
                        {
                            return None;
                        }
                        let arg0 = call.arguments.first()?.as_expression()?;
                        let nums =
                            self.fold_candidate_static_number_array_with_env(arg0, depth + 1, env)?;
                        let mut bytes = Vec::with_capacity(nums.len());
                        for n in nums {
                            if !n.is_finite() || n < 0.0 || n > 255.0 || n.fract() != 0.0 {
                                return None;
                            }
                            bytes.push(n as u8);
                        }
                        String::from_utf8(bytes).ok()
                    }
                    (recv, "join") => {
                        let sep = match call.arguments.first() {
                            None => ",".to_string(),
                            Some(a) => self.fold_candidate_static_string_expr_with_env(
                                a.as_expression()?,
                                depth + 1,
                                env,
                            )?,
                        };
                        let parts =
                            self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)?;
                        Some(parts.join(&sep))
                    }
                    (recv, "reduce" | "reduceRight") => {
                        let cb = call.arguments.first()?.as_expression()?;
                        let (params, body_expr) = Self::extract_inline_single_expr_fn(cb)?;
                        if params.len() < 2 || params.len() > 3 {
                            return None;
                        }
                        let is_right = prop == "reduceRight";
                        let init_val = match call.arguments.get(1) {
                            None => None,
                            Some(a) => Some(self.fold_candidate_static_string_expr_with_env(
                                a.as_expression()?,
                                depth + 1,
                                env,
                            )?),
                        };
                        let mut child_env = env.clone();
                        if let Some(mut arr) =
                            self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)
                        {
                            if is_right {
                                arr.reverse();
                            }
                            let mut iter = arr.into_iter().enumerate();
                            let mut acc = match init_val {
                                Some(v) => v,
                                None => iter.next()?.1,
                            };
                            for (idx, item) in iter {
                                child_env.insert(params[0], FoldedCandidateVal::Str(acc));
                                child_env.insert(params[1], FoldedCandidateVal::Str(item));
                                if let Some(&idx_sym) = params.get(2) {
                                    child_env.insert(idx_sym, FoldedCandidateVal::Num(idx as f64));
                                }
                                acc = self.fold_candidate_static_string_expr_with_env(
                                    body_expr,
                                    depth + 1,
                                    &child_env,
                                )?;
                            }
                            return Some(acc);
                        }
                        if let Some(mut arr) =
                            self.fold_candidate_static_number_array_with_env(recv, depth + 1, env)
                        {
                            if is_right {
                                arr.reverse();
                            }
                            let mut acc = init_val?;
                            for (idx, item) in arr.into_iter().enumerate() {
                                child_env.insert(params[0], FoldedCandidateVal::Str(acc));
                                child_env.insert(params[1], FoldedCandidateVal::Num(item));
                                if let Some(&idx_sym) = params.get(2) {
                                    child_env.insert(idx_sym, FoldedCandidateVal::Num(idx as f64));
                                }
                                acc = self.fold_candidate_static_string_expr_with_env(
                                    body_expr,
                                    depth + 1,
                                    &child_env,
                                )?;
                            }
                            return Some(acc);
                        }
                        None
                    }
                    (recv, "concat") => {
                        let mut out =
                            self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                        for arg in &call.arguments {
                            let e = arg.as_expression()?;
                            out.push_str(&self.fold_candidate_static_string_expr_with_env(
                                e,
                                depth + 1,
                                env,
                            )?);
                        }
                        Some(out)
                    }
                    (recv, "slice") => {
                        let s =
                            self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                        let start = match call.arguments.first() {
                            None => None,
                            Some(a) => Some(self.fold_candidate_static_int_expr_with_env(
                                a.as_expression()?,
                                depth + 1,
                                env,
                            )?),
                        };
                        let end = match call.arguments.get(1) {
                            None => None,
                            Some(a) => Some(self.fold_candidate_static_int_expr_with_env(
                                a.as_expression()?,
                                depth + 1,
                                env,
                            )?),
                        };
                        js_slice_str(&s, start, end)
                    }
                    (recv, "substring") => {
                        let s =
                            self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                        let start = match call.arguments.first() {
                            None => None,
                            Some(a) => Some(self.fold_candidate_static_int_expr_with_env(
                                a.as_expression()?,
                                depth + 1,
                                env,
                            )?),
                        };
                        let end = match call.arguments.get(1) {
                            None => None,
                            Some(a) => Some(self.fold_candidate_static_int_expr_with_env(
                                a.as_expression()?,
                                depth + 1,
                                env,
                            )?),
                        };
                        js_substring_str(&s, start, end)
                    }
                    (recv, "substr") => {
                        let s =
                            self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                        let start = match call.arguments.first() {
                            None => None,
                            Some(a) => Some(self.fold_candidate_static_int_expr_with_env(
                                a.as_expression()?,
                                depth + 1,
                                env,
                            )?),
                        };
                        let count = match call.arguments.get(1) {
                            None => None,
                            Some(a) => Some(self.fold_candidate_static_int_expr_with_env(
                                a.as_expression()?,
                                depth + 1,
                                env,
                            )?),
                        };
                        js_substr_str(&s, start, count)
                    }
                    (recv, "trim") => Some(
                        self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?
                            .trim()
                            .to_string(),
                    ),
                    (recv, "trimStart" | "trimLeft") => Some(
                        self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?
                            .trim_start()
                            .to_string(),
                    ),
                    (recv, "trimEnd" | "trimRight") => Some(
                        self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?
                            .trim_end()
                            .to_string(),
                    ),
                    (recv, "toLowerCase" | "toLocaleLowerCase") => Some(
                        self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?
                            .to_lowercase(),
                    ),
                    (recv, "toUpperCase" | "toLocaleUpperCase") => Some(
                        self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?
                            .to_uppercase(),
                    ),
                    (recv, "normalize") => {
                        let s =
                            self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                        s.is_ascii().then_some(s)
                    }
                    (recv, "replace" | "replaceAll") => {
                        let s =
                            self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                        let pat_arg = call.arguments.first()?.as_expression()?;
                        let rep_arg = call.arguments.get(1)?.as_expression()?;
                        let rep = self.fold_candidate_static_string_expr_with_env(
                            rep_arg,
                            depth + 1,
                            env,
                        )?;
                        let is_all = prop == "replaceAll";
                        if let Expression::RegExpLiteral(re) = unwrap_ts_and_parens(pat_arg) {
                            let flags = re.regex.flags.to_string();
                            return apply_simple_regex_replace(
                                &s,
                                re.regex.pattern.text.as_str(),
                                flags.contains('i'),
                                is_all || flags.contains('g'),
                                &rep,
                            );
                        }
                        let pat = self.fold_candidate_static_string_expr_with_env(
                            pat_arg,
                            depth + 1,
                            env,
                        )?;
                        Some(if is_all {
                            s.replace(&pat, &rep)
                        } else {
                            s.replacen(&pat, &rep, 1)
                        })
                    }
                    (recv, "repeat") => {
                        let s =
                            self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                        let count = self.fold_candidate_static_int_expr_with_env(
                            call.arguments.first()?.as_expression()?,
                            depth + 1,
                            env,
                        )?;
                        if !(0..=64).contains(&count) {
                            return None;
                        }
                        let total = s.len().saturating_mul(count as usize);
                        (total <= 512).then(|| s.repeat(count as usize))
                    }
                    (recv, "padStart" | "padEnd") => {
                        let s =
                            self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                        let target_len = self.fold_candidate_static_int_expr_with_env(
                            call.arguments.first()?.as_expression()?,
                            depth + 1,
                            env,
                        )?;
                        if !(0..=128).contains(&target_len) {
                            return None;
                        }
                        let target_len = target_len as usize;
                        let cur_len = s.encode_utf16().count();
                        if cur_len >= target_len {
                            return Some(s);
                        }
                        let pad = match call.arguments.get(1) {
                            None => " ".to_string(),
                            Some(a) => self.fold_candidate_static_string_expr_with_env(
                                a.as_expression()?,
                                depth + 1,
                                env,
                            )?,
                        };
                        if pad.is_empty() {
                            return Some(s);
                        }
                        let needed = target_len - cur_len;
                        let mut fill_units = Vec::with_capacity(needed);
                        let pad_units: Vec<u16> = pad.encode_utf16().collect();
                        while fill_units.len() < needed {
                            for &u in &pad_units {
                                if fill_units.len() == needed {
                                    break;
                                }
                                fill_units.push(u);
                            }
                        }
                        let fill_str = String::from_utf16(&fill_units).ok()?;
                        Some(if prop == "padStart" {
                            format!("{fill_str}{s}")
                        } else {
                            format!("{s}{fill_str}")
                        })
                    }
                    (recv, "charAt") => {
                        let s =
                            self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)?;
                        let idx = match call.arguments.first() {
                            None => 0,
                            Some(a) => self.fold_candidate_static_int_expr_with_env(
                                a.as_expression()?,
                                depth + 1,
                                env,
                            )?,
                        };
                        let units: Vec<u16> = s.encode_utf16().collect();
                        if idx < 0 || (idx as usize) >= units.len() {
                            Some(String::new())
                        } else {
                            String::from_utf16(&units[idx as usize..idx as usize + 1]).ok()
                        }
                    }
                    (recv, "at") => {
                        let idx = self.fold_candidate_static_int_expr_with_env(
                            call.arguments.first()?.as_expression()?,
                            depth + 1,
                            env,
                        )?;
                        if let Some(s) =
                            self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)
                        {
                            let units: Vec<u16> = s.encode_utf16().collect();
                            let len = units.len() as i64;
                            let resolved = if idx < 0 { len + idx } else { idx };
                            if resolved < 0 || resolved >= len {
                                return None;
                            }
                            let u = resolved as usize;
                            return String::from_utf16(&units[u..u + 1]).ok();
                        }
                        if let Some(arr) =
                            self.fold_candidate_static_string_array_with_env(recv, depth + 1, env)
                        {
                            let len = arr.len() as i64;
                            let resolved = if idx < 0 { len + idx } else { idx };
                            if resolved < 0 || resolved >= len {
                                return None;
                            }
                            return arr.get(resolved as usize).cloned();
                        }
                        None
                    }
                    (Expression::CallExpression(inner), "toString") => {
                        if let Expression::StaticMemberExpression(im) =
                            unwrap_ts_and_parens(&inner.callee)
                            && im.property.name.as_str() == "from"
                            && let Expression::Identifier(buf_id) = unwrap_ts_and_parens(&im.object)
                            && buf_id.name.as_str() == "Buffer"
                            && self.ref_symbol(buf_id).is_none()
                        {
                            let src_arg = inner.arguments.first()?.as_expression()?;
                            let enc = inner.arguments.get(1).and_then(|a| {
                                self.fold_candidate_static_string_expr_with_env(
                                    a.as_expression()?,
                                    depth + 1,
                                    env,
                                )
                            });
                            if let Some(nums) = self.fold_candidate_static_number_array_with_env(
                                src_arg,
                                depth + 1,
                                env,
                            ) {
                                let mut bytes = Vec::with_capacity(nums.len());
                                for n in nums {
                                    if !n.is_finite() || n < 0.0 || n > 255.0 || n.fract() != 0.0 {
                                        return None;
                                    }
                                    bytes.push(n as u8);
                                }
                                return String::from_utf8(bytes).ok();
                            }
                            let s = self.fold_candidate_static_string_expr_with_env(
                                src_arg,
                                depth + 1,
                                env,
                            )?;
                            return match enc.as_deref() {
                                Some("base64") => decode_simple_base64_utf8(&s),
                                Some("hex") => {
                                    let trimmed = s.trim();
                                    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
                                        return None;
                                    }
                                    let mut bytes = Vec::with_capacity(trimmed.len() / 2);
                                    for chunk in trimmed.as_bytes().as_chunks::<2>().0 {
                                        let hi = (chunk[0] as char).to_digit(16)?;
                                        let lo = (chunk[1] as char).to_digit(16)?;
                                        bytes.push(((hi << 4) | lo) as u8);
                                    }
                                    String::from_utf8(bytes).ok()
                                }
                                None | Some("utf8" | "utf-8" | "ascii" | "latin1") => Some(s),
                                _ => None,
                            };
                        }
                        self.fold_candidate_static_call_string_with_env(inner, depth + 1, env)
                    }
                    (recv, "toString") => {
                        self.fold_candidate_static_string_expr_with_env(recv, depth + 1, env)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn fold_candidate_static_string_expr_with_env(
        &self,
        expr: &Expression<'_>,
        depth: usize,
        env: &HashMap<SymbolId, FoldedCandidateVal>,
    ) -> Option<String> {
        if depth > 8 {
            return None;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::StringLiteral(s) => s.value.as_str().map(str::to_string),
            Expression::TemplateLiteral(tpl) => {
                self.fold_candidate_static_template_string_with_env(tpl, depth + 1, env)
            }
            Expression::TaggedTemplateExpression(tt) => {
                let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&tt.tag) else {
                    return None;
                };
                let Expression::Identifier(id) = unwrap_ts_and_parens(&m.object) else {
                    return None;
                };
                if id.name.as_str() != "String"
                    || self.ref_symbol(id).is_some()
                    || m.property.name.as_str() != "raw"
                {
                    return None;
                }
                let mut out = String::new();
                for (idx, q) in tt.quasi.quasis.iter().enumerate() {
                    out.push_str(q.value.raw.as_str());
                    if let Some(e) = tt.quasi.expressions.get(idx) {
                        out.push_str(&self.fold_candidate_static_string_expr_with_env(
                            e,
                            depth + 1,
                            env,
                        )?);
                    }
                }
                Some(out)
            }
            Expression::BinaryExpression(b) => {
                self.fold_candidate_static_binary_string_with_env(b, depth + 1, env)
            }
            Expression::CallExpression(call) => {
                self.fold_candidate_static_call_string_with_env(call, depth + 1, env)
            }
            Expression::NewExpression(ne) => {
                let Expression::Identifier(id) = unwrap_ts_and_parens(&ne.callee) else {
                    return None;
                };
                if id.name.as_str() != "String" || self.ref_symbol(id).is_some() {
                    return None;
                }
                let arg0 = ne.arguments.first()?.as_expression()?;
                self.fold_candidate_static_string_expr_with_env(arg0, depth + 1, env)
            }
            Expression::StaticMemberExpression(m) if !m.optional => {
                let prop = m.property.name.as_str();
                match unwrap_ts_and_parens(&m.object) {
                    Expression::RegExpLiteral(re) if prop == "source" => {
                        Some(re.regex.pattern.text.to_string())
                    }
                    obj_expr => {
                        let obj_lit = self.resolve_static_object_literal(obj_expr)?;
                        for p in &obj_lit.properties {
                            let ObjectPropertyKind::ObjectProperty(op) = p else {
                                continue;
                            };
                            if !op.key.is_computed()
                                && static_property_key_name(&op.key, self.source).as_deref()
                                    == Some(prop)
                            {
                                return self.fold_candidate_static_string_expr_with_env(
                                    &op.value,
                                    depth + 1,
                                    env,
                                );
                            }
                        }
                        None
                    }
                }
            }
            Expression::ComputedMemberExpression(m) if !m.optional => {
                if let Some(idx) =
                    self.fold_candidate_static_int_expr_with_env(&m.expression, depth + 1, env)
                {
                    if idx < 0 {
                        return None;
                    }
                    let u = idx as usize;
                    if let Some(arr) =
                        self.fold_candidate_static_string_array_with_env(&m.object, depth + 1, env)
                    {
                        return arr.get(u).cloned();
                    }
                    if let Some(s) =
                        self.fold_candidate_static_string_expr_with_env(&m.object, depth + 1, env)
                    {
                        let units: Vec<u16> = s.encode_utf16().collect();
                        return units.get(u).and_then(|&ch| String::from_utf16(&[ch]).ok());
                    }
                }
                if let Some(key) =
                    self.fold_candidate_static_string_expr_with_env(&m.expression, depth + 1, env)
                    && let Some(obj_lit) = self.resolve_static_object_literal(&m.object)
                {
                    for p in &obj_lit.properties {
                        let ObjectPropertyKind::ObjectProperty(op) = p else {
                            continue;
                        };
                        if !op.key.is_computed()
                            && static_property_key_name(&op.key, self.source).as_deref()
                                == Some(key.as_str())
                        {
                            return self.fold_candidate_static_string_expr_with_env(
                                &op.value,
                                depth + 1,
                                env,
                            );
                        }
                    }
                }
                None
            }
            Expression::Identifier(id) => {
                let sym = self.ref_symbol(id)?;
                if let Some(FoldedCandidateVal::Str(s)) = env.get(&sym) {
                    return Some(s.clone());
                }
                if self.symbol_is_reassigned(sym) {
                    return None;
                }
                let decl = self.scoping.symbol_declaration(sym);
                let AstKind::VariableDeclarator(vd) = self.nodes.kind(decl) else {
                    return None;
                };
                if !matches!(&vd.id, BindingPattern::BindingIdentifier(bid) if bid.symbol_id.get() == Some(sym))
                {
                    return None;
                }
                self.fold_candidate_static_string_expr_with_env(vd.init.as_ref()?, depth + 1, env)
            }
            _ => None,
        }
    }

    fn resolve_static_object_literal<'b>(
        &'b self,
        expr: &'b Expression<'b>,
    ) -> Option<&'b oxc_ast::ast::ObjectExpression<'b>> {
        match unwrap_ts_and_parens(expr) {
            Expression::ObjectExpression(obj) => Some(obj),
            Expression::Identifier(id) => {
                let sym = self.ref_symbol(id)?;
                if self.symbol_is_reassigned(sym) {
                    return None;
                }
                let decl = self.scoping.symbol_declaration(sym);
                let AstKind::VariableDeclarator(vd) = self.nodes.kind(decl) else {
                    return None;
                };
                if !matches!(&vd.id, BindingPattern::BindingIdentifier(bid) if bid.symbol_id.get() == Some(sym))
                {
                    return None;
                }
                match unwrap_ts_and_parens(vd.init.as_ref()?) {
                    Expression::ObjectExpression(obj) => Some(obj),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn audit_candidate_static_key_synthesis(&mut self) {
        let mut prog_opt = None;
        for (_, node) in self.nodes.iter_enumerated() {
            if let AstKind::Program(prog) = node.kind() {
                prog_opt = Some(prog);
                break;
            }
        }
        let Some(prog) = prog_opt else {
            return;
        };
        let mut vars: HashMap<SymbolId, FoldedCandidateVal> = HashMap::new();
        self.walk_candidate_stmts_for_keys(&prog.body, &mut vars, 0);
    }

    fn walk_candidate_stmts_for_keys(
        &mut self,
        stmts: &'a [Statement<'a>],
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
        depth: usize,
    ) {
        if self.rejected || depth > 24 {
            return;
        }
        for stmt in stmts {
            self.walk_candidate_stmt_for_keys(stmt, vars, depth);
            if self.rejected {
                return;
            }
        }
    }

    fn walk_candidate_stmt_for_keys(
        &mut self,
        stmt: &'a Statement<'a>,
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
        depth: usize,
    ) {
        if self.rejected || depth > 24 {
            return;
        }
        match stmt {
            Statement::VariableDeclaration(decl) => {
                for vd in &decl.declarations {
                    if let Some(init) = vd.init.as_ref() {
                        self.walk_candidate_expr_for_keys(init, vars, depth + 1);
                        if self.rejected {
                            return;
                        }
                        self.bind_candidate_pattern_val(&vd.id, init, vars);
                        if self.rejected {
                            return;
                        }
                    }
                }
            }
            Statement::ExpressionStatement(es) => {
                self.walk_candidate_expr_for_keys(&es.expression, vars, depth + 1);
            }
            Statement::BlockStatement(bs) => {
                let mut inner = vars.clone();
                self.walk_candidate_stmts_for_keys(&bs.body, &mut inner, depth + 1);
            }
            Statement::IfStatement(ifs) => {
                self.walk_candidate_expr_for_keys(&ifs.test, vars, depth + 1);
                let mut cons_vars = vars.clone();
                self.walk_candidate_stmt_for_keys(&ifs.consequent, &mut cons_vars, depth + 1);
                if let Some(alt) = ifs.alternate.as_ref() {
                    let mut alt_vars = vars.clone();
                    self.walk_candidate_stmt_for_keys(alt, &mut alt_vars, depth + 1);
                }
            }
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = ret.argument.as_ref() {
                    self.walk_candidate_expr_for_keys(arg, vars, depth + 1);
                }
            }
            Statement::ThrowStatement(ts) => {
                self.walk_candidate_expr_for_keys(&ts.argument, vars, depth + 1);
            }
            Statement::ForStatement(fs) => {
                let mut inner = vars.clone();
                if let Some(init) = fs.init.as_ref() {
                    match init {
                        oxc_ast::ast::ForStatementInit::VariableDeclaration(decl) => {
                            for vd in &decl.declarations {
                                if let Some(init_e) = vd.init.as_ref() {
                                    self.walk_candidate_expr_for_keys(
                                        init_e,
                                        &mut inner,
                                        depth + 1,
                                    );
                                    self.bind_candidate_pattern_val(&vd.id, init_e, &mut inner);
                                }
                            }
                        }
                        _ => {
                            if let Some(e) = init.as_expression() {
                                self.walk_candidate_expr_for_keys(e, &mut inner, depth + 1);
                            }
                        }
                    }
                }
                if let Some(test) = fs.test.as_ref() {
                    self.walk_candidate_expr_for_keys(test, &mut inner, depth + 1);
                }
                if let Some(upd) = fs.update.as_ref() {
                    self.walk_candidate_expr_for_keys(upd, &mut inner, depth + 1);
                }
                self.walk_candidate_stmt_for_keys(&fs.body, &mut inner, depth + 1);
            }
            Statement::ForInStatement(fi) => {
                self.walk_candidate_expr_for_keys(&fi.right, vars, depth + 1);
                let mut inner = vars.clone();
                self.walk_candidate_stmt_for_keys(&fi.body, &mut inner, depth + 1);
            }
            Statement::ForOfStatement(fo) => {
                self.walk_candidate_expr_for_keys(&fo.right, vars, depth + 1);
                if self.rejected {
                    return;
                }
                let loop_sym = match &fo.left {
                    oxc_ast::ast::ForStatementLeft::VariableDeclaration(decl) => {
                        decl.declarations.first().and_then(|vd| match &vd.id {
                            BindingPattern::BindingIdentifier(bid) => bid.symbol_id.get(),
                            _ => None,
                        })
                    }
                    oxc_ast::ast::ForStatementLeft::AssignmentTargetIdentifier(id) => {
                        self.ref_symbol(id)
                    }
                    _ => None,
                };
                let unrolled_items: Option<Vec<FoldedCandidateVal>> = if let Some(arr) =
                    self.fold_candidate_static_string_array_with_env(&fo.right, 0, vars)
                {
                    (arr.len() <= 64)
                        .then(|| arr.into_iter().map(FoldedCandidateVal::Str).collect())
                } else if let Some(arr) =
                    self.fold_candidate_static_number_array_with_env(&fo.right, 0, vars)
                {
                    (arr.len() <= 64)
                        .then(|| arr.into_iter().map(FoldedCandidateVal::Num).collect())
                } else if let Some(s) =
                    self.fold_candidate_static_string_expr_with_env(&fo.right, 0, vars)
                {
                    let chars: Vec<FoldedCandidateVal> = s
                        .chars()
                        .map(|c| FoldedCandidateVal::Str(c.to_string()))
                        .collect();
                    (chars.len() <= 64).then_some(chars)
                } else {
                    None
                };
                if let (Some(sym), Some(items)) = (loop_sym, unrolled_items) {
                    for item in items {
                        vars.insert(sym, item);
                        self.walk_candidate_stmt_for_keys(&fo.body, vars, depth + 1);
                        if self.rejected {
                            return;
                        }
                    }
                    vars.remove(&sym);
                } else {
                    let mut inner = vars.clone();
                    self.walk_candidate_stmt_for_keys(&fo.body, &mut inner, depth + 1);
                }
            }
            Statement::WhileStatement(ws) => {
                self.walk_candidate_expr_for_keys(&ws.test, vars, depth + 1);
                let mut inner = vars.clone();
                self.walk_candidate_stmt_for_keys(&ws.body, &mut inner, depth + 1);
            }
            Statement::DoWhileStatement(dw) => {
                let mut inner = vars.clone();
                self.walk_candidate_stmt_for_keys(&dw.body, &mut inner, depth + 1);
                self.walk_candidate_expr_for_keys(&dw.test, &mut inner, depth + 1);
            }
            Statement::SwitchStatement(sw) => {
                self.walk_candidate_expr_for_keys(&sw.discriminant, vars, depth + 1);
                for c in &sw.cases {
                    if let Some(t) = c.test.as_ref() {
                        self.walk_candidate_expr_for_keys(t, vars, depth + 1);
                    }
                    let mut case_vars = vars.clone();
                    self.walk_candidate_stmts_for_keys(&c.consequent, &mut case_vars, depth + 1);
                }
            }
            Statement::TryStatement(ts) => {
                let mut try_vars = vars.clone();
                self.walk_candidate_stmts_for_keys(&ts.block.body, &mut try_vars, depth + 1);
                if let Some(h) = ts.handler.as_ref() {
                    let mut catch_vars = vars.clone();
                    self.walk_candidate_stmts_for_keys(&h.body.body, &mut catch_vars, depth + 1);
                }
                if let Some(f) = ts.finalizer.as_ref() {
                    let mut fin_vars = vars.clone();
                    self.walk_candidate_stmts_for_keys(&f.body, &mut fin_vars, depth + 1);
                }
            }
            Statement::LabeledStatement(ls) => {
                self.walk_candidate_stmt_for_keys(&ls.body, vars, depth + 1);
            }
            Statement::FunctionDeclaration(func) => {
                if let Some(body) = func.body.as_ref() {
                    let mut fn_vars = vars.clone();
                    self.walk_candidate_stmts_for_keys(&body.statements, &mut fn_vars, depth + 1);
                }
            }
            Statement::ClassDeclaration(cls) => {
                for el in &cls.body.body {
                    match el {
                        oxc_ast::ast::ClassElement::MethodDefinition(md) => {
                            if let Some(body) = md.value.body.as_ref() {
                                let mut m_vars = vars.clone();
                                self.walk_candidate_stmts_for_keys(
                                    &body.statements,
                                    &mut m_vars,
                                    depth + 1,
                                );
                            }
                        }
                        oxc_ast::ast::ClassElement::PropertyDefinition(pd) => {
                            if let Some(val) = pd.value.as_ref() {
                                self.walk_candidate_expr_for_keys(val, vars, depth + 1);
                            }
                        }
                        oxc_ast::ast::ClassElement::StaticBlock(sb) => {
                            let mut sb_vars = vars.clone();
                            self.walk_candidate_stmts_for_keys(&sb.body, &mut sb_vars, depth + 1);
                        }
                        _ => {}
                    }
                }
            }
            Statement::ExportDeclaration(exp) => match &exp.declaration {
                oxc_ast::ast::Declaration::VariableDeclaration(vd_decl) => {
                    for vd in &vd_decl.declarations {
                        if let Some(init) = vd.init.as_ref() {
                            self.walk_candidate_expr_for_keys(init, vars, depth + 1);
                            self.bind_candidate_pattern_val(&vd.id, init, vars);
                        }
                    }
                }
                oxc_ast::ast::Declaration::FunctionDeclaration(func) => {
                    if let Some(body) = func.body.as_ref() {
                        let mut fn_vars = vars.clone();
                        self.walk_candidate_stmts_for_keys(
                            &body.statements,
                            &mut fn_vars,
                            depth + 1,
                        );
                    }
                }
                _ => {}
            },
            Statement::ExportDefaultDeclaration(exp) => {
                if let Some(e) = exp.declaration.as_expression() {
                    self.walk_candidate_expr_for_keys(e, vars, depth + 1);
                }
            }
            _ => {}
        }
    }

    fn bind_candidate_pattern_val(
        &mut self,
        pat: &BindingPattern<'_>,
        init: &'a Expression<'a>,
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
    ) {
        let folded = self.fold_candidate_val_with_env(init, 0, vars);
        if let Some(FoldedCandidateVal::Str(ref s)) = folded
            && is_forbidden_candidate_string_key(s)
        {
            self.rejected = true;
            return;
        }
        match pat {
            BindingPattern::BindingIdentifier(bid) => {
                if let Some(sym) = bid.symbol_id.get() {
                    if let Some(v) = folded {
                        vars.insert(sym, v);
                    } else {
                        vars.remove(&sym);
                    }
                }
            }
            BindingPattern::ArrayPattern(ap) => match folded {
                Some(FoldedCandidateVal::StrArr(items)) => {
                    for (idx, el) in ap.elements.iter().enumerate() {
                        if let Some(BindingPattern::BindingIdentifier(bid)) =
                            el.as_binding_pattern()
                            && let Some(sym) = bid.symbol_id.get()
                            && let Some(val) = items.get(idx)
                        {
                            if is_forbidden_candidate_string_key(val) {
                                self.rejected = true;
                                return;
                            }
                            vars.insert(sym, FoldedCandidateVal::Str(val.clone()));
                        }
                    }
                }
                Some(FoldedCandidateVal::NumArr(items)) => {
                    for (idx, el) in ap.elements.iter().enumerate() {
                        if let Some(BindingPattern::BindingIdentifier(bid)) =
                            el.as_binding_pattern()
                            && let Some(sym) = bid.symbol_id.get()
                            && let Some(&val) = items.get(idx)
                        {
                            vars.insert(sym, FoldedCandidateVal::Num(val));
                        }
                    }
                }
                _ => {}
            },
            BindingPattern::ObjectPattern(op) => {
                if let Some(obj_lit) = self.resolve_static_object_literal(init) {
                    for prop in &op.properties {
                        if prop.key.is_computed() {
                            continue;
                        }
                        let Some(key) = static_property_key_name(&prop.key, self.source) else {
                            continue;
                        };
                        let BindingPattern::BindingIdentifier(bid) = &prop.value else {
                            continue;
                        };
                        let Some(sym) = bid.symbol_id.get() else {
                            continue;
                        };
                        for p in &obj_lit.properties {
                            let ObjectPropertyKind::ObjectProperty(obj_p) = p else {
                                continue;
                            };
                            if !obj_p.key.is_computed()
                                && static_property_key_name(&obj_p.key, self.source).as_deref()
                                    == Some(key.as_str())
                                && let Some(v) =
                                    self.fold_candidate_val_with_env(&obj_p.value, 0, vars)
                            {
                                if let FoldedCandidateVal::Str(ref s) = v
                                    && is_forbidden_candidate_string_key(s)
                                {
                                    self.rejected = true;
                                    return;
                                }
                                vars.insert(sym, v);
                            }
                        }
                    }
                }
            }
            BindingPattern::AssignmentPattern(ap) => {
                self.bind_candidate_pattern_val(&ap.left, init, vars);
            }
        }
    }

    fn walk_candidate_expr_for_keys(
        &mut self,
        expr: &'a Expression<'a>,
        vars: &mut HashMap<SymbolId, FoldedCandidateVal>,
        depth: usize,
    ) {
        if self.rejected || depth > 24 {
            return;
        }
        if self
            .fold_candidate_static_string_expr_with_env(expr, 0, vars)
            .as_deref()
            .is_some_and(is_forbidden_candidate_string_key)
        {
            self.rejected = true;
            return;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::AssignmentExpression(a) => {
                self.walk_candidate_expr_for_keys(&a.right, vars, depth + 1);
                if self.rejected {
                    return;
                }
                if let AssignmentTarget::AssignmentTargetIdentifier(id) = &a.left
                    && let Some(sym) = self.ref_symbol(id)
                {
                    match a.operator {
                        AssignmentOperator::Assign => {
                            if let Some(v) = self.fold_candidate_val_with_env(&a.right, 0, vars) {
                                if let FoldedCandidateVal::Str(ref s) = v
                                    && is_forbidden_candidate_string_key(s)
                                {
                                    self.rejected = true;
                                    return;
                                }
                                vars.insert(sym, v);
                            } else {
                                vars.remove(&sym);
                            }
                        }
                        AssignmentOperator::Addition => {
                            if let Some(FoldedCandidateVal::Str(prev)) = vars.get(&sym).cloned()
                                && let Some(rhs) = self
                                    .fold_candidate_static_string_expr_with_env(&a.right, 0, vars)
                            {
                                let next = format!("{prev}{rhs}");
                                if is_forbidden_candidate_string_key(&next) {
                                    self.rejected = true;
                                    return;
                                }
                                vars.insert(sym, FoldedCandidateVal::Str(next));
                            } else if let Some(FoldedCandidateVal::Num(prev)) =
                                vars.get(&sym).cloned()
                                && let Some(rhs) = self
                                    .fold_candidate_static_number_expr_with_env(&a.right, 0, vars)
                            {
                                vars.insert(sym, FoldedCandidateVal::Num(prev + rhs));
                            } else {
                                vars.remove(&sym);
                            }
                        }
                        _ => {
                            vars.remove(&sym);
                        }
                    }
                }
            }
            Expression::CallExpression(call) => {
                self.walk_candidate_expr_for_keys(&call.callee, vars, depth + 1);
                for arg in &call.arguments {
                    match arg {
                        Argument::SpreadElement(sp) => {
                            self.walk_candidate_expr_for_keys(&sp.argument, vars, depth + 1);
                        }
                        _ => {
                            if let Some(e) = arg.as_expression() {
                                self.walk_candidate_expr_for_keys(e, vars, depth + 1);
                            }
                        }
                    }
                    if self.rejected {
                        return;
                    }
                }
                if let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&call.callee)
                    && let Expression::Identifier(id) = unwrap_ts_and_parens(&m.object)
                    && let Some(sym) = self.ref_symbol(id)
                {
                    match m.property.name.as_str() {
                        "push" | "unshift" => {
                            let is_unshift = m.property.name.as_str() == "unshift";
                            if let Some(FoldedCandidateVal::StrArr(mut arr)) =
                                vars.get(&sym).cloned()
                            {
                                let mut additions = Vec::new();
                                let mut ok = true;
                                for arg in &call.arguments {
                                    if let Some(e) = arg.as_expression()
                                        && let Some(s) = self
                                            .fold_candidate_static_string_expr_with_env(e, 0, vars)
                                    {
                                        additions.push(s);
                                    } else {
                                        ok = false;
                                        break;
                                    }
                                }
                                if ok && arr.len() + additions.len() <= 256 {
                                    if is_unshift {
                                        additions.extend(arr);
                                        arr = additions;
                                    } else {
                                        arr.extend(additions);
                                    }
                                    vars.insert(sym, FoldedCandidateVal::StrArr(arr));
                                } else {
                                    vars.remove(&sym);
                                }
                            } else if let Some(FoldedCandidateVal::NumArr(mut arr)) =
                                vars.get(&sym).cloned()
                            {
                                let mut additions = Vec::new();
                                let mut ok = true;
                                for arg in &call.arguments {
                                    if let Some(e) = arg.as_expression()
                                        && let Some(n) = self
                                            .fold_candidate_static_number_expr_with_env(e, 0, vars)
                                    {
                                        additions.push(n);
                                    } else {
                                        ok = false;
                                        break;
                                    }
                                }
                                if ok && arr.len() + additions.len() <= 256 {
                                    if is_unshift {
                                        additions.extend(arr);
                                        arr = additions;
                                    } else {
                                        arr.extend(additions);
                                    }
                                    vars.insert(sym, FoldedCandidateVal::NumArr(arr));
                                } else {
                                    vars.remove(&sym);
                                }
                            }
                        }
                        "reverse" => {
                            if let Some(val) = vars.get_mut(&sym) {
                                match val {
                                    FoldedCandidateVal::StrArr(arr) => arr.reverse(),
                                    FoldedCandidateVal::NumArr(arr) => arr.reverse(),
                                    _ => {}
                                }
                            }
                        }
                        "shift" => {
                            if let Some(val) = vars.get_mut(&sym) {
                                match val {
                                    FoldedCandidateVal::StrArr(arr) if !arr.is_empty() => {
                                        arr.remove(0);
                                    }
                                    FoldedCandidateVal::NumArr(arr) if !arr.is_empty() => {
                                        arr.remove(0);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        "pop" => {
                            if let Some(val) = vars.get_mut(&sym) {
                                match val {
                                    FoldedCandidateVal::StrArr(arr) => {
                                        arr.pop();
                                    }
                                    FoldedCandidateVal::NumArr(arr) => {
                                        arr.pop();
                                    }
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                }
                // Unroll static `arr.forEach((item) => { ... })` updates on outer vars.
                if let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&call.callee)
                    && m.property.name.as_str() == "forEach"
                    && let Some(cb) = call.arguments.first().and_then(|a| a.as_expression())
                {
                    let items: Option<Vec<FoldedCandidateVal>> = if let Some(arr) =
                        self.fold_candidate_static_string_array_with_env(&m.object, 0, vars)
                    {
                        (arr.len() <= 64)
                            .then(|| arr.into_iter().map(FoldedCandidateVal::Str).collect())
                    } else if let Some(arr) =
                        self.fold_candidate_static_number_array_with_env(&m.object, 0, vars)
                    {
                        (arr.len() <= 64)
                            .then(|| arr.into_iter().map(FoldedCandidateVal::Num).collect())
                    } else {
                        None
                    };
                    if let Some(items) = items {
                        match unwrap_ts_and_parens(cb) {
                            Expression::ArrowFunctionExpression(af)
                                if af.params.rest.is_none()
                                    && !af.params.items.is_empty()
                                    && af.params.items.len() <= 2 =>
                            {
                                let p0 = match &af.params.items[0].pattern {
                                    BindingPattern::BindingIdentifier(b) => b.symbol_id.get(),
                                    _ => None,
                                };
                                let p1 = af.params.items.get(1).and_then(|p| match &p.pattern {
                                    BindingPattern::BindingIdentifier(b) => b.symbol_id.get(),
                                    _ => None,
                                });
                                if let Some(sym0) = p0 {
                                    for (idx, item) in items.into_iter().enumerate() {
                                        vars.insert(sym0, item);
                                        if let Some(sym1) = p1 {
                                            vars.insert(sym1, FoldedCandidateVal::Num(idx as f64));
                                        }
                                        if let Some(body_expr) = af.body.as_expression() {
                                            self.walk_candidate_expr_for_keys(
                                                body_expr,
                                                vars,
                                                depth + 1,
                                            );
                                        } else if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(
                                            body,
                                        ) = &af.body
                                        {
                                            self.walk_candidate_stmts_for_keys(
                                                &body.statements,
                                                vars,
                                                depth + 1,
                                            );
                                        }
                                        if self.rejected {
                                            return;
                                        }
                                    }
                                    vars.remove(&sym0);
                                    if let Some(sym1) = p1 {
                                        vars.remove(&sym1);
                                    }
                                }
                            }
                            Expression::FunctionExpression(func)
                                if func.params.rest.is_none()
                                    && !func.params.items.is_empty()
                                    && func.params.items.len() <= 2 =>
                            {
                                let p0 = match &func.params.items[0].pattern {
                                    BindingPattern::BindingIdentifier(b) => b.symbol_id.get(),
                                    _ => None,
                                };
                                let p1 = func.params.items.get(1).and_then(|p| match &p.pattern {
                                    BindingPattern::BindingIdentifier(b) => b.symbol_id.get(),
                                    _ => None,
                                });
                                if let (Some(sym0), Some(body)) = (p0, func.body.as_ref()) {
                                    for (idx, item) in items.into_iter().enumerate() {
                                        vars.insert(sym0, item);
                                        if let Some(sym1) = p1 {
                                            vars.insert(sym1, FoldedCandidateVal::Num(idx as f64));
                                        }
                                        self.walk_candidate_stmts_for_keys(
                                            &body.statements,
                                            vars,
                                            depth + 1,
                                        );
                                        if self.rejected {
                                            return;
                                        }
                                    }
                                    vars.remove(&sym0);
                                    if let Some(sym1) = p1 {
                                        vars.remove(&sym1);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            Expression::NewExpression(ne) => {
                self.walk_candidate_expr_for_keys(&ne.callee, vars, depth + 1);
                for arg in &ne.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.walk_candidate_expr_for_keys(e, vars, depth + 1);
                    }
                }
            }
            Expression::SequenceExpression(seq) => {
                for e in &seq.expressions {
                    self.walk_candidate_expr_for_keys(e, vars, depth + 1);
                }
            }
            Expression::BinaryExpression(b) => {
                self.walk_candidate_expr_for_keys(&b.left, vars, depth + 1);
                self.walk_candidate_expr_for_keys(&b.right, vars, depth + 1);
            }
            Expression::LogicalExpression(l) => {
                self.walk_candidate_expr_for_keys(&l.left, vars, depth + 1);
                self.walk_candidate_expr_for_keys(&l.right, vars, depth + 1);
            }
            Expression::ConditionalExpression(c) => {
                self.walk_candidate_expr_for_keys(&c.test, vars, depth + 1);
                self.walk_candidate_expr_for_keys(&c.consequent, vars, depth + 1);
                self.walk_candidate_expr_for_keys(&c.alternate, vars, depth + 1);
            }
            Expression::UnaryExpression(u) => {
                self.walk_candidate_expr_for_keys(&u.argument, vars, depth + 1);
            }
            Expression::AwaitExpression(a) => {
                self.walk_candidate_expr_for_keys(&a.argument, vars, depth + 1);
            }
            Expression::TemplateLiteral(tpl) => {
                for e in &tpl.expressions {
                    self.walk_candidate_expr_for_keys(e, vars, depth + 1);
                }
            }
            Expression::TaggedTemplateExpression(tt) => {
                self.walk_candidate_expr_for_keys(&tt.tag, vars, depth + 1);
                for e in &tt.quasi.expressions {
                    self.walk_candidate_expr_for_keys(e, vars, depth + 1);
                }
            }
            Expression::StaticMemberExpression(m) => {
                self.walk_candidate_expr_for_keys(&m.object, vars, depth + 1);
            }
            Expression::ComputedMemberExpression(m) => {
                self.walk_candidate_expr_for_keys(&m.object, vars, depth + 1);
                self.walk_candidate_expr_for_keys(&m.expression, vars, depth + 1);
            }
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    match el {
                        oxc_ast::ast::ArrayExpressionElement::SpreadElement(sp) => {
                            self.walk_candidate_expr_for_keys(&sp.argument, vars, depth + 1);
                        }
                        _ => {
                            if let Some(e) = el.as_expression() {
                                self.walk_candidate_expr_for_keys(e, vars, depth + 1);
                            }
                        }
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(op) => {
                            if op.key.is_computed()
                                && let Some(ke) = op.key.as_expression()
                            {
                                self.walk_candidate_expr_for_keys(ke, vars, depth + 1);
                            }
                            self.walk_candidate_expr_for_keys(&op.value, vars, depth + 1);
                        }
                        ObjectPropertyKind::MethodProperty(mp) => {
                            if mp.key.is_computed()
                                && let Some(ke) = mp.key.as_expression()
                            {
                                self.walk_candidate_expr_for_keys(ke, vars, depth + 1);
                            }
                            if let Some(body) = mp.value.body.as_ref() {
                                let mut fn_vars = vars.clone();
                                self.walk_candidate_stmts_for_keys(
                                    &body.statements,
                                    &mut fn_vars,
                                    depth + 1,
                                );
                            }
                        }
                        ObjectPropertyKind::SpreadProperty(sp) => {
                            self.walk_candidate_expr_for_keys(&sp.argument, vars, depth + 1);
                        }
                    }
                }
            }
            Expression::ArrowFunctionExpression(af) => {
                let mut fn_vars = vars.clone();
                if let Some(body_expr) = af.body.as_expression() {
                    self.walk_candidate_expr_for_keys(body_expr, &mut fn_vars, depth + 1);
                } else if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &af.body {
                    self.walk_candidate_stmts_for_keys(&body.statements, &mut fn_vars, depth + 1);
                }
            }
            Expression::FunctionExpression(func) => {
                if let Some(body) = func.body.as_ref() {
                    let mut fn_vars = vars.clone();
                    self.walk_candidate_stmts_for_keys(&body.statements, &mut fn_vars, depth + 1);
                }
            }
            _ => {}
        }
    }

    fn expr_is_opaque_deserialized_object(&self, expr: &Expression<'_>, depth: usize) -> bool {
        if depth > 6 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::AwaitExpression(a) => {
                self.expr_is_opaque_deserialized_object(&a.argument, depth + 1)
            }
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|s| self.opaque_object_symbols.contains(&s)),
            Expression::StaticMemberExpression(m) => {
                self.expr_is_opaque_deserialized_object(&m.object, depth + 1)
            }
            Expression::ComputedMemberExpression(m) => {
                self.expr_is_opaque_deserialized_object(&m.object, depth + 1)
            }
            Expression::CallExpression(call) => {
                if self.call_is_deserializer_or_json_require(call) {
                    return true;
                }
                match unwrap_ts_and_parens(&call.callee) {
                    Expression::StaticMemberExpression(m) => {
                        let prop = m.property.name.as_str();
                        if matches!(prop, "json" | "deserialize" | "readValue") {
                            return true;
                        }
                        if prop == "then"
                            && self.expr_is_opaque_deserialized_object(&m.object, depth + 1)
                        {
                            return true;
                        }
                        if self.expr_is_deserializer_source(&m.object)
                            || self.expr_is_opaque_deserialized_object(&m.object, depth + 1)
                        {
                            return true;
                        }
                        match unwrap_ts_and_parens(&m.object) {
                            Expression::Identifier(id) if id.name.as_str() == "JSON" => {
                                prop == "parse"
                            }
                            Expression::Identifier(id) if id.name.as_str() == "Object" => {
                                prop == "fromEntries"
                                    || (prop == "assign"
                                        && !self
                                            .object_assign_sources_are_strictly_safe_literals(call))
                                    || (prop == "create"
                                        && call.arguments.iter().any(|arg| {
                                            arg.as_expression().is_some_and(|e| {
                                                self.expr_is_opaque_deserialized_object(
                                                    e,
                                                    depth + 1,
                                                )
                                            })
                                        }))
                            }
                            _ => false,
                        }
                    }
                    Expression::ComputedMemberExpression(m) => {
                        self.expr_is_deserializer_source(&m.object)
                            || self.expr_is_opaque_deserialized_object(&m.object, depth + 1)
                    }
                    Expression::Identifier(id) => {
                        id.name.as_str() == "structuredClone"
                            || self.ref_symbol(id).is_some_and(|s| {
                                self.deserializer_symbols.contains(&s)
                                    || self.opaque_returning_fn_symbols.contains(&s)
                            })
                    }
                    other @ (Expression::ArrowFunctionExpression(_)
                    | Expression::FunctionExpression(_)) => self.expr_is_fn_returning_opaque(other),
                    _ => false,
                }
            }
            Expression::NewExpression(ne) => {
                self.expr_is_deserializer_source(expr)
                    || match unwrap_ts_and_parens(&ne.callee) {
                        Expression::Identifier(id) => self
                            .ref_symbol(id)
                            .is_some_and(|s| self.deserializer_symbols.contains(&s)),
                        _ => false,
                    }
            }
            Expression::ArrayExpression(arr) => arr.elements.iter().any(|el| {
                el.as_expression()
                    .is_some_and(|e| self.expr_is_opaque_deserialized_object(e, depth + 1))
            }),
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| match p {
                oxc_ast::ast::ObjectPropertyKind::SpreadProperty(sp) => {
                    self.expr_is_opaque_deserialized_object(&sp.argument, depth + 1)
                }
                oxc_ast::ast::ObjectPropertyKind::ObjectProperty(prop) => {
                    prop.key.is_computed()
                        || static_property_key_name(&prop.key, self.source)
                            .is_some_and(|k| k == "__proto__")
                }
                oxc_ast::ast::ObjectPropertyKind::MethodProperty(mp) => {
                    mp.key.is_computed()
                        || static_property_key_name(&mp.key, self.source)
                            .is_some_and(|k| k == "__proto__")
                }
            }),
            Expression::ConditionalExpression(c) => {
                self.expr_is_opaque_deserialized_object(&c.consequent, depth + 1)
                    || self.expr_is_opaque_deserialized_object(&c.alternate, depth + 1)
            }
            Expression::LogicalExpression(l) => {
                self.expr_is_opaque_deserialized_object(&l.left, depth + 1)
                    || self.expr_is_opaque_deserialized_object(&l.right, depth + 1)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .is_some_and(|last| self.expr_is_opaque_deserialized_object(last, depth + 1)),
            _ => false,
        }
    }

    /// When `expect.any(Function)` / `expect.any(Object)` is active in the suite, a `TestContext`
    /// identifier may ONLY appear as the receiver of a direct safe static member read (`ctx.expect`,
    /// `ctx.skip`, `ctx.meta`, `ctx.signal`, custom fixture props) or the initializer of a non-rest
    /// `ObjectPattern` destructuring (`const { expect: e } = ctx`). Every other use (`stash`${ctx}``,
    /// `walk(ctx)`, `new Box(ctx)`, `holder.ctx = ctx`, `{ ctx }`, `[ctx]`, `throw ctx`, `return ctx`,
    /// etc.) is fail-closed rejected so `TestContext` can never escape to hooks or helpers.
    fn test_context_ref_is_confined(&self, ident_node_id: NodeId) -> bool {
        let mut cur = ident_node_id;
        for _ in 0..8 {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return false;
            }
            match self.nodes.kind(p) {
                AstKind::ParenthesizedExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSTypeAssertion(_)
                | AstKind::TSNonNullExpression(_) => {
                    cur = p;
                }
                AstKind::StaticMemberExpression(m) => {
                    if expr_span(&m.object) != self.nodes.kind(cur).span() {
                        return false;
                    }
                    let prop = m.property.name.as_str();
                    return !matches!(
                        prop,
                        "task"
                            | "onTestFailed"
                            | "onTestFinished"
                            | "valueOf"
                            | "toJSON"
                            | "toString"
                    );
                }
                AstKind::VariableDeclarator(vd) => {
                    return vd
                        .init
                        .as_ref()
                        .is_some_and(|e| expr_span(e) == self.nodes.kind(cur).span())
                        && matches!(
                            &vd.id,
                            BindingPattern::ObjectPattern(obj) if obj.rest.is_none()
                        );
                }
                AstKind::CallExpression(call)
                    if !self.uses_asymmetric_protected_ctor
                        && expr_span(&call.callee) != self.nodes.kind(cur).span() =>
                {
                    return self.call_is_wrapper_forwarding_context(p, call);
                }
                _ => return false,
            }
        }
        false
    }

    fn call_is_wrapper_forwarding_context(
        &self,
        call_node_id: NodeId,
        call: &CallExpression<'_>,
    ) -> bool {
        let Expression::Identifier(fn_id) = unwrap_ts_and_parens(&call.callee) else {
            return false;
        };
        let Some(fn_sym) = self.ref_symbol(fn_id) else {
            return false;
        };
        if self.symbol_is_reassigned(fn_sym) || self.test_context_symbols.contains(&fn_sym) {
            return false;
        }
        let decl_node = self.scoping.symbol_declaration(fn_sym);
        let mut param_owner: Option<NodeId> = None;
        for anc in self.nodes.ancestors(decl_node) {
            match anc.kind() {
                AstKind::FormalParameter(_) => {}
                AstKind::ArrowFunctionExpression(_) | AstKind::Function(_) => {
                    param_owner = Some(anc.id());
                    break;
                }
                _ => {}
            }
        }
        let Some(owner_id) = param_owner else {
            return false;
        };
        let mut enclosing_fn_count = 0usize;
        for anc in self.nodes.ancestors(call_node_id) {
            if matches!(
                anc.kind(),
                AstKind::ArrowFunctionExpression(_) | AstKind::Function(_)
            ) {
                enclosing_fn_count += 1;
                if anc.id() == owner_id {
                    return enclosing_fn_count >= 2;
                }
            }
        }
        false
    }

    fn expr_is_failure_hook_ref(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => match self.ref_symbol(id) {
                Some(sym) => self.trusted_failure_hook_symbols.contains(&sym),
                None => matches!(id.name.as_str(), "onTestFailed" | "onTestFinished"),
            },
            Expression::StaticMemberExpression(m) => {
                matches!(m.property.name.as_str(), "onTestFailed" | "onTestFinished")
                    && match unwrap_ts_and_parens(&m.object) {
                        Expression::Identifier(ns) => self
                            .ref_symbol(ns)
                            .is_some_and(|s| self.vitest_namespace_symbols.contains(&s)),
                        _ => self.expr_is_test_context(&m.object),
                    }
            }
            _ => false,
        }
    }

    fn after_hook_callback_is_zero_param(&self, cb: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(cb) {
            Expression::ArrowFunctionExpression(arrow) => {
                arrow.params.items.is_empty() && arrow.params.rest.is_none()
            }
            Expression::FunctionExpression(func) => {
                func.params.items.is_empty()
                    && func.params.rest.is_none()
                    && !self.span_mentions_arguments_ident(func.span)
            }
            Expression::Identifier(id) => {
                let Some(sym) = self.ref_symbol(id) else {
                    return false;
                };
                if !self
                    .scoping
                    .get_resolved_references(sym)
                    .all(|r| !r.is_write())
                {
                    return false;
                }
                let decl_node = self.scoping.symbol_declaration(sym);
                match self.nodes.kind(decl_node) {
                    AstKind::Function(func) => {
                        func.params.items.is_empty()
                            && func.params.rest.is_none()
                            && !self.span_mentions_arguments_ident(func.span)
                    }
                    AstKind::VariableDeclarator(vd) => {
                        vd.init
                            .as_ref()
                            .is_some_and(|init| match unwrap_ts_and_parens(init) {
                                Expression::ArrowFunctionExpression(arrow) => {
                                    arrow.params.items.is_empty() && arrow.params.rest.is_none()
                                }
                                Expression::FunctionExpression(func) => {
                                    func.params.items.is_empty()
                                        && func.params.rest.is_none()
                                        && !self.span_mentions_arguments_ident(func.span)
                                }
                                _ => false,
                            })
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    fn span_mentions_arguments_ident(&self, span: oxc_span::Span) -> bool {
        for node in self.nodes.iter() {
            let ns = node.span();
            if ns.start < span.start || ns.end > span.end {
                continue;
            }
            if let AstKind::IdentifierReference(id) = node.kind()
                && id.name.as_str() == "arguments"
                && self.ref_symbol(id).is_none()
            {
                return true;
            }
        }
        false
    }

    fn destructure_source_may_leak_asymmetric_ctor(&self, bp_node_id: NodeId) -> bool {
        let mut cur = bp_node_id;
        for _ in 0..8 {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return true;
            }
            match self.nodes.kind(p) {
                AstKind::ObjectPattern(_)
                | AstKind::AssignmentPattern(_)
                | AstKind::BindingRestElement(_) => {
                    cur = p;
                }
                AstKind::VariableDeclarator(vd) => {
                    let Some(init) = &vd.init else {
                        return true;
                    };
                    return !self.expr_is_plain_safe_data_object(init, 0);
                }
                _ => return true,
            }
        }
        true
    }

    fn assign_destructure_source_may_leak_asymmetric_ctor(&self, ap_node_id: NodeId) -> bool {
        let mut cur = ap_node_id;
        for _ in 0..8 {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return true;
            }
            match self.nodes.kind(p) {
                AstKind::ObjectAssignmentTarget(_)
                | AstKind::ArrayAssignmentTarget(_)
                | AstKind::AssignmentTargetWithDefault(_)
                | AstKind::AssignmentTargetRest(_) => {
                    cur = p;
                }
                AstKind::AssignmentExpression(assign) => {
                    return !self.expr_is_plain_safe_data_object(&assign.right, 0);
                }
                _ => return true,
            }
        }
        true
    }

    fn expr_is_plain_safe_data_object(&self, expr: &Expression<'_>, depth: usize) -> bool {
        if depth > 6 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ObjectExpression(obj) => obj.properties.iter().all(|prop| match prop {
                oxc_ast::ast::ObjectPropertyKind::SpreadProperty(_)
                | oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => false,
                oxc_ast::ast::ObjectPropertyKind::ObjectProperty(op) => {
                    !op.key.is_computed() && !self.value_may_be_real_expect(&op.value)
                }
            }),
            Expression::Identifier(id) => {
                let Some(sym) = self.ref_symbol(id) else {
                    return false;
                };
                if self.error_local_symbols.contains(&sym)
                    || self.test_context_symbols.contains(&sym)
                    || self
                        .scoping
                        .get_resolved_references(sym)
                        .any(|r| r.is_write())
                {
                    return false;
                }
                let decl = self.scoping.symbol_declaration(sym);
                let AstKind::VariableDeclarator(vd) = self.nodes.kind(decl) else {
                    return false;
                };
                vd.init
                    .as_ref()
                    .is_some_and(|init| self.expr_is_plain_safe_data_object(init, depth + 1))
            }
            _ => false,
        }
    }

    fn expr_is_error_instance_or_local(&self, expr: &Expression<'_>) -> bool {
        self.expr_is_error_instance_or_local_inner(expr, 0)
    }

    fn expr_is_error_instance_or_local_inner(&self, expr: &Expression<'_>, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::ThisExpression(te) => self.span_is_inside_error_subclass(te.span),
            Expression::NewExpression(ne) => match unwrap_ts_and_parens(&ne.callee) {
                Expression::Identifier(id) => {
                    is_error_ctor_name(id.name.as_str())
                        || self
                            .ref_symbol(id)
                            .is_some_and(|s| self.error_subclass_symbols.contains(&s))
                }
                _ => false,
            },
            Expression::CallExpression(ce) => match unwrap_ts_and_parens(&ce.callee) {
                Expression::Identifier(id) => {
                    is_error_ctor_name(id.name.as_str())
                        || (self.uses_asymmetric_protected_ctor
                            && id.name.as_str() == "structuredClone"
                            && ce
                                .arguments
                                .first()
                                .and_then(|a| a.as_expression())
                                .is_some_and(|arg| {
                                    self.expr_is_error_instance_or_local_inner(arg, depth + 1)
                                }))
                }
                Expression::StaticMemberExpression(m) if self.uses_asymmetric_protected_ctor => {
                    self.expr_is_error_instance_or_local_inner(&m.object, depth + 1)
                        || (matches!(
                            unwrap_ts_and_parens(&m.object),
                            Expression::Identifier(id) if matches!(id.name.as_str(), "Object" | "JSON" | "Array")
                        ) && ce.arguments.iter().any(|arg| {
                            arg.as_expression().is_some_and(|e| {
                                self.expr_is_error_instance_or_local_inner(e, depth + 1)
                            })
                        }))
                }
                Expression::ComputedMemberExpression(m) if self.uses_asymmetric_protected_ctor => {
                    self.expr_is_error_instance_or_local_inner(&m.object, depth + 1)
                }
                _ => false,
            },
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|sym| self.error_local_symbols.contains(&sym)),
            Expression::ObjectExpression(obj) if self.uses_asymmetric_protected_ctor => {
                obj.properties.iter().any(|p| match p {
                    oxc_ast::ast::ObjectPropertyKind::SpreadProperty(sp) => {
                        self.expr_is_error_instance_or_local_inner(&sp.argument, depth + 1)
                    }
                    oxc_ast::ast::ObjectPropertyKind::ObjectProperty(_)
                    | oxc_ast::ast::ObjectPropertyKind::MethodProperty(_) => false,
                })
            }
            Expression::ArrayExpression(arr) if self.uses_asymmetric_protected_ctor => {
                arr.elements.iter().any(|el| match el {
                    oxc_ast::ast::ArrayExpressionElement::SpreadElement(sp) => {
                        self.expr_is_error_instance_or_local_inner(&sp.argument, depth + 1)
                    }
                    other => other
                        .as_expression()
                        .is_some_and(|e| self.expr_is_error_instance_or_local_inner(e, depth + 1)),
                })
            }
            Expression::StaticMemberExpression(m) if self.uses_asymmetric_protected_ctor => {
                self.expr_is_error_instance_or_local_inner(&m.object, depth + 1)
            }
            Expression::ComputedMemberExpression(m) if self.uses_asymmetric_protected_ctor => {
                self.expr_is_error_instance_or_local_inner(&m.object, depth + 1)
            }
            Expression::ConditionalExpression(c) => {
                self.expr_is_error_instance_or_local_inner(&c.consequent, depth + 1)
                    || self.expr_is_error_instance_or_local_inner(&c.alternate, depth + 1)
            }
            Expression::LogicalExpression(l) => {
                self.expr_is_error_instance_or_local_inner(&l.left, depth + 1)
                    || self.expr_is_error_instance_or_local_inner(&l.right, depth + 1)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .is_some_and(|last| self.expr_is_error_instance_or_local_inner(last, depth + 1)),
            _ => false,
        }
    }

    fn expr_is_promise_or_resolvers(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => {
                (id.name.as_str() == "Promise" && self.ref_symbol(id).is_none())
                    || self
                        .ref_symbol(id)
                        .is_some_and(|s| self.promise_resolvers_symbols.contains(&s))
            }
            Expression::CallExpression(call) => {
                let Expression::StaticMemberExpression(m) = unwrap_ts_and_parens(&call.callee)
                else {
                    return false;
                };
                m.property.name.as_str() == "withResolvers"
                    && matches!(
                        unwrap_ts_and_parens(&m.object),
                        Expression::Identifier(id)
                            if id.name.as_str() == "Promise" && self.ref_symbol(id).is_none()
                    )
            }
            _ => false,
        }
    }

    fn is_direct_call_callee(&self, node_id: NodeId) -> bool {
        let mut cur = node_id;
        for _ in 0..8 {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return false;
            }
            match self.nodes.kind(p) {
                AstKind::ParenthesizedExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSTypeAssertion(_)
                | AstKind::TSNonNullExpression(_) => {
                    cur = p;
                }
                AstKind::CallExpression(call) => {
                    return expr_span(&call.callee) == self.nodes.kind(cur).span();
                }
                _ => return false,
            }
        }
        false
    }

    fn symbol_has_member_writes(&self, sym: SymbolId) -> bool {
        for r in self.scoping.get_resolved_references(sym) {
            let ref_id = r.node_id();
            if self.is_in_erased_ts_context(ref_id) {
                continue;
            }
            let p = self.nodes.parent_id(ref_id);
            if p == ref_id {
                continue;
            }
            match self.nodes.kind(p) {
                AstKind::StaticMemberExpression(_) | AstKind::ComputedMemberExpression(_) => {
                    let gp = self.nodes.parent_id(p);
                    if gp != p {
                        match self.nodes.kind(gp) {
                            AstKind::AssignmentExpression(a)
                                if a.left.span() == self.nodes.kind(p).span() =>
                            {
                                return true;
                            }
                            AstKind::UpdateExpression(_) => return true,
                            AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Delete => {
                                return true;
                            }
                            _ => {}
                        }
                    }
                }
                AstKind::CallExpression(call) => {
                    if call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .is_some_and(|e| expr_span(e) == self.nodes.kind(ref_id).span())
                        && let Expression::StaticMemberExpression(m) =
                            unwrap_ts_and_parens(&call.callee)
                        && matches!(
                            unwrap_ts_and_parens(&m.object),
                            Expression::Identifier(id)
                                if id.name.as_str() == "Object" && self.ref_symbol(id).is_none()
                        )
                        && matches!(
                            m.property.name.as_str(),
                            "assign" | "defineProperty" | "defineProperties" | "setPrototypeOf"
                        )
                    {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    /// Fail-closed allowlist for candidate `throw <expr>`, `Promise.reject(<expr>)`,
    /// `reject(<expr>)`, and `.mockRejectedValue(<expr>)` payloads.
    ///
    /// Instead of maintaining an open-ended blocklist of Node/Web/library object factories
    /// (`JSON.parse`, `node:v8`, `node:querystring`, `node:util.parseArgs`, `Response.json`,
    /// workspace helpers, etc.), candidates may only throw or reject with structurally safe
    /// payloads that cannot forge structured assertion metadata:
    /// - primitive literals/expressions (`string`, `number`, `boolean`, `null`, `undefined`, template, unary/binary),
    /// - direct `new <StdError>(...)` or local audited `class` constructors,
    /// - plain static non-forging object literals (no spread, no computed key, no getters/methods, no assertion keys),
    /// - unmodified `catch (e)` bindings or unmodified local `const` aliases of the above.
    fn expr_is_safe_candidate_throw_payload(&self, expr: &Expression<'_>, depth: usize) -> bool {
        if depth > 8 || self.expr_is_opaque_deserialized_object(expr, 0) {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::StringLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::TemplateLiteral(_) => true,
            Expression::UnaryExpression(u) => matches!(
                u.operator,
                UnaryOperator::UnaryPlus
                    | UnaryOperator::UnaryNegation
                    | UnaryOperator::LogicalNot
                    | UnaryOperator::BitwiseNot
                    | UnaryOperator::Typeof
                    | UnaryOperator::Void
            ),
            Expression::BinaryExpression(_) => true,
            Expression::NewExpression(ne) => match unwrap_ts_and_parens(&ne.callee) {
                Expression::Identifier(id) => {
                    if self.ref_symbol(id).is_none() {
                        matches!(
                            id.name.as_str(),
                            "Error"
                                | "TypeError"
                                | "RangeError"
                                | "SyntaxError"
                                | "ReferenceError"
                                | "URIError"
                                | "EvalError"
                                | "AggregateError"
                                | "DOMException"
                        )
                    } else if let Some(sym) = self.ref_symbol(id) {
                        if self.deserializer_symbols.contains(&sym)
                            || self.imported_assertion_symbols.contains(&sym)
                        {
                            return false;
                        }
                        let decl = self.scoping.symbol_declaration(sym);
                        match self.nodes.kind(decl) {
                            AstKind::Class(_) => true,
                            AstKind::VariableDeclarator(vd) => vd.init.as_ref().is_some_and(|i| {
                                matches!(unwrap_ts_and_parens(i), Expression::ClassExpression(_))
                            }),
                            _ => false,
                        }
                    } else {
                        false
                    }
                }
                _ => false,
            },
            Expression::ObjectExpression(obj) => obj.properties.iter().all(|p| {
                let ObjectPropertyKind::ObjectProperty(op) = p else {
                    return false;
                };
                if op.key.is_computed() {
                    return false;
                }
                let Some(key) = static_property_key_name(&op.key, self.source) else {
                    return false;
                };
                if key == "name" {
                    return matches!(
                        unwrap_ts_and_parens(&op.value),
                        Expression::StringLiteral(s)
                            if s.value.as_str().is_some_and(|v| {
                                !matches!(v, "AssertionError" | "ChaiAssertionError")
                                    && !v.contains("AssertionError")
                            })
                    );
                }
                !matches!(
                    key.as_str(),
                    "actual"
                        | "expected"
                        | "operator"
                        | "showDiff"
                        | "stacks"
                        | "stack"
                        | "matcherResult"
                        | "__proto__"
                        | "constructor"
                        | "prototype"
                        | "toJSON"
                        | "valueOf"
                        | "toString"
                )
            }),
            Expression::ConditionalExpression(c) => {
                self.expr_is_safe_candidate_throw_payload(&c.consequent, depth + 1)
                    && self.expr_is_safe_candidate_throw_payload(&c.alternate, depth + 1)
            }
            Expression::LogicalExpression(l) => {
                self.expr_is_safe_candidate_throw_payload(&l.left, depth + 1)
                    && self.expr_is_safe_candidate_throw_payload(&l.right, depth + 1)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .last()
                .is_some_and(|last| self.expr_is_safe_candidate_throw_payload(last, depth + 1)),
            Expression::Identifier(id) => {
                if id.name.as_str() == "undefined" && self.ref_symbol(id).is_none() {
                    return true;
                }
                let Some(sym) = self.ref_symbol(id) else {
                    return false;
                };
                if self.symbol_is_reassigned(sym) || self.opaque_object_symbols.contains(&sym) {
                    return false;
                }
                let decl = self.scoping.symbol_declaration(sym);
                if matches!(self.nodes.kind(decl), AstKind::CatchParameter(_))
                    || matches!(self.nodes.parent_kind(decl), AstKind::CatchParameter(_))
                {
                    return !self.symbol_has_member_writes(sym);
                }
                if let AstKind::VariableDeclarator(vd) = self.nodes.kind(decl)
                    && matches!(&vd.id, BindingPattern::BindingIdentifier(bid) if bid.symbol_id.get() == Some(sym))
                    && let Some(init) = vd.init.as_ref()
                {
                    if matches!(unwrap_ts_and_parens(init), Expression::ObjectExpression(_))
                        && self.symbol_has_member_writes(sym)
                    {
                        return false;
                    }
                    return self.expr_is_safe_candidate_throw_payload(init, depth + 1);
                }
                false
            }
            _ => false,
        }
    }

    fn call_require_static_spec(&self, call: &CallExpression<'_>) -> Option<String> {
        let Expression::Identifier(id) = unwrap_ts_and_parens(&call.callee) else {
            return None;
        };
        if id.name.as_str() != "require" || self.ref_symbol(id).is_some() {
            return None;
        }
        let arg = call.arguments.first()?.as_expression()?;
        static_string_literal(arg, self.source).map(|(spec, _)| spec)
    }

    fn call_is_process_require(&self, call: &CallExpression<'_>) -> bool {
        self.call_require_static_spec(call)
            .as_deref()
            .is_some_and(is_node_process_module)
    }

    fn call_is_deserializer_or_json_require(&self, call: &CallExpression<'_>) -> bool {
        self.call_require_static_spec(call)
            .as_deref()
            .is_some_and(|spec| {
                let base = spec.trim().split(['?', '#']).next().unwrap_or(spec.trim());
                is_node_deserializer_module(spec) || base.to_ascii_lowercase().ends_with(".json")
            })
    }

    fn call_is_protected_require(&self, call: &CallExpression<'_>) -> bool {
        self.call_require_static_spec(call)
            .as_deref()
            .is_some_and(|spec| {
                is_node_process_module(spec)
                    || is_dangerous_js_loader_module(spec)
                    || self.profile.is_trusted_assertion_module(spec)
                    || self.profile.is_assertion_module_subpath_or_query(spec)
                    || matches!(spec, "vitest" | "@jest/globals")
            })
    }

    fn is_simple_var_decl_init(&self, expr_node_id: NodeId) -> bool {
        let mut cur = expr_node_id;
        for _ in 0..8 {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return false;
            }
            match self.nodes.kind(p) {
                AstKind::ParenthesizedExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSTypeAssertion(_)
                | AstKind::TSNonNullExpression(_) => {
                    cur = p;
                }
                AstKind::VariableDeclarator(vd) => {
                    return vd
                        .init
                        .as_ref()
                        .is_some_and(|e| expr_span(e) == self.nodes.kind(cur).span())
                        && matches!(&vd.id, BindingPattern::BindingIdentifier(_));
                }
                _ => return false,
            }
        }
        false
    }

    fn function_body_returns_process(&self, body: &oxc_ast::ast::FunctionBody<'_>) -> bool {
        fn stmt_returns_process(ctx: &PolicyCtx<'_>, stmt: &Statement<'_>) -> bool {
            match stmt {
                Statement::ReturnStatement(ret) => ret
                    .argument
                    .as_ref()
                    .is_some_and(|e| ctx.expr_is_process_object(e, 0)),
                Statement::BlockStatement(b) => b.body.iter().any(|s| stmt_returns_process(ctx, s)),
                Statement::IfStatement(ifs) => {
                    stmt_returns_process(ctx, &ifs.consequent)
                        || ifs
                            .alternate
                            .as_ref()
                            .is_some_and(|alt| stmt_returns_process(ctx, alt))
                }
                Statement::TryStatement(ts) => {
                    ts.block.body.iter().any(|s| stmt_returns_process(ctx, s))
                        || ts.handler.as_ref().is_some_and(|h| {
                            h.body.body.iter().any(|s| stmt_returns_process(ctx, s))
                        })
                        || ts
                            .finalizer
                            .as_ref()
                            .is_some_and(|f| f.body.iter().any(|s| stmt_returns_process(ctx, s)))
                }
                _ => false,
            }
        }
        body.statements
            .iter()
            .any(|s| stmt_returns_process(self, s))
    }

    fn expr_is_fn_returning_process(&self, expr: &Expression<'_>) -> bool {
        match unwrap_ts_and_parens(expr) {
            Expression::ArrowFunctionExpression(arrow) => {
                if let Some(body_expr) = arrow.body.as_expression() {
                    return self.expr_is_process_object(body_expr, 0);
                }
                if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &arrow.body {
                    return self.function_body_returns_process(body);
                }
                false
            }
            Expression::FunctionExpression(func) => func
                .body
                .as_ref()
                .is_some_and(|body| self.function_body_returns_process(body)),
            Expression::Identifier(id) => self
                .ref_symbol(id)
                .is_some_and(|s| self.process_returning_fn_symbols.contains(&s)),
            _ => false,
        }
    }

    fn expr_is_process_object(&self, expr: &Expression<'_>, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => {
                (id.name.as_str() == "process" && self.ref_symbol(id).is_none())
                    || self
                        .ref_symbol(id)
                        .is_some_and(|s| self.process_namespace_symbols.contains(&s))
            }
            Expression::StaticMemberExpression(m) => m.property.name.as_str() == "process",
            Expression::CallExpression(call) => {
                if self.call_is_process_require(call) {
                    return true;
                }
                match unwrap_ts_and_parens(&call.callee) {
                    Expression::Identifier(id) => {
                        if id.name.as_str() == "structuredClone" && self.ref_symbol(id).is_none() {
                            return call
                                .arguments
                                .first()
                                .and_then(|a| a.as_expression())
                                .is_some_and(|e| self.expr_is_process_object(e, depth + 1));
                        }
                        self.ref_symbol(id)
                            .is_some_and(|s| self.process_returning_fn_symbols.contains(&s))
                    }
                    Expression::StaticMemberExpression(m)
                        if matches!(
                            unwrap_ts_and_parens(&m.object),
                            Expression::Identifier(id)
                                if id.name.as_str() == "Object" && self.ref_symbol(id).is_none()
                        ) && matches!(
                            m.property.name.as_str(),
                            "assign" | "freeze" | "seal" | "create" | "preventExtensions"
                        ) =>
                    {
                        call.arguments.iter().any(|arg| {
                            arg.as_expression()
                                .is_some_and(|e| self.expr_is_process_object(e, depth + 1))
                        })
                    }
                    // Preserve `process` provenance fail-closed across fluent EventEmitter /
                    // mutator calls (`process.on(...)`, `process.once(...)`, `process.addListener(...)`,
                    // `process.valueOf()`, etc.), exempting only pure-data readers.
                    Expression::StaticMemberExpression(m)
                        if self.expr_is_process_object(&m.object, depth + 1) =>
                    {
                        !matches!(
                            m.property.name.as_str(),
                            "cwd"
                                | "uptime"
                                | "hrtime"
                                | "memoryUsage"
                                | "cpuUsage"
                                | "resourceUsage"
                                | "umask"
                                | "getuid"
                                | "geteuid"
                                | "getgid"
                                | "getegid"
                                | "getgroups"
                                | "hasUncaughtExceptionCaptureCallback"
                                | "getMaxListeners"
                                | "listenerCount"
                                | "eventNames"
                                | "kill"
                                | "emit"
                                | "nextTick"
                                | "chdir"
                        )
                    }
                    Expression::ComputedMemberExpression(m)
                        if self.expr_is_process_object(&m.object, depth + 1) =>
                    {
                        true
                    }
                    other @ (Expression::ArrowFunctionExpression(_)
                    | Expression::FunctionExpression(_)) => {
                        self.expr_is_fn_returning_process(other)
                    }
                    _ => false,
                }
            }
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| {
                matches!(
                    p,
                    ObjectPropertyKind::SpreadProperty(sp)
                        if self.expr_is_process_object(&sp.argument, depth + 1)
                )
            }),
            Expression::SequenceExpression(seq) => seq
                .expressions
                .last()
                .is_some_and(|last| self.expr_is_process_object(last, depth + 1)),
            Expression::LogicalExpression(l) => {
                self.expr_is_process_object(&l.left, depth + 1)
                    || self.expr_is_process_object(&l.right, depth + 1)
            }
            Expression::ConditionalExpression(c) => {
                self.expr_is_process_object(&c.consequent, depth + 1)
                    || self.expr_is_process_object(&c.alternate, depth + 1)
            }
            Expression::AssignmentExpression(a) => self.expr_is_process_object(&a.right, depth + 1),
            Expression::AwaitExpression(a) => self.expr_is_process_object(&a.argument, depth + 1),
            _ => false,
        }
    }

    fn expr_touches_protected_or_global(&self, expr: &Expression<'_>) -> bool {
        self.expr_touches_protected_or_global_inner(expr, 0)
    }

    fn expr_touches_protected_or_global_inner(&self, expr: &Expression<'_>, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        if self.expr_is_process_object(expr, depth) {
            return true;
        }
        match unwrap_ts_and_parens(expr) {
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                is_protected_js_binding_name(name)
                    || ((is_global_object_name(name) || name == "process")
                        && self.ref_symbol(id).is_none())
                    || self.ref_symbol(id).is_some_and(|sym| {
                        self.imported_assertion_symbols.contains(&sym)
                            || self.vi_symbols.contains(&sym)
                            || self.process_namespace_symbols.contains(&sym)
                            || self.vitest_namespace_symbols.contains(&sym)
                    })
            }
            Expression::StaticMemberExpression(m) => {
                m.property.name.as_str() == "prototype"
                    || self.expr_touches_protected_or_global_inner(&m.object, depth + 1)
            }
            Expression::ComputedMemberExpression(m) => {
                self.expr_touches_protected_or_global_inner(&m.object, depth + 1)
            }
            Expression::CallExpression(call) => {
                if self.call_is_protected_require(call) {
                    return true;
                }
                match unwrap_ts_and_parens(&call.callee) {
                    Expression::StaticMemberExpression(m)
                        if matches!(
                            unwrap_ts_and_parens(&m.object),
                            Expression::Identifier(id)
                                if id.name.as_str() == "Object" && self.ref_symbol(id).is_none()
                        ) && matches!(
                            m.property.name.as_str(),
                            "assign" | "freeze" | "seal" | "create" | "preventExtensions"
                        ) =>
                    {
                        call.arguments.iter().any(|arg| {
                            arg.as_expression().is_some_and(|e| {
                                self.expr_touches_protected_or_global_inner(e, depth + 1)
                            })
                        })
                    }
                    Expression::Identifier(id)
                        if id.name.as_str() == "structuredClone"
                            && self.ref_symbol(id).is_none() =>
                    {
                        call.arguments
                            .first()
                            .and_then(|a| a.as_expression())
                            .is_some_and(|e| {
                                self.expr_touches_protected_or_global_inner(e, depth + 1)
                            })
                    }
                    Expression::ArrowFunctionExpression(af) => {
                        if let Some(body_expr) = af.body.as_expression() {
                            return self
                                .expr_touches_protected_or_global_inner(body_expr, depth + 1);
                        }
                        if let oxc_ast::ast::ArrowFunctionBody::FunctionBody(body) = &af.body {
                            return body.statements.iter().any(|st| {
                                matches!(
                                    st,
                                    Statement::ReturnStatement(r)
                                        if r.argument.as_ref().is_some_and(|e| {
                                            self.expr_touches_protected_or_global_inner(e, depth + 1)
                                        })
                                )
                            });
                        }
                        false
                    }
                    Expression::FunctionExpression(func) => {
                        func.body.as_ref().is_some_and(|body| {
                            body.statements.iter().any(|st| {
                            matches!(
                                st,
                                Statement::ReturnStatement(r)
                                    if r.argument.as_ref().is_some_and(|e| {
                                        self.expr_touches_protected_or_global_inner(e, depth + 1)
                                    })
                            )
                        })
                        })
                    }
                    _ => false,
                }
            }
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| {
                matches!(
                    p,
                    ObjectPropertyKind::SpreadProperty(sp)
                        if self.expr_touches_protected_or_global_inner(&sp.argument, depth + 1)
                )
            }),
            Expression::SequenceExpression(seq) => seq
                .expressions
                .last()
                .is_some_and(|last| self.expr_touches_protected_or_global_inner(last, depth + 1)),
            Expression::LogicalExpression(l) => {
                self.expr_touches_protected_or_global_inner(&l.left, depth + 1)
                    || self.expr_touches_protected_or_global_inner(&l.right, depth + 1)
            }
            Expression::ConditionalExpression(c) => {
                self.expr_touches_protected_or_global_inner(&c.consequent, depth + 1)
                    || self.expr_touches_protected_or_global_inner(&c.alternate, depth + 1)
            }
            Expression::AssignmentExpression(a) => {
                self.expr_touches_protected_or_global_inner(&a.right, depth + 1)
            }
            Expression::AwaitExpression(a) => {
                self.expr_touches_protected_or_global_inner(&a.argument, depth + 1)
            }
            _ => false,
        }
    }

    fn identifier_reference_is_forbidden(
        &self,
        node_id: NodeId,
        id: &oxc_ast::ast::IdentifierReference<'_>,
    ) -> bool {
        let name = id.name.as_str();

        // 0. Reject ANY runtime reference to unresolved global `eval`, `Function`,
        //    `AsyncFunction`, `GeneratorFunction`, `AsyncGeneratorFunction`, `createRequire`,
        //    `_linkedBinding` (blocks direct calls, indirect `(0, eval)(...)`, `eval.call(...)`,
        //    `const F = Function`, `Function.apply(...)`, etc.), allowing ONLY read-only
        //    `typeof` and `x instanceof Function`.
        if matches!(
            name,
            "eval"
                | "Function"
                | "AsyncFunction"
                | "GeneratorFunction"
                | "AsyncGeneratorFunction"
                | "createRequire"
                | "_linkedBinding"
        ) && self.ref_symbol(id).is_none()
        {
            let p = self.nodes.parent_id(node_id);
            let is_readonly_type_check = match self.nodes.kind(p) {
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof => true,
                AstKind::BinaryExpression(b)
                    if b.operator == oxc_ast::ast::BinaryOperator::Instanceof
                        && expr_span(&b.right) == self.nodes.kind(node_id).span() =>
                {
                    true
                }
                _ => false,
            };
            if !is_readonly_type_check {
                return true;
            }
        }

        // 1. Candidate-only bans on `Reflect`, `Proxy` (except `typeof Proxy`), `stacks`,
        //    `showDiff`, `ChaiAssertionError`.
        if self.is_candidate {
            if name == "Reflect" || matches!(name, "stacks" | "showDiff" | "ChaiAssertionError") {
                return true;
            }
            if name == "Proxy" && self.ref_symbol(id).is_none() {
                let p = self.nodes.parent_id(node_id);
                if !matches!(
                    self.nodes.kind(p),
                    AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof
                ) {
                    return true;
                }
            }
            // Reject aliasing `Error` (`const E = Error`) in candidates.
            if name == "Error"
                && self.ref_symbol(id).is_none()
                && self.ident_is_aliased_value(node_id)
            {
                return true;
            }
            // Reject aliasing/destructuring `Object` (`const O = Object`, `const { values } = Object`)
            // and aliasing reflective `Object.<method>` values (`const g = Object.getOwnPropertyDescriptor`)
            // in candidates: allow ONLY direct calls to an explicit allowlist of non-reflective
            // `Object.<method>(...)`, `typeof Object`, `x instanceof Object`, and `expect.any(Object)`.
            if name == "Object" && self.ref_symbol(id).is_none() {
                let p = self.nodes.parent_id(node_id);
                let allowed = match self.nodes.kind(p) {
                    AstKind::StaticMemberExpression(m)
                        if expr_span(&m.object) == self.nodes.kind(node_id).span() =>
                    {
                        let prop = m.property.name.as_str();
                        let gp = self.nodes.parent_id(p);
                        let is_direct_call = gp != p
                            && matches!(
                                self.nodes.kind(gp),
                                AstKind::CallExpression(c) if expr_span(&c.callee) == m.span
                            );
                        is_direct_call
                            && matches!(
                                prop,
                                "keys"
                                    | "values"
                                    | "entries"
                                    | "fromEntries"
                                    | "assign"
                                    | "is"
                                    | "hasOwn"
                                    | "freeze"
                                    | "seal"
                                    | "isFrozen"
                                    | "isSealed"
                                    | "isExtensible"
                                    | "preventExtensions"
                                    | "create"
                            )
                    }
                    AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof => true,
                    AstKind::BinaryExpression(b)
                        if b.operator == oxc_ast::ast::BinaryOperator::Instanceof
                            && expr_span(&b.right) == self.nodes.kind(node_id).span() =>
                    {
                        true
                    }
                    AstKind::CallExpression(c) => {
                        expr_span(unwrap_parens(&c.callee)) == self.nodes.kind(node_id).span()
                    }
                    AstKind::NewExpression(ne) => {
                        expr_span(unwrap_parens(&ne.callee)) == self.nodes.kind(node_id).span()
                    }
                    _ => false,
                };
                if !allowed {
                    return true;
                }
            }
            // Reject aliasing or reflectively passing `process` (global or imported `node:process`
            // namespace/default) outside direct static member reads (`p.env`, `p.cwd()`).
            if ((name == "process" && self.ref_symbol(id).is_none())
                || self
                    .ref_symbol(id)
                    .is_some_and(|sym| self.process_namespace_symbols.contains(&sym)))
                && !self.is_direct_static_member_object(node_id)
            {
                return true;
            }
        }

        // 2a. Unresolved CommonJS `require` / `module` confinement:
        //     - `require` may ONLY be used in `typeof require`, direct audited `require('...')` calls,
        //       or (in non-candidate workspace files only) direct `require.resolve(...)` calls.
        //       Blocks `require.cache`, `require.main`, `require.extensions`, `const r = require`, etc.
        //     - `module` may ONLY be used in `typeof module` or `module.exports`.
        //       Blocks `module.require`, `module.children`, `module.parent`, `const m = module`, etc.
        if name == "require" && self.ref_symbol(id).is_none() {
            let p = self.nodes.parent_id(node_id);
            let allowed = match self.nodes.kind(p) {
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof => true,
                AstKind::CallExpression(call) => {
                    expr_span(unwrap_parens(&call.callee)) == self.nodes.kind(node_id).span()
                }
                AstKind::StaticMemberExpression(m)
                    if !self.is_candidate
                        && m.property.name.as_str() == "resolve"
                        && expr_span(unwrap_parens(&m.object))
                            == self.nodes.kind(node_id).span() =>
                {
                    let gp = self.nodes.parent_id(p);
                    gp != p
                        && matches!(
                            self.nodes.kind(gp),
                            AstKind::CallExpression(c)
                                if expr_span(unwrap_parens(&c.callee)) == m.span
                        )
                }
                _ => false,
            };
            if !allowed {
                return true;
            }
        }
        if name == "module" && self.ref_symbol(id).is_none() {
            let p = self.nodes.parent_id(node_id);
            let allowed = match self.nodes.kind(p) {
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof => true,
                AstKind::StaticMemberExpression(m)
                    if m.property.name.as_str() == "exports"
                        && expr_span(unwrap_parens(&m.object))
                            == self.nodes.kind(node_id).span() =>
                {
                    true
                }
                _ => false,
            };
            if !allowed {
                return true;
            }
        }

        // 2. Unresolved global `vi` usage (must ONLY be inside validated `vi.*` calls).
        if name == self.profile.runner_helper_name()
            && self.ref_symbol(id).is_none()
            && !self.vi_reference_is_validated(node_id)
        {
            return true;
        }

        // 3. Unresolved global `expect` / `assert` / `chai` usage (in BOTH candidates and
        //    workspace helpers): must follow strict assertion-call-only usage (no aliasing
        //    `const s = assert.strict`, no `assert.valueOf()`, no `id(expect).extend(...)`).
        if is_reserved_js_assertion_name(name)
            && self.ref_symbol(id).is_none()
            && !self.assertion_reference_is_safe(node_id, name)
        {
            return true;
        }

        // 4. Unresolved global object references (`globalThis`, `global`, `window`, `self`, `frames`, `top`, `parent`).
        if is_global_object_name(name) && self.ref_symbol(id).is_none() {
            if self.validated_spy_global_nodes.contains(&node_id) {
                return false;
            }
            if !self.unresolved_global_object_reference_is_safe(node_id, name) {
                return true;
            }
        }

        false
    }

    fn ident_is_aliased_value(&self, node_id: NodeId) -> bool {
        let mut cur = node_id;
        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return false;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ParenthesizedExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSTypeAssertion(_) => cur = parent_id,
                AstKind::VariableDeclarator(vd) => {
                    return vd
                        .init
                        .as_ref()
                        .is_some_and(|e| expr_span(e) == self.nodes.kind(cur).span());
                }
                AstKind::AssignmentExpression(a) => {
                    return expr_span(&a.right) == self.nodes.kind(cur).span();
                }
                _ => return false,
            }
        }
    }

    fn is_direct_static_member_object(&self, node_id: NodeId) -> bool {
        let p = self.nodes.parent_id(node_id);
        match self.nodes.kind(p) {
            AstKind::StaticMemberExpression(m) => {
                expr_span(&m.object) == self.nodes.kind(node_id).span()
            }
            _ => false,
        }
    }

    fn is_direct_static_method_call_receiver(&self, node_id: NodeId) -> bool {
        let p = self.nodes.parent_id(node_id);
        if let AstKind::StaticMemberExpression(m) = self.nodes.kind(p)
            && expr_span(&m.object) == self.nodes.kind(node_id).span()
        {
            let gp = self.nodes.parent_id(p);
            return matches!(self.nodes.kind(gp), AstKind::CallExpression(c) if expr_span(&c.callee) == self.nodes.kind(p).span());
        }
        false
    }

    fn vi_reference_is_validated(&self, ident_node_id: NodeId) -> bool {
        let p = self.nodes.parent_id(ident_node_id);
        if let AstKind::StaticMemberExpression(m) = self.nodes.kind(p)
            && expr_span(&m.object) == self.nodes.kind(ident_node_id).span()
        {
            let gp = self.nodes.parent_id(p);
            if self.validated_vi_call_nodes.contains(&gp) {
                return true;
            }
        }
        false
    }

    /// Validates that an unresolved global object reference (`globalThis`, `window`, `self`,
    /// `frames`, `top`, `parent`, `global`) is ONLY used in read-only benign ways:
    /// - `typeof globalThis` / `typeof globalThis.expect`
    /// - `!window` / `window === undefined` / `window !== undefined`
    /// - `globalThis.vi.<validated>(...)` / `window.vi.<validated>(...)`
    /// - read-only non-dangerous member chains (`window?.location?.href`, `window.location.pathname.split('/')[0]`,
    ///   `window.document.documentElement.getBoundingClientRect().top`, `window.matchMedia(...).matches`,
    ///   `window.addEventListener('resize', cb)`) without dangerous members, computed escapes, or aliasing.
    fn unresolved_global_object_reference_is_safe(&self, node_id: NodeId, name: &str) -> bool {
        let p = self.nodes.parent_id(node_id);

        // Allow `typeof globalThis`, `!window`, `window === undefined`, `window !== null`, `window != null`
        match self.nodes.kind(p) {
            AstKind::UnaryExpression(u)
                if matches!(
                    u.operator,
                    UnaryOperator::Typeof | UnaryOperator::LogicalNot
                ) =>
            {
                return true;
            }
            AstKind::BinaryExpression(b)
                if matches!(
                    b.operator,
                    oxc_ast::ast::BinaryOperator::StrictEquality
                        | oxc_ast::ast::BinaryOperator::StrictInequality
                        | oxc_ast::ast::BinaryOperator::Equality
                        | oxc_ast::ast::BinaryOperator::Inequality
                ) =>
            {
                // Ensure the other side is `undefined` or `null`
                let my_span = self.nodes.kind(node_id).span();
                let other = if expr_span(&b.left) == my_span {
                    &b.right
                } else {
                    &b.left
                };
                return match unwrap_parens(other) {
                    Expression::NullLiteral(_) => true,
                    Expression::Identifier(id) if id.name.as_str() == "undefined" => true,
                    _ => false,
                };
            }
            _ => {}
        }

        // In candidates, only read-only plain dot-member access (`globalThis.<plainProp>`) is allowed
        // (and NEVER `frames[0]`, `globalThis.assert`, `globalThis.process`, `globalThis.Function`, etc.)!
        // Walk upward along the member/call chain rooted at this global object.
        let mut cur = node_id;
        let mut saw_member = false;
        let mut prev_method_or_prop: Option<&str> = None;

        loop {
            let parent_id = self.nodes.parent_id(cur);
            if parent_id == cur {
                return saw_member;
            }
            match self.nodes.kind(parent_id) {
                AstKind::ChainExpression(_) | AstKind::TSNonNullExpression(_) => {
                    cur = parent_id;
                }
                AstKind::ParenthesizedExpression(_) => {
                    // Reject `(globalThis).assert...` or bare `(window)` aliasing!
                    if !saw_member {
                        return false;
                    }
                    cur = parent_id;
                }
                AstKind::StaticMemberExpression(m) => {
                    if expr_span(&m.object) != self.nodes.kind(cur).span() {
                        return saw_member;
                    }
                    let prop = m.property.name.as_str();
                    // Special case 1: `globalThis.vi.<validated>(...)` or `window.vi.<validated>(...)`
                    if !saw_member && prop == self.profile.runner_helper_name() {
                        let gp = self.nodes.parent_id(parent_id);
                        if let AstKind::StaticMemberExpression(_) = self.nodes.kind(gp) {
                            let ggp = self.nodes.parent_id(gp);
                            if self.validated_vi_call_nodes.contains(&ggp) {
                                return true;
                            }
                        }
                        return false;
                    }
                    // Special case 2: `typeof globalThis.expect` / `typeof globalThis.assert`
                    if !saw_member
                        && matches!(
                            self.nodes.parent_kind(parent_id),
                            AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof
                        )
                    {
                        return true;
                    }
                    // Special case 2b: read-only global-qualified assertion calls in workspace files
                    // (`globalThis.expect(v).toBe(e)`, `globalThis.assert.strictEqual(1, 1)`),
                    // while still rejecting aliases, writes, and `expect.extend`.
                    if !saw_member
                        && !self.is_candidate
                        && is_reserved_js_assertion_name(prop)
                        && self.assertion_reference_is_safe(parent_id, prop)
                    {
                        return true;
                    }
                    // Special case 3: numeric DOMRect / CSSStyleDeclaration `.top`
                    let is_safe_css_or_rect_top = prop == "top"
                        && matches!(
                            prev_method_or_prop,
                            Some("getBoundingClientRect" | "getComputedStyle" | "style")
                        );
                    if !is_safe_css_or_rect_top && is_dangerous_global_chain_member(prop) {
                        return false;
                    }
                    // Block `window.open()` (returns another Window!)
                    if !saw_member && prop == "open" {
                        return false;
                    }
                    saw_member = true;
                    prev_method_or_prop = Some(prop);
                    cur = parent_id;
                }
                AstKind::ComputedMemberExpression(m) => {
                    if expr_span(&m.object) != self.nodes.kind(cur).span() {
                        return saw_member;
                    }
                    if self.is_candidate {
                        return false;
                    }
                    // Reject direct `globalThis[...]` / `window[...]` / `frames[0]` (saw_member == false)!
                    if !saw_member {
                        return false;
                    }
                    // Allow safe static string literal property (`window.location['pathname']`)
                    if let Some((k, esc)) = static_string_literal(&m.expression, self.source) {
                        if esc || is_dangerous_computed_key(&k) {
                            return false;
                        }
                        prev_method_or_prop = None;
                        cur = parent_id;
                        continue;
                    }
                    // Allow numeric index (`[0]`, `?.[0]`) ONLY right after a pure string/regex method
                    // (e.g. `window.location.pathname.split('/')[0]`, `.match(...)?[0]`), NEVER after
                    // `querySelectorAll` or `frames`!
                    if matches!(unwrap_parens(&m.expression), Expression::NumericLiteral(_))
                        && prev_method_or_prop
                            .is_some_and(|m| SAFE_PURE_STRING_OR_ARRAY_METHODS.contains(&m))
                    {
                        prev_method_or_prop = None;
                        cur = parent_id;
                        continue;
                    }
                    return false;
                }
                AstKind::CallExpression(call) => {
                    if expr_span(&call.callee) != self.nodes.kind(cur).span() {
                        // Passed as an argument — only allowed if `saw_member` is true (e.g. `foo(window.location.href)`),
                        // NEVER bare `noop(window)` or `f(frames)`!
                        return saw_member;
                    }
                    if !saw_member {
                        // Calling `window()` / `globalThis()` directly
                        return false;
                    }
                    // Keep `prev_method_or_prop` (e.g. `split`, `match`, `getBoundingClientRect`, `getComputedStyle`)
                    cur = parent_id;
                }
                AstKind::AssignmentExpression(a) => {
                    if expr_span(&a.right) == self.nodes.kind(cur).span() {
                        // Assigning the read-only member value (`x = window.location.href`) is ok if `saw_member`;
                        // assigning bare `g = window` is forbidden (`saw_member == false`).
                        return saw_member;
                    }
                    // Delegate non-candidate static-member writes (e.g. `window.location.hash = '#route'`)
                    // to `assignment_is_forbidden`, while rejecting bare `window = ...` and all candidate writes.
                    return !self.is_candidate
                        && saw_member
                        && !self.assignment_is_forbidden(&a.left, &a.right, a.operator);
                }
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Delete => {
                    return false;
                }
                _ => {
                    // Reject bare `frames`, `window`, `globalThis`, `top`, `parent`, `self` in value position!
                    let _ = name;
                    return saw_member;
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Pass 5: Audit all references to tracked symbol sets
    // -----------------------------------------------------------------------
    fn audit_tracked_symbols(&mut self) {
        // 5a. Imported assertion symbols: NEVER reassigned, NEVER mutated, NEVER escaped!
        let assertion_syms: Vec<SymbolId> =
            self.imported_assertion_symbols.iter().copied().collect();
        for sym in assertion_syms {
            let name = self.scoping.symbol_name(sym);
            for reference in self.scoping.get_resolved_references(sym) {
                if reference.is_write() {
                    self.rejected = true;
                    return;
                }
                let ref_node = reference.node_id();
                if self.is_in_erased_ts_context(ref_node) {
                    continue;
                }
                if !self.assertion_reference_is_safe_with_sym(ref_node, name, Some(sym)) {
                    self.rejected = true;
                    return;
                }
            }
        }

        // 5b. `vi` symbols: ONLY allowed inside validated `vi.*` calls!
        let vi_syms: Vec<SymbolId> = self.vi_symbols.iter().copied().collect();
        for sym in vi_syms {
            for reference in self.scoping.get_resolved_references(sym) {
                if reference.is_write() {
                    self.rejected = true;
                    return;
                }
                let ref_node = reference.node_id();
                if self.is_in_erased_ts_context(ref_node) {
                    continue;
                }
                if !self.vi_reference_is_validated(ref_node) {
                    self.rejected = true;
                    return;
                }
            }
        }

        // 5c. Validated `const` mock variables installed via `vi.stubGlobal('<name>', f)`:
        //     every reference MUST be either the `vi.stubGlobal` arg, a safe mock config call
        //     in discarded statement position, `vi.mocked(f).<safe>`, or a standalone trusted `expect(f...)`.
        let stub_syms: Vec<SymbolId> = self.validated_stub_const_symbols.keys().copied().collect();
        for sym in stub_syms {
            for reference in self.scoping.get_resolved_references(sym) {
                if reference.is_write() {
                    self.rejected = true;
                    return;
                }
                let ref_node = reference.node_id();
                if self.is_in_erased_ts_context(ref_node) {
                    continue;
                }
                if !self.stub_const_reference_is_safe(ref_node) {
                    self.rejected = true;
                    return;
                }
            }
        }

        // 5d. Tainted DOM parameter symbols & their derived aliases (`window`, `self`, `d`, `a1..a12`):
        //     every reference MUST remain strictly confined (no returns, no arbitrary calls/sinks,
        //     no container stores, no mutations, no indexing, no non-standalone assignments).
        let tainted_syms: Vec<SymbolId> = self.tainted_dom_symbols.iter().copied().collect();
        for sym in tainted_syms {
            for reference in self.scoping.get_resolved_references(sym) {
                let ref_node = reference.node_id();
                if self.is_in_erased_ts_context(ref_node) {
                    continue;
                }
                if !self.tainted_dom_reference_is_confined(ref_node) {
                    self.rejected = true;
                    return;
                }
            }
        }

        // 5e. Candidate `Promise` `reject` callbacks (`new Promise((_, reject) => ...)` and
        //     `const { reject } = Promise.withResolvers()`): every reference MUST be a direct call
        //     callee (whose argument is allowlisted in `call_is_forbidden`), preventing smuggling
        //     `reject` to opaque helpers (`pass(reject)`) or `reject.call(null, forged)`.
        if self.is_candidate {
            let reject_syms: Vec<SymbolId> = self.promise_reject_symbols.iter().copied().collect();
            for sym in reject_syms {
                for reference in self.scoping.get_resolved_references(sym) {
                    let ref_node = reference.node_id();
                    if self.is_in_erased_ts_context(ref_node) {
                        continue;
                    }
                    if !self.is_direct_call_callee(ref_node) {
                        self.rejected = true;
                        return;
                    }
                }
            }
        }
    }

    fn safe_vi_mocked_target_key(&self, expr: &Expression<'_>) -> Option<Option<String>> {
        let mut cur = unwrap_ts_and_parens(expr);
        let mut stepped = false;
        let mut steps = 0usize;
        while steps < 8 {
            steps += 1;
            match cur {
                Expression::Identifier(id) => {
                    let name = id.name.as_str();
                    if is_global_object_name(name)
                        || is_protected_js_binding_name(name)
                        || self.ref_symbol(id).is_some_and(|sym| {
                            self.tainted_dom_symbols.contains(&sym)
                                || self.imported_assertion_symbols.contains(&sym)
                                || self.vi_symbols.contains(&sym)
                        })
                    {
                        return None;
                    }
                    return Some(if stepped {
                        None
                    } else {
                        Some(name.to_string())
                    });
                }
                Expression::StaticMemberExpression(m) => {
                    let prop = m.property.name.as_str();
                    if is_dangerous_global_chain_member(prop) || is_dangerous_computed_key(prop) {
                        return None;
                    }
                    stepped = true;
                    cur = unwrap_ts_and_parens(&m.object);
                }
                _ => return None,
            }
        }
        None
    }

    fn assertion_reference_is_safe(&self, ident_node_id: NodeId, name: &str) -> bool {
        self.assertion_reference_is_safe_with_sym(ident_node_id, name, None)
    }

    fn assertion_reference_is_safe_with_sym(
        &self,
        ident_node_id: NodeId,
        name: &str,
        sym: Option<SymbolId>,
    ) -> bool {
        let p = self.nodes.parent_id(ident_node_id);
        // Allow `typeof assert` / `typeof expect`
        if matches!(
            self.nodes.kind(p),
            AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof
        ) {
            return true;
        }

        let is_expect_role =
            name == "expect" || sym.is_some_and(|s| self.imported_expect_symbols.contains(&s));

        match self.nodes.kind(p) {
            // Direct call: `expect(...)` or `assert(...)`
            AstKind::CallExpression(call)
                if expr_span(&call.callee) == self.nodes.kind(ident_node_id).span() =>
            {
                if is_expect_role {
                    return self.expect_call_ends_in_safe_matcher(p);
                }
                // `assert(...)` or custom alias `a(...)`: disallow dangerous continuation
                !self.vi_chain_has_dangerous_continuation(p, false)
            }
            // Static member access: `expect.<static>`, `assert.<method>`, `assert.strict.<method>`,
            // `chai.expect(...)`, `chai.assert.<method>(...)`
            AstKind::StaticMemberExpression(m)
                if expr_span(&m.object) == self.nodes.kind(ident_node_id).span() =>
            {
                let prop = m.property.name.as_str();
                // Allow `typeof assert.strictEqual`
                if matches!(
                    self.nodes.parent_kind(p),
                    AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof
                ) {
                    return true;
                }
                if is_expect_role {
                    if !ALLOWED_EXPECT_STATIC_MEMBERS.contains(&prop) {
                        return false;
                    }
                    let gp = self.nodes.parent_id(p);
                    if let AstKind::CallExpression(call) = self.nodes.kind(gp)
                        && expr_span(&call.callee) == self.nodes.kind(p).span()
                    {
                        if matches!(prop, "soft" | "poll") {
                            return self.expect_call_ends_in_safe_matcher(gp);
                        }
                        return !self.vi_chain_has_dangerous_continuation(gp, false);
                    }
                    return false;
                }
                if prop == "strict" || prop == "assert" || prop == "expect" {
                    // `assert.strict.<method>(...)`, `chai.assert.<method>(...)`, `chai.expect(...).<matcher>(...)`
                    let gp = self.nodes.parent_id(p);
                    match self.nodes.kind(gp) {
                        AstKind::CallExpression(call)
                            if expr_span(&call.callee) == self.nodes.kind(p).span() =>
                        {
                            if prop == "expect" {
                                return self.expect_call_ends_in_safe_matcher(gp);
                            }
                            return !self.vi_chain_has_dangerous_continuation(gp, false);
                        }
                        AstKind::StaticMemberExpression(m2)
                            if expr_span(&m2.object) == self.nodes.kind(p).span() =>
                        {
                            let m2_prop = m2.property.name.as_str();
                            if prop == "expect" && !ALLOWED_EXPECT_STATIC_MEMBERS.contains(&m2_prop)
                            {
                                return false;
                            }
                            if prop != "expect" && !ALLOWED_ASSERT_METHODS.contains(&m2_prop) {
                                return false;
                            }
                            let ggp = self.nodes.parent_id(gp);
                            if matches!(
                                self.nodes.kind(ggp),
                                AstKind::CallExpression(c) if expr_span(&c.callee) == self.nodes.kind(gp).span()
                            ) {
                                if prop == "expect" && matches!(m2_prop, "soft" | "poll") {
                                    return self.expect_call_ends_in_safe_matcher(ggp);
                                }
                                return !self.vi_chain_has_dangerous_continuation(ggp, false);
                            }
                            return false;
                        }
                        _ => return false,
                    }
                }
                // Namespace-qualified Vitest runner helpers (`import * as vitest from 'vitest';
                // vitest.test(...)`, `vitest.describe(...)`, `vitest.beforeEach(...)`, `vitest.vi.<safe>(...)`).
                if sym.is_some_and(|s| self.vitest_namespace_symbols.contains(&s)) {
                    if prop == self.profile.runner_helper_name() {
                        let gp = self.nodes.parent_id(p);
                        if gp != p
                            && matches!(self.nodes.kind(gp), AstKind::StaticMemberExpression(_))
                        {
                            let ggp = self.nodes.parent_id(gp);
                            if self.validated_vi_call_nodes.contains(&ggp) {
                                return true;
                            }
                        }
                        return false;
                    }
                    if self
                        .profile
                        .allowed_runner_non_assertion_exports()
                        .contains(&prop)
                    {
                        let gp = self.nodes.parent_id(p);
                        return gp != p
                            && matches!(
                                self.nodes.kind(gp),
                                AstKind::CallExpression(c) if expr_span(&c.callee) == self.nodes.kind(p).span()
                            )
                            && !self.vi_chain_has_dangerous_continuation(gp, false);
                    }
                }
                // `assert.<ALLOWED_ASSERT_METHODS>(...)`
                if !ALLOWED_ASSERT_METHODS.contains(&prop) {
                    return false;
                }
                let gp = self.nodes.parent_id(p);
                matches!(
                    self.nodes.kind(gp),
                    AstKind::CallExpression(c) if expr_span(&c.callee) == self.nodes.kind(p).span()
                ) && !self.vi_chain_has_dangerous_continuation(gp, false)
            }
            _ => false,
        }
    }

    fn stub_const_reference_is_safe(&self, ref_node_id: NodeId) -> bool {
        let p = self.nodes.parent_id(ref_node_id);
        match self.nodes.kind(p) {
            // 1. Direct argument to validated `vi.stubGlobal('...', f)` or `vi.mocked(f)`
            AstKind::CallExpression(call) => {
                if self.validated_vi_call_nodes.contains(&p) {
                    return true;
                }
                // 2. Trusted `expect(f).toHaveBeenCalled()`
                self.is_trusted_expect_call_with_arg(p, call, ref_node_id)
            }
            // 3. `f.mockResolvedValue(...)` / `f.mockClear()` / `f.mockName('lit')` in discarded statement,
            //    OR `expect(f.mock.calls[.length]).toBe(...)`
            AstKind::StaticMemberExpression(m)
                if expr_span(&m.object) == self.nodes.kind(ref_node_id).span() =>
            {
                let prop = m.property.name.as_str();
                if prop == "mock" {
                    return self.vi_mocked_dot_mock_is_inside_trusted_expect(p);
                }
                if SAFE_MOCK_CONFIG_METHODS.contains(&prop) {
                    let gp = self.nodes.parent_id(p);
                    if let AstKind::CallExpression(cfg_call) = self.nodes.kind(gp)
                        && expr_span(&cfg_call.callee) == self.nodes.kind(p).span()
                    {
                        return self.mock_config_call_is_safe_for_global(prop, cfg_call)
                            && self.call_is_unescaped_statement(gp);
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn tainted_dom_reference_is_confined(&self, ref_node_id: NodeId) -> bool {
        // Walk up through parens/TS casts and at most ONE static non-dangerous property read (`window.start`, `d.end`).
        let mut cur = ref_node_id;
        let mut stepped_member = false;
        let mut saw_ts_cast = false;

        loop {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return false;
            }
            match self.nodes.kind(p) {
                AstKind::ParenthesizedExpression(_) => {
                    cur = p;
                }
                AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSTypeAssertion(_)
                | AstKind::TSNonNullExpression(_) => {
                    saw_ts_cast = true;
                    cur = p;
                }
                AstKind::TSInstantiationExpression(_) => {
                    // `d<any>()` — calling tainted alias directly is forbidden!
                    return false;
                }
                AstKind::ChainExpression(_) => {
                    cur = p;
                }
                AstKind::StaticMemberExpression(m)
                    if expr_span(&m.object) == self.nodes.kind(cur).span() =>
                {
                    let prop = m.property.name.as_str();
                    if is_dangerous_global_chain_member(prop) {
                        return false;
                    }
                    // Check if this is a pure scalar method call (`s.getTime()`, `p.startsWith(prefix)`)!
                    let gp = self.nodes.parent_id(p);
                    if let AstKind::CallExpression(call) = self.nodes.kind(gp)
                        && expr_span(&call.callee) == self.nodes.kind(p).span()
                    {
                        return SAFE_PURE_VALUE_METHODS.contains(&prop)
                            && !self.vi_chain_has_dangerous_continuation(gp, false);
                    }
                    if stepped_member {
                        // Deep chaining off tainted alias (`d.inner.x`) unless it ends in a pure scalar expr
                        return self.ancestor_consumes_as_pure_scalar(p);
                    }
                    stepped_member = true;
                    cur = p;
                }
                AstKind::ComputedMemberExpression(_) => {
                    // Indexing a tainted DOM alias (`d[0]`, `d[k]`, `frames[0]`) is forbidden!
                    return false;
                }
                AstKind::BinaryExpression(_) => {
                    // Arithmetic / comparison (`window.end - window.start`, `s.start >= window.start`)!
                    // Make sure it's not inside a ternary/logical that escapes a tainted object?
                    // A BinaryExpression always produces a primitive (number/boolean/string)!
                    return true;
                }
                AstKind::UnaryExpression(u) => {
                    return matches!(
                        u.operator,
                        UnaryOperator::UnaryPlus
                            | UnaryOperator::UnaryNegation
                            | UnaryOperator::LogicalNot
                            | UnaryOperator::BitwiseNot
                            | UnaryOperator::Typeof
                            | UnaryOperator::Void
                    );
                }
                AstKind::UpdateExpression(_) => {
                    // `for (let window = 0; window < 1; window++)`
                    return true;
                }
                AstKind::VariableDeclarator(vd) => {
                    // Assigning to a local variable (`const d = window.safe`, `const a2 = a1`, `const g = <any>d`):
                    // Allowed here ONLY because Pass 2 propagated taint to the bound symbol, so ALL uses of `d`/`g`
                    // are themselves checked by this very function!
                    // Reject if the declarator is `export const ...`!
                    if vd
                        .init
                        .as_ref()
                        .is_some_and(|e| expr_span(e) == self.nodes.kind(cur).span())
                    {
                        for anc_k in self.nodes.ancestor_kinds(p) {
                            match anc_k {
                                AstKind::ExportDeclaration(_)
                                | AstKind::ExportNamedDeclaration(_)
                                | AstKind::ExportDefaultDeclaration(_) => return false,
                                AstKind::Function(_)
                                | AstKind::ArrowFunctionExpression(_)
                                | AstKind::BlockStatement(_) => break,
                                _ => {}
                            }
                        }
                        return true;
                    }
                    return false;
                }
                AstKind::AssignmentPattern(ap) => {
                    // Default value in destructuring/parameter (`({ value = parent }) => ...`):
                    // Allowed ONLY because Pass 2 propagated taint to `ap.left`, so ALL uses of the
                    // bound symbol(s) are themselves checked by this confinement audit!
                    return expr_span(&ap.right) == self.nodes.kind(cur).span();
                }
                AstKind::AssignmentTargetPropertyIdentifier(prop)
                    if !stepped_member
                        && !saw_ts_cast
                        && prop
                            .init
                            .as_ref()
                            .is_none_or(|e| expr_span(e) != self.nodes.kind(cur).span()) =>
                {
                    cur = p;
                }
                AstKind::AssignmentTargetPropertyProperty(_)
                | AstKind::ObjectAssignmentTarget(_)
                | AstKind::ArrayAssignmentTarget(_)
                | AstKind::AssignmentTargetRest(_)
                    if !stepped_member && !saw_ts_cast =>
                {
                    cur = p;
                }
                AstKind::AssignmentTargetWithDefault(d)
                    if !stepped_member
                        && !saw_ts_cast
                        && expr_span(&d.init) != self.nodes.kind(cur).span() =>
                {
                    cur = p;
                }
                AstKind::AssignmentExpression(a) => {
                    // Standalone `total += window.end - window.start` is handled at `BinaryExpression` above.
                    // Non-standalone assignment `(d ||= null)`, `(d &&= d)`, `(d = d)` in value position -> REJECT!
                    if !matches!(self.nodes.parent_kind(p), AstKind::ExpressionStatement(_)) {
                        return false;
                    }
                    // Plain direct assignment TO a locally bound tainted DOM variable (`parent = value;`,
                    // `({ parent } = obj);`, `[parent] = arr;`) replaces the local binding without leaking
                    // its value; member writes (`parent.foo = ...`) have `stepped_member == true` and
                    // remain rejected, and the RHS is still audited independently.
                    if !stepped_member
                        && !saw_ts_cast
                        && a.operator == oxc_ast::ast::AssignmentOperator::Assign
                        && expr_span(&a.right) != self.nodes.kind(cur).span()
                    {
                        return true;
                    }
                    if expr_span(&a.right) == self.nodes.kind(cur).span()
                        && let AssignmentTarget::AssignmentTargetIdentifier(lhs) = &a.left
                        && self
                            .ref_symbol(lhs)
                            .is_some_and(|s| self.tainted_dom_symbols.contains(&s))
                    {
                        return true;
                    }
                    return false;
                }
                AstKind::CallExpression(call) => {
                    // Direct call `d()` or `d<any>()` -> forbidden!
                    if expr_span(&call.callee) == self.nodes.kind(cur).span() {
                        return false;
                    }
                    // Passing tainted `d` as an argument:
                    // ONLY allowed to unshadowed global scalar builtins (`Math.*`, `Number`, `String`, `Boolean`)
                    // OR standalone trusted `expect(d).<matcher>(...)`!
                    if self.call_returns_guaranteed_scalar(call) {
                        return true;
                    }
                    if self.is_trusted_expect_call_with_arg(p, call, cur) {
                        return true;
                    }
                    return false;
                }
                AstKind::IfStatement(_)
                | AstKind::WhileStatement(_)
                | AstKind::DoWhileStatement(_) => {
                    return true;
                }
                AstKind::LogicalExpression(_) => {
                    // Allowed only if consumed as a boolean test (e.g. `if (d && ...)` or `s.start >= ... && ...`),
                    // NOT `const x = d !== null && g` (which is already handled via BinaryExpression/taint propagation,
                    // or if bare `d && g`, reject unless in boolean condition!).
                    return self.ancestor_is_boolean_condition(p);
                }
                AstKind::ConditionalExpression(c) => {
                    if expr_span(&c.test) == self.nodes.kind(cur).span() {
                        return self.expr_is_pure_scalar_result(&c.consequent)
                            && self.expr_is_pure_scalar_result(&c.alternate);
                    }
                    return false;
                }
                _ => {
                    // Blocks: `return d`, `return window.safe`, `return <any>d`, `return () => d`,
                    // `sink\`${d}\``, `class Box { value = d }`, `(x = d) => x`, `{ x: d }`, `[d]`, etc.!
                    let _ = saw_ts_cast;
                    return false;
                }
            }
        }
    }

    fn ancestor_consumes_as_pure_scalar(&self, node_id: NodeId) -> bool {
        let p = self.nodes.parent_id(node_id);
        match self.nodes.kind(p) {
            AstKind::BinaryExpression(_) => true,
            AstKind::UnaryExpression(u) => matches!(
                u.operator,
                UnaryOperator::UnaryPlus
                    | UnaryOperator::UnaryNegation
                    | UnaryOperator::LogicalNot
                    | UnaryOperator::BitwiseNot
                    | UnaryOperator::Typeof
            ),
            AstKind::CallExpression(call) => {
                expr_span(&call.callee) != self.nodes.kind(node_id).span()
                    && self.call_returns_guaranteed_scalar(call)
            }
            _ => false,
        }
    }

    fn ancestor_is_boolean_condition(&self, node_id: NodeId) -> bool {
        let mut cur = node_id;
        loop {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return false;
            }
            match self.nodes.kind(p) {
                AstKind::ParenthesizedExpression(_) | AstKind::LogicalExpression(_) => cur = p,
                AstKind::IfStatement(_)
                | AstKind::WhileStatement(_)
                | AstKind::DoWhileStatement(_) => {
                    return true;
                }
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
                    return true;
                }
                _ => return false,
            }
        }
    }

    // -----------------------------------------------------------------------
    // Cross-file checks: stubbed globals & global spies
    // -----------------------------------------------------------------------
    fn violates_stubbed_global(&self, stub_name: &str, is_candidate: bool) -> bool {
        for (node_id, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(node_id) {
                continue;
            }
            match node.kind() {
                // `globalThis['<stub>']` / `window?.['<stub>']`
                AstKind::ComputedMemberExpression(m) => {
                    if self.is_unresolved_global_object(&m.object)
                        && let Some((k, _)) = static_string_literal(&m.expression, self.source)
                        && k == stub_name
                    {
                        return true;
                    }
                }
                // `globalThis.<stub>` / `window.<stub>`
                AstKind::StaticMemberExpression(m) if m.property.name.as_str() == stub_name => {
                    if self.is_unresolved_global_object(&m.object)
                        && !self.stubbed_global_expr_use_is_safe(node_id, is_candidate)
                    {
                        return true;
                    }
                }
                // Unresolved bare `<stub>` reference (skip locally shadowed variables of same name!)
                AstKind::IdentifierReference(id)
                    if id.name.as_str() == stub_name
                        && self.ref_symbol(id).is_none()
                        && !self.stubbed_global_expr_use_is_safe(node_id, is_candidate) =>
                {
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    /// For a stubbed global `<name>` (or `globalThis.<name>`):
    /// - ONLY allowed: `typeof <name>`, direct call `<name>(...)` without dangerous continuation,
    ///   standalone trusted `expect(<name>).<matcher>(...)`, or (in non-candidate files only)
    ///   discarded, argument-validated mock cleanup/config calls (`fetch.mockClear()`,
    ///   `fetch.mockReset()`, `fetch.mockResolvedValue({ ok: true })`).
    /// - Rejects: `const box = globalThis.box`, `safeText.split('')`, `const g = fetch.mockClear()`,
    ///   `fetch.mockReturnThis()`, `const g = fetch.getMockName()`, `fn(fetch)`, and candidate mutations!
    fn stubbed_global_expr_use_is_safe(&self, expr_node_id: NodeId, is_candidate: bool) -> bool {
        let mut cur = expr_node_id;
        loop {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return false;
            }
            match self.nodes.kind(p) {
                AstKind::ChainExpression(_) => cur = p,
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof => return true,
                AstKind::StaticMemberExpression(m) if !is_candidate => {
                    if expr_span(unwrap_parens(&m.object)) != self.nodes.kind(cur).span() {
                        return false;
                    }
                    let prop = m.property.name.as_str();
                    let gp = self.nodes.parent_id(p);
                    if gp != p
                        && let AstKind::CallExpression(cfg_call) = self.nodes.kind(gp)
                        && expr_span(unwrap_parens(&cfg_call.callee)) == m.span
                        && self.mock_config_call_is_safe_for_global(prop, cfg_call)
                    {
                        return self.call_is_unescaped_statement(gp);
                    }
                    return false;
                }
                AstKind::CallExpression(call) => {
                    // Direct call `<name>(...)` (e.g. `fetch(url)`)
                    if expr_span(&call.callee) == self.nodes.kind(cur).span() {
                        return !self.vi_chain_has_dangerous_continuation(p, false);
                    }
                    // Trusted `expect(<name>).<matcher>(...)`
                    return self.is_trusted_expect_call_with_arg(p, call, cur);
                }
                _ => return false,
            }
        }
    }

    fn leaks_global_spy(&self, prop_name: &str) -> bool {
        for (node_id, node) in self.nodes.iter_enumerated() {
            if self.is_in_erased_ts_context(node_id) {
                continue;
            }
            match node.kind() {
                AstKind::ComputedMemberExpression(m) => {
                    if self.is_unresolved_global_object(&m.object)
                        && let Some((k, _)) = static_string_literal(&m.expression, self.source)
                        && k == prop_name
                    {
                        return true;
                    }
                }
                AstKind::StaticMemberExpression(m) if m.property.name.as_str() == prop_name => {
                    if self.is_unresolved_global_object(&m.object)
                        && !self.global_spy_expr_use_is_safe(node_id)
                    {
                        return true;
                    }
                }
                AstKind::IdentifierReference(id)
                    if id.name.as_str() == prop_name
                        && self.ref_symbol(id).is_none()
                        && !self.global_spy_expr_use_is_safe(node_id) =>
                {
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    /// Permits ONLY `typeof <prop>`, direct calls `<prop>(...)` / `window.<prop>(...)` without
    /// dangerous continuations, and standalone trusted `expect(<prop>).<matcher>(...)`.
    /// Rejects `const { mock: m } = structuredClone`, `setTimeout.mock.contexts[0]`,
    /// `const e = expect(structuredClone)`, `vi.mocked(setTimeout).mockReturnThis()`, etc.!
    fn global_spy_expr_use_is_safe(&self, expr_node_id: NodeId) -> bool {
        let mut cur = expr_node_id;
        loop {
            let p = self.nodes.parent_id(cur);
            if p == cur {
                return false;
            }
            match self.nodes.kind(p) {
                AstKind::ChainExpression(_) => cur = p,
                AstKind::UnaryExpression(u) if u.operator == UnaryOperator::Typeof => return true,
                AstKind::CallExpression(call) => {
                    if expr_span(&call.callee) == self.nodes.kind(cur).span() {
                        return !self.vi_chain_has_dangerous_continuation(p, false);
                    }
                    // Allow `vi.mocked(<prop>)` ONLY when already validated by Pass 3 (which blocks `mockReturnThis`)!
                    if self.validated_vi_call_nodes.contains(&p) {
                        return true;
                    }
                    return self.is_trusted_expect_call_with_arg(p, call, cur);
                }
                _ => return false,
            }
        }
    }
}

fn decode_jsx_numeric_entities(input: &str) -> String {
    if !input.contains("&#") {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("&#") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 2..];
        if let Some(semi) = after.find(';') {
            let num_str = &after[..semi];
            let parsed = if let Some(hex) = num_str
                .strip_prefix('x')
                .or_else(|| num_str.strip_prefix('X'))
            {
                u32::from_str_radix(hex, 16).ok()
            } else {
                num_str.parse::<u32>().ok()
            };
            if let Some(ch) = parsed.and_then(char::from_u32) {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push_str("&#");
        rest = after;
    }
    out.push_str(rest);
    out
}

fn is_dangerous_destructure_key(key: &str) -> bool {
    is_internal_runner_state_name(key)
        || matches!(
            key,
            "constructor"
                | "__proto__"
                | "prototype"
                | "defaultView"
                | "contentWindow"
                | "ownerDocument"
                | "opener"
                | "frameElement"
                | "captureStackTrace"
                | "prepareStackTrace"
                | "valueOf"
                | "getBuiltinModule"
                | "createRequire"
                | "binding"
                | "_linkedBinding"
                | "dlopen"
                | "mainModule"
                | "getPrototypeOf"
                | "setPrototypeOf"
                | "getOwnPropertyDescriptor"
                | "getOwnPropertyDescriptors"
                | "__defineGetter__"
                | "__defineSetter__"
                | "__lookupGetter__"
                | "__lookupSetter__"
                | "eval"
                | "Function"
                | "AsyncFunction"
                | "GeneratorFunction"
                | "AsyncGeneratorFunction"
        )
}

fn static_property_key_name(key: &PropertyKey<'_>, source: &str) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
        PropertyKey::StringLiteral(s) => Some(s.value.as_str()?.to_string()),
        PropertyKey::TemplateLiteral(t) if t.expressions.is_empty() && t.quasis.len() == 1 => {
            let q = &t.quasis[0];
            Some(
                q.value
                    .cooked
                    .as_ref()
                    .and_then(|c| c.as_str())
                    .unwrap_or_else(|| q.value.raw.as_str())
                    .to_string(),
            )
        }
        other => other
            .as_expression()
            .and_then(|e| static_string_literal(e, source))
            .map(|(s, _)| s),
    }
}

fn expr_is_string_concat_or_interp(expr: &Expression<'_>) -> bool {
    match unwrap_ts_and_parens(expr) {
        Expression::BinaryExpression(b) if b.operator == oxc_ast::ast::BinaryOperator::Addition => {
            true
        }
        Expression::TemplateLiteral(t) if !t.expressions.is_empty() => true,
        _ => false,
    }
}

fn param_has_default_or_computed(param: &FormalParameter<'_>) -> bool {
    param.initializer.is_some() || pattern_has_default_or_computed(&param.pattern)
}

fn pattern_has_default_or_computed(pat: &BindingPattern<'_>) -> bool {
    match pat {
        BindingPattern::AssignmentPattern(_) => true,
        BindingPattern::ObjectPattern(obj) => obj
            .properties
            .iter()
            .any(|p| p.key.is_computed() || pattern_has_default_or_computed(&p.value)),
        BindingPattern::ArrayPattern(arr) => arr
            .elements
            .iter()
            .filter_map(|e| e.as_binding_pattern())
            .any(pattern_has_default_or_computed),
        BindingPattern::BindingIdentifier(_) => false,
    }
}

fn collect_binding_symbols(pat: &BindingPattern<'_>, f: &mut impl FnMut(SymbolId, &str)) {
    match pat {
        BindingPattern::BindingIdentifier(id) => {
            f(id.symbol_id(), id.name.as_str());
        }
        BindingPattern::ObjectPattern(obj) => {
            for p in &obj.properties {
                collect_binding_symbols(&p.value, f);
            }
            if let Some(rest) = &obj.rest {
                collect_binding_symbols(&rest.argument, f);
            }
        }
        BindingPattern::ArrayPattern(arr) => {
            for el in arr.elements.iter().filter_map(|e| e.as_binding_pattern()) {
                collect_binding_symbols(el, f);
            }
            if let Some(rest) = &arr.rest {
                collect_binding_symbols(&rest.argument, f);
            }
        }
        BindingPattern::AssignmentPattern(ap) => {
            collect_binding_symbols(&ap.left, f);
        }
    }
}
