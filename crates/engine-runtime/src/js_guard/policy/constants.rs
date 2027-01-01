use std::collections::HashMap;
use std::path::Path;

use oxc_ast::ast::{BindingPattern, Expression, FormalParameter, PropertyKey};
use oxc_semantic::SymbolId;

use crate::js_guard::parse::{static_string_literal, unwrap_ts_and_parens};

pub(super) const ALLOWED_VI_CHAINABLE_METHODS: &[&str] = &[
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
pub(super) const ALLOWED_VI_VALUE_METHODS: &[&str] = &[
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

pub(super) const CANDIDATE_FORBIDDEN_VI_METHODS: &[&str] = &[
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

pub(super) const ALLOWED_EXPECT_STATIC_MEMBERS: &[&str] = &[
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

pub(super) fn is_expect_mutator_member(prop: &str) -> bool {
    matches!(
        prop,
        "extend" | "addEqualityTesters" | "addSnapshotSerializer" | "setState"
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TestRegistrarKind {
    DirectContextParam0,
    ForContextParam1,
    EachTableOnly,
}

pub(super) fn registrar_kind_rank(kind: TestRegistrarKind) -> u8 {
    match kind {
        TestRegistrarKind::EachTableOnly => 0,
        TestRegistrarKind::ForContextParam1 => 1,
        TestRegistrarKind::DirectContextParam0 => 2,
    }
}

pub(super) fn insert_runner_symbol(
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

pub(super) fn is_vitest_test_registrar_name(name: &str) -> bool {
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

pub(super) const ALLOWED_ASSERT_METHODS: &[&str] = &[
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

pub(crate) const EXPECT_CHAIN_MODIFIERS: &[&str] = &[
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

pub(crate) const CHAI_TERMINAL_ASSERTION_GETTERS: &[&str] = &[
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

pub(super) const SAFE_PURE_STRING_OR_ARRAY_METHODS: &[&str] = &[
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

pub(super) const SAFE_PURE_VALUE_METHODS: &[&str] = &[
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

pub(super) const SAFE_MOCK_CONFIG_METHODS: &[&str] = &[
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

pub(super) fn is_reserved_js_assertion_name(name: &str) -> bool {
    matches!(name, "expect" | "assert" | "chai")
}

pub(super) fn is_non_shadowable_js_loader_or_builtin(name: &str) -> bool {
    matches!(
        name,
        "require" | "Object" | "Reflect" | "Error" | "Function"
    )
}

pub(super) fn is_protected_js_binding_name(name: &str) -> bool {
    is_reserved_js_assertion_name(name) || is_non_shadowable_js_loader_or_builtin(name)
}

pub(super) fn is_global_object_name(name: &str) -> bool {
    matches!(
        name,
        "globalThis" | "global" | "window" | "self" | "frames" | "top" | "parent"
    )
}

pub(super) fn is_shadowable_dom_global_name(name: &str) -> bool {
    matches!(name, "window" | "self")
}

pub(super) fn is_internal_runner_state_name(name: &str) -> bool {
    name.starts_with("__vitest_")
        || name.starts_with("__jest_")
        || name.starts_with("__chai_")
        || name.starts_with("__expect_")
        || name.starts_with("__VITEST_")
        || name.starts_with("__JEST_")
        || matches!(name, "JEST_STATE_SYMBOL" | "GLOBAL_EXPECT")
}

pub(super) fn is_protected_js_global_stub_target(name: &str) -> bool {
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
                | "JestAssertionError"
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

pub(super) fn is_dangerous_js_loader_module(spec: &str) -> bool {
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

pub(super) fn is_dangerous_global_chain_member(name: &str) -> bool {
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
                | "jest"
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
pub(super) fn is_allowed_trusted_assertion_export(spec: &str, export_name: &str) -> bool {
    match spec {
        "vitest" => matches!(export_name, "expect" | "assert" | "chai"),
        "@vitest/expect" | "@jest/globals" => export_name == "expect",
        "chai" => matches!(export_name, "expect" | "assert"),
        "node:assert" | "node:assert/strict" | "assert" | "assert/strict" => {
            matches!(export_name, "default" | "strict")
                || ALLOWED_ASSERT_METHODS.contains(&export_name)
        }
        _ => false,
    }
}

pub(super) fn is_dangerous_imported_export_name(spec: &str, name: &str) -> bool {
    let is_process_mod = matches!(spec, "node:process" | "process");
    is_internal_runner_state_name(name)
        || (is_process_mod && name == "binding")
        || matches!(
            name,
            "getBuiltinModule"
                | "_linkedBinding"
                | "_debugProcess"
                | "_debugEnd"
                | "_debugPause"
                | "_kill"
                | "setSourceMapsEnabled"
                | "loadEnvFile"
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

pub(super) fn is_dangerous_computed_key(key: &str) -> bool {
    is_dangerous_global_chain_member(key)
        || matches!(
            key,
            "captureStackTrace"
                | "prepareStackTrace"
                | "stack"
                | "stacks"
                | "showDiff"
                | "matcherResult"
                | "AssertionError"
                | "ChaiAssertionError"
                | "JestAssertionError"
                | "ERR_ASSERTION"
                | "replaceProperty"
                | "requireActual"
                | "requireMock"
                | "createMockFromModule"
                | "resetModules"
                | "isolateModules"
                | "isolateModulesAsync"
                | "unstable_mockModule"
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
                | "_debugProcess"
                | "_debugEnd"
                | "_debugPause"
                | "_kill"
                | "setSourceMapsEnabled"
                | "loadEnvFile"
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

pub(super) fn is_error_ctor_name(name: &str) -> bool {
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

pub(super) fn is_forbidden_candidate_string_key(s: &str) -> bool {
    is_internal_runner_state_name(s)
        || is_jest_candidate_forbidden_control_str(s)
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
                | "_debugProcess"
                | "_debugEnd"
                | "_debugPause"
                | "_kill"
                | "setSourceMapsEnabled"
                | "loadEnvFile"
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
                | "JestAssertionError"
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

pub(super) fn is_node_process_module(spec: &str) -> bool {
    let base = spec.trim().split(['?', '#']).next().unwrap_or(spec.trim());
    matches!(base, "node:process" | "process")
        || base.starts_with("node:process/")
        || base.starts_with("process/")
}

pub(super) fn is_candidate_process_spawn_module(spec: &str) -> bool {
    let base = spec.trim().split(['?', '#']).next().unwrap_or(spec.trim());
    matches!(
        base,
        "node:child_process" | "child_process" | "node:cluster" | "cluster"
    ) || base.starts_with("node:child_process/")
        || base.starts_with("child_process/")
        || base.starts_with("node:cluster/")
        || base.starts_with("cluster/")
}

pub(super) fn is_jest_candidate_forbidden_control_str(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("/proc/")
        || lower == "/proc"
        || lower.starts_with("/dev/fd")
        || lower.starts_with("/dev/std")
        || lower.contains("/assertledger/out")
        || lower.contains("/assertledger/reporter")
        || lower.contains("assertledger_jest_")
}

pub(super) fn is_node_deserializer_module(spec: &str) -> bool {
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

pub(super) fn is_json_module_import(
    decl: &oxc_ast::ast::ImportDeclaration<'_>,
    spec: &str,
) -> bool {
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

pub(super) fn is_svelte_rune_path(path: &Path) -> bool {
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

pub(super) fn is_vue_macro_path(path: &Path) -> bool {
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

pub(super) fn decode_jsx_numeric_entities(input: &str) -> String {
    if !input.contains("&#") {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some((before, after)) = rest.split_once("&#") {
        out.push_str(before);
        if let Some((num_str, tail)) = after.split_once(';') {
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
                rest = tail;
                continue;
            }
        }
        out.push_str("&#");
        rest = after;
    }
    out.push_str(rest);
    out
}

pub(super) fn is_dangerous_destructure_key(key: &str) -> bool {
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
                | "_debugProcess"
                | "_debugEnd"
                | "_debugPause"
                | "_kill"
                | "setSourceMapsEnabled"
                | "loadEnvFile"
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

pub(super) fn static_property_key_name(key: &PropertyKey<'_>, source: &str) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
        PropertyKey::StringLiteral(s) => Some(s.value.as_str()?.to_string()),
        PropertyKey::TemplateLiteral(t) if t.expressions.is_empty() && t.quasis.len() == 1 => {
            let q = t.quasis.first()?;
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

pub(super) fn expr_is_string_concat_or_interp(expr: &Expression<'_>) -> bool {
    match unwrap_ts_and_parens(expr) {
        Expression::BinaryExpression(b) if b.operator == oxc_ast::ast::BinaryOperator::Addition => {
            true
        }
        Expression::TemplateLiteral(t) if !t.expressions.is_empty() => true,
        _ => false,
    }
}

pub(super) fn param_has_default_or_computed(param: &FormalParameter<'_>) -> bool {
    param.initializer.is_some() || pattern_has_default_or_computed(&param.pattern)
}

pub(super) fn pattern_has_default_or_computed(pat: &BindingPattern<'_>) -> bool {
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

pub(super) fn collect_binding_symbols(
    pat: &BindingPattern<'_>,
    f: &mut impl FnMut(SymbolId, &str),
) {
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
